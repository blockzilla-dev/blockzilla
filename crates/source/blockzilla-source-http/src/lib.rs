//! HTTP byte ranges with pinned object identities.

mod retry;
mod s3;
mod signing;
mod transport;

use std::{
    collections::HashMap,
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use url::Url;

use blockzilla_source::{RangeSource, SourceError, SourceResult, validate_object_name};

use retry::RetryCause;
pub use retry::{HttpRetryPolicy, HttpRetryStats};
pub use s3::{S3Credentials, S3PayloadHash, S3SigV4Signer};
use signing::OutgoingHeader;
pub use signing::{HttpRequestSigner, HttpRequestToSign};
pub use transport::HttpJsonClient;
use transport::{
    HttpResponse, OriginTransport, ResponseHead, TransportError, validate_header_value,
};

// Existing archive-gateway route contract; not a dependency on the V2 decoder.
const GENERATION_MANIFEST_FILE: &str = "archive-v2-generation.json";

const DEFAULT_MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
const CANCEL_SLEEP_SLICE: Duration = Duration::from_millis(25);

/// Exact HTTP work completed by one source and all its clones.
///
/// `returned_body_bytes` counts all response-body bytes consumed by the
/// source, including partial bytes from an incomplete range attempt. Response
/// headers are excluded. HEAD responses have no body.
///
/// Request counts include all retries. [`HttpRangeSource::retry_stats`] gives
/// the retries of all causes, for HEAD and GET.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HttpRangeSourceStats {
    pub head_requests: u64,
    pub get_requests: u64,
    /// New full GET attempts made after a body read error or an incomplete
    /// response body.
    pub incomplete_body_retries: u64,
    /// New GET attempts after HTTP 500, 502, 503 or 504, with bounded backoff.
    pub server_error_retries: u64,
    pub returned_body_bytes: u64,
}

impl HttpRangeSourceStats {
    pub fn requests(self) -> u64 {
        self.head_requests.saturating_add(self.get_requests)
    }

    pub fn saturating_sub(self, earlier: Self) -> Self {
        Self {
            head_requests: self.head_requests.saturating_sub(earlier.head_requests),
            get_requests: self.get_requests.saturating_sub(earlier.get_requests),
            incomplete_body_retries: self
                .incomplete_body_retries
                .saturating_sub(earlier.incomplete_body_retries),
            server_error_retries: self
                .server_error_retries
                .saturating_sub(earlier.server_error_retries),
            returned_body_bytes: self
                .returned_body_bytes
                .saturating_sub(earlier.returned_body_bytes),
        }
    }
}

#[derive(Debug, Default)]
struct HttpRangeSourceCounters {
    head_requests: AtomicU64,
    get_requests: AtomicU64,
    incomplete_body_retries: AtomicU64,
    /// GET retries after HTTP 5xx only.
    server_error_retries: AtomicU64,
    returned_body_bytes: AtomicU64,
    transport_error_retries: AtomicU64,
    rate_limited_retries: AtomicU64,
    /// HEAD and GET retries after HTTP 5xx.
    all_server_error_retries: AtomicU64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ObservedObjectIdentity {
    Absent,
    Present {
        length: u64,
        strong_etag: Option<String>,
    },
}

/// Immutable HTTP object identity required by the persistent range cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpObjectIdentity {
    pub length: u64,
    pub strong_etag: String,
}

#[derive(Debug, Clone)]
pub struct HttpRangeSourceOptions {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_manifest_bytes: usize,
    /// Bearer tokens and signed requests must not travel over cleartext. This
    /// escape hatch is only for a trusted local development server.
    pub allow_insecure_http: bool,
    /// Path contract used to find one archive object below `base_url`.
    pub object_path_layout: HttpObjectPathLayout,
    /// Retries for each HEAD and GET call. See [`HttpRetryPolicy`] for the
    /// causes and the default.
    pub retry_policy: HttpRetryPolicy,
}

/// URL path contract for archive objects.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HttpObjectPathLayout {
    /// Existing gateway route: `v1/epochs/<epoch>/files/<object>`.
    #[default]
    GatewayV1,
    /// Simple sample route: `<epoch>/<object>`.
    FlatEpoch,
    /// Direct epoch directory: `<object>`.
    FlatObjects,
}

impl Default for HttpRangeSourceOptions {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(120),
            max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
            allow_insecure_http: false,
            object_path_layout: HttpObjectPathLayout::default(),
            retry_policy: HttpRetryPolicy::default(),
        }
    }
}

/// Blocking HTTP Range source for the Blockzilla read gateway.
///
/// The secret is held only in a private field redacted in `Debug` or inside a
/// request signer. `Debug` never prints either. Redirects and ambient HTTP
/// proxies are disabled so a bearer token or a signed request cannot be
/// forwarded to a different origin.
#[derive(Clone)]
pub struct HttpRangeSource {
    transport: OriginTransport,
    base_url: Url,
    epoch: u64,
    authorization: Option<String>,
    signer: Option<Arc<dyn HttpRequestSigner>>,
    max_manifest_bytes: usize,
    object_path_layout: HttpObjectPathLayout,
    retry_policy: HttpRetryPolicy,
    counters: Arc<HttpRangeSourceCounters>,
    observed_objects: Arc<Mutex<HashMap<String, ObservedObjectIdentity>>>,
}

impl fmt::Debug for HttpRangeSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpRangeSource")
            .field("base_url", &self.base_url)
            .field("epoch", &self.epoch)
            .field("object_path_layout", &self.object_path_layout)
            .field(
                "authorization",
                &self.authorization.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "request_signer",
                &self.signer.as_ref().map(|_| "<redacted>"),
            )
            .field("max_manifest_bytes", &self.max_manifest_bytes)
            .field("retry_policy", &self.retry_policy)
            .field("stats", &self.stats())
            .field("retry_stats", &self.retry_stats())
            .field(
                "observed_object_count",
                &self
                    .observed_objects
                    .lock()
                    .map(|objects| objects.len())
                    .ok(),
            )
            .finish()
    }
}

impl HttpRangeSource {
    pub fn new(
        base_url: impl AsRef<str>,
        epoch: u64,
        bearer_token: Option<&str>,
    ) -> SourceResult<Self> {
        Self::with_options(
            base_url,
            epoch,
            bearer_token,
            HttpRangeSourceOptions::default(),
        )
    }

    pub fn with_options(
        base_url: impl AsRef<str>,
        epoch: u64,
        bearer_token: Option<&str>,
        options: HttpRangeSourceOptions,
    ) -> SourceResult<Self> {
        Self::build(base_url.as_ref(), epoch, bearer_token, None, options)
    }

    /// Create a source that signs each request with `signer`.
    ///
    /// For a private S3 or R2 bucket, use an [`S3SigV4Signer`] with a
    /// path-style base URL, for example
    /// `https://<account>.r2.cloudflarestorage.com/<bucket>/<prefix>`, and
    /// [`HttpObjectPathLayout::FlatObjects`]. The source signs each HEAD,
    /// ranged GET and full GET attempt, retries included, after it sets its
    /// own headers. It sends no bearer token. All other checks and options are
    /// the same as for [`with_options`](Self::with_options).
    pub fn with_signer(
        base_url: impl AsRef<str>,
        epoch: u64,
        signer: Arc<dyn HttpRequestSigner>,
        options: HttpRangeSourceOptions,
    ) -> SourceResult<Self> {
        Self::build(base_url.as_ref(), epoch, None, Some(signer), options)
    }

    fn build(
        base_url: &str,
        epoch: u64,
        bearer_token: Option<&str>,
        signer: Option<Arc<dyn HttpRequestSigner>>,
        options: HttpRangeSourceOptions,
    ) -> SourceResult<Self> {
        let mut base_url = Url::parse(base_url)
            .map_err(|error| SourceError::Protocol(format!("invalid gateway URL: {error}")))?;
        if !base_url.username().is_empty()
            || base_url.password().is_some()
            || base_url.query().is_some()
            || base_url.fragment().is_some()
        {
            return Err(SourceError::Protocol(
                "gateway URL must not contain credentials, a query, or a fragment".into(),
            ));
        }
        if base_url.host_str().is_none() {
            return Err(SourceError::Protocol(
                "gateway URL must have an origin".into(),
            ));
        }
        match base_url.scheme() {
            "https" => {}
            "http" if options.allow_insecure_http => {}
            "http" => {
                return Err(SourceError::Protocol(
                    "cleartext HTTP is disabled; explicitly enable it only for local development"
                        .into(),
                ));
            }
            scheme => {
                return Err(SourceError::Protocol(format!(
                    "unsupported gateway URL scheme {scheme}"
                )));
            }
        }
        if options.max_manifest_bytes == 0 {
            return Err(SourceError::Protocol(
                "max_manifest_bytes must be non-zero".into(),
            ));
        }
        options.retry_policy.validate()?;
        // A base ending with a file-looking segment is still treated as a path
        // prefix. Gateway route components are appended, never URL-joined.
        if !base_url.path().ends_with('/') {
            let path = format!("{}/", base_url.path());
            base_url.set_path(&path);
        }

        let authorization = match bearer_token {
            Some("") => {
                return Err(SourceError::Protocol("bearer token is empty".into()));
            }
            Some(token) => {
                let value = format!("Bearer {token}");
                if !validate_header_value(&value) {
                    return Err(SourceError::Protocol(
                        "bearer token contains invalid header bytes".into(),
                    ));
                }
                Some(value)
            }
            None => None,
        };
        let transport =
            OriginTransport::new(&base_url, options.connect_timeout, options.request_timeout)?;
        Ok(Self {
            transport,
            base_url,
            epoch,
            authorization,
            signer,
            max_manifest_bytes: options.max_manifest_bytes,
            object_path_layout: options.object_path_layout,
            retry_policy: options.retry_policy,
            counters: Arc::new(HttpRangeSourceCounters::default()),
            observed_objects: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Return a shared-source snapshot. Clones contribute to the same totals.
    pub fn stats(&self) -> HttpRangeSourceStats {
        HttpRangeSourceStats {
            head_requests: self.counters.head_requests.load(Ordering::Relaxed),
            get_requests: self.counters.get_requests.load(Ordering::Relaxed),
            incomplete_body_retries: self
                .counters
                .incomplete_body_retries
                .load(Ordering::Relaxed),
            server_error_retries: self.counters.server_error_retries.load(Ordering::Relaxed),
            returned_body_bytes: self.counters.returned_body_bytes.load(Ordering::Relaxed),
        }
    }

    /// Return the retries of all causes, for HEAD and GET. Clones contribute
    /// to the same totals.
    pub fn retry_stats(&self) -> HttpRetryStats {
        HttpRetryStats {
            transport_error_retries: self
                .counters
                .transport_error_retries
                .load(Ordering::Relaxed),
            rate_limited_retries: self.counters.rate_limited_retries.load(Ordering::Relaxed),
            server_error_retries: self
                .counters
                .all_server_error_retries
                .load(Ordering::Relaxed),
            incomplete_body_retries: self
                .counters
                .incomplete_body_retries
                .load(Ordering::Relaxed),
        }
    }

    pub fn retry_policy(&self) -> HttpRetryPolicy {
        self.retry_policy
    }

    /// Perform a fresh HEAD and require an exact strong ETag and length.
    pub fn strong_identity(&self, object: &str) -> SourceResult<HttpObjectIdentity> {
        self.head_identity(object, true)?
            .ok_or_else(|| SourceError::NotFound(object.to_owned()))
    }

    /// Return an already-pinned strong identity verified earlier on this source,
    /// avoiding a redundant network HEAD request when the caller just probed
    /// the same object.
    pub fn pinned_strong_identity(&self, object: &str) -> SourceResult<Option<HttpObjectIdentity>> {
        validate_object_name(object).map_err(|_| SourceError::InvalidName(object.to_owned()))?;
        let objects = self.observed_objects.lock().map_err(|_| {
            SourceError::Protocol("HTTP object-identity binding cache is poisoned".into())
        })?;
        match objects.get(object) {
            Some(ObservedObjectIdentity::Present {
                length,
                strong_etag: Some(strong_etag),
            }) => Ok(Some(HttpObjectIdentity {
                length: *length,
                strong_etag: strong_etag.clone(),
            })),
            _ => Ok(None),
        }
    }

    fn record_head_request(&self) {
        self.counters.head_requests.fetch_add(1, Ordering::Relaxed);
    }

    fn record_get_request(&self) {
        self.counters.get_requests.fetch_add(1, Ordering::Relaxed);
    }

    fn record_retry(&self, method: &str, cause: RetryCause) {
        let counters = self.counters.as_ref();
        let counter = match cause {
            RetryCause::Transport => &counters.transport_error_retries,
            RetryCause::RateLimited => &counters.rate_limited_retries,
            RetryCause::ServerError => {
                if method == "GET" {
                    counters
                        .server_error_retries
                        .fetch_add(1, Ordering::Relaxed);
                }
                &counters.all_server_error_retries
            }
            RetryCause::IncompleteBody => &counters.incomplete_body_retries,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn record_returned_body(&self, length: usize) {
        self.counters
            .returned_body_bytes
            .fetch_add(length as u64, Ordering::Relaxed);
    }

    fn bind_object_identity(
        &self,
        object: &str,
        length: u64,
        strong_etag: Option<&str>,
    ) -> SourceResult<()> {
        let mut objects = self.observed_objects.lock().map_err(|_| {
            SourceError::Protocol("HTTP object-identity binding cache is poisoned".into())
        })?;
        if let Some(observed) = objects.get_mut(object) {
            match observed {
                ObservedObjectIdentity::Absent => {
                    return Err(SourceError::Protocol(format!(
                        "object {object} became present after its absence was pinned"
                    )));
                }
                ObservedObjectIdentity::Present {
                    length: observed_length,
                    strong_etag: observed_etag,
                } => {
                    if *observed_length != length {
                        return Err(SourceError::Protocol(format!(
                            "object {object} changed size from {observed_length} to {length}"
                        )));
                    }
                    match (&*observed_etag, strong_etag) {
                        (Some(expected), Some(actual)) if expected == actual => {}
                        (Some(expected), Some(actual)) => {
                            return Err(SourceError::Protocol(format!(
                                "object {object} changed strong ETag from {expected} to {actual}"
                            )));
                        }
                        (Some(_), None) => {
                            return Err(SourceError::Protocol(format!(
                                "object {object} omitted the pinned strong ETag"
                            )));
                        }
                        (None, Some(actual)) => *observed_etag = Some(actual.to_owned()),
                        (None, None) => {}
                    }
                }
            }
        } else {
            objects.insert(
                object.to_owned(),
                ObservedObjectIdentity::Present {
                    length,
                    strong_etag: strong_etag.map(str::to_owned),
                },
            );
        }
        Ok(())
    }

    fn bind_object_absence(&self, object: &str) -> SourceResult<()> {
        let mut objects = self.observed_objects.lock().map_err(|_| {
            SourceError::Protocol("HTTP object-identity binding cache is poisoned".into())
        })?;
        match objects.get(object) {
            Some(ObservedObjectIdentity::Absent) => Ok(()),
            Some(ObservedObjectIdentity::Present { .. }) => Err(SourceError::Protocol(format!(
                "object {object} became absent after its presence was pinned"
            ))),
            None => {
                objects.insert(object.to_owned(), ObservedObjectIdentity::Absent);
                Ok(())
            }
        }
    }

    fn head_identity(
        &self,
        object: &str,
        require_strong_etag: bool,
    ) -> SourceResult<Option<HttpObjectIdentity>> {
        let url = self.object_url(object)?;
        self.request_with_retry("HEAD", object, &url, None, None, |response| {
            self.head_response_identity(&response.head, object, require_strong_etag)
                .map_err(AttemptError::Final)
        })
    }

    fn head_response_identity(
        &self,
        head: &ResponseHead,
        object: &str,
        require_strong_etag: bool,
    ) -> SourceResult<Option<HttpObjectIdentity>> {
        if head.status == 404 {
            self.bind_object_absence(object)?;
            return Ok(None);
        }
        if head.status != 200 {
            return Err(SourceError::Protocol(format!(
                "HEAD for {object} returned HTTP {}",
                head.status_display()
            )));
        }
        let value = head
            .header_str("content-length")
            .ok_or_else(|| {
                SourceError::Protocol(format!("HEAD for {object} omitted Content-Length"))
            })?
            .map_err(|_| {
                SourceError::Protocol(format!("HEAD for {object} has invalid Content-Length"))
            })?;
        let length = value.trim().parse::<u64>().map_err(|_| {
            SourceError::Protocol(format!("HEAD for {object} has invalid Content-Length"))
        })?;
        let strong_etag = strong_etag(head, object)?;
        if require_strong_etag && strong_etag.is_none() {
            return Err(SourceError::Protocol(format!(
                "HEAD for {object} requires one exact strong ETag"
            )));
        }
        self.bind_object_identity(object, length, strong_etag.as_deref())?;
        Ok(Some(HttpObjectIdentity {
            length,
            strong_etag: strong_etag.unwrap_or_default(),
        }))
    }

    /// Return the validated object URL under the selected path layout.
    pub fn object_url(&self, object: &str) -> SourceResult<Url> {
        validate_object_name(object).map_err(|_| SourceError::InvalidName(object.to_owned()))?;
        let mut url = self.base_url.clone();
        {
            let mut path = url.path_segments_mut().map_err(|_| {
                SourceError::Protocol("gateway URL cannot accept path segments".into())
            })?;
            path.pop_if_empty();
            match self.object_path_layout {
                HttpObjectPathLayout::GatewayV1 => {
                    path.push("v1");
                    path.push("epochs");
                    path.push(&self.epoch.to_string());
                    if object == GENERATION_MANIFEST_FILE {
                        path.push("manifest");
                    } else {
                        path.push("files");
                        path.push(object);
                    }
                }
                HttpObjectPathLayout::FlatEpoch => {
                    path.push(&self.epoch.to_string());
                    path.push(object);
                }
                HttpObjectPathLayout::FlatObjects => {
                    path.push(object);
                }
            }
        }
        Ok(url)
    }

    /// Send one attempt. Set the source headers first, then let the signer
    /// read and sign the complete request.
    fn send_once(
        &self,
        method: &str,
        object: &str,
        url: &Url,
        range: Option<&str>,
        cancelled: Option<&AtomicBool>,
    ) -> Result<HttpResponse, SendError> {
        if is_cancelled(cancelled) {
            return Err(SendError::Final(cancelled_io_error(object)));
        }
        let mut headers = Vec::with_capacity(8);
        headers.push(OutgoingHeader::new("accept-encoding", "identity", false));
        if let Some(range) = range {
            headers.push(OutgoingHeader::new("range", range, false));
        }
        if let Some(value) = &self.authorization {
            headers.push(OutgoingHeader::new("authorization", value.as_str(), true));
        }
        if let Some(signer) = &self.signer {
            signer
                .sign(&mut HttpRequestToSign {
                    method,
                    url,
                    headers: &mut headers,
                })
                .map_err(SendError::Final)?;
        }
        if method == "HEAD" {
            self.record_head_request();
        } else {
            self.record_get_request();
        }
        self.transport
            .send_request_headers_cancellable(method, url.path(), &headers, None, cancelled)
            .map_err(|error| match error {
                TransportError::Cancelled => SendError::Final(cancelled_io_error(object)),
                TransportError::Transport(io_error) => SendError::Transport(io_error),
                TransportError::Protocol(message) => {
                    SendError::Final(SourceError::Protocol(message))
                }
            })
    }

    /// Send one call with the retry policy. `handle` checks each response
    /// that is not a transient status, and reads its body.
    ///
    /// The budgets are nested, as in the earlier fixed policy. One call has up
    /// to `max_attempts` body attempts. A body that fails or ends early starts
    /// the next body attempt at once. Each body attempt has up to
    /// `max_attempts` requests for transport errors and transient statuses,
    /// with `backoff(retry)` before each retry. The last request of a budget
    /// does not retry: its error, or its transient status through `handle`, is
    /// the result.
    fn request_with_retry<T>(
        &self,
        method: &str,
        object: &str,
        url: &Url,
        range: Option<&str>,
        cancelled: Option<&AtomicBool>,
        mut handle: impl FnMut(HttpResponse) -> Result<T, AttemptError>,
    ) -> SourceResult<T> {
        let policy = self.retry_policy;
        let mut body_attempt = 0_u32;
        loop {
            let can_retry_body = body_attempt.saturating_add(1) < policy.max_attempts;
            // Response retries done in this body attempt.
            let mut retry = 0_u32;
            let response = loop {
                if is_cancelled(cancelled) {
                    return Err(cancelled_io_error(object));
                }
                let can_retry = retry.saturating_add(1) < policy.max_attempts;
                let (cause, delay) = match self.send_once(method, object, url, range, cancelled) {
                    Err(SendError::Final(error)) => return Err(error),
                    Err(SendError::Transport(_)) if can_retry && !is_cancelled(cancelled) => {
                        (RetryCause::Transport, policy.backoff(retry))
                    }
                    Err(SendError::Transport(error)) => {
                        return Err(
                            TransportError::Transport(error).into_source_error(Some(object))
                        );
                    }
                    Ok(response) => {
                        let status_retry = if can_retry && !is_cancelled(cancelled) {
                            policy.status_retry(&response.head, retry)
                        } else {
                            None
                        };
                        match status_retry {
                            // Error bodies are not archive bytes. Do not
                            // allocate or drain an untrusted error body. Every
                            // new response passes all range, length and pinned
                            // identity checks again before data is consumed.
                            Some(status_retry) => {
                                drop(response);
                                status_retry
                            }
                            None => break response,
                        }
                    }
                };
                sleep_cancellable(delay, object, cancelled)?;
                self.record_retry(method, cause);
                retry += 1;
            };
            match handle(response) {
                Ok(value) => return Ok(value),
                Err(AttemptError::Body(_)) if can_retry_body && !is_cancelled(cancelled) => {
                    // Start over at the original offset, at once. A partial
                    // body never enters a cache.
                    self.record_retry(method, RetryCause::IncompleteBody);
                    body_attempt += 1;
                }
                Err(AttemptError::Body(error) | AttemptError::Final(error)) => return Err(error),
            }
        }
    }

    fn full_manifest(&self, expected_length: usize) -> SourceResult<Vec<u8>> {
        if expected_length > self.max_manifest_bytes {
            return Err(SourceError::Protocol(format!(
                "manifest is {expected_length} bytes, above the {} byte limit",
                self.max_manifest_bytes
            )));
        }
        let url = self.object_url(GENERATION_MANIFEST_FILE)?;
        self.request_with_retry(
            "GET",
            GENERATION_MANIFEST_FILE,
            &url,
            None,
            None,
            |mut response| {
                self.check_manifest_response(&response.head, expected_length)
                    .map_err(AttemptError::Final)?;
                let mut bytes = Vec::new();
                let mut body_bytes = 0usize;
                let result = response.read_exact_into_vec(
                    expected_length,
                    GENERATION_MANIFEST_FILE,
                    &mut bytes,
                    &mut body_bytes,
                );
                self.record_returned_body(body_bytes);
                result.map_err(|error| body_attempt_error(error, expected_length))?;
                Ok(bytes)
            },
        )
    }

    fn check_manifest_response(
        &self,
        head: &ResponseHead,
        expected_length: usize,
    ) -> SourceResult<()> {
        if head.status == 404 {
            self.bind_object_absence(GENERATION_MANIFEST_FILE)?;
            return Err(SourceError::NotFound(GENERATION_MANIFEST_FILE.to_owned()));
        }
        if head.status != 200 {
            return Err(SourceError::Protocol(format!(
                "manifest GET returned HTTP {}",
                head.status_display()
            )));
        }
        let response_etag = strong_etag(head, GENERATION_MANIFEST_FILE)?;
        self.bind_object_identity(
            GENERATION_MANIFEST_FILE,
            expected_length as u64,
            response_etag.as_deref(),
        )?;
        enforce_content_length(head, expected_length)
    }

    /// Read one exact range with the retry policy. `read_body` fills the
    /// destination from one checked response and returns the consumed body
    /// byte count.
    fn read_range_attempts(
        &self,
        object: &str,
        offset: u64,
        length: usize,
        cancelled: Option<&AtomicBool>,
        mut read_body: impl FnMut(&mut HttpResponse) -> (SourceResult<()>, usize),
    ) -> SourceResult<()> {
        debug_assert!(length != 0);
        debug_assert!(object != GENERATION_MANIFEST_FILE);
        let length_u64 = u64::try_from(length).map_err(|_| {
            SourceError::Protocol("requested HTTP range length does not fit u64".into())
        })?;
        let end_exclusive = offset
            .checked_add(length_u64)
            .ok_or_else(|| SourceError::Protocol(format!("range overflow for {object}")))?;
        let end_inclusive = end_exclusive - 1;
        let url = self.object_url(object)?;
        let range = format!("bytes={offset}-{end_inclusive}");
        self.request_with_retry(
            "GET",
            object,
            &url,
            Some(&range),
            cancelled,
            |mut response| {
                self.check_range_response(
                    &response.head,
                    object,
                    offset,
                    end_inclusive,
                    end_exclusive,
                    length,
                )
                .map_err(AttemptError::Final)?;
                let (result, body_bytes) = read_body(&mut response);
                self.record_returned_body(body_bytes);
                result.map_err(|error| body_attempt_error(error, length))
            },
        )
    }

    fn check_range_response(
        &self,
        head: &ResponseHead,
        object: &str,
        offset: u64,
        end_inclusive: u64,
        end_exclusive: u64,
        length: usize,
    ) -> SourceResult<()> {
        if head.status == 404 {
            self.bind_object_absence(object)?;
            return Err(SourceError::NotFound(object.to_owned()));
        }
        if head.status != 206 {
            return Err(SourceError::Protocol(format!(
                "range GET for {object} returned HTTP {}, expected 206",
                head.status_display()
            )));
        }
        enforce_content_length(head, length)?;
        let content_range = head
            .header_str("content-range")
            .ok_or_else(|| {
                SourceError::Protocol(format!("range GET for {object} omitted Content-Range"))
            })?
            .map_err(|_| {
                SourceError::Protocol(format!("range GET for {object} has invalid Content-Range"))
            })?;
        let (actual_start, actual_end, total) = parse_content_range(content_range.trim())
            .ok_or_else(|| {
                SourceError::Protocol(format!(
                    "range GET for {object} has malformed Content-Range"
                ))
            })?;
        let response_etag = strong_etag(head, object)?;
        self.bind_object_identity(object, total, response_etag.as_deref())?;
        if actual_start != offset || actual_end != end_inclusive || end_exclusive > total {
            return Err(SourceError::Protocol(format!(
                "range GET for {object} returned an unexpected Content-Range"
            )));
        }
        Ok(())
    }

    fn read_range_into_internal(
        &self,
        object: &str,
        offset: u64,
        length: usize,
        destination: &mut Vec<u8>,
        cancelled: Option<&AtomicBool>,
    ) -> SourceResult<()> {
        if length == 0 {
            let size = self
                .size(object)?
                .ok_or_else(|| SourceError::NotFound(object.to_owned()))?;
            if offset > size {
                return Err(SourceError::OutOfBounds {
                    object: object.to_owned(),
                    offset,
                    length,
                    size,
                });
            }
            destination.clear();
            return Ok(());
        }
        if object == GENERATION_MANIFEST_FILE {
            if offset != 0 {
                return Err(SourceError::Protocol(
                    "manifest only supports a complete bounded GET".into(),
                ));
            }
            *destination = self.full_manifest(length)?;
            return Ok(());
        }
        // A retry starts over at the original offset. The next response
        // repeats all range and object-identity checks.
        self.read_range_attempts(object, offset, length, cancelled, |response| {
            let mut body_bytes = 0usize;
            let result = response.read_exact_into_vec_cancellable(
                length,
                object,
                destination,
                &mut body_bytes,
                cancelled,
            );
            (result, body_bytes)
        })
    }

    fn read_range_into_slice_internal(
        &self,
        object: &str,
        offset: u64,
        destination: &mut [u8],
        cancelled: Option<&AtomicBool>,
    ) -> SourceResult<()> {
        let length = destination.len();
        if length == 0 {
            let size = self
                .size(object)?
                .ok_or_else(|| SourceError::NotFound(object.to_owned()))?;
            if offset > size {
                return Err(SourceError::OutOfBounds {
                    object: object.to_owned(),
                    offset,
                    length,
                    size,
                });
            }
            return Ok(());
        }
        if object == GENERATION_MANIFEST_FILE {
            if offset != 0 {
                return Err(SourceError::Protocol(
                    "manifest only supports a complete bounded GET".into(),
                ));
            }
            let bytes = self.full_manifest(length)?;
            destination.copy_from_slice(&bytes);
            return Ok(());
        }
        self.read_range_attempts(object, offset, length, cancelled, |response| {
            let mut body_bytes = 0usize;
            let result = response.read_exact_into_slice_cancellable(
                destination,
                object,
                &mut body_bytes,
                cancelled,
            );
            (result, body_bytes)
        })
    }

    /// Open one ETag-pinned streaming `206 Partial Content` range response so
    /// large contiguous slices can be streamed incrementally without waiting
    /// for the entire range to buffer or incurring per-chunk HTTP round trips.
    pub fn open_range_stream_cancellable(
        &self,
        object: &str,
        offset: u64,
        length: usize,
        cancelled: Option<&AtomicBool>,
    ) -> SourceResult<HttpRangeStream> {
        if length == 0 {
            return Err(SourceError::Protocol(format!(
                "streaming range length for {object} must be non-zero"
            )));
        }
        if object == GENERATION_MANIFEST_FILE {
            return Err(SourceError::Protocol(
                "streaming range reads do not support the generation manifest".into(),
            ));
        }
        let length_u64 = u64::try_from(length).map_err(|_| {
            SourceError::Protocol("requested HTTP range length does not fit u64".into())
        })?;
        let end_exclusive = offset
            .checked_add(length_u64)
            .ok_or_else(|| SourceError::Protocol(format!("range overflow for {object}")))?;
        let end_inclusive = end_exclusive - 1;
        let url = self.object_url(object)?;
        let range = format!("bytes={offset}-{end_inclusive}");
        let response =
            self.request_with_retry("GET", object, &url, Some(&range), cancelled, |response| {
                self.check_range_response(
                    &response.head,
                    object,
                    offset,
                    end_inclusive,
                    end_exclusive,
                    length,
                )
                .map_err(AttemptError::Final)?;
                Ok(response)
            })?;
        Ok(HttpRangeStream {
            source: self.clone(),
            object: object.to_owned(),
            response,
            remaining: length,
        })
    }
}

/// Active ETag-pinned HTTP `206 Partial Content` range stream that yields
/// caller-sized chunks incrementally from one open keep-alive TLS connection.
pub struct HttpRangeStream {
    source: HttpRangeSource,
    object: String,
    response: HttpResponse,
    remaining: usize,
}

impl HttpRangeStream {
    pub fn remaining(&self) -> usize {
        self.remaining
    }

    /// Read the next exact `destination.len()` bytes directly into `destination`.
    pub fn read_chunk_exact(
        &mut self,
        destination: &mut [u8],
        cancelled: Option<&AtomicBool>,
    ) -> SourceResult<()> {
        let len = destination.len();
        if len > self.remaining {
            return Err(SourceError::ShortRead {
                object: self.object.clone(),
                expected: len,
                actual: self.remaining,
            });
        }
        let mut body_bytes = 0usize;
        let result = self.response.read_stream_chunk_cancellable(
            destination,
            &self.object,
            &mut body_bytes,
            cancelled,
        );
        self.source.record_returned_body(body_bytes);
        result?;
        self.remaining -= len;
        Ok(())
    }

    /// Read the next exact `length` bytes into a reusable `Vec<u8>` without
    /// re-zeroing already initialized storage.
    pub fn read_chunk_into_vec(
        &mut self,
        length: usize,
        destination: &mut Vec<u8>,
        cancelled: Option<&AtomicBool>,
    ) -> SourceResult<()> {
        if destination.capacity() < length {
            destination
                .try_reserve_exact(length.saturating_sub(destination.len()))
                .map_err(|error| {
                    SourceError::Protocol(format!(
                        "cannot reserve {length} stream chunk bytes for {}: {error}",
                        self.object
                    ))
                })?;
        }
        if destination.len() < length {
            destination.resize(length, 0);
        } else {
            destination.truncate(length);
        }
        self.read_chunk_exact(&mut destination[..length], cancelled)
    }
}

/// One failed attempt.
enum AttemptError {
    /// Stop the call with this error.
    Final(SourceError),
    /// A body read error or a body that ended early. The policy can retry it.
    Body(SourceError),
}

enum SendError {
    /// A transport failure before a response. The policy can retry it.
    Transport(std::io::Error),
    /// A request that cannot be built or signed, cancelled, or a protocol failure.
    Final(SourceError),
}

fn body_attempt_error(error: SourceError, expected: usize) -> AttemptError {
    if is_incomplete_range_body(&error, expected) {
        AttemptError::Body(error)
    } else {
        AttemptError::Final(error)
    }
}

#[inline]
fn is_cancelled(cancelled: Option<&AtomicBool>) -> bool {
    cancelled.is_some_and(|flag| flag.load(Ordering::Acquire))
}

fn cancelled_io_error(object: &str) -> SourceError {
    SourceError::Io {
        object: object.to_owned(),
        source: std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "HTTP range request cancelled",
        ),
    }
}

fn sleep_cancellable(
    delay: Duration,
    object: &str,
    cancelled: Option<&AtomicBool>,
) -> SourceResult<()> {
    if delay.is_zero() {
        return Ok(());
    }
    let Some(flag) = cancelled else {
        std::thread::sleep(delay);
        return Ok(());
    };
    let deadline = std::time::Instant::now() + delay;
    loop {
        if flag.load(Ordering::Acquire) {
            return Err(cancelled_io_error(object));
        }
        let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
            return Ok(());
        };
        if remaining.is_zero() {
            return Ok(());
        }
        std::thread::sleep(remaining.min(CANCEL_SLEEP_SLICE));
    }
}

impl RangeSource for HttpRangeSource {
    fn recommended_read_concurrency(&self) -> usize {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(8)
            .clamp(8, 32)
    }

    fn size(&self, object: &str) -> SourceResult<Option<u64>> {
        Ok(self
            .head_identity(object, false)?
            .map(|identity| identity.length))
    }

    fn read_range(&self, object: &str, offset: u64, length: usize) -> SourceResult<Vec<u8>> {
        let mut bytes = Vec::new();
        self.read_range_into(object, offset, length, &mut bytes)?;
        Ok(bytes)
    }

    fn read_range_into(
        &self,
        object: &str,
        offset: u64,
        length: usize,
        destination: &mut Vec<u8>,
    ) -> SourceResult<()> {
        self.read_range_into_internal(object, offset, length, destination, None)
    }

    fn read_range_into_slice(
        &self,
        object: &str,
        offset: u64,
        destination: &mut [u8],
    ) -> SourceResult<()> {
        self.read_range_into_slice_internal(object, offset, destination, None)
    }

    fn read_range_into_cancellable(
        &self,
        object: &str,
        offset: u64,
        length: usize,
        destination: &mut Vec<u8>,
        cancelled: &AtomicBool,
    ) -> SourceResult<()> {
        self.read_range_into_internal(object, offset, length, destination, Some(cancelled))
    }

    fn read_range_into_slice_cancellable(
        &self,
        object: &str,
        offset: u64,
        destination: &mut [u8],
        cancelled: &AtomicBool,
    ) -> SourceResult<()> {
        self.read_range_into_slice_internal(object, offset, destination, Some(cancelled))
    }
}

fn strong_etag(head: &ResponseHead, object: &str) -> SourceResult<Option<String>> {
    let mut values = head.header_values("etag");
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(SourceError::Protocol(format!(
            "response for {object} has multiple ETag fields"
        )));
    }
    let value = std::str::from_utf8(value)
        .ok()
        .filter(|s| s.is_ascii())
        .ok_or_else(|| {
            SourceError::Protocol(format!("response for {object} has a non-ASCII ETag"))
        })?
        .trim();
    let (weak, opaque) = match value.strip_prefix("W/") {
        Some(opaque) => (true, opaque),
        None => (false, value),
    };
    let bytes = opaque.as_bytes();
    if bytes.len() < 2
        || bytes.first() != Some(&b'"')
        || bytes.last() != Some(&b'"')
        || bytes[1..bytes.len() - 1]
            .iter()
            .any(|byte| !matches!(*byte, 0x21 | 0x23..=0x7e))
    {
        return Err(SourceError::Protocol(format!(
            "response for {object} has a malformed ETag"
        )));
    }
    Ok((!weak).then(|| value.to_owned()))
}

fn enforce_content_length(head: &ResponseHead, expected: usize) -> SourceResult<()> {
    if let Some(value) = head.header_str("content-length") {
        let value = value
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .ok_or_else(|| SourceError::Protocol("invalid Content-Length".into()))?;
        if value != expected as u64 {
            return Err(SourceError::Protocol(format!(
                "response Content-Length is {value}, expected {expected}"
            )));
        }
    }
    Ok(())
}

fn is_incomplete_range_body(error: &SourceError, expected: usize) -> bool {
    match error {
        // This branch only receives errors produced while reading an already
        // validated response body. It includes transport timeouts, resets, and
        // unexpected EOFs.
        SourceError::Io { .. } => true,
        SourceError::ShortRead {
            expected: actual_expected,
            actual,
            ..
        } => *actual_expected == expected && *actual < expected,
        _ => false,
    }
}

fn parse_content_range(value: &str) -> Option<(u64, u64, u64)> {
    let value = value.strip_prefix("bytes ")?;
    let (range, total) = value.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    let start = start.parse().ok()?;
    let end = end.parse().ok()?;
    let total = total.parse().ok()?;
    (start <= end && end < total).then_some((start, end, total))
}
