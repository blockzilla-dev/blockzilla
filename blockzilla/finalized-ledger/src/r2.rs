//! Cloudflare R2 / S3 SigV4 uploader and streaming [`ChunkSource`].
//!
//! Uses the same environment conventions as `hivezilla-ledger-archive`:
//! `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, `R2_ENDPOINT` (or `R2_S3_ENDPOINT`),
//! `R2_BUCKET`, `R2_PREFIX`, and `R2_REGION` (`auto`).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use blockzilla_finalized_chunks::{
    CHUNK_BUNDLES_FILE, CHUNK_COUNTS_FILE, CHUNK_EXTRAS_FILE, CHUNK_INDEX_FILE,
    CHUNK_MANIFEST_FILE, ChunkManifestV1, ChunkSource, chunk_dir_name,
};
use bytes::Bytes;
use chrono::Utc;
use reqwest::Method;
use reqwest::blocking::{Body, Client, Response};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use sha2::{Digest, Sha256};

pub const R2_ACCESS_KEY_ID_ENV: &str = "R2_ACCESS_KEY_ID";
pub const R2_SECRET_ACCESS_KEY_ENV: &str = "R2_SECRET_ACCESS_KEY";
pub const R2_ENDPOINT_ENV: &str = "R2_ENDPOINT";
pub const R2_S3_ENDPOINT_ENV: &str = "R2_S3_ENDPOINT";
pub const R2_BUCKET_ENV: &str = "R2_BUCKET";
pub const R2_PREFIX_ENV: &str = "R2_PREFIX";
pub const R2_REGION_ENV: &str = "R2_REGION";

const DEFAULT_REGION: &str = "auto";
/// 32 MiB multipart part size keeps peak upload RAM modest on co-located hosts.
const PART_SIZE: u64 = 32 * 1024 * 1024;
const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";
const PAYLOAD_SHA256: &str = "x-amz-content-sha256";
const OBJECT_SHA256: &str = "x-amz-meta-blockzilla-sha256";
const MAX_SMALL_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
/// Epoch-boundary chunks (slot 0 staking rewards) can produce compressed `chunk.counts.zst` > 32 MiB.
const MAX_CHUNK_COUNTS_RESPONSE_BYTES: usize = 256 * 1024 * 1024;
const ATTEMPTS: u32 = 4;

#[derive(Clone, Debug)]
pub struct R2Settings {
    pub endpoint: String,
    pub bucket: String,
    pub prefix: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    pub allow_http_loopback: bool,
}

impl R2Settings {
    pub fn from_env(prefix_override: Option<String>) -> Result<Self> {
        Self::resolve_with(&|name| std::env::var(name).ok(), prefix_override, false)
    }

    pub fn resolve_with(
        lookup: &dyn Fn(&str) -> Option<String>,
        prefix_override: Option<String>,
        allow_http_loopback: bool,
    ) -> Result<Self> {
        let endpoint = first_present(lookup, &[R2_ENDPOINT_ENV, R2_S3_ENDPOINT_ENV]);
        ensure!(!endpoint.is_empty(), "{R2_ENDPOINT_ENV} is empty");
        validate_endpoint(&endpoint, allow_http_loopback)?;
        let bucket = required(lookup, R2_BUCKET_ENV)?;
        let raw_prefix = match prefix_override {
            Some(p) if !p.trim().is_empty() => p,
            _ => required(lookup, R2_PREFIX_ENV)?,
        };
        let region = present_or(lookup, R2_REGION_ENV, DEFAULT_REGION);
        ensure!(
            !bucket.is_empty() && !bucket.contains('/') && !bucket.chars().any(|c| c < '!'),
            "R2 bucket name is invalid"
        );
        Ok(Self {
            endpoint: endpoint.trim_end_matches('/').to_owned(),
            bucket,
            prefix: normalize_prefix(&raw_prefix)?,
            region,
            access_key: required(lookup, R2_ACCESS_KEY_ID_ENV)?,
            secret_key: required(lookup, R2_SECRET_ACCESS_KEY_ENV)?,
            allow_http_loopback,
        })
    }

    pub fn chunk_object_key(
        &self,
        epoch: u64,
        start_slot: u64,
        end_slot: u64,
        file_name: &str,
    ) -> String {
        format!(
            "{}/epoch-{}/{}/{file_name}",
            self.prefix,
            epoch,
            chunk_dir_name(start_slot, end_slot)
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadedObject {
    pub key: String,
    pub etag: String,
    pub length: u64,
}

#[derive(Clone)]
pub struct R2Client {
    settings: R2Settings,
    host: String,
    client: Client,
}

impl R2Client {
    pub fn new(settings: R2Settings) -> Result<Self> {
        validate_endpoint(&settings.endpoint, settings.allow_http_loopback)?;
        let parsed = url::Url::parse(&settings.endpoint)?;
        let host = match parsed.port() {
            Some(port) => format!("{}:{port}", parsed.host_str().context("missing host")?),
            None => parsed.host_str().context("missing host")?.to_owned(),
        };
        let mut builder = Client::builder()
            .connect_timeout(Duration::from_secs(30))
            .timeout(Duration::from_secs(600));
        if settings.allow_http_loopback {
            builder = builder.no_proxy();
        }
        let client = builder.build().context("build reqwest blocking client")?;
        Ok(Self {
            settings,
            host,
            client,
        })
    }

    pub fn settings(&self) -> &R2Settings {
        &self.settings
    }

    /// Upload one verified local file idempotently, confirming size, SHA-256
    /// metadata, and strong quoted ETag via HEAD after upload.
    pub fn upload_file_verified(
        &self,
        path: &Path,
        key: &str,
        expected_len: u64,
        expected_sha256: &str,
    ) -> Result<UploadedObject> {
        let meta = std::fs::metadata(path)
            .with_context(|| format!("stat local file {}", path.display()))?;
        ensure!(
            meta.len() == expected_len,
            "local file {} length {} differs from manifest {expected_len}",
            path.display(),
            meta.len()
        );

        if let Some((remote_len, remote_etag, remote_sha)) = self.head_object(key)? {
            ensure!(
                remote_len == expected_len,
                "remote object {key} has length {remote_len}, expected {expected_len}"
            );
            if let Some(sha) = remote_sha {
                ensure!(
                    sha == expected_sha256,
                    "remote object {key} SHA-256 metadata {sha} differs from {expected_sha256}"
                );
            }
            return Ok(UploadedObject {
                key: key.to_owned(),
                etag: remote_etag,
                length: remote_len,
            });
        }

        if expected_len <= PART_SIZE {
            let bytes = Bytes::from(
                std::fs::read(path)
                    .with_context(|| format!("read local file {}", path.display()))?,
            );
            let actual_sha = hex::encode(Sha256::digest(&bytes));
            ensure!(
                actual_sha == expected_sha256,
                "local file {} SHA-256 changed before upload",
                path.display()
            );
            let headers = BTreeMap::from([
                (
                    "content-type".to_owned(),
                    "application/octet-stream".to_owned(),
                ),
                (PAYLOAD_SHA256.to_owned(), actual_sha),
                (OBJECT_SHA256.to_owned(), expected_sha256.to_owned()),
            ]);
            let resp = self.request_buffered(
                Method::PUT,
                key,
                &BTreeMap::new(),
                &headers,
                bytes,
                1024 * 1024,
            )?;
            ensure!(
                resp.status == 200,
                "PUT {key} returned HTTP {}",
                resp.status
            );
        } else {
            self.upload_multipart(path, key, expected_len, expected_sha256)?;
        }

        let (remote_len, remote_etag, remote_sha) = self
            .head_object(key)?
            .with_context(|| format!("uploaded object {key} missing on HEAD"))?;
        ensure!(
            remote_len == expected_len,
            "uploaded object {key} HEAD length {remote_len} != {expected_len}"
        );
        if let Some(sha) = remote_sha {
            ensure!(
                sha == expected_sha256,
                "uploaded object {key} HEAD SHA-256 {sha} != {expected_sha256}"
            );
        }
        Ok(UploadedObject {
            key: key.to_owned(),
            etag: remote_etag,
            length: remote_len,
        })
    }

    /// Upload an in-memory verified object (e.g. `GETBLOCK-EPOCH-READY.json`)
    /// idempotently and confirm length, SHA-256 metadata, and ETag via HEAD.
    pub fn put_bytes_verified(
        &self,
        key: &str,
        bytes: Bytes,
        content_type: &str,
    ) -> Result<UploadedObject> {
        let expected_len = bytes.len() as u64;
        let expected_sha256 = hex::encode(Sha256::digest(&bytes));
        if let Some((remote_len, remote_etag, remote_sha)) = self.head_object(key)? {
            ensure!(
                remote_len == expected_len,
                "remote object {key} has length {remote_len}, expected {expected_len}"
            );
            if let Some(sha) = remote_sha {
                ensure!(
                    sha == expected_sha256,
                    "remote object {key} SHA-256 metadata {sha} differs from {expected_sha256}"
                );
            }
            return Ok(UploadedObject {
                key: key.to_owned(),
                etag: remote_etag,
                length: remote_len,
            });
        }
        let headers = BTreeMap::from([
            ("content-type".to_owned(), content_type.to_owned()),
            (PAYLOAD_SHA256.to_owned(), expected_sha256.clone()),
            (OBJECT_SHA256.to_owned(), expected_sha256.clone()),
        ]);
        let resp = self.request_buffered(
            Method::PUT,
            key,
            &BTreeMap::new(),
            &headers,
            bytes,
            1024 * 1024,
        )?;
        ensure!(
            resp.status == 200,
            "PUT {key} returned HTTP {}",
            resp.status
        );
        let (remote_len, remote_etag, remote_sha) = self
            .head_object(key)?
            .with_context(|| format!("uploaded object {key} missing on HEAD"))?;
        ensure!(
            remote_len == expected_len,
            "uploaded object {key} HEAD length {remote_len} != {expected_len}"
        );
        if let Some(sha) = remote_sha {
            ensure!(
                sha == expected_sha256,
                "uploaded object {key} HEAD SHA-256 {sha} != {expected_sha256}"
            );
        }
        Ok(UploadedObject {
            key: key.to_owned(),
            etag: remote_etag,
            length: remote_len,
        })
    }

    /// Idempotently delete a single R2 object (`204`, `200`, or `404` all succeed).
    pub fn delete_object(&self, key: &str) -> Result<()> {
        let resp = self.request_buffered(
            Method::DELETE,
            key,
            &BTreeMap::new(),
            &BTreeMap::new(),
            Bytes::new(),
            64 * 1024,
        )?;
        ensure!(
            matches!(resp.status, 200 | 204 | 404),
            "DELETE {key} returned HTTP {}",
            resp.status
        );
        Ok(())
    }

    /// Delete every R2 object under `key_prefix`. Returns the count of deleted keys.
    pub fn delete_prefix(&self, key_prefix: &str) -> Result<usize> {
        ensure!(
            !key_prefix.trim().is_empty() && key_prefix.ends_with('/'),
            "refusing to delete R2 prefix '{key_prefix}' without trailing slash"
        );
        let keys = self.list_keys(key_prefix)?;
        let mut deleted = 0usize;
        for key in &keys {
            self.delete_object(key)?;
            deleted += 1;
        }
        Ok(deleted)
    }

    fn upload_multipart(
        &self,
        path: &Path,
        key: &str,
        total_len: u64,
        expected_sha256: &str,
    ) -> Result<()> {
        let init_params = BTreeMap::from([("uploads".to_owned(), String::new())]);
        let init_headers = BTreeMap::from([
            ("content-type".to_owned(), "application/xml".to_owned()),
            (OBJECT_SHA256.to_owned(), expected_sha256.to_owned()),
        ]);
        let init_resp = self.request_buffered(
            Method::POST,
            key,
            &init_params,
            &init_headers,
            Bytes::new(),
            1024 * 1024,
        )?;
        ensure!(
            init_resp.status == 200,
            "create multipart {key} returned HTTP {}",
            init_resp.status
        );
        let init_xml = String::from_utf8(init_resp.body).context("multipart XML not UTF-8")?;
        let upload_id = xml_elements(&init_xml, "UploadId")
            .into_iter()
            .next()
            .filter(|v| !v.is_empty())
            .context("multipart response missing UploadId")?
            .to_owned();

        let upload_result = (|| -> Result<()> {
            let file = File::open(path)?;
            let mut parts: Vec<(u32, String)> = Vec::new();
            let mut offset = 0u64;
            let mut part_number = 1u32;
            while offset < total_len {
                let size = PART_SIZE.min(total_len - offset) as usize;
                let mut buf = vec![0u8; size];
                file.read_exact_at(&mut buf, offset)?;
                let body = Bytes::from(buf);
                let params = BTreeMap::from([
                    ("partNumber".to_owned(), part_number.to_string()),
                    ("uploadId".to_owned(), upload_id.clone()),
                ]);
                let headers = BTreeMap::from([
                    (
                        "content-type".to_owned(),
                        "application/octet-stream".to_owned(),
                    ),
                    (PAYLOAD_SHA256.to_owned(), hex::encode(Sha256::digest(&body))),
                ]);
                let resp = self.request_buffered(
                    Method::PUT,
                    key,
                    &params,
                    &headers,
                    body,
                    1024 * 1024,
                )?;
                ensure!(
                    resp.status == 200,
                    "upload part {part_number} of {key} returned HTTP {}",
                    resp.status
                );
                let etag = quote_etag(header_value(&resp.headers, "etag", "upload part")?);
                parts.push((part_number, etag));
                offset += size as u64;
                part_number += 1;
            }

            let mut xml = String::from("<CompleteMultipartUpload>");
            for (number, etag) in &parts {
                xml.push_str(&format!(
                    "<Part><PartNumber>{number}</PartNumber><ETag>{etag}</ETag></Part>"
                ));
            }
            xml.push_str("</CompleteMultipartUpload>");
            let complete_body = Bytes::from(xml.into_bytes());
            let complete_params = BTreeMap::from([("uploadId".to_owned(), upload_id.clone())]);
            let complete_headers = BTreeMap::from([
                ("content-type".to_owned(), "application/xml".to_owned()),
                (
                    PAYLOAD_SHA256.to_owned(),
                    hex::encode(Sha256::digest(&complete_body)),
                ),
            ]);
            let resp = self.request_buffered(
                Method::POST,
                key,
                &complete_params,
                &complete_headers,
                complete_body,
                1024 * 1024,
            )?;
            ensure!(
                resp.status == 200,
                "complete multipart {key} returned HTTP {}",
                resp.status
            );
            Ok(())
        })();

        if upload_result.is_err() {
            // Best-effort AbortMultipartUpload so R2 does not retain orphaned parts.
            let _ = self.abort_multipart(key, &upload_id);
        }
        upload_result
    }

    fn abort_multipart(&self, key: &str, upload_id: &str) -> Result<()> {
        let params = BTreeMap::from([("uploadId".to_owned(), upload_id.to_owned())]);
        let _ = self.request_buffered(
            Method::DELETE,
            key,
            &params,
            &BTreeMap::new(),
            Bytes::new(),
            64 * 1024,
        )?;
        Ok(())
    }

    pub fn head_object(&self, key: &str) -> Result<Option<(u64, String, Option<String>)>> {
        let resp = self.request_buffered(
            Method::HEAD,
            key,
            &BTreeMap::new(),
            &BTreeMap::new(),
            Bytes::new(),
            64 * 1024,
        )?;
        if resp.status == 404 {
            return Ok(None);
        }
        ensure!(resp.status == 200, "HEAD {key} returned HTTP {}", resp.status);
        let len: u64 = header_value(&resp.headers, "content-length", "HEAD")?
            .parse()
            .context("invalid HEAD content-length")?;
        let etag = quote_etag(header_value(&resp.headers, "etag", "HEAD")?);
        let sha = resp
            .headers
            .get(OBJECT_SHA256)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        Ok(Some((len, etag, sha)))
    }

    /// List all object keys under `key_prefix` via S3 ListObjectsV2.
    pub fn list_keys(&self, key_prefix: &str) -> Result<Vec<String>> {
        let mut keys = Vec::new();
        let mut continuation: Option<String> = None;
        loop {
            let mut params = BTreeMap::from([
                ("list-type".to_owned(), "2".to_owned()),
                ("prefix".to_owned(), key_prefix.to_owned()),
            ]);
            if let Some(token) = &continuation {
                params.insert("continuation-token".to_owned(), token.clone());
            }
            let resp = self.request_buffered(
                Method::GET,
                "",
                &params,
                &BTreeMap::new(),
                Bytes::new(),
                MAX_SMALL_RESPONSE_BYTES,
            )?;
            ensure!(
                resp.status == 200,
                "ListObjectsV2({key_prefix}) returned HTTP {}",
                resp.status
            );
            let xml = String::from_utf8(resp.body).context("ListObjectsV2 XML not UTF-8")?;
            for k in xml_elements(&xml, "Key") {
                keys.push(unescape_xml(k));
            }
            let truncated = xml_elements(&xml, "IsTruncated")
                .into_iter()
                .next()
                .is_some_and(|v| v == "true");
            if !truncated {
                break;
            }
            continuation = Some(
                xml_elements(&xml, "NextContinuationToken")
                    .into_iter()
                    .next()
                    .map(unescape_xml)
                    .context("truncated ListObjectsV2 missing NextContinuationToken")?,
            );
        }
        Ok(keys)
    }

    pub fn get_bytes(&self, key: &str, max_bytes: usize) -> Result<Vec<u8>> {
        let resp = self.request_buffered(
            Method::GET,
            key,
            &BTreeMap::new(),
            &BTreeMap::new(),
            Bytes::new(),
            max_bytes,
        )?;
        ensure!(
            resp.status == 200,
            "GET {key} returned HTTP {}",
            resp.status
        );
        Ok(resp.body)
    }

    pub fn open_stream(&self, key: &str) -> Result<Box<dyn Read + Send>> {
        let resp = self.send_with_retry(
            Method::GET,
            key,
            &BTreeMap::new(),
            &BTreeMap::new(),
            Bytes::new(),
        )?;
        let status = resp.status().as_u16();
        ensure!(status == 200, "GET stream {key} returned HTTP {status}");
        Ok(Box::new(resp))
    }

    fn request_buffered(
        &self,
        method: Method,
        key: &str,
        params: &BTreeMap<String, String>,
        headers: &BTreeMap<String, String>,
        body: Bytes,
        max_response_bytes: usize,
    ) -> Result<HttpResult> {
        let resp = self.send_with_retry(method.clone(), key, params, headers, body)?;
        let status = resp.status().as_u16();
        let resp_headers = resp.headers().clone();
        let mut bytes = Vec::new();
        resp.take(max_response_bytes as u64 + 1)
            .read_to_end(&mut bytes)
            .with_context(|| format!("read {method} {key} response"))?;
        ensure!(
            bytes.len() <= max_response_bytes,
            "{method} {key} response exceeds {max_response_bytes} bytes"
        );
        Ok(HttpResult {
            status,
            headers: resp_headers,
            body: bytes,
        })
    }

    fn send_with_retry(
        &self,
        method: Method,
        key: &str,
        params: &BTreeMap<String, String>,
        headers: &BTreeMap<String, String>,
        body: Bytes,
    ) -> Result<Response> {
        let mut last_err = None;
        for attempt in 1..=ATTEMPTS {
            match self.send_once(method.clone(), key, params, headers, body.clone()) {
                Ok(resp) => return Ok(resp),
                Err(err) => {
                    last_err = Some(err);
                    if attempt < ATTEMPTS {
                        thread::sleep(Duration::from_millis(200 * u64::from(attempt)));
                    }
                }
            }
        }
        Err(last_err.unwrap())
    }

    fn send_once(
        &self,
        method: Method,
        key: &str,
        params: &BTreeMap<String, String>,
        headers: &BTreeMap<String, String>,
        body: Bytes,
    ) -> Result<Response> {
        let now = Utc::now();
        let date = now.format("%Y%m%d").to_string();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let trimmed = key.trim_start_matches('/');
        let canonical_uri = if trimmed.is_empty() {
            format!("/{}", uri_encode(&self.settings.bucket, false))
        } else {
            format!(
                "/{}/{}",
                uri_encode(&self.settings.bucket, false),
                uri_encode(trimmed, true)
            )
        };
        let canonical_query = params
            .iter()
            .map(|(k, v)| format!("{}={}", uri_encode(k, false), uri_encode(v, false)))
            .collect::<Vec<_>>()
            .join("&");
        let mut signed = BTreeMap::from([
            ("host".to_owned(), self.host.clone()),
            (PAYLOAD_SHA256.to_owned(), UNSIGNED_PAYLOAD.to_owned()),
            ("x-amz-date".to_owned(), amz_date.clone()),
        ]);
        for (name, value) in headers {
            signed.insert(name.to_ascii_lowercase(), value.trim().to_owned());
        }
        let canonical_headers = signed
            .iter()
            .map(|(k, v)| format!("{k}:{v}\n"))
            .collect::<String>();
        let signed_names = signed.keys().cloned().collect::<Vec<_>>().join(";");
        let payload_hash = &signed[PAYLOAD_SHA256];
        let canonical_request = format!(
            "{}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_names}\n{payload_hash}",
            method.as_str()
        );
        let scope = format!("{date}/{}/s3/aws4_request", self.settings.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical_request.as_bytes()))
        );
        let signature = hex::encode(hmac_sha256(
            &signing_key(&self.settings.secret_key, &date, &self.settings.region),
            string_to_sign.as_bytes(),
        ));
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope},SignedHeaders={signed_names},Signature={signature}",
            self.settings.access_key
        );
        let mut url = format!("{}{}", self.settings.endpoint, canonical_uri);
        if !canonical_query.is_empty() {
            url.push('?');
            url.push_str(&canonical_query);
        }
        let mut req = self.client.request(method.clone(), &url);
        if !body.is_empty() {
            req = req.body(Body::from(body));
        }
        for (name, value) in &signed {
            req = req.header(
                HeaderName::from_bytes(name.as_bytes()).context("invalid R2 header name")?,
                HeaderValue::from_str(value).context("invalid R2 header value")?,
            );
        }
        req = req.header("authorization", authorization);
        let resp = req.send().with_context(|| format!("{method} {key}"))?;
        let status = resp.status().as_u16();
        if status >= 500 || status == 429 {
            bail!("{method} {key} returned HTTP {status}");
        }
        Ok(resp)
    }
}

/// Streaming HTTPS/R2 [`ChunkSource`] for single-pass epoch compaction with
/// zero raw-ledger disk staging.
pub struct R2ChunkSource {
    client: R2Client,
}

impl R2ChunkSource {
    pub fn new(client: R2Client) -> Self {
        Self { client }
    }

    fn key(&self, manifest: &ChunkManifestV1, file_name: &str) -> String {
        self.client.settings().chunk_object_key(
            manifest.epoch,
            manifest.start_slot,
            manifest.end_slot,
            file_name,
        )
    }
}

impl ChunkSource for R2ChunkSource {
    fn list_chunks(&self, epoch: u64) -> Result<Vec<ChunkManifestV1>> {
        let prefix = format!("{}/epoch-{epoch}/", self.client.settings().prefix);
        let keys = self.client.list_keys(&prefix)?;
        let suffix = format!("/{CHUNK_MANIFEST_FILE}");
        let mut manifests = Vec::new();
        for key in keys {
            if !key.ends_with(&suffix) {
                continue;
            }
            let raw = self.client.get_bytes(&key, 4 * 1024 * 1024)?;
            let manifest: ChunkManifestV1 = serde_json::from_slice(&raw)
                .with_context(|| format!("parse remote chunk manifest {key}"))?;
            manifest.validate()?;
            ensure!(
                manifest.epoch == epoch,
                "remote chunk manifest {key} has epoch {}, expected {epoch}",
                manifest.epoch
            );
            manifests.push(manifest);
        }
        manifests.sort_by_key(|m| m.start_slot);
        Ok(manifests)
    }

    fn load_index(&self, manifest: &ChunkManifestV1) -> Result<Vec<u8>> {
        let key = self.key(manifest, CHUNK_INDEX_FILE);
        self.client.get_bytes(&key, MAX_SMALL_RESPONSE_BYTES)
    }

    fn load_counts(&self, manifest: &ChunkManifestV1) -> Result<Vec<u8>> {
        let key = self.key(manifest, CHUNK_COUNTS_FILE);
        self.client.get_bytes(&key, MAX_CHUNK_COUNTS_RESPONSE_BYTES)
    }

    fn open_bundles(&self, manifest: &ChunkManifestV1) -> Result<Box<dyn Read + Send>> {
        let key = self.key(manifest, CHUNK_BUNDLES_FILE);
        self.client.open_stream(&key)
    }

    fn open_extras(&self, manifest: &ChunkManifestV1) -> Result<Box<dyn Read + Send>> {
        let key = self.key(manifest, CHUNK_EXTRAS_FILE);
        self.client.open_stream(&key)
    }
}

struct HttpResult {
    status: u16,
    headers: HeaderMap,
    body: Vec<u8>,
}

fn validate_endpoint(endpoint: &str, allow_http_loopback: bool) -> Result<()> {
    let parsed = url::Url::parse(endpoint).context("R2 endpoint is not a URL")?;
    let host = parsed.host_str().context("R2 endpoint has no host")?;
    let scheme_ok = parsed.scheme() == "https"
        || (allow_http_loopback
            && parsed.scheme() == "http"
            && matches!(host, "127.0.0.1" | "localhost" | "[::1]"));
    ensure!(scheme_ok, "R2 endpoint must be an absolute HTTPS URL");
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "R2 endpoint must not contain user info"
    );
    ensure!(
        matches!(parsed.path(), "" | "/") && parsed.query().is_none() && parsed.fragment().is_none(),
        "R2 endpoint must not contain a path, query, or fragment"
    );
    Ok(())
}

fn normalize_prefix(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_matches('/');
    ensure!(
        !trimmed.is_empty()
            && trimmed.len() <= 512
            && !trimmed
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == ".."),
        "invalid R2 prefix '{raw}'"
    );
    Ok(trimmed.to_owned())
}

fn first_present(lookup: &dyn Fn(&str) -> Option<String>, keys: &[&str]) -> String {
    for key in keys {
        if let Some(value) = lookup(key).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty()) {
            return value;
        }
    }
    String::new()
}

fn present_or(lookup: &dyn Fn(&str) -> Option<String>, key: &str, fallback: &str) -> String {
    let v = first_present(lookup, &[key]);
    if v.is_empty() { fallback.to_owned() } else { v }
}

fn required(lookup: &dyn Fn(&str) -> Option<String>, key: &str) -> Result<String> {
    let v = first_present(lookup, &[key]);
    ensure!(!v.is_empty(), "{key} is empty");
    Ok(v)
}

fn header_value<'a>(headers: &'a HeaderMap, name: &str, op: &str) -> Result<&'a str> {
    headers
        .get(name)
        .with_context(|| format!("{op} response missing {name}"))?
        .to_str()
        .with_context(|| format!("{op} response has non-ASCII {name}"))
}

fn quote_etag(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
        trimmed.to_owned()
    } else {
        format!("\"{trimmed}\"")
    }
}

pub(crate) fn xml_elements<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after_open = &rest[start + open.len()..];
        let Some(gt) = after_open.find('>') else {
            break;
        };
        // Ensure exact tag name match (followed by '>' or whitespace).
        let next_ch = after_open.as_bytes().first().copied();
        if !matches!(next_ch, Some(b'>' | b' ' | b'\t' | b'\n')) {
            rest = &after_open[gt + 1..];
            continue;
        }
        let content_start = &after_open[gt + 1..];
        let Some(end) = content_start.find(&close) else {
            break;
        };
        out.push(content_start[..end].trim());
        rest = &content_start[end + close.len()..];
    }
    out
}

fn unescape_xml(value: &str) -> String {
    value
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn uri_encode(input: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let unreserved = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~')
            || (keep_slash && byte == b'/');
        if unreserved {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn signing_key(secret: &str, date: &str, region: &str) -> [u8; 32] {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    hmac_sha256(&k_service, b"aws4_request")
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut padded = [0u8; 64];
    if key.len() > 64 {
        let digest: [u8; 32] = Sha256::digest(key).into();
        padded[..32].copy_from_slice(&digest);
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= padded[i];
        opad[i] ^= padded[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash: [u8; 32] = inner.finalize().into();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}
