use std::{fmt, time::Duration};

use blockzilla_source::RangeSource as SharedRangeSource;
pub use blockzilla_source_http::HttpObjectPathLayout;
use blockzilla_source_http::{
    HttpRangeSource as SharedHttpRangeSource,
    HttpRangeSourceOptions as SharedHttpRangeSourceOptions,
};
use url::Url;

use crate::{
    SourceError,
    source::{RangeSource, SourceResult},
};

const DEFAULT_MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct HttpRangeSourceOptions {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_manifest_bytes: usize,
    /// Bearer tokens must not travel over cleartext. This escape hatch is only
    /// for a trusted local development server.
    pub allow_insecure_http: bool,
    /// Remote object URL layout (`GatewayV1` by default; use `FlatEpoch` or
    /// `FlatObjects` for direct R2 / CDN sharded V3 object buckets).
    pub object_path_layout: HttpObjectPathLayout,
}

impl Default for HttpRangeSourceOptions {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(120),
            max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
            allow_insecure_http: false,
            object_path_layout: HttpObjectPathLayout::GatewayV1,
        }
    }
}

/// Blocking HTTP Range source for the Blockzilla read gateway.
///
/// Delegates all transport, ETag pinning, retries, and origin enforcement to
/// `blockzilla-source-http` so archive HTTP client logic lives in one place.
#[derive(Clone)]
pub struct HttpRangeSource {
    inner: SharedHttpRangeSource,
}

impl fmt::Debug for HttpRangeSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.inner, formatter)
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
        let shared = SharedHttpRangeSourceOptions {
            connect_timeout: options.connect_timeout,
            request_timeout: options.request_timeout,
            max_manifest_bytes: options.max_manifest_bytes,
            allow_insecure_http: options.allow_insecure_http,
            object_path_layout: options.object_path_layout,
            ..SharedHttpRangeSourceOptions::default()
        };
        let inner = SharedHttpRangeSource::with_options(base_url, epoch, bearer_token, shared)
            .map_err(map_source_error)?;
        Ok(Self { inner })
    }

    pub fn base_url(&self) -> &Url {
        self.inner.base_url()
    }

    pub fn epoch(&self) -> u64 {
        self.inner.epoch()
    }
}

impl RangeSource for HttpRangeSource {
    fn size(&self, object: &str) -> SourceResult<Option<u64>> {
        self.inner.size(object).map_err(map_source_error)
    }

    fn read_range(&self, object: &str, offset: u64, length: usize) -> SourceResult<Vec<u8>> {
        self.inner
            .read_range(object, offset, length)
            .map_err(map_source_error)
    }

    fn read_range_into(
        &self,
        object: &str,
        offset: u64,
        length: usize,
        destination: &mut Vec<u8>,
    ) -> SourceResult<()> {
        self.inner
            .read_range_into(object, offset, length, destination)
            .map_err(map_source_error)
    }
}

fn map_source_error(error: blockzilla_source::SourceError) -> SourceError {
    match error {
        blockzilla_source::SourceError::InvalidName(name) => SourceError::InvalidName(name),
        blockzilla_source::SourceError::Io { object, source } => SourceError::Io { object, source },
        blockzilla_source::SourceError::NotFound(name) => SourceError::NotFound(name),
        blockzilla_source::SourceError::ShortRead {
            object,
            expected,
            actual,
        } => SourceError::ShortRead {
            object,
            expected,
            actual,
        },
        blockzilla_source::SourceError::OutOfBounds {
            object,
            offset,
            length,
            size,
        } => SourceError::OutOfBounds {
            object,
            offset,
            length,
            size,
        },
        blockzilla_source::SourceError::Protocol(message) => SourceError::Protocol(message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_bearer_token() {
        let options = HttpRangeSourceOptions {
            allow_insecure_http: true,
            ..HttpRangeSourceOptions::default()
        };
        let source = HttpRangeSource::with_options(
            "http://127.0.0.1:1",
            999,
            Some("highly-secret-token"),
            options,
        )
        .unwrap();
        let rendered = format!("{source:?}");
        assert!(!rendered.contains("highly-secret-token"));
        assert!(rendered.contains("<redacted>"));
    }
}
