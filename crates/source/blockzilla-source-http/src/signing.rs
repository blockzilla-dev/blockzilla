//! Request-signing hook for private object stores.

use std::fmt;

use url::Url;

use blockzilla_source::{SourceError, SourceResult};

use crate::transport::validate_header_value;

const FORBIDDEN_SIGNER_HEADERS: [&str; 4] =
    ["host", "content-length", "transfer-encoding", "connection"];

/// One outgoing HTTP header, keeping lower-case field names and marking
/// signer-supplied values as sensitive.
#[derive(Clone)]
pub(crate) struct OutgoingHeader {
    pub(crate) name: String,
    pub(crate) value: String,
    pub(crate) sensitive: bool,
}

impl fmt::Debug for OutgoingHeader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OutgoingHeader")
            .field("name", &self.name)
            .field(
                "value",
                &if self.sensitive {
                    "<redacted>"
                } else {
                    self.value.as_str()
                },
            )
            .finish()
    }
}

impl OutgoingHeader {
    pub(crate) fn new(name: impl Into<String>, value: impl Into<String>, sensitive: bool) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            sensitive,
        }
    }
}

/// Adds authentication to each request that an
/// [`HttpRangeSource`](crate::HttpRangeSource) sends.
///
/// The source calls [`sign`](Self::sign) for each HEAD, ranged GET and full
/// GET attempt, after it has set all its own headers (`Accept-Encoding` and
/// `Range`). A retry is a new attempt, and the source signs it again, so a
/// time-based signature stays fresh. The source sends the request with the
/// headers that the signer leaves. A signer error stops the call without a
/// retry. A signer must not put secrets in its error messages.
pub trait HttpRequestSigner: Send + Sync {
    fn sign(&self, request: &mut HttpRequestToSign<'_>) -> SourceResult<()>;
}

/// One outgoing request, as a signer sees it.
///
/// A signer can read the method, the exact URL and the headers, and it can
/// add or replace headers. It cannot set `Host`, `Content-Length`,
/// `Transfer-Encoding` or `Connection`. The HTTP client sets `Host` from the
/// URL authority: the host, and the port only when it is not the default port
/// of the scheme.
pub struct HttpRequestToSign<'a> {
    pub(crate) method: &'a str,
    pub(crate) url: &'a Url,
    pub(crate) headers: &'a mut Vec<OutgoingHeader>,
}

impl HttpRequestToSign<'_> {
    /// The method in upper case, for example `GET` or `HEAD`.
    pub fn method(&self) -> &str {
        self.method
    }

    /// The exact URL that the source sends.
    pub fn url(&self) -> &Url {
        self.url
    }

    /// The first value of one header, if it is present and is visible ASCII.
    /// The name is not case-sensitive.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value.as_str())
    }

    /// All header fields, with lower-case names. A name with more than one
    /// value occurs one time for each value, in insertion order.
    pub fn headers(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.headers
            .iter()
            .map(|header| (header.name.as_str(), header.value.as_bytes()))
    }

    /// Add one header, or replace all values of the header with this name.
    ///
    /// The value is marked as sensitive. Errors do not contain the value.
    pub fn set_header(&mut self, name: &str, value: &str) -> SourceResult<()> {
        if !is_valid_header_name(name) {
            return Err(SourceError::Protocol(
                "request signer used an invalid header name".into(),
            ));
        }
        let lower = name.to_ascii_lowercase();
        if FORBIDDEN_SIGNER_HEADERS.contains(&lower.as_str()) {
            return Err(SourceError::Protocol(format!(
                "request signer cannot set the {lower} header"
            )));
        }
        if !validate_header_value(value) {
            return Err(SourceError::Protocol(format!(
                "request signer used an invalid value for the {lower} header"
            )));
        }
        let mut replaced = false;
        let mut index = 0usize;
        while index < self.headers.len() {
            if self.headers[index].name == lower {
                if !replaced {
                    self.headers[index].value = value.to_owned();
                    self.headers[index].sensitive = true;
                    replaced = true;
                    index += 1;
                } else {
                    self.headers.remove(index);
                }
            } else {
                index += 1;
            }
        }
        if !replaced {
            self.headers.push(OutgoingHeader::new(lower, value, true));
        }
        Ok(())
    }
}

/// Validate an HTTP header token name per RFC 7230 Section 3.2.6.
fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signer_view_reads_and_sets_headers_without_echoing_values() {
        let url = Url::parse("https://example.test/bucket/key").unwrap();
        let mut headers = vec![OutgoingHeader::new("range", "bytes=0-9", false)];
        let mut request = HttpRequestToSign {
            method: "GET",
            url: &url,
            headers: &mut headers,
        };
        assert_eq!(request.method(), "GET");
        assert_eq!(request.url().as_str(), "https://example.test/bucket/key");
        assert_eq!(request.header("Range"), Some("bytes=0-9"));
        request.set_header("X-Custom", "one").unwrap();
        request.set_header("x-custom", "two").unwrap();
        assert_eq!(request.header("x-custom"), Some("two"));
        let names = request.headers().map(|(name, _)| name).collect::<Vec<_>>();
        assert_eq!(names, ["range", "x-custom"]);

        for forbidden in ["host", "Content-Length", "transfer-encoding", "connection"] {
            let error = request.set_header(forbidden, "value").unwrap_err();
            assert!(error.to_string().contains("cannot set"));
        }
        let error = request
            .set_header("x-secret", "secret-value\nsplit")
            .unwrap_err();
        assert!(error.to_string().contains("x-secret"));
        assert!(!error.to_string().contains("secret-value"));
        let error = request.set_header("bad name", "value").unwrap_err();
        assert!(error.to_string().contains("invalid header name"));
        let custom = headers
            .iter()
            .find(|header| header.name == "x-custom")
            .unwrap();
        assert!(custom.sensitive);
        assert!(!format!("{custom:?}").contains("two"));
    }
}
