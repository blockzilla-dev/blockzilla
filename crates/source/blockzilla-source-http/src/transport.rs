//! Direct pooled synchronous HTTP/1.1 (+ rustls) transport.
//!
//! Designed for high-throughput parallel byte-range streaming without an async
//! runtime (`tokio`/`hyper`). Each caller thread performs TCP I/O and TLS
//! decryption natively on its own CPU core, reading fixed-length response
//! bodies directly into caller-owned slices with zero extra copies.

use std::{
    fmt,
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use blockzilla_source::{SourceError, SourceResult};
use rustls_pki_types::ServerName;
use rustls_platform_verifier::BuilderVerifierExt;
use url::Url;

const CONN_BUF_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_HEADER_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_HEADERS: usize = 128;
const MAX_IDLE_CONNS: usize = 384;
const MAX_IDLE_AGE: Duration = Duration::from_secs(60);
const DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const READ_STALL_TIMEOUT: Duration = Duration::from_secs(10);
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(100);
const MAX_CHUNK_LINE_BYTES: usize = 1024;
const MAX_TRAILER_BYTES: usize = 16 * 1024;

static SHARED_TLS_CONFIG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();

fn shared_tls_config() -> SourceResult<Arc<rustls::ClientConfig>> {
    let cached = SHARED_TLS_CONFIG.get_or_init(|| {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| format!("configure TLS protocol versions: {error}"))?
            .with_platform_verifier()
            .map_err(|error| format!("initialize platform TLS verifier: {error}"))?
            .with_no_client_auth();
        Ok(Arc::new(config))
    });
    match cached {
        Ok(config) => Ok(Arc::clone(config)),
        Err(message) => Err(SourceError::Protocol(format!(
            "build HTTP range client: {message}"
        ))),
    }
}

/// Validated origin endpoint. Connections are strictly pinned to this `(host, port)`.
#[derive(Clone)]
pub(crate) struct OriginTransport {
    pool: Arc<ConnPool>,
}

impl fmt::Debug for OriginTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OriginTransport")
            .field(
                "scheme",
                &if self.pool.tls.is_some() {
                    "https"
                } else {
                    "http"
                },
            )
            .field("host", &self.pool.host_header)
            .field("port", &self.pool.port)
            .finish()
    }
}

struct CachedAddrs {
    addrs: Vec<SocketAddr>,
    resolved_at: Instant,
}

struct IdleConn {
    conn: PooledConn,
    returned_at: Instant,
}

struct ConnPool {
    host_connect: String,
    host_header: String,
    port: u16,
    tls: Option<Arc<rustls::ClientConfig>>,
    connect_timeout: Duration,
    request_timeout: Duration,
    dns: Mutex<Option<CachedAddrs>>,
    next_addr: AtomicUsize,
    idle: Mutex<Vec<IdleConn>>,
}

enum TransportStream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl TransportStream {
    #[inline]
    fn tcp(&self) -> &TcpStream {
        match self {
            Self::Plain(stream) => stream,
            Self::Tls(stream) => stream.get_ref(),
        }
    }

    fn set_deadline(&self, deadline: Instant, cancellable: bool) -> io::Result<()> {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "HTTP request timed out"))?;
        let read_cap = if cancellable {
            CANCEL_POLL_INTERVAL
        } else {
            READ_STALL_TIMEOUT
        };
        let read_timeout = remaining.min(read_cap).max(Duration::from_millis(1));
        let write_timeout = remaining
            .min(READ_STALL_TIMEOUT)
            .max(Duration::from_millis(1));
        let tcp = self.tcp();
        tcp.set_read_timeout(Some(read_timeout))?;
        tcp.set_write_timeout(Some(write_timeout))?;
        Ok(())
    }
}

impl Read for TransportStream {
    #[inline]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(buf),
            Self::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for TransportStream {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(buf),
            Self::Tls(stream) => stream.write(buf),
        }
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

struct PooledConn {
    stream: TransportStream,
    buf: Box<[u8; CONN_BUF_BYTES]>,
    pos: usize,
    filled: usize,
}

impl PooledConn {
    fn new(stream: TransportStream) -> Self {
        Self {
            stream,
            buf: Box::new([0u8; CONN_BUF_BYTES]),
            pos: 0,
            filled: 0,
        }
    }

    #[inline]
    fn buffered(&self) -> &[u8] {
        &self.buf[self.pos..self.filled]
    }

    #[inline]
    fn consume(&mut self, amount: usize) {
        self.pos += amount;
        if self.pos == self.filled {
            self.pos = 0;
            self.filled = 0;
        }
    }

    fn fill_buf_once(&mut self) -> io::Result<usize> {
        if self.pos == self.filled {
            self.pos = 0;
            self.filled = 0;
        } else if self.pos > 0 && self.filled == self.buf.len() {
            let remaining = self.filled - self.pos;
            self.buf.copy_within(self.pos..self.filled, 0);
            self.pos = 0;
            self.filled = remaining;
        }
        loop {
            match self.stream.read(&mut self.buf[self.filled..]) {
                Ok(n) => {
                    self.filled += n;
                    return Ok(n);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }

    fn read_line_crlf(&mut self, max_len: usize) -> io::Result<Vec<u8>> {
        let mut line = Vec::new();
        loop {
            if let Some(rel_nl) = self.buffered().iter().position(|&b| b == b'\n') {
                let take = rel_nl + 1;
                if line.len() + take > max_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP line exceeds maximum length",
                    ));
                }
                line.extend_from_slice(&self.buffered()[..take]);
                self.consume(take);
                if !line.ends_with(b"\r\n") {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP line missing CRLF terminator",
                    ));
                }
                line.truncate(line.len() - 2);
                return Ok(line);
            }
            if !self.buffered().is_empty() {
                if line.len() + self.buffered().len() > max_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP line exceeds maximum length",
                    ));
                }
                line.extend_from_slice(self.buffered());
                self.pos = 0;
                self.filled = 0;
            }
            let n = self.fill_buf_once()?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading HTTP line",
                ));
            }
        }
    }

    fn read_exact_buffered(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let mut read = 0usize;
        while read < dst.len() {
            if self.pos < self.filled {
                let avail = self.filled - self.pos;
                let take = avail.min(dst.len() - read);
                dst[read..read + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
                self.consume(take);
                read += take;
                continue;
            }
            match self.stream.read(&mut dst[read..]) {
                Ok(0) => return Ok(read),
                Ok(n) => read += n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(read)
    }

    fn read_some_buffered(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        if self.pos < self.filled {
            let avail = self.filled - self.pos;
            let take = avail.min(dst.len());
            dst[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.consume(take);
            return Ok(take);
        }
        loop {
            match self.stream.read(dst) {
                Ok(n) => return Ok(n),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }
}

impl ConnPool {
    fn resolve(&self, force_refresh: bool) -> io::Result<Vec<SocketAddr>> {
        if !force_refresh {
            let cache = self
                .dns
                .lock()
                .map_err(|_| io::Error::other("DNS cache poisoned"))?;
            if let Some(entry) = cache.as_ref()
                && entry.resolved_at.elapsed() < DNS_CACHE_TTL
                && !entry.addrs.is_empty()
            {
                return Ok(entry.addrs.clone());
            }
        }
        let addrs: Vec<SocketAddr> = (self.host_connect.as_str(), self.port)
            .to_socket_addrs()?
            .collect();
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "host resolved to no addresses",
            ));
        }
        let mut cache = self
            .dns
            .lock()
            .map_err(|_| io::Error::other("DNS cache poisoned"))?;
        *cache = Some(CachedAddrs {
            addrs: addrs.clone(),
            resolved_at: Instant::now(),
        });
        Ok(addrs)
    }

    fn connect_tcp(&self) -> io::Result<TcpStream> {
        let mut last_error = None;
        for force_refresh in [false, true] {
            let addrs = match self.resolve(force_refresh) {
                Ok(addrs) => addrs,
                Err(error) => {
                    last_error = Some(error);
                    if force_refresh {
                        break;
                    }
                    continue;
                }
            };
            let start = self.next_addr.fetch_add(1, Ordering::Relaxed) % addrs.len();
            for offset in 0..addrs.len() {
                let addr = addrs[(start + offset) % addrs.len()];
                match TcpStream::connect_timeout(&addr, self.connect_timeout) {
                    Ok(tcp) => {
                        let _ = tcp.set_nodelay(true);
                        return Ok(tcp);
                    }
                    Err(error) => last_error = Some(error),
                }
            }
            // If we already resolved fresh, don't retry a second time.
            if force_refresh {
                break;
            }
        }
        Err(last_error.unwrap_or_else(|| io::Error::other("TCP connect failed")))
    }

    fn connect_fresh(&self, deadline: Instant, cancellable: bool) -> io::Result<PooledConn> {
        let tcp = self.connect_tcp()?;
        let stream = if let Some(tls) = &self.tls {
            let server_name = ServerName::try_from(self.host_connect.clone())
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            let conn = rustls::ClientConnection::new(Arc::clone(tls), server_name)
                .map_err(io::Error::other)?;
            let stream = TransportStream::Tls(Box::new(rustls::StreamOwned::new(conn, tcp)));
            stream.set_deadline(deadline, cancellable)?;
            stream
        } else {
            let stream = TransportStream::Plain(tcp);
            stream.set_deadline(deadline, cancellable)?;
            stream
        };
        Ok(PooledConn::new(stream))
    }

    fn checkout(&self, deadline: Instant, cancellable: bool) -> io::Result<(PooledConn, bool)> {
        let now = Instant::now();
        while let Some(entry) = {
            let mut idle = self
                .idle
                .lock()
                .map_err(|_| io::Error::other("connection pool poisoned"))?;
            idle.pop()
        } {
            if now.saturating_duration_since(entry.returned_at) <= MAX_IDLE_AGE {
                if entry
                    .conn
                    .stream
                    .set_deadline(deadline, cancellable)
                    .is_ok()
                {
                    return Ok((entry.conn, true));
                }
            }
        }
        Ok((self.connect_fresh(deadline, cancellable)?, false))
    }

    fn checkin(&self, conn: PooledConn) {
        debug_assert_eq!(conn.pos, conn.filled);
        if let Ok(mut idle) = self.idle.lock() {
            if idle.len() < MAX_IDLE_CONNS {
                idle.push(IdleConn {
                    conn,
                    returned_at: Instant::now(),
                });
            }
        }
    }
}

/// Parsed HTTP/1.1 response status and raw headers.
pub(crate) struct ResponseHead {
    pub status: u16,
    headers: Vec<(String, Vec<u8>)>,
}

impl ResponseHead {
    pub(crate) fn header_bytes(&self, name: &str) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|(header_name, _)| header_name.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_slice())
    }

    pub(crate) fn header_values<'a>(
        &'a self,
        name: &'a str,
    ) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.headers
            .iter()
            .filter(move |(header_name, _)| header_name.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_slice())
    }

    pub(crate) fn header_str(&self, name: &str) -> Option<Result<&str, std::str::Utf8Error>> {
        self.header_bytes(name).map(std::str::from_utf8)
    }

    pub(crate) fn status_display(&self) -> String {
        match http_status_reason(self.status) {
            Some(reason) => format!("{} {reason}", self.status),
            None => self.status.to_string(),
        }
    }
}

fn http_status_reason(status: u16) -> Option<&'static str> {
    match status {
        200 => Some("OK"),
        204 => Some("No Content"),
        206 => Some("Partial Content"),
        304 => Some("Not Modified"),
        400 => Some("Bad Request"),
        401 => Some("Unauthorized"),
        403 => Some("Forbidden"),
        404 => Some("Not Found"),
        412 => Some("Precondition Failed"),
        416 => Some("Range Not Satisfiable"),
        429 => Some("Too Many Requests"),
        500 => Some("Internal Server Error"),
        502 => Some("Bad Gateway"),
        503 => Some("Service Unavailable"),
        504 => Some("Gateway Timeout"),
        _ => None,
    }
}

/// Error returned while establishing a connection, sending a request, or
/// parsing response headers.
pub(crate) enum TransportError {
    Cancelled,
    /// Transient transport failure before a response (connect refusal, reset,
    /// EOF before headers, timeout). Eligible for `HttpRetryPolicy` retry.
    Transport(io::Error),
    /// Non-retryable protocol or framing violation.
    Protocol(String),
}

impl TransportError {
    pub(crate) fn into_source_error(self, object: Option<&str>) -> SourceError {
        match self {
            Self::Cancelled => match object {
                Some(object) => SourceError::Io {
                    object: object.to_owned(),
                    source: io::Error::new(io::ErrorKind::Interrupted, "HTTP request cancelled"),
                },
                None => sanitize_transport_io_error(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "HTTP request cancelled",
                )),
            },
            Self::Transport(error) => sanitize_transport_io_error(error),
            Self::Protocol(message) => SourceError::Protocol(message),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    Empty,
    ContentLength(u64),
    Chunked,
    UntilEof,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    SizeLine,
    Data(u64),
    DataCrlf,
    Done,
}

/// Active HTTP/1.1 response owning its underlying connection until body completion.
///
/// Dropping a response before its body completes closes the connection rather
/// than returning an unsynchronized stream to the keep-alive pool.
pub(crate) struct HttpResponse {
    pub head: ResponseHead,
    conn: Option<PooledConn>,
    pool: Arc<ConnPool>,
    framing: BodyFraming,
    keep_alive: bool,
    remaining: u64,
    chunk_state: ChunkState,
    deadline: Instant,
}

impl HttpResponse {
    #[inline]
    fn check_deadline(&mut self) -> io::Result<()> {
        if Instant::now() >= self.deadline {
            self.conn = None;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP request timed out",
            ));
        }
        Ok(())
    }

    fn recycle_if_clean(&mut self) {
        if self.keep_alive
            && let Some(conn) = self.conn.take()
            && conn.pos == conn.filled
        {
            self.pool.checkin(conn);
        } else {
            self.conn = None;
        }
    }

    /// Read the next exact `destination.len()` bytes from an open fixed-length
    /// streaming response, recycling the keep-alive connection once `remaining`
    /// reaches zero.
    pub(crate) fn read_stream_chunk_cancellable(
        &mut self,
        destination: &mut [u8],
        object: &str,
        body_bytes: &mut usize,
        cancelled: Option<&AtomicBool>,
    ) -> SourceResult<()> {
        let expected = destination.len();
        *body_bytes = 0;
        if expected == 0 {
            return Ok(());
        }
        let BodyFraming::ContentLength(_) = self.framing else {
            return Err(SourceError::Protocol(format!(
                "streaming range response for {object} is not fixed Content-Length"
            )));
        };
        if (expected as u64) > self.remaining {
            self.conn = None;
            return Err(SourceError::ShortRead {
                object: object.to_owned(),
                expected,
                actual: self.remaining as usize,
            });
        }
        let Some(conn) = self.conn.as_mut() else {
            return Err(SourceError::ShortRead {
                object: object.to_owned(),
                expected,
                actual: 0,
            });
        };
        let mut read = 0usize;
        let mut iterations = 0u32;
        let mut stalled_since: Option<Instant> = None;
        while read < expected {
            if cancelled.is_some_and(|c| c.load(Ordering::Relaxed)) {
                self.conn = None;
                return Err(SourceError::Io {
                    object: object.to_owned(),
                    source: io::Error::new(
                        io::ErrorKind::Interrupted,
                        "HTTP range stream cancelled",
                    ),
                });
            }
            if conn.pos < conn.filled {
                let avail = conn.filled - conn.pos;
                let take = avail.min(expected - read);
                destination[read..read + take]
                    .copy_from_slice(&conn.buf[conn.pos..conn.pos + take]);
                conn.consume(take);
                read += take;
                *body_bytes = read;
                stalled_since = None;
                continue;
            }
            iterations = iterations.wrapping_add(1);
            if iterations.is_multiple_of(32) && Instant::now() >= self.deadline {
                self.conn = None;
                return Err(SourceError::Io {
                    object: object.to_owned(),
                    source: io::Error::new(io::ErrorKind::TimedOut, "HTTP range stream timed out"),
                });
            }
            match conn.stream.read(&mut destination[read..]) {
                Ok(0) => {
                    self.conn = None;
                    return Err(SourceError::ShortRead {
                        object: object.to_owned(),
                        expected,
                        actual: read,
                    });
                }
                Ok(n) => {
                    read += n;
                    *body_bytes = read;
                    stalled_since = None;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
                        self.conn = None;
                        return Err(SourceError::Io {
                            object: object.to_owned(),
                            source: io::Error::new(
                                io::ErrorKind::Interrupted,
                                "HTTP range stream cancelled",
                            ),
                        });
                    }
                    let now = Instant::now();
                    let started_stall = *stalled_since.get_or_insert(now);
                    if now >= self.deadline
                        || now.saturating_duration_since(started_stall) >= READ_STALL_TIMEOUT
                    {
                        self.conn = None;
                        return Err(SourceError::Io {
                            object: object.to_owned(),
                            source: io::Error::new(
                                io::ErrorKind::TimedOut,
                                "HTTP range stream stalled",
                            ),
                        });
                    }
                    continue;
                }
                Err(source) => {
                    self.conn = None;
                    return Err(SourceError::Io {
                        object: object.to_owned(),
                        source,
                    });
                }
            }
        }
        self.remaining -= expected as u64;
        if self.remaining == 0 {
            self.recycle_if_clean();
        }
        Ok(())
    }

    /// Read an exact `expected` byte body directly into `destination` without
    /// extra buffering or copies on the fixed-length fast path.
    pub(crate) fn read_exact_into_slice(
        &mut self,
        destination: &mut [u8],
        object: &str,
        body_bytes: &mut usize,
    ) -> SourceResult<()> {
        self.read_exact_into_slice_cancellable(destination, object, body_bytes, None)
    }

    pub(crate) fn read_exact_into_slice_cancellable(
        &mut self,
        destination: &mut [u8],
        object: &str,
        body_bytes: &mut usize,
        cancelled: Option<&AtomicBool>,
    ) -> SourceResult<()> {
        let expected = destination.len();
        *body_bytes = 0;

        if let BodyFraming::ContentLength(content_len) = self.framing {
            if content_len == expected as u64 {
                if expected == 0 {
                    self.recycle_if_clean();
                    return Ok(());
                }
                let Some(conn) = self.conn.as_mut() else {
                    return Err(SourceError::ShortRead {
                        object: object.to_owned(),
                        expected,
                        actual: 0,
                    });
                };
                let mut read = 0usize;
                let mut iterations = 0u32;
                let mut stalled_since: Option<Instant> = None;
                while read < expected {
                    if cancelled.is_some_and(|c| c.load(Ordering::Relaxed)) {
                        self.conn = None;
                        return Err(SourceError::Io {
                            object: object.to_owned(),
                            source: io::Error::new(
                                io::ErrorKind::Interrupted,
                                "HTTP range request cancelled",
                            ),
                        });
                    }
                    if conn.pos < conn.filled {
                        let avail = conn.filled - conn.pos;
                        let take = avail.min(expected - read);
                        destination[read..read + take]
                            .copy_from_slice(&conn.buf[conn.pos..conn.pos + take]);
                        conn.consume(take);
                        read += take;
                        *body_bytes = read;
                        stalled_since = None;
                        continue;
                    }
                    iterations = iterations.wrapping_add(1);
                    if iterations.is_multiple_of(32) && Instant::now() >= self.deadline {
                        self.conn = None;
                        return Err(SourceError::Io {
                            object: object.to_owned(),
                            source: io::Error::new(
                                io::ErrorKind::TimedOut,
                                "HTTP request timed out",
                            ),
                        });
                    }
                    match conn.stream.read(&mut destination[read..]) {
                        Ok(0) => {
                            self.conn = None;
                            return Err(SourceError::ShortRead {
                                object: object.to_owned(),
                                expected,
                                actual: read,
                            });
                        }
                        Ok(n) => {
                            read += n;
                            *body_bytes = read;
                            stalled_since = None;
                        }
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) =>
                        {
                            if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
                                self.conn = None;
                                return Err(SourceError::Io {
                                    object: object.to_owned(),
                                    source: io::Error::new(
                                        io::ErrorKind::Interrupted,
                                        "HTTP range request cancelled",
                                    ),
                                });
                            }
                            let now = Instant::now();
                            let started_stall = *stalled_since.get_or_insert(now);
                            if now >= self.deadline
                                || now.saturating_duration_since(started_stall)
                                    >= READ_STALL_TIMEOUT
                            {
                                self.conn = None;
                                return Err(SourceError::Io {
                                    object: object.to_owned(),
                                    source: io::Error::new(
                                        io::ErrorKind::TimedOut,
                                        "HTTP body read stalled",
                                    ),
                                });
                            }
                            continue;
                        }
                        Err(source) => {
                            self.conn = None;
                            return Err(SourceError::Io {
                                object: object.to_owned(),
                                source,
                            });
                        }
                    }
                }
                self.remaining = 0;
                self.recycle_if_clean();
                return Ok(());
            }
        }

        // General path: chunked, EOF-delimited, empty, or mismatched Content-Length.
        let mut read = 0usize;
        let mut last_progress = Instant::now();
        while read < expected {
            if cancelled.is_some_and(|c| c.load(Ordering::Relaxed)) {
                self.conn = None;
                return Err(SourceError::Io {
                    object: object.to_owned(),
                    source: io::Error::new(
                        io::ErrorKind::Interrupted,
                        "HTTP range request cancelled",
                    ),
                });
            }
            let n = match self.read(&mut destination[read..]) {
                Ok(n) => {
                    last_progress = Instant::now();
                    n
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
                        self.conn = None;
                        return Err(SourceError::Io {
                            object: object.to_owned(),
                            source: io::Error::new(
                                io::ErrorKind::Interrupted,
                                "HTTP range request cancelled",
                            ),
                        });
                    }
                    if Instant::now() >= self.deadline
                        || last_progress.elapsed() >= READ_STALL_TIMEOUT
                    {
                        self.conn = None;
                        return Err(SourceError::Io {
                            object: object.to_owned(),
                            source: io::Error::new(
                                io::ErrorKind::TimedOut,
                                "HTTP body read stalled",
                            ),
                        });
                    }
                    continue;
                }
                Err(source) => {
                    self.conn = None;
                    return Err(SourceError::Io {
                        object: object.to_owned(),
                        source,
                    });
                }
            };
            if n == 0 {
                return Err(SourceError::ShortRead {
                    object: object.to_owned(),
                    expected,
                    actual: read,
                });
            }
            read += n;
            *body_bytes = read;
        }
        let mut extra = [0u8; 1];
        let extra = self.read(&mut extra).map_err(|source| {
            self.conn = None;
            SourceError::Io {
                object: object.to_owned(),
                source,
            }
        })?;
        *body_bytes = read.saturating_add(extra);
        if extra != 0 {
            self.conn = None;
            return Err(SourceError::ShortRead {
                object: object.to_owned(),
                expected,
                actual: expected.saturating_add(extra),
            });
        }
        Ok(())
    }

    /// Read an exact `expected` byte body into a reusable `Vec<u8>`, preserving
    /// initialized storage across calls so reused buffers are never re-zeroed.
    pub(crate) fn read_exact_into_vec(
        &mut self,
        expected: usize,
        object: &str,
        destination: &mut Vec<u8>,
        body_bytes: &mut usize,
    ) -> SourceResult<()> {
        self.read_exact_into_vec_cancellable(expected, object, destination, body_bytes, None)
    }

    pub(crate) fn read_exact_into_vec_cancellable(
        &mut self,
        expected: usize,
        object: &str,
        destination: &mut Vec<u8>,
        body_bytes: &mut usize,
        cancelled: Option<&AtomicBool>,
    ) -> SourceResult<()> {
        *body_bytes = 0;
        let allocation = expected.checked_add(1).ok_or_else(|| {
            SourceError::Protocol(format!("response allocation bound overflows for {object}"))
        })?;
        if destination.capacity() < allocation {
            let additional = allocation.saturating_sub(destination.len());
            destination.try_reserve_exact(additional).map_err(|error| {
                SourceError::Protocol(format!(
                    "cannot reserve {allocation} bounded response bytes for {object}: {error}"
                ))
            })?;
        }
        // Keep initialized storage intact across repeated same-size range reads
        // so reused 16/32 MiB buffers aren't needlessly memset to zero.
        if destination.len() < expected {
            destination.resize(expected, 0);
        } else {
            destination.truncate(expected);
        }
        let result = self.read_exact_into_slice_cancellable(
            &mut destination[..expected],
            object,
            body_bytes,
            cancelled,
        );
        if result.is_err() {
            destination.truncate((*body_bytes).min(expected));
        }
        result
    }

    /// Read a response body up to `max_bytes` (used by bounded JSON POST helper).
    pub(crate) fn read_bounded_to_vec(&mut self, max_bytes: usize) -> SourceResult<Vec<u8>> {
        if let BodyFraming::ContentLength(len) = self.framing {
            if len > max_bytes as u64 {
                self.conn = None;
                return Err(SourceError::Protocol(format!(
                    "response body exceeds {max_bytes} byte limit"
                )));
            }
            let expected = len as usize;
            let mut out = Vec::new();
            let mut read = 0usize;
            if expected > 0 {
                out.try_reserve_exact(expected).map_err(|error| {
                    SourceError::Protocol(format!(
                        "cannot reserve {expected} bounded response bytes: {error}"
                    ))
                })?;
                out.resize(expected, 0);
                self.read_exact_into_slice(&mut out, "response", &mut read)?;
            } else {
                self.recycle_if_clean();
            }
            return Ok(out);
        }
        let mut out = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let n = self.read(&mut chunk).map_err(|source| {
                self.conn = None;
                SourceError::Io {
                    object: "response".into(),
                    source,
                }
            })?;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > max_bytes {
                self.conn = None;
                return Err(SourceError::Protocol(format!(
                    "response body exceeds {max_bytes} byte limit"
                )));
            }
            out.extend_from_slice(&chunk[..n]);
        }
        Ok(out)
    }
}

impl Read for HttpResponse {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.check_deadline()?;
        match self.framing {
            BodyFraming::Empty => {
                self.recycle_if_clean();
                Ok(0)
            }
            BodyFraming::ContentLength(_) => {
                if self.remaining == 0 {
                    self.recycle_if_clean();
                    return Ok(0);
                }
                let Some(conn) = self.conn.as_mut() else {
                    return Ok(0);
                };
                let max = (self.remaining as usize).min(buf.len());
                let n = conn.read_some_buffered(&mut buf[..max])?;
                if n == 0 {
                    self.conn = None;
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated Content-Length HTTP response body",
                    ));
                }
                self.remaining -= n as u64;
                if self.remaining == 0 {
                    self.recycle_if_clean();
                }
                Ok(n)
            }
            BodyFraming::UntilEof => {
                let Some(conn) = self.conn.as_mut() else {
                    return Ok(0);
                };
                let n = conn.read_some_buffered(buf)?;
                if n == 0 {
                    self.conn = None;
                }
                Ok(n)
            }
            BodyFraming::Chunked => {
                loop {
                    match self.chunk_state {
                        ChunkState::Done => {
                            self.recycle_if_clean();
                            return Ok(0);
                        }
                        ChunkState::SizeLine => {
                            let Some(conn) = self.conn.as_mut() else {
                                return Ok(0);
                            };
                            let line = conn.read_line_crlf(MAX_CHUNK_LINE_BYTES)?;
                            let size_hex = line
                                .split(|&b| b == b';')
                                .next()
                                .unwrap_or(&[])
                                .trim_ascii();
                            let size_str = std::str::from_utf8(size_hex).map_err(|_| {
                                io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 chunk size")
                            })?;
                            let size = u64::from_str_radix(size_str, 16).map_err(|_| {
                                io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size")
                            })?;
                            if size == 0 {
                                // Consume optional trailer headers up to empty CRLF line.
                                let mut trailer_bytes = 0usize;
                                loop {
                                    let trailer = conn.read_line_crlf(MAX_CHUNK_LINE_BYTES)?;
                                    if trailer.is_empty() {
                                        break;
                                    }
                                    trailer_bytes += trailer.len() + 2;
                                    if trailer_bytes > MAX_TRAILER_BYTES {
                                        self.conn = None;
                                        return Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "HTTP chunk trailers exceed limit",
                                        ));
                                    }
                                }
                                self.chunk_state = ChunkState::Done;
                                self.recycle_if_clean();
                                return Ok(0);
                            }
                            self.chunk_state = ChunkState::Data(size);
                        }
                        ChunkState::Data(rem) => {
                            let Some(conn) = self.conn.as_mut() else {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated chunked HTTP body",
                                ));
                            };
                            let want = (rem as usize).min(buf.len());
                            let n = conn.read_some_buffered(&mut buf[..want])?;
                            if n == 0 {
                                self.conn = None;
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated chunked HTTP body",
                                ));
                            }
                            let next_rem = rem - n as u64;
                            self.chunk_state = if next_rem == 0 {
                                ChunkState::DataCrlf
                            } else {
                                ChunkState::Data(next_rem)
                            };
                            return Ok(n);
                        }
                        ChunkState::DataCrlf => {
                            let Some(conn) = self.conn.as_mut() else {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "missing chunk CRLF terminator",
                                ));
                            };
                            let mut crlf = [0u8; 2];
                            let n = conn.read_exact_buffered(&mut crlf)?;
                            if n != 2 || crlf != *b"\r\n" {
                                self.conn = None;
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "invalid chunk CRLF terminator",
                                ));
                            }
                            self.chunk_state = ChunkState::SizeLine;
                        }
                    }
                }
            }
        }
    }
}

impl OriginTransport {
    pub(crate) fn new(
        base_url: &Url,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> SourceResult<Self> {
        let host_raw = base_url
            .host_str()
            .ok_or_else(|| SourceError::Protocol("gateway URL must have an origin".into()))?;
        let is_https = match base_url.scheme() {
            "https" => true,
            "http" => false,
            scheme => {
                return Err(SourceError::Protocol(format!(
                    "unsupported gateway URL scheme {scheme}"
                )));
            }
        };
        let port = base_url
            .port_or_known_default()
            .ok_or_else(|| SourceError::Protocol("gateway URL has no valid port".into()))?;
        let default_port = if is_https { 443 } else { 80 };
        let host_header = if port == default_port {
            host_raw.to_owned()
        } else {
            format!("{host_raw}:{port}")
        };
        let host_connect = host_raw
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let tls = if is_https {
            Some(shared_tls_config()?)
        } else {
            None
        };
        Ok(Self {
            pool: Arc::new(ConnPool {
                host_connect,
                host_header,
                port,
                tls,
                connect_timeout,
                request_timeout,
                dns: Mutex::new(None),
                next_addr: AtomicUsize::new(0),
                idle: Mutex::new(Vec::new()),
            }),
        })
    }

    pub(crate) fn send_request(
        &self,
        method: &str,
        request_target: &str,
        authorization: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> SourceResult<HttpResponse> {
        let mut headers = Vec::with_capacity(2 + extra_headers.len());
        headers.push(crate::signing::OutgoingHeader::new(
            "accept-encoding",
            "identity",
            false,
        ));
        if let Some(auth) = authorization {
            headers.push(crate::signing::OutgoingHeader::new(
                "authorization",
                auth,
                true,
            ));
        }
        for &(name, value) in extra_headers {
            headers.push(crate::signing::OutgoingHeader::new(name, value, false));
        }
        self.send_request_headers_cancellable(method, request_target, &headers, body, None)
            .map_err(|error| error.into_source_error(None))
    }

    pub(crate) fn send_request_headers_cancellable(
        &self,
        method: &str,
        request_target: &str,
        headers: &[crate::signing::OutgoingHeader],
        body: Option<&[u8]>,
        cancelled: Option<&AtomicBool>,
    ) -> Result<HttpResponse, TransportError> {
        if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(TransportError::Cancelled);
        }
        if request_target.is_empty()
            || request_target
                .bytes()
                .any(|byte| byte <= 0x20 || byte == 0x7f)
        {
            return Err(TransportError::Protocol(
                "HTTP request target contains invalid bytes".into(),
            ));
        }
        let mut wire = Vec::with_capacity(256 + request_target.len());
        let _ = write!(
            wire,
            "{method} {request_target} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\n",
            self.pool.host_header
        );
        for header in headers {
            let _ = write!(wire, "{}: {}\r\n", header.name, header.value);
        }
        if let Some(payload) = body {
            let _ = write!(wire, "Content-Length: {}\r\n", payload.len());
        }
        wire.extend_from_slice(b"\r\n");

        let cancellable = cancelled.is_some();
        let deadline = Instant::now() + self.pool.request_timeout;
        for retry in 0..2 {
            if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(TransportError::Cancelled);
            }
            let (mut conn, reused) = if retry == 0 {
                self.pool
                    .checkout(deadline, cancellable)
                    .map_err(TransportError::Transport)?
            } else {
                (
                    self.pool
                        .connect_fresh(deadline, cancellable)
                        .map_err(TransportError::Transport)?,
                    false,
                )
            };

            let write_result = (|| -> io::Result<()> {
                write_all_cancellable(&mut conn.stream, &wire, deadline, cancelled)?;
                if let Some(payload) = body
                    && !payload.is_empty()
                {
                    write_all_cancellable(&mut conn.stream, payload, deadline, cancelled)?;
                }
                Ok(())
            })();

            if let Err(error) = write_result {
                if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
                    return Err(TransportError::Cancelled);
                }
                if reused && retry == 0 {
                    continue;
                }
                return Err(TransportError::Transport(error));
            }

            match read_response_head(&mut conn, deadline, cancelled) {
                Ok((head, version)) => {
                    let is_head = method.eq_ignore_ascii_case("HEAD");
                    let (framing, keep_alive) =
                        parse_framing_and_keep_alive(&head, version, is_head).map_err(|error| {
                            TransportError::Protocol(match error {
                                SourceError::Protocol(message) => message,
                                other => other.to_string(),
                            })
                        })?;
                    let remaining = match framing {
                        BodyFraming::ContentLength(len) => len,
                        _ => 0,
                    };
                    let mut response = HttpResponse {
                        head,
                        conn: Some(conn),
                        pool: Arc::clone(&self.pool),
                        framing,
                        keep_alive,
                        remaining,
                        chunk_state: ChunkState::SizeLine,
                        deadline,
                    };
                    if matches!(framing, BodyFraming::Empty) {
                        response.recycle_if_clean();
                    }
                    return Ok(response);
                }
                Err(ReadHeadError::Cancelled) => {
                    return Err(TransportError::Cancelled);
                }
                Err(ReadHeadError::RetryableIo(error)) => {
                    if reused && retry == 0 {
                        continue;
                    }
                    return Err(TransportError::Transport(error));
                }
                Err(ReadHeadError::Protocol(message)) => {
                    return Err(TransportError::Protocol(message));
                }
            }
        }
        unreachable!("stale keep-alive reconnect loop always returns")
    }
}

fn write_all_cancellable(
    stream: &mut TransportStream,
    mut data: &[u8],
    deadline: Instant,
    cancelled: Option<&AtomicBool>,
) -> io::Result<()> {
    let mut last_progress = Instant::now();
    while !data.is_empty() {
        if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "HTTP request cancelled",
            ));
        }
        match stream.write(data) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole HTTP request",
                ));
            }
            Ok(n) => {
                data = &data[n..];
                last_progress = Instant::now();
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "HTTP request cancelled",
                    ));
                }
                if Instant::now() >= deadline || last_progress.elapsed() >= READ_STALL_TIMEOUT {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "HTTP request write timed out",
                    ));
                }
                continue;
            }
            Err(error) => return Err(error),
        }
    }
    loop {
        if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "HTTP request cancelled",
            ));
        }
        match stream.flush() {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "HTTP request cancelled",
                    ));
                }
                if Instant::now() >= deadline || last_progress.elapsed() >= READ_STALL_TIMEOUT {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "HTTP request flush timed out",
                    ));
                }
                continue;
            }
            Err(error) => return Err(error),
        }
    }
}

enum ReadHeadError {
    Cancelled,
    RetryableIo(io::Error),
    Protocol(String),
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn read_response_head(
    conn: &mut PooledConn,
    deadline: Instant,
    cancelled: Option<&AtomicBool>,
) -> Result<(ResponseHead, u8), ReadHeadError> {
    let mut header_bytes = Vec::with_capacity(512);
    loop {
        header_bytes.clear();
        let mut received_any = false;
        let mut last_progress = Instant::now();
        let header_end = loop {
            if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(ReadHeadError::Cancelled);
            }
            if !conn.buffered().is_empty() {
                received_any = true;
                last_progress = Instant::now();
                if header_bytes.is_empty() {
                    if let Some(end) = find_header_end(conn.buffered()) {
                        let slice = &conn.buffered()[..end];
                        if slice.len() > MAX_RESPONSE_HEADER_BYTES {
                            return Err(ReadHeadError::Protocol(
                                "HTTP response headers exceed 64 KiB limit".into(),
                            ));
                        }
                        header_bytes.extend_from_slice(slice);
                        conn.consume(end);
                        break header_bytes.len();
                    }
                }
                let buffered = conn.buffered();
                let prev_len = header_bytes.len();
                header_bytes.extend_from_slice(buffered);
                let search_start = prev_len.saturating_sub(3);
                if let Some(rel_end) = find_header_end(&header_bytes[search_start..]) {
                    let total_end = search_start + rel_end;
                    if total_end > MAX_RESPONSE_HEADER_BYTES {
                        return Err(ReadHeadError::Protocol(
                            "HTTP response headers exceed 64 KiB limit".into(),
                        ));
                    }
                    let used_from_buf = total_end - prev_len;
                    conn.consume(used_from_buf);
                    header_bytes.truncate(total_end);
                    break total_end;
                }
                let len = buffered.len();
                conn.consume(len);
                if header_bytes.len() > MAX_RESPONSE_HEADER_BYTES {
                    return Err(ReadHeadError::Protocol(
                        "HTTP response headers exceed 64 KiB limit".into(),
                    ));
                }
            }
            match conn.fill_buf_once() {
                Ok(0) => {
                    let error = io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed before HTTP response headers completed",
                    );
                    return Err(if !received_any {
                        ReadHeadError::RetryableIo(error)
                    } else {
                        ReadHeadError::Protocol(format!("HTTP request failed ({})", error.kind()))
                    });
                }
                Ok(_) => {
                    last_progress = Instant::now();
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
                        return Err(ReadHeadError::Cancelled);
                    }
                    if Instant::now() >= deadline || last_progress.elapsed() >= READ_STALL_TIMEOUT {
                        let timeout = io::Error::new(
                            io::ErrorKind::TimedOut,
                            "HTTP response headers timed out",
                        );
                        return Err(if !received_any {
                            ReadHeadError::RetryableIo(timeout)
                        } else {
                            ReadHeadError::Protocol(format!(
                                "HTTP request failed ({})",
                                timeout.kind()
                            ))
                        });
                    }
                    continue;
                }
                Err(error) => {
                    return Err(if !received_any {
                        ReadHeadError::RetryableIo(error)
                    } else {
                        ReadHeadError::Protocol(format!("HTTP request failed ({})", error.kind()))
                    });
                }
            }
        };

        let mut parsed_headers = [httparse::EMPTY_HEADER; MAX_RESPONSE_HEADERS];
        let mut parsed = httparse::Response::new(&mut parsed_headers);
        let status = parsed.parse(&header_bytes[..header_end]).map_err(|error| {
            ReadHeadError::Protocol(format!("malformed HTTP response headers: {error}"))
        })?;
        if !matches!(status, httparse::Status::Complete(n) if n == header_end) {
            return Err(ReadHeadError::Protocol(
                "incomplete HTTP response headers".into(),
            ));
        }
        let code = parsed
            .code
            .ok_or_else(|| ReadHeadError::Protocol("HTTP response missing status code".into()))?;
        let version = parsed
            .version
            .ok_or_else(|| ReadHeadError::Protocol("HTTP response missing HTTP version".into()))?;
        // Skip 1xx interim informational responses (e.g. 100 Continue, 103 Early Hints).
        if (100..200).contains(&code) && code != 101 {
            continue;
        }
        let mut headers = Vec::with_capacity(parsed.headers.len());
        for header in parsed.headers.iter() {
            headers.push((header.name.to_owned(), header.value.to_vec()));
        }
        return Ok((
            ResponseHead {
                status: code,
                headers,
            },
            version,
        ));
    }
}

fn parse_framing_and_keep_alive(
    head: &ResponseHead,
    version: u8,
    is_head_request: bool,
) -> SourceResult<(BodyFraming, bool)> {
    let mut connection_close = false;
    let mut connection_keep_alive = false;
    for raw in head.header_values("connection") {
        if let Ok(value) = std::str::from_utf8(raw) {
            for token in value.split(',') {
                let token = token.trim();
                if token.eq_ignore_ascii_case("close") {
                    connection_close = true;
                } else if token.eq_ignore_ascii_case("keep-alive") {
                    connection_keep_alive = true;
                }
            }
        }
    }
    let mut keep_alive = match version {
        1 => !connection_close,
        0 => connection_keep_alive && !connection_close,
        _ => false,
    };

    let has_transfer_encoding = head.header_values("transfer-encoding").next().is_some();
    let has_content_length = head.header_values("content-length").next().is_some();

    if is_head_request || matches!(head.status, 204 | 304) || (100..200).contains(&head.status) {
        return Ok((BodyFraming::Empty, keep_alive));
    }

    if has_transfer_encoding {
        if has_content_length {
            return Err(SourceError::Protocol(
                "HTTP response contains both Transfer-Encoding and Content-Length".into(),
            ));
        }
        let mut codings = Vec::new();
        for raw in head.header_values("transfer-encoding") {
            let value = std::str::from_utf8(raw).map_err(|_| {
                SourceError::Protocol("HTTP response has non-UTF8 Transfer-Encoding".into())
            })?;
            for token in value.split(',') {
                let token = token.trim();
                if !token.is_empty() {
                    codings.push(token);
                }
            }
        }
        if codings.len() == 1 && codings[0].eq_ignore_ascii_case("chunked") {
            return Ok((BodyFraming::Chunked, keep_alive));
        }
        return Err(SourceError::Protocol(
            "HTTP response uses an unsupported Transfer-Encoding".into(),
        ));
    }

    if has_content_length {
        let mut agreed: Option<u64> = None;
        for raw in head.header_values("content-length") {
            let value = std::str::from_utf8(raw)
                .map_err(|_| SourceError::Protocol("invalid Content-Length".into()))?;
            for part in value.split(',') {
                let parsed = part
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| SourceError::Protocol("invalid Content-Length".into()))?;
                if let Some(prev) = agreed {
                    if prev != parsed {
                        return Err(SourceError::Protocol(
                            "conflicting Content-Length headers".into(),
                        ));
                    }
                } else {
                    agreed = Some(parsed);
                }
            }
        }
        let length =
            agreed.ok_or_else(|| SourceError::Protocol("invalid Content-Length".into()))?;
        return Ok((BodyFraming::ContentLength(length), keep_alive));
    }

    keep_alive = false;
    Ok((BodyFraming::UntilEof, keep_alive))
}

fn sanitize_transport_io_error(error: io::Error) -> SourceError {
    // Never include URLs, query parameters, or credentials in error diagnostics.
    SourceError::Protocol(format!("HTTP request failed ({})", error.kind()))
}

/// Validate a header value according to RFC 7230 field-value rules (no CR/LF or NUL).
pub(crate) fn validate_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte == b'\t' || (0x20..=0x7e).contains(&byte))
}

/// Reusable bounded JSON HTTP/1.1 (+ TLS) POST client over the same direct
/// transport (no redirects, no ambient proxies, never logs URLs in errors).
#[derive(Clone, Debug)]
pub struct HttpJsonClient {
    transport: OriginTransport,
    request_target: String,
}

impl HttpJsonClient {
    pub fn new(
        url: &Url,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> SourceResult<Self> {
        if !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.host_str().is_none()
        {
            return Err(SourceError::Protocol(
                "HTTP JSON endpoint must be an http(s) URL without credentials or a fragment"
                    .into(),
            ));
        }
        let transport = OriginTransport::new(url, connect_timeout, request_timeout)?;
        let mut request_target = url.path().to_owned();
        if request_target.is_empty() {
            request_target.push('/');
        }
        if let Some(query) = url.query() {
            request_target.push('?');
            request_target.push_str(query);
        }
        Ok(Self {
            transport,
            request_target,
        })
    }

    /// Send one `application/json` POST request without following redirects and
    /// return `(status_code, response_body)` capped at `max_response_bytes`.
    pub fn post_json_bounded(
        &self,
        body: &[u8],
        max_response_bytes: usize,
    ) -> SourceResult<(u16, Vec<u8>)> {
        let mut response = self.transport.send_request(
            "POST",
            &self.request_target,
            None,
            &[("Content-Type", "application/json")],
            Some(body),
        )?;
        let status = response.head.status;
        if !(200..300).contains(&status) {
            return Ok((status, Vec::new()));
        }
        let bytes = response.read_bounded_to_vec(max_response_bytes)?;
        Ok((status, bytes))
    }

    /// Send an HTTP/1.1 request to `request_target` over the pooled origin
    /// transport with optional `Authorization` and extra headers, returning
    /// `(status_code, response_body)` capped at `max_response_bytes`.
    pub fn send_bounded(
        &self,
        method: &str,
        request_target: &str,
        authorization: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: Option<&[u8]>,
        max_response_bytes: usize,
    ) -> SourceResult<(u16, Vec<u8>)> {
        let mut response = self.transport.send_request(
            method,
            request_target,
            authorization,
            extra_headers,
            body,
        )?;
        let status = response.head.status;
        let bytes = response.read_bounded_to_vec(max_response_bytes)?;
        Ok((status, bytes))
    }
}
