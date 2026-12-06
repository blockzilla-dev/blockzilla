use crate::{frame::Chunk, source::bounded_file, store::Store};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    body::Body,
    extract::{Path, Query, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use bytes::Bytes;
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder,
    service::TowerToHyperService,
};
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use serde::Deserialize;
use serde_json::json;
use std::{
    future::Future,
    io,
    net::SocketAddr,
    path::PathBuf,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpListener,
    sync::Semaphore,
};

#[derive(Clone)]
pub struct Api {
    pub store: Arc<Store>,
    pub token: Arc<String>,
    pub cors: Option<String>,
    pub requests: Arc<Semaphore>,
    pub allow_query_api_key: bool,
    pub public_blockhashes: bool,
    pub public_requests: Arc<Semaphore>,
    pub banks: Option<crate::bank_server::BankApi>,
    pub bank_only: bool,
}
#[derive(Clone, Default)]
pub struct Tls {
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub client_ca: Option<PathBuf>,
}

fn key_matches(value: &str, token: &str) -> bool {
    if value.len() != token.len() {
        return false;
    }
    value
        .bytes()
        .zip(token.bytes())
        .fold(0u8, |d, (a, b)| d | (a ^ b))
        == 0
}
#[derive(Default, Deserialize)]
struct Credential {
    api_key: Option<String>,
}
fn authorized(req: &Request, api: &Api) -> bool {
    // Parse once before handlers. Duplicate api_key fields fail closed, and an
    // invalid header cannot fall back to a valid URL credential.
    if req.uri().query().is_some_and(|q| q.len() > 4096) {
        return false;
    }
    let Ok(Query(p)) = Query::<Credential>::try_from_uri(req.uri()) else {
        return false;
    };
    if req.uri().path().starts_with("/v2/banks") && p.api_key.is_some() {
        return false;
    }
    if p.api_key.is_some() && !api.allow_query_api_key {
        return false;
    }
    if let Some(h) = req.headers().get(header::AUTHORIZATION) {
        return req.headers().get_all(header::AUTHORIZATION).iter().count() == 1
            && h.to_str()
                .ok()
                .and_then(|s| s.strip_prefix("Bearer "))
                .is_some_and(|value| {
                    key_matches(value, &api.token)
                        && p.api_key
                            .as_deref()
                            .is_none_or(|key| key_matches(key, &api.token))
                });
    }
    p.api_key
        .as_deref()
        .is_some_and(|key| key_matches(key, &api.token))
}
async fn access(State(api): State<Api>, req: Request, next: Next) -> Response {
    let public_route = match req.uri().path() {
        "/v1/blockhashes" | "/demo" | "/demo.js" | "/demo.css" => api.public_blockhashes,
        "/v2/blockhashes" | "/v2/landed-blocks" => api
            .banks
            .as_ref()
            .is_some_and(|banks| !banks.origin && banks.public_views.is_some()),
        _ => false,
    };
    let public = public_route
        && matches!(
            *req.method(),
            axum::http::Method::GET | axum::http::Method::OPTIONS
        );
    let mut r = access_inner(api, req, next, public).await;
    r.headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    r.headers_mut()
        .insert("x-accel-buffering", "no".parse().unwrap());
    r.headers_mut()
        .insert("x-content-type-options", "nosniff".parse().unwrap());
    r.headers_mut()
        .insert("referrer-policy", "no-referrer".parse().unwrap());
    if public {
        r.headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*".parse().unwrap());
        r.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            "GET, OPTIONS".parse().unwrap(),
        );
        r.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            "Last-Event-ID".parse().unwrap(),
        );
    }
    r
}
async fn access_inner(api: Api, req: Request, next: Next, public: bool) -> Response {
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    if !public
        && origin
            .as_ref()
            .is_some_and(|o| api.cors.as_ref() != Some(o))
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    if req.method() == axum::http::Method::OPTIONS {
        let mut r = StatusCode::NO_CONTENT.into_response();
        cors(&mut r, origin.as_deref());
        return r;
    }
    if !public && !authorized(&req, &api) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"unauthorized"})),
        )
            .into_response();
    }
    let budget = if public {
        &api.public_requests
    } else {
        &api.requests
    };
    let Ok(permit) = budget.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let r = next.run(req).await;
    let (parts, body) = r.into_parts();
    let output = async_stream::stream! {
        let _permit=permit;
        use futures_util::StreamExt;
        let mut input=body.into_data_stream();
        while let Some(b)=input.next().await {yield b.map_err(std::io::Error::other);}
    };
    let mut r = Response::from_parts(parts, Body::from_stream(output));
    if !public {
        cors(&mut r, origin.as_deref());
    }
    r
}
fn cors(r: &mut Response, origin: Option<&str>) {
    if let Some(o) = origin {
        r.headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, o.parse().unwrap());
        r.headers_mut()
            .insert(header::VARY, "Origin".parse().unwrap());
        r.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            "GET, POST, OPTIONS".parse().unwrap(),
        );
        r.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            "Authorization, Content-Type, Last-Event-ID"
                .parse()
                .unwrap(),
        );
        r.headers_mut().insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            "X-Blockzilla-Start-Cursor, ETag".parse().unwrap(),
        );
    }
}
pub fn router(api: Api) -> Router {
    let mut routes = if api.bank_only {
        Router::new()
    } else {
        Router::new()
            .route("/v1/head", get(head))
            .route("/v1/blocks", get(binary))
            .route("/v1/events", get(events))
            .route("/v1/chunks/{id}", get(chunk))
    };
    if let Some(banks) = &api.banks {
        routes = routes.merge(crate::bank_server::routes(
            banks.origin,
            banks.public_views.is_some(),
        ));
    }
    if api.public_blockhashes {
        routes = routes
            .route("/v1/blockhashes", get(blockhashes))
            .route("/demo", get(demo))
            .route("/demo.js", get(demo_script))
            .route("/demo.css", get(demo_style));
    }
    routes
        .layer(middleware::from_fn_with_state(api.clone(), access))
        .with_state(api)
}
async fn head(State(api): State<Api>) -> Json<serde_json::Value> {
    Json(api.store.head())
}
async fn demo() -> Response {
    let mut r = Html(include_str!("../demo.html")).into_response();
    r.headers_mut().insert("content-security-policy",
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'".parse().unwrap());
    r
}
async fn demo_script() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("../demo.js"),
    )
}
async fn demo_style() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("../demo.css"),
    )
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Position {
    after: Option<String>,
    #[serde(rename = "api_key")]
    _api_key: Option<String>,
}
fn position(api: &Api, p: Position, headers: &HeaderMap) -> Result<String> {
    let header = headers
        .get("last-event-id")
        .map(|v| v.to_str())
        .transpose()?;
    ensure!(
        p.after.as_ref().zip(header).is_none_or(|(a, b)| a == b),
        "conflicting_cursor"
    );
    let after = p
        .after
        .or_else(|| header.map(str::to_owned))
        .unwrap_or_else(|| api.store.latest());
    ensure!(after.len() <= 240, "invalid_cursor");
    api.store.after(&after)?;
    Ok(after)
}
fn replay_error(api: &Api, e: anyhow::Error) -> Response {
    let msg = e.to_string();
    let status = if msg == "replay_unavailable" {
        StatusCode::GONE
    } else {
        StatusCode::BAD_REQUEST
    };
    (status, Json(json!({"error":msg,"head":api.store.head()}))).into_response()
}
// Subscribe before checking state: a publish between the check and await cannot be lost.
async fn next_chunk(api: &Api, cursor: &str) -> Result<Option<Arc<Chunk>>> {
    let notified = api.store.notify.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    if let Some(c) = api.store.after(cursor)? {
        return Ok(Some(c));
    }
    let head = api.store.head();
    ensure!(head["state"] != "FAILED", "source_failed");
    let _ = tokio::time::timeout(Duration::from_secs(10), notified).await;
    Ok(None)
}
async fn binary(State(api): State<Api>, Query(p): Query<Position>, headers: HeaderMap) -> Response {
    let mut after = match position(&api, p, &headers) {
        Ok(p) => p,
        Err(e) => return replay_error(&api, e),
    };
    let start = after.clone();
    let stream = async_stream::stream! {
        loop {
            match next_chunk(&api,&after).await {
                Ok(Some(c))=>{
                    after=c.cursor.clone(); yield Ok::<_,std::io::Error>(c.wire.clone());
                    // Hold the shared chunk until the HTTP consumer polls the next item.
                    drop(c);
                }
                Ok(None)=>{},
                Err(e)=>{yield Err(std::io::Error::other(e));break;},
            }
        }
    };
    let mut r = Body::from_stream(stream).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/vnd.blockzilla.stream.v1".parse().unwrap(),
    );
    r.headers_mut()
        .insert("x-blockzilla-start-cursor", start.parse().unwrap());
    r
}
async fn events(State(api): State<Api>, Query(p): Query<Position>, headers: HeaderMap) -> Response {
    let mut after = match position(&api, p, &headers) {
        Ok(p) => p,
        Err(e) => return replay_error(&api, e),
    };
    let stream = async_stream::stream! {
        loop {
            match next_chunk(&api,&after).await {
                Ok(Some(c))=>{
                    let notice=json!({"cursor":c.cursor,"sha256":c.digest,"bytes":c.wire.len(),"start_slot":c.first_slot,"end_slot":c.last_slot,"url":format!("/v1/chunks/{}",c.digest)});
                    after=c.cursor.clone();
                    yield Ok::<Bytes,std::io::Error>(format!("id: {}\nevent: chunk\ndata: {}\n\n",c.cursor,notice).into());
                }
                Ok(None)=>{yield Ok(format!("event: status\ndata: {}\n\n",api.store.head()).into());}
                Err(e)=>{yield Ok(format!("event: gap\ndata: {}\n\n",json!({"error":e.to_string(),"head":api.store.head()})).into());break;}
            }
        }
    };
    let mut r = Body::from_stream(stream).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        "text/event-stream; charset=utf-8".parse().unwrap(),
    );
    r
}
fn public_head(api: &Api) -> serde_json::Value {
    let h = api.store.head();
    json!({"state":h["state"],"stale":h["stale"],"last_slot":h["last_slot"],"event_sequence":h["event_sequence"]})
}
fn blockhash_notice(c: &Chunk) -> Result<Bytes> {
    let e = c
        .envelope
        .event
        .as_ref()
        .context("processed_feed_required")?;
    // All clients share these encoded bytes. No transaction decode, signature
    // export, or additional validator read is needed for this metadata view.
    Ok(c.blockhash_notice
        .get_or_init(|| {
            // The SSE envelope already carries the event kind and resume ID.
            // Controls refer to a published block; repeat no parent metadata.
            let mut notice = json!({"slot":e.bank.slot,
                "blockhash":bs58::encode(e.bank.blockhash).into_string()});
            if e.kind == "block" {
                notice["parent_blockhash"] =
                    bs58::encode(e.bank.parent_blockhash).into_string().into();
            }
            format!("id: {}\nevent: {}\ndata: {}\n\n", c.cursor, e.kind, notice).into()
        })
        .clone())
}
async fn blockhashes(
    State(api): State<Api>,
    Query(p): Query<Position>,
    headers: HeaderMap,
) -> Response {
    if api.store.head()["profile"] != crate::frame::PROCESSED {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"processed_feed_required"})),
        )
            .into_response();
    }
    let mut after = match position(&api, p, &headers) {
        Ok(p) => p,
        Err(e) => {
            let unavailable = e.to_string() == "replay_unavailable";
            return (if unavailable {StatusCode::GONE} else {StatusCode::BAD_REQUEST},
                Json(json!({"error":if unavailable {"replay_unavailable"} else {"invalid_cursor"},"head":public_head(&api)}))).into_response();
        }
    };
    let stream = async_stream::stream! {
        yield Ok::<Bytes,std::io::Error>(Bytes::from_static(b": Blockzilla blockhash stream\n\n"));
        loop {
            match next_chunk(&api,&after).await {
                Ok(Some(c))=>{
                    let notice=blockhash_notice(&c);
                    after=c.cursor.clone();
                    // A slow metadata reader must not keep a full block alive.
                    drop(c);
                    match notice {
                        Ok(b)=>yield Ok(b),
                        Err(_)=>{yield Ok(Bytes::from_static(b"event: gap\ndata: {\"error\":\"processed_feed_required\"}\n\n"));break;}
                    }
                }
                Ok(None)=>yield Ok(format!("event: status\ndata: {}\n\n",public_head(&api)).into()),
                Err(e)=>{
                    let error=if e.to_string()=="replay_unavailable" {"replay_unavailable"} else {"source_failed"};
                    yield Ok(format!("event: gap\ndata: {}\n\n",json!({"error":error,"head":public_head(&api)})).into());break;
                }
            }
        }
    };
    let mut r = Body::from_stream(stream).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        "text/event-stream; charset=utf-8".parse().unwrap(),
    );
    r
}
async fn chunk(State(api): State<Api>, Path(id): Path<String>) -> Response {
    if id.len() != 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(c) = api.store.chunk(&id) else {
        return (
            StatusCode::GONE,
            Json(json!({"error":"replay_unavailable","head":api.store.head()})),
        )
            .into_response();
    };
    let len = c.wire.len();
    let sha = c.digest.clone();
    let stream = async_stream::stream! {yield Ok::<_,std::io::Error>(c.wire.clone());drop(c);};
    let mut r = Body::from_stream(stream).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/vnd.blockzilla.stream.v1".parse().unwrap(),
    );
    r.headers_mut()
        .insert(header::CONTENT_LENGTH, len.to_string().parse().unwrap());
    r.headers_mut()
        .insert(header::ETAG, format!("\"{sha}\"").parse().unwrap());
    r
}
fn tls_config(tls: &Tls, origin: bool) -> Result<Option<Arc<ServerConfig>>> {
    let (Some(cert), Some(key)) = (&tls.cert, &tls.key) else {
        ensure!(
            tls.cert.is_none() && tls.key.is_none() && tls.client_ca.is_none(),
            "incomplete_tls_config"
        );
        return Ok(None);
    };
    let certs = CertificateDer::pem_slice_iter(&bounded_file(cert, 65536)?)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(&bounded_file(key, 65536)?)?;
    let builder = ServerConfig::builder();
    let mut config = if let Some(ca) = &tls.client_ca {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(&bounded_file(ca, 65536)?) {
            roots.add(cert?)?;
        }
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots)).build()?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)?
    } else {
        ensure!(!origin, "origin_tls_requires_client_ca");
        builder.with_no_client_auth().with_single_cert(certs, key)?
    };
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config.max_early_data_size = 0;
    Ok(Some(Arc::new(config)))
}

/// Bound silent or blocked connections without limiting an active stream's age.
struct IdleIo<I> {
    io: I,
    timeout: Duration,
    deadline: Pin<Box<tokio::time::Sleep>>,
}
impl<I> IdleIo<I> {
    fn new(io: I, timeout: Duration) -> Self {
        Self {
            io,
            timeout,
            deadline: Box::pin(tokio::time::sleep(timeout)),
        }
    }
    fn check_idle(&mut self, cx: &mut TaskContext<'_>) -> io::Result<()> {
        if self.deadline.as_mut().poll(cx).is_ready() {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "connection_idle_timeout",
            ))
        } else {
            Ok(())
        }
    }
    fn progress(&mut self) {
        self.deadline
            .as_mut()
            .reset(tokio::time::Instant::now() + self.timeout);
    }
}
impl<I: AsyncRead + Unpin> AsyncRead for IdleIo<I> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_idle(cx)?;
        let before = buf.filled().len();
        let result = Pin::new(&mut this.io).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            this.progress();
        }
        result
    }
}
impl<I: AsyncWrite + Unpin> AsyncWrite for IdleIo<I> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.check_idle(cx)?;
        let result = Pin::new(&mut this.io).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            this.progress();
        }
        result
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.check_idle(cx)?;
        let result = Pin::new(&mut this.io).poll_write_vectored(cx, bufs);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            this.progress();
        }
        result
    }
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_idle(cx)?;
        Pin::new(&mut this.io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_idle(cx)?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}
async fn http_connection<I>(io: I, app: Router, idle: Duration)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut b = Builder::new(TokioExecutor::new());
    b.http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(5))
        .max_buf_size(64 * 1024);
    b.http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(32)
        .max_send_buf_size(64 * 1024);
    let service = TowerToHyperService::new(app);
    let _ = b
        .serve_connection(TokioIo::new(IdleIo::new(io, idle)), service)
        .await;
}
pub async fn serve(bind: SocketAddr, api: Api, tls: Tls, origin: bool) -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let tls = tls_config(&tls, origin)?;
    ensure!(
        bind.ip().is_loopback() || tls.is_some(),
        "non_loopback_requires_tls"
    );
    let listener = TcpListener::bind(bind)
        .await
        .context("bind stream service")?;
    let connections = Arc::new(Semaphore::new(64));
    let app = router(api);
    eprintln!("stream listening on {bind}; tls={}", tls.is_some());
    loop {
        let (socket, _) = listener.accept().await?;
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            drop(socket);
            continue;
        };
        socket.set_nodelay(true)?;
        let app = app.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(config) = tls {
                if let Ok(Ok(s)) = tokio::time::timeout(
                    Duration::from_secs(5),
                    tokio_rustls::TlsAcceptor::from(config).accept(socket),
                )
                .await
                {
                    http_connection(s, app, Duration::from_secs(300)).await;
                }
            } else {
                http_connection(socket, app, Duration::from_secs(300)).await;
            }
        });
    }
}

#[cfg(unix)]
struct SocketOwner {
    path: PathBuf,
    device: u64,
    inode: u64,
    _lock: std::fs::File,
}
#[cfg(unix)]
impl Drop for SocketOwner {
    fn drop(&mut self) {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if let Ok(metadata) = std::fs::symlink_metadata(&self.path)
            && metadata.file_type().is_socket()
            && metadata.dev() == self.device
            && metadata.ino() == self.inode
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(unix)]
async fn private_listener(
    path: &std::path::Path,
) -> Result<(tokio::net::UnixListener, SocketOwner)> {
    use std::os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    };
    use std::path::Component;
    ensure!(
        path.is_absolute() && path.as_os_str().as_bytes().len() <= 100,
        "invalid_private_socket_path"
    );
    let parent = path.parent().context("private_socket_has_no_parent")?;
    let mut checked = PathBuf::new();
    for component in parent.components() {
        ensure!(
            matches!(component, Component::RootDir | Component::Normal(_)),
            "unsafe_private_socket_path"
        );
        checked.push(component.as_os_str());
        ensure!(
            !std::fs::symlink_metadata(&checked)?
                .file_type()
                .is_symlink(),
            "symlink_in_private_socket_path"
        );
    }
    let uid = unsafe { libc::geteuid() };
    let metadata = std::fs::symlink_metadata(parent)?;
    ensure!(
        metadata.is_dir() && metadata.uid() == uid && metadata.mode() & 0o077 == 0,
        "private_socket_parent_requires_owned_0700_directory"
    );
    let lock_path = path.with_extension("sock.lock");
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)?;
    let metadata = lock.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.nlink() == 1
            && metadata.uid() == uid
            && metadata.mode() & 0o077 == 0,
        "unsafe_private_socket_lock"
    );
    ensure!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "private_socket_already_owned"
    );
    match std::fs::symlink_metadata(path) {
        Ok(before) => {
            ensure!(
                before.file_type().is_socket() && before.uid() == uid && before.mode() & 0o077 == 0,
                "unsafe_existing_private_socket"
            );
            match tokio::time::timeout(
                Duration::from_millis(500),
                tokio::net::UnixStream::connect(path),
            )
            .await
            {
                Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused => {}
                _ => anyhow::bail!("private_socket_active_or_unproven"),
            }
            let after = std::fs::symlink_metadata(path)?;
            ensure!(
                after.file_type().is_socket()
                    && before.dev() == after.dev()
                    && before.ino() == after.ino(),
                "private_socket_changed_during_recovery"
            );
            std::fs::remove_file(path)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let listener = tokio::net::UnixListener::bind(path).context("bind private stream socket")?;
    let metadata = std::fs::symlink_metadata(path)?;
    ensure!(
        metadata.file_type().is_socket() && metadata.uid() == uid,
        "unsafe_bound_private_socket"
    );
    let owner = SocketOwner {
        path: path.into(),
        device: metadata.dev(),
        inode: metadata.ino(),
        _lock: lock,
    };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    let metadata = std::fs::symlink_metadata(path)?;
    ensure!(
        metadata.file_type().is_socket()
            && metadata.uid() == uid
            && metadata.mode() & 0o077 == 0
            && metadata.dev() == owner.device
            && metadata.ino() == owner.inode,
        "unsafe_bound_private_socket"
    );
    Ok((listener, owner))
}

/// The same authenticated HTTP/SSE router on a private local transport. TCP
/// binding and TLS policy remain in `serve` and are not changed by this path.
#[cfg(unix)]
pub async fn serve_unix(path: PathBuf, api: Api) -> Result<()> {
    let (listener, _owner) = private_listener(&path).await?;
    let connections = Arc::new(Semaphore::new(64));
    let app = router(api);
    loop {
        let (socket, _) = listener.accept().await?;
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            drop(socket);
            continue;
        };
        let app = app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            http_connection(socket, app, Duration::from_secs(300)).await;
        });
    }
}
#[cfg(not(unix))]
pub async fn serve_unix(_path: PathBuf, _api: Api) -> Result<()> {
    anyhow::bail!("unix_socket_transport_not_supported")
}
