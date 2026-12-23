//! Native Rust TLS 1.2/1.3 + HTTP/2 + Cloudflare Authenticated Origin Pulls (mTLS) server.
//!
//! Lets the resolver terminate TLS itself, so the hot RPC origin path needs no separate
//! `nginx` or `cloudflared` process.

use anyhow::{Context, Result, ensure};
use axum::Router;
use hyper::body::Incoming;
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as AutoHttpBuilder,
};
use rustls::{RootCertStore, ServerConfig, server::WebPkiClientVerifier};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Notify,
};
use tokio_rustls::TlsAcceptor;
use tower::Service;

/// Build a tuned HTTP/1.1 + HTTP/2 auto server builder sized for 160+ KiB `BZV3RES2` payloads.
/// Hyper's default 65 KiB stream window forces 2–3 extra `WINDOW_UPDATE` RTTs per response;
/// 4 MiB stream / 32 MiB connection windows + 64 KiB frames allow full responses in 1 burst.
fn build_tuned_http() -> Arc<AutoHttpBuilder<TokioExecutor>> {
    let mut http = AutoHttpBuilder::new(TokioExecutor::new());
    http.http1()
        .keep_alive(true)
        .writev(true)
        .timer(hyper_util::rt::TokioTimer::new());
    http.http2()
        .adaptive_window(true)
        .initial_stream_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(32 * 1024 * 1024)
        .max_frame_size(65_536)
        .max_concurrent_streams(1024)
        .keep_alive_interval(Some(Duration::from_secs(20)))
        .keep_alive_timeout(Duration::from_secs(20))
        .timer(hyper_util::rt::TokioTimer::new());
    Arc::new(http)
}

#[inline]
pub fn set_tcp_low_latency(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let one: libc::c_int = 1;
        unsafe {
            let _ = libc::setsockopt(
                stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_QUICKACK,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

pub fn build_tls_acceptor(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: Option<&Path>,
) -> Result<TlsAcceptor> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .with_context(|| format!("open TLS cert {}", cert_path.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("parse TLS cert PEM {}", cert_path.display()))?;
    ensure!(
        !certs.is_empty(),
        "TLS cert file {} contains no certificates",
        cert_path.display()
    );
    let key = PrivateKeyDer::from_pem_file(key_path)
        .with_context(|| format!("load TLS private key {}", key_path.display()))?;

    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .context("configure TLS protocol versions")?;

    let mut config = if let Some(ca_path) = client_ca_path {
        let mut roots = RootCertStore::empty();
        let mut added = 0usize;
        for cert in CertificateDer::pem_file_iter(ca_path)
            .with_context(|| format!("open mTLS client CA {}", ca_path.display()))?
        {
            let cert =
                cert.with_context(|| format!("parse mTLS client CA PEM {}", ca_path.display()))?;
            roots
                .add(cert)
                .context("add mTLS client CA to RootCertStore")?;
            added += 1;
        }
        ensure!(
            added > 0,
            "mTLS client CA file {} contains no certificates",
            ca_path.display()
        );
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .context("build mTLS WebPkiClientVerifier")?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .context("configure mTLS ServerConfig")?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("configure TLS ServerConfig")?
    };

    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Serve an Axum `Router` over TLS 1.2/1.3 (HTTP/2 + HTTP/1.1) with graceful shutdown.
pub async fn serve_tls_router(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: Router,
    shutdown: Arc<Notify>,
) -> Result<()> {
    let http = build_tuned_http();

    loop {
        let accepted = tokio::select! {
            _ = shutdown.notified() => break,
            res = listener.accept() => res,
        };
        let (stream, _peer) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                eprintln!("TLS listener accept error: {err}");
                tokio::time::sleep(Duration::from_millis(5)).await;
                continue;
            }
        };
        set_tcp_low_latency(&stream);
        let acceptor = acceptor.clone();
        let app = app.clone();
        let http = Arc::clone(&http);
        tokio::spawn(async move {
            let tls_stream = match tokio::time::timeout(
                Duration::from_secs(10),
                acceptor.accept(stream),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(_)) | Err(_) => return,
            };
            let io = TokioIo::new(tls_stream);
            let hyper_svc = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                let mut svc = app.clone();
                async move {
                    let req = req.map(axum::body::Body::new);
                    svc.call(req).await
                }
            });
            let _ = http.serve_connection_with_upgrades(io, hyper_svc).await;
        });
    }
    Ok(())
}

/// Serve an Axum `Router` over plaintext TCP (HTTP/2 h2c + HTTP/1.1) with tuned flow-control
/// windows, `TCP_NODELAY`, and Linux `TCP_QUICKACK`.
pub async fn serve_http_router(
    listener: TcpListener,
    app: Router,
    shutdown: Arc<Notify>,
) -> Result<()> {
    let http = build_tuned_http();

    loop {
        let accepted = tokio::select! {
            _ = shutdown.notified() => break,
            res = listener.accept() => res,
        };
        let (stream, _peer) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                eprintln!("HTTP listener accept error: {err}");
                tokio::time::sleep(Duration::from_millis(5)).await;
                continue;
            }
        };
        set_tcp_low_latency(&stream);
        let app = app.clone();
        let http = Arc::clone(&http);
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let hyper_svc = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                let mut svc = app.clone();
                async move {
                    let req = req.map(axum::body::Body::new);
                    svc.call(req).await
                }
            });
            let _ = http.serve_connection_with_upgrades(io, hyper_svc).await;
        });
    }
    Ok(())
}

/// Serve an Axum `Router` over a local Unix Domain Socket (`--unix-listen`), bypassing loopback
/// TCP/IP stack overhead completely for co-located services on `bz-2`.
#[cfg(unix)]
pub async fn serve_unix_router(
    listener: tokio::net::UnixListener,
    app: Router,
    shutdown: Arc<Notify>,
) -> Result<()> {
    let http = build_tuned_http();

    loop {
        let accepted = tokio::select! {
            _ = shutdown.notified() => break,
            res = listener.accept() => res,
        };
        let (stream, _peer) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                eprintln!("Unix socket accept error: {err}");
                tokio::time::sleep(Duration::from_millis(5)).await;
                continue;
            }
        };
        let app = app.clone();
        let http = Arc::clone(&http);
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let hyper_svc = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                let mut svc = app.clone();
                async move {
                    let req = req.map(axum::body::Body::new);
                    svc.call(req).await
                }
            });
            let _ = http.serve_connection_with_upgrades(io, hyper_svc).await;
        });
    }
    Ok(())
}
