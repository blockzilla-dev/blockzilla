//! Native Rust TLS 1.2/1.3 + HTTP/2 + Cloudflare Authenticated Origin Pulls (mTLS) server.
//!
//! Eliminates `nginx` and `cloudflared` from the hot RPC origin path: `nbg1` forwards packets
//! via pure kernel `nftables` DNAT over WireGuard `wg0` straight into this `rustls` acceptor.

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
use tokio::{net::TcpListener, sync::Notify};
use tokio_rustls::TlsAcceptor;
use tower::Service;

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
            roots.add(cert).context("add mTLS client CA to RootCertStore")?;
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
    let mut http = AutoHttpBuilder::new(TokioExecutor::new());
    http.http1()
        .keep_alive(true)
        .timer(hyper_util::rt::TokioTimer::new());
    http.http2()
        .max_concurrent_streams(1024)
        .keep_alive_interval(Some(Duration::from_secs(20)))
        .keep_alive_timeout(Duration::from_secs(20))
        .timer(hyper_util::rt::TokioTimer::new());
    let http = Arc::new(http);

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
        let _ = stream.set_nodelay(true);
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
