#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use anyhow::{Context, Result, bail, ensure};
use blockzilla_resolution_service::{
    catalog::{
        Catalog, CatalogOptions, DEFAULT_IO_THREADS, DEFAULT_REGISTRY_PREFIX_CACHE_MIB,
        StartupVerify,
    },
    http,
    recent::RecentClient,
    tls::{build_tls_acceptor, serve_http_router, serve_tls_router, serve_unix_router},
};
use clap::{Parser, ValueEnum};
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
};

#[derive(Clone, Copy, ValueEnum)]
enum StartupVerifyArg {
    Sha256,
    Metadata,
}

#[derive(Parser)]
struct Args {
    #[arg(long)]
    mirror_root: PathBuf,
    /// Optional explicit catalog manifest. When omitted, scans `--mirror-root`
    /// directly for `epoch-*` directories and discovers newly added epochs live.
    #[arg(long)]
    catalog: Option<PathBuf>,
    /// Archive prefix used when `--catalog` is omitted (e.g. `compact-v3`).
    #[arg(long)]
    source_prefix: Option<String>,
    /// Resolution generation string used when `--catalog` is omitted.
    #[arg(long)]
    generation: Option<String>,
    #[arg(long)]
    token_file: PathBuf,
    #[arg(long, default_value = "127.0.0.1:8766")]
    listen: SocketAddr,
    /// Optional second bind address strictly on a private (RFC1918 / ULA) interface
    /// (e.g. `10.0.0.1:8766`) for a reverse proxy in the same private network.
    #[arg(long)]
    wg_listen: Option<SocketAddr>,
    /// Optional public bind address strictly protected by mutual TLS (e.g. Cloudflare
    /// Authenticated Origin Pulls on `203.0.113.10:443`). Refuses to start unless
    /// `--wg-tls-cert`, `--wg-tls-key`, and `--wg-tls-client-ca` are ALL set.
    #[arg(long)]
    public_tls_listen: Option<SocketAddr>,
    /// Optional TLS certificate chain PEM for `--wg-listen` / `--public-tls-listen` (native rustls HTTP/2 + HTTP/1.1).
    #[arg(long)]
    wg_tls_cert: Option<PathBuf>,
    /// Optional TLS private key PEM for `--wg-listen` / `--public-tls-listen`.
    #[arg(long)]
    wg_tls_key: Option<PathBuf>,
    /// Optional client CA PEM for mTLS (required by `--public-tls-listen`; e.g. Cloudflare Authenticated Origin Pulls CA).
    #[arg(long)]
    wg_tls_client_ca: Option<PathBuf>,
    #[arg(long, default_value_t = 0)]
    cache_mib: usize,
    #[arg(long, default_value_t = 16)]
    max_concurrent: usize,
    /// Startup index verification mode (`sha256` or `metadata`).
    #[arg(long, value_enum, default_value_t = StartupVerifyArg::Sha256)]
    startup_verify: StartupVerifyArg,
    /// Bounded LRU RAM budget (MiB) for fallback non-mmap prefix caching (`0` = disabled).
    #[arg(long, default_value_t = DEFAULT_REGISTRY_PREFIX_CACHE_MIB)]
    registry_prefix_cache_mib: usize,
    /// Persistent I/O worker threads for fallback non-mmap `pread`s (`0` = serial inline).
    #[arg(long, default_value_t = DEFAULT_IO_THREADS)]
    io_threads: usize,
    /// Read original retained frames through the existing read-only BankSource.
    #[arg(long)]
    recent_config: Option<PathBuf>,
    /// Notify the background index importer about an epoch absent from the catalog.
    #[arg(long)]
    archive_miss_dir: Option<PathBuf>,
    /// Asynchronously pre-warm `mmap`ped epoch metadata into OS page cache (`MADV_WILLNEED`)
    /// on a background thread at startup. Combine with `--prewarm-mmap-mib` to also warm
    /// full `frame0.zstd` bodies and `registry.bin` tails up to a RAM budget.
    #[arg(long, default_value_t = false)]
    prewarm_mmap: bool,
    /// Optional RAM budget (MiB) for `--prewarm-mmap` to additionally fault `frame0.zstd`
    /// bodies and `registry.bin` tails (newest epochs first). `0` keeps metadata-only prewarm.
    #[arg(long, default_value_t = 0)]
    prewarm_mmap_mib: u64,
    /// Optional RAM budget (MiB) to copy hot mirror files (newest epochs first) into 2 MiB
    /// HugePage-backed anonymous read-only RAM (`MADV_HUGEPAGE` + `mlock`), permanently eliminating
    /// both `kswapd` page-cache evictions and 4 KiB dTLB misses. `0` disables anonymous pinning.
    #[arg(long, default_value_t = 0)]
    pin_ram_mib: u64,
    /// Optional Unix Domain Socket path for zero-TCP local callers (e.g. `/run/blockzilla/resolver.sock`).
    #[arg(long)]
    unix_listen: Option<PathBuf>,
}

fn is_private_or_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn bind_tuned_listener(addr: SocketAddr) -> Result<tokio::net::TcpListener> {
    let socket = match addr {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    #[cfg(unix)]
    let _ = socket.set_reuseport(true);
    let _ = socket.set_nodelay(true);
    socket.bind(addr)?;
    Ok(socket.listen(4096)?)
}

#[cfg(unix)]
fn bind_unix_listener(path: &std::path::Path) -> Result<tokio::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create parent dir for unix socket {}", path.display()))?;
    }
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    let listener = tokio::net::UnixListener::bind(path)
        .with_context(|| format!("bind unix socket {}", path.display()))?;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660));
    Ok(listener)
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    // Primary listener stays on loopback. Optional `--wg-listen` is strictly restricted to
    // RFC1918 / ULA WireGuard interfaces and never binds a public address.
    ensure!(
        args.listen.ip().is_loopback(),
        "listen must use a loopback address"
    );
    if let Some(wg_addr) = args.wg_listen {
        ensure!(
            is_private_or_loopback(wg_addr.ip()),
            "wg-listen must use a private/WireGuard or loopback address"
        );
    }
    if let Some(pub_addr) = args.public_tls_listen {
        ensure!(
            !pub_addr.ip().is_unspecified(),
            "--public-tls-listen must bind an explicit interface IP, not 0.0.0.0 or ::"
        );
        ensure!(
            args.wg_tls_cert.is_some()
                && args.wg_tls_key.is_some()
                && args.wg_tls_client_ca.is_some(),
            "--public-tls-listen strictly requires --wg-tls-cert, --wg-tls-key, and --wg-tls-client-ca (mTLS)"
        );
    }
    ensure!(
        args.cache_mib == 0,
        "result caching is disabled; --cache-mib must be 0"
    );
    ensure!(args.io_threads <= 128, "--io-threads must be at most 128");
    let token = std::fs::read_to_string(&args.token_file).context("read private token file")?;
    let verify = match args.startup_verify {
        StartupVerifyArg::Sha256 => StartupVerify::Sha256,
        StartupVerifyArg::Metadata => StartupVerify::Metadata,
    };
    let catalog = Arc::new(if let Some(catalog_path) = args.catalog.as_deref() {
        Catalog::load_with_options(
            &args.mirror_root,
            catalog_path,
            CatalogOptions {
                verify,
                registry_prefix_cache_bytes: args
                    .registry_prefix_cache_mib
                    .checked_mul(1024 * 1024)
                    .context("--registry-prefix-cache-mib overflows")?,
                io_threads: args.io_threads,
                use_mmap: true,
            },
        )?
    } else {
        let source_prefix = args
            .source_prefix
            .as_deref()
            .context("--source-prefix is required when --catalog is omitted")?;
        let generation = args
            .generation
            .as_deref()
            .context("--generation is required when --catalog is omitted")?;
        Catalog::load_from_mirror_dir(
            &args.mirror_root,
            source_prefix.to_owned(),
            generation.to_owned(),
        )?
    });
    let loaded_epochs = catalog.epoch_count();
    if args.pin_ram_mib > 0 {
        let pin_cat = Arc::clone(&catalog);
        let budget_bytes = args.pin_ram_mib.saturating_mul(1024 * 1024);
        std::thread::Builder::new()
            .name("ram-hugepage-pin".into())
            .spawn(move || {
                let t0 = std::time::Instant::now();
                let (pinned_bytes, locked_bytes) = pin_cat.pin_ram_with_budget(budget_bytes);
                eprintln!(
                    "pin-ram loaded {:.2} GiB into 2 MiB HugePage RAM (mlocked={:.2} GiB) in {:.1} ms (budget={} MiB)",
                    pinned_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                    locked_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                    t0.elapsed().as_secs_f64() * 1000.0,
                    args.pin_ram_mib,
                );
            })
            .ok();
    } else if args.prewarm_mmap || args.prewarm_mmap_mib > 0 {
        let prewarm_cat = Arc::clone(&catalog);
        let budget_bytes =
            (args.prewarm_mmap_mib > 0).then(|| args.prewarm_mmap_mib.saturating_mul(1024 * 1024));
        std::thread::Builder::new()
            .name("mmap-prewarm".into())
            .spawn(move || {
                let t0 = std::time::Instant::now();
                let bytes = prewarm_cat.prewarm_mmap_with_budget(budget_bytes);
                eprintln!(
                    "prewarm-mmap advised {:.2} GiB into OS page cache in {:.1} ms (budget={:?} MiB)",
                    bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                    t0.elapsed().as_secs_f64() * 1000.0,
                    args.prewarm_mmap_mib,
                );
            })
            .ok();
    }
    let recent = args
        .recent_config
        .as_deref()
        .map(RecentClient::load)
        .transpose()?;
    let app = http::router_with_archive_miss(
        catalog,
        token.trim_end(),
        args.cache_mib * 1024 * 1024,
        args.max_concurrent,
        recent.map(Arc::new),
        args.archive_miss_dir,
    )?;
    let listener = bind_tuned_listener(args.listen)?;
    let wg_listener = args
        .wg_listen
        .map(bind_tuned_listener)
        .transpose()
        .context("bind --wg-listen private WireGuard listener")?;
    let public_tls_listener = args
        .public_tls_listen
        .map(bind_tuned_listener)
        .transpose()
        .context("bind --public-tls-listen public mTLS listener")?;
    let unix_listener = args
        .unix_listen
        .as_deref()
        .map(bind_unix_listener)
        .transpose()
        .context("bind --unix-listen Unix domain socket")?;
    let tls_acceptor = match (&args.wg_tls_cert, &args.wg_tls_key) {
        (Some(cert), Some(key)) => {
            ensure!(
                args.wg_listen.is_some() || args.public_tls_listen.is_some(),
                "--wg-tls-cert/--wg-tls-key require --wg-listen or --public-tls-listen"
            );
            Some(build_tls_acceptor(
                cert,
                key,
                args.wg_tls_client_ca.as_deref(),
            )?)
        }
        (None, None) => {
            ensure!(
                args.wg_tls_client_ca.is_none(),
                "--wg-tls-client-ca requires --wg-tls-cert and --wg-tls-key"
            );
            None
        }
        _ => bail!("--wg-tls-cert and --wg-tls-key must be set together"),
    };
    let wg_display = wg_listener
        .as_ref()
        .and_then(|l| l.local_addr().ok())
        .map(|a| {
            let proto = match (&tls_acceptor, &args.wg_tls_client_ca) {
                (Some(_), Some(_)) => "mTLS+h2",
                (Some(_), None) => "TLS+h2",
                (None, _) => "http",
            };
            format!(", wg={a} ({proto})")
        })
        .unwrap_or_default();
    let pub_display = public_tls_listener
        .as_ref()
        .and_then(|l| l.local_addr().ok())
        .map(|a| format!(", public={a} (mTLS+h2)"))
        .unwrap_or_default();
    let unix_display = args
        .unix_listen
        .as_deref()
        .map(|p| format!(", unix={} (h2c+http1)", p.display()))
        .unwrap_or_default();
    eprintln!(
        "resolution service ready on {}{wg_display}{pub_display}{unix_display} ({loaded_epochs} epochs loaded)",
        listener.local_addr()?
    );
    let shutdown_notify = Arc::new(tokio::sync::Notify::new());
    let signal_notify = Arc::clone(&shutdown_notify);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        signal_notify.notify_waiters();
    });
    let mut servers: tokio::task::JoinSet<Result<()>> = tokio::task::JoinSet::new();
    {
        let app_main = app.clone();
        let n = Arc::clone(&shutdown_notify);
        servers.spawn(async move {
            serve_http_router(listener, app_main, n)
                .await
                .context("loopback HTTP server failed")
        });
    }
    if let Some(wg_listener) = wg_listener {
        let app_wg = app.clone();
        let n = Arc::clone(&shutdown_notify);
        if let Some(acceptor) = tls_acceptor.clone() {
            servers.spawn(async move {
                serve_tls_router(wg_listener, acceptor, app_wg, n)
                    .await
                    .context("wg TLS server failed")
            });
        } else {
            servers.spawn(async move {
                serve_http_router(wg_listener, app_wg, n)
                    .await
                    .context("wg HTTP server failed")
            });
        }
    }
    if let Some(public_listener) = public_tls_listener {
        let acceptor = tls_acceptor
            .clone()
            .context("--public-tls-listen requires mTLS acceptor")?;
        let app_pub = app.clone();
        let n = Arc::clone(&shutdown_notify);
        servers.spawn(async move {
            serve_tls_router(public_listener, acceptor, app_pub, n)
                .await
                .context("public mTLS server failed")
        });
    }
    if let Some(unix_listener) = unix_listener {
        let app_unix = app.clone();
        let n = Arc::clone(&shutdown_notify);
        servers.spawn(async move {
            serve_unix_router(unix_listener, app_unix, n)
                .await
                .context("unix socket HTTP server failed")
        });
    }
    let mut first_err: Option<anyhow::Error> = None;
    while let Some(res) = servers.join_next().await {
        match res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
                shutdown_notify.notify_waiters();
            }
            Err(join_err) => {
                if first_err.is_none() {
                    first_err = Some(anyhow::anyhow!("server task panicked: {join_err}"));
                }
                shutdown_notify.notify_waiters();
            }
        }
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(())
}
