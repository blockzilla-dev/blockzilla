use crate::{
    ResolutionCatalog,
    direct::{self, Clock, Profile, VerifiedBody},
    recent::{self, RecentClient, RecentOutcome, RecentRequest},
};
use anyhow::{Result, ensure};
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::{Path, Query, RawQuery, Request, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use blockzilla_get_block::{
    foundation_protocol::ResolveRequestV1,
    slot_references::MAX_REQUEST_BYTES,
    slot_resolution,
    v3_resolution::V3_RESOLUTION_CONTENT_TYPE,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs::OpenOptions,
    io::ErrorKind,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

const REQUEST_TYPE: &str = "application/vnd.blockzilla.resolve-ids+json";
const RESPONSE_TYPE: &str = "application/vnd.blockzilla.slot-resolution.wincode";
const PERMIT_WAIT_MS: u64 = 250;

#[inline]
async fn acquire_permit(state: &AppState) -> Option<tokio::sync::OwnedSemaphorePermit> {
    tokio::time::timeout(
        std::time::Duration::from_millis(PERMIT_WAIT_MS),
        state.permits.clone().acquire_owned(),
    )
    .await
    .ok()?
    .ok()
}

#[path = "finalized.rs"]
mod finalized;

#[derive(Default)]
struct Counters {
    lookups: AtomicU64,
    resolves: AtomicU64,
    raw_block_resolves: AtomicU64,
    pread_calls: AtomicU64,
    pread_bytes: AtomicU64,
    resolve_errors: AtomicU64,
    request_bytes: AtomicU64,
    cpu_ns: AtomicU64,
    recent_reads: AtomicU64,
    recent_hits: AtomicU64,
    recent_misses: AtomicU64,
    recent_errors: AtomicU64,
    recent_frame_bytes: AtomicU64,
    recent_cpu_ns: AtomicU64,
    recent_work_ns: AtomicU64,
    pubkey_lookups: AtomicU64,
    id_batch_lookups: AtomicU64,
    index_page_lookups: AtomicU64,
}
struct AppState {
    catalog: Arc<dyn ResolutionCatalog>,
    token_digest: [u8; 32],
    permits: Arc<Semaphore>,
    counters: Counters,
    recent: Option<Arc<RecentClient>>,
    archive_miss_dir: Option<PathBuf>,
}

impl AppState {
    fn enqueue_archive_miss(&self, slot: u64) {
        let Some(dir) = &self.archive_miss_dir else {
            return;
        };
        let epoch = slot / crate::catalog::SLOTS;
        if slot > blockzilla_bank_stream_v2::SAFE || self.catalog.has_epoch(epoch) {
            return;
        }
        let marker = dir.join(format!("epoch-{epoch}"));
        // The marker is the entire request. The index importer owns all network
        // and table work; an existing marker already requests this epoch.
        if let Err(error) = OpenOptions::new().write(true).create_new(true).open(marker) {
            if error.kind() != ErrorKind::AlreadyExists {
                eprintln!("archive miss enqueue failed for epoch {epoch}: {error}");
            }
        }
    }
}

pub fn router(
    catalog: Arc<dyn ResolutionCatalog>,
    token: &str,
    cache_bytes: usize,
    max_concurrent: usize,
) -> Result<Router> {
    router_with_recent(catalog, token, cache_bytes, max_concurrent, None)
}

pub fn router_with_recent(
    catalog: Arc<dyn ResolutionCatalog>,
    token: &str,
    cache_bytes: usize,
    max_concurrent: usize,
    recent: Option<Arc<RecentClient>>,
) -> Result<Router> {
    router_with_archive_miss(catalog, token, cache_bytes, max_concurrent, recent, None)
}

pub fn router_with_archive_miss(
    catalog: Arc<dyn ResolutionCatalog>,
    token: &str,
    cache_bytes: usize,
    max_concurrent: usize,
    recent: Option<Arc<RecentClient>>,
    archive_miss_dir: Option<PathBuf>,
) -> Result<Router> {
    if let Some(dir) = &archive_miss_dir {
        ensure!(
            dir.is_absolute() && dir.is_dir() && dir.canonicalize()? == *dir,
            "archive miss directory must be an existing canonical absolute directory"
        );
    }
    ensure!(
        cache_bytes == 0,
        "result caching is disabled; cache_bytes must be 0"
    );
    ensure!(
        (16..=512).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_graphic()),
        "invalid private bearer token"
    );
    ensure!(
        (1..=1024).contains(&max_concurrent),
        "invalid resolution concurrency"
    );
    ensure!(
        !catalog.source_prefix().is_empty() && !catalog.generation().is_empty(),
        "empty catalog identity"
    );
    ensure!(
        axum::http::HeaderValue::from_str(catalog.source_prefix()).is_ok()
            && axum::http::HeaderValue::from_str(catalog.generation()).is_ok(),
        "catalog identity is not valid header text"
    );
    let state = Arc::new(AppState {
        catalog,
        token_digest: Sha256::digest(token.as_bytes()).into(),
        permits: Arc::new(Semaphore::new(max_concurrent)),
        counters: Counters::default(),
        recent,
        archive_miss_dir,
    });
    Ok(Router::new()
        .route("/healthz", get(|| async { "ready\n" }))
        .route("/v1/info", get(info))
        .route("/v1/block/{slot}", get(block))
        .route("/v1/frame0/{slot}", get(frame0_info))
        .route("/v1/pubkey-id/{epoch}/{pubkey}", get(pubkey_id))
        .route("/v1/recent/{slot}", get(recent_block))
        .route("/v1/finalized/{slot}", get(finalized::block))
        .route("/v1/resolve", post(resolve))
        .route("/v1/resolve-block/{slot}", post(resolve_block))
        .route("/v1/resolve-ids", post(resolve_ids))
        .route("/v1/index-page/{slot}", get(index_page))
        .with_state(state))
}

async fn recent_block(
    State(state): State<Arc<AppState>>,
    Path(slot): Path<u64>,
    headers: HeaderMap,
    query: std::result::Result<Query<RecentRequest>, QueryRejection>,
) -> Response {
    if !authorized(&headers, &state) {
        return plain_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if !pinned(&headers, &state) {
        return unavailable(&state, slot, StatusCode::CONFLICT, "source_changed", None);
    }
    let Some(recent) = &state.recent else {
        return unavailable(
            &state,
            slot,
            StatusCode::SERVICE_UNAVAILABLE,
            "recent_unavailable",
            None,
        );
    };
    let Ok(Query(query)) = query else {
        return unavailable(
            &state,
            slot,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            None,
        );
    };
    if let Err(error) = query.validate(slot, recent.source()) {
        let (status, code) = if error.to_string() == "source_changed" {
            (StatusCode::CONFLICT, "source_changed")
        } else {
            (StatusCode::BAD_REQUEST, "invalid_request")
        };
        return unavailable(&state, slot, status, code, None);
    }
    let Some(permit) = acquire_permit(&state).await else {
        return unavailable(
            &state,
            slot,
            StatusCode::SERVICE_UNAVAILABLE,
            "recent_capacity_unavailable",
            None,
        );
    };
    state.counters.recent_reads.fetch_add(1, Ordering::Relaxed);
    let started = Instant::now();
    let recent = recent.clone();
    let request = query.clone();
    let catalog = state.catalog.clone();
    let joined = tokio::task::spawn_blocking(move || -> Result<_> {
        // A disconnected HTTP caller cannot cancel blocking disk work. Keep
        // its permit here until that work ends, even if the handler is dropped.
        let _permit = permit;
        let clock = Clock::start()?;
        let result = (|| -> Result<_> {
            let found = recent.read(slot, &request)?;
            let archive = if matches!(found, RecentOutcome::Miss) {
                let pending = catalog.pending(slot)?;
                let hash = if pending.is_some() {
                    catalog.archived_blockhash(slot)?
                } else {
                    None
                };
                ensure!(
                    pending.is_none() || hash.is_some(),
                    "archive_hash_unavailable"
                );
                Some((pending, hash))
            } else {
                None
            };
            Ok((found, archive))
        })();
        Ok((result, clock.finish()?))
    })
    .await;
    let (result, stage) = match joined {
        Ok(Ok((result, stage))) => {
            state
                .counters
                .recent_cpu_ns
                .fetch_add(stage.cpu_ns, Ordering::Relaxed);
            state
                .counters
                .recent_work_ns
                .fetch_add(stage.wall_ns, Ordering::Relaxed);
            (result, Some(stage))
        }
        _ => (Err(anyhow::anyhow!("recent task failed")), None),
    };
    let mut reply = match result {
        Ok((RecentOutcome::Hit { frame, metadata }, _)) => {
            let raw_metadata = serde_json::to_vec(&metadata).expect("recent metadata JSON");
            if raw_metadata.len() > 4096 {
                return unavailable(
                    &state,
                    slot,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "recent_metadata_unavailable",
                    None,
                );
            }
            state.counters.recent_hits.fetch_add(1, Ordering::Relaxed);
            state
                .counters
                .recent_frame_bytes
                .fetch_add(frame.wire.len() as u64, Ordering::Relaxed);
            let mut reply = response(
                &state,
                StatusCode::OK,
                "recent",
                recent::CONTENT_TYPE,
                frame.wire,
                &frame.sha256,
            );
            reply.headers_mut().insert(
                "x-bz-recent-metadata",
                URL_SAFE_NO_PAD
                    .encode(raw_metadata)
                    .parse()
                    .expect("Base64 metadata header"),
            );
            reply.headers_mut().insert(
                "x-bz-foundation-commitment",
                metadata.commitment.parse().expect("checked commitment"),
            );
            reply
                .headers_mut()
                .insert("x-bz-foundation-cache", "BYPASS".parse().unwrap());
            reply
        }
        Ok((RecentOutcome::Miss, Some((source, hash)))) => {
            state.counters.recent_misses.fetch_add(1, Ordering::Relaxed);
            if hash.is_some_and(|hash| recent::encode_hash(&hash) != query.blockhash) {
                return unavailable(
                    &state,
                    slot,
                    StatusCode::CONFLICT,
                    "blockhash_mismatch",
                    None,
                );
            }
            let raw = Bytes::from(
                serde_json::to_vec(&json!({"version":1,"slot":slot,
                "reason":"not_cached","source":source}))
                .expect("recent miss JSON"),
            );
            let sha = hex::encode(Sha256::digest(&raw));
            let mut reply = response(
                &state,
                StatusCode::NOT_FOUND,
                "not_cached",
                "application/json",
                raw,
                &sha,
            );
            if let Some(hash) = hash {
                reply.headers_mut().insert(
                    "x-bz-recent-blockhash",
                    recent::encode_hash(&hash).parse().expect("canonical hash"),
                );
            }
            reply
                .headers_mut()
                .insert("x-bz-foundation-cache", "BYPASS".parse().unwrap());
            reply
        }
        Ok((RecentOutcome::Expired, _)) => {
            state.counters.recent_misses.fetch_add(1, Ordering::Relaxed);
            unavailable(&state, slot, StatusCode::GONE, "replay_unavailable", None)
        }
        _ => {
            state.counters.recent_errors.fetch_add(1, Ordering::Relaxed);
            unavailable(
                &state,
                slot,
                StatusCode::SERVICE_UNAVAILABLE,
                "recent_unavailable",
                None,
            )
        }
    };
    if let Some(stage) = stage {
        for (name, value) in [
            ("x-bz-recent-cpu-micros", stage.cpu_ns / 1000),
            ("x-bz-recent-work-micros", stage.wall_ns / 1000),
            (
                "x-bz-recent-elapsed-micros",
                started.elapsed().as_micros() as u64,
            ),
        ] {
            reply.headers_mut().insert(
                name,
                value.to_string().parse().expect("numeric recent profile"),
            );
        }
    }
    reply
}
fn text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}
fn authorized(headers: &HeaderMap, state: &AppState) -> bool {
    let Some(token) = text(headers, "authorization").and_then(|s| s.strip_prefix("Bearer ")) else {
        return false;
    };
    if !(16..=512).contains(&token.len()) {
        return false;
    }
    let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    bool::from(digest.ct_eq(&state.token_digest))
}
fn pinned(headers: &HeaderMap, state: &AppState) -> bool {
    text(headers, "x-bz-foundation-protocol") == Some("1")
        && text(headers, "x-bz-foundation-generation") == Some(state.catalog.generation())
        && text(headers, "x-bz-foundation-source-prefix") == Some(state.catalog.source_prefix())
        && text(headers, "content-encoding").is_none_or(|s| s == "identity")
}
fn plain_error(status: StatusCode, message: &'static str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        axum::Json(json!({"error":message})),
    )
        .into_response()
}
fn response(
    state: &AppState,
    status: StatusCode,
    result: &str,
    content_type: &str,
    body: Bytes,
    sha256: &str,
) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, body.len())
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-bz-foundation-protocol", "1")
        .header("x-bz-foundation-generation", state.catalog.generation())
        .header(
            "x-bz-foundation-source-prefix",
            state.catalog.source_prefix(),
        )
        .header("x-bz-foundation-result", result)
        .header("x-bz-foundation-sha256", sha256)
        .body(Body::from(body))
        .expect("validated protocol headers")
}
fn unavailable(
    state: &AppState,
    slot: u64,
    status: StatusCode,
    reason: &str,
    request_sha: Option<&str>,
) -> Response {
    let body = Bytes::from(
        serde_json::to_vec(&json!({"version":1,"slot":slot,"reason":reason}))
            .expect("JSON scalars"),
    );
    let sha = hex::encode(Sha256::digest(&body));
    let mut reply = response(state, status, "unavailable", "application/json", body, &sha);
    if let Some(sha) = request_sha {
        reply.headers_mut().insert(
            "x-bz-foundation-request-sha256",
            sha.parse().expect("SHA hex"),
        );
    }
    reply
}
async fn block(
    State(state): State<Arc<AppState>>,
    Path(slot): Path<u64>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    if !authorized(&headers, &state) {
        return plain_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if !pinned(&headers, &state) {
        return plain_error(StatusCode::CONFLICT, "source identity differs");
    }
    let Some(permit) = acquire_permit(&state).await else {
        return plain_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "lookup capacity unavailable",
        );
    };
    let mut permit = Some(permit);
    state.counters.lookups.fetch_add(1, Ordering::Relaxed);
    let accept = text(&headers, "accept");
    let not_pending = query.as_deref() != Some("pending=1");
    let wants_v3_direct =
        not_pending && accept.is_some_and(|a| a.contains(V3_RESOLUTION_CONTENT_TYPE));
    let wants_direct_resolution = not_pending && accept.is_some_and(|a| a.contains(RESPONSE_TYPE));
    if wants_v3_direct && state.catalog.has_frame0(slot) {
        let catalog = state.catalog.clone();
        let started = Instant::now();
        let task_permit = permit.take();
        let direct_res = tokio::task::spawn_blocking(move || {
            let _permit = task_permit;
            work_direct_v3_slot(catalog.as_ref(), slot)
        })
        .await;
        match direct_res {
            Ok(Ok(Some(value))) => {
                state.counters.resolves.fetch_add(1, Ordering::Relaxed);
                state
                    .counters
                    .pread_calls
                    .fetch_add(value.calls, Ordering::Relaxed);
                state
                    .counters
                    .pread_bytes
                    .fetch_add(value.bytes, Ordering::Relaxed);
                state
                    .counters
                    .cpu_ns
                    .fetch_add(value.profile.total.cpu_ns, Ordering::Relaxed);
                return resolved_response_with_type(
                    &state,
                    &value,
                    V3_RESOLUTION_CONTENT_TYPE,
                    None,
                    "FRAME0",
                    started.elapsed().as_micros() as u64,
                );
            }
            Ok(Ok(None)) => {}
            Ok(Err(error)) => {
                state
                    .counters
                    .resolve_errors
                    .fetch_add(1, Ordering::Relaxed);
                return match error.slot {
                    Some(s) => unavailable(&state, s, error.status, error.message, None),
                    None => plain_error(error.status, error.message),
                };
            }
            Err(_) => {
                state
                    .counters
                    .resolve_errors
                    .fetch_add(1, Ordering::Relaxed);
                return plain_error(StatusCode::SERVICE_UNAVAILABLE, "resolution task failed");
            }
        }
    }
    if wants_direct_resolution && state.catalog.has_slot_refs(slot) {
        let catalog = state.catalog.clone();
        let cache_label = state.catalog.direct_cache_label(slot);
        let started = Instant::now();
        let task_permit = permit.take();
        let direct_res = tokio::task::spawn_blocking(move || {
            let _permit = task_permit;
            work_direct_slot(catalog.as_ref(), slot)
        })
        .await;
        match direct_res {
            Ok(Ok(Some(value))) => {
                state.counters.resolves.fetch_add(1, Ordering::Relaxed);
                state
                    .counters
                    .pread_calls
                    .fetch_add(value.calls, Ordering::Relaxed);
                state
                    .counters
                    .pread_bytes
                    .fetch_add(value.bytes, Ordering::Relaxed);
                state
                    .counters
                    .cpu_ns
                    .fetch_add(value.profile.total.cpu_ns, Ordering::Relaxed);
                return resolved_response(
                    &state,
                    &value,
                    None,
                    cache_label,
                    started.elapsed().as_micros() as u64,
                );
            }
            Ok(Ok(None)) => {
                // Skipped slot OR oversized sentinel row -> fall through to standard pending lookup.
            }
            Ok(Err(error)) => {
                state
                    .counters
                    .resolve_errors
                    .fetch_add(1, Ordering::Relaxed);
                return match error.slot {
                    Some(s) => unavailable(&state, s, error.status, error.message, None),
                    None => plain_error(error.status, error.message),
                };
            }
            Err(_) => {
                state
                    .counters
                    .resolve_errors
                    .fetch_add(1, Ordering::Relaxed);
                return plain_error(StatusCode::SERVICE_UNAVAILABLE, "resolution task failed");
            }
        }
    }
    let _permit = permit;
    let source = match state.catalog.pending(slot) {
        Ok(source) => source,
        Err(_) => return unavailable(&state, slot, StatusCode::CONFLICT, "incomplete", None),
    };
    if source.is_none() && query.is_none() {
        state.enqueue_archive_miss(slot);
    }
    let body = Bytes::from(
        serde_json::to_vec(&json!({"version":1,"slot":slot,"reason":"not_cached","source":source}))
            .expect("pending locator JSON"),
    );
    if body.len() > 4096 {
        return plain_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "pending locator exceeds wire bounds",
        );
    }
    let sha = hex::encode(Sha256::digest(&body));
    response(
        &state,
        StatusCode::NOT_FOUND,
        "not_cached",
        "application/json",
        body,
        &sha,
    )
}

fn work_direct_slot(
    catalog: &dyn ResolutionCatalog,
    slot: u64,
) -> std::result::Result<Option<WorkOutput>, Failure> {
    let total = Clock::start()
        .map_err(|_| Failure::plain(StatusCode::SERVICE_UNAVAILABLE, "CPU clock unavailable"))?;
    let mut profile = Profile::default();
    let stage = Clock::start()
        .map_err(|_| Failure::plain(StatusCode::SERVICE_UNAVAILABLE, "CPU clock unavailable"))?;
    let Some(resolved) = catalog.resolve_slot_direct(slot).map_err(|error| {
        eprintln!("direct slot-refs resolution rejected slot={slot}: {error:#}");
        Failure::tagged(slot, StatusCode::CONFLICT, "source_changed")
    })?
    else {
        return Ok(None);
    };
    profile.table_resolve = stage
        .finish()
        .map_err(|_| Failure::plain(StatusCode::SERVICE_UNAVAILABLE, "CPU clock unavailable"))?;
    let stage = Clock::start()
        .map_err(|_| Failure::plain(StatusCode::SERVICE_UNAVAILABLE, "CPU clock unavailable"))?;
    let locator_bytes = resolved
        .resolution
        .locator
        .wincode_bytes()
        .map_err(|_| Failure::tagged(slot, StatusCode::CONFLICT, "source_changed"))?;
    let locator_wincode_len = locator_bytes.len();
    let locator = URL_SAFE_NO_PAD.encode(&locator_bytes);
    if locator.len() > 4096 {
        return Err(Failure::tagged(
            slot,
            StatusCode::CONFLICT,
            "source_changed",
        ));
    }
    let encoded =
        slot_resolution::encode_prevalidated(&resolved.resolution, Some(locator_wincode_len))
            .map_err(|_| Failure::tagged(slot, StatusCode::CONFLICT, "source_changed"))?;
    let payload = Payload {
        sha256: hex::encode(Sha256::digest(&encoded)),
        body: Bytes::from(encoded),
        locator,
    };
    profile.encode = stage
        .finish()
        .map_err(|_| Failure::plain(StatusCode::SERVICE_UNAVAILABLE, "CPU clock unavailable"))?;
    profile.total = total
        .finish()
        .map_err(|_| Failure::plain(StatusCode::SERVICE_UNAVAILABLE, "CPU clock unavailable"))?;
    Ok(Some(WorkOutput {
        payload,
        calls: resolved.pread_calls,
        bytes: resolved.pread_bytes,
        profile,
    }))
}

fn work_direct_v3_slot(
    catalog: &dyn ResolutionCatalog,
    slot: u64,
) -> std::result::Result<Option<WorkOutput>, Failure> {
    let total = Clock::start()
        .map_err(|_| Failure::plain(StatusCode::SERVICE_UNAVAILABLE, "CPU clock unavailable"))?;
    let mut profile = Profile::default();
    let stage = Clock::start()
        .map_err(|_| Failure::plain(StatusCode::SERVICE_UNAVAILABLE, "CPU clock unavailable"))?;
    let Some(resolved) = catalog.resolve_v3_slot_direct(slot).map_err(|error| {
        eprintln!("direct v3 frame0 resolution rejected slot={slot}: {error:#}");
        Failure::tagged(slot, StatusCode::CONFLICT, "source_changed")
    })?
    else {
        return Ok(None);
    };
    profile.table_resolve = stage
        .finish()
        .map_err(|_| Failure::plain(StatusCode::SERVICE_UNAVAILABLE, "CPU clock unavailable"))?;
    let stage = Clock::start()
        .map_err(|_| Failure::plain(StatusCode::SERVICE_UNAVAILABLE, "CPU clock unavailable"))?;
    let locator_bytes = resolved
        .resolution
        .locator
        .wincode_bytes()
        .map_err(|_| Failure::tagged(slot, StatusCode::CONFLICT, "source_changed"))?;
    let locator = URL_SAFE_NO_PAD.encode(&locator_bytes);
    if locator.len() > 4096 {
        return Err(Failure::tagged(
            slot,
            StatusCode::CONFLICT,
            "source_changed",
        ));
    }
    let encoded = resolved
        .resolution
        .encode_with_locator_bytes(&locator_bytes)
        .map_err(|_| Failure::tagged(slot, StatusCode::CONFLICT, "source_changed"))?;
    let payload = Payload {
        sha256: hex::encode(Sha256::digest(&encoded)),
        body: Bytes::from(encoded),
        locator,
    };
    profile.encode = stage
        .finish()
        .map_err(|_| Failure::plain(StatusCode::SERVICE_UNAVAILABLE, "CPU clock unavailable"))?;
    profile.total = total
        .finish()
        .map_err(|_| Failure::plain(StatusCode::SERVICE_UNAVAILABLE, "CPU clock unavailable"))?;
    Ok(Some(WorkOutput {
        payload,
        calls: resolved.pread_calls,
        bytes: resolved.pread_bytes,
        profile,
    }))
}

#[derive(serde::Deserialize, Default)]
struct Frame0Query {
    pubkey: Option<String>,
    program: Option<String>,
    signatures: Option<u8>,
}

fn encode_base58_32(bytes: &[u8; 32]) -> String {
    let mut buf = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
    let len = five8::encode_32(bytes, &mut buf) as usize;
    String::from_utf8(buf[..len].to_vec()).expect("five8 ASCII")
}

async fn frame0_info(
    State(state): State<Arc<AppState>>,
    Path(slot): Path<u64>,
    headers: HeaderMap,
    query: std::result::Result<Query<Frame0Query>, QueryRejection>,
) -> Response {
    if !authorized(&headers, &state) {
        return plain_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if !pinned(&headers, &state) {
        return plain_error(StatusCode::CONFLICT, "source identity differs");
    }
    let Ok(Query(query)) = query else {
        return plain_error(StatusCode::BAD_REQUEST, "invalid frame0 query");
    };
    if !state.catalog.has_frame0(slot) {
        return unavailable(
            &state,
            slot,
            StatusCode::NOT_IMPLEMENTED,
            "frame0_unavailable",
            None,
        );
    }
    let Some(permit) = acquire_permit(&state).await else {
        return plain_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "lookup capacity unavailable",
        );
    };
    state.counters.lookups.fetch_add(1, Ordering::Relaxed);
    let catalog = state.catalog.clone();
    let started = Instant::now();
    let epoch = slot / crate::catalog::SLOTS;
    let res = tokio::task::spawn_blocking(move || -> anyhow::Result<Option<serde_json::Value>> {
        let _permit = permit;
        let Some(f0r) = catalog.read_frame0_direct(slot)? else {
            return Ok(None);
        };
        let f0 = &f0r.frame0;
        let mut obj = json!({
            "slot": f0.slot,
            "parentSlot": f0.parent_slot,
            "blockhash": encode_base58_32(&f0r.blockhash),
            "previousBlockhash": encode_base58_32(&f0r.previous_blockhash),
            "blockTime": f0.block_time.filter(|&t| t != 0),
            "blockHeight": f0.block_height,
            "txCount": f0.tx_count,
            "rewardCount": if f0.reward_count == blockzilla_archive_v2::ARCHIVE_V3_REWARD_COUNT_DEFERRED {
                serde_json::Value::Null
            } else {
                json!(f0.reward_count)
            },
            "hasRewardsEnvelope": f0.has_rewards_envelope,
            "firstSignatureOrdinal": f0r.first_signature_ordinal,
            "signatureCount": f0r.signature_count,
            "uniquePubkeyIds": f0.block_pubkey_ids.len(),
            "uniquePubkeyRaws": f0.block_pubkey_raws.len(),
            "uniquePrograms": f0.block_program_ids.len() + f0.block_program_raws.len(),
            "uniqueMints": f0.block_mints.len(),
            "uniqueBlockhashes": f0.block_blockhash_ids.len(),
            "compressedBytes": f0r.compressed_len,
            "fetchedBytes": 0,
            "uncompressedBytes": f0r.uncompressed_len,
            "frame0UncompressedBytes": f0r.frame0_uncompressed_len,
            "frameCompressedBytes": [
                f0r.frame0_compressed_len,
                f0.slot_stored_lens[0],
                f0.slot_stored_lens[1],
                f0.slot_stored_lens[2]
            ],
            "source": "bz2_frame0_mmap",
        });
        if let Some(inline_off) = f0r.inline_signatures_offset {
            obj["inlineSignaturesOffset"] = json!(inline_off);
            obj["blocksFile"] = json!(blockzilla_get_block::v3_resolution::v3_blocks_file_name(
                f0r.blocks_short_name,
                f0r.shard_id,
            ));
        }
        if query.signatures.is_some_and(|v| v != 0) && f0.has_signature_counts() {
            let mut runs: Vec<[u32; 2]> = Vec::new();
            let mut i = 0usize;
            while i < f0.signature_counts.len() {
                let val = f0.signature_counts[i];
                let mut j = i + 1;
                while j < f0.signature_counts.len() && f0.signature_counts[j] == val {
                    j += 1;
                }
                runs.push([(j - i) as u32, u32::from(val)]);
                i = j;
            }
            obj["signatureCountsRle"] = json!(runs);
        }
        if let Some(pk) = query.pubkey.as_deref() {
            if let Ok(id) = pk.parse::<u32>() {
                let hit = f0.contains_pubkey_id(id);
                obj["containsPubkey"] = json!(hit);
                obj["containsPubkeyId"] = json!(hit);
                obj["filterCoverage"] = json!("exact_id");
            } else if let Some(raw) = parse_pubkey_param(pk) {
                if f0.contains_pubkey_raw(&raw) {
                    obj["containsPubkey"] = json!(true);
                    obj["containsPubkeyRaw"] = json!(true);
                    obj["filterCoverage"] = json!("exact_raw");
                } else if catalog.has_pubkey_index(epoch) {
                    match catalog.lookup_pubkey_id(epoch, &raw)? {
                        Some(id) => {
                            let hit = f0.contains_pubkey_id(id);
                            obj["containsPubkey"] = json!(hit);
                            obj["containsPubkeyId"] = json!(hit);
                            obj["matchedPubkeyId"] = json!(id);
                            obj["containsPubkeyRaw"] = json!(false);
                            obj["filterCoverage"] = json!("exact_mphf");
                        }
                        None => {
                            obj["containsPubkey"] = json!(false);
                            obj["containsPubkeyId"] = json!(false);
                            obj["matchedPubkeyId"] = serde_json::Value::Null;
                            obj["containsPubkeyRaw"] = json!(false);
                            obj["filterCoverage"] = json!("exact_mphf_absent");
                        }
                    }
                } else {
                    obj["containsPubkey"] = json!(false);
                    obj["containsPubkeyRaw"] = json!(false);
                    obj["filterCoverage"] = json!("mphf_unavailable");
                }
            } else {
                anyhow::bail!("invalid pubkey parameter");
            }
        }
        if let Some(pg) = query.program.as_deref() {
            if let Ok(id) = pg.parse::<u32>() {
                let hit = f0.contains_program_id(id);
                obj["containsProgram"] = json!(hit);
                obj["containsProgramId"] = json!(hit);
                obj["programFilterCoverage"] = json!("exact_id");
            } else if let Some(raw) = parse_pubkey_param(pg) {
                if f0.contains_program_raw(&raw) {
                    obj["containsProgram"] = json!(true);
                    obj["containsProgramRaw"] = json!(true);
                    obj["programFilterCoverage"] = json!("exact_raw");
                } else if catalog.has_pubkey_index(epoch) {
                    match catalog.lookup_pubkey_id(epoch, &raw)? {
                        Some(id) => {
                            let hit = f0.contains_program_id(id);
                            obj["containsProgram"] = json!(hit);
                            obj["containsProgramId"] = json!(hit);
                            obj["matchedProgramId"] = json!(id);
                            obj["containsProgramRaw"] = json!(false);
                            obj["programFilterCoverage"] = json!("exact_mphf");
                        }
                        None => {
                            obj["containsProgram"] = json!(false);
                            obj["containsProgramId"] = json!(false);
                            obj["matchedProgramId"] = serde_json::Value::Null;
                            obj["containsProgramRaw"] = json!(false);
                            obj["programFilterCoverage"] = json!("exact_mphf_absent");
                        }
                    }
                } else {
                    obj["containsProgram"] = json!(false);
                    obj["containsProgramRaw"] = json!(false);
                    obj["programFilterCoverage"] = json!("mphf_unavailable");
                }
            } else {
                anyhow::bail!("invalid program parameter");
            }
        }
        Ok(Some(obj))
    })
    .await;
    let elapsed_us = started.elapsed().as_micros() as u64;
    let mut obj = match res {
        Ok(Ok(Some(obj))) => obj,
        Ok(Ok(None)) => {
            return unavailable(&state, slot, StatusCode::NOT_FOUND, "not_found", None);
        }
        Ok(Err(error)) => {
            let msg = error.to_string();
            if msg.contains("invalid pubkey") || msg.contains("invalid program") {
                return plain_error(
                    StatusCode::BAD_REQUEST,
                    "invalid pubkey or program parameter",
                );
            }
            eprintln!("frame0 lookup failed slot={slot}: {error:#}");
            return unavailable(&state, slot, StatusCode::CONFLICT, "source_changed", None);
        }
        Err(_) => return plain_error(StatusCode::SERVICE_UNAVAILABLE, "frame0 task failed"),
    };
    obj["frame0DecodeMs"] = json!((elapsed_us as f64 / 1000.0 * 1000.0).round() / 1000.0);
    let body = Bytes::from(
        serde_json::to_vec(&json!({"jsonrpc": "2.0", "result": obj, "id": 1}))
            .expect("frame0 JSON"),
    );
    let sha = hex::encode(Sha256::digest(&body));
    let mut reply = response(
        &state,
        StatusCode::OK,
        "frame0",
        "application/json",
        body,
        &sha,
    );
    let mut num_buf = itoa::Buffer::new();
    reply.headers_mut().insert(
        "x-bz-foundation-cache",
        axum::http::HeaderValue::from_static("FRAME0"),
    );
    reply.headers_mut().insert(
        "x-bz-foundation-resolve-micros",
        axum::http::HeaderValue::from_str(num_buf.format(elapsed_us))
            .expect("numeric resolve micros"),
    );
    reply
}

fn parse_pubkey_param(raw: &str) -> Option<[u8; 32]> {
    if raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        hex::decode_to_slice(raw, &mut out).ok()?;
        return Some(out);
    }
    if !(32..=44).contains(&raw.len()) {
        return None;
    }
    let mut out = [0u8; 32];
    five8::decode_32(raw.as_bytes(), &mut out).ok()?;
    Some(out)
}

async fn pubkey_id(
    State(state): State<Arc<AppState>>,
    Path((epoch, pubkey)): Path<(u64, String)>,
    headers: HeaderMap,
) -> Response {
    if !authorized(&headers, &state) {
        return plain_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if !pinned(&headers, &state) {
        return plain_error(StatusCode::CONFLICT, "source identity differs");
    }
    let Some(key) = parse_pubkey_param(&pubkey) else {
        return plain_error(StatusCode::BAD_REQUEST, "invalid pubkey parameter");
    };
    if !state.catalog.has_pubkey_index(epoch) {
        return unavailable(
            &state,
            epoch.saturating_mul(crate::catalog::SLOTS),
            StatusCode::NOT_FOUND,
            "coverage_unavailable",
            None,
        );
    }
    let Some(permit) = acquire_permit(&state).await else {
        return plain_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "lookup capacity unavailable",
        );
    };
    state.counters.pubkey_lookups.fetch_add(1, Ordering::Relaxed);
    let catalog = state.catalog.clone();
    let started = Instant::now();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        catalog.lookup_pubkey_id(epoch, &key)
    })
    .await;
    let elapsed_us = started.elapsed().as_micros() as u64;
    let id = match result {
        Ok(Ok(id)) => id,
        Ok(Err(error)) => {
            eprintln!("pubkey lookup failed epoch={epoch}: {error:#}");
            return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "pubkey lookup failed");
        }
        Err(_) => return plain_error(StatusCode::SERVICE_UNAVAILABLE, "pubkey lookup task failed"),
    };
    let body = Bytes::from(
        serde_json::to_vec(&json!({
            "version": 1,
            "epoch": epoch,
            "pubkeyId": id,
            "coverage": "exact_mphf",
        }))
        .expect("pubkey lookup JSON"),
    );
    let sha = hex::encode(Sha256::digest(&body));
    let mut reply = response(
        &state,
        StatusCode::OK,
        "pubkey_id",
        "application/json",
        body,
        &sha,
    );
    let mut num_buf = itoa::Buffer::new();
    reply.headers_mut().insert(
        "x-bz-foundation-resolve-micros",
        axum::http::HeaderValue::from_str(num_buf.format(elapsed_us))
            .expect("numeric resolve micros"),
    );
    reply
}

#[derive(Clone, Copy)]
enum Input {
    Ids,
    Hot(u64),
}
async fn resolve(State(state): State<Arc<AppState>>, request: Request) -> Response {
    resolve_input(state, request, Input::Ids).await
}
async fn resolve_block(
    State(state): State<Arc<AppState>>,
    Path(slot): Path<u64>,
    request: Request,
) -> Response {
    resolve_input(state, request, Input::Hot(slot)).await
}

const MAX_RESOLVE_IDS_REQ_BYTES: usize = 24 * 1024;
const MAX_RESOLVE_IDS_PUBKEYS: usize = 4096;
const MAX_RESOLVE_IDS_BLOCKHASHES: usize = 512;
const MAX_RESOLVE_IDS_VOTES: usize = 512;

/// Ultra-fast binary batch lookup of `(pubkey_ids, blockhash_ids, vote_ids)` straight from
/// `mmap`ped epoch registries (`BZID` request -> `BZIR` raw binary response).
async fn resolve_ids(State(state): State<Arc<AppState>>, request: Request) -> Response {
    if !authorized(request.headers(), &state) {
        return plain_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if !pinned(request.headers(), &state) {
        return plain_error(StatusCode::CONFLICT, "source identity differs");
    }
    let body = match axum::body::to_bytes(request.into_body(), MAX_RESOLVE_IDS_REQ_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => return plain_error(StatusCode::BAD_REQUEST, "invalid resolve-ids request body"),
    };
    if body.len() < 20 || &body[0..4] != b"BZID" || body[4] != 1 || body[5..8] != [0, 0, 0] {
        return plain_error(StatusCode::BAD_REQUEST, "invalid BZID header");
    }
    let epoch = u64::from(u32::from_le_bytes(body[8..12].try_into().unwrap()));
    let n_pk = usize::from(u16::from_le_bytes(body[12..14].try_into().unwrap()));
    let n_bh = usize::from(u16::from_le_bytes(body[14..16].try_into().unwrap()));
    let n_vt = usize::from(u16::from_le_bytes(body[16..18].try_into().unwrap()));
    if n_pk > MAX_RESOLVE_IDS_PUBKEYS
        || n_bh > MAX_RESOLVE_IDS_BLOCKHASHES
        || n_vt > MAX_RESOLVE_IDS_VOTES
    {
        return plain_error(StatusCode::BAD_REQUEST, "resolve-ids batch exceeds bounds");
    }
    let expected_len = 20 + (n_pk + n_bh + n_vt) * 4;
    if body.len() != expected_len {
        return plain_error(StatusCode::BAD_REQUEST, "resolve-ids payload length mismatch");
    }
    if !state.catalog.has_epoch(epoch) {
        return unavailable(
            &state,
            epoch.saturating_mul(crate::catalog::SLOTS),
            StatusCode::NOT_FOUND,
            "coverage_unavailable",
            None,
        );
    }

    let mut pos = 20usize;
    let mut pubkey_ids = Vec::with_capacity(n_pk);
    for _ in 0..n_pk {
        pubkey_ids.push(u32::from_le_bytes(body[pos..pos + 4].try_into().unwrap()));
        pos += 4;
    }
    let mut blockhash_ids = Vec::with_capacity(n_bh);
    for _ in 0..n_bh {
        blockhash_ids.push(i32::from_le_bytes(body[pos..pos + 4].try_into().unwrap()));
        pos += 4;
    }
    let mut vote_ids = Vec::with_capacity(n_vt);
    for _ in 0..n_vt {
        vote_ids.push(u32::from_le_bytes(body[pos..pos + 4].try_into().unwrap()));
        pos += 4;
    }

    state.counters.id_batch_lookups.fetch_add(1, Ordering::Relaxed);
    let started = Instant::now();
    let total_ids = n_pk + n_bh + n_vt;
    let resolved = if total_ids <= 256 {
        // Sub-microsecond mmap RAM slice copy: run inline without blocking-pool handoff latency.
        state
            .catalog
            .resolve_ids_batch(epoch, &pubkey_ids, &blockhash_ids, &vote_ids)
    } else {
        let Some(permit) = acquire_permit(&state).await else {
            return plain_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "lookup capacity unavailable",
            );
        };
        let catalog = state.catalog.clone();
        match tokio::task::spawn_blocking(move || {
            let _permit = permit;
            catalog.resolve_ids_batch(epoch, &pubkey_ids, &blockhash_ids, &vote_ids)
        })
        .await
        {
            Ok(res) => res,
            Err(_) => {
                return plain_error(StatusCode::SERVICE_UNAVAILABLE, "resolve-ids task failed");
            }
        }
    };
    let elapsed_us = started.elapsed().as_micros() as u64;
    match resolved {
        Ok(Some(out)) => {
            let mut reply = (StatusCode::OK, Bytes::from(out)).into_response();
            let h = reply.headers_mut();
            h.insert(
                axum::http::header::CONTENT_TYPE,
                axum::http::HeaderValue::from_static("application/octet-stream"),
            );
            h.insert(
                axum::http::header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static("no-store"),
            );
            h.insert(
                "x-bz-foundation-protocol",
                axum::http::HeaderValue::from_static("1"),
            );
            h.insert(
                "x-bz-foundation-generation",
                axum::http::HeaderValue::from_str(state.catalog.generation())
                    .expect("valid generation header"),
            );
            h.insert(
                "x-bz-foundation-source-prefix",
                axum::http::HeaderValue::from_str(state.catalog.source_prefix())
                    .expect("valid prefix header"),
            );
            let mut num_buf = itoa::Buffer::new();
            h.insert(
                "x-bz-foundation-resolve-micros",
                axum::http::HeaderValue::from_str(num_buf.format(elapsed_us))
                    .expect("numeric resolve micros"),
            );
            reply
        }
        Ok(None) => unavailable(
            &state,
            epoch.saturating_mul(crate::catalog::SLOTS),
            StatusCode::NOT_FOUND,
            "coverage_unavailable",
            None,
        ),
        Err(error) => {
            state
                .counters
                .resolve_errors
                .fetch_add(1, Ordering::Relaxed);
            eprintln!("resolve-ids failed epoch={epoch}: {error:#}");
            plain_error(StatusCode::BAD_REQUEST, "resolve-ids out of range")
        }
    }
}

/// Ultra-fast inline `mmap` read of the 256-row `archive-v2-blocks.index` page covering `slot`
/// (`BZIP` v1 binary payload: `32 B` header + `page_rows * 52 B` raw rows, `< 1 µs`).
async fn index_page(
    State(state): State<Arc<AppState>>,
    Path(slot): Path<u64>,
    headers: HeaderMap,
) -> Response {
    if !authorized(&headers, &state) {
        return plain_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if !pinned(&headers, &state) {
        return unavailable(&state, slot, StatusCode::CONFLICT, "source_changed", None);
    }
    if !state.catalog.has_epoch(slot / crate::catalog::SLOTS) {
        return unavailable(
            &state,
            slot,
            StatusCode::NOT_FOUND,
            "coverage_unavailable",
            None,
        );
    }
    state
        .counters
        .index_page_lookups
        .fetch_add(1, Ordering::Relaxed);
    let started = Instant::now();
    match state.catalog.read_index_page(slot) {
        Ok(Some(out)) => {
            let elapsed_us = started.elapsed().as_micros() as u64;
            let mut reply = (StatusCode::OK, Bytes::from(out)).into_response();
            let h = reply.headers_mut();
            h.insert(
                axum::http::header::CONTENT_TYPE,
                axum::http::HeaderValue::from_static("application/octet-stream"),
            );
            h.insert(
                axum::http::header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static("no-store"),
            );
            h.insert(
                "x-bz-foundation-protocol",
                axum::http::HeaderValue::from_static("1"),
            );
            h.insert(
                "x-bz-foundation-generation",
                axum::http::HeaderValue::from_str(state.catalog.generation())
                    .expect("valid generation header"),
            );
            h.insert(
                "x-bz-foundation-source-prefix",
                axum::http::HeaderValue::from_str(state.catalog.source_prefix())
                    .expect("valid prefix header"),
            );
            let mut num_buf = itoa::Buffer::new();
            h.insert(
                "x-bz-foundation-resolve-micros",
                axum::http::HeaderValue::from_str(num_buf.format(elapsed_us))
                    .expect("numeric resolve micros"),
            );
            reply
        }
        Ok(None) => unavailable(
            &state,
            slot,
            StatusCode::NOT_FOUND,
            "coverage_unavailable",
            None,
        ),
        Err(error) => {
            state
                .counters
                .resolve_errors
                .fetch_add(1, Ordering::Relaxed);
            eprintln!("index-page failed slot={slot}: {error:#}");
            plain_error(StatusCode::INTERNAL_SERVER_ERROR, "index-page read failed")
        }
    }
}

struct Payload {
    body: Bytes,
    sha256: String,
    locator: String,
}
struct WorkOutput {
    payload: Payload,
    calls: u64,
    bytes: u64,
    profile: Profile,
}
struct Failure {
    status: StatusCode,
    message: &'static str,
    slot: Option<u64>,
}
impl Failure {
    fn plain(status: StatusCode, message: &'static str) -> Self {
        Self {
            status,
            message,
            slot: None,
        }
    }
    fn tagged(slot: u64, status: StatusCode, reason: &'static str) -> Self {
        Self {
            status,
            message: reason,
            slot: Some(slot),
        }
    }
}
fn work(
    catalog: &dyn ResolutionCatalog,
    bytes: Bytes,
    expected_sha: &str,
    input: Input,
) -> std::result::Result<WorkOutput, Failure> {
    let total = Clock::start()
        .map_err(|_| Failure::plain(StatusCode::SERVICE_UNAVAILABLE, "CPU clock unavailable"))?;
    let body = VerifiedBody::new(bytes, Some(expected_sha))
        .map_err(|_| Failure::plain(StatusCode::BAD_REQUEST, "request SHA256 differs"))?;
    let (request, mut profile, checked_pending) = match input {
        Input::Ids => {
            let value: ResolveRequestV1 = serde_json::from_slice(body.bytes()).map_err(|_| {
                Failure::plain(StatusCode::BAD_REQUEST, "invalid typed resolution request")
            })?;
            (
                value,
                Profile {
                    request_sha: body.profile(),
                    ..Profile::default()
                },
                false,
            )
        }
        Input::Hot(slot) => {
            let source = match catalog.pending(slot) {
                Ok(Some(source)) => source,
                Ok(None) => {
                    return Err(Failure::tagged(
                        slot,
                        StatusCode::NOT_FOUND,
                        "coverage_unavailable",
                    ));
                }
                Err(_) => return Err(Failure::tagged(slot, StatusCode::CONFLICT, "incomplete")),
            };
            let (request, profile) = direct::collect_hot(source, &body).map_err(|error| {
                eprintln!("hot block resolution rejected slot={slot}: {error:#}");
                Failure::tagged(slot, StatusCode::CONFLICT, "hash_mismatch")
            })?;
            (request, profile, true)
        }
    };
    let slot = request.references.slot;
    request
        .validate(catalog.source_prefix(), catalog.generation(), slot)
        .map_err(|_| Failure::tagged(slot, StatusCode::CONFLICT, "source_changed"))?;
    if !checked_pending {
        match catalog.pending(slot) {
            Ok(Some(pending)) if pending == request.source => {}
            Ok(None) => {
                return Err(Failure::tagged(
                    slot,
                    StatusCode::NOT_FOUND,
                    "coverage_unavailable",
                ));
            }
            _ => {
                return Err(Failure::tagged(
                    slot,
                    StatusCode::CONFLICT,
                    "source_changed",
                ));
            }
        }
    }
    let stage = Clock::start()
        .map_err(|_| Failure::plain(StatusCode::SERVICE_UNAVAILABLE, "CPU clock unavailable"))?;
    let resolved = catalog.resolve(&request).map_err(|error| {
        eprintln!("ID resolution rejected slot={slot}: {error:#}");
        Failure::tagged(slot, StatusCode::CONFLICT, "source_changed")
    })?;
    profile.table_resolve = stage
        .finish()
        .map_err(|_| Failure::plain(StatusCode::SERVICE_UNAVAILABLE, "CPU clock unavailable"))?;
    let stage = Clock::start()
        .map_err(|_| Failure::plain(StatusCode::SERVICE_UNAVAILABLE, "CPU clock unavailable"))?;
    let locator_bytes = resolved
        .resolution
        .locator
        .wincode_bytes()
        .map_err(|_| Failure::tagged(slot, StatusCode::CONFLICT, "source_changed"))?;
    let locator_wincode_len = locator_bytes.len();
    let locator = URL_SAFE_NO_PAD.encode(&locator_bytes);
    if locator.len() > 4096 {
        return Err(Failure::tagged(
            slot,
            StatusCode::CONFLICT,
            "source_changed",
        ));
    }
    let encoded =
        slot_resolution::encode_prevalidated(&resolved.resolution, Some(locator_wincode_len))
            .map_err(|_| Failure::tagged(slot, StatusCode::CONFLICT, "source_changed"))?;
    let payload = Payload {
        sha256: hex::encode(Sha256::digest(&encoded)),
        body: Bytes::from(encoded),
        locator,
    };
    profile.encode = stage
        .finish()
        .map_err(|_| Failure::plain(StatusCode::SERVICE_UNAVAILABLE, "CPU clock unavailable"))?;
    profile.total = total
        .finish()
        .map_err(|_| Failure::plain(StatusCode::SERVICE_UNAVAILABLE, "CPU clock unavailable"))?;
    Ok(WorkOutput {
        payload,
        calls: resolved.pread_calls,
        bytes: resolved.pread_bytes,
        profile,
    })
}
async fn resolve_input(state: Arc<AppState>, request: Request, input: Input) -> Response {
    let (parts, body) = request.into_parts();
    if !authorized(&parts.headers, &state) {
        return plain_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if !pinned(&parts.headers, &state) {
        return plain_error(StatusCode::CONFLICT, "source identity differs");
    }
    if !matches!(
        text(&parts.headers, "x-bz-foundation-read-mode"),
        Some("normal" | "source" | "full-cold")
    ) {
        return plain_error(StatusCode::BAD_REQUEST, "invalid read mode");
    }
    let (content_type, bound) = match input {
        Input::Ids => (REQUEST_TYPE, MAX_REQUEST_BYTES),
        Input::Hot(_) => (direct::HOT_REQUEST_TYPE, direct::MAX_HOT_BYTES),
    };
    if text(&parts.headers, "content-type") != Some(content_type) {
        return plain_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "invalid resolution content type",
        );
    }
    let Some(expected_sha) = text(&parts.headers, "x-bz-foundation-request-sha256") else {
        return plain_error(StatusCode::BAD_REQUEST, "missing request SHA256");
    };
    if expected_sha.len() != 64
        || !expected_sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return plain_error(StatusCode::BAD_REQUEST, "invalid request SHA256");
    }
    let expected_sha = expected_sha.to_owned();
    let Some(permit) = acquire_permit(&state).await else {
        return plain_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "resolution capacity unavailable",
        );
    };
    let bytes =
        match tokio::time::timeout(std::time::Duration::from_secs(10), to_bytes(body, bound)).await
        {
            Ok(Ok(body)) => body,
            Ok(Err(_)) => {
                return plain_error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "resolution request exceeds byte bound",
                );
            }
            Err(_) => {
                return plain_error(
                    StatusCode::REQUEST_TIMEOUT,
                    "resolution request body timeout",
                );
            }
        };
    state.counters.resolves.fetch_add(1, Ordering::Relaxed);
    state
        .counters
        .request_bytes
        .fetch_add(bytes.len() as u64, Ordering::Relaxed);
    if matches!(input, Input::Hot(_)) {
        state
            .counters
            .raw_block_resolves
            .fetch_add(1, Ordering::Relaxed);
    }
    let catalog = state.catalog.clone();
    let request_sha = expected_sha.clone();
    let started = Instant::now();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work(catalog.as_ref(), bytes, &expected_sha, input)
    })
    .await;
    match result {
        Ok(Ok(value)) => {
            state
                .counters
                .pread_calls
                .fetch_add(value.calls, Ordering::Relaxed);
            state
                .counters
                .pread_bytes
                .fetch_add(value.bytes, Ordering::Relaxed);
            state
                .counters
                .cpu_ns
                .fetch_add(value.profile.total.cpu_ns, Ordering::Relaxed);
            resolved_response(
                &state,
                &value,
                Some(&request_sha),
                "BYPASS",
                started.elapsed().as_micros() as u64,
            )
        }
        Ok(Err(error)) => {
            state
                .counters
                .resolve_errors
                .fetch_add(1, Ordering::Relaxed);
            match error.slot {
                Some(slot) => unavailable(
                    &state,
                    slot,
                    error.status,
                    error.message,
                    Some(&request_sha),
                ),
                None => plain_error(error.status, error.message),
            }
        }
        Err(_) => {
            state
                .counters
                .resolve_errors
                .fetch_add(1, Ordering::Relaxed);
            plain_error(StatusCode::SERVICE_UNAVAILABLE, "resolution task failed")
        }
    }
}
fn resolved_response(
    state: &AppState,
    value: &WorkOutput,
    request_sha: Option<&str>,
    cache_label: &'static str,
    elapsed: u64,
) -> Response {
    resolved_response_with_type(state, value, RESPONSE_TYPE, request_sha, cache_label, elapsed)
}

fn resolved_response_with_type(
    state: &AppState,
    value: &WorkOutput,
    content_type: &'static str,
    request_sha: Option<&str>,
    cache_label: &'static str,
    elapsed: u64,
) -> Response {
    let mut reply = response(
        state,
        StatusCode::OK,
        "resolution",
        content_type,
        value.payload.body.clone(),
        &value.payload.sha256,
    );
    let headers = reply.headers_mut();
    for (name, value) in [
        ("x-bz-foundation-commitment", "finalized"),
        ("x-bz-foundation-signatures", "archive"),
        ("x-bz-foundation-locator", value.payload.locator.as_str()),
        ("x-bz-foundation-cache", cache_label),
    ] {
        headers.insert(name, value.parse().expect("validated protocol header"));
    }
    if let Some(sha) = request_sha {
        headers.insert(
            "x-bz-foundation-request-sha256",
            sha.parse().expect("validated protocol header"),
        );
    }
    let p = &value.profile;
    let mut num_buf = itoa::Buffer::new();
    for (name, value) in [
        ("x-bz-foundation-pread-calls", value.calls),
        ("x-bz-foundation-pread-bytes", value.bytes),
        ("x-bz-foundation-resolve-micros", elapsed),
        ("x-bz-foundation-cpu-micros", p.total.cpu_ns / 1000),
        ("x-bz-foundation-work-micros", p.total.wall_ns / 1000),
        (
            "x-bz-foundation-request-sha-micros",
            p.request_sha.wall_ns / 1000,
        ),
        (
            "x-bz-foundation-request-sha-cpu-micros",
            p.request_sha.cpu_ns / 1000,
        ),
        (
            "x-bz-foundation-decompress-micros",
            p.decompress.wall_ns / 1000,
        ),
        (
            "x-bz-foundation-decompress-cpu-micros",
            p.decompress.cpu_ns / 1000,
        ),
        (
            "x-bz-foundation-hot-decode-micros",
            p.hot_decode.wall_ns / 1000,
        ),
        (
            "x-bz-foundation-hot-decode-cpu-micros",
            p.hot_decode.cpu_ns / 1000,
        ),
        ("x-bz-foundation-collect-micros", p.collect.wall_ns / 1000),
        (
            "x-bz-foundation-collect-cpu-micros",
            p.collect.cpu_ns / 1000,
        ),
        (
            "x-bz-foundation-table-resolve-micros",
            p.table_resolve.wall_ns / 1000,
        ),
        (
            "x-bz-foundation-table-resolve-cpu-micros",
            p.table_resolve.cpu_ns / 1000,
        ),
        ("x-bz-foundation-encode-micros", p.encode.wall_ns / 1000),
        ("x-bz-foundation-encode-cpu-micros", p.encode.cpu_ns / 1000),
    ] {
        headers.insert(
            name,
            axum::http::HeaderValue::from_str(num_buf.format(value))
                .expect("numeric profile header"),
        );
    }
    reply
}
async fn info(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !authorized(&headers, &state) {
        return plain_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    axum::Json(json!({"version":1,"source_prefix":state.catalog.source_prefix(),"generation":state.catalog.generation(),"cache_storage":"none","resolution_ram_cache":"disabled","cache":{"enabled":false,"bytes":0,"entries":0,"hits":0,"misses":0,"evictions":0,"limit_bytes":0},"lookups":state.counters.lookups.load(Ordering::Relaxed),"resolves":state.counters.resolves.load(Ordering::Relaxed),"raw_block_resolves":state.counters.raw_block_resolves.load(Ordering::Relaxed),"pubkey_lookups":state.counters.pubkey_lookups.load(Ordering::Relaxed),"id_batch_lookups":state.counters.id_batch_lookups.load(Ordering::Relaxed),"index_page_lookups":state.counters.index_page_lookups.load(Ordering::Relaxed),"local_pread_calls":state.counters.pread_calls.load(Ordering::Relaxed),"local_pread_bytes":state.counters.pread_bytes.load(Ordering::Relaxed),"request_bytes":state.counters.request_bytes.load(Ordering::Relaxed),"resolve_errors":state.counters.resolve_errors.load(Ordering::Relaxed),"available_permits":state.permits.available_permits(),"blocking_thread_cpu_ns":state.counters.cpu_ns.load(Ordering::Relaxed),"cpu_scope":"CLOCK_THREAD_CPUTIME_ID around synchronous blocking request work, including SHA, decode, collection, local resolution and response encoding; HTTP transport is excluded","raw_signature_bytes_read":0,"persistent_result_files":0,"recent_enabled":state.recent.is_some(),"recent_storage":"existing_read_only_producer_window","recent_result_cache":false,"recent_reads":state.counters.recent_reads.load(Ordering::Relaxed),"recent_hits":state.counters.recent_hits.load(Ordering::Relaxed),"recent_misses":state.counters.recent_misses.load(Ordering::Relaxed),"recent_errors":state.counters.recent_errors.load(Ordering::Relaxed),"recent_frame_bytes":state.counters.recent_frame_bytes.load(Ordering::Relaxed),"recent_blocking_thread_cpu_ns":state.counters.recent_cpu_ns.load(Ordering::Relaxed),"recent_blocking_work_ns":state.counters.recent_work_ns.load(Ordering::Relaxed),"recent_cpu_scope":"CLOCK_THREAD_CPUTIME_ID around read-only source checks, frame/root verification and archive-miss hash read; excludes HTTP and metadata/header encoding","raw_signature_bytes_read_scope":"local epoch resolution IO only; recent frames include original signatures"})).into_response()
}

#[cfg(test)]
#[path = "http_tests.rs"]
mod tests;
