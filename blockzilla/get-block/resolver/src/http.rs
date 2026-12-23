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
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use blockzilla_get_block::{
    foundation_protocol::ResolveRequestV1, slot_references::MAX_REQUEST_BYTES, slot_resolution,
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

// Pre-validated static header names & common values (eliminates per-request HeaderName parsing/hashing).
const H_PROTOCOL: HeaderName = HeaderName::from_static("x-bz-foundation-protocol");
const H_GENERATION: HeaderName = HeaderName::from_static("x-bz-foundation-generation");
const H_SOURCE_PREFIX: HeaderName = HeaderName::from_static("x-bz-foundation-source-prefix");
const H_RESULT: HeaderName = HeaderName::from_static("x-bz-foundation-result");
const H_SHA256: HeaderName = HeaderName::from_static("x-bz-foundation-sha256");
const H_COMMITMENT: HeaderName = HeaderName::from_static("x-bz-foundation-commitment");
const H_SIGNATURES: HeaderName = HeaderName::from_static("x-bz-foundation-signatures");
const H_LOCATOR: HeaderName = HeaderName::from_static("x-bz-foundation-locator");
const H_CACHE: HeaderName = HeaderName::from_static("x-bz-foundation-cache");
const H_REQ_SHA256: HeaderName = HeaderName::from_static("x-bz-foundation-request-sha256");
const H_PREAD_CALLS: HeaderName = HeaderName::from_static("x-bz-foundation-pread-calls");
const H_PREAD_BYTES: HeaderName = HeaderName::from_static("x-bz-foundation-pread-bytes");
const H_RESOLVE_US: HeaderName = HeaderName::from_static("x-bz-foundation-resolve-micros");
const H_PREFIX_IDS: HeaderName = HeaderName::from_static("x-bz-foundation-prefix-ids");
const H_CPU_US: HeaderName = HeaderName::from_static("x-bz-foundation-cpu-micros");
const H_WORK_US: HeaderName = HeaderName::from_static("x-bz-foundation-work-micros");
const H_REQ_SHA_US: HeaderName = HeaderName::from_static("x-bz-foundation-request-sha-micros");
const H_REQ_SHA_CPU_US: HeaderName =
    HeaderName::from_static("x-bz-foundation-request-sha-cpu-micros");
const H_DECOMP_US: HeaderName = HeaderName::from_static("x-bz-foundation-decompress-micros");
const H_DECOMP_CPU_US: HeaderName =
    HeaderName::from_static("x-bz-foundation-decompress-cpu-micros");
const H_HOT_DEC_US: HeaderName = HeaderName::from_static("x-bz-foundation-hot-decode-micros");
const H_HOT_DEC_CPU_US: HeaderName =
    HeaderName::from_static("x-bz-foundation-hot-decode-cpu-micros");
const H_COLLECT_US: HeaderName = HeaderName::from_static("x-bz-foundation-collect-micros");
const H_COLLECT_CPU_US: HeaderName = HeaderName::from_static("x-bz-foundation-collect-cpu-micros");
const H_TBL_US: HeaderName = HeaderName::from_static("x-bz-foundation-table-resolve-micros");
const H_TBL_CPU_US: HeaderName =
    HeaderName::from_static("x-bz-foundation-table-resolve-cpu-micros");
const H_ENCODE_US: HeaderName = HeaderName::from_static("x-bz-foundation-encode-micros");
const H_ENCODE_CPU_US: HeaderName = HeaderName::from_static("x-bz-foundation-encode-cpu-micros");

#[inline(always)]
fn u64_header_value(num_buf: &mut itoa::Buffer, value: u64) -> HeaderValue {
    if value == 0 {
        HeaderValue::from_static("0")
    } else {
        HeaderValue::from_str(num_buf.format(value)).expect("numeric header value")
    }
}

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
    generation_hdr: HeaderValue,
    source_prefix_hdr: HeaderValue,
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
    let source_prefix_hdr = HeaderValue::from_str(catalog.source_prefix())
        .map_err(|_| anyhow::anyhow!("catalog source_prefix is not valid header text"))?;
    let generation_hdr = HeaderValue::from_str(catalog.generation())
        .map_err(|_| anyhow::anyhow!("catalog generation is not valid header text"))?;
    let state = Arc::new(AppState {
        catalog,
        generation_hdr,
        source_prefix_hdr,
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
        .route("/v1/block-range/{start}/{count}", get(block_range))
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
    result: &'static str,
    content_type: &'static str,
    body: Bytes,
    sha256: &str,
) -> Response {
    let mut num_buf = itoa::Buffer::new();
    let len_hdr = u64_header_value(&mut num_buf, body.len() as u64);
    let mut reply = Response::new(Body::from(body));
    *reply.status_mut() = status;
    let headers = reply.headers_mut();
    headers.reserve(32);
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CONTENT_LENGTH, len_hdr);
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(H_PROTOCOL, HeaderValue::from_static("1"));
    headers.insert(H_GENERATION, state.generation_hdr.clone());
    headers.insert(H_SOURCE_PREFIX, state.source_prefix_hdr.clone());
    headers.insert(H_RESULT, HeaderValue::from_static(result));
    headers.insert(
        H_SHA256,
        HeaderValue::from_str(sha256).expect("hex sha256 header"),
    );
    reply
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
    let query_str = query.as_deref().unwrap_or("");
    let not_pending = query_str != "pending=1";
    let include_votes = !query_str
        .split('&')
        .any(|p| p == "votes=false" || p == "votes=0");
    let include_rewards = !query_str
        .split('&')
        .any(|p| p == "rewards=false" || p == "rewards=0");
    let consensus_only = query_str.split('&').any(|p| p == "mode=consensus");
    let verbose_profile = text(&headers, "x-bz-foundation-read-mode")
        .is_some_and(|m| m != "normal")
        || query_str.split('&').any(|p| p == "profile=1");
    let prefix_limit = match text(&headers, "x-bz-prefix-ids") {
        None | Some("") | Some("0") => 0u32,
        Some("65536") => blockzilla_archive_v2::V3_HOT_PREFIX_PUBKEY_LIMIT,
        Some(_) => return plain_error(StatusCode::BAD_REQUEST, "invalid x-bz-prefix-ids header"),
    };
    let wants_v3_direct =
        not_pending && accept.is_some_and(|a| a.contains(V3_RESOLUTION_CONTENT_TYPE));
    let wants_direct_resolution = not_pending && accept.is_some_and(|a| a.contains(RESPONSE_TYPE));
    if wants_v3_direct && state.catalog.has_frame0(slot) {
        let started = Instant::now();
        let direct_res = if state.catalog.is_v3_slot_ram_pinned(slot) {
            // 100% HugePage RAM-pinned epoch (~100 µs pure CPU, 0 disk I/O): run inline
            // to skip `spawn_blocking` thread-pool futex + `eventfd_write` round-trip.
            let _permit = permit.take();
            Ok(work_direct_v3_slot(
                state.catalog.as_ref(),
                slot,
                include_votes,
                include_rewards,
                consensus_only,
                prefix_limit,
            ))
        } else {
            let catalog = state.catalog.clone();
            let task_permit = permit.take();
            tokio::task::spawn_blocking(move || {
                let _permit = task_permit;
                work_direct_v3_slot(
                    catalog.as_ref(),
                    slot,
                    include_votes,
                    include_rewards,
                    consensus_only,
                    prefix_limit,
                )
            })
            .await
        };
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
                    verbose_profile,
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

async fn block_range(
    State(state): State<Arc<AppState>>,
    Path((start, count)): Path<(u64, u32)>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    if !authorized(&headers, &state) {
        return plain_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if !pinned(&headers, &state) {
        return plain_error(StatusCode::CONFLICT, "source identity differs");
    }
    if count == 0 || count > blockzilla_get_block::v3_resolution::V3_RANGE_MAX_COUNT {
        return plain_error(StatusCode::BAD_REQUEST, "range count must be 1..=64");
    }
    let query_str = query.as_deref().unwrap_or("");
    let include_votes = !query_str
        .split('&')
        .any(|p| p == "votes=false" || p == "votes=0");
    let include_rewards = !query_str
        .split('&')
        .any(|p| p == "rewards=false" || p == "rewards=0");
    let consensus_only = query_str.split('&').any(|p| p == "mode=consensus");
    let prefix_limit = match text(&headers, "x-bz-prefix-ids") {
        None | Some("") | Some("0") => 0u32,
        Some("65536") => blockzilla_archive_v2::V3_HOT_PREFIX_PUBKEY_LIMIT,
        Some(_) => return plain_error(StatusCode::BAD_REQUEST, "invalid x-bz-prefix-ids header"),
    };
    if !state.catalog.has_frame0(start) {
        return unavailable(
            &state,
            start,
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
    state.counters.lookups.fetch_add(1, Ordering::Relaxed);
    let started = Instant::now();
    let res = if state.catalog.is_v3_slot_ram_pinned(start) {
        let _permit = permit;
        Ok(state.catalog.resolve_v3_slot_range_wire(
            start,
            count,
            include_votes,
            include_rewards,
            consensus_only,
            prefix_limit,
        ))
    } else {
        let catalog = state.catalog.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            catalog.resolve_v3_slot_range_wire(
                start,
                count,
                include_votes,
                include_rewards,
                consensus_only,
                prefix_limit,
            )
        })
        .await
    };
    match res {
        Ok(Ok(Some(wire))) => {
            state
                .counters
                .resolves
                .fetch_add(u64::from(wire.entry_count), Ordering::Relaxed);
            state
                .counters
                .pread_calls
                .fetch_add(wire.pread_calls, Ordering::Relaxed);
            state
                .counters
                .pread_bytes
                .fetch_add(wire.pread_bytes, Ordering::Relaxed);
            let sha = hex::encode(Sha256::digest(&wire.body));
            let mut reply = response(
                &state,
                StatusCode::OK,
                "range",
                blockzilla_get_block::v3_resolution::V3_RANGE_RESOLUTION_CONTENT_TYPE,
                Bytes::from(wire.body),
                &sha,
            );
            let mut num_buf = itoa::Buffer::new();
            let rh = reply.headers_mut();
            rh.insert(H_CACHE, HeaderValue::from_static("FRAME0"));
            rh.insert(
                H_PREAD_CALLS,
                u64_header_value(&mut num_buf, wire.pread_calls),
            );
            rh.insert(
                H_PREAD_BYTES,
                u64_header_value(&mut num_buf, wire.pread_bytes),
            );
            rh.insert(
                H_RESOLVE_US,
                u64_header_value(&mut num_buf, started.elapsed().as_micros() as u64),
            );
            if wire.prefix_limit > 0 {
                rh.insert(
                    H_PREFIX_IDS,
                    u64_header_value(&mut num_buf, u64::from(wire.prefix_limit)),
                );
            }
            reply
        }
        Ok(Ok(None)) => unavailable(
            &state,
            start,
            StatusCode::NOT_FOUND,
            "coverage_unavailable",
            None,
        ),
        Ok(Err(error)) => {
            eprintln!("block-range failed start={start} count={count}: {error:#}");
            state
                .counters
                .resolve_errors
                .fetch_add(1, Ordering::Relaxed);
            unavailable(&state, start, StatusCode::CONFLICT, "source_changed", None)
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
        prefix_limit: 0,
    }))
}

fn work_direct_v3_slot(
    catalog: &dyn ResolutionCatalog,
    slot: u64,
    include_votes: bool,
    include_rewards: bool,
    consensus_only: bool,
    prefix_limit: u32,
) -> std::result::Result<Option<WorkOutput>, Failure> {
    let total = Clock::start()
        .map_err(|_| Failure::plain(StatusCode::SERVICE_UNAVAILABLE, "CPU clock unavailable"))?;
    let mut profile = Profile::default();
    let stage = Clock::start()
        .map_err(|_| Failure::plain(StatusCode::SERVICE_UNAVAILABLE, "CPU clock unavailable"))?;
    let Some(resolved) = catalog
        .resolve_v3_slot_direct_wire_with_prefix(
            slot,
            include_votes,
            include_rewards,
            consensus_only,
            prefix_limit,
        )
        .map_err(|error| {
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
    let locator = URL_SAFE_NO_PAD.encode(&resolved.locator_bytes);
    if locator.len() > 4096 {
        return Err(Failure::tagged(
            slot,
            StatusCode::CONFLICT,
            "source_changed",
        ));
    }
    let sha_bytes: [u8; 32] = Sha256::digest(&resolved.body).into();
    let payload = Payload {
        sha256: hex::encode(sha_bytes),
        body: Bytes::from(resolved.body),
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
        prefix_limit: resolved.prefix_limit,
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
    let inline_pinned = query.pubkey.is_none()
        && query.program.is_none()
        && state.catalog.is_v3_slot_ram_pinned(slot);
    let work_frame0 = move || -> anyhow::Result<Option<serde_json::Value>> {
        let _permit = permit;
        let Some(f0r) = catalog.read_frame0_direct(slot)? else {
            return Ok(None);
        };
        match &f0r.payload {
            crate::Frame0Payload::V6 {
                frame0: f0,
                ctx,
                f1a_len,
                f2_len,
                f1b_len,
                f3_len,
                c_len,
                vote_sig_count,
                incomplete_metadata,
            } => {
                let mut obj = json!({
                    "slot": f0.slot,
                    "parentSlot": ctx.parent_slot,
                    "blockhash": encode_base58_32(&f0r.blockhash),
                    "previousBlockhash": encode_base58_32(&f0r.previous_blockhash),
                    "blockTime": ctx.block_time.filter(|&t| t != 0),
                    "blockHeight": ctx.block_height,
                    "txCount": f0.total_tx_count(),
                    "mainTxCount": f0.main_tx_count,
                    "voteTxCount": f0.vote_tx_count,
                    "hasVoteLane": f0.has_vote_lane(),
                    "hasConsensusMeta": ctx.has_consensus_meta,
                    "incompleteMetadata": incomplete_metadata,
                    "rewardCount": if ctx.rewards_kind == blockzilla_archive_v2::ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY {
                        serde_json::Value::Null
                    } else {
                        json!(0)
                    },
                    "hasRewardsEnvelope": ctx.rewards_kind != blockzilla_archive_v2::ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE,
                    "firstSignatureOrdinal": 0,
                    "signatureCount": f0r.signature_count,
                    "mainSigCount": f0.main_sig_total(),
                    "voteSigCount": vote_sig_count,
                    "uniquePubkeyIds": f0.all_pubkey_count(),
                    "uniquePubkeyRaws": 0,
                    "uniquePrograms": f0.main_program_lids.len(),
                    "uniqueMints": f0.block_mints.len(),
                    "uniqueBlockhashes": f0.block_blockhash_ids.len(),
                    "compressedBytes": f0r.compressed_len,
                    "fetchedBytes": 0,
                    "uncompressedBytes": 0,
                    "frame0UncompressedBytes": f0r.frame0_uncompressed_len,
                    "frameCompressedBytes": [
                        f0r.frame0_compressed_len,
                        f1a_len,
                        f2_len,
                        f1b_len,
                        f3_len,
                        c_len
                    ],
                    "blockVersion": 6,
                    "source": "bz2_frame0_mmap",
                });
                let encode_rle_u8 = |counts: &[u8]| -> Vec<[u32; 2]> {
                    let mut runs: Vec<[u32; 2]> = Vec::new();
                    let mut i = 0usize;
                    while i < counts.len() {
                        let val = counts[i];
                        let mut j = i + 1;
                        while j < counts.len() && counts[j] == val {
                            j += 1;
                        }
                        runs.push([(j - i) as u32, u32::from(val)]);
                        i = j;
                    }
                    runs
                };
                if let Some(inline_off) = f0r.inline_signatures_offset {
                    obj["blocksFile"] =
                        json!(blockzilla_get_block::v3_resolution::v3_blocks_file_name(
                            f0r.blocks_short_name,
                            f0r.shard_id,
                        ));
                    if !f0.has_vote_lane() {
                        // Non-vote v6 blocks store all signatures contiguously at `inline_off`.
                        obj["inlineSignaturesOffset"] = json!(inline_off);
                    } else {
                        // A6 point 46: on v6 vote-lane blocks, signatures are split between
                        // `main_sigs` (`inline_off`) and the trailing `raw_vote_sigs` of Frame C.
                        // Omit legacy `inlineSignaturesOffset` so older Workers fail closed to
                        // `AccessFetchMode::Signatures` instead of slicing `C_zstd` bytes!
                        obj["mainSignaturesOffset"] = json!(inline_off);
                        let main_sig_bytes = u64::from(f0.main_sig_total()) * 64;
                        let vote_sig_bytes = u64::from(*vote_sig_count) * 64;
                        if u64::from(*c_len) >= vote_sig_bytes {
                            let c_zstd_len = u64::from(*c_len) - vote_sig_bytes;
                            if let Some(vote_off) = inline_off
                                .checked_add(main_sig_bytes)
                                .and_then(|v| v.checked_add(c_zstd_len))
                            {
                                obj["voteSignaturesOffset"] = json!(vote_off);
                            }
                        }
                    }
                }
                if query.signatures.is_some_and(|v| v != 0) {
                    if !f0.has_vote_lane() {
                        obj["signatureCountsRle"] = json!(encode_rle_u8(&f0.main_sig_counts));
                    } else {
                        // Omit legacy block-order `signatureCountsRle` on split-lane v6 blocks so
                        // legacy Workers never pair it with a contiguous range read.
                        obj["mainSigCountsRle"] = json!(encode_rle_u8(&f0.main_sig_counts));
                        obj["voteSigCountsRle"] = json!(encode_rle_u8(&f0.vote_sig_counts));
                        obj["voteBitmapBase64"] = json!(URL_SAFE_NO_PAD.encode(&f0.vote_bitmap));
                    }
                }
                let contains_id_v6 = |id: u32| -> bool {
                    f0.main_pubkey_ids.binary_search(&id).is_ok()
                        || f0.vote_only_pubkey_ids.binary_search(&id).is_ok()
                        || f0.reward_only_pubkey_ids.binary_search(&id).is_ok()
                };
                let contains_prog_v6 = |id: u32| -> bool {
                    f0.main_pubkey_ids
                        .binary_search(&id)
                        .ok()
                        .is_some_and(|idx| {
                            f0.main_program_lids
                                .binary_search(&((idx as u32) + 1))
                                .is_ok()
                        })
                };
                if let Some(pk) = query.pubkey.as_deref() {
                    if let Ok(id) = pk.parse::<u32>() {
                        let hit = contains_id_v6(id);
                        obj["containsPubkey"] = json!(hit);
                        obj["containsPubkeyId"] = json!(hit);
                        obj["filterCoverage"] = json!("exact_id");
                    } else if let Some(raw) = parse_pubkey_param(pk) {
                        if catalog.has_pubkey_index(epoch) {
                            match catalog.lookup_pubkey_id(epoch, &raw)? {
                                Some(id) => {
                                    let hit = contains_id_v6(id);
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
                        // A6 point 23: if the block has a Vote Lane, `VOTE_PROGRAM_ID` is invoked
                        // even when it does not appear in `main_program_lids`.
                        let is_vote_prog_id = f0.has_vote_lane()
                            && catalog.has_pubkey_index(epoch)
                            && catalog
                                .lookup_pubkey_id(epoch, &blockzilla_primitives::VOTE_PROGRAM_ID)?
                                == Some(id);
                        let hit = contains_prog_v6(id) || is_vote_prog_id;
                        obj["containsProgram"] = json!(hit);
                        obj["containsProgramId"] = json!(hit);
                        obj["programFilterCoverage"] = json!("exact_id");
                    } else if let Some(raw) = parse_pubkey_param(pg) {
                        if catalog.has_pubkey_index(epoch) {
                            match catalog.lookup_pubkey_id(epoch, &raw)? {
                                Some(id) => {
                                    let hit = contains_prog_v6(id)
                                        || (f0.has_vote_lane()
                                            && raw == blockzilla_primitives::VOTE_PROGRAM_ID);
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
                        } else if f0.has_vote_lane()
                            && raw == blockzilla_primitives::VOTE_PROGRAM_ID
                        {
                            obj["containsProgram"] = json!(true);
                            obj["containsProgramRaw"] = json!(false);
                            obj["programFilterCoverage"] = json!("exact_vote_lane");
                        } else {
                            obj["containsProgram"] = json!(false);
                            obj["containsProgramRaw"] = json!(false);
                            obj["programFilterCoverage"] = json!("mphf_unavailable");
                        }
                    } else {
                        anyhow::bail!("invalid program parameter");
                    }
                }
                return Ok(Some(obj));
            }
            crate::Frame0Payload::Legacy(f0) => {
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
                    obj["blocksFile"] =
                        json!(blockzilla_get_block::v3_resolution::v3_blocks_file_name(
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
            }
        }
    };
    let res = if inline_pinned {
        Ok(work_frame0())
    } else {
        tokio::task::spawn_blocking(work_frame0).await
    };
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
    state
        .counters
        .pubkey_lookups
        .fetch_add(1, Ordering::Relaxed);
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
        return plain_error(
            StatusCode::BAD_REQUEST,
            "resolve-ids payload length mismatch",
        );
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

    state
        .counters
        .id_batch_lookups
        .fetch_add(1, Ordering::Relaxed);
    let started = Instant::now();
    let total_ids = n_pk + n_bh + n_vt;
    let resolved = if total_ids <= 256
        || state
            .catalog
            .is_v3_slot_ram_pinned(epoch.saturating_mul(crate::catalog::SLOTS))
    {
        // Sub-microsecond HugePage/RAM-pinned slice copy: run inline without blocking-pool hop.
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
    prefix_limit: u32,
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
        prefix_limit: 0,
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
    resolved_response_with_type(
        state,
        value,
        RESPONSE_TYPE,
        request_sha,
        cache_label,
        elapsed,
        request_sha.is_some(),
    )
}

fn resolved_response_with_type(
    state: &AppState,
    value: &WorkOutput,
    content_type: &'static str,
    request_sha: Option<&str>,
    cache_label: &'static str,
    elapsed: u64,
    verbose_profile: bool,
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
    headers.insert(H_COMMITMENT, HeaderValue::from_static("finalized"));
    headers.insert(H_SIGNATURES, HeaderValue::from_static("archive"));
    headers.insert(
        H_LOCATOR,
        HeaderValue::from_str(value.payload.locator.as_str()).expect("validated locator header"),
    );
    headers.insert(H_CACHE, HeaderValue::from_static(cache_label));
    if let Some(sha) = request_sha {
        headers.insert(
            H_REQ_SHA256,
            HeaderValue::from_str(sha).expect("validated request sha header"),
        );
    }
    let mut num_buf = itoa::Buffer::new();
    for (name, val) in [
        (H_PREAD_CALLS, value.calls),
        (H_PREAD_BYTES, value.bytes),
        (H_RESOLVE_US, elapsed),
    ] {
        headers.insert(name, u64_header_value(&mut num_buf, val));
    }
    if value.prefix_limit > 0 {
        headers.insert(
            H_PREFIX_IDS,
            u64_header_value(&mut num_buf, u64::from(value.prefix_limit)),
        );
    }
    if verbose_profile {
        let p = &value.profile;
        for (name, val) in [
            (H_CPU_US, p.total.cpu_ns / 1000),
            (H_WORK_US, p.total.wall_ns / 1000),
            (H_REQ_SHA_US, p.request_sha.wall_ns / 1000),
            (H_REQ_SHA_CPU_US, p.request_sha.cpu_ns / 1000),
            (H_DECOMP_US, p.decompress.wall_ns / 1000),
            (H_DECOMP_CPU_US, p.decompress.cpu_ns / 1000),
            (H_HOT_DEC_US, p.hot_decode.wall_ns / 1000),
            (H_HOT_DEC_CPU_US, p.hot_decode.cpu_ns / 1000),
            (H_COLLECT_US, p.collect.wall_ns / 1000),
            (H_COLLECT_CPU_US, p.collect.cpu_ns / 1000),
            (H_TBL_US, p.table_resolve.wall_ns / 1000),
            (H_TBL_CPU_US, p.table_resolve.cpu_ns / 1000),
            (H_ENCODE_US, p.encode.wall_ns / 1000),
            (H_ENCODE_CPU_US, p.encode.cpu_ns / 1000),
        ] {
            headers.insert(name, u64_header_value(&mut num_buf, val));
        }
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
mod tests {
    use super::*;
    use crate::catalog::{Catalog, SLOTS};
    use blockzilla_archive_v2::{
        ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO, ARCHIVE_V3_STORED_FRAMES_FULL,
        ArchiveV3BlockhashRegistryHeader, ArchiveV3Frame0V6, ArchiveV3VoteHashRegistryHeader,
        CompactVoteRef, F0_V6_FLAG_HAS_VOTE_LANE, FRAME0_SIDECAR_DATA, encode_frame0_v3_header,
        encode_merged_blockhash_registry_v3, encode_v6_frame0, encode_vote_hash_registry_header_v2,
        encode_vote_hash_row_v2, frame0_v3_data_offset,
    };
    use blockzilla_get_block::slot_index::{
        SLOT_INDEX_HEADER_LEN, SLOT_INDEX_V2_FILE, SLOT_INDEX_V3_REWARDS_NONE,
        SLOT_INDEX_V4_FLAG_FIRST_SEEN_REGISTRY, SLOT_INDEX_V4_ROW_FLAG_HAS_CONSENSUS_META,
        SLOT_INDEX_V4_ROW_FLAG_HAS_VOTE_LANE, SLOT_INDEX_V4_ROW_LEN, SLOT_INDEX_V4_VERSION,
        SlotIndexHeaderV3, SlotIndexRowV3, encode_header_v3, encode_row_v4, row_offset_v3,
    };
    use blockzilla_registry::KeyIndex;
    use http_body_util::BodyExt;
    use std::fs;
    use tower::ServiceExt;

    #[tokio::test]
    async fn v6_frame0_endpoint_splits_vote_lane_sigs_and_matches_vote_program_id() {
        let temp = tempfile::tempdir().unwrap();
        let slots = SLOTS;
        let dir = temp.path().join("epoch-1");
        fs::create_dir_all(&dir).unwrap();

        // Registry keys: id=1 main payer, id=2 main prog, id=3 vote account (7b),
        // id=4 VOTE_PROGRAM_ID (7b — NOT in main_program_lids!).
        let reg_keys: [[u8; 32]; 4] = [
            [1u8; 32],
            [2u8; 32],
            [3u8; 32],
            blockzilla_primitives::VOTE_PROGRAM_ID,
        ];
        let mut reg_bytes = Vec::with_capacity(4 * 32);
        for k in &reg_keys {
            reg_bytes.extend_from_slice(k);
        }
        fs::write(dir.join("registry.bin"), &reg_bytes).unwrap();
        KeyIndex::build_from_slice(&reg_keys)
            .write_v3(&dir.join("registry.mphf"))
            .unwrap();

        // Blockhash registry (2 tail + 2 produced blocks).
        let bh_hdr = ArchiveV3BlockhashRegistryHeader {
            epoch: 1,
            tail_count: 2,
            flags: ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO,
            prev_last_slot: slots - 1,
        };
        let bh_bytes = encode_merged_blockhash_registry_v3(
            &bh_hdr,
            &[[0xA0u8; 32], [0xA1u8; 32]],
            &[[0xA2u8; 32], [0xA3u8; 32]],
            slots,
        )
        .unwrap();
        fs::write(dir.join("blockhash_registry.bin"), &bh_bytes).unwrap();

        // Vote hash registry (2 blocks, 64 B rows).
        let vh_hdr = ArchiveV3VoteHashRegistryHeader {
            epoch: 1,
            block_count: 2,
            row_len: 64,
            build_id: [0u8; 16],
        };
        let mut vh_bytes = encode_vote_hash_registry_header_v2(&vh_hdr)
            .unwrap()
            .to_vec();
        encode_vote_hash_row_v2(Some([0x11u8; 32]), Some([0x22u8; 32]), 64, &mut vh_bytes).unwrap();
        encode_vote_hash_row_v2(None, None, 64, &mut vh_bytes).unwrap();
        fs::write(dir.join("vote_hash_registry.bin"), &vh_bytes).unwrap();

        // Block 0 (slot = slots): Vote-Lane block; VOTE_PROGRAM_ID (id=4) is ONLY in 7b!
        let f0_vote = ArchiveV3Frame0V6 {
            f0_flags: F0_V6_FLAG_HAS_VOTE_LANE,
            slot: slots,
            main_tx_count: 1,
            vote_tx_count: 2,
            max_main_id: 2,
            main_pubkey_ids: vec![1, 2],
            main_program_lids: vec![2],
            block_mints: Vec::new(),
            max_vote_id: 4,
            vote_only_pubkey_ids: vec![3, 4],
            block_blockhash_ids: vec![1],
            block_vote_refs: vec![CompactVoteRef {
                block_id: 0,
                presence_mask: 3,
            }],
            main_sig_counts: vec![2],
            vote_sig_counts: vec![1, 2],
            vote_bitmap: vec![0b0000_0110], // tx0=main, tx1=vote, tx2=vote
            reward_only_pubkey_ids: Vec::new(),
        };
        // Block 1 (slot = slots + 1): Alpenglow / non-vote v6 block.
        let f0_novote = ArchiveV3Frame0V6 {
            f0_flags: 0,
            slot: slots + 1,
            main_tx_count: 2,
            vote_tx_count: 0,
            max_main_id: 2,
            main_pubkey_ids: vec![1, 2],
            main_program_lids: vec![2],
            block_mints: Vec::new(),
            max_vote_id: 0,
            vote_only_pubkey_ids: Vec::new(),
            block_blockhash_ids: vec![2],
            block_vote_refs: Vec::new(),
            main_sig_counts: vec![1, 1],
            vote_sig_counts: Vec::new(),
            vote_bitmap: Vec::new(),
            reward_only_pubkey_ids: Vec::new(),
        };
        let f0_v_raw = encode_v6_frame0(&f0_vote).unwrap();
        let f0_v_zst = zstd::bulk::compress(&f0_v_raw, 3).unwrap();
        let f0_nv_raw = encode_v6_frame0(&f0_novote).unwrap();
        let f0_nv_zst = zstd::bulk::compress(&f0_nv_raw, 3).unwrap();
        let mut bzf3 = Vec::new();
        let data_len = (f0_v_zst.len() + f0_nv_zst.len()) as u64;
        bzf3.extend_from_slice(&encode_frame0_v3_header(1, 2, data_len));
        let o0 = frame0_v3_data_offset(2).unwrap();
        let o1 = o0 + f0_v_zst.len() as u64;
        let o2 = o1 + f0_nv_zst.len() as u64;
        bzf3.extend_from_slice(&o0.to_le_bytes());
        bzf3.extend_from_slice(&o1.to_le_bytes());
        bzf3.extend_from_slice(&o2.to_le_bytes());
        bzf3.extend_from_slice(&f0_v_zst);
        bzf3.extend_from_slice(&f0_nv_zst);
        fs::write(dir.join(FRAME0_SIDECAR_DATA), &bzf3).unwrap();

        // Block 0 span: f0 + f1a(20) + f2(15) + f1b(30) + f3(25) + main_sigs(2*64=128) + C(c_zstd=60 + vote_sigs=3*64=192 => c_len=252)
        let r0 = SlotIndexRowV3 {
            block_id: 0,
            compressed_offset: SlotIndexRowV3::pack_sharded_offset(0, 0).unwrap(),
            block_time_delta: 0,
            f0_len: f0_v_zst.len() as u32,
            f1_len: 50,
            f2_len: 15,
            f3_len: 25,
            signature_count: 2,
            rewards_kind: SLOT_INDEX_V3_REWARDS_NONE,
            row_flags: SLOT_INDEX_V4_ROW_FLAG_HAS_VOTE_LANE,
            f1a_len: 20,
            f1b_len: 30,
            c_len: 252,
        };
        let r0_span = f0_v_zst.len() as u32 + 20 + 15 + 30 + 25 + 128 + 252;
        let r1 = SlotIndexRowV3 {
            block_id: 1,
            compressed_offset: SlotIndexRowV3::pack_sharded_offset(0, r0_span).unwrap(),
            block_time_delta: 1,
            f0_len: f0_nv_zst.len() as u32,
            f1_len: 40,
            f2_len: 10,
            f3_len: 10,
            signature_count: 2,
            rewards_kind: SLOT_INDEX_V3_REWARDS_NONE,
            row_flags: SLOT_INDEX_V4_ROW_FLAG_HAS_CONSENSUS_META,
            f1a_len: 20,
            f1b_len: 20,
            c_len: 40,
        };
        let r1_span = f0_nv_zst.len() as u32 + 20 + 10 + 20 + 10 + 128 + 40;
        let hdr = SlotIndexHeaderV3 {
            version: SLOT_INDEX_V4_VERSION,
            flags: SLOT_INDEX_V4_FLAG_FIRST_SEEN_REGISTRY,
            epoch: 1,
            slot_count: slots as u32,
            first_slot: slots,
            block_count: 2,
            registry_pubkey_count: 4,
            blocks_bytes: u64::from(r0_span + r1_span),
            prev_last_slot_delta: 1,
            first_block_height_block_id: 0,
            first_block_height: 100,
            base_block_time: 1_700_000_000,
            blockhash_tail_count: 2,
            vote_hash_row_len: 64,
            zstd_level: 3,
            shard_count: 1,
            build_id: [0u8; 16],
            registry_sha256_prefix: [0u8; 8],
            blockhash_registry_sha256_prefix: [0u8; 8],
            vote_hash_registry_sha256_prefix: [0u8; 8],
            block_version: 6,
            stored_frames_mask: ARCHIVE_V3_STORED_FRAMES_FULL,
        };
        let mut dense = vec![0u8; hdr.file_len().unwrap() as usize];
        dense[..SLOT_INDEX_HEADER_LEN].copy_from_slice(&encode_header_v3(&hdr).unwrap());
        let p0 = row_offset_v3(&hdr, slots).unwrap() as usize;
        dense[p0..p0 + SLOT_INDEX_V4_ROW_LEN].copy_from_slice(&encode_row_v4(&r0).unwrap());
        let p1 = row_offset_v3(&hdr, slots + 1).unwrap() as usize;
        dense[p1..p1 + SLOT_INDEX_V4_ROW_LEN].copy_from_slice(&encode_row_v4(&r1).unwrap());
        fs::write(dir.join(SLOT_INDEX_V2_FILE), &dense).unwrap();

        let catalog = Arc::new(
            Catalog::load_from_mirror_dir(
                temp.path(),
                "compact-v3".to_owned(),
                "v6-http-test".to_owned(),
            )
            .unwrap(),
        );
        let token = "test-secret-token-123456";
        let app = router(catalog, token, 0, 4).unwrap();

        let get_json = |uri: String| {
            let app = app.clone();
            async move {
                let req = Request::builder()
                    .uri(uri)
                    .header("authorization", format!("Bearer {token}"))
                    .header("x-bz-foundation-protocol", "1")
                    .header("x-bz-foundation-source-prefix", "compact-v3")
                    .header("x-bz-foundation-generation", "v6-http-test")
                    .body(Body::empty())
                    .unwrap();
                let resp = app.oneshot(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
            }
        };

        // 1. Vote-Lane block: omits legacy `inlineSignaturesOffset` & `signatureCountsRle`;
        // provides split `mainSignaturesOffset`, `voteSignaturesOffset`, RLEs, and bitmap!
        let vote_prog_b58 = encode_base58_32(&blockzilla_primitives::VOTE_PROGRAM_ID);
        let j0_b58 = get_json(format!(
            "/v1/frame0/{slots}?signatures=1&program={vote_prog_b58}"
        ))
        .await;
        let r0_json = &j0_b58["result"];
        assert!(r0_json.get("inlineSignaturesOffset").is_none());
        assert!(r0_json.get("signatureCountsRle").is_none());
        let expected_main_off = u64::from(f0_v_zst.len() as u32 + 20 + 15 + 30 + 25);
        assert_eq!(r0_json["mainSignaturesOffset"], json!(expected_main_off));
        assert_eq!(
            r0_json["voteSignaturesOffset"],
            json!(expected_main_off + 128 + 60)
        );
        assert_eq!(r0_json["mainSigCountsRle"], json!([[1, 2]]));
        assert_eq!(r0_json["voteSigCountsRle"], json!([[1, 1], [1, 2]]));
        assert_eq!(
            r0_json["voteBitmapBase64"],
            json!(URL_SAFE_NO_PAD.encode([0b0000_0110u8]))
        );
        // A6 point 23: VOTE_PROGRAM_ID matches via base58 AND numeric epoch ID (4)!
        assert_eq!(r0_json["containsProgram"], json!(true));
        let j0_id = get_json(format!("/v1/frame0/{slots}?program=4")).await;
        assert_eq!(j0_id["result"]["containsProgram"], json!(true));

        // 2. Non-vote v6 block: keeps contiguous `inlineSignaturesOffset` & `signatureCountsRle`,
        // and does NOT match VOTE_PROGRAM_ID!
        let j1 = get_json(format!("/v1/frame0/{}?signatures=1&program=4", slots + 1)).await;
        let r1_json = &j1["result"];
        let expected_r1_sig_off = u64::from(r0_span) + u64::from(f0_nv_zst.len() as u32 + 60);
        assert_eq!(
            r1_json["inlineSignaturesOffset"],
            json!(expected_r1_sig_off)
        );
        assert_eq!(r1_json["signatureCountsRle"], json!([[2, 1]]));
        assert!(r1_json.get("mainSignaturesOffset").is_none());
        assert_eq!(r1_json["containsProgram"], json!(false));
    }
}
