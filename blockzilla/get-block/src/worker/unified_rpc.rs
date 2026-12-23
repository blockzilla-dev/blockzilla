//! Unified REST + JSON-RPC 2.0 router for `getBlock`, native WASM `getTransaction` (`json` & `base64`),
//! batch `POST /v1/txs`, and resilient `BZ_TX_INDEX_ORIGIN_URL` proxy (`tx-status`, `address`,
//! `blockhash`, `signature`, `stats`).

use super::{
    tx_render::{TxEncoding, TxRenderError, TxRenderOptions},
    *,
};
use rustc_hash::FxHashMap;
use std::time::Duration;
use tx_locator_wire::{
    ALPENGLOW_FIRST_SLOT, GetTransactionStatusResponseV1, GetTransactionsRequestV1,
    MSG_STATUS_EXPIRED, RecentBlockhashCheck, RecentBlockhashesV1, TX_REQ_FLAG_BASE64_ENCODING,
    TX_REQ_FLAG_SUPPORT_V0, TX_REQ_FLAG_SUPPORT_V1, TX_REQ_FLAG_SUPPORT_V2, TxLocator,
    WINCODE_CONTENT_TYPE, format_pubkey_bs58, parse_pubkey_bs58, parse_tx_locator,
};

const RECENT_BLOCKHASH_ISOLATE_TTL_MS: f64 = 1_500.0;
const WINCODE_V1_CONTENT_TYPE: &str = "application/vnd.blockzilla.wincode; version=1";

struct CachedRecentBlockhashes {
    fetched_at_ms: f64,
    ring: RecentBlockhashesV1,
    wincode_bytes: Vec<u8>,
    live_min_slot: Option<u64>,
}

/// Compact, strictly bounded in-isolate byte LRU cache for immutable responses and decoded
/// slot bundles. Stores only pure immutable `bytes::Bytes` (zero I/O handles or request state).
struct BoundedByteCache {
    max_entries: usize,
    max_bytes: usize,
    total_bytes: usize,
    clock: u64,
    entries: FxHashMap<String, (u64, bytes::Bytes)>,
}

impl BoundedByteCache {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            max_bytes,
            total_bytes: 0,
            clock: 0,
            entries: FxHashMap::default(),
        }
    }

    fn get(&mut self, key: &str) -> Option<bytes::Bytes> {
        let next_clock = self.clock.wrapping_add(1);
        let (stamp, val) = self.entries.get_mut(key)?;
        self.clock = next_clock;
        *stamp = next_clock;
        Some(val.clone())
    }

    fn insert(&mut self, key: String, value: bytes::Bytes) {
        let len = value.len();
        if len > self.max_bytes {
            return;
        }
        if let Some((_, prev)) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.len());
        }
        while !self.entries.is_empty()
            && (self.entries.len() >= self.max_entries
                || self.total_bytes.saturating_add(len) > self.max_bytes)
        {
            let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, (stamp, _))| *stamp)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some((_, evicted)) = self.entries.remove(&oldest_key) {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.len());
            }
        }
        self.clock = self.clock.wrapping_add(1);
        self.total_bytes = self.total_bytes.saturating_add(len);
        self.entries.insert(key, (self.clock, value));
    }
}

const TX_STATUS_ISOLATE_MAX_ENTRIES: usize = 2_048;
const TX_STATUS_ISOLATE_MAX_BYTES: usize = 1024 * 1024;
const SINGLE_TX_ISOLATE_MAX_ENTRIES: usize = 512;
const SINGLE_TX_ISOLATE_MAX_BYTES: usize = 2 * 1024 * 1024;
const TX_SLOT_ISOLATE_MAX_ENTRIES: usize = 2;
const TX_SLOT_ISOLATE_MAX_BYTES: usize = 8 * 1024 * 1024;

thread_local! {
    static RECENT_BLOCKHASHES_CACHE: RefCell<Option<CachedRecentBlockhashes>> = const { RefCell::new(None) };
    static TX_STATUS_ISOLATE_CACHE: RefCell<BoundedByteCache> = RefCell::new(BoundedByteCache::new(
        TX_STATUS_ISOLATE_MAX_ENTRIES,
        TX_STATUS_ISOLATE_MAX_BYTES,
    ));
    static SINGLE_TX_ISOLATE_CACHE: RefCell<BoundedByteCache> = RefCell::new(BoundedByteCache::new(
        SINGLE_TX_ISOLATE_MAX_ENTRIES,
        SINGLE_TX_ISOLATE_MAX_BYTES,
    ));
    static TX_SLOT_ISOLATE_CACHE: RefCell<BoundedByteCache> = RefCell::new(BoundedByteCache::new(
        TX_SLOT_ISOLATE_MAX_ENTRIES,
        TX_SLOT_ISOLATE_MAX_BYTES,
    ));
}

const MAX_REQUEST_BYTES: usize = 1024 * 1024;
const MAX_BATCH_SIZE: usize = 1000;
/// Cap accumulated JSON-RPC batch response bytes so a batch of large `getBlock` calls
/// never exhausts Cloudflare Worker's 128 MB isolate memory ceiling (`I8`).
const MAX_BATCH_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const BATCH_SLOT_CONCURRENCY: usize = 6;
const RPC_BATCH_CONCURRENCY: usize = 6;
const DEFAULT_TX_ORIGIN_TIMEOUT_MS: u64 = 8_000;
const MIN_TX_ORIGIN_TIMEOUT_MS: u64 = 1_000;
const MAX_TX_ORIGIN_TIMEOUT_MS: u64 = 25_000;
const RETRY_AFTER_UNAVAILABLE_SECS: &str = "30";
const RETRY_AFTER_TIMEOUT_SECS: &str = "15";
const IMMUTABLE_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";
const MAX_CACHED_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
const MAX_TX_SLOT_CACHE_DECODED_BYTES: usize = 8_000_000;
const BATCH_PER_TX_CACHE_PROBE_LIMIT: usize = 64;
const BATCH_PER_TX_CACHE_PUT_LIMIT: usize = 16;
const ADDRESS_IMMUTABLE_FINALITY_MARGIN: u64 = 64;
const STRICT_LOCATOR_ERR: &str = "getTransaction only accepts a canonical (slot, txIndex) locator ([slot, txIndex], { slot, txIndex }, or '<slot>.<txIndex>'). Resolve a txid first with getTransactionStatus(txid) or getTransactionStatuses([txid]).";
const TX_INDEX_UNAVAILABLE_MSG: &str = "Transaction index backend is temporarily unavailable. Direct block and (slot, txIndex) transaction reads (/v1/block/:slot, /v1/block/:slot/:txIndex, /v1/txs) remain available.";
const TX_INDEX_TIMEOUT_MSG: &str = "Transaction index backend timed out. Direct block and (slot, txIndex) transaction reads (/v1/block/:slot, /v1/block/:slot/:txIndex, /v1/txs) remain available.";

#[derive(Debug, Clone, PartialEq, Eq)]
struct ApiError {
    status: u16,
    code: &'static str,
    rpc_code: i64,
    message: String,
    retryable: bool,
    retry_after: Option<&'static str>,
    upstream_status: Option<u16>,
    origin_status_header: Option<&'static str>,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: 400,
            code: "invalid_request",
            rpc_code: -32602,
            message: message.into(),
            retryable: false,
            retry_after: None,
            upstream_status: None,
            origin_status_header: None,
        }
    }

    fn unsupported_version(message: impl Into<String>) -> Self {
        Self {
            status: 400,
            code: "unsupported_transaction_version",
            rpc_code: -32015,
            message: message.into(),
            retryable: false,
            retry_after: None,
            upstream_status: None,
            origin_status_header: None,
        }
    }

    fn payload_too_large(message: impl Into<String>) -> Self {
        Self {
            status: 413,
            code: "payload_too_large",
            rpc_code: -32602,
            message: message.into(),
            retryable: false,
            retry_after: None,
            upstream_status: None,
            origin_status_header: None,
        }
    }

    fn status_err(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            rpc_code: if status == 400 { -32602 } else { -32000 },
            message: message.into(),
            retryable: status == 429 || status == 503,
            retry_after: (status == 503).then_some(RETRY_AFTER_UNAVAILABLE_SECS),
            upstream_status: None,
            origin_status_header: None,
        }
    }

    fn index_unconfigured() -> Self {
        Self {
            status: 503,
            code: "tx_index_unconfigured",
            rpc_code: -32053,
            message: "Transaction index backend is not configured on this worker. Direct block and (slot, txIndex) transaction reads remain available.".to_owned(),
            retryable: false,
            retry_after: None,
            upstream_status: None,
            origin_status_header: Some("unconfigured"),
        }
    }

    fn index_unavailable(upstream_status: Option<u16>) -> Self {
        Self {
            status: 503,
            code: "tx_index_unavailable",
            rpc_code: -32053,
            message: TX_INDEX_UNAVAILABLE_MSG.to_owned(),
            retryable: true,
            retry_after: Some(RETRY_AFTER_UNAVAILABLE_SECS),
            upstream_status,
            origin_status_header: Some("unavailable"),
        }
    }

    fn index_timeout() -> Self {
        Self {
            status: 503,
            code: "tx_index_timeout",
            rpc_code: -32053,
            message: TX_INDEX_TIMEOUT_MSG.to_owned(),
            retryable: true,
            retry_after: Some(RETRY_AFTER_TIMEOUT_SECS),
            upstream_status: None,
            origin_status_header: Some("timeout"),
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        Self {
            status: 500,
            code: "internal_error",
            rpc_code: -32000,
            message: message.into(),
            retryable: false,
            retry_after: None,
            upstream_status: None,
            origin_status_header: None,
        }
    }

    fn into_http_response(self) -> Result<Response> {
        let mut err_obj = serde_json::Map::with_capacity(4);
        err_obj.insert("code".into(), Value::from(self.code));
        err_obj.insert("message".into(), Value::from(self.message));
        if self.retryable {
            err_obj.insert("retryable".into(), Value::from(true));
        }
        if let Some(up) = self.upstream_status {
            err_obj.insert("upstreamStatus".into(), Value::from(up));
        }
        let body = serde_json::to_vec(&json!({
            "ok": false,
            "error": Value::Object(err_obj),
        }))
        .map_err(|e| worker::Error::RustError(e.to_string()))?;

        let mut extra: Vec<(&str, &str)> = Vec::with_capacity(2);
        if let Some(retry_after) = self.retry_after {
            extra.push(("Retry-After", retry_after));
        }
        if let Some(origin_hdr) = self.origin_status_header {
            extra.push(("X-Blockzilla-Origin-Status", origin_hdr));
        }
        bytes_response(
            body,
            self.status,
            "application/json; charset=utf-8",
            "no-store",
            &extra,
        )
    }

    fn to_rpc_error_bytes_raw(&self, id_raw: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + id_raw.len() + self.message.len());
        let mut ibuf = itoa::Buffer::new();
        out.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":");
        out.extend_from_slice(id_raw.as_bytes());
        out.extend_from_slice(b",\"error\":{\"code\":");
        out.extend_from_slice(ibuf.format(self.rpc_code).as_bytes());
        out.extend_from_slice(b",\"message\":");
        let _ = serde_json::to_writer(&mut out, &self.message);
        out.extend_from_slice(b",\"data\":{\"code\":\"");
        out.extend_from_slice(self.code.as_bytes());
        out.push(b'"');
        if self.retryable {
            out.extend_from_slice(b",\"retryable\":true");
        }
        if let Some(up) = self.upstream_status {
            out.extend_from_slice(b",\"upstreamStatus\":");
            out.extend_from_slice(ibuf.format(up).as_bytes());
        }
        out.extend_from_slice(b"}}}");
        out
    }

    #[cfg(test)]
    #[allow(dead_code)]
    fn to_rpc_error_bytes(&self, id: &Value) -> Vec<u8> {
        let id_raw = serde_json::to_string(id).unwrap_or_else(|_| "null".to_owned());
        self.to_rpc_error_bytes_raw(&id_raw)
    }
}

impl From<TxRenderError> for ApiError {
    fn from(err: TxRenderError) -> Self {
        match err {
            TxRenderError::UnsupportedVersion { .. } => Self::unsupported_version(err.message()),
            TxRenderError::Internal(msg) => Self::internal(msg),
        }
    }
}

pub(super) fn cors_preflight_response() -> Result<Response> {
    let headers = cors_headers()?;
    headers.set("Access-Control-Max-Age", "86400")?;
    Ok(Response::empty()?.with_status(204).with_headers(headers))
}

fn cors_headers() -> Result<Headers> {
    let headers = Headers::new();
    headers.set("Access-Control-Allow-Origin", "*")?;
    headers.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")?;
    headers.set(
        "Access-Control-Allow-Headers",
        "content-type, accept, authorization, x-api-key",
    )?;
    headers.set("Access-Control-Expose-Headers", "*")?;
    Ok(headers)
}

fn bytes_response(
    body: Vec<u8>,
    status: u16,
    content_type: &str,
    cache_control: &str,
    extra: &[(&str, &str)],
) -> Result<Response> {
    let headers = cors_headers()?;
    headers.set("Content-Type", content_type)?;
    headers.set("Cache-Control", cache_control)?;
    for (k, v) in extra {
        headers.set(k, v)?;
    }
    Ok(Response::from_bytes(body)?
        .with_status(status)
        .with_headers(headers))
}

fn tx_archive_origin_url(env: &worker::Env) -> Option<String> {
    optional_var(env, "BZ_TX_INDEX_ORIGIN_URL").map(|s| s.trim_end_matches('/').to_owned())
}

fn tx_live_origin_url(env: &worker::Env) -> Option<String> {
    optional_var(env, "BZ_TX_LIVE_ORIGIN_URL").map(|s| s.trim_end_matches('/').to_owned())
}

fn tx_origin_url(env: &worker::Env) -> std::result::Result<String, ApiError> {
    tx_archive_origin_url(env).ok_or_else(ApiError::index_unconfigured)
}

fn tx_origin_token(env: &worker::Env) -> Option<String> {
    optional_var(env, "BZ_TX_INDEX_ORIGIN_TOKEN").or_else(|| {
        env.secret("BZ_TX_INDEX_ORIGIN_TOKEN")
            .ok()
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
    })
}

fn tx_live_origin_token(env: &worker::Env) -> Option<String> {
    optional_var(env, "BZ_TX_LIVE_ORIGIN_TOKEN").or_else(|| {
        env.secret("BZ_TX_LIVE_ORIGIN_TOKEN")
            .ok()
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
    })
}

fn tx_origin_timeout_ms(env: &worker::Env) -> u64 {
    optional_var(env, "BZ_TX_INDEX_ORIGIN_TIMEOUT_MS")
        .and_then(|raw| raw.parse::<u64>().ok())
        .map(|ms| ms.clamp(MIN_TX_ORIGIN_TIMEOUT_MS, MAX_TX_ORIGIN_TIMEOUT_MS))
        .unwrap_or(DEFAULT_TX_ORIGIN_TIMEOUT_MS)
}

pub(super) fn handle_healthz(env: &worker::Env) -> Result<Response> {
    let body = serde_json::to_vec(&json!({
        "status": "ok",
        "worker": "blockzilla-get-block",
        "unified": true,
        "strictLocatorGetTransaction": true,
        "nativeTxFormats": ["wincode", "json", "base64"],
        "txOriginConfigured": tx_archive_origin_url(env).is_some(),
        "txLiveOriginConfigured": tx_live_origin_url(env).is_some(),
        "txOriginTimeoutMs": tx_origin_timeout_ms(env),
        "archiveBackend": archive_backend_label(env),
    }))
    .map_err(|e| worker::Error::RustError(e.to_string()))?;
    bytes_response(
        body,
        200,
        "application/json; charset=utf-8",
        "no-store",
        &[],
    )
}

/// Validate a `txid` / `message_hash` path parameter: strictly ASCII alphanumeric (`1..=128` chars),
/// covering 64-hex (32 B), 128-hex (64 B Agave compat padding), and Base58 forms while blocking any
/// path traversal, query injection, or control characters.
fn validate_txid_segment(raw: &str) -> std::result::Result<&str, ApiError> {
    if raw.is_empty() || raw.len() > 128 || !raw.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(ApiError::bad_request(
            "invalid txid: expected 64-hex, 128-hex compat-padded, or Base58 identifier",
        ));
    }
    Ok(raw)
}

/// Validate a Base58 `recentBlockhash` hint (32..=44 ASCII alphanumeric characters, excluding 0/O/I/l).
fn validate_base58_hash<'a>(raw: &'a str, field: &str) -> std::result::Result<&'a str, ApiError> {
    let valid_len = (32..=44).contains(&raw.len());
    let valid_chars = raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() && !matches!(b, b'0' | b'O' | b'I' | b'l'));
    if !valid_len || !valid_chars {
        return Err(ApiError::bad_request(format!(
            "invalid {field}: expected Base58 32-byte hash"
        )));
    }
    Ok(raw)
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct TxStatusQueryHints {
    include_votes: bool,
    scope_recent: bool,
    slot: Option<u64>,
    min_slot: Option<u64>,
    max_slot: Option<u64>,
    recent_slot: Option<u64>,
    recent_blockhash: Option<[u8; 32]>,
}

impl TxStatusQueryHints {
    #[inline]
    fn has_slot_or_blockhash_hint(&self) -> bool {
        self.slot.is_some()
            || self.min_slot.is_some()
            || self.max_slot.is_some()
            || self.recent_slot.is_some()
            || self.recent_blockhash.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxOriginPlan {
    /// Route exclusively to `BZ_TX_LIVE_ORIGIN_URL`; never touch the archive origin.
    LiveOnly,
    /// Route exclusively to `BZ_TX_INDEX_ORIGIN_URL`; never touch the live origin.
    ArchiveOnly,
    /// Probe the live origin first; return immediately on hit or proved expiry, else fall
    /// through to the archive origin.
    LiveThenArchive,
}

/// Pure dual-origin routing planner for `getTransactionStatus` / `/v1/tx-status/:txid`.
///
/// Guarantees:
/// - Single-origin deployments (`has_live == false` or `has_archive == false`) keep 100% legacy behavior.
/// - `scope=recent` always routes `LiveOnly` (zero archive-origin traffic).
/// - Strict upper bounds (`slot`, `maxSlot`, or expired ring `lastValidSlot`) strictly below
///   `live_min_slot` route `ArchiveOnly` (1 hop straight to the archive origin).
/// - Legacy vote queries (`includeVotes=true`) whose upper bound is pre-Alpenglow (`< 460_080_000`)
///   route `ArchiveOnly`; queries with a lower bound `>= live_min_slot` route `LiveOnly` whenever
///   `!includeVotes || effective_lo >= ALPENGLOW_FIRST_SLOT`.
/// - Bare `txid`s, ranges straddling `live_min_slot`, and unknown/durable-nonce `recentBlockhash`es
///   route `LiveThenArchive` (durable nonces can land at tip even though they are not in the 300-block ring!).
fn select_tx_status_origin_plan(
    has_live: bool,
    has_archive: bool,
    hints: &TxStatusQueryHints,
    live_min_slot: Option<u64>,
    rbh_ring: Option<&RecentBlockhashesV1>,
) -> Option<TxOriginPlan> {
    match (has_live, has_archive) {
        (false, false) => return None,
        (false, true) => return Some(TxOriginPlan::ArchiveOnly),
        (true, false) => return Some(TxOriginPlan::LiveOnly),
        (true, true) => {}
    }

    if hints.scope_recent {
        return Some(TxOriginPlan::LiveOnly);
    }

    let (bh_slot, bh_last_valid_slot) = match (hints.recent_blockhash, rbh_ring) {
        (Some(bh), Some(ring)) => match ring.check_blockhash(&bh) {
            RecentBlockhashCheck::Valid { slot, .. } => (Some(slot), None),
            RecentBlockhashCheck::Expired {
                slot: Some(slot),
                last_valid_slot,
                ..
            } => (Some(slot), last_valid_slot),
            RecentBlockhashCheck::Expired { slot: None, .. } | RecentBlockhashCheck::Unknown => {
                (None, None)
            }
        },
        _ => (None, None),
    };

    let effective_hi = [hints.slot, hints.max_slot, bh_last_valid_slot]
        .into_iter()
        .flatten()
        .min();
    if let Some(min_s) = live_min_slot
        && effective_hi.is_some_and(|hi| hi < min_s)
    {
        return Some(TxOriginPlan::ArchiveOnly);
    }

    if hints.include_votes && effective_hi.is_some_and(|hi| hi < ALPENGLOW_FIRST_SLOT) {
        return Some(TxOriginPlan::ArchiveOnly);
    }

    let effective_lo = [hints.slot, hints.min_slot, hints.recent_slot, bh_slot]
        .into_iter()
        .flatten()
        .max();
    if let Some(min_s) = live_min_slot
        && let Some(lo) = effective_lo
        && lo >= min_s
        && (!hints.include_votes || lo >= ALPENGLOW_FIRST_SLOT)
    {
        return Some(TxOriginPlan::LiveOnly);
    }

    Some(TxOriginPlan::LiveThenArchive)
}

/// Canonicalize `tx-status` query parameters so REST (`?includeSignature=true`) and JSON-RPC
/// (`{"includeSignature": true}`) hit the exact same Cloudflare edge cache key and unknown query
/// parameters cannot cache-bust the origin, while returning parsed routing hints.
fn canonicalize_tx_status_query_with_hints(
    pairs: impl IntoIterator<Item = (String, String)>,
) -> std::result::Result<(String, TxStatusQueryHints), ApiError> {
    let mut include_signature = false;
    let mut include_votes = false;
    let mut slot: Option<u64> = None;
    let mut min_slot: Option<u64> = None;
    let mut max_slot: Option<u64> = None;
    let mut recent_blockhash: Option<String> = None;
    let mut recent_blockhash_bytes: Option<[u8; 32]> = None;
    let mut recent_slot: Option<u64> = None;
    let mut scope_recent = false;
    let mut commitment: Option<&'static str> = None;

    for (k, v) in pairs {
        match k.as_str() {
            "includeSignature" | "include_signature" => {
                if v == "true" || v == "1" {
                    include_signature = true;
                } else if v != "false" && v != "0" && !v.is_empty() {
                    return Err(ApiError::bad_request(
                        "includeSignature must be 'true' or 'false'",
                    ));
                }
            }
            "includeVotes" | "include_votes" => {
                if v == "true" || v == "1" {
                    include_votes = true;
                } else if v != "false" && v != "0" && !v.is_empty() {
                    return Err(ApiError::bad_request(
                        "includeVotes must be 'true' or 'false'",
                    ));
                }
            }
            "slot" if !v.is_empty() => {
                slot = Some(
                    v.parse::<u64>()
                        .map_err(|_| ApiError::bad_request("slot must be an unsigned integer"))?,
                );
            }
            "minSlot" | "min_slot" if !v.is_empty() => {
                min_slot =
                    Some(v.parse::<u64>().map_err(|_| {
                        ApiError::bad_request("minSlot must be an unsigned integer")
                    })?);
            }
            "maxSlot" | "max_slot" if !v.is_empty() => {
                max_slot =
                    Some(v.parse::<u64>().map_err(|_| {
                        ApiError::bad_request("maxSlot must be an unsigned integer")
                    })?);
            }
            "recentBlockhash" | "recent_blockhash" if !v.is_empty() => {
                validate_base58_hash(&v, "recentBlockhash")?;
                recent_blockhash_bytes = parse_pubkey_bs58(&v).ok();
                recent_blockhash = Some(v);
            }
            "recentSlot" | "recent_slot" if !v.is_empty() => {
                recent_slot = Some(v.parse::<u64>().map_err(|_| {
                    ApiError::bad_request("recentSlot must be an unsigned integer")
                })?);
            }
            "scope" if !v.is_empty() => match v.as_str() {
                "recent" => scope_recent = true,
                "archive" | "all" => scope_recent = false,
                other => {
                    return Err(ApiError::bad_request(format!(
                        "unsupported scope '{other}': expected 'archive' or 'recent'"
                    )));
                }
            },
            "commitment" if !v.is_empty() => match v.as_str() {
                "processed" => commitment = None,
                "confirmed" => commitment = Some("confirmed"),
                "finalized" => commitment = Some("finalized"),
                other => {
                    return Err(ApiError::bad_request(format!(
                        "unsupported commitment '{other}': expected 'processed', 'confirmed', or 'finalized'"
                    )));
                }
            },
            _ => {}
        }
    }

    let mut parts: Vec<String> = Vec::with_capacity(9);
    if let Some(c) = commitment {
        parts.push(format!("commitment={c}"));
    }
    if include_signature {
        parts.push("include_signature=true".to_owned());
    }
    if include_votes {
        parts.push("include_votes=true".to_owned());
    }
    if let Some(s) = max_slot {
        parts.push(format!("max_slot={s}"));
    }
    if let Some(s) = min_slot {
        parts.push(format!("min_slot={s}"));
    }
    if let Some(ref bh) = recent_blockhash {
        parts.push(format!("recent_blockhash={bh}"));
    }
    if let Some(s) = recent_slot {
        parts.push(format!("recent_slot={s}"));
    }
    if scope_recent {
        parts.push("scope=recent".to_owned());
    }
    if let Some(s) = slot {
        parts.push(format!("slot={s}"));
    }
    let hints = TxStatusQueryHints {
        include_votes,
        scope_recent,
        slot,
        min_slot,
        max_slot,
        recent_slot,
        recent_blockhash: recent_blockhash_bytes,
    };
    Ok((parts.join("&"), hints))
}

#[cfg(test)]
fn canonicalize_tx_status_query(
    pairs: impl IntoIterator<Item = (String, String)>,
) -> std::result::Result<String, ApiError> {
    canonicalize_tx_status_query_with_hints(pairs).map(|(qs, _)| qs)
}

/// Strip an optional `.bin` (`Some(true)`) or `.json` (`Some(false)`) leaf format suffix.
fn strip_format_suffix(raw: &str) -> (&str, Option<bool>) {
    if let Some(prefix) = raw.strip_suffix(".bin") {
        (prefix, Some(true))
    } else if let Some(prefix) = raw.strip_suffix(".json") {
        (prefix, Some(false))
    } else {
        (raw, None)
    }
}

/// Parse a leaf transaction index segment like `"5"`, `"5.bin"`, or `"5.json"`.
fn parse_tx_index_leaf(raw: &str) -> std::result::Result<(u32, Option<bool>), ApiError> {
    let (trimmed, force_wincode) = strip_format_suffix(raw);
    if force_wincode.is_none() && raw.contains('.') {
        return Err(ApiError::bad_request(
            "unsupported transaction format extension; use .bin, .json, or ?encoding=json|base64",
        ));
    }
    let idx: u32 = trimmed
        .parse()
        .map_err(|_| ApiError::bad_request(format!("invalid txIndex '{raw}'")))?;
    Ok((idx, force_wincode))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum BlockSubRoute {
    Tx {
        slot: u64,
        tx_index: u32,
        force_wincode: Option<bool>,
    },
    OriginSubpath,
    InvalidSlotExtension,
    InvalidLeaf(String),
}

/// Classify a multi-segment path under `/v1/block/` or `/block/`.
pub(super) fn classify_block_subroute(path: &str) -> Option<BlockSubRoute> {
    let (is_v1, rest) = if let Some(r) = path.strip_prefix("/v1/block/") {
        (true, r)
    } else if let Some(r) = path.strip_prefix("/block/") {
        (false, r)
    } else {
        return None;
    };
    let (slot_seg, tail) = rest.split_once('/')?;
    if slot_seg.is_empty() || tail.is_empty() {
        return None;
    }
    if slot_seg.contains('.') {
        return Some(BlockSubRoute::InvalidSlotExtension);
    }
    let Ok(slot) = slot_seg.parse::<u64>() else {
        return Some(BlockSubRoute::InvalidLeaf(format!(
            "invalid slot '{slot_seg}'"
        )));
    };
    if is_v1 && tail == "txs" {
        return Some(BlockSubRoute::OriginSubpath);
    }
    if tail.contains('/') {
        return Some(BlockSubRoute::InvalidLeaf(
            "expected /v1/block/:slot/:txIndex[.bin|.json] or /v1/block/:slot/txs".to_owned(),
        ));
    }
    match parse_tx_index_leaf(tail) {
        Ok((tx_index, force_wincode)) => Some(BlockSubRoute::Tx {
            slot,
            tx_index,
            force_wincode,
        }),
        Err(err) => Some(BlockSubRoute::InvalidLeaf(err.message)),
    }
}

/// Parse single-tx locator from `/v1/tx/:slot/:txIndex[.bin|.json]` or `/v1/tx/:slot.:txIndex[.bin|.json]`.
fn parse_v1_tx_path(
    path: &str,
) -> Option<std::result::Result<(TxLocator, Option<bool>), ApiError>> {
    let rest = path.strip_prefix("/v1/tx/")?;
    if rest.is_empty() {
        return None;
    }
    if let Some((slot_seg, tx_seg)) = rest.split_once('/') {
        if tx_seg.is_empty() || tx_seg.contains('/') {
            return Some(Err(ApiError::bad_request(
                "expected /v1/tx/:slot/:txIndex[.bin|.json]",
            )));
        }
        let Ok(slot) = slot_seg.parse::<u64>() else {
            return Some(Err(ApiError::bad_request(format!(
                "invalid slot '{slot_seg}'"
            ))));
        };
        let (tx_index, force_wincode) = match parse_tx_index_leaf(tx_seg) {
            Ok(pair) => pair,
            Err(err) => return Some(Err(err)),
        };
        return Some(
            TxLocator::try_new(slot, tx_index)
                .map(|loc| (loc, force_wincode))
                .ok_or_else(|| ApiError::bad_request("slot or txIndex out of TxLocator range")),
        );
    }
    let (trimmed, force_wincode) = strip_format_suffix(rest);
    match parse_tx_locator(trimmed) {
        Ok(loc) => Some(Ok((loc, force_wincode))),
        Err(_) => Some(Err(ApiError::bad_request(STRICT_LOCATOR_ERR))),
    }
}

fn parse_tx_options_from_query(
    raw_query: Option<&str>,
) -> std::result::Result<TxRenderOptions, ApiError> {
    let mut encoding = TxEncoding::Json;
    let mut max_v: Option<u8> = None;
    if let Some(query) = raw_query {
        for (k, v) in iter_query_pairs(query) {
            if k == "encoding" {
                encoding = TxEncoding::parse(&v).map_err(ApiError::bad_request)?;
            } else if (k == "maxSupportedTransactionVersion"
                || k == "max_supported_transaction_version")
                && !v.is_empty()
            {
                let parsed: u8 = v.parse().map_err(|_| {
                    ApiError::bad_request("maxSupportedTransactionVersion must be 0, 1, or 2")
                })?;
                if parsed > 2 {
                    return Err(ApiError::bad_request(
                        "maxSupportedTransactionVersion must be 0, 1, or 2",
                    ));
                }
                max_v = Some(parsed);
            }
        }
    }
    Ok(TxRenderOptions {
        encoding,
        max_supported_transaction_version: max_v,
    })
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TypedLocatorParam<'a> {
    Str(&'a str),
    Tuple(u64, u32),
    Obj {
        slot: u64,
        #[serde(alias = "txIndex")]
        tx_index: u32,
    },
}

impl TypedLocatorParam<'_> {
    fn into_locator(self) -> Option<TxLocator> {
        match self {
            Self::Str(s) => parse_tx_locator(s).ok(),
            Self::Tuple(slot, tx_index) => TxLocator::try_new(slot, tx_index),
            Self::Obj { slot, tx_index } => TxLocator::try_new(slot, tx_index),
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TypedTxConfigParam<'a> {
    Encoding(&'a str),
    Obj {
        #[serde(default)]
        encoding: Option<&'a str>,
        #[serde(default, alias = "maxSupportedTransactionVersion")]
        max_supported_transaction_version: Option<u8>,
    },
}

impl TypedTxConfigParam<'_> {
    fn into_options(self) -> std::result::Result<TxRenderOptions, ApiError> {
        match self {
            Self::Encoding(enc) => Ok(TxRenderOptions {
                encoding: TxEncoding::parse(enc).map_err(ApiError::bad_request)?,
                max_supported_transaction_version: None,
            }),
            Self::Obj {
                encoding,
                max_supported_transaction_version,
            } => {
                let encoding = match encoding {
                    Some(raw) => TxEncoding::parse(raw).map_err(ApiError::bad_request)?,
                    None => TxEncoding::Json,
                };
                if let Some(v) = max_supported_transaction_version
                    && v > 2
                {
                    return Err(ApiError::bad_request(
                        "maxSupportedTransactionVersion must be 0, 1, or 2",
                    ));
                }
                Ok(TxRenderOptions {
                    encoding,
                    max_supported_transaction_version,
                })
            }
        }
    }
}

#[derive(Deserialize)]
struct TypedBatchTxJsonRequest<'a> {
    #[serde(borrow)]
    locators: Vec<TypedLocatorParam<'a>>,
    #[serde(default)]
    encoding: Option<&'a str>,
    #[serde(default, alias = "maxSupportedTransactionVersion")]
    max_supported_transaction_version: Option<u8>,
}

#[derive(Deserialize)]
struct TypedRpcRequest<'a> {
    #[serde(default)]
    id: Option<&'a serde_json::value::RawValue>,
    #[serde(default)]
    method: Option<&'a str>,
    #[serde(default)]
    params: Option<&'a serde_json::value::RawValue>,
}

#[derive(Deserialize)]
struct TypedTxStatusConfigParam<'a> {
    #[serde(default)]
    slot: Option<u64>,
    #[serde(default, alias = "minSlot")]
    min_slot: Option<u64>,
    #[serde(default, alias = "maxSlot")]
    max_slot: Option<u64>,
    #[serde(default, alias = "recentBlockhash")]
    recent_blockhash: Option<&'a str>,
    #[serde(default, alias = "recentSlot")]
    recent_slot: Option<u64>,
    #[serde(default, alias = "includeSignature")]
    include_signature: Option<bool>,
    #[serde(default, alias = "includeVotes")]
    include_votes: Option<bool>,
    #[serde(default)]
    scope: Option<&'a str>,
    #[serde(default)]
    commitment: Option<&'a str>,
}

fn parse_raw_tx_config(
    raw: Option<&serde_json::value::RawValue>,
) -> std::result::Result<TxRenderOptions, ApiError> {
    let Some(raw) = raw else {
        return Ok(TxRenderOptions::default());
    };
    if raw.get().trim() == "null" {
        return Ok(TxRenderOptions::default());
    }
    let cfg: TypedTxConfigParam<'_> = serde_json::from_str(raw.get()).map_err(|_| {
        ApiError::bad_request("config parameter must be an object or encoding string")
    })?;
    cfg.into_options()
}

#[cfg(test)]
fn parse_locator_value(raw: &Value) -> Option<TxLocator> {
    let bytes = serde_json::to_vec(raw).ok()?;
    serde_json::from_slice::<TypedLocatorParam<'_>>(&bytes)
        .ok()
        .and_then(TypedLocatorParam::into_locator)
}

async fn read_bounded_request_bytes(req: &mut Request) -> std::result::Result<Vec<u8>, ApiError> {
    if let Ok(Some(len_hdr)) = req.headers().get("content-length")
        && let Ok(parsed) = len_hdr.parse::<usize>()
        && parsed > MAX_REQUEST_BYTES
    {
        return Err(ApiError::payload_too_large(format!(
            "request body exceeds {MAX_REQUEST_BYTES} bytes"
        )));
    }
    let bytes = req
        .bytes()
        .await
        .map_err(|e| ApiError::bad_request(format!("failed to read request body: {e}")))?;
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(ApiError::payload_too_large(format!(
            "request body exceeds {MAX_REQUEST_BYTES} bytes"
        )));
    }
    Ok(bytes)
}

async fn ensure_tx_auth(req: &Request, env: &worker::Env) -> std::result::Result<(), Response> {
    if public_get_block_enabled(optional_var(env, "BZ_GET_BLOCK_PUBLIC").as_deref()) {
        return Ok(());
    }
    match authenticate_api_key_with_cache_policy(req, env, true).await {
        Ok(_) => Ok(()),
        Err(RpcAuthError::Unauthorized) => Err(api_unauthorized_response()
            .unwrap_or_else(|_| Response::error("Unauthorized", 401).unwrap())),
        Err(RpcAuthError::Unavailable) => Err(json_error(
            503,
            "api_unavailable",
            "API authentication is temporarily unavailable",
        )
        .unwrap_or_else(|_| Response::error("Service unavailable", 503).unwrap())),
    }
}

/// Detect HTML error bodies (Cloudflare Tunnel 1033/530 pages, 502/504 gateway HTML, etc.)
/// so raw HTML is NEVER leaked to JSON or JSON-RPC clients.
fn looks_like_html(content_type: &str, body: &[u8]) -> bool {
    let ct_lower = content_type.to_ascii_lowercase();
    if ct_lower.contains("text/html") || ct_lower.contains("application/xhtml") {
        return true;
    }
    let trimmed = body
        .iter()
        .copied()
        .skip_while(|b| b.is_ascii_whitespace())
        .take(16)
        .collect::<Vec<u8>>();
    trimmed.starts_with(b"<!DOCTYPE")
        || trimmed.starts_with(b"<!doctype")
        || trimmed.starts_with(b"<html")
        || trimmed.starts_with(b"<HTML")
}

/// Extract a clean human-readable error message from a structured upstream JSON error body.
fn extract_upstream_json_error(body: &[u8]) -> Option<String> {
    let val: Value = serde_json::from_slice(body).ok()?;
    if let Some(s) = val.get("error").and_then(Value::as_str) {
        return Some(s.to_owned());
    }
    if let Some(s) = val.pointer("/error/message").and_then(Value::as_str) {
        return Some(s.to_owned());
    }
    if let Some(s) = val.get("message").and_then(Value::as_str) {
        return Some(s.to_owned());
    }
    None
}

/// Classify any non-2xx or non-JSON origin response from `BZ_TX_INDEX_ORIGIN_URL` into a clean
/// structured `ApiError`, ensuring Cloudflare Tunnel / NAS outages (`530`, `502`, `503`, `504`,
/// `520..=526`, HTML pages, or internal auth mismatches) ALWAYS return clean `503` JSON.
fn classify_origin_error(status: u16, content_type: &str, body: &[u8]) -> ApiError {
    // Tunnel down (530 / Error 1033), bad gateway (502), unavailable (503), timeout (504),
    // Cloudflare 52x origin failures, or any 5xx/HTML outage page -> clean retryable 503.
    if status == 502
        || status == 503
        || status == 504
        || (520..=530).contains(&status)
        || status >= 500
        || looks_like_html(content_type, body)
    {
        return ApiError::index_unavailable(Some(status));
    }
    // Internal Bearer token rejection at origin should never leak auth details to public callers.
    if status == 401 || status == 403 {
        return ApiError::index_unavailable(Some(status));
    }
    if status == 429 {
        return ApiError::status_err(
            429,
            "rate_limited",
            extract_upstream_json_error(body).unwrap_or_else(|| {
                "Transaction index rate limit exceeded; retry shortly".to_owned()
            }),
        );
    }
    let clean_msg = extract_upstream_json_error(body).unwrap_or_else(|| {
        let preview = String::from_utf8_lossy(&body[..body.len().min(200)])
            .trim()
            .to_owned();
        if preview.is_empty() {
            format!("Transaction index rejected request (HTTP {status})")
        } else {
            preview
        }
    });
    let code = match status {
        400 => "invalid_request",
        404 => "not_found",
        413 => "payload_too_large",
        _ => "origin_client_error",
    };
    ApiError::status_err(status, code, clean_msg)
}

struct OriginResponse {
    status: u16,
    content_type: String,
    bytes: Vec<u8>,
    live_min_slot: Option<u64>,
}

/// Send an HTTP request to a tx-index origin (either `BZ_TX_LIVE_ORIGIN_URL` or
/// `BZ_TX_INDEX_ORIGIN_URL`) using its explicit Bearer token and a strict `AbortController` +
/// `Delay` timeout so a hung or offline backend fails fast with clean `503` JSON instead of
/// hanging until Cloudflare's generic 524/1101 error page.
async fn send_origin_request_with_token(
    env: &worker::Env,
    target_url: &str,
    token: Option<&str>,
    method: Method,
    content_type: Option<&str>,
    accept: Option<&str>,
    body: Option<&[u8]>,
) -> std::result::Result<OriginResponse, ApiError> {
    let headers = Headers::new();
    if let Some(ct) = content_type {
        let _ = headers.set("Content-Type", ct);
    }
    if let Some(acc) = accept {
        let _ = headers.set("Accept", acc);
    }
    if let Some(tok) = token {
        let _ = headers.set("Authorization", &format!("Bearer {tok}"));
    }

    let mut init = RequestInit::new();
    init.with_method(method)
        .with_headers(headers)
        .with_redirect(worker::RequestRedirect::Manual);
    if let Some(payload) = body
        && !payload.is_empty()
    {
        init.with_body(Some(js_sys::Uint8Array::from(payload).into()));
    }

    let request = Request::new_with_init(target_url, &init).map_err(|e| {
        console_error!("tx-origin request build failed: {e}");
        ApiError::index_unavailable(None)
    })?;

    let timeout_ms = tx_origin_timeout_ms(env);
    let controller =
        worker::web_sys::AbortController::new().map_err(|_| ApiError::index_unavailable(None))?;
    let signal = worker::AbortSignal::from(controller.signal());
    let deadline = worker::Delay::from(Duration::from_millis(timeout_ms));

    let transport = Fetch::Request(request);
    let fetch_fut = transport.send_with_signal(&signal);
    let mut response = match future::select(Box::pin(fetch_fut), Box::pin(deadline)).await {
        future::Either::Left((Ok(resp), _)) => resp,
        future::Either::Left((Err(err), _)) => {
            controller.abort();
            console_error!(
                "{}",
                json!({
                    "event": "tx_origin_fetch_error",
                    "error": err.to_string(),
                })
            );
            return Err(ApiError::index_unavailable(None));
        }
        future::Either::Right(_) => {
            controller.abort();
            console_error!(
                "{}",
                json!({
                    "event": "tx_origin_header_timeout",
                    "timeout_ms": timeout_ms,
                })
            );
            return Err(ApiError::index_timeout());
        }
    };

    let status = response.status_code();
    let resp_ct = response
        .headers()
        .get("content-type")
        .ok()
        .flatten()
        .unwrap_or_default();
    let live_min_slot = response
        .headers()
        .get("x-bz-live-min-slot")
        .ok()
        .flatten()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&s| s > 0);

    // Fast-abort on clear tunnel/gateway outages before downloading an HTML error page.
    if status == 502 || status == 503 || status == 504 || (520..=530).contains(&status) {
        controller.abort();
        console_error!(
            "{}",
            json!({
                "event": "tx_origin_unavailable",
                "upstream_status": status,
            })
        );
        return Err(ApiError::index_unavailable(Some(status)));
    }

    let body_deadline = worker::Delay::from(Duration::from_millis(timeout_ms));
    let bytes = match future::select(Box::pin(response.bytes()), Box::pin(body_deadline)).await {
        future::Either::Left((Ok(b), _)) => b,
        future::Either::Left((Err(err), _)) => {
            controller.abort();
            console_error!(
                "{}",
                json!({
                    "event": "tx_origin_body_error",
                    "upstream_status": status,
                    "error": err.to_string(),
                })
            );
            return Err(ApiError::index_unavailable(Some(status)));
        }
        future::Either::Right(_) => {
            controller.abort();
            console_error!(
                "{}",
                json!({
                    "event": "tx_origin_body_timeout",
                    "upstream_status": status,
                    "timeout_ms": timeout_ms,
                })
            );
            return Err(ApiError::index_timeout());
        }
    };

    if status >= 400 || looks_like_html(&resp_ct, &bytes) {
        if status >= 500 || status == 401 || status == 403 || looks_like_html(&resp_ct, &bytes) {
            console_error!(
                "{}",
                json!({
                    "event": "tx_origin_error_response",
                    "upstream_status": status,
                    "content_type": resp_ct,
                })
            );
        }
        return Err(classify_origin_error(status, &resp_ct, &bytes));
    }

    Ok(OriginResponse {
        status,
        content_type: if resp_ct.is_empty() {
            "application/json; charset=utf-8".to_owned()
        } else {
            resp_ct
        },
        bytes,
        live_min_slot,
    })
}

async fn send_origin_request(
    env: &worker::Env,
    target_url: &str,
    method: Method,
    content_type: Option<&str>,
    accept: Option<&str>,
    body: Option<&[u8]>,
) -> std::result::Result<OriginResponse, ApiError> {
    let token = tx_origin_token(env);
    send_origin_request_with_token(
        env,
        target_url,
        token.as_deref(),
        method,
        content_type,
        accept,
        body,
    )
    .await
}

fn tx_slot_cache_key(generation: &str, slot: u64) -> String {
    format!("{CANONICAL_CACHE_ORIGIN}/__bz_cache/{generation}/tx-slot-v1/{slot}.bin")
}

#[inline]
fn bundle_read_byte(input: &mut &[u8]) -> std::result::Result<u8, String> {
    let (&v, rest) = input.split_first().ok_or("truncated bundle frame")?;
    *input = rest;
    Ok(v)
}

#[inline]
fn bundle_read_u64(input: &mut &[u8]) -> std::result::Result<u64, String> {
    let mut result = 0u64;
    for index in 0..10 {
        let value = bundle_read_byte(input)?;
        if index == 9 && value > 1 {
            return Err("bundle integer overflows".into());
        }
        result |= u64::from(value & 0x7f) << (index * 7);
        if value & 0x80 == 0 {
            if index != 0 && value == 0 {
                return Err("bundle integer is not canonical".into());
            }
            return Ok(result);
        }
    }
    Err("bundle integer exceeds its bound".into())
}

#[inline]
fn bundle_read_vec<'a>(input: &mut &'a [u8]) -> std::result::Result<&'a [u8], String> {
    let len = usize::try_from(bundle_read_u64(input)?).map_err(|_| "bundle len exceeds usize")?;
    if len > MAX_CACHED_BUNDLE_BYTES || len > input.len() {
        return Err("bundle slice exceeds its bound".into());
    }
    let (head, rest) = input.split_at(len);
    *input = rest;
    Ok(head)
}

/// Zero-copy decode of a cached `BlockzillaGetBlockBundleV1` (`Wincode` or `ZstdWincode` hot block
/// + `Wincode` full access sidecar) straight into `FetchedHotBlock` — zero external HTTP subrequests.
pub(super) fn decode_cached_block_bundle(
    slot: u64,
    bundle_bytes: bytes::Bytes,
) -> std::result::Result<FetchedHotBlock, String> {
    if bundle_bytes.is_empty() || bundle_bytes.len() > MAX_CACHED_BUNDLE_BYTES {
        return Err("cached bundle exceeds bound".into());
    }
    let (hot_is_zstd, hot_bytes, access_slice_len, access) = {
        let mut input = bundle_bytes.as_ref();
        let version = bundle_read_u64(&mut input)?;
        let bundle_slot = bundle_read_u64(&mut input)?;
        if version != u64::from(WINCODE_BLOCKZILLA_GET_BLOCK_BUNDLE_VERSION) || bundle_slot != slot
        {
            return Err("cached bundle version or slot mismatch".into());
        }
        let hot_enc = bundle_read_byte(&mut input)?;
        let hot_encoding = match hot_enc {
            0 => BlockzillaGetBlockBlobEncoding::Wincode,
            1 => BlockzillaGetBlockBlobEncoding::ZstdWincode,
            2 => BlockzillaGetBlockBlobEncoding::V3StoredFrames,
            _ => return Err("unsupported cached bundle hot encoding".into()),
        };
        let hot_slice = bundle_read_vec(&mut input)?;
        let access_enc = bundle_read_byte(&mut input)?;
        let has_access = bundle_read_byte(&mut input)?;
        if (access_enc != 0 && access_enc != 3) || has_access != 1 {
            return Err("cached bundle lacks Wincode or V3ResolveInfo full resolve data".into());
        }
        let access_slice = bundle_read_vec(&mut input)?;
        if hot_slice.is_empty() || access_slice.is_empty() || !input.is_empty() {
            return Err("cached bundle missing payload or has trailing bytes".into());
        }
        let (hot_is_zstd, hot_owned, access) = match hot_encoding {
            BlockzillaGetBlockBlobEncoding::Wincode => {
                if access_enc != 0 {
                    return Err("Wincode hot block cannot use V3ResolveInfo".into());
                }
                let access_blob: ArchiveV2BlockAccessBlob = wincode::config::deserialize_exact(
                    access_slice,
                    blockzilla_primitives::bounded_wincode_leb128_config::<MAX_CACHED_BUNDLE_BYTES>(
                    ),
                )
                .map_err(|e| format!("decode cached bundle access: {e}"))?;
                (
                    false,
                    bundle_bytes.slice_ref(hot_slice),
                    FullAccessData::from(access_blob),
                )
            }
            BlockzillaGetBlockBlobEncoding::ZstdWincode => {
                if access_enc == 3 {
                    let (first_raw, f0_end) = decode_one_zstd_frame_with_consumed(
                        hot_slice,
                        8 * 1024 * 1024,
                        32 * 1024 * 1024,
                    )?;
                    if !blockzilla_archive_v2::is_v3_frame0(&first_raw) {
                        return Err("V3ResolveInfo requires V3 Frame 0 payload".into());
                    }
                    let f0 = blockzilla_archive_v2::decode_v3_frame0(&first_raw)?;
                    let (_, f1_raw, f2_raw, f3_raw) = decode_v3_frames_123_raw(
                        hot_slice,
                        &f0,
                        first_raw.len(),
                        f0_end,
                        8 * 1024 * 1024,
                        32 * 1024 * 1024,
                        None,
                        true,
                    )?;
                    let resolve =
                        blockzilla_archive_v2::decode_v3_block_resolve_info_borrowed(access_slice)?;
                    let v5_tx_keys = if f0.is_v5() {
                        Some(resolve.resolve_tx_pubkeys(&f0)?)
                    } else {
                        None
                    };
                    let key_source = v5_tx_keys
                        .as_deref()
                        .map(blockzilla_archive_v2::V3KeySource::Frame0Resolved);
                    let blob = with_v3_scratch(|scratch| {
                        blockzilla_archive_v2::decode_v3_frames_to_hot_block_with_keys_and_scratch(
                            &f0,
                            &f1_raw,
                            f2_raw.as_deref(),
                            f3_raw.as_deref(),
                            key_source,
                            scratch,
                        )
                    })?;
                    let access = FullAccessData::from(resolve.to_block_access_blob(&f0)?);
                    let wincode_bytes = wincode::config::serialize(&blob, wincode_leb128_config())
                        .map_err(|e| format!("serialize cached V3 ZstdWincode block: {e}"))?;
                    (true, bytes::Bytes::from(wincode_bytes), access)
                } else {
                    let access_blob: ArchiveV2BlockAccessBlob = wincode::config::deserialize_exact(
                        access_slice,
                        blockzilla_primitives::bounded_wincode_leb128_config::<
                            MAX_CACHED_BUNDLE_BYTES,
                        >(),
                    )
                    .map_err(|e| format!("decode cached bundle access: {e}"))?;
                    let decompressed = decode_zstd_frame_reusable(
                        hot_slice,
                        8 * 1024 * 1024,
                        32 * 1024 * 1024,
                        None,
                        true,
                    )?;
                    (
                        true,
                        bytes::Bytes::from(decompressed),
                        FullAccessData::from(access_blob),
                    )
                }
            }
            BlockzillaGetBlockBlobEncoding::V3StoredFrames => {
                if blockzilla_archive_v2::is_v3_stored_frames_v2(hot_slice) {
                    let hdr = blockzilla_archive_v2::decode_v3_stored_frames_v2_header(hot_slice)?;
                    if hdr.is_partial_no_votes()
                        || hdr.is_partial_state_only()
                        || hdr.is_partial_consensus_only()
                    {
                        return Err(
                            "cached BZV3FRM2 bundle is partial and cannot serve full tx lookup"
                                .into(),
                        );
                    }
                    let frames =
                        &hot_slice[blockzilla_archive_v2::V3_STORED_FRAMES_V2_HEADER_LEN..];
                    let f0_end = hdr.f0_len as usize;
                    let c_start = f0_end
                        + hdr.f1a_len as usize
                        + hdr.f2_len as usize
                        + hdr.f1b_len as usize
                        + hdr.f3_len as usize;
                    let c_end = c_start + hdr.c_zstd_len as usize;
                    if c_end > frames.len() {
                        return Err("cached BZV3FRM2 Frame C exceeds frame payload".into());
                    }
                    let (f0_raw, f0_consumed) = decode_one_zstd_frame_with_consumed(
                        &frames[..f0_end],
                        8 * 1024 * 1024,
                        32 * 1024 * 1024,
                    )?;
                    if f0_consumed != f0_end {
                        return Err("cached BZV3FRM2 Frame 0 length mismatch".into());
                    }
                    let f0 = blockzilla_archive_v2::decode_v6_frame0(&f0_raw, Some(hdr.slot))?;
                    let (_, f1a_raw, f2_raw, f1b_raw, f3_raw, frame_c_raw) = decode_v6_frames_raw(
                        &frames[..c_start],
                        f0_raw.len(),
                        f0_end,
                        hdr.f1a_len,
                        hdr.f2_len,
                        hdr.f1b_len,
                        hdr.f3_len,
                        &frames[c_start..c_end],
                        8 * 1024 * 1024,
                        32 * 1024 * 1024,
                        true,
                        true,
                        true,
                        true,
                    )?;
                    if access_enc != 3
                        || !blockzilla_archive_v2::is_v3_block_resolve_info_v2(access_slice)
                    {
                        return Err("cached BZV3FRM2 bundle requires BZV3RSV2 resolve info".into());
                    }
                    let resolve = blockzilla_archive_v2::decode_v3_block_resolve_info_v2_borrowed(
                        access_slice,
                    )?;
                    let tx_keys = resolve.resolve_tx_pubkeys_v6(&f0, true)?;
                    let ctx = blockzilla_archive_v2::V6BlockContext::from_stored_frames_v2(&hdr);
                    let mut blob = ArchiveV2HotBlockBlob {
                        header: blockzilla_archive_v2::ArchiveV2HotBlockHeader {
                            slot: 0,
                            parent_slot: 0,
                            blockhash_id: 0,
                            previous_blockhash_id: 0,
                            block_time: None,
                            block_height: None,
                            rewards: None,
                        },
                        tx_count: 0,
                        tx_rows: Vec::new(),
                        message_bytes: Vec::new(),
                        metadata_bytes: Vec::new(),
                        consensus_block_id: None,
                        block_markers: Vec::new(),
                    };
                    with_v6_scratch(|scratch| {
                        blockzilla_archive_v2::decode_v6_frames_selective_into(
                            &f0,
                            ctx,
                            &f1a_raw,
                            f2_raw.as_deref(),
                            &f1b_raw.unwrap_or_default(),
                            f3_raw.as_deref(),
                            frame_c_raw.as_deref(),
                            true,
                            false,
                            Some(blockzilla_archive_v2::V3KeySource::Frame0Resolved(&tx_keys)),
                            scratch,
                            &mut blob,
                        )
                    })?;
                    let access = FullAccessData::from(resolve.to_block_access_blob_v6(&f0, true)?);
                    let wincode_bytes = wincode::config::serialize(&blob, wincode_leb128_config())
                        .map_err(|e| format!("serialize cached BZV3FRM2 block: {e}"))?;
                    (true, bytes::Bytes::from(wincode_bytes), access)
                } else {
                    let (ctx, [f0_zlen, f1_zlen, f2_zlen, f3_zlen]) =
                        blockzilla_archive_v2::decode_v3_stored_frames_header(hot_slice)?;
                    let frames = &hot_slice[blockzilla_archive_v2::V3_STORED_FRAMES_HEADER_LEN..];
                    let f0_end = f0_zlen as usize;
                    let (f0_raw, f0_consumed) = decode_one_zstd_frame_with_consumed(
                        &frames[..f0_end],
                        8 * 1024 * 1024,
                        32 * 1024 * 1024,
                    )?;
                    if f0_consumed != f0_end {
                        return Err("cached V3StoredFrames Frame 0 length mismatch".into());
                    }
                    let f0 =
                        blockzilla_archive_v2::decode_v3_frame0_with_context(&f0_raw, Some(ctx))?;
                    let (_, f1_raw, f2_raw, f3_raw) = decode_v3_frames_123_raw(
                        frames,
                        &f0,
                        f0_raw.len(),
                        f0_end,
                        8 * 1024 * 1024,
                        32 * 1024 * 1024,
                        None,
                        true,
                    )?;
                    let _ = (f1_zlen, f2_zlen, f3_zlen);
                    let (blob, access) = if access_enc == 3 {
                        let resolve = blockzilla_archive_v2::decode_v3_block_resolve_info_borrowed(
                            access_slice,
                        )?;
                        let v5_tx_keys = if f0.is_v5() {
                            Some(resolve.resolve_tx_pubkeys(&f0)?)
                        } else {
                            None
                        };
                        let key_source = v5_tx_keys
                            .as_deref()
                            .map(blockzilla_archive_v2::V3KeySource::Frame0Resolved);
                        let blob = with_v3_scratch(|scratch| {
                            blockzilla_archive_v2::decode_v3_frames_to_hot_block_with_keys_and_scratch(
                            &f0,
                            &f1_raw,
                            f2_raw.as_deref(),
                            f3_raw.as_deref(),
                            key_source,
                            scratch,
                        )
                        })?;
                        let access = FullAccessData::from(resolve.to_block_access_blob(&f0)?);
                        (blob, access)
                    } else {
                        let access_blob: ArchiveV2BlockAccessBlob =
                            wincode::config::deserialize_exact(
                                access_slice,
                                blockzilla_primitives::bounded_wincode_leb128_config::<
                                    MAX_CACHED_BUNDLE_BYTES,
                                >(),
                            )
                            .map_err(|e| format!("decode cached bundle access: {e}"))?;
                        let access = FullAccessData::from(access_blob);
                        let resolver_fn =
                            |pk: CompactPubkey| -> std::result::Result<[u8; 32], String> {
                                match pk {
                                    CompactPubkey::Raw(k) => Ok(k),
                                    CompactPubkey::Id(id) => access
                                        .pubkeys
                                        .binary_search_by_key(&id, |p| p.id)
                                        .ok()
                                        .map(|i| access.pubkeys[i].pubkey)
                                        .ok_or_else(|| format!("missing V5 pubkey id {id}")),
                                }
                            };
                        let key_source = f0
                            .is_v5()
                            .then_some(blockzilla_archive_v2::V3KeySource::Resolver(&resolver_fn));
                        let blob = with_v3_scratch(|scratch| {
                            blockzilla_archive_v2::decode_v3_frames_to_hot_block_with_keys_and_scratch(
                            &f0,
                            &f1_raw,
                            f2_raw.as_deref(),
                            f3_raw.as_deref(),
                            key_source,
                            scratch,
                        )
                        })?;
                        (blob, access)
                    };
                    let wincode_bytes = wincode::config::serialize(&blob, wincode_leb128_config())
                        .map_err(|e| format!("serialize cached V3StoredFrames block: {e}"))?;
                    (true, bytes::Bytes::from(wincode_bytes), access)
                }
            }
            BlockzillaGetBlockBlobEncoding::V3ResolveInfo => {
                return Err("V3ResolveInfo is not a valid hot_block encoding".into());
            }
        };
        (hot_is_zstd, hot_owned, access_slice.len(), access)
    };
    let decoded_len = hot_bytes.len();
    let block = HotBlockData::decode_bytes(hot_bytes)?;
    if block.header.slot != slot {
        return Err("decoded cached bundle slot mismatch".into());
    }
    let sig_count: u32 = access
        .signature_counts
        .iter()
        .try_fold(0u32, |acc, &c| acc.checked_add(u32::from(c)))
        .ok_or_else(|| "signature count overflow".to_owned())?;
    let row = ArchiveV2HotBlockIndexRow {
        slot,
        block_id: 0,
        compressed_offset: 0,
        compressed_len: if hot_is_zstd { 0 } else { decoded_len as u32 },
        uncompressed_len: decoded_len as u32,
        tx_count: block.tx_count,
        first_tx_ordinal: 0,
        first_signature_ordinal: 0,
        signature_count: sig_count,
    };
    Ok(FetchedHotBlock {
        epoch: epoch_for_slot(slot),
        index_row: ArchiveV2GetBlockIndexRow {
            block_offset: 0,
            block_len: decoded_len as u32,
            access_offset: 0,
            access_len: access_slice_len as u32,
        },
        row,
        decoded_len,
        block,
        v3_frames: None,
        v6_frames: None,
        access: Some(FetchedAccess::Full(access)),
        message_schema: MessageSchema::Current,
        metadata_schema: MetadataSchema::Current,
    })
}

/// Encode a `Current`-schema `FetchedHotBlock` into an uncompressed `BlockzillaGetBlockBundleV1`
/// so subsequent `getTransaction` calls for sibling txs in the same slot decode in `0.17 µs`
/// with zero zstd work and zero external HTTP fetches.
pub(super) fn encode_fetched_to_tx_slot_bundle(
    fetched: &FetchedHotBlock,
) -> std::result::Result<Vec<u8>, String> {
    if fetched.message_schema != MessageSchema::Current
        || fetched.metadata_schema != MetadataSchema::Current
        || fetched.decoded_len > MAX_TX_SLOT_CACHE_DECODED_BYTES
    {
        return Err("block not eligible for tx-slot cache".into());
    }
    let full_access = fetched
        .access
        .as_ref()
        .and_then(FetchedAccess::full)
        .ok_or_else(|| "tx-slot cache requires full access".to_owned())?;
    // Serialize `ArchiveV2HotBlockBlob` layout directly from borrowed parts.
    let tx_rows_owned: Vec<ArchiveV2HotTxRow> = fetched.block.tx_rows.iter().collect();
    let hot_tuple = (
        &fetched.block.header,
        fetched.block.tx_count,
        tx_rows_owned.as_slice(),
        fetched.block.message_bytes.as_ref(),
        fetched.block.metadata_bytes.as_ref(),
        &fetched.block.consensus_block_id,
        fetched.block.block_markers.as_slice(),
    );
    let hot_bytes = wincode::config::serialize(&hot_tuple, wincode_leb128_config())
        .map_err(|e| format!("encode tx-slot hot block: {e}"))?;
    stored::encode_bundle_single_pass(
        fetched.row.slot,
        BlockzillaGetBlockBlobEncoding::Wincode,
        &hot_bytes,
        Some(full_access),
    )
}

/// Fetch one block (`FetchedHotBlock`) for single-tx or batch-tx rendering.
///
/// Cache hierarchy (minimizing HTTP subrequests):
/// 1. Parallel edge-cache probe of BOTH `tx-slot-v1/{slot}.bin` (zero-copy `0.17 µs` Wincode) AND
///    the shared public `GET /v1/block/{slot}.bin` bundle cache -> **0 external HTTP fetches**!
/// 2. Cold miss -> Foundation + S3/R2 + live Native pipeline, back-populating `tx-slot-v1` off the
///    critical path (`ctx.wait_until`) for normal blocks (`<= 1.5 MiB`).
type PreprobedSlotCache = (Result<Option<Response>>, Result<Option<Response>>);

fn profile_from_raw_query(raw_query: Option<&str>) -> Option<ProfileHandle> {
    let query = raw_query?;
    let mut source_only = false;
    for (key, value) in iter_query_pairs(query) {
        if matches!(key.as_ref(), "debug" | "profile")
            && matches!(value.as_ref(), "1" | "true" | "yes" | "on")
        {
            return Some(ProfileHandle::new());
        }
        if key == "profile" && value == "source" {
            source_only = true;
        }
    }
    source_only.then(|| ProfileHandle::with_source_ranges_only(true))
}

async fn fetch_slot_for_tx(
    env: &worker::Env,
    ctx: &Rc<worker::Context>,
    slot: u64,
    only_tx_indices: Option<&[u32]>,
) -> std::result::Result<(WorkerSource, Option<FetchedHotBlock>, &'static str), ApiError> {
    fetch_slot_for_tx_with_options(env, ctx, slot, only_tx_indices, None, None).await
}

async fn fetch_slot_for_tx_with_options(
    env: &worker::Env,
    ctx: &Rc<worker::Context>,
    slot: u64,
    only_tx_indices: Option<&[u32]>,
    preprobed: Option<PreprobedSlotCache>,
    profile: Option<ProfileHandle>,
) -> std::result::Result<(WorkerSource, Option<FetchedHotBlock>, &'static str), ApiError> {
    let generation = archive_cache_generation_for_epoch(env, slot / SLOTS_PER_EPOCH);
    let mut source = WorkerSource::from_env(env, profile.clone())
        .map_err(|e| ApiError::internal(format!("worker configuration error: {e}")))?;
    source.cache = Some(ArchiveCache::new(
        CANONICAL_CACHE_ORIGIN.to_owned(),
        generation.clone(),
        ctx.clone(),
    ));

    let skip_slot_cache = profile.as_ref().is_some_and(|p| !p.source_ranges_only());

    // 0. In-isolate RAM slot bundle cache (zero Cache API RPC, zero origin fetch, 0.17 us decode).
    let tx_slot_key = tx_slot_cache_key(&generation, slot);
    if !skip_slot_cache
        && let Some(mem_bytes) = TX_SLOT_ISOLATE_CACHE.with(|c| c.borrow_mut().get(&tx_slot_key))
        && let Ok(fetched) = decode_cached_block_bundle(slot, mem_bytes)
    {
        return Ok((source, Some(fetched), "ISOLATE_SLOT_CACHE"));
    }

    // 1. Probe internal zero-copy `tx-slot-v1` cache and public `GET /v1/block/:slot.bin` cache
    //    (reusing `preprobed` results from the single parallel `join3` in `serve_single_tx_http`).
    if !skip_slot_cache {
        let (tx_slot_hit, public_bin_hit) = match preprobed {
            Some(pair) => pair,
            None => {
                let public_bin_key = canonical_block_bin_cache_key(&generation, slot);
                future::join(
                    Cache::default().get(tx_slot_key.clone(), false),
                    Cache::default().get(public_bin_key, false),
                )
                .await
            }
        };

        if let Ok(Some(mut resp)) = tx_slot_hit
            && let Ok(bytes) = resp.bytes().await
        {
            let shared = bytes::Bytes::from(bytes);
            if let Ok(fetched) = decode_cached_block_bundle(slot, shared.clone()) {
                TX_SLOT_ISOLATE_CACHE.with(|c| c.borrow_mut().insert(tx_slot_key, shared));
                return Ok((source, Some(fetched), "TX_SLOT_CACHE"));
            }
        }
        if source.stored_compact
            && let Ok(Some(mut resp)) = public_bin_hit
            && let Ok(bytes) = resp.bytes().await
        {
            let shared = bytes::Bytes::from(bytes);
            if let Ok(fetched) = decode_cached_block_bundle(slot, shared.clone()) {
                TX_SLOT_ISOLATE_CACHE.with(|c| c.borrow_mut().insert(tx_slot_key, shared));
                return Ok((source, Some(fetched), "SLOT_BIN_CACHE"));
            }
        }
    }

    let prefer_surgical_tx = source.stored_compact
        && only_tx_indices.is_some_and(|indices| !indices.is_empty() && indices.len() <= 4);
    let mut foundation_status = "ARCHIVE";
    let mut recent_archive_lookup = false;
    if let Some(config) = source.foundation_lookup.as_ref() {
        let lookup_archive = config.should_lookup_archive(slot, BlockResponseFormat::Json);
        if config.should_lookup_finalized(slot) {
            match config.lookup_finalized(&source, slot).await {
                Ok(result @ foundation_first::Outcome::Native { .. }) => {
                    foundation_status = "NATIVE_RECENT";
                    source.foundation_prepared.borrow_mut().replace(result);
                }
                Ok(result @ foundation_first::Outcome::NativeArchive { .. }) => {
                    foundation_status = "NATIVE_ARCHIVE";
                    source.foundation_prepared.borrow_mut().replace(result);
                }
                Ok(result @ foundation_first::Outcome::LedgerCompact { .. }) => {
                    foundation_status = "LEDGER_COMPACT";
                    source.foundation_prepared.borrow_mut().replace(result);
                }
                Ok(result @ foundation_first::Outcome::NotCached { source: Some(_) }) => {
                    foundation_status = "ARCHIVE";
                    source.foundation_prepared.borrow_mut().replace(result);
                }
                Ok(foundation_first::Outcome::NotCached { source: None }) => {
                    foundation_status = "NATIVE_MISS";
                }
                Ok(foundation_first::Outcome::NativeUnavailable {
                    status: 503,
                    reason,
                }) if reason == crate::foundation_protocol::ARCHIVE_LOOKUP_REQUIRED => {
                    foundation_status = "ARCHIVE_FALLBACK";
                    recent_archive_lookup = true;
                }
                Ok(foundation_first::Outcome::Unavailable(
                    foundation_first::Unavailable::Unavailable
                    | foundation_first::Unavailable::CoverageUnavailable,
                )) => {
                    return Ok((source, None, "UNAVAILABLE"));
                }
                Ok(foundation_first::Outcome::Unavailable(reason)) => {
                    let (status, code) = match reason {
                        foundation_first::Unavailable::Pruned => (410, "block_pruned"),
                        foundation_first::Unavailable::Incomplete => (409, "block_incomplete"),
                        foundation_first::Unavailable::NotFinalized => (409, "block_not_finalized"),
                        foundation_first::Unavailable::SourceChanged => (409, "source_changed"),
                        foundation_first::Unavailable::HashMismatch => (409, "hash_mismatch"),
                        _ => (404, "block_unavailable"),
                    };
                    return Err(ApiError::status_err(status, code, code));
                }
                Ok(foundation_first::Outcome::TransportFailure(_)) => {
                    return Err(ApiError::status_err(
                        503,
                        "foundation_unavailable",
                        "Foundation block source is temporarily unavailable",
                    ));
                }
                Ok(foundation_first::Outcome::NativeUnavailable { status, reason }) => {
                    return Err(ApiError::status_err(
                        status,
                        "foundation_unavailable",
                        reason,
                    ));
                }
                other => {
                    let err = match other {
                        Err(e) => e,
                        _ => "Foundation finalized lookup returned an invalid result".into(),
                    };
                    return Err(ApiError::status_err(502, "foundation_lookup_error", err));
                }
            }
        }
        if lookup_archive
            && !recent_archive_lookup
            && !prefer_surgical_tx
            && source.foundation_prepared.borrow().is_none()
        {
            let route = foundation_archive::cached_route(&source, slot).await;
            let route_hit = route.is_some();
            let (lookup, prefetched) = if let Some(route) = route {
                (
                    Ok(foundation_first::Outcome::NotCached {
                        source: Some(route),
                    }),
                    None,
                )
            } else {
                source.backend_read.mark();
                source.storage_metrics.attempt_foundation_lookup_http();
                let req_epoch = epoch_for_slot(slot);
                let has_isolate_prefix =
                    stored::get_cached_epoch_registry_prefix(&source, req_epoch).is_some();
                let prefix_limit = if has_isolate_prefix {
                    blockzilla_archive_v2::V3_HOT_PREFIX_PUBKEY_LIMIT
                } else {
                    0
                };
                if source.stored_compact {
                    future::join(
                        config.lookup_v3_with_options_ex(
                            &source,
                            slot,
                            true,
                            false,
                            false,
                            prefix_limit,
                        ),
                        stored::prefetch_slot_payloads(
                            &source,
                            slot,
                            RouteBlockMode::Full,
                            false,
                            true,
                            false,
                        ),
                    )
                    .await
                } else {
                    (
                        config
                            .lookup_v3_with_options_ex(
                                &source,
                                slot,
                                true,
                                false,
                                false,
                                prefix_limit,
                            )
                            .await,
                        None,
                    )
                }
            };
            if let Some(prefetched) = prefetched {
                source.prefetched_r2_block.borrow_mut().replace(prefetched);
            }
            match lookup {
                Ok(result @ foundation_first::Outcome::Complete { .. }) => {
                    foundation_status = "COMPLETE";
                    source.foundation_prepared.borrow_mut().replace(result);
                }
                Ok(result @ foundation_first::Outcome::Resolution { .. }) => {
                    foundation_status = "RESOLUTION";
                    source.foundation_prepared.borrow_mut().replace(result);
                }
                Ok(result @ foundation_first::Outcome::V3Resolution { .. }) => {
                    foundation_status = "V3_RESOLUTION";
                    if matches!(
                        &result,
                        foundation_first::Outcome::V3Resolution {
                            resolution: crate::v3_resolution::AnyV3SlotResolutionRaw::V2(_),
                        }
                    ) {
                        stored::maybe_warm_dense_page_in_background(&source, slot, ctx);
                        stored::maybe_warm_registry_prefix_in_background(
                            &source,
                            epoch_for_slot(slot),
                            ctx,
                        );
                    }
                    source.foundation_prepared.borrow_mut().replace(result);
                }
                Ok(foundation_first::Outcome::NotCached {
                    source: Some(route),
                }) => {
                    foundation_status = if route_hit { "ROUTE_CACHE" } else { "ARCHIVE" };
                    if !route_hit {
                        foundation_archive::cache_route(&source, slot, &route);
                    }
                    source.foundation_prepared.borrow_mut().replace(
                        foundation_first::Outcome::NotCached {
                            source: Some(route),
                        },
                    );
                }
                Ok(foundation_first::Outcome::NotCached { source: None })
                | Ok(foundation_first::Outcome::TransportFailure(_)) => {
                    foundation_status = "FALLBACK";
                }
                Ok(foundation_first::Outcome::Unavailable(
                    foundation_first::Unavailable::Unavailable
                    | foundation_first::Unavailable::CoverageUnavailable,
                )) => {
                    return Ok((source, None, "UNAVAILABLE"));
                }
                Ok(foundation_first::Outcome::Unavailable(reason)) => {
                    let (status, code) = match reason {
                        foundation_first::Unavailable::Pruned => (410, "block_pruned"),
                        foundation_first::Unavailable::Incomplete => (409, "block_incomplete"),
                        foundation_first::Unavailable::NotFinalized => (409, "block_not_finalized"),
                        foundation_first::Unavailable::SourceChanged => (409, "source_changed"),
                        foundation_first::Unavailable::HashMismatch => (409, "hash_mismatch"),
                        _ => (404, "block_unavailable"),
                    };
                    return Err(ApiError::status_err(status, code, code));
                }
                Ok(_) => {
                    return Err(ApiError::status_err(
                        502,
                        "foundation_lookup_error",
                        "Unexpected native result from archive lookup",
                    ));
                }
                Err(error) => {
                    console_error!("foundation archive lookup failed for slot {slot}: {error}");
                    return Err(ApiError::status_err(
                        502,
                        "foundation_lookup_error",
                        "Upstream block lookup failed",
                    ));
                }
            }
        }
    }

    if source.foundation_prepared.borrow().is_none()
        && source.slot_bundle.is_some()
        && !bundle_object::covered(&source, slot)
    {
        return Ok((source, None, "UNCOVERED"));
    }

    if source.foundation_prepared.borrow().is_none()
        && source.stored_compact
        && let Some(indices) = only_tx_indices
    {
        let fetched = stored::fetch_block_for_tx_indices(&source, slot, indices)
            .await
            .map_err(|e| {
                ApiError::status_err(
                    502,
                    "block_fetch_failed",
                    format!("Failed to fetch surgical tx(s) for slot {slot}: {e}"),
                )
            })?;
        // Partial pubkey tables are valid only for `indices` — do NOT store in `tx-slot-v1`.
        return Ok((source, fetched, "SURGICAL_TX"));
    }

    let mut fetched = fetch_direct_json_block(
        &source,
        slot,
        None,
        false,
        true,
        false,
        TransactionDetails::Full,
        RouteBlockMode::Full,
    )
    .await
    .map_err(|e| {
        ApiError::status_err(
            502,
            "block_fetch_failed",
            format!("Failed to fetch block for slot {slot}: {e}"),
        )
    })?;
    if let Some(ref mut f) = fetched {
        materialize_v3_frames_for_tx(f).map_err(|e| {
            ApiError::status_err(
                502,
                "block_decode_failed",
                format!("Failed to materialize V3 block frames for slot {slot}: {e}"),
            )
        })?;
    }
    if let Some(ref f) = fetched
        && let Ok(bundle_bytes) = encode_fetched_to_tx_slot_bundle(f)
    {
        let shared = bytes::Bytes::from(bundle_bytes);
        TX_SLOT_ISOLATE_CACHE.with(|c| c.borrow_mut().insert(tx_slot_key.clone(), shared.clone()));
        if let Ok(cache_resp) = bytes_response(
            shared.to_vec(),
            200,
            WINCODE_V1_CONTENT_TYPE,
            IMMUTABLE_CACHE_CONTROL,
            &[],
        ) {
            ctx.wait_until(async move {
                let _ = Cache::default().put(tx_slot_key, cache_resp).await;
            });
        }
    }
    Ok((source, fetched, foundation_status))
}

struct ResolvedSingleTx {
    bytes: Option<Vec<u8>>,
    cache_status: &'static str,
    block_source: &'static str,
    elapsed_ms: u64,
}

fn single_tx_cache_key(generation: &str, loc: TxLocator, options: TxRenderOptions) -> String {
    let mv = match options.max_supported_transaction_version {
        Some(v) => v.to_string(),
        None => "none".to_owned(),
    };
    format!(
        "{CANONICAL_CACHE_ORIGIN}/__bz_cache/{generation}/tx-v1/{}/{}?encoding={}&maxv={mv}",
        loc.slot(),
        loc.tx_index(),
        options.encoding.as_str(),
    )
}

fn parse_include_resolve_from_query(raw_query: Option<&str>) -> bool {
    let Some(raw) = raw_query else {
        return true;
    };
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if matches!(
            k,
            "resolve" | "resolveInfo" | "includeResolve" | "access" | "includeAccess"
        ) && matches!(v, "0" | "false" | "no" | "none" | "skip")
        {
            return false;
        }
        if matches!(k, "noResolve" | "skipResolve" | "noAccess" | "skipAccess")
            && matches!(v, "" | "1" | "true" | "yes")
        {
            return false;
        }
    }
    true
}

fn single_tx_wincode_cache_key(
    generation: &str,
    loc: TxLocator,
    max_supported_version: Option<u8>,
    include_resolve: bool,
) -> String {
    let mv = match max_supported_version {
        Some(v) => v.to_string(),
        None => "all".to_owned(),
    };
    let resolve_mode = if include_resolve { "include" } else { "skip" };
    format!(
        "{CANONICAL_CACHE_ORIGIN}/__bz_cache/{generation}/tx-v3-resolve/{}/{}.bin?maxv={mv}&resolve={resolve_mode}",
        loc.slot(),
        loc.tx_index(),
    )
}

#[allow(dead_code)]
async fn resolve_single_tx_wincode_native(
    env: &worker::Env,
    ctx: &Rc<worker::Context>,
    loc: TxLocator,
    max_supported_version: Option<u8>,
) -> std::result::Result<ResolvedSingleTx, ApiError> {
    resolve_single_tx_wincode_native_inner(
        env,
        ctx,
        loc,
        max_supported_version,
        true,
        false,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn resolve_single_tx_wincode_native_inner(
    env: &worker::Env,
    ctx: &Rc<worker::Context>,
    loc: TxLocator,
    max_supported_version: Option<u8>,
    include_resolve: bool,
    skip_response_cache_probe: bool,
    preprobed: Option<PreprobedSlotCache>,
    profile: Option<ProfileHandle>,
) -> std::result::Result<ResolvedSingleTx, ApiError> {
    let started = now_ms();
    let generation = archive_cache_generation_for_epoch(env, loc.slot() / SLOTS_PER_EPOCH);
    let cache_key =
        single_tx_wincode_cache_key(&generation, loc, max_supported_version, include_resolve);

    if !skip_response_cache_probe && profile.is_none() {
        if let Some(mem_bytes) = SINGLE_TX_ISOLATE_CACHE.with(|c| c.borrow_mut().get(&cache_key)) {
            return Ok(ResolvedSingleTx {
                bytes: Some(mem_bytes.to_vec()),
                cache_status: "MEM_HIT",
                block_source: "ISOLATE_CACHE",
                elapsed_ms: (now_ms() - started).max(0.0) as u64,
            });
        }

        if let Ok(Some(mut cached)) = Cache::default().get(cache_key.clone(), false).await
            && let Ok(bytes) = cached.bytes().await
        {
            SINGLE_TX_ISOLATE_CACHE.with(|c| {
                c.borrow_mut()
                    .insert(cache_key, bytes::Bytes::from(bytes.clone()))
            });
            return Ok(ResolvedSingleTx {
                bytes: Some(bytes),
                cache_status: "HIT",
                block_source: "RESPONSE_CACHE",
                elapsed_ms: (now_ms() - started).max(0.0) as u64,
            });
        }
    }

    let tx_idx = [loc.tx_index()];
    let (source, fetched, block_source) =
        fetch_slot_for_tx_with_options(env, ctx, loc.slot(), Some(&tx_idx), preprobed, profile)
            .await?;
    let Some(fetched) = fetched else {
        return Ok(ResolvedSingleTx {
            bytes: None,
            cache_status: "MISS",
            block_source,
            elapsed_ms: (now_ms() - started).max(0.0) as u64,
        });
    };

    let rendered = tx_render::render_single_tx_v3_resolve_bytes(
        &source,
        &fetched,
        loc.tx_index(),
        max_supported_version,
        include_resolve,
    )
    .map_err(ApiError::from)?;

    if let Some(ref bytes) = rendered {
        SINGLE_TX_ISOLATE_CACHE.with(|c| {
            c.borrow_mut()
                .insert(cache_key.clone(), bytes::Bytes::from(bytes.clone()))
        });
        if let Ok(cache_resp) = bytes_response(
            bytes.clone(),
            200,
            WINCODE_V1_CONTENT_TYPE,
            IMMUTABLE_CACHE_CONTROL,
            &[],
        ) {
            ctx.wait_until(async move {
                let _ = Cache::default().put(cache_key, cache_resp).await;
            });
        }
    }

    Ok(ResolvedSingleTx {
        bytes: rendered,
        cache_status: "MISS",
        block_source,
        elapsed_ms: (now_ms() - started).max(0.0) as u64,
    })
}

async fn resolve_single_tx_native(
    env: &worker::Env,
    ctx: &Rc<worker::Context>,
    loc: TxLocator,
    options: TxRenderOptions,
) -> std::result::Result<ResolvedSingleTx, ApiError> {
    resolve_single_tx_native_inner(env, ctx, loc, options, false, None, None).await
}

async fn resolve_single_tx_native_inner(
    env: &worker::Env,
    ctx: &Rc<worker::Context>,
    loc: TxLocator,
    options: TxRenderOptions,
    skip_response_cache_probe: bool,
    preprobed: Option<PreprobedSlotCache>,
    profile: Option<ProfileHandle>,
) -> std::result::Result<ResolvedSingleTx, ApiError> {
    let started = now_ms();
    let generation = archive_cache_generation_for_epoch(env, loc.slot() / SLOTS_PER_EPOCH);
    let cache_key = single_tx_cache_key(&generation, loc, options);

    if !skip_response_cache_probe && profile.is_none() {
        if let Some(mem_bytes) = SINGLE_TX_ISOLATE_CACHE.with(|c| c.borrow_mut().get(&cache_key)) {
            return Ok(ResolvedSingleTx {
                bytes: Some(mem_bytes.to_vec()),
                cache_status: "MEM_HIT",
                block_source: "ISOLATE_CACHE",
                elapsed_ms: (now_ms() - started).max(0.0) as u64,
            });
        }

        if let Ok(Some(mut cached)) = Cache::default().get(cache_key.clone(), false).await
            && let Ok(bytes) = cached.bytes().await
        {
            SINGLE_TX_ISOLATE_CACHE.with(|c| {
                c.borrow_mut()
                    .insert(cache_key, bytes::Bytes::from(bytes.clone()))
            });
            return Ok(ResolvedSingleTx {
                bytes: Some(bytes),
                cache_status: "HIT",
                block_source: "RESPONSE_CACHE",
                elapsed_ms: (now_ms() - started).max(0.0) as u64,
            });
        }
    }

    let tx_idx = [loc.tx_index()];
    let (source, fetched, block_source) =
        fetch_slot_for_tx_with_options(env, ctx, loc.slot(), Some(&tx_idx), preprobed, profile)
            .await?;
    let Some(fetched) = fetched else {
        return Ok(ResolvedSingleTx {
            bytes: None,
            cache_status: "MISS",
            block_source,
            elapsed_ms: (now_ms() - started).max(0.0) as u64,
        });
    };

    let rendered =
        tx_render::render_single_tx_json_bytes(&source, &fetched, loc.tx_index(), options)
            .map_err(ApiError::from)?;

    if let Some(ref bytes) = rendered {
        SINGLE_TX_ISOLATE_CACHE.with(|c| {
            c.borrow_mut()
                .insert(cache_key.clone(), bytes::Bytes::from(bytes.clone()))
        });
        if let Ok(cache_resp) = bytes_response(
            bytes.clone(),
            200,
            "application/json; charset=utf-8",
            IMMUTABLE_CACHE_CONTROL,
            &[],
        ) {
            ctx.wait_until(async move {
                let _ = Cache::default().put(cache_key, cache_resp).await;
            });
        }
    }

    Ok(ResolvedSingleTx {
        bytes: rendered,
        cache_status: "MISS",
        block_source,
        elapsed_ms: (now_ms() - started).max(0.0) as u64,
    })
}

struct BatchResolution {
    results: Vec<Option<Vec<u8>>>,
    unique_slots: usize,
    cache_hits: usize,
}

async fn resolve_batch_native(
    env: &worker::Env,
    ctx: &Rc<worker::Context>,
    locators: &[TxLocator],
    options: TxRenderOptions,
) -> std::result::Result<BatchResolution, ApiError> {
    let mut out: Vec<Option<Vec<u8>>> = vec![None; locators.len()];
    let mut hit_mask: Vec<bool> = vec![false; locators.len()];
    let mut cache_hits = 0usize;

    // 1. For batches <= 64 locators, probe per-tx edge cache in parallel BEFORE touching any block!
    if !locators.is_empty() && locators.len() <= BATCH_PER_TX_CACHE_PROBE_LIMIT {
        for (chunk_idx, chunk) in locators.chunks(16).enumerate() {
            let base = chunk_idx * 16;
            let futs = chunk.iter().map(|&loc| {
                let generation =
                    archive_cache_generation_for_epoch(env, loc.slot() / SLOTS_PER_EPOCH);
                let key = single_tx_cache_key(&generation, loc, options);
                async move {
                    if let Ok(Some(mut cached)) = Cache::default().get(key, false).await
                        && let Ok(bytes) = cached.bytes().await
                    {
                        Some(bytes)
                    } else {
                        None
                    }
                }
            });
            for (offset, hit) in future::join_all(futs).await.into_iter().enumerate() {
                if let Some(bytes) = hit {
                    out[base + offset] = Some(bytes);
                    hit_mask[base + offset] = true;
                    cache_hits += 1;
                }
            }
        }
    }

    // 2. Group only remaining uncached locators by slot; each slot hits `TX_SLOT_CACHE` / `SLOT_BIN_CACHE` first!
    let mut by_slot: BTreeMap<u64, Vec<(usize, u32)>> = BTreeMap::new();
    for (pos, loc) in locators.iter().enumerate() {
        if !hit_mask[pos] {
            by_slot
                .entry(loc.slot())
                .or_default()
                .push((pos, loc.tx_index()));
        }
    }
    let unique_slots = by_slot.len();

    let mut backfills: Vec<(String, Vec<u8>)> = Vec::new();
    let groups: Vec<(u64, Vec<(usize, u32)>)> = by_slot.into_iter().collect();
    for chunk in groups.chunks(BATCH_SLOT_CONCURRENCY) {
        let futs = chunk.iter().map(|(slot, items)| {
            let slot = *slot;
            let indices: Vec<u32> = items.iter().map(|(_, idx)| *idx).collect();
            async move {
                let (source, fetched, _) =
                    fetch_slot_for_tx(env, ctx, slot, Some(&indices)).await?;
                let Some(fetched) = fetched else {
                    return Ok::<(Vec<(usize, u32)>, Vec<Option<Vec<u8>>>), ApiError>((
                        items.clone(),
                        vec![None; items.len()],
                    ));
                };
                let rendered =
                    tx_render::render_slot_txs_json_bytes(&source, &fetched, &indices, options)
                        .map_err(ApiError::from)?;
                Ok((items.clone(), rendered))
            }
        });
        for group_res in future::join_all(futs).await {
            let (items, rendered) = group_res?;
            for ((pos, _), tx_bytes) in items.into_iter().zip(rendered.into_iter()) {
                if let Some(ref bytes) = tx_bytes
                    && backfills.len() < BATCH_PER_TX_CACHE_PUT_LIMIT
                {
                    let generation = archive_cache_generation_for_epoch(
                        env,
                        locators[pos].slot() / SLOTS_PER_EPOCH,
                    );
                    backfills.push((
                        single_tx_cache_key(&generation, locators[pos], options),
                        bytes.clone(),
                    ));
                }
                out[pos] = tx_bytes;
            }
        }
    }

    if !backfills.is_empty() {
        ctx.wait_until(async move {
            let futs = backfills.into_iter().filter_map(|(key, bytes)| {
                bytes_response(
                    bytes,
                    200,
                    "application/json; charset=utf-8",
                    IMMUTABLE_CACHE_CONTROL,
                    &[],
                )
                .ok()
                .map(|resp| async move {
                    let _ = Cache::default().put(key, resp).await;
                })
            });
            let _ = future::join_all(futs).await;
        });
    }

    Ok(BatchResolution {
        results: out,
        unique_slots,
        cache_hits,
    })
}

#[derive(Deserialize)]
struct TxStatusCheck {
    #[serde(default)]
    expired: bool,
    #[serde(default)]
    occurrences: Vec<TxStatusOccurrenceCheck>,
}

#[derive(Deserialize)]
struct TxStatusOccurrenceCheck {
    #[serde(default)]
    commitment: String,
}

impl TxStatusCheck {
    fn is_immutable(&self) -> bool {
        self.expired
            || (!self.occurrences.is_empty()
                && self.occurrences.iter().all(|o| o.commitment == "finalized"))
    }
}

struct TxStatusOutcome {
    has_occurrences: bool,
    expired: bool,
    immutable: bool,
}

fn inspect_tx_status_payload(
    bytes: &[u8],
    upstream_status: u16,
    want_wincode: bool,
) -> std::result::Result<TxStatusOutcome, ApiError> {
    if want_wincode {
        let decoded = GetTransactionStatusResponseV1::from_wincode_bytes(bytes)
            .map_err(|_| ApiError::index_unavailable(Some(upstream_status)))?;
        Ok(TxStatusOutcome {
            has_occurrences: !decoded.occurrences.is_empty(),
            expired: decoded.status == MSG_STATUS_EXPIRED,
            immutable: decoded.is_immutable(),
        })
    } else {
        let parsed = serde_json::from_slice::<TxStatusCheck>(bytes)
            .map_err(|_| ApiError::index_unavailable(Some(upstream_status)))?;
        Ok(TxStatusOutcome {
            has_occurrences: !parsed.occurrences.is_empty(),
            expired: parsed.expired,
            immutable: parsed.is_immutable(),
        })
    }
}

struct ResolvedTxStatus {
    bytes: Vec<u8>,
    immutable: bool,
    cache_status: &'static str,
    origin_tag: &'static str,
    elapsed_ms: u64,
}

fn tx_status_cache_key(txid: &str, canonical_qs: &str, want_wincode: bool) -> String {
    let ext = if want_wincode { ".bin" } else { ".json" };
    if canonical_qs.is_empty() {
        format!("{CANONICAL_CACHE_ORIGIN}/__bz_cache/v4/tx-status/{txid}{ext}")
    } else {
        format!("{CANONICAL_CACHE_ORIGIN}/__bz_cache/v4/tx-status/{txid}{ext}?{canonical_qs}")
    }
}

fn build_tx_status_origin_url(
    base: &str,
    txid: &str,
    canonical_qs: &str,
    want_wincode: bool,
) -> String {
    let ext = if want_wincode { ".bin" } else { ".json" };
    if canonical_qs.is_empty() {
        format!("{base}/v1/tx-status/{txid}{ext}")
    } else {
        format!("{base}/v1/tx-status/{txid}{ext}?{canonical_qs}")
    }
}

async fn resolve_tx_status_cached(
    env: &worker::Env,
    ctx: &Rc<worker::Context>,
    raw_txid: &str,
    canonical_qs: &str,
    hints: &TxStatusQueryHints,
    want_wincode: bool,
) -> std::result::Result<ResolvedTxStatus, ApiError> {
    let started = now_ms();
    let txid = validate_txid_segment(raw_txid)?;
    let cache_key = tx_status_cache_key(txid, canonical_qs, want_wincode);

    if let Some(mem_bytes) = TX_STATUS_ISOLATE_CACHE.with(|c| c.borrow_mut().get(&cache_key)) {
        return Ok(ResolvedTxStatus {
            bytes: mem_bytes.to_vec(),
            immutable: true,
            cache_status: "MEM_HIT",
            origin_tag: "memory",
            elapsed_ms: (now_ms() - started).max(0.0) as u64,
        });
    }

    if let Ok(Some(mut cached)) = Cache::default().get(cache_key.clone(), false).await
        && let Ok(bytes) = cached.bytes().await
    {
        TX_STATUS_ISOLATE_CACHE.with(|c| {
            c.borrow_mut()
                .insert(cache_key, bytes::Bytes::from(bytes.clone()))
        });
        return Ok(ResolvedTxStatus {
            bytes,
            immutable: true,
            cache_status: "HIT",
            origin_tag: "cache",
            elapsed_ms: (now_ms() - started).max(0.0) as u64,
        });
    }

    let live_base = tx_live_origin_url(env);
    let archive_base = tx_archive_origin_url(env);
    let has_live = live_base.is_some();
    let has_archive = archive_base.is_some();

    // Only consult the 1.5s Isolate / 1s Edge recent-blockhashes + live_min_slot cache when
    // BOTH origins are configured and the request carries a slot/blockhash routing hint.
    let (rbh_ring_opt, live_min_slot) =
        if has_live && has_archive && !hints.scope_recent && hints.has_slot_or_blockhash_hint() {
            match fetch_recent_blockhashes_cached(env, ctx).await {
                Ok((ring, _, min_s, _)) => (Some(ring), min_s),
                Err(_) => (None, None),
            }
        } else {
            (None, None)
        };

    let plan = select_tx_status_origin_plan(
        has_live,
        has_archive,
        hints,
        live_min_slot,
        rbh_ring_opt.as_ref(),
    )
    .ok_or_else(ApiError::index_unconfigured)?;

    let accept = if want_wincode {
        WINCODE_CONTENT_TYPE
    } else {
        "application/json"
    };

    let (resp, outcome, origin_tag) = match plan {
        TxOriginPlan::LiveOnly => {
            let base = live_base
                .as_deref()
                .ok_or_else(ApiError::index_unconfigured)?;
            let target = build_tx_status_origin_url(base, txid, canonical_qs, want_wincode);
            let token = tx_live_origin_token(env);
            let resp = send_origin_request_with_token(
                env,
                &target,
                token.as_deref(),
                Method::Get,
                None,
                Some(accept),
                None,
            )
            .await?;
            let outcome = inspect_tx_status_payload(&resp.bytes, resp.status, want_wincode)?;
            (resp, outcome, "live")
        }
        TxOriginPlan::ArchiveOnly => {
            let base = archive_base
                .as_deref()
                .ok_or_else(ApiError::index_unconfigured)?;
            let target = build_tx_status_origin_url(base, txid, canonical_qs, want_wincode);
            let resp =
                send_origin_request(env, &target, Method::Get, None, Some(accept), None).await?;
            let outcome = inspect_tx_status_payload(&resp.bytes, resp.status, want_wincode)?;
            (resp, outcome, "archive")
        }
        TxOriginPlan::LiveThenArchive => {
            let l_base = live_base
                .as_deref()
                .ok_or_else(ApiError::index_unconfigured)?;
            let a_base = archive_base
                .as_deref()
                .ok_or_else(ApiError::index_unconfigured)?;
            let l_target = build_tx_status_origin_url(l_base, txid, canonical_qs, want_wincode);
            let l_token = tx_live_origin_token(env);
            match send_origin_request_with_token(
                env,
                &l_target,
                l_token.as_deref(),
                Method::Get,
                None,
                Some(accept),
                None,
            )
            .await
            {
                Ok(l_resp) => {
                    let l_out =
                        inspect_tx_status_payload(&l_resp.bytes, l_resp.status, want_wincode)?;
                    if l_out.has_occurrences || l_out.expired {
                        (l_resp, l_out, "live")
                    } else {
                        let a_target =
                            build_tx_status_origin_url(a_base, txid, canonical_qs, want_wincode);
                        let a_resp = send_origin_request(
                            env,
                            &a_target,
                            Method::Get,
                            None,
                            Some(accept),
                            None,
                        )
                        .await?;
                        let a_out =
                            inspect_tx_status_payload(&a_resp.bytes, a_resp.status, want_wincode)?;
                        (a_resp, a_out, "live+archive")
                    }
                }
                Err(live_err) => {
                    // Propagate 4xx validation errors immediately; on 5xx live outage, still allow
                    // positive archive hits / proved archive expiries to succeed, but fail closed
                    // (`503`) if archive also returns empty so live misses never masquerade as not-found!
                    if live_err.status < 500 {
                        return Err(live_err);
                    }
                    let a_target =
                        build_tx_status_origin_url(a_base, txid, canonical_qs, want_wincode);
                    let Ok(a_resp) =
                        send_origin_request(env, &a_target, Method::Get, None, Some(accept), None)
                            .await
                    else {
                        return Err(live_err);
                    };
                    let Ok(a_out) =
                        inspect_tx_status_payload(&a_resp.bytes, a_resp.status, want_wincode)
                    else {
                        return Err(live_err);
                    };
                    if a_out.has_occurrences || a_out.expired {
                        (a_resp, a_out, "archive-fallback")
                    } else {
                        return Err(live_err);
                    }
                }
            }
        }
    };

    let immutable = outcome.immutable;
    let resp_ct = if want_wincode {
        WINCODE_V1_CONTENT_TYPE
    } else {
        "application/json; charset=utf-8"
    };
    if immutable {
        TX_STATUS_ISOLATE_CACHE.with(|c| {
            c.borrow_mut()
                .insert(cache_key.clone(), bytes::Bytes::from(resp.bytes.clone()));
        });
        if let Ok(cache_resp) = bytes_response(
            resp.bytes.clone(),
            200,
            resp_ct,
            IMMUTABLE_CACHE_CONTROL,
            &[],
        ) {
            ctx.wait_until(async move {
                let _ = Cache::default().put(cache_key, cache_resp).await;
            });
        }
    }

    Ok(ResolvedTxStatus {
        bytes: resp.bytes,
        immutable,
        cache_status: "MISS",
        origin_tag,
        elapsed_ms: (now_ms() - started).max(0.0) as u64,
    })
}

const RECENT_BLOCKHASHES_EDGE_CACHE_KEY: &str =
    "https://archive.blockzilla.dev/__bz_cache/v1/recent-blockhashes.bin";

async fn fetch_recent_blockhashes_cached(
    env: &worker::Env,
    ctx: &worker::Context,
) -> std::result::Result<(RecentBlockhashesV1, Vec<u8>, Option<u64>, &'static str), ApiError> {
    let now = now_ms();
    if let Some((ring, bytes, live_min_slot)) = RECENT_BLOCKHASHES_CACHE.with(|cell| {
        let guard = cell.borrow();
        guard.as_ref().and_then(|c| {
            (now - c.fetched_at_ms < RECENT_BLOCKHASH_ISOLATE_TTL_MS)
                .then(|| (c.ring.clone(), c.wincode_bytes.clone(), c.live_min_slot))
        })
    }) {
        return Ok((ring, bytes, live_min_slot, "ISOLATE_HIT"));
    }

    // Tier 2: shared per-PoP Cloudflare edge cache (max-age=1) so cold isolates
    // reuse a warm neighbor's 11 KiB ring + X-BZ-Live-Min-Slot in ~5 ms instead of an origin hop.
    if let Ok(Some(mut cached_resp)) = Cache::default()
        .get(RECENT_BLOCKHASHES_EDGE_CACHE_KEY, false)
        .await
        && cached_resp.status_code() == 200
    {
        let cached_min_slot = cached_resp
            .headers()
            .get("x-bz-live-min-slot")
            .ok()
            .flatten()
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&s| s > 0);
        if let Ok(bytes) = cached_resp.bytes().await
            && let Ok(ring) = RecentBlockhashesV1::from_wincode_bytes(&bytes)
        {
            RECENT_BLOCKHASHES_CACHE.with(|cell| {
                *cell.borrow_mut() = Some(CachedRecentBlockhashes {
                    fetched_at_ms: now_ms(),
                    ring: ring.clone(),
                    wincode_bytes: bytes.clone(),
                    live_min_slot: cached_min_slot,
                });
            });
            return Ok((ring, bytes, cached_min_slot, "EDGE_HIT"));
        }
    }

    // Prefer `BZ_TX_LIVE_ORIGIN_URL` when configured; fall back to `BZ_TX_INDEX_ORIGIN_URL`.
    let resp = if let Some(live_base) = tx_live_origin_url(env) {
        let live_tok = tx_live_origin_token(env);
        match send_origin_request_with_token(
            env,
            &format!("{live_base}/v1/recent-blockhashes.bin"),
            live_tok.as_deref(),
            Method::Get,
            None,
            Some(WINCODE_CONTENT_TYPE),
            None,
        )
        .await
        {
            Ok(r) => r,
            Err(live_err) => {
                if let Some(arch_base) = tx_archive_origin_url(env) {
                    send_origin_request(
                        env,
                        &format!("{arch_base}/v1/recent-blockhashes.bin"),
                        Method::Get,
                        None,
                        Some(WINCODE_CONTENT_TYPE),
                        None,
                    )
                    .await
                    .map_err(|_| live_err)?
                } else {
                    return Err(live_err);
                }
            }
        }
    } else {
        let base = tx_origin_url(env)?;
        send_origin_request(
            env,
            &format!("{base}/v1/recent-blockhashes.bin"),
            Method::Get,
            None,
            Some(WINCODE_CONTENT_TYPE),
            None,
        )
        .await?
    };

    let ring = RecentBlockhashesV1::from_wincode_bytes(&resp.bytes)
        .map_err(|_| ApiError::index_unavailable(Some(resp.status)))?;
    let wincode_bytes = resp.bytes;
    let live_min_slot = resp.live_min_slot;

    RECENT_BLOCKHASHES_CACHE.with(|cell| {
        *cell.borrow_mut() = Some(CachedRecentBlockhashes {
            fetched_at_ms: now_ms(),
            ring: ring.clone(),
            wincode_bytes: wincode_bytes.clone(),
            live_min_slot,
        });
    });

    let min_slot_str = live_min_slot.map(|s| s.to_string());
    let mut cache_hdrs: Vec<(&str, &str)> = Vec::with_capacity(1);
    if let Some(ref s) = min_slot_str {
        cache_hdrs.push(("X-BZ-Live-Min-Slot", s.as_str()));
    }
    if let Ok(cache_resp) = bytes_response(
        wincode_bytes.clone(),
        200,
        WINCODE_V1_CONTENT_TYPE,
        "public, max-age=1",
        &cache_hdrs,
    ) {
        ctx.wait_until(async move {
            let _ = Cache::default()
                .put(RECENT_BLOCKHASHES_EDGE_CACHE_KEY, cache_resp)
                .await;
        });
    }
    Ok((ring, wincode_bytes, live_min_slot, "ORIGIN"))
}

fn format_recent_blockhashes_json(
    ring: &RecentBlockhashesV1,
    live_min_slot: Option<u64>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + ring.entries.len() * 68);
    let mut ibuf = itoa::Buffer::new();
    out.extend_from_slice(b"{\"version\":");
    out.extend_from_slice(ibuf.format(ring.version).as_bytes());
    out.extend_from_slice(b",\"tipSlot\":");
    out.extend_from_slice(ibuf.format(ring.tip_slot).as_bytes());
    if let Some(oldest) = ring.oldest_valid_slot() {
        out.extend_from_slice(b",\"oldestValidSlot\":");
        out.extend_from_slice(ibuf.format(oldest).as_bytes());
    }
    if let Some(min_s) = live_min_slot {
        out.extend_from_slice(b",\"liveMinSlot\":");
        out.extend_from_slice(ibuf.format(min_s).as_bytes());
    }
    out.extend_from_slice(b",\"count\":");
    out.extend_from_slice(ibuf.format(ring.entries.len()).as_bytes());
    out.extend_from_slice(b",\"entries\":[");
    for (i, (slot, bh)) in ring.entries.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(b"{\"slot\":");
        out.extend_from_slice(ibuf.format(*slot).as_bytes());
        out.extend_from_slice(b",\"blockhash\":\"");
        tx_locator_wire::write_pubkey_bs58(bh, &mut out);
        out.extend_from_slice(b"\"}");
    }
    out.extend_from_slice(b"]}");
    out
}

async fn handle_recent_blockhashes_get(
    env: &worker::Env,
    ctx: &worker::Context,
    want_wincode: bool,
) -> std::result::Result<Response, ApiError> {
    let (ring, wincode_bytes, live_min_slot, cache_status) =
        fetch_recent_blockhashes_cached(env, ctx).await?;
    let (body, ct) = if want_wincode {
        (wincode_bytes, WINCODE_V1_CONTENT_TYPE)
    } else {
        (
            format_recent_blockhashes_json(&ring, live_min_slot),
            "application/json; charset=utf-8",
        )
    };
    let min_slot_str = live_min_slot.map(|s| s.to_string());
    let mut hdrs = vec![("X-Blockzilla-Ring-Cache", cache_status)];
    if let Some(ref s) = min_slot_str {
        hdrs.push(("X-BZ-Live-Min-Slot", s.as_str()));
    }
    bytes_response(body, 200, ct, "public, max-age=1", &hdrs)
        .map_err(|e| ApiError::internal(e.to_string()))
}

async fn handle_blockhash_status_fast(
    env: &worker::Env,
    ctx: &worker::Context,
    bh_str: &str,
) -> std::result::Result<Option<Vec<u8>>, ApiError> {
    let bh = parse_pubkey_bs58(bh_str).map_err(ApiError::bad_request)?;
    let Ok((ring, _, _, _)) = fetch_recent_blockhashes_cached(env, ctx).await else {
        return Ok(None);
    };
    match ring.check_blockhash(&bh) {
        RecentBlockhashCheck::Valid { slot, tip_slot } => Ok(Some(
            serde_json::to_vec(&json!({
                "found": true,
                "blockhash": format_pubkey_bs58(&bh),
                "slot": slot,
                "lastValidSlot": Value::Null,
                "expired": false,
                "valid": true,
                "tipSlot": tip_slot,
            }))
            .map_err(|e| ApiError::internal(e.to_string()))?,
        )),
        RecentBlockhashCheck::Expired {
            slot: Some(slot),
            last_valid_slot,
            tip_slot,
        } => Ok(Some(
            serde_json::to_vec(&json!({
                "found": true,
                "blockhash": format_pubkey_bs58(&bh),
                "slot": slot,
                "lastValidSlot": last_valid_slot,
                "expired": true,
                "valid": false,
                "tipSlot": tip_slot,
            }))
            .map_err(|e| ApiError::internal(e.to_string()))?,
        )),
        RecentBlockhashCheck::Expired {
            slot: None,
            tip_slot,
            ..
        } => Ok(Some(
            serde_json::to_vec(&json!({
                "found": false,
                "blockhash": format_pubkey_bs58(&bh),
                "expired": true,
                "valid": false,
                "tipSlot": tip_slot,
            }))
            .map_err(|e| ApiError::internal(e.to_string()))?,
        )),
        RecentBlockhashCheck::Unknown => Ok(None),
    }
}

struct BatchTxStatusesOriginResult {
    status: u16,
    bytes: Vec<u8>,
    origin_tag: &'static str,
    elapsed_ms: u64,
}

fn batch_entry_is_resolved(val: &Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    if obj.get("expired").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    obj.get("occurrences")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
}

fn parse_batch_tx_statuses_request(
    body: &[u8],
) -> std::result::Result<
    (
        serde_json::Map<String, Value>,
        &'static str,
        TxStatusQueryHints,
        bool,
    ),
    ApiError,
> {
    let parsed: Value = serde_json::from_slice(body)
        .map_err(|_| ApiError::bad_request("invalid JSON body for /v1/tx-statuses"))?;
    let Some(obj) = parsed.as_object() else {
        return Err(ApiError::bad_request(
            "request body for /v1/tx-statuses must be a JSON object",
        ));
    };
    let txids_key = if obj.contains_key("txids") {
        "txids"
    } else if obj.contains_key("messageHashes") {
        "messageHashes"
    } else if obj.contains_key("message_hashes") {
        "message_hashes"
    } else {
        return Err(ApiError::bad_request(
            "request body must contain a `txids` array",
        ));
    };
    let Some(items) = obj.get(txids_key).and_then(Value::as_array) else {
        return Err(ApiError::bad_request("`txids` must be a JSON array"));
    };
    if items.len() > MAX_BATCH_SIZE {
        return Err(ApiError::bad_request(format!(
            "batch size exceeds MAX_BATCH_SIZE ({MAX_BATCH_SIZE})"
        )));
    }
    let has_per_item_overrides = items.iter().any(Value::is_object);
    let mut hints = TxStatusQueryHints::default();
    hints.slot = obj.get("slot").and_then(Value::as_u64);
    hints.min_slot = obj
        .get("minSlot")
        .or_else(|| obj.get("min_slot"))
        .and_then(Value::as_u64);
    hints.max_slot = obj
        .get("maxSlot")
        .or_else(|| obj.get("max_slot"))
        .and_then(Value::as_u64);
    hints.recent_slot = obj
        .get("recentSlot")
        .or_else(|| obj.get("recent_slot"))
        .and_then(Value::as_u64);
    if let Some(bh_str) = obj
        .get("recentBlockhash")
        .or_else(|| obj.get("recent_blockhash"))
        .and_then(Value::as_str)
    {
        if let Ok(bh) = parse_pubkey_bs58(bh_str) {
            hints.recent_blockhash = Some(bh);
        }
    }
    hints.include_votes = obj
        .get("includeVotes")
        .or_else(|| obj.get("include_votes"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    hints.scope_recent = obj
        .get("scope")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("recent"));

    Ok((obj.clone(), txids_key, hints, has_per_item_overrides))
}

fn build_batch_tx_statuses_rpc_body(
    items_raw: &str,
    cfg_raw: Option<&str>,
) -> std::result::Result<Vec<u8>, ApiError> {
    let items: Value = serde_json::from_str(items_raw).map_err(|_| {
        ApiError::bad_request(
            "params[0] must be an array of txid strings or { txid, recentSlot?, recentBlockhash?, includeVotes? } objects",
        )
    })?;
    if !items.is_array() {
        return Err(ApiError::bad_request(
            "params[0] must be an array of txid strings or { txid, recentSlot?, recentBlockhash?, includeVotes? } objects",
        ));
    }
    let mut obj = match cfg_raw {
        Some(raw) => match serde_json::from_str::<Value>(raw) {
            Ok(Value::Object(map)) => map,
            Ok(Value::Null) => serde_json::Map::new(),
            _ => {
                return Err(ApiError::bad_request(
                    "params[1] must be a JSON config object or null",
                ));
            }
        },
        None => serde_json::Map::new(),
    };
    obj.insert("txids".to_owned(), items);
    serde_json::to_vec(&Value::Object(obj)).map_err(|e| ApiError::internal(e.to_string()))
}

fn build_trimmed_batch_body(
    orig_obj: &serde_json::Map<String, Value>,
    txids_key: &str,
    orig_items: &[Value],
    miss_indices: &[usize],
) -> std::result::Result<Vec<u8>, ApiError> {
    let mut trimmed = orig_obj.clone();
    let subset: Vec<Value> = miss_indices
        .iter()
        .filter_map(|&idx| orig_items.get(idx).cloned())
        .collect();
    trimmed.insert(txids_key.to_owned(), Value::Array(subset));
    serde_json::to_vec(&Value::Object(trimmed)).map_err(|e| ApiError::internal(e.to_string()))
}

fn parse_batch_response_payload(
    bytes: &[u8],
    upstream_status: u16,
    expected_len: usize,
) -> std::result::Result<(u64, Vec<Value>), ApiError> {
    let parsed: Value = serde_json::from_slice(bytes)
        .map_err(|_| ApiError::index_unavailable(Some(upstream_status)))?;
    let Some(obj) = parsed.as_object() else {
        return Err(ApiError::index_unavailable(Some(upstream_status)));
    };
    let context_slot = obj
        .get("context")
        .and_then(|c| c.get("slot"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let Some(values) = obj.get("value").and_then(Value::as_array) else {
        return Err(ApiError::index_unavailable(Some(upstream_status)));
    };
    if values.len() != expected_len {
        return Err(ApiError::index_unavailable(Some(upstream_status)));
    }
    Ok((context_slot, values.clone()))
}

fn merge_live_and_archive_batch_json(
    live_slot: u64,
    mut live_values: Vec<Value>,
    arch_bytes: &[u8],
    arch_status: u16,
    miss_indices: &[usize],
) -> std::result::Result<Vec<u8>, ApiError> {
    let (arch_slot, arch_values) =
        parse_batch_response_payload(arch_bytes, arch_status, miss_indices.len())?;
    for (&orig_idx, arch_val) in miss_indices.iter().zip(arch_values.into_iter()) {
        if let Some(slot_ref) = live_values.get_mut(orig_idx) {
            *slot_ref = arch_val;
        }
    }
    let merged_slot = live_slot.max(arch_slot);
    serde_json::to_vec(&json!({
        "context": { "slot": merged_slot },
        "value": live_values,
    }))
    .map_err(|e| ApiError::internal(e.to_string()))
}

async fn resolve_tx_statuses_batch_dual_origin(
    env: &worker::Env,
    ctx: &Rc<worker::Context>,
    body: &[u8],
) -> std::result::Result<BatchTxStatusesOriginResult, ApiError> {
    let started = now_ms();
    let (orig_obj, txids_key, hints, has_per_item_overrides) =
        parse_batch_tx_statuses_request(body)?;
    let orig_items = orig_obj
        .get(txids_key)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if orig_items.is_empty() {
        return Ok(BatchTxStatusesOriginResult {
            status: 200,
            bytes: br#"{"context":{"slot":0},"value":[]}"#.to_vec(),
            origin_tag: "empty",
            elapsed_ms: 0,
        });
    }

    let live_base = tx_live_origin_url(env);
    let archive_base = tx_archive_origin_url(env);
    let has_live = live_base.is_some();
    let has_archive = archive_base.is_some();

    let plan = if has_live && has_archive && has_per_item_overrides {
        if hints.scope_recent {
            TxOriginPlan::LiveOnly
        } else {
            TxOriginPlan::LiveThenArchive
        }
    } else {
        let (rbh_ring_opt, live_min_slot) =
            if has_live && has_archive && !hints.scope_recent && hints.has_slot_or_blockhash_hint()
            {
                match fetch_recent_blockhashes_cached(env, ctx).await {
                    Ok((ring, _, min_s, _)) => (Some(ring), min_s),
                    Err(_) => (None, None),
                }
            } else {
                (None, None)
            };
        select_tx_status_origin_plan(
            has_live,
            has_archive,
            &hints,
            live_min_slot,
            rbh_ring_opt.as_ref(),
        )
        .ok_or_else(ApiError::index_unconfigured)?
    };

    match plan {
        TxOriginPlan::LiveOnly => {
            let base = live_base
                .as_deref()
                .ok_or_else(ApiError::index_unconfigured)?;
            let tok = tx_live_origin_token(env);
            let resp = send_origin_request_with_token(
                env,
                &format!("{base}/v1/tx-statuses"),
                tok.as_deref(),
                Method::Post,
                Some("application/json"),
                Some("application/json"),
                Some(body),
            )
            .await?;
            Ok(BatchTxStatusesOriginResult {
                status: resp.status,
                bytes: resp.bytes,
                origin_tag: "live",
                elapsed_ms: (now_ms() - started).max(0.0) as u64,
            })
        }
        TxOriginPlan::ArchiveOnly => {
            let base = archive_base
                .as_deref()
                .ok_or_else(ApiError::index_unconfigured)?;
            let resp = send_origin_request(
                env,
                &format!("{base}/v1/tx-statuses"),
                Method::Post,
                Some("application/json"),
                Some("application/json"),
                Some(body),
            )
            .await?;
            Ok(BatchTxStatusesOriginResult {
                status: resp.status,
                bytes: resp.bytes,
                origin_tag: "archive",
                elapsed_ms: (now_ms() - started).max(0.0) as u64,
            })
        }
        TxOriginPlan::LiveThenArchive => {
            let l_base = live_base
                .as_deref()
                .ok_or_else(ApiError::index_unconfigured)?;
            let a_base = archive_base
                .as_deref()
                .ok_or_else(ApiError::index_unconfigured)?;
            let l_tok = tx_live_origin_token(env);
            match send_origin_request_with_token(
                env,
                &format!("{l_base}/v1/tx-statuses"),
                l_tok.as_deref(),
                Method::Post,
                Some("application/json"),
                Some("application/json"),
                Some(body),
            )
            .await
            {
                Ok(l_resp) => {
                    if l_resp.status >= 400 && l_resp.status < 500 {
                        return Ok(BatchTxStatusesOriginResult {
                            status: l_resp.status,
                            bytes: l_resp.bytes,
                            origin_tag: "live",
                            elapsed_ms: (now_ms() - started).max(0.0) as u64,
                        });
                    }
                    let (live_slot, live_values) = parse_batch_response_payload(
                        &l_resp.bytes,
                        l_resp.status,
                        orig_items.len(),
                    )?;
                    let miss_indices: Vec<usize> = live_values
                        .iter()
                        .enumerate()
                        .filter_map(|(i, v)| (!batch_entry_is_resolved(v)).then_some(i))
                        .collect();
                    if miss_indices.is_empty() {
                        return Ok(BatchTxStatusesOriginResult {
                            status: 200,
                            bytes: l_resp.bytes,
                            origin_tag: "live",
                            elapsed_ms: (now_ms() - started).max(0.0) as u64,
                        });
                    }
                    let sub_body =
                        build_trimmed_batch_body(&orig_obj, txids_key, &orig_items, &miss_indices)?;
                    let a_resp = send_origin_request(
                        env,
                        &format!("{a_base}/v1/tx-statuses"),
                        Method::Post,
                        Some("application/json"),
                        Some("application/json"),
                        Some(&sub_body),
                    )
                    .await?;
                    if a_resp.status >= 400 && a_resp.status < 500 {
                        return Ok(BatchTxStatusesOriginResult {
                            status: a_resp.status,
                            bytes: a_resp.bytes,
                            origin_tag: "live+archive",
                            elapsed_ms: (now_ms() - started).max(0.0) as u64,
                        });
                    }
                    let merged = merge_live_and_archive_batch_json(
                        live_slot,
                        live_values,
                        &a_resp.bytes,
                        a_resp.status,
                        &miss_indices,
                    )?;
                    Ok(BatchTxStatusesOriginResult {
                        status: 200,
                        bytes: merged,
                        origin_tag: "live+archive",
                        elapsed_ms: (now_ms() - started).max(0.0) as u64,
                    })
                }
                Err(live_err) => {
                    if live_err.status < 500 {
                        return Err(live_err);
                    }
                    let Ok(a_resp) = send_origin_request(
                        env,
                        &format!("{a_base}/v1/tx-statuses"),
                        Method::Post,
                        Some("application/json"),
                        Some("application/json"),
                        Some(body),
                    )
                    .await
                    else {
                        return Err(live_err);
                    };
                    let Ok((_, arch_values)) = parse_batch_response_payload(
                        &a_resp.bytes,
                        a_resp.status,
                        orig_items.len(),
                    ) else {
                        return Err(live_err);
                    };
                    if arch_values.iter().all(batch_entry_is_resolved) {
                        Ok(BatchTxStatusesOriginResult {
                            status: 200,
                            bytes: a_resp.bytes,
                            origin_tag: "archive-fallback",
                            elapsed_ms: (now_ms() - started).max(0.0) as u64,
                        })
                    } else {
                        Err(live_err)
                    }
                }
            }
        }
    }
}

async fn proxy_origin_passthrough(
    env: &worker::Env,
    mut req: Request,
    path_and_query: &str,
) -> std::result::Result<Response, ApiError> {
    let base = tx_origin_url(env)?;
    let target = format!("{base}{path_and_query}");
    let ct = req.headers().get("content-type").ok().flatten();
    let accept = req.headers().get("accept").ok().flatten();
    let method = req.method();
    let body = if method != Method::Get && method != Method::Head {
        Some(read_bounded_request_bytes(&mut req).await?)
    } else {
        None
    };

    let resp = send_origin_request(
        env,
        &target,
        method,
        ct.as_deref(),
        accept.as_deref(),
        body.as_deref(),
    )
    .await?;

    bytes_response(
        resp.bytes,
        resp.status,
        &resp.content_type,
        "no-store",
        &[("X-Blockzilla-Origin-Proxy", "tx-index")],
    )
    .map_err(|e| ApiError::internal(e.to_string()))
}

fn is_origin_passthrough_get(path: &str) -> bool {
    path == "/v1/stats"
        || path.starts_with("/v1/blockhash/")
        || path.starts_with("/v1/txid/")
        || path.starts_with("/v1/signature/")
        || path.starts_with("/v1/address/")
}

fn is_origin_passthrough_post(path: &str) -> bool {
    path == "/v1/signatures"
}

/// Parse `/v1/address/:pubkey/txs[.bin|.json]` and return `(pubkey_str, force_wincode)`.
fn parse_address_txs_path(path: &str) -> Option<(&str, Option<bool>)> {
    let rest = path.strip_prefix("/v1/address/")?;
    let (pubkey, leaf) = rest.split_once('/')?;
    if pubkey.is_empty() || leaf.contains('/') {
        return None;
    }
    match leaf {
        "txs.bin" => Some((pubkey, Some(true))),
        "txs.json" => Some((pubkey, Some(false))),
        "txs" => Some((pubkey, None)),
        _ => None,
    }
}

/// Canonicalize `/v1/address/:pubkey/txs` query parameters and report the upper-bound slot
/// if the query is strictly bounded (`direction=desc` with `cursor`, or `direction=asc` with `untilCursor`).
fn canonicalize_address_txs_query(raw_query: Option<&str>) -> (String, Option<u64>) {
    let Some(query) = raw_query else {
        return (String::new(), None);
    };
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut descending = true;
    let mut cursor_slot: Option<u64> = None;
    let mut until_slot: Option<u64> = None;

    for (k, v) in iter_query_pairs(query) {
        if v.is_empty() {
            continue;
        }
        let canon_k = match k.as_ref() {
            "pdaScope" | "pda_scope" => "pda_scope",
            "programs" => "programs",
            "accounts" => "accounts",
            "direction" => {
                if matches!(v.as_ref(), "asc" | "ascending") {
                    descending = false;
                }
                "direction"
            }
            "cursor" => {
                if let Ok(loc) = parse_tx_locator(&v) {
                    cursor_slot = Some(loc.slot());
                }
                "cursor"
            }
            "untilCursor" | "until_cursor" => {
                if let Ok(loc) = parse_tx_locator(&v) {
                    until_slot = Some(loc.slot());
                }
                "until_cursor"
            }
            "maxSlots" | "max_slots" => "max_slots",
            "maxInlineOffsets" | "max_inline_offsets" => "max_inline_offsets",
            "includeStatusBitmap" | "include_status_bitmap" => "include_status_bitmap",
            "includeBlockTimes" | "include_block_times" => "include_block_times",
            "transactionDetails" | "transaction_details" => "transaction_details",
            _ => continue,
        };
        pairs.push((canon_k.to_owned(), v.into_owned()));
    }
    pairs.sort_unstable();
    let qs = pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let upper_slot = if descending { cursor_slot } else { until_slot };
    (qs, upper_slot)
}

fn request_accepts_zstd(req: &Request) -> bool {
    req.headers()
        .get("accept-encoding")
        .ok()
        .flatten()
        .is_some_and(|v| {
            v.split(',').any(|part| {
                part.split(';')
                    .next()
                    .is_some_and(|enc| enc.trim().eq_ignore_ascii_case("zstd"))
            })
        })
}

fn maybe_zstd_wincode_response(
    bytes: Vec<u8>,
    want_wincode: bool,
    accepts_zstd: bool,
    ct: &str,
    cache_control: &str,
    extra_headers: &[(&str, &str)],
) -> std::result::Result<Response, ApiError> {
    if want_wincode
        && accepts_zstd
        && bytes.len() >= 2048
        && let Some(compressed) = super::try_compress_zstd_native(&bytes)
        && compressed.len() + 32 < bytes.len()
    {
        let mut hdrs = Vec::with_capacity(extra_headers.len() + 2);
        hdrs.extend_from_slice(extra_headers);
        hdrs.push(("Content-Encoding", "zstd"));
        hdrs.push(("Vary", "Accept-Encoding"));
        return bytes_response(compressed, 200, ct, cache_control, &hdrs)
            .map_err(|e| ApiError::internal(e.to_string()));
    }
    bytes_response(bytes, 200, ct, cache_control, extra_headers)
        .map_err(|e| ApiError::internal(e.to_string()))
}

async fn handle_address_txs_get(
    env: &worker::Env,
    ctx: &Rc<worker::Context>,
    pubkey: &str,
    raw_query: Option<&str>,
    want_wincode: bool,
    accepts_zstd: bool,
) -> std::result::Result<Response, ApiError> {
    let started = now_ms();
    validate_base58_hash(pubkey, "pubkey")?;
    let (canonical_qs, upper_bound_slot) = canonicalize_address_txs_query(raw_query);

    // Check if query is strictly bounded below finalized tip (`tip - 64`).
    let is_immutable = if let Some(bound_slot) = upper_bound_slot {
        let tip =
            RECENT_BLOCKHASHES_CACHE.with(|cell| cell.borrow().as_ref().map(|c| c.ring.tip_slot));
        let tip = match tip {
            Some(t) if t > 0 => t,
            _ => fetch_recent_blockhashes_cached(env, ctx)
                .await
                .map(|(r, _, _, _)| r.tip_slot)
                .unwrap_or(0),
        };
        tip > ADDRESS_IMMUTABLE_FINALITY_MARGIN
            && bound_slot < tip - ADDRESS_IMMUTABLE_FINALITY_MARGIN
    } else {
        false
    };

    let ext = if want_wincode { ".bin" } else { ".json" };
    let ct = if want_wincode {
        WINCODE_V1_CONTENT_TYPE
    } else {
        "application/json; charset=utf-8"
    };
    let cache_key = if is_immutable {
        if canonical_qs.is_empty() {
            Some(format!(
                "{CANONICAL_CACHE_ORIGIN}/__bz_cache/v1/address/{pubkey}/txs{ext}"
            ))
        } else {
            Some(format!(
                "{CANONICAL_CACHE_ORIGIN}/__bz_cache/v1/address/{pubkey}/txs{ext}?{canonical_qs}"
            ))
        }
    } else {
        None
    };

    if let Some(ref key) = cache_key
        && let Ok(Some(mut cached)) = Cache::default().get(key.clone(), false).await
        && let Ok(bytes) = cached.bytes().await
    {
        let ms_str = ((now_ms() - started).max(0.0) as u64).to_string();
        return maybe_zstd_wincode_response(
            bytes,
            want_wincode,
            accepts_zstd,
            ct,
            IMMUTABLE_CACHE_CONTROL,
            &[
                ("X-Blockzilla-Index-Cache", "HIT"),
                ("X-Blockzilla-Index-Ms", &ms_str),
            ],
        );
    }

    let base = tx_origin_url(env)?;
    let target = if canonical_qs.is_empty() {
        format!("{base}/v1/address/{pubkey}/txs{ext}")
    } else {
        format!("{base}/v1/address/{pubkey}/txs{ext}?{canonical_qs}")
    };
    let accept = if want_wincode {
        WINCODE_CONTENT_TYPE
    } else {
        "application/json"
    };
    let resp = send_origin_request(env, &target, Method::Get, None, Some(accept), None).await?;

    if let Some(key) = cache_key
        && let Ok(cache_resp) =
            bytes_response(resp.bytes.clone(), 200, ct, IMMUTABLE_CACHE_CONTROL, &[])
    {
        ctx.wait_until(async move {
            let _ = Cache::default().put(key, cache_resp).await;
        });
    }

    let ms_str = ((now_ms() - started).max(0.0) as u64).to_string();
    let cc = if is_immutable {
        IMMUTABLE_CACHE_CONTROL
    } else {
        "no-store"
    };
    maybe_zstd_wincode_response(
        resp.bytes,
        want_wincode,
        accepts_zstd,
        ct,
        cc,
        &[
            (
                "X-Blockzilla-Index-Cache",
                if is_immutable { "MISS" } else { "BYPASS" },
            ),
            ("X-Blockzilla-Index-Ms", &ms_str),
        ],
    )
}

/// Handle unified `GET` routes that are not standard full-block routes (`/v1/block/:slot/:txIndex`,
/// `/block/:slot/:txIndex`, `/v1/tx/*`, `/v1/tx-status/:txid`, `/v1/address/*`, etc.).
/// Returns `Ok(None)` if the path is not a unified tx/index route.
pub(super) async fn try_handle_get(
    req: Request,
    env: worker::Env,
    ctx: worker::Context,
) -> Result<Option<Response>> {
    let path = req.path();
    if path == "/healthz" {
        return Ok(Some(handle_healthz(&env)?));
    }

    let raw_query = raw_request_query(&req);
    let path_and_query = match raw_query.as_deref() {
        Some(q) => format!("{path}?{q}"),
        None => path.clone(),
    };

    // 1. `/v1/block/:slot/:txIndex[.bin|.json]`, `/block/:slot/:txIndex[.bin|.json]`, `/v1/block/:slot/txs`
    if let Some(sub) = classify_block_subroute(&path) {
        if let Err(resp) = ensure_tx_auth(&req, &env).await {
            return Ok(Some(resp));
        }
        match sub {
            BlockSubRoute::InvalidSlotExtension => {
                return Ok(Some(
                    ApiError::bad_request(
                        "format extensions belong on the leaf segment (e.g. /v1/block/<slot>.bin or /v1/block/<slot>/<txIndex>.bin)",
                    )
                    .into_http_response()?,
                ));
            }
            BlockSubRoute::InvalidLeaf(msg) => {
                return Ok(Some(ApiError::bad_request(msg).into_http_response()?));
            }
            BlockSubRoute::OriginSubpath => {
                return match proxy_origin_passthrough(&env, req, &path_and_query).await {
                    Ok(resp) => Ok(Some(resp)),
                    Err(err) => Ok(Some(err.into_http_response()?)),
                };
            }
            BlockSubRoute::Tx {
                slot,
                tx_index,
                force_wincode,
            } => {
                let loc = match TxLocator::try_new(slot, tx_index) {
                    Some(loc) => loc,
                    None => {
                        return Ok(Some(
                            ApiError::bad_request("slot or txIndex out of TxLocator range")
                                .into_http_response()?,
                        ));
                    }
                };
                let want_wincode = force_wincode.unwrap_or_else(|| {
                    req.headers()
                        .get("accept")
                        .ok()
                        .flatten()
                        .is_some_and(|v| v.contains(WINCODE_CONTENT_TYPE))
                });
                let accepts_zstd = request_accepts_zstd(&req);
                return Ok(Some(
                    serve_single_tx_http(
                        &env,
                        Rc::new(ctx),
                        raw_query.as_deref(),
                        loc,
                        want_wincode,
                        accepts_zstd,
                    )
                    .await?,
                ));
            }
        }
    }

    // 2. `/v1/tx/:slot/:txIndex[.bin|.json]` and `/v1/tx/:slot.:txIndex[.bin|.json]`
    if let Some(parsed) = parse_v1_tx_path(&path) {
        if let Err(resp) = ensure_tx_auth(&req, &env).await {
            return Ok(Some(resp));
        }
        let (loc, force_wincode) = match parsed {
            Ok(pair) => pair,
            Err(err) => return Ok(Some(err.into_http_response()?)),
        };
        let want_wincode = force_wincode.unwrap_or_else(|| {
            req.headers()
                .get("accept")
                .ok()
                .flatten()
                .is_some_and(|v| v.contains(WINCODE_CONTENT_TYPE))
        });
        let accepts_zstd = request_accepts_zstd(&req);
        return Ok(Some(
            serve_single_tx_http(
                &env,
                Rc::new(ctx),
                raw_query.as_deref(),
                loc,
                want_wincode,
                accepts_zstd,
            )
            .await?,
        ));
    }

    // 3. `/v1/tx-status/:txid[.bin|.json]` (first-class Wincode & JSON, BOTH edge-cached when immutable!)
    if let Some(raw_seg) = path.strip_prefix("/v1/tx-status/")
        && !raw_seg.is_empty()
        && !raw_seg.contains('/')
    {
        if let Err(resp) = ensure_tx_auth(&req, &env).await {
            return Ok(Some(resp));
        }
        let (raw_txid, force_wincode) = strip_format_suffix(raw_seg);
        if let Err(err) = validate_txid_segment(raw_txid) {
            return Ok(Some(err.into_http_response()?));
        }
        let want_wincode = force_wincode.unwrap_or_else(|| {
            req.headers()
                .get("accept")
                .ok()
                .flatten()
                .is_some_and(|v| v.contains(WINCODE_CONTENT_TYPE))
        });
        let (canonical_qs, hints) = match raw_query.as_deref() {
            Some(q) => match canonicalize_tx_status_query_with_hints(
                iter_query_pairs(q).map(|(k, v)| (k.into_owned(), v.into_owned())),
            ) {
                Ok(parsed) => parsed,
                Err(err) => return Ok(Some(err.into_http_response()?)),
            },
            None => (String::new(), TxStatusQueryHints::default()),
        };
        let ctx = Rc::new(ctx);
        return match resolve_tx_status_cached(
            &env,
            &ctx,
            raw_txid,
            &canonical_qs,
            &hints,
            want_wincode,
        )
        .await
        {
            Ok(ms) => {
                let ms_str = ms.elapsed_ms.to_string();
                let cc = if ms.immutable {
                    IMMUTABLE_CACHE_CONTROL
                } else {
                    "no-store"
                };
                let ct = if want_wincode {
                    WINCODE_V1_CONTENT_TYPE
                } else {
                    "application/json; charset=utf-8"
                };
                Ok(Some(bytes_response(
                    ms.bytes,
                    200,
                    ct,
                    cc,
                    &[
                        ("X-Blockzilla-Index-Cache", ms.cache_status),
                        ("X-Blockzilla-Tx-Origin", ms.origin_tag),
                        ("X-Blockzilla-Index-Ms", &ms_str),
                    ],
                )?))
            }
            Err(err) => Ok(Some(err.into_http_response()?)),
        };
    }

    // 4. `/v1/recent-blockhashes[.bin|.json]` (isolate-RAM cached ~12 KiB 300-block ring)
    if path == "/v1/recent-blockhashes.bin"
        || path == "/v1/recent-blockhashes.json"
        || path == "/v1/recent-blockhashes"
    {
        if let Err(resp) = ensure_tx_auth(&req, &env).await {
            return Ok(Some(resp));
        }
        let want_wincode = if path.ends_with(".bin") {
            true
        } else if path.ends_with(".json") {
            false
        } else {
            req.headers()
                .get("accept")
                .ok()
                .flatten()
                .is_some_and(|v| v.contains(WINCODE_CONTENT_TYPE))
        };
        return match handle_recent_blockhashes_get(&env, &ctx, want_wincode).await {
            Ok(resp) => Ok(Some(resp)),
            Err(err) => Ok(Some(err.into_http_response()?)),
        };
    }

    // 5. Fast RAM-ring `/v1/blockhash/:bh` (zero NAS hop when isolate/PoP ring is warm)
    if let Some(bh_seg) = path.strip_prefix("/v1/blockhash/")
        && !bh_seg.is_empty()
        && !bh_seg.contains('/')
    {
        if let Err(resp) = ensure_tx_auth(&req, &env).await {
            return Ok(Some(resp));
        }
        match handle_blockhash_status_fast(&env, &ctx, bh_seg).await {
            Ok(Some(bytes)) => {
                return Ok(Some(bytes_response(
                    bytes,
                    200,
                    "application/json; charset=utf-8",
                    "no-store",
                    &[("X-Blockzilla-Ring-Cache", "HIT")],
                )?));
            }
            Ok(None) => {}
            Err(err) => return Ok(Some(err.into_http_response()?)),
        }
    }

    // 6. `/v1/address/:pubkey/txs[.bin|.json]` (edge-cached immutably when bounded below finalized tip)
    if let Some((pubkey, force_wincode)) = parse_address_txs_path(&path) {
        if let Err(resp) = ensure_tx_auth(&req, &env).await {
            return Ok(Some(resp));
        }
        let want_wincode = force_wincode.unwrap_or_else(|| {
            req.headers()
                .get("accept")
                .ok()
                .flatten()
                .is_some_and(|v| v.contains(WINCODE_CONTENT_TYPE))
        });
        let accepts_zstd = request_accepts_zstd(&req);
        let ctx = Rc::new(ctx);
        return match handle_address_txs_get(
            &env,
            &ctx,
            pubkey,
            raw_query.as_deref(),
            want_wincode,
            accepts_zstd,
        )
        .await
        {
            Ok(resp) => Ok(Some(resp)),
            Err(err) => Ok(Some(err.into_http_response()?)),
        };
    }

    // 7. Pass-through origin index endpoints (`/v1/address/:pk/related`, `/v1/blockhash/*`, `/v1/signature/*`, `/v1/stats`, `/v1/txid/*`)
    if is_origin_passthrough_get(&path) {
        if let Err(resp) = ensure_tx_auth(&req, &env).await {
            return Ok(Some(resp));
        }
        return match proxy_origin_passthrough(&env, req, &path_and_query).await {
            Ok(resp) => Ok(Some(resp)),
            Err(err) => Ok(Some(err.into_http_response()?)),
        };
    }

    Ok(None)
}

async fn serve_single_tx_http(
    env: &worker::Env,
    ctx: Rc<worker::Context>,
    raw_query: Option<&str>,
    loc: TxLocator,
    want_wincode: bool,
    accepts_zstd: bool,
) -> Result<Response> {
    let mut options = match parse_tx_options_from_query(raw_query) {
        Ok(opts) => opts,
        Err(err) => return err.into_http_response(),
    };
    // REST `GET /v1/block/:slot/:txIndex.{json,bin}` defaults to modern version support (v0..=v2)
    // unless the caller explicitly caps `?maxSupportedTransactionVersion=0|1`.
    if options.max_supported_transaction_version.is_none() {
        options.max_supported_transaction_version = Some(2);
    }

    let profile = profile_from_raw_query(raw_query);
    let include_resolve = parse_include_resolve_from_query(raw_query);

    // Fast isolate-RAM + single parallel Edge Cache probe (eliminates 2 redundant sequential Cache API RTTs!).
    let generation = archive_cache_generation_for_epoch(env, loc.slot() / SLOTS_PER_EPOCH);
    let cache_key = if want_wincode {
        single_tx_wincode_cache_key(
            &generation,
            loc,
            options.max_supported_transaction_version,
            include_resolve,
        )
    } else {
        single_tx_cache_key(&generation, loc, options)
    };
    let started = now_ms();
    if profile.is_none()
        && let Some(mem_bytes) = SINGLE_TX_ISOLATE_CACHE.with(|c| c.borrow_mut().get(&cache_key))
    {
        let locator_hdr = format!("{}.{}", loc.slot(), loc.tx_index());
        let ms_str = ((now_ms() - started).max(0.0) as u64).to_string();
        let content_type = if want_wincode {
            WINCODE_V1_CONTENT_TYPE
        } else {
            "application/json; charset=utf-8"
        };
        return match maybe_zstd_wincode_response(
            mem_bytes.to_vec(),
            want_wincode,
            accepts_zstd,
            content_type,
            IMMUTABLE_CACHE_CONTROL,
            &[
                ("X-Blockzilla-Locator", &locator_hdr),
                ("X-Blockzilla-Block-Source", "ISOLATE_CACHE"),
                ("X-Blockzilla-Block-Cache", "MEM_HIT"),
                ("X-Blockzilla-Block-Ms", &ms_str),
            ],
        ) {
            Ok(resp) => Ok(resp),
            Err(err) => err.into_http_response(),
        };
    }

    let preprobed = if profile.is_none() {
        let tx_slot_key = tx_slot_cache_key(&generation, loc.slot());
        let public_bin_key = canonical_block_bin_cache_key(&generation, loc.slot());
        let (resp_hit, tx_slot_hit, public_bin_hit) = future::join3(
            Cache::default().get(cache_key, false),
            Cache::default().get(tx_slot_key, false),
            Cache::default().get(public_bin_key, false),
        )
        .await;
        if let Ok(Some(mut cached)) = resp_hit {
            let locator_hdr = format!("{}.{}", loc.slot(), loc.tx_index());
            let ms_str = ((now_ms() - started).max(0.0) as u64).to_string();
            if want_wincode
                && accepts_zstd
                && let Ok(bytes) = cached.bytes().await
            {
                return match maybe_zstd_wincode_response(
                    bytes,
                    true,
                    true,
                    WINCODE_V1_CONTENT_TYPE,
                    IMMUTABLE_CACHE_CONTROL,
                    &[
                        ("X-Blockzilla-Locator", &locator_hdr),
                        ("X-Blockzilla-Block-Source", "RESPONSE_CACHE"),
                        ("X-Blockzilla-Block-Cache", "HIT"),
                        ("X-Blockzilla-Block-Ms", &ms_str),
                    ],
                ) {
                    Ok(resp) => Ok(resp),
                    Err(err) => err.into_http_response(),
                };
            }
            let mut resp = response_with_mutable_headers(cached);
            let _ = resp.headers_mut().set("Access-Control-Allow-Origin", "*");
            let _ = resp.headers_mut().set("Access-Control-Expose-Headers", "*");
            let _ = resp.headers_mut().set("X-Blockzilla-Locator", &locator_hdr);
            let _ = resp
                .headers_mut()
                .set("X-Blockzilla-Block-Source", "RESPONSE_CACHE");
            let _ = resp.headers_mut().set("X-Blockzilla-Block-Cache", "HIT");
            let _ = resp.headers_mut().set("X-Blockzilla-Block-Ms", &ms_str);
            return Ok(resp);
        }
        Some((tx_slot_hit, public_bin_hit))
    } else {
        None
    };

    let hit = if want_wincode {
        match resolve_single_tx_wincode_native_inner(
            env,
            &ctx,
            loc,
            options.max_supported_transaction_version,
            include_resolve,
            true,
            preprobed,
            profile.clone(),
        )
        .await
        {
            Ok(hit) => hit,
            Err(err) => return err.into_http_response(),
        }
    } else {
        match resolve_single_tx_native_inner(
            env,
            &ctx,
            loc,
            options,
            true,
            preprobed,
            profile.clone(),
        )
        .await
        {
            Ok(hit) => hit,
            Err(err) => return err.into_http_response(),
        }
    };
    let Some(bytes) = hit.bytes else {
        let body = serde_json::to_vec(&json!({
            "ok": false,
            "error": {
                "code": "transaction_not_found",
                "message": format!("Transaction not found at slot {} txIndex {}", loc.slot(), loc.tx_index()),
            },
            "slot": loc.slot(),
            "txIndex": loc.tx_index(),
        }))
        .map_err(|e| worker::Error::RustError(e.to_string()))?;
        return bytes_response(
            body,
            404,
            "application/json; charset=utf-8",
            "no-store",
            &[],
        );
    };
    let locator_hdr = format!("{}.{}", loc.slot(), loc.tx_index());
    let ms_str = hit.elapsed_ms.to_string();
    let content_type = if want_wincode {
        WINCODE_V1_CONTENT_TYPE
    } else {
        "application/json; charset=utf-8"
    };
    let server_timing = profile.as_ref().map(|p| p.server_timing());
    let profile_json = profile.as_ref().map(|p| p.profile_json().to_string());
    let mut extra_headers: Vec<(&str, &str)> = vec![
        ("X-Blockzilla-Locator", &locator_hdr),
        ("X-Blockzilla-Block-Source", hit.block_source),
        ("X-Blockzilla-Block-Cache", hit.cache_status),
        ("X-Blockzilla-Block-Ms", &ms_str),
    ];
    if let Some(ref st) = server_timing {
        extra_headers.push(("Server-Timing", st.as_str()));
    }
    if let Some(ref pj) = profile_json {
        extra_headers.push(("X-BZ-Profile", pj.as_str()));
    }
    match maybe_zstd_wincode_response(
        bytes,
        want_wincode,
        accepts_zstd,
        content_type,
        if profile.is_some() {
            "no-store"
        } else {
            IMMUTABLE_CACHE_CONTROL
        },
        &extra_headers,
    ) {
        Ok(resp) => Ok(resp),
        Err(err) => err.into_http_response(),
    }
}

/// Handle unified `POST` routes: `POST /` (JSON-RPC 2.0), `POST /v1/txs` (native WASM batch),
/// and index origin POST routes (`/v1/tx-statuses`, `/v1/signatures`, `/v1/address-txs`, etc.).
pub(super) async fn handle_post(
    req: Request,
    env: worker::Env,
    ctx: worker::Context,
) -> Result<Response> {
    let path = req.path();
    let path_and_query = match raw_request_query(&req) {
        Some(q) => format!("{path}?{q}"),
        None => path.clone(),
    };

    if path == "/v1/txs" {
        if let Err(resp) = ensure_tx_auth(&req, &env).await {
            return Ok(resp);
        }
        return match handle_batch_txs_post(req, &env, Rc::new(ctx)).await {
            Ok(resp) => Ok(resp),
            Err(err) => err.into_http_response(),
        };
    }

    if path == "/" {
        if let Err(resp) = ensure_tx_auth(&req, &env).await {
            return Ok(resp);
        }
        return handle_json_rpc_post(req, &env, Rc::new(ctx)).await;
    }

    if path == "/v1/tx-statuses" {
        if let Err(resp) = ensure_tx_auth(&req, &env).await {
            return Ok(resp);
        }
        let mut req = req;
        let body = match read_bounded_request_bytes(&mut req).await {
            Ok(b) => b,
            Err(err) => return err.into_http_response(),
        };
        let ctx = Rc::new(ctx);
        return match resolve_tx_statuses_batch_dual_origin(&env, &ctx, &body).await {
            Ok(res) => {
                let ms_str = res.elapsed_ms.to_string();
                bytes_response(
                    res.bytes,
                    res.status,
                    "application/json; charset=utf-8",
                    "no-store",
                    &[
                        ("X-Blockzilla-Tx-Origin", res.origin_tag),
                        ("X-Blockzilla-Index-Ms", &ms_str),
                    ],
                )
            }
            Err(err) => err.into_http_response(),
        };
    }

    if is_origin_passthrough_post(&path) {
        if let Err(resp) = ensure_tx_auth(&req, &env).await {
            return Ok(resp);
        }
        return match proxy_origin_passthrough(&env, req, &path_and_query).await {
            Ok(resp) => Ok(resp),
            Err(err) => err.into_http_response(),
        };
    }

    let mut resp = json_error(
        405,
        "method_not_allowed",
        "Method not allowed for this route",
    )?;
    resp.headers_mut().set("Allow", "GET, POST, OPTIONS")?;
    Ok(resp)
}

async fn handle_batch_txs_post(
    mut req: Request,
    env: &worker::Env,
    ctx: Rc<worker::Context>,
) -> std::result::Result<Response, ApiError> {
    let ct = req
        .headers()
        .get("content-type")
        .ok()
        .flatten()
        .unwrap_or_default();
    let body = read_bounded_request_bytes(&mut req).await?;

    let (locators, options) = if ct.contains(WINCODE_CONTENT_TYPE) {
        let decoded = GetTransactionsRequestV1::from_wincode_bytes(&body)
            .map_err(|e| ApiError::bad_request(format!("invalid wincode request: {e}")))?;
        let flags = decoded.flags;
        let locators = decoded
            .decode_locators(MAX_BATCH_SIZE)
            .map_err(|e| ApiError::bad_request(format!("invalid wincode locators: {e}")))?;
        let encoding = if (flags & TX_REQ_FLAG_BASE64_ENCODING) != 0 {
            TxEncoding::Base64
        } else {
            TxEncoding::Json
        };
        let max_v = if (flags & TX_REQ_FLAG_SUPPORT_V2) != 0 {
            Some(2)
        } else if (flags & TX_REQ_FLAG_SUPPORT_V1) != 0 {
            Some(1)
        } else if (flags & TX_REQ_FLAG_SUPPORT_V0) != 0 {
            Some(0)
        } else {
            None
        };
        (
            locators,
            TxRenderOptions {
                encoding,
                max_supported_transaction_version: max_v,
            },
        )
    } else {
        let parsed: TypedBatchTxJsonRequest<'_> = serde_json::from_slice(&body)
            .map_err(|e| ApiError::bad_request(format!("invalid JSON body: {e}")))?;
        if parsed.locators.len() > MAX_BATCH_SIZE {
            return Err(ApiError::bad_request(format!(
                "locators must be an array of <= {MAX_BATCH_SIZE} items"
            )));
        }
        let mut locators = Vec::with_capacity(parsed.locators.len());
        for raw in parsed.locators {
            let loc = raw
                .into_locator()
                .ok_or_else(|| ApiError::bad_request("invalid locator in batch"))?;
            locators.push(loc);
        }
        let encoding = match parsed.encoding {
            Some(raw) => TxEncoding::parse(raw).map_err(ApiError::bad_request)?,
            None => TxEncoding::Json,
        };
        if let Some(v) = parsed.max_supported_transaction_version
            && v > 2
        {
            return Err(ApiError::bad_request(
                "maxSupportedTransactionVersion must be 0, 1, or 2",
            ));
        }
        (
            locators,
            TxRenderOptions {
                encoding,
                max_supported_transaction_version: parsed.max_supported_transaction_version,
            },
        )
    };

    let batch = resolve_batch_native(env, &ctx, &locators, options).await?;
    let found = batch.results.iter().filter(|r| r.is_some()).count();

    // Assemble JSON directly without re-parsing each rendered transaction.
    let total_tx_bytes: usize = batch
        .results
        .iter()
        .map(|r| r.as_ref().map_or(4, Vec::len))
        .sum();
    let mut out = Vec::with_capacity(total_tx_bytes + locators.len() * 48 + 96);
    let mut ibuf = itoa::Buffer::new();
    out.extend_from_slice(b"{\"count\":");
    out.extend_from_slice(ibuf.format(locators.len()).as_bytes());
    out.extend_from_slice(b",\"found\":");
    out.extend_from_slice(ibuf.format(found).as_bytes());
    out.extend_from_slice(b",\"uniqueSlots\":");
    out.extend_from_slice(ibuf.format(batch.unique_slots).as_bytes());
    out.extend_from_slice(b",\"results\":[");
    for (i, (loc, tx_opt)) in locators.iter().zip(batch.results.iter()).enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(b"{\"slot\":");
        out.extend_from_slice(ibuf.format(loc.slot()).as_bytes());
        out.extend_from_slice(b",\"txIndex\":");
        out.extend_from_slice(ibuf.format(loc.tx_index()).as_bytes());
        out.extend_from_slice(b",\"transaction\":");
        match tx_opt {
            Some(tx_bytes) => out.extend_from_slice(tx_bytes),
            None => out.extend_from_slice(b"null"),
        }
        out.push(b'}');
    }
    out.extend_from_slice(b"]}");

    let unique_hdr = batch.unique_slots.to_string();
    let cache_hits_hdr = batch.cache_hits.to_string();
    bytes_response(
        out,
        200,
        "application/json; charset=utf-8",
        "no-store",
        &[
            ("X-Blockzilla-Unique-Slots", &unique_hdr),
            ("X-Blockzilla-Cache-Hits", &cache_hits_hdr),
        ],
    )
    .map_err(|e| ApiError::internal(e.to_string()))
}

#[derive(Deserialize)]
struct TypedGetBlockConfigParam<'a> {
    #[serde(default)]
    encoding: Option<&'a str>,
    #[serde(default, alias = "transactionDetails")]
    transaction_details: Option<&'a str>,
    #[serde(default)]
    rewards: Option<bool>,
    #[serde(default, alias = "includeVotes")]
    votes: Option<bool>,
    #[serde(default, alias = "excludeVotes")]
    exclude_votes: Option<bool>,
    #[serde(default, alias = "includeConsensus")]
    consensus: Option<bool>,
    #[serde(default, alias = "maxSupportedTransactionVersion")]
    max_supported_transaction_version: Option<u8>,
    #[serde(default)]
    commitment: Option<&'a str>,
}

#[derive(Clone, Copy)]
struct ParsedGetBlockRpcParams {
    slot: u64,
    include_rewards: bool,
    include_votes: bool,
    include_consensus: bool,
    transaction_details: TransactionDetails,
}

fn parse_get_block_params(
    params: &[&serde_json::value::RawValue],
) -> std::result::Result<ParsedGetBlockRpcParams, ApiError> {
    let slot = params
        .first()
        .and_then(|raw| serde_json::from_str::<u64>(raw.get()).ok())
        .ok_or_else(|| ApiError::bad_request("params[0] must be a slot number"))?;
    // 100% Solana JSON-RPC compatible defaults: full transactions, rewards=true, votes=true, consensus=true,
    // with omitted `encoding` defaulting to compact `base64`.
    let mut include_rewards = true;
    let mut include_votes = true;
    let mut include_consensus = true;
    let mut transaction_details = TransactionDetails::Full;
    if let Some(cfg_raw) = params.get(1) {
        let trimmed = cfg_raw.get().trim();
        if trimmed != "null" {
            let cfg: TypedGetBlockConfigParam<'_> = serde_json::from_str(trimmed)
                .map_err(|_| ApiError::bad_request("params[1] must be a getBlock config object"))?;
            if let Some(enc) = cfg.encoding
                && enc != "base64"
            {
                return Err(ApiError::bad_request(
                    "Only base64 transaction encoding is supported for getBlock",
                ));
            }
            if let Some(details) = cfg.transaction_details {
                transaction_details = match details {
                    "full" => TransactionDetails::Full,
                    "signatures" => TransactionDetails::Signatures,
                    "none" => TransactionDetails::None,
                    _ => {
                        return Err(ApiError::bad_request(
                            "transactionDetails must be 'full', 'signatures', or 'none' for getBlock",
                        ));
                    }
                };
            }
            if let Some(max_v) = cfg.max_supported_transaction_version
                && max_v > 2
            {
                return Err(ApiError::bad_request(
                    "maxSupportedTransactionVersion must be 0, 1, or 2",
                ));
            }
            if let Some(commitment) = cfg.commitment
                && !matches!(commitment, "finalized" | "confirmed")
            {
                return Err(ApiError::bad_request(
                    "Only 'finalized' or 'confirmed' commitment is supported for getBlock",
                ));
            }
            if let Some(rewards) = cfg.rewards {
                include_rewards = rewards;
            }
            if let Some(votes) = cfg.votes {
                include_votes = votes;
            }
            if let Some(exclude_votes) = cfg.exclude_votes {
                include_votes = !exclude_votes;
            }
            include_consensus = cfg.consensus.unwrap_or(include_votes);
        }
    }
    Ok(ParsedGetBlockRpcParams {
        slot,
        include_rewards,
        include_votes,
        include_consensus,
        transaction_details,
    })
}

/// Rewrite the `"id"` field of a `GET /v1/block/:slot.json` JSON-RPC envelope (which emits `"id":1`)
/// to match an arbitrary JSON-RPC caller `id_raw` without re-parsing multi-MB block payloads.
fn rewrite_rpc_envelope_id(mut bytes: Vec<u8>, id_raw: &str) -> Vec<u8> {
    if id_raw == "1" {
        return bytes;
    }
    const SUFFIX: &[u8] = b",\"id\":1}";
    if bytes.ends_with(SUFFIX) {
        bytes.truncate(bytes.len() - SUFFIX.len());
        bytes.extend_from_slice(b",\"id\":");
        bytes.extend_from_slice(id_raw.as_bytes());
        bytes.push(b'}');
        return bytes;
    }
    if let Ok(Value::Object(mut obj)) = serde_json::from_slice::<Value>(&bytes) {
        let id_val = serde_json::from_str::<Value>(id_raw).unwrap_or(Value::Null);
        obj.insert("id".to_owned(), id_val);
        if let Ok(encoded) = serde_json::to_vec(&Value::Object(obj)) {
            return encoded;
        }
    }
    bytes
}

fn extract_profile_param(raw_query: Option<&str>) -> Option<String> {
    let query = raw_query?;
    for (key, value) in iter_query_pairs(query) {
        if matches!(key.as_ref(), "debug" | "profile")
            && matches!(value.as_ref(), "1" | "true" | "yes" | "on" | "source")
        {
            return Some(value.into_owned());
        }
    }
    None
}

struct RpcForwardContext {
    authorization: Option<String>,
    api_key: Option<String>,
    profile: Option<String>,
}

fn build_synthetic_get_block_request(
    parsed: ParsedGetBlockRpcParams,
    fwd: &RpcForwardContext,
) -> std::result::Result<Request, ApiError> {
    // Always pass explicit flags so `POST /` stays 100% Solana RPC compatible even though
    // direct `GET /v1/block/:slot.{bin,json}` defaults to lean (`votes=false&rewards=false&consensus=false`).
    let mut url = format!(
        "https://blockzilla.local/v1/block/{}.json?rewards={}&votes={}&consensus={}",
        parsed.slot,
        if parsed.include_rewards {
            "true"
        } else {
            "false"
        },
        if parsed.include_votes {
            "true"
        } else {
            "false"
        },
        if parsed.include_consensus {
            "true"
        } else {
            "false"
        },
    );
    match parsed.transaction_details {
        TransactionDetails::Full => {}
        TransactionDetails::Signatures => {
            append_query_param(&mut url, false, "transactionDetails", "signatures");
        }
        TransactionDetails::None => {
            append_query_param(&mut url, false, "transactionDetails", "none");
        }
    }
    if let Some(profile) = fwd.profile.as_deref() {
        append_query_param(&mut url, false, "profile", profile);
    }
    let headers = Headers::new();
    if let Some(auth) = fwd.authorization.as_deref() {
        let _ = headers.set("Authorization", auth);
    }
    if let Some(key) = fwd.api_key.as_deref() {
        let _ = headers.set("X-API-Key", key);
    }
    let mut init = RequestInit::new();
    init.with_method(Method::Get).with_headers(headers);
    Request::new_with_init(&url, &init).map_err(|e| {
        ApiError::internal(format!(
            "failed to construct internal getBlock request: {e}"
        ))
    })
}

async fn response_to_block_rpc_error_bytes(mut response: Response, id_raw: &str) -> Vec<u8> {
    let status = response.status_code();
    let bytes = response.bytes().await.unwrap_or_default();
    if let Ok(Value::Object(mut obj)) = serde_json::from_slice::<Value>(&bytes) {
        if obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0") && obj.contains_key("error") {
            let id_val = serde_json::from_str::<Value>(id_raw).unwrap_or(Value::Null);
            obj.insert("id".to_owned(), id_val);
            if let Ok(encoded) = serde_json::to_vec(&obj) {
                return encoded;
            }
        }
        if let Some(msg) = obj
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
        {
            let code = match status {
                400 => -32602,
                404 => -32004,
                _ => -32000,
            };
            return rpc_error_bytes_raw(id_raw, code, msg);
        }
    }
    let code = match status {
        400 => -32602,
        404 => -32004,
        _ => -32000,
    };
    rpc_error_bytes_raw(id_raw, code, "Failed to fetch block")
}

async fn resolve_get_block_rpc_bytes(
    env: &worker::Env,
    ctx: &Rc<worker::Context>,
    fwd: &RpcForwardContext,
    params: &[&serde_json::value::RawValue],
    id_raw: &str,
) -> Vec<u8> {
    let parsed = match parse_get_block_params(params) {
        Ok(v) => v,
        Err(err) => return err.to_rpc_error_bytes_raw(id_raw),
    };
    let synth_req = match build_synthetic_get_block_request(parsed, fwd) {
        Ok(req) => req,
        Err(err) => return err.to_rpc_error_bytes_raw(id_raw),
    };
    let mut response = match super::handle_direct_block_rc(synth_req, env, ctx.clone()).await {
        Ok(resp) => resp,
        Err(err) => return ApiError::internal(err.to_string()).to_rpc_error_bytes_raw(id_raw),
    };
    if response.status_code() >= 400 {
        return response_to_block_rpc_error_bytes(response, id_raw).await;
    }
    match response.bytes().await {
        Ok(bytes) => rewrite_rpc_envelope_id(bytes, id_raw),
        Err(err) => ApiError::internal(err.to_string()).to_rpc_error_bytes_raw(id_raw),
    }
}

async fn handle_single_get_block_rpc(
    env: &worker::Env,
    ctx: Rc<worker::Context>,
    fwd: &RpcForwardContext,
    params: &[&serde_json::value::RawValue],
    id_raw: &str,
) -> Result<Response> {
    let parsed = match parse_get_block_params(params) {
        Ok(v) => v,
        Err(err) => {
            return bytes_response(
                err.to_rpc_error_bytes_raw(id_raw),
                200,
                "application/json; charset=utf-8",
                "no-store",
                &[],
            );
        }
    };
    let synth_req = match build_synthetic_get_block_request(parsed, fwd) {
        Ok(req) => req,
        Err(err) => {
            return bytes_response(
                err.to_rpc_error_bytes_raw(id_raw),
                200,
                "application/json; charset=utf-8",
                "no-store",
                &[],
            );
        }
    };
    let response = super::handle_direct_block_rc(synth_req, env, ctx).await?;
    let status = response.status_code();
    if status == 401 {
        return Ok(response);
    }
    if status >= 400 {
        let headers = response.headers().clone();
        let err_bytes = response_to_block_rpc_error_bytes(response, id_raw).await;
        headers.set("Content-Type", "application/json; charset=utf-8")?;
        headers.set("Cache-Control", "no-store")?;
        headers.delete("Content-Length")?;
        headers.set("Access-Control-Allow-Origin", "*")?;
        headers.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")?;
        headers.set(
            "Access-Control-Allow-Headers",
            "content-type, accept, authorization, x-api-key",
        )?;
        headers.set("Access-Control-Expose-Headers", "*")?;
        return Ok(Response::from_bytes(err_bytes)?
            .with_status(200)
            .with_headers(headers));
    }
    // Zero-WASM-copy streaming fast path for ANY JSON-RPC `id` (both `id == 1` and arbitrary IDs!):
    // On `id != 1`, `rewrite_rpc_id_stream` swaps only the trailing 8 bytes `,"id":1}` in JS
    // without buffering 3–15 MiB blocks in WASM linear memory!
    #[cfg(target_arch = "wasm32")]
    {
        let response = if id_raw == "1" {
            response
        } else {
            super::stream_parts::rewrite_rpc_id_stream(response, id_raw)
                .map_err(worker::Error::RustError)?
        };
        let mut response = response_with_mutable_headers(response);
        let h = response.headers_mut();
        h.set("Cache-Control", "no-store")?;
        h.set("Access-Control-Allow-Origin", "*")?;
        h.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")?;
        h.set(
            "Access-Control-Allow-Headers",
            "content-type, accept, authorization, x-api-key",
        )?;
        if fwd.profile.is_some() {
            h.set("Access-Control-Expose-Headers", "*")?;
        }
        return Ok(response);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        if id_raw == "1" {
            let mut response = response_with_mutable_headers(response);
            response.headers_mut().set("Cache-Control", "no-store")?;
            response
                .headers_mut()
                .set("Access-Control-Allow-Origin", "*")?;
            response
                .headers_mut()
                .set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")?;
            response.headers_mut().set(
                "Access-Control-Allow-Headers",
                "content-type, accept, authorization, x-api-key",
            )?;
            return Ok(response);
        }
        let headers = response.headers().clone();
        let mut response = response;
        let bytes = response.bytes().await?;
        let rewritten = rewrite_rpc_envelope_id(bytes, id_raw);
        headers.set("Content-Type", "application/json; charset=utf-8")?;
        headers.set("Cache-Control", "no-store")?;
        headers.delete("Content-Length")?;
        headers.set("Access-Control-Allow-Origin", "*")?;
        headers.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")?;
        headers.set(
            "Access-Control-Allow-Headers",
            "content-type, accept, authorization, x-api-key",
        )?;
        Ok(Response::from_bytes(rewritten)?
            .with_status(200)
            .with_headers(headers))
    }
}

async fn handle_json_rpc_post(
    mut req: Request,
    env: &worker::Env,
    ctx: Rc<worker::Context>,
) -> Result<Response> {
    let fwd = RpcForwardContext {
        authorization: req.headers().get("authorization").ok().flatten(),
        api_key: req.headers().get("x-api-key").ok().flatten(),
        profile: extract_profile_param(raw_request_query(&req).as_deref()),
    };
    let body = match read_bounded_request_bytes(&mut req).await {
        Ok(b) => b,
        Err(err) => {
            return bytes_response(
                err.to_rpc_error_bytes_raw("null"),
                err.status,
                "application/json; charset=utf-8",
                "no-store",
                &[],
            );
        }
    };
    let first_non_ws = body.iter().copied().find(|b| !b.is_ascii_whitespace());

    let resp_bytes = if first_non_ws == Some(b'[') {
        let items: Vec<&serde_json::value::RawValue> = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                let err_bytes = rpc_error_bytes_raw("null", -32700, &format!("Parse error: {e}"));
                return bytes_response(
                    err_bytes,
                    400,
                    "application/json; charset=utf-8",
                    "no-store",
                    &[],
                );
            }
        };
        if items.is_empty() || items.len() > MAX_BATCH_SIZE {
            let err_bytes = rpc_error_bytes_raw(
                "null",
                -32600,
                &format!("JSON-RPC batch size must be 1..={MAX_BATCH_SIZE}"),
            );
            return bytes_response(
                err_bytes,
                400,
                "application/json; charset=utf-8",
                "no-store",
                &[],
            );
        }
        // `I8`: Stream chunk responses directly into one output buffer (no 2× peak memory copy)
        // and enforce `MAX_BATCH_RESPONSE_BYTES` so large `getBlock` batches never OOM the isolate.
        let mut out = Vec::with_capacity(items.len().saturating_mul(256).min(256 * 1024) + 2);
        out.push(b'[');
        let mut wrote_any = false;
        for chunk in items.chunks(RPC_BATCH_CONCURRENCY) {
            let futs = chunk
                .iter()
                .map(|item| handle_json_rpc_item_raw(env, &ctx, &fwd, item.get()));
            let chunk_results = future::join_all(futs).await;
            for item_bytes in chunk_results {
                let extra = usize::from(wrote_any) + item_bytes.len() + 1;
                if out.len().saturating_add(extra) > MAX_BATCH_RESPONSE_BYTES {
                    let err_bytes = rpc_error_bytes_raw(
                        "null",
                        -32000,
                        &format!(
                            "JSON-RPC batch response exceeds {MAX_BATCH_RESPONSE_BYTES} byte limit; split into smaller batches"
                        ),
                    );
                    return bytes_response(
                        err_bytes,
                        413,
                        "application/json; charset=utf-8",
                        "no-store",
                        &[],
                    );
                }
                if wrote_any {
                    out.push(b',');
                }
                out.extend_from_slice(&item_bytes);
                wrote_any = true;
            }
        }
        out.push(b']');
        out
    } else if first_non_ws == Some(b'{') {
        let raw_str = match std::str::from_utf8(&body) {
            Ok(s) => s,
            Err(e) => {
                let err_bytes = rpc_error_bytes_raw("null", -32700, &format!("Parse error: {e}"));
                return bytes_response(
                    err_bytes,
                    400,
                    "application/json; charset=utf-8",
                    "no-store",
                    &[],
                );
            }
        };
        // Single-pass JSON parse (eliminates 3× redundant serde_json passes per POST / request).
        let parsed = match serde_json::from_str::<TypedRpcRequest<'_>>(raw_str) {
            Ok(p) => p,
            Err(err) => {
                if err.is_syntax() || err.is_eof() {
                    let err_bytes =
                        rpc_error_bytes_raw("null", -32700, "Parse error: invalid JSON");
                    return bytes_response(
                        err_bytes,
                        400,
                        "application/json; charset=utf-8",
                        "no-store",
                        &[],
                    );
                }
                let err_bytes = rpc_error_bytes_raw("null", -32600, "Invalid Request");
                return bytes_response(
                    err_bytes,
                    200,
                    "application/json; charset=utf-8",
                    "no-store",
                    &[],
                );
            }
        };
        if parsed.method == Some("getBlock") {
            let id_raw = parsed.id.map_or("null", serde_json::value::RawValue::get);
            let params: Vec<&serde_json::value::RawValue> = match parsed.params {
                Some(p) => serde_json::from_str(p.get()).unwrap_or_default(),
                None => Vec::new(),
            };
            return handle_single_get_block_rpc(env, ctx, &fwd, &params, id_raw).await;
        }
        handle_json_rpc_parsed_item(env, &ctx, &fwd, parsed, raw_str).await
    } else {
        let err_bytes = rpc_error_bytes_raw("null", -32600, "Invalid Request");
        return bytes_response(
            err_bytes,
            400,
            "application/json; charset=utf-8",
            "no-store",
            &[],
        );
    };

    bytes_response(
        resp_bytes,
        200,
        "application/json; charset=utf-8",
        "no-store",
        &[],
    )
}

fn rpc_error_bytes_raw(id_raw: &str, code: i64, message: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + id_raw.len() + message.len());
    let mut ibuf = itoa::Buffer::new();
    out.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":");
    out.extend_from_slice(id_raw.as_bytes());
    out.extend_from_slice(b",\"error\":{\"code\":");
    out.extend_from_slice(ibuf.format(code).as_bytes());
    out.extend_from_slice(b",\"message\":");
    let _ = serde_json::to_writer(&mut out, message);
    out.extend_from_slice(b"}}");
    out
}

fn rpc_success_raw_bytes(id_raw: &str, result_json: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + id_raw.len() + result_json.len());
    out.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":");
    out.extend_from_slice(id_raw.as_bytes());
    out.extend_from_slice(b",\"result\":");
    out.extend_from_slice(result_json);
    out.push(b'}');
    out
}

/// Ensure a proxied JSON-RPC response from origin is a valid JSON object (never HTML or truncated),
/// otherwise replace with a clean `-32053` `tx_index_unavailable` JSON-RPC error object.
fn validate_origin_json_rpc_bytes(id_raw: &str, bytes: Vec<u8>) -> Vec<u8> {
    let is_json_obj = bytes.iter().copied().find(|b| !b.is_ascii_whitespace()) == Some(b'{')
        && serde_json::from_slice::<serde::de::IgnoredAny>(&bytes).is_ok();
    if is_json_obj {
        bytes
    } else {
        ApiError::index_unavailable(None).to_rpc_error_bytes_raw(id_raw)
    }
}

async fn handle_json_rpc_item_raw(
    env: &worker::Env,
    ctx: &Rc<worker::Context>,
    fwd: &RpcForwardContext,
    raw_json: &str,
) -> Vec<u8> {
    let Ok(parsed) = serde_json::from_str::<TypedRpcRequest<'_>>(raw_json) else {
        return rpc_error_bytes_raw("null", -32600, "Invalid Request");
    };
    handle_json_rpc_parsed_item(env, ctx, fwd, parsed, raw_json).await
}

async fn handle_json_rpc_parsed_item(
    env: &worker::Env,
    ctx: &Rc<worker::Context>,
    fwd: &RpcForwardContext,
    parsed: TypedRpcRequest<'_>,
    raw_json: &str,
) -> Vec<u8> {
    let id_raw = parsed.id.map_or("null", serde_json::value::RawValue::get);
    let Some(method) = parsed.method else {
        return rpc_error_bytes_raw(id_raw, -32600, "Invalid Request");
    };
    let params: Vec<&serde_json::value::RawValue> = match parsed.params {
        Some(p) => serde_json::from_str(p.get()).unwrap_or_default(),
        None => Vec::new(),
    };

    match method {
        "getBlock" => resolve_get_block_rpc_bytes(env, ctx, fwd, &params, id_raw).await,
        "getTransaction" => {
            let options = match parse_raw_tx_config(params.get(1).copied()) {
                Ok(opts) => opts,
                Err(err) => return err.to_rpc_error_bytes_raw(id_raw),
            };
            let loc = params
                .first()
                .and_then(|raw| serde_json::from_str::<TypedLocatorParam<'_>>(raw.get()).ok())
                .and_then(TypedLocatorParam::into_locator);
            let Some(loc) = loc else {
                return rpc_error_bytes_raw(id_raw, -32602, STRICT_LOCATOR_ERR);
            };
            match resolve_single_tx_native(env, ctx, loc, options).await {
                Ok(hit) => match hit.bytes {
                    Some(bytes) => rpc_success_raw_bytes(id_raw, &bytes),
                    None => rpc_success_raw_bytes(id_raw, b"null"),
                },
                Err(err) => err.to_rpc_error_bytes_raw(id_raw),
            }
        }
        "getTransactions" => {
            let Some(first) = params.first() else {
                return rpc_error_bytes_raw(
                    id_raw,
                    -32602,
                    "params[0] must be an array of '<slot>.<tx_index>' locators",
                );
            };
            let raw_locs: Vec<TypedLocatorParam<'_>> = match serde_json::from_str(first.get()) {
                Ok(v) => v,
                Err(_) => {
                    return rpc_error_bytes_raw(
                        id_raw,
                        -32602,
                        "params[0] must be an array of '<slot>.<tx_index>' locators",
                    );
                }
            };
            if raw_locs.len() > MAX_BATCH_SIZE {
                return rpc_error_bytes_raw(
                    id_raw,
                    -32602,
                    &format!("batch size exceeds MAX_BATCH_SIZE ({MAX_BATCH_SIZE})"),
                );
            }
            let mut locs = Vec::with_capacity(raw_locs.len());
            for item in raw_locs {
                let Some(loc) = item.into_locator() else {
                    return rpc_error_bytes_raw(id_raw, -32602, "invalid locator in batch");
                };
                locs.push(loc);
            }
            let options = match parse_raw_tx_config(params.get(1).copied()) {
                Ok(opts) => opts,
                Err(err) => return err.to_rpc_error_bytes_raw(id_raw),
            };
            match resolve_batch_native(env, ctx, &locs, options).await {
                Ok(batch) => {
                    let mut arr = Vec::with_capacity(locs.len() * 256 + 2);
                    arr.push(b'[');
                    for (i, item) in batch.results.iter().enumerate() {
                        if i > 0 {
                            arr.push(b',');
                        }
                        match item {
                            Some(bytes) => arr.extend_from_slice(bytes),
                            None => arr.extend_from_slice(b"null"),
                        }
                    }
                    arr.push(b']');
                    rpc_success_raw_bytes(id_raw, &arr)
                }
                Err(err) => err.to_rpc_error_bytes_raw(id_raw),
            }
        }
        "getTransactionStatus" | "getMessageStatus" => {
            let txid: &str = match params
                .first()
                .and_then(|r| serde_json::from_str::<&str>(r.get()).ok())
            {
                Some(s) => s,
                None => return rpc_error_bytes_raw(id_raw, -32602, "params[0] must be txid"),
            };
            let mut pairs: Vec<(String, String)> = Vec::new();
            if let Some(cfg_raw) = params.get(1)
                && let Ok(cfg) = serde_json::from_str::<TypedTxStatusConfigParam<'_>>(cfg_raw.get())
            {
                if let Some(v) = cfg.slot {
                    pairs.push(("slot".to_owned(), v.to_string()));
                }
                if let Some(v) = cfg.min_slot {
                    pairs.push(("min_slot".to_owned(), v.to_string()));
                }
                if let Some(v) = cfg.max_slot {
                    pairs.push(("max_slot".to_owned(), v.to_string()));
                }
                if let Some(v) = cfg.recent_blockhash {
                    pairs.push(("recent_blockhash".to_owned(), v.to_owned()));
                }
                if let Some(v) = cfg.recent_slot {
                    pairs.push(("recent_slot".to_owned(), v.to_string()));
                }
                if cfg.include_signature == Some(true) {
                    pairs.push(("include_signature".to_owned(), "true".to_owned()));
                }
                if cfg.include_votes == Some(true) {
                    pairs.push(("include_votes".to_owned(), "true".to_owned()));
                }
                if let Some(sc) = cfg.scope {
                    pairs.push(("scope".to_owned(), sc.to_owned()));
                }
                if let Some(c) = cfg.commitment {
                    pairs.push(("commitment".to_owned(), c.to_owned()));
                }
            }
            let (canonical_qs, hints) = match canonicalize_tx_status_query_with_hints(pairs) {
                Ok(parsed) => parsed,
                Err(err) => return err.to_rpc_error_bytes_raw(id_raw),
            };
            match resolve_tx_status_cached(env, ctx, txid, &canonical_qs, &hints, false).await {
                Ok(ms) => rpc_success_raw_bytes(id_raw, &ms.bytes),
                Err(err) => err.to_rpc_error_bytes_raw(id_raw),
            }
        }
        "getBlockhashStatus" => {
            let bh_str: &str = match params
                .first()
                .and_then(|r| serde_json::from_str::<&str>(r.get()).ok())
            {
                Some(s) => s,
                None => {
                    return rpc_error_bytes_raw(
                        id_raw,
                        -32602,
                        "params[0] must be a blockhash string",
                    );
                }
            };
            match handle_blockhash_status_fast(env, ctx, bh_str).await {
                Ok(Some(bytes)) => return rpc_success_raw_bytes(id_raw, &bytes),
                Ok(None) => {}
                Err(err) => return err.to_rpc_error_bytes_raw(id_raw),
            }
            let base = match tx_origin_url(env) {
                Ok(b) => b,
                Err(err) => return err.to_rpc_error_bytes_raw(id_raw),
            };
            // Forward original raw JSON slice directly — zero re-serialization!
            match send_origin_request(
                env,
                &format!("{base}/"),
                Method::Post,
                Some("application/json"),
                Some("application/json"),
                Some(raw_json.as_bytes()),
            )
            .await
            {
                Ok(resp) => validate_origin_json_rpc_bytes(id_raw, resp.bytes),
                Err(err) => err.to_rpc_error_bytes_raw(id_raw),
            }
        }
        "getTransactionStatuses" => {
            let Some(first) = params.first() else {
                return rpc_error_bytes_raw(
                    id_raw,
                    -32602,
                    "params[0] must be an array of txid strings or { txid, recentSlot?, recentBlockhash?, includeVotes? } objects",
                );
            };
            let body =
                match build_batch_tx_statuses_rpc_body(first.get(), params.get(1).map(|r| r.get()))
                {
                    Ok(b) => b,
                    Err(err) => return err.to_rpc_error_bytes_raw(id_raw),
                };
            match resolve_tx_statuses_batch_dual_origin(env, ctx, &body).await {
                Ok(res) if res.status == 200 => rpc_success_raw_bytes(id_raw, &res.bytes),
                Ok(res) => {
                    let msg = serde_json::from_slice::<Value>(&res.bytes)
                        .ok()
                        .and_then(|v| {
                            v.get("error")
                                .and_then(|e| {
                                    e.as_str()
                                        .or_else(|| e.get("message").and_then(Value::as_str))
                                })
                                .map(str::to_owned)
                        })
                        .unwrap_or_else(|| format!("upstream status {}", res.status));
                    rpc_error_bytes_raw(id_raw, -32602, &msg)
                }
                Err(err) => err.to_rpc_error_bytes_raw(id_raw),
            }
        }
        "getTxId"
        | "getMessageHash"
        | "getSignature"
        | "getSignatures"
        | "getTransactionsForAddress"
        | "getBlockTransactions" => {
            let base = match tx_origin_url(env) {
                Ok(b) => b,
                Err(err) => return err.to_rpc_error_bytes_raw(id_raw),
            };
            // Forward original raw JSON slice directly — zero re-serialization!
            match send_origin_request(
                env,
                &format!("{base}/"),
                Method::Post,
                Some("application/json"),
                Some("application/json"),
                Some(raw_json.as_bytes()),
            )
            .await
            {
                Ok(resp) => validate_origin_json_rpc_bytes(id_raw, resp.bytes),
                Err(err) => err.to_rpc_error_bytes_raw(id_raw),
            }
        }
        other => rpc_error_bytes_raw(id_raw, -32601, &format!("Method not found: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_unified_block_and_tx_routes() {
        assert_eq!(
            classify_block_subroute("/v1/block/474768000/5"),
            Some(BlockSubRoute::Tx {
                slot: 474_768_000,
                tx_index: 5,
                force_wincode: None,
            })
        );
        assert_eq!(
            classify_block_subroute("/v1/block/474768000/5.json"),
            Some(BlockSubRoute::Tx {
                slot: 474_768_000,
                tx_index: 5,
                force_wincode: Some(false),
            })
        );
        assert_eq!(
            classify_block_subroute("/v1/block/474768000/5.bin"),
            Some(BlockSubRoute::Tx {
                slot: 474_768_000,
                tx_index: 5,
                force_wincode: Some(true),
            })
        );
        assert_eq!(
            classify_block_subroute("/block/57679848/5"),
            Some(BlockSubRoute::Tx {
                slot: 57_679_848,
                tx_index: 5,
                force_wincode: None,
            })
        );
        assert_eq!(
            classify_block_subroute("/v1/block/474768000/txs"),
            Some(BlockSubRoute::OriginSubpath)
        );
        assert_eq!(
            classify_block_subroute("/v1/block/474768000.bin/5"),
            Some(BlockSubRoute::InvalidSlotExtension)
        );
        // Invalid leaf extensions must NEVER fall through to NAS origin.
        assert!(matches!(
            classify_block_subroute("/v1/block/474768000/5.xml"),
            Some(BlockSubRoute::InvalidLeaf(_))
        ));
        assert!(matches!(
            classify_block_subroute("/block/474768000/txs"),
            Some(BlockSubRoute::InvalidLeaf(_))
        ));
        assert!(matches!(
            classify_block_subroute("/v1/block/474768000/not-a-number"),
            Some(BlockSubRoute::InvalidLeaf(_))
        ));
        assert_eq!(classify_block_subroute("/v1/block/474768000"), None);
        assert_eq!(classify_block_subroute("/v1/block/474768000.bin"), None);
    }

    #[test]
    fn parses_v1_tx_paths_and_rejects_raw_txids() {
        assert_eq!(
            parse_v1_tx_path("/v1/tx/57679848/5").unwrap().unwrap(),
            (TxLocator::try_new(57_679_848, 5).unwrap(), None)
        );
        assert_eq!(
            parse_v1_tx_path("/v1/tx/57679848/5.bin").unwrap().unwrap(),
            (TxLocator::try_new(57_679_848, 5).unwrap(), Some(true))
        );
        assert_eq!(
            parse_v1_tx_path("/v1/tx/57679848.5").unwrap().unwrap(),
            (TxLocator::try_new(57_679_848, 5).unwrap(), None)
        );
        let err = parse_v1_tx_path(
            "/v1/tx/91f8b2f45b5df067d09d959bc6137d59cb2f1f93b07d899a17b7ae6693f57fdf",
        )
        .unwrap()
        .unwrap_err();
        assert_eq!(err.status, 400);
        assert!(err.message.contains("getTransactionStatus"));
    }

    #[test]
    fn validates_txid_and_canonicalizes_tx_status_query_across_rest_and_rpc() {
        let hex64 = "91f8b2f45b5df067d09d959bc6137d59cb2f1f93b07d899a17b7ae6693f57fdf";
        let hex128 = format!("{hex64}{}", "ff".repeat(32));
        assert_eq!(validate_txid_segment(hex64).unwrap(), hex64);
        assert_eq!(validate_txid_segment(&hex128).unwrap(), hex128);
        assert!(validate_txid_segment("../stats").is_err());
        assert!(validate_txid_segment("abc?foo=1").is_err());
        assert!(validate_txid_segment("").is_err());

        let rest_qs = canonicalize_tx_status_query(vec![
            ("includeSignature".into(), "true".into()),
            ("junkParam".into(), "ignoreme".into()),
            ("minSlot".into(), "100".into()),
        ])
        .unwrap();
        let rpc_qs = canonicalize_tx_status_query(vec![
            ("min_slot".into(), "100".into()),
            ("include_signature".into(), "true".into()),
        ])
        .unwrap();
        assert_eq!(rest_qs, rpc_qs);
        assert_eq!(rest_qs, "include_signature=true&min_slot=100");
        assert_eq!(
            tx_status_cache_key(hex64, &rest_qs, false),
            tx_status_cache_key(hex64, &rpc_qs, false)
        );
        assert_ne!(
            tx_status_cache_key(hex64, &rest_qs, true),
            tx_status_cache_key(hex64, &rest_qs, false)
        );
        let recent_qs =
            canonicalize_tx_status_query(vec![("scope".into(), "recent".into())]).unwrap();
        assert_eq!(recent_qs, "scope=recent");

        let rest_new = canonicalize_tx_status_query(vec![
            ("recentSlot".into(), "480000123".into()),
            ("includeVotes".into(), "true".into()),
            ("includeSignature".into(), "false".into()),
        ])
        .unwrap();
        let rpc_new = canonicalize_tx_status_query(vec![
            ("include_votes".into(), "1".into()),
            ("recent_slot".into(), "480000123".into()),
        ])
        .unwrap();
        assert_eq!(rest_new, rpc_new);
        assert_eq!(rest_new, "include_votes=true&recent_slot=480000123");
        // Default includeVotes=false omits include_votes so it shares the same cache key as omitted
        assert_eq!(
            canonicalize_tx_status_query(vec![
                ("includeVotes".into(), "false".into()),
                ("recentSlot".into(), "480000123".into()),
            ])
            .unwrap(),
            "recent_slot=480000123"
        );
        assert!(
            canonicalize_tx_status_query(vec![("recentSlot".into(), "not-a-slot".into())]).is_err()
        );
        assert!(
            canonicalize_tx_status_query(vec![("includeVotes".into(), "maybe".into())]).is_err()
        );
        // Commitment canonicalization (processed omitted as default; confirmed/finalized preserved; invalid rejected)
        assert_eq!(
            canonicalize_tx_status_query(vec![("commitment".into(), "processed".into())]).unwrap(),
            ""
        );
        assert_eq!(
            canonicalize_tx_status_query(vec![
                ("commitment".into(), "finalized".into()),
                ("recentSlot".into(), "480000123".into()),
            ])
            .unwrap(),
            "commitment=finalized&recent_slot=480000123"
        );
        assert_eq!(
            canonicalize_tx_status_query(vec![("commitment".into(), "confirmed".into())]).unwrap(),
            "commitment=confirmed"
        );
        assert!(
            canonicalize_tx_status_query(vec![("commitment".into(), "rooted".into())]).is_err()
        );
    }

    #[test]
    fn classifies_nas_outages_and_html_pages_cleanly_without_leaking_html() {
        let cf_tunnel_530 =
            b"<!DOCTYPE html><html><body>Error 1033 Argo Tunnel error</body></html>";
        let err = classify_origin_error(530, "text/html; charset=UTF-8", cf_tunnel_530);
        assert_eq!(err.status, 503);
        assert_eq!(err.code, "tx_index_unavailable");
        assert_eq!(err.rpc_code, -32053);
        assert!(err.retryable);
        assert_eq!(err.upstream_status, Some(530));
        assert!(!err.message.contains("<!DOCTYPE"));
        assert!(err.message.contains("/v1/block/:slot/:txIndex"));

        // 502/504/52x and internal 401/403 all map to clean retryable 503.
        for status in [502u16, 503, 504, 521, 524, 530, 401, 403] {
            let e = classify_origin_error(status, "text/plain", b"gateway error");
            assert_eq!(e.status, 503, "status {status}");
            assert_eq!(e.code, "tx_index_unavailable", "status {status}");
            assert!(e.retryable);
        }

        // Clean upstream 400 JSON error extracts inner message cleanly.
        let bad = classify_origin_error(
            400,
            "application/json",
            br#"{"error":"invalid message hash hex"}"#,
        );
        assert_eq!(bad.status, 400);
        assert_eq!(bad.message, "invalid message hash hex");
        assert!(!bad.retryable);

        // JSON-RPC origin validation refuses HTML pages and emits valid JSON-RPC error.
        let rpc_err = validate_origin_json_rpc_bytes("7", cf_tunnel_530.to_vec());
        let parsed: Value = serde_json::from_slice(&rpc_err).expect("must be valid json-rpc");
        assert_eq!(parsed["id"], 7);
        assert_eq!(parsed["error"]["code"], -32053);
        assert_eq!(parsed["error"]["data"]["code"], "tx_index_unavailable");
        assert_eq!(parsed["error"]["data"]["retryable"], true);
    }

    #[test]
    fn parses_locator_json_forms_and_status_immutability() {
        let loc = TxLocator::try_new(57_679_848, 5).unwrap();
        assert_eq!(parse_locator_value(&json!("57679848.5")), Some(loc));
        assert_eq!(parse_locator_value(&json!([57_679_848, 5])), Some(loc));
        assert_eq!(
            parse_locator_value(&json!({"slot": 57_679_848, "txIndex": 5})),
            Some(loc)
        );
        assert_eq!(
            parse_locator_value(&json!({"slot": 57_679_848, "tx_index": 5})),
            Some(loc)
        );
        assert_eq!(
            parse_locator_value(&json!(
                "91f8b2f45b5df067d09d959bc6137d59cb2f1f93b07d899a17b7ae6693f57fdf"
            )),
            None
        );

        let finalized: TxStatusCheck = serde_json::from_str(
            r#"{"occurrences":[{"commitment":"finalized","err":false,"slot":57679848,"txIndex":5}]}"#,
        )
        .unwrap();
        assert!(finalized.is_immutable());

        let empty: TxStatusCheck = serde_json::from_str(r#"{"occurrences":[]}"#).unwrap();
        assert!(!empty.is_immutable());

        let expired: TxStatusCheck =
            serde_json::from_str(r#"{"expired":true,"occurrences":[]}"#).unwrap();
        assert!(expired.is_immutable());

        // Live unfinalized states (`processed`, `confirmed`, or mixed) MUST NEVER be edge-cached immutable!
        let processed: TxStatusCheck = serde_json::from_str(
            r#"{"occurrences":[{"commitment":"processed","slot":480000100,"txIndex":1}]}"#,
        )
        .unwrap();
        assert!(!processed.is_immutable());

        let confirmed: TxStatusCheck = serde_json::from_str(
            r#"{"occurrences":[{"commitment":"confirmed","slot":480000100,"txIndex":1}]}"#,
        )
        .unwrap();
        assert!(!confirmed.is_immutable());

        let mixed: TxStatusCheck = serde_json::from_str(
            r#"{"occurrences":[{"commitment":"finalized","slot":480000100,"txIndex":1},{"commitment":"processed","slot":480000101,"txIndex":2}]}"#,
        )
        .unwrap();
        assert!(!mixed.is_immutable());
    }

    #[test]
    fn shared_slot_bundle_cache_roundtrip_and_address_query_canonicalization() {
        let fetched = tx_render::tests::sample_fetched_block_for_tests();
        let encoded = encode_fetched_to_tx_slot_bundle(&fetched).expect("encode tx-slot bundle");
        let decoded = decode_cached_block_bundle(fetched.row.slot, bytes::Bytes::from(encoded))
            .expect("decode uncompressed zero-copy tx-slot bundle");
        assert_eq!(decoded.row.slot, fetched.row.slot);
        assert_eq!(decoded.block.tx_count, fetched.block.tx_count);

        // Render tx 1 from the cached bundle and confirm identical bytes!
        let source = client::offline_source();
        let orig_json = tx_render::render_single_tx_json_bytes(
            &source,
            &fetched,
            1,
            TxRenderOptions {
                encoding: TxEncoding::Json,
                max_supported_transaction_version: Some(0),
            },
        )
        .unwrap()
        .unwrap();
        let cached_json = tx_render::render_single_tx_json_bytes(
            &source,
            &decoded,
            1,
            TxRenderOptions {
                encoding: TxEncoding::Json,
                max_supported_transaction_version: Some(0),
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(orig_json, cached_json);

        // Address route & bounded-query canonicalization.
        assert_eq!(
            parse_address_txs_path("/v1/address/11111111111111111111111111111111/txs.bin"),
            Some(("11111111111111111111111111111111", Some(true)))
        );
        let (qs, bound) = canonicalize_address_txs_query(Some(
            "maxSlots=50&cursor=400000000.5&direction=desc&junk=1",
        ));
        assert_eq!(qs, "cursor=400000000.5&direction=desc&max_slots=50");
        assert_eq!(bound, Some(400_000_000));

        let (_, unbounded) = canonicalize_address_txs_query(Some("maxSlots=50&direction=desc"));
        assert_eq!(unbounded, None);
    }

    #[test]
    fn validates_zero_url_ascii_origin_and_query_helpers() {
        assert_eq!(
            super::parse_ascii_endpoint_origin(
                "https://Example.COM:443/v1/block/",
                &["", "/", "/v1/block", "/v1/block/"],
                false
            ),
            Ok("https://example.com".to_string())
        );
        assert_eq!(
            super::parse_ascii_endpoint_origin(
                "https://resolver.blockzilla.dev:8443/v1/range",
                &["", "/", "/v1/range"],
                false
            ),
            Ok("https://resolver.blockzilla.dev:8443".to_string())
        );
        assert_eq!(
            super::parse_ascii_endpoint_origin(
                "http://127.0.0.1:8795/v1/range",
                &["", "/", "/v1/range"],
                true
            ),
            Ok("http://127.0.0.1:8795".to_string())
        );
        assert!(
            super::parse_ascii_endpoint_origin(
                "http://127.0.0.1:8795/v1/range",
                &["/v1/range"],
                false
            )
            .is_err()
        );
        assert!(
            super::parse_ascii_endpoint_origin(
                "https://user:pass@example.com/v1/range",
                &["/v1/range"],
                false
            )
            .is_err()
        );
        assert!(
            super::parse_ascii_endpoint_origin(
                "https://example.com/v1/range?a=1",
                &["/v1/range"],
                false
            )
            .is_err()
        );
        assert!(
            super::parse_ascii_endpoint_origin("https://example.com/other", &["/v1/range"], false)
                .is_err()
        );

        assert!(
            super::auth_edge_cache_key("https://archive.blockzilla.dev", &"a".repeat(64)).is_some()
        );
        assert!(
            super::auth_edge_cache_key("https://archive.blockzilla.dev:443", &"a".repeat(64))
                .is_none()
        );
        assert!(
            super::auth_edge_cache_key("https://Archive.blockzilla.dev", &"a".repeat(64)).is_none()
        );
        assert!(
            super::auth_edge_cache_key("https://archive.blockzilla.dev/extra", &"a".repeat(64))
                .is_none()
        );

        let mut url = "https://resolver.blockzilla.dev/v1/range".to_string();
        super::append_query_param(&mut url, true, "key", "epoch-400/file name.bin");
        super::append_query_param(&mut url, false, "etag", "\"abc\"");
        assert_eq!(
            url,
            "https://resolver.blockzilla.dev/v1/range?key=epoch-400%2Ffile+name.bin&etag=%22abc%22"
        );
    }

    #[test]
    fn parses_post_get_block_params_and_rewrites_envelope_id() {
        let p_default: Vec<Box<serde_json::value::RawValue>> =
            serde_json::from_str("[475416098]").unwrap();
        let refs: Vec<&serde_json::value::RawValue> = p_default.iter().map(AsRef::as_ref).collect();
        assert_eq!(parse_get_block_params(&refs).unwrap(), (475_416_098, true));

        let p_full: Vec<Box<serde_json::value::RawValue>> = serde_json::from_str(
            r#"[475416098, {"encoding":"base64","transactionDetails":"full","rewards":false,"maxSupportedTransactionVersion":2,"commitment":"finalized"}]"#,
        )
        .unwrap();
        let refs: Vec<&serde_json::value::RawValue> = p_full.iter().map(AsRef::as_ref).collect();
        assert_eq!(parse_get_block_params(&refs).unwrap(), (475_416_098, false));

        let p_bad_enc: Vec<Box<serde_json::value::RawValue>> =
            serde_json::from_str(r#"[475416098, {"encoding":"jsonParsed"}]"#).unwrap();
        let refs: Vec<&serde_json::value::RawValue> = p_bad_enc.iter().map(AsRef::as_ref).collect();
        assert_eq!(parse_get_block_params(&refs).unwrap_err().rpc_code, -32602);

        // O(1) suffix fast path on streamed block JSON.
        let streamed = br#"{"jsonrpc":"2.0","result":{"blockHeight":1},"id":1}"#.to_vec();
        assert_eq!(rewrite_rpc_envelope_id(streamed.clone(), "1"), streamed);
        assert_eq!(
            rewrite_rpc_envelope_id(streamed.clone(), "42"),
            br#"{"jsonrpc":"2.0","result":{"blockHeight":1},"id":42}"#
        );
        assert_eq!(
            rewrite_rpc_envelope_id(streamed, r#""req-abc""#),
            br#"{"jsonrpc":"2.0","result":{"blockHeight":1},"id":"req-abc"}"#
        );

        // Fallback path for serde_json sorted-key null/error responses.
        let null_resp = br#"{"id":1,"jsonrpc":"2.0","result":null}"#.to_vec();
        let rewritten_null: Value =
            serde_json::from_slice(&rewrite_rpc_envelope_id(null_resp, "99")).unwrap();
        assert_eq!(rewritten_null["id"], json!(99));
        assert_eq!(rewritten_null["result"], Value::Null);
    }

    #[test]
    fn selects_dual_origin_live_vs_archive_tx_status_plan() {
        // Build a 200-block RecentBlockhashesV1 ring covering slots 480_000_000..=480_000_398 (stride 2).
        let mut entries = Vec::with_capacity(200);
        for i in 0u64..200 {
            let slot = 480_000_000 + i * 2;
            let mut bh = [0u8; 32];
            bh[..8].copy_from_slice(&slot.to_le_bytes());
            bh[8] = 0xAB;
            entries.push((slot, bh));
        }
        let ring = RecentBlockhashesV1 {
            version: 1,
            tip_slot: entries.last().unwrap().0,
            entries: entries.clone(),
        };
        let live_min = Some(480_000_350u64);

        let bh_active = entries[190].1; // slot 480_000_380 (>= live_min, Valid)
        let bh_old_in_ring = entries[10].1; // slot 480_000_020, lastValidSlot 480_000_320 (< live_min, Expired)
        let bh_straddling = entries[30].1; // slot 480_000_060, lastValidSlot 480_000_360 (>= live_min, Expired)
        let bh_unknown_or_nonce = [0x99u8; 32]; // not in ring (could be durable nonce at tip OR old archive!)

        let empty = TxStatusQueryHints::default();

        // 1. Single-origin & unconfigured compatibility
        assert_eq!(
            select_tx_status_origin_plan(false, false, &empty, live_min, Some(&ring)),
            None
        );
        assert_eq!(
            select_tx_status_origin_plan(false, true, &empty, live_min, Some(&ring)),
            Some(TxOriginPlan::ArchiveOnly)
        );
        assert_eq!(
            select_tx_status_origin_plan(true, false, &empty, live_min, Some(&ring)),
            Some(TxOriginPlan::LiveOnly)
        );

        // 2. Dual-origin: bare txid (no hints) -> LiveThenArchive
        assert_eq!(
            select_tx_status_origin_plan(true, true, &empty, live_min, Some(&ring)),
            Some(TxOriginPlan::LiveThenArchive)
        );

        // 3. Dual-origin: scope=recent -> LiveOnly (even without live_min_slot)
        let scope_recent = TxStatusQueryHints {
            scope_recent: true,
            ..Default::default()
        };
        assert_eq!(
            select_tx_status_origin_plan(true, true, &scope_recent, None, None),
            Some(TxOriginPlan::LiveOnly)
        );

        // 4. Dual-origin: recentSlot / minSlot / slot >= live_min -> LiveOnly (NAS never touched!)
        for hints in [
            TxStatusQueryHints {
                recent_slot: Some(480_000_350),
                ..Default::default()
            },
            TxStatusQueryHints {
                min_slot: Some(480_000_360),
                ..Default::default()
            },
            TxStatusQueryHints {
                slot: Some(480_000_398),
                ..Default::default()
            },
        ] {
            assert_eq!(
                select_tx_status_origin_plan(true, true, &hints, live_min, Some(&ring)),
                Some(TxOriginPlan::LiveOnly)
            );
        }

        // 5. Dual-origin: slot < live_min or maxSlot < live_min -> ArchiveOnly (1 hop straight to NAS!)
        for hints in [
            TxStatusQueryHints {
                slot: Some(480_000_349),
                ..Default::default()
            },
            TxStatusQueryHints {
                max_slot: Some(480_000_349),
                ..Default::default()
            },
        ] {
            assert_eq!(
                select_tx_status_origin_plan(true, true, &hints, live_min, Some(&ring)),
                Some(TxOriginPlan::ArchiveOnly)
            );
        }

        // 6. Dual-origin: recentBlockhash resolved via Isolate ring
        assert_eq!(
            select_tx_status_origin_plan(
                true,
                true,
                &TxStatusQueryHints {
                    recent_blockhash: Some(bh_active),
                    ..Default::default()
                },
                live_min,
                Some(&ring),
            ),
            Some(TxOriginPlan::LiveOnly)
        );
        // Expired with lastValidSlot (480_000_320) < live_min (480_000_350) -> ArchiveOnly!
        assert_eq!(
            select_tx_status_origin_plan(
                true,
                true,
                &TxStatusQueryHints {
                    recent_blockhash: Some(bh_old_in_ring),
                    ..Default::default()
                },
                live_min,
                Some(&ring),
            ),
            Some(TxOriginPlan::ArchiveOnly)
        );
        // Straddles live_min (slot=480_000_060 < 480_000_350 <= lastValidSlot=480_000_360) -> LiveThenArchive!
        assert_eq!(
            select_tx_status_origin_plan(
                true,
                true,
                &TxStatusQueryHints {
                    recent_blockhash: Some(bh_straddling),
                    ..Default::default()
                },
                live_min,
                Some(&ring),
            ),
            Some(TxOriginPlan::LiveThenArchive)
        );
        // Unknown / evicted blockhash or durable nonce -> MUST probe live first (LiveThenArchive)!
        assert_eq!(
            select_tx_status_origin_plan(
                true,
                true,
                &TxStatusQueryHints {
                    recent_blockhash: Some(bh_unknown_or_nonce),
                    ..Default::default()
                },
                live_min,
                Some(&ring),
            ),
            Some(TxOriginPlan::LiveThenArchive)
        );

        // 7. Legacy vote queries (`includeVotes=true`):
        // Pre-Alpenglow exact slot -> ArchiveOnly
        assert_eq!(
            select_tx_status_origin_plan(
                true,
                true,
                &TxStatusQueryHints {
                    include_votes: true,
                    slot: Some(345_600_050),
                    ..Default::default()
                },
                live_min,
                Some(&ring),
            ),
            Some(TxOriginPlan::ArchiveOnly)
        );
        // Pre-Alpenglow recentSlot >= pre-Alpenglow live_min -> LiveThenArchive (never drops legacy votes!)
        assert_eq!(
            select_tx_status_origin_plan(
                true,
                true,
                &TxStatusQueryHints {
                    include_votes: true,
                    recent_slot: Some(450_000_100),
                    ..Default::default()
                },
                Some(450_000_000),
                None,
            ),
            Some(TxOriginPlan::LiveThenArchive)
        );
        // Post-Alpenglow recentSlot >= ALPENGLOW_FIRST_SLOT and >= live_min -> LiveOnly (no on-chain votes!)
        assert_eq!(
            select_tx_status_origin_plan(
                true,
                true,
                &TxStatusQueryHints {
                    include_votes: true,
                    recent_slot: Some(ALPENGLOW_FIRST_SLOT + 1_000),
                    ..Default::default()
                },
                Some(ALPENGLOW_FIRST_SLOT),
                None,
            ),
            Some(TxOriginPlan::LiveOnly)
        );

        // 8. Canonicalizer extracts typed routing hints identically from REST and RPC forms
        let bh_active_b58 = format_pubkey_bs58(&bh_active);
        let (qs, parsed_hints) = canonicalize_tx_status_query_with_hints(vec![
            ("recentBlockhash".into(), bh_active_b58),
            ("recentSlot".into(), "480000380".into()),
            ("includeVotes".into(), "true".into()),
        ])
        .unwrap();
        assert!(qs.contains("include_votes=true"));
        assert!(qs.contains("recent_slot=480000380"));
        assert_eq!(parsed_hints.include_votes, true);
        assert_eq!(parsed_hints.recent_slot, Some(480_000_380));
        assert_eq!(parsed_hints.recent_blockhash, Some(bh_active));
    }

    #[test]
    fn bounded_byte_cache_evicts_lru_by_entries_and_bytes() {
        let mut cache = BoundedByteCache::new(3, 10);
        cache.insert("a".into(), bytes::Bytes::from_static(b"1234"));
        cache.insert("b".into(), bytes::Bytes::from_static(b"5678"));
        // Touch "a" so "b" becomes LRU.
        assert_eq!(cache.get("a").as_deref(), Some(&b"1234"[..]));
        // Inserting 4 bytes exceeds 10-byte cap (8 + 4 > 10) -> evicts LRU "b".
        cache.insert("c".into(), bytes::Bytes::from_static(b"abcd"));
        assert!(cache.get("b").is_none());
        assert_eq!(cache.get("a").as_deref(), Some(&b"1234"[..]));
        assert_eq!(cache.get("c").as_deref(), Some(&b"abcd"[..]));
        assert_eq!(cache.total_bytes, 8);
        // Oversized entry (> max_bytes) is ignored without evicting valid entries.
        cache.insert("huge".into(), bytes::Bytes::from_static(b"01234567890"));
        assert!(cache.get("huge").is_none());
        assert_eq!(cache.total_bytes, 8);
    }

    #[test]
    fn dual_origin_batch_tx_statuses_builds_and_merges_live_and_archive() {
        let rpc_body = build_batch_tx_statuses_rpc_body(
            r#"["aa","bb","cc"]"#,
            Some(r#"{"includeSignature":true,"maxSlot":400000000}"#),
        )
        .unwrap();
        let (orig_obj, txids_key, hints, has_overrides) =
            parse_batch_tx_statuses_request(&rpc_body).unwrap();
        assert_eq!(txids_key, "txids");
        assert_eq!(hints.max_slot, Some(400_000_000));
        assert!(!has_overrides);

        // Live resolves index 0 (hit) and index 2 (expired); index 1 misses -> trimmed sub-request.
        let live_json = br#"{"context":{"slot":483900000},"value":[{"occurrences":[{"slot":483899990,"txIndex":3,"commitment":"finalized"}]},{"occurrences":[]},{"expired":true,"occurrences":[]}]}"#;
        let (live_slot, live_vals) = parse_batch_response_payload(live_json, 200, 3).unwrap();
        let miss_indices: Vec<usize> = live_vals
            .iter()
            .enumerate()
            .filter_map(|(i, v)| (!batch_entry_is_resolved(v)).then_some(i))
            .collect();
        assert_eq!(miss_indices, vec![1]);

        let orig_items = orig_obj.get(txids_key).unwrap().as_array().unwrap();
        let sub =
            build_trimmed_batch_body(&orig_obj, txids_key, orig_items, &miss_indices).unwrap();
        let sub_val: Value = serde_json::from_slice(&sub).unwrap();
        assert_eq!(sub_val["txids"], json!(["bb"]));
        assert_eq!(sub_val["includeSignature"], json!(true));

        let arch_json = br#"{"context":{"slot":483800000},"value":[{"occurrences":[{"slot":57679848,"txIndex":5,"commitment":"finalized"}]}]}"#;
        let merged =
            merge_live_and_archive_batch_json(live_slot, live_vals, arch_json, 200, &miss_indices)
                .unwrap();
        let mv: Value = serde_json::from_slice(&merged).unwrap();
        assert_eq!(mv["context"]["slot"], json!(483_900_000));
        assert_eq!(mv["value"][0]["occurrences"][0]["slot"], json!(483_899_990));
        assert_eq!(mv["value"][1]["occurrences"][0]["slot"], json!(57_679_848));
        assert_eq!(mv["value"][2]["expired"], json!(true));
    }
}
