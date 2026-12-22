//! Axum REST and Solana JSON-RPC 2.0 server for `getTransaction`, `getTransactionStatus`,
//! `getTransactionStatuses`, `getTransactionsForAddress`, and sRFC 19 `txid` lookups.

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Query, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{
    collections::HashSet,
    sync::{Arc, RwLock},
};
use tx_id_map::IdMapCatalog;
use tx_index::{
    AddressTxPageV1, AddressTxStore, BlockhashCatalog, COMMITMENT_FINALIZED, FullMsgIndexCatalog,
    FullTxLocation, GetMessageStatusRequestV1, GetMessageStatusResponseV1,
    GetTransactionsForAddressRequestV1, GetTransactionsRequestV1, IndexEntry, LiveSignatureEntry,
    LiveSignatureStore, MSG_STATUS_EXPIRED, MSG_STATUS_FLAG_INCLUDE_SIGNATURE,
    MSG_STATUS_FLAG_SEARCH_HISTORY, MSG_STATUS_FOUND, MSG_STATUS_NOT_FOUND, MessageHash32,
    MessageHashAlgo, MessageOccurrenceV1, MessageStatusHintV1, PdaScopeV1, Pubkey32,
    REQ_FLAG_DESCENDING, REQ_FLAG_INCLUDE_BLOCK_TIMES, REQ_FLAG_INCLUDE_STATUS_BITMAP,
    RecentBlockhashCheck, RecentBlockhashRing, Signature64, SignatureArchivePool, SortedTxIndex,
    TX_ERR_FAILED, TX_ERR_OK, TX_ERR_UNKNOWN, TX_INDEX_OVERFLOW_SENTINEL,
    TX_REQ_FLAG_BASE64_ENCODING, TX_REQ_FLAG_SUPPORT_V0, TX_REQ_FLAG_SUPPORT_V1,
    TX_REQ_FLAG_SUPPORT_V2, TxId, TxLocator, WINCODE_CONTENT_TYPE, WIRE_VERSION_V1,
    decode_wincode_bounded, encode_wincode, format_pubkey_bs58, format_signature_bs58,
    format_txid_hex, parse_message_hash, parse_pubkey_bs58, parse_signature, parse_tx_id,
    parse_tx_locator, relation_kind_name,
};
use tx_resolver::{
    CandidateSearch, ChainedResolver, GetTransactionOptions, ResolvedTransaction,
    TransactionEncoding,
};

pub const MAX_BATCH_SIZE: usize = 1_000;

#[derive(Clone)]
pub struct AppState {
    pub sig_index: Option<Arc<RwLock<SortedTxIndex>>>,
    pub msg_index: Option<Arc<RwLock<SortedTxIndex>>>,
    pub full_msg_index: Option<Arc<FullMsgIndexCatalog>>,
    pub sig_archive: Option<Arc<SignatureArchivePool>>,
    pub live_tail: Option<Arc<LiveSignatureStore>>,
    pub address_index: Option<Arc<dyn AddressTxStore>>,
    pub blockhash_index: Option<Arc<BlockhashCatalog>>,
    pub recent_blockhashes: Option<Arc<RecentBlockhashRing>>,
    pub id_maps: Arc<IdMapCatalog>,
    pub resolver: Arc<ChainedResolver>,
    pub message_hash_algo: MessageHashAlgo,
    pub read_only: bool,
    pub auth_token: Option<Arc<String>>,
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn auth_and_readonly_guard(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    if path == "/healthz" {
        return next.run(req).await;
    }
    if state.read_only && matches!(path, "/v1/ingest" | "/v1/flush" | "/v1/compact") {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "write endpoint disabled in read-only mode" })),
        )
            .into_response();
    }
    if let Some(ref expected) = state.auth_token {
        let provided = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| {
                s.strip_prefix("Bearer ")
                    .or_else(|| s.strip_prefix("bearer "))
            });
        let ok = provided.is_some_and(|p| ct_eq_bytes(p.as_bytes(), expected.as_bytes()));
        if !ok {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "unauthorized" })),
            )
                .into_response();
        }
    }
    next.run(req).await
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/stats", get(get_stats))
        .route("/v1/locate/{id}", get(get_locate))
        .route("/v1/tx/{slot}/{tx_index}", get(get_tx_by_slot_offset_http))
        .route("/v1/tx/{id}", get(get_tx_http))
        .route("/v1/txs", post(post_txs_batch_http))
        // Canonical sRFC 19 transaction-status routes (+ legacy `/v1/message-status*` aliases)
        .route("/v1/tx-status/{txid}", get(get_message_status_http))
        .route("/v1/tx-status", post(post_message_status_http))
        .route("/v1/tx-statuses", post(post_tx_statuses_http))
        .route(
            "/v1/message-status/{message_hash}",
            get(get_message_status_http),
        )
        .route("/v1/message-status", post(post_message_status_http))
        .route("/v1/blockhash/{blockhash}", get(get_blockhash_http))
        .route(
            "/v1/recent-blockhashes.bin",
            get(get_recent_blockhashes_bin_http),
        )
        .route(
            "/v1/recent-blockhashes.json",
            get(get_recent_blockhashes_json_http),
        )
        .route("/v1/recent-blockhashes", get(get_recent_blockhashes_http))
        .route(
            "/v1/address/{pubkey}/txs.bin",
            get(get_address_txs_bin_http),
        )
        .route(
            "/v1/address/{pubkey}/txs.json",
            get(get_address_txs_json_http),
        )
        .route("/v1/address/{pubkey}/txs", get(get_address_txs_http))
        .route(
            "/v1/address/{pubkey}/related",
            get(get_address_related_http),
        )
        .route("/v1/address-txs", post(post_address_txs_http))
        .route("/v1/block/{slot}/txs", get(get_block_txs_http))
        .route("/v1/signature/{message_hash}", get(get_signature_http))
        .route("/v1/signatures", post(post_signatures_http))
        .route("/v1/txid/{signature}", get(get_message_hash_http))
        .route("/v1/message-hash/{signature}", get(get_message_hash_http))
        .route("/v1/ingest", post(post_ingest))
        .route("/v1/flush", post(post_flush))
        .route("/v1/compact", post(post_compact))
        .route("/", post(post_json_rpc))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_and_readonly_guard,
        ))
        .with_state(state)
}

async fn healthz() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

async fn get_stats(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let sig_stats = match &state.sig_index {
        Some(idx) => Some(
            idx.read()
                .map_err(|_| ApiError::internal("sig_index lock poisoned"))?
                .stats(),
        ),
        None => None,
    };
    let msg_stats = match &state.msg_index {
        Some(idx) => Some(
            idx.read()
                .map_err(|_| ApiError::internal("msg_index lock poisoned"))?
                .stats(),
        ),
        None => None,
    };
    let full_msg_stats_list = state.full_msg_index.as_ref().map(|c| c.stats_summary());
    let full_msg_stats = full_msg_stats_list
        .as_ref()
        .and_then(|list| list.first().cloned());
    let sig_archive_stats = state.sig_archive.as_ref().map(|p| p.stats());
    if let Some(ref live) = state.live_tail {
        let _ = live.reload_if_changed();
    }
    let live_tail_stats = state.live_tail.as_ref().map(|s| s.stats());
    let address_stats = state.address_index.as_ref().map(|a| a.stats());
    let address_catalog = state
        .address_index
        .as_ref()
        .and_then(|a| a.detailed_stats());
    let blockhash_stats = state.blockhash_index.as_ref().map(|b| b.stats());
    let recent_blockhashes_stats = state.recent_blockhashes.as_ref().map(|r| {
        json!({
            "entries": r.len(),
            "tip_slot": r.tip_slot(),
        })
    });
    Ok(Json(json!({
        "message_hash_algo": state.message_hash_algo,
        "txid_format": "srfc19-blake3-hex64",
        "sig_index": sig_stats,
        "msg_index": msg_stats,
        "full_msg_index": full_msg_stats,
        "full_msg_indexes": full_msg_stats_list,
        "sig_archive": sig_archive_stats,
        "live_tail": live_tail_stats,
        "address_index": address_stats,
        "address_catalog": address_catalog,
        "blockhash_index": blockhash_stats,
        "recent_blockhashes": recent_blockhashes_stats,
        "id_maps": {
            "files": state.id_maps.len(),
            "transactions": state.id_maps.total_txs(),
        },
        "remote_get_block": state.resolver.remote.as_ref().map(|r| r.base_url().to_owned()),
    })))
}

async fn get_locate(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let parsed = parse_tx_id(&id).map_err(ApiError::bad_request)?;
    let (kind, candidates) = locate_candidates(&state, parsed).await?;
    Ok(Json(json!({
        "found": !candidates.is_empty(),
        "kind": kind,
        "id": id,
        "candidates": candidates,
    })))
}

#[derive(Debug, Deserialize)]
struct TxQueryParams {
    #[serde(default)]
    encoding: Option<String>,
    #[serde(default)]
    max_supported_transaction_version: Option<u8>,
}

async fn get_tx_by_slot_offset_http(
    State(state): State<AppState>,
    Path((slot, tx_index)): Path<(u64, u32)>,
    Query(query): Query<TxQueryParams>,
) -> Result<Response, ApiError> {
    let locator = TxLocator::try_new(slot, tx_index)
        .ok_or_else(|| ApiError::bad_request("slot or tx_index out of TxLocator range"))?;
    let opts = parse_tx_query_options(&query, state.message_hash_algo)?;
    let resolved = state
        .resolver
        .resolve_by_locator_json_bytes(locator, opts)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    match resolved {
        Some(bytes) => Ok(raw_json_response(bytes)),
        None => Err(ApiError::not_found("transaction not found")),
    }
}

fn parse_tx_query_options(
    query: &TxQueryParams,
    hash_algo: MessageHashAlgo,
) -> Result<GetTransactionOptions, ApiError> {
    let encoding = match query.encoding.as_deref() {
        Some(s) => TransactionEncoding::parse(s).map_err(ApiError::bad_request)?,
        None => TransactionEncoding::Json,
    };
    Ok(GetTransactionOptions {
        encoding,
        max_supported_transaction_version: query.max_supported_transaction_version,
        hash_algo,
    })
}

async fn get_tx_http(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<TxQueryParams>,
) -> Result<Response, ApiError> {
    let opts = parse_tx_query_options(&query, state.message_hash_algo)?;
    if let Ok(locator) = parse_tx_locator(&id) {
        let resolved = state
            .resolver
            .resolve_by_locator_json_bytes(locator, opts)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
        return match resolved {
            Some(bytes) => Ok(raw_json_response(bytes)),
            None => Err(ApiError::not_found("transaction not found")),
        };
    }
    let parsed = parse_tx_id(&id).map_err(ApiError::bad_request)?;
    let resolved = resolve_transaction(&state, parsed, opts).await?;
    match resolved {
        Some(tx) => Ok(Json(tx.into_solana_rpc_value()).into_response()),
        None => Err(ApiError::not_found("transaction not found")),
    }
}

fn raw_json_response(bytes: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        bytes,
    )
        .into_response()
}

fn header_wants_wincode(headers: &HeaderMap, key: header::HeaderName) -> bool {
    headers
        .get(key)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.contains(WINCODE_CONTENT_TYPE))
}

fn wincode_response(bytes: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            format!("{WINCODE_CONTENT_TYPE}; version={WIRE_VERSION_V1}"),
        )],
        bytes,
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BatchTxJsonRequest {
    locators: Vec<Value>,
    #[serde(default)]
    encoding: Option<String>,
    #[serde(default)]
    max_supported_transaction_version: Option<u8>,
}

fn parse_json_tx_locator(val: &Value) -> Result<TxLocator, String> {
    match val {
        Value::String(s) => parse_tx_locator(s),
        Value::Array(pair) if pair.len() == 2 => {
            let slot = pair[0].as_u64().ok_or_else(|| {
                "locator tuple[0] (slot) must be a non-negative integer".to_owned()
            })?;
            let tx_idx = pair[1]
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| {
                    "locator tuple[1] (txIndex) must be a non-negative u32".to_owned()
                })?;
            TxLocator::try_new(slot, tx_idx)
                .ok_or_else(|| format!("locator ({slot}, {tx_idx}) out of TxLocator range"))
        }
        Value::Object(map) => {
            let slot = map
                .get("slot")
                .and_then(Value::as_u64)
                .ok_or_else(|| "locator object requires integer 'slot'".to_owned())?;
            let tx_idx = map
                .get("txIndex")
                .or_else(|| map.get("tx_index"))
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| "locator object requires integer 'txIndex'".to_owned())?;
            TxLocator::try_new(slot, tx_idx)
                .ok_or_else(|| format!("locator ({slot}, {tx_idx}) out of TxLocator range"))
        }
        _ => Err("expected [slot, txIndex], { slot, txIndex }, or '<slot>.<tx_index>'".to_owned()),
    }
}

fn tx_opts_from_wincode_flags(flags: u8, hash_algo: MessageHashAlgo) -> GetTransactionOptions {
    let encoding = if (flags & TX_REQ_FLAG_BASE64_ENCODING) != 0 {
        TransactionEncoding::Base64
    } else {
        TransactionEncoding::Json
    };
    let max_supported_transaction_version = if (flags & TX_REQ_FLAG_SUPPORT_V2) != 0 {
        Some(2)
    } else if (flags & TX_REQ_FLAG_SUPPORT_V1) != 0 {
        Some(1)
    } else if (flags & TX_REQ_FLAG_SUPPORT_V0) != 0 {
        Some(0)
    } else {
        None
    };
    GetTransactionOptions {
        encoding,
        max_supported_transaction_version,
        hash_algo,
    }
}

async fn post_txs_batch_http(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let (locators, opts) = if header_wants_wincode(&headers, header::CONTENT_TYPE) {
        let req = GetTransactionsRequestV1::from_wincode_bytes(&body)
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
        let locs = req
            .decode_locators(MAX_BATCH_SIZE)
            .map_err(ApiError::bad_request)?;
        (
            locs,
            tx_opts_from_wincode_flags(req.flags, state.message_hash_algo),
        )
    } else {
        let req: BatchTxJsonRequest = serde_json::from_slice(&body)
            .map_err(|e| ApiError::bad_request(format!("invalid JSON body: {e}")))?;
        if req.locators.len() > MAX_BATCH_SIZE {
            return Err(ApiError::bad_request(format!(
                "batch size {} exceeds MAX_BATCH_SIZE ({MAX_BATCH_SIZE})",
                req.locators.len()
            )));
        }
        let mut locs = Vec::with_capacity(req.locators.len());
        for item in &req.locators {
            locs.push(parse_json_tx_locator(item).map_err(ApiError::bad_request)?);
        }
        let encoding = match req.encoding.as_deref() {
            Some(s) => TransactionEncoding::parse(s).map_err(ApiError::bad_request)?,
            None => TransactionEncoding::Json,
        };
        (
            locs,
            GetTransactionOptions {
                encoding,
                max_supported_transaction_version: req.max_supported_transaction_version,
                hash_algo: state.message_hash_algo,
            },
        )
    };

    let batch = state
        .resolver
        .resolve_batch_by_locators_json_bytes(&locators, opts)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let found = batch.found_count();
    let mut ibuf = itoa::Buffer::new();
    let mut out = Vec::with_capacity(64 + locators.len() * 48 + batch.buf.len());
    out.extend_from_slice(b"{\"count\":");
    out.extend_from_slice(ibuf.format(locators.len()).as_bytes());
    out.extend_from_slice(b",\"found\":");
    out.extend_from_slice(ibuf.format(found).as_bytes());
    out.extend_from_slice(b",\"results\":[");
    for (i, &loc) in locators.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(b"{\"slot\":");
        out.extend_from_slice(ibuf.format(loc.slot()).as_bytes());
        out.extend_from_slice(b",\"txIndex\":");
        out.extend_from_slice(ibuf.format(loc.tx_index()).as_bytes());
        out.extend_from_slice(b",\"transaction\":");
        match batch.slice(i) {
            Some(tx_bytes) => out.extend_from_slice(tx_bytes),
            None => out.extend_from_slice(b"null"),
        }
        out.push(b'}');
    }
    out.extend_from_slice(b"]}");
    Ok(raw_json_response(out))
}

#[derive(Debug, Deserialize)]
struct MessageStatusQueryParams {
    #[serde(default)]
    slot: Option<u64>,
    #[serde(default, alias = "minSlot")]
    min_slot: Option<u64>,
    #[serde(default, alias = "maxSlot")]
    max_slot: Option<u64>,
    #[serde(default, alias = "recentBlockhash")]
    recent_blockhash: Option<String>,
    #[serde(default, alias = "includeSignature")]
    include_signature: Option<bool>,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MessageStatusJsonRequest {
    #[serde(alias = "txid", alias = "txId", alias = "message_hash")]
    message_hash: String,
    #[serde(default)]
    slot: Option<u64>,
    #[serde(default, alias = "min_slot")]
    min_slot: Option<u64>,
    #[serde(default, alias = "max_slot")]
    max_slot: Option<u64>,
    #[serde(default, alias = "recent_blockhash")]
    recent_blockhash: Option<String>,
    #[serde(default, alias = "include_signature")]
    include_signature: Option<bool>,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BatchTxStatusesJsonRequest {
    #[serde(alias = "txids", alias = "messageHashes", alias = "message_hashes")]
    txids: Vec<Value>,
    #[serde(default)]
    slot: Option<u64>,
    #[serde(default, alias = "min_slot")]
    min_slot: Option<u64>,
    #[serde(default, alias = "max_slot")]
    max_slot: Option<u64>,
    #[serde(default, alias = "recent_blockhash")]
    recent_blockhash: Option<String>,
    #[serde(default, alias = "include_signature")]
    include_signature: Option<bool>,
    #[serde(default)]
    scope: Option<String>,
}

fn parse_search_history_scope(scope: Option<&str>) -> Result<bool, ApiError> {
    match scope.map(str::trim) {
        None | Some("") | Some("archive") | Some("all") => Ok(true),
        Some("recent") => Ok(false),
        Some(other) => Err(ApiError::bad_request(format!(
            "unsupported scope '{other}': expected 'archive' or 'recent'"
        ))),
    }
}

fn strip_format_suffix(raw: &str) -> (&str, Option<bool>) {
    if let Some(stem) = raw.strip_suffix(".bin") {
        (stem, Some(true))
    } else if let Some(stem) = raw.strip_suffix(".json") {
        (stem, Some(false))
    } else {
        (raw, None)
    }
}

fn parse_blockhash_str(s: &str) -> Result<[u8; 32], String> {
    let trimmed = s.trim();
    if let Ok(pk) = parse_pubkey_bs58(trimmed) {
        return Ok(pk);
    }
    let body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if body.len() == 64 && body.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        hex::decode_to_slice(body, &mut out).map_err(|e| format!("invalid hex blockhash: {e}"))?;
        return Ok(out);
    }
    Err(format!(
        "invalid blockhash '{trimmed}': expected base58 32-byte hash or 64-char hex"
    ))
}

fn build_message_status_req(
    message_hash: MessageHash32,
    slot: Option<u64>,
    min_slot: Option<u64>,
    max_slot: Option<u64>,
    recent_blockhash: Option<&str>,
    include_signature: bool,
    search_history: bool,
) -> Result<GetMessageStatusRequestV1, ApiError> {
    let hint = if let Some(s) = slot {
        MessageStatusHintV1::Slot(s)
    } else if let Some(start) = min_slot {
        let end = max_slot.unwrap_or(TxLocator::SLOT_MAX);
        if end < start {
            return Err(ApiError::bad_request("max_slot must be >= min_slot"));
        }
        MessageStatusHintV1::SlotRange {
            start_slot: start,
            span: end - start,
        }
    } else if let Some(bh_str) = recent_blockhash {
        let bh = parse_blockhash_str(bh_str).map_err(ApiError::bad_request)?;
        MessageStatusHintV1::RecentBlockhash(bh)
    } else {
        MessageStatusHintV1::None
    };
    let mut flags = 0u8;
    if search_history {
        flags |= MSG_STATUS_FLAG_SEARCH_HISTORY;
    }
    if include_signature {
        flags |= MSG_STATUS_FLAG_INCLUDE_SIGNATURE;
    }
    Ok(GetMessageStatusRequestV1 {
        version: WIRE_VERSION_V1,
        flags,
        message_hash,
        hint,
    })
}

#[derive(Debug, Clone, Copy)]
struct BlockhashCheckOutcome {
    slot: Option<u64>,
    last_valid_slot: Option<u64>,
    tip_finalized_slot: u64,
    expired: bool,
    valid: bool,
}

struct TxStatusExecution {
    response: GetMessageStatusResponseV1,
    blockhash_outcome: Option<BlockhashCheckOutcome>,
}

fn current_tip_slot(state: &AppState) -> u64 {
    let ring_tip = state
        .recent_blockhashes
        .as_ref()
        .map(|r| r.tip_slot())
        .unwrap_or(0);
    let idx_tip = state
        .blockhash_index
        .as_ref()
        .map(|c| c.tip_finalized_slot())
        .unwrap_or(0);
    ring_tip.max(idx_tip)
}

async fn check_blockhash_outcome(
    state: &AppState,
    bh: [u8; 32],
    allow_disk_fallback: bool,
) -> Result<Option<BlockhashCheckOutcome>, ApiError> {
    // 1. L1-resident RAM rolling ring (~12 KiB, < 50 ns, zero disk I/O).
    if let Some(ref ring) = state.recent_blockhashes {
        match ring.check_blockhash(&bh) {
            RecentBlockhashCheck::Valid { slot, tip_slot } => {
                return Ok(Some(BlockhashCheckOutcome {
                    slot: Some(slot),
                    last_valid_slot: None,
                    tip_finalized_slot: tip_slot,
                    expired: false,
                    valid: true,
                }));
            }
            RecentBlockhashCheck::Expired {
                slot,
                last_valid_slot,
                tip_slot,
            } => {
                if slot.is_some() || !allow_disk_fallback || state.blockhash_index.is_none() {
                    return Ok(Some(BlockhashCheckOutcome {
                        slot,
                        last_valid_slot,
                        tip_finalized_slot: tip_slot,
                        expired: true,
                        valid: false,
                    }));
                }
                // Ring proved expiry without knowing exact historical slot; enrich via BZBH01 if mounted.
                if let Some(catalog) = state.blockhash_index.clone() {
                    let hit = tokio::task::spawn_blocking(move || catalog.lookup(&bh))
                        .await
                        .map_err(|e| ApiError::internal(format!("join error: {e}")))?
                        .map_err(|e| ApiError::internal(e.to_string()))?;
                    if let Some(loc) = hit {
                        return Ok(Some(BlockhashCheckOutcome {
                            slot: Some(loc.slot),
                            last_valid_slot: loc.last_valid_slot,
                            tip_finalized_slot: tip_slot.max(loc.tip_finalized_slot),
                            expired: loc.expired,
                            valid: !loc.expired,
                        }));
                    }
                }
                return Ok(Some(BlockhashCheckOutcome {
                    slot: None,
                    last_valid_slot: None,
                    tip_finalized_slot: tip_slot,
                    expired: true,
                    valid: false,
                }));
            }
            RecentBlockhashCheck::Unknown => {}
        }
    }

    // 2. Fallback to optional full-history BZBH01 disk index if mounted.
    let Some(catalog) = state.blockhash_index.clone() else {
        return Ok(None);
    };
    let hit = tokio::task::spawn_blocking(move || catalog.lookup(&bh))
        .await
        .map_err(|e| ApiError::internal(format!("join error: {e}")))?
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(hit.map(|loc| BlockhashCheckOutcome {
        slot: Some(loc.slot),
        last_valid_slot: loc.last_valid_slot,
        tip_finalized_slot: loc.tip_finalized_slot,
        expired: loc.expired,
        valid: !loc.expired,
    }))
}

fn finalize_tx_status_from_matches(
    state: &AppState,
    req: &GetMessageStatusRequestV1,
    mut matches: Vec<(FullTxLocation, Option<Signature64>)>,
    blockhash_outcome: Option<BlockhashCheckOutcome>,
    catalog_tip_slot: u64,
) -> Result<TxStatusExecution, ApiError> {
    let include_sig = (req.flags & MSG_STATUS_FLAG_INCLUDE_SIGNATURE) != 0;

    // Apply slot, slot-range, or resolved recentBlockhash window filter.
    match req.hint {
        MessageStatusHintV1::None => {}
        MessageStatusHintV1::Slot(target_slot) => {
            matches.retain(|(loc, _)| u64::from(loc.slot) == target_slot);
        }
        MessageStatusHintV1::SlotRange { start_slot, span } => {
            let end_slot = start_slot.saturating_add(span);
            matches.retain(|(loc, _)| {
                let s = u64::from(loc.slot);
                s >= start_slot && s <= end_slot
            });
        }
        MessageStatusHintV1::RecentBlockhash(_) => {
            // Only filter landed occurrences when the blockhash resolved to an actual slot
            // (preserves durable-nonce landed txs whose nonce hash is never a blockhash).
            if let Some(bh) = blockhash_outcome
                && let Some(bh_slot) = bh.slot
            {
                matches.retain(|(loc, _)| {
                    let s = u64::from(loc.slot);
                    s >= bh_slot && bh.last_valid_slot.is_none_or(|lv| s <= lv)
                });
            }
        }
        MessageStatusHintV1::RecentSlot(hint_slot) => {
            matches.retain(|(loc, _)| u64::from(loc.slot) >= hint_slot);
        }
    }

    let mut occurrences = Vec::with_capacity(matches.len());
    let mut max_slot = catalog_tip_slot;
    for (loc, sig_opt) in matches {
        let slot = u64::from(loc.slot);
        max_slot = max_slot.max(slot);
        let resolved_tx_index = if loc.tx_index == TX_INDEX_OVERFLOW_SENTINEL {
            state
                .resolver
                .resolve_tx_index_by_sig_ordinal(slot, loc.sig_ordinal)
                .ok()
                .flatten()
                .unwrap_or(u32::from(loc.tx_index))
        } else {
            u32::from(loc.tx_index)
        };
        let packed = TxLocator::try_new(slot, resolved_tx_index)
            .ok_or_else(|| ApiError::internal("matched slot/tx_index out of TxLocator range"))?;
        occurrences.push(MessageOccurrenceV1 {
            locator: packed.raw(),
            commitment: COMMITMENT_FINALIZED,
            err_flag: TX_ERR_UNKNOWN,
            signature: if include_sig { sig_opt } else { None },
        });
    }

    let status = if !occurrences.is_empty() {
        MSG_STATUS_FOUND
    } else if let Some(bh) = blockhash_outcome
        && bh.expired
    {
        max_slot = max_slot.max(bh.tip_finalized_slot);
        MSG_STATUS_EXPIRED
    } else {
        if let Some(bh) = blockhash_outcome {
            max_slot = max_slot.max(bh.tip_finalized_slot);
        }
        MSG_STATUS_NOT_FOUND
    };

    Ok(TxStatusExecution {
        response: GetMessageStatusResponseV1 {
            version: WIRE_VERSION_V1,
            status,
            context_slot: max_slot,
            occurrences,
        },
        blockhash_outcome,
    })
}

async fn execute_message_status(
    state: &AppState,
    req: &GetMessageStatusRequestV1,
) -> Result<TxStatusExecution, ApiError> {
    if req.version != WIRE_VERSION_V1 {
        return Err(ApiError::bad_request(format!(
            "unsupported GetTransactionStatusRequestV1 version {}",
            req.version
        )));
    }
    let include_sig = (req.flags & MSG_STATUS_FLAG_INCLUDE_SIGNATURE) != 0;
    let search_history = (req.flags & MSG_STATUS_FLAG_SEARCH_HISTORY) != 0;
    let bh_outcome = match req.hint {
        MessageStatusHintV1::RecentBlockhash(bh) => {
            check_blockhash_outcome(state, bh, search_history).await?
        }
        _ => None,
    };
    let matches =
        resolve_matches_for_hash(state, &req.message_hash, include_sig, search_history).await?;
    let tip = current_tip_slot(state);
    finalize_tx_status_from_matches(state, req, matches, bh_outcome, tip)
}

fn format_message_status_json(_hash: &MessageHash32, exec: &TxStatusExecution) -> Value {
    let resp = &exec.response;
    let occs: Vec<Value> = resp
        .occurrences
        .iter()
        .map(|o| {
            let loc = TxLocator(o.locator);
            let mut m = Map::new();
            m.insert("slot".into(), json!(loc.slot()));
            m.insert("txIndex".into(), json!(loc.tx_index()));
            m.insert(
                "commitment".into(),
                json!(match o.commitment {
                    0 => "processed",
                    1 => "confirmed",
                    _ => "finalized",
                }),
            );
            if o.err_flag == TX_ERR_OK {
                m.insert("err".into(), Value::Bool(false));
            } else if o.err_flag == TX_ERR_FAILED {
                m.insert("err".into(), Value::Bool(true));
            }
            if let Some(sig) = o.signature {
                m.insert(
                    "signature".into(),
                    Value::String(format_signature_bs58(&sig)),
                );
            }
            Value::Object(m)
        })
        .collect();
    let mut obj = Map::new();
    if resp.status == MSG_STATUS_EXPIRED {
        obj.insert("expired".into(), Value::Bool(true));
    }
    if let Some(bh) = exec.blockhash_outcome {
        if bh.valid {
            obj.insert("blockhashValid".into(), Value::Bool(true));
        }
        if let Some(s) = bh.slot {
            obj.insert("blockhashSlot".into(), json!(s));
        }
        if let Some(lv) = bh.last_valid_slot {
            obj.insert("lastValidSlot".into(), json!(lv));
        }
    }
    obj.insert("occurrences".into(), Value::Array(occs));
    Value::Object(obj)
}

async fn get_message_status_http(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(message_hash): Path<String>,
    Query(query): Query<MessageStatusQueryParams>,
) -> Result<Response, ApiError> {
    let (raw_hash, suffix_wincode) = strip_format_suffix(&message_hash);
    let hash = parse_message_hash(raw_hash).map_err(ApiError::bad_request)?;
    let search_history = parse_search_history_scope(query.scope.as_deref())?;
    let req = build_message_status_req(
        hash,
        query.slot,
        query.min_slot,
        query.max_slot,
        query.recent_blockhash.as_deref(),
        query.include_signature.unwrap_or(false),
        search_history,
    )?;
    let exec = execute_message_status(&state, &req).await?;
    let want_wincode =
        suffix_wincode.unwrap_or_else(|| header_wants_wincode(&headers, header::ACCEPT));
    if want_wincode {
        let bytes =
            encode_wincode(&exec.response).map_err(|e| ApiError::internal(e.to_string()))?;
        return Ok(wincode_response(bytes));
    }
    Ok(Json(format_message_status_json(&hash, &exec)).into_response())
}

async fn post_message_status_http(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let req = if header_wants_wincode(&headers, header::CONTENT_TYPE) {
        decode_wincode_bounded::<GetMessageStatusRequestV1>(&body)
            .map_err(|e| ApiError::bad_request(e.to_string()))?
    } else {
        let j: MessageStatusJsonRequest = serde_json::from_slice(&body)
            .map_err(|e| ApiError::bad_request(format!("invalid JSON body: {e}")))?;
        let hash = parse_message_hash(&j.message_hash).map_err(ApiError::bad_request)?;
        let search_history = parse_search_history_scope(j.scope.as_deref())?;
        build_message_status_req(
            hash,
            j.slot,
            j.min_slot,
            j.max_slot,
            j.recent_blockhash.as_deref(),
            j.include_signature.unwrap_or(false),
            search_history,
        )?
    };
    let exec = execute_message_status(&state, &req).await?;
    if header_wants_wincode(&headers, header::ACCEPT) {
        let bytes =
            encode_wincode(&exec.response).map_err(|e| ApiError::internal(e.to_string()))?;
        return Ok(wincode_response(bytes));
    }
    Ok(Json(format_message_status_json(&req.message_hash, &exec)).into_response())
}

fn parse_batch_tx_status_reqs(
    items: &[Value],
    default_slot: Option<u64>,
    default_min_slot: Option<u64>,
    default_max_slot: Option<u64>,
    default_recent_bh: Option<&str>,
    default_include_sig: bool,
    default_search_history: bool,
) -> Result<Vec<GetMessageStatusRequestV1>, ApiError> {
    if items.len() > MAX_BATCH_SIZE {
        return Err(ApiError::bad_request(format!(
            "batch size {} exceeds MAX_BATCH_SIZE ({MAX_BATCH_SIZE})",
            items.len()
        )));
    }
    let mut reqs = Vec::with_capacity(items.len());
    for item in items {
        match item {
            Value::String(s) => {
                let hash = parse_message_hash(s).map_err(ApiError::bad_request)?;
                reqs.push(build_message_status_req(
                    hash,
                    default_slot,
                    default_min_slot,
                    default_max_slot,
                    default_recent_bh,
                    default_include_sig,
                    default_search_history,
                )?);
            }
            Value::Object(obj) => {
                let id_str = obj
                    .get("txid")
                    .or_else(|| obj.get("txId"))
                    .or_else(|| obj.get("messageHash"))
                    .or_else(|| obj.get("message_hash"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        ApiError::bad_request("batch item object requires 'txid' string")
                    })?;
                let hash = parse_message_hash(id_str).map_err(ApiError::bad_request)?;
                let slot = obj.get("slot").and_then(Value::as_u64).or(default_slot);
                let min_slot = obj
                    .get("minSlot")
                    .or_else(|| obj.get("min_slot"))
                    .and_then(Value::as_u64)
                    .or(default_min_slot);
                let max_slot = obj
                    .get("maxSlot")
                    .or_else(|| obj.get("max_slot"))
                    .and_then(Value::as_u64)
                    .or(default_max_slot);
                let recent_bh = obj
                    .get("recentBlockhash")
                    .or_else(|| obj.get("recent_blockhash"))
                    .and_then(Value::as_str)
                    .or(default_recent_bh);
                let include_sig = obj
                    .get("includeSignature")
                    .or_else(|| obj.get("include_signature"))
                    .and_then(Value::as_bool)
                    .unwrap_or(default_include_sig);
                let search_history = match obj.get("scope").and_then(Value::as_str) {
                    Some(sc) => parse_search_history_scope(Some(sc))?,
                    None => default_search_history,
                };
                reqs.push(build_message_status_req(
                    hash,
                    slot,
                    min_slot,
                    max_slot,
                    recent_bh,
                    include_sig,
                    search_history,
                )?);
            }
            _ => {
                return Err(ApiError::bad_request(
                    "each batch item must be a txid string or { txid, recentBlockhash?, slot? } object",
                ));
            }
        }
    }
    Ok(reqs)
}

async fn execute_tx_statuses_batch(
    state: &AppState,
    reqs: &[GetMessageStatusRequestV1],
) -> Result<(u64, Vec<Value>), ApiError> {
    let tip = current_tip_slot(state);
    if reqs.is_empty() {
        return Ok((tip, Vec::new()));
    }
    let any_include_sig = reqs
        .iter()
        .any(|r| (r.flags & MSG_STATUS_FLAG_INCLUDE_SIGNATURE) != 0);
    let any_search_history = reqs
        .iter()
        .any(|r| (r.flags & MSG_STATUS_FLAG_SEARCH_HISTORY) != 0);
    let hashes: Vec<MessageHash32> = reqs.iter().map(|r| r.message_hash).collect();
    let groups = resolve_matches_batch(state, &hashes, any_include_sig, any_search_history).await?;

    let mut context_slot = tip;
    let mut values = Vec::with_capacity(reqs.len());
    for (req, matches) in reqs.iter().zip(groups.into_iter()) {
        let search_history = (req.flags & MSG_STATUS_FLAG_SEARCH_HISTORY) != 0;
        let bh_outcome = match req.hint {
            MessageStatusHintV1::RecentBlockhash(bh) => {
                check_blockhash_outcome(state, bh, search_history).await?
            }
            _ => None,
        };
        let exec = finalize_tx_status_from_matches(state, req, matches, bh_outcome, tip)?;
        context_slot = context_slot.max(exec.response.context_slot);
        values.push(format_message_status_json(&req.message_hash, &exec));
    }
    Ok((context_slot, values))
}

async fn post_tx_statuses_http(
    State(state): State<AppState>,
    Json(req): Json<BatchTxStatusesJsonRequest>,
) -> Result<Json<Value>, ApiError> {
    let search_history = parse_search_history_scope(req.scope.as_deref())?;
    let reqs = parse_batch_tx_status_reqs(
        &req.txids,
        req.slot,
        req.min_slot,
        req.max_slot,
        req.recent_blockhash.as_deref(),
        req.include_signature.unwrap_or(false),
        search_history,
    )?;
    let (context_slot, values) = execute_tx_statuses_batch(&state, &reqs).await?;
    Ok(Json(json!({
        "context": { "slot": context_slot },
        "value": values,
    })))
}

async fn get_recent_blockhashes_bin_http(
    State(state): State<AppState>,
) -> Result<Response, ApiError> {
    let snap = state
        .recent_blockhashes
        .as_ref()
        .map(|r| r.snapshot())
        .unwrap_or_default();
    let bytes = snap
        .to_wincode_bytes()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(wincode_response(bytes))
}

async fn get_recent_blockhashes_json_http(
    State(state): State<AppState>,
) -> Result<Json<Value>, ApiError> {
    let snap = state
        .recent_blockhashes
        .as_ref()
        .map(|r| r.snapshot())
        .unwrap_or_default();
    let rows: Vec<Value> = snap
        .entries
        .iter()
        .map(|(s, bh)| json!({ "slot": s, "blockhash": format_pubkey_bs58(bh) }))
        .collect();
    Ok(Json(json!({
        "version": snap.version,
        "tipSlot": snap.tip_slot,
        "count": rows.len(),
        "entries": rows,
    })))
}

async fn get_recent_blockhashes_http(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if header_wants_wincode(&headers, header::ACCEPT) {
        return get_recent_blockhashes_bin_http(State(state)).await;
    }
    Ok(get_recent_blockhashes_json_http(State(state))
        .await?
        .into_response())
}

async fn get_blockhash_http(
    State(state): State<AppState>,
    Path(bh_str): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let bh = parse_blockhash_str(&bh_str).map_err(ApiError::bad_request)?;
    if state.blockhash_index.is_none() && state.recent_blockhashes.is_none() {
        return Err(ApiError::bad_request(
            "blockhash lookup not configured (start server with --shred-root, --archive-root, or --blockhash-index)",
        ));
    }
    let tip = current_tip_slot(&state);
    match check_blockhash_outcome(&state, bh, true).await? {
        Some(outcome) if outcome.slot.is_some() => Ok(Json(json!({
            "found": true,
            "blockhash": format_pubkey_bs58(&bh),
            "slot": outcome.slot,
            "lastValidSlot": outcome.last_valid_slot,
            "expired": outcome.expired,
            "valid": outcome.valid,
            "tipSlot": outcome.tip_finalized_slot,
        }))),
        Some(outcome) => Ok(Json(json!({
            "found": false,
            "blockhash": format_pubkey_bs58(&bh),
            "expired": outcome.expired,
            "valid": outcome.valid,
            "tipSlot": outcome.tip_finalized_slot,
        }))),
        None => Ok(Json(json!({
            "found": false,
            "blockhash": format_pubkey_bs58(&bh),
            "tipSlot": tip,
        }))),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AddressTxsJsonParams {
    #[serde(default)]
    pubkey: Option<String>,
    #[serde(default, alias = "pda_scope")]
    pda_scope: Option<String>,
    #[serde(default)]
    programs: Option<Vec<String>>,
    #[serde(default)]
    accounts: Option<Vec<String>>,
    #[serde(default)]
    direction: Option<String>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default, alias = "until_cursor")]
    until_cursor: Option<String>,
    #[serde(default, alias = "max_slots")]
    max_slots: Option<u32>,
    #[serde(default, alias = "max_inline_offsets")]
    max_inline_offsets: Option<u32>,
    #[serde(default, alias = "include_status_bitmap")]
    include_status_bitmap: Option<bool>,
    #[serde(default, alias = "include_block_times")]
    include_block_times: Option<bool>,
    #[serde(default)]
    encoding: Option<String>,
    #[serde(default, alias = "transaction_details")]
    transaction_details: Option<String>,
}

fn build_address_txs_req(
    pubkey: Pubkey32,
    params: &AddressTxsJsonParams,
) -> Result<GetTransactionsForAddressRequestV1, ApiError> {
    if let Some(details) = params.transaction_details.as_deref()
        && !matches!(details, "locators" | "ids" | "signatures")
    {
        return Err(ApiError::bad_request(format!(
            "unsupported transactionDetails '{details}'; expected 'locators' or 'ids'"
        )));
    }
    let pda_scope = match params.pda_scope.as_deref().unwrap_or("none") {
        "none" => PdaScopeV1::None,
        "all" => PdaScopeV1::All,
        "by_programs" | "byPrograms" => {
            let list = params.programs.as_deref().unwrap_or(&[]);
            let mut progs = Vec::with_capacity(list.len());
            for s in list {
                progs.push(parse_pubkey_bs58(s).map_err(ApiError::bad_request)?);
            }
            PdaScopeV1::ByPrograms(progs)
        }
        "explicit_accounts" | "explicitAccounts" => {
            let list = params.accounts.as_deref().unwrap_or(&[]);
            let mut accts = Vec::with_capacity(list.len());
            for s in list {
                accts.push(parse_pubkey_bs58(s).map_err(ApiError::bad_request)?);
            }
            PdaScopeV1::ExplicitAccounts(accts)
        }
        other => {
            return Err(ApiError::bad_request(format!(
                "unsupported pda_scope '{other}'; expected none, all, by_programs, or explicit_accounts"
            )));
        }
    };
    let descending = match params.direction.as_deref().unwrap_or("desc") {
        "desc" | "descending" => true,
        "asc" | "ascending" => false,
        other => {
            return Err(ApiError::bad_request(format!(
                "unsupported direction '{other}'; expected 'desc' or 'asc'"
            )));
        }
    };
    let cursor = match params.cursor.as_deref() {
        Some(s) if !s.is_empty() => parse_tx_locator(s).map_err(ApiError::bad_request)?.raw(),
        _ => 0,
    };
    let until_cursor = match params.until_cursor.as_deref() {
        Some(s) if !s.is_empty() => parse_tx_locator(s).map_err(ApiError::bad_request)?.raw(),
        _ => 0,
    };
    let mut flags = 0u8;
    if descending {
        flags |= REQ_FLAG_DESCENDING;
    }
    if params.include_status_bitmap.unwrap_or(true) {
        flags |= REQ_FLAG_INCLUDE_STATUS_BITMAP;
    }
    if params.include_block_times.unwrap_or(false) {
        flags |= REQ_FLAG_INCLUDE_BLOCK_TIMES;
    }
    Ok(GetTransactionsForAddressRequestV1 {
        version: WIRE_VERSION_V1,
        flags,
        pubkey,
        pda_scope,
        cursor,
        until_cursor,
        max_slots: params.max_slots.unwrap_or(1_000),
        max_inline_offsets: params.max_inline_offsets.unwrap_or(8),
    })
}

async fn execute_address_txs(
    state: &AppState,
    req: GetTransactionsForAddressRequestV1,
) -> Result<AddressTxPageV1, ApiError> {
    let Some(store) = state.address_index.clone() else {
        return Err(ApiError::bad_request(
            "address index not configured (start server with --address-epochs-dir, --address-shard, or --sample-block)",
        ));
    };
    tokio::task::spawn_blocking(move || store.query_address_page(&req))
        .await
        .map_err(|e| ApiError::internal(format!("join error: {e}")))?
        .map_err(|e| ApiError::bad_request(e.to_string()))
}

async fn get_address_txs_bin_http(
    State(state): State<AppState>,
    Path(pubkey_str): Path<String>,
    Query(query): Query<AddressTxsJsonParams>,
) -> Result<Response, ApiError> {
    let pubkey = parse_pubkey_bs58(&pubkey_str).map_err(ApiError::bad_request)?;
    let req = build_address_txs_req(pubkey, &query)?;
    let page = execute_address_txs(&state, req).await?;
    let bytes = page
        .to_wincode_bytes()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(wincode_response(bytes))
}

async fn get_address_txs_json_http(
    State(state): State<AppState>,
    Path(pubkey_str): Path<String>,
    Query(query): Query<AddressTxsJsonParams>,
) -> Result<Response, ApiError> {
    let pubkey = parse_pubkey_bs58(&pubkey_str).map_err(ApiError::bad_request)?;
    let req = build_address_txs_req(pubkey, &query)?;
    let page = execute_address_txs(&state, req).await?;
    let bytes = page.to_json_bytes().map_err(ApiError::internal)?;
    Ok(raw_json_response(bytes))
}

async fn get_address_txs_http(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(pubkey_str): Path<String>,
    Query(query): Query<AddressTxsJsonParams>,
) -> Result<Response, ApiError> {
    let pubkey = parse_pubkey_bs58(&pubkey_str).map_err(ApiError::bad_request)?;
    let req = build_address_txs_req(pubkey, &query)?;
    let page = execute_address_txs(&state, req).await?;
    if header_wants_wincode(&headers, header::ACCEPT) {
        let bytes = page
            .to_wincode_bytes()
            .map_err(|e| ApiError::internal(e.to_string()))?;
        return Ok(wincode_response(bytes));
    }
    let bytes = page.to_json_bytes().map_err(ApiError::internal)?;
    Ok(raw_json_response(bytes))
}

async fn post_address_txs_http(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let req = if header_wants_wincode(&headers, header::CONTENT_TYPE) {
        decode_wincode_bounded::<GetTransactionsForAddressRequestV1>(&body)
            .map_err(|e| ApiError::bad_request(e.to_string()))?
    } else {
        let j: AddressTxsJsonParams = serde_json::from_slice(&body)
            .map_err(|e| ApiError::bad_request(format!("invalid JSON body: {e}")))?;
        let pk_str = j
            .pubkey
            .as_deref()
            .ok_or_else(|| ApiError::bad_request("missing required 'pubkey' field"))?;
        let pubkey = parse_pubkey_bs58(pk_str).map_err(ApiError::bad_request)?;
        build_address_txs_req(pubkey, &j)?
    };
    let page = execute_address_txs(&state, req).await?;
    if header_wants_wincode(&headers, header::ACCEPT) {
        let bytes = page
            .to_wincode_bytes()
            .map_err(|e| ApiError::internal(e.to_string()))?;
        return Ok(wincode_response(bytes));
    }
    let bytes = page.to_json_bytes().map_err(ApiError::internal)?;
    Ok(raw_json_response(bytes))
}

async fn get_address_related_http(
    State(state): State<AppState>,
    Path(pubkey_str): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let wallet = parse_pubkey_bs58(&pubkey_str).map_err(ApiError::bad_request)?;
    let Some(store) = state.address_index.clone() else {
        return Err(ApiError::bad_request(
            "address index not configured (start server with --address-epochs-dir, --address-shard, or --sample-block)",
        ));
    };
    let pdas = tokio::task::spawn_blocking(move || store.related_accounts_for_wallet(&wallet))
        .await
        .map_err(|e| ApiError::internal(format!("join error: {e}")))?
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let rows: Vec<Value> = pdas
        .iter()
        .map(|r| {
            json!({
                "address": format_pubkey_bs58(&r.pda),
                "ownerProgram": format_pubkey_bs58(&r.owner_program),
                "kind": relation_kind_name(r.relation_kind),
                "firstSlot": r.first_slot,
                "lastSlot": r.last_slot,
            })
        })
        .collect();
    Ok(Json(json!({
        "wallet": format_pubkey_bs58(&wallet),
        "count": rows.len(),
        "relatedAccounts": rows,
    })))
}

#[derive(Debug, Deserialize)]
struct BlockTxsQueryParams {
    account: String,
    #[serde(default)]
    encoding: Option<String>,
    #[serde(default)]
    max_supported_transaction_version: Option<u8>,
}

async fn get_block_txs_http(
    State(state): State<AppState>,
    Path(slot): Path<u64>,
    Query(query): Query<BlockTxsQueryParams>,
) -> Result<Json<Value>, ApiError> {
    let account = parse_pubkey_bs58(&query.account).map_err(ApiError::bad_request)?;
    let encoding = match query.encoding.as_deref() {
        Some(s) => TransactionEncoding::parse(s).map_err(ApiError::bad_request)?,
        None => TransactionEncoding::Json,
    };
    let opts = GetTransactionOptions {
        encoding,
        max_supported_transaction_version: query.max_supported_transaction_version,
        hash_algo: state.message_hash_algo,
    };
    let txs = state
        .resolver
        .resolve_slot_for_account(slot, &account, opts)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let rows: Vec<Value> = txs
        .into_iter()
        .map(|t| {
            let tx_index = t.tx_index;
            json!({
                "txIndex": tx_index,
                "transaction": t.into_solana_rpc_value(),
            })
        })
        .collect();
    Ok(Json(json!({
        "slot": slot,
        "account": format_pubkey_bs58(&account),
        "count": rows.len(),
        "transactions": rows,
    })))
}

fn format_signature_matches_json(
    hash: &MessageHash32,
    matches: &[(FullTxLocation, Signature64)],
    include_found: bool,
) -> Value {
    let Some(&(first_loc, first_sig)) = matches.first() else {
        if include_found {
            return json!({
                "found": false,
                "txid": format_txid_hex(hash),
                "match_count": 0,
                "distinct_signatures": 0,
                "matches": [],
            });
        }
        return Value::Null;
    };

    let distinct_sigs: HashSet<Signature64> = matches.iter().map(|&(_, sig)| sig).collect();
    let match_rows: Vec<Value> = matches
        .iter()
        .map(|&(loc, sig)| {
            json!({
                "signature": format_signature_bs58(&sig),
                "epoch": loc.epoch(),
                "slot": loc.slot,
                "slot_offset": loc.tx_index,
                "txIndex": loc.tx_index,
                "sig_ordinal": loc.sig_ordinal,
                "sig_byte_offset": loc.sig_byte_offset(),
            })
        })
        .collect();

    let mut obj = Map::new();
    if include_found {
        obj.insert("found".into(), Value::Bool(true));
    }
    obj.insert("txid".into(), Value::String(format_txid_hex(hash)));
    obj.insert(
        "signature".into(),
        Value::String(format_signature_bs58(&first_sig)),
    );
    obj.insert("epoch".into(), json!(first_loc.epoch()));
    obj.insert("slot".into(), json!(first_loc.slot));
    obj.insert("slot_offset".into(), json!(first_loc.tx_index));
    obj.insert("txIndex".into(), json!(first_loc.tx_index));
    obj.insert("sig_ordinal".into(), json!(first_loc.sig_ordinal));
    obj.insert("sig_byte_offset".into(), json!(first_loc.sig_byte_offset()));
    obj.insert("match_count".into(), json!(matches.len()));
    obj.insert("distinct_signatures".into(), json!(distinct_sigs.len()));
    obj.insert("matches".into(), Value::Array(match_rows));
    Value::Object(obj)
}

async fn get_signature_http(
    State(state): State<AppState>,
    Path(message_hash): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let hash = parse_message_hash(&message_hash).map_err(ApiError::bad_request)?;
    let matches = resolve_signatures_for_hash(&state, &hash).await?;
    Ok(Json(format_signature_matches_json(&hash, &matches, true)))
}

#[derive(Debug, Deserialize)]
pub struct BatchSignaturesRequest {
    #[serde(alias = "txids")]
    pub message_hashes: Vec<String>,
}

async fn post_signatures_http(
    State(state): State<AppState>,
    Json(req): Json<BatchSignaturesRequest>,
) -> Result<Json<Value>, ApiError> {
    if req.message_hashes.len() > MAX_BATCH_SIZE {
        return Err(ApiError::bad_request(format!(
            "batch size {} exceeds MAX_BATCH_SIZE ({MAX_BATCH_SIZE})",
            req.message_hashes.len()
        )));
    }
    if req.message_hashes.is_empty() {
        return Ok(Json(json!({
            "count": 0,
            "found": 0,
            "results": [],
        })));
    }
    let mut hashes = Vec::with_capacity(req.message_hashes.len());
    for raw in &req.message_hashes {
        hashes.push(parse_message_hash(raw).map_err(ApiError::bad_request)?);
    }
    let groups = resolve_signatures_batch(&state, &hashes).await?;
    let mut found = 0usize;
    let mut results = Vec::with_capacity(hashes.len());
    for (hash, matches) in hashes.iter().zip(groups.iter()) {
        if !matches.is_empty() {
            found += 1;
        }
        results.push(format_signature_matches_json(hash, matches, true));
    }
    Ok(Json(json!({
        "count": results.len(),
        "found": found,
        "results": results,
    })))
}

async fn get_message_hash_http(
    State(state): State<AppState>,
    Path(signature): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let sig = parse_signature(&signature).map_err(ApiError::bad_request)?;
    match resolve_hash_for_signature(&state, &sig).await? {
        Some((hash, loc)) => Ok(Json(json!({
            "found": true,
            "signature": format_signature_bs58(&sig),
            "txid": format_txid_hex(&hash),
            "slot": loc.slot,
            "txIndex": loc.tx_index,
        }))),
        None => Ok(Json(json!({
            "found": false,
            "signature": format_signature_bs58(&sig),
        }))),
    }
}

#[derive(Debug, Deserialize)]
pub struct IngestItemDto {
    pub signature: String,
    #[serde(default)]
    pub message_hash: Option<String>,
    pub slot: u32,
    pub tx_index: u16,
    #[serde(default)]
    pub sig_ordinal: u32,
}

#[derive(Debug, Deserialize)]
pub struct IngestBatchRequest {
    pub entries: Vec<IngestItemDto>,
}

#[derive(Debug, Serialize)]
pub struct IngestBatchResponse {
    pub ingested_signatures: usize,
    pub ingested_message_hashes: usize,
    pub ingested_live_tail: usize,
}

async fn post_ingest(
    State(state): State<AppState>,
    Json(req): Json<IngestBatchRequest>,
) -> Result<Json<IngestBatchResponse>, ApiError> {
    let has_sig_index = state.sig_index.is_some();
    let has_msg_index = state.msg_index.is_some();
    let has_live_tail = state.live_tail.is_some();

    let mut sig_entries = if has_sig_index {
        Vec::with_capacity(req.entries.len())
    } else {
        Vec::new()
    };
    let mut msg_entries = Vec::new();
    let mut live_entries = Vec::new();
    for item in &req.entries {
        let sig = parse_signature(&item.signature).map_err(ApiError::bad_request)?;
        if has_sig_index {
            sig_entries.push(IndexEntry::from_signature(&sig, item.slot, item.tx_index));
        }
        if let Some(mh_str) = &item.message_hash {
            let mh = parse_message_hash(mh_str).map_err(ApiError::bad_request)?;
            if has_msg_index {
                msg_entries.push(IndexEntry::from_message_hash(&mh, item.slot, item.tx_index));
            }
            if has_live_tail {
                live_entries.push(LiveSignatureEntry {
                    message_hash: mh,
                    signature: sig,
                    location: FullTxLocation {
                        slot: item.slot,
                        tx_index: item.tx_index,
                        sig_ordinal: item.sig_ordinal,
                    },
                });
            }
        }
    }

    let sig_count = sig_entries.len();
    let msg_count = msg_entries.len();
    let live_inserted = tokio::task::spawn_blocking(move || {
        if let Some(sig_idx) = &state.sig_index
            && !sig_entries.is_empty()
        {
            sig_idx
                .write()
                .map_err(|_| ApiError::internal("sig_index lock poisoned"))?
                .insert_batch(&sig_entries)
                .map_err(|e| ApiError::internal(e.to_string()))?;
        }
        if let Some(msg_idx) = &state.msg_index
            && !msg_entries.is_empty()
        {
            msg_idx
                .write()
                .map_err(|_| ApiError::internal("msg_index lock poisoned"))?
                .insert_batch(&msg_entries)
                .map_err(|e| ApiError::internal(e.to_string()))?;
        }
        let live_inserted = if let Some(live) = &state.live_tail
            && !live_entries.is_empty()
        {
            live.insert_batch(&live_entries)
                .map_err(|e| ApiError::internal(e.to_string()))?
        } else {
            0
        };
        Ok::<_, ApiError>(live_inserted)
    })
    .await
    .map_err(|e| ApiError::internal(format!("join error: {e}")))??;

    Ok(Json(IngestBatchResponse {
        ingested_signatures: if has_sig_index { sig_count } else { 0 },
        ingested_message_hashes: if has_msg_index { msg_count } else { 0 },
        ingested_live_tail: live_inserted,
    }))
}

async fn post_flush(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    tokio::task::spawn_blocking(move || {
        let sig_flushed = match &state.sig_index {
            Some(idx) => Some(
                idx.write()
                    .map_err(|_| ApiError::internal("sig_index lock poisoned"))?
                    .flush_l0()
                    .map_err(|e| ApiError::internal(e.to_string()))?,
            ),
            None => None,
        };
        let msg_flushed = match &state.msg_index {
            Some(idx) => Some(
                idx.write()
                    .map_err(|_| ApiError::internal("msg_index lock poisoned"))?
                    .flush_l0()
                    .map_err(|e| ApiError::internal(e.to_string()))?,
            ),
            None => None,
        };
        Ok::<_, ApiError>(json!({
            "sig_flushed": sig_flushed,
            "msg_flushed": msg_flushed,
        }))
    })
    .await
    .map_err(|e| ApiError::internal(format!("join error: {e}")))?
    .map(Json)
}

async fn post_compact(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    tokio::task::spawn_blocking(move || {
        if let Some(idx) = &state.sig_index {
            idx.write()
                .map_err(|_| ApiError::internal("sig_index lock poisoned"))?
                .compact()
                .map_err(|e| ApiError::internal(e.to_string()))?;
        }
        if let Some(idx) = &state.msg_index {
            idx.write()
                .map_err(|_| ApiError::internal("msg_index lock poisoned"))?
                .compact()
                .map_err(|e| ApiError::internal(e.to_string()))?;
        }
        Ok::<_, ApiError>(json!({ "status": "compacted" }))
    })
    .await
    .map_err(|e| ApiError::internal(format!("join error: {e}")))?
    .map(Json)
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Value,
    method: String,
    #[serde(default)]
    params: Value,
}

fn rpc_raw_result(id: &Value, result_json: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(48 + result_json.len());
    out.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":");
    let _ = serde_json::to_writer(&mut out, id);
    out.extend_from_slice(b",\"result\":");
    out.extend_from_slice(result_json);
    out.push(b'}');
    out
}

async fn post_json_rpc(State(state): State<AppState>, Json(payload): Json<Value>) -> Response {
    match payload {
        Value::Object(_) => raw_json_response(handle_single_json_rpc_bytes(&state, payload).await),
        Value::Array(items) => {
            if items.is_empty() {
                return rpc_error(Value::Null, -32600, "JSON-RPC batch must not be empty")
                    .into_response();
            }
            if items.len() > MAX_BATCH_SIZE {
                return rpc_error(
                    Value::Null,
                    -32600,
                    &format!(
                        "JSON-RPC batch size {} exceeds MAX_BATCH_SIZE ({MAX_BATCH_SIZE})",
                        items.len()
                    ),
                )
                .into_response();
            }
            let mut out = Vec::with_capacity(items.len() * 256);
            out.push(b'[');
            for (i, item) in items.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                let resp_bytes = handle_single_json_rpc_bytes(&state, item).await;
                out.extend_from_slice(&resp_bytes);
            }
            out.push(b']');
            raw_json_response(out)
        }
        _ => rpc_error(Value::Null, -32600, "Invalid Request").into_response(),
    }
}

async fn handle_single_json_rpc_bytes(state: &AppState, raw: Value) -> Vec<u8> {
    // Fast zero-AST direct byte path for hot locator / address-page methods.
    if let Some(method) = raw.get("method").and_then(Value::as_str) {
        match method {
            "getTransaction" => {
                let id = raw.get("id").cloned().unwrap_or(Value::Null);
                if let Some(params) = raw.get("params").and_then(Value::as_array)
                    && let Some(Ok(locator)) = params.first().map(parse_json_tx_locator)
                {
                    let opts = match parse_rpc_tx_options(params.get(1), state.message_hash_algo) {
                        Ok(o) => o,
                        Err(msg) => {
                            return serde_json::to_vec(&rpc_error(id, -32602, &msg).0)
                                .unwrap_or_default();
                        }
                    };
                    return match state
                        .resolver
                        .resolve_by_locator_json_bytes(locator, opts)
                        .await
                    {
                        Ok(Some(bytes)) => rpc_raw_result(&id, &bytes),
                        Ok(None) => rpc_raw_result(&id, b"null"),
                        Err(err) => serde_json::to_vec(&rpc_error(id, -32000, &err.to_string()).0)
                            .unwrap_or_default(),
                    };
                }
            }
            "getTransactions" => {
                let id = raw.get("id").cloned().unwrap_or(Value::Null);
                let params = raw
                    .get("params")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let (locators, opts) = if let Some(b64) = params
                    .first()
                    .and_then(|v| v.get("wincodeBase64"))
                    .and_then(|v| v.as_str())
                {
                    let bytes = match BASE64.decode(b64) {
                        Ok(b) => b,
                        Err(e) => {
                            return serde_json::to_vec(
                                &rpc_error(id, -32602, &format!("invalid base64: {e}")).0,
                            )
                            .unwrap_or_default();
                        }
                    };
                    let wreq = match GetTransactionsRequestV1::from_wincode_bytes(&bytes) {
                        Ok(r) => r,
                        Err(e) => {
                            return serde_json::to_vec(&rpc_error(id, -32602, &e.to_string()).0)
                                .unwrap_or_default();
                        }
                    };
                    let locs = match wreq.decode_locators(MAX_BATCH_SIZE) {
                        Ok(l) => l,
                        Err(msg) => {
                            return serde_json::to_vec(&rpc_error(id, -32602, &msg).0)
                                .unwrap_or_default();
                        }
                    };
                    (
                        locs,
                        tx_opts_from_wincode_flags(wreq.flags, state.message_hash_algo),
                    )
                } else {
                    let Some(arr) = params.first().and_then(|v| v.as_array()) else {
                        return serde_json::to_vec(
                            &rpc_error(
                                id,
                                -32602,
                                "params[0] must be an array of '<slot>.<tx_index>' locators or { wincodeBase64 }",
                            )
                            .0,
                        )
                        .unwrap_or_default();
                    };
                    if arr.len() > MAX_BATCH_SIZE {
                        return serde_json::to_vec(
                            &rpc_error(
                                id,
                                -32602,
                                &format!(
                                    "batch size {} exceeds MAX_BATCH_SIZE ({MAX_BATCH_SIZE})",
                                    arr.len()
                                ),
                            )
                            .0,
                        )
                        .unwrap_or_default();
                    }
                    let mut locs = Vec::with_capacity(arr.len());
                    for item in arr {
                        match parse_json_tx_locator(item) {
                            Ok(l) => locs.push(l),
                            Err(msg) => {
                                return serde_json::to_vec(&rpc_error(id, -32602, &msg).0)
                                    .unwrap_or_default();
                            }
                        }
                    }
                    let opts = match parse_rpc_tx_options(params.get(1), state.message_hash_algo) {
                        Ok(o) => o,
                        Err(msg) => {
                            return serde_json::to_vec(&rpc_error(id, -32602, &msg).0)
                                .unwrap_or_default();
                        }
                    };
                    (locs, opts)
                };
                return match state
                    .resolver
                    .resolve_batch_by_locators_json_bytes(&locators, opts)
                    .await
                {
                    Ok(batch) => {
                        let mut out = Vec::with_capacity(64 + batch.buf.len() + locators.len() * 6);
                        out.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":");
                        let _ = serde_json::to_writer(&mut out, &id);
                        out.extend_from_slice(b",\"result\":[");
                        for i in 0..locators.len() {
                            if i > 0 {
                                out.push(b',');
                            }
                            match batch.slice(i) {
                                Some(b) => out.extend_from_slice(b),
                                None => out.extend_from_slice(b"null"),
                            }
                        }
                        out.extend_from_slice(b"]}");
                        out
                    }
                    Err(err) => serde_json::to_vec(&rpc_error(id, -32000, &err.to_string()).0)
                        .unwrap_or_default(),
                };
            }
            "getTransactionsForAddress" => {
                let id = raw.get("id").cloned().unwrap_or(Value::Null);
                let params = raw
                    .get("params")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let Some(pk_str) = params.first().and_then(|v| v.as_str()) else {
                    return serde_json::to_vec(
                        &rpc_error(id, -32602, "params[0] must be a base58 pubkey string").0,
                    )
                    .unwrap_or_default();
                };
                let pubkey = match parse_pubkey_bs58(pk_str) {
                    Ok(pk) => pk,
                    Err(msg) => {
                        return serde_json::to_vec(&rpc_error(id, -32602, &msg).0)
                            .unwrap_or_default();
                    }
                };
                let cfg: AddressTxsJsonParams = match params.get(1) {
                    Some(v) if !v.is_null() => match AddressTxsJsonParams::deserialize(v) {
                        Ok(c) => c,
                        Err(e) => {
                            return serde_json::to_vec(
                                &rpc_error(id, -32602, &format!("invalid config: {e}")).0,
                            )
                            .unwrap_or_default();
                        }
                    },
                    _ => AddressTxsJsonParams::default(),
                };
                if cfg.encoding.as_deref() != Some("wincodeBase64") {
                    let areq = match build_address_txs_req(pubkey, &cfg) {
                        Ok(r) => r,
                        Err(e) => {
                            return serde_json::to_vec(&rpc_error(id, -32602, &e.message).0)
                                .unwrap_or_default();
                        }
                    };
                    return match execute_address_txs(state, areq).await {
                        Ok(page) => match page.to_json_bytes() {
                            Ok(bytes) => rpc_raw_result(&id, &bytes),
                            Err(msg) => serde_json::to_vec(&rpc_error(id, -32000, &msg).0)
                                .unwrap_or_default(),
                        },
                        Err(err) => serde_json::to_vec(&rpc_error(id, -32000, &err.message).0)
                            .unwrap_or_default(),
                    };
                }
            }
            _ => {}
        }
    }
    let Json(val) = handle_single_json_rpc(state, raw).await;
    serde_json::to_vec(&val).unwrap_or_default()
}

async fn handle_single_json_rpc(state: &AppState, raw: Value) -> Json<Value> {
    let req: JsonRpcRequest = match serde_json::from_value(raw) {
        Ok(r) => r,
        Err(_) => return rpc_error(Value::Null, -32600, "Invalid Request"),
    };
    let params = req.params.as_array().cloned().unwrap_or_default();
    match req.method.as_str() {
        "getTransaction" => {
            let opts = match parse_rpc_tx_options(params.get(1), state.message_hash_algo) {
                Ok(o) => o,
                Err(msg) => return rpc_error(req.id, -32602, &msg),
            };
            // Direct canonical locator path: `[slot, txIndex]`, `{ slot, txIndex }`, or `"slot.tx_index"`.
            let direct_locator = params.first().and_then(|v| parse_json_tx_locator(v).ok());
            if let Some(locator) = direct_locator {
                return match state.resolver.resolve_by_locator(locator, opts).await {
                    Ok(Some(tx)) => Json(json!({
                        "jsonrpc": "2.0",
                        "id": req.id,
                        "result": tx.into_solana_rpc_value(),
                    })),
                    Ok(None) => Json(json!({
                        "jsonrpc": "2.0",
                        "id": req.id,
                        "result": Value::Null,
                    })),
                    Err(err) => rpc_error(req.id, -32000, &err.to_string()),
                };
            }
            let Some(id_str) = params.first().and_then(|v| v.as_str()) else {
                return rpc_error(
                    req.id,
                    -32602,
                    "params[0] must be signature, message_hash, or '<slot>.<tx_index>' locator",
                );
            };
            let tx_id = match parse_tx_id(id_str) {
                Ok(v) => v,
                Err(msg) => return rpc_error(req.id, -32602, &msg),
            };
            match resolve_transaction(state, tx_id, opts).await {
                Ok(Some(tx)) => Json(json!({
                    "jsonrpc": "2.0",
                    "id": req.id,
                    "result": tx.into_solana_rpc_value(),
                })),
                Ok(None) => Json(json!({
                    "jsonrpc": "2.0",
                    "id": req.id,
                    "result": Value::Null,
                })),
                Err(err) => rpc_error(req.id, -32000, &err.message),
            }
        }
        "getTransactions" => {
            let (locators, opts) = if let Some(b64) = params
                .first()
                .and_then(|v| v.get("wincodeBase64"))
                .and_then(|v| v.as_str())
            {
                let bytes = match BASE64.decode(b64) {
                    Ok(b) => b,
                    Err(e) => return rpc_error(req.id, -32602, &format!("invalid base64: {e}")),
                };
                let wreq = match GetTransactionsRequestV1::from_wincode_bytes(&bytes) {
                    Ok(r) => r,
                    Err(e) => return rpc_error(req.id, -32602, &e.to_string()),
                };
                let locs = match wreq.decode_locators(MAX_BATCH_SIZE) {
                    Ok(l) => l,
                    Err(msg) => return rpc_error(req.id, -32602, &msg),
                };
                (
                    locs,
                    tx_opts_from_wincode_flags(wreq.flags, state.message_hash_algo),
                )
            } else {
                let Some(arr) = params.first().and_then(|v| v.as_array()) else {
                    return rpc_error(
                        req.id,
                        -32602,
                        "params[0] must be an array of '<slot>.<tx_index>' locators or { wincodeBase64 }",
                    );
                };
                if arr.len() > MAX_BATCH_SIZE {
                    return rpc_error(
                        req.id,
                        -32602,
                        &format!(
                            "batch size {} exceeds MAX_BATCH_SIZE ({MAX_BATCH_SIZE})",
                            arr.len()
                        ),
                    );
                }
                let mut locs = Vec::with_capacity(arr.len());
                for item in arr {
                    match parse_json_tx_locator(item) {
                        Ok(l) => locs.push(l),
                        Err(msg) => return rpc_error(req.id, -32602, &msg),
                    }
                }
                let opts = match parse_rpc_tx_options(params.get(1), state.message_hash_algo) {
                    Ok(o) => o,
                    Err(msg) => return rpc_error(req.id, -32602, &msg),
                };
                (locs, opts)
            };
            match state
                .resolver
                .resolve_batch_by_locators(&locators, opts)
                .await
            {
                Ok(hits) => {
                    let rows: Vec<Value> = hits
                        .into_iter()
                        .map(|(_, tx_opt)| {
                            tx_opt
                                .map(|t| t.into_solana_rpc_value())
                                .unwrap_or(Value::Null)
                        })
                        .collect();
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": req.id,
                        "result": rows,
                    }))
                }
                Err(err) => rpc_error(req.id, -32000, &err.to_string()),
            }
        }
        "getTransactionStatus" | "getMessageStatus" => {
            let Some(hash_str) = params.first().and_then(|v| v.as_str()) else {
                return rpc_error(req.id, -32602, "params[0] must be a txid string");
            };
            let hash = match parse_message_hash(hash_str) {
                Ok(h) => h,
                Err(msg) => return rpc_error(req.id, -32602, &msg),
            };
            let cfg = params.get(1).and_then(|v| v.as_object());
            let slot = cfg.and_then(|o| o.get("slot")).and_then(|v| v.as_u64());
            let min_slot = cfg
                .and_then(|o| o.get("minSlot").or_else(|| o.get("min_slot")))
                .and_then(|v| v.as_u64());
            let max_slot = cfg
                .and_then(|o| o.get("maxSlot").or_else(|| o.get("max_slot")))
                .and_then(|v| v.as_u64());
            let recent_bh = cfg
                .and_then(|o| {
                    o.get("recentBlockhash")
                        .or_else(|| o.get("recent_blockhash"))
                })
                .and_then(|v| v.as_str());
            let include_sig = cfg
                .and_then(|o| {
                    o.get("includeSignature")
                        .or_else(|| o.get("include_signature"))
                })
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let search_history = match parse_search_history_scope(
                cfg.and_then(|o| o.get("scope")).and_then(|v| v.as_str()),
            ) {
                Ok(v) => v,
                Err(e) => return rpc_error(req.id, -32602, &e.message),
            };
            let mreq = match build_message_status_req(
                hash,
                slot,
                min_slot,
                max_slot,
                recent_bh,
                include_sig,
                search_history,
            ) {
                Ok(r) => r,
                Err(e) => return rpc_error(req.id, -32602, &e.message),
            };
            match execute_message_status(state, &mreq).await {
                Ok(exec) => Json(json!({
                    "jsonrpc": "2.0",
                    "id": req.id,
                    "result": format_message_status_json(&hash, &exec),
                })),
                Err(err) => rpc_error(req.id, -32000, &err.message),
            }
        }
        "getTransactionStatuses" => {
            let Some(items) = params.first().and_then(|v| v.as_array()) else {
                return rpc_error(
                    req.id,
                    -32602,
                    "params[0] must be an array of txid strings or { txid, recentBlockhash? } objects",
                );
            };
            let cfg = params.get(1).and_then(|v| v.as_object());
            let slot = cfg.and_then(|o| o.get("slot")).and_then(|v| v.as_u64());
            let min_slot = cfg
                .and_then(|o| o.get("minSlot").or_else(|| o.get("min_slot")))
                .and_then(|v| v.as_u64());
            let max_slot = cfg
                .and_then(|o| o.get("maxSlot").or_else(|| o.get("max_slot")))
                .and_then(|v| v.as_u64());
            let recent_bh = cfg
                .and_then(|o| {
                    o.get("recentBlockhash")
                        .or_else(|| o.get("recent_blockhash"))
                })
                .and_then(|v| v.as_str());
            let include_sig = cfg
                .and_then(|o| {
                    o.get("includeSignature")
                        .or_else(|| o.get("include_signature"))
                })
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let search_history = match parse_search_history_scope(
                cfg.and_then(|o| o.get("scope")).and_then(|v| v.as_str()),
            ) {
                Ok(v) => v,
                Err(e) => return rpc_error(req.id, -32602, &e.message),
            };
            let reqs = match parse_batch_tx_status_reqs(
                items,
                slot,
                min_slot,
                max_slot,
                recent_bh,
                include_sig,
                search_history,
            ) {
                Ok(r) => r,
                Err(e) => return rpc_error(req.id, -32602, &e.message),
            };
            match execute_tx_statuses_batch(state, &reqs).await {
                Ok((context_slot, values)) => Json(json!({
                    "jsonrpc": "2.0",
                    "id": req.id,
                    "result": {
                        "context": { "slot": context_slot },
                        "value": values,
                    }
                })),
                Err(err) => rpc_error(req.id, -32000, &err.message),
            }
        }
        "getBlockhashStatus" => {
            let Some(bh_str) = params.first().and_then(|v| v.as_str()) else {
                return rpc_error(req.id, -32602, "params[0] must be a blockhash string");
            };
            let bh = match parse_blockhash_str(bh_str) {
                Ok(b) => b,
                Err(msg) => return rpc_error(req.id, -32602, &msg),
            };
            if state.blockhash_index.is_none() && state.recent_blockhashes.is_none() {
                return rpc_error(
                    req.id,
                    -32000,
                    "blockhash lookup not configured (start server with --shred-root, --archive-root, or --blockhash-index)",
                );
            }
            match check_blockhash_outcome(state, bh, true).await {
                Ok(Some(loc)) if loc.slot.is_some() => Json(json!({
                    "jsonrpc": "2.0",
                    "id": req.id,
                    "result": {
                        "blockhash": format_pubkey_bs58(&bh),
                        "slot": loc.slot,
                        "lastValidSlot": loc.last_valid_slot,
                        "expired": loc.expired,
                        "valid": loc.valid,
                        "tipSlot": loc.tip_finalized_slot,
                    }
                })),
                Ok(Some(loc)) => Json(json!({
                    "jsonrpc": "2.0",
                    "id": req.id,
                    "result": {
                        "blockhash": format_pubkey_bs58(&bh),
                        "slot": Value::Null,
                        "lastValidSlot": Value::Null,
                        "expired": loc.expired,
                        "valid": loc.valid,
                        "tipSlot": loc.tip_finalized_slot,
                    }
                })),
                Ok(None) => Json(json!({
                    "jsonrpc": "2.0",
                    "id": req.id,
                    "result": Value::Null,
                })),
                Err(err) => rpc_error(req.id, -32000, &err.message),
            }
        }
        "getTransactionsForAddress" => {
            let Some(pk_str) = params.first().and_then(|v| v.as_str()) else {
                return rpc_error(req.id, -32602, "params[0] must be a base58 pubkey string");
            };
            let pubkey = match parse_pubkey_bs58(pk_str) {
                Ok(pk) => pk,
                Err(msg) => return rpc_error(req.id, -32602, &msg),
            };
            let cfg: AddressTxsJsonParams = match params.get(1) {
                Some(v) if !v.is_null() => match AddressTxsJsonParams::deserialize(v) {
                    Ok(c) => c,
                    Err(e) => return rpc_error(req.id, -32602, &format!("invalid config: {e}")),
                },
                _ => AddressTxsJsonParams::default(),
            };
            let want_wincode_b64 = cfg.encoding.as_deref() == Some("wincodeBase64");
            let areq = match build_address_txs_req(pubkey, &cfg) {
                Ok(r) => r,
                Err(e) => return rpc_error(req.id, -32602, &e.message),
            };
            match execute_address_txs(state, areq).await {
                Ok(page) => {
                    let result = if want_wincode_b64 {
                        match page.to_wincode_bytes() {
                            Ok(bytes) => json!({
                                "encoding": "wincodeBase64",
                                "version": WIRE_VERSION_V1,
                                "data": BASE64.encode(bytes),
                            }),
                            Err(e) => return rpc_error(req.id, -32000, &e.to_string()),
                        }
                    } else {
                        match page.to_json_value() {
                            Ok(v) => v,
                            Err(msg) => return rpc_error(req.id, -32000, &msg),
                        }
                    };
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": req.id,
                        "result": result,
                    }))
                }
                Err(err) => rpc_error(req.id, -32000, &err.message),
            }
        }
        "getBlockTransactions" => {
            let Some(slot) = params.first().and_then(|v| v.as_u64()) else {
                return rpc_error(req.id, -32602, "params[0] must be a slot integer");
            };
            let Some(cfg) = params.get(1).and_then(|v| v.as_object()) else {
                return rpc_error(req.id, -32602, "params[1] must be an object with 'account'");
            };
            let Some(acct_str) = cfg.get("account").and_then(|v| v.as_str()) else {
                return rpc_error(
                    req.id,
                    -32602,
                    "params[1].account must be a base58 pubkey string",
                );
            };
            let account = match parse_pubkey_bs58(acct_str) {
                Ok(pk) => pk,
                Err(msg) => return rpc_error(req.id, -32602, &msg),
            };
            let opts = match parse_rpc_tx_options(params.get(1), state.message_hash_algo) {
                Ok(o) => o,
                Err(msg) => return rpc_error(req.id, -32602, &msg),
            };
            match state
                .resolver
                .resolve_slot_for_account(slot, &account, opts)
                .await
            {
                Ok(txs) => {
                    let rows: Vec<Value> = txs
                        .into_iter()
                        .map(|t| {
                            let slot = t.slot;
                            let tx_index = t.tx_index;
                            json!({
                                "slot": slot,
                                "txIndex": tx_index,
                                "transaction": t.into_solana_rpc_value(),
                            })
                        })
                        .collect();
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": req.id,
                        "result": rows,
                    }))
                }
                Err(err) => rpc_error(req.id, -32000, &err.to_string()),
            }
        }
        "getSignature" => {
            let Some(hash_str) = params.first().and_then(|v| v.as_str()) else {
                return rpc_error(req.id, -32602, "params[0] must be a message_hash string");
            };
            let hash = match parse_message_hash(hash_str) {
                Ok(h) => h,
                Err(msg) => return rpc_error(req.id, -32602, &msg),
            };
            match resolve_signatures_for_hash(state, &hash).await {
                Ok(matches) => Json(json!({
                    "jsonrpc": "2.0",
                    "id": req.id,
                    "result": format_signature_matches_json(&hash, &matches, false),
                })),
                Err(err) => rpc_error(req.id, -32000, &err.message),
            }
        }
        "getSignatures" => {
            let Some(arr) = params.first().and_then(|v| v.as_array()) else {
                return rpc_error(
                    req.id,
                    -32602,
                    "params[0] must be an array of message_hash strings",
                );
            };
            if arr.len() > MAX_BATCH_SIZE {
                return rpc_error(
                    req.id,
                    -32602,
                    &format!(
                        "batch size {} exceeds MAX_BATCH_SIZE ({MAX_BATCH_SIZE})",
                        arr.len()
                    ),
                );
            }
            let mut hashes = Vec::with_capacity(arr.len());
            for v in arr {
                let Some(s) = v.as_str() else {
                    return rpc_error(
                        req.id,
                        -32602,
                        "each element in params[0] must be a message_hash string",
                    );
                };
                match parse_message_hash(s) {
                    Ok(h) => hashes.push(h),
                    Err(msg) => return rpc_error(req.id, -32602, &msg),
                }
            }
            match resolve_signatures_batch(state, &hashes).await {
                Ok(groups) => {
                    let results: Vec<Value> = hashes
                        .iter()
                        .zip(groups.iter())
                        .map(|(h, m)| format_signature_matches_json(h, m, false))
                        .collect();
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": req.id,
                        "result": results,
                    }))
                }
                Err(err) => rpc_error(req.id, -32000, &err.message),
            }
        }
        "getTxId" | "getMessageHash" => {
            let Some(sig_str) = params.first().and_then(|v| v.as_str()) else {
                return rpc_error(req.id, -32602, "params[0] must be a signature string");
            };
            let sig = match parse_signature(sig_str) {
                Ok(s) => s,
                Err(msg) => return rpc_error(req.id, -32602, &msg),
            };
            match resolve_hash_for_signature(state, &sig).await {
                Ok(Some((hash, loc))) => Json(json!({
                    "jsonrpc": "2.0",
                    "id": req.id,
                    "result": {
                        "signature": format_signature_bs58(&sig),
                        "txid": format_txid_hex(&hash),
                        "slot": loc.slot,
                        "txIndex": loc.tx_index,
                    }
                })),
                Ok(None) => Json(json!({
                    "jsonrpc": "2.0",
                    "id": req.id,
                    "result": Value::Null,
                })),
                Err(err) => rpc_error(req.id, -32000, &err.message),
            }
        }
        "getTransactionLocation" => {
            let Some(id_str) = params.first().and_then(|v| v.as_str()) else {
                return rpc_error(
                    req.id,
                    -32602,
                    "params[0] must be signature or message_hash",
                );
            };
            let tx_id = match parse_tx_id(id_str) {
                Ok(v) => v,
                Err(msg) => return rpc_error(req.id, -32602, &msg),
            };
            match locate_candidates(state, tx_id).await {
                Ok((_, cands)) if !cands.is_empty() => Json(json!({
                    "jsonrpc": "2.0",
                    "id": req.id,
                    "result": {
                        "slot": cands[0].slot,
                        "txIndex": cands[0].tx_index,
                        "candidates": cands,
                    }
                })),
                Ok(_) => Json(json!({
                    "jsonrpc": "2.0",
                    "id": req.id,
                    "result": Value::Null,
                })),
                Err(err) => rpc_error(req.id, -32000, &err.message),
            }
        }
        other => rpc_error(req.id, -32601, &format!("Method not found: {other}")),
    }
}

fn parse_rpc_tx_options(
    val: Option<&Value>,
    hash_algo: MessageHashAlgo,
) -> Result<GetTransactionOptions, String> {
    let mut opts = GetTransactionOptions {
        hash_algo,
        ..GetTransactionOptions::default()
    };
    let Some(v) = val else {
        return Ok(opts);
    };
    if v.is_null() {
        return Ok(opts);
    }
    if let Some(s) = v.as_str() {
        opts.encoding = TransactionEncoding::parse(s)?;
        return Ok(opts);
    }
    let Some(obj) = v.as_object() else {
        return Err("getTransaction config param must be an object or encoding string".into());
    };
    if let Some(enc) = obj.get("encoding").and_then(|e| e.as_str()) {
        opts.encoding = TransactionEncoding::parse(enc)?;
    }
    if let Some(mv) = obj.get("maxSupportedTransactionVersion")
        && !mv.is_null()
    {
        let n = mv.as_u64().ok_or_else(|| {
            "maxSupportedTransactionVersion must be an unsigned integer".to_owned()
        })?;
        opts.max_supported_transaction_version =
            Some(u8::try_from(n).map_err(|_| "maxSupportedTransactionVersion out of range")?);
    }
    Ok(opts)
}

fn rpc_error(id: Value, code: i64, message: &str) -> Json<Value> {
    Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    }))
}

#[derive(Debug, Clone, Serialize)]
struct LocatedCandidate {
    slot: u32,
    tx_index: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sig_ordinal: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sig_byte_offset: Option<u64>,
}

async fn locate_candidates(
    state: &AppState,
    id: TxId,
) -> Result<(&'static str, Vec<LocatedCandidate>), ApiError> {
    let sig_index = state.sig_index.clone();
    let msg_index = state.msg_index.clone();
    let full_msg_index = state.full_msg_index.clone();
    let live_tail = state.live_tail.clone();
    tokio::task::spawn_blocking(move || match id {
        TxId::Signature(sig) => {
            if sig_index.is_none() && live_tail.is_none() {
                return Err(ApiError::bad_request(
                    "signature lookup requires --sig-index or --live-tail-path",
                ));
            }
            let mut out = Vec::new();
            if let Some(live) = live_tail {
                let _ = live.reload_if_changed();
                for loc in live.locate_signature(&sig) {
                    out.push(LocatedCandidate {
                        slot: loc.slot,
                        tx_index: loc.tx_index,
                        epoch: Some(loc.epoch()),
                        sig_ordinal: Some(loc.sig_ordinal),
                        sig_byte_offset: Some(loc.sig_byte_offset()),
                    });
                }
            }
            if let Some(idx) = sig_index {
                let cands = idx
                    .read()
                    .map_err(|_| ApiError::internal("sig_index lock poisoned"))?
                    .locate_signature_candidates(&sig)
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                for c in cands {
                    if !out.iter().any(|x| x.slot == c.slot && x.tx_index == c.tx_index) {
                        out.push(LocatedCandidate {
                            slot: c.slot,
                            tx_index: c.tx_index,
                            epoch: None,
                            sig_ordinal: None,
                            sig_byte_offset: None,
                        });
                    }
                }
            }
            out.sort_unstable_by_key(|c| (c.slot, c.tx_index, c.sig_ordinal.unwrap_or(0)));
            Ok(("signature", out))
        }
        TxId::MessageHash(mh) => {
            if full_msg_index.is_none() && live_tail.is_none() && msg_index.is_none() {
                return Err(ApiError::bad_request(
                    "message_hash lookup requires --full-msg-index, --live-tail-path, or --msg-index",
                ));
            }
            let mut out = Vec::new();
            if let Some(full) = full_msg_index {
                let locs = full
                    .locate_exact(&mh)
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                for loc in locs {
                    out.push(LocatedCandidate {
                        slot: loc.slot,
                        tx_index: loc.tx_index,
                        epoch: Some(loc.epoch()),
                        sig_ordinal: Some(loc.sig_ordinal),
                        sig_byte_offset: Some(loc.sig_byte_offset()),
                    });
                }
            }
            if let Some(live) = live_tail {
                let _ = live.reload_if_changed();
                for loc in live.locate_message_hash(&mh) {
                    if !out.iter().any(|x| {
                        x.slot == loc.slot
                            && x.tx_index == loc.tx_index
                            && x.sig_ordinal == Some(loc.sig_ordinal)
                    }) {
                        out.push(LocatedCandidate {
                            slot: loc.slot,
                            tx_index: loc.tx_index,
                            epoch: Some(loc.epoch()),
                            sig_ordinal: Some(loc.sig_ordinal),
                            sig_byte_offset: Some(loc.sig_byte_offset()),
                        });
                    }
                }
            }
            if out.is_empty()
                && let Some(idx) = msg_index
            {
                let cands = idx
                    .read()
                    .map_err(|_| ApiError::internal("msg_index lock poisoned"))?
                    .locate_message_hash_candidates(&mh)
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                for c in cands {
                    out.push(LocatedCandidate {
                        slot: c.slot,
                        tx_index: c.tx_index,
                        epoch: None,
                        sig_ordinal: None,
                        sig_byte_offset: None,
                    });
                }
            }
            out.sort_unstable_by_key(|c| (c.slot, c.tx_index, c.sig_ordinal.unwrap_or(0)));
            Ok(("message_hash", out))
        }
    })
    .await
    .map_err(|e| ApiError::internal(format!("join error: {e}")))?
}

async fn resolve_transaction(
    state: &AppState,
    id: TxId,
    mut opts: GetTransactionOptions,
) -> Result<Option<ResolvedTransaction>, ApiError> {
    opts.hash_algo = state.message_hash_algo;
    let (_, cands) = locate_candidates(state, id).await?;
    let mut search = CandidateSearch::default();
    for cand in cands {
        let slot = u64::from(cand.slot);
        let result = match id {
            TxId::Signature(sig) => {
                state
                    .resolver
                    .resolve_by_signature(slot, cand.tx_index, &sig, opts)
                    .await
            }
            TxId::MessageHash(mh) => {
                state
                    .resolver
                    .resolve_by_message_hash_with_sig_ordinal(
                        slot,
                        cand.tx_index,
                        cand.sig_ordinal,
                        &mh,
                        opts,
                    )
                    .await
            }
        };
        if let Some(tx) = search.hit(result) {
            return Ok(Some(tx));
        }
    }
    search
        .finish()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(None)
}

fn merge_and_dedup_sig_matches(matches: &mut Vec<(FullTxLocation, Signature64)>) {
    matches.sort_unstable_by(|a, b| {
        (a.0.slot, a.0.tx_index, a.0.sig_ordinal, a.1).cmp(&(
            b.0.slot,
            b.0.tx_index,
            b.0.sig_ordinal,
            b.1,
        ))
    });
    matches.dedup();
}

fn merge_and_dedup_opt_matches(matches: &mut Vec<(FullTxLocation, Option<Signature64>)>) {
    matches.sort_unstable_by(|a, b| {
        (a.0.slot, a.0.tx_index, a.0.sig_ordinal, a.1).cmp(&(
            b.0.slot,
            b.0.tx_index,
            b.0.sig_ordinal,
            b.1,
        ))
    });
    matches.dedup_by(|a, b| {
        a.0.slot == b.0.slot && a.0.tx_index == b.0.tx_index && a.0.sig_ordinal == b.0.sig_ordinal
    });
}

/// Optimized locator/signature lookup for `getTransactionStatus`:
/// - When `!include_signature`, skips `signatures.bin` disk reads completely (`locate_exact` only!).
/// - When `!search_history` (`scope=recent`), queries ONLY in-RAM `live_tail` + live `ShredChunk`
///   index — zero multi-TB historical archive disk seeks!
async fn resolve_matches_for_hash(
    state: &AppState,
    hash: &MessageHash32,
    include_signature: bool,
    search_history: bool,
) -> Result<Vec<(FullTxLocation, Option<Signature64>)>, ApiError> {
    if state.full_msg_index.is_none() && state.live_tail.is_none() && state.msg_index.is_none() {
        return Err(ApiError::bad_request(
            "message_hash lookup requires --full-msg-index, --live-tail-path, or --msg-index",
        ));
    }

    if include_signature && search_history {
        return Ok(resolve_signatures_for_hash(state, hash)
            .await?
            .into_iter()
            .map(|(loc, sig)| (loc, Some(sig)))
            .collect());
    }

    let full_opt = state.full_msg_index.clone();
    let pool_opt = state.sig_archive.clone();
    let live_opt = state.live_tail.clone();
    let h = *hash;

    let mut merged = tokio::task::spawn_blocking(move || {
        let mut out: Vec<(FullTxLocation, Option<Signature64>)> = Vec::new();
        if let Some(full) = full_opt {
            if search_history {
                // include_signature == false -> skip signatures.bin disk I/O completely!
                let locs = full
                    .locate_exact(&h)
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                out.extend(locs.into_iter().map(|l| (l, None)));
            } else if include_signature {
                if let Some(pool) = pool_opt {
                    let hits = full
                        .get_signatures_recent_with_pool(&pool, &h)
                        .map_err(|e| ApiError::internal(e.to_string()))?;
                    out.extend(hits.into_iter().map(|(l, s)| (l, Some(s))));
                } else {
                    let locs = full
                        .locate_exact_recent(&h)
                        .map_err(|e| ApiError::internal(e.to_string()))?;
                    out.extend(locs.into_iter().map(|l| (l, None)));
                }
            } else {
                let locs = full
                    .locate_exact_recent(&h)
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                out.extend(locs.into_iter().map(|l| (l, None)));
            }
        }
        if let Some(live) = live_opt {
            let _ = live.reload_if_changed();
            if include_signature {
                out.extend(
                    live.get_signatures(&h)
                        .into_iter()
                        .map(|(l, s)| (l, Some(s))),
                );
            } else {
                out.extend(live.locate_message_hash(&h).into_iter().map(|l| (l, None)));
            }
        }
        merge_and_dedup_opt_matches(&mut out);
        Ok::<_, ApiError>(out)
    })
    .await
    .map_err(|e| ApiError::internal(format!("join error: {e}")))??;

    if merged.is_empty() && search_history && state.msg_index.is_some() {
        merged = resolve_signatures_for_hash(state, hash)
            .await?
            .into_iter()
            .map(|(loc, sig)| (loc, if include_signature { Some(sig) } else { None }))
            .collect();
    }
    Ok(merged)
}

async fn resolve_matches_batch(
    state: &AppState,
    hashes: &[MessageHash32],
    include_signature: bool,
    search_history: bool,
) -> Result<Vec<Vec<(FullTxLocation, Option<Signature64>)>>, ApiError> {
    if include_signature && search_history {
        return Ok(resolve_signatures_batch(state, hashes)
            .await?
            .into_iter()
            .map(|g| g.into_iter().map(|(l, s)| (l, Some(s))).collect())
            .collect());
    }
    if state.full_msg_index.is_none() && state.live_tail.is_none() && state.msg_index.is_none() {
        return Err(ApiError::bad_request(
            "message_hash lookup requires --full-msg-index, --live-tail-path, or --msg-index",
        ));
    }
    let full_opt = state.full_msg_index.clone();
    let pool_opt = state.sig_archive.clone();
    let live_opt = state.live_tail.clone();
    let owned_hashes = hashes.to_vec();
    let mut groups = tokio::task::spawn_blocking(move || {
        let mut out: Vec<Vec<(FullTxLocation, Option<Signature64>)>> =
            vec![Vec::new(); owned_hashes.len()];
        if let Some(full) = full_opt {
            for (slot, hash) in out.iter_mut().zip(owned_hashes.iter()) {
                if search_history {
                    let locs = full
                        .locate_exact(hash)
                        .map_err(|e| ApiError::internal(e.to_string()))?;
                    slot.extend(locs.into_iter().map(|l| (l, None)));
                } else if include_signature && let Some(ref pool) = pool_opt {
                    let hits = full
                        .get_signatures_recent_with_pool(pool, hash)
                        .map_err(|e| ApiError::internal(e.to_string()))?;
                    slot.extend(hits.into_iter().map(|(l, s)| (l, Some(s))));
                } else {
                    let locs = full
                        .locate_exact_recent(hash)
                        .map_err(|e| ApiError::internal(e.to_string()))?;
                    slot.extend(locs.into_iter().map(|l| (l, None)));
                }
            }
        }
        if let Some(live) = live_opt {
            let _ = live.reload_if_changed();
            for (slot, hash) in out.iter_mut().zip(owned_hashes.iter()) {
                if include_signature {
                    slot.extend(
                        live.get_signatures(hash)
                            .into_iter()
                            .map(|(l, s)| (l, Some(s))),
                    );
                } else {
                    slot.extend(
                        live.locate_message_hash(hash)
                            .into_iter()
                            .map(|l| (l, None)),
                    );
                }
            }
        }
        for group in &mut out {
            merge_and_dedup_opt_matches(group);
        }
        Ok::<_, ApiError>(out)
    })
    .await
    .map_err(|e| ApiError::internal(format!("join error: {e}")))??;

    if search_history && state.msg_index.is_some() {
        for (group, hash) in groups.iter_mut().zip(hashes.iter()) {
            if group.is_empty() {
                *group = resolve_signatures_for_hash(state, hash)
                    .await?
                    .into_iter()
                    .map(|(l, s)| (l, if include_signature { Some(s) } else { None }))
                    .collect();
            }
        }
    }
    Ok(groups)
}

async fn resolve_signatures_for_hash(
    state: &AppState,
    hash: &MessageHash32,
) -> Result<Vec<(FullTxLocation, Signature64)>, ApiError> {
    if state.full_msg_index.is_none() && state.live_tail.is_none() && state.msg_index.is_none() {
        return Err(ApiError::bad_request(
            "message_hash lookup requires --full-msg-index, --live-tail-path, or --msg-index",
        ));
    }

    let full_opt = state.full_msg_index.clone();
    let pool_opt = state.sig_archive.clone();
    let live_opt = state.live_tail.clone();
    let h = *hash;

    let (mut merged, full_locs_no_pool) = tokio::task::spawn_blocking(move || {
        let mut merged = Vec::new();
        let mut locs_without_pool = Vec::new();
        if let Some(full) = full_opt {
            if let Some(pool) = pool_opt {
                let hits = full
                    .get_signatures_with_pool(&pool, &h)
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                merged.extend(hits);
            } else {
                locs_without_pool = full
                    .locate_exact(&h)
                    .map_err(|e| ApiError::internal(e.to_string()))?;
            }
        }
        if let Some(live) = live_opt {
            let _ = live.reload_if_changed();
            merged.extend(live.get_signatures(&h));
        }
        Ok::<_, ApiError>((merged, locs_without_pool))
    })
    .await
    .map_err(|e| ApiError::internal(format!("join error: {e}")))??;

    for loc in full_locs_no_pool {
        let opts = GetTransactionOptions {
            encoding: TransactionEncoding::Base64,
            max_supported_transaction_version: Some(1),
            hash_algo: state.message_hash_algo,
        };
        if let Some(tx) = state
            .resolver
            .resolve_by_message_hash_with_sig_ordinal(
                u64::from(loc.slot),
                loc.tx_index,
                Some(loc.sig_ordinal),
                hash,
                opts,
            )
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?
        {
            merged.push((loc, tx.signature));
        }
    }

    merge_and_dedup_sig_matches(&mut merged);
    if !merged.is_empty() || state.msg_index.is_none() {
        return Ok(merged);
    }

    let Some(msg_idx) = state.msg_index.clone() else {
        return Ok(Vec::new());
    };
    let cands = tokio::task::spawn_blocking(move || {
        msg_idx
            .read()
            .map_err(|_| ApiError::internal("msg_index lock poisoned"))?
            .locate_message_hash_candidates(&h)
            .map_err(|e| ApiError::internal(e.to_string()))
    })
    .await
    .map_err(|e| ApiError::internal(format!("join error: {e}")))??;

    if !state.id_maps.is_empty() && !cands.is_empty() {
        let id_maps = Arc::clone(&state.id_maps);
        let cands_clone = cands.clone();
        if let Some((sig, cand)) = tokio::task::spawn_blocking(move || {
            for cand in cands_clone {
                if let Some(sig) = id_maps
                    .resolve_signature_for_message_hash(cand.slot, cand.tx_index, &h)
                    .map_err(|e| ApiError::internal(e.to_string()))?
                {
                    return Ok::<_, ApiError>(Some((sig, cand)));
                }
            }
            Ok(None)
        })
        .await
        .map_err(|e| ApiError::internal(format!("join error: {e}")))??
        {
            return Ok(vec![(
                FullTxLocation {
                    slot: cand.slot,
                    tx_index: cand.tx_index,
                    sig_ordinal: 0,
                },
                sig,
            )]);
        }
    }

    let mut search = CandidateSearch::default();
    for cand in cands {
        let opts = GetTransactionOptions {
            encoding: TransactionEncoding::Base64,
            max_supported_transaction_version: Some(1),
            hash_algo: state.message_hash_algo,
        };
        let result = state
            .resolver
            .resolve_by_message_hash(u64::from(cand.slot), cand.tx_index, hash, opts)
            .await;
        if let Some(tx) = search.hit(result) {
            return Ok(vec![(
                FullTxLocation {
                    slot: cand.slot,
                    tx_index: cand.tx_index,
                    sig_ordinal: 0,
                },
                tx.signature,
            )]);
        }
    }
    search
        .finish()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Vec::new())
}

async fn resolve_signatures_batch(
    state: &AppState,
    hashes: &[MessageHash32],
) -> Result<Vec<Vec<(FullTxLocation, Signature64)>>, ApiError> {
    if state.full_msg_index.is_none() && state.live_tail.is_none() && state.msg_index.is_none() {
        return Err(ApiError::bad_request(
            "message_hash lookup requires --full-msg-index, --live-tail-path, or --msg-index",
        ));
    }

    if let (Some(full), Some(pool)) = (&state.full_msg_index, &state.sig_archive) {
        let full = Arc::clone(full);
        let pool = Arc::clone(pool);
        let live_opt = state.live_tail.clone();
        let owned_hashes = hashes.to_vec();
        let mut groups = tokio::task::spawn_blocking(move || {
            let mut groups = full
                .get_signatures_batch_with_pool(&pool, &owned_hashes)
                .map_err(|e| ApiError::internal(e.to_string()))?;
            if let Some(live) = live_opt {
                let _ = live.reload_if_changed();
                for (slot, hash) in groups.iter_mut().zip(owned_hashes.iter()) {
                    slot.extend(live.get_signatures(hash));
                }
            }
            for group in &mut groups {
                merge_and_dedup_sig_matches(group);
            }
            Ok::<_, ApiError>(groups)
        })
        .await
        .map_err(|e| ApiError::internal(format!("join error: {e}")))??;

        if state.msg_index.is_some() {
            for (group, hash) in groups.iter_mut().zip(hashes.iter()) {
                if group.is_empty() {
                    *group = resolve_signatures_for_hash(state, hash).await?;
                }
            }
        }
        return Ok(groups);
    }

    let mut out = Vec::with_capacity(hashes.len());
    for hash in hashes {
        out.push(resolve_signatures_for_hash(state, hash).await?);
    }
    Ok(out)
}

async fn resolve_hash_for_signature(
    state: &AppState,
    sig: &Signature64,
) -> Result<Option<(MessageHash32, LocatedCandidate)>, ApiError> {
    if let Some(live) = &state.live_tail {
        let _ = live.reload_if_changed();
        let hits = live.get_message_hashes(sig);
        if let Some((loc, mh)) = hits.into_iter().next() {
            return Ok(Some((
                mh,
                LocatedCandidate {
                    slot: loc.slot,
                    tx_index: loc.tx_index,
                    epoch: Some(loc.epoch()),
                    sig_ordinal: Some(loc.sig_ordinal),
                    sig_byte_offset: Some(loc.sig_byte_offset()),
                },
            )));
        }
    }

    if state.sig_index.is_none() {
        return Ok(None);
    }

    let (_, cands) = locate_candidates(state, TxId::Signature(*sig)).await?;
    if !state.id_maps.is_empty() {
        let id_maps = Arc::clone(&state.id_maps);
        let cands_clone = cands.clone();
        let s = *sig;
        if let Some(hit) = tokio::task::spawn_blocking(move || {
            for cand in cands_clone {
                if let Some(mh) = id_maps
                    .resolve_message_hash_for_signature(cand.slot, cand.tx_index, &s)
                    .map_err(|e| ApiError::internal(e.to_string()))?
                {
                    return Ok::<_, ApiError>(Some((mh, cand)));
                }
            }
            Ok(None)
        })
        .await
        .map_err(|e| ApiError::internal(format!("join error: {e}")))??
        {
            return Ok(Some(hit));
        }
    }

    let mut search = CandidateSearch::default();
    for cand in cands {
        let opts = GetTransactionOptions {
            encoding: TransactionEncoding::Base64,
            max_supported_transaction_version: Some(1),
            hash_algo: state.message_hash_algo,
        };
        let result = state
            .resolver
            .resolve_by_signature(u64::from(cand.slot), cand.tx_index, sig, opts)
            .await;
        if let Some(tx) = search.hit(result)
            && let Some(mh) = tx.message_hash
        {
            return Ok(Some((mh, cand)));
        }
    }
    search
        .finish()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(None)
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: msg.into(),
        }
    }

    fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: msg.into(),
        }
    }

    fn internal(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: msg.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use std::{
        fs,
        path::{Path as StdPath, PathBuf},
        sync::atomic::{AtomicU64, Ordering},
    };
    use tower::ServiceExt;
    use tx_id_map::{IdMapReader, RecomputeOptions, build_id_map_from_single_block_zst};
    use tx_index::{
        FullMsgEntry, FullMsgStage1Writer, TxIndexConfig, finalize_full_msg_index,
        format_message_hash_bs58, solana_message_hash,
    };
    use tx_resolver::LocalCompactV2Resolver;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "blockzilla-txserver-test-{}-{}",
                std::process::id(),
                n
            ));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn full_end_to_end_get_transaction_get_signature_and_get_message_hash() {
        let dir = TempDir::new();
        let fixture = StdPath::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../bench/sample-block/fixtures/block.compact-v2.zst");

        let bzid_path = dir.0.join("slot355294915.bzid");
        build_id_map_from_single_block_zst(
            &fixture,
            822,
            &bzid_path,
            RecomputeOptions {
                verify_all_ed25519: false,
                threads: Some(2),
                sync: false,
                hash_algo: MessageHashAlgo::Blake3,
            },
        )
        .unwrap();

        let id_reader = IdMapReader::open(&bzid_path, true).unwrap();
        let (sig0, msg0) = id_reader.get_at(355_294_915, 0).unwrap().unwrap();
        let (sig_v0, msg_v0) = id_reader.get_at(355_294_915, 5).unwrap().unwrap();

        let mut sig_cfg = TxIndexConfig::for_signatures(8);
        sig_cfg.partition_bits = 4;
        let mut msg_cfg = TxIndexConfig::for_message_hashes(8);
        msg_cfg.partition_bits = 4;

        let mut sig_index = SortedTxIndex::create(dir.0.join("sig-idx"), sig_cfg).unwrap();
        let mut msg_index = SortedTxIndex::create(dir.0.join("msg-idx"), msg_cfg).unwrap();

        let mut sig_batch = Vec::new();
        let mut msg_batch = Vec::new();
        id_reader
            .stream_records(|rec| {
                sig_batch.push(IndexEntry::from_signature(
                    &rec.signature,
                    rec.slot,
                    rec.tx_index,
                ));
                msg_batch.push(IndexEntry::from_message_hash(
                    &rec.message_hash,
                    rec.slot,
                    rec.tx_index,
                ));
                Ok(())
            })
            .unwrap();
        sig_index.insert_batch(&sig_batch).unwrap();
        msg_index.insert_batch(&msg_batch).unwrap();
        sig_index.compact().unwrap();
        msg_index.compact().unwrap();

        let mut catalog = IdMapCatalog::new();
        catalog.add(id_reader);

        let mut local = LocalCompactV2Resolver::new();
        local.add_single_block_zst(&fixture).unwrap();

        let app = router(AppState {
            sig_index: Some(Arc::new(RwLock::new(sig_index))),
            msg_index: Some(Arc::new(RwLock::new(msg_index))),
            full_msg_index: None,
            sig_archive: None,
            live_tail: None,
            address_index: None,
            blockhash_index: None,
            recent_blockhashes: None,
            id_maps: Arc::new(catalog),
            resolver: Arc::new(ChainedResolver::new(local, None)),
            message_hash_algo: MessageHashAlgo::Blake3,
            read_only: false,
            auth_token: None,
        });

        let sig0_b58 = format_signature_bs58(&sig0);
        let msg0_b58 = format_message_hash_bs58(&msg0);

        // 1. JSON-RPC getTransaction by 64B signature (json)
        let rpc_tx = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "getTransaction",
            "params": [sig0_b58, { "encoding": "json", "maxSupportedTransactionVersion": 0 }]
        });
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/")
                    .header("content-type", "application/json")
                    .body(Body::from(rpc_tx.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(body["result"]["slot"], 355_294_915);
        assert_eq!(body["result"]["transaction"]["signatures"][0], sig0_b58);
        assert!(body["result"]["meta"]["fee"].as_u64().is_some());

        // 2. JSON-RPC getTransaction by 32B message_hash (base64)
        let rpc_tx_msg = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "getTransaction",
            "params": [format_message_hash_bs58(&msg_v0), { "encoding": "base64", "maxSupportedTransactionVersion": 0 }]
        });
        let resp2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/")
                    .header("content-type", "application/json")
                    .body(Body::from(rpc_tx_msg.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let body2: Value =
            serde_json::from_slice(&to_bytes(resp2.into_body(), 4 * 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(body2["result"]["slot"], 355_294_915);
        assert_eq!(body2["result"]["transaction"][1], "base64");

        // 3. JSON-RPC getSignature(message_hash) -> returns sig0
        let rpc_get_sig = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "getSignature",
            "params": [msg0_b58]
        });
        let resp3 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/")
                    .header("content-type", "application/json")
                    .body(Body::from(rpc_get_sig.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let body3: Value =
            serde_json::from_slice(&to_bytes(resp3.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(body3["result"]["signature"], sig0_b58);
        assert_eq!(body3["result"]["slot"], 355_294_915);
        assert_eq!(body3["result"]["txIndex"], 0);

        // 4. JSON-RPC getMessageHash(signature) -> returns msg_v0
        let rpc_get_mh = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "getMessageHash",
            "params": [format_signature_bs58(&sig_v0)]
        });
        let resp4 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/")
                    .header("content-type", "application/json")
                    .body(Body::from(rpc_get_mh.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let body4: Value =
            serde_json::from_slice(&to_bytes(resp4.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(body4["result"]["txid"], format_txid_hex(&msg_v0));
        assert_eq!(body4["result"]["txIndex"], 5);

        // 5. Absent signature returns result: null
        let absent_sig = format_signature_bs58(&[0xAB; 64]);
        let rpc_miss = json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "getTransaction",
            "params": [absent_sig]
        });
        let resp5 = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/")
                    .header("content-type", "application/json")
                    .body(Body::from(rpc_miss.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let body5: Value =
            serde_json::from_slice(&to_bytes(resp5.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert!(body5["result"].is_null());
    }

    /// An index compares only a part of the key, so it can give a wrong candidate. The search must
    /// not stop when this candidate is in an epoch that the server cannot read.
    #[tokio::test]
    async fn a_candidate_in_a_v3_epoch_does_not_hide_the_compact_v2_transaction() {
        const V3_EPOCH: u32 = 800;
        let v3_slot = V3_EPOCH * tx_index::SLOTS_PER_EPOCH as u32;
        let dir = TempDir::new();
        let archive = dir.0.join("archive");
        let v3_dir = archive.join(format!("epoch-{V3_EPOCH}"));
        fs::create_dir_all(&v3_dir).unwrap();
        fs::write(v3_dir.join("slot_offsets.bin"), b"v3").unwrap();

        let mut local = LocalCompactV2Resolver::new();
        local.set_archive_root(&archive, 1);
        let fixture = StdPath::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../bench/sample-block/fixtures/block.compact-v2.zst");
        let slot = local.add_single_block_zst(&fixture).unwrap();
        let opts = GetTransactionOptions::default();
        let tx = local
            .resolve_by_locator(TxLocator::try_new(slot, 0).unwrap(), opts)
            .unwrap()
            .unwrap();
        let (sig, hash, slot) = (tx.signature, tx.message_hash.unwrap(), slot as u32);
        let only_in_v3 = [9; 64];

        let mut sig_index =
            SortedTxIndex::create(dir.0.join("sig-idx"), TxIndexConfig::for_signatures(8)).unwrap();
        sig_index
            .insert_batch(&[
                IndexEntry::from_signature(&sig, v3_slot, 0),
                IndexEntry::from_signature(&sig, slot, 0),
                IndexEntry::from_signature(&only_in_v3, v3_slot, 1),
            ])
            .unwrap();
        let mut msg_index =
            SortedTxIndex::create(dir.0.join("msg-idx"), TxIndexConfig::for_message_hashes(8))
                .unwrap();
        msg_index
            .insert_batch(&[
                IndexEntry::from_message_hash(&hash, v3_slot, 0),
                IndexEntry::from_message_hash(&hash, slot, 0),
            ])
            .unwrap();
        let state = AppState {
            sig_index: Some(Arc::new(RwLock::new(sig_index))),
            msg_index: Some(Arc::new(RwLock::new(msg_index))),
            full_msg_index: None,
            sig_archive: None,
            live_tail: None,
            address_index: None,
            blockhash_index: None,
            recent_blockhashes: None,
            id_maps: Arc::new(IdMapCatalog::new()),
            resolver: Arc::new(ChainedResolver::new(local, None)),
            message_hash_algo: MessageHashAlgo::Blake3,
            read_only: true,
            auth_token: None,
        };

        for id in [TxId::Signature(sig), TxId::MessageHash(hash)] {
            let (_, candidates) = locate_candidates(&state, id).await.unwrap();
            let slots: Vec<_> = candidates.iter().map(|c| c.slot).collect();
            assert_eq!(slots, [v3_slot, slot]);
            let found = resolve_transaction(&state, id, opts)
                .await
                .unwrap()
                .unwrap();
            assert_eq!((found.slot, found.signature), (u64::from(slot), sig));
        }
        let signatures = resolve_signatures_for_hash(&state, &hash).await.unwrap();
        assert_eq!(signatures.len(), 1);
        assert_eq!((signatures[0].0.slot, signatures[0].1), (slot, sig));
        let (found, candidate) = resolve_hash_for_signature(&state, &sig)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((found, candidate.slot), (hash, slot));

        // Without a hit, the answer is the error and not "no such transaction".
        let error = resolve_transaction(&state, TxId::Signature(only_in_v3), opts)
            .await
            .unwrap_err();
        assert!(error.message.contains("Definitive V3 layout"), "{error:?}");
        let error = resolve_hash_for_signature(&state, &only_in_v3)
            .await
            .unwrap_err();
        assert!(error.message.contains("Definitive V3 layout"), "{error:?}");
    }

    #[tokio::test]
    async fn bztx02_get_signature_batch_jsonrpc_and_live_tail_end_to_end() {
        let dir = TempDir::new();
        let idx_dir = dir.0.join("bztx02");
        let spill_dir = dir.0.join("spill");
        let archive_dir = dir.0.join("archive");
        let live_wal = dir.0.join("live-tail.wal");

        let h_shared = solana_message_hash(b"bztx-shared-msg");
        let h_single = solana_message_hash(b"bztx-single-msg");
        let h_live_only = solana_message_hash(b"bztx-live-only-msg");
        let h_miss = solana_message_hash(b"bztx-missing-msg");

        let sig_ep0 = [0x11u8; 64];
        let sig_ep2 = [0x22u8; 64];
        let sig_ep3 = [0x33u8; 64];
        let sig_live_shared = [0x44u8; 64];
        let sig_live_only = [0x55u8; 64];

        let mut w =
            FullMsgStage1Writer::open_or_create(&idx_dir, Some(spill_dir.clone()), 10_000, false)
                .unwrap();
        w.begin_epoch(0).unwrap();
        w.push_batch(&[FullMsgEntry {
            message_hash: h_shared,
            slot: 100,
            tx_index: 2,
            sig_ordinal: 1,
        }])
        .unwrap();
        w.finish_epoch(0).unwrap();

        w.begin_epoch(2).unwrap();
        w.push_batch(&[FullMsgEntry {
            message_hash: h_shared,
            slot: 900_000,
            tx_index: 4,
            sig_ordinal: 3,
        }])
        .unwrap();
        w.finish_epoch(2).unwrap();

        w.begin_epoch(3).unwrap();
        w.push_batch(&[FullMsgEntry {
            message_hash: h_single,
            slot: 1_300_000,
            tx_index: 7,
            sig_ordinal: 5,
        }])
        .unwrap();
        w.finish_epoch(3).unwrap();
        drop(w);

        finalize_full_msg_index(&idx_dir, Some(&spill_dir), 16, 2, false, false).unwrap();

        for (ep, ord, sig) in [
            (0u64, 1u32, sig_ep0),
            (2u64, 3u32, sig_ep2),
            (3u64, 5u32, sig_ep3),
        ] {
            let ep_dir = archive_dir.join(format!("epoch-{ep}"));
            fs::create_dir_all(&ep_dir).unwrap();
            let mut buf = vec![0u8; (ord as usize + 2) * 64];
            buf[ord as usize * 64..(ord as usize + 1) * 64].copy_from_slice(&sig);
            fs::write(ep_dir.join("signatures.bin"), buf).unwrap();
        }

        let reader = Arc::new(FullMsgIndexCatalog::from_single(&idx_dir).unwrap());
        let pool = Arc::new(SignatureArchivePool::new(&archive_dir, 4));
        let live = Arc::new(LiveSignatureStore::open_or_create(&live_wal, false).unwrap());

        let app = router(AppState {
            sig_index: None,
            msg_index: None,
            full_msg_index: Some(reader),
            sig_archive: Some(pool),
            live_tail: Some(live),
            address_index: None,
            blockhash_index: None,
            recent_blockhashes: None,
            id_maps: Arc::new(IdMapCatalog::new()),
            resolver: Arc::new(ChainedResolver::default()),
            message_hash_algo: MessageHashAlgo::Blake3,
            read_only: false,
            auth_token: None,
        });

        let h_shared_b58 = format_message_hash_bs58(&h_shared);
        let h_single_b58 = format_message_hash_bs58(&h_single);
        let h_live_b58 = format_message_hash_bs58(&h_live_only);
        let h_miss_b58 = format_message_hash_bs58(&h_miss);

        // 1. Ingest live-tail entries (one extending h_shared, one live-only)
        let ingest_body = json!({
            "entries": [
                {
                    "signature": format_signature_bs58(&sig_live_shared),
                    "message_hash": h_shared_b58,
                    "slot": 2_000_000u32,
                    "tx_index": 9u16,
                    "sig_ordinal": 11u32
                },
                {
                    "signature": format_signature_bs58(&sig_live_only),
                    "message_hash": h_live_b58,
                    "slot": 2_000_001u32,
                    "tx_index": 1u16,
                    "sig_ordinal": 0u32
                }
            ]
        });
        let resp_ingest = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/ingest")
                    .header("content-type", "application/json")
                    .body(Body::from(ingest_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_ingest.status(), StatusCode::OK);
        let ingest_json: Value = serde_json::from_slice(
            &to_bytes(resp_ingest.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(ingest_json["ingested_live_tail"], 2);
        assert_eq!(ingest_json["ingested_signatures"], 0);

        // 2. REST GET /v1/signature/{mh} merges BZTX02 + live_tail chronologically
        let resp_get = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/v1/signature/{h_shared_b58}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_get.status(), StatusCode::OK);
        let get_json: Value =
            serde_json::from_slice(&to_bytes(resp_get.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(get_json["found"], true);
        assert_eq!(get_json["signature"], format_signature_bs58(&sig_ep0));
        assert_eq!(get_json["match_count"], 3);
        assert_eq!(get_json["distinct_signatures"], 3);
        assert_eq!(get_json["matches"][0]["slot"], 100);
        assert_eq!(get_json["matches"][1]["slot"], 900_000);
        assert_eq!(get_json["matches"][2]["slot"], 2_000_000);

        // 3. REST POST /v1/signatures batch
        let batch_req = json!({
            "message_hashes": [h_single_b58, h_miss_b58, h_live_b58, h_shared_b58]
        });
        let resp_batch = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/signatures")
                    .header("content-type", "application/json")
                    .body(Body::from(batch_req.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_batch.status(), StatusCode::OK);
        let batch_json: Value =
            serde_json::from_slice(&to_bytes(resp_batch.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(batch_json["count"], 4);
        assert_eq!(batch_json["found"], 3);
        assert_eq!(
            batch_json["results"][0]["signature"],
            format_signature_bs58(&sig_ep3)
        );
        assert_eq!(batch_json["results"][1]["found"], false);
        assert_eq!(
            batch_json["results"][2]["signature"],
            format_signature_bs58(&sig_live_only)
        );
        assert_eq!(batch_json["results"][3]["match_count"], 3);

        // 4. JSON-RPC 2.0 batch request mixing getSignature, getSignatures, and getMessageHash
        let rpc_batch = json!([
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "getSignature",
                "params": [h_miss_b58]
            },
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "getSignatures",
                "params": [[h_single_b58, h_miss_b58]]
            },
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "getMessageHash",
                "params": [format_signature_bs58(&sig_live_only)]
            }
        ]);
        let resp_rpc = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/")
                    .header("content-type", "application/json")
                    .body(Body::from(rpc_batch.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_rpc.status(), StatusCode::OK);
        let rpc_json: Value =
            serde_json::from_slice(&to_bytes(resp_rpc.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert!(rpc_json[0]["result"].is_null());
        assert_eq!(
            rpc_json[1]["result"][0]["signature"],
            format_signature_bs58(&sig_ep3)
        );
        assert!(rpc_json[1]["result"][1].is_null());
        assert_eq!(rpc_json[2]["result"]["txid"], format_txid_hex(&h_live_only));

        // 5. /v1/locate and /v1/stats
        let resp_loc = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/v1/locate/{h_shared_b58}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_loc.status(), StatusCode::OK);
        let loc_json: Value =
            serde_json::from_slice(&to_bytes(resp_loc.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(loc_json["candidates"].as_array().unwrap().len(), 3);
        assert_eq!(loc_json["candidates"][0]["sig_ordinal"], 1);
        assert_eq!(loc_json["candidates"][2]["sig_ordinal"], 11);

        let resp_stats = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/stats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_stats.status(), StatusCode::OK);
        let stats_json: Value =
            serde_json::from_slice(&to_bytes(resp_stats.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert!(stats_json["sig_index"].is_null());
        assert_eq!(stats_json["full_msg_index"]["total_entries"], 3);
        assert_eq!(stats_json["live_tail"]["entries"], 2);
        assert!(stats_json["sig_archive"]["sig_reads"].as_u64().unwrap() > 0);
    }

    #[tokio::test]
    async fn tx_locator_rpc_wincode_and_pda_address_pagination_end_to_end() {
        use tx_index::{
            AddressTxShardReader, DecodedSlotHits, MemoryAddressTxStore, RELATION_PDA_SEED,
            RELATION_SPL_TOKEN_ATA, RegisteredPda,
        };

        let dir = TempDir::new();
        let fixture = StdPath::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../bench/sample-block/fixtures/block.compact-v2.zst");

        let mut local = LocalCompactV2Resolver::new();
        let slot = local.add_single_block_zst(&fixture).unwrap();
        assert_eq!(slot, 355_294_915);

        // Ingest the real mainnet block into MemoryAddressTxStore + register synthetic wallet->PDA links
        let mut mem = MemoryAddressTxStore::new();
        local
            .ingest_single_blocks_into_address_store(&mut mem)
            .unwrap();

        let opts = GetTransactionOptions {
            encoding: TransactionEncoding::Json,
            max_supported_transaction_version: Some(0),
            ..GetTransactionOptions::default()
        };
        let tx0 = local
            .resolve_by_locator(TxLocator::try_new(slot, 0).unwrap(), opts)
            .unwrap()
            .unwrap();
        let tx5 = local
            .resolve_by_locator(TxLocator::try_new(slot, 5).unwrap(), opts)
            .unwrap()
            .unwrap();

        let acct0_b58 = tx0
            .transaction
            .pointer("/message/accountKeys/0")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_owned();
        let acct5_b58 = tx5
            .transaction
            .pointer("/message/accountKeys/0")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_owned();
        let wallet_pk = parse_pubkey_bs58(&acct0_b58).unwrap();
        let pda_pk = parse_pubkey_bs58(&acct5_b58).unwrap();
        let prog_token = [0x22u8; 32];
        let prog_defi = [0x33u8; 32];
        let pda_extra = [0x44u8; 32];

        mem.register_pda(RegisteredPda {
            wallet: wallet_pk,
            pda: pda_pk,
            owner_program: prog_token,
            relation_kind: RELATION_SPL_TOKEN_ATA,
            first_slot: slot,
            last_slot: slot + 100,
        });
        mem.register_pda(RegisteredPda {
            wallet: wallet_pk,
            pda: pda_extra,
            owner_program: prog_defi,
            relation_kind: RELATION_PDA_SEED,
            first_slot: slot + 10,
            last_slot: slot + 10,
        });
        // Add a second slot touching wallet + pda_extra so we can test 2-page cursor pagination!
        mem.ingest_tx(
            TxLocator::try_new(slot + 10, 7).unwrap(),
            true,
            Some(1_750_000_004),
            &[wallet_pk, pda_extra],
        );

        let shard_path = dir.0.join("addr.bzax01");
        mem.write_shard(&shard_path).unwrap();
        let shard = Arc::new(AddressTxShardReader::open(&shard_path).unwrap());

        // Also wire live_tail with tx0 & tx5 message_hashes to test getMessageStatus (JSON + wincode)!
        let live = Arc::new(LiveSignatureStore::in_memory());
        let mh0 = tx0.message_hash.unwrap();
        let mh5 = tx5.message_hash.unwrap();
        live.insert_batch(&[
            LiveSignatureEntry {
                message_hash: mh0,
                signature: tx0.signature,
                location: FullTxLocation {
                    slot: slot as u32,
                    tx_index: 0,
                    sig_ordinal: 0,
                },
            },
            LiveSignatureEntry {
                message_hash: mh0,
                signature: [0x99u8; 64],
                location: FullTxLocation {
                    slot: (slot + 5) as u32,
                    tx_index: 2,
                    sig_ordinal: 1,
                },
            },
            LiveSignatureEntry {
                message_hash: mh5,
                signature: tx5.signature,
                location: FullTxLocation {
                    slot: slot as u32,
                    tx_index: 5,
                    sig_ordinal: 5,
                },
            },
        ])
        .unwrap();

        let app = router(AppState {
            sig_index: None,
            msg_index: None,
            full_msg_index: None,
            sig_archive: None,
            live_tail: Some(live),
            address_index: Some(shard),
            blockhash_index: None,
            recent_blockhashes: None,
            id_maps: Arc::new(IdMapCatalog::new()),
            resolver: Arc::new(ChainedResolver::new(local, None)),
            message_hash_algo: MessageHashAlgo::Blake3,
            read_only: false,
            auth_token: None,
        });

        // 1. Direct O(1) GET /v1/tx/{slot}/{tx_index} AND /v1/tx/{slot}.{tx_index} (no hash index needed!)
        let resp_direct = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!(
                        "/v1/tx/{slot}/0?max_supported_transaction_version=0"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_direct.status(), StatusCode::OK);
        let direct_json: Value = serde_json::from_slice(
            &to_bytes(resp_direct.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(direct_json["slot"], slot);
        assert_eq!(
            direct_json["transaction"]["signatures"][0],
            format_signature_bs58(&tx0.signature)
        );

        let resp_dot = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!(
                        "/v1/tx/{slot}.5?max_supported_transaction_version=0"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_dot.status(), StatusCode::OK);

        // 2. POST /v1/txs with binary `wincode` LEB128 GetTransactionsRequestV1!
        let wreq = GetTransactionsRequestV1::from_locators(
            &[
                TxLocator::try_new(slot, 5).unwrap(),
                TxLocator::try_new(slot, 0).unwrap(),
            ],
            TX_REQ_FLAG_SUPPORT_V0,
        )
        .unwrap();
        let resp_txs = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/txs")
                    .header("content-type", WINCODE_CONTENT_TYPE)
                    .body(Body::from(wreq.to_wincode_bytes().unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_txs.status(), StatusCode::OK);
        let txs_json: Value = serde_json::from_slice(
            &to_bytes(resp_txs.into_body(), 2 * 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(txs_json["count"], 2);
        assert_eq!(txs_json["found"], 2);
        assert_eq!(txs_json["results"][0]["slot"], slot);
        assert_eq!(txs_json["results"][0]["txIndex"], 0);
        assert!(txs_json["results"][0].get("locator").is_none());
        assert_eq!(txs_json["results"][1]["slot"], slot);
        assert_eq!(txs_json["results"][1]["txIndex"], 5);

        // 3. POST /v1/message-status in binary `wincode` (unscoped -> 2 occurrences; slot-scoped -> 1)
        let mreq_all = GetMessageStatusRequestV1 {
            version: WIRE_VERSION_V1,
            flags: MSG_STATUS_FLAG_INCLUDE_SIGNATURE | MSG_STATUS_FLAG_SEARCH_HISTORY,
            message_hash: mh0,
            hint: MessageStatusHintV1::None,
        };
        let resp_ms_all = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/message-status")
                    .header("content-type", WINCODE_CONTENT_TYPE)
                    .header("accept", WINCODE_CONTENT_TYPE)
                    .body(Body::from(encode_wincode(&mreq_all).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_ms_all.status(), StatusCode::OK);
        assert!(
            resp_ms_all
                .headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains(WINCODE_CONTENT_TYPE)
        );
        let ms_bytes = to_bytes(resp_ms_all.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let ms_decoded: GetMessageStatusResponseV1 = decode_wincode_bounded(&ms_bytes).unwrap();
        assert_eq!(ms_decoded.status, MSG_STATUS_FOUND);
        assert_eq!(ms_decoded.occurrences.len(), 2);
        assert_eq!(
            TxLocator(ms_decoded.occurrences[0].locator),
            TxLocator::try_new(slot, 0).unwrap()
        );
        assert_eq!(ms_decoded.occurrences[0].signature, Some(tx0.signature));

        let mreq_scoped = GetMessageStatusRequestV1 {
            version: WIRE_VERSION_V1,
            flags: 0,
            message_hash: mh0,
            hint: MessageStatusHintV1::Slot(slot + 5),
        };
        let resp_ms_scoped = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/message-status")
                    .header("content-type", WINCODE_CONTENT_TYPE)
                    .header("accept", WINCODE_CONTENT_TYPE)
                    .body(Body::from(encode_wincode(&mreq_scoped).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let ms_scoped: GetMessageStatusResponseV1 = decode_wincode_bounded(
            &to_bytes(resp_ms_scoped.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(ms_scoped.occurrences.len(), 1);
        assert_eq!(
            TxLocator(ms_scoped.occurrences[0].locator),
            TxLocator::try_new(slot + 5, 2).unwrap()
        );
        assert!(ms_scoped.occurrences[0].signature.is_none());

        // 4. POST /v1/address-txs binary `wincode` with PdaScopeV1::All + 2-page cursor pagination!
        let areq_p1 = GetTransactionsForAddressRequestV1 {
            version: WIRE_VERSION_V1,
            flags: REQ_FLAG_DESCENDING | REQ_FLAG_INCLUDE_STATUS_BITMAP,
            pubkey: wallet_pk,
            pda_scope: PdaScopeV1::All,
            cursor: 0,
            until_cursor: 0,
            max_slots: 1,
            max_inline_offsets: 100,
        };
        let resp_a1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/address-txs")
                    .header("content-type", WINCODE_CONTENT_TYPE)
                    .header("accept", WINCODE_CONTENT_TYPE)
                    .body(Body::from(encode_wincode(&areq_p1).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_a1.status(), StatusCode::OK);
        let p1_bytes = to_bytes(resp_a1.into_body(), 1024 * 1024).await.unwrap();
        let p1 = AddressTxPageV1::from_wincode_bytes(&p1_bytes)
            .unwrap()
            .decode_entries()
            .unwrap();
        assert!(p1.has_more);
        assert_eq!(p1.slots.len(), 1);
        assert_eq!(p1.slots[0].slot, slot + 10);
        assert_eq!(p1.related_accounts.len(), 1);
        assert_eq!(p1.related_accounts[0].address, pda_extra);
        match &p1.slots[0].hits {
            DecodedSlotHits::Single(tx) => {
                assert_eq!(tx.err, Some(true));
                assert_eq!(tx.account_indices, vec![0, 1]);
            }
            other => panic!("expected Single, got {other:?}"),
        }

        // Page 2 using next_cursor
        let areq_p2 = GetTransactionsForAddressRequestV1 {
            cursor: p1.next_cursor.unwrap().raw(),
            ..areq_p1
        };
        let resp_a2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/address-txs")
                    .header("content-type", WINCODE_CONTENT_TYPE)
                    .header("accept", WINCODE_CONTENT_TYPE)
                    .body(Body::from(encode_wincode(&areq_p2).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_a2.status(), StatusCode::OK);
        let p2 = AddressTxPageV1::from_wincode_bytes(
            &to_bytes(resp_a2.into_body(), 1024 * 1024).await.unwrap(),
        )
        .unwrap()
        .decode_entries()
        .unwrap();
        assert!(!p2.has_more);
        assert_eq!(p2.slots.len(), 1);
        assert_eq!(p2.slots[0].slot, slot);

        // 5. GET /v1/address/{wallet}/related + GET /v1/block/{slot}/txs?account={acct0}
        let resp_rel = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/v1/address/{acct0_b58}/related"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_rel.status(), StatusCode::OK);
        let rel_json: Value =
            serde_json::from_slice(&to_bytes(resp_rel.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(rel_json["count"], 2);

        let resp_blk = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!(
                        "/v1/block/{slot}/txs?account={acct0_b58}&max_supported_transaction_version=0"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_blk.status(), StatusCode::OK);
        let blk_json: Value = serde_json::from_slice(
            &to_bytes(resp_blk.into_body(), 2 * 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(blk_json["count"].as_u64().unwrap() >= 1);

        // 6. JSON-RPC 2.0 batch exercising all 5 new/extended RPC methods!
        let rpc_batch = json!([
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "getTransaction",
                "params": [format!("{slot}.0"), { "encoding": "json", "maxSupportedTransactionVersion": 0 }]
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "getTransactions",
                "params": [[format!("{slot}.0"), format!("{slot}.5")], { "encoding": "json", "maxSupportedTransactionVersion": 0 }]
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "getMessageStatus",
                "params": [format_message_hash_bs58(&mh0), { "includeSignature": true }]
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "getTransactionsForAddress",
                "params": [acct0_b58, { "pdaScope": "all", "maxSlots": 1, "encoding": "wincodeBase64" }]
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "getBlockTransactions",
                "params": [slot, { "account": acct0_b58, "maxSupportedTransactionVersion": 0 }]
            }
        ]);
        let resp_rpc = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/")
                    .header("content-type", "application/json")
                    .body(Body::from(rpc_batch.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_rpc.status(), StatusCode::OK);
        let rpc_val: Value = serde_json::from_slice(
            &to_bytes(resp_rpc.into_body(), 4 * 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(rpc_val[0]["result"]["slot"], slot);
        assert_eq!(rpc_val[1]["result"].as_array().unwrap().len(), 2);
        assert!(rpc_val[2]["result"].get("status").is_none());
        assert_eq!(
            rpc_val[2]["result"]["occurrences"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(rpc_val[3]["result"]["encoding"], "wincodeBase64");
        let b64_bytes = BASE64
            .decode(rpc_val[3]["result"]["data"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            AddressTxPageV1::from_wincode_bytes(&b64_bytes)
                .unwrap()
                .decode_entries()
                .unwrap()
                .slots[0]
                .slot,
            slot + 10
        );
        assert!(!rpc_val[4]["result"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn sha256_bztx02_and_resolver_end_to_end() {
        let dir = TempDir::new();
        let fixture = StdPath::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../bench/sample-block/fixtures/block.compact-v2.zst");

        let bzid_path = dir.0.join("slot355294915-sha256.bzid");
        let (id_meta, _) = build_id_map_from_single_block_zst(
            &fixture,
            822,
            &bzid_path,
            RecomputeOptions {
                verify_all_ed25519: false,
                threads: Some(2),
                sync: false,
                hash_algo: MessageHashAlgo::Sha256,
            },
        )
        .unwrap();
        assert_eq!(id_meta.hash_algo, MessageHashAlgo::Sha256);

        let id_reader = IdMapReader::open(&bzid_path, true).unwrap();
        let (sig0, sha_mh0) = id_reader.get_at(355_294_915, 0).unwrap().unwrap();

        let idx_dir = dir.0.join("bztx02-sha256");
        {
            let mut w = FullMsgStage1Writer::open_or_create_with_algo(
                &idx_dir,
                None,
                10_000,
                false,
                MessageHashAlgo::Sha256,
            )
            .unwrap();
            w.begin_epoch(822).unwrap();
            w.push_batch(&[FullMsgEntry {
                message_hash: sha_mh0,
                slot: 355_294_915,
                tx_index: 0,
                sig_ordinal: 0,
            }])
            .unwrap();
            w.finish_epoch(822).unwrap();
        }
        let meta = finalize_full_msg_index(&idx_dir, None, 12, 1, false, false).unwrap();
        assert_eq!(meta.hash_algo, MessageHashAlgo::Sha256);

        let full_cat = Arc::new(FullMsgIndexCatalog::from_single(&idx_dir).unwrap());
        assert_eq!(full_cat.hash_algo(), Some(MessageHashAlgo::Sha256));

        let mut local = LocalCompactV2Resolver::new();
        local.add_single_block_zst(&fixture).unwrap();

        let mut id_catalog = IdMapCatalog::new();
        id_catalog.add(id_reader);

        let app = router(AppState {
            sig_index: None,
            msg_index: None,
            full_msg_index: Some(full_cat),
            sig_archive: None,
            live_tail: None,
            address_index: None,
            blockhash_index: None,
            recent_blockhashes: None,
            id_maps: Arc::new(id_catalog),
            resolver: Arc::new(ChainedResolver::new(local, None)),
            message_hash_algo: MessageHashAlgo::Sha256,
            read_only: false,
            auth_token: None,
        });

        // 1. /v1/stats reports sha256 on both server and BZTX02 metadata
        let resp_stats = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/stats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_stats.status(), StatusCode::OK);
        let stats_val: Value =
            serde_json::from_slice(&to_bytes(resp_stats.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(stats_val["message_hash_algo"], "sha256");
        assert_eq!(stats_val["full_msg_index"]["hash_algo"], "sha256");

        // 2. GET /v1/tx/{sha256_hex} resolves and verifies against plain SHA-256(wire_message)
        let sha_hex = tx_index::format_message_hash_hex(&sha_mh0);
        let resp_tx = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/v1/tx/{sha_hex}?max_supported_transaction_version=0"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_tx.status(), StatusCode::OK);
        let tx_val: Value =
            serde_json::from_slice(&to_bytes(resp_tx.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(tx_val["slot"], 355_294_915);
        assert_eq!(
            tx_val["transaction"]["signatures"][0],
            format_signature_bs58(&sig0)
        );
    }

    #[tokio::test]
    async fn srfc19_tx_status_batch_blockhash_expiry_and_compat_keys() {
        use tx_index::{Bzbh01Builder, pad_txid_compat};

        let dir = TempDir::new();
        let bh_file = dir.0.join("blockhashes.bzbh01");
        let bh_spill = dir.0.join("bh-spill");

        // Build a 300-block BZBH01 with skipped slots (exact 150-block expiry!)
        let mut blocks = Vec::new();
        let mut s = 10_000u64;
        for i in 0u64..300 {
            s += if i % 5 == 0 { 2 } else { 1 };
            let bh = solana_message_hash(&s.to_le_bytes());
            blocks.push((s, bh));
        }
        let mut builder = Bzbh01Builder::create(&bh_file, &bh_spill, 10).unwrap();
        for &(slot, bh) in &blocks {
            builder.push_block(slot, bh).unwrap();
        }
        builder.finish(false).unwrap();
        let bh_catalog = Arc::new(BlockhashCatalog::open(&bh_file).unwrap());

        let live = Arc::new(LiveSignatureStore::in_memory());
        let txid_landed = solana_message_hash(b"srfc19-landed-tx");
        let txid_expired = solana_message_hash(b"srfc19-expired-tx");
        let txid_pending = solana_message_hash(b"srfc19-pending-tx");
        let txid_nonce = solana_message_hash(b"srfc19-durable-nonce-tx");
        let land_slot = blocks[10].0; // within [blocks[5].0, blocks[155].0]
        let sig_landed = [0x21u8; 64];
        let sig_nonce = [0x22u8; 64];
        live.insert_batch(&[
            LiveSignatureEntry {
                message_hash: txid_landed,
                signature: sig_landed,
                location: FullTxLocation {
                    slot: land_slot as u32,
                    tx_index: 7,
                    sig_ordinal: 0,
                },
            },
            LiveSignatureEntry {
                message_hash: txid_nonce,
                signature: sig_nonce,
                location: FullTxLocation {
                    slot: blocks[200].0 as u32,
                    tx_index: 3,
                    sig_ordinal: 1,
                },
            },
        ])
        .unwrap();

        let app = router(AppState {
            sig_index: None,
            msg_index: None,
            full_msg_index: None,
            sig_archive: None,
            live_tail: Some(live),
            address_index: None,
            blockhash_index: Some(bh_catalog),
            recent_blockhashes: None,
            id_maps: Arc::new(IdMapCatalog::new()),
            resolver: Arc::new(ChainedResolver::default()),
            message_hash_algo: MessageHashAlgo::Blake3,
            read_only: false,
            auth_token: None,
        });

        let bh_old = format_pubkey_bs58(&blocks[5].1); // expired (lastValidSlot = blocks[155].0 <= tip)
        let bh_recent = format_pubkey_bs58(&blocks[260].1); // active (within 150 blocks of tip)
        let bh_nonce = format_pubkey_bs58(&[0x77u8; 32]); // durable nonce (not in BZBH01)
        let txid_landed_hex = format_txid_hex(&txid_landed);
        let txid_landed_upper = txid_landed_hex.to_ascii_uppercase();
        let txid_landed_padded_b58 = format_signature_bs58(&pad_txid_compat(&txid_landed));

        // 1. GET /v1/tx-status/{uppercase_hex}?recentBlockhash=... -> found + lowercase 64-char hex txid + blockhashSlot/lastValidSlot
        let resp_found = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/v1/tx-status/{txid_landed_upper}?recentBlockhash={bh_old}&includeSignature=true"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_found.status(), StatusCode::OK);
        let v_found: Value =
            serde_json::from_slice(&to_bytes(resp_found.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert!(v_found.get("txid").is_none());
        assert!(v_found.get("version").is_none());
        assert!(v_found.get("status").is_none());
        assert!(v_found.get("contextSlot").is_none());
        assert_eq!(v_found["blockhashSlot"], blocks[5].0);
        assert_eq!(v_found["lastValidSlot"], blocks[155].0);
        assert_eq!(v_found["occurrences"][0]["slot"], land_slot);
        assert_eq!(v_found["occurrences"][0]["txIndex"], 7);

        // 2. Agave 64B padded compatibility key base58(txid || 0xff*32) resolves cleanly!
        let resp_padded = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/tx-status/{txid_landed_padded_b58}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_padded.status(), StatusCode::OK);
        let v_padded: Value = serde_json::from_slice(
            &to_bytes(resp_padded.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(v_padded.get("txid").is_none());
        assert_eq!(v_padded["occurrences"][0]["slot"], land_slot);

        // 3. Expired transaction with old recentBlockhash -> definitive expired: true (both JSON and binary wincode!)
        let txid_expired_hex = format_txid_hex(&txid_expired);
        let resp_exp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/v1/tx-status/{txid_expired_hex}?recentBlockhash={bh_old}"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_exp.status(), StatusCode::OK);
        let v_exp: Value =
            serde_json::from_slice(&to_bytes(resp_exp.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(v_exp["expired"], true);
        assert!(v_exp.get("status").is_none());
        assert_eq!(v_exp["blockhashSlot"], blocks[5].0);
        assert_eq!(v_exp["lastValidSlot"], blocks[155].0);
        assert!(v_exp.get("contextSlot").is_none());
        assert!(v_exp["occurrences"].as_array().unwrap().is_empty());

        let resp_exp_bin = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/v1/tx-status/{txid_expired_hex}?recentBlockhash={bh_old}"
                    ))
                    .header("accept", WINCODE_CONTENT_TYPE)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bin_decoded: GetMessageStatusResponseV1 = decode_wincode_bounded(
            &to_bytes(resp_exp_bin.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(bin_decoded.status, MSG_STATUS_EXPIRED);
        assert_eq!(bin_decoded.context_slot, blocks[299].0);

        // 4. JSON-RPC getTransactionStatuses batch (landed + expired + live-pending + durable-nonce) + getBlockhashStatus
        let rpc_batch = json!([
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "getTransactionStatuses",
                "params": [[
                    { "txid": txid_landed_hex, "recentBlockhash": bh_old },
                    { "txid": txid_expired_hex, "recentBlockhash": bh_old },
                    { "txid": format_txid_hex(&txid_pending), "recentBlockhash": bh_recent },
                    { "txid": format_txid_hex(&txid_nonce), "recentBlockhash": bh_nonce }
                ]]
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "getBlockhashStatus",
                "params": [bh_old]
            }
        ]);
        let resp_rpc = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/")
                    .header("content-type", "application/json")
                    .body(Body::from(rpc_batch.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_rpc.status(), StatusCode::OK);
        let rpc_val: Value =
            serde_json::from_slice(&to_bytes(resp_rpc.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        let statuses = rpc_val[0]["result"]["value"].as_array().unwrap();
        assert_eq!(rpc_val[0]["result"]["context"]["slot"], blocks[299].0);
        assert_eq!(statuses[0]["occurrences"].as_array().unwrap().len(), 1);
        assert_eq!(statuses[1]["expired"], true);
        assert!(statuses[1]["occurrences"].as_array().unwrap().is_empty());
        assert!(statuses[2].get("expired").is_none()); // active blockhash -> not expired!
        assert!(statuses[2]["occurrences"].as_array().unwrap().is_empty());
        assert_eq!(statuses[3]["occurrences"].as_array().unwrap().len(), 1); // durable nonce -> not falsely filtered!
        assert_eq!(rpc_val[1]["result"]["slot"], blocks[5].0);
        assert_eq!(rpc_val[1]["result"]["lastValidSlot"], blocks[155].0);
        assert_eq!(rpc_val[1]["result"]["expired"], true);

        // 5. GET /v1/blockhash/{bh_recent}
        let resp_bh = app
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/blockhash/{bh_recent}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_bh.status(), StatusCode::OK);
        let bh_json: Value =
            serde_json::from_slice(&to_bytes(resp_bh.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(bh_json["found"], true);
        assert_eq!(bh_json["slot"], blocks[260].0);
        assert!(bh_json["lastValidSlot"].is_null());
        assert_eq!(bh_json["expired"], false);
    }

    #[tokio::test]
    async fn read_only_and_bearer_auth_guard_enforced() {
        let app = router(AppState {
            sig_index: None,
            msg_index: None,
            full_msg_index: None,
            sig_archive: None,
            live_tail: Some(Arc::new(LiveSignatureStore::in_memory())),
            address_index: None,
            blockhash_index: None,
            recent_blockhashes: None,
            id_maps: Arc::new(IdMapCatalog::new()),
            resolver: Arc::new(ChainedResolver::default()),
            message_hash_algo: MessageHashAlgo::Blake3,
            read_only: true,
            auth_token: Some(Arc::new("secret-demo-token".to_owned())),
        });

        // /healthz bypasses auth
        let r_health = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_health.status(), StatusCode::OK);

        // /v1/stats without token -> 401
        let r_unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/stats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_unauth.status(), StatusCode::UNAUTHORIZED);

        // /v1/stats with valid Bearer token -> 200
        let r_auth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/stats")
                    .header("authorization", "Bearer secret-demo-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_auth.status(), StatusCode::OK);

        // /v1/ingest in read-only mode -> 403 even with valid token
        let r_ro = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/ingest")
                    .header("authorization", "Bearer secret-demo-token")
                    .header("content-type", "application/json")
                    .body(Body::from("{\"entries\":[]}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ro.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn recent_blockhash_ring_expiry_valid_truthful_err_and_bin_routes() {
        let ring = Arc::new(RecentBlockhashRing::default());
        let mut entries = Vec::with_capacity(200);
        for i in 0u64..200 {
            let slot = 480_000_000 + i * 2;
            let bh = solana_message_hash(&slot.to_le_bytes());
            entries.push((slot, bh));
        }
        ring.replace_sorted(entries.clone());

        let live = Arc::new(LiveSignatureStore::in_memory());
        let tx_landed = solana_message_hash(b"ring-landed");
        let tx_miss = solana_message_hash(b"ring-miss");
        let land_slot = entries[195].0;
        live.insert_batch(&[LiveSignatureEntry {
            message_hash: tx_landed,
            signature: [0x33u8; 64],
            location: FullTxLocation {
                slot: land_slot as u32,
                tx_index: 4,
                sig_ordinal: 9,
            },
        }])
        .unwrap();

        let app = router(AppState {
            sig_index: None,
            msg_index: None,
            full_msg_index: None,
            sig_archive: None,
            live_tail: Some(live),
            address_index: None,
            blockhash_index: None,
            recent_blockhashes: Some(ring),
            id_maps: Arc::new(IdMapCatalog::new()),
            resolver: Arc::new(ChainedResolver::default()),
            message_hash_algo: MessageHashAlgo::Blake3,
            read_only: false,
            auth_token: None,
        });

        let bh_active = format_pubkey_bs58(&entries[190].1); // within 150 blocks
        let bh_expired_in_ring = format_pubkey_bs58(&entries[10].1); // age 189 (> 150), still in 300-ring
        let bh_expired_old = format_pubkey_bs58(&[0xeeu8; 32]); // not in ring -> expired!

        // 1. Truthful err omission (C1): BZTX02/live_tail never fabricates "err": false
        let resp_landed = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/v1/tx-status/{}.json",
                        format_txid_hex(&tx_landed)
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_landed.status(), StatusCode::OK);
        let v_landed: Value = serde_json::from_slice(
            &to_bytes(resp_landed.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(v_landed["occurrences"][0]["slot"], land_slot);
        assert!(v_landed["occurrences"][0].get("err").is_none());

        // 2. First-class `.bin` suffix on `/v1/tx-status/<txid>.bin` returns Wincode with TX_ERR_UNKNOWN
        let resp_bin = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/tx-status/{}.bin", format_txid_hex(&tx_landed)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_bin.status(), StatusCode::OK);
        let decoded = GetMessageStatusResponseV1::from_wincode_bytes(
            &to_bytes(resp_bin.into_body(), 1024 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(decoded.status, MSG_STATUS_FOUND);
        assert_eq!(decoded.occurrences[0].err_flag, TX_ERR_UNKNOWN);
        assert!(decoded.is_immutable());

        // 3. Active blockhash -> blockhashValid: true, NOT expired
        let resp_active = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/v1/tx-status/{}?recentBlockhash={bh_active}&scope=recent",
                        format_txid_hex(&tx_miss)
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let v_active: Value = serde_json::from_slice(
            &to_bytes(resp_active.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(v_active["blockhashValid"], true);
        assert_eq!(v_active["blockhashSlot"], entries[190].0);
        assert!(v_active.get("expired").is_none());

        // 4. Expired blockhash in ring (age > 150) -> expired: true + exact slot & lastValidSlot
        let resp_exp1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/v1/tx-status/{}?recentBlockhash={bh_expired_in_ring}&scope=recent",
                        format_txid_hex(&tx_miss)
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let v_exp1: Value =
            serde_json::from_slice(&to_bytes(resp_exp1.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(v_exp1["expired"], true);
        assert_eq!(v_exp1["blockhashSlot"], entries[10].0);
        assert_eq!(v_exp1["lastValidSlot"], entries[160].0);

        // 5. Old blockhash evicted from RAM ring -> expired: true (RAM-only check!)
        let resp_exp2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/v1/tx-status/{}.bin?recentBlockhash={bh_expired_old}&scope=recent",
                        format_txid_hex(&tx_miss)
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let dec_exp2 = GetMessageStatusResponseV1::from_wincode_bytes(
            &to_bytes(resp_exp2.into_body(), 1024 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(dec_exp2.status, MSG_STATUS_EXPIRED);
        assert!(dec_exp2.is_immutable());

        // 6. GET /v1/recent-blockhashes.bin roundtrip
        let resp_rbh = app
            .oneshot(
                Request::builder()
                    .uri("/v1/recent-blockhashes.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_rbh.status(), StatusCode::OK);
        let rbh = tx_index::RecentBlockhashesV1::from_wincode_bytes(
            &to_bytes(resp_rbh.into_body(), 1024 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(rbh.tip_slot, entries[199].0);
        assert_eq!(rbh.entries.len(), 200);
    }
}
