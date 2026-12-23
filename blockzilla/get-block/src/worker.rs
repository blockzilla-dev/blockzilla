use crate::archive_cache::ArchiveByteCache;
use crate::archive_schema::{MessageSchema, MetadataSchema};
use crate::rpc_access::{
    BackendReadTracker, DirectCacheVariant, RpcApiKeyRecord, api_key_digest, direct_cache_identity,
    parse_bearer_key, public_get_block_enabled,
};
use crate::storage_metrics::{StorageBackend, StorageMetrics, StorageSnapshot};
mod block_base64;
mod bundle_object;
#[cfg(feature = "cli")]
pub mod client;
mod foundation_archive;
mod foundation_first;
mod native_block;
mod native_hash;
mod native_reader;
mod recent_recovery;
mod resolution;
mod response_fill;
#[allow(dead_code)]
#[path = "../../../crates/compact-v2/blockzilla-compact-v2-reader/src/signed_message_wire.rs"]
mod signed_message_wire;
mod stored;
mod stream_parts;
mod tx_render;
mod unified_rpc;
use base64::Engine as _;
#[cfg(test)]
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use blockzilla_archive_v2::{
    ARCHIVE_V2_BLOCK_ACCESS_FILE, ARCHIVE_V2_BLOCKS_FILE, ARCHIVE_V2_GET_BLOCK_INDEX_FILE,
    ARCHIVE_V2_GET_BLOCK_INDEX_ROW_LEN, ARCHIVE_V2_TX_FLAG_HAS_METADATA,
    ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK, ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK,
    ArchiveV2BlockAccessBlob, ArchiveV2BlockAccessBlockhash, ArchiveV2BlockAccessPubkey,
    ArchiveV2GetBlockIndexRow, ArchiveV2HotBlockBlob, ArchiveV2HotBlockIndexRow,
    ArchiveV2HotInstructionData, ArchiveV2HotMessagePayload, ArchiveV2HotTxRow,
    ArchiveV2VoteHashRef, ArchiveV3Frame0Header, BlockzillaGetBlockBlobEncoding,
    BlockzillaGetBlockBundleV1, V3DecodeScratch, WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
    WINCODE_BLOCKZILLA_GET_BLOCK_BUNDLE_VERSION, decode_v3_concat_uncompressed_with_scratch,
    decode_v3_frame0, decode_v3_frames_to_hot_block_with_scratch,
    deserialize_archive_v2_hot_block_blob, is_v3_frame0,
};
use blockzilla_compact::{
    CompactInnerInstructions, CompactInstructionError as InstructionError, CompactLogStream,
    CompactMetaV1, CompactReturnData, CompactReward, CompactTokenBalance, CompactTransactionConfig,
    CompactTransactionError as StoredTransactionError, LogEvent, OwnedCompactAddressTableLookup,
    OwnedCompactRecentBlockhash,
};
use blockzilla_primitives::{
    CompactPubkey, PubkeyResolver, WincodeLeb128Config, wincode_leb128_config,
};
use blockzilla_program_logs::{program_logs, program_logs::ProgramLog};
use futures_channel::mpsc;
use futures_util::{SinkExt, StreamExt, future};
use ruzstd::decoding::StreamingDecoder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    io::{Read, Write},
    rc::Rc,
};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::JsCast;
use wasm_bindgen::JsValue;
use wincode::{SchemaRead, io::Reader};
use worker::{
    AnalyticsEngineDataPointBuilder, AnalyticsEngineDataset, Bucket, Cache, Fetch, Headers, Method,
    Range as R2Range, Request, RequestInit, Response, Result, RouteContext, Router, console_error,
    event,
};

const SIGNATURE_BYTES: u64 = 64;
const SLOTS_PER_EPOCH: u64 = 432_000;

const BLOCK_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";
const NULL_ROUTE_CACHE_CONTROL: &str = "public, max-age=60";
const INFO_CACHE_CONTROL: &str = "public, max-age=30";
const ERROR_CACHE_CONTROL: &str = "no-store";
const RPC_API_KEYS_BINDING: &str = "BZ_RPC_API_KEYS";
const RPC_METRICS_BINDING: &str = "BZ_RPC_METRICS";
const MAX_ARCHIVE_RANGE_BYTES: usize = 80 * 1024 * 1024;
const MAX_DECODED_BLOCK_BYTES: usize = 96 * 1024 * 1024;
const MAX_CACHED_RANGE_BYTES: usize = 2 * 1024 * 1024;

/// Canonical zone hostname used for Cache API keys so `archive.blockzilla.dev`,
/// `getblock.blockzilla.dev`, `gettransaction.blockzilla.dev`, and V3 routes share one edge cache
/// namespace (strictly partitioned by publication `generation`).
pub(super) const CANONICAL_CACHE_ORIGIN: &str = "https://archive.blockzilla.dev";

/// Extract the raw query string (without leading `?` or trailing `#fragment`) directly from
/// `web_sys::Request::url()`, avoiding `url::Url` / IDNA / ICU parsing on hot paths.
pub(super) fn raw_request_query(req: &Request) -> Option<String> {
    let raw_url = req.inner().url();
    let (_, after_q) = raw_url.split_once('?')?;
    let query = after_q.split_once('#').map_or(after_q, |(q, _)| q);
    (!query.is_empty()).then(|| query.to_owned())
}

pub(super) fn percent_decode_query_component(raw: &str) -> std::borrow::Cow<'_, str> {
    if !raw.as_bytes().iter().any(|&b| b == b'%' || b == b'+') {
        return std::borrow::Cow::Borrowed(raw);
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(h), Some(l)) = (hi, lo) {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    std::borrow::Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

pub(super) fn iter_query_pairs(
    query: &str,
) -> impl Iterator<Item = (std::borrow::Cow<'_, str>, std::borrow::Cow<'_, str>)> {
    query.split('&').filter(|s| !s.is_empty()).map(|pair| {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        (
            percent_decode_query_component(k),
            percent_decode_query_component(v),
        )
    })
}

pub(super) fn push_form_urlencoded(out: &mut String, input: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in input.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'*' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => {
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
        }
    }
}

pub(super) fn append_query_param(url: &mut String, first: bool, key: &str, value: &str) {
    url.push(if first { '?' } else { '&' });
    push_form_urlencoded(url, key);
    url.push('=');
    push_form_urlencoded(url, value);
}

#[cfg(test)]
fn split_authority_host_port(authority: &str) -> Option<(&str, Option<u16>)> {
    if authority.is_empty()
        || authority.contains('@')
        || authority
            .bytes()
            .any(|b| !b.is_ascii_graphic() || matches!(b, b'/' | b'?' | b'#' | b'\\'))
    {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &authority[..=close + 1];
        if close == 0
            || !rest[..close]
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return None;
        }
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            None
        } else {
            let p = after.strip_prefix(':')?;
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(p.parse::<u16>().ok()?)
        };
        return Some((host, port));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (h, Some(p.parse::<u16>().ok()?))
        }
        None => (authority, None),
    };
    if host.is_empty()
        || host.starts_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return None;
    }
    Some((host, port))
}

#[cfg(test)]
pub(super) fn parse_ascii_endpoint_origin(
    endpoint: &str,
    allowed_paths: &[&str],
    allow_test_loopback: bool,
) -> std::result::Result<String, ()> {
    if endpoint.contains('?') || endpoint.contains('#') {
        return Err(());
    }
    let (scheme, rest, default_port) = if let Some(rest) = endpoint.strip_prefix("https://") {
        ("https", rest, 443u16)
    } else if let Some(rest) = endpoint.strip_prefix("http://") {
        ("http", rest, 80u16)
    } else {
        return Err(());
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if !allowed_paths.contains(&path) {
        return Err(());
    }
    let (host, port) = split_authority_host_port(authority).ok_or(())?;
    let host_lower = host.to_ascii_lowercase();
    let is_loopback = cfg!(test)
        && allow_test_loopback
        && scheme == "http"
        && matches!(host_lower.as_str(), "127.0.0.1" | "localhost" | "[::1]");
    if scheme != "https" && !is_loopback {
        return Err(());
    }
    let mut origin = String::with_capacity(scheme.len() + 3 + host_lower.len() + 6);
    origin.push_str(scheme);
    origin.push_str("://");
    origin.push_str(&host_lower);
    if let Some(p) = port
        && p != default_port
    {
        origin.push(':');
        origin.push_str(&p.to_string());
    }
    Ok(origin)
}

// Only immutable archive bytes enter this cache. Keys include the complete
// source identity and an explicit publication generation. No request handles,
// credentials, API-key records, or customer data are retained here.
thread_local! {
    static ARCHIVE_BYTES: RefCell<ArchiveByteCache> = RefCell::new(ArchiveByteCache::new(8 * 1024 * 1024, 512));
    static OBJECT_SIZE_CACHE: RefCell<rustc_hash::FxHashMap<String, u64>> =
        RefCell::new(rustc_hash::FxHashMap::default());
}

const OBJECT_SIZE_CACHE_MAX_ENTRIES: usize = 512;

fn get_cached_object_size(generation: &str, path: &str) -> Option<u64> {
    let key = format!("{generation}\0{path}");
    OBJECT_SIZE_CACHE.with(|cell| cell.borrow().get(&key).copied())
}

fn put_cached_object_size(generation: &str, path: &str, size: u64) {
    let key = format!("{generation}\0{path}");
    OBJECT_SIZE_CACHE.with(|cell| {
        let mut map = cell.borrow_mut();
        if map.len() >= OBJECT_SIZE_CACHE_MAX_ENTRIES && !map.contains_key(&key) {
            map.clear();
        }
        map.insert(key, size);
    });
}

struct PendingCachePuts {
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    context: Rc<worker::Context>,
    #[cfg(target_arch = "wasm32")]
    entries: RefCell<Vec<(String, JsValue)>>,
}

impl PendingCachePuts {
    fn new(context: Rc<worker::Context>) -> Self {
        Self {
            context,
            #[cfg(target_arch = "wasm32")]
            entries: RefCell::new(Vec::new()),
        }
    }

    fn flush(&self) {
        #[cfg(target_arch = "wasm32")]
        {
            let batch = self.entries.take();
            if batch.is_empty() {
                return;
            }
            let js_entries = js_sys::Array::new_with_length(batch.len() as u32);
            for (idx, (key, resp)) in batch.into_iter().enumerate() {
                let pair = js_sys::Array::of2(&JsValue::from_str(&key), &resp);
                js_entries.set(idx as u32, pair.into());
            }
            let promise = bzCachePutBatch(&js_entries);
            self.context.wait_until(async move {
                let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
            });
        }
    }
}

impl Drop for PendingCachePuts {
    fn drop(&mut self) {
        self.flush();
    }
}

#[derive(Clone)]
struct ArchiveCache {
    origin: String,
    generation: String,
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    context: Rc<worker::Context>,
    pending_puts: Rc<PendingCachePuts>,
}

impl ArchiveCache {
    fn new(origin: String, generation: String, context: Rc<worker::Context>) -> Self {
        let pending_puts = Rc::new(PendingCachePuts::new(context.clone()));
        Self {
            origin,
            generation,
            context,
            pending_puts,
        }
    }

    fn flush_pending(&self) {
        self.pending_puts.flush();
    }
}

fn base58_32(bytes: &[u8; 32]) -> String {
    let mut buf = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
    let len = five8::encode_32(bytes, &mut buf) as usize;
    // five8 writes only Bitcoin base58 alphabet bytes, which are valid UTF-8.
    unsafe { String::from_utf8_unchecked(buf[..len].to_vec()) }
}

#[cfg(test)]
fn base58_64(bytes: &[u8; 64]) -> String {
    let mut buf = [0u8; five8::BASE58_ENCODED_64_MAX_LEN];
    let len = five8::encode_64(bytes, &mut buf) as usize;
    // five8 writes only Bitcoin base58 alphabet bytes, which are valid UTF-8.
    unsafe { String::from_utf8_unchecked(buf[..len].to_vec()) }
}

use blockzilla_rpc_render::JSON_STREAM_CHUNK_BYTES;

/// Async Worker streaming adapter over the shared `blockzilla_rpc_render::JsonByteWriter`.
/// Inherits branchless `U8_DEC_LUT`, `JSON_ESCAPE_LUT`, SIMD Base64 (NEON/SSSE3/WASM SIMD128),
/// and lazy 256-slot Base58 pubkey quote caching via `Deref`/`DerefMut`.
struct JsonByteWriter {
    inner: blockzilla_rpc_render::JsonByteWriter,
    channel: Option<JsonChannelSink>,
}

/// Number of full 128 KiB streaming chunks emitted before yielding one macrotask turn
/// (`setTimeout(resolve, 0)`) on Cloudflare Workers so large 2–7 MB block renders never starve
/// co-resident requests' R2 or `bz-2` I/O completions on the single-threaded V8 isolate.
#[cfg(target_arch = "wasm32")]
const STREAM_YIELD_EVERY_CHUNKS: u8 = 4;

struct JsonChannelSink {
    sender: mpsc::Sender<std::result::Result<Vec<u8>, worker::Error>>,
    #[cfg_attr(not(test), allow(dead_code))]
    sent_bytes: usize,
    #[cfg(target_arch = "wasm32")]
    chunks_since_yield: u8,
    failed: bool,
}

impl std::ops::Deref for JsonByteWriter {
    type Target = blockzilla_rpc_render::JsonByteWriter;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl std::ops::DerefMut for JsonByteWriter {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl JsonByteWriter {
    #[inline]
    fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: blockzilla_rpc_render::JsonByteWriter::with_capacity(capacity),
            channel: None,
        }
    }

    #[inline]
    fn with_capacity_unindexed(capacity: usize) -> Self {
        Self {
            inner: blockzilla_rpc_render::JsonByteWriter::with_capacity_unindexed(capacity),
            channel: None,
        }
    }

    #[inline]
    fn channel(
        threshold: usize,
        sender: mpsc::Sender<std::result::Result<Vec<u8>, worker::Error>>,
    ) -> Self {
        Self {
            inner: blockzilla_rpc_render::JsonByteWriter::streaming(threshold),
            channel: Some(JsonChannelSink {
                sender,
                sent_bytes: 0,
                #[cfg(target_arch = "wasm32")]
                chunks_since_yield: 0,
                failed: false,
            }),
        }
    }

    #[inline]
    fn into_inner(self) -> Vec<u8> {
        if self.channel.is_some() {
            Vec::new()
        } else {
            self.inner.into_inner()
        }
    }

    #[cfg(test)]
    fn sent_bytes(&self) -> usize {
        self.channel.as_ref().map_or(0, |c| c.sent_bytes)
    }

    async fn flush_chunk_async(&mut self) -> std::result::Result<(), String> {
        let Some(sink) = self.channel.as_mut() else {
            return Ok(());
        };
        if sink.failed {
            return Ok(());
        }
        let Some(chunk) = self.inner.take_chunk() else {
            return Ok(());
        };
        let chunk_len = chunk.len();
        if sink.sender.send(Ok(chunk)).await.is_err() {
            sink.failed = true;
            return Err("response stream closed before chunk could be sent".to_string());
        }
        sink.sent_bytes = sink.sent_bytes.saturating_add(chunk_len);
        #[cfg(target_arch = "wasm32")]
        if chunk_len >= JSON_STREAM_CHUNK_BYTES {
            sink.chunks_since_yield = sink.chunks_since_yield.saturating_add(1);
            if sink.chunks_since_yield >= STREAM_YIELD_EVERY_CHUNKS {
                sink.chunks_since_yield = 0;
                let _ = wasm_bindgen_futures::JsFuture::from(bzYieldEventLoop()).await;
            }
        }
        Ok(())
    }
}

impl Write for JsonByteWriter {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buf)
    }

    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod json_writer_tests {
    use super::*;
    use futures_util::FutureExt;

    #[test]
    fn channel_preserves_record_bytes_and_flush_boundaries() {
        let (sender, mut receiver) = mpsc::channel(4);
        let mut writer = JsonByteWriter::channel(1024, sender);
        let prefix = vec![b'a'; 1017];
        let record = vec![b'b'; 2301];
        writer.raw(&prefix);
        writer.raw(&record);
        assert_eq!(writer.pending_bytes(), prefix.len() + record.len());
        assert_eq!(writer.sent_bytes(), 0);
        writer.flush_chunk_async().now_or_never().unwrap().unwrap();
        let chunk = receiver.next().now_or_never().unwrap().unwrap().unwrap();
        assert_eq!(chunk, [prefix, record].concat());
        assert_eq!(writer.pending_bytes(), 0);
        assert_eq!(writer.len(), chunk.len());
        assert_eq!(writer.sent_bytes(), chunk.len());
    }

    #[test]
    fn closed_channel_aborts_without_claiming_delivery() {
        let (sender, receiver) = mpsc::channel(1);
        let mut writer = JsonByteWriter::channel(1024, sender);
        writer.raw(b"{\"unfinished\":");
        drop(receiver);
        let error = writer
            .flush_chunk_async()
            .now_or_never()
            .unwrap()
            .unwrap_err();
        assert!(error.contains("response stream closed"));
        assert_eq!(writer.sent_bytes(), 0);
    }

    #[test]
    fn key_memo_is_lazy_bounded_and_collision_safe() {
        let mut writer = JsonByteWriter::with_capacity(0);
        assert_eq!(writer.key_cache_entries(), 0);
        let mut collision = [0; 32];
        collision[4] = 255; // Same hash words as the all-zero key.
        let keys = [[0; 32], collision, [0; 32], [255; 32], [1; 32], collision];
        let mut expected = Vec::new();
        for key in &keys {
            writer.base58_32(key);
            expected.extend_from_slice(&serde_json::to_vec(&base58_32(key)).unwrap());
        }
        for value in 0u32..1024 {
            let mut key = [99; 32];
            key[..4].copy_from_slice(&value.to_le_bytes());
            writer.base58_32(&key);
            expected.extend_from_slice(&serde_json::to_vec(&base58_32(&key)).unwrap());
        }
        assert_eq!(writer.key_cache_entries(), 256);
        assert!(blockzilla_rpc_render::JsonByteWriter::key_cache_entry_bytes() * 256 <= 20 * 1024);
        assert_eq!(writer.into_inner(), expected);
    }

    #[test]
    fn quoted_signatures_match_reference_without_allocating_key_memo() {
        for signature in [[0; 64], [1; 64], [255; 64]] {
            let mut writer = JsonByteWriter::with_capacity(0);
            writer.base58_64(&signature);
            assert_eq!(writer.key_cache_entries(), 0);
            assert_eq!(
                writer.into_inner(),
                serde_json::to_vec(&base58_64(&signature)).unwrap()
            );
        }
    }

    #[test]
    fn decimal_strings_match_existing_rpc_formatter_for_all_u8_scales() {
        for decimals in 0u8..=255 {
            for amount in [0u64, 1, 5, 10, 100, 123_456, 1_000_000_000, u64::MAX] {
                let mut digits = itoa::Buffer::new();
                let mut writer = JsonByteWriter::with_capacity(0);
                writer.quoted_ui_amount(digits.format(amount).as_bytes(), decimals);
                assert_eq!(
                    writer.into_inner(),
                    serde_json::to_vec(&ui_amount_string(amount, decimals)).unwrap(),
                    "amount={amount} decimals={decimals}"
                );
            }
        }
    }
}

fn stream_optional_transaction_error(
    w: &mut JsonByteWriter,
    err: Option<&StoredTransactionError>,
) -> std::result::Result<(), String> {
    if let Some(err) = err {
        stream_stored_transaction_error(w, err)
    } else {
        w.raw(b"null");
        Ok(())
    }
}

fn stream_transaction_status(
    w: &mut JsonByteWriter,
    err: Option<&StoredTransactionError>,
) -> std::result::Result<(), String> {
    if let Some(err) = err {
        w.raw(b"{\"Err\":");
        stream_stored_transaction_error(w, err)?;
        w.raw(b"}");
    } else {
        w.raw(br#"{"Ok":null}"#);
    }
    Ok(())
}

fn stream_stored_transaction_error(
    w: &mut JsonByteWriter,
    err: &StoredTransactionError,
) -> std::result::Result<(), String> {
    let raw: &[u8] = match err {
        StoredTransactionError::AccountInUse => br#""AccountInUse""#,
        StoredTransactionError::AccountLoadedTwice => br#""AccountLoadedTwice""#,
        StoredTransactionError::AccountNotFound => br#""AccountNotFound""#,
        StoredTransactionError::ProgramAccountNotFound => br#""ProgramAccountNotFound""#,
        StoredTransactionError::InsufficientFundsForFee => br#""InsufficientFundsForFee""#,
        StoredTransactionError::InvalidAccountForFee => br#""InvalidAccountForFee""#,
        StoredTransactionError::AlreadyProcessed => br#""AlreadyProcessed""#,
        StoredTransactionError::BlockhashNotFound => br#""BlockhashNotFound""#,
        StoredTransactionError::InstructionError(index, err) => {
            w.raw(b"{\"InstructionError\":[");
            w.u64(u64::from(*index));
            w.raw(b",");
            stream_instruction_error(w, err)?;
            w.raw(b"]}");
            return Ok(());
        }
        StoredTransactionError::CallChainTooDeep => br#""CallChainTooDeep""#,
        StoredTransactionError::MissingSignatureForFee => br#""MissingSignatureForFee""#,
        StoredTransactionError::InvalidAccountIndex => br#""InvalidAccountIndex""#,
        StoredTransactionError::SignatureFailure => br#""SignatureFailure""#,
        StoredTransactionError::InvalidProgramForExecution => br#""InvalidProgramForExecution""#,
        StoredTransactionError::SanitizeFailure => br#""SanitizeFailure""#,
        StoredTransactionError::ClusterMaintenance => br#""ClusterMaintenance""#,
        StoredTransactionError::AccountBorrowOutstanding => br#""AccountBorrowOutstanding""#,
        StoredTransactionError::WouldExceedMaxBlockCostLimit => {
            br#""WouldExceedMaxBlockCostLimit""#
        }
        StoredTransactionError::UnsupportedVersion => br#""UnsupportedVersion""#,
        StoredTransactionError::InvalidWritableAccount => br#""InvalidWritableAccount""#,
        StoredTransactionError::WouldExceedMaxAccountCostLimit => {
            br#""WouldExceedMaxAccountCostLimit""#
        }
        StoredTransactionError::WouldExceedAccountDataBlockLimit => {
            br#""WouldExceedAccountDataBlockLimit""#
        }
        StoredTransactionError::TooManyAccountLocks => br#""TooManyAccountLocks""#,
        StoredTransactionError::AddressLookupTableNotFound => br#""AddressLookupTableNotFound""#,
        StoredTransactionError::InvalidAddressLookupTableOwner => {
            br#""InvalidAddressLookupTableOwner""#
        }
        StoredTransactionError::InvalidAddressLookupTableData => {
            br#""InvalidAddressLookupTableData""#
        }
        StoredTransactionError::InvalidAddressLookupTableIndex => {
            br#""InvalidAddressLookupTableIndex""#
        }
        StoredTransactionError::InvalidRentPayingAccount => br#""InvalidRentPayingAccount""#,
        StoredTransactionError::WouldExceedMaxVoteCostLimit => br#""WouldExceedMaxVoteCostLimit""#,
        StoredTransactionError::WouldExceedAccountDataTotalLimit => {
            br#""WouldExceedAccountDataTotalLimit""#
        }
        StoredTransactionError::DuplicateInstruction(index) => {
            w.raw(b"{\"DuplicateInstruction\":");
            w.u64(u64::from(*index));
            w.raw(b"}");
            return Ok(());
        }
        StoredTransactionError::InsufficientFundsForRent { account_index } => {
            w.raw(b"{\"InsufficientFundsForRent\":{\"account_index\":");
            w.u64(u64::from(*account_index));
            w.raw(b"}}");
            return Ok(());
        }
        StoredTransactionError::MaxLoadedAccountsDataSizeExceeded => {
            br#""MaxLoadedAccountsDataSizeExceeded""#
        }
        StoredTransactionError::InvalidLoadedAccountsDataSizeLimit => {
            br#""InvalidLoadedAccountsDataSizeLimit""#
        }
        StoredTransactionError::ResanitizationNeeded => br#""ResanitizationNeeded""#,
        StoredTransactionError::ProgramExecutionTemporarilyRestricted { account_index } => {
            w.raw(b"{\"ProgramExecutionTemporarilyRestricted\":{\"account_index\":");
            w.u64(u64::from(*account_index));
            w.raw(b"}}");
            return Ok(());
        }
        StoredTransactionError::UnbalancedTransaction => br#""UnbalancedTransaction""#,
        StoredTransactionError::ProgramCacheHitMaxLimit => br#""ProgramCacheHitMaxLimit""#,
        StoredTransactionError::CommitCancelled => br#""CommitCancelled""#,
    };
    w.raw(raw);
    Ok(())
}

fn stream_instruction_error(
    w: &mut JsonByteWriter,
    err: &InstructionError,
) -> std::result::Result<(), String> {
    let raw: &[u8] = match err {
        InstructionError::GenericError => br#""GenericError""#,
        InstructionError::InvalidArgument => br#""InvalidArgument""#,
        InstructionError::InvalidInstructionData => br#""InvalidInstructionData""#,
        InstructionError::InvalidAccountData => br#""InvalidAccountData""#,
        InstructionError::AccountDataTooSmall => br#""AccountDataTooSmall""#,
        InstructionError::InsufficientFunds => br#""InsufficientFunds""#,
        InstructionError::IncorrectProgramId => br#""IncorrectProgramId""#,
        InstructionError::MissingRequiredSignature => br#""MissingRequiredSignature""#,
        InstructionError::AccountAlreadyInitialized => br#""AccountAlreadyInitialized""#,
        InstructionError::UninitializedAccount => br#""UninitializedAccount""#,
        InstructionError::UnbalancedInstruction => br#""UnbalancedInstruction""#,
        InstructionError::ModifiedProgramId => br#""ModifiedProgramId""#,
        InstructionError::ExternalAccountLamportSpend => br#""ExternalAccountLamportSpend""#,
        InstructionError::ExternalAccountDataModified => br#""ExternalAccountDataModified""#,
        InstructionError::ReadonlyLamportChange => br#""ReadonlyLamportChange""#,
        InstructionError::ReadonlyDataModified => br#""ReadonlyDataModified""#,
        InstructionError::DuplicateAccountIndex => br#""DuplicateAccountIndex""#,
        InstructionError::ExecutableModified => br#""ExecutableModified""#,
        InstructionError::RentEpochModified => br#""RentEpochModified""#,
        InstructionError::NotEnoughAccountKeys => br#""NotEnoughAccountKeys""#,
        InstructionError::AccountDataSizeChanged => br#""AccountDataSizeChanged""#,
        InstructionError::AccountNotExecutable => br#""AccountNotExecutable""#,
        InstructionError::AccountBorrowFailed => br#""AccountBorrowFailed""#,
        InstructionError::AccountBorrowOutstanding => br#""AccountBorrowOutstanding""#,
        InstructionError::DuplicateAccountOutOfSync => br#""DuplicateAccountOutOfSync""#,
        InstructionError::Custom(code) => {
            w.raw(b"{\"Custom\":");
            w.u64(u64::from(*code));
            w.raw(b"}");
            return Ok(());
        }
        InstructionError::InvalidError => br#""InvalidError""#,
        InstructionError::ExecutableDataModified => br#""ExecutableDataModified""#,
        InstructionError::ExecutableLamportChange => br#""ExecutableLamportChange""#,
        InstructionError::ExecutableAccountNotRentExempt => br#""ExecutableAccountNotRentExempt""#,
        InstructionError::UnsupportedProgramId => br#""UnsupportedProgramId""#,
        InstructionError::CallDepth => br#""CallDepth""#,
        InstructionError::MissingAccount => br#""MissingAccount""#,
        InstructionError::ReentrancyNotAllowed => br#""ReentrancyNotAllowed""#,
        InstructionError::MaxSeedLengthExceeded => br#""MaxSeedLengthExceeded""#,
        InstructionError::InvalidSeeds => br#""InvalidSeeds""#,
        InstructionError::InvalidRealloc => br#""InvalidRealloc""#,
        InstructionError::ComputationalBudgetExceeded => br#""ComputationalBudgetExceeded""#,
        InstructionError::PrivilegeEscalation => br#""PrivilegeEscalation""#,
        InstructionError::ProgramEnvironmentSetupFailure => br#""ProgramEnvironmentSetupFailure""#,
        InstructionError::ProgramFailedToComplete => br#""ProgramFailedToComplete""#,
        InstructionError::ProgramFailedToCompile => br#""ProgramFailedToCompile""#,
        InstructionError::Immutable => br#""Immutable""#,
        InstructionError::IncorrectAuthority => br#""IncorrectAuthority""#,
        InstructionError::BorshIoError(_) => br#""BorshIoError""#,
        InstructionError::AccountNotRentExempt => br#""AccountNotRentExempt""#,
        InstructionError::InvalidAccountOwner => br#""InvalidAccountOwner""#,
        InstructionError::ArithmeticOverflow => br#""ArithmeticOverflow""#,
        InstructionError::UnsupportedSysvar => br#""UnsupportedSysvar""#,
        InstructionError::IllegalOwner => br#""IllegalOwner""#,
        InstructionError::MaxAccountsDataAllocationsExceeded => {
            br#""MaxAccountsDataAllocationsExceeded""#
        }
        InstructionError::MaxAccountsExceeded => br#""MaxAccountsExceeded""#,
        InstructionError::MaxInstructionTraceLengthExceeded => {
            br#""MaxInstructionTraceLengthExceeded""#
        }
        InstructionError::BuiltinProgramsMustConsumeComputeUnits => {
            br#""BuiltinProgramsMustConsumeComputeUnits""#
        }
    };
    w.raw(raw);
    Ok(())
}

#[derive(Clone)]
struct ProfileHandle(Rc<RefCell<RequestProfile>>);

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RequestProfile {
    started_ms: f64,
    source_ranges_only: bool,
    warm_caches: bool,
    events: Vec<ProfileEvent>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProfileEvent {
    name: String,
    ms: f64,
    bytes: u64,
    detail: String,
    status: Option<u16>,
}

#[derive(Default)]
struct ProfileSummary {
    count: u32,
    total_ms: f64,
    bytes: u64,
}

impl ProfileHandle {
    fn new() -> Self {
        Self::with_source_ranges_only(false)
    }

    fn with_source_ranges_only(source_ranges_only: bool) -> Self {
        Self(Rc::new(RefCell::new(RequestProfile {
            started_ms: now_ms(),
            source_ranges_only,
            warm_caches: false,
            events: Vec::new(),
        })))
    }

    fn with_warm_caches() -> Self {
        Self(Rc::new(RefCell::new(RequestProfile {
            started_ms: now_ms(),
            source_ranges_only: false,
            warm_caches: true,
            events: Vec::new(),
        })))
    }

    fn source_ranges_only(&self) -> bool {
        self.0.borrow().source_ranges_only
    }

    fn warm_caches(&self) -> bool {
        self.0.borrow().warm_caches
    }

    fn record_elapsed(
        &self,
        name: &str,
        started_ms: f64,
        bytes: u64,
        detail: impl Into<String>,
        status: Option<u16>,
    ) {
        self.0.borrow_mut().events.push(ProfileEvent {
            name: name.to_string(),
            ms: (now_ms() - started_ms).max(0.0),
            bytes,
            detail: detail.into(),
            status,
        });
    }

    fn profile_json(&self) -> Value {
        let profile = self.0.borrow();
        let mut summary = BTreeMap::<String, ProfileSummary>::new();
        for event in &profile.events {
            let entry = summary.entry(event.name.clone()).or_default();
            entry.count += 1;
            entry.total_ms += event.ms;
            entry.bytes += event.bytes;
        }
        let summary = summary
            .into_iter()
            .map(|(name, stats)| {
                json!({
                    "name": name,
                    "count": stats.count,
                    "totalMs": round_ms(stats.total_ms),
                    "bytes": stats.bytes,
                })
            })
            .collect::<Vec<_>>();
        json!({
            "totalMs": round_ms((now_ms() - profile.started_ms).max(0.0)),
            "cacheMode": if profile.source_ranges_only {
                "source"
            } else if profile.warm_caches {
                "warm"
            } else {
                "full"
            },
            "events": profile.events.iter().take(32).cloned().collect::<Vec<_>>(),
            "eventsTruncated": profile.events.len() > 32,
            "summary": summary,
        })
    }

    fn server_timing(&self) -> String {
        let profile = self.0.borrow();
        let mut summary = BTreeMap::<String, ProfileSummary>::new();
        for event in &profile.events {
            let entry = summary.entry(event.name.clone()).or_default();
            entry.count += 1;
            entry.total_ms += event.ms;
            entry.bytes += event.bytes;
        }
        summary
            .into_iter()
            .map(|(name, stats)| {
                format!(
                    "{};dur={:.2};desc=\"{}x {}B\"",
                    name, stats.total_ms, stats.count, stats.bytes
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn request_profile(req: &Request) -> Option<ProfileHandle> {
    let url = req.url().ok()?;
    let enabled = url.query_pairs().any(|(key, value)| {
        matches!(key.as_ref(), "debug" | "profile")
            && matches!(value.as_ref(), "1" | "true" | "yes" | "on")
    });
    if enabled {
        Some(ProfileHandle::new())
    } else if url
        .query_pairs()
        .any(|(key, value)| key == "profile" && value == "source")
    {
        Some(ProfileHandle::with_source_ranges_only(true))
    } else if url
        .query_pairs()
        .any(|(key, value)| key == "profile" && value == "warm")
    {
        Some(ProfileHandle::with_warm_caches())
    } else {
        None
    }
}

fn allow_index_and_auth_cache(profile: Option<&ProfileHandle>) -> bool {
    profile.is_none_or(|p| p.source_ranges_only() || p.warm_caches())
}

#[cfg(not(target_arch = "wasm32"))]
fn now_ms() -> f64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs_f64()
        * 1000.0
}

#[cfg(target_arch = "wasm32")]
fn now_ms() -> f64 {
    bzNowMs()
}

fn round_ms(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

fn wants_verbose_headers(req: &Request, public: bool, profile: Option<&ProfileHandle>) -> bool {
    !public
        || profile.is_some()
        || req
            .headers()
            .get("x-blockzilla-debug")
            .ok()
            .flatten()
            .as_deref()
            == Some("1")
}

#[event(fetch)]
async fn main(req: Request, env: worker::Env, ctx: worker::Context) -> Result<Response> {
    let origin_ray = req.headers().get("CF-Ray")?;
    let public = public_get_block_enabled(optional_var(&env, "BZ_GET_BLOCK_PUBLIC").as_deref());
    let emit_origin_ray = wants_verbose_headers(&req, public, request_profile(&req).as_ref());
    let response = route_request(req, env, ctx).await?;
    let mut response = response_with_mutable_headers(response);
    if response.status_code() >= 400 {
        response
            .headers_mut()
            .set("Cache-Control", ERROR_CACHE_CONTROL)?;
    }
    if emit_origin_ray && let Some(origin_ray) = origin_ray {
        response
            .headers_mut()
            .set("X-Blockzilla-Origin-Ray", &origin_ray)?;
    } else {
        response.headers_mut().delete("X-Blockzilla-Origin-Ray")?;
    }
    Ok(response)
}

async fn route_request(req: Request, env: worker::Env, ctx: worker::Context) -> Result<Response> {
    if req.method() == Method::Options {
        return unified_rpc::cors_preflight_response();
    }
    if req.method() == Method::Post {
        return Box::pin(unified_rpc::handle_post(req, env, ctx)).await;
    }
    if req.method() != Method::Get {
        let mut response = json_error(405, "method_not_allowed", "Use HTTP GET or POST")?;
        response.headers_mut().set("Allow", "GET, POST, OPTIONS")?;
        return Ok(response);
    }
    let path = req.path();
    if full_block_route_path(&path)
        .is_some_and(|rest| !rest.contains('/') && rest.ends_with(".resolution"))
    {
        return Box::pin(resolution::handle_index(req, env, ctx)).await;
    }
    if path.starts_with("/v3/") {
        return Box::pin(handle_v3_fast_route(req, env, ctx)).await;
    }
    if direct_block_route(&path).is_some() {
        let json = direct_block_route(&path)
            .is_some_and(|(_, slot)| direct_transport(slot) == "http_json");
        let response = Box::pin(handle_direct_block(req, env, ctx)).await?;
        return if json && response.status_code() >= 400 {
            Box::pin(direct_json_rpc_error(response)).await
        } else {
            Ok(response)
        };
    }
    if path != "/" && path != "/info" {
        if let Some(response) = Box::pin(unified_rpc::try_handle_get(req, env, ctx)).await? {
            return Ok(response);
        }
        return json_error(404, "not_found", "Not found");
    }

    Router::new()
        .get_async("/", handle_info)
        .get_async("/info", handle_info)
        .run(req, env)
        .await
}

async fn direct_json_rpc_error(mut response: Response) -> Result<Response> {
    let status = response.status_code();
    let headers = response.headers().clone();
    let value: Value = response.json().await?;
    let body = if value.get("jsonrpc").and_then(Value::as_str) == Some("2.0") {
        value
    } else {
        let code = if status == 400 { -32602 } else { -32000 };
        error_response(
            Value::from(1),
            code,
            value
                .pointer("/error/message")
                .and_then(Value::as_str)
                .unwrap_or("Block request failed"),
        )
    };
    headers.delete("Content-Length")?;
    Ok(Response::from_json(&body)?
        .with_status(status)
        .with_headers(headers))
}

async fn handle_direct_block(
    req: Request,
    env: worker::Env,
    ctx: worker::Context,
) -> Result<Response> {
    handle_direct_block_rc(req, &env, Rc::new(ctx)).await
}

pub(super) async fn handle_direct_block_rc(
    req: Request,
    env: &worker::Env,
    ctx: Rc<worker::Context>,
) -> Result<Response> {
    let request_started = now_ms();
    let profile = request_profile(&req);
    let public = public_get_block_enabled(optional_var(env, "BZ_GET_BLOCK_PUBLIC").as_deref());
    let auth_started = now_ms();
    let auth = if public {
        AuthenticatedApiKey {
            record: RpcApiKeyRecord::anonymous_get_block(),
            cache_status: "public",
            cache_tier: "none",
        }
    } else {
        match authenticate_api_key_with_cache_policy(
            &req,
            env,
            allow_index_and_auth_cache(profile.as_ref()),
        )
        .await
        {
            Ok(record) => record,
            Err(RpcAuthError::Unauthorized) => return api_unauthorized_response(),
            Err(RpcAuthError::Unavailable) => {
                return json_error_profiled(
                    503,
                    "api_unavailable",
                    "API authentication is temporarily unavailable",
                    profile.as_ref(),
                );
            }
        }
    };
    if let Some(profile) = &profile {
        profile.record_elapsed("authentication", auth_started, 0, auth.cache_status, None);
        let placement = req.headers().get("cf-placement")?.unwrap_or_default();
        let colo = req.cf().map(|cf| cf.colo()).unwrap_or_default();
        profile.record_elapsed(
            "worker_placement",
            now_ms(),
            0,
            format!("colo={colo};placement={placement}"),
            None,
        );
    }
    let auth_cache_status = auth.cache_status;
    let auth_cache_tier = auth.cache_tier;
    let archive_backend = archive_backend_label(env);
    let archive_layout = if optional_var(env, "BZ_SLOT_BUNDLE_PREFIX").is_some() {
        "bundle-v1"
    } else if optional_var(env, "BZ_ARCHIVE_PREFIX").is_some_and(|p| p.contains("compact-v3")) {
        "compact-v3"
    } else {
        "compact-v2"
    };
    let verbose_headers = wants_verbose_headers(&req, public, profile.as_ref());
    let mut response = handle_authenticated_direct_block(
        req,
        env,
        ctx,
        profile,
        auth.record,
        request_started,
        public,
    )
    .await?;
    if public {
        response
            .headers_mut()
            .set("Access-Control-Allow-Origin", "*")?;
        response
            .headers_mut()
            .set("Access-Control-Expose-Headers", "*")?;
    }
    if verbose_headers {
        add_auth_cache_headers(&mut response, auth_cache_status, auth_cache_tier)?;
        response
            .headers_mut()
            .set("X-Blockzilla-Archive-Backend", archive_backend)?;
        response
            .headers_mut()
            .set("X-Blockzilla-Archive-Layout", archive_layout)?;
        response.headers_mut().set(
            "X-Blockzilla-Zstd-Decoder",
            if native_zstd_available() {
                "node:zlib"
            } else {
                "ruzstd"
            },
        )?;
    }
    Ok(response)
}

async fn handle_v3_fast_route(
    req: Request,
    env: worker::Env,
    ctx: worker::Context,
) -> Result<Response> {
    let started = now_ms();
    let profile = request_profile(&req);
    let public = public_get_block_enabled(optional_var(&env, "BZ_GET_BLOCK_PUBLIC").as_deref());
    if !public {
        return api_unauthorized_response();
    }
    let verbose_headers = wants_verbose_headers(&req, public, profile.as_ref());
    let path = req.path();
    if let Some(rest) = path.strip_prefix("/v3/epoch/")
        && let Some(epoch_str) = rest.strip_suffix("/prefix-65k.bin")
        && let Ok(epoch) = epoch_str.parse::<u64>()
    {
        return handle_v3_epoch_prefix_route(req, env, ctx, epoch, profile).await;
    }
    if let Some(rest) = path.strip_prefix("/v3/range/") {
        return handle_v3_range_route(req, env, ctx, rest, profile).await;
    }
    let (kind, raw_slot) = if let Some(s) = path.strip_prefix("/v3/frame0/") {
        ("frame0", s)
    } else if let Some(s) = path.strip_prefix("/v3/header/") {
        ("header", s)
    } else if let Some(s) = path.strip_prefix("/v3/signatures/") {
        ("signatures", s)
    } else {
        return json_error(404, "not_found", "Unknown /v3 route");
    };
    let Ok(slot) = raw_slot.trim_end_matches(".json").parse::<u64>() else {
        return json_error(400, "invalid_slot", "Invalid slot number");
    };
    let ctx = Rc::new(ctx);
    let mut source = match WorkerSource::from_env(&env, profile.clone()) {
        Ok(s) => s,
        Err(err) => return json_error_profiled(500, "config_error", &err, profile.as_ref()),
    };
    if allow_index_and_auth_cache(profile.as_ref()) {
        source.cache = Some(ArchiveCache::new(
            req.url()?.origin().ascii_serialization(),
            archive_cache_generation_for_epoch(&env, slot / SLOTS_PER_EPOCH),
            ctx,
        ));
    }
    let mut is_null_result = false;
    let body_bytes: Vec<u8> = match kind {
        "frame0" => {
            let query_pubkey = req
                .url()?
                .query_pairs()
                .find(|(k, _)| k == "pubkey")
                .map(|(_, v)| v.into_owned());
            let query_program = req
                .url()?
                .query_pairs()
                .find(|(k, _)| k == "program")
                .map(|(_, v)| v.into_owned());
            let mut bz2_bytes = None;
            if let Some(cfg) = source.foundation_lookup.as_ref() {
                match cfg
                    .lookup_frame0(
                        &source,
                        slot,
                        query_pubkey.as_deref(),
                        query_program.as_deref(),
                        false,
                    )
                    .await
                {
                    foundation_first::Frame0Lookup::Found(bytes) => bz2_bytes = Some(bytes),
                    foundation_first::Frame0Lookup::NotFound => {
                        is_null_result = true;
                        bz2_bytes = Some(br#"{"jsonrpc":"2.0","result":null,"id":1}"#.to_vec());
                    }
                    foundation_first::Frame0Lookup::Unavailable => {}
                }
            }
            if let Some(bytes) = bz2_bytes {
                bytes
            } else {
                let val = match stored::fetch_v3_frame0_info(
                    &source,
                    slot,
                    query_pubkey.as_deref(),
                    query_program.as_deref(),
                )
                .await
                {
                    Ok(Some(v)) => v,
                    Ok(None) => {
                        is_null_result = true;
                        json!({ "jsonrpc": "2.0", "result": null, "id": 1 })
                    }
                    Err(err) if is_epoch_unavailable_error(&err) => {
                        return json_error_profiled(
                            404,
                            "epoch_not_found",
                            clean_epoch_unavailable_message(&err),
                            profile.as_ref(),
                        );
                    }
                    Err(err) => {
                        return json_error_profiled(500, "v3_frame0_error", &err, profile.as_ref());
                    }
                };
                serde_json::to_vec(&val).map_err(|e| worker::Error::RustError(e.to_string()))?
            }
        }
        "header" => {
            let mut bz2_bytes = None;
            if let Some(cfg) = source.foundation_lookup.as_ref() {
                match cfg.lookup_frame0(&source, slot, None, None, false).await {
                    foundation_first::Frame0Lookup::Found(raw) => {
                        if let Ok(parsed) = serde_json::from_slice::<Value>(&raw)
                            && let Some(r) = parsed.get("result")
                        {
                            let hdr = json!({
                                "jsonrpc": "2.0",
                                "result": {
                                    "blockHeight": r.get("blockHeight").cloned().unwrap_or(Value::Null),
                                    "blockTime": r.get("blockTime").cloned().unwrap_or(Value::Null),
                                    "blockhash": r.get("blockhash").cloned().unwrap_or(Value::Null),
                                    "parentSlot": r.get("parentSlot").cloned().unwrap_or(Value::Null),
                                    "previousBlockhash": r.get("previousBlockhash").cloned().unwrap_or(Value::Null),
                                    "txCount": r.get("txCount").cloned().unwrap_or(Value::Null),
                                },
                                "id": 1
                            });
                            bz2_bytes = serde_json::to_vec(&hdr).ok();
                        }
                    }
                    foundation_first::Frame0Lookup::NotFound => {
                        is_null_result = true;
                        bz2_bytes = Some(br#"{"jsonrpc":"2.0","result":null,"id":1}"#.to_vec());
                    }
                    foundation_first::Frame0Lookup::Unavailable => {}
                }
            }
            if let Some(bytes) = bz2_bytes {
                bytes
            } else {
                match stored::fetch_block(&source, slot, AccessFetchMode::BlockhashOnly).await {
                    Ok(Some(fetched)) => {
                        let access = fetched.access.as_ref().ok_or_else(|| {
                            worker::Error::RustError("missing header access".into())
                        })?;
                        let mut w = JsonByteWriter::with_capacity_unindexed(320);
                        w.raw(b"{\"jsonrpc\":\"2.0\",\"result\":{\"blockHeight\":");
                        w.option_u64(fetched.block.header.block_height);
                        w.raw(b",\"blockTime\":");
                        w.option_i64(rpc_block_time(fetched.block.header.block_time));
                        w.raw(b",\"blockhash\":");
                        w.base58_32(access.blockhash());
                        w.raw(b",\"parentSlot\":");
                        w.u64(fetched.block.header.parent_slot);
                        w.raw(b",\"previousBlockhash\":");
                        w.base58_32(access.previous_blockhash());
                        w.raw(b",\"txCount\":");
                        w.u64(u64::from(fetched.block.tx_count));
                        w.raw(b"},\"id\":1}");
                        w.into_inner()
                    }
                    Ok(None) => {
                        is_null_result = true;
                        br#"{"jsonrpc":"2.0","result":null,"id":1}"#.to_vec()
                    }
                    Err(err) if is_epoch_unavailable_error(&err) => {
                        return json_error_profiled(
                            404,
                            "epoch_not_found",
                            clean_epoch_unavailable_message(&err),
                            profile.as_ref(),
                        );
                    }
                    Err(err) => {
                        return json_error_profiled(500, "v3_header_error", &err, profile.as_ref());
                    }
                }
            }
        }
        "signatures" => {
            let mut bz2_bytes = None;
            if let Some(cfg) = source.foundation_lookup.as_ref() {
                match cfg.lookup_frame0(&source, slot, None, None, true).await {
                    foundation_first::Frame0Lookup::Found(raw) => {
                        if let Ok(parsed) = serde_json::from_slice::<Value>(&raw)
                            && let Some(r) = parsed.get("result")
                            && let (
                                Some(first_sig_ord),
                                Some(sig_count),
                                Some(runs),
                                Some(bh),
                                Some(prev_bh),
                                Some(parent_slot),
                            ) = (
                                r.get("firstSignatureOrdinal").and_then(Value::as_u64),
                                r.get("signatureCount").and_then(Value::as_u64),
                                r.get("signatureCountsRle").and_then(Value::as_array),
                                r.get("blockhash").and_then(Value::as_str),
                                r.get("previousBlockhash").and_then(Value::as_str),
                                r.get("parentSlot").and_then(Value::as_u64),
                            )
                        {
                            let epoch = slot / SLOTS_PER_EPOCH;
                            let sigs_res = if let Some(inline_off) =
                                r.get("inlineSignaturesOffset").and_then(Value::as_u64)
                            {
                                let blocks_file = r
                                    .get("blocksFile")
                                    .and_then(Value::as_str)
                                    .unwrap_or(crate::v3_resolution::V3_BLOCKS_SHORT_NAME);
                                stored::read_inline_signatures_range(
                                    &source,
                                    epoch,
                                    blocks_file,
                                    inline_off,
                                    sig_count as u32,
                                )
                                .await
                            } else {
                                stored::read_signatures_range(
                                    &source,
                                    epoch,
                                    first_sig_ord,
                                    sig_count as u32,
                                )
                                .await
                            };
                            match sigs_res {
                                Ok(sigs_raw) => {
                                    let tx_count =
                                        r.get("txCount").and_then(Value::as_u64).unwrap_or(0)
                                            as usize;
                                    let mut w = JsonByteWriter::with_capacity_unindexed(
                                        tx_count * 92 + 320,
                                    );
                                    w.raw(b"{\"jsonrpc\":\"2.0\",\"result\":{\"blockHeight\":");
                                    w.option_u64(r.get("blockHeight").and_then(Value::as_u64));
                                    w.raw(b",\"blockTime\":");
                                    w.option_i64(r.get("blockTime").and_then(Value::as_i64));
                                    w.raw(b",\"blockhash\":\"");
                                    w.raw(bh.as_bytes());
                                    w.raw(b"\",\"parentSlot\":");
                                    w.u64(parent_slot);
                                    w.raw(b",\"previousBlockhash\":\"");
                                    w.raw(prev_bh.as_bytes());
                                    w.raw(b"\",\"signatures\":[");
                                    let mut off = 0usize;
                                    let mut first = true;
                                    for pair in runs {
                                        if let Some(arr) = pair.as_array()
                                            && arr.len() == 2
                                            && let (Some(run_len), Some(cnt)) =
                                                (arr[0].as_u64(), arr[1].as_u64())
                                        {
                                            let cnt_usize = cnt as usize;
                                            for _ in 0..run_len {
                                                if cnt_usize > 0 && off + 64 <= sigs_raw.len() {
                                                    if !first {
                                                        w.raw(b",");
                                                    }
                                                    first = false;
                                                    let sig: &[u8; 64] =
                                                        sigs_raw[off..off + 64].try_into().unwrap();
                                                    w.base58_64(sig);
                                                }
                                                off += cnt_usize * 64;
                                            }
                                        }
                                    }
                                    w.raw(b"]},\"id\":1}");
                                    bz2_bytes = Some(w.into_inner());
                                }
                                Err(err) => {
                                    return json_error_profiled(
                                        500,
                                        "v3_signatures_error",
                                        &err,
                                        profile.as_ref(),
                                    );
                                }
                            }
                        } else if let Ok(parsed) = serde_json::from_slice::<Value>(&raw)
                            && let Some(r) = parsed.get("result")
                            && let (
                                Some(main_off),
                                Some(vote_off),
                                Some(main_sig_count),
                                Some(vote_sig_count),
                                Some(main_runs),
                                Some(vote_runs),
                                Some(bitmap_b64),
                                Some(bh),
                                Some(prev_bh),
                                Some(parent_slot),
                            ) = (
                                r.get("mainSignaturesOffset").and_then(Value::as_u64),
                                r.get("voteSignaturesOffset").and_then(Value::as_u64),
                                r.get("mainSigCount").and_then(Value::as_u64),
                                r.get("voteSigCount").and_then(Value::as_u64),
                                r.get("mainSigCountsRle").and_then(Value::as_array),
                                r.get("voteSigCountsRle").and_then(Value::as_array),
                                r.get("voteBitmapBase64").and_then(Value::as_str),
                                r.get("blockhash").and_then(Value::as_str),
                                r.get("previousBlockhash").and_then(Value::as_str),
                                r.get("parentSlot").and_then(Value::as_u64),
                            )
                        {
                            let epoch = slot / SLOTS_PER_EPOCH;
                            let blocks_file = r
                                .get("blocksFile")
                                .and_then(Value::as_str)
                                .unwrap_or(crate::v3_resolution::V3_BLOCKS_SHORT_NAME);
                            let main_bytes = (main_sig_count as usize).saturating_mul(64);
                            let vote_bytes = (vote_sig_count as usize).saturating_mul(64);
                            let main_end_off = main_off.saturating_add(main_bytes as u64);
                            enum SigBuffers {
                                Coalesced {
                                    buf: Vec<u8>,
                                    main_len: usize,
                                    vote_off: usize,
                                    vote_len: usize,
                                },
                                Split(Vec<u8>, Vec<u8>),
                            }
                            impl SigBuffers {
                                #[inline]
                                fn slices(&self) -> (&[u8], &[u8]) {
                                    match self {
                                        Self::Coalesced {
                                            buf,
                                            main_len,
                                            vote_off,
                                            vote_len,
                                        } => (
                                            &buf[..*main_len],
                                            &buf[*vote_off..*vote_off + *vote_len],
                                        ),
                                        Self::Split(m, v) => (m.as_slice(), v.as_slice()),
                                    }
                                }
                            }
                            // Coalesce `[main_sigs][C_zstd][vote_sigs]` into 1 single contiguous R2 GET
                            // whenever `C_zstd` gap <= 128 KiB, and slice zero-copy without cloning!
                            let sigs_pair_res = if main_sig_count > 0
                                && vote_sig_count > 0
                                && vote_off >= main_end_off
                                && (vote_off - main_end_off) <= 128 * 1024
                            {
                                let gap = (vote_off - main_end_off) as usize;
                                let span_len =
                                    main_bytes.saturating_add(gap).saturating_add(vote_bytes);
                                stored::read_inline_bytes_range(
                                    &source,
                                    epoch,
                                    blocks_file,
                                    main_off,
                                    span_len,
                                )
                                .await
                                .map(|buf| SigBuffers::Coalesced {
                                    buf,
                                    main_len: main_bytes,
                                    vote_off: main_bytes + gap,
                                    vote_len: vote_bytes,
                                })
                            } else {
                                let main_fut = async {
                                    if main_sig_count == 0 {
                                        Ok(Vec::new())
                                    } else {
                                        stored::read_inline_signatures_range(
                                            &source,
                                            epoch,
                                            blocks_file,
                                            main_off,
                                            main_sig_count as u32,
                                        )
                                        .await
                                    }
                                };
                                let vote_fut = async {
                                    if vote_sig_count == 0 {
                                        Ok(Vec::new())
                                    } else {
                                        stored::read_inline_signatures_range(
                                            &source,
                                            epoch,
                                            blocks_file,
                                            vote_off,
                                            vote_sig_count as u32,
                                        )
                                        .await
                                    }
                                };
                                future::try_join(main_fut, vote_fut)
                                    .await
                                    .map(|(m, v)| SigBuffers::Split(m, v))
                            };
                            let expand_rle = |runs: &[Value]| -> Option<Vec<u8>> {
                                let mut out = Vec::new();
                                for pair in runs {
                                    let arr = pair.as_array()?;
                                    if arr.len() != 2 {
                                        return None;
                                    }
                                    let run_len = usize::try_from(arr[0].as_u64()?).ok()?;
                                    let cnt = u8::try_from(arr[1].as_u64()?).ok()?;
                                    if out.len().saturating_add(run_len) > 262_144 {
                                        return None;
                                    }
                                    out.resize(out.len() + run_len, cnt);
                                }
                                Some(out)
                            };
                            match sigs_pair_res {
                                Ok(sigs_bufs) => {
                                    let (main_sigs_raw, vote_sigs_raw) = sigs_bufs.slices();
                                    if let (Ok(bitmap), Some(main_counts), Some(vote_counts)) = (
                                        URL_SAFE_NO_PAD.decode(bitmap_b64),
                                        expand_rle(main_runs),
                                        expand_rle(vote_runs),
                                    ) {
                                        let total_txs = main_counts.len() + vote_counts.len();
                                        if bitmap.len() == total_txs.div_ceil(8) {
                                            let mut w = JsonByteWriter::with_capacity_unindexed(
                                                total_txs * 92 + 320,
                                            );
                                            w.raw(b"{\"jsonrpc\":\"2.0\",\"result\":{\"blockHeight\":");
                                            w.option_u64(
                                                r.get("blockHeight").and_then(Value::as_u64),
                                            );
                                            w.raw(b",\"blockTime\":");
                                            w.option_i64(
                                                r.get("blockTime").and_then(Value::as_i64),
                                            );
                                            w.raw(b",\"blockhash\":\"");
                                            w.raw(bh.as_bytes());
                                            w.raw(b"\",\"parentSlot\":");
                                            w.u64(parent_slot);
                                            w.raw(b",\"previousBlockhash\":\"");
                                            w.raw(prev_bh.as_bytes());
                                            w.raw(b"\",\"signatures\":[");
                                            let (mut mi, mut vi) = (0usize, 0usize);
                                            let (mut m_off, mut v_off) = (0usize, 0usize);
                                            let mut first = true;
                                            let mut valid = true;
                                            for ti in 0..total_txs {
                                                let is_vote =
                                                    ((bitmap[ti >> 3] >> (ti & 7)) & 1) != 0;
                                                let (cnt, sigs_buf, off) = if is_vote {
                                                    if vi >= vote_counts.len() {
                                                        valid = false;
                                                        break;
                                                    }
                                                    let c = usize::from(vote_counts[vi]);
                                                    vi += 1;
                                                    (c, vote_sigs_raw, &mut v_off)
                                                } else {
                                                    if mi >= main_counts.len() {
                                                        valid = false;
                                                        break;
                                                    }
                                                    let c = usize::from(main_counts[mi]);
                                                    mi += 1;
                                                    (c, main_sigs_raw, &mut m_off)
                                                };
                                                let Some(end_off) = off.checked_add(cnt * 64)
                                                else {
                                                    valid = false;
                                                    break;
                                                };
                                                if end_off > sigs_buf.len() {
                                                    valid = false;
                                                    break;
                                                }
                                                if cnt > 0 {
                                                    if !first {
                                                        w.raw(b",");
                                                    }
                                                    first = false;
                                                    let sig: &[u8; 64] = sigs_buf[*off..*off + 64]
                                                        .try_into()
                                                        .unwrap();
                                                    w.base58_64(sig);
                                                }
                                                *off = end_off;
                                            }
                                            if valid
                                                && mi == main_counts.len()
                                                && vi == vote_counts.len()
                                                && m_off == main_sigs_raw.len()
                                                && v_off == vote_sigs_raw.len()
                                            {
                                                w.raw(b"]},\"id\":1}");
                                                bz2_bytes = Some(w.into_inner());
                                            }
                                        }
                                    }
                                }
                                Err(err) => {
                                    return json_error_profiled(
                                        500,
                                        "v3_signatures_error",
                                        &err,
                                        profile.as_ref(),
                                    );
                                }
                            }
                        }
                    }
                    foundation_first::Frame0Lookup::NotFound => {
                        is_null_result = true;
                        bz2_bytes = Some(br#"{"jsonrpc":"2.0","result":null,"id":1}"#.to_vec());
                    }
                    foundation_first::Frame0Lookup::Unavailable => {}
                }
            }
            if let Some(bytes) = bz2_bytes {
                bytes
            } else {
                match stored::fetch_block(&source, slot, AccessFetchMode::Signatures).await {
                    Ok(Some(fetched)) => {
                        let access = fetched.access.as_ref().ok_or_else(|| {
                            worker::Error::RustError("missing signatures access".into())
                        })?;
                        let sigs_raw = access.signatures();
                        let counts = access.signature_counts();
                        let mut w =
                            JsonByteWriter::with_capacity_unindexed(counts.len() * 92 + 320);
                        w.raw(b"{\"jsonrpc\":\"2.0\",\"result\":{\"blockHeight\":");
                        w.option_u64(fetched.block.header.block_height);
                        w.raw(b",\"blockTime\":");
                        w.option_i64(rpc_block_time(fetched.block.header.block_time));
                        w.raw(b",\"blockhash\":");
                        w.base58_32(access.blockhash());
                        w.raw(b",\"parentSlot\":");
                        w.u64(fetched.block.header.parent_slot);
                        w.raw(b",\"previousBlockhash\":");
                        w.base58_32(access.previous_blockhash());
                        w.raw(b",\"signatures\":[");
                        let mut off = 0usize;
                        let mut first = true;
                        for &cnt in counts {
                            if cnt > 0 && off + 64 <= sigs_raw.len() {
                                if !first {
                                    w.raw(b",");
                                }
                                first = false;
                                let arr: &[u8; 64] = sigs_raw[off..off + 64].try_into().unwrap();
                                w.base58_64(arr);
                            }
                            off += usize::from(cnt) * 64;
                        }
                        w.raw(b"]},\"id\":1}");
                        w.into_inner()
                    }
                    Ok(None) => {
                        is_null_result = true;
                        br#"{"jsonrpc":"2.0","result":null,"id":1}"#.to_vec()
                    }
                    Err(err) if is_epoch_unavailable_error(&err) => {
                        return json_error_profiled(
                            404,
                            "epoch_not_found",
                            clean_epoch_unavailable_message(&err),
                            profile.as_ref(),
                        );
                    }
                    Err(err) => {
                        return json_error_profiled(
                            500,
                            "v3_signatures_error",
                            &err,
                            profile.as_ref(),
                        );
                    }
                }
            }
        }
        _ => unreachable!(),
    };
    source.record_elapsed(
        "v3_fast_route_total",
        started,
        body_bytes.len() as u64,
        kind,
        None,
    );
    let mut response = json_bytes_response_profiled(
        body_bytes,
        if profile.is_some() {
            ERROR_CACHE_CONTROL
        } else if is_null_result {
            NULL_ROUTE_CACHE_CONTROL
        } else {
            BLOCK_CACHE_CONTROL
        },
        profile.as_ref(),
    )?;
    let headers = response.headers_mut();
    headers.set("Access-Control-Allow-Origin", "*")?;
    headers.set("Access-Control-Expose-Headers", "*")?;
    if verbose_headers {
        headers.set("X-Blockzilla-Archive-Backend", archive_backend_label(&env))?;
        headers.set("X-Blockzilla-Archive-Layout", "compact-v3")?;
        headers.set("X-Blockzilla-V3-Path", kind)?;
        headers.set(
            "X-Blockzilla-Zstd-Decoder",
            if native_zstd_available() {
                "node:zlib"
            } else {
                "ruzstd"
            },
        )?;
        for (name, val) in source.storage_metrics.snapshot().headers() {
            headers.set(name, &val.to_string())?;
        }
    }
    source.flush_pending_cache_writes();
    Ok(response)
}

async fn handle_v3_epoch_prefix_route(
    _req: Request,
    env: worker::Env,
    ctx: worker::Context,
    epoch: u64,
    profile: Option<ProfileHandle>,
) -> Result<Response> {
    let ctx = Rc::new(ctx);
    let generation = archive_cache_generation_for_epoch(&env, epoch);
    let cache_key = if profile.is_none() {
        Some(format!(
            "{CANONICAL_CACHE_ORIGIN}/__blockzilla-v3-prefix-65k/{generation}/epoch-{epoch}.bin"
        ))
    } else {
        None
    };
    if let Some(key) = cache_key.as_deref()
        && let Ok(Some(resp)) = Cache::default().get(key, false).await
    {
        let mut resp = response_with_mutable_headers(resp);
        resp.headers_mut().set("X-Blockzilla-Cache", "HIT")?;
        return Ok(resp);
    }
    let mut source = match WorkerSource::from_env(&env, profile.clone()) {
        Ok(s) => s,
        Err(err) => return json_error_profiled(500, "config_error", &err, profile.as_ref()),
    };
    if allow_index_and_auth_cache(profile.as_ref()) {
        source.cache = Some(ArchiveCache::new(
            CANONICAL_CACHE_ORIGIN.to_owned(),
            generation,
            ctx.clone(),
        ));
    }
    let prefix = match stored::load_epoch_registry_prefix(&source, epoch).await {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            return json_error_profiled(
                404,
                "epoch_not_found",
                &format!("epoch {epoch} pubkey prefix is not archived"),
                profile.as_ref(),
            );
        }
        Err(err) if is_epoch_unavailable_error(&err) => {
            return json_error_profiled(
                404,
                "epoch_not_found",
                clean_epoch_unavailable_message(&err),
                profile.as_ref(),
            );
        }
        Err(err) => {
            return json_error_profiled(502, "prefix_load_error", &err, profile.as_ref());
        }
    };
    let prefix_ids = prefix.len() / 32;
    let mut response = Response::from_bytes(prefix.to_vec())?;
    let headers = response.headers_mut();
    headers.set("Content-Type", "application/octet-stream")?;
    headers.set(
        "Cache-Control",
        if profile.is_some() {
            ERROR_CACHE_CONTROL
        } else {
            BLOCK_CACHE_CONTROL
        },
    )?;
    headers.set("Access-Control-Allow-Origin", "*")?;
    headers.set("Access-Control-Expose-Headers", "*")?;
    headers.set("X-Blockzilla-Epoch-Prefix-Ids", &prefix_ids.to_string())?;
    headers.set(
        "X-Blockzilla-Cache",
        if cache_key.is_some() {
            "MISS"
        } else {
            "BYPASS"
        },
    )?;
    if let Some(key) = cache_key
        && let Ok(cached) = response.cloned()
    {
        ctx.wait_until(async move {
            let _ = Cache::default().put(key, cached).await;
        });
    }
    source.flush_pending_cache_writes();
    Ok(response)
}

async fn handle_v3_range_route(
    req: Request,
    env: worker::Env,
    ctx: worker::Context,
    rest: &str,
    profile: Option<ProfileHandle>,
) -> Result<Response> {
    let Some((start_str, raw_count)) = rest.split_once('/') else {
        return json_error(400, "invalid_range", "Expected /v3/range/:start/:count.bin");
    };
    let count_str = raw_count.strip_suffix(".bin").unwrap_or(raw_count);
    let (Ok(start_slot), Ok(count)) = (start_str.parse::<u64>(), count_str.parse::<u32>()) else {
        return json_error(400, "invalid_range", "Invalid range start or count");
    };
    if count == 0 || count > crate::v3_resolution::V3_RANGE_MAX_COUNT {
        return json_error(400, "invalid_range", "count must be 1..=64");
    }
    let include_rewards = match parse_include_rewards(&req) {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let (include_votes, _include_consensus, bin_mode) = match parse_block_selection(&req) {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let dict_prefix_ids = match parse_dict_prefix_ids(&req) {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let ctx = Rc::new(ctx);
    let epoch = epoch_for_slot(start_slot);
    let generation = archive_cache_generation_for_epoch(&env, epoch);
    let mut source = match WorkerSource::from_env(&env, profile.clone()) {
        Ok(s) => s,
        Err(err) => return json_error_profiled(500, "config_error", &err, profile.as_ref()),
    };
    if allow_index_and_auth_cache(profile.as_ref()) {
        source.cache = Some(ArchiveCache::new(
            CANONICAL_CACHE_ORIGIN.to_owned(),
            generation,
            ctx.clone(),
        ));
    }
    let Some(config) = source.foundation_lookup.clone() else {
        return json_error_profiled(
            501,
            "range_unavailable",
            "Streaming range endpoint requires V3 resolver backend",
            profile.as_ref(),
        );
    };
    let bin_votes = match bin_mode {
        BlockBinMode::NoVotes | BlockBinMode::StateOnly => false,
        BlockBinMode::Full | BlockBinMode::ConsensusOnly => include_votes,
    };
    let bin_rewards = match bin_mode {
        BlockBinMode::ConsensusOnly => false,
        BlockBinMode::Full | BlockBinMode::NoVotes | BlockBinMode::StateOnly => include_rewards,
    };
    let bin_consensus_only = bin_mode == BlockBinMode::ConsensusOnly;
    let has_isolate_prefix = stored::get_cached_epoch_registry_prefix(&source, epoch).is_some();
    let req_prefix_limit = if !bin_consensus_only
        && (dict_prefix_ids == blockzilla_archive_v2::V3_HOT_PREFIX_PUBKEY_LIMIT
            || has_isolate_prefix)
    {
        blockzilla_archive_v2::V3_HOT_PREFIX_PUBKEY_LIMIT
    } else {
        0
    };
    stored::maybe_warm_registry_prefix_in_background(&source, epoch, &ctx);
    let range = match config
        .lookup_v3_range(
            &source,
            start_slot,
            count,
            bin_votes,
            bin_rewards,
            bin_consensus_only,
            req_prefix_limit,
        )
        .await
    {
        Ok(foundation_first::V3RangeOutcome::Range(range)) => range,
        Ok(foundation_first::V3RangeOutcome::Unavailable(_)) => {
            return json_error_profiled(
                404,
                "epoch_not_found",
                &format!("epoch {epoch} is not covered for /v3/range"),
                profile.as_ref(),
            );
        }
        Ok(foundation_first::V3RangeOutcome::TransportFailure(reason)) => {
            return json_error_profiled(
                502,
                "range_transport_error",
                &format!("resolver range lookup failed: {reason:?}"),
                profile.as_ref(),
            );
        }
        Err(err) => {
            return json_error_profiled(502, "range_lookup_error", &err, profile.as_ref());
        }
    };
    match resolution::stream_v3_range_response(&source, range, bin_mode, dict_prefix_ids).await {
        Ok(resp) => {
            source.flush_pending_cache_writes();
            Ok(resp)
        }
        Err(err) => json_error_profiled(502, "range_stream_error", &err, profile.as_ref()),
    }
}

fn archive_backend_label(env: &worker::Env) -> &'static str {
    if optional_var(env, "BZ_NATIVE_READER_URL").is_some() {
        return "reader";
    }
    match optional_var(env, "BZ_ARCHIVE_SOURCE")
        .as_deref()
        .unwrap_or("auto")
    {
        "r2" | "cloudflare" | "cloudflare-r2" => "r2",
        "s3" | "backblaze" | "b2" => "s3",
        "auto" if env.bucket(&r2_binding_name(env)).is_ok() => "r2",
        "auto" => "s3",
        _ => "unknown",
    }
}

fn add_auth_cache_headers(
    response: &mut Response,
    cache_status: &str,
    cache_tier: &str,
) -> Result<()> {
    response.headers_mut().set(
        "X-Blockzilla-Auth-Cache",
        &cache_status.to_ascii_uppercase(),
    )?;
    response.headers_mut().set(
        "X-Blockzilla-Auth-KV-Reads",
        if matches!(cache_status, "hit" | "public") {
            "0"
        } else {
            "1"
        },
    )?;
    response.headers_mut().set(
        "X-Blockzilla-Auth-Cache-Tier",
        &cache_tier.to_ascii_uppercase(),
    )?;
    Ok(())
}

async fn handle_authenticated_direct_block(
    req: Request,
    env: &worker::Env,
    ctx: Rc<worker::Context>,
    profile: Option<ProfileHandle>,
    api_key: RpcApiKeyRecord,
    request_started: f64,
    public: bool,
) -> Result<Response> {
    let verbose_headers = wants_verbose_headers(&req, public, profile.as_ref());
    let metrics = if public {
        None
    } else {
        match rpc_metrics(env, profile.as_ref()) {
            Ok(metrics) => metrics,
            Err(response) => return Ok(response),
        }
    };

    let path = req.path();
    let Some((mode, raw_slot)) = direct_block_route(&path) else {
        return finish_metered_response(
            json_error_profiled(400, "invalid_slot", "missing slot", profile.as_ref())?,
            &api_key,
            &metrics,
            MeteredRequest::new("invalid", "invalid_request", "bypass", "unknown", 0, 0),
            request_started,
            profile.as_ref(),
        );
    };
    let method = mode.metric_method();
    let transport = direct_transport(raw_slot);
    if mode == RouteBlockMode::Full && raw_slot.ends_with(".compact") {
        return recent_recovery::handle(
            req,
            env,
            ctx,
            profile,
            api_key,
            request_started,
            metrics,
            raw_slot,
        )
        .await;
    }
    let request = match parse_block_request(&req, raw_slot) {
        Ok(request) => request,
        Err(response) => {
            return finish_metered_response(
                response,
                &api_key,
                &metrics,
                MeteredRequest::new(method, "invalid_request", "bypass", transport, 0, 0),
                request_started,
                profile.as_ref(),
            );
        }
    };
    if request.format == BlockResponseFormat::Wincode && req.headers().get("Range")?.is_some() {
        return finish_metered_response(
            json_error_profiled(
                400,
                "unsupported_range",
                "Range requests are not supported for direct binary responses",
                profile.as_ref(),
            )?,
            &api_key,
            &metrics,
            MeteredRequest::new(method, "invalid_request", "bypass", transport, 0, 0),
            request_started,
            profile.as_ref(),
        );
    }
    let access_mode = block_bin_access_mode(&req);
    let client_locator = resolution::query_locator(&req);
    let client_binary = req
        .url()?
        .query_pairs()
        .any(|(key, value)| key == "access" && value == "client");
    let json_hint = request.format == BlockResponseFormat::Json
        && mode == RouteBlockMode::Full
        && client_locator.is_some();
    let json_locator = if json_hint {
        client_locator.as_deref()
    } else {
        None
    };
    if client_binary && (request.format != BlockResponseFormat::Wincode || client_locator.is_none())
    {
        return finish_metered_response(
            json_error(
                400,
                "invalid_locator",
                "Client binary needs a locator from the resolution response",
            )?,
            &api_key,
            &metrics,
            MeteredRequest::new(method, "invalid_request", "bypass", transport, 0, 0),
            request_started,
            profile.as_ref(),
        );
    }
    let epoch_gen = archive_cache_generation_for_epoch(env, request.slot / SLOTS_PER_EPOCH);
    let cache_key = if profile.is_none() {
        let mut key = canonical_block_cache_key(&req, request, mode, access_mode, &epoch_gen)?;
        if client_binary || json_hint {
            key.push_str("&client=");
            key.push_str(&api_key_digest(
                client_locator.as_deref().unwrap_or_default(),
            ));
        }
        Some(key)
    } else {
        None
    };
    let mut cache_status = "bypass";
    if let Some(cache_key) = cache_key.as_ref() {
        match Cache::default().get(cache_key.clone(), false).await {
            Ok(Some(response)) => {
                let mut response = response_with_mutable_headers(response);
                response.headers_mut().set(
                    "Cache-Control",
                    direct_client_cache_control(
                        public,
                        true,
                        profile.is_some(),
                        client_locator.is_some(),
                    ),
                )?;
                if verbose_headers {
                    response
                        .headers_mut()
                        .set("X-Blockzilla-Cache-Fill", "HIT")?;
                    response
                        .headers_mut()
                        .set("X-Blockzilla-Foundation-Result", "RESPONSE_CACHE")?;
                }
                return finish_metered_response(
                    response,
                    &api_key,
                    &metrics,
                    MeteredRequest::new(method, "ok", "hit", transport, 0, 0)
                        .with_verbose_headers(verbose_headers),
                    request_started,
                    profile.as_ref(),
                );
            }
            Ok(None) => cache_status = "miss",
            Err(err) => {
                console_error!(
                    "{}",
                    json!({
                        "event": "block_cache_error",
                        "operation": "get",
                        "error": err.to_string(),
                    })
                );
            }
        }
    }
    let mut fill_leader = None;
    let mut fill_status = "BYPASS";
    if cache_status == "miss"
        && let Some(key) = cache_key.as_ref()
    {
        match response_fill::admit(key) {
            response_fill::Admission::Leader(leader) => {
                fill_leader = Some(leader);
                fill_status = "LEADER";
            }
            response_fill::Admission::Follower(completion) => {
                if response_fill::wait(completion).await
                    && let Ok(Some(response)) = Cache::default().get(key.clone(), false).await
                {
                    let mut response = response_with_mutable_headers(response);
                    response.headers_mut().set(
                        "Cache-Control",
                        direct_client_cache_control(
                            public,
                            true,
                            profile.is_some(),
                            client_locator.is_some(),
                        ),
                    )?;
                    if verbose_headers {
                        response
                            .headers_mut()
                            .set("X-Blockzilla-Cache-Fill", "COALESCED")?;
                        response
                            .headers_mut()
                            .set("X-Blockzilla-Foundation-Result", "RESPONSE_CACHE")?;
                    }
                    return finish_metered_response(
                        response,
                        &api_key,
                        &metrics,
                        MeteredRequest::new(method, "ok", "hit", transport, 0, 0)
                            .with_verbose_headers(verbose_headers),
                        request_started,
                        profile.as_ref(),
                    );
                }
                // A failed/evicted fill or a bounded wait must not make the
                // request depend on a missing cache entry. Read independently.
                fill_status = "FALLBACK";
            }
            response_fill::Admission::Untracked => {}
        }
    }
    let source = match WorkerSource::from_env(env, profile.clone()) {
        Ok(mut source) => {
            if allow_index_and_auth_cache(profile.as_ref()) {
                source.cache = Some(ArchiveCache::new(
                    CANONICAL_CACHE_ORIGIN.to_owned(),
                    epoch_gen.clone(),
                    ctx.clone(),
                ));
            }
            source
        }
        Err(err) => {
            return finish_metered_response(
                json_error_profiled(500, "config_error", &err, profile.as_ref())?,
                &api_key,
                &metrics,
                MeteredRequest::new(method, "config_error", cache_status, transport, 0, 0),
                request_started,
                profile.as_ref(),
            );
        }
    };

    // One lookup runs only after auth, response-cache lookup and fill admission.
    // The result is request-local; it is consumed by exactly one renderer.
    let mut foundation_status = "DISABLED";
    let mut recent_archive_lookup = false;
    if let Some(config) = source.foundation_lookup.as_ref() {
        let lookup_archive = config.should_lookup_archive(request.slot, request.format);
        foundation_status = if lookup_archive {
            "BYPASS"
        } else {
            "RECENT_ONLY"
        };
        // Older slots use the archive even when the recent feed is unavailable.
        if config.should_lookup_finalized(request.slot)
            && request.format == BlockResponseFormat::Json
            && client_locator.is_none()
        {
            match config.lookup_finalized(&source, request.slot).await {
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
                Ok(foundation_first::Outcome::TransportFailure(_)) => {
                    let mut response = json_error_profiled(
                        503,
                        "foundation_unavailable",
                        "Foundation block source is unavailable",
                        profile.as_ref(),
                    )?;
                    response
                        .headers_mut()
                        .set("X-Blockzilla-Foundation-Result", "UNAVAILABLE")?;
                    return finish_metered_response(
                        response,
                        &api_key,
                        &metrics,
                        MeteredRequest::new(method, "backend_error", cache_status, transport, 0, 0)
                            .with_storage(source.storage_metrics.snapshot()),
                        request_started,
                        profile.as_ref(),
                    );
                }
                Ok(foundation_first::Outcome::NativeUnavailable {
                    status: 503,
                    reason,
                }) if reason == crate::foundation_protocol::ARCHIVE_LOOKUP_REQUIRED => {
                    foundation_status = "ARCHIVE_FALLBACK";
                    recent_archive_lookup = true;
                }
                Ok(foundation_first::Outcome::NativeUnavailable { status, reason }) => {
                    let mut response =
                        json_error_profiled(status, &reason, &reason, profile.as_ref())?;
                    response
                        .headers_mut()
                        .set("X-Blockzilla-Foundation-Result", "UNAVAILABLE")?;
                    return finish_metered_response(
                        response,
                        &api_key,
                        &metrics,
                        MeteredRequest::new(method, "backend_error", cache_status, transport, 0, 0)
                            .with_storage(source.storage_metrics.snapshot()),
                        request_started,
                        profile.as_ref(),
                    );
                }
                Ok(foundation_first::Outcome::Unavailable(reason)) => {
                    let (status, code) = match reason {
                        foundation_first::Unavailable::Unavailable => (404, "block_unavailable"),
                        foundation_first::Unavailable::Pruned => (410, "block_pruned"),
                        foundation_first::Unavailable::Incomplete => (409, "block_incomplete"),
                        foundation_first::Unavailable::NotFinalized => (409, "block_not_finalized"),
                        foundation_first::Unavailable::CoverageUnavailable => {
                            (404, "coverage_unavailable")
                        }
                        foundation_first::Unavailable::SourceChanged => (409, "source_changed"),
                        foundation_first::Unavailable::HashMismatch => (409, "hash_mismatch"),
                    };
                    let mut response = json_error_profiled(status, code, code, profile.as_ref())?;
                    response
                        .headers_mut()
                        .set("X-Blockzilla-Foundation-Result", code)?;
                    return finish_metered_response(
                        response,
                        &api_key,
                        &metrics,
                        MeteredRequest::new(method, "not_found", cache_status, transport, 0, 0)
                            .with_storage(source.storage_metrics.snapshot()),
                        request_started,
                        profile.as_ref(),
                    );
                }
                other => {
                    let error = match other {
                        Err(error) => error,
                        _ => "Foundation finalized lookup returned an invalid result type".into(),
                    };
                    let mut response = json_error_profiled(
                        502,
                        "foundation_lookup_error",
                        &error,
                        profile.as_ref(),
                    )?;
                    response
                        .headers_mut()
                        .set("X-Blockzilla-Foundation-Result", "REJECTED")?;
                    return finish_metered_response(
                        response,
                        &api_key,
                        &metrics,
                        MeteredRequest::new(method, "backend_error", cache_status, transport, 0, 0)
                            .with_storage(source.storage_metrics.snapshot()),
                        request_started,
                        profile.as_ref(),
                    );
                }
            }
        }
        if lookup_archive
            && !recent_archive_lookup
            && source.foundation_prepared.borrow().is_none()
            && matches!(mode, RouteBlockMode::Full | RouteBlockMode::Lite)
            && client_locator.is_none()
            && !client_binary
            && access_mode == BlockBinAccessMode::Include
            && !(request.format == BlockResponseFormat::Json
                && mode == RouteBlockMode::Full
                && !request.include_rewards
                && request.tx_details != TransactionDetails::Full)
        {
            let route = foundation_archive::cached_route(&source, request.slot).await;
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
                let req_epoch = epoch_for_slot(request.slot);
                let has_isolate_prefix =
                    stored::get_cached_epoch_registry_prefix(&source, req_epoch).is_some();
                if request.format == BlockResponseFormat::Json {
                    let prefix_limit = if has_isolate_prefix {
                        blockzilla_archive_v2::V3_HOT_PREFIX_PUBKEY_LIMIT
                    } else {
                        0
                    };
                    if request.tx_details == TransactionDetails::Full {
                        future::join(
                            config.lookup_v3_with_options_ex(
                                &source,
                                request.slot,
                                request.include_votes,
                                request.include_rewards,
                                false,
                                prefix_limit,
                            ),
                            stored::prefetch_slot_payloads(
                                &source,
                                request.slot,
                                mode,
                                request.include_rewards,
                                request.include_votes,
                                request.include_consensus,
                            ),
                        )
                        .await
                    } else {
                        (
                            config
                                .lookup_v3_with_options_ex(
                                    &source,
                                    request.slot,
                                    request.include_votes,
                                    request.include_rewards,
                                    false,
                                    prefix_limit,
                                )
                                .await,
                            None,
                        )
                    }
                } else if source.stored_compact {
                    let bin_votes = match request.bin_mode {
                        BlockBinMode::NoVotes | BlockBinMode::StateOnly => false,
                        BlockBinMode::Full | BlockBinMode::ConsensusOnly => request.include_votes,
                    };
                    let bin_rewards = match request.bin_mode {
                        BlockBinMode::ConsensusOnly => false,
                        BlockBinMode::Full | BlockBinMode::NoVotes | BlockBinMode::StateOnly => {
                            request.include_rewards
                        }
                    };
                    let bin_consensus_only = request.bin_mode == BlockBinMode::ConsensusOnly;
                    let prefix_limit = if !bin_consensus_only
                        && (request.dict_prefix_ids
                            == blockzilla_archive_v2::V3_HOT_PREFIX_PUBKEY_LIMIT
                            || has_isolate_prefix)
                    {
                        blockzilla_archive_v2::V3_HOT_PREFIX_PUBKEY_LIMIT
                    } else {
                        0
                    };
                    let (lookup, native_prefetch) = future::join(
                        config.lookup_v3_with_options_ex(
                            &source,
                            request.slot,
                            bin_votes,
                            bin_rewards,
                            bin_consensus_only,
                            prefix_limit,
                        ),
                        stored::prefetch_v6_bin_stream(&source, request.slot, request.bin_mode),
                    )
                    .await;
                    if let Some(prefetched_stream) = native_prefetch {
                        source
                            .prefetched_r2_native
                            .borrow_mut()
                            .replace(prefetched_stream);
                    }
                    (lookup, None)
                } else {
                    (config.lookup(&source, request.slot).await, None)
                }
            };
            if let Some(prefetched) = prefetched {
                source.prefetched_r2_block.borrow_mut().replace(prefetched);
            }
            match lookup {
                Ok(
                    foundation_first::Outcome::Native { .. }
                    | foundation_first::Outcome::NativeArchive { .. }
                    | foundation_first::Outcome::NativeUnavailable { .. }
                    | foundation_first::Outcome::LedgerCompact { .. },
                ) => {
                    return finish_metered_response(
                        json_error_profiled(
                            502,
                            "foundation_lookup_error",
                            "Unexpected native result from legacy lookup",
                            profile.as_ref(),
                        )?,
                        &api_key,
                        &metrics,
                        MeteredRequest::new(method, "backend_error", cache_status, transport, 0, 0)
                            .with_storage(source.storage_metrics.snapshot()),
                        request_started,
                        profile.as_ref(),
                    );
                }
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
                        stored::maybe_warm_dense_page_in_background(&source, request.slot, &ctx);
                        stored::maybe_warm_registry_prefix_in_background(
                            &source,
                            epoch_for_slot(request.slot),
                            &ctx,
                        );
                    }
                    source.foundation_prepared.borrow_mut().replace(result);
                }
                Ok(foundation_first::Outcome::NotCached {
                    source: Some(route),
                }) => {
                    foundation_status = if route_hit { "ROUTE_CACHE" } else { "ARCHIVE" };
                    if !route_hit {
                        foundation_archive::cache_route(&source, request.slot, &route);
                    }
                    source.foundation_prepared.borrow_mut().replace(
                        foundation_first::Outcome::NotCached {
                            source: Some(route),
                        },
                    );
                }
                Ok(foundation_first::Outcome::NotCached { source: None }) => {
                    foundation_status = "FALLBACK";
                }
                Ok(foundation_first::Outcome::TransportFailure(reason)) => {
                    foundation_status = "FALLBACK";
                    source.record_elapsed(
                        "foundation_fallback",
                        now_ms(),
                        0,
                        format!("{reason:?}"),
                        None,
                    );
                }
                Ok(foundation_first::Outcome::Unavailable(reason)) => {
                    let (status, code) = match reason {
                        foundation_first::Unavailable::Unavailable => (404, "block_unavailable"),
                        foundation_first::Unavailable::Pruned => (410, "block_pruned"),
                        foundation_first::Unavailable::Incomplete => (409, "block_incomplete"),
                        foundation_first::Unavailable::NotFinalized => (409, "block_not_finalized"),
                        foundation_first::Unavailable::CoverageUnavailable => {
                            (404, "coverage_unavailable")
                        }
                        foundation_first::Unavailable::SourceChanged => (409, "source_changed"),
                        foundation_first::Unavailable::HashMismatch => (409, "hash_mismatch"),
                    };
                    let mut response = json_error_profiled(status, code, code, profile.as_ref())?;
                    response
                        .headers_mut()
                        .set("X-Blockzilla-Foundation-Result", code)?;
                    return finish_metered_response(
                        response,
                        &api_key,
                        &metrics,
                        MeteredRequest::new(method, "not_found", cache_status, transport, 0, 0)
                            .with_storage(source.storage_metrics.snapshot()),
                        request_started,
                        profile.as_ref(),
                    );
                }
                Err(error) => {
                    let mut response = json_error_profiled(
                        502,
                        "foundation_lookup_error",
                        &error,
                        profile.as_ref(),
                    )?;
                    response
                        .headers_mut()
                        .set("X-Blockzilla-Foundation-Result", "REJECTED")?;
                    return finish_metered_response(
                        response,
                        &api_key,
                        &metrics,
                        MeteredRequest::new(method, "backend_error", cache_status, transport, 0, 0)
                            .with_storage(source.storage_metrics.snapshot()),
                        request_started,
                        profile.as_ref(),
                    );
                }
            }
        }
    }

    if source.foundation_prepared.borrow().is_none()
        && source.slot_bundle.is_some()
        && !bundle_object::covered(&source, request.slot)
    {
        return finish_metered_response(
            json_error_profiled(
                404,
                "block_unavailable",
                "This test serves only its admitted slot bundles",
                profile.as_ref(),
            )?,
            &api_key,
            &metrics,
            MeteredRequest::new(method, "not_found", cache_status, transport, 0, 0),
            request_started,
            profile.as_ref(),
        );
    }

    if profile
        .as_ref()
        .is_some_and(ProfileHandle::source_ranges_only)
        && !resolution::covered(&source, request.slot)
        && !bundle_object::covered(&source, request.slot)
        && source.foundation_prepared.borrow().is_none()
    {
        return finish_metered_response(
            json_error_profiled(
                400,
                "unsupported_profile",
                "Source-only profiling requires an admitted per-slot index",
                profile.as_ref(),
            )?,
            &api_key,
            &metrics,
            MeteredRequest::new(method, "invalid_request", "bypass", transport, 0, 0),
            request_started,
            profile.as_ref(),
        );
    }

    let route_started = now_ms();
    let (mut response, mut outcome) = match request.format {
        BlockResponseFormat::Json => {
            // Ultra-fast V3 zero-decode paths for `transactionDetails=none` (0 R2 GETs) and
            // `transactionDetails=signatures` (1 R2 GET of raw sigs, 0 frame decode) when `rewards=false`.
            let fast_txd_resp = if mode == RouteBlockMode::Full
                && !request.include_rewards
                && request.tx_details != TransactionDetails::Full
                && source.foundation_prepared.borrow().is_none()
                && json_locator.is_none()
            {
                render_v3_fast_tx_details_json(
                    &source,
                    request.slot,
                    request.tx_details,
                    request.include_votes,
                )
                .await
            } else {
                Ok(None)
            };
            let buffered_profile = profile.is_some()
                && req
                    .url()?
                    .query_pairs()
                    .any(|(key, value)| key == "profile_body" && value == "buffered");
            let rendered = match fast_txd_resp {
                Ok(Some(FastTxDetailsOutcome::Found(bytes))) => {
                    foundation_status = "V3_FRAME0";
                    let mut resp = json_bytes_response_profiled(
                        bytes,
                        if profile.is_some() {
                            ERROR_CACHE_CONTROL
                        } else {
                            BLOCK_CACHE_CONTROL
                        },
                        profile.as_ref(),
                    )?;
                    resp.headers_mut().set("X-Blockzilla-Body", "v3-fast-txd")?;
                    Ok(Some(resp))
                }
                Ok(Some(FastTxDetailsOutcome::NotFound)) => {
                    foundation_status = "V3_FRAME0";
                    Ok(None)
                }
                Ok(None) => {
                    if buffered_profile {
                        render_route_block_bytes(&source, request, mode, json_locator)
                            .await
                            .and_then(|body| {
                                body.map(|bytes| {
                                    let mut response = json_bytes_response_profiled(
                                        bytes,
                                        ERROR_CACHE_CONTROL,
                                        profile.as_ref(),
                                    )
                                    .map_err(|e| e.to_string())?;
                                    response
                                        .headers_mut()
                                        .set("X-Blockzilla-Body", "profile-buffered")
                                        .map_err(|e| e.to_string())?;
                                    Ok(response)
                                })
                                .transpose()
                            })
                    } else {
                        render_route_block_response(&source, request, mode, json_locator).await
                    }
                }
                Err(err) => Err(err),
            };
            match rendered {
                Ok(Some(response)) => {
                    source.record_elapsed("route_total", route_started, 0, "json_streamed", None);
                    (response, "ok")
                }
                Ok(None) => {
                    source.record_elapsed("route_total", route_started, 0, "json_empty", None);
                    (
                        cached_json_response_profiled(
                            &success_response(Value::from(1), Value::Null),
                            ERROR_CACHE_CONTROL,
                            profile.as_ref(),
                        )?,
                        "not_found",
                    )
                }
                Err(err) if is_epoch_unavailable_error(&err) => {
                    source.record_elapsed(
                        "route_total",
                        route_started,
                        0,
                        "json_epoch_not_found",
                        None,
                    );
                    (
                        json_error_profiled(
                            404,
                            "epoch_not_found",
                            clean_epoch_unavailable_message(&err),
                            profile.as_ref(),
                        )?,
                        "not_found",
                    )
                }
                Err(err) => {
                    console_error!("block route failed for slot {}: {}", request.slot, err);
                    source.record_elapsed("route_total", route_started, 0, "json_error", None);
                    (
                        json_rpc_response_profiled(
                            error_response(
                                Value::from(1),
                                -32000,
                                format!("failed to fetch slot {}: {err}", request.slot),
                            ),
                            profile.as_ref(),
                        )?
                        .with_status(502),
                        "backend_error",
                    )
                }
            }
        }
        BlockResponseFormat::Wincode => {
            let prepared = source.foundation_prepared.borrow_mut().take();
            if let Some(prepared) = prepared {
                match foundation_binary_response(
                    &source,
                    request.slot,
                    request.bin_mode,
                    request.dict_prefix_ids,
                    prepared,
                    &ctx,
                    &metrics,
                    &api_key,
                )
                .await
                {
                    Ok(response) => (response, "ok"),
                    Err(error) => (
                        json_error_profiled(
                            502,
                            "foundation_block_error",
                            &error,
                            profile.as_ref(),
                        )?,
                        "backend_error",
                    ),
                }
            } else if bundle_object::covered(&source, request.slot) {
                if client_binary || access_mode != BlockBinAccessMode::Include {
                    (
                        json_error_profiled(
                            400,
                            "unsupported_bundle_variant",
                            "Stored slot bundles require full access data without a client locator",
                            profile.as_ref(),
                        )?,
                        "invalid_request",
                    )
                } else {
                    match bundle_object::binary_response(
                        &source,
                        request.slot,
                        &ctx,
                        &metrics,
                        &api_key,
                    )
                    .await
                    {
                        Ok(response) => (response, "ok"),
                        Err(err) => (
                            json_error_profiled(502, "bundle_error", &err, profile.as_ref())?,
                            "backend_error",
                        ),
                    }
                }
            } else if client_binary && !resolution::covered(&source, request.slot) {
                (
                    json_error_profiled(
                        400,
                        "invalid_locator",
                        "Client slot is outside admitted resolution coverage",
                        profile.as_ref(),
                    )?,
                    "invalid_request",
                )
            } else if resolution::covered(&source, request.slot) {
                match resolution::binary_response(
                    &source,
                    request.slot,
                    access_mode == BlockBinAccessMode::Include,
                    if client_binary {
                        client_locator.as_deref()
                    } else {
                        None
                    },
                    &ctx,
                    &metrics,
                    &api_key,
                )
                .await
                {
                    Ok(response) => (response, "ok"),
                    Err(err) => (
                        json_error_profiled(502, "resolution_error", &err, profile.as_ref())?,
                        "backend_error",
                    ),
                }
            } else {
                match fetch_block_bundle_bytes(
                    &source,
                    request.slot,
                    access_mode,
                    request.bin_mode,
                    request.include_rewards,
                )
                .await
                {
                    Ok(Some(bytes)) => {
                        source.record_elapsed(
                            "route_total",
                            route_started,
                            bytes.len() as u64,
                            "wincode_bundle",
                            None,
                        );
                        (
                            block_bundle_response_profiled(bytes, profile.as_ref())?,
                            "ok",
                        )
                    }
                    Ok(None) => {
                        source.record_elapsed(
                            "route_total",
                            route_started,
                            0,
                            "wincode_empty",
                            None,
                        );
                        (
                            json_error_profiled(
                                404,
                                "block_unavailable",
                                "This archive has no block for the requested slot",
                                profile.as_ref(),
                            )?,
                            "not_found",
                        )
                    }
                    Err(err) if is_epoch_unavailable_error(&err) => {
                        source.record_elapsed(
                            "route_total",
                            route_started,
                            0,
                            "wincode_epoch_not_found",
                            None,
                        );
                        (
                            json_error_profiled(
                                404,
                                "epoch_not_found",
                                clean_epoch_unavailable_message(&err),
                                profile.as_ref(),
                            )?,
                            "not_found",
                        )
                    }
                    Err(err) => {
                        console_error!("wincode route failed for slot {}: {}", request.slot, err);
                        source.record_elapsed(
                            "route_total",
                            route_started,
                            0,
                            "wincode_error",
                            None,
                        );
                        (
                            json_error_profiled(
                                502,
                                "blockzilla_decode_error",
                                &format!("failed to fetch slot {}: {err}", request.slot),
                                profile.as_ref(),
                            )?,
                            "backend_error",
                        )
                    }
                }
            }
        }
    };
    if recent_archive_lookup && outcome != "ok" {
        // An unavailable recent source and a direct archive miss do not prove
        // that a slot was skipped. Keep an uncached, retryable status.
        response = json_error_profiled(
            503,
            "recent_unavailable",
            "recent_unavailable",
            profile.as_ref(),
        )?;
        outcome = "backend_error";
        foundation_status = "UNAVAILABLE";
    }
    let billable_backend_reads = source.billable_backend_reads();
    if verbose_headers {
        response
            .headers_mut()
            .set("X-Blockzilla-Foundation-Result", foundation_status)?;
    }

    let cache_write = if outcome == "ok"
        && response.status_code() == 200
        && let Some(cache_key) = cache_key
    {
        match response.cloned() {
            Ok(cache_response) => Some((cache_key, cache_response)),
            Err(err) => {
                console_error!(
                    "{}",
                    json!({
                        "event": "block_cache_error",
                        "operation": "clone",
                        "error": err.to_string(),
                    })
                );
                None
            }
        }
    } else {
        None
    };

    // Authenticated and client-locator variants stay private. Only a known
    // successful public block may also enter a client or shared HTTP cache.
    let cache_control = direct_client_cache_control(
        public,
        outcome == "ok" && response.status_code() == 200,
        profile.is_some(),
        client_locator.is_some(),
    );
    response.headers_mut().set("Cache-Control", cache_control)?;
    if verbose_headers {
        response
            .headers_mut()
            .set("X-Blockzilla-Cache-Fill", fill_status)?;
    }
    let response = finish_metered_response(
        response,
        &api_key,
        &metrics,
        MeteredRequest::new(
            method,
            outcome,
            cache_status,
            transport,
            0,
            billable_backend_reads,
        )
        .with_storage(source.storage_metrics.snapshot())
        .with_verbose_headers(verbose_headers),
        request_started,
        profile.as_ref(),
    )?;
    if response.status_code() != 503
        && let Some((cache_key, cache_response)) = cache_write
    {
        let fill_leader = fill_leader.take();
        ctx.wait_until(async move {
            let result = Cache::default().put(cache_key, cache_response).await;
            if let Some(leader) = fill_leader {
                leader.finish(result.is_ok());
            }
            if let Err(err) = result {
                console_error!(
                    "{}",
                    json!({
                        "event": "block_cache_error",
                        "operation": "put",
                        "error": err.to_string(),
                    })
                );
            }
        });
    }
    source.flush_pending_cache_writes();
    Ok(response)
}

fn direct_client_cache_control(
    public: bool,
    success: bool,
    profiled: bool,
    client_locator: bool,
) -> &'static str {
    if public && success && !profiled && !client_locator {
        BLOCK_CACHE_CONTROL
    } else {
        "private, no-store"
    }
}

#[cfg(test)]
mod public_get_block_tests {
    use super::*;

    #[test]
    fn only_successful_ordinary_public_blocks_have_public_cache_headers() {
        assert_eq!(
            direct_client_cache_control(true, true, false, false),
            BLOCK_CACHE_CONTROL
        );
        for flags in [
            (false, true, false, false),
            (true, false, false, false),
            (true, true, true, false),
            (true, true, false, true),
        ] {
            assert_eq!(
                direct_client_cache_control(flags.0, flags.1, flags.2, flags.3),
                "private, no-store"
            );
        }
    }
}

fn response_with_mutable_headers(response: Response) -> Response {
    let status = response.status_code();
    let headers = response.headers().clone();
    let encode_body = *response.encode_body();
    let (_, body) = response.into_parts();
    Response::builder()
        .with_status(status)
        .with_headers(headers)
        .with_encode_body(encode_body)
        .body(body)
}

fn rpc_metrics(
    env: &worker::Env,
    profile: Option<&ProfileHandle>,
) -> std::result::Result<Option<AnalyticsEngineDataset>, Response> {
    env.analytics_engine(RPC_METRICS_BINDING)
        .map(Some)
        .map_err(|_| {
            console_error!(
                "{}",
                json!({
                    "event": "rpc_metrics_backend_error",
                    "reason": "missing_binding",
                })
            );
            json_error_profiled(
                503,
                "api_unavailable",
                "API metering is temporarily unavailable",
                profile,
            )
            .unwrap_or_else(|_| Response::error("API unavailable", 503).unwrap())
        })
}

fn full_block_route_path(path: &str) -> Option<&str> {
    path.strip_prefix("/block/")
        .or_else(|| path.strip_prefix("/v1/block/"))
        .or_else(|| path.strip_prefix("/archive/block/"))
}

fn direct_block_route(path: &str) -> Option<(RouteBlockMode, &str)> {
    let (mode, raw_slot) = if let Some(raw_slot) = full_block_route_path(path) {
        (RouteBlockMode::Full, raw_slot)
    } else if let Some(raw_slot) = path.strip_prefix("/block-lite/") {
        (RouteBlockMode::Lite, raw_slot)
    } else {
        return None;
    };
    (!raw_slot.is_empty() && !raw_slot.contains('/')).then_some((mode, raw_slot))
}

fn direct_transport(raw_slot: &str) -> &'static str {
    if raw_slot.ends_with(".compact") {
        "http_compact"
    } else if raw_slot.ends_with(".bin") && !raw_slot.ends_with(".proto.bin") {
        "http_binary"
    } else if !raw_slot.contains('.') || raw_slot.ends_with(".json") {
        "http_json"
    } else {
        "unknown"
    }
}

fn archive_cache_generation(env: &worker::Env) -> String {
    // A source switch or a repaired publication must not reuse old bytes.
    let fields = [
        "BZ_ARCHIVE_SOURCE",
        "BZ_ARCHIVE_PREFIX",
        "BZ_SIGNATURES_PREFIX",
        "BZ_ARCHIVE_GENERATION",
        "BZ_ARCHIVE_LAYOUT",
        "BZ_SLOT_INDEX",
        "BZ_R2_BUCKET_BINDING",
        "BZ_S3_ENDPOINT",
        "BZ_S3_BUCKET",
        "BZ_MESSAGE_SCHEMA_OVERRIDES",
        "BZ_METADATA_SCHEMA",
        "BZ_RESOLUTION_PREFIX",
        "BZ_RESOLUTION_GENERATION",
        "BZ_RESOLUTION_BUCKET_BINDING",
        "BZ_RESOLUTION_SLOTS",
        "BZ_LOCATOR_SECRET",
        "BZ_NATIVE_READER_URL",
        "BZ_NATIVE_READER_SECRET",
        "BZ_SLOT_BUNDLE_PREFIX",
        "BZ_SLOT_BUNDLE_GENERATION",
        "BZ_SLOT_BUNDLE_BUCKET_BINDING",
        "BZ_SLOT_BUNDLE_MANIFEST",
        "BZ_FOUNDATION_LOOKUP_URL",
        "BZ_FOUNDATION_LOOKUP_SECRET",
        "BZ_FOUNDATION_LOOKUP_GENERATION",
        "BZ_FOUNDATION_BINARY_RESOLVE_MODE",
        "BZ_FOUNDATION_LOOKUP_MODE",
        "BZ_FOUNDATION_LOOKUP_TIMEOUT_MS",
        "BZ_FOUNDATION_LOOKUP_BODY_TIMEOUT_MS",
        "BZ_FOUNDATION_NATIVE_FINALIZED",
        "BZ_FOUNDATION_RECENT_SOURCE",
        "BZ_FOUNDATION_NATIVE_PRODUCER_GENERATION",
        "BZ_FOUNDATION_NATIVE_ARCHIVE_PREFIX",
        "BZ_FOUNDATION_LEDGER_GENERATION",
    ];
    let mut identity = fields
        .iter()
        .map(|field| format!("{field}={}", optional_var(env, field).unwrap_or_default()))
        .collect::<Vec<_>>()
        .join("\0");
    if let Some(min_slot) = optional_var(env, "BZ_FOUNDATION_NATIVE_FINALIZED_MIN_SLOT") {
        identity.push_str("\0BZ_FOUNDATION_NATIVE_FINALIZED_MIN_SLOT=");
        identity.push_str(&min_slot);
    }
    api_key_digest(&format!("direct-render-v6-base64\0{identity}"))
}

/// Per-epoch cache generation (`I8`): mixes optional `BZ_EPOCH_GENERATIONS` overrides
/// (comma-separated `epoch=tag`, e.g. `500=v2,800=v3`) so repairing a single epoch invalidates
/// ONLY that epoch's edge cache keys without evicting all other epochs.
pub(super) fn archive_cache_generation_for_epoch(env: &worker::Env, epoch: u64) -> String {
    let base = archive_cache_generation(env);
    let Some(overrides) = optional_var(env, "BZ_EPOCH_GENERATIONS") else {
        return base;
    };
    let needle = epoch.to_string();
    for entry in overrides.split(',') {
        let trimmed = entry.trim();
        if let Some((ep, tag)) = trimmed.split_once('=')
            && ep.trim() == needle
            && !tag.trim().is_empty()
        {
            return api_key_digest(&format!("{base}\0epoch={needle}\0ver={}", tag.trim()));
        }
    }
    base
}

#[inline]
fn is_epoch_unavailable_error(err: &str) -> bool {
    err.starts_with("epoch_not_available:")
}

#[inline]
fn clean_epoch_unavailable_message(err: &str) -> &str {
    err.strip_prefix("epoch_not_available:")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Requested epoch is not available in this archive")
}

pub(super) fn canonical_block_bin_cache_key(generation: &str, slot: u64) -> String {
    let identity = direct_cache_identity(
        generation,
        slot,
        DirectCacheVariant::Binary {
            include_access: true,
        },
    );
    format!(
        "{CANONICAL_CACHE_ORIGIN}{}?{}={}",
        identity.path, identity.query_name, identity.query_value
    )
}

fn canonical_block_cache_key(
    _req: &Request,
    request: BlockRequest,
    mode: RouteBlockMode,
    access_mode: BlockBinAccessMode,
    generation: &str,
) -> Result<String> {
    let variant = match request.format {
        BlockResponseFormat::Json => DirectCacheVariant::Json {
            lite: mode == RouteBlockMode::Lite,
            include_rewards: request.include_rewards,
        },
        BlockResponseFormat::Wincode => DirectCacheVariant::Binary {
            include_access: access_mode == BlockBinAccessMode::Include,
        },
    };
    let identity = direct_cache_identity(generation, request.slot, variant);
    let mut key = format!(
        "{CANONICAL_CACHE_ORIGIN}{}?{}={}",
        identity.path, identity.query_name, identity.query_value
    );
    if !request.include_votes {
        key.push_str("&votes=0");
    }
    if !request.include_consensus {
        key.push_str("&cons=0");
    }
    if request.format == BlockResponseFormat::Json {
        match request.tx_details {
            TransactionDetails::Full => {}
            TransactionDetails::Signatures => key.push_str("&txd=signatures"),
            TransactionDetails::None => key.push_str("&txd=none"),
        }
    }
    if request.format == BlockResponseFormat::Wincode {
        if !request.include_rewards {
            key.push_str("&rewards=0");
        }
        match request.bin_mode {
            BlockBinMode::Full => {}
            BlockBinMode::NoVotes => key.push_str("&bmode=no-votes"),
            BlockBinMode::StateOnly => key.push_str("&bmode=state"),
            BlockBinMode::ConsensusOnly => key.push_str("&bmode=consensus"),
        }
        if request.dict_prefix_ids > 0 {
            key.push_str(&format!("&dict={}", request.dict_prefix_ids));
        }
    }
    Ok(key)
}

async fn handle_info(_req: Request, ctx: RouteContext<()>) -> Result<Response> {
    let mut info = json!({
        "ok": true,
        "name": "blockzilla-get-block",
        "authentication": "Authorization: Bearer <api-key>",
        "auth_check_cache": {
            "enabled": optional_var(&ctx.env, "BZ_AUTH_CACHE_SCOPE").is_some_and(|scope| auth_check_cache_key(&scope, "").is_some()),
            "max_added_staleness_ms": AUTH_CHECK_TTL_MS,
            "kv_consistency": "KV propagation delay is additional",
        },
        "profile_modes": {
            "1": "bypass response, index, source-range and auth caches",
            "source": "bypass response and source-range caches; retain index and auth caches",
        },
        "recommended": "GET /block/:slot.bin",
        "json_compatibility": ["GET /block/:slot.json", "GET /block-lite/:slot.json"],
        "methods": ["GET"],
        "json_rpc": { "route": "GET /block/:slot.json", "id": 1, "method": "getBlock", "transaction_encoding": "base64", "supported_transaction_encodings": ["base64"] },
        "binary_formats": { ".bin": "Blockzilla getBlock Wincode bundle", ".proto.bin": "not implemented" },
        "archive_source": if optional_var(&ctx.env, "BZ_ARCHIVE_PREFIX")
            .is_some_and(|p| p.contains("compact-v3"))
        {
            "compact-v3"
        } else {
            "compact-v2"
        },
        "zstd_decoder": if native_zstd_available() {
            "node:zlib (native libzstd)"
        } else {
            "ruzstd (wasm)"
        },
        "v3_fast_routes": ["GET /v3/frame0/:slot", "GET /v3/header/:slot", "GET /v3/signatures/:slot"],
        "archive_backends": ["r2", "s3"],
    });
    if public_get_block_enabled(optional_var(&ctx.env, "BZ_GET_BLOCK_PUBLIC").as_deref()) {
        info["authentication"] = json!(
            "Public and free for GET /block/:slot and GET /block-lite/:slot; resolution routes require an API key"
        );
        info["public_get_block"] = json!({ "enabled": true, "free": true });
    }
    if let Some(generation) = optional_var(&ctx.env, "BZ_RESOLUTION_GENERATION") {
        info["slot_resolution"] = json!({
            "route": "GET /block/:slot.resolution",
            "generation": generation,
            "admitted_slots": optional_var(&ctx.env, "BZ_RESOLUTION_SLOTS").unwrap_or_default(),
            "client_binary": "GET /block/:slot.bin?access=client&locator=<X-Blockzilla-Locator>",
            "client_binary_format": "BZPART2! header, compressed hot block, original signatures",
            "required_parent_fields": ["parent_slot", "blockhash", "previous_blockhash"],
        });
    }
    cached_json_response(&info, INFO_CACHE_CONTROL)
}

#[derive(Clone, Copy)]
struct BlockRequest {
    slot: u64,
    format: BlockResponseFormat,
    include_rewards: bool,
    include_votes: bool,
    include_consensus: bool,
    bin_mode: BlockBinMode,
    tx_details: TransactionDetails,
    dict_prefix_ids: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BlockBinMode {
    Full,
    NoVotes,
    StateOnly,
    ConsensusOnly,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BlockResponseFormat {
    Json,
    Wincode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockBinAccessMode {
    Include,
    Skip,
}

impl BlockBinAccessMode {
    fn cache_key_suffix(self) -> &'static str {
        match self {
            Self::Include => "access",
            Self::Skip => "no-access",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RouteBlockMode {
    Full,
    Lite,
}

impl RouteBlockMode {
    fn metric_method(self) -> &'static str {
        match self {
            Self::Full => "getBlock",
            Self::Lite => "getBlockLite",
        }
    }
}

fn parse_block_request(
    req: &Request,
    raw_slot: &str,
) -> std::result::Result<BlockRequest, Response> {
    let (slot_text, format) = parse_slot_and_format(raw_slot)?;
    let slot = slot_text.parse().map_err(|_| invalid_slot_response())?;
    if format == BlockResponseFormat::Json
        && req
            .url()
            .map_err(|_| invalid_slot_response())?
            .query_pairs()
            .any(|(key, value)| key == "encoding" && value != "base64")
    {
        return Err(json_error(
            400,
            "unsupported_encoding",
            "Only base64 transaction encoding is supported",
        )
        .unwrap_or_else(|_| Response::error("Unsupported encoding", 400).unwrap()));
    }
    let include_rewards = parse_include_rewards(req)?;
    let (include_votes, include_consensus, bin_mode) = parse_block_selection(req)?;
    let tx_details = if format == BlockResponseFormat::Json {
        parse_transaction_details(req)?
    } else {
        TransactionDetails::Full
    };
    let dict_prefix_ids = parse_dict_prefix_ids(req)?;
    Ok(BlockRequest {
        slot,
        format,
        include_rewards,
        include_votes,
        include_consensus,
        bin_mode,
        tx_details,
        dict_prefix_ids,
    })
}

fn parse_transaction_details(req: &Request) -> std::result::Result<TransactionDetails, Response> {
    let url = req
        .url()
        .map_err(|_| Response::error("Invalid request URL", 400).unwrap())?;
    let mut details = TransactionDetails::Full;
    for (key, value) in url.query_pairs() {
        if key == "transactionDetails" || key == "transaction_details" {
            details = match value.to_ascii_lowercase().as_str() {
                "full" => TransactionDetails::Full,
                "signatures" => TransactionDetails::Signatures,
                "none" => TransactionDetails::None,
                _ => {
                    return Err(json_error(
                        400,
                        "invalid_transaction_details",
                        "transactionDetails must be full, signatures, or none",
                    )
                    .unwrap_or_else(|_| {
                        Response::error("Invalid transactionDetails", 400).unwrap()
                    }));
                }
            };
        }
    }
    Ok(details)
}

fn parse_dict_prefix_ids(req: &Request) -> std::result::Result<u32, Response> {
    let url = req
        .url()
        .map_err(|_| Response::error("Invalid request URL", 400).unwrap())?;
    let mut dict = 0u32;
    for (key, value) in url.query_pairs() {
        if key == "dict" {
            dict = match value.as_ref() {
                "" | "0" | "none" | "false" => 0,
                "65536" | "65k" => blockzilla_archive_v2::V3_HOT_PREFIX_PUBKEY_LIMIT,
                _ => {
                    return Err(json_error(400, "invalid_dict", "dict must be 0 or 65536")
                        .unwrap_or_else(|_| Response::error("Invalid dict", 400).unwrap()));
                }
            };
        }
    }
    Ok(dict)
}

/// Parse lean-by-default direct `GET` selection (`votes=false`, `consensus=false`, `mode=no-votes`).
/// Callers opt into votes/consensus via `?votes=true`, `?consensus=true`, `?mode=full`, or `?mode=consensus`.
fn parse_block_selection(
    req: &Request,
) -> std::result::Result<(bool, bool, BlockBinMode), Response> {
    let url = req
        .url()
        .map_err(|_| Response::error("Invalid request URL", 400).unwrap())?;
    let mut explicit_votes: Option<bool> = None;
    let mut explicit_consensus: Option<bool> = None;
    let mut explicit_mode: Option<BlockBinMode> = None;
    for (key, value) in url.query_pairs() {
        if key == "votes" || key == "includeVotes" || key == "include_votes" {
            explicit_votes = Some(parse_bool_query_value(&value).ok_or_else(|| {
                json_error(
                    400,
                    "invalid_votes",
                    "votes must be true/false, 1/0, yes/no, or on/off",
                )
                .unwrap_or_else(|_| Response::error("Invalid votes flag", 400).unwrap())
            })?);
        } else if key == "excludeVotes" || key == "exclude_votes" {
            let ex = parse_bool_query_value(&value).ok_or_else(|| {
                json_error(
                    400,
                    "invalid_votes",
                    "excludeVotes must be true/false, 1/0, yes/no, or on/off",
                )
                .unwrap_or_else(|_| Response::error("Invalid excludeVotes flag", 400).unwrap())
            })?;
            explicit_votes = Some(!ex);
        } else if key == "consensus" || key == "includeConsensus" || key == "include_consensus" {
            explicit_consensus = Some(parse_bool_query_value(&value).ok_or_else(|| {
                json_error(
                    400,
                    "invalid_consensus",
                    "consensus must be true/false, 1/0, yes/no, or on/off",
                )
                .unwrap_or_else(|_| Response::error("Invalid consensus flag", 400).unwrap())
            })?);
        } else if key == "excludeConsensus" || key == "exclude_consensus" {
            let ex = parse_bool_query_value(&value).ok_or_else(|| {
                json_error(
                    400,
                    "invalid_consensus",
                    "excludeConsensus must be true/false, 1/0, yes/no, or on/off",
                )
                .unwrap_or_else(|_| Response::error("Invalid excludeConsensus flag", 400).unwrap())
            })?;
            explicit_consensus = Some(!ex);
        } else if key == "mode" {
            explicit_mode = Some(match value.to_ascii_lowercase().as_str() {
                "full" => BlockBinMode::Full,
                "state" => BlockBinMode::StateOnly,
                "consensus" => BlockBinMode::ConsensusOnly,
                "no-votes" | "novotes" => BlockBinMode::NoVotes,
                _ => {
                    return Err(json_error(
                        400,
                        "invalid_mode",
                        "mode must be full, no-votes, state, or consensus",
                    )
                    .unwrap_or_else(|_| Response::error("Invalid mode", 400).unwrap()));
                }
            });
        }
    }
    let default_votes = matches!(
        explicit_mode,
        Some(BlockBinMode::Full | BlockBinMode::ConsensusOnly)
    );
    let include_votes = explicit_votes.unwrap_or(default_votes);
    let default_consensus = include_votes
        || matches!(
            explicit_mode,
            Some(BlockBinMode::Full | BlockBinMode::ConsensusOnly)
        );
    let include_consensus = explicit_consensus.unwrap_or(default_consensus);
    let bin_mode = match explicit_mode {
        Some(BlockBinMode::Full) => {
            if include_votes || include_consensus {
                BlockBinMode::Full
            } else {
                BlockBinMode::NoVotes
            }
        }
        Some(other) => other,
        None => {
            if include_votes || include_consensus {
                BlockBinMode::Full
            } else {
                BlockBinMode::NoVotes
            }
        }
    };
    Ok((include_votes, include_consensus, bin_mode))
}

fn parse_slot_and_format(
    raw_slot: &str,
) -> std::result::Result<(&str, BlockResponseFormat), Response> {
    if raw_slot.ends_with(".proto.bin") {
        return Err(json_error(
            400,
            "unsupported_format",
            "protobuf block responses are not implemented; use .bin or .json",
        )
        .unwrap_or_else(|_| Response::error("Unsupported format", 400).unwrap()));
    }
    if raw_slot.ends_with(".zstd") {
        return Err(json_error(
            400,
            "unsupported_format",
            "zstd block responses are not supported; use .json or .bin",
        )
        .unwrap_or_else(|_| Response::error("Unsupported format", 400).unwrap()));
    }
    if let Some(slot) = raw_slot.strip_suffix(".json") {
        return Ok((slot, BlockResponseFormat::Json));
    }
    if let Some(slot) = raw_slot.strip_suffix(".bin") {
        return Ok((slot, BlockResponseFormat::Wincode));
    }
    if raw_slot.contains('.') {
        return Err(json_error(
            400,
            "unsupported_format",
            "unsupported block response extension; use .json, .bin, or .proto.bin",
        )
        .unwrap_or_else(|_| Response::error("Unsupported format", 400).unwrap()));
    }

    Ok((raw_slot, BlockResponseFormat::Json))
}

fn block_bin_access_mode(req: &Request) -> BlockBinAccessMode {
    let skip_access = req.url().ok().is_some_and(|url| {
        url.query_pairs().any(|(key, value)| {
            let key = key.as_ref();
            let value = value.as_ref();
            (matches!(
                key,
                "access" | "includeAccess" | "resolve" | "resolveInfo" | "includeResolve"
            ) && matches!(value, "0" | "false" | "no" | "none" | "skip"))
                || (matches!(key, "noAccess" | "skipAccess" | "noResolve" | "skipResolve")
                    && matches!(value, "" | "1" | "true" | "yes"))
        })
    });
    if skip_access {
        BlockBinAccessMode::Skip
    } else {
        BlockBinAccessMode::Include
    }
}

fn parse_include_rewards(req: &Request) -> std::result::Result<bool, Response> {
    let url = req
        .url()
        .map_err(|_| Response::error("Invalid request URL", 400).unwrap())?;
    let mut include_rewards = false;
    for (key, value) in url.query_pairs() {
        if key == "rewards" || key == "includeRewards" || key == "include_rewards" {
            include_rewards = parse_bool_query_value(&value).ok_or_else(|| {
                json_error(
                    400,
                    "invalid_rewards",
                    "rewards must be true/false, 1/0, yes/no, or on/off",
                )
                .unwrap_or_else(|_| Response::error("Invalid rewards flag", 400).unwrap())
            })?;
        }
    }
    Ok(include_rewards)
}

fn parse_bool_query_value(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn invalid_slot_response() -> Response {
    json_error(400, "invalid_slot", "slot must be an unsigned integer")
        .unwrap_or_else(|_| Response::error("Invalid slot", 400).unwrap())
}

const AUTH_CHECK_TTL_MS: f64 = 5_000.0;
const AUTH_CHECK_MAX_ENTRIES: usize = 256;
const AUTH_CHECK_MAX_BYTES: usize = 128 * 1024;
const AUTH_EDGE_MAX_BODY_BYTES: usize = 1024;

struct AuthCheckEntry {
    scope_digest: String,
    record: RpcApiKeyRecord,
    checked_at_ms: f64,
    expires_at_ms: f64,
    payload_bytes: usize,
}

/// Only completed, validated positive records enter this private isolate cache.
/// Expiry is not extended on hits. It adds at most five seconds to the
/// staleness of a KV observation; KV propagation is a separate constraint.
struct AuthCheckCache {
    entries: std::collections::VecDeque<AuthCheckEntry>,
    payload_bytes: usize,
    entry_limit: usize,
    byte_limit: usize,
}

impl AuthCheckCache {
    fn new(entry_limit: usize, byte_limit: usize) -> Self {
        let entry_limit = entry_limit.min(
            byte_limit.saturating_sub(std::mem::size_of::<Self>())
                / std::mem::size_of::<AuthCheckEntry>(),
        );
        Self {
            entries: std::collections::VecDeque::with_capacity(entry_limit),
            payload_bytes: 0,
            entry_limit,
            byte_limit,
        }
    }

    fn allocated_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(
                self.entries
                    .capacity()
                    .saturating_mul(std::mem::size_of::<AuthCheckEntry>()),
            )
            .saturating_add(self.payload_bytes)
    }

    fn prune(&mut self, now: f64) {
        self.entries.retain(|entry| {
            now.is_finite() && now >= entry.checked_at_ms && now < entry.expires_at_ms
        });
        self.payload_bytes = self.entries.iter().map(|entry| entry.payload_bytes).sum();
    }

    fn get(&mut self, scope_digest: &str, now: f64) -> Option<RpcApiKeyRecord> {
        self.prune(now);
        let index = self
            .entries
            .iter()
            .position(|entry| entry.scope_digest == scope_digest)?;
        let entry = self.entries.remove(index)?;
        let record = entry.record.clone();
        self.entries.push_back(entry);
        Some(record)
    }

    fn insert_completed(
        &mut self,
        scope_digest: String,
        record: &RpcApiKeyRecord,
        checked_at_ms: f64,
        completed_at_ms: f64,
    ) {
        self.prune(completed_at_ms);
        let expires_at_ms = checked_at_ms + AUTH_CHECK_TTL_MS;
        if self.entry_limit == 0
            || !checked_at_ms.is_finite()
            || !completed_at_ms.is_finite()
            || !expires_at_ms.is_finite()
            || completed_at_ms < checked_at_ms
            || completed_at_ms >= expires_at_ms
            || record.validate().is_err()
            || !record.is_enabled()
        {
            return;
        }
        let record = record.clone();
        let payload_bytes = scope_digest
            .capacity()
            .saturating_add(record.key_id.capacity())
            .saturating_add(record.customer_id.capacity())
            .saturating_add(record.label.capacity());
        if let Some(index) = self
            .entries
            .iter()
            .position(|entry| entry.scope_digest == scope_digest)
        {
            if let Some(old) = self.entries.remove(index) {
                self.payload_bytes -= old.payload_bytes;
            }
        }
        while !self.entries.is_empty()
            && (self.entries.len() >= self.entry_limit
                || self.allocated_bytes().saturating_add(payload_bytes) > self.byte_limit)
        {
            if let Some(old) = self.entries.pop_front() {
                self.payload_bytes -= old.payload_bytes;
            }
        }
        if self.allocated_bytes().saturating_add(payload_bytes) > self.byte_limit {
            return;
        }
        self.payload_bytes += payload_bytes;
        self.entries.push_back(AuthCheckEntry {
            scope_digest,
            record,
            checked_at_ms,
            expires_at_ms,
            payload_bytes,
        });
    }
}

thread_local! {
    // No API key, binding object, request, response, stream, or pending I/O is retained.
    static AUTH_CHECKS: RefCell<AuthCheckCache> = RefCell::new(AuthCheckCache::new(AUTH_CHECK_MAX_ENTRIES, AUTH_CHECK_MAX_BYTES));
}

fn auth_check_cache_key(scope: &str, key_digest: &str) -> Option<String> {
    if scope.is_empty() || scope.len() > 128 || scope.chars().any(char::is_control) {
        return None;
    }
    Some(api_key_digest(&format!(
        "auth-check-v1\0{RPC_API_KEYS_BINDING}\0{scope}\0{key_digest}"
    )))
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuthEdgeEnvelope {
    version: u8,
    origin_digest: String,
    scope_digest: String,
    key_digest: String,
    checked_at_utc_ms: f64,
    record: RpcApiKeyRecord,
}

struct AuthEdgeHit {
    record: RpcApiKeyRecord,
    checked_at_utc_ms: f64,
}

#[cfg(target_arch = "wasm32")]
fn auth_check_utc_ms() -> f64 {
    js_sys::Date::now()
}

#[cfg(not(target_arch = "wasm32"))]
fn auth_check_utc_ms() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_millis() as f64)
        .unwrap_or(f64::NAN)
}

fn auth_digest_is_valid(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn auth_edge_cache_key(origin: &str, scope_digest: &str) -> Option<String> {
    if origin.len() > 512 || !auth_digest_is_valid(scope_digest) {
        return None;
    }
    let url = worker::Url::parse(origin).ok()?;
    if !matches!(url.scheme(), "http" | "https") || url.origin().ascii_serialization() != origin {
        return None;
    }
    Some(format!(
        "{origin}/__blockzilla-auth-positive/v1/{scope_digest}"
    ))
}

fn auth_edge_remaining_ttl_ms(checked_at_utc_ms: f64, now_utc_ms: f64) -> Option<f64> {
    if !checked_at_utc_ms.is_finite()
        || !now_utc_ms.is_finite()
        || checked_at_utc_ms < 0.0
        || checked_at_utc_ms.fract() != 0.0
        || checked_at_utc_ms > 9_007_199_254_740_991.0
        || now_utc_ms < checked_at_utc_ms
    {
        return None;
    }
    let remaining = AUTH_CHECK_TTL_MS - (now_utc_ms - checked_at_utc_ms);
    (remaining > 0.0 && remaining <= AUTH_CHECK_TTL_MS).then_some(remaining)
}

fn validate_auth_edge_envelope(
    bytes: &[u8],
    origin: &str,
    scope_digest: &str,
    key_digest: &str,
    now_utc_ms: f64,
) -> Option<AuthEdgeHit> {
    if bytes.is_empty()
        || bytes.len() > AUTH_EDGE_MAX_BODY_BYTES
        || !auth_digest_is_valid(scope_digest)
        || !auth_digest_is_valid(key_digest)
    {
        return None;
    }
    let envelope: AuthEdgeEnvelope = serde_json::from_slice(bytes).ok()?;
    if envelope.version != 1
        || envelope.origin_digest != api_key_digest(origin)
        || envelope.scope_digest != scope_digest
        || envelope.key_digest != key_digest
        || envelope.record.validate().is_err()
        || !envelope.record.is_enabled()
    {
        return None;
    }
    auth_edge_remaining_ttl_ms(envelope.checked_at_utc_ms, now_utc_ms)?;
    Some(AuthEdgeHit {
        checked_at_utc_ms: envelope.checked_at_utc_ms,
        record: envelope.record,
    })
}

fn encode_auth_edge_envelope(
    origin: &str,
    scope_digest: &str,
    key_digest: &str,
    record: &RpcApiKeyRecord,
    checked_at_utc_ms: f64,
    now_utc_ms: f64,
) -> Option<(Vec<u8>, u32)> {
    if !auth_digest_is_valid(scope_digest)
        || !auth_digest_is_valid(key_digest)
        || record.validate().is_err()
        || !record.is_enabled()
    {
        return None;
    }
    let remaining = auth_edge_remaining_ttl_ms(checked_at_utc_ms, now_utc_ms)?;
    let bytes = serde_json::to_vec(&AuthEdgeEnvelope {
        version: 1,
        origin_digest: api_key_digest(origin),
        scope_digest: scope_digest.into(),
        key_digest: key_digest.into(),
        checked_at_utc_ms,
        record: record.clone(),
    })
    .ok()?;
    if bytes.len() > AUTH_EDGE_MAX_BODY_BYTES {
        return None;
    }
    // Cache TTL has whole-second precision. The embedded UTC deadline is
    // authoritative, including after a slow cache publication.
    Some((bytes, (remaining / 1000.0).ceil() as u32))
}

fn promote_auth_edge_hit(
    cache: &mut AuthCheckCache,
    scope_digest: String,
    hit: &AuthEdgeHit,
    local_now_ms: f64,
    utc_now_ms: f64,
) -> bool {
    // Recompute at promotion; time spent since envelope validation is not free.
    let Some(remaining_ttl_ms) = auth_edge_remaining_ttl_ms(hit.checked_at_utc_ms, utc_now_ms)
    else {
        return false;
    };
    // A fresh runtime can have local_now_ms smaller than the record's age.
    // A negative local anchor is valid; insert_completed preserves its deadline.
    let local_checked_ms = local_now_ms - (AUTH_CHECK_TTL_MS - remaining_ttl_ms);
    cache.insert_completed(scope_digest, &hit.record, local_checked_ms, local_now_ms);
    true
}

async fn read_auth_edge(
    cache_url: &str,
    origin: &str,
    scope_digest: &str,
    key_digest: &str,
) -> Option<AuthEdgeHit> {
    let mut response = Cache::default()
        .get(cache_url.to_string(), false)
        .await
        .ok()??;
    if response.status_code() != 200 {
        return None;
    }
    let declared = response
        .headers()
        .get("Content-Length")
        .ok()??
        .parse::<usize>()
        .ok()
        .filter(|length| (1..=AUTH_EDGE_MAX_BODY_BYTES).contains(length))?;
    let mut bytes = Vec::with_capacity(declared);
    let mut stream = response.stream().ok()?;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.ok()?;
        if bytes.len().saturating_add(chunk.len()) > declared {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.len() != declared {
        return None;
    }
    validate_auth_edge_envelope(
        &bytes,
        origin,
        scope_digest,
        key_digest,
        auth_check_utc_ms(),
    )
}

async fn publish_auth_edge(
    cache_url: &str,
    origin: &str,
    scope_digest: &str,
    key_digest: &str,
    record: &RpcApiKeyRecord,
    checked_at_utc_ms: f64,
) {
    let Some((bytes, ttl_seconds)) = encode_auth_edge_envelope(
        origin,
        scope_digest,
        key_digest,
        record,
        checked_at_utc_ms,
        auth_check_utc_ms(),
    ) else {
        return;
    };
    let length = bytes.len();
    let Ok(mut response) = Response::from_bytes(bytes) else {
        return;
    };
    if response
        .headers_mut()
        .set("Content-Type", "application/json")
        .is_err()
        || response
            .headers_mut()
            .set("Content-Length", &length.to_string())
            .is_err()
        || response
            .headers_mut()
            .set("Cache-Control", &format!("public, max-age={ttl_seconds}"))
            .is_err()
    {
        return;
    }
    // A cache outage must never invalidate a successful KV observation.
    let _ = Cache::default().put(cache_url.to_string(), response).await;
}

struct AuthenticatedApiKey {
    record: RpcApiKeyRecord,
    cache_status: &'static str,
    cache_tier: &'static str,
}

enum RpcAuthError {
    Unauthorized,
    Unavailable,
}

async fn authenticate_api_key_with_cache_policy(
    req: &Request,
    env: &worker::Env,
    allow_cache: bool,
) -> std::result::Result<AuthenticatedApiKey, RpcAuthError> {
    let authorization = req
        .headers()
        .get("Authorization")
        .map_err(|_| RpcAuthError::Unauthorized)?;
    let key = parse_bearer_key(authorization.as_deref()).map_err(|_| RpcAuthError::Unauthorized)?;
    let digest = api_key_digest(key);
    let keys = env.kv(RPC_API_KEYS_BINDING).map_err(|_| {
        console_error!(
            "{}",
            json!({
                "event": "rpc_auth_backend_error",
                "reason": "missing_binding",
            })
        );
        RpcAuthError::Unavailable
    })?;
    let cache_key = allow_cache
        .then(|| optional_var(env, "BZ_AUTH_CACHE_SCOPE"))
        .flatten()
        .and_then(|scope| auth_check_cache_key(&scope, &digest));
    if let Some(cache_key) = &cache_key {
        if let Some(record) = AUTH_CHECKS.with(|cache| cache.borrow_mut().get(cache_key, now_ms()))
        {
            return Ok(AuthenticatedApiKey {
                record,
                cache_status: "hit",
                cache_tier: "memory",
            });
        }
    }
    let edge = cache_key.as_ref().and_then(|scope_digest| {
        let origin = req.url().ok()?.origin().ascii_serialization();
        Some((auth_edge_cache_key(&origin, scope_digest)?, origin))
    });
    if let (Some(scope_digest), Some((cache_url, origin))) = (&cache_key, &edge) {
        if let Some(hit) = read_auth_edge(cache_url, origin, scope_digest, &digest).await {
            // Sample the local clock first so conversion is conservative if
            // local timers advance between the two observations.
            let local_now_ms = now_ms();
            let utc_now_ms = auth_check_utc_ms();
            let fresh = AUTH_CHECKS.with(|cache| {
                promote_auth_edge_hit(
                    &mut cache.borrow_mut(),
                    scope_digest.clone(),
                    &hit,
                    local_now_ms,
                    utc_now_ms,
                )
            });
            if fresh {
                return Ok(AuthenticatedApiKey {
                    record: hit.record,
                    cache_status: "hit",
                    cache_tier: "edge",
                });
            }
        }
    }
    // Count the TTL from read start, so a slow KV read cannot extend it.
    let checked_at_ms = now_ms();
    let checked_at_utc_ms = auth_check_utc_ms();
    let record = keys
        .get(&digest)
        .json::<RpcApiKeyRecord>()
        .await
        .map_err(|_| {
            console_error!(
                "{}",
                json!({
                    "event": "rpc_auth_backend_error",
                    "reason": "kv_read",
                })
            );
            RpcAuthError::Unavailable
        })?
        .ok_or(RpcAuthError::Unauthorized)?;
    if let Err(reason) = record.validate() {
        console_error!(
            "{}",
            json!({
                "event": "rpc_auth_backend_error",
                "reason": "invalid_record",
                "detail": reason,
            })
        );
        return Err(RpcAuthError::Unavailable);
    }
    if !record.is_enabled() {
        return Err(RpcAuthError::Unauthorized);
    }
    if let (Some(scope_digest), Some((cache_url, origin))) = (&cache_key, &edge) {
        // Await publication so a completed warmup is available to other isolates.
        publish_auth_edge(
            cache_url,
            origin,
            scope_digest,
            &digest,
            &record,
            checked_at_utc_ms,
        )
        .await;
    }
    let cache_status = if let Some(cache_key) = cache_key {
        AUTH_CHECKS.with(|cache| {
            cache
                .borrow_mut()
                .insert_completed(cache_key, &record, checked_at_ms, now_ms());
        });
        "miss"
    } else {
        "bypass"
    };
    Ok(AuthenticatedApiKey {
        record,
        cache_status,
        cache_tier: if cache_status == "bypass" {
            "bypass"
        } else {
            "kv"
        },
    })
}

#[cfg(test)]
mod auth_check_cache_tests {
    use super::*;
    use crate::rpc_access::RpcApiKeyStatus;

    fn enabled() -> RpcApiKeyRecord {
        RpcApiKeyRecord {
            key_id: "key_test".into(),
            customer_id: "customer_test".into(),
            label: "Private test record".into(),
            status: RpcApiKeyStatus::Enabled,
        }
    }

    #[test]
    fn expires_at_five_seconds_without_sliding_on_hits() {
        let mut cache = AuthCheckCache::new(2, 4096);
        cache.insert_completed("digest".into(), &enabled(), 100.0, 200.0);
        assert_eq!(cache.get("digest", 200.0), Some(enabled()));
        assert_eq!(cache.get("digest", 5099.0), Some(enabled()));
        assert_eq!(cache.get("digest", 5100.0), None);
        assert!(cache.entries.is_empty());
    }

    #[test]
    fn completed_slow_reads_do_not_extend_the_check_deadline() {
        let mut cache = AuthCheckCache::new(2, 4096);
        cache.insert_completed("late".into(), &enabled(), 100.0, 5100.0);
        assert!(cache.get("late", 5100.0).is_none());
        cache.insert_completed("nearly_late".into(), &enabled(), 100.0, 5099.0);
        assert!(cache.get("nearly_late", 5099.0).is_some());
        assert!(cache.get("nearly_late", 5100.0).is_none());
    }

    #[test]
    fn failures_invalid_records_and_invalid_clocks_never_enter_cache() {
        let mut cache = AuthCheckCache::new(2, 4096);
        let mut disabled = enabled();
        disabled.status = RpcApiKeyStatus::Disabled;
        cache.insert_completed("disabled".into(), &disabled, 0.0, 1.0);
        let mut invalid = enabled();
        invalid.customer_id.clear();
        cache.insert_completed("invalid".into(), &invalid, 0.0, 1.0);
        cache.insert_completed("nan".into(), &enabled(), f64::NAN, 1.0);
        cache.insert_completed("infinite".into(), &enabled(), 0.0, f64::INFINITY);
        cache.insert_completed("backwards".into(), &enabled(), 10.0, 9.0);
        assert!(cache.entries.is_empty());
        cache.insert_completed("valid".into(), &enabled(), 10.0, 10.0);
        assert!(
            cache.get("valid", 9.0).is_none(),
            "clock rollback fails closed"
        );
    }

    #[test]
    fn bounds_entry_count_bytes_and_owned_record_clones() {
        let mut cache = AuthCheckCache::new(2, 4096);
        let mut record = enabled();
        cache.insert_completed("a".into(), &record, 0.0, 0.0);
        record.label = "Changed outside cache".into();
        assert_eq!(cache.get("a", 1.0), Some(enabled()));
        cache.insert_completed("b".into(), &enabled(), 0.0, 1.0);
        cache.get("a", 2.0);
        cache.insert_completed("c".into(), &enabled(), 0.0, 2.0);
        assert!(
            cache.get("b", 2.0).is_none(),
            "least-recent entry is evicted"
        );
        assert_eq!(cache.entries.len(), 2);

        let mut bounded = AuthCheckCache::new(2, 512);
        for index in 0..256 {
            bounded.insert_completed(format!("{index:064x}"), &enabled(), 0.0, 1.0);
            assert!(bounded.allocated_bytes() <= 512);
            assert!(bounded.entries.len() <= 2);
        }
        let mut full = AuthCheckCache::new(AUTH_CHECK_MAX_ENTRIES, AUTH_CHECK_MAX_BYTES);
        for index in 0..1024 {
            full.insert_completed(format!("{index:064x}"), &enabled(), 0.0, 1.0);
            assert!(full.allocated_bytes() <= AUTH_CHECK_MAX_BYTES);
            assert!(full.entries.len() <= AUTH_CHECK_MAX_ENTRIES);
        }
    }

    #[test]
    fn separates_namespace_scopes_without_retaining_the_api_key() {
        let raw = "bz_live_example_private_key_abcdefghijklmnopqrstuvwxyz012345";
        let digest = api_key_digest(raw);
        let first = auth_check_cache_key("namespace_a", &digest).unwrap();
        let second = auth_check_cache_key("namespace_b", &digest).unwrap();
        assert_ne!(first, second);
        assert_eq!(first.len(), 64);
        assert!(!first.contains(raw));
        assert!(!first.contains("namespace_a"));
        assert!(auth_check_cache_key("", &digest).is_none());
        assert!(auth_check_cache_key(&"x".repeat(129), &digest).is_none());
        assert!(auth_check_cache_key("bad\nscope", &digest).is_none());
    }

    #[test]
    fn edge_envelope_rejects_stale_future_disabled_and_wrong_identity() {
        let origin = "https://auth.example";
        let digest = api_key_digest("private fixture key");
        let scope = auth_check_cache_key("namespace_a", &digest).unwrap();
        let (bytes, ttl) =
            encode_auth_edge_envelope(origin, &scope, &digest, &enabled(), 10_000.0, 10_001.0)
                .unwrap();
        assert_eq!(ttl, 5);
        assert!(validate_auth_edge_envelope(&bytes, origin, &scope, &digest, 14_999.0).is_some());
        for now in [9_999.0, 15_000.0, f64::NAN, f64::INFINITY] {
            assert!(validate_auth_edge_envelope(&bytes, origin, &scope, &digest, now).is_none());
        }
        assert!(
            validate_auth_edge_envelope(&bytes, "https://other.example", &scope, &digest, 10_001.0)
                .is_none()
        );
        let wrong = api_key_digest("wrong identity");
        assert!(validate_auth_edge_envelope(&bytes, origin, &wrong, &digest, 10_001.0).is_none());
        assert!(validate_auth_edge_envelope(&bytes, origin, &scope, &wrong, 10_001.0).is_none());
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        for (field, replacement) in [
            ("version", json!(2)),
            ("originDigest", json!(wrong)),
            ("checkedAtUtcMs", json!(10_002)),
            ("unknown", json!(true)),
        ] {
            let mut bad = value.clone();
            bad[field] = replacement;
            assert!(
                validate_auth_edge_envelope(
                    &serde_json::to_vec(&bad).unwrap(),
                    origin,
                    &scope,
                    &digest,
                    10_001.0
                )
                .is_none()
            );
        }
        for (field, replacement) in [("status", json!("disabled")), ("customerId", json!(""))] {
            let mut bad = value.clone();
            bad["record"][field] = replacement;
            assert!(
                validate_auth_edge_envelope(
                    &serde_json::to_vec(&bad).unwrap(),
                    origin,
                    &scope,
                    &digest,
                    10_001.0
                )
                .is_none()
            );
        }
        assert!(
            validate_auth_edge_envelope(b"not JSON", origin, &scope, &digest, 10_001.0).is_none()
        );
        assert!(
            validate_auth_edge_envelope(
                &vec![b' '; AUTH_EDGE_MAX_BODY_BYTES + 1],
                origin,
                &scope,
                &digest,
                10_001.0
            )
            .is_none()
        );
    }

    #[test]
    fn edge_promotion_preserves_deadline_after_delay_in_a_fresh_runtime() {
        let origin = "https://auth.example";
        let digest = api_key_digest("private fixture key");
        let scope = auth_check_cache_key("namespace_a", &digest).unwrap();
        let (bytes, _) =
            encode_auth_edge_envelope(origin, &scope, &digest, &enabled(), 10_000.0, 10_000.0)
                .unwrap();
        let hit = validate_auth_edge_envelope(&bytes, origin, &scope, &digest, 14_000.0).unwrap();
        let mut cache = AuthCheckCache::new(2, 4096);
        // Promotion happens500ms later. The new isolate's local clock is only20ms.
        assert!(promote_auth_edge_hit(
            &mut cache,
            scope.clone(),
            &hit,
            20.0,
            14_500.0
        ));
        assert!(cache.entries.front().unwrap().checked_at_ms < 0.0);
        assert_eq!(cache.get(&scope, 20.0), Some(enabled()));
        assert_eq!(cache.get(&scope, 519.0), Some(enabled()));
        assert_eq!(cache.get(&scope, 520.0), None);
        assert!(!promote_auth_edge_hit(
            &mut cache,
            scope.clone(),
            &hit,
            600.0,
            15_000.0
        ));
        assert!(cache.entries.is_empty());
    }

    #[test]
    fn edge_encoding_is_bounded_positive_only_and_origin_scoped() {
        let origin = "https://auth.example";
        let digest = api_key_digest("private fixture key");
        let scope = auth_check_cache_key("namespace_a", &digest).unwrap();
        let key = auth_edge_cache_key(origin, &scope).unwrap();
        assert_eq!(
            key,
            format!("{origin}/__blockzilla-auth-positive/v1/{scope}")
        );
        assert_ne!(
            auth_edge_cache_key("https://other.example", &scope).unwrap(),
            key
        );
        assert!(!key.contains("private fixture key"));
        assert!(auth_edge_cache_key("https://auth.example/path", &scope).is_none());
        let mut record = enabled();
        record.key_id = "k".repeat(64);
        record.customer_id = "c".repeat(64);
        record.label = "\\".repeat(128);
        let (bytes, _) =
            encode_auth_edge_envelope(origin, &scope, &digest, &record, 10_000.0, 10_000.0)
                .unwrap();
        assert!(bytes.len() <= AUTH_EDGE_MAX_BODY_BYTES);
        record.status = RpcApiKeyStatus::Disabled;
        assert!(
            encode_auth_edge_envelope(origin, &scope, &digest, &record, 10_000.0, 10_000.0)
                .is_none()
        );
        for (checked, now) in [
            (f64::NAN, 10_000.0),
            (10_000.0, 9_999.0),
            (10_000.0, 15_000.0),
        ] {
            assert!(
                encode_auth_edge_envelope(origin, &scope, &digest, &enabled(), checked, now)
                    .is_none()
            );
        }
    }
}

struct MeteredRequest {
    method: &'static str,
    outcome: &'static str,
    cache_status: &'static str,
    transport: &'static str,
    request_bytes: usize,
    billable_backend_reads: u8,
    storage: StorageSnapshot,
    verbose_headers: bool,
}

impl MeteredRequest {
    fn new(
        method: &'static str,
        outcome: &'static str,
        cache_status: &'static str,
        transport: &'static str,
        request_bytes: usize,
        billable_backend_reads: u8,
    ) -> Self {
        Self {
            method,
            outcome,
            cache_status,
            transport,
            request_bytes,
            billable_backend_reads: billable_backend_reads.min(1),
            storage: StorageSnapshot::default(),
            verbose_headers: true,
        }
    }

    fn with_storage(mut self, storage: StorageSnapshot) -> Self {
        self.storage = storage;
        self
    }

    fn with_verbose_headers(mut self, verbose_headers: bool) -> Self {
        self.verbose_headers = verbose_headers;
        self
    }
}

fn finish_metered_response(
    mut response: Response,
    api_key: &RpcApiKeyRecord,
    metrics: &Option<AnalyticsEngineDataset>,
    metering: MeteredRequest,
    request_started: f64,
    profile: Option<&ProfileHandle>,
) -> Result<Response> {
    let status = response.status_code();
    let verbose = metering.verbose_headers || profile.is_some();
    if verbose && metering.cache_status == "hit" {
        response
            .headers_mut()
            .set("X-Blockzilla-Origin-Expected-Bytes", "0")?;
        response
            .headers_mut()
            .set("X-Blockzilla-Storage-Bytes-Mode", "response-cache")?;
    }
    let latency_ms = (now_ms() - request_started).max(0.0);
    response.headers_mut().set(
        "X-Blockzilla-Cache",
        cache_receipt_value(metering.cache_status),
    )?;
    if verbose {
        response.headers_mut().set(
            "X-Blockzilla-Billable-Reads",
            if metrics.is_none() || metering.billable_backend_reads == 0 {
                "0"
            } else {
                "1"
            },
        )?;
        apply_storage_headers(&mut response, metering.storage)?;
    }
    if status >= 400 {
        response
            .headers_mut()
            .set("Cache-Control", ERROR_CACHE_CONTROL)?;
    }
    let Some(metrics) = metrics.as_ref() else {
        return Ok(response);
    };
    let point = AnalyticsEngineDataPointBuilder::new()
        .indexes([api_key.key_id.as_str()])
        .blobs([
            api_key.customer_id.as_str(),
            metering.method,
            metering.outcome,
            metering.cache_status,
            metering.transport,
        ])
        .doubles([
            1.0,
            f64::from(metering.billable_backend_reads),
            status as f64,
            latency_ms,
            metering.request_bytes as f64,
            metering.storage.r2_gets as f64,
            metering.storage.r2_heads as f64,
            metering.storage.r2_bytes as f64,
            metering.storage.s3_gets as f64,
            metering.storage.s3_heads as f64,
            metering.storage.s3_bytes as f64,
            metering.storage.archive_memory_hits as f64,
            metering.storage.archive_edge_hits as f64,
            metering.storage.r2_get_successes as f64,
            metering.storage.r2_head_successes as f64,
            metering.storage.s3_get_successes as f64,
            metering.storage.s3_head_successes as f64,
            metering.storage.foundation_r2_gets as f64,
            metering.storage.foundation_r2_bytes as f64,
            metering.storage.foundation_r2_get_successes as f64,
        ]);
    if point.write_to(metrics).is_err() {
        console_error!(
            "{}",
            json!({
                "event": "rpc_metrics_backend_error",
                "reason": "write_failed",
                "keyId": api_key.key_id.as_str(),
            })
        );
        let mut unavailable = json_error_profiled(
            503,
            "api_unavailable",
            "API metering is temporarily unavailable",
            profile,
        )?;
        unavailable.headers_mut().set(
            "X-Blockzilla-Cache",
            cache_receipt_value(metering.cache_status),
        )?;
        unavailable.headers_mut().set(
            "X-Blockzilla-Billable-Reads",
            if metering.billable_backend_reads == 0 {
                "0"
            } else {
                "1"
            },
        )?;
        apply_storage_headers(&mut unavailable, metering.storage)?;
        return Ok(unavailable);
    }
    Ok(response)
}

fn apply_storage_headers(response: &mut Response, storage: StorageSnapshot) -> Result<()> {
    for (name, value) in storage.headers() {
        response.headers_mut().set(name, &value.to_string())?;
    }
    response.headers_mut().set(
        "X-Blockzilla-Reader",
        if storage.reader_http_requests > 0 {
            "native-r2"
        } else {
            "none"
        },
    )?;
    Ok(())
}

fn cache_receipt_value(cache_status: &str) -> &'static str {
    match cache_status {
        "hit" => "HIT",
        "miss" => "MISS",
        "uncached" => "UNCACHED",
        _ => "BYPASS",
    }
}

fn api_unauthorized_response() -> Result<Response> {
    let mut response = json_error(
        401,
        "unauthorized",
        "A valid Bearer API key is required for this request",
    )?;
    response
        .headers_mut()
        .set("WWW-Authenticate", "Bearer realm=\"Blockzilla API\"")?;
    Ok(response)
}

fn success_response(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "result": result,
        "id": id,
    })
}

fn error_response(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "error": {
            "code": code,
            "message": message.into(),
        },
        "id": id,
    })
}

fn json_rpc_response_profiled(value: Value, profile: Option<&ProfileHandle>) -> Result<Response> {
    cached_json_response_profiled(&value, ERROR_CACHE_CONTROL, profile)
}

fn json_bytes_response_profiled(
    bytes: Vec<u8>,
    cache_control: &str,
    profile: Option<&ProfileHandle>,
) -> Result<Response> {
    let headers = Headers::new();
    headers.set("Cache-Control", cache_control)?;
    headers.set("Content-Type", "application/json")?;
    add_profile_headers(&headers, profile)?;
    Ok(Response::from_bytes(bytes)?.with_headers(headers))
}

#[allow(dead_code)]
fn json_stream_response_profiled(
    body: mpsc::Receiver<std::result::Result<Vec<u8>, worker::Error>>,
    cache_control: &str,
    profile: Option<&ProfileHandle>,
) -> Result<Response> {
    let headers = Headers::new();
    headers.set("Cache-Control", cache_control)?;
    headers.set("Content-Type", "application/json")?;
    add_profile_headers(&headers, profile)?;
    Ok(Response::from_stream(body)?.with_headers(headers))
}

/// Fail-fast streaming JSON response: awaits the first emitted chunk BEFORE constructing the
/// `HTTP 200` response so cursor-open / header / reward errors surface as clean `502` JSON errors
/// instead of a silent 0-byte `HTTP 200`.
async fn json_stream_response_checked(
    mut body: mpsc::Receiver<std::result::Result<Vec<u8>, worker::Error>>,
    cache_control: &str,
    profile: Option<&ProfileHandle>,
) -> std::result::Result<Response, String> {
    let first = match body.next().await {
        Some(Ok(chunk)) => chunk,
        Some(Err(err)) => return Err(format!("{err}")),
        None => return Err("empty getBlock response stream".to_string()),
    };
    let stream = futures_util::stream::once(future::ready(Ok(first))).chain(body);
    let headers = Headers::new();
    headers
        .set("Cache-Control", cache_control)
        .map_err(|e| e.to_string())?;
    headers
        .set("Content-Type", "application/json")
        .map_err(|e| e.to_string())?;
    add_profile_headers(&headers, profile).map_err(|e| e.to_string())?;
    Response::from_stream(stream)
        .map(|resp| resp.with_headers(headers))
        .map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransactionDetails {
    Full,
    Signatures,
    None,
}

enum FastTxDetailsOutcome {
    Found(Vec<u8>),
    NotFound,
}

/// Ultra-fast V3 zero-decode renderer for `transactionDetails=none` (0 R2 GETs) and
/// `transactionDetails=signatures` (1 R2 GET of raw signatures, 0 frame decode) when `rewards=false`.
/// Emits 100% Solana RPC compatible JSON (`id: 1`).
async fn render_v3_fast_tx_details_json(
    source: &WorkerSource,
    slot: u64,
    tx_details: TransactionDetails,
    include_votes: bool,
) -> std::result::Result<Option<FastTxDetailsOutcome>, String> {
    let Some(cfg) = source.foundation_lookup.as_ref() else {
        return Ok(None);
    };
    let need_sigs = tx_details == TransactionDetails::Signatures;
    match cfg.lookup_frame0(source, slot, None, None, need_sigs).await {
        foundation_first::Frame0Lookup::NotFound => Ok(Some(FastTxDetailsOutcome::NotFound)),
        foundation_first::Frame0Lookup::Unavailable => Ok(None),
        foundation_first::Frame0Lookup::Found(raw) => {
            let Ok(parsed) = serde_json::from_slice::<Value>(&raw) else {
                return Ok(None);
            };
            let Some(r) = parsed.get("result") else {
                return Ok(None);
            };
            let (Some(bh), Some(prev_bh), Some(parent_slot)) = (
                r.get("blockhash").and_then(Value::as_str),
                r.get("previousBlockhash").and_then(Value::as_str),
                r.get("parentSlot").and_then(Value::as_u64),
            ) else {
                return Ok(None);
            };
            if tx_details == TransactionDetails::None {
                let mut w = JsonByteWriter::with_capacity_unindexed(320);
                w.raw(b"{\"jsonrpc\":\"2.0\",\"result\":{\"blockHeight\":");
                w.option_u64(r.get("blockHeight").and_then(Value::as_u64));
                w.raw(b",\"blockTime\":");
                w.option_i64(r.get("blockTime").and_then(Value::as_i64));
                w.raw(b",\"blockhash\":\"");
                w.raw(bh.as_bytes());
                w.raw(b"\",\"parentSlot\":");
                w.u64(parent_slot);
                w.raw(b",\"previousBlockhash\":\"");
                w.raw(prev_bh.as_bytes());
                w.raw(b"\"},\"id\":1}");
                return Ok(Some(FastTxDetailsOutcome::Found(w.into_inner())));
            }
            let epoch = slot / SLOTS_PER_EPOCH;
            let blocks_file = r
                .get("blocksFile")
                .and_then(Value::as_str)
                .unwrap_or(crate::v3_resolution::V3_BLOCKS_SHORT_NAME);
            // BZV3 v6 (separate main + vote signature spans)
            if let (
                Some(main_off),
                Some(vote_off),
                Some(main_sig_count),
                Some(vote_sig_count),
                Some(main_runs),
                Some(vote_runs),
                Some(bitmap_b64),
            ) = (
                r.get("mainSignaturesOffset").and_then(Value::as_u64),
                r.get("voteSignaturesOffset").and_then(Value::as_u64),
                r.get("mainSigCount").and_then(Value::as_u64),
                r.get("voteSigCount").and_then(Value::as_u64),
                r.get("mainSigCountsRle").and_then(Value::as_array),
                r.get("voteSigCountsRle").and_then(Value::as_array),
                r.get("voteBitmapBase64").and_then(Value::as_str),
            ) {
                let eff_vote_count = if include_votes { vote_sig_count } else { 0 };
                let main_bytes = (main_sig_count as usize).saturating_mul(64);
                let vote_bytes = (eff_vote_count as usize).saturating_mul(64);
                let main_end_off = main_off.saturating_add(main_bytes as u64);
                let (main_sigs_raw, vote_sigs_raw) = if main_sig_count > 0
                    && eff_vote_count > 0
                    && vote_off >= main_end_off
                    && (vote_off - main_end_off) <= 64 * 1024
                {
                    let gap = (vote_off - main_end_off) as usize;
                    let span_len = main_bytes.saturating_add(gap).saturating_add(vote_bytes);
                    let buf = stored::read_inline_bytes_range(
                        source,
                        epoch,
                        blocks_file,
                        main_off,
                        span_len,
                    )
                    .await?;
                    (
                        buf[..main_bytes].to_vec(),
                        buf[main_bytes + gap..main_bytes + gap + vote_bytes].to_vec(),
                    )
                } else {
                    let main_fut = async {
                        if main_sig_count == 0 {
                            Ok(Vec::new())
                        } else {
                            stored::read_inline_signatures_range(
                                source,
                                epoch,
                                blocks_file,
                                main_off,
                                main_sig_count as u32,
                            )
                            .await
                        }
                    };
                    let vote_fut = async {
                        if eff_vote_count == 0 {
                            Ok(Vec::new())
                        } else {
                            stored::read_inline_signatures_range(
                                source,
                                epoch,
                                blocks_file,
                                vote_off,
                                eff_vote_count as u32,
                            )
                            .await
                        }
                    };
                    future::try_join(main_fut, vote_fut).await?
                };
                let expand_rle = |runs: &[Value]| -> Option<Vec<u8>> {
                    let mut out = Vec::new();
                    for pair in runs {
                        let arr = pair.as_array()?;
                        if arr.len() != 2 {
                            return None;
                        }
                        let run_len = usize::try_from(arr[0].as_u64()?).ok()?;
                        let cnt = u8::try_from(arr[1].as_u64()?).ok()?;
                        if out.len().saturating_add(run_len) > 262_144 {
                            return None;
                        }
                        out.resize(out.len() + run_len, cnt);
                    }
                    Some(out)
                };
                let Some(main_counts) = expand_rle(main_runs) else {
                    return Ok(None);
                };
                if !include_votes || vote_sig_count == 0 {
                    let mut w =
                        JsonByteWriter::with_capacity_unindexed(main_counts.len() * 92 + 320);
                    w.raw(b"{\"jsonrpc\":\"2.0\",\"result\":{\"blockHeight\":");
                    w.option_u64(r.get("blockHeight").and_then(Value::as_u64));
                    w.raw(b",\"blockTime\":");
                    w.option_i64(r.get("blockTime").and_then(Value::as_i64));
                    w.raw(b",\"blockhash\":\"");
                    w.raw(bh.as_bytes());
                    w.raw(b"\",\"parentSlot\":");
                    w.u64(parent_slot);
                    w.raw(b",\"previousBlockhash\":\"");
                    w.raw(prev_bh.as_bytes());
                    w.raw(b"\",\"signatures\":[");
                    let mut m_off = 0usize;
                    let mut first = true;
                    for &cnt in &main_counts {
                        let c = usize::from(cnt);
                        let end = m_off + c * 64;
                        if end > main_sigs_raw.len() {
                            return Ok(None);
                        }
                        if c > 0 {
                            if !first {
                                w.raw(b",");
                            }
                            first = false;
                            let sig: &[u8; 64] =
                                main_sigs_raw[m_off..m_off + 64].try_into().unwrap();
                            w.base58_64(sig);
                        }
                        m_off = end;
                    }
                    w.raw(b"]},\"id\":1}");
                    return Ok(Some(FastTxDetailsOutcome::Found(w.into_inner())));
                }
                let (Ok(bitmap), Some(vote_counts)) =
                    (URL_SAFE_NO_PAD.decode(bitmap_b64), expand_rle(vote_runs))
                else {
                    return Ok(None);
                };
                let total_txs = main_counts.len() + vote_counts.len();
                if bitmap.len() != total_txs.div_ceil(8) {
                    return Ok(None);
                }
                let mut w = JsonByteWriter::with_capacity_unindexed(total_txs * 92 + 320);
                w.raw(b"{\"jsonrpc\":\"2.0\",\"result\":{\"blockHeight\":");
                w.option_u64(r.get("blockHeight").and_then(Value::as_u64));
                w.raw(b",\"blockTime\":");
                w.option_i64(r.get("blockTime").and_then(Value::as_i64));
                w.raw(b",\"blockhash\":\"");
                w.raw(bh.as_bytes());
                w.raw(b"\",\"parentSlot\":");
                w.u64(parent_slot);
                w.raw(b",\"previousBlockhash\":\"");
                w.raw(prev_bh.as_bytes());
                w.raw(b"\",\"signatures\":[");
                let (mut mi, mut vi) = (0usize, 0usize);
                let (mut m_off, mut v_off) = (0usize, 0usize);
                let mut first = true;
                for ti in 0..total_txs {
                    let is_vote = ((bitmap[ti >> 3] >> (ti & 7)) & 1) != 0;
                    let (cnt, sigs_buf, off) = if is_vote {
                        if vi >= vote_counts.len() {
                            return Ok(None);
                        }
                        let c = usize::from(vote_counts[vi]);
                        vi += 1;
                        (c, &vote_sigs_raw, &mut v_off)
                    } else {
                        if mi >= main_counts.len() {
                            return Ok(None);
                        }
                        let c = usize::from(main_counts[mi]);
                        mi += 1;
                        (c, &main_sigs_raw, &mut m_off)
                    };
                    let Some(end_off) = off.checked_add(cnt * 64) else {
                        return Ok(None);
                    };
                    if end_off > sigs_buf.len() {
                        return Ok(None);
                    }
                    if cnt > 0 {
                        if !first {
                            w.raw(b",");
                        }
                        first = false;
                        let sig: &[u8; 64] = sigs_buf[*off..*off + 64].try_into().unwrap();
                        w.base58_64(sig);
                    }
                    *off = end_off;
                }
                if mi == main_counts.len()
                    && vi == vote_counts.len()
                    && m_off == main_sigs_raw.len()
                    && v_off == vote_sigs_raw.len()
                {
                    w.raw(b"]},\"id\":1}");
                    return Ok(Some(FastTxDetailsOutcome::Found(w.into_inner())));
                }
                return Ok(None);
            }
            // BZV3 v4/v5 (single signature span — only exact when include_votes == true)
            if include_votes
                && let (Some(first_sig_ord), Some(sig_count), Some(runs)) = (
                    r.get("firstSignatureOrdinal").and_then(Value::as_u64),
                    r.get("signatureCount").and_then(Value::as_u64),
                    r.get("signatureCountsRle").and_then(Value::as_array),
                )
            {
                let sigs_raw = if let Some(inline_off) =
                    r.get("inlineSignaturesOffset").and_then(Value::as_u64)
                {
                    stored::read_inline_signatures_range(
                        source,
                        epoch,
                        blocks_file,
                        inline_off,
                        sig_count as u32,
                    )
                    .await?
                } else {
                    stored::read_signatures_range(source, epoch, first_sig_ord, sig_count as u32)
                        .await?
                };
                let tx_count = r.get("txCount").and_then(Value::as_u64).unwrap_or(0) as usize;
                let mut w = JsonByteWriter::with_capacity_unindexed(tx_count * 92 + 320);
                w.raw(b"{\"jsonrpc\":\"2.0\",\"result\":{\"blockHeight\":");
                w.option_u64(r.get("blockHeight").and_then(Value::as_u64));
                w.raw(b",\"blockTime\":");
                w.option_i64(r.get("blockTime").and_then(Value::as_i64));
                w.raw(b",\"blockhash\":\"");
                w.raw(bh.as_bytes());
                w.raw(b"\",\"parentSlot\":");
                w.u64(parent_slot);
                w.raw(b",\"previousBlockhash\":\"");
                w.raw(prev_bh.as_bytes());
                w.raw(b"\",\"signatures\":[");
                let mut off = 0usize;
                let mut first = true;
                for pair in runs {
                    if let Some(arr) = pair.as_array()
                        && arr.len() == 2
                        && let (Some(run_len), Some(cnt)) = (arr[0].as_u64(), arr[1].as_u64())
                    {
                        let cnt_usize = cnt as usize;
                        for _ in 0..run_len {
                            if cnt_usize > 0 && off + 64 <= sigs_raw.len() {
                                if !first {
                                    w.raw(b",");
                                }
                                first = false;
                                let sig: &[u8; 64] = sigs_raw[off..off + 64].try_into().unwrap();
                                w.base58_64(sig);
                            }
                            off += cnt_usize * 64;
                        }
                    }
                }
                w.raw(b"]},\"id\":1}");
                return Ok(Some(FastTxDetailsOutcome::Found(w.into_inner())));
            }
            Ok(None)
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct GetBlockConfig {
    #[allow(dead_code)]
    transaction_details: TransactionDetails,
    rewards: bool,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AccessFetchMode {
    None,
    BlockhashOnly,
    Signatures,
    FullNoRewards,
    Full,
}

impl AccessFetchMode {
    #[inline]
    fn is_full(self) -> bool {
        matches!(self, Self::Full | Self::FullNoRewards)
    }

    #[inline]
    fn include_rewards(self) -> bool {
        matches!(self, Self::Full)
    }
}

async fn render_route_block_bytes(
    source: &WorkerSource,
    request: BlockRequest,
    mode: RouteBlockMode,
    locator: Option<&str>,
) -> std::result::Result<Option<Vec<u8>>, String> {
    let Some(block) = fetch_direct_json_block(
        source,
        request.slot,
        locator,
        request.include_rewards,
        request.include_votes,
        request.include_consensus,
        request.tx_details,
        mode,
    )
    .await?
    else {
        return Ok(None);
    };
    let config = GetBlockConfig {
        transaction_details: request.tx_details,
        rewards: request.include_rewards,
    };
    let full_access = block
        .access
        .as_ref()
        .and_then(FetchedAccess::full)
        .ok_or_else(|| "route block rendering requires full block access".to_string())?;
    let capacity = match mode {
        RouteBlockMode::Full => full_json_capacity_hint(&block, full_access),
        RouteBlockMode::Lite => block
            .decoded_len
            .saturating_add(full_access.signatures.len().saturating_mul(2))
            .saturating_add(4096),
    };
    let mut writer = JsonByteWriter::with_capacity(capacity);
    stream_json_rpc_success_prefix(&mut writer);
    match mode {
        RouteBlockMode::Full => {
            block_base64::stream_full_value_into(source, &block, config, &mut writer).await?;
        }
        RouteBlockMode::Lite => {
            stream_get_block_lite_value_into(source, &block, config, &mut writer).await?;
        }
    }
    stream_json_rpc_success_suffix(&mut writer, &Value::from(1))?;
    Ok(Some(writer.into_inner()))
}

async fn render_route_block_response(
    source: &WorkerSource,
    request: BlockRequest,
    mode: RouteBlockMode,
    locator: Option<&str>,
) -> std::result::Result<Option<Response>, String> {
    let Some(block) = fetch_direct_json_block(
        source,
        request.slot,
        locator,
        request.include_rewards,
        request.include_votes,
        request.include_consensus,
        request.tx_details,
        mode,
    )
    .await?
    else {
        return Ok(None);
    };
    let config = GetBlockConfig {
        transaction_details: request.tx_details,
        rewards: request.include_rewards,
    };
    let body = stream_route_block_success_body(source.clone(), Value::from(1), block, config, mode);
    let mut response =
        json_stream_response_checked(body, BLOCK_CACHE_CONTROL, source.profile.as_ref()).await?;
    response
        .headers_mut()
        .set("X-Blockzilla-Body", "json-stream")
        .map_err(|e| e.to_string())?;
    Ok(Some(response))
}

/// Materialize a direct-streaming V3 4-frame block into `HotBlockData` + sorted `(id, pubkey)`
/// entries when needed by `tx_render` / `unified_rpc` batch rendering or slot-bundle caching.
fn materialize_v3_frames_for_tx(fetched: &mut FetchedHotBlock) -> std::result::Result<(), String> {
    if let Some(v6) = fetched.v6_frames.take() {
        let blob = {
            let full_opt = fetched.access.as_ref().and_then(FetchedAccess::full);
            let lookup = |pk: CompactPubkey| -> std::result::Result<[u8; 32], String> {
                match pk {
                    CompactPubkey::Raw(k) => Ok(k),
                    CompactPubkey::Id(id) => full_opt
                        .and_then(|fa| {
                            full_access_lookup_pubkey_for_frame0_v6(
                                fa,
                                &v6.frame0,
                                v6.has_vote_pubkeys,
                                id,
                            )
                        })
                        .ok_or_else(|| format!("missing V6 pubkey id {id}")),
                }
            };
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
                    &v6.frame0,
                    v6.ctx,
                    &v6.f1a_raw,
                    v6.f2_raw.as_deref(),
                    &v6.f1b_raw.unwrap_or_default(),
                    v6.f3_raw.as_deref(),
                    v6.frame_c_raw.as_deref(),
                    v6.include_votes,
                    false,
                    Some(blockzilla_archive_v2::V3KeySource::Resolver(&lookup)),
                    scratch,
                    &mut blob,
                )
            })?;
            blob
        };
        fetched.block = HotBlockData::from(blob);
        if let Some(FetchedAccess::Full(full)) = fetched.access.as_mut() {
            if full.signature_counts.is_empty() {
                full.signature_counts = fetched
                    .block
                    .tx_rows
                    .iter()
                    .map(|tx| tx.signature_count)
                    .collect();
            }
            if full.pubkeys.is_empty() && !full.v3_packed_pubkeys.is_empty() {
                let mut pairs = Vec::with_capacity(full.v3_packed_pubkeys.len());
                let mut off = 0usize;
                for &id in &v6.frame0.main_pubkey_ids {
                    if let Some(&pk) = full.v3_packed_pubkeys.get(off) {
                        pairs.push(ArchiveV2BlockAccessPubkey { id, pubkey: pk });
                        off += 1;
                    }
                }
                if v6.has_vote_pubkeys {
                    for &id in &v6.frame0.vote_only_pubkey_ids {
                        if let Some(&pk) = full.v3_packed_pubkeys.get(off) {
                            pairs.push(ArchiveV2BlockAccessPubkey { id, pubkey: pk });
                            off += 1;
                        }
                    }
                }
                if off < full.v3_packed_pubkeys.len() {
                    for &id in &v6.frame0.reward_only_pubkey_ids {
                        if let Some(&pk) = full.v3_packed_pubkeys.get(off) {
                            pairs.push(ArchiveV2BlockAccessPubkey { id, pubkey: pk });
                            off += 1;
                        }
                    }
                }
                pairs.sort_unstable_by_key(|p| p.id);
                full.pubkeys = pairs;
                full.v3_packed_pubkeys.clear();
            }
        }
        return Ok(());
    }
    let Some(v3) = fetched.v3_frames.take() else {
        return Ok(());
    };
    let blob = {
        let full_opt = fetched.access.as_ref().and_then(FetchedAccess::full);
        let lookup = |pk: CompactPubkey| -> std::result::Result<[u8; 32], String> {
            match pk {
                CompactPubkey::Raw(k) => Ok(k),
                CompactPubkey::Id(id) => full_opt
                    .and_then(|fa| full_access_lookup_pubkey_for_frame0(fa, &v3.frame0, id))
                    .ok_or_else(|| format!("missing V5 pubkey id {id}")),
            }
        };
        let key_source = v3
            .frame0
            .is_v5()
            .then_some(blockzilla_archive_v2::V3KeySource::Resolver(&lookup));
        with_v3_scratch(|scratch| {
            blockzilla_archive_v2::decode_v3_frames_to_hot_block_with_keys_and_scratch(
                &v3.frame0,
                &v3.frame1_raw,
                v3.frame2_raw.as_deref(),
                v3.frame3_raw.as_deref(),
                key_source,
                scratch,
            )
        })?
    };
    fetched.block = HotBlockData::from(blob);
    if let Some(FetchedAccess::Full(full)) = fetched.access.as_mut() {
        if full.signature_counts.is_empty() {
            full.signature_counts = fetched
                .block
                .tx_rows
                .iter()
                .map(|tx| tx.signature_count)
                .collect();
        }
        if full.pubkeys.is_empty() && !full.v3_packed_pubkeys.is_empty() {
            let all_ids = v3.frame0.all_pubkey_ids_sorted();
            if full.v3_packed_pubkeys.len() != all_ids.len() {
                return Err(format!(
                    "V3 packed pubkey count {} differs from Frame 0 ID count {}",
                    full.v3_packed_pubkeys.len(),
                    all_ids.len()
                ));
            }
            full.pubkeys = all_ids
                .iter()
                .zip(full.v3_packed_pubkeys.iter())
                .map(|(&id, &pubkey)| ArchiveV2BlockAccessPubkey { id, pubkey })
                .collect();
            full.v3_packed_pubkeys.clear();
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn fetch_direct_json_block(
    source: &WorkerSource,
    slot: u64,
    locator: Option<&str>,
    include_rewards: bool,
    include_votes: bool,
    include_consensus: bool,
    tx_details: TransactionDetails,
    mode: RouteBlockMode,
) -> std::result::Result<Option<FetchedHotBlock>, String> {
    let prepared = source.foundation_prepared.borrow_mut().take();
    if let Some(prepared) = prepared {
        let block = match prepared {
            foundation_first::Outcome::LedgerCompact {
                response,
                metadata,
                length,
                digest,
            } => {
                let bytes =
                    foundation_first::read_complete_verified(response, length, digest).await?;
                bundle_object::decode_ledger_bundle(source, slot, &bytes, &metadata)?
            }
            foundation_first::Outcome::Native {
                response,
                metadata,
                root,
                length,
            } => {
                let bytes = foundation_first::read_native_frame(response, length).await?;
                native_block::decode(source, slot, bytes, &metadata, &root)?
            }
            foundation_first::Outcome::NativeArchive { record } => {
                let length = usize::try_from(record.frame.length)
                    .map_err(|_| "native archive frame exceeds runtime bounds")?;
                // The complete native object is content-addressed and was
                // checked against the configured source before this read.
                let bytes = if length <= MAX_ARCHIVE_RANGE_BYTES {
                    source
                        .get_cached_range(&record.frame.key, 0, length)
                        .await?
                } else {
                    source.get_range_inner(&record.frame.key, 0, length).await?
                };
                if bytes.len() != length {
                    return Err("native archive body length differs".into());
                }
                native_block::decode(source, slot, bytes, &record.metadata, &record.root()?)?
            }
            foundation_first::Outcome::Complete {
                response,
                locator,
                length,
                digest,
            } => {
                let bytes =
                    foundation_first::read_complete_verified(response, length, digest).await?;
                bundle_object::decode_complete_bundle(source, slot, &bytes, &locator)?
            }
            foundation_first::Outcome::Resolution { checked, .. } => {
                resolution::fetch_checked_block_mode(source, slot, checked, mode, include_rewards)
                    .await?
            }
            foundation_first::Outcome::V3Resolution { resolution } => {
                resolution::fetch_v3_checked_block_mode(
                    source,
                    slot,
                    resolution,
                    mode,
                    include_rewards,
                    include_votes,
                    include_consensus,
                    tx_details,
                )
                .await?
            }
            foundation_first::Outcome::NotCached {
                source: Some(route),
            } => {
                resolution::fetch_foundation_block_mode(source, slot, route, mode, include_rewards)
                    .await?
            }
            _ => return Err("Foundation result was not prepared for rendering".into()),
        };
        return Ok(Some(block));
    }
    if bundle_object::covered(source, slot) {
        if locator.is_some() {
            return Err("Stored slot bundles do not accept a client locator".into());
        }
        return bundle_object::fetch_block(source, slot).await;
    }
    if let Some(token) = locator {
        resolution::fetch_block_with_hint(source, slot, token).await
    } else {
        let access_mode = if include_rewards {
            AccessFetchMode::Full
        } else {
            AccessFetchMode::FullNoRewards
        };
        if source.stored_compact {
            match mode {
                RouteBlockMode::Full => {
                    stored::fetch_block_direct_v3_with_votes(
                        source,
                        slot,
                        access_mode,
                        include_votes,
                        include_consensus,
                    )
                    .await
                }
                RouteBlockMode::Lite => {
                    stored::fetch_block_lite_direct_v3_with_votes(
                        source,
                        slot,
                        access_mode,
                        include_votes,
                        include_consensus,
                    )
                    .await
                }
            }
        } else {
            fetch_block(source, slot, access_mode).await
        }
    }
}

async fn foundation_binary_response(
    source: &WorkerSource,
    slot: u64,
    bin_mode: BlockBinMode,
    dict_prefix_ids: u32,
    prepared: foundation_first::Outcome,
    ctx: &Rc<worker::Context>,
    metrics: &Option<AnalyticsEngineDataset>,
    key: &RpcApiKeyRecord,
) -> std::result::Result<Response, String> {
    match prepared {
        foundation_first::Outcome::NotCached {
            source: Some(route),
        } => {
            resolution::foundation_archive_binary_response(source, slot, route, ctx, metrics, key)
                .await
        }
        foundation_first::Outcome::Resolution { checked, .. } => {
            resolution::binary_response_checked(source, slot, checked, ctx, metrics, key).await
        }
        foundation_first::Outcome::V3Resolution { resolution } => {
            resolution::binary_response_v3_checked(
                source,
                slot,
                resolution,
                bin_mode,
                dict_prefix_ids,
            )
            .await
        }
        foundation_first::Outcome::Complete {
            response,
            length,
            digest,
            ..
        } => {
            let (_, body) = response.into_parts();
            let parts = stream_parts::response_and_completion_from_parts(
                Vec::new(),
                body,
                length as u64,
                Vec::new(),
                worker::ResponseBody::Empty,
                0,
                Vec::new(),
            )
            .map_err(|e| e.to_string())?;
            let mut response = parts.response;
            response
                .headers_mut()
                .set("Content-Type", foundation_first::BUNDLE_TYPE)
                .map_err(|e| e.to_string())?;
            response
                .headers_mut()
                .set("Cache-Control", BLOCK_CACHE_CONTROL)
                .map_err(|e| e.to_string())?;
            response
                .headers_mut()
                .set("ETag", &format!("\"{}\"", hex_lower(&digest)))
                .map_err(|e| e.to_string())?;
            response
                .headers_mut()
                .set("X-Blockzilla-Body", "native-stream")
                .map_err(|e| e.to_string())?;
            response
                .headers_mut()
                .set("X-Blockzilla-Storage-Bytes-Mode", "streamed-completion")
                .map_err(|e| e.to_string())?;
            response
                .headers_mut()
                .set("X-Blockzilla-Origin-Expected-Bytes", "0")
                .map_err(|e| e.to_string())?;
            response
                .headers_mut()
                .set(
                    "X-Blockzilla-Foundation-Expected-Bytes",
                    &length.to_string(),
                )
                .map_err(|e| e.to_string())?;
            add_profile_headers(response.headers(), source.profile.as_ref())
                .map_err(|e| e.to_string())?;
            let dataset = metrics.clone();
            let key_id = key.key_id.clone();
            let customer_id = key.customer_id.clone();
            ctx.wait_until(async move {
                let Ok(value) = wasm_bindgen_futures::JsFuture::from(parts.completion).await else {
                    console_error!("Foundation complete body failed or was cancelled");
                    return;
                };
                let Some(dataset) = dataset else {
                    return;
                };
                let bytes = js_sys::Reflect::get(&value, &JsValue::from_str("hotBytes"))
                    .ok()
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                let mut doubles = [0.0; 20];
                doubles[7] = bytes;
                let _ = AnalyticsEngineDataPointBuilder::new()
                    .indexes([key_id.as_str()])
                    .blobs([
                        customer_id.as_str(),
                        "getBlock",
                        "foundation_body_complete",
                        "continuation",
                        "http_binary",
                    ])
                    .doubles(doubles)
                    .write_to(&dataset);
            });
            Ok(response)
        }
        _ => Err("Foundation result was not prepared for binary rendering".into()),
    }
}

pub(crate) enum HotTxRows {
    Wire(bytes::Bytes),
    Owned(Vec<ArchiveV2HotTxRow>),
}

impl HotTxRows {
    #[inline]
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Wire(bytes) => bytes.len() / blockzilla_archive_v2::ARCHIVE_V2_HOT_TX_ROW_LEN,
            Self::Owned(rows) => rows.len(),
        }
    }

    #[inline]
    pub(crate) fn get(&self, index: usize) -> Option<ArchiveV2HotTxRow> {
        match self {
            Self::Wire(bytes) => {
                const ROW_LEN: usize = blockzilla_archive_v2::ARCHIVE_V2_HOT_TX_ROW_LEN;
                let start = index.checked_mul(ROW_LEN)?;
                let end = start.checked_add(ROW_LEN)?;
                let slice: &[u8; ROW_LEN] = bytes.get(start..end)?.try_into().ok()?;
                Some(tx_row_from_wire_bytes(slice))
            }
            Self::Owned(rows) => rows.get(index).copied(),
        }
    }

    #[inline]
    pub(crate) fn iter(&self) -> HotTxRowIter<'_> {
        match self {
            Self::Wire(bytes) => {
                let (chunks, rem) =
                    bytes.as_chunks::<{ blockzilla_archive_v2::ARCHIVE_V2_HOT_TX_ROW_LEN }>();
                debug_assert!(rem.is_empty());
                HotTxRowIter::Wire(chunks.iter())
            }
            Self::Owned(rows) => HotTxRowIter::Owned(rows.iter()),
        }
    }
}

impl<'a> IntoIterator for &'a HotTxRows {
    type Item = ArchiveV2HotTxRow;
    type IntoIter = HotTxRowIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

pub(crate) enum HotTxRowIter<'a> {
    Wire(core::slice::Iter<'a, [u8; blockzilla_archive_v2::ARCHIVE_V2_HOT_TX_ROW_LEN]>),
    Owned(core::slice::Iter<'a, ArchiveV2HotTxRow>),
}

#[inline]
fn tx_row_from_wire_bytes(
    bytes: &[u8; blockzilla_archive_v2::ARCHIVE_V2_HOT_TX_ROW_LEN],
) -> ArchiveV2HotTxRow {
    ArchiveV2HotTxRow {
        tx_index: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        flags: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        message_offset: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        message_len: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
        metadata_offset: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
        metadata_len: u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
        signature_count: bytes[24],
        reserved: [bytes[25], bytes[26], bytes[27]],
    }
}

impl Iterator for HotTxRowIter<'_> {
    type Item = ArchiveV2HotTxRow;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Wire(iter) => iter.next().map(tx_row_from_wire_bytes),
            Self::Owned(iter) => iter.next().copied(),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Wire(iter) => iter.size_hint(),
            Self::Owned(iter) => iter.size_hint(),
        }
    }
}

impl ExactSizeIterator for HotTxRowIter<'_> {}

pub(crate) struct HotBlockData {
    pub(crate) header: blockzilla_archive_v2::ArchiveV2HotBlockHeader,
    pub(crate) tx_count: u32,
    pub(crate) tx_rows: HotTxRows,
    pub(crate) message_bytes: bytes::Bytes,
    pub(crate) metadata_bytes: bytes::Bytes,
    pub(crate) predecoded: RefCell<Option<(u8, u8, crate::slot_references::PredecodedTxList)>>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) consensus_block_id: Option<[u8; 32]>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) block_markers: Vec<Vec<u8>>,
}

impl From<ArchiveV2HotBlockBlob> for HotBlockData {
    fn from(blob: ArchiveV2HotBlockBlob) -> Self {
        Self {
            header: blob.header,
            tx_count: blob.tx_count,
            tx_rows: HotTxRows::Owned(blob.tx_rows),
            message_bytes: bytes::Bytes::from(blob.message_bytes),
            metadata_bytes: bytes::Bytes::from(blob.metadata_bytes),
            predecoded: RefCell::new(None),
            consensus_block_id: blob.consensus_block_id,
            block_markers: blob.block_markers,
        }
    }
}

impl HotBlockData {
    pub(crate) fn decode_bytes(bytes: bytes::Bytes) -> std::result::Result<Self, String> {
        if is_v3_frame0(&bytes) {
            return with_v3_scratch(|scratch| {
                let (_f0, blob) =
                    decode_v3_concat_uncompressed_with_scratch(&bytes, true, true, scratch)?;
                Ok(Self::from(blob))
            });
        }
        let parsed = {
            blockzilla_archive_v2::deserialize_archive_v2_hot_block_blob_borrowed_current(&bytes)
                .ok()
                .map(|borrowed| {
                    let tx_rows = bytes.slice_ref(borrowed.tx_rows_wire().as_flattened());
                    let message_bytes = bytes.slice_ref(borrowed.message_bytes);
                    let metadata_bytes = bytes.slice_ref(borrowed.metadata_bytes);
                    (
                        borrowed.header,
                        borrowed.tx_count,
                        tx_rows,
                        message_bytes,
                        metadata_bytes,
                        borrowed.consensus_block_id,
                        borrowed.block_markers.to_vec(),
                    )
                })
        };
        if let Some((
            header,
            tx_count,
            tx_rows,
            message_bytes,
            metadata_bytes,
            consensus_block_id,
            block_markers,
        )) = parsed
        {
            return Ok(Self {
                header,
                tx_count,
                tx_rows: HotTxRows::Wire(tx_rows),
                message_bytes,
                metadata_bytes,
                predecoded: RefCell::new(None),
                consensus_block_id,
                block_markers,
            });
        }
        deserialize_archive_v2_hot_block_blob(&bytes)
            .map(Self::from)
            .map_err(|e| e.to_string())
    }

    pub(crate) fn decode_bytes_v3(bytes: bytes::Bytes) -> std::result::Result<Self, String> {
        if is_v3_frame0(&bytes) {
            return with_v3_scratch(|scratch| {
                let (_f0, blob) =
                    decode_v3_concat_uncompressed_with_scratch(&bytes, true, true, scratch)?;
                Ok(Self::from(blob))
            });
        }
        let borrowed =
            blockzilla_archive_v2::deserialize_archive_v3_hot_block_blob_borrowed(&bytes)
                .map_err(|e| format!("invalid canonical V3 hot block: {e}"))?;
        let tx_rows = bytes.slice_ref(borrowed.tx_rows_wire().as_flattened());
        let message_bytes = bytes.slice_ref(borrowed.message_bytes);
        let metadata_bytes = bytes.slice_ref(borrowed.metadata_bytes);
        let header = borrowed.header;
        let tx_count = borrowed.tx_count;
        let consensus_block_id = borrowed.consensus_block_id;
        let block_markers = borrowed.block_markers.to_vec();
        Ok(Self {
            header,
            tx_count,
            tx_rows: HotTxRows::Wire(tx_rows),
            message_bytes,
            metadata_bytes,
            predecoded: RefCell::new(None),
            consensus_block_id,
            block_markers,
        })
    }

    pub(crate) fn into_owned(self) -> ArchiveV2HotBlockBlob {
        let tx_rows = match self.tx_rows {
            HotTxRows::Owned(rows) => rows,
            HotTxRows::Wire(bytes) => {
                let (chunks, _) =
                    bytes.as_chunks::<{ blockzilla_archive_v2::ARCHIVE_V2_HOT_TX_ROW_LEN }>();
                chunks.iter().map(tx_row_from_wire_bytes).collect()
            }
        };
        ArchiveV2HotBlockBlob {
            header: self.header,
            tx_count: self.tx_count,
            tx_rows,
            message_bytes: Vec::from(self.message_bytes),
            metadata_bytes: Vec::from(self.metadata_bytes),
            consensus_block_id: self.consensus_block_id,
            block_markers: self.block_markers,
        }
    }

    pub(crate) fn collect_references(
        &self,
        hot: &ArchiveV2HotBlockIndexRow,
        message_schema: u8,
        metadata_schema: u8,
    ) -> std::result::Result<crate::slot_references::SlotReferences, String> {
        // Current schemas use zero-alloc streaming scanners (`wire_decode::scan_*`) and
        // reusable scratch decoders during render, which is both faster and uses ~10x less
        // peak Worker RAM than retaining owned decoded per-transaction structs.
        let is_current = message_schema == crate::slot_resolution::MESSAGE_CURRENT
            && metadata_schema == crate::slot_resolution::METADATA_CURRENT;
        let should_retain = !is_current
            && self
                .message_bytes
                .len()
                .saturating_add(self.metadata_bytes.len())
                <= 4 * 1024 * 1024;
        if should_retain {
            let mut txs = Vec::with_capacity(self.tx_rows.len());
            let refs = crate::slot_references::collect_from_parts_retaining(
                &self.header,
                self.tx_count,
                self.tx_rows.len(),
                self.tx_rows.iter(),
                &self.message_bytes,
                &self.metadata_bytes,
                hot,
                message_schema,
                metadata_schema,
                Some(&mut txs),
            )?;
            *self.predecoded.borrow_mut() = Some((message_schema, metadata_schema, txs));
            Ok(refs)
        } else {
            crate::slot_references::collect_from_parts(
                &self.header,
                self.tx_count,
                self.tx_rows.len(),
                self.tx_rows.iter(),
                &self.message_bytes,
                &self.metadata_bytes,
                hot,
                message_schema,
                metadata_schema,
            )
        }
    }

    pub(crate) fn take_predecoded(
        &self,
        message_schema: MessageSchema,
        metadata_schema: MetadataSchema,
    ) -> Option<crate::slot_references::PredecodedTxList> {
        let msg_id = match message_schema {
            MessageSchema::Current => crate::slot_resolution::MESSAGE_CURRENT,
            MessageSchema::May24 => crate::slot_resolution::MESSAGE_MAY24,
        };
        let meta_id = match metadata_schema {
            MetadataSchema::Current => crate::slot_resolution::METADATA_CURRENT,
            MetadataSchema::Legacy => crate::slot_resolution::METADATA_LEGACY,
        };
        let mut guard = self.predecoded.borrow_mut();
        if guard.as_ref().is_some_and(|(m, md, txs)| {
            *m == msg_id && *md == meta_id && txs.len() == self.tx_rows.len()
        }) {
            guard.take().map(|(_, _, txs)| txs)
        } else {
            None
        }
    }
}

pub(crate) struct FullAccessData {
    pub(crate) version: u16,
    pub(crate) flags: u32,
    pub(crate) blockhash: [u8; 32],
    pub(crate) previous_blockhash: [u8; 32],
    pub(crate) signature_counts: Vec<u8>,
    pub(crate) signatures: bytes::Bytes,
    /// Ordinal of the first signature stored in `signatures` (`0` for full-block fetches;
    /// `> 0` for `SURGICAL_TX` exact single-transaction signature slices).
    pub(crate) signatures_base_ordinal: usize,
    pub(crate) pubkeys: Vec<ArchiveV2BlockAccessPubkey>,
    /// Zero-copy packed `[u8; 32]` pubkeys in exact Frame-0 sorted order (populated by `BZV3RES1`).
    pub(crate) v3_packed_pubkeys: Vec<[u8; 32]>,
    pub(crate) blockhashes: Vec<ArchiveV2BlockAccessBlockhash>,
    pub(crate) vote_hashes: Vec<blockzilla_archive_v2::ArchiveV2BlockAccessVoteHash>,
}

impl FullAccessData {
    #[inline(always)]
    pub(crate) fn pubkey_count(&self) -> usize {
        if !self.v3_packed_pubkeys.is_empty() {
            self.v3_packed_pubkeys.len()
        } else {
            self.pubkeys.len()
        }
    }
}

impl From<ArchiveV2BlockAccessBlob> for FullAccessData {
    fn from(value: ArchiveV2BlockAccessBlob) -> Self {
        Self {
            version: value.version,
            flags: value.flags,
            blockhash: value.blockhash,
            previous_blockhash: value.previous_blockhash,
            signature_counts: value.signature_counts,
            signatures: bytes::Bytes::from(value.signatures),
            signatures_base_ordinal: 0,
            pubkeys: value.pubkeys,
            v3_packed_pubkeys: Vec::new(),
            blockhashes: value.blockhashes,
            vote_hashes: value.vote_hashes,
        }
    }
}

pub(super) struct V3DecodedFrames {
    pub(super) frame0: ArchiveV3Frame0Header,
    pub(super) frame1_raw: Vec<u8>,
    pub(super) frame2_raw: Option<Vec<u8>>,
    pub(super) frame3_raw: Option<Vec<u8>>,
}

pub(super) struct V6DecodedFrames {
    pub(super) frame0: blockzilla_archive_v2::ArchiveV3Frame0V6,
    pub(super) ctx: blockzilla_archive_v2::V6BlockContext,
    pub(super) f1a_raw: Vec<u8>,
    pub(super) f2_raw: Option<Vec<u8>>,
    pub(super) f1b_raw: Option<Vec<u8>>,
    pub(super) f3_raw: Option<Vec<u8>>,
    pub(super) frame_c_raw: Option<Vec<u8>>,
    pub(super) include_votes: bool,
    pub(super) has_vote_pubkeys: bool,
}

struct FetchedHotBlock {
    #[allow(dead_code)]
    epoch: u64,
    #[allow(dead_code)]
    index_row: ArchiveV2GetBlockIndexRow,
    #[allow(dead_code)]
    row: ArchiveV2HotBlockIndexRow,
    decoded_len: usize,
    block: HotBlockData,
    v3_frames: Option<V3DecodedFrames>,
    v6_frames: Option<V6DecodedFrames>,
    access: Option<FetchedAccess>,
    message_schema: MessageSchema,
    metadata_schema: MetadataSchema,
}

struct FetchedAccessLite {
    blockhash: [u8; 32],
    previous_blockhash: [u8; 32],
    signature_counts: Vec<u8>,
    signatures: Vec<u8>,
}

#[derive(Debug, Deserialize, SchemaRead)]
struct LegacyBlockAccessBlobV1 {
    version: u16,
    flags: u32,
    blockhash: [u8; 32],
    previous_blockhash: [u8; 32],
    signature_counts: Vec<u8>,
    signatures: Vec<u8>,
    pubkeys: Vec<ArchiveV2BlockAccessPubkey>,
    blockhashes: Vec<ArchiveV2BlockAccessBlockhash>,
}

impl From<LegacyBlockAccessBlobV1> for ArchiveV2BlockAccessBlob {
    fn from(value: LegacyBlockAccessBlobV1) -> Self {
        Self {
            version: value.version,
            flags: value.flags,
            blockhash: value.blockhash,
            previous_blockhash: value.previous_blockhash,
            signature_counts: value.signature_counts,
            signatures: value.signatures,
            pubkeys: value.pubkeys,
            blockhashes: value.blockhashes,
            vote_hashes: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize, SchemaRead)]
struct LegacyCompactMetaV1 {
    err: Option<Vec<u8>>,
    fee: u64,
    pre_balances: Vec<u64>,
    post_balances: Vec<u64>,
    inner_instructions: Option<Vec<CompactInnerInstructions>>,
    logs: Option<CompactLogStream>,
    pre_token_balances: Vec<CompactTokenBalance>,
    post_token_balances: Vec<CompactTokenBalance>,
    rewards: Vec<CompactReward>,
    loaded_writable_addresses: Vec<CompactPubkey>,
    loaded_readonly_addresses: Vec<CompactPubkey>,
    return_data: Option<CompactReturnData>,
    compute_units_consumed: Option<u64>,
    cost_units: Option<u64>,
}

impl TryFrom<LegacyCompactMetaV1> for CompactMetaV1 {
    type Error = String;

    fn try_from(value: LegacyCompactMetaV1) -> std::result::Result<Self, Self::Error> {
        let err = value
            .err
            .as_deref()
            .map(StoredTransactionError::from_stored_wincode_bytes)
            .transpose()
            .map_err(|err| err.to_string())?;
        Ok(Self {
            err,
            fee: value.fee,
            pre_balances: value.pre_balances,
            post_balances: value.post_balances,
            inner_instructions: value.inner_instructions,
            logs: value.logs,
            pre_token_balances: value.pre_token_balances,
            post_token_balances: value.post_token_balances,
            rewards: value.rewards,
            loaded_writable_addresses: value.loaded_writable_addresses,
            loaded_readonly_addresses: value.loaded_readonly_addresses,
            return_data: value.return_data,
            compute_units_consumed: value.compute_units_consumed,
            cost_units: value.cost_units,
        })
    }
}

enum FetchedAccess {
    Full(FullAccessData),
    Lite(FetchedAccessLite),
}

impl FetchedAccess {
    fn full(&self) -> Option<&FullAccessData> {
        match self {
            Self::Full(access) => Some(access),
            Self::Lite(_) => None,
        }
    }

    fn blockhash(&self) -> &[u8; 32] {
        match self {
            Self::Full(access) => &access.blockhash,
            Self::Lite(access) => &access.blockhash,
        }
    }

    fn previous_blockhash(&self) -> &[u8; 32] {
        match self {
            Self::Full(access) => &access.previous_blockhash,
            Self::Lite(access) => &access.previous_blockhash,
        }
    }

    fn signatures(&self) -> &[u8] {
        match self {
            Self::Full(access) => &access.signatures,
            Self::Lite(access) => &access.signatures,
        }
    }

    fn signatures_base_ordinal(&self) -> usize {
        match self {
            Self::Full(access) => access.signatures_base_ordinal,
            Self::Lite(_) => 0,
        }
    }

    fn signature_counts(&self) -> &[u8] {
        match self {
            Self::Full(access) => &access.signature_counts,
            Self::Lite(access) => &access.signature_counts,
        }
    }
}

async fn fetch_block(
    source: &WorkerSource,
    slot: u64,
    access_mode: AccessFetchMode,
) -> std::result::Result<Option<FetchedHotBlock>, String> {
    if bundle_object::covered(source, slot) {
        return bundle_object::fetch_block(source, slot).await;
    }
    if resolution::covered(source, slot) {
        return resolution::fetch_block(source, slot).await;
    }
    if source.stored_compact {
        return stored::fetch_block(source, slot, access_mode).await;
    }
    let total_started = now_ms();
    let epoch = epoch_for_slot(slot);
    let Some(index_row) = read_get_block_index_row(source, epoch, slot).await? else {
        source.record_elapsed("fetch_block_total", total_started, 0, "missing", None);
        return Ok(None);
    };
    fetch_block_from_get_block_index(source, total_started, epoch, slot, index_row, access_mode)
        .await
}

async fn fetch_block_bundle_bytes(
    source: &WorkerSource,
    slot: u64,
    access_mode: BlockBinAccessMode,
    bin_mode: BlockBinMode,
    include_rewards: bool,
) -> std::result::Result<Option<Vec<u8>>, String> {
    if source.stored_compact {
        return stored::fetch_bundle_with_mode(
            source,
            slot,
            access_mode,
            bin_mode,
            include_rewards,
        )
        .await;
    }
    let total_started = now_ms();
    let epoch = epoch_for_slot(slot);
    let Some(index_row) = read_get_block_index_row_with_access(
        source,
        epoch,
        slot,
        access_mode == BlockBinAccessMode::Include,
    )
    .await?
    else {
        source.record_elapsed("fetch_block_bin_total", total_started, 0, "missing", None);
        return Ok(None);
    };
    let blocks_path = epoch_file(&source.archive_prefix, epoch, ARCHIVE_V2_BLOCKS_FILE);
    let block_fetch = fetch_compressed_block(source, &blocks_path, &index_row);
    let access_fetch = async {
        if access_mode == BlockBinAccessMode::Include {
            let access_path =
                epoch_file(&source.archive_prefix, epoch, ARCHIVE_V2_BLOCK_ACCESS_FILE);
            let started = now_ms();
            let bytes = source
                .get_cached_range(
                    &access_path,
                    index_row.access_offset,
                    index_row.access_len as usize,
                )
                .await?;
            source.record_elapsed(
                "access_fetch",
                started,
                bytes.len() as u64,
                "block_access_bundle",
                None,
            );
            Ok(Some(bytes))
        } else {
            Ok::<_, String>(None)
        }
    };
    let (hot_block, block_access) = future::try_join(block_fetch, access_fetch).await?;
    let started = now_ms();
    let bundle = BlockzillaGetBlockBundleV1 {
        version: WINCODE_BLOCKZILLA_GET_BLOCK_BUNDLE_VERSION,
        slot,
        hot_block_encoding: BlockzillaGetBlockBlobEncoding::ZstdWincode,
        hot_block,
        block_access_encoding: BlockzillaGetBlockBlobEncoding::Wincode,
        block_access,
    };
    let bytes = wincode::config::serialize(&bundle, wincode_leb128_config())
        .map_err(|err| format!("encode blockzilla getBlock bundle for slot {slot}: {err}"))?;
    drop(bundle);
    source.record_elapsed(
        "bundle_encode",
        started,
        bytes.len() as u64,
        access_mode.cache_key_suffix(),
        None,
    );
    source.record_elapsed(
        "fetch_block_bin_total",
        total_started,
        bytes.len() as u64,
        access_mode.cache_key_suffix(),
        None,
    );
    Ok(Some(bytes))
}

async fn read_get_block_index_row(
    source: &WorkerSource,
    epoch: u64,
    slot: u64,
) -> std::result::Result<Option<ArchiveV2GetBlockIndexRow>, String> {
    read_get_block_index_row_with_access(source, epoch, slot, true).await
}

async fn read_get_block_index_row_with_access(
    source: &WorkerSource,
    epoch: u64,
    slot: u64,
    require_access: bool,
) -> std::result::Result<Option<ArchiveV2GetBlockIndexRow>, String> {
    let index_path = epoch_file(
        &source.archive_prefix,
        epoch,
        ARCHIVE_V2_GET_BLOCK_INDEX_FILE,
    );
    let slot_index = slot % SLOTS_PER_EPOCH;
    let offset = slot_index
        .checked_mul(ARCHIVE_V2_GET_BLOCK_INDEX_ROW_LEN as u64)
        .ok_or_else(|| "get-block index row offset overflow".to_string())?;
    let started = now_ms();
    let bytes = source
        .get_cached_range(&index_path, offset, ARCHIVE_V2_GET_BLOCK_INDEX_ROW_LEN)
        .await?;
    let row = ArchiveV2GetBlockIndexRow {
        block_offset: u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
        block_len: u32::from_le_bytes(bytes[8..12].try_into().unwrap()),
        access_offset: u64::from_le_bytes(bytes[12..20].try_into().unwrap()),
        access_len: u32::from_le_bytes(bytes[20..24].try_into().unwrap()),
    };
    if row.block_len == 0 || (require_access && row.access_len == 0) {
        source.record_elapsed("get_block_index", started, 0, "missing_slot", None);
        Ok(None)
    } else {
        source.record_elapsed("get_block_index", started, 0, "found", None);
        Ok(Some(row))
    }
}

async fn fetch_block_from_get_block_index(
    source: &WorkerSource,
    total_started: f64,
    epoch: u64,
    slot: u64,
    index_row: ArchiveV2GetBlockIndexRow,
    access_mode: AccessFetchMode,
) -> std::result::Result<Option<FetchedHotBlock>, String> {
    let blocks_path = epoch_file(&source.archive_prefix, epoch, ARCHIVE_V2_BLOCKS_FILE);
    let access_path = (access_mode != AccessFetchMode::None)
        .then(|| epoch_file(&source.archive_prefix, epoch, ARCHIVE_V2_BLOCK_ACCESS_FILE));
    let block_fetch = async { fetch_compressed_block(source, &blocks_path, &index_row).await };
    let access_fetch = async {
        let Some(access_path) = access_path.as_ref() else {
            return Ok::<Option<Vec<u8>>, String>(None);
        };
        let started = now_ms();
        let bytes = source
            .get_cached_range(
                access_path,
                index_row.access_offset,
                index_row.access_len as usize,
            )
            .await?;
        source.record_elapsed(
            "access_fetch",
            started,
            bytes.len() as u64,
            "block_access",
            None,
        );
        Ok(Some(bytes))
    };
    let (compressed, access_bytes) = future::try_join(block_fetch, access_fetch).await?;

    let block_bytes = decode_zstd_block_bytes(source, slot, &compressed)?;
    drop(compressed);
    let decoded_len = block_bytes.len();
    let started = now_ms();
    let block = HotBlockData::decode_bytes(bytes::Bytes::from(block_bytes))
        .map_err(|err| format!("decode Blockzilla hot block for slot {slot}: {err}"))?;
    source.record_elapsed(
        "wincode_decode",
        started,
        decoded_len as u64,
        "hot_block",
        None,
    );
    if block.header.slot != slot {
        return Err(format!(
            "decoded slot {} but request was {}",
            block.header.slot, slot
        ));
    }
    let tx_count = u32::try_from(block.tx_rows.len())
        .map_err(|_| format!("slot {slot} transaction count exceeds u32::MAX"))?;
    let signature_count = block
        .tx_rows
        .iter()
        .try_fold(0u32, |acc, row| {
            acc.checked_add(u32::from(row.signature_count))
        })
        .ok_or_else(|| format!("slot {slot} signature count overflow"))?;
    let uncompressed_len = u32::try_from(decoded_len)
        .map_err(|_| format!("slot {slot} decoded block exceeds u32::MAX"))?;
    let row = ArchiveV2HotBlockIndexRow {
        block_id: u32::MAX,
        slot,
        compressed_offset: index_row.block_offset,
        compressed_len: index_row.block_len,
        uncompressed_len,
        tx_count,
        first_tx_ordinal: 0,
        first_signature_ordinal: 0,
        signature_count,
    };
    let access = if let Some(bytes) = access_bytes {
        decode_block_access_bytes(source, &row, &bytes, access_mode)?
    } else {
        None
    };
    source.record_elapsed(
        "fetch_block_total",
        total_started,
        decoded_len as u64,
        "ok_direct",
        None,
    );
    Ok(Some(FetchedHotBlock {
        epoch,
        index_row,
        row,
        decoded_len,
        block,
        v3_frames: None,
        v6_frames: None,
        access,
        message_schema: MessageSchema::Current,
        metadata_schema: MetadataSchema::Current,
    }))
}

async fn fetch_compressed_block(
    source: &WorkerSource,
    blocks_path: &str,
    index_row: &ArchiveV2GetBlockIndexRow,
) -> std::result::Result<Vec<u8>, String> {
    let started = now_ms();
    let compressed = source
        .get_cached_range(
            blocks_path,
            index_row.block_offset,
            index_row.block_len as usize,
        )
        .await?;
    source.record_elapsed(
        "block_fetch",
        started,
        compressed.len() as u64,
        "zstd_block",
        None,
    );
    Ok(compressed)
}

// Retain the reusable ruzstd ringbuffer/table scratch across warm requests only
// for typical blocks so an unusually large epoch-boundary reward block does not
// pin multi-megabyte decoder buffers in the isolate.
const MAX_RETAINED_ZSTD_BLOCK_BYTES: usize = 2 * 1024 * 1024;

thread_local! {
    static REUSABLE_ZSTD_DECODER: std::cell::RefCell<Option<ruzstd::decoding::FrameDecoder>> =
        const { std::cell::RefCell::new(None) };
    static REUSABLE_V3_SCRATCH: std::cell::RefCell<Option<V3DecodeScratch>> =
        const { std::cell::RefCell::new(None) };
    static REUSABLE_V6_SCRATCH: std::cell::RefCell<Option<blockzilla_archive_v2::V6DecodeScratch>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen(inline_js = r#"
const _perf = globalThis.performance;
export function bzNowMs() {
    return _perf && typeof _perf.now === 'function' ? _perf.now() : Date.now();
}
export async function bzCacheGetRange(key, expectedLen) {
    const cache = globalThis.caches && globalThis.caches.default;
    if (!cache) return null;
    const resp = await cache.match(key);
    if (!resp) return null;
    if (resp.status !== 200) {
        try { resp.body && resp.body.cancel(); } catch (_) {}
        return null;
    }
    const cl = resp.headers.get('Content-Length');
    if (cl === null || Number(cl) !== expectedLen) {
        try { resp.body && resp.body.cancel(); } catch (_) {}
        return null;
    }
    const ab = await resp.arrayBuffer();
    if (ab.byteLength !== expectedLen) return null;
    const objSizeStr = resp.headers.get('X-BZ-Object-Size');
    const objSize = objSizeStr !== null ? Number(objSizeStr) : -1;
    return [new Uint8Array(ab), Number.isFinite(objSize) ? objSize : -1];
}
export function bzMakeCachedResponse(bytesView, cacheControl, objectSize) {
    const copy = new Uint8Array(bytesView.byteLength);
    copy.set(bytesView);
    const headers = {
        'Content-Type': 'application/octet-stream',
        'Cache-Control': cacheControl,
        'Content-Length': String(copy.byteLength),
    };
    if (objectSize >= 0) {
        headers['X-BZ-Object-Size'] = String(objectSize);
    }
    return new Response(copy, { status: 200, headers });
}
export async function bzCachePutBatch(entries) {
    const cache = globalThis.caches && globalThis.caches.default;
    if (!cache || !entries || entries.length === 0) return;
    await Promise.allSettled(
        entries.map(([key, resp]) => cache.put(key, resp))
    );
}
export async function bzR2FetchRecordsBatch(
    bucket,
    key,
    rangeOffsetsView,
    rangeLensView,
    rangeRecStartsView,
    recLocalByteOffsetsView,
    recordWidth,
    concurrency
) {
    // Copy tiny input arrays synchronously before any await so WASM linear memory may grow safely.
    const offsets = new Float64Array(rangeOffsetsView);
    const lens = new Uint32Array(rangeLensView);
    const starts = new Uint32Array(rangeRecStartsView);
    const recOffs = new Uint32Array(recLocalByteOffsetsView);
    const numRanges = lens.length;
    const totalRecords = recOffs.length;
    const out = new Uint8Array(totalRecords * recordWidth);
    let nextIdx = 0;
    let totalBytes = 0;
    let succeeded = 0;
    let objectSize = -1;
    let firstError = null;

    async function worker() {
        while (true) {
            if (firstError !== null) return;
            const idx = nextIdx++;
            if (idx >= numRanges) return;
            const offset = offsets[idx];
            const length = lens[idx];
            try {
                const obj = await bucket.get(key, { range: { offset, length } });
                if (!obj || !obj.body) {
                    firstError = `R2 GET ${key} bytes=${offset}-${offset + length - 1} returned missing object or body`;
                    return;
                }
                if (objectSize < 0 && typeof obj.size === 'number') {
                    objectSize = obj.size;
                }
                const ab = await obj.arrayBuffer();
                const buf = new Uint8Array(ab);
                if (buf.byteLength !== length) {
                    firstError = `R2 GET ${key} returned ${buf.byteLength} bytes, expected ${length}`;
                    return;
                }
                totalBytes += buf.byteLength;
                succeeded += 1;
                const rStart = starts[idx];
                const rEnd = starts[idx + 1];
                for (let j = rStart; j < rEnd; j++) {
                    const localOff = recOffs[j];
                    out.set(buf.subarray(localOff, localOff + recordWidth), j * recordWidth);
                }
            } catch (err) {
                firstError = `R2 GET ${key} bytes=${offset}-${offset + length - 1}: ${err && err.message ? err.message : String(err)}`;
                return;
            }
        }
    }

    const poolSize = Math.min(Math.max(1, concurrency | 0), numRanges);
    const workers = [];
    for (let i = 0; i < poolSize; i++) {
        workers.push(worker());
    }
    await Promise.all(workers);
    if (firstError !== null) {
        throw new Error(firstError);
    }
    return [out, totalBytes, succeeded, objectSize];
}
let _zlibMod = null;
let _zlibChecked = false;
function getNodeZlib() {
    if (!_zlibChecked) {
        _zlibChecked = true;
        try {
            const p = globalThis.process;
            _zlibMod = p && typeof p.getBuiltinModule === 'function'
                ? p.getBuiltinModule('node:zlib')
                : null;
        } catch (_) {
            _zlibMod = null;
        }
    }
    return _zlibMod;
}
export function bzTryNativeZstdDecompress(input, maxBytes) {
    const z = getNodeZlib();
    if (maxBytes === -1) return Boolean(z && typeof z.zstdDecompressSync === 'function');
    if (maxBytes === -2) {
        if (!z || typeof z.zstdCompressSync !== 'function') return null;
        try {
            const out = z.zstdCompressSync(input);
            if (!out) return null;
            return new Uint8Array(out.buffer, out.byteOffset, out.byteLength);
        } catch (_) {
            return null;
        }
    }
    if (!z || typeof z.zstdDecompressSync !== 'function') return null;
    try {
        // +1 avoids workerd #6286 off-by-one RangeError at exact maxOutputLength.
        const out = z.zstdDecompressSync(input, { maxOutputLength: maxBytes + 1 });
        if (!out) return null;
        return new Uint8Array(out.buffer, out.byteOffset, out.byteLength);
    } catch (_) {
        // Transparently fall back to pure-Rust ruzstd on workerd #7923 or invalid frames.
        return null;
    }
}
export function bzYieldEventLoop() {
    return new Promise((resolve) => setTimeout(resolve, 0));
}
"#)]
extern "C" {
    fn bzNowMs() -> f64;
    fn bzYieldEventLoop() -> js_sys::Promise;
    fn bzCacheGetRange(key: &str, expected_len: f64) -> js_sys::Promise;
    fn bzMakeCachedResponse(
        bytes_view: &wasm_bindgen::JsValue,
        cache_control: &str,
        object_size: f64,
    ) -> wasm_bindgen::JsValue;
    fn bzCachePutBatch(entries: &js_sys::Array) -> js_sys::Promise;
    fn bzR2FetchRecordsBatch(
        bucket: &wasm_bindgen::JsValue,
        key: &str,
        range_offsets: &wasm_bindgen::JsValue,
        range_lens: &wasm_bindgen::JsValue,
        range_rec_starts: &wasm_bindgen::JsValue,
        rec_local_byte_offsets: &wasm_bindgen::JsValue,
        record_width: u32,
        concurrency: u32,
    ) -> js_sys::Promise;
    fn bzTryNativeZstdDecompress(
        input: &wasm_bindgen::JsValue,
        max_bytes: f64,
    ) -> wasm_bindgen::JsValue;
}

#[cfg(target_arch = "wasm32")]
pub(super) fn native_zstd_available() -> bool {
    bzTryNativeZstdDecompress(&wasm_bindgen::JsValue::NULL, -1.0)
        .as_bool()
        .unwrap_or(false)
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn native_zstd_available() -> bool {
    false
}

#[cfg(target_arch = "wasm32")]
pub(super) fn try_compress_zstd_native(input: &[u8]) -> Option<Vec<u8>> {
    // SAFETY: `bzTryNativeZstdDecompress` is synchronous and never grows WASM memory.
    let raw = {
        let view = unsafe { js_sys::Uint8Array::view(input) };
        bzTryNativeZstdDecompress(view.as_ref(), -2.0)
    };
    if raw.is_null() || raw.is_undefined() {
        return None;
    }
    let out_arr: js_sys::Uint8Array = raw.dyn_into().ok()?;
    Some(out_arr.to_vec())
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn try_compress_zstd_native(_input: &[u8]) -> Option<Vec<u8>> {
    None
}

/// RFC 8878 exact compressed byte length of the leading single Zstd frame.
/// Runs in <0.2us with zero allocations so V3 Frame 0 and Frames 1..3 can each
/// be sliced and decoded directly through native C++ `node:zlib.zstdDecompressSync`.
pub(super) fn zstd_single_frame_compressed_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 6 || buf[..4] != [0x28, 0xb5, 0x2f, 0xfd] {
        return None;
    }
    let fhd = buf[4];
    if (fhd & 0x08) != 0 {
        return None; // reserved bit must be 0
    }
    let fcs_flag = fhd >> 6;
    let single_segment = (fhd & 0x20) != 0;
    let checksum_flag = (fhd & 0x04) != 0;
    let dict_id_flag = (fhd & 0x03) as usize;
    let mut pos = 5usize;
    if !single_segment {
        pos += 1; // window descriptor
    }
    pos += [0usize, 1, 2, 4][dict_id_flag];
    pos += match (fcs_flag, single_segment) {
        (0, false) => 0,
        (0, true) => 1,
        (1, _) => 2,
        (2, _) => 4,
        (3, _) => 8,
        _ => return None,
    };
    if pos > buf.len() {
        return None;
    }
    loop {
        if pos + 3 > buf.len() {
            return None;
        }
        let bh =
            u32::from(buf[pos]) | (u32::from(buf[pos + 1]) << 8) | (u32::from(buf[pos + 2]) << 16);
        pos += 3;
        let last_block = (bh & 1) != 0;
        let block_type = (bh >> 1) & 3;
        let block_size = (bh >> 3) as usize;
        let payload_len = match block_type {
            0 | 2 => block_size, // Raw or Compressed
            1 => 1,              // RLE
            _ => return None,    // Reserved
        };
        pos = pos.checked_add(payload_len)?;
        if pos > buf.len() {
            return None;
        }
        if last_block {
            break;
        }
    }
    if checksum_flag {
        pos = pos.checked_add(4)?;
        if pos > buf.len() {
            return None;
        }
    }
    Some(pos)
}

#[cfg(target_arch = "wasm32")]
fn try_decode_zstd_native(
    compressed: &[u8],
    max_decoded_bytes: usize,
    expected_len: Option<usize>,
) -> Option<std::result::Result<Vec<u8>, String>> {
    use wasm_bindgen::JsCast;
    if compressed.len() < 4 || compressed[..4] != [0x28, 0xb5, 0x2f, 0xfd] {
        return None;
    }
    let limit = expected_len.map_or(max_decoded_bytes, |len| len.min(max_decoded_bytes));
    // SAFETY: `bzTryNativeZstdDecompress` is synchronous and never grows WASM linear memory.
    let raw = {
        let view = unsafe { js_sys::Uint8Array::view(compressed) };
        bzTryNativeZstdDecompress(view.as_ref(), limit as f64)
    };
    if raw.is_null() || raw.is_undefined() {
        return None;
    }
    let out_arr: js_sys::Uint8Array = raw.dyn_into().ok()?;
    let len = out_arr.length() as usize;
    if len > max_decoded_bytes {
        return Some(Err(format!(
            "decoded block exceeds {max_decoded_bytes} bytes"
        )));
    }
    if let Some(expected) = expected_len
        && len != expected
    {
        return None;
    }
    Some(Ok(out_arr.to_vec()))
}

#[cfg(not(target_arch = "wasm32"))]
fn try_decode_zstd_native(
    _compressed: &[u8],
    _max_decoded_bytes: usize,
    _expected_len: Option<usize>,
) -> Option<std::result::Result<Vec<u8>, String>> {
    None
}

pub(super) fn take_v3_scratch() -> V3DecodeScratch {
    REUSABLE_V3_SCRATCH
        .with(|cell| cell.borrow_mut().take())
        .unwrap_or_default()
}

pub(super) fn put_v3_scratch(scratch: V3DecodeScratch) {
    REUSABLE_V3_SCRATCH.with(|cell| {
        *cell.borrow_mut() = Some(scratch);
    });
}

pub(super) fn with_v3_scratch<T>(f: impl FnOnce(&mut V3DecodeScratch) -> T) -> T {
    let mut scratch = take_v3_scratch();
    let res = f(&mut scratch);
    put_v3_scratch(scratch);
    res
}

pub(super) fn take_v6_scratch() -> blockzilla_archive_v2::V6DecodeScratch {
    REUSABLE_V6_SCRATCH
        .with(|cell| cell.borrow_mut().take())
        .unwrap_or_default()
}

pub(super) fn put_v6_scratch(scratch: blockzilla_archive_v2::V6DecodeScratch) {
    REUSABLE_V6_SCRATCH.with(|cell| {
        *cell.borrow_mut() = Some(scratch);
    });
}

pub(super) fn with_v6_scratch<T>(
    f: impl FnOnce(&mut blockzilla_archive_v2::V6DecodeScratch) -> T,
) -> T {
    let mut scratch = take_v6_scratch();
    let res = f(&mut scratch);
    put_v6_scratch(scratch);
    res
}

/// Decompress `BZV3 v6` frames `[F1a][F2][F1b][F3]` starting right after `F0` at `f0_end`
/// plus optional separate `c_zstd` slice (eliminating any full-block copy to append Frame C),
/// respecting canonical empty-frame elision (`len == 0` => empty `Vec`, zero zstd decode).
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
#[allow(clippy::too_many_arguments)]
pub(super) fn decode_v6_frames_raw(
    frames: &[u8],
    f0_raw_len: usize,
    f0_end: usize,
    f1a_len: u32,
    f2_len: u32,
    f1b_len: u32,
    f3_len: u32,
    c_zstd: &[u8],
    max_window_bytes: usize,
    max_decoded_bytes: usize,
    decode_f2: bool,
    decode_f1b: bool,
    decode_f3: bool,
    decode_c: bool,
) -> std::result::Result<
    (
        usize,
        Vec<u8>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
    ),
    String,
> {
    decode_v6_frames_raw_ex(
        frames,
        f0_raw_len,
        f0_end,
        f1a_len,
        f2_len,
        f1b_len,
        f3_len,
        c_zstd,
        max_window_bytes,
        max_decoded_bytes,
        true,
        decode_f2,
        decode_f1b,
        decode_f3,
        decode_c,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn decode_v6_frames_raw_ex(
    frames: &[u8],
    f0_raw_len: usize,
    f0_end: usize,
    f1a_len: u32,
    f2_len: u32,
    f1b_len: u32,
    f3_len: u32,
    c_zstd: &[u8],
    max_window_bytes: usize,
    max_decoded_bytes: usize,
    decode_f1a: bool,
    decode_f2: bool,
    decode_f1b: bool,
    decode_f3: bool,
    decode_c: bool,
) -> std::result::Result<
    (
        usize,
        Vec<u8>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
    ),
    String,
> {
    let o_f1a = f0_end;
    let o_f2 = o_f1a
        .checked_add(f1a_len as usize)
        .ok_or("v6 F1a offset overflow")?;
    let o_f1b = o_f2
        .checked_add(f2_len as usize)
        .ok_or("v6 F2 offset overflow")?;
    let o_f3 = o_f1b
        .checked_add(f1b_len as usize)
        .ok_or("v6 F1b offset overflow")?;
    let o_end = o_f3
        .checked_add(f3_len as usize)
        .ok_or("v6 F3 offset overflow")?;
    if o_end > frames.len() {
        return Err(format!(
            "v6 compressed frames end {o_end} exceeds buffer {}",
            frames.len()
        ));
    }

    let mut total = f0_raw_len;
    let mut dec_one = |slice: &[u8], label: &str| -> std::result::Result<Vec<u8>, String> {
        if slice.is_empty() {
            return Ok(Vec::new());
        }
        let budget = max_decoded_bytes.saturating_sub(total);
        let (raw, consumed) = decode_one_zstd_frame_with_consumed(slice, max_window_bytes, budget)
            .map_err(|e| format!("v6 decode {label}: {e}"))?;
        if consumed != slice.len() {
            return Err(format!("v6 {label} has trailing compressed bytes"));
        }
        total = total
            .checked_add(raw.len())
            .filter(|&n| n <= max_decoded_bytes)
            .ok_or_else(|| format!("v6 decoded block exceeds {max_decoded_bytes} bytes"))?;
        Ok(raw)
    };

    let f1a_raw = if decode_f1a {
        dec_one(&frames[o_f1a..o_f2], "F1a")?
    } else {
        Vec::new()
    };
    let f2_raw = if decode_f2 {
        Some(dec_one(&frames[o_f2..o_f1b], "F2")?)
    } else {
        None
    };
    let f1b_raw = if decode_f1b {
        Some(dec_one(&frames[o_f1b..o_f3], "F1b")?)
    } else {
        None
    };
    let f3_raw = if decode_f3 {
        Some(dec_one(&frames[o_f3..o_end], "F3")?)
    } else {
        None
    };
    let c_raw = if decode_c && !c_zstd.is_empty() {
        Some(dec_one(c_zstd, "C")?)
    } else {
        None
    };
    Ok((total, f1a_raw, f2_raw, f1b_raw, f3_raw, c_raw))
}

pub(super) fn decode_one_zstd_frame_with_consumed(
    compressed: &[u8],
    max_window_bytes: usize,
    max_decoded_bytes: usize,
) -> std::result::Result<(Vec<u8>, usize), String> {
    if let Some(frame_len) = zstd_single_frame_compressed_len(compressed)
        && let Some(res) = try_decode_zstd_native(&compressed[..frame_len], max_decoded_bytes, None)
    {
        return res.map(|raw| (raw, frame_len));
    }
    let mut frame_decoder = REUSABLE_ZSTD_DECODER
        .with(|cell| cell.borrow_mut().take())
        .unwrap_or_else(ruzstd::decoding::FrameDecoder::new);
    frame_decoder.set_max_window_size(max_window_bytes as u64);

    let (decoded, consumed) = {
        let mut decoder = StreamingDecoder::new_with_decoder(compressed, &mut frame_decoder)
            .map_err(|err| format!("zstd-decode init: {err}"))?;
        let content_size = usize::try_from(decoder.decoder.content_size()).unwrap_or(0);
        if content_size > max_decoded_bytes {
            return Err(format!("decoded block exceeds {max_decoded_bytes} bytes"));
        }
        let hint = content_size.min(max_decoded_bytes);
        let initial_cap = if hint > 0 { hint.saturating_add(64) } else { 0 };
        let mut out = Vec::with_capacity(initial_cap);
        decoder
            .by_ref()
            .take((max_decoded_bytes + 1) as u64)
            .read_to_end(&mut out)
            .map_err(|err| format!("zstd-decode read: {err}"))?;
        if out.len() > max_decoded_bytes {
            return Err(format!("decoded block exceeds {max_decoded_bytes} bytes"));
        }
        // `I1`: `ruzstd` parses frame checksums without verifying them automatically; enforce equality!
        if let Some(expected) = decoder.decoder.get_checksum_from_data()
            && decoder.decoder.get_calculated_checksum() != Some(expected)
        {
            return Err("zstd-decode frame checksum mismatch".into());
        }
        let rem_len = decoder.into_inner().len();
        (out, compressed.len() - rem_len)
    };

    if decoded.len() <= MAX_RETAINED_ZSTD_BLOCK_BYTES {
        REUSABLE_ZSTD_DECODER.with(|cell| {
            *cell.borrow_mut() = Some(frame_decoder);
        });
    }
    Ok((decoded, consumed))
}

pub(super) enum V3FrameSelection {
    Frame1Only,
    Frame1And2,
    All,
}

/// Decompress V3 Frame 1 (`v2..v4`: single Zstd frame; `v5` `1b-2F`: split `[F1a][F1b]` Zstd
/// frames inside `slot_stored_lens[0]`, or `F1a` alone when `f1a_only` is true).
pub(super) fn decode_v3_frame1_zstd(
    f0: &ArchiveV3Frame0Header,
    f1_slice: &[u8],
    max_window_bytes: usize,
    max_decoded_bytes: usize,
    f1a_only: bool,
) -> std::result::Result<Vec<u8>, String> {
    if !f0.is_v5() {
        let (f1_raw, f1_consumed) =
            decode_one_zstd_frame_with_consumed(f1_slice, max_window_bytes, max_decoded_bytes)?;
        if f1_consumed != f1_slice.len() {
            return Err("V3 Frame 1 has trailing compressed bytes".into());
        }
        return Ok(f1_raw);
    }
    let f1a_zlen = f0.frame1a_compressed_len as usize;
    if f1a_zlen == 0 || f1a_zlen >= f1_slice.len() {
        return Err(format!(
            "BZV3 v5 requires split Frame 1 (F1a + F1b); invalid frame1a_compressed_len {f1a_zlen} for f1_len {} (legacy single-frame v5 layout is unsupported)",
            f1_slice.len()
        ));
    }
    let (mut f1_raw, c1a) = decode_one_zstd_frame_with_consumed(
        &f1_slice[..f1a_zlen],
        max_window_bytes,
        max_decoded_bytes,
    )?;
    if c1a != f1a_zlen {
        return Err("V3 v5 F1a has trailing compressed bytes".into());
    }
    if f1a_only {
        return Ok(f1_raw);
    }
    let remaining_budget = max_decoded_bytes.saturating_sub(f1_raw.len());
    let (f1b_raw, c1b) = decode_one_zstd_frame_with_consumed(
        &f1_slice[f1a_zlen..],
        max_window_bytes,
        remaining_budget,
    )?;
    if c1b != f1_slice.len() - f1a_zlen {
        return Err("V3 v5 F1b has trailing compressed bytes".into());
    }
    f1_raw.extend_from_slice(&f1b_raw);
    Ok(f1_raw)
}

/// Decompress ONLY the requested V3 Frames 1..3 via native `node:zlib` (fallback `ruzstd`)
/// WITHOUT re-serializing into legacy V2 `ArchiveV2HotBlockBlob` bytes.
#[allow(clippy::too_many_arguments)]
pub(super) fn decode_v3_frames_raw(
    compressed: &[u8],
    f0: &ArchiveV3Frame0Header,
    f0_raw_len: usize,
    f0_zlen: usize,
    max_window_bytes: usize,
    max_decoded_bytes: usize,
    expected_full_uncompressed_len: Option<usize>,
    selection: V3FrameSelection,
) -> std::result::Result<(usize, Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>), String> {
    let o1 = f0_zlen;
    let o2 = o1
        .checked_add(f0.slot_stored_lens[0] as usize)
        .ok_or_else(|| "V3 Frame 1 offset overflow".to_string())?;
    let o3 = o2
        .checked_add(f0.slot_stored_lens[1] as usize)
        .ok_or_else(|| "V3 Frame 2 offset overflow".to_string())?;
    let end = o3
        .checked_add(f0.slot_stored_lens[2] as usize)
        .ok_or_else(|| "V3 Frame 3 offset overflow".to_string())?;
    match selection {
        V3FrameSelection::All => {
            if end != compressed.len() {
                return Err(format!(
                    "V3 4-frame compressed length {end} differs from index row {}",
                    compressed.len()
                ));
            }
        }
        V3FrameSelection::Frame1And2 => {
            if compressed.len() < o3 {
                return Err(format!(
                    "V3 prefix length {} is shorter than Frame 2 end {o3}",
                    compressed.len()
                ));
            }
        }
        V3FrameSelection::Frame1Only => {
            if compressed.len() < o2 {
                return Err(format!(
                    "V3 prefix length {} is shorter than Frame 1 end {o2}",
                    compressed.len()
                ));
            }
        }
    }
    let f1_raw = decode_v3_frame1_zstd(
        f0,
        &compressed[o1..o2],
        max_window_bytes,
        max_decoded_bytes,
        false,
    )?;
    let f2_raw = if matches!(
        selection,
        V3FrameSelection::Frame1And2 | V3FrameSelection::All
    ) {
        let (f2, f2_consumed) = decode_one_zstd_frame_with_consumed(
            &compressed[o2..o3],
            max_window_bytes,
            max_decoded_bytes,
        )?;
        if f2_consumed != o3 - o2 {
            return Err("V3 Frame 2 has trailing compressed bytes".into());
        }
        Some(f2)
    } else {
        None
    };
    let f3_raw = if matches!(selection, V3FrameSelection::All) {
        let (f3, f3_consumed) = decode_one_zstd_frame_with_consumed(
            &compressed[o3..end],
            max_window_bytes,
            max_decoded_bytes,
        )?;
        if f3_consumed != end - o3 {
            return Err("V3 Frame 3 has trailing compressed bytes".into());
        }
        Some(f3)
    } else {
        None
    };
    let uncomp_len = f0_raw_len
        .checked_add(f1_raw.len())
        .and_then(|n| n.checked_add(f2_raw.as_ref().map_or(0, Vec::len)))
        .and_then(|n| n.checked_add(f3_raw.as_ref().map_or(0, Vec::len)))
        .ok_or_else(|| "V3 uncompressed length overflow".to_string())?;
    if matches!(selection, V3FrameSelection::All)
        && let Some(expected) = expected_full_uncompressed_len
        && uncomp_len != expected
    {
        return Err("decoded length differs from its index".into());
    }
    if uncomp_len > max_decoded_bytes {
        return Err(format!("decoded block exceeds {max_decoded_bytes} bytes"));
    }
    Ok((uncomp_len, f1_raw, f2_raw, f3_raw))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn decode_v3_frames_23_raw(
    compressed: &[u8],
    f0: &ArchiveV3Frame0Header,
    f0_raw_len: usize,
    f0_zlen: usize,
    f1_raw_len: usize,
    max_window_bytes: usize,
    max_decoded_bytes: usize,
    expected_full_uncompressed_len: Option<usize>,
) -> std::result::Result<(usize, Vec<u8>, Vec<u8>), String> {
    let o1 = f0_zlen;
    let o2 = o1
        .checked_add(f0.slot_stored_lens[0] as usize)
        .ok_or_else(|| "V3 Frame 1 offset overflow".to_string())?;
    let o3 = o2
        .checked_add(f0.slot_stored_lens[1] as usize)
        .ok_or_else(|| "V3 Frame 2 offset overflow".to_string())?;
    let end = o3
        .checked_add(f0.slot_stored_lens[2] as usize)
        .ok_or_else(|| "V3 Frame 3 offset overflow".to_string())?;
    if end != compressed.len() {
        return Err(format!(
            "V3 4-frame compressed length {end} differs from index row {}",
            compressed.len()
        ));
    }
    let (f2_raw, f2_consumed) = decode_one_zstd_frame_with_consumed(
        &compressed[o2..o3],
        max_window_bytes,
        max_decoded_bytes,
    )?;
    if f2_consumed != o3 - o2 {
        return Err("V3 Frame 2 has trailing compressed bytes".into());
    }
    let (f3_raw, f3_consumed) = decode_one_zstd_frame_with_consumed(
        &compressed[o3..end],
        max_window_bytes,
        max_decoded_bytes,
    )?;
    if f3_consumed != end - o3 {
        return Err("V3 Frame 3 has trailing compressed bytes".into());
    }
    let uncomp_len = f0_raw_len
        .checked_add(f1_raw_len)
        .and_then(|n| n.checked_add(f2_raw.len()))
        .and_then(|n| n.checked_add(f3_raw.len()))
        .ok_or_else(|| "V3 uncompressed length overflow".to_string())?;
    if let Some(expected) = expected_full_uncompressed_len
        && uncomp_len != expected
    {
        return Err("decoded length differs from its index".into());
    }
    if uncomp_len > max_decoded_bytes {
        return Err(format!("decoded block exceeds {max_decoded_bytes} bytes"));
    }
    Ok((uncomp_len, f2_raw, f3_raw))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn decode_v3_frames_123_raw(
    compressed: &[u8],
    f0: &ArchiveV3Frame0Header,
    f0_raw_len: usize,
    f0_zlen: usize,
    max_window_bytes: usize,
    max_decoded_bytes: usize,
    expected_full_uncompressed_len: Option<usize>,
    include_state_and_trace: bool,
) -> std::result::Result<(usize, Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>), String> {
    decode_v3_frames_raw(
        compressed,
        f0,
        f0_raw_len,
        f0_zlen,
        max_window_bytes,
        max_decoded_bytes,
        expected_full_uncompressed_len,
        if include_state_and_trace {
            V3FrameSelection::All
        } else {
            V3FrameSelection::Frame1Only
        },
    )
}

pub(super) fn decode_v3_zstd_4frames_reusable(
    compressed: &[u8],
    f0_raw: &[u8],
    f0_zlen: usize,
    max_window_bytes: usize,
    max_decoded_bytes: usize,
    expected_full_uncompressed_len: Option<usize>,
    include_state_and_trace: bool,
) -> std::result::Result<(usize, ArchiveV3Frame0Header, ArchiveV2HotBlockBlob), String> {
    let f0 = decode_v3_frame0(f0_raw)?;
    let o1 = f0_zlen;
    let o2 = o1
        .checked_add(f0.slot_stored_lens[0] as usize)
        .ok_or_else(|| "V3 Frame 1 offset overflow".to_string())?;
    let o3 = o2
        .checked_add(f0.slot_stored_lens[1] as usize)
        .ok_or_else(|| "V3 Frame 2 offset overflow".to_string())?;
    let end = o3
        .checked_add(f0.slot_stored_lens[2] as usize)
        .ok_or_else(|| "V3 Frame 3 offset overflow".to_string())?;
    if end != compressed.len() {
        return Err(format!(
            "V3 4-frame compressed length {end} differs from index row {}",
            compressed.len()
        ));
    }
    let f1_raw = decode_v3_frame1_zstd(
        &f0,
        &compressed[o1..o2],
        max_window_bytes,
        max_decoded_bytes,
        false,
    )?;
    let (f2_raw, f3_raw) = if include_state_and_trace {
        let (f2, f2_consumed) = decode_one_zstd_frame_with_consumed(
            &compressed[o2..o3],
            max_window_bytes,
            max_decoded_bytes,
        )?;
        if f2_consumed != o3 - o2 {
            return Err("V3 Frame 2 has trailing compressed bytes".into());
        }
        let (f3, f3_consumed) = decode_one_zstd_frame_with_consumed(
            &compressed[o3..end],
            max_window_bytes,
            max_decoded_bytes,
        )?;
        if f3_consumed != end - o3 {
            return Err("V3 Frame 3 has trailing compressed bytes".into());
        }
        (Some(f2), Some(f3))
    } else {
        (None, None)
    };
    let uncomp_len = f0_raw
        .len()
        .checked_add(f1_raw.len())
        .and_then(|n| n.checked_add(f2_raw.as_ref().map_or(0, Vec::len)))
        .and_then(|n| n.checked_add(f3_raw.as_ref().map_or(0, Vec::len)))
        .ok_or_else(|| "V3 uncompressed length overflow".to_string())?;
    if include_state_and_trace
        && let Some(expected) = expected_full_uncompressed_len
        && uncomp_len != expected
    {
        return Err("decoded length differs from its index".into());
    }
    if uncomp_len > max_decoded_bytes {
        return Err(format!("decoded block exceeds {max_decoded_bytes} bytes"));
    }
    let blob = with_v3_scratch(|scratch| {
        decode_v3_frames_to_hot_block_with_scratch(
            &f0,
            &f1_raw,
            f2_raw.as_deref(),
            f3_raw.as_deref(),
            scratch,
        )
    })?;
    Ok((uncomp_len, f0, blob))
}

pub(super) fn decode_zstd_frame_reusable(
    compressed: &[u8],
    max_window_bytes: usize,
    max_decoded_bytes: usize,
    expected_len: Option<usize>,
    reject_trailing: bool,
) -> std::result::Result<Vec<u8>, String> {
    if let Some(frame_len) = zstd_single_frame_compressed_len(compressed)
        && (!reject_trailing || frame_len == compressed.len())
        && let Some(res) =
            try_decode_zstd_native(&compressed[..frame_len], max_decoded_bytes, expected_len)
    {
        return res;
    }
    let mut frame_decoder = REUSABLE_ZSTD_DECODER
        .with(|cell| cell.borrow_mut().take())
        .unwrap_or_else(ruzstd::decoding::FrameDecoder::new);
    frame_decoder.set_max_window_size(max_window_bytes as u64);

    let decoded = {
        let mut decoder = StreamingDecoder::new_with_decoder(compressed, &mut frame_decoder)
            .map_err(|err| format!("zstd-decode init: {err}"))?;
        let content_size = usize::try_from(decoder.decoder.content_size()).unwrap_or(0);
        if content_size > max_decoded_bytes {
            return Err(format!("decoded block exceeds {max_decoded_bytes} bytes"));
        }
        let limit = expected_len.map_or(max_decoded_bytes, |len| len.min(max_decoded_bytes));
        // Leave headroom above the expected length so `read_to_end`'s final EOF
        // probe does not trigger a 2x Vec reallocation after the last byte.
        let hint = expected_len.unwrap_or(content_size).min(limit);
        let initial_cap = if hint > 0 { hint.saturating_add(64) } else { 0 };
        let mut out = Vec::with_capacity(initial_cap);
        decoder
            .by_ref()
            .take((limit + 1) as u64)
            .read_to_end(&mut out)
            .map_err(|err| format!("zstd-decode read: {err}"))?;
        if let Some(expected) = expected_len {
            if out.len() != expected {
                return Err("decoded length differs from its index".into());
            }
        } else if out.len() > max_decoded_bytes {
            return Err(format!("decoded block exceeds {max_decoded_bytes} bytes"));
        }
        // `I1`: Enforce zstd frame content checksum verification whenever the frame carries one.
        if let Some(expected) = decoder.decoder.get_checksum_from_data()
            && decoder.decoder.get_calculated_checksum() != Some(expected)
        {
            return Err("zstd-decode frame checksum mismatch".into());
        }
        if reject_trailing && !decoder.into_inner().is_empty() {
            return Err("compressed range contains bytes after its zstd frame".into());
        }
        out
    };

    if decoded.len() <= MAX_RETAINED_ZSTD_BLOCK_BYTES {
        REUSABLE_ZSTD_DECODER.with(|cell| {
            *cell.borrow_mut() = Some(frame_decoder);
        });
    }

    Ok(decoded)
}

fn decode_zstd_block_bytes(
    source: &WorkerSource,
    slot: u64,
    compressed: &[u8],
) -> std::result::Result<Vec<u8>, String> {
    let started = now_ms();
    let block_bytes = decode_zstd_frame_reusable(
        compressed,
        MAX_DECODED_BLOCK_BYTES,
        MAX_DECODED_BLOCK_BYTES,
        None,
        false,
    )
    .map_err(|err| format!("slot {slot} {err}"))?;
    source.record_elapsed(
        "zstd_decode",
        started,
        block_bytes.len() as u64,
        "hot_block",
        None,
    );
    Ok(block_bytes)
}

fn decode_block_access_bytes(
    source: &WorkerSource,
    hot_row: &ArchiveV2HotBlockIndexRow,
    bytes: &[u8],
    mode: AccessFetchMode,
) -> std::result::Result<Option<FetchedAccess>, String> {
    let started = now_ms();
    let access = match mode {
        AccessFetchMode::Full | AccessFetchMode::FullNoRewards => {
            let access: FullAccessData = decode_full_access_blob(bytes, hot_row.slot)?.into();
            validate_access_blob(&access, hot_row)?;
            FetchedAccess::Full(access)
        }
        AccessFetchMode::BlockhashOnly | AccessFetchMode::Signatures => {
            let access = decode_lite_access_blob(
                bytes,
                matches!(mode, AccessFetchMode::Signatures),
                hot_row.slot,
            )?;
            if mode == AccessFetchMode::Signatures {
                validate_lite_access_blob(&access, hot_row)?;
            }
            FetchedAccess::Lite(access)
        }
        AccessFetchMode::None => return Ok(None),
    };
    source.record_elapsed(
        "access_decode",
        started,
        bytes.len() as u64,
        "block_access",
        None,
    );
    Ok(Some(access))
}

fn decode_full_access_blob(
    bytes: &[u8],
    slot: u64,
) -> std::result::Result<ArchiveV2BlockAccessBlob, String> {
    match wincode::config::deserialize::<ArchiveV2BlockAccessBlob, _>(
        bytes,
        wincode_leb128_config(),
    ) {
        Ok(access) => Ok(access),
        Err(primary_err) => {
            let legacy: LegacyBlockAccessBlobV1 =
                wincode::config::deserialize(bytes, wincode_leb128_config()).map_err(
                    |legacy_err| {
                        format!(
                            "decode Blockzilla block-access sidecar for slot {slot}: {primary_err}; legacy v1 decode: {legacy_err}"
                        )
                    },
                )?;
            if legacy.version != 1 {
                return Err(format!(
                    "slot {slot} block-access version {} is unsupported",
                    legacy.version
                ));
            }
            Ok(legacy.into())
        }
    }
}

fn decode_lite_access_blob(
    bytes: &[u8],
    include_signatures: bool,
    slot: u64,
) -> std::result::Result<FetchedAccessLite, String> {
    let mut reader = bytes;
    let version: u16 = read_wincode_value(&mut reader)
        .map_err(|err| format!("slot {slot} read block-access version: {err}"))?;
    if version != WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION && version != 1 {
        return Err(format!(
            "slot {slot} block-access version {version} is unsupported"
        ));
    }
    let _: u32 = read_wincode_value(&mut reader)
        .map_err(|err| format!("slot {slot} read block-access flags: {err}"))?;
    let blockhash = reader
        .take_array::<32>()
        .map_err(|err| format!("slot {slot} read block-access blockhash: {err}"))?;
    let previous_blockhash = reader
        .take_array::<32>()
        .map_err(|err| format!("slot {slot} read block-access previous blockhash: {err}"))?;
    if !include_signatures {
        return Ok(FetchedAccessLite {
            blockhash,
            previous_blockhash,
            signature_counts: Vec::new(),
            signatures: Vec::new(),
        });
    }
    let signature_counts: Vec<u8> = read_wincode_value(&mut reader)
        .map_err(|err| format!("slot {slot} read block-access signature counts: {err}"))?;
    let signatures: Vec<u8> = read_wincode_value(&mut reader)
        .map_err(|err| format!("slot {slot} read block-access signatures: {err}"))?;
    Ok(FetchedAccessLite {
        blockhash,
        previous_blockhash,
        signature_counts,
        signatures,
    })
}

fn validate_lite_access_blob(
    access: &FetchedAccessLite,
    hot_row: &ArchiveV2HotBlockIndexRow,
) -> std::result::Result<(), String> {
    if access.signature_counts.len() != hot_row.tx_count as usize {
        return Err(format!(
            "slot {} block-access has {} signature counts, expected {}",
            hot_row.slot,
            access.signature_counts.len(),
            hot_row.tx_count
        ));
    }
    let signature_count: usize = access
        .signature_counts
        .iter()
        .map(|count| usize::from(*count))
        .sum();
    if signature_count != hot_row.signature_count as usize {
        return Err(format!(
            "slot {} block-access has {} signatures by tx counts, expected {}",
            hot_row.slot, signature_count, hot_row.signature_count
        ));
    }
    let expected_bytes = signature_count
        .checked_mul(SIGNATURE_BYTES as usize)
        .ok_or_else(|| format!("slot {} signature byte count overflow", hot_row.slot))?;
    if access.signatures.len() != expected_bytes {
        return Err(format!(
            "slot {} block-access signature bytes {}, expected {}",
            hot_row.slot,
            access.signatures.len(),
            expected_bytes
        ));
    }
    Ok(())
}

fn validate_access_blob(
    access: &FullAccessData,
    hot_row: &ArchiveV2HotBlockIndexRow,
) -> std::result::Result<(), String> {
    if access.version != WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION && access.version != 1 {
        return Err(format!(
            "slot {} block-access version {} is unsupported",
            hot_row.slot, access.version
        ));
    }
    if access.signature_counts.len() != hot_row.tx_count as usize {
        return Err(format!(
            "slot {} block-access has {} signature counts, expected {}",
            hot_row.slot,
            access.signature_counts.len(),
            hot_row.tx_count
        ));
    }
    let signature_count: usize = access
        .signature_counts
        .iter()
        .map(|count| usize::from(*count))
        .sum();
    if signature_count != hot_row.signature_count as usize {
        return Err(format!(
            "slot {} block-access has {} signatures by tx counts, expected {}",
            hot_row.slot, signature_count, hot_row.signature_count
        ));
    }
    let expected_bytes = signature_count
        .checked_mul(SIGNATURE_BYTES as usize)
        .ok_or_else(|| "block-access signature length overflow".to_string())?;
    if access.signatures.len() != expected_bytes {
        return Err(format!(
            "slot {} block-access signature bytes {}, expected {}",
            hot_row.slot,
            access.signatures.len(),
            expected_bytes
        ));
    }
    Ok(())
}

fn stream_json_rpc_success_prefix(w: &mut JsonByteWriter) {
    w.raw(b"{\"jsonrpc\":\"2.0\",\"result\":");
}

fn stream_json_rpc_success_suffix(
    w: &mut JsonByteWriter,
    id: &Value,
) -> std::result::Result<(), String> {
    w.raw(b",\"id\":");
    w.json(id)
        .map_err(|err| format!("encode JSON-RPC id: {err}"))?;
    w.raw(b"}");
    Ok(())
}

fn stream_route_block_success_body(
    source: WorkerSource,
    id: Value,
    fetched: FetchedHotBlock,
    config: GetBlockConfig,
    mode: RouteBlockMode,
) -> mpsc::Receiver<std::result::Result<Vec<u8>, worker::Error>> {
    let (sender, receiver) = mpsc::channel(2);
    let mut error_sender = sender.clone();
    wasm_bindgen_futures::spawn_local(async move {
        let started = now_ms();
        let mut w = JsonByteWriter::channel(JSON_STREAM_CHUNK_BYTES, sender);
        let result = async {
            stream_json_rpc_success_prefix(&mut w);
            match mode {
                RouteBlockMode::Full => {
                    block_base64::stream_full_value_into(&source, &fetched, config, &mut w).await?;
                }
                RouteBlockMode::Lite => {
                    stream_get_block_lite_value_into(&source, &fetched, config, &mut w).await?;
                }
            }
            stream_json_rpc_success_suffix(&mut w, &id)?;
            Ok::<(), String>(())
        }
        .await;
        let bytes = w.len() as u64;
        match result {
            Ok(()) => {
                if let Err(err) = w.flush_chunk_async().await {
                    console_error!("failed to finish getBlock response stream: {err}");
                }
                source.record_elapsed(
                    "render_streamed_get_block",
                    started,
                    bytes,
                    "stream_body",
                    None,
                );
            }
            Err(err) => {
                let message = format!("failed to stream getBlock response: {err}");
                console_error!("{message}");
                let _ = error_sender
                    .send(Err(worker::Error::RustError(message)))
                    .await;
                source.record_elapsed(
                    "render_streamed_get_block",
                    started,
                    bytes,
                    "stream_body_error",
                    None,
                );
            }
        }
    });
    receiver
}

#[inline]
fn stream_resolved_pubkey_value(
    w: &mut JsonByteWriter,
    resolver: &mut Resolver<'_>,
    key: CompactPubkey,
) -> std::result::Result<(), String> {
    match key {
        CompactPubkey::Id(id) => {
            if resolver.uses_quoted_cache() {
                let quoted = resolver.resolve_pubkey_id_quoted(id)?;
                w.raw(quoted);
            } else {
                let bytes = resolver.access_pubkey(id).ok_or_else(|| {
                    format!("block access is missing pubkey id {id}; registry fallback is disabled")
                })?;
                w.base58_32(&bytes);
            }
            Ok(())
        }
        CompactPubkey::Raw(bytes) => {
            w.base58_32(&bytes);
            Ok(())
        }
    }
}

#[inline]
fn stream_resolved_recent_blockhash_value(
    w: &mut JsonByteWriter,
    resolver: &mut Resolver<'_>,
    value: &OwnedCompactRecentBlockhash,
) -> std::result::Result<(), String> {
    let bytes = resolver.resolve_recent_blockhash_bytes(value)?;
    w.base58_32(&bytes);
    Ok(())
}

fn full_json_capacity_hint(fetched: &FetchedHotBlock, full_access: &FullAccessData) -> usize {
    fetched
        .decoded_len
        .saturating_mul(7)
        .saturating_add(full_access.signatures.len().saturating_mul(2))
        .saturating_add((fetched.block.tx_count as usize).saturating_mul(256))
        .saturating_add(4096)
}

async fn stream_get_block_lite_value_into(
    source: &WorkerSource,
    fetched: &FetchedHotBlock,
    config: GetBlockConfig,
    w: &mut JsonByteWriter,
) -> std::result::Result<(), String> {
    let started = now_ms();
    let start_len = w.len();
    let full_access = fetched
        .access
        .as_ref()
        .and_then(FetchedAccess::full)
        .ok_or_else(|| "streamed lite block route requires full block access".to_string())?;
    let access = fetched
        .access
        .as_ref()
        .ok_or_else(|| "streamed lite block route requires block access".to_string())?;
    if let Some(v6) = fetched.v6_frames.as_ref() {
        return stream_get_block_lite_v6_direct_into(
            source,
            fetched,
            v6,
            access,
            full_access,
            config,
            w,
            started,
            start_len,
        )
        .await;
    }
    if let Some(v3) = fetched.v3_frames.as_ref() {
        return stream_get_block_lite_v3_direct_into(
            source,
            fetched,
            v3,
            access,
            full_access,
            config,
            w,
            started,
            start_len,
        )
        .await;
    }
    let mut resolver = Resolver::new(source, Some(full_access));

    write_block_header_fields(w, fetched, access);
    if config.rewards {
        w.raw(b",\"rewards\":");
        stream_rewards_value(w, &mut resolver, fetched.block.header.rewards.as_ref()).await?;
        stream_reward_partitions(w, fetched.block.header.rewards.as_ref());
    }
    w.raw(b",\"transactions\":[");

    let use_zero_alloc_msg = fetched.message_schema == MessageSchema::Current;
    let mut msg_scratch = crate::wire_decode::MessageScratch::default();
    let mut ix_scratch = Vec::with_capacity(128);
    let mut signature_index = 0usize;
    for (index, row) in fetched.block.tx_rows.iter().enumerate() {
        if index > 0 {
            w.raw(b",");
        }
        if use_zero_alloc_msg {
            if row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK != 0 {
                return Err(format!(
                    "tx_index {} has an unsupported raw transaction",
                    row.tx_index
                ));
            }
            let msg_slice = region_slice(
                &fetched.block.message_bytes,
                row.message_offset,
                row.message_len,
                "message",
                row.tx_index,
            )?;
            msg_scratch
                .decode_current(msg_slice)
                .map_err(|err| format!("decode message tx_index {}: {err}", row.tx_index))?;
            w.raw(b"{\"transaction\":{\"signatures\":");
            stream_transaction_signatures(w, fetched, &row, &mut signature_index)?;
            w.raw(b",\"message\":");
            stream_message_scratch_value(w, &mut resolver, &msg_scratch, true, &mut ix_scratch)?;
            w.raw(b"}}");
        } else {
            stream_lite_transaction_entry(
                w,
                &mut resolver,
                fetched,
                &row,
                &mut signature_index,
                &mut ix_scratch,
            )?;
        }
        if index & 0x3f == 0x3f || w.pending_bytes() >= JSON_STREAM_CHUNK_BYTES {
            w.flush_chunk_async().await?;
        }
    }

    w.raw(b"]}");
    source.record_elapsed(
        "render_streamed_route_block",
        started,
        w.len().saturating_sub(start_len) as u64,
        "lite",
        None,
    );
    Ok(())
}

/// Zero-Frame-3, zero-V2-reserialization V3 direct streaming renderer for `GET /block-lite/:slot`.
#[allow(clippy::too_many_arguments)]
async fn stream_get_block_lite_v3_direct_into(
    source: &WorkerSource,
    fetched: &FetchedHotBlock,
    v3: &V3DecodedFrames,
    access: &FetchedAccess,
    full_access: &FullAccessData,
    config: GetBlockConfig,
    w: &mut JsonByteWriter,
    started: f64,
    start_len: usize,
) -> std::result::Result<(), String> {
    struct ScratchGuard(Option<blockzilla_archive_v2::V3DecodeScratch>);
    impl Drop for ScratchGuard {
        fn drop(&mut self) {
            if let Some(s) = self.0.take() {
                put_v3_scratch(s);
            }
        }
    }

    let mut scratch_guard = ScratchGuard(Some(take_v3_scratch()));
    let v3_scratch = scratch_guard.0.as_mut().expect("checked");
    let rewards_frame2 = if config.rewards {
        v3.frame2_raw.as_deref()
    } else {
        None
    };
    let (mut cursor, rewards_stream) =
        blockzilla_archive_v2::V3DirectCursor::open_lite_streaming_rewards(
            &v3.frame0,
            &v3.frame1_raw,
            rewards_frame2,
            v3_scratch,
        )?;

    let mut resolver = Resolver::new_v3_for_frame0(source, full_access, &v3.frame0);

    write_block_header_fields(w, fetched, access);
    if config.rewards {
        w.raw(b",\"rewards\":");
        if let Some(mut rstream) = rewards_stream {
            stream_v3_rewards_stream(w, &mut resolver, &mut rstream).await?;
            stream_v3_rewards_partitions(w, &rstream);
        } else {
            w.raw(b"[]");
            w.raw(b",\"numRewardPartitions\":null");
        }
    }
    w.raw(b",\"transactions\":[");

    let mut msg_scratch = crate::wire_decode::MessageScratch::default();
    let mut meta_scratch = crate::wire_decode::MetaScratch::default();
    let mut ix_scratch = Vec::with_capacity(128);
    let mut signature_index = 0usize;
    let all_sigs = access.signatures();

    while let Some((tx_index, _flags, _has_meta)) =
        cursor.next_tx_into(&mut msg_scratch, &mut meta_scratch)?
    {
        if tx_index != 0 {
            w.raw(b",");
        }
        let sig_count = usize::from(msg_scratch.header.num_required_signatures);
        let sig_start = signature_index
            .checked_mul(SIGNATURE_BYTES as usize)
            .ok_or("lite signature offset overflows")?;
        let sig_end = sig_start
            .checked_add(sig_count * SIGNATURE_BYTES as usize)
            .ok_or("lite signature end overflows")?;
        let signatures = all_sigs
            .get(sig_start..sig_end)
            .ok_or("signature sidecar ended before transaction signatures")?;

        w.raw(b"{\"transaction\":{\"signatures\":[");
        for (idx, sig) in signatures
            .chunks_exact(SIGNATURE_BYTES as usize)
            .enumerate()
        {
            if idx > 0 {
                w.raw(b",");
            }
            w.base58_64(sig.try_into().expect("checked signature len"));
        }
        w.raw(b"],\"message\":");
        stream_message_scratch_value(w, &mut resolver, &msg_scratch, true, &mut ix_scratch)?;
        w.raw(b"}}");

        signature_index = signature_index
            .checked_add(sig_count)
            .ok_or("lite signature ordinal overflows")?;
        if w.pending_bytes() >= JSON_STREAM_CHUNK_BYTES {
            w.flush_chunk_async().await?;
        }
    }
    cursor.finish()?;
    if signature_index != fetched.row.signature_count as usize {
        return Err("V3 lite direct signature count differs from hot index".into());
    }
    if signature_index.checked_mul(SIGNATURE_BYTES as usize) != Some(all_sigs.len()) {
        return Err("lite signature window has trailing bytes".into());
    }

    w.raw(b"]}");
    source.record_elapsed(
        "render_streamed_route_block",
        started,
        w.len().saturating_sub(start_len) as u64,
        "v3_lite_direct",
        None,
    );
    Ok(())
}

/// Zero-Frame-3, zero-V2-reserialization `BZV3 v6` direct streaming renderer for `GET /block-lite/:slot`.
#[allow(clippy::too_many_arguments)]
async fn stream_get_block_lite_v6_direct_into(
    source: &WorkerSource,
    fetched: &FetchedHotBlock,
    v6: &V6DecodedFrames,
    access: &FetchedAccess,
    full_access: &FullAccessData,
    config: GetBlockConfig,
    w: &mut JsonByteWriter,
    started: f64,
    start_len: usize,
) -> std::result::Result<(), String> {
    struct V6ScratchGuard(Option<blockzilla_archive_v2::V6DecodeScratch>);
    impl Drop for V6ScratchGuard {
        fn drop(&mut self) {
            if let Some(s) = self.0.take() {
                put_v6_scratch(s);
            }
        }
    }
    let mut scratch_guard = V6ScratchGuard(Some(take_v6_scratch()));
    let v6_scratch = scratch_guard.0.as_mut().expect("checked");
    let rewards_f2 = if config.rewards {
        v6.f2_raw.as_deref()
    } else {
        None
    };
    let (mut cursor, rewards_stream) = blockzilla_archive_v2::V6DirectCursor::open(
        &v6.frame0,
        v6.ctx.rewards_kind,
        blockzilla_archive_v2::V6DirectCursorMode::Lite {
            include_votes: v6.include_votes,
        },
        &v6.f1a_raw,
        rewards_f2,
        v6.f1b_raw.as_deref(),
        None,
        if v6.include_votes {
            v6.frame_c_raw.as_deref()
        } else {
            None
        },
        None,
        v6_scratch,
    )?;
    let mut resolver =
        Resolver::new_v6_for_frame0(source, full_access, &v6.frame0, v6.has_vote_pubkeys);

    write_block_header_fields(w, fetched, access);
    if config.rewards {
        w.raw(b",\"rewards\":");
        if let Some(mut rstream) = rewards_stream {
            stream_v6_rewards_stream(w, &mut resolver, &mut rstream).await?;
            stream_v6_rewards_partitions(w, &rstream);
        } else {
            w.raw(b"[]");
            w.raw(b",\"numRewardPartitions\":null");
        }
    }
    w.raw(b",\"transactions\":[");

    let mut msg_scratch = crate::wire_decode::MessageScratch::default();
    let mut meta_scratch = crate::wire_decode::MetaScratch::default();
    let mut ix_scratch = Vec::with_capacity(128);
    let mut signature_index = 0usize;
    let mut emitted = 0usize;
    let all_sigs = access.signatures();

    while let Some(_tx_meta) = cursor.next_tx_into(&mut msg_scratch, &mut meta_scratch)? {
        if emitted != 0 {
            w.raw(b",");
        }
        emitted += 1;
        let sig_count = usize::from(msg_scratch.header.num_required_signatures);
        let sig_start = signature_index
            .checked_mul(SIGNATURE_BYTES as usize)
            .ok_or("lite v6 signature offset overflows")?;
        let sig_end = sig_start
            .checked_add(sig_count * SIGNATURE_BYTES as usize)
            .ok_or("lite v6 signature end overflows")?;
        let signatures = all_sigs
            .get(sig_start..sig_end)
            .ok_or("signature sidecar ended before transaction signatures")?;

        w.raw(b"{\"transaction\":{\"signatures\":[");
        for (idx, sig) in signatures
            .chunks_exact(SIGNATURE_BYTES as usize)
            .enumerate()
        {
            if idx > 0 {
                w.raw(b",");
            }
            w.base58_64(sig.try_into().expect("checked signature len"));
        }
        w.raw(b"],\"message\":");
        stream_message_scratch_value(w, &mut resolver, &msg_scratch, true, &mut ix_scratch)?;
        w.raw(b"}}");

        signature_index = signature_index
            .checked_add(sig_count)
            .ok_or("lite v6 signature ordinal overflows")?;
        if w.pending_bytes() >= JSON_STREAM_CHUNK_BYTES {
            w.flush_chunk_async().await?;
        }
    }
    if signature_index.checked_mul(SIGNATURE_BYTES as usize) != Some(all_sigs.len()) {
        return Err("lite v6 signature window has trailing bytes".into());
    }
    w.raw(b"]}");
    source.record_elapsed(
        "render_streamed_route_block",
        started,
        w.len().saturating_sub(start_len) as u64,
        if v6.include_votes {
            "v6_lite_direct"
        } else {
            "v6_lite_direct_no_votes"
        },
        None,
    );
    Ok(())
}

fn write_block_header_fields(
    w: &mut JsonByteWriter,
    fetched: &FetchedHotBlock,
    access: &FetchedAccess,
) {
    w.raw(b"{\"blockhash\":");
    w.base58_32(access.blockhash());
    w.raw(b",\"previousBlockhash\":");
    w.base58_32(access.previous_blockhash());
    w.raw(b",\"parentSlot\":");
    w.u64(fetched.block.header.parent_slot);
    w.raw(b",\"blockTime\":");
    w.option_i64(rpc_block_time(fetched.block.header.block_time));
    w.raw(b",\"blockHeight\":");
    w.option_u64(fetched.block.header.block_height);
}

fn stream_lite_transaction_entry(
    w: &mut JsonByteWriter,
    resolver: &mut Resolver<'_>,
    fetched: &FetchedHotBlock,
    row: &ArchiveV2HotTxRow,
    signature_index: &mut usize,
    ix_scratch: &mut Vec<u8>,
) -> std::result::Result<(), String> {
    let message = decode_message(&fetched.block, row, fetched.message_schema)?;

    w.raw(b"{\"transaction\":{\"signatures\":");
    stream_transaction_signatures(w, fetched, row, signature_index)?;
    w.raw(b",\"message\":");
    stream_message_value(w, resolver, &message, true, ix_scratch)?;
    w.raw(b"}}");
    Ok(())
}

fn transaction_signature_bytes<'a>(
    fetched: &'a FetchedHotBlock,
    row: &ArchiveV2HotTxRow,
    signature_index: usize,
) -> std::result::Result<&'a [u8], String> {
    let access = fetched
        .access
        .as_ref()
        .ok_or_else(|| "transaction has no signature access data".to_string())?;
    let rel_index = signature_index
        .checked_sub(access.signatures_base_ordinal())
        .ok_or_else(|| "signature index precedes surgical signature slice".to_string())?;
    let start = rel_index
        .checked_mul(SIGNATURE_BYTES as usize)
        .ok_or_else(|| "signature offset overflow".to_string())?;
    let end = start
        .checked_add(usize::from(row.signature_count) * SIGNATURE_BYTES as usize)
        .ok_or_else(|| "signature end overflow".to_string())?;
    access
        .signatures()
        .get(start..end)
        .ok_or_else(|| "transaction signature window is incomplete".to_string())
}

fn stream_transaction_signatures(
    w: &mut JsonByteWriter,
    fetched: &FetchedHotBlock,
    row: &ArchiveV2HotTxRow,
    signature_index: &mut usize,
) -> std::result::Result<(), String> {
    let access = fetched
        .access
        .as_ref()
        .ok_or_else(|| "streamed transaction signatures require block access".to_string())?;
    let start = signature_index
        .checked_mul(SIGNATURE_BYTES as usize)
        .ok_or_else(|| "signature byte offset overflow".to_string())?;
    let count = usize::from(row.signature_count);
    let byte_len = count
        .checked_mul(SIGNATURE_BYTES as usize)
        .ok_or_else(|| "signature byte count overflow".to_string())?;
    let end = start
        .checked_add(byte_len)
        .ok_or_else(|| "signature byte end overflow".to_string())?;
    let signatures = access
        .signatures()
        .get(start..end)
        .ok_or_else(|| "signature sidecar ended before transaction signatures".to_string())?;

    w.raw(b"[");
    for (index, signature) in signatures
        .chunks_exact(SIGNATURE_BYTES as usize)
        .enumerate()
    {
        if index > 0 {
            w.raw(b",");
        }
        w.base58_64(signature.try_into().expect("checked signature len"));
    }
    w.raw(b"]");
    *signature_index = signature_index
        .checked_add(count)
        .ok_or_else(|| "signature index overflow".to_string())?;
    Ok(())
}

fn stream_account_key_objects_value(
    resolver: &mut Resolver<'_>,
    w: &mut JsonByteWriter,
    header: blockzilla_compact::CompactMessageHeader,
    keys: &[CompactPubkey],
    program_id_indices: &[u8],
    loaded_writable_addresses: &[CompactPubkey],
    loaded_readonly_addresses: &[CompactPubkey],
) -> std::result::Result<(), String> {
    let required_signatures = header.num_required_signatures as usize;
    let readonly_signed = header.num_readonly_signed_accounts as usize;
    let readonly_unsigned = header.num_readonly_unsigned_accounts as usize;
    let signed_writable = required_signatures.saturating_sub(readonly_signed);
    let unsigned_writable_end = keys.len().saturating_sub(readonly_unsigned);

    w.raw(b"[");
    let mut first = true;
    for (index, key) in keys.iter().enumerate() {
        let signer = index < required_signatures;
        let header_writable = if signer {
            index < signed_writable
        } else {
            index < unsigned_writable_end
        };
        let writable = header_writable
            && (program_id_indices.is_empty()
                || u8::try_from(index)
                    .ok()
                    .is_none_or(|index| !program_id_indices.contains(&index)));
        stream_account_key_object(w, resolver, *key, signer, true, writable, &mut first)?;
    }
    for key in loaded_writable_addresses {
        stream_account_key_object(w, resolver, *key, false, false, true, &mut first)?;
    }
    for key in loaded_readonly_addresses {
        stream_account_key_object(w, resolver, *key, false, false, false, &mut first)?;
    }
    w.raw(b"]");
    Ok(())
}

#[inline]
fn stream_account_key_object(
    w: &mut JsonByteWriter,
    resolver: &mut Resolver<'_>,
    key: CompactPubkey,
    signer: bool,
    is_transaction: bool,
    writable: bool,
    first: &mut bool,
) -> std::result::Result<(), String> {
    let was_first = *first;
    *first = false;
    let mut raw_buf = [0u8; five8::BASE58_ENCODED_32_MAX_LEN + 2];
    let quoted = resolver.resolve_pubkey_quoted(key, &mut raw_buf)?;
    let writable = writable && !is_reserved_readonly_account_bytes(&quoted[1..quoted.len() - 1]);
    let suffix: &[u8] = match (signer, is_transaction, writable) {
        (true, true, true) => br#","signer":true,"source":"transaction","writable":true}"#,
        (true, true, false) => br#","signer":true,"source":"transaction","writable":false}"#,
        (false, true, true) => br#","signer":false,"source":"transaction","writable":true}"#,
        (false, true, false) => br#","signer":false,"source":"transaction","writable":false}"#,
        (false, false, true) => br#","signer":false,"source":"lookupTable","writable":true}"#,
        (false, false, false) => br#","signer":false,"source":"lookupTable","writable":false}"#,
        (true, false, true) => br#","signer":true,"source":"lookupTable","writable":true}"#,
        (true, false, false) => br#","signer":true,"source":"lookupTable","writable":false}"#,
    };
    w.with_buf(|buf| {
        buf.reserve(quoted.len() + suffix.len() + 12);
        if !was_first {
            buf.push(b',');
        }
        buf.extend_from_slice(b"{\"pubkey\":");
        buf.extend_from_slice(quoted);
        buf.extend_from_slice(suffix);
    });
    Ok(())
}

#[cfg(test)]
fn transaction_config_value(config: &CompactTransactionConfig) -> Value {
    json!({ "computeUnitLimit": config.compute_unit_limit, "heapSize": config.heap_size,
        "loadedAccountsDataSizeLimit": config.loaded_accounts_data_size_limit,
        "priorityFee": config.priority_fee })
}

fn stream_transaction_config_value(w: &mut JsonByteWriter, config: &CompactTransactionConfig) {
    w.raw(b"{\"computeUnitLimit\":");
    w.option_u64(config.compute_unit_limit.map(u64::from));
    w.raw(b",\"heapSize\":");
    w.option_u64(config.heap_size.map(u64::from));
    w.raw(b",\"loadedAccountsDataSizeLimit\":");
    w.option_u64(config.loaded_accounts_data_size_limit.map(u64::from));
    w.raw(b",\"priorityFee\":");
    w.option_u64(config.priority_fee);
    w.raw(b"}");
}

fn stream_reward_partitions(
    w: &mut JsonByteWriter,
    rewards: Option<&blockzilla_archive_v2::ArchiveV2HotRewards>,
) {
    w.raw(b",\"numRewardPartitions\":");
    w.option_u64(rewards.and_then(|rewards| rewards.num_partitions));
}

fn stream_message_value(
    w: &mut JsonByteWriter,
    resolver: &mut Resolver<'_>,
    message: &ArchiveV2HotMessagePayload,
    account_objects: bool,
    ix_scratch: &mut Vec<u8>,
) -> std::result::Result<(), String> {
    match message {
        ArchiveV2HotMessagePayload::Legacy(message) => stream_message_fields_value(
            w,
            resolver,
            message.header,
            &message.account_keys,
            &message.recent_blockhash,
            &message.instructions,
            None,
            account_objects,
            None,
            ix_scratch,
        ),
        ArchiveV2HotMessagePayload::V0(message) => stream_message_fields_value(
            w,
            resolver,
            message.header,
            &message.account_keys,
            &message.recent_blockhash,
            &message.instructions,
            Some(&message.address_table_lookups),
            account_objects,
            None,
            ix_scratch,
        ),
        ArchiveV2HotMessagePayload::V1(message) => stream_message_fields_value(
            w,
            resolver,
            message.header,
            &message.account_keys,
            &message.recent_blockhash,
            &message.instructions,
            None,
            account_objects,
            Some(&message.config),
            ix_scratch,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn stream_message_fields_value(
    w: &mut JsonByteWriter,
    resolver: &mut Resolver<'_>,
    header: blockzilla_compact::CompactMessageHeader,
    account_keys: &[CompactPubkey],
    recent_blockhash: &OwnedCompactRecentBlockhash,
    instructions: &[blockzilla_archive_v2::ArchiveV2HotInstruction],
    address_table_lookups: Option<&[OwnedCompactAddressTableLookup]>,
    account_objects: bool,
    transaction_config: Option<&CompactTransactionConfig>,
    ix_scratch: &mut Vec<u8>,
) -> std::result::Result<(), String> {
    w.raw(b"{\"accountKeys\":");
    if account_objects {
        stream_account_key_objects_value(resolver, w, header, account_keys, &[], &[], &[])?;
    } else {
        stream_compact_pubkey_array_value(w, resolver, account_keys)?;
    }
    w.raw(b",\"instructions\":");
    stream_instruction_array_value(w, resolver, instructions, ix_scratch)?;
    w.raw(b",\"recentBlockhash\":");
    stream_resolved_recent_blockhash_value(w, resolver, recent_blockhash)?;
    w.raw(b",\"header\":{\"numRequiredSignatures\":");
    w.u64(u64::from(header.num_required_signatures));
    w.raw(b",\"numReadonlySignedAccounts\":");
    w.u64(u64::from(header.num_readonly_signed_accounts));
    w.raw(b",\"numReadonlyUnsignedAccounts\":");
    w.u64(u64::from(header.num_readonly_unsigned_accounts));
    w.raw(b"}");
    if let Some(lookups) = address_table_lookups {
        w.raw(b",\"addressTableLookups\":");
        stream_address_table_lookups_value(w, resolver, lookups)?;
    }
    if let Some(config) = transaction_config {
        w.raw(b",\"transactionConfig\":");
        stream_transaction_config_value(w, config);
    }
    w.raw(b"}");
    Ok(())
}

fn stream_message_scratch_value(
    w: &mut JsonByteWriter,
    resolver: &mut Resolver<'_>,
    msg: &crate::wire_decode::MessageScratch<'_>,
    account_objects: bool,
    ix_scratch: &mut Vec<u8>,
) -> std::result::Result<(), String> {
    w.raw(b"{\"accountKeys\":");
    if account_objects {
        stream_account_key_objects_value(
            resolver,
            w,
            msg.header,
            &msg.account_keys,
            &[],
            &[],
            &[],
        )?;
    } else {
        stream_compact_pubkey_array_value(w, resolver, &msg.account_keys)?;
    }
    w.raw(b",\"instructions\":[");
    for (index, instruction) in msg.instructions.iter().enumerate() {
        if index > 0 {
            w.raw(b",");
        }
        w.raw(b"{\"programIdIndex\":");
        w.u64(u64::from(instruction.program_id_index));
        w.raw(b",\"accounts\":");
        w.u8_array(instruction.accounts);
        w.raw(b",\"data\":");
        stream_scratch_instruction_data_base58(
            w,
            &instruction.data,
            &msg.lockouts,
            resolver,
            ix_scratch,
        )?;
        w.raw(b",\"stackHeight\":1}");
    }
    w.raw(b"],\"recentBlockhash\":");
    stream_resolved_recent_blockhash_value(w, resolver, &msg.recent_blockhash)?;
    w.raw(b",\"header\":{\"numRequiredSignatures\":");
    w.u64(u64::from(msg.header.num_required_signatures));
    w.raw(b",\"numReadonlySignedAccounts\":");
    w.u64(u64::from(msg.header.num_readonly_signed_accounts));
    w.raw(b",\"numReadonlyUnsignedAccounts\":");
    w.u64(u64::from(msg.header.num_readonly_unsigned_accounts));
    w.raw(b"}");
    if msg.kind == crate::wire_decode::MessageKind::V0 {
        w.raw(b",\"addressTableLookups\":[");
        for (index, lookup) in msg.lookups.iter().enumerate() {
            if index > 0 {
                w.raw(b",");
            }
            w.raw(b"{\"accountKey\":");
            stream_resolved_pubkey_value(w, resolver, lookup.account_key)?;
            w.raw(b",\"writableIndexes\":");
            w.u8_array(lookup.writable_indexes);
            w.raw(b",\"readonlyIndexes\":");
            w.u8_array(lookup.readonly_indexes);
            w.raw(b"}");
        }
        w.raw(b"]");
    }
    if let Some(config) = &msg.config {
        w.raw(b",\"transactionConfig\":");
        stream_transaction_config_value(w, config);
    }
    w.raw(b"}");
    Ok(())
}

fn stream_compact_pubkey_array_value(
    w: &mut JsonByteWriter,
    resolver: &mut Resolver<'_>,
    keys: &[CompactPubkey],
) -> std::result::Result<(), String> {
    w.raw(b"[");
    for (index, key) in keys.iter().enumerate() {
        if index > 0 {
            w.raw(b",");
        }
        stream_resolved_pubkey_value(w, resolver, *key)?;
    }
    w.raw(b"]");
    Ok(())
}

fn stream_address_table_lookups_value(
    w: &mut JsonByteWriter,
    resolver: &mut Resolver<'_>,
    lookups: &[OwnedCompactAddressTableLookup],
) -> std::result::Result<(), String> {
    w.raw(b"[");
    for (index, lookup) in lookups.iter().enumerate() {
        if index > 0 {
            w.raw(b",");
        }
        w.raw(b"{\"accountKey\":");
        stream_resolved_pubkey_value(w, resolver, lookup.account_key)?;
        w.raw(b",\"writableIndexes\":");
        w.u8_array(&lookup.writable_indexes);
        w.raw(b",\"readonlyIndexes\":");
        w.u8_array(&lookup.readonly_indexes);
        w.raw(b"}");
    }
    w.raw(b"]");
    Ok(())
}

fn stream_instruction_array_value(
    w: &mut JsonByteWriter,
    resolver: &Resolver<'_>,
    instructions: &[blockzilla_archive_v2::ArchiveV2HotInstruction],
    ix_scratch: &mut Vec<u8>,
) -> std::result::Result<(), String> {
    w.raw(b"[");
    for (index, instruction) in instructions.iter().enumerate() {
        if index > 0 {
            w.raw(b",");
        }
        w.raw(b"{\"programIdIndex\":");
        w.u64(u64::from(instruction.program_id_index));
        w.raw(b",\"accounts\":");
        w.u8_array(&instruction.accounts);
        w.raw(b",\"data\":");
        stream_instruction_data_base58(w, &instruction.data, Some(resolver), ix_scratch)?;
        w.raw(b",\"stackHeight\":1}");
    }
    w.raw(b"]");
    Ok(())
}

fn stream_metadata_value(
    w: &mut JsonByteWriter,
    resolver: &mut Resolver<'_>,
    meta: Option<&CompactMetaV1>,
    include_rewards: bool,
) -> std::result::Result<(), String> {
    let Some(meta) = meta else {
        w.raw(b"null");
        return Ok(());
    };

    let decoded_err = meta.err.as_ref();

    w.raw(b"{\"err\":");
    stream_optional_transaction_error(w, decoded_err)?;
    w.raw(b",\"status\":");
    stream_transaction_status(w, decoded_err)?;
    w.raw(b",\"fee\":");
    w.u64(meta.fee);
    w.raw(b",\"preBalances\":");
    w.u64_array(&meta.pre_balances);
    w.raw(b",\"postBalances\":");
    w.u64_array(&meta.post_balances);
    w.raw(b",\"preTokenBalances\":");
    stream_token_balances_value(w, resolver, &meta.pre_token_balances, false)?;
    w.raw(b",\"postTokenBalances\":");
    stream_token_balances_value(w, resolver, &meta.post_token_balances, false)?;
    w.raw(b",\"logMessages\":");
    stream_log_messages_value(w, resolver, meta.logs.as_ref())?;
    w.raw(b",\"innerInstructions\":");
    stream_inner_instructions_value(w, meta.inner_instructions.as_deref());
    w.raw(b",\"loadedAddresses\":{\"writable\":");
    stream_compact_pubkey_array_value(w, resolver, &meta.loaded_writable_addresses)?;
    w.raw(b",\"readonly\":");
    stream_compact_pubkey_array_value(w, resolver, &meta.loaded_readonly_addresses)?;
    w.raw(b"}");
    if let Some(return_data) = &meta.return_data {
        w.raw(b",\"returnData\":");
        stream_return_data_value(w, resolver, return_data.program_id, &return_data.data)?;
    }
    w.raw(b",\"rewards\":");
    if include_rewards {
        stream_compact_rewards_value(w, resolver, &meta.rewards)?;
    } else {
        w.raw(b"null");
    }
    if let Some(value) = meta.compute_units_consumed {
        w.raw(b",\"computeUnitsConsumed\":");
        w.u64(value);
    }
    if let Some(value) = meta.cost_units {
        w.raw(b",\"costUnits\":");
        w.u64(value);
    }
    w.raw(b"}");
    Ok(())
}

fn stream_metadata_scratch_value(
    w: &mut JsonByteWriter,
    resolver: &mut Resolver<'_>,
    meta: &crate::wire_decode::MetaScratch<'_>,
    include_rewards: bool,
) -> std::result::Result<(), String> {
    let decoded_err = meta.err.as_ref();

    w.raw(b"{\"err\":");
    stream_optional_transaction_error(w, decoded_err)?;
    w.raw(b",\"status\":");
    stream_transaction_status(w, decoded_err)?;
    w.raw(b",\"fee\":");
    w.u64(meta.fee);
    w.raw(b",\"preBalances\":");
    w.u64_array(&meta.pre_balances);
    w.raw(b",\"postBalances\":");
    w.u64_array(&meta.post_balances);
    w.raw(b",\"preTokenBalances\":");
    stream_token_balances_value(w, resolver, &meta.pre_token_balances, false)?;
    w.raw(b",\"postTokenBalances\":");
    stream_token_balances_value(w, resolver, &meta.post_token_balances, false)?;
    w.raw(b",\"logMessages\":");
    stream_log_messages_value(w, resolver, meta.has_logs.then_some(&meta.logs))?;
    w.raw(b",\"innerInstructions\":");
    if !meta.has_inner_instructions {
        w.raw(b"null");
    } else {
        w.raw(b"[");
        for (index, group) in meta.inner_groups.iter().enumerate() {
            if index > 0 {
                w.raw(b",");
            }
            w.raw(b"{\"index\":");
            w.u64(u64::from(group.index));
            w.raw(b",\"instructions\":[");
            let start = group.ix_start as usize;
            let end = start + group.ix_len as usize;
            for (ix_idx, ix) in meta.inner_ixs[start..end].iter().enumerate() {
                if ix_idx > 0 {
                    w.raw(b",");
                }
                w.raw(b"{\"programIdIndex\":");
                w.u64(u64::from(ix.program_id_index));
                w.raw(b",\"accounts\":");
                w.u8_array(ix.accounts);
                w.raw(b",\"data\":");
                w.quoted_base58_bytes(meta.inner_ix_data(ix));
                w.raw(b",\"stackHeight\":");
                w.option_u64(ix.stack_height.map(u64::from));
                w.raw(b"}");
            }
            w.raw(b"]}");
        }
        w.raw(b"]");
    }
    w.raw(b",\"loadedAddresses\":{\"writable\":");
    stream_compact_pubkey_array_value(w, resolver, &meta.loaded_writable_addresses)?;
    w.raw(b",\"readonly\":");
    stream_compact_pubkey_array_value(w, resolver, &meta.loaded_readonly_addresses)?;
    w.raw(b"}");
    if let Some((program_id, data)) = meta.return_data {
        w.raw(b",\"returnData\":");
        stream_return_data_value(w, resolver, program_id, data)?;
    }
    w.raw(b",\"rewards\":");
    if include_rewards {
        stream_compact_rewards_value(w, resolver, &meta.rewards)?;
    } else {
        w.raw(b"null");
    }
    if let Some(value) = meta.compute_units_consumed {
        w.raw(b",\"computeUnitsConsumed\":");
        w.u64(value);
    }
    if let Some(value) = meta.cost_units {
        w.raw(b",\"costUnits\":");
        w.u64(value);
    }
    w.raw(b"}");
    Ok(())
}

fn stream_return_data_value(
    w: &mut JsonByteWriter,
    resolver: &mut Resolver<'_>,
    program_id: CompactPubkey,
    data: &[u8],
) -> std::result::Result<(), String> {
    w.raw(b"{\"programId\":");
    stream_resolved_pubkey_value(w, resolver, program_id)?;
    w.raw(b",\"data\":[\"");
    w.base64_bytes(data)
        .map_err(|err| format!("encode returnData base64: {err}"))?;
    w.raw(br#"","base64"]}"#);
    Ok(())
}

fn stream_token_balances_value(
    w: &mut JsonByteWriter,
    resolver: &mut Resolver<'_>,
    balances: &[blockzilla_compact::CompactTokenBalance],
    ui_amount_null: bool,
) -> std::result::Result<(), String> {
    w.raw(b"[");
    for (index, balance) in balances.iter().enumerate() {
        if index > 0 {
            w.raw(b",");
        }
        stream_token_balance_value(w, resolver, balance, ui_amount_null)?;
    }
    w.raw(b"]");
    Ok(())
}

fn stream_token_balance_value(
    w: &mut JsonByteWriter,
    resolver: &mut Resolver<'_>,
    balance: &blockzilla_compact::CompactTokenBalance,
    ui_amount_null: bool,
) -> std::result::Result<(), String> {
    w.raw(b"{\"accountIndex\":");
    w.u64(u64::from(balance.account_index));
    if let Some(mint) = balance.mint {
        w.raw(b",\"mint\":");
        stream_resolved_pubkey_value(w, resolver, mint)?;
    }
    if let Some(owner) = balance.owner {
        w.raw(b",\"owner\":");
        stream_resolved_pubkey_value(w, resolver, owner)?;
    }
    if let Some(program_id) = balance.program_id {
        w.raw(b",\"programId\":");
        stream_resolved_pubkey_value(w, resolver, program_id)?;
    }
    w.raw(b",\"uiTokenAmount\":");
    stream_ui_token_amount_value(w, balance.amount, balance.decimals, ui_amount_null)?;
    w.raw(b"}");
    Ok(())
}

fn stream_ui_token_amount_value(
    w: &mut JsonByteWriter,
    amount: u64,
    decimals: u8,
    _ui_amount_null: bool,
) -> std::result::Result<(), String> {
    let mut buffer = itoa::Buffer::new();
    let digits = buffer.format(amount).as_bytes();
    w.raw(b"{\"amount\":\"");
    w.raw(digits);
    w.raw(b"\",\"decimals\":");
    w.u64(u64::from(decimals));
    w.raw(b",\"uiAmount\":");
    if amount == 0 {
        w.raw(b"null");
    } else {
        w.json(&ui_amount_number(amount, decimals))?;
    }
    w.raw(b",\"uiAmountString\":");
    w.quoted_ui_amount(digits, decimals);
    w.raw(b"}");
    Ok(())
}

fn stream_log_messages_value(
    w: &mut JsonByteWriter,
    resolver: &mut Resolver<'_>,
    logs: Option<&CompactLogStream>,
) -> std::result::Result<(), String> {
    let Some(logs) = logs else {
        w.raw(b"null");
        return Ok(());
    };
    if logs.events.is_empty() {
        w.raw(b"[]");
        return Ok(());
    }
    let mark = w.mark();
    w.raw(b"[");
    let st = &logs.strings;
    let dt = &logs.data;
    let mut raw_b58 = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
    let mut checked_nested_pubkeys = false;

    macro_rules! resolve_pk {
        ($key:expr) => {
            match resolver.resolve_log_pubkey_bytes($key, &mut raw_b58) {
                Ok(pk) => pk,
                Err(()) => {
                    w.rollback(mark);
                    return Err("unresolved log pubkey reference".to_string());
                }
            }
        };
    }

    macro_rules! ensure_nested_pubkeys {
        () => {
            if !checked_nested_pubkeys {
                if logs
                    .try_for_each_pubkey(|key| key.resolve(&*resolver).ok_or(()).map(|_| ()))
                    .is_err()
                {
                    w.rollback(mark);
                    return Err("unresolved nested log pubkey reference".to_string());
                }
                checked_nested_pubkeys = true;
            }
        };
    }

    for (index, event) in logs.events.iter().enumerate() {
        if index > 0 {
            w.raw(b",");
        }
        match event {
            LogEvent::Invoke { program, depth } => {
                let pk = resolve_pk!(*program);
                let depth = *depth;
                w.with_buf(|buf| {
                    buf.reserve(pk.len() + 24);
                    buf.extend_from_slice(b"\"Program ");
                    buf.extend_from_slice(pk);
                    buf.extend_from_slice(b" invoke [");
                    if depth < 10 {
                        buf.push(b'0' + depth);
                    } else {
                        let mut it = itoa::Buffer::new();
                        buf.extend_from_slice(it.format(depth).as_bytes());
                    }
                    buf.extend_from_slice(b"]\"");
                });
            }
            LogEvent::BpfInvoke { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Call BPF program ");
                w.raw(pk);
                w.raw(b"\"");
            }
            LogEvent::Consumed {
                program,
                used,
                limit,
            } => {
                let pk = resolve_pk!(*program);
                let used = *used;
                let limit = *limit;
                w.with_buf(|buf| {
                    buf.reserve(pk.len() + 64);
                    let mut it = itoa::Buffer::new();
                    buf.extend_from_slice(b"\"Program ");
                    buf.extend_from_slice(pk);
                    buf.extend_from_slice(b" consumed ");
                    buf.extend_from_slice(it.format(used).as_bytes());
                    buf.extend_from_slice(b" of ");
                    buf.extend_from_slice(it.format(limit).as_bytes());
                    buf.extend_from_slice(b" compute units\"");
                });
            }
            LogEvent::BpfConsumed { used, limit } => {
                w.raw(b"\"BPF program consumed ");
                w.u64(u64::from(*used));
                w.raw(b" of ");
                w.u64(u64::from(*limit));
                w.raw(b" units\"");
            }
            LogEvent::Success { program } => {
                let pk = resolve_pk!(*program);
                w.with_buf(|buf| {
                    buf.reserve(pk.len() + 20);
                    buf.extend_from_slice(b"\"Program ");
                    buf.extend_from_slice(pk);
                    buf.extend_from_slice(b" success\"");
                });
            }
            LogEvent::BpfSuccess { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"BPF program ");
                w.raw(pk);
                w.raw(b" success\"");
            }
            LogEvent::Failure { program, reason } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" failed: ");
                w.write_json_escaped_inner(st.resolve(*reason));
                w.raw(b"\"");
            }
            LogEvent::BpfFailure { program, reason } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"BPF program ");
                w.raw(pk);
                w.raw(b" failed ");
                w.write_json_escaped_inner(st.resolve(*reason));
                w.raw(b"\"");
            }
            LogEvent::FailureCustomProgramError { program, code } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" failed: custom program error: 0x");
                w.hex_u32(*code);
                w.raw(b"\"");
            }
            LogEvent::BpfFailureCustomProgramError { program, code } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"BPF program ");
                w.raw(pk);
                w.raw(b" failed custom program error: 0x");
                w.hex_u32(*code);
                w.raw(b"\"");
            }
            LogEvent::FailureInvalidAccountData { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" failed: invalid account data for instruction\"");
            }
            LogEvent::BpfFailureInvalidAccountData { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"BPF program ");
                w.raw(pk);
                w.raw(b" failed invalid account data for instruction\"");
            }
            LogEvent::FailureInvalidProgramArgument { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" failed: invalid program argument\"");
            }
            LogEvent::BpfFailureInvalidProgramArgument { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"BPF program ");
                w.raw(pk);
                w.raw(b" failed invalid program argument\"");
            }
            LogEvent::FailedToComplete { reason } => {
                w.raw(b"\"Program failed to complete: ");
                w.write_json_escaped_inner(st.resolve(*reason));
                w.raw(b"\"");
            }
            LogEvent::LogTruncated => w.raw(br#""Log truncated""#),
            LogEvent::StakeMergingAccounts => w.raw(br#""Merging stake accounts""#),
            LogEvent::LoaderUpgradedProgram { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Upgraded program ");
                w.raw(pk);
                w.raw(b"\"");
            }
            LogEvent::LoaderFinalizedAccount { account } => {
                let pk = resolve_pk!(*account);
                w.raw(b"\"Finalized account ");
                w.raw(pk);
                w.raw(b"\"");
            }
            LogEvent::ProgramLog(log) => match log {
                ProgramLog::Empty => w.raw(br#""Program log:""#),
                ProgramLog::Token(t) => {
                    let s = t.as_str();
                    if s.is_empty() {
                        w.raw(br#""Program log:""#);
                    } else {
                        w.raw(b"\"Program log: ");
                        w.write_json_escaped_inner(s);
                        w.raw(b"\"");
                    }
                }
                ProgramLog::Ata(t) => {
                    let s = t.as_str();
                    if s.is_empty() {
                        w.raw(br#""Program log:""#);
                    } else {
                        w.raw(b"\"Program log: ");
                        w.write_json_escaped_inner(s);
                        w.raw(b"\"");
                    }
                }
                ProgramLog::AnchorInstruction { name } => {
                    w.raw(b"\"Program log: Instruction: ");
                    w.write_json_escaped_inner(st.resolve(*name));
                    w.raw(b"\"");
                }
                ProgramLog::Unknown(id) => {
                    let s = st.resolve(*id);
                    if s.is_empty() {
                        w.raw(br#""Program log:""#);
                    } else {
                        w.raw(b"\"Program log: ");
                        w.write_json_escaped_inner(s);
                        w.raw(b"\"");
                    }
                }
                other => {
                    ensure_nested_pubkeys!();
                    let mut scratch = std::mem::take(&mut resolver.log_buf);
                    scratch.clear();
                    write_program_log_with_resolver(other, &*resolver, st, &mut scratch);
                    if scratch.is_empty() {
                        w.raw(br#""Program log:""#);
                    } else {
                        w.raw(b"\"Program log: ");
                        w.write_json_escaped_inner(&scratch);
                        w.raw(b"\"");
                    }
                    resolver.log_buf = scratch;
                }
            },
            LogEvent::ProgramLogError { msg } => {
                w.raw(b"\"Program log: Error: ");
                w.write_json_escaped_inner(st.resolve(*msg));
                w.raw(b"\"");
            }
            LogEvent::ProgramIdLog { program, log } => match log {
                ProgramLog::Empty => {
                    let pk = resolve_pk!(*program);
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    w.raw(b" log:\"");
                }
                ProgramLog::Token(t) => {
                    let pk = resolve_pk!(*program);
                    let s = t.as_str();
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    if s.is_empty() {
                        w.raw(b" log:\"");
                    } else {
                        w.raw(b" log: ");
                        w.write_json_escaped_inner(s);
                        w.raw(b"\"");
                    }
                }
                ProgramLog::Ata(t) => {
                    let pk = resolve_pk!(*program);
                    let s = t.as_str();
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    if s.is_empty() {
                        w.raw(b" log:\"");
                    } else {
                        w.raw(b" log: ");
                        w.write_json_escaped_inner(s);
                        w.raw(b"\"");
                    }
                }
                ProgramLog::AnchorInstruction { name } => {
                    let pk = resolve_pk!(*program);
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    w.raw(b" log: Instruction: ");
                    w.write_json_escaped_inner(st.resolve(*name));
                    w.raw(b"\"");
                }
                ProgramLog::Unknown(id) => {
                    let pk = resolve_pk!(*program);
                    let s = st.resolve(*id);
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    if s.is_empty() {
                        w.raw(b" log:\"");
                    } else {
                        w.raw(b" log: ");
                        w.write_json_escaped_inner(s);
                        w.raw(b"\"");
                    }
                }
                other => {
                    ensure_nested_pubkeys!();
                    let mut scratch = std::mem::take(&mut resolver.log_buf);
                    scratch.clear();
                    write_program_log_with_resolver(other, &*resolver, st, &mut scratch);
                    let pk = match resolver.resolve_log_pubkey_bytes(*program, &mut raw_b58) {
                        Ok(pk) => pk,
                        Err(()) => {
                            resolver.log_buf = scratch;
                            w.rollback(mark);
                            w.raw(b"[]");
                            return Ok(());
                        }
                    };
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    if scratch.is_empty() {
                        w.raw(b" log:\"");
                    } else {
                        w.raw(b" log: ");
                        w.write_json_escaped_inner(&scratch);
                        w.raw(b"\"");
                    }
                    resolver.log_buf = scratch;
                }
            },
            LogEvent::ProgramPlainLog(log) => match log {
                ProgramLog::Empty => w.raw(b"\"\""),
                ProgramLog::Token(t) => w.fast_json_str(t.as_str()),
                ProgramLog::Ata(t) => w.fast_json_str(t.as_str()),
                ProgramLog::AnchorInstruction { name } => {
                    w.raw(b"\"Instruction: ");
                    w.write_json_escaped_inner(st.resolve(*name));
                    w.raw(b"\"");
                }
                ProgramLog::Unknown(id) => w.fast_json_str(st.resolve(*id)),
                other => {
                    ensure_nested_pubkeys!();
                    let mut scratch = std::mem::take(&mut resolver.log_buf);
                    scratch.clear();
                    write_program_log_with_resolver(other, &*resolver, st, &mut scratch);
                    w.fast_json_str(&scratch);
                    resolver.log_buf = scratch;
                }
            },
            LogEvent::ProgramAccountNotWritable => w.raw(br#""Program account not writeable""#),
            LogEvent::ProgramNotUpgradeable => w.raw(br#""Program not upgradeable""#),
            LogEvent::ProgramAndProgramDataAccountMismatch => {
                w.raw(br#""Program and ProgramData account mismatch""#)
            }
            LogEvent::ProgramWasExtendedInThisBlockAlready => {
                w.raw(br#""Program was extended in this block already""#)
            }
            LogEvent::CustomProgramError { code } => {
                w.raw(b"\"custom program error: 0x");
                w.hex_u32(*code);
                w.raw(b"\"");
            }
            LogEvent::Return { program, data } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Program return: ");
                w.raw(pk);
                w.raw(b" ");
                for (ci, chunk) in dt.chunks(*data).enumerate() {
                    if ci > 0 {
                        w.raw(b" ");
                    }
                    w.base64_bytes(chunk)?;
                }
                w.raw(b"\"");
            }
            LogEvent::Data { data } => {
                w.raw(b"\"Program data: ");
                for (ci, chunk) in dt.chunks(*data).enumerate() {
                    if ci > 0 {
                        w.raw(b" ");
                    }
                    w.base64_bytes(chunk)?;
                }
                w.raw(b"\"");
            }
            LogEvent::Consumption { units } => {
                w.raw(b"\"Program consumption: ");
                w.u64(u64::from(*units));
                w.raw(b" units remaining\"");
            }
            LogEvent::CbRequestUnits { units } => {
                w.raw(b"\"Program ComputeBudget111111111111111111111111111111 request units ");
                w.u64(u64::from(*units));
                w.raw(b"\"");
            }
            LogEvent::ProgramNotDeployed { program } => {
                if let Some(program) = program {
                    let pk = resolve_pk!(*program);
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    w.raw(b" is not deployed\"");
                } else {
                    w.raw(br#""Program is not deployed""#);
                }
            }
            LogEvent::ProgramNotCached { program } => {
                if let Some(program) = program {
                    let pk = resolve_pk!(*program);
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    w.raw(b" is not cached\"");
                } else {
                    w.raw(br#""Program is not cached""#);
                }
            }
            LogEvent::UnknownProgram { program } => {
                w.raw(b"\"Unknown program ");
                w.write_json_escaped_inner(st.resolve(*program));
                w.raw(b"\"");
            }
            LogEvent::UnknownAccount { account } => {
                w.raw(b"\"Instruction references an unknown account ");
                w.write_json_escaped_inner(st.resolve(*account));
                w.raw(b"\"");
            }
            LogEvent::VerifyEd25519 => w.raw(br#""VerifyEd25519""#),
            LogEvent::VerifySecp256k1 => w.raw(br#""VerifySecp256k1""#),
            LogEvent::RuntimeWritablePrivilegeEscalated { account } => {
                let pk = resolve_pk!(*account);
                w.raw(b"\"");
                w.raw(pk);
                w.raw(b"'s writable privilege escalated\"");
            }
            LogEvent::RuntimeSignerPrivilegeEscalated { account } => {
                let pk = resolve_pk!(*account);
                w.raw(b"\"");
                w.raw(pk);
                w.raw(b"'s signer privilege escalated\"");
            }
            LogEvent::RuntimeAccountOwnerBalanceVerificationFailed { account } => {
                let pk = resolve_pk!(*account);
                w.raw(b"\"failed to verify account ");
                w.raw(pk);
                w.raw(b" instruction spent from the balance of an account it does not own\"");
            }
            LogEvent::CloseContextState => w.raw(br#""CloseContextState""#),
            LogEvent::Plain { text } | LogEvent::Unparsed { text } => {
                w.fast_json_str(st.resolve(*text));
            }
            LogEvent::ProgramIdMismatch => w.raw(br#""Program id mismatch""#),
            LogEvent::System(system_log) => {
                ensure_nested_pubkeys!();
                let mut scratch = std::mem::take(&mut resolver.log_buf);
                scratch.clear();
                system_log.write_to(st, &*resolver, &mut scratch);
                w.fast_json_str(&scratch);
                resolver.log_buf = scratch;
            }
        }
        // Archived logs already carry the exact runtime `Log truncated` marker.
        // Re-applying Solana's 10 KB limit here counts `"Log truncated"`'s 13
        // bytes and replaces trailing lines with a second `"Log truncated"`.
    }
    w.raw(b"]");
    Ok(())
}

#[cfg(test)]
fn fill_logs_scratch_with_resolver(resolver: &mut Resolver<'_>, logs: &CompactLogStream) -> bool {
    use std::fmt::Write as _;

    resolver.log_buf.clear();
    resolver.log_spans.clear();
    // `X1`: validate all string/data table indices (including nested events) BEFORE rendering
    // so corrupted log table indices never trigger a release-build panic-abort!
    if logs.validate_tables().is_err() {
        return false;
    }
    if logs
        .try_for_each_pubkey(|key| key.resolve(&*resolver).ok_or(()).map(|_| ()))
        .is_err()
    {
        return false;
    }
    let st = &logs.strings;
    let dt = &logs.data;
    let mut raw_b58 = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];

    for event in &logs.events {
        let start = resolver.log_buf.len();
        match event {
            LogEvent::Invoke { program, depth } => {
                let Ok(pk) = resolver.resolve_pubkey_str(*program, &mut raw_b58) else {
                    return false;
                };
                let _ = write!(&mut resolver.log_buf, "Program {pk} invoke [{depth}]");
            }
            LogEvent::BpfInvoke { program } => {
                let Ok(pk) = resolver.resolve_pubkey_str(*program, &mut raw_b58) else {
                    return false;
                };
                let _ = write!(&mut resolver.log_buf, "Call BPF program {pk}");
            }
            LogEvent::Consumed {
                program,
                used,
                limit,
            } => {
                let Ok(pk) = resolver.resolve_pubkey_str(*program, &mut raw_b58) else {
                    return false;
                };
                let _ = write!(
                    &mut resolver.log_buf,
                    "Program {pk} consumed {used} of {limit} compute units"
                );
            }
            LogEvent::BpfConsumed { used, limit } => {
                let _ = write!(
                    &mut resolver.log_buf,
                    "BPF program consumed {used} of {limit} units"
                );
            }
            LogEvent::Success { program } => {
                let Ok(pk) = resolver.resolve_pubkey_str(*program, &mut raw_b58) else {
                    return false;
                };
                let _ = write!(&mut resolver.log_buf, "Program {pk} success");
            }
            LogEvent::BpfSuccess { program } => {
                let Ok(pk) = resolver.resolve_pubkey_str(*program, &mut raw_b58) else {
                    return false;
                };
                let _ = write!(&mut resolver.log_buf, "BPF program {pk} success");
            }
            LogEvent::Failure { program, reason } => {
                let reason = st.resolve(*reason);
                let Ok(pk) = resolver.resolve_pubkey_str(*program, &mut raw_b58) else {
                    return false;
                };
                let _ = write!(&mut resolver.log_buf, "Program {pk} failed: {reason}");
            }
            LogEvent::BpfFailure { program, reason } => {
                let reason = st.resolve(*reason);
                let Ok(pk) = resolver.resolve_pubkey_str(*program, &mut raw_b58) else {
                    return false;
                };
                let _ = write!(&mut resolver.log_buf, "BPF program {pk} failed {reason}");
            }
            LogEvent::FailureCustomProgramError { program, code } => {
                let Ok(pk) = resolver.resolve_pubkey_str(*program, &mut raw_b58) else {
                    return false;
                };
                let _ = write!(
                    &mut resolver.log_buf,
                    "Program {pk} failed: custom program error: 0x{code:x}"
                );
            }
            LogEvent::BpfFailureCustomProgramError { program, code } => {
                let Ok(pk) = resolver.resolve_pubkey_str(*program, &mut raw_b58) else {
                    return false;
                };
                let _ = write!(
                    &mut resolver.log_buf,
                    "BPF program {pk} failed custom program error: 0x{code:x}"
                );
            }
            LogEvent::FailureInvalidAccountData { program } => {
                let Ok(pk) = resolver.resolve_pubkey_str(*program, &mut raw_b58) else {
                    return false;
                };
                let _ = write!(
                    &mut resolver.log_buf,
                    "Program {pk} failed: invalid account data for instruction"
                );
            }
            LogEvent::BpfFailureInvalidAccountData { program } => {
                let Ok(pk) = resolver.resolve_pubkey_str(*program, &mut raw_b58) else {
                    return false;
                };
                let _ = write!(
                    &mut resolver.log_buf,
                    "BPF program {pk} failed invalid account data for instruction"
                );
            }
            LogEvent::FailureInvalidProgramArgument { program } => {
                let Ok(pk) = resolver.resolve_pubkey_str(*program, &mut raw_b58) else {
                    return false;
                };
                let _ = write!(
                    &mut resolver.log_buf,
                    "Program {pk} failed: invalid program argument"
                );
            }
            LogEvent::BpfFailureInvalidProgramArgument { program } => {
                let Ok(pk) = resolver.resolve_pubkey_str(*program, &mut raw_b58) else {
                    return false;
                };
                let _ = write!(
                    &mut resolver.log_buf,
                    "BPF program {pk} failed invalid program argument"
                );
            }
            LogEvent::FailedToComplete { reason } => {
                let _ = write!(
                    &mut resolver.log_buf,
                    "Program failed to complete: {}",
                    st.resolve(*reason)
                );
            }
            LogEvent::LogTruncated => resolver.log_buf.push_str("Log truncated"),
            LogEvent::StakeMergingAccounts => resolver.log_buf.push_str("Merging stake accounts"),
            LogEvent::LoaderUpgradedProgram { program } => {
                let Ok(pk) = resolver.resolve_pubkey_str(*program, &mut raw_b58) else {
                    return false;
                };
                let _ = write!(&mut resolver.log_buf, "Upgraded program {pk}");
            }
            LogEvent::LoaderFinalizedAccount { account } => {
                let Ok(pk) = resolver.resolve_pubkey_str(*account, &mut raw_b58) else {
                    return false;
                };
                let _ = write!(&mut resolver.log_buf, "Finalized account {pk}");
            }
            LogEvent::ProgramLog(log) => {
                resolver.log_buf.push_str("Program log: ");
                let payload_start = resolver.log_buf.len();
                let mut buf = std::mem::take(&mut resolver.log_buf);
                write_program_log_with_resolver(log, &*resolver, st, &mut buf);
                if buf.len() == payload_start {
                    buf.pop();
                }
                resolver.log_buf = buf;
            }
            LogEvent::ProgramLogError { msg } => {
                let _ = write!(
                    &mut resolver.log_buf,
                    "Program log: Error: {}",
                    st.resolve(*msg)
                );
            }
            LogEvent::ProgramIdLog { program, log } => {
                let Ok(pk) = resolver.resolve_pubkey_str(*program, &mut raw_b58) else {
                    return false;
                };
                let _ = write!(&mut resolver.log_buf, "Program {pk} log: ");
                let payload_start = resolver.log_buf.len();
                let mut buf = std::mem::take(&mut resolver.log_buf);
                write_program_log_with_resolver(log, &*resolver, st, &mut buf);
                if buf.len() == payload_start {
                    buf.pop();
                }
                resolver.log_buf = buf;
            }
            LogEvent::ProgramPlainLog(log) => {
                let mut buf = std::mem::take(&mut resolver.log_buf);
                write_program_log_with_resolver(log, &*resolver, st, &mut buf);
                resolver.log_buf = buf;
            }
            LogEvent::ProgramAccountNotWritable => {
                resolver.log_buf.push_str("Program account not writeable")
            }
            LogEvent::ProgramNotUpgradeable => resolver.log_buf.push_str("Program not upgradeable"),
            LogEvent::ProgramAndProgramDataAccountMismatch => resolver
                .log_buf
                .push_str("Program and ProgramData account mismatch"),
            LogEvent::ProgramWasExtendedInThisBlockAlready => resolver
                .log_buf
                .push_str("Program was extended in this block already"),
            LogEvent::CustomProgramError { code } => {
                let _ = write!(&mut resolver.log_buf, "custom program error: 0x{code:x}");
            }
            LogEvent::Return { program, data } => {
                let Ok(pk) = resolver.resolve_pubkey_str(*program, &mut raw_b58) else {
                    return false;
                };
                let _ = write!(&mut resolver.log_buf, "Program return: {pk} ");
                dt.write_rendered(*data, &mut resolver.log_buf);
            }
            LogEvent::Data { data } => {
                resolver.log_buf.push_str("Program data: ");
                dt.write_rendered(*data, &mut resolver.log_buf);
            }
            LogEvent::Consumption { units } => {
                let _ = write!(
                    &mut resolver.log_buf,
                    "Program consumption: {units} units remaining"
                );
            }
            LogEvent::CbRequestUnits { units } => {
                let _ = write!(
                    &mut resolver.log_buf,
                    "Program ComputeBudget111111111111111111111111111111 request units {units}"
                );
            }
            LogEvent::ProgramNotDeployed { program } => {
                if let Some(program) = program {
                    let Ok(pk) = resolver.resolve_pubkey_str(*program, &mut raw_b58) else {
                        return false;
                    };
                    let _ = write!(&mut resolver.log_buf, "Program {pk} is not deployed");
                } else {
                    resolver.log_buf.push_str("Program is not deployed");
                }
            }
            LogEvent::ProgramNotCached { program } => {
                if let Some(program) = program {
                    let Ok(pk) = resolver.resolve_pubkey_str(*program, &mut raw_b58) else {
                        return false;
                    };
                    let _ = write!(&mut resolver.log_buf, "Program {pk} is not cached");
                } else {
                    resolver.log_buf.push_str("Program is not cached");
                }
            }
            LogEvent::UnknownProgram { program } => {
                let _ = write!(
                    &mut resolver.log_buf,
                    "Unknown program {}",
                    st.resolve(*program)
                );
            }
            LogEvent::UnknownAccount { account } => {
                let _ = write!(
                    &mut resolver.log_buf,
                    "Instruction references an unknown account {}",
                    st.resolve(*account)
                );
            }
            LogEvent::VerifyEd25519 => resolver.log_buf.push_str("VerifyEd25519"),
            LogEvent::VerifySecp256k1 => resolver.log_buf.push_str("VerifySecp256k1"),
            LogEvent::RuntimeWritablePrivilegeEscalated { account } => {
                let Ok(pk) = resolver.resolve_pubkey_str(*account, &mut raw_b58) else {
                    return false;
                };
                let _ = write!(&mut resolver.log_buf, "{pk}'s writable privilege escalated");
            }
            LogEvent::RuntimeSignerPrivilegeEscalated { account } => {
                let Ok(pk) = resolver.resolve_pubkey_str(*account, &mut raw_b58) else {
                    return false;
                };
                let _ = write!(&mut resolver.log_buf, "{pk}'s signer privilege escalated");
            }
            LogEvent::RuntimeAccountOwnerBalanceVerificationFailed { account } => {
                let Ok(pk) = resolver.resolve_pubkey_str(*account, &mut raw_b58) else {
                    return false;
                };
                let _ = write!(
                    &mut resolver.log_buf,
                    "failed to verify account {pk} instruction spent from the balance of an account it does not own"
                );
            }
            LogEvent::CloseContextState => resolver.log_buf.push_str("CloseContextState"),
            LogEvent::Plain { text } | LogEvent::Unparsed { text } => {
                resolver.log_buf.push_str(st.resolve(*text))
            }
            LogEvent::ProgramIdMismatch => resolver.log_buf.push_str("Program id mismatch"),
            LogEvent::System(system_log) => {
                let mut buf = std::mem::take(&mut resolver.log_buf);
                system_log.write_to(st, &*resolver, &mut buf);
                resolver.log_buf = buf;
            }
        }
        resolver
            .log_spans
            .push((start as u32, resolver.log_buf.len() as u32));
    }
    true
}

fn write_program_log_with_resolver<R: PubkeyResolver + ?Sized>(
    log: &ProgramLog,
    resolver: &R,
    strings: &blockzilla_primitives::StringTable,
    out: &mut String,
) {
    // `X9`: delegate verbatim to `program_logs::write_program_log` without injecting extra quotes
    // around unquoted `MemoLenAndDebug` payloads.
    program_logs::write_program_log(log, resolver, strings, out);
}

fn stream_inner_instructions_value(
    w: &mut JsonByteWriter,
    inner_instructions: Option<&[CompactInnerInstructions]>,
) {
    let Some(inner_instructions) = inner_instructions else {
        w.raw(b"null");
        return;
    };
    w.raw(b"[");
    for (index, group) in inner_instructions.iter().enumerate() {
        if index > 0 {
            w.raw(b",");
        }
        w.raw(b"{\"index\":");
        w.u64(u64::from(group.index));
        w.raw(b",\"instructions\":[");
        for (instruction_index, instruction) in group.instructions.iter().enumerate() {
            if instruction_index > 0 {
                w.raw(b",");
            }
            w.raw(b"{\"programIdIndex\":");
            w.u64(u64::from(instruction.program_id_index));
            w.raw(b",\"accounts\":");
            w.u8_array(&instruction.accounts);
            w.raw(b",\"data\":");
            w.quoted_base58_bytes(&instruction.data);
            w.raw(b",\"stackHeight\":");
            w.option_u64(instruction.stack_height.map(u64::from));
            w.raw(b"}");
        }
        w.raw(b"]}");
    }
    w.raw(b"]");
}

fn stream_compact_rewards_value(
    w: &mut JsonByteWriter,
    resolver: &mut Resolver<'_>,
    rewards: &[CompactReward],
) -> std::result::Result<(), String> {
    if rewards.is_empty() {
        w.raw(b"[]");
        return Ok(());
    }
    w.raw(b"[");
    for (index, reward) in rewards.iter().enumerate() {
        if index > 0 {
            w.raw(b",");
        }
        stream_compact_reward_value(w, resolver, reward)?;
    }
    w.raw(b"]");
    Ok(())
}

fn stream_compact_reward_value(
    w: &mut JsonByteWriter,
    resolver: &mut Resolver<'_>,
    reward: &CompactReward,
) -> std::result::Result<(), String> {
    w.raw(b"{\"pubkey\":");
    stream_resolved_pubkey_value(w, resolver, reward.pubkey)?;
    w.raw(b",\"lamports\":");
    w.i64(reward.lamports);
    w.raw(b",\"postBalance\":");
    w.u64(reward.post_balance);
    w.raw(b",\"rewardType\":");
    match reward.reward_type {
        1 => w.raw(br#""Fee""#),
        2 => w.raw(br#""Rent""#),
        3 => w.raw(br#""Staking""#),
        4 => w.raw(br#""Voting""#),
        5 => w.raw(br#""DeactivatedStake""#),
        6 => w.raw(br#""VATDebit""#),
        _ => w.raw(b"null"),
    }
    w.raw(b",\"commission\":");
    w.option_u8(reward.commission);
    if let Some(bps) = reward.commission_bps {
        w.raw(b",\"commissionBps\":");
        w.u64(u64::from(bps));
    }
    w.raw(b"}");
    Ok(())
}

/// Zero-`Vec` streaming Frame 2 rewards renderer (`I8`): decodes one `CompactReward` at a time
/// directly from Frame 2 bytes and flushes JSON chunks every 1,024 rows (~84 MB RAM saved on
/// 1.3M-reward epoch-boundary blocks).
async fn stream_v3_rewards_stream(
    w: &mut JsonByteWriter,
    resolver: &mut Resolver<'_>,
    stream: &mut blockzilla_archive_v2::V3RewardsStream<'_>,
) -> std::result::Result<(), String> {
    if !stream.has_envelope() {
        w.raw(b"[]");
        return Ok(());
    }
    w.raw(b"[");
    let mut index = 0usize;
    while let Some(reward) = stream.next_reward()? {
        if index > 0 {
            w.raw(b",");
        }
        stream_compact_reward_value(w, resolver, &reward)?;
        if index & 0x3ff == 0x3ff {
            w.flush_chunk_async().await?;
        }
        index += 1;
    }
    w.raw(b"]");
    Ok(())
}

fn stream_v3_rewards_partitions(
    w: &mut JsonByteWriter,
    stream: &blockzilla_archive_v2::V3RewardsStream<'_>,
) {
    w.raw(b",\"numRewardPartitions\":");
    w.option_u64(if stream.has_envelope() {
        stream.num_partitions
    } else {
        None
    });
}

async fn stream_v6_rewards_stream(
    w: &mut JsonByteWriter,
    resolver: &mut Resolver<'_>,
    stream: &mut blockzilla_archive_v2::V6RewardsStream<'_>,
) -> std::result::Result<(), String> {
    if !stream.has_envelope() {
        w.raw(b"[]");
        return Ok(());
    }
    w.raw(b"[");
    let mut index = 0usize;
    while let Some(reward) = stream.next_reward()? {
        if index > 0 {
            w.raw(b",");
        }
        stream_compact_reward_value(w, resolver, &reward)?;
        if index & 0x3ff == 0x3ff {
            w.flush_chunk_async().await?;
        }
        index += 1;
    }
    w.raw(b"]");
    Ok(())
}

fn stream_v6_rewards_partitions(
    w: &mut JsonByteWriter,
    stream: &blockzilla_archive_v2::V6RewardsStream<'_>,
) {
    w.raw(b",\"numRewardPartitions\":");
    w.option_u64(if stream.has_envelope() {
        stream.num_partitions
    } else {
        None
    });
}

async fn stream_rewards_value(
    w: &mut JsonByteWriter,
    resolver: &mut Resolver<'_>,
    rewards: Option<&blockzilla_archive_v2::ArchiveV2HotRewards>,
) -> std::result::Result<(), String> {
    let Some(rewards) = rewards else {
        // Compact archives represent empty blocks (zero rewards, no reward
        // partitions) as `None`; Solana getBlock RPC returns `[]` whenever
        // `rewards` is requested.
        w.raw(b"[]");
        return Ok(());
    };

    w.raw(b"[");
    for (index, reward) in rewards.decoded.iter().enumerate() {
        if index > 0 {
            w.raw(b",");
        }
        w.raw(b"{\"pubkey\":");
        stream_resolved_pubkey_value(w, resolver, reward.pubkey)?;
        w.raw(b",\"lamports\":");
        w.i64(reward.lamports);
        w.raw(b",\"postBalance\":");
        w.u64(reward.post_balance);
        w.raw(b",\"rewardType\":");
        match reward.reward_type {
            1 => w.raw(br#""Fee""#),
            2 => w.raw(br#""Rent""#),
            3 => w.raw(br#""Staking""#),
            4 => w.raw(br#""Voting""#),
            5 => w.raw(br#""DeactivatedStake""#),
            6 => w.raw(br#""VATDebit""#),
            _ => w.raw(b"null"),
        }
        w.raw(b",\"commission\":");
        w.option_u8(reward.commission);
        if let Some(bps) = reward.commission_bps {
            w.raw(b",\"commissionBps\":");
            w.u64(u64::from(bps));
        }
        w.raw(b"}");
        if index & 0x3ff == 0x3ff {
            w.flush_chunk_async().await?;
        }
    }
    w.raw(b"]");
    Ok(())
}

#[cfg(test)]
fn stream_message_version_value(w: &mut JsonByteWriter, message: &ArchiveV2HotMessagePayload) {
    match message {
        ArchiveV2HotMessagePayload::Legacy(_) => w.raw(br#""legacy""#),
        ArchiveV2HotMessagePayload::V0(_) => w.raw(b"0"),
        ArchiveV2HotMessagePayload::V1(_) => w.raw(b"1"),
    }
}

#[cfg(test)]
fn stream_account_message_version_value(w: &mut JsonByteWriter, version: &AccountMessageVersion) {
    match version {
        AccountMessageVersion::Legacy => w.raw(br#""legacy""#),
        AccountMessageVersion::V0 => w.raw(b"0"),
        AccountMessageVersion::V1 => w.raw(b"1"),
    }
}

#[cfg(test)]
struct AccountMessageLite {
    header: blockzilla_compact::CompactMessageHeader,
    account_keys: Vec<CompactPubkey>,
    program_id_indices: Vec<u8>,
    version: AccountMessageVersion,
}

#[cfg(test)]
#[derive(Clone, Copy)]
enum AccountMessageVersion {
    Legacy,
    V0,
    V1,
}

#[cfg(test)]
impl AccountMessageVersion {
    fn value(&self) -> Value {
        match self {
            Self::Legacy => Value::String("legacy".to_string()),
            Self::V0 => Value::from(0),
            Self::V1 => Value::from(1),
        }
    }
}

fn decode_message(
    block: &HotBlockData,
    row: &ArchiveV2HotTxRow,
    schema: MessageSchema,
) -> std::result::Result<ArchiveV2HotMessagePayload, String> {
    decode_message_bytes(&block.message_bytes, row, schema)
}

fn decode_message_bytes(
    message_bytes: &[u8],
    row: &ArchiveV2HotTxRow,
    schema: MessageSchema,
) -> std::result::Result<ArchiveV2HotMessagePayload, String> {
    if row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK != 0 {
        return Err(format!(
            "tx_index {} has an unsupported raw transaction",
            row.tx_index
        ));
    }
    let bytes = region_slice(
        message_bytes,
        row.message_offset,
        row.message_len,
        "message",
        row.tx_index,
    )?;
    crate::archive_schema::decode_message(schema, bytes)
        .map_err(|err| format!("decode message tx_index {}: {err}", row.tx_index))
}

fn decode_metadata(
    block: &HotBlockData,
    row: &ArchiveV2HotTxRow,
    schema: MetadataSchema,
) -> std::result::Result<Option<CompactMetaV1>, String> {
    decode_metadata_bytes(&block.metadata_bytes, row, schema)
}

fn decode_metadata_bytes(
    metadata_bytes: &[u8],
    row: &ArchiveV2HotTxRow,
    schema: MetadataSchema,
) -> std::result::Result<Option<CompactMetaV1>, String> {
    if row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA == 0 {
        return Ok(None);
    }
    if row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK != 0 {
        return Err(format!(
            "tx_index {} has unsupported raw execution metadata",
            row.tx_index
        ));
    }
    let bytes = region_slice(
        metadata_bytes,
        row.metadata_offset,
        row.metadata_len,
        "metadata",
        row.tx_index,
    )?;
    crate::archive_schema::decode_metadata(schema, bytes)
        .map(Some)
        .map_err(|err| format!("decode metadata tx_index {}: {err}", row.tx_index))
}

#[cfg(test)]
fn decode_account_message_lite_bytes(
    bytes: &[u8],
    tx_index: u32,
) -> std::result::Result<AccountMessageLite, String> {
    let mut reader = bytes;
    let variant: u32 = read_wincode_value(&mut reader).map_err(|err| {
        format!(
            "decode accounts message variant tx_index {}: {err}",
            tx_index
        )
    })?;
    let version = match variant {
        0 => AccountMessageVersion::Legacy,
        1 => AccountMessageVersion::V0,
        2 => AccountMessageVersion::V1,
        _ => {
            return Err(format!(
                "decode accounts message tx_index {}: unsupported message variant {}",
                tx_index, variant
            ));
        }
    };
    let header = read_wincode_value(&mut reader).map_err(|err| {
        format!(
            "decode accounts message header tx_index {}: {err}",
            tx_index
        )
    })?;
    if matches!(version, AccountMessageVersion::V1) {
        let _config: CompactTransactionConfig = read_wincode_value(&mut reader).map_err(|err| {
            format!(
                "decode accounts message config tx_index {}: {err}",
                tx_index
            )
        })?;
    }
    let account_keys = read_wincode_value(&mut reader)
        .map_err(|err| format!("decode accounts message keys tx_index {}: {err}", tx_index))?;
    let _recent_blockhash: OwnedCompactRecentBlockhash =
        read_wincode_value(&mut reader).map_err(|err| {
            format!(
                "decode accounts message recent blockhash tx_index {}: {err}",
                tx_index
            )
        })?;
    let instructions: Vec<blockzilla_archive_v2::ArchiveV2HotInstruction> =
        read_wincode_value(&mut reader).map_err(|err| {
            format!(
                "decode accounts message instructions tx_index {}: {err}",
                tx_index
            )
        })?;
    let mut program_id_indices = instructions
        .iter()
        .map(|instruction| instruction.program_id_index)
        .collect::<Vec<_>>();
    program_id_indices.sort_unstable();
    program_id_indices.dedup();
    Ok(AccountMessageLite {
        header,
        account_keys,
        program_id_indices,
        version,
    })
}

fn read_wincode_value<'de, T>(reader: &mut impl Reader<'de>) -> std::result::Result<T, String>
where
    T: SchemaRead<'de, WincodeLeb128Config, Dst = T>,
{
    T::get(reader.by_ref()).map_err(|err| err.to_string())
}

#[inline]
fn is_reserved_readonly_account_bytes(pubkey: &[u8]) -> bool {
    matches!(
        pubkey,
        b"11111111111111111111111111111111"
            | b"SysvarC1ock11111111111111111111111111111111"
            | b"SysvarEpochSchedu1e111111111111111111111111"
            | b"SysvarFees111111111111111111111111111111111"
            | b"SysvarRecentB1ockHashes11111111111111111111"
            | b"SysvarRent111111111111111111111111111111111"
            | b"SysvarRewards111111111111111111111111111111"
            | b"SysvarS1otHashes111111111111111111111111111"
            | b"SysvarS1otHistory11111111111111111111111111"
            | b"SysvarStakeHistory1111111111111111111111111"
            | b"Sysvar1nstructions1111111111111111111111111"
            | b"SysvarLastRestartS1ot1111111111111111111111"
    )
}

#[inline]
fn compute_budget_instruction_stack<'a>(
    value: &blockzilla_archive_v2::ArchiveV2ComputeBudgetInstructionData,
    buf: &'a mut [u8; 9],
) -> &'a [u8] {
    match value {
        blockzilla_archive_v2::ArchiveV2ComputeBudgetInstructionData::Unused => {
            buf[0] = 0;
            &buf[..1]
        }
        blockzilla_archive_v2::ArchiveV2ComputeBudgetInstructionData::RequestHeapFrame(bytes) => {
            buf[0] = 1;
            buf[1..5].copy_from_slice(&bytes.to_le_bytes());
            &buf[..5]
        }
        blockzilla_archive_v2::ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(
            units,
        ) => {
            buf[0] = 2;
            buf[1..5].copy_from_slice(&units.to_le_bytes());
            &buf[..5]
        }
        blockzilla_archive_v2::ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(
            price,
        ) => {
            buf[0] = 3;
            buf[1..9].copy_from_slice(&price.to_le_bytes());
            &buf[..9]
        }
        blockzilla_archive_v2::ArchiveV2ComputeBudgetInstructionData::SetLoadedAccountsDataSizeLimit(
            bytes,
        ) => {
            buf[0] = 4;
            buf[1..5].copy_from_slice(&bytes.to_le_bytes());
            &buf[..5]
        }
    }
}

fn reconstruct_owned_ix_data_into(
    data: &ArchiveV2HotInstructionData,
    resolver: &Resolver<'_>,
    out: &mut Vec<u8>,
) -> std::result::Result<(), String> {
    match data {
        ArchiveV2HotInstructionData::Raw(bytes)
        | ArchiveV2HotInstructionData::UnknownSystem(bytes)
        | ArchiveV2HotInstructionData::UnknownVote(bytes) => {
            out.extend_from_slice(bytes);
            Ok(())
        }
        ArchiveV2HotInstructionData::ComputeBudget(value) => {
            let mut buf = [0u8; 9];
            out.extend_from_slice(compute_budget_instruction_stack(value, &mut buf));
            Ok(())
        }
        ArchiveV2HotInstructionData::System(value) => {
            system_instruction_bytes_into(value, out);
            Ok(())
        }
        ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(update) => vote_update_parts_into(
            12,
            update.root,
            &update.lockout_offsets,
            update.hash,
            update.timestamp,
            resolver,
            out,
        ),
        ArchiveV2HotInstructionData::VoteCompactUpdateVoteStateSwitch {
            update,
            switch_proof_hash,
        } => {
            vote_update_parts_into(
                13,
                update.root,
                &update.lockout_offsets,
                update.hash,
                update.timestamp,
                resolver,
                out,
            )?;
            out.extend_from_slice(
                &resolver.resolve_vote_hash_ref(*switch_proof_hash, VoteHashKind::Aux)?,
            );
            Ok(())
        }
        ArchiveV2HotInstructionData::VoteTowerSync(tower) => {
            vote_update_parts_into(
                14,
                tower.update.root,
                &tower.update.lockout_offsets,
                tower.update.hash,
                tower.update.timestamp,
                resolver,
                out,
            )?;
            out.extend_from_slice(
                &resolver.resolve_vote_hash_ref(tower.block_id_hash, VoteHashKind::BlockId)?,
            );
            Ok(())
        }
        ArchiveV2HotInstructionData::VoteTowerSyncSwitch {
            tower,
            switch_proof_hash,
        } => {
            vote_update_parts_into(
                15,
                tower.update.root,
                &tower.update.lockout_offsets,
                tower.update.hash,
                tower.update.timestamp,
                resolver,
                out,
            )?;
            out.extend_from_slice(
                &resolver.resolve_vote_hash_ref(tower.block_id_hash, VoteHashKind::BlockId)?,
            );
            out.extend_from_slice(
                &resolver.resolve_vote_hash_ref(*switch_proof_hash, VoteHashKind::Aux)?,
            );
            Ok(())
        }
    }
}

fn reconstruct_scratch_ix_data_into(
    data: &crate::wire_decode::ScratchIxData<'_>,
    all_lockouts: &[blockzilla_archive_v2::ArchiveV2VoteLockoutOffset],
    resolver: &Resolver<'_>,
    out: &mut Vec<u8>,
) -> std::result::Result<(), String> {
    use crate::wire_decode::ScratchIxData;

    match data {
        ScratchIxData::Raw(bytes)
        | ScratchIxData::UnknownSystem(bytes)
        | ScratchIxData::UnknownVote(bytes) => {
            out.extend_from_slice(bytes);
            Ok(())
        }
        ScratchIxData::ComputeBudget(value) => {
            let mut buf = [0u8; 9];
            out.extend_from_slice(compute_budget_instruction_stack(value, &mut buf));
            Ok(())
        }
        ScratchIxData::System(value) => {
            system_instruction_bytes_into(value, out);
            Ok(())
        }
        ScratchIxData::VoteCompactUpdateVoteState(update) => {
            let start = update.lockout_start as usize;
            let end = start + update.lockout_len as usize;
            vote_update_parts_into(
                12,
                update.root,
                &all_lockouts[start..end],
                update.hash,
                update.timestamp,
                resolver,
                out,
            )
        }
        ScratchIxData::VoteCompactUpdateVoteStateSwitch {
            update,
            switch_proof_hash,
        } => {
            let start = update.lockout_start as usize;
            let end = start + update.lockout_len as usize;
            vote_update_parts_into(
                13,
                update.root,
                &all_lockouts[start..end],
                update.hash,
                update.timestamp,
                resolver,
                out,
            )?;
            out.extend_from_slice(
                &resolver.resolve_vote_hash_ref(*switch_proof_hash, VoteHashKind::Aux)?,
            );
            Ok(())
        }
        ScratchIxData::VoteTowerSync {
            update,
            block_id_hash,
        } => {
            let start = update.lockout_start as usize;
            let end = start + update.lockout_len as usize;
            vote_update_parts_into(
                14,
                update.root,
                &all_lockouts[start..end],
                update.hash,
                update.timestamp,
                resolver,
                out,
            )?;
            out.extend_from_slice(
                &resolver.resolve_vote_hash_ref(*block_id_hash, VoteHashKind::BlockId)?,
            );
            Ok(())
        }
        ScratchIxData::VoteTowerSyncSwitch {
            update,
            block_id_hash,
            switch_proof_hash,
        } => {
            let start = update.lockout_start as usize;
            let end = start + update.lockout_len as usize;
            vote_update_parts_into(
                15,
                update.root,
                &all_lockouts[start..end],
                update.hash,
                update.timestamp,
                resolver,
                out,
            )?;
            out.extend_from_slice(
                &resolver.resolve_vote_hash_ref(*block_id_hash, VoteHashKind::BlockId)?,
            );
            out.extend_from_slice(
                &resolver.resolve_vote_hash_ref(*switch_proof_hash, VoteHashKind::Aux)?,
            );
            Ok(())
        }
    }
}

fn stream_scratch_instruction_data_base58(
    w: &mut JsonByteWriter,
    data: &crate::wire_decode::ScratchIxData<'_>,
    all_lockouts: &[blockzilla_archive_v2::ArchiveV2VoteLockoutOffset],
    resolver: &Resolver<'_>,
    ix_scratch: &mut Vec<u8>,
) -> std::result::Result<(), String> {
    use crate::wire_decode::ScratchIxData;

    match data {
        ScratchIxData::Raw(bytes)
        | ScratchIxData::UnknownSystem(bytes)
        | ScratchIxData::UnknownVote(bytes) => {
            w.quoted_base58_bytes(bytes);
            Ok(())
        }
        ScratchIxData::ComputeBudget(value) => {
            let mut buf = [0u8; 9];
            w.quoted_base58_bytes(compute_budget_instruction_stack(value, &mut buf));
            Ok(())
        }
        other => {
            ix_scratch.clear();
            reconstruct_scratch_ix_data_into(other, all_lockouts, resolver, ix_scratch)?;
            w.quoted_base58_bytes(ix_scratch);
            Ok(())
        }
    }
}

fn stream_instruction_data_base58(
    w: &mut JsonByteWriter,
    data: &ArchiveV2HotInstructionData,
    resolver: Option<&Resolver<'_>>,
    ix_scratch: &mut Vec<u8>,
) -> std::result::Result<(), String> {
    match data {
        ArchiveV2HotInstructionData::Raw(bytes)
        | ArchiveV2HotInstructionData::UnknownSystem(bytes)
        | ArchiveV2HotInstructionData::UnknownVote(bytes) => {
            w.quoted_base58_bytes(bytes);
            Ok(())
        }
        ArchiveV2HotInstructionData::ComputeBudget(value) => {
            let mut buf = [0u8; 9];
            w.quoted_base58_bytes(compute_budget_instruction_stack(value, &mut buf));
            Ok(())
        }
        ArchiveV2HotInstructionData::System(value) => {
            ix_scratch.clear();
            system_instruction_bytes_into(value, ix_scratch);
            w.quoted_base58_bytes(ix_scratch);
            Ok(())
        }
        other => {
            let resolver = resolver.ok_or_else(|| {
                "compact vote instruction data requires block access vote hashes".to_string()
            })?;
            ix_scratch.clear();
            reconstruct_owned_ix_data_into(other, resolver, ix_scratch)?;
            w.quoted_base58_bytes(ix_scratch);
            Ok(())
        }
    }
}

use blockzilla_rpc_render::{RpcKeyResolver, VoteHashKind};

fn vote_update_parts_into(
    variant: u32,
    root: Option<u64>,
    lockout_offsets: &[blockzilla_archive_v2::ArchiveV2VoteLockoutOffset],
    hash: ArchiveV2VoteHashRef,
    timestamp: Option<i64>,
    resolver: &Resolver<'_>,
    out: &mut Vec<u8>,
) -> std::result::Result<(), String> {
    push_u32_le(out, variant);
    push_u64_le(out, root.unwrap_or(u64::MAX));
    push_short_vec_len(out, lockout_offsets.len())?;
    for lockout in lockout_offsets {
        push_var_u64(out, lockout.offset);
        out.push(lockout.confirmation_count);
    }
    out.extend_from_slice(&resolver.resolve_vote_hash_ref(hash, VoteHashKind::Bank)?);
    push_option_i64(out, timestamp);
    Ok(())
}

fn push_short_vec_len(out: &mut Vec<u8>, mut len: usize) -> std::result::Result<(), String> {
    if len > u16::MAX as usize {
        return Err(format!("vote short_vec length {len} exceeds u16::MAX"));
    }
    loop {
        let mut byte = (len & 0x7f) as u8;
        len >>= 7;
        if len != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            return Ok(());
        }
    }
}

fn push_var_u64(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            return;
        }
    }
}

fn push_option_i64(out: &mut Vec<u8>, value: Option<i64>) {
    match value {
        Some(value) => {
            out.push(1);
            out.extend_from_slice(&value.to_le_bytes());
        }
        None => out.push(0),
    }
}

fn system_instruction_bytes_into(
    data: &blockzilla_archive_v2::ArchiveV2SystemInstructionData,
    out: &mut Vec<u8>,
) {
    use blockzilla_archive_v2::ArchiveV2SystemInstructionData as SystemIx;

    match data {
        SystemIx::CreateAccount {
            lamports,
            space,
            owner,
        } => {
            push_u32_le(out, 0);
            push_u64_le(out, *lamports);
            push_u64_le(out, *space);
            out.extend_from_slice(owner);
        }
        SystemIx::Assign { owner } => {
            push_u32_le(out, 1);
            out.extend_from_slice(owner);
        }
        SystemIx::Transfer { lamports } => {
            push_u32_le(out, 2);
            push_u64_le(out, *lamports);
        }
        SystemIx::CreateAccountWithSeed {
            base,
            seed,
            lamports,
            space,
            owner,
        } => {
            push_u32_le(out, 3);
            out.extend_from_slice(base);
            push_system_seed(out, seed);
            push_u64_le(out, *lamports);
            push_u64_le(out, *space);
            out.extend_from_slice(owner);
        }
        SystemIx::AdvanceNonceAccount => {
            push_u32_le(out, 4);
        }
        SystemIx::WithdrawNonceAccount { lamports } => {
            push_u32_le(out, 5);
            push_u64_le(out, *lamports);
        }
        SystemIx::InitializeNonceAccount { authority } => {
            push_u32_le(out, 6);
            out.extend_from_slice(authority);
        }
        SystemIx::AuthorizeNonceAccount { authority } => {
            push_u32_le(out, 7);
            out.extend_from_slice(authority);
        }
        SystemIx::Allocate { space } => {
            push_u32_le(out, 8);
            push_u64_le(out, *space);
        }
        SystemIx::AllocateWithSeed {
            base,
            seed,
            space,
            owner,
        } => {
            push_u32_le(out, 9);
            out.extend_from_slice(base);
            push_system_seed(out, seed);
            push_u64_le(out, *space);
            out.extend_from_slice(owner);
        }
        SystemIx::AssignWithSeed { base, seed, owner } => {
            push_u32_le(out, 10);
            out.extend_from_slice(base);
            push_system_seed(out, seed);
            out.extend_from_slice(owner);
        }
        SystemIx::TransferWithSeed {
            lamports,
            from_seed,
            from_owner,
        } => {
            push_u32_le(out, 11);
            push_u64_le(out, *lamports);
            push_system_seed(out, from_seed);
            out.extend_from_slice(from_owner);
        }
        SystemIx::UpgradeNonceAccount => {
            push_u32_le(out, 12);
        }
        SystemIx::CreateAccountAllowPrefund {
            lamports,
            space,
            owner,
        } => {
            push_u32_le(out, 13);
            push_u64_le(out, *lamports);
            push_u64_le(out, *space);
            out.extend_from_slice(owner);
        }
    }
}

fn push_u32_le(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u64_le(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_system_seed(out: &mut Vec<u8>, seed: &str) {
    push_u64_le(out, seed.len() as u64);
    out.extend_from_slice(seed.as_bytes());
}

#[inline]
fn ui_amount_number(amount: u64, decimals: u8) -> f64 {
    const POW10: [f64; 20] = [
        1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16,
        1e17, 1e18, 1e19,
    ];
    let scale = if let Some(&p) = POW10.get(usize::from(decimals)) {
        p
    } else {
        10f64.powi(i32::from(decimals))
    };
    (amount as f64) / scale
}

#[cfg(test)]
fn ui_amount_string(amount: u64, decimals: u8) -> String {
    if decimals == 0 {
        return amount.to_string();
    }
    let decimals = decimals as usize;
    let mut digits = amount.to_string();
    if digits.len() <= decimals {
        let zeros = decimals + 1 - digits.len();
        let mut padded = String::with_capacity(decimals + 1);
        padded.extend(std::iter::repeat_n('0', zeros));
        padded.push_str(&digits);
        digits = padded;
    }
    let split = digits.len() - decimals;
    let (whole, fraction) = digits.split_at(split);
    let fraction = fraction.trim_end_matches('0');
    if fraction.is_empty() {
        whole.to_string()
    } else {
        format!("{whole}.{fraction}")
    }
}

#[cfg(test)]
fn message_version_value(message: &ArchiveV2HotMessagePayload) -> Value {
    match message {
        ArchiveV2HotMessagePayload::Legacy(_) => Value::String("legacy".to_string()),
        ArchiveV2HotMessagePayload::V0(_) => Value::from(0),
        ArchiveV2HotMessagePayload::V1(_) => Value::from(1),
    }
}

const PUBKEY_QUOTED_STRIDE: usize = five8::BASE58_ENCODED_32_MAX_LEN + 3;
// Epoch-0 staking-reward blocks can contain 500k+ unique stake pubkeys that are
// each rendered once. Keep the open-addressed lookup and quoted-Base58 caches
// bounded to normal blocks so huge reward blocks stay well inside Worker RAM.
const MAX_CACHED_RESOLVER_PUBKEYS: usize = 16_384;

/// Look up an epoch pubkey ID in `FullAccessData` for `BZV3 v5` Frame 3 key expansion.
pub(super) fn full_access_lookup_pubkey_for_frame0(
    access: &FullAccessData,
    f0: &ArchiveV3Frame0Header,
    id: u32,
) -> Option<[u8; 32]> {
    if !access.v3_packed_pubkeys.is_empty() {
        // The packed keys are in `f0.all_pubkey_ids_sorted()` order. The two ID lists are sorted
        // and have no common ID, so the position is the sum of the positions in both lists.
        let tx = f0.block_pubkey_ids.binary_search(&id);
        let reward_only = f0.reward_only_pubkey_ids.binary_search(&id);
        if tx.is_err() && reward_only.is_err() {
            return None;
        }
        let idx = tx.unwrap_or_else(|i| i) + reward_only.unwrap_or_else(|i| i);
        return access.v3_packed_pubkeys.get(idx).copied();
    }
    access
        .pubkeys
        .binary_search_by_key(&id, |entry| entry.id)
        .ok()
        .map(|idx| access.pubkeys[idx].pubkey)
}

/// Look up an epoch pubkey ID in `FullAccessData` for `BZV3 v6` Frame 3 / Frame C key expansion.
pub(super) fn full_access_lookup_pubkey_for_frame0_v6(
    access: &FullAccessData,
    f0: &blockzilla_archive_v2::ArchiveV3Frame0V6,
    include_votes: bool,
    id: u32,
) -> Option<[u8; 32]> {
    if !access.v3_packed_pubkeys.is_empty() {
        if let Ok(i) = f0.main_pubkey_ids.binary_search(&id) {
            return access.v3_packed_pubkeys.get(i).copied();
        }
        let k_main = f0.main_pubkey_ids.len();
        let k_vote = if include_votes {
            if let Ok(i) = f0.vote_only_pubkey_ids.binary_search(&id) {
                return access.v3_packed_pubkeys.get(k_main + i).copied();
            }
            f0.vote_only_pubkey_ids.len()
        } else {
            0
        };
        if let Ok(i) = f0.reward_only_pubkey_ids.binary_search(&id) {
            return access.v3_packed_pubkeys.get(k_main + k_vote + i).copied();
        }
        return None;
    }
    access
        .pubkeys
        .binary_search_by_key(&id, |entry| entry.id)
        .ok()
        .map(|idx| access.pubkeys[idx].pubkey)
}

struct Resolver<'a> {
    access: Option<&'a FullAccessData>,
    v3_local_direct: bool,
    v3_tx_id_len: usize,
    v3_local_raws: &'a [[u8; 32]],
    v3_reward_raws: &'a [[u8; 32]],
    v3_local_to_access: Vec<u32>,
    v3_rew_id_to_access: Vec<u32>,
    pubkey_hash: Vec<(u32, u32)>,
    pubkey_hash_mask: usize,
    pubkey_quoted_b58: Vec<u8>,
    allow_quoted_cache: bool,
    log_buf: String,
    #[cfg(test)]
    log_spans: Vec<(u32, u32)>,
}

#[inline(always)]
fn mix_pubkey_id(id: u32) -> usize {
    let mut x = id ^ (id >> 16);
    x = x.wrapping_mul(0x7feb_352d);
    x ^= x >> 15;
    x as usize
}

impl<'a> Resolver<'a> {
    /// Zero-allocation binary-search resolver for single-tx rendering (avoids building
    /// the open-addressed hash table and 112 KiB quoted Base58 cache for 1 transaction).
    fn new_lightweight(access: Option<&'a FullAccessData>) -> Self {
        Self {
            access,
            v3_local_direct: false,
            v3_tx_id_len: 0,
            v3_local_raws: &[],
            v3_reward_raws: &[],
            v3_local_to_access: Vec::new(),
            v3_rew_id_to_access: Vec::new(),
            pubkey_hash: Vec::new(),
            pubkey_hash_mask: 0,
            pubkey_quoted_b58: Vec::new(),
            allow_quoted_cache: false,
            log_buf: String::new(),
            #[cfg(test)]
            log_spans: Vec::new(),
        }
    }

    fn new(_source: &'a WorkerSource, access: Option<&'a FullAccessData>) -> Self {
        let mut pubkey_hash = Vec::new();
        let mut pubkey_hash_mask = 0usize;
        if let Some(full) = access
            && full.pubkeys.len() > 16
            && full.pubkeys.len() <= MAX_CACHED_RESOLVER_PUBKEYS
        {
            let cap = (full.pubkeys.len() * 2).next_power_of_two();
            pubkey_hash_mask = cap - 1;
            pubkey_hash.resize(cap, (u32::MAX, 0));
            for (slot, entry) in full.pubkeys.iter().enumerate() {
                if entry.id == u32::MAX {
                    continue;
                }
                let mut pos = mix_pubkey_id(entry.id) & pubkey_hash_mask;
                while pubkey_hash[pos].0 != u32::MAX {
                    pos = (pos + 1) & pubkey_hash_mask;
                }
                pubkey_hash[pos] = (entry.id, slot as u32);
            }
        }
        Self {
            access,
            v3_local_direct: false,
            v3_tx_id_len: 0,
            v3_local_raws: &[],
            v3_reward_raws: &[],
            v3_local_to_access: Vec::new(),
            v3_rew_id_to_access: Vec::new(),
            pubkey_hash,
            pubkey_hash_mask,
            pubkey_quoted_b58: Vec::new(),
            allow_quoted_cache: true,
            log_buf: String::new(),
            #[cfg(test)]
            log_spans: Vec::new(),
        }
    }

    /// Unified O(1) `BZV3 v6` local pubkey resolver (`1..=K_main` = `7a`,
    /// `K_main+1..=K_main+K_vote` = `7b`, `K_main+K_vote+1..=K_total` = `7c`).
    /// Zero allocations when `access.v3_packed_pubkeys` is populated by `BZV3RES2`!
    pub(super) fn new_v6_for_frame0(
        source: &'a WorkerSource,
        access: &'a FullAccessData,
        f0: &'a blockzilla_archive_v2::ArchiveV3Frame0V6,
        include_votes: bool,
    ) -> Self {
        let k_main = f0.main_pubkey_ids.len();
        let k_vote = f0.vote_only_pubkey_ids.len();
        let k_rew = f0.reward_only_pubkey_ids.len();
        let total = k_main + k_vote + k_rew;
        if !access.v3_packed_pubkeys.is_empty() {
            if include_votes || k_vote == 0 {
                return Self::new_v3_local(source, access, &[]);
            }
            let mut local_to_access = vec![u32::MAX; total];
            for i in 0..k_main {
                local_to_access[i] = i as u32;
            }
            if access.v3_packed_pubkeys.len() >= k_main + k_rew {
                for i in 0..k_rew {
                    local_to_access[k_main + k_vote + i] = (k_main + i) as u32;
                }
            }
            return Self {
                access: Some(access),
                v3_local_direct: true,
                v3_tx_id_len: total,
                v3_local_raws: &[],
                v3_reward_raws: &[],
                v3_local_to_access: local_to_access,
                v3_rew_id_to_access: Vec::new(),
                pubkey_hash: Vec::new(),
                pubkey_hash_mask: 0,
                pubkey_quoted_b58: Vec::new(),
                allow_quoted_cache: true,
                log_buf: String::new(),
                #[cfg(test)]
                log_spans: Vec::new(),
            };
        }
        let mut local_to_access = vec![u32::MAX; total];
        let pks = &access.pubkeys;
        for (base, ids) in [
            (0usize, f0.main_pubkey_ids.as_slice()),
            (k_main, f0.vote_only_pubkey_ids.as_slice()),
            (k_main + k_vote, f0.reward_only_pubkey_ids.as_slice()),
        ] {
            let mut j = 0usize;
            for (i, &gid) in ids.iter().enumerate() {
                while j < pks.len() && pks[j].id < gid {
                    j += 1;
                }
                if j < pks.len() && pks[j].id == gid {
                    local_to_access[base + i] = j as u32;
                    j += 1;
                }
            }
        }
        Self {
            access: Some(access),
            v3_local_direct: true,
            v3_tx_id_len: total,
            v3_local_raws: &[],
            v3_reward_raws: &[],
            v3_local_to_access: local_to_access,
            v3_rew_id_to_access: Vec::new(),
            pubkey_hash: Vec::new(),
            pubkey_hash_mask: 0,
            pubkey_quoted_b58: Vec::new(),
            allow_quoted_cache: true,
            log_buf: String::new(),
            #[cfg(test)]
            log_spans: Vec::new(),
        }
    }

    /// Unified O(1) V3 local pubkey resolver supporting `BZV3 v2..v4` (zero-alloc direct indexing),
    /// `BZV3 v5` disjoint `reward_only_pubkey_ids` / `reward_only_pubkey_raws`, AND Lite sparse subsets.
    pub(super) fn new_v3_for_frame0(
        source: &'a WorkerSource,
        access: &'a FullAccessData,
        f0: &'a ArchiveV3Frame0Header,
    ) -> Self {
        let tx_ids = &f0.block_pubkey_ids;
        let rew_ids = &f0.reward_only_pubkey_ids;
        // Fast zero-alloc path: no reward-only keys and exact 1:1 dense access table!
        if rew_ids.is_empty()
            && f0.reward_only_pubkey_raws.is_empty()
            && access.pubkey_count() == tx_ids.len()
        {
            return Self::new_v3_local(source, access, &f0.block_pubkey_raws);
        }
        // Build O(1) index maps for tx IDs and (when present in `access`) reward-only IDs.
        let mut tx_to_access = vec![u32::MAX; tx_ids.len()];
        let mut rew_to_access = vec![u32::MAX; rew_ids.len()];
        if !access.v3_packed_pubkeys.is_empty() {
            // `v3_packed_pubkeys` is in exact `f0.all_pubkey_ids_sorted()` order: single O(N) merge!
            let (mut i, mut j, mut out_idx) = (0usize, 0usize, 0usize);
            while i < tx_ids.len() && j < rew_ids.len() {
                if tx_ids[i] < rew_ids[j] {
                    tx_to_access[i] = out_idx as u32;
                    i += 1;
                } else {
                    rew_to_access[j] = out_idx as u32;
                    j += 1;
                }
                out_idx += 1;
            }
            while i < tx_ids.len() {
                tx_to_access[i] = out_idx as u32;
                i += 1;
                out_idx += 1;
            }
            while j < rew_ids.len() {
                rew_to_access[j] = out_idx as u32;
                j += 1;
                out_idx += 1;
            }
        } else {
            // `access.pubkeys` is sorted ascending by global epoch ID (full or Lite sparse subset).
            let pks = &access.pubkeys;
            let mut j = 0usize;
            for (i, &gid) in tx_ids.iter().enumerate() {
                while j < pks.len() && pks[j].id < gid {
                    j += 1;
                }
                if j < pks.len() && pks[j].id == gid {
                    tx_to_access[i] = j as u32;
                    j += 1;
                }
            }
            if !rew_ids.is_empty() {
                let mut rj = 0usize;
                for (i, &gid) in rew_ids.iter().enumerate() {
                    while rj < pks.len() && pks[rj].id < gid {
                        rj += 1;
                    }
                    if rj < pks.len() && pks[rj].id == gid {
                        rew_to_access[i] = rj as u32;
                        rj += 1;
                    }
                }
            }
        }
        Self {
            access: Some(access),
            v3_local_direct: true,
            v3_tx_id_len: tx_ids.len(),
            v3_local_raws: &f0.block_pubkey_raws,
            v3_reward_raws: &f0.reward_only_pubkey_raws,
            v3_local_to_access: tx_to_access,
            v3_rew_id_to_access: rew_to_access,
            pubkey_hash: Vec::new(),
            pubkey_hash_mask: 0,
            pubkey_quoted_b58: Vec::new(),
            allow_quoted_cache: true,
            log_buf: String::new(),
            #[cfg(test)]
            log_spans: Vec::new(),
        }
    }

    /// Zero-hash-table O(1) resolver for V3 direct streaming where Frames 1..3 keep
    /// dense 1-based Frame-0 local pubkey IDs (`1..=K_id` in `access.pubkeys`,
    /// `K_id+1..=K_id+K_raw` in `v3_local_raws`).
    fn new_v3_local(
        _source: &'a WorkerSource,
        access: &'a FullAccessData,
        v3_local_raws: &'a [[u8; 32]],
    ) -> Self {
        Self {
            access: Some(access),
            v3_local_direct: true,
            v3_tx_id_len: access.pubkey_count(),
            v3_local_raws,
            v3_reward_raws: &[],
            v3_local_to_access: Vec::new(),
            v3_rew_id_to_access: Vec::new(),
            pubkey_hash: Vec::new(),
            pubkey_hash_mask: 0,
            pubkey_quoted_b58: Vec::new(),
            allow_quoted_cache: true,
            log_buf: String::new(),
            #[cfg(test)]
            log_spans: Vec::new(),
        }
    }

    #[inline(always)]
    fn total_pubkey_slots(&self) -> usize {
        self.access.map_or(0, FullAccessData::pubkey_count)
            + self.v3_local_raws.len()
            + self.v3_reward_raws.len()
    }

    #[inline(always)]
    fn uses_quoted_cache(&self) -> bool {
        self.allow_quoted_cache
            && self
                .access
                .is_some_and(|_| self.total_pubkey_slots() <= MAX_CACHED_RESOLVER_PUBKEYS)
    }

    #[inline(always)]
    fn find_pubkey_slot(&self, id: u32) -> Option<usize> {
        if self.v3_local_direct {
            let local_idx = id.checked_sub(1)? as usize;
            if self.v3_local_to_access.is_empty() && self.v3_rew_id_to_access.is_empty() {
                return (local_idx < self.total_pubkey_slots()).then_some(local_idx);
            }
            let k_id = self.v3_tx_id_len;
            if local_idx < k_id {
                let mapped = self.v3_local_to_access[local_idx];
                return (mapped != u32::MAX).then_some(mapped as usize);
            }
            let after_tx_id = local_idx - k_id;
            let k_raw = self.v3_local_raws.len();
            let access_n = self.access?.pubkey_count();
            if after_tx_id < k_raw {
                return Some(access_n + after_tx_id);
            }
            let after_tx_raw = after_tx_id - k_raw;
            let r_id = self.v3_rew_id_to_access.len();
            if after_tx_raw < r_id {
                let mapped = self.v3_rew_id_to_access[after_tx_raw];
                return (mapped != u32::MAX).then_some(mapped as usize);
            }
            let rew_raw_idx = after_tx_raw - r_id;
            return (rew_raw_idx < self.v3_reward_raws.len())
                .then_some(access_n + k_raw + rew_raw_idx);
        }
        if !self.pubkey_hash.is_empty() && id != u32::MAX {
            let mut pos = mix_pubkey_id(id) & self.pubkey_hash_mask;
            loop {
                let (cand_id, slot) = self.pubkey_hash[pos];
                if cand_id == id {
                    return Some(slot as usize);
                }
                if cand_id == u32::MAX {
                    return None;
                }
                pos = (pos + 1) & self.pubkey_hash_mask;
            }
        }
        self.find_pubkey_slot_slow(id)
    }

    #[cold]
    #[inline(never)]
    fn find_pubkey_slot_slow(&self, id: u32) -> Option<usize> {
        let pubkeys = &self.access?.pubkeys;
        if let Ok(index) = pubkeys.binary_search_by_key(&id, |entry| entry.id) {
            return Some(index);
        }
        pubkeys.iter().position(|entry| entry.id == id)
    }

    #[inline(always)]
    fn slot_pubkey_bytes(&self, slot: usize) -> Option<&[u8; 32]> {
        let access = self.access?;
        let access_n = access.pubkey_count();
        if slot < access_n {
            return if !access.v3_packed_pubkeys.is_empty() {
                Some(&access.v3_packed_pubkeys[slot])
            } else {
                Some(&access.pubkeys[slot].pubkey)
            };
        }
        let raw_idx = slot - access_n;
        if raw_idx < self.v3_local_raws.len() {
            Some(&self.v3_local_raws[raw_idx])
        } else {
            self.v3_reward_raws.get(raw_idx - self.v3_local_raws.len())
        }
    }

    #[inline(always)]
    fn ensure_quoted_slot(&mut self, slot: usize) -> &[u8] {
        let base = slot * PUBKEY_QUOTED_STRIDE;
        if base < self.pubkey_quoted_b58.len() {
            let len = self.pubkey_quoted_b58[base] as usize;
            if len != 0 {
                return &self.pubkey_quoted_b58[base + 1..base + 1 + len];
            }
        }
        self.populate_quoted_slot(slot)
    }

    #[cold]
    #[inline(never)]
    fn populate_quoted_slot(&mut self, slot: usize) -> &[u8] {
        let total = self.total_pubkey_slots();
        if self.pubkey_quoted_b58.is_empty() {
            self.pubkey_quoted_b58
                .resize(total * PUBKEY_QUOTED_STRIDE, 0);
        }
        let base = slot * PUBKEY_QUOTED_STRIDE;
        let key_bytes = *self.slot_pubkey_bytes(slot).expect("checked slot");
        let cell = &mut self.pubkey_quoted_b58[base..base + PUBKEY_QUOTED_STRIDE];
        cell[1] = b'"';
        let out_arr: &mut [u8; five8::BASE58_ENCODED_32_MAX_LEN] = (&mut cell
            [2..2 + five8::BASE58_ENCODED_32_MAX_LEN])
            .try_into()
            .expect("fixed b58 slice");
        let b58_len = five8::encode_32(&key_bytes, out_arr) as usize;
        cell[2 + b58_len] = b'"';
        let quoted_len = b58_len + 2;
        cell[0] = quoted_len as u8;
        &cell[1..1 + quoted_len]
    }

    #[inline(always)]
    fn resolve_pubkey_id_quoted(&mut self, id: u32) -> std::result::Result<&[u8], String> {
        let Some(slot) = self.find_pubkey_slot(id) else {
            return Err(format!(
                "block access is missing pubkey id {id}; registry fallback is disabled"
            ));
        };
        Ok(self.ensure_quoted_slot(slot))
    }

    #[inline]
    fn resolve_pubkey_quoted<'b>(
        &'b mut self,
        key: CompactPubkey,
        raw_buf: &'b mut [u8; five8::BASE58_ENCODED_32_MAX_LEN + 2],
    ) -> std::result::Result<&'b [u8], String> {
        match key {
            CompactPubkey::Id(id) => {
                if self.uses_quoted_cache() {
                    self.resolve_pubkey_id_quoted(id)
                } else {
                    let bytes = self.access_pubkey(id).ok_or_else(|| {
                        format!(
                            "block access is missing pubkey id {id}; registry fallback is disabled"
                        )
                    })?;
                    raw_buf[0] = b'"';
                    let out: &mut [u8; five8::BASE58_ENCODED_32_MAX_LEN] = (&mut raw_buf
                        [1..1 + five8::BASE58_ENCODED_32_MAX_LEN])
                        .try_into()
                        .expect("fixed b58 slice");
                    let len = five8::encode_32(&bytes, out) as usize;
                    raw_buf[1 + len] = b'"';
                    Ok(&raw_buf[..len + 2])
                }
            }
            CompactPubkey::Raw(bytes) => {
                raw_buf[0] = b'"';
                let out: &mut [u8; five8::BASE58_ENCODED_32_MAX_LEN] = (&mut raw_buf
                    [1..1 + five8::BASE58_ENCODED_32_MAX_LEN])
                    .try_into()
                    .expect("fixed b58 slice");
                let len = five8::encode_32(&bytes, out) as usize;
                raw_buf[1 + len] = b'"';
                Ok(&raw_buf[..len + 2])
            }
        }
    }

    #[inline]
    fn resolve_log_pubkey_bytes<'b>(
        &'b mut self,
        key: CompactPubkey,
        raw_buf: &'b mut [u8; five8::BASE58_ENCODED_32_MAX_LEN],
    ) -> std::result::Result<&'b [u8], ()> {
        match key {
            CompactPubkey::Id(0) => Err(()),
            CompactPubkey::Id(id) => {
                if self.uses_quoted_cache() {
                    let quoted = self.resolve_pubkey_id_quoted(id).map_err(|_| ())?;
                    Ok(&quoted[1..quoted.len() - 1])
                } else {
                    let bytes = self.access_pubkey(id).ok_or(())?;
                    let len = five8::encode_32(&bytes, raw_buf) as usize;
                    Ok(&raw_buf[..len])
                }
            }
            CompactPubkey::Raw(bytes) => {
                let len = five8::encode_32(&bytes, raw_buf) as usize;
                Ok(&raw_buf[..len])
            }
        }
    }

    #[cfg(test)]
    #[inline]
    fn resolve_pubkey_str<'b>(
        &mut self,
        key: CompactPubkey,
        raw_buf: &'b mut [u8; five8::BASE58_ENCODED_32_MAX_LEN],
    ) -> std::result::Result<&'b str, String> {
        match key {
            CompactPubkey::Id(id) => {
                if self.uses_quoted_cache() {
                    let quoted = self.resolve_pubkey_id_quoted(id)?;
                    let inner = &quoted[1..quoted.len() - 1];
                    raw_buf[..inner.len()].copy_from_slice(inner);
                    Ok(std::str::from_utf8(&raw_buf[..inner.len()]).expect("ASCII Base58"))
                } else {
                    let bytes = self.access_pubkey(id).ok_or_else(|| {
                        format!(
                            "block access is missing pubkey id {id}; registry fallback is disabled"
                        )
                    })?;
                    let len = five8::encode_32(&bytes, raw_buf) as usize;
                    Ok(std::str::from_utf8(&raw_buf[..len]).expect("ASCII Base58"))
                }
            }
            CompactPubkey::Raw(bytes) => {
                let len = five8::encode_32(&bytes, raw_buf) as usize;
                Ok(std::str::from_utf8(&raw_buf[..len]).expect("ASCII Base58"))
            }
        }
    }

    #[inline]
    fn resolve_pubkey_bytes(
        &mut self,
        key: CompactPubkey,
    ) -> std::result::Result<[u8; 32], String> {
        let bytes = match key {
            CompactPubkey::Raw(bytes) => bytes,
            CompactPubkey::Id(id) => {
                if let Some(bytes) = self.access_pubkey(id) {
                    return Ok(bytes);
                }
                return Err(format!(
                    "block access is missing pubkey id {id}; registry fallback is disabled"
                ));
            }
        };
        Ok(bytes)
    }

    #[inline]
    fn access_pubkey(&self, id: u32) -> Option<[u8; 32]> {
        let slot = self.find_pubkey_slot(id)?;
        self.slot_pubkey_bytes(slot).copied()
    }
}

impl PubkeyResolver for Resolver<'_> {
    #[inline]
    fn resolve_pubkey(&self, id: u32) -> Option<[u8; 32]> {
        if id == 0 {
            return None;
        }
        self.access_pubkey(id)
    }
}

impl RpcKeyResolver for Resolver<'_> {
    #[inline]
    fn resolve_compact_pubkey(
        &mut self,
        key: CompactPubkey,
    ) -> std::result::Result<[u8; 32], String> {
        self.resolve_pubkey_bytes(key)
    }

    #[inline]
    fn write_quoted_pubkey(
        &mut self,
        w: &mut blockzilla_rpc_render::JsonByteWriter,
        key: CompactPubkey,
    ) -> std::result::Result<(), String> {
        match key {
            CompactPubkey::Id(id) => {
                if self.uses_quoted_cache() {
                    let quoted = self.resolve_pubkey_id_quoted(id)?;
                    w.raw(quoted);
                } else {
                    let bytes = self.access_pubkey(id).ok_or_else(|| {
                        format!(
                            "block access is missing pubkey id {id}; registry fallback is disabled"
                        )
                    })?;
                    w.base58_32(&bytes);
                }
                Ok(())
            }
            CompactPubkey::Raw(bytes) => {
                w.base58_32(&bytes);
                Ok(())
            }
        }
    }

    #[inline]
    fn resolve_pubkey_quoted<'b>(
        &'b mut self,
        key: CompactPubkey,
        raw_buf: &'b mut [u8; five8::BASE58_ENCODED_32_MAX_LEN + 2],
    ) -> std::result::Result<&'b [u8], String> {
        Resolver::resolve_pubkey_quoted(self, key, raw_buf)
    }

    #[inline]
    fn resolve_log_pubkey_bytes<'b>(
        &'b mut self,
        key: CompactPubkey,
        raw_buf: &'b mut [u8; five8::BASE58_ENCODED_32_MAX_LEN],
    ) -> std::result::Result<&'b [u8], ()> {
        Resolver::resolve_log_pubkey_bytes(self, key, raw_buf)
    }

    #[inline]
    fn resolve_recent_blockhash(
        &mut self,
        value: &OwnedCompactRecentBlockhash,
    ) -> std::result::Result<[u8; 32], String> {
        self.resolve_recent_blockhash_bytes(value)
    }

    #[inline]
    fn resolve_vote_hash_ref(
        &self,
        value: ArchiveV2VoteHashRef,
        kind: VoteHashKind,
    ) -> std::result::Result<[u8; 32], String> {
        Resolver::resolve_vote_hash_ref(self, value, kind)
    }
}

impl<'a> Resolver<'a> {
    #[inline]
    fn resolve_recent_blockhash_bytes(
        &mut self,
        value: &OwnedCompactRecentBlockhash,
    ) -> std::result::Result<[u8; 32], String> {
        match value {
            OwnedCompactRecentBlockhash::Id(id) => self.resolve_blockhash_id_bytes(*id),
            OwnedCompactRecentBlockhash::Nonce(bytes) => Ok(*bytes),
        }
    }

    #[inline]
    fn resolve_blockhash_id_bytes(&mut self, id: i32) -> std::result::Result<[u8; 32], String> {
        if let Some(bytes) = self.access_blockhash(id) {
            return Ok(bytes);
        }
        Err(format!(
            "block access is missing blockhash id {id}; registry fallback is disabled"
        ))
    }

    fn access_blockhash(&self, id: i32) -> Option<[u8; 32]> {
        let blockhashes = &self.access?.blockhashes;
        blockhashes
            .binary_search_by_key(&id, |entry| entry.id)
            .ok()
            .map(|index| blockhashes[index].blockhash)
    }

    fn resolve_vote_hash_ref(
        &self,
        value: ArchiveV2VoteHashRef,
        kind: VoteHashKind,
    ) -> std::result::Result<[u8; 32], String> {
        match value {
            ArchiveV2VoteHashRef::Zero => Ok([0u8; 32]),
            ArchiveV2VoteHashRef::Raw(hash) => Ok(hash),
            ArchiveV2VoteHashRef::Block(block_id) => {
                let Some(access) = self.access else {
                    return Err(format!(
                        "block access is missing vote hash block id {block_id}; fallback is disabled"
                    ));
                };
                let entry = access
                    .vote_hashes
                    .binary_search_by_key(&block_id, |entry| entry.block_id)
                    .ok()
                    .map(|idx| &access.vote_hashes[idx])
                    .or_else(|| {
                        access
                            .vote_hashes
                            .iter()
                            .find(|entry| entry.block_id == block_id)
                    });
                let Some(entry) = entry else {
                    return Err(format!(
                        "block access is missing vote hash block id {block_id}; fallback is disabled"
                    ));
                };
                match kind {
                    VoteHashKind::Bank => entry.bank_hash.ok_or_else(|| {
                        format!("block access vote hash block id {block_id} is missing bank hash")
                    }),
                    VoteHashKind::BlockId => entry.block_id_hash.ok_or_else(|| {
                        format!(
                            "block access vote hash block id {block_id} is missing block-id hash"
                        )
                    }),
                    VoteHashKind::Aux => Err(format!(
                        "aux vote hash unexpectedly references block id {block_id}"
                    )),
                }
            }
        }
    }
}

fn region_slice<'a>(
    bytes: &'a [u8],
    offset: u32,
    len: u32,
    label: &str,
    tx_index: u32,
) -> std::result::Result<&'a [u8], String> {
    let start = offset as usize;
    let end = start
        .checked_add(len as usize)
        .ok_or_else(|| format!("{label} region overflow for tx_index {tx_index}"))?;
    bytes.get(start..end).ok_or_else(|| {
        format!(
            "{label} region out of bounds for tx_index {tx_index}: offset={offset} len={len} bytes={}",
            bytes.len()
        )
    })
}

fn epoch_for_slot(slot: u64) -> u64 {
    slot / SLOTS_PER_EPOCH
}

fn epoch_file(prefix: &str, epoch: u64, file: &str) -> String {
    if prefix.is_empty() {
        format!("epoch-{epoch}/{file}")
    } else {
        format!("{prefix}/epoch-{epoch}/{file}")
    }
}

fn rpc_block_time(value: Option<i64>) -> Option<i64> {
    value.filter(|value| *value != 0)
}

struct PrefetchedR2Block {
    pub(super) slot: u64,
    pub(super) epoch: u64,
    pub(super) row: ArchiveV2HotBlockIndexRow,
    pub(super) blocks_etag: String,
    pub(super) blocks_size: u64,
    pub(super) signatures_etag: String,
    pub(super) signatures_size: u64,
    pub(super) compressed_hot: Vec<u8>,
    pub(super) is_full_hot: bool,
    pub(super) signatures: Vec<u8>,
    /// Populated when `prefetch_slot_payloads` prefetched a `BZV3 v6` span:
    /// `(skip_f3_range, optional_tail_bytes, total_fetch_len)`.
    pub(super) v6_span_meta: Option<(bool, Option<Vec<u8>>, usize)>,
}

/// Parallel native JS R2 stream prefetched concurrently with `bz-2 GET /v1/block/{slot}`
/// for zero-copy streaming `.bin` responses (never buffers R2 payload into WASM RAM!).
struct PrefetchedR2Native {
    pub(super) slot: u64,
    pub(super) epoch: u64,
    pub(super) block_path: String,
    pub(super) range_offset: u64,
    pub(super) range_len: usize,
    pub(super) blocks_etag: String,
    pub(super) blocks_size: u64,
    pub(super) response: Response,
}

#[derive(Clone)]
struct WorkerSource {
    archive_prefix: String,
    signatures_prefix: String,
    backend: ArchiveBackend,
    profile: Option<ProfileHandle>,
    backend_read: BackendReadTracker,
    storage_metrics: StorageMetrics,
    stored_compact: bool,
    use_dense_slot_index: bool,
    cache: Option<ArchiveCache>,
    object_sizes: Rc<RefCell<BTreeMap<String, u64>>>,
    message_schema_overrides: BTreeMap<u64, MessageSchema>,
    metadata_schema_override: Option<MetadataSchema>,
    cache_write_bytes: Rc<Cell<usize>>,
    resolution: Option<resolution::Config>,
    native_reader: Option<native_reader::Config>,
    slot_bundle: Option<bundle_object::Config>,
    foundation_lookup: Option<foundation_first::Config>,
    // Request-local transport state. This cell is never stored in a global cache.
    foundation_prepared: Rc<RefCell<Option<foundation_first::Outcome>>>,
    // Request-local parallel R2 prefetch started concurrently with `GET /v1/block/{slot}`.
    prefetched_r2_block: Rc<RefCell<Option<PrefetchedR2Block>>>,
    // Request-local parallel native R2 stream for zero-copy streaming `.bin`.
    prefetched_r2_native: Rc<RefCell<Option<PrefetchedR2Native>>>,
    index_mirror: Option<IndexMirror>,
}

#[derive(Clone)]
struct IndexMirror {
    bucket: Bucket,
    binding: String,
    prefix: String,
    // Request-local epoch/path state so missing epochs skip repeat R2 probes
    // within one request while newly published epochs become visible immediately.
    epoch_present: Rc<RefCell<BTreeMap<u64, bool>>>,
    present_paths: Rc<RefCell<std::collections::BTreeSet<String>>>,
    absent_paths: Rc<RefCell<std::collections::BTreeSet<String>>>,
}

impl IndexMirror {
    fn from_env(
        env: &worker::Env,
        archive_prefix: &str,
    ) -> std::result::Result<Option<Self>, String> {
        let Some(binding) = optional_var(env, "BZ_INDEX_MIRROR_BUCKET_BINDING") else {
            return Ok(None);
        };
        let prefix = optional_var(env, "BZ_INDEX_MIRROR_PREFIX")
            .unwrap_or_else(|| archive_prefix.to_string())
            .trim_matches('/')
            .to_string();
        if prefix.len() > 512
            || prefix
                .split('/')
                .filter(|s| !s.is_empty())
                .any(|s| s == "." || s == "..")
        {
            return Err("BZ_INDEX_MIRROR_PREFIX is invalid".into());
        }
        let bucket = env
            .bucket(&binding)
            .map_err(|err| format!("missing R2 index mirror binding {binding}: {err}"))?;
        Ok(Some(Self {
            bucket,
            binding,
            prefix,
            epoch_present: Rc::new(RefCell::new(BTreeMap::new())),
            present_paths: Rc::new(RefCell::new(std::collections::BTreeSet::new())),
            absent_paths: Rc::new(RefCell::new(std::collections::BTreeSet::new())),
        }))
    }

    fn resolve_target(&self, archive_prefix: &str, path: &str) -> Option<(u64, String, bool)> {
        let trimmed = path.trim_start_matches('/');
        let rel = if archive_prefix.is_empty() {
            trimmed
        } else {
            trimmed.strip_prefix(archive_prefix)?.strip_prefix('/')?
        };
        let (epoch_dir, file) = rel.split_once('/')?;
        if file.contains('/') {
            return None;
        }
        let epoch = epoch_dir.strip_prefix("epoch-")?.parse::<u64>().ok()?;
        // Option B keeps large block/signature payloads on the primary archive backend
        // and mirrors only the small deduplicated index, registry, and marker files.
        if file == ARCHIVE_V2_BLOCKS_FILE
            || file == blockzilla_archive_v2::ARCHIVE_V2_SIGNATURES_FILE
            || file == ARCHIVE_V2_BLOCK_ACCESS_FILE
        {
            return None;
        }
        if self.epoch_present.borrow().get(&epoch) == Some(&false)
            || self.absent_paths.borrow().contains(path)
        {
            return None;
        }
        let is_anchor = file == blockzilla_archive_v2::ARCHIVE_V2_BLOCK_INDEX_FILE
            || file == crate::slot_index::SLOT_INDEX_V2_FILE
            || file == crate::slot_index::SLOT_INDEX_FILE;
        let mirror_key = if self.prefix.is_empty() {
            format!("epoch-{epoch}/{file}")
        } else {
            format!("{}/epoch-{epoch}/{file}", self.prefix)
        };
        Some((epoch, mirror_key, is_anchor))
    }
}

#[derive(Clone)]
enum ArchiveBackend {
    R2 { bucket: Bucket, binding: String },
    S3(S3Source),
}

#[derive(Clone, Default)]
struct S3Source {
    endpoint: String,
    encoded_bucket_prefix: String,
    canonical_host_prefix: String,
    region: String,
    access_key: String,
    secret_key: String,
    cached_signing_key: Rc<RefCell<Option<([u8; 8], [u8; 32])>>>,
}

#[derive(Clone, Copy)]
enum StorageBackendKind {
    R2,
    S3,
}

impl WorkerSource {
    fn from_env(
        env: &worker::Env,
        profile: Option<ProfileHandle>,
    ) -> std::result::Result<Self, String> {
        let source = optional_var(env, "BZ_ARCHIVE_SOURCE").unwrap_or_else(|| "auto".to_string());
        let archive_prefix = optional_var(env, "BZ_ARCHIVE_PREFIX")
            .unwrap_or_else(|| "compact-v2/blockzilla-20261004".to_string())
            .trim_matches('/')
            .to_string();
        let signatures_prefix = optional_var(env, "BZ_SIGNATURES_PREFIX")
            .map(|p| p.trim_matches('/').to_string())
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| archive_prefix.clone());
        let generation = required_var(env, "BZ_ARCHIVE_GENERATION")?;
        if generation.is_empty() || generation.len() > 128 {
            return Err("BZ_ARCHIVE_GENERATION must contain 1 to 128 bytes".into());
        }
        let stored_compact = match optional_var(env, "BZ_ARCHIVE_LAYOUT")
            .as_deref()
            .unwrap_or("stored")
        {
            "stored" => true,
            "legacy-access" => false,
            _ => return Err("BZ_ARCHIVE_LAYOUT must be stored or legacy-access".into()),
        };
        let use_dense_slot_index = match optional_var(env, "BZ_SLOT_INDEX")
            .as_deref()
            .unwrap_or("sparse")
        {
            "dense" => true,
            "sparse" => false,
            _ => return Err("BZ_SLOT_INDEX must be sparse or dense".into()),
        };
        let backend = match source.as_str() {
            "auto" => {
                let binding = r2_binding_name(env);
                match env.bucket(&binding) {
                    Ok(bucket) => ArchiveBackend::R2 { bucket, binding },
                    Err(_) => ArchiveBackend::S3(S3Source::from_env(env)?),
                }
            }
            "r2" | "cloudflare" | "cloudflare-r2" => {
                let binding = r2_binding_name(env);
                let bucket = env
                    .bucket(&binding)
                    .map_err(|err| format!("missing R2 bucket binding {binding}: {err}"))?;
                ArchiveBackend::R2 { bucket, binding }
            }
            "s3" | "backblaze" | "b2" => ArchiveBackend::S3(S3Source::from_env(env)?),
            _ => {
                return Err(
                    "BZ_ARCHIVE_SOURCE must be auto, r2, cloudflare-r2, s3, backblaze, or b2"
                        .to_string(),
                );
            }
        };
        let native_reader = native_reader::Config::from_env(env, &archive_prefix)?;
        let foundation_lookup = foundation_first::Config::from_env(env, &archive_prefix)?;
        let index_mirror = IndexMirror::from_env(env, &archive_prefix)?.filter(|mirror| {
            !matches!(
                &backend,
                ArchiveBackend::R2 { binding, .. }
                    if binding == &mirror.binding && mirror.prefix == archive_prefix
            )
        });
        Ok(Self {
            archive_prefix,
            signatures_prefix,
            backend,
            profile,
            backend_read: BackendReadTracker::default(),
            storage_metrics: StorageMetrics::default(),
            cache_write_bytes: Rc::new(Cell::new(0)),
            message_schema_overrides: crate::archive_schema::message_schema_overrides(
                optional_var(env, "BZ_MESSAGE_SCHEMA_OVERRIDES").as_deref(),
            )?,
            metadata_schema_override: crate::archive_schema::metadata_schema_override(
                optional_var(env, "BZ_METADATA_SCHEMA").as_deref(),
            )?,
            stored_compact,
            use_dense_slot_index,
            cache: None,
            object_sizes: Rc::new(RefCell::new(BTreeMap::new())),
            resolution: resolution::Config::from_env(env)?,
            native_reader,
            slot_bundle: bundle_object::Config::from_env(env)?,
            foundation_lookup,
            foundation_prepared: Rc::new(RefCell::new(None)),
            prefetched_r2_block: Rc::new(RefCell::new(None)),
            prefetched_r2_native: Rc::new(RefCell::new(None)),
            index_mirror,
        })
    }

    fn is_r2_backed_path(&self, path: &str) -> bool {
        match &self.backend {
            ArchiveBackend::R2 { .. } => true,
            ArchiveBackend::S3(_) => self
                .index_mirror
                .as_ref()
                .is_some_and(|mirror| mirror.present_paths.borrow().contains(path)),
        }
    }

    fn billable_backend_reads(&self) -> u8 {
        self.backend_read.billable_reads()
    }

    fn record_elapsed(
        &self,
        name: &str,
        started_ms: f64,
        bytes: u64,
        detail: impl Into<String>,
        status: Option<u16>,
    ) {
        if let Some(profile) = &self.profile {
            profile.record_elapsed(name, started_ms, bytes, detail, status);
        }
    }

    async fn get_range(
        &self,
        path: &str,
        offset: u64,
        len: usize,
    ) -> std::result::Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        if len > MAX_ARCHIVE_RANGE_BYTES {
            return Err(format!(
                "archive range exceeds the {MAX_ARCHIVE_RANGE_BYTES}-byte Worker limit"
            ));
        }
        ensure_js_safe_range(offset, len)?;
        let bytes = self.get_range_inner(path, offset, len).await?;
        if bytes.len() != len {
            return Err(format!(
                "archive GET {path} returned {} bytes for {}, expected {len}",
                bytes.len(),
                range_fetch_detail(path, offset, len)
            ));
        }
        Ok(bytes)
    }

    fn range_cache_key(&self, path: &str, offset: u64, len: usize) -> Option<String> {
        let cache = self.cache.as_ref()?;
        Some(format!(
            "{}/__blockzilla-archive/v1/{}/{}",
            cache.origin,
            cache.generation,
            api_key_digest(&format!("range\0{path}\0{offset}\0{len}"))
        ))
    }

    async fn cached_bytes(&self, key: &str, expected: usize) -> Option<Vec<u8>> {
        self.cached_bytes_for_path(None, key, expected).await
    }

    fn flush_pending_cache_writes(&self) {
        if let Some(cache) = &self.cache {
            cache.flush_pending();
        }
    }

    async fn cached_bytes_for_path(
        &self,
        path: Option<&str>,
        key: &str,
        expected: usize,
    ) -> Option<Vec<u8>> {
        if let Some(bytes) = ARCHIVE_BYTES.with(|cache| cache.borrow_mut().get_shared(key)) {
            if bytes.len() == expected {
                self.storage_metrics.memory_hit();
                return Some(bytes.as_ref().to_vec());
            }
        }
        let started = now_ms();
        #[cfg(target_arch = "wasm32")]
        {
            let promise = bzCacheGetRange(key, expected as f64);
            if let Ok(val) = wasm_bindgen_futures::JsFuture::from(promise).await
                && !val.is_null()
                && !val.is_undefined()
            {
                let pair = js_sys::Array::from(&val);
                if let Ok(arr) = pair.get(0).dyn_into::<js_sys::Uint8Array>()
                    && arr.length() as usize == expected
                {
                    let bytes = arr.to_vec();
                    let obj_size_f = pair.get(1).as_f64().unwrap_or(-1.0);
                    let cached_total = (obj_size_f >= 0.0).then_some(obj_size_f as u64);
                    if let (Some(path), Some(total)) = (path, cached_total) {
                        self.object_sizes
                            .borrow_mut()
                            .entry(path.to_string())
                            .or_insert(total);
                        if let Some(cache) = &self.cache {
                            put_cached_object_size(&cache.generation, path, total);
                        }
                    }
                    if expected <= 64 * 1024 {
                        ARCHIVE_BYTES.with(|cache| {
                            cache.borrow_mut().insert(key.to_string(), bytes.clone())
                        });
                    }
                    self.storage_metrics.edge_hit();
                    self.record_elapsed(
                        "archive_cache_hit",
                        started,
                        bytes.len() as u64,
                        "range",
                        None,
                    );
                    return Some(bytes);
                }
            }
            None
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            if let Ok(Some(mut response)) = Cache::default().get(key.to_string(), false).await {
                let length = response
                    .headers()
                    .get("Content-Length")
                    .ok()
                    .flatten()
                    .and_then(|value| value.parse::<usize>().ok());
                if response.status_code() == 200 && length == Some(expected) {
                    let cached_total = path.and_then(|_| {
                        response
                            .headers()
                            .get("X-BZ-Object-Size")
                            .ok()
                            .flatten()
                            .and_then(|value| value.parse::<u64>().ok())
                    });
                    if let Ok(bytes) = response.bytes().await {
                        if bytes.len() == expected {
                            if let (Some(path), Some(total)) = (path, cached_total) {
                                self.object_sizes
                                    .borrow_mut()
                                    .entry(path.to_string())
                                    .or_insert(total);
                                if let Some(cache) = &self.cache {
                                    put_cached_object_size(&cache.generation, path, total);
                                }
                            }
                            if expected <= 64 * 1024 {
                                ARCHIVE_BYTES.with(|cache| {
                                    cache.borrow_mut().insert(key.to_string(), bytes.clone())
                                });
                            }
                            self.storage_metrics.edge_hit();
                            self.record_elapsed(
                                "archive_cache_hit",
                                started,
                                bytes.len() as u64,
                                "range",
                                None,
                            );
                            return Some(bytes);
                        }
                    }
                }
            }
            None
        }
    }

    fn cache_bytes(&self, key: String, bytes: &[u8]) {
        self.cache_bytes_with_size(key, bytes, None);
    }

    fn cache_bytes_with_size(&self, key: String, bytes: &[u8], object_size: Option<u64>) {
        let Some(cache) = &self.cache else {
            return;
        };
        if bytes.len() <= 64 * 1024 {
            ARCHIVE_BYTES.with(|cache| cache.borrow_mut().insert(key.clone(), bytes.to_vec()));
        }
        // Background cache writes retain their bodies until completion. Bound
        // the total queued payload independently of network-read admission.
        let queued = self.cache_write_bytes.get().saturating_add(bytes.len());
        if queued > 8 * 1024 * 1024 {
            return;
        }
        self.cache_write_bytes.set(queued);
        #[cfg(target_arch = "wasm32")]
        {
            let size_f = object_size
                .filter(|&v| v <= (1u64 << 53))
                .map_or(-1.0, |v| v as f64);
            // SAFETY: `bzMakeCachedResponse` synchronously copies `view` into a fresh JS Uint8Array
            // without allocating or growing WASM linear memory.
            let js_resp = {
                let view = unsafe { js_sys::Uint8Array::view(bytes) };
                bzMakeCachedResponse(view.as_ref(), BLOCK_CACHE_CONTROL, size_f)
            };
            cache.pending_puts.entries.borrow_mut().push((key, js_resp));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let Ok(mut response) = Response::from_bytes(bytes.to_vec()) else {
                return;
            };
            if response
                .headers_mut()
                .set("Cache-Control", BLOCK_CACHE_CONTROL)
                .is_err()
                || response
                    .headers_mut()
                    .set("Content-Length", &bytes.len().to_string())
                    .is_err()
            {
                return;
            }
            if let Some(total) = object_size {
                let _ = response
                    .headers_mut()
                    .set("X-BZ-Object-Size", &total.to_string());
            }
            cache.context.wait_until(async move {
                if let Err(error) = Cache::default().put(key, response).await {
                    console_error!("{}", json!({"event":"archive_cache_error", "operation":"put", "error":error.to_string()}));
                }
            });
        }
    }

    async fn get_cached_range(
        &self,
        path: &str,
        offset: u64,
        len: usize,
    ) -> std::result::Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let key = (len <= MAX_CACHED_RANGE_BYTES)
            .then(|| self.range_cache_key(path, offset, len))
            .flatten();
        if let Some(key) = &key {
            if let Some(bytes) = self.cached_bytes_for_path(Some(path), key, len).await {
                return Ok(bytes);
            }
        }
        let bytes = self.get_range(path, offset, len).await?;
        if let Some(key) = key {
            let known_size = self.object_sizes.borrow().get(path).copied();
            self.cache_bytes_with_size(key, &bytes, known_size);
        }
        Ok(bytes)
    }

    async fn object_size(&self, path: &str) -> std::result::Result<Option<u64>, String> {
        if let Some(size) = self.object_sizes.borrow().get(path).copied() {
            return Ok(Some(size));
        }
        if let Some(cache) = &self.cache
            && let Some(size) = get_cached_object_size(&cache.generation, path)
        {
            self.storage_metrics.memory_hit();
            self.object_sizes
                .borrow_mut()
                .insert(path.to_string(), size);
            return Ok(Some(size));
        }
        let key = self.cache.as_ref().map(|cache| {
            format!(
                "{}/__blockzilla-archive/v1/{}/{}",
                cache.origin,
                cache.generation,
                api_key_digest(&format!("size\0{path}"))
            )
        });
        if let Some(key) = &key {
            if let Some(bytes) = self.cached_bytes(key, 8).await {
                let size = u64::from_le_bytes(bytes.try_into().expect("checked cached size"));
                if let Some(cache) = &self.cache {
                    put_cached_object_size(&cache.generation, path, size);
                }
                self.object_sizes
                    .borrow_mut()
                    .insert(path.to_string(), size);
                return Ok(Some(size));
            }
        }
        let started = now_ms();
        let file = path.rsplit('/').next().unwrap_or(path);
        if let Some(mirror) = &self.index_mirror
            && let Some((_, mirror_key, _)) = mirror.resolve_target(&self.archive_prefix, path)
        {
            self.backend_read.mark();
            self.storage_metrics.attempt_head(StorageBackend::R2);
            let object = mirror
                .bucket
                .head(&mirror_key)
                .await
                .map_err(|err| format!("R2 index mirror HEAD {mirror_key}: {err}"))?;
            self.storage_metrics
                .complete_head(StorageBackend::R2, object.is_some());
            let status = if object.is_some() { 200 } else { 404 };
            self.record_elapsed("r2_mirror_head", started, 0, file, Some(status));
            if let Some(object) = object {
                let size = object.size();
                mirror.present_paths.borrow_mut().insert(path.to_string());
                if let Some(key) = &key {
                    self.cache_bytes(key.clone(), &size.to_le_bytes());
                }
                self.object_sizes
                    .borrow_mut()
                    .insert(path.to_string(), size);
                return Ok(Some(size));
            }
            mirror.absent_paths.borrow_mut().insert(path.to_string());
            // Fall through to the primary archive backend when this file is absent in the mirror.
        }
        let started = now_ms();
        self.backend_read.mark();
        let size = match &self.backend {
            ArchiveBackend::R2 { bucket, .. } => {
                self.storage_metrics.attempt_head(StorageBackend::R2);
                let object = bucket
                    .head(path.trim_start_matches('/'))
                    .await
                    .map_err(|err| format!("R2 HEAD {path}: {err}"))?;
                self.storage_metrics
                    .complete_head(StorageBackend::R2, object.is_some());
                let status = if object.is_some() { 200 } else { 404 };
                self.record_elapsed("r2_head", started, 0, file, Some(status));
                object.map(|object| object.size())
            }
            ArchiveBackend::S3(source) => {
                let (url, headers) = source.signed_request("HEAD", path, None)?;
                let mut init = RequestInit::new();
                init.with_method(Method::Head).with_headers(headers);
                let request = Request::new_with_init(&url, &init).map_err(|err| err.to_string())?;
                self.storage_metrics.attempt_head(StorageBackend::S3);
                let response = Fetch::Request(request)
                    .send()
                    .await
                    .map_err(|err| err.to_string())?;
                let status = response.status_code();
                self.storage_metrics
                    .complete_head(StorageBackend::S3, status == 200);
                let detail = s3_response_detail(file, response.headers(), None);
                self.record_elapsed("s3_head", started, 0, detail, Some(status));
                match status {
                    404 => None,
                    200 => Some(
                        response
                            .headers()
                            .get("Content-Length")
                            .map_err(|err| err.to_string())?
                            .ok_or_else(|| "S3 HEAD is missing Content-Length".to_string())?
                            .parse::<u64>()
                            .map_err(|err| err.to_string())?,
                    ),
                    status => return Err(format!("S3 HEAD {path} returned HTTP {status}")),
                }
            }
        };
        if let (Some(key), Some(size)) = (key, size) {
            self.cache_bytes(key, &size.to_le_bytes());
        }
        if let Some(size) = size {
            if let Some(cache) = &self.cache {
                put_cached_object_size(&cache.generation, path, size);
            }
            self.object_sizes
                .borrow_mut()
                .insert(path.to_string(), size);
        }
        // Do not retain missing objects: later archive publication must become visible.
        Ok(size)
    }

    /// Single-GET prefix fetch (`0..min(size, max_len)`) with Cloudflare PoP `Cache::default()`
    /// caching and `X-BZ-Object-Size` tracking. Collapses `HEAD + GET` into 1 R2/S3 GET on miss
    /// and 0 backend calls on PoP hit.
    async fn get_optional_prefix_cached(
        &self,
        path: &str,
        max_len: usize,
    ) -> std::result::Result<Option<(u64, Vec<u8>)>, String> {
        if max_len == 0 {
            return Ok(Some((0, Vec::new())));
        }
        let cache_key = (max_len <= MAX_CACHED_RANGE_BYTES)
            .then(|| self.range_cache_key(&format!("opt-prefix-v1\0{path}"), 0, max_len))
            .flatten();
        if let Some(key) = &cache_key {
            let started = now_ms();
            if let Ok(Some(mut resp)) = Cache::default().get(key.clone(), false).await {
                if resp.status_code() == 200
                    && let Some(total) = resp
                        .headers()
                        .get("X-BZ-Object-Size")
                        .ok()
                        .flatten()
                        .and_then(|v| v.parse::<u64>().ok())
                {
                    let expected = usize::try_from(total).unwrap_or(max_len).min(max_len);
                    if let Ok(bytes) = resp.bytes().await
                        && bytes.len() == expected
                    {
                        self.storage_metrics.edge_hit();
                        self.remember_object_size(path, total);
                        self.record_elapsed(
                            "edge_cache",
                            started,
                            bytes.len() as u64,
                            format!("{path} [0..{expected})"),
                            Some(200),
                        );
                        return Ok(Some((total, bytes)));
                    }
                }
            }
        }
        let started = now_ms();
        let detail = range_fetch_detail(path, 0, max_len);
        self.backend_read.mark();
        let fetched = match &self.backend {
            ArchiveBackend::R2 { bucket, binding } => {
                self.storage_metrics.attempt_get(StorageBackend::R2);
                let object = bucket
                    .get(path.trim_start_matches('/'))
                    .range(R2Range::OffsetWithLength {
                        offset: 0,
                        length: max_len as u64,
                    })
                    .execute()
                    .await
                    .map_err(|err| format!("R2 GET {path} via {binding} {detail}: {err}"))?;
                let Some(object) = object else {
                    self.storage_metrics
                        .complete_get(StorageBackend::R2, 0, false);
                    self.record_elapsed("r2_other", started, 0, detail, Some(404));
                    return Ok(None);
                };
                let total = object.size();
                self.remember_object_size(path, total);
                let bytes = match object.body() {
                    Some(body) => body
                        .bytes()
                        .await
                        .map_err(|err| format!("read R2 GET {path} via {binding}: {err}"))?,
                    None => Vec::new(),
                };
                self.storage_metrics
                    .complete_get(StorageBackend::R2, bytes.len(), true);
                self.record_elapsed("r2_other", started, bytes.len() as u64, detail, Some(206));
                (total, bytes)
            }
            ArchiveBackend::S3(source) => {
                let range = s3_range_header(0, max_len)?;
                let (url, headers) = source.signed_get(path, Some(&range))?;
                let request = request_with_headers(&url, headers)
                    .map_err(|err| format!("build S3 GET {path} {range}: {err}"))?;
                self.storage_metrics.attempt_get(StorageBackend::S3);
                let mut response = Fetch::Request(request)
                    .send()
                    .await
                    .map_err(|err| format!("S3 GET {path} {range}: {err}"))?;
                let ttfb_ms = (now_ms() - started).max(0.0);
                let status = response.status_code();
                if status == 404 {
                    self.storage_metrics
                        .complete_get(StorageBackend::S3, 0, false);
                    let full_detail =
                        s3_response_detail(&detail, response.headers(), Some(ttfb_ms));
                    self.record_elapsed("s3_other", started, 0, full_detail, Some(404));
                    return Ok(None);
                }
                if status == 416 {
                    self.storage_metrics
                        .complete_get(StorageBackend::S3, 0, true);
                    let full_detail =
                        s3_response_detail(&detail, response.headers(), Some(ttfb_ms));
                    self.record_elapsed("s3_other", started, 0, full_detail, Some(416));
                    return Ok(Some((0, Vec::new())));
                }
                if status != 206 {
                    let full_detail =
                        s3_response_detail(&detail, response.headers(), Some(ttfb_ms));
                    self.record_elapsed("s3_other", started, 0, full_detail, Some(status));
                    return Err(format!(
                        "S3 GET {path} returned HTTP {status} for {range}; an exact partial response is required"
                    ));
                }
                let content_range = response
                    .headers()
                    .get("Content-Range")
                    .map_err(|err| err.to_string())?
                    .ok_or_else(|| "S3 partial response is missing Content-Range".to_string())?;
                let (expected_len, total) = parse_prefix_content_range(&content_range, max_len)?;
                self.remember_object_size(path, total);
                let full_detail = s3_response_detail(&detail, response.headers(), Some(ttfb_ms));
                let bytes = response
                    .bytes()
                    .await
                    .map_err(|err| format!("read S3 GET {path} {range}: {err}"))?;
                let ok_len = bytes.len() == expected_len;
                self.storage_metrics
                    .complete_get(StorageBackend::S3, bytes.len(), ok_len);
                self.record_elapsed(
                    "s3_other",
                    started,
                    bytes.len() as u64,
                    full_detail,
                    Some(206),
                );
                if !ok_len {
                    return Err(format!(
                        "S3 GET {path} returned {} bytes, expected {expected_len}",
                        bytes.len()
                    ));
                }
                (total, bytes)
            }
        };
        if let Some(key) = cache_key {
            self.cache_bytes_with_size(key, &fetched.1, Some(fetched.0));
        }
        Ok(Some(fetched))
    }

    async fn get_optional_marker(
        &self,
        path: &str,
        max_len: usize,
    ) -> std::result::Result<Option<(u64, Vec<u8>)>, String> {
        if max_len == 0 || max_len > 4096 {
            return Err("invalid schema marker read bound".to_string());
        }
        if let Some(mirror) = &self.index_mirror
            && let Some((epoch, mirror_key, _)) = mirror.resolve_target(&self.archive_prefix, path)
        {
            let started = now_ms();
            let detail = range_fetch_detail(path, 0, max_len);
            self.backend_read.mark();
            self.storage_metrics.attempt_get(StorageBackend::R2);
            let object = mirror
                .bucket
                .get(&mirror_key)
                .range(R2Range::OffsetWithLength {
                    offset: 0,
                    length: max_len as u64,
                })
                .execute()
                .await
                .map_err(|err| format!("R2 index mirror GET {mirror_key} {detail}: {err}"))?;
            if let Some(object) = object {
                mirror.present_paths.borrow_mut().insert(path.to_string());
                let total = object.size();
                self.remember_object_size(path, total);
                let bytes = match object.body() {
                    Some(body) => body.bytes().await.map_err(|err| {
                        format!(
                            "read R2 index mirror GET {mirror_key} via {}: {err}",
                            mirror.binding
                        )
                    })?,
                    None => Vec::new(),
                };
                self.storage_metrics
                    .complete_get(StorageBackend::R2, bytes.len(), true);
                self.record_elapsed(
                    "r2_index_mirror",
                    started,
                    bytes.len() as u64,
                    detail,
                    Some(206),
                );
                return Ok(Some((total, bytes)));
            }
            self.storage_metrics
                .complete_get(StorageBackend::R2, 0, false);
            self.record_elapsed("r2_index_mirror", started, 0, detail, Some(404));
            mirror.absent_paths.borrow_mut().insert(path.to_string());
            if epoch > 2 {
                return Ok(None);
            }
            // Epochs 0..2 require an explicit message-schema marker; fall back to S3 if absent in R2.
        }
        let started = now_ms();
        let detail = range_fetch_detail(path, 0, max_len);
        self.backend_read.mark();
        match &self.backend {
            ArchiveBackend::R2 { bucket, binding } => {
                self.storage_metrics.attempt_get(StorageBackend::R2);
                let object = bucket
                    .get(path.trim_start_matches('/'))
                    .range(R2Range::OffsetWithLength {
                        offset: 0,
                        length: max_len as u64,
                    })
                    .execute()
                    .await
                    .map_err(|err| format!("R2 GET {path} via {binding} {detail}: {err}"))?;
                let Some(object) = object else {
                    self.storage_metrics
                        .complete_get(StorageBackend::R2, 0, false);
                    self.record_elapsed("r2_other", started, 0, detail, Some(404));
                    return Ok(None);
                };
                let total = object.size();
                self.remember_object_size(path, total);
                let bytes = match object.body() {
                    Some(body) => body
                        .bytes()
                        .await
                        .map_err(|err| format!("read R2 GET {path} via {binding}: {err}"))?,
                    None => Vec::new(),
                };
                self.storage_metrics
                    .complete_get(StorageBackend::R2, bytes.len(), true);
                self.record_elapsed("r2_other", started, bytes.len() as u64, detail, Some(206));
                Ok(Some((total, bytes)))
            }
            ArchiveBackend::S3(source) => {
                let range = s3_range_header(0, max_len)?;
                let (url, headers) = source.signed_get(path, Some(&range))?;
                let request = request_with_headers(&url, headers)
                    .map_err(|err| format!("build S3 GET {path} {range}: {err}"))?;
                self.storage_metrics.attempt_get(StorageBackend::S3);
                let mut response = Fetch::Request(request)
                    .send()
                    .await
                    .map_err(|err| format!("S3 GET {path} {range}: {err}"))?;
                let ttfb_ms = (now_ms() - started).max(0.0);
                let status = response.status_code();
                if status == 404 {
                    self.storage_metrics
                        .complete_get(StorageBackend::S3, 0, false);
                    let full_detail =
                        s3_response_detail(&detail, response.headers(), Some(ttfb_ms));
                    self.record_elapsed("s3_other", started, 0, full_detail, Some(404));
                    return Ok(None);
                }
                if status == 416 {
                    self.storage_metrics
                        .complete_get(StorageBackend::S3, 0, true);
                    let full_detail =
                        s3_response_detail(&detail, response.headers(), Some(ttfb_ms));
                    self.record_elapsed("s3_other", started, 0, full_detail, Some(416));
                    return Ok(Some((0, Vec::new())));
                }
                if status != 206 {
                    let full_detail =
                        s3_response_detail(&detail, response.headers(), Some(ttfb_ms));
                    self.record_elapsed("s3_other", started, 0, full_detail, Some(status));
                    return Err(format!(
                        "S3 GET {path} returned HTTP {status} for {range}; an exact partial response is required"
                    ));
                }
                let content_range = response
                    .headers()
                    .get("Content-Range")
                    .map_err(|err| err.to_string())?
                    .ok_or_else(|| "S3 partial response is missing Content-Range".to_string())?;
                let (expected_len, total) = parse_prefix_content_range(&content_range, max_len)?;
                self.remember_object_size(path, total);
                let full_detail = s3_response_detail(&detail, response.headers(), Some(ttfb_ms));
                let bytes = response
                    .bytes()
                    .await
                    .map_err(|err| format!("read S3 GET {path} {range}: {err}"))?;
                let ok_len = bytes.len() == expected_len;
                self.storage_metrics
                    .complete_get(StorageBackend::S3, bytes.len(), ok_len);
                self.record_elapsed(
                    "s3_other",
                    started,
                    bytes.len() as u64,
                    full_detail,
                    Some(206),
                );
                if !ok_len {
                    return Err(format!(
                        "S3 GET {path} returned {} bytes, expected {expected_len}",
                        bytes.len()
                    ));
                }
                Ok(Some((total, bytes)))
            }
        }
    }

    fn cached_object_size_ram(&self, path: &str) -> Option<u64> {
        if let Some(&size) = self.object_sizes.borrow().get(path) {
            return Some(size);
        }
        self.cache
            .as_ref()
            .and_then(|c| get_cached_object_size(&c.generation, path))
    }

    fn remember_object_size(&self, path: &str, size: u64) {
        if self
            .object_sizes
            .borrow_mut()
            .insert(path.to_string(), size)
            .is_some()
        {
            return;
        }
        if let Some(cache) = &self.cache {
            put_cached_object_size(&cache.generation, path, size);
            let key = format!(
                "{}/__blockzilla-archive/v1/{}/{}",
                cache.origin,
                cache.generation,
                api_key_digest(&format!("size\0{path}"))
            );
            self.cache_bytes(key, &size.to_le_bytes());
        }
    }

    /// Execute a batch of planned fixed-width R2 range reads inside one JS worker pool,
    /// extracting ONLY the exact `N`-byte records into a single compact `Uint8Array` so
    /// gap padding never crosses V8->WASM linear memory and `M` ranges cost 1 `JsFuture`.
    async fn try_fetch_r2_records_batch<const N: usize>(
        &self,
        path: &str,
        ranges: &[crate::range_resolver::PlannedRange],
        ids: &[u64],
        concurrency: usize,
    ) -> Option<std::result::Result<Vec<(u64, [u8; N])>, String>> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (path, ranges, ids, concurrency);
            None
        }
        #[cfg(target_arch = "wasm32")]
        {
            if ranges.is_empty() {
                return Some(Ok(Vec::new()));
            }
            if let Some(mirror) = &self.index_mirror
                && mirror.resolve_target(&self.archive_prefix, path).is_some()
            {
                return None;
            }
            let ArchiveBackend::R2 { bucket, binding } = &self.backend else {
                return None;
            };
            let mut offsets = Vec::with_capacity(ranges.len());
            let mut lens = Vec::with_capacity(ranges.len());
            let mut starts = Vec::with_capacity(ranges.len() + 1);
            let total_records: usize = ranges.iter().map(|r| r.id_range.len()).sum();
            let mut rec_offs = Vec::with_capacity(total_records);
            let mut ordered_ids = Vec::with_capacity(total_records);
            starts.push(0u32);
            for range in ranges {
                let Some(byte_offset) = range.byte_offset::<N>() else {
                    return Some(Err("registry range offset overflow".to_string()));
                };
                let Some(byte_len) = range.byte_len::<N>() else {
                    return Some(Err("registry range length overflow".to_string()));
                };
                if let Err(err) = ensure_js_safe_range(byte_offset, byte_len) {
                    return Some(Err(err));
                }
                let Ok(len_u32) = u32::try_from(byte_len) else {
                    return Some(Err("registry range exceeds u32".to_string()));
                };
                offsets.push(byte_offset as f64);
                lens.push(len_u32);
                for &id in &ids[range.id_range.clone()] {
                    let local_off = (id - range.first_record) as usize * N;
                    rec_offs.push(local_off as u32);
                    ordered_ids.push(id);
                }
                starts.push(rec_offs.len() as u32);
            }

            let started = now_ms();
            let key = path.trim_start_matches('/');
            self.backend_read.mark();
            // SAFETY: `bzR2FetchRecordsBatch` copies all four small typed-array views synchronously
            // at entry before any `await`, so WASM linear memory may grow safely while awaiting.
            let promise = {
                let v_offsets = unsafe { js_sys::Float64Array::view(&offsets) };
                let v_lens = unsafe { js_sys::Uint32Array::view(&lens) };
                let v_starts = unsafe { js_sys::Uint32Array::view(&starts) };
                let v_recs = unsafe { js_sys::Uint32Array::view(&rec_offs) };
                bzR2FetchRecordsBatch(
                    bucket.as_ref(),
                    key,
                    v_offsets.as_ref(),
                    v_lens.as_ref(),
                    v_starts.as_ref(),
                    v_recs.as_ref(),
                    N as u32,
                    concurrency as u32,
                )
            };
            let val = match wasm_bindgen_futures::JsFuture::from(promise).await {
                Ok(v) => v,
                Err(err) => {
                    self.storage_metrics
                        .record_r2_get_batch(ranges.len() as u64, 0, 0);
                    let msg = err
                        .as_string()
                        .or_else(|| {
                            js_sys::Reflect::get(&err, &JsValue::from_str("message"))
                                .ok()
                                .and_then(|v| v.as_string())
                        })
                        .unwrap_or_else(|| format!("{err:?}"));
                    return Some(Err(format!("R2 batch GET {path} via {binding}: {msg}")));
                }
            };
            let tuple = js_sys::Array::from(&val);
            let Ok(out_arr) = tuple.get(0).dyn_into::<js_sys::Uint8Array>() else {
                return Some(Err("R2 batch GET returned invalid buffer".to_string()));
            };
            let total_bytes = tuple.get(1).as_f64().unwrap_or(0.0) as u64;
            let succeeded = tuple.get(2).as_f64().unwrap_or(0.0) as u64;
            let obj_size = tuple.get(3).as_f64().unwrap_or(-1.0);
            if obj_size >= 0.0 {
                self.remember_object_size(path, obj_size as u64);
            }
            self.storage_metrics
                .record_r2_get_batch(ranges.len() as u64, succeeded, total_bytes);
            if self.profile.is_some() {
                let file = path.rsplit('/').next().unwrap_or(path);
                let profile_name = range_fetch_profile_name(StorageBackendKind::R2, path);
                self.record_elapsed(
                    &profile_name,
                    started,
                    total_bytes,
                    format!("batch {}x {file} ({total_records} recs)", ranges.len()),
                    Some(206),
                );
            }
            let raw = out_arr.to_vec();
            if raw.len() != total_records * N {
                return Some(Err(format!(
                    "R2 batch GET {path} extracted {} bytes, expected {}",
                    raw.len(),
                    total_records * N
                )));
            }
            let mut result = Vec::with_capacity(total_records);
            for (id, chunk) in ordered_ids.into_iter().zip(raw.chunks_exact(N)) {
                result.push((id, chunk.try_into().unwrap()));
            }
            Some(Ok(result))
        }
    }

    async fn get_range_inner(
        &self,
        path: &str,
        offset: u64,
        len: usize,
    ) -> std::result::Result<Vec<u8>, String> {
        if let Some(mirror) = &self.index_mirror
            && let Some((epoch, mirror_key, is_anchor)) =
                mirror.resolve_target(&self.archive_prefix, path)
        {
            if let Some(bytes) = self
                .try_get_r2_mirror_range(mirror, epoch, &mirror_key, is_anchor, path, offset, len)
                .await?
            {
                return Ok(bytes);
            }
        }
        match &self.backend {
            ArchiveBackend::R2 { bucket, binding } => {
                self.get_r2_range(bucket, binding, path, offset, len).await
            }
            ArchiveBackend::S3(source) => self.get_s3_range(source, path, offset, len).await,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn try_get_r2_mirror_range(
        &self,
        mirror: &IndexMirror,
        epoch: u64,
        mirror_key: &str,
        is_anchor: bool,
        path: &str,
        offset: u64,
        len: usize,
    ) -> std::result::Result<Option<Vec<u8>>, String> {
        ensure_js_safe_range(offset, len)?;
        let started = now_ms();
        let detail = range_fetch_detail(path, offset, len);
        self.backend_read.mark();
        self.storage_metrics.attempt_get(StorageBackend::R2);
        let object = mirror
            .bucket
            .get(mirror_key)
            .range(R2Range::OffsetWithLength {
                offset,
                length: len as u64,
            })
            .execute()
            .await
            .map_err(|err| {
                format!(
                    "R2 index mirror GET {mirror_key} via {} {detail}: {err}",
                    mirror.binding
                )
            })?;
        let Some(object) = object else {
            self.storage_metrics
                .complete_get(StorageBackend::R2, 0, false);
            self.record_elapsed("r2_index_mirror", started, 0, detail, Some(404));
            mirror.absent_paths.borrow_mut().insert(path.to_string());
            if is_anchor {
                mirror.epoch_present.borrow_mut().insert(epoch, false);
            }
            return Ok(None);
        };
        if is_anchor {
            mirror.epoch_present.borrow_mut().insert(epoch, true);
        }
        mirror.present_paths.borrow_mut().insert(path.to_string());
        self.remember_object_size(path, object.size());
        let Some(body) = object.body() else {
            self.storage_metrics
                .complete_get(StorageBackend::R2, 0, false);
            self.record_elapsed("r2_index_mirror", started, 0, detail, None);
            return Err(format!(
                "R2 index mirror GET {mirror_key} via {} returned metadata without a body",
                mirror.binding
            ));
        };
        let bytes = body.bytes().await.map_err(|err| {
            format!(
                "read R2 index mirror GET {mirror_key} via {}: {err}",
                mirror.binding
            )
        })?;
        self.storage_metrics
            .complete_get(StorageBackend::R2, bytes.len(), bytes.len() == len);
        self.record_elapsed(
            "r2_index_mirror",
            started,
            bytes.len() as u64,
            detail,
            Some(206),
        );
        Ok(Some(bytes))
    }

    async fn get_r2_range(
        &self,
        bucket: &Bucket,
        binding: &str,
        path: &str,
        offset: u64,
        len: usize,
    ) -> std::result::Result<Vec<u8>, String> {
        ensure_js_safe_range(offset, len)?;
        let started = now_ms();
        let key = path.trim_start_matches('/').to_string();
        let detail = range_fetch_detail(path, offset, len);
        let profile_name = range_fetch_profile_name(StorageBackendKind::R2, path);
        let request = bucket.get(key.clone()).range(R2Range::OffsetWithLength {
            offset,
            length: len as u64,
        });
        self.backend_read.mark();
        self.storage_metrics.attempt_get(StorageBackend::R2);
        let object = request
            .execute()
            .await
            .map_err(|err| format!("R2 GET {path} via {binding} {}: {err}", detail))?;
        let Some(object) = object else {
            self.record_elapsed(&profile_name, started, 0, detail, Some(404));
            return Err(format!(
                "R2 GET {path} via {binding} returned missing object"
            ));
        };
        self.remember_object_size(path, object.size());
        let Some(body) = object.body() else {
            self.record_elapsed(&profile_name, started, 0, detail, None);
            return Err(format!(
                "R2 GET {path} via {binding} returned metadata without a body"
            ));
        };
        let bytes = body
            .bytes()
            .await
            .map_err(|err| format!("read R2 GET {path} via {binding}: {err}"))?;
        self.storage_metrics
            .complete_get(StorageBackend::R2, bytes.len(), bytes.len() == len);
        self.record_elapsed(
            &profile_name,
            started,
            bytes.len() as u64,
            detail,
            Some(206),
        );
        Ok(bytes)
    }

    async fn get_range_native_stream(
        &self,
        path: &str,
        offset: u64,
        len: usize,
    ) -> std::result::Result<(Response, String, u64), String> {
        ensure_js_safe_range(offset, len)?;
        if len == 0 {
            return Err("get_range_native_stream requires non-empty range".into());
        }
        match &self.backend {
            ArchiveBackend::R2 { bucket, binding } => {
                let started = now_ms();
                let key = path.trim_start_matches('/').to_string();
                let detail = range_fetch_detail(path, offset, len);
                let request = bucket.get(key).range(R2Range::OffsetWithLength {
                    offset,
                    length: len as u64,
                });
                self.backend_read.mark();
                self.storage_metrics.attempt_get(StorageBackend::R2);
                let object = request
                    .execute()
                    .await
                    .map_err(|err| format!("R2 GET {path} via {binding} {detail}: {err}"))?;
                let Some(object) = object else {
                    return Err(format!(
                        "R2 GET {path} via {binding} returned missing object"
                    ));
                };
                let obj_size = object.size();
                let obj_etag = object.http_etag();
                self.remember_object_size(path, obj_size);
                self.record_elapsed(
                    "block_headers",
                    started,
                    len as u64,
                    "r2_binding_prefetch_stream",
                    Some(206),
                );
                let response = Response::from_body(
                    object
                        .body()
                        .ok_or("R2 prefetch object has no body")?
                        .response_body()
                        .map_err(|e| e.to_string())?,
                )
                .map_err(|e| e.to_string())?;
                Ok((response, obj_etag, obj_size))
            }
            ArchiveBackend::S3(source) => {
                let started = now_ms();
                let range = s3_range_header(offset, len)?;
                let (url, headers) = source.signed_get(path, Some(&range))?;
                let request = request_with_headers(&url, headers).map_err(|e| e.to_string())?;
                self.backend_read.mark();
                self.storage_metrics.attempt_get(StorageBackend::S3);
                let response = Fetch::Request(request)
                    .send()
                    .await
                    .map_err(|e| e.to_string())?;
                self.record_elapsed(
                    "block_headers",
                    started,
                    len as u64,
                    "s3_prefetch_stream",
                    Some(response.status_code()),
                );
                if response.status_code() != 206 {
                    return Err(format!(
                        "S3 prefetch returned HTTP {}",
                        response.status_code()
                    ));
                }
                let hdrs = response.headers();
                if hdrs
                    .get("Content-Length")
                    .ok()
                    .flatten()
                    .and_then(|s| s.parse::<usize>().ok())
                    != Some(len)
                {
                    return Err("S3 prefetch Content-Length mismatch".into());
                }
                let content_range = hdrs
                    .get("Content-Range")
                    .ok()
                    .flatten()
                    .ok_or("S3 prefetch missing Content-Range")?;
                let obj_size = content_range
                    .rsplit_once('/')
                    .and_then(|(_, s)| s.parse::<u64>().ok())
                    .ok_or("S3 prefetch invalid Content-Range")?;
                let obj_etag = hdrs.get("ETag").ok().flatten().unwrap_or_default();
                self.remember_object_size(path, obj_size);
                Ok((response, obj_etag, obj_size))
            }
        }
    }

    async fn get_range_with_meta(
        &self,
        path: &str,
        offset: u64,
        len: usize,
    ) -> std::result::Result<(Vec<u8>, String, u64), String> {
        match &self.backend {
            ArchiveBackend::R2 { bucket, binding } => {
                ensure_js_safe_range(offset, len)?;
                let started = now_ms();
                let key = path.trim_start_matches('/').to_string();
                let detail = range_fetch_detail(path, offset, len);
                let profile_name = range_fetch_profile_name(StorageBackendKind::R2, path);
                let request = bucket.get(key).range(R2Range::OffsetWithLength {
                    offset,
                    length: len as u64,
                });
                self.backend_read.mark();
                self.storage_metrics.attempt_get(StorageBackend::R2);
                let object = request
                    .execute()
                    .await
                    .map_err(|err| format!("R2 GET {path} via {binding} {}: {err}", detail))?;
                let Some(object) = object else {
                    self.record_elapsed(&profile_name, started, 0, detail, Some(404));
                    return Err(format!(
                        "R2 GET {path} via {binding} returned missing object"
                    ));
                };
                let obj_size = object.size();
                let obj_etag = object.http_etag();
                self.remember_object_size(path, obj_size);
                let Some(body) = object.body() else {
                    self.record_elapsed(&profile_name, started, 0, detail, None);
                    return Err(format!(
                        "R2 GET {path} via {binding} returned metadata without a body"
                    ));
                };
                let bytes = body
                    .bytes()
                    .await
                    .map_err(|err| format!("read R2 GET {path} via {binding}: {err}"))?;
                self.storage_metrics.complete_get(
                    StorageBackend::R2,
                    bytes.len(),
                    bytes.len() == len,
                );
                self.record_elapsed(
                    &profile_name,
                    started,
                    bytes.len() as u64,
                    detail,
                    Some(206),
                );
                Ok((bytes, obj_etag, obj_size))
            }
            ArchiveBackend::S3(source) => {
                let started = now_ms();
                let range = s3_range_header(offset, len)?;
                let detail = range_fetch_detail(path, offset, len);
                let profile_name = range_fetch_profile_name(StorageBackendKind::S3, path);
                let (url, headers) = source.signed_get(path, Some(&range))?;
                let request = request_with_headers(&url, headers)
                    .map_err(|err| format!("build S3 GET {path} {range}: {err}"))?;
                self.backend_read.mark();
                self.storage_metrics.attempt_get(StorageBackend::S3);
                let mut response = Fetch::Request(request)
                    .send()
                    .await
                    .map_err(|err| format!("S3 GET {path} {range}: {err}"))?;
                let ttfb_ms = (now_ms() - started).max(0.0);
                let status = response.status_code();
                if status != 206 {
                    let full_detail =
                        s3_response_detail(&detail, response.headers(), Some(ttfb_ms));
                    self.record_elapsed(&profile_name, started, 0, full_detail, Some(status));
                    return Err(format!(
                        "S3 GET {path} returned HTTP {status} for {range}; an exact partial response is required"
                    ));
                }
                let content_range = response
                    .headers()
                    .get("Content-Range")
                    .map_err(|err| err.to_string())?
                    .ok_or_else(|| "S3 partial response is missing Content-Range".to_string())?;
                validate_content_range(&content_range, offset, len)?;
                let obj_size = content_range
                    .rsplit_once('/')
                    .and_then(|(_, total)| total.parse::<u64>().ok())
                    .ok_or_else(|| "S3 partial response has invalid total size".to_string())?;
                self.remember_object_size(path, obj_size);
                let obj_etag = response
                    .headers()
                    .get("ETag")
                    .map_err(|err| err.to_string())?
                    .unwrap_or_default();
                let content_length = response
                    .headers()
                    .get("Content-Length")
                    .map_err(|err| err.to_string())?
                    .and_then(|value| value.parse::<usize>().ok());
                if content_length != Some(len) {
                    return Err("S3 partial response has an invalid Content-Length".into());
                }
                let full_detail = s3_response_detail(&detail, response.headers(), Some(ttfb_ms));
                let bytes = response
                    .bytes()
                    .await
                    .map_err(|err| format!("read S3 GET {path} {range}: {err}"))?;
                self.storage_metrics.complete_get(
                    StorageBackend::S3,
                    bytes.len(),
                    bytes.len() == len,
                );
                self.record_elapsed(
                    &profile_name,
                    started,
                    bytes.len() as u64,
                    full_detail,
                    Some(status),
                );
                Ok((bytes, obj_etag, obj_size))
            }
        }
    }

    async fn get_s3_range(
        &self,
        source: &S3Source,
        path: &str,
        offset: u64,
        len: usize,
    ) -> std::result::Result<Vec<u8>, String> {
        let started = now_ms();
        let range = s3_range_header(offset, len)?;
        let detail = range_fetch_detail(path, offset, len);
        let profile_name = range_fetch_profile_name(StorageBackendKind::S3, path);
        let (url, headers) = source.signed_get(path, Some(&range))?;
        let request = request_with_headers(&url, headers)
            .map_err(|err| format!("build S3 GET {path} {range}: {err}"))?;
        self.backend_read.mark();
        self.storage_metrics.attempt_get(StorageBackend::S3);
        let mut response = Fetch::Request(request)
            .send()
            .await
            .map_err(|err| format!("S3 GET {path} {range}: {err}"))?;
        let ttfb_ms = (now_ms() - started).max(0.0);
        let status = response.status_code();
        if status != 206 {
            let full_detail = s3_response_detail(&detail, response.headers(), Some(ttfb_ms));
            self.record_elapsed(&profile_name, started, 0, full_detail, Some(status));
            return Err(format!(
                "S3 GET {path} returned HTTP {status} for {range}; an exact partial response is required"
            ));
        }
        let content_range = response
            .headers()
            .get("Content-Range")
            .map_err(|err| err.to_string())?
            .ok_or_else(|| "S3 partial response is missing Content-Range".to_string())?;
        validate_content_range(&content_range, offset, len)?;
        if let Some(total) = content_range
            .rsplit_once('/')
            .and_then(|(_, total)| total.parse::<u64>().ok())
        {
            self.remember_object_size(path, total);
        }
        let content_length = response
            .headers()
            .get("Content-Length")
            .map_err(|err| err.to_string())?
            .and_then(|value| value.parse::<usize>().ok());
        if content_length != Some(len) {
            return Err("S3 partial response has an invalid Content-Length".into());
        }
        let full_detail = s3_response_detail(&detail, response.headers(), Some(ttfb_ms));
        let bytes = response
            .bytes()
            .await
            .map_err(|err| format!("read S3 GET {path} {range}: {err}"))?;
        self.storage_metrics
            .complete_get(StorageBackend::S3, bytes.len(), bytes.len() == len);
        self.record_elapsed(
            &profile_name,
            started,
            bytes.len() as u64,
            full_detail,
            Some(status),
        );
        Ok(bytes)
    }
}

thread_local! {
    /// Isolate-wide daily AWS SigV4 derived signing key cache (keyed by date, region, access key).
    /// Eliminates 4 chained HMAC-SHA256 derivations on every S3 HTTP Range GET.
    static S3_DAILY_SIGNING_KEY: RefCell<Option<([u8; 8], String, String, [u8; 32])>> =
        const { RefCell::new(None) };
}

impl S3Source {
    fn new(
        endpoint: String,
        host: &str,
        bucket: &str,
        region: String,
        access_key: String,
        secret_key: String,
    ) -> Self {
        let encoded_bucket_prefix = format!("/{}", uri_encode_path_segment(bucket));
        let canonical_host_prefix = format!(
            "host:{}\nx-amz-content-sha256:UNSIGNED-PAYLOAD\nx-amz-date:",
            host.trim()
        );
        Self {
            endpoint,
            encoded_bucket_prefix,
            canonical_host_prefix,
            region,
            access_key,
            secret_key,
            cached_signing_key: Rc::new(RefCell::new(None)),
        }
    }

    fn from_env(env: &worker::Env) -> std::result::Result<Self, String> {
        let endpoint = required_var(env, "BZ_S3_ENDPOINT")?
            .trim_end_matches('/')
            .to_string();
        let host = endpoint
            .strip_prefix("https://")
            .or_else(|| endpoint.strip_prefix("http://"))
            .ok_or_else(|| "BZ_S3_ENDPOINT must start with http:// or https://".to_string())?
            .split('/')
            .next()
            .unwrap_or_default()
            .to_string();
        if host.is_empty() {
            return Err("BZ_S3_ENDPOINT must include a host".to_string());
        }
        let bucket = required_var(env, "BZ_S3_BUCKET")?;
        Ok(Self::new(
            endpoint,
            &host,
            &bucket,
            required_var(env, "BZ_S3_REGION")?,
            required_var(env, "BZ_S3_ACCESS_KEY_ID")?,
            required_var(env, "BZ_S3_SECRET_ACCESS_KEY")?,
        ))
    }

    fn daily_signing_key(&self, date: &[u8; 8]) -> [u8; 32] {
        if let Some((cached_date, key)) = *self.cached_signing_key.borrow()
            && &cached_date == date
        {
            return key;
        }
        let cached_tl = S3_DAILY_SIGNING_KEY.with(|cell| {
            cell.borrow().as_ref().and_then(|(d, reg, ak, k)| {
                if d == date && reg == &self.region && ak == &self.access_key {
                    Some(*k)
                } else {
                    None
                }
            })
        });
        let key = if let Some(k) = cached_tl {
            k
        } else {
            let date_str = core::str::from_utf8(date).expect("ascii YYYYMMDD");
            let k = signing_key(&self.secret_key, date_str, &self.region);
            S3_DAILY_SIGNING_KEY.with(|cell| {
                *cell.borrow_mut() = Some((*date, self.region.clone(), self.access_key.clone(), k));
            });
            k
        };
        *self.cached_signing_key.borrow_mut() = Some((*date, key));
        key
    }

    fn signed_request_parts(
        &self,
        method: &str,
        path: &str,
        date: &[u8; 8],
        amz_date: &str,
    ) -> (String, String) {
        const SIGNED_HEADERS: &str = "host;x-amz-content-sha256;x-amz-date";
        let key = path.trim_start_matches('/');
        let mut url = String::with_capacity(
            self.endpoint.len() + self.encoded_bucket_prefix.len() + 1 + key.len(),
        );
        url.push_str(&self.endpoint);
        let uri_start = url.len();
        url.push_str(&self.encoded_bucket_prefix);
        url.push('/');
        append_uri_encoded_path(&mut url, key);
        let canonical_uri = &url[uri_start..];

        let mut canonical_hasher = Sha256::new();
        canonical_hasher.update(method.as_bytes());
        canonical_hasher.update(b"\n");
        canonical_hasher.update(canonical_uri.as_bytes());
        canonical_hasher.update(b"\n\n");
        canonical_hasher.update(self.canonical_host_prefix.as_bytes());
        canonical_hasher.update(amz_date.as_bytes());
        canonical_hasher.update(b"\n\nhost;x-amz-content-sha256;x-amz-date\nUNSIGNED-PAYLOAD");
        let canonical_digest: [u8; 32] = canonical_hasher.finalize().into();
        let canonical_hex = hex_lower_32(&canonical_digest);
        let canonical_hex_str = core::str::from_utf8(&canonical_hex).expect("ascii hex");

        let date_str = core::str::from_utf8(date).expect("ascii YYYYMMDD");
        let mut string_to_sign =
            String::with_capacity(36 + amz_date.len() + self.region.len() + 64 + 16);
        string_to_sign.push_str("AWS4-HMAC-SHA256\n");
        string_to_sign.push_str(amz_date);
        string_to_sign.push('\n');
        let scope_start = string_to_sign.len();
        string_to_sign.push_str(date_str);
        string_to_sign.push('/');
        string_to_sign.push_str(&self.region);
        string_to_sign.push_str("/s3/aws4_request");
        let scope_end = string_to_sign.len();
        string_to_sign.push('\n');
        string_to_sign.push_str(canonical_hex_str);

        let key_bytes = self.daily_signing_key(date);
        let sig_bytes = hmac_sha256(&key_bytes, string_to_sign.as_bytes());
        let sig_hex = hex_lower_32(&sig_bytes);
        let sig_hex_str = core::str::from_utf8(&sig_hex).expect("ascii hex");
        let credential_scope = &string_to_sign[scope_start..scope_end];

        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={SIGNED_HEADERS}, Signature={sig_hex_str}",
            self.access_key
        );
        (url, authorization)
    }

    fn signed_get(
        &self,
        path: &str,
        range: Option<&str>,
    ) -> std::result::Result<(String, Headers), String> {
        self.signed_request("GET", path, range)
    }

    fn signed_request(
        &self,
        method: &str,
        path: &str,
        range: Option<&str>,
    ) -> std::result::Result<(String, Headers), String> {
        let (date, amz_date_bytes) = amz_dates_stack();
        let amz_date = core::str::from_utf8(&amz_date_bytes).expect("ascii amz_date");
        let (url, authorization) = self.signed_request_parts(method, path, &date, amz_date);
        let headers = Headers::new();
        headers
            .set("x-amz-content-sha256", "UNSIGNED-PAYLOAD")
            .map_err(|err| err.to_string())?;
        headers
            .set("x-amz-date", amz_date)
            .map_err(|err| err.to_string())?;
        headers
            .set("authorization", &authorization)
            .map_err(|err| err.to_string())?;
        headers
            .set("accept-encoding", "identity")
            .map_err(|err| err.to_string())?;
        if let Some(range) = range {
            headers.set("range", range).map_err(|err| err.to_string())?;
        }
        Ok((url, headers))
    }
}

fn s3_response_detail(base: &str, headers: &Headers, ttfb_ms: Option<f64>) -> String {
    let colo = headers
        .get("cf-ray")
        .ok()
        .flatten()
        .and_then(|ray| ray.rsplit_once('-').map(|(_, colo)| colo.to_string()))
        .filter(|colo| {
            !colo.is_empty() && colo.len() <= 8 && colo.bytes().all(|b| b.is_ascii_alphanumeric())
        });
    match (ttfb_ms, colo) {
        (Some(ttfb), Some(colo)) => format!("{base};ttfb={ttfb:.1}ms;colo={colo}"),
        (Some(ttfb), None) => format!("{base};ttfb={ttfb:.1}ms"),
        (None, Some(colo)) => format!("{base};colo={colo}"),
        (None, None) => base.to_string(),
    }
}

fn request_with_headers(url: &str, headers: Headers) -> Result<Request> {
    let mut init = RequestInit::new();
    init.with_method(Method::Get);
    init.with_headers(headers);
    Request::new_with_init(url, &init)
}

fn required_var(env: &worker::Env, name: &str) -> std::result::Result<String, String> {
    env.var(name)
        .map(|value| value.to_string())
        .map_err(|_| format!("missing required binding {name}"))
}

fn optional_var(env: &worker::Env, name: &str) -> Option<String> {
    env.var(name)
        .ok()
        .map(|value| value.to_string())
        .filter(|value| !value.is_empty())
}

fn r2_binding_name(env: &worker::Env) -> String {
    optional_var(env, "BZ_R2_BUCKET_BINDING").unwrap_or_else(|| "BZ_ARCHIVE_BUCKET".to_string())
}

fn s3_range_header(offset: u64, len: usize) -> std::result::Result<String, String> {
    let end = offset
        .checked_add(len as u64)
        .and_then(|value| value.checked_sub(1))
        .ok_or_else(|| "range end overflow".to_string())?;
    Ok(format!("bytes={offset}-{end}"))
}

fn validate_content_range(value: &str, offset: u64, len: usize) -> std::result::Result<(), String> {
    let expected_end = offset
        .checked_add(len as u64)
        .and_then(|end| end.checked_sub(1))
        .ok_or_else(|| "range end overflow".to_string())?;
    let (range, total) = value
        .strip_prefix("bytes ")
        .and_then(|value| value.split_once('/'))
        .ok_or_else(|| "invalid S3 Content-Range".to_string())?;
    let expected = format!("{offset}-{expected_end}");
    if range != expected
        || total
            .parse::<u64>()
            .ok()
            .is_none_or(|total| total <= expected_end)
    {
        return Err("S3 Content-Range differs from the requested range".into());
    }
    Ok(())
}

fn parse_prefix_content_range(
    value: &str,
    max_len: usize,
) -> std::result::Result<(usize, u64), String> {
    let (range, total_str) = value
        .strip_prefix("bytes ")
        .and_then(|v| v.split_once('/'))
        .ok_or_else(|| "invalid S3 Content-Range".to_string())?;
    let end_str = range
        .strip_prefix("0-")
        .ok_or_else(|| "S3 prefix Content-Range must start at byte 0".to_string())?;
    let end = end_str
        .parse::<u64>()
        .map_err(|_| "invalid S3 Content-Range end".to_string())?;
    let total = total_str
        .parse::<u64>()
        .map_err(|_| "invalid S3 Content-Range total".to_string())?;
    let expected_len = usize::try_from(end.saturating_add(1))
        .ok()
        .filter(|&len| {
            len >= 1 && len <= max_len && total > end && (len == max_len || total == len as u64)
        })
        .ok_or_else(|| "S3 prefix Content-Range differs from the requested bound".to_string())?;
    Ok((expected_len, total))
}

fn ensure_js_safe_range(offset: u64, len: usize) -> std::result::Result<(), String> {
    let len = len as u64;
    let end = offset
        .checked_add(len)
        .and_then(|value| value.checked_sub(1))
        .ok_or_else(|| "R2 range end overflow".to_string())?;
    let max = js_sys::Number::MAX_SAFE_INTEGER as u64;
    if offset > max || len > max || end > max {
        return Err(format!(
            "R2 range offset={offset} len={len} exceeds JavaScript safe integer limit {max}"
        ));
    }
    Ok(())
}

fn write_2digits(dst: &mut [u8], val: u32) {
    dst[0] = b'0' + ((val / 10) % 10) as u8;
    dst[1] = b'0' + (val % 10) as u8;
}

fn write_4digits(dst: &mut [u8], val: u32) {
    dst[0] = b'0' + ((val / 1000) % 10) as u8;
    dst[1] = b'0' + ((val / 100) % 10) as u8;
    dst[2] = b'0' + ((val / 10) % 10) as u8;
    dst[3] = b'0' + (val % 10) as u8;
}

fn amz_dates_stack() -> ([u8; 8], [u8; 16]) {
    let now = js_sys::Date::new_0();
    let year = now.get_utc_full_year();
    let month = now.get_utc_month() + 1;
    let day = now.get_utc_date();
    let hour = now.get_utc_hours();
    let minute = now.get_utc_minutes();
    let second = now.get_utc_seconds();
    let mut date = [0u8; 8];
    write_4digits(&mut date[0..4], year);
    write_2digits(&mut date[4..6], month);
    write_2digits(&mut date[6..8], day);
    let mut amz_date = [0u8; 16];
    amz_date[0..8].copy_from_slice(&date);
    amz_date[8] = b'T';
    write_2digits(&mut amz_date[9..11], hour);
    write_2digits(&mut amz_date[11..13], minute);
    write_2digits(&mut amz_date[13..15], second);
    amz_date[15] = b'Z';
    (date, amz_date)
}

fn signing_key(secret_key: &str, date: &str, region: &str) -> [u8; 32] {
    let mut secret_buf = Vec::with_capacity(4 + secret_key.len());
    secret_buf.extend_from_slice(b"AWS4");
    secret_buf.extend_from_slice(secret_key.as_bytes());
    let k_date = hmac_sha256(&secret_buf, date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    hmac_sha256(&k_service, b"aws4_request")
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36u8; 64];
    let mut outer_pad = [0x5cu8; 64];
    for i in 0..64 {
        inner_pad[i] ^= key_block[i];
        outer_pad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    bytes
}

fn hex_lower_32(bytes: &[u8; 32]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (i, &byte) in bytes.iter().enumerate() {
        out[i * 2] = HEX[(byte >> 4) as usize];
        out[i * 2 + 1] = HEX[(byte & 0x0f) as usize];
    }
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn append_uri_encoded_path(out: &mut String, path: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
}

fn uri_encode_path_segment(segment: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

fn range_fetch_profile_name(kind: StorageBackendKind, path: &str) -> &'static str {
    match kind {
        StorageBackendKind::R2 => {
            if path.ends_with(ARCHIVE_V2_GET_BLOCK_INDEX_FILE) {
                "r2_get_block_index"
            } else if path.ends_with(ARCHIVE_V2_BLOCKS_FILE) {
                "r2_blocks"
            } else if path.ends_with(ARCHIVE_V2_BLOCK_ACCESS_FILE) {
                "r2_meta_bin"
            } else {
                "r2_other"
            }
        }
        StorageBackendKind::S3 => {
            if path.ends_with(ARCHIVE_V2_GET_BLOCK_INDEX_FILE) {
                "s3_get_block_index"
            } else if path.ends_with(ARCHIVE_V2_BLOCKS_FILE) {
                "s3_blocks"
            } else if path.ends_with(ARCHIVE_V2_BLOCK_ACCESS_FILE) {
                "s3_meta_bin"
            } else {
                "s3_other"
            }
        }
    }
}

fn range_fetch_detail(path: &str, offset: u64, len: usize) -> String {
    let file = path.rsplit('/').next().unwrap_or(path);
    let end = offset.saturating_add(len as u64).saturating_sub(1);
    format!("{file} bytes={offset}-{end}")
}

fn cached_json_response<T: Serialize>(value: &T, cache_control: &str) -> Result<Response> {
    cached_json_response_profiled(value, cache_control, None)
}

fn cached_json_response_profiled<T: Serialize>(
    value: &T,
    cache_control: &str,
    profile: Option<&ProfileHandle>,
) -> Result<Response> {
    let headers = Headers::new();
    headers.set("Cache-Control", cache_control)?;
    headers.set("Content-Type", "application/json")?;
    add_profile_headers(&headers, profile)?;
    Ok(Response::from_json(value)?.with_headers(headers))
}

fn block_bundle_response_profiled(
    bytes: Vec<u8>,
    profile: Option<&ProfileHandle>,
) -> Result<Response> {
    let headers = Headers::new();
    let cache_control = if profile.is_some() {
        ERROR_CACHE_CONTROL
    } else {
        BLOCK_CACHE_CONTROL
    };
    headers.set("Cache-Control", cache_control)?;
    headers.set(
        "Content-Type",
        "application/vnd.blockzilla.get-block-bundle.wincode",
    )?;
    headers.set("Content-Length", &bytes.len().to_string())?;
    add_profile_headers(&headers, profile)?;
    Ok(Response::from_bytes(bytes)?.with_headers(headers))
}

fn json_error(status: u16, code: &str, message: &str) -> Result<Response> {
    json_error_profiled(status, code, message, None)
}

fn json_error_profiled(
    status: u16,
    code: &str,
    message: &str,
    profile: Option<&ProfileHandle>,
) -> Result<Response> {
    let headers = Headers::new();
    headers.set("Cache-Control", ERROR_CACHE_CONTROL)?;
    headers.set("Content-Type", "application/json")?;
    add_profile_headers(&headers, profile)?;
    Ok(Response::from_json(&json!({
        "ok": false,
        "error": {
            "code": code,
            "message": message,
        }
    }))?
    .with_status(status)
    .with_headers(headers))
}

fn add_profile_headers(headers: &Headers, profile: Option<&ProfileHandle>) -> Result<()> {
    let Some(profile) = profile else {
        return Ok(());
    };
    let server_timing = profile.server_timing();
    if !server_timing.is_empty() {
        headers.set("Server-Timing", &server_timing)?;
    }
    headers.set("X-BZ-Profile", &profile.profile_json().to_string())?;
    headers.set(
        "X-Blockzilla-Profile-Mode",
        if profile.source_ranges_only() {
            "source"
        } else if profile.warm_caches() {
            "warm"
        } else {
            "full"
        },
    )?;
    Ok(())
}

#[cfg(feature = "cli")]
pub mod bench_support {
    use super::*;
    use futures_util::FutureExt;

    #[derive(Debug, Clone, Copy)]
    pub struct RegistryPlanStats {
        pub page_bytes: usize,
        pub page_count: usize,
        pub edge_cache_probes: usize,
        pub range_count: usize,
        pub total_range_bytes: usize,
    }

    pub fn plan_registry_ranges_32(
        ids: &[u64],
        records: u64,
        bridge_gaps: bool,
    ) -> std::result::Result<RegistryPlanStats, String> {
        let (page_bytes, page_count, edge_cache_probes, range_count, total_range_bytes) =
            stored::bench_plan_registry_ranges::<32>(ids, records, bridge_gaps)?;
        Ok(RegistryPlanStats {
            page_bytes,
            page_count,
            edge_cache_probes,
            range_count,
            total_range_bytes,
        })
    }

    pub fn plan_registry_ranges_32_s3(
        ids: &[u64],
        records: u64,
    ) -> std::result::Result<RegistryPlanStats, String> {
        let (page_bytes, page_count, edge_cache_probes, range_count, total_range_bytes) =
            stored::bench_plan_registry_ranges_s3::<32>(ids, records)?;
        Ok(RegistryPlanStats {
            page_bytes,
            page_count,
            edge_cache_probes,
            range_count,
            total_range_bytes,
        })
    }

    pub fn decode_hot_block_zero_copy(
        bytes: bytes::Bytes,
    ) -> std::result::Result<(usize, usize, usize), String> {
        let block = HotBlockData::decode_bytes(bytes)?;
        let dims = (
            block.tx_rows.len(),
            block.message_bytes.len(),
            block.metadata_bytes.len(),
        );
        std::hint::black_box(&block);
        Ok(dims)
    }

    #[derive(Debug, Clone)]
    pub struct StreamRenderStats {
        pub total_bytes: usize,
        pub chunk_count: usize,
        pub peak_chunk_capacity: usize,
        pub sha256: [u8; 32],
    }

    pub fn render_base64_json_buffered(
        hot_bytes: bytes::Bytes,
        row: ArchiveV2HotBlockIndexRow,
        access: ArchiveV2BlockAccessBlob,
    ) -> std::result::Result<(usize, usize, [u8; 32]), String> {
        let source = client::offline_source();
        let decoded_len = hot_bytes.len();
        let block = HotBlockData::decode_bytes(hot_bytes)?;
        let full_access = FullAccessData::from(access);
        let fetched = FetchedHotBlock {
            epoch: row.slot / SLOTS_PER_EPOCH,
            index_row: ArchiveV2GetBlockIndexRow {
                block_offset: row.compressed_offset,
                block_len: row.compressed_len,
                access_offset: 0,
                access_len: 0,
            },
            row,
            decoded_len,
            block,
            v3_frames: None,
            v6_frames: None,
            access: Some(FetchedAccess::Full(full_access)),
            message_schema: MessageSchema::Current,
            metadata_schema: MetadataSchema::Current,
        };
        let access_ref = fetched
            .access
            .as_ref()
            .and_then(FetchedAccess::full)
            .unwrap();
        let mut writer =
            JsonByteWriter::with_capacity(full_json_capacity_hint(&fetched, access_ref));
        stream_json_rpc_success_prefix(&mut writer);
        block_base64::stream_full_value_into(
            &source,
            &fetched,
            GetBlockConfig {
                transaction_details: TransactionDetails::Full,
                rewards: true,
            },
            &mut writer,
        )
        .now_or_never()
        .ok_or("buffered base64 render yielded unexpectedly")??;
        stream_json_rpc_success_suffix(&mut writer, &Value::from(1))?;
        let peak_cap = writer.capacity();
        let out = writer.into_inner();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&Sha256::digest(&out));
        Ok((out.len(), peak_cap, digest))
    }

    pub fn render_v3_direct_json_buffered(
        compressed_v3: &[u8],
        row: ArchiveV2HotBlockIndexRow,
        access: ArchiveV2BlockAccessBlob,
    ) -> std::result::Result<(usize, f64, f64, [u8; 32]), String> {
        let source = client::offline_source();
        let t0 = std::time::Instant::now();
        let (f0_raw, f0_zlen) =
            decode_one_zstd_frame_with_consumed(compressed_v3, 64 * 1024 * 1024, 64 * 1024 * 1024)?;
        let f0 = decode_v3_frame0(&f0_raw)?;
        let (decoded_len, f1_raw, f2_raw, f3_raw) = decode_v3_frames_123_raw(
            compressed_v3,
            &f0,
            f0_raw.len(),
            f0_zlen,
            64 * 1024 * 1024,
            64 * 1024 * 1024,
            Some(row.uncompressed_len as usize),
            true,
        )?;
        let decode_ms = t0.elapsed().as_secs_f64() * 1e3;
        let t1 = std::time::Instant::now();
        let full_access = FullAccessData::from(access);
        let stub_block = HotBlockData::from(ArchiveV2HotBlockBlob {
            header: blockzilla_archive_v2::ArchiveV2HotBlockHeader {
                slot: f0.slot,
                parent_slot: f0.parent_slot,
                blockhash_id: f0.blockhash_id,
                previous_blockhash_id: f0.previous_blockhash_id,
                block_time: f0.block_time,
                block_height: f0.block_height,
                rewards: None,
            },
            tx_count: f0.tx_count,
            tx_rows: Vec::new(),
            message_bytes: Vec::new(),
            metadata_bytes: Vec::new(),
            consensus_block_id: None,
            block_markers: Vec::new(),
        });
        let fetched = FetchedHotBlock {
            epoch: row.slot / SLOTS_PER_EPOCH,
            index_row: ArchiveV2GetBlockIndexRow {
                block_offset: row.compressed_offset,
                block_len: row.compressed_len,
                access_offset: 0,
                access_len: 0,
            },
            row,
            decoded_len,
            block: stub_block,
            v3_frames: Some(V3DecodedFrames {
                frame0: f0,
                frame1_raw: f1_raw,
                frame2_raw: f2_raw,
                frame3_raw: f3_raw,
            }),
            v6_frames: None,
            access: Some(FetchedAccess::Full(full_access)),
            message_schema: MessageSchema::Current,
            metadata_schema: MetadataSchema::Current,
        };
        let access_ref = fetched
            .access
            .as_ref()
            .and_then(FetchedAccess::full)
            .unwrap();
        let mut writer =
            JsonByteWriter::with_capacity(full_json_capacity_hint(&fetched, access_ref));
        stream_json_rpc_success_prefix(&mut writer);
        block_base64::stream_full_value_into(
            &source,
            &fetched,
            GetBlockConfig {
                transaction_details: TransactionDetails::Full,
                rewards: true,
            },
            &mut writer,
        )
        .now_or_never()
        .ok_or("v3 direct render yielded unexpectedly")??;
        stream_json_rpc_success_suffix(&mut writer, &Value::from(1))?;
        let render_ms = t1.elapsed().as_secs_f64() * 1e3;
        let out = writer.into_inner();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&Sha256::digest(&out));
        Ok((out.len(), decode_ms, render_ms, digest))
    }

    pub fn render_v3_lite_direct_json_buffered(
        v3_compressed: &[u8],
        row: ArchiveV2HotBlockIndexRow,
        mut access: ArchiveV2BlockAccessBlob,
    ) -> std::result::Result<(usize, usize, f64, f64, [u8; 32]), String> {
        use futures_util::FutureExt;

        let source = client::offline_source();
        let t0 = std::time::Instant::now();
        let (f0_raw, f0_zlen) = decode_one_zstd_frame_with_consumed(
            v3_compressed,
            MAX_DECODED_BLOCK_BYTES,
            MAX_DECODED_BLOCK_BYTES,
        )?;
        let f0 = decode_v3_frame0(&f0_raw)?;
        let need_f2 = f0.has_rewards_envelope;
        let (decoded_len, f1_raw, f2_raw, _) = decode_v3_frames_raw(
            v3_compressed,
            &f0,
            f0_raw.len(),
            f0_zlen,
            MAX_DECODED_BLOCK_BYTES,
            MAX_DECODED_BLOCK_BYTES,
            None,
            if need_f2 {
                V3FrameSelection::Frame1And2
            } else {
                V3FrameSelection::Frame1Only
            },
        )?;
        let rw = match f2_raw.as_deref() {
            Some(f2) => blockzilla_archive_v2::decode_v3_frame2_rewards_only(&f0, f2)?,
            None => None,
        };
        let lite_ids =
            blockzilla_archive_v2::extract_v3_frame1_lite_pubkey_ids(&f0, &f1_raw, rw.as_ref())?;
        let lite_pk_count = lite_ids.len();
        let decode_ms = t0.elapsed().as_secs_f64() * 1e3;

        // Filter `access.pubkeys` down to ONLY `lite_ids` to exercise the sparse O(1) resolver!
        let mut filtered_pks = Vec::with_capacity(lite_ids.len());
        let mut j = 0usize;
        for entry in access.pubkeys.drain(..) {
            while j < lite_ids.len() && lite_ids[j] < entry.id {
                j += 1;
            }
            if j < lite_ids.len() && lite_ids[j] == entry.id {
                filtered_pks.push(entry);
                j += 1;
            }
        }
        access.pubkeys = filtered_pks;

        let stub_block = HotBlockData::from(ArchiveV2HotBlockBlob {
            header: blockzilla_archive_v2::ArchiveV2HotBlockHeader {
                slot: f0.slot,
                parent_slot: f0.parent_slot,
                blockhash_id: f0.blockhash_id,
                previous_blockhash_id: f0.previous_blockhash_id,
                block_time: f0.block_time,
                block_height: f0.block_height,
                rewards: None,
            },
            tx_count: f0.tx_count,
            tx_rows: Vec::new(),
            message_bytes: Vec::new(),
            metadata_bytes: Vec::new(),
            consensus_block_id: None,
            block_markers: Vec::new(),
        });
        let full_access = FullAccessData::from(access);
        let fetched = FetchedHotBlock {
            epoch: row.slot / SLOTS_PER_EPOCH,
            index_row: ArchiveV2GetBlockIndexRow {
                block_offset: row.compressed_offset,
                block_len: row.compressed_len,
                access_offset: 0,
                access_len: 0,
            },
            row,
            decoded_len,
            block: stub_block,
            v3_frames: Some(V3DecodedFrames {
                frame0: f0,
                frame1_raw: f1_raw,
                frame2_raw: f2_raw,
                frame3_raw: None,
            }),
            v6_frames: None,
            access: Some(FetchedAccess::Full(full_access)),
            message_schema: MessageSchema::Current,
            metadata_schema: MetadataSchema::Current,
        };
        let t1 = std::time::Instant::now();
        let mut writer = JsonByteWriter::with_capacity(decoded_len * 6 + 4096);
        stream_json_rpc_success_prefix(&mut writer);
        stream_get_block_lite_value_into(
            &source,
            &fetched,
            GetBlockConfig {
                transaction_details: TransactionDetails::Full,
                rewards: true,
            },
            &mut writer,
        )
        .now_or_never()
        .ok_or("v3 lite direct render yielded unexpectedly")??;
        stream_json_rpc_success_suffix(&mut writer, &Value::from(1))?;
        let render_ms = t1.elapsed().as_secs_f64() * 1e3;
        let out = writer.into_inner();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&Sha256::digest(&out));
        Ok((out.len(), lite_pk_count, decode_ms, render_ms, digest))
    }

    pub fn render_base64_json_streamed(
        hot_bytes: bytes::Bytes,
        row: ArchiveV2HotBlockIndexRow,
        access: ArchiveV2BlockAccessBlob,
    ) -> std::result::Result<StreamRenderStats, String> {
        render_base64_json_streamed_inner(hot_bytes, row, access, false).map(|(_, stats)| stats)
    }

    pub fn render_base64_json_streamed_after_collect(
        hot_bytes: bytes::Bytes,
        row: ArchiveV2HotBlockIndexRow,
        access: ArchiveV2BlockAccessBlob,
    ) -> std::result::Result<(f64, StreamRenderStats), String> {
        render_base64_json_streamed_inner(hot_bytes, row, access, true)
    }

    fn render_base64_json_streamed_inner(
        hot_bytes: bytes::Bytes,
        row: ArchiveV2HotBlockIndexRow,
        access: ArchiveV2BlockAccessBlob,
        precollect: bool,
    ) -> std::result::Result<(f64, StreamRenderStats), String> {
        let source = client::offline_source();
        let decoded_len = hot_bytes.len();
        let block = HotBlockData::decode_bytes(hot_bytes)?;
        if precollect {
            let _ = block.collect_references(&row, 0, 0)?;
        }
        let full_access = FullAccessData::from(access);
        let t_render = std::time::Instant::now();
        let fetched = FetchedHotBlock {
            epoch: row.slot / SLOTS_PER_EPOCH,
            index_row: ArchiveV2GetBlockIndexRow {
                block_offset: row.compressed_offset,
                block_len: row.compressed_len,
                access_offset: 0,
                access_len: 0,
            },
            row,
            decoded_len,
            block,
            v3_frames: None,
            v6_frames: None,
            access: Some(FetchedAccess::Full(full_access)),
            message_schema: MessageSchema::Current,
            metadata_schema: MetadataSchema::Current,
        };
        let (sender, mut receiver) = mpsc::channel(1);
        let produce = async {
            let mut writer = JsonByteWriter::channel(JSON_STREAM_CHUNK_BYTES, sender);
            stream_json_rpc_success_prefix(&mut writer);
            block_base64::stream_full_value_into(
                &source,
                &fetched,
                GetBlockConfig {
                    transaction_details: TransactionDetails::Full,
                    rewards: true,
                },
                &mut writer,
            )
            .await?;
            stream_json_rpc_success_suffix(&mut writer, &Value::from(1))?;
            writer.flush_chunk_async().await?;
            Ok::<usize, String>(writer.capacity())
        };
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let mut hasher = Sha256::new();
        let mut total_bytes = 0usize;
        let mut chunk_count = 0usize;
        let peak_chunk_capacity = {
            let mut produce = std::pin::pin!(produce);
            loop {
                let poll = produce.as_mut().poll(&mut cx);
                while let Ok(chunk) = receiver.try_recv() {
                    let chunk = chunk.map_err(|e| e.to_string())?;
                    total_bytes += chunk.len();
                    chunk_count += 1;
                    hasher.update(&chunk);
                }
                if let std::task::Poll::Ready(res) = poll {
                    break res?;
                }
            }
        };
        let render_ms = t_render.elapsed().as_secs_f64() * 1e3;
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&hasher.finalize());
        Ok((
            render_ms,
            StreamRenderStats {
                total_bytes,
                chunk_count,
                peak_chunk_capacity,
                sha256,
            },
        ))
    }

    pub fn render_lite_json_streamed(
        hot_bytes: bytes::Bytes,
        row: ArchiveV2HotBlockIndexRow,
        access: ArchiveV2BlockAccessBlob,
    ) -> std::result::Result<StreamRenderStats, String> {
        let source = client::offline_source();
        let decoded_len = hot_bytes.len();
        let block = HotBlockData::decode_bytes(hot_bytes)?;
        let full_access = FullAccessData::from(access);
        let fetched = FetchedHotBlock {
            epoch: row.slot / SLOTS_PER_EPOCH,
            index_row: ArchiveV2GetBlockIndexRow {
                block_offset: row.compressed_offset,
                block_len: row.compressed_len,
                access_offset: 0,
                access_len: 0,
            },
            row,
            decoded_len,
            block,
            v3_frames: None,
            v6_frames: None,
            access: Some(FetchedAccess::Full(full_access)),
            message_schema: MessageSchema::Current,
            metadata_schema: MetadataSchema::Current,
        };
        let (sender, mut receiver) = mpsc::channel(1);
        let produce = async {
            let mut writer = JsonByteWriter::channel(JSON_STREAM_CHUNK_BYTES, sender);
            stream_json_rpc_success_prefix(&mut writer);
            stream_get_block_lite_value_into(
                &source,
                &fetched,
                GetBlockConfig {
                    transaction_details: TransactionDetails::Full,
                    rewards: true,
                },
                &mut writer,
            )
            .await?;
            stream_json_rpc_success_suffix(&mut writer, &Value::from(1))?;
            writer.flush_chunk_async().await?;
            Ok::<usize, String>(writer.capacity())
        };
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let mut hasher = Sha256::new();
        let mut total_bytes = 0usize;
        let mut chunk_count = 0usize;
        let peak_chunk_capacity = {
            let mut produce = std::pin::pin!(produce);
            loop {
                let poll = produce.as_mut().poll(&mut cx);
                while let Ok(chunk) = receiver.try_recv() {
                    let chunk = chunk.map_err(|e| e.to_string())?;
                    total_bytes += chunk.len();
                    chunk_count += 1;
                    hasher.update(&chunk);
                }
                if let std::task::Poll::Ready(res) = poll {
                    break res?;
                }
            }
        };
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&hasher.finalize());
        Ok(StreamRenderStats {
            total_bytes,
            chunk_count,
            peak_chunk_capacity,
            sha256,
        })
    }

    pub fn decode_block_access_full(
        bytes: &[u8],
        row: &ArchiveV2HotBlockIndexRow,
    ) -> std::result::Result<usize, String> {
        let source = client::offline_source();
        let access = decode_block_access_bytes(&source, row, bytes, AccessFetchMode::Full)?;
        let len = access
            .as_ref()
            .and_then(FetchedAccess::full)
            .map(|a| a.pubkeys.len())
            .unwrap_or(0);
        std::hint::black_box(&access);
        Ok(len)
    }

    pub fn decode_zstd_hot_block(
        slot: u64,
        compressed: &[u8],
    ) -> std::result::Result<usize, String> {
        let source = client::offline_source();
        let raw = decode_zstd_block_bytes(&source, slot, compressed)?;
        let len = raw.len();
        std::hint::black_box(&raw);
        Ok(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_exact_partial_response_bounds() {
        assert!(validate_content_range("bytes 10-19/20", 10, 10).is_ok());
        for value in [
            "bytes 0-19/20",
            "bytes 10-20/30",
            "bytes 10-19/19",
            "bytes 10-19/*",
            "10-19/20",
        ] {
            assert!(validate_content_range(value, 10, 10).is_err());
        }
        assert!(validate_content_range("bytes 0-0/1", u64::MAX, 2).is_err());
    }

    #[test]
    fn renders_optional_v1_transaction_config() {
        let value = transaction_config_value(&CompactTransactionConfig {
            priority_fee: Some(42),
            compute_unit_limit: None,
            loaded_accounts_data_size_limit: Some(65_536),
            heap_size: None,
        });
        assert_eq!(
            value,
            json!({"priorityFee":42, "computeUnitLimit":null,
            "loadedAccountsDataSizeLimit":65536, "heapSize":null})
        );
    }

    #[test]
    fn decodes_v1_account_message_after_transaction_config() {
        let message =
            ArchiveV2HotMessagePayload::V1(blockzilla_archive_v2::ArchiveV2HotV1Message {
                header: blockzilla_compact::CompactMessageHeader {
                    num_required_signatures: 1,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 0,
                },
                config: CompactTransactionConfig {
                    priority_fee: Some(42),
                    compute_unit_limit: Some(1_400_000),
                    loaded_accounts_data_size_limit: Some(65_536),
                    heap_size: Some(262_144),
                },
                account_keys: vec![CompactPubkey::Raw([7; 32])],
                recent_blockhash: OwnedCompactRecentBlockhash::Id(3),
                instructions: vec![blockzilla_archive_v2::ArchiveV2HotInstruction {
                    program_id_index: 1,
                    accounts: vec![0],
                    data: ArchiveV2HotInstructionData::Raw(vec![9]),
                }],
            });
        let bytes = wincode::config::serialize(&message, wincode_leb128_config())
            .expect("serialize v1 message");

        let decoded = decode_account_message_lite_bytes(&bytes, 9).expect("decode v1 accounts");

        assert!(matches!(decoded.version, AccountMessageVersion::V1));
        assert_eq!(decoded.header.num_required_signatures, 1);
        assert_eq!(decoded.account_keys, vec![CompactPubkey::Raw([7; 32])]);
        assert_eq!(decoded.program_id_indices, vec![1]);
    }

    #[test]
    fn renders_all_message_versions_for_buffered_and_streaming_paths() {
        let header = blockzilla_compact::CompactMessageHeader {
            num_required_signatures: 0,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 0,
        };
        let legacy =
            ArchiveV2HotMessagePayload::Legacy(blockzilla_archive_v2::ArchiveV2HotLegacyMessage {
                header,
                account_keys: Vec::new(),
                recent_blockhash: OwnedCompactRecentBlockhash::Id(0),
                instructions: Vec::new(),
            });
        let v0 = ArchiveV2HotMessagePayload::V0(blockzilla_archive_v2::ArchiveV2HotV0Message {
            header,
            account_keys: Vec::new(),
            recent_blockhash: OwnedCompactRecentBlockhash::Id(0),
            instructions: Vec::new(),
            address_table_lookups: Vec::new(),
        });
        let v1 = ArchiveV2HotMessagePayload::V1(blockzilla_archive_v2::ArchiveV2HotV1Message {
            header,
            config: CompactTransactionConfig {
                priority_fee: None,
                compute_unit_limit: None,
                loaded_accounts_data_size_limit: None,
                heap_size: None,
            },
            account_keys: Vec::new(),
            recent_blockhash: OwnedCompactRecentBlockhash::Id(0),
            instructions: Vec::new(),
        });

        for (message, expected_value, expected_json) in [
            (&legacy, Value::String("legacy".to_string()), "\"legacy\""),
            (&v0, Value::from(0), "0"),
            (&v1, Value::from(1), "1"),
        ] {
            assert_eq!(message_version_value(message), expected_value);
            let mut writer = JsonByteWriter::with_capacity(8);
            stream_message_version_value(&mut writer, message);
            assert_eq!(
                String::from_utf8(writer.into_inner()).unwrap(),
                expected_json
            );
        }

        for (version, expected_value, expected_json) in [
            (
                AccountMessageVersion::Legacy,
                Value::String("legacy".to_string()),
                "\"legacy\"",
            ),
            (AccountMessageVersion::V0, Value::from(0), "0"),
            (AccountMessageVersion::V1, Value::from(1), "1"),
        ] {
            assert_eq!(version.value(), expected_value);
            let mut writer = JsonByteWriter::with_capacity(8);
            stream_account_message_version_value(&mut writer, &version);
            assert_eq!(
                String::from_utf8(writer.into_inner()).unwrap(),
                expected_json
            );
        }
    }

    #[test]
    fn transaction_error_render_instruction_custom() {
        let decoded = StoredTransactionError::InstructionError(0, InstructionError::Custom(0));
        let mut err = JsonByteWriter::with_capacity(64);
        stream_optional_transaction_error(&mut err, Some(&decoded)).expect("write err");
        assert_eq!(
            String::from_utf8(err.into_inner()).expect("utf8 err"),
            r#"{"InstructionError":[0,{"Custom":0}]}"#
        );

        let mut status = JsonByteWriter::with_capacity(80);
        stream_transaction_status(&mut status, Some(&decoded)).expect("write status");
        assert_eq!(
            String::from_utf8(status.into_inner()).expect("utf8 status"),
            r#"{"Err":{"InstructionError":[0,{"Custom":0}]}}"#
        );
    }

    #[test]
    fn transaction_error_render_borsh_io_error_as_string() {
        let decoded = StoredTransactionError::InstructionError(
            238,
            InstructionError::BorshIoError("Unknown".to_string()),
        );
        let mut err = JsonByteWriter::with_capacity(64);
        stream_optional_transaction_error(&mut err, Some(&decoded)).expect("write err");
        assert_eq!(
            String::from_utf8(err.into_inner()).expect("utf8 err"),
            r#"{"InstructionError":[238,"BorshIoError"]}"#
        );
    }

    #[test]
    fn parses_all_direct_block_route_variants() {
        assert_eq!(
            direct_block_route("/block/123.bin").map(|(mode, slot)| (mode.metric_method(), slot)),
            Some(("getBlock", "123.bin"))
        );
        assert_eq!(
            direct_block_route("/block-lite/123.json")
                .map(|(mode, slot)| (mode.metric_method(), slot)),
            Some(("getBlockLite", "123.json"))
        );
        assert!(direct_block_route("/block/nested/123.bin").is_none());
        for path in ["/archive/block/123.json", "/archive/block/123.bin"] {
            assert_eq!(
                direct_block_route(path).map(|(mode, slot)| (mode.metric_method(), slot)),
                Some(("getBlock", path.rsplit('/').next().unwrap()))
            );
        }
        assert_eq!(
            full_block_route_path("/archive/block/123.resolution"),
            Some("123.resolution")
        );
        for path in [
            "/123.json",
            "/archive/123.json",
            "/archive/block/",
            "/archive/block/nested/123.json",
        ] {
            assert!(direct_block_route(path).is_none(), "{path}");
        }
    }

    #[test]
    fn renders_authoritative_cache_receipts() {
        assert_eq!(cache_receipt_value("hit"), "HIT");
        assert_eq!(cache_receipt_value("miss"), "MISS");
        assert_eq!(cache_receipt_value("uncached"), "UNCACHED");
        assert_eq!(cache_receipt_value("anything-else"), "BYPASS");
    }

    #[test]
    fn renders_archived_logs_after_log_truncated_and_system_logs_with_pubkeys() {
        use blockzilla_primitives::{CompactPubkey, StringTable};
        use blockzilla_program_logs::program_logs::{
            system_program::{NonceAction, PubkeyOrString, SystemAddress, SystemProgramLog},
            token_2022::Token2022Log,
        };

        let program_bytes = [7u8; 32];
        let account_bytes = [9u8; 32];
        let program_b58 = base58_32(&program_bytes);
        let account_b58 = base58_32(&account_bytes);

        let access = FullAccessData {
            version: WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
            flags: 0,
            blockhash: [0u8; 32],
            previous_blockhash: [0u8; 32],
            signature_counts: Vec::new(),
            signatures: bytes::Bytes::new(),
            signatures_base_ordinal: 0,
            pubkeys: vec![
                ArchiveV2BlockAccessPubkey {
                    id: 1,
                    pubkey: program_bytes,
                },
                ArchiveV2BlockAccessPubkey {
                    id: 2,
                    pubkey: account_bytes,
                },
            ],
            v3_packed_pubkeys: Vec::new(),
            blockhashes: Vec::new(),
            vote_hashes: Vec::new(),
        };
        let mut resolver = Resolver {
            access: Some(&access),
            pubkey_hash: Vec::new(),
            pubkey_hash_mask: 0,
            v3_local_direct: false,
            v3_tx_id_len: 0,
            v3_local_raws: &[],
            v3_reward_raws: &[],
            v3_local_to_access: Vec::new(),
            v3_rew_id_to_access: Vec::new(),
            pubkey_quoted_b58: Vec::new(),
            allow_quoted_cache: true,
            log_buf: String::new(),
            #[cfg(test)]
            log_spans: Vec::new(),
        };

        // Regression test for issue #4: a line following `Log truncated` near
        // 10,000 bytes must not be replaced by a second `Log truncated`.
        let mut strings = StringTable::default();
        let padding = "x".repeat(9_955);
        let pad_id = strings.push(&padding);
        let tail_id = strings.push("process_monitor_step end");
        let truncated_stream = CompactLogStream {
            events: vec![
                LogEvent::Plain { text: pad_id },
                LogEvent::LogTruncated,
                LogEvent::ProgramLog(ProgramLog::Unknown(tail_id)),
            ],
            strings,
            data: Default::default(),
        };
        assert!(fill_logs_scratch_with_resolver(
            &mut resolver,
            &truncated_stream
        ));
        let rendered_truncated = resolver
            .log_spans
            .iter()
            .map(|&(s, e)| resolver.log_buf[s as usize..e as usize].to_string())
            .collect::<Vec<_>>();
        assert_eq!(
            rendered_truncated,
            vec![
                padding,
                "Log truncated".to_string(),
                "Program log: process_monitor_step end".to_string(),
            ]
        );

        // Regression test for issue #5: pubkey-bearing SystemProgramLog and
        // Token2022Log events must render using Resolver instead of returning [].
        let mut system_strings = StringTable::default();
        let harvest_err = system_strings.push("InvalidInstruction");
        let system_stream = CompactLogStream {
            events: vec![
                LogEvent::Invoke {
                    program: CompactPubkey::Id(1),
                    depth: 1,
                },
                LogEvent::System(SystemProgramLog::CreateAccountAlreadyInUse {
                    addr: SystemAddress::Debug {
                        address: PubkeyOrString::Pubkey(CompactPubkey::Id(2)),
                        base: None,
                    },
                }),
                LogEvent::System(SystemProgramLog::TransferFromMustSign {
                    from: CompactPubkey::Id(2),
                }),
                LogEvent::System(SystemProgramLog::NonceAccountMustBeWriteable {
                    action: NonceAction::Advance,
                    account: PubkeyOrString::Pubkey(CompactPubkey::Id(2)),
                }),
                LogEvent::ProgramLog(ProgramLog::Token2022(Token2022Log::ErrorHarvestingFrom {
                    account_key: CompactPubkey::Id(2),
                    error: harvest_err,
                })),
                LogEvent::FailureCustomProgramError {
                    program: CompactPubkey::Id(1),
                    code: 0,
                },
            ],
            strings: system_strings,
            data: Default::default(),
        };
        assert!(fill_logs_scratch_with_resolver(
            &mut resolver,
            &system_stream
        ));
        let rendered_system = resolver
            .log_spans
            .iter()
            .map(|&(s, e)| resolver.log_buf[s as usize..e as usize].to_string())
            .collect::<Vec<_>>();
        assert_eq!(
            rendered_system,
            vec![
                format!("Program {program_b58} invoke [1]"),
                format!(
                    "Create Account: account Address {{ address: {account_b58}, base: None }} already in use"
                ),
                format!("Transfer: `from` account {account_b58} must sign"),
                format!("Advance nonce account: Account {account_b58} must be writeable"),
                format!("Program log: Error harvesting from {account_b58}: InvalidInstruction"),
                format!("Program {program_b58} failed: custom program error: 0x0"),
            ]
        );

        // Verify zero-copy direct streaming matches fill_logs_scratch_with_resolver
        // on both streams and rolls back cleanly to [] on any missing pubkey.
        let mut w1 = JsonByteWriter::with_capacity(256);
        stream_log_messages_value(&mut w1, &mut resolver, Some(&truncated_stream)).unwrap();
        assert_eq!(
            w1.into_inner(),
            serde_json::to_vec(&rendered_truncated).unwrap()
        );
        let mut w2 = JsonByteWriter::with_capacity(256);
        stream_log_messages_value(&mut w2, &mut resolver, Some(&system_stream)).unwrap();
        assert_eq!(
            w2.into_inner(),
            serde_json::to_vec(&rendered_system).unwrap()
        );

        let missing_stream = CompactLogStream {
            events: vec![
                LogEvent::Invoke {
                    program: CompactPubkey::Id(1),
                    depth: 1,
                },
                LogEvent::Success {
                    program: CompactPubkey::Id(999),
                },
            ],
            strings: Default::default(),
            data: Default::default(),
        };
        let mut w3 = JsonByteWriter::with_capacity(64);
        w3.raw(b"{\"logs\":");
        // `I8`: An unresolved log pubkey must fail closed instead of silently returning `logMessages: []`.
        let err = stream_log_messages_value(&mut w3, &mut resolver, Some(&missing_stream))
            .expect_err("unresolved log pubkey must return Err");
        assert!(
            err.contains("unresolved log pubkey"),
            "unexpected err: {err}"
        );
        assert_eq!(w3.into_inner(), br#"{"logs":"#);
    }

    #[test]
    fn json_escaped_inner_matches_serde_json_for_all_ascii_and_utf8() {
        let mut s = String::new();
        for b in 0u8..=127 {
            s.push(b as char);
        }
        s.push_str("héllo 🚀 \"quoted\" \\backslash\\ \x00\x08\x0c\n\r\t\x1f\x7f");
        let mut writer = JsonByteWriter::with_capacity(256);
        writer.fast_json_str(&s);
        assert_eq!(writer.into_inner(), serde_json::to_vec(&s).unwrap());
    }

    #[test]
    fn quoted_base58_bytes_matches_reference_across_all_lengths() {
        for len in 0..=96usize {
            for pattern in [0u8, 1, 2, 3] {
                let mut input = vec![0u8; len];
                match pattern {
                    0 => {} // all zeros
                    1 => {
                        for (i, b) in input.iter_mut().enumerate() {
                            *b = ((i as u8).wrapping_mul(37)).wrapping_add(13);
                        }
                    }
                    2 => {
                        for (i, b) in input.iter_mut().enumerate() {
                            *b = if i < len / 3 { 0 } else { 0xff };
                        }
                    }
                    _ => {
                        if let Some(last) = input.last_mut() {
                            *last = 1;
                        }
                    }
                }
                let mut w = JsonByteWriter::with_capacity_unindexed(160);
                w.quoted_base58_bytes(&input);
                let expected = format!(
                    "\"{}\"",
                    blockzilla_rpc_render::base58::encode_to_string(&input)
                );
                assert_eq!(
                    w.into_inner(),
                    expected.as_bytes(),
                    "len={len} pattern={pattern}"
                );
            }
        }
    }

    #[test]
    fn sigv4_streaming_signer_matches_reference_and_reuses_daily_key() {
        let s3 = S3Source::new(
            "https://s3.us-west-004.backblazeb2.com".to_string(),
            "s3.us-west-004.backblazeb2.com",
            "archive bucket",
            "us-west-004".to_string(),
            "AKIAIOSFODNN7EXAMPLE".to_string(),
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
        );
        let date = b"20261130";
        let amz_date = "20261130T161500Z";
        let path = "/compact-v2/epoch-1015/registry+test.bin";
        let (url, auth) = s3.signed_request_parts("GET", path, date, amz_date);
        assert_eq!(
            url,
            "https://s3.us-west-004.backblazeb2.com/archive%20bucket/compact-v2/epoch-1015/registry%2Btest.bin"
        );
        assert!(s3.cached_signing_key.borrow().is_some());

        let expected_canonical = concat!(
            "GET\n",
            "/archive%20bucket/compact-v2/epoch-1015/registry%2Btest.bin\n\n",
            "host:s3.us-west-004.backblazeb2.com\n",
            "x-amz-content-sha256:UNSIGNED-PAYLOAD\n",
            "x-amz-date:20261130T161500Z\n\n",
            "host;x-amz-content-sha256;x-amz-date\n",
            "UNSIGNED-PAYLOAD",
        );
        let expected_sts = format!(
            "AWS4-HMAC-SHA256\n20261130T161500Z\n20261130/us-west-004/s3/aws4_request\n{}",
            hex_lower(&Sha256::digest(expected_canonical.as_bytes()))
        );
        let expected_sig = hex_lower(&hmac_sha256(
            &signing_key(
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "20261130",
                "us-west-004",
            ),
            expected_sts.as_bytes(),
        ));
        assert_eq!(
            auth,
            format!(
                "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261130/us-west-004/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={expected_sig}"
            )
        );
        // Second call on the same UTC date hits the cached signing key.
        let (_, auth_repeat) = s3.signed_request_parts("GET", path, date, amz_date);
        assert_eq!(auth_repeat, auth);
        // Next UTC date rotates the cached signing key cleanly.
        let (_, auth_next_day) =
            s3.signed_request_parts("GET", path, b"20261201", "20261201T000001Z");
        assert_ne!(auth_next_day, auth);
        assert_eq!(s3.cached_signing_key.borrow().unwrap().0, *b"20261201");
    }

    #[test]
    fn validates_prefix_content_range_for_optional_markers() {
        assert_eq!(
            parse_prefix_content_range("bytes 0-51/52", 52).unwrap(),
            (52, 52)
        );
        assert_eq!(
            parse_prefix_content_range("bytes 0-51/100", 52).unwrap(),
            (52, 100)
        );
        assert_eq!(
            parse_prefix_content_range("bytes 0-9/10", 52).unwrap(),
            (10, 10)
        );
        assert!(parse_prefix_content_range("bytes 0-9/52", 52).is_err());
        assert!(parse_prefix_content_range("bytes 1-51/52", 52).is_err());
        assert!(parse_prefix_content_range("bytes 0-52/53", 52).is_err());
    }

    #[test]
    fn zstd_single_frame_scanner_matches_raw_rle_and_concatenated_frames() {
        // Frame 1: single-segment raw block ("hello"), checksum=0
        let mut f1 = vec![0x28, 0xb5, 0x2f, 0xfd, 0x20, 5];
        let hdr1: u32 = (5 << 3) | 1; // last=1, type=0 (raw), size=5
        f1.extend_from_slice(&hdr1.to_le_bytes()[..3]);
        f1.extend_from_slice(b"hello");
        // Frame 2: RLE block (64 bytes of 0x41) with content checksum (4 trailing bytes)
        let mut f2 = vec![0x28, 0xb5, 0x2f, 0xfd, 0x24, 64];
        let hdr2: u32 = (64 << 3) | (1 << 1) | 1; // last=1, type=1 (RLE), size=64
        f2.extend_from_slice(&hdr2.to_le_bytes()[..3]);
        f2.push(0x41);
        f2.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

        let mut concat = Vec::new();
        concat.extend_from_slice(&f1);
        concat.extend_from_slice(&f2);

        assert_eq!(zstd_single_frame_compressed_len(&concat), Some(f1.len()));
        assert_eq!(
            zstd_single_frame_compressed_len(&concat[f1.len()..]),
            Some(f2.len())
        );
        // Truncated frame must return None
        assert_eq!(zstd_single_frame_compressed_len(&f1[..f1.len() - 1]), None);
        assert_eq!(zstd_single_frame_compressed_len(&f2[..f2.len() - 1]), None);

        #[cfg(feature = "cli")]
        {
            let p1 = b"BZV3 frame 0 header repeated data repeated data repeated data 1234567890";
            let p2 = vec![0x5au8; 200_000];
            let p3: Vec<u8> = (0..50_000u32).flat_map(|i| i.to_le_bytes()).collect();
            let c1 = zstd::bulk::compress(p1, 6).unwrap();
            let c2 = zstd::bulk::compress(&p2, 6).unwrap();
            let c3 = zstd::bulk::compress(&p3, 6).unwrap();
            let mut all = Vec::new();
            all.extend_from_slice(&c1);
            all.extend_from_slice(&c2);
            all.extend_from_slice(&c3);
            let mut off = 0;
            for (expected_z, expected_raw) in [(&c1, &p1[..]), (&c2, &p2[..]), (&c3, &p3[..])] {
                let len = zstd_single_frame_compressed_len(&all[off..]).unwrap();
                assert_eq!(len, expected_z.len());
                let (dec, consumed) =
                    decode_one_zstd_frame_with_consumed(&all[off..], 1024 * 1024, 1024 * 1024)
                        .unwrap();
                assert_eq!(consumed, expected_z.len());
                assert_eq!(dec, expected_raw);
                off += len;
            }
            assert_eq!(off, all.len());

            // `I1`: Verify `ruzstd` rejects a corrupted checksum on frames that carry one.
            let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
            enc.set_pledged_src_size(Some(p1.len() as u64)).unwrap();
            enc.include_checksum(true).unwrap();
            std::io::Write::write_all(&mut enc, p1).unwrap();
            let valid_csum = enc.finish().unwrap();
            assert_eq!(
                decode_one_zstd_frame_with_consumed(&valid_csum, 4 * 1024 * 1024, 1024 * 1024)
                    .unwrap()
                    .0,
                p1
            );
            let mut bad_csum = valid_csum.clone();
            *bad_csum.last_mut().unwrap() ^= 0x01;
            let err1 = decode_one_zstd_frame_with_consumed(&bad_csum, 4 * 1024 * 1024, 1024 * 1024)
                .expect_err("corrupted zstd checksum must be rejected by ruzstd");
            assert!(err1.contains("checksum"), "unexpected err: {err1}");
            let err2 =
                decode_zstd_frame_reusable(&bad_csum, 4 * 1024 * 1024, 1024 * 1024, None, true)
                    .expect_err("corrupted zstd checksum must be rejected by ruzstd reusable");
            assert!(err2.contains("checksum"), "unexpected err: {err2}");
        }
    }
}
