//! Range-only reads of the compact query archive, without block-access sidecars.

use super::*;
use crate::archive_schema::{
    CURRENT_MESSAGE_MARKER_BYTES, CURRENT_MESSAGE_MARKER_FILE, LEGACY_METADATA_MARKER_BYTES,
    LEGACY_METADATA_MARKER_FILE, MAY24_MESSAGE_MARKER_BYTES, MAY24_MESSAGE_MARKER_FILE,
    MessageSchema, MetadataSchema,
};
use crate::slot_index::{
    self, AnySlotIndexHeader, SlotIndexHeader, SlotIndexHeaderV2, SlotIndexHeaderV3, SlotIndexRow,
    SlotIndexRowV2, SlotIndexRowV3,
};
use blockzilla_archive_v2::{
    ARCHIVE_V2_BLOCK_INDEX_FILE, ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
    ARCHIVE_V2_HOT_INDEX_HEADER_LEN, ARCHIVE_V2_HOT_INDEX_MAGIC, ARCHIVE_V2_HOT_INDEX_ROW_LEN,
    ARCHIVE_V2_HOT_INDEX_VERSION, ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_FILE, ARCHIVE_V2_SIGNATURES_FILE,
    ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK, ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
    ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN, ARCHIVE_V3_BLOCKHASH_REGISTRY_MAX_TAIL_ROWS,
    ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD, ARCHIVE_V3_HOT_INDEX_KNOWN_FLAGS,
    ARCHIVE_V3_HOT_INDEX_VERSION, ARCHIVE_V3_KNOWN_TX_FLAGS,
    ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN, ARCHIVE_V3_REPLAY_PROVENANCE_TX_FLAGS,
    ARCHIVE_V3_REWARD_COUNT_DEFERRED, ArchiveV2BlockAccessVoteHash,
    ArchiveV3BlockhashRegistryHeader, ArchiveV3Frame0Context, ArchiveV3Frame0Header,
    decode_merged_blockhash_registry_header_v3, decode_prev_blockhash_tail_v3,
    decode_v3_frame0_with_context, decode_vote_hash_row_v2, is_merged_blockhash_registry_v3,
    is_prev_blockhash_tail_v3, is_v3_frame0, is_valid_archive_v3_zstd_level,
};
use blockzilla_program_logs::{
    program_logs::system_program::{PubkeyOrString, SystemAddress, SystemProgramLog},
    program_logs::token_2022::Token2022Log,
};
use futures_util::{TryStreamExt, stream};

const INDEX_PAGE_ROWS: u64 = 1024;
const V3_FRAME0_PREFIX_BYTES: usize = 16 * 1024;
pub(super) const V3_LEDGER_PREFIX_BYTES: usize = 96 * 1024;
pub(super) const V3_LITE_REWARDS_PREFIX_BYTES: usize = 128 * 1024;
const REGISTRY_PAGE_BYTES: usize = 64 * 1024;
const REGISTRY_HOT_PREFIX_RECORDS: u64 = 65_536;
const REGISTRY_HOT_PREFIX_BYTES: usize = (REGISTRY_HOT_PREFIX_RECORDS as usize) * 32;
const REGISTRY_PREFIX_CACHE_MAX_ENTRIES: usize = 4;
const INDEX_HEADER_CACHE_MAX_ENTRIES: usize = 128;
const SCHEMA_CACHE_MAX_ENTRIES: usize = 128;
const DENSE_HEADER_CACHE_MAX_ENTRIES: usize = 128;
const DENSE_PAGE_CACHE_MAX_PAGES: usize = 384;
const V3_DENSE_PAGE_ROWS: u64 = 1024;
const INDEX_PAGE_CACHE_MAX_PAGES: usize = 128;
const PUBKEY_TAIL_CACHE_MAX_EPOCHS: usize = 4;
const PUBKEY_TAIL_CACHE_MAX_KEYS_PER_EPOCH: usize = 32_768;
const MIN_EDGE_CACHE_PAGE_BYTES: usize = 4 * 1024;
/// Adaptive `2 MiB` R2 slab caching: purely random 1st-touch slots do exact tight R2 reads
/// (0% read amplification); 2nd+ touch to the same aligned `2 MiB` slab caches it in both
/// PoP `Cache::default()` (`3-10 ms` HITs) and a 2-slab (`4 MiB` max) isolate RAM LRU (`0.00 ms` HITs).
pub(super) const R2_SLAB_BYTES: u64 = 2 * 1024 * 1024;
const R2_SLAB_MAX_BLOCK_LEN: usize = 1024 * 1024;
const RECENT_R2_SLABS_MAX: usize = 64;
const HOT_R2_SLABS_MAX: usize = 6;

struct CachedR2Slab {
    key: String,
    bytes: Rc<[u8]>,
}

struct RegistryPrefixEntry {
    key: String,
    total_size: u64,
    bytes: Rc<[u8]>,
}

struct PubkeyTailEpochCache {
    key: String,
    keys: rustc_hash::FxHashMap<u64, [u8; 32]>,
}

struct PubkeyReverseEpochCache {
    key: String,
    ids: rustc_hash::FxHashMap<[u8; 32], Option<u32>>,
}

#[derive(Clone)]
struct CachedDenseHeader {
    file_name: &'static str,
    header: AnySlotIndexHeader,
    canonical_v3: bool,
    compact_hot_payload: bool,
}

struct CachedDensePage {
    epoch_key: String,
    page_start: u64,
    bytes: Rc<[u8]>,
    prev_produced_slot: Option<u64>,
}

struct CachedBlockhashWindow {
    epoch_key: String,
    first_body: u64,
    bytes: Rc<[u8]>,
}

struct CachedIndexPage {
    epoch_key: String,
    first_slot: u64,
    last_slot: u64,
    blocks: u64,
    blocks_bytes: u64,
    canonical_v3: bool,
    compact_hot_payload: bool,
    inline_signatures: bool,
    blocks_short_name: bool,
    rows: Rc<[ArchiveV2HotBlockIndexRow]>,
}

const PUBKEY_REVERSE_CACHE_MAX_KEYS_PER_EPOCH: usize = 4_096;

thread_local! {
    /// Bounded isolate-local LRU cache for immutable `registry.bin[0..2 MiB]` hot prefixes
    /// (seeded top-65,536 pubkeys from prior epoch in Canonical Compact V3).
    /// Caps memory at 8 epochs * 2 MiB = 16 MiB while serving 75-100% of pubkeys in ~0.01ms.
    static REGISTRY_PREFIX_CACHE: RefCell<Vec<RegistryPrefixEntry>> = const { RefCell::new(Vec::new()) };
    /// Bounded isolate-local cache for immutable 36-byte `archive-v2-blocks.index` headers
    /// so warm isolates skip header range + object_size Edge Cache lookups completely.
    static INDEX_HEADER_CACHE: RefCell<rustc_hash::FxHashMap<String, IndexHeader>> =
        RefCell::new(rustc_hash::FxHashMap::default());
    static SCHEMA_CACHE: RefCell<rustc_hash::FxHashMap<String, Schemas>> =
        RefCell::new(rustc_hash::FxHashMap::default());
    static DENSE_HEADER_CACHE: RefCell<rustc_hash::FxHashMap<String, CachedDenseHeader>> =
        RefCell::new(rustc_hash::FxHashMap::default());
    static BLOCKHASH_HEADER_CACHE: RefCell<
        rustc_hash::FxHashMap<String, Option<ArchiveV3BlockhashRegistryHeader>>,
    > = RefCell::new(rustc_hash::FxHashMap::default());
    static BLOCKHASH_WINDOW_CACHE: RefCell<Vec<CachedBlockhashWindow>> =
        const { RefCell::new(Vec::new()) };
    static DENSE_PAGE_CACHE: RefCell<Vec<CachedDensePage>> = const { RefCell::new(Vec::new()) };
    static WARMING_DENSE_PAGES: RefCell<rustc_hash::FxHashSet<(String, u64)>> =
        RefCell::new(rustc_hash::FxHashSet::default());
    static WARMING_REGISTRY_PREFIXES: RefCell<rustc_hash::FxHashSet<String>> =
        RefCell::new(rustc_hash::FxHashSet::default());
    static RECENT_R2_SLABS: RefCell<std::collections::VecDeque<(String, u64)>> =
        const { RefCell::new(std::collections::VecDeque::new()) };
    static HOT_R2_SLABS: RefCell<Vec<CachedR2Slab>> = const { RefCell::new(Vec::new()) };
    static WARMING_R2_SLABS: RefCell<rustc_hash::FxHashSet<String>> =
        RefCell::new(rustc_hash::FxHashSet::default());
    static INDEX_PAGE_CACHE: RefCell<Vec<CachedIndexPage>> = const { RefCell::new(Vec::new()) };
    /// Bounded isolate-local cache of individual resolved cold pubkeys (`id >= 65_536`)
    /// per epoch (<= 4 epochs * 32,768 keys * ~40 B = ~5 MiB RAM max). Zero gap-padding waste,
    /// zero SHA-256 keys, gives instant RAM hits for repeat slots (`/block-lite`, `.bin`) and
    /// hot current-epoch accounts across adjacent blocks!
    static PUBKEY_TAIL_CACHE: RefCell<Vec<PubkeyTailEpochCache>> = const { RefCell::new(Vec::new()) };
    /// Bounded isolate-local cache of exact MPHF reverse lookups `(epoch, raw_pubkey) -> Option<id>`
    /// so repeated Base58 `/v3/frame0?pubkey=` queries across slots require 0 resolver RTTs.
    static PUBKEY_REVERSE_CACHE: RefCell<Vec<PubkeyReverseEpochCache>> = const { RefCell::new(Vec::new()) };
    /// Reusable zero-allocation metadata reference scan scratch for V2-compat `build_access`.
    static ACCESS_META_SCRATCH: RefCell<crate::wire_decode::RefScanScratch> =
        RefCell::new(crate::wire_decode::RefScanScratch::default());
}

fn get_cached_reverse_pubkey_id(cache_key: &str, raw: &[u8; 32]) -> Option<Option<u32>> {
    PUBKEY_REVERSE_CACHE.with(|cell| {
        let mut epochs = cell.borrow_mut();
        let pos = epochs.iter().position(|e| e.key == cache_key)?;
        if pos != 0 {
            let entry = epochs.remove(pos);
            epochs.insert(0, entry);
        }
        epochs[0].ids.get(raw).copied()
    })
}

fn put_cached_reverse_pubkey_id(cache_key: &str, raw: [u8; 32], id: Option<u32>) {
    PUBKEY_REVERSE_CACHE.with(|cell| {
        let mut epochs = cell.borrow_mut();
        if let Some(pos) = epochs.iter().position(|e| e.key == cache_key) {
            if pos != 0 {
                let entry = epochs.remove(pos);
                epochs.insert(0, entry);
            }
            let map = &mut epochs[0].ids;
            if map.len() >= PUBKEY_REVERSE_CACHE_MAX_KEYS_PER_EPOCH {
                map.clear();
            }
            map.insert(raw, id);
            return;
        }
        if epochs.len() >= PUBKEY_TAIL_CACHE_MAX_EPOCHS {
            epochs.pop();
        }
        let mut ids = rustc_hash::FxHashMap::with_capacity_and_hasher(64, Default::default());
        ids.insert(raw, id);
        epochs.insert(
            0,
            PubkeyReverseEpochCache {
                key: cache_key.to_string(),
                ids,
            },
        );
    });
}

fn lookup_cached_tail_pubkeys(
    cache_key: &str,
    ids: &[u64],
    hits_out: &mut Vec<(u64, [u8; 32])>,
    misses_out: &mut Vec<u64>,
) -> usize {
    PUBKEY_TAIL_CACHE.with(|cell| {
        let mut epochs = cell.borrow_mut();
        let Some(pos) = epochs.iter().position(|e| e.key == cache_key) else {
            misses_out.extend_from_slice(ids);
            return 0;
        };
        if pos != 0 {
            let entry = epochs.remove(pos);
            epochs.insert(0, entry);
        }
        let map = &epochs[0].keys;
        let mut hit_count = 0usize;
        for &id in ids {
            if let Some(&pk) = map.get(&id) {
                hits_out.push((id, pk));
                hit_count += 1;
            } else {
                misses_out.push(id);
            }
        }
        hit_count
    })
}

fn store_cached_tail_pubkeys(cache_key: String, records: &[(u64, [u8; 32])]) {
    if records.is_empty() {
        return;
    }
    PUBKEY_TAIL_CACHE.with(|cell| {
        let mut epochs = cell.borrow_mut();
        let pos = if let Some(pos) = epochs.iter().position(|e| e.key == cache_key) {
            if pos != 0 {
                let entry = epochs.remove(pos);
                epochs.insert(0, entry);
            }
            0
        } else {
            epochs.insert(
                0,
                PubkeyTailEpochCache {
                    key: cache_key,
                    keys: rustc_hash::FxHashMap::with_capacity_and_hasher(
                        records.len().min(4096),
                        Default::default(),
                    ),
                },
            );
            if epochs.len() > PUBKEY_TAIL_CACHE_MAX_EPOCHS {
                epochs.truncate(PUBKEY_TAIL_CACHE_MAX_EPOCHS);
            }
            0
        };
        let map = &mut epochs[pos].keys;
        if map.len() + records.len() > PUBKEY_TAIL_CACHE_MAX_KEYS_PER_EPOCH {
            map.clear();
        }
        for &(id, pk) in records {
            map.insert(id, pk);
        }
    });
}

fn registry_prefix_cache_key(source: &WorkerSource, path: &str) -> Option<String> {
    let generation = source.cache.as_ref()?.generation.as_str();
    Some(format!("{generation}:{path}"))
}

fn isolate_epoch_key(source: &WorkerSource, epoch: u64) -> String {
    let generation = source
        .cache
        .as_ref()
        .map(|c| c.generation.as_str())
        .unwrap_or("");
    format!("{generation}\0{}\0{epoch}", source.archive_prefix)
}

fn get_cached_schemas(key: &str) -> Option<Schemas> {
    SCHEMA_CACHE.with(|cell| cell.borrow().get(key).copied())
}

fn put_cached_schemas(key: String, schemas: Schemas) {
    SCHEMA_CACHE.with(|cell| {
        let mut map = cell.borrow_mut();
        if map.len() >= SCHEMA_CACHE_MAX_ENTRIES && !map.contains_key(&key) {
            map.clear();
        }
        map.insert(key, schemas);
    });
}

fn get_cached_dense_header(key: &str) -> Option<CachedDenseHeader> {
    DENSE_HEADER_CACHE.with(|cell| cell.borrow().get(key).cloned())
}

fn put_cached_dense_header(key: String, entry: CachedDenseHeader) {
    DENSE_HEADER_CACHE.with(|cell| {
        let mut map = cell.borrow_mut();
        if map.len() >= DENSE_HEADER_CACHE_MAX_ENTRIES && !map.contains_key(&key) {
            map.clear();
        }
        map.insert(key, entry);
    });
}

fn get_cached_blockhash_header(key: &str) -> Option<Option<ArchiveV3BlockhashRegistryHeader>> {
    BLOCKHASH_HEADER_CACHE.with(|cell| cell.borrow().get(key).copied())
}

fn put_cached_blockhash_header(key: String, header: Option<ArchiveV3BlockhashRegistryHeader>) {
    BLOCKHASH_HEADER_CACHE.with(|cell| {
        let mut map = cell.borrow_mut();
        if map.len() >= DENSE_HEADER_CACHE_MAX_ENTRIES && !map.contains_key(&key) {
            map.clear();
        }
        map.insert(key, header);
    });
}

const BLOCKHASH_WINDOW_CACHE_MAX_ENTRIES: usize = 16;

fn lookup_cached_blockhash_window(epoch_key: &str, body_index: u64) -> Option<[u8; 32]> {
    BLOCKHASH_WINDOW_CACHE.with(|cell| {
        let windows = cell.borrow();
        for w in windows.iter() {
            if w.epoch_key != epoch_key || body_index < w.first_body {
                continue;
            }
            let rel = (body_index - w.first_body) as usize;
            let off = rel * 32;
            if off + 32 <= w.bytes.len() {
                return Some(w.bytes[off..off + 32].try_into().unwrap());
            }
        }
        None
    })
}

fn has_cached_blockhash_window_range(epoch_key: &str, first_body: u64, last_body: u64) -> bool {
    BLOCKHASH_WINDOW_CACHE.with(|cell| {
        let windows = cell.borrow();
        windows.iter().any(|w| {
            if w.epoch_key != epoch_key || first_body < w.first_body {
                return false;
            }
            let w_end = w.first_body + (w.bytes.len() / 32) as u64;
            last_body < w_end
        })
    })
}

fn put_cached_blockhash_window(epoch_key: String, first_body: u64, bytes: Rc<[u8]>) {
    BLOCKHASH_WINDOW_CACHE.with(|cell| {
        let mut windows = cell.borrow_mut();
        if let Some(pos) = windows
            .iter()
            .position(|w| w.first_body == first_body && w.epoch_key == epoch_key)
        {
            windows.remove(pos);
        }
        windows.insert(
            0,
            CachedBlockhashWindow {
                epoch_key,
                first_body,
                bytes,
            },
        );
        if windows.len() > BLOCKHASH_WINDOW_CACHE_MAX_ENTRIES {
            windows.truncate(BLOCKHASH_WINDOW_CACHE_MAX_ENTRIES);
        }
    });
}

fn get_cached_dense_page(epoch_key: &str, page_start: u64) -> Option<(Rc<[u8]>, Option<u64>)> {
    DENSE_PAGE_CACHE.with(|cell| {
        let mut pages = cell.borrow_mut();
        let pos = pages
            .iter()
            .position(|p| p.page_start == page_start && p.epoch_key == epoch_key)?;
        if pos != 0 {
            let entry = pages.remove(pos);
            pages.insert(0, entry);
        }
        Some((Rc::clone(&pages[0].bytes), pages[0].prev_produced_slot))
    })
}

fn put_cached_dense_page(
    epoch_key: String,
    page_start: u64,
    bytes: Rc<[u8]>,
    prev_produced_slot: Option<u64>,
) {
    DENSE_PAGE_CACHE.with(|cell| {
        let mut pages = cell.borrow_mut();
        if let Some(pos) = pages
            .iter()
            .position(|p| p.page_start == page_start && p.epoch_key == epoch_key)
        {
            pages.remove(pos);
        }
        pages.insert(
            0,
            CachedDensePage {
                epoch_key,
                page_start,
                bytes,
                prev_produced_slot,
            },
        );
        if pages.len() > DENSE_PAGE_CACHE_MAX_PAGES {
            pages.truncate(DENSE_PAGE_CACHE_MAX_PAGES);
        }
    });
}

fn lookup_cached_index_page(epoch_key: &str, slot: u64) -> Option<Option<LocatedRow>> {
    INDEX_PAGE_CACHE.with(|cell| {
        let mut pages = cell.borrow_mut();
        let pos = pages.iter().position(|p| {
            p.epoch_key == epoch_key && slot >= p.first_slot && slot <= p.last_slot
        })?;
        if pos != 0 {
            let entry = pages.remove(pos);
            pages.insert(0, entry);
        }
        let page = &pages[0];
        let found = page
            .rows
            .binary_search_by_key(&slot, |row| row.slot)
            .ok()
            .and_then(|idx| {
                let hot = page.rows[idx];
                validate_row_bounds_with_options(&hot, page.blocks_bytes, page.inline_signatures)
                    .ok()?;
                Some(LocatedRow {
                    hot,
                    blocks: page.blocks,
                    dense: None,
                    dense_v2: None,
                    dense_v3: None,
                    canonical_v3: page.canonical_v3,
                    compact_hot_payload: page.compact_hot_payload,
                    inline_signatures: page.inline_signatures,
                    blocks_short_name: page.blocks_short_name,
                })
            });
        Some(found)
    })
}

#[allow(clippy::too_many_arguments)]
fn put_cached_index_page(
    epoch_key: String,
    blocks: u64,
    blocks_bytes: u64,
    canonical_v3: bool,
    compact_hot_payload: bool,
    inline_signatures: bool,
    blocks_short_name: bool,
    rows: Vec<ArchiveV2HotBlockIndexRow>,
) {
    let (Some(first), Some(last)) = (rows.first(), rows.last()) else {
        return;
    };
    let first_slot = first.slot;
    let last_slot = last.slot;
    let rc: Rc<[ArchiveV2HotBlockIndexRow]> = Rc::from(rows.into_boxed_slice());
    INDEX_PAGE_CACHE.with(|cell| {
        let mut pages = cell.borrow_mut();
        if let Some(pos) = pages.iter().position(|p| {
            p.epoch_key == epoch_key && p.first_slot == first_slot && p.last_slot == last_slot
        }) {
            pages.remove(pos);
        }
        pages.insert(
            0,
            CachedIndexPage {
                epoch_key,
                first_slot,
                last_slot,
                blocks,
                blocks_bytes,
                canonical_v3,
                compact_hot_payload,
                inline_signatures,
                blocks_short_name,
                rows: rc,
            },
        );
        if pages.len() > INDEX_PAGE_CACHE_MAX_PAGES {
            pages.truncate(INDEX_PAGE_CACHE_MAX_PAGES);
        }
    });
}

fn get_cached_index_header(source: &WorkerSource, path: &str) -> Option<IndexHeader> {
    let key = registry_prefix_cache_key(source, path)?;
    INDEX_HEADER_CACHE.with(|cell| cell.borrow().get(&key).copied())
}

fn put_cached_index_header(source: &WorkerSource, path: &str, header: IndexHeader) {
    let Some(key) = registry_prefix_cache_key(source, path) else {
        return;
    };
    INDEX_HEADER_CACHE.with(|cell| {
        let mut map = cell.borrow_mut();
        if map.len() >= INDEX_HEADER_CACHE_MAX_ENTRIES && !map.contains_key(&key) {
            map.clear();
        }
        map.insert(key, header);
    });
}

fn get_cached_registry_prefix(key: &str) -> Option<(u64, Rc<[u8]>)> {
    REGISTRY_PREFIX_CACHE.with(|cell| {
        let mut entries = cell.borrow_mut();
        let pos = entries.iter().position(|e| e.key == key)?;
        if pos != 0 {
            let entry = entries.remove(pos);
            entries.insert(0, entry);
        }
        Some((entries[0].total_size, Rc::clone(&entries[0].bytes)))
    })
}

fn put_cached_registry_prefix(key: String, total_size: u64, bytes: Rc<[u8]>) {
    REGISTRY_PREFIX_CACHE.with(|cell| {
        let mut entries = cell.borrow_mut();
        if let Some(pos) = entries.iter().position(|e| e.key == key) {
            entries.remove(pos);
        }
        entries.insert(
            0,
            RegistryPrefixEntry {
                key,
                total_size,
                bytes,
            },
        );
        if entries.len() > REGISTRY_PREFIX_CACHE_MAX_ENTRIES {
            entries.truncate(REGISTRY_PREFIX_CACHE_MAX_ENTRIES);
        }
    });
}

#[inline]
pub(super) fn r2_slab_window(
    offset: u64,
    len: usize,
    object_size: u64,
) -> Option<(u64, usize, usize)> {
    if len == 0 || len > R2_SLAB_MAX_BLOCK_LEN || object_size == 0 {
        return None;
    }
    let end = offset.checked_add(len as u64)?;
    if end > object_size {
        return None;
    }
    let slab_start = offset & !(R2_SLAB_BYTES - 1);
    let slab_end = slab_start.saturating_add(R2_SLAB_BYTES).min(object_size);
    if end > slab_end {
        return None;
    }
    let slab_len = usize::try_from(slab_end - slab_start).ok()?;
    let rel_start = usize::try_from(offset - slab_start).ok()?;
    Some((slab_start, slab_len, rel_start))
}

fn r2_slab_cache_key(
    source: &WorkerSource,
    path: &str,
    etag: Option<&str>,
    object_size: u64,
    slab_start: u64,
    slab_len: usize,
) -> Option<String> {
    if source
        .profile
        .as_ref()
        .is_some_and(ProfileHandle::source_ranges_only)
    {
        return None;
    }
    let norm_etag = match etag {
        None | Some("") | Some("\"*\"") | Some("*") => "*",
        Some(e) => e,
    };
    source.range_cache_key(
        &format!("r2slab\0{path}\0{norm_etag}\0{object_size}"),
        slab_start,
        slab_len,
    )
}

fn touch_r2_slab(path: &str, slab_start: u64) -> bool {
    RECENT_R2_SLABS.with(|cell| {
        let mut ring = cell.borrow_mut();
        if let Some(pos) = ring.iter().position(|(p, s)| *s == slab_start && p == path) {
            if let Some(item) = ring.remove(pos) {
                ring.push_back(item);
            }
            return true;
        }
        if ring.len() >= RECENT_R2_SLABS_MAX {
            ring.pop_front();
        }
        ring.push_back((path.to_string(), slab_start));
        false
    })
}

fn get_hot_r2_slab(key: &str) -> Option<Rc<[u8]>> {
    HOT_R2_SLABS.with(|cell| {
        let mut slabs = cell.borrow_mut();
        let pos = slabs.iter().position(|s| s.key == key)?;
        if pos != 0 {
            let entry = slabs.remove(pos);
            slabs.insert(0, entry);
        }
        Some(Rc::clone(&slabs[0].bytes))
    })
}

fn put_hot_r2_slab(key: String, bytes: Rc<[u8]>) {
    HOT_R2_SLABS.with(|cell| {
        let mut slabs = cell.borrow_mut();
        if let Some(pos) = slabs.iter().position(|s| s.key == key) {
            slabs.remove(pos);
        }
        slabs.insert(0, CachedR2Slab { key, bytes });
        if slabs.len() > HOT_R2_SLABS_MAX {
            slabs.truncate(HOT_R2_SLABS_MAX);
        }
    });
}

fn try_claim_slab_warm(key: &str) -> bool {
    WARMING_R2_SLABS.with(|cell| {
        let mut set = cell.borrow_mut();
        if set.len() > 128 {
            set.clear();
        }
        set.insert(key.to_string())
    })
}

fn release_slab_warm(key: &str) {
    WARMING_R2_SLABS.with(|cell| {
        cell.borrow_mut().remove(key);
    });
}

/// Deduplicated background warm of an aligned `2 MiB` R2/S3 slab into BOTH isolate RAM
/// (`HOT_R2_SLABS`, 0.00 ms hits) AND PoP Edge Cache (`Cache::default()`, 2-5 ms hits).
/// Checks PoP `Cache::default()` FIRST so sibling isolates in the same PoP never issue
/// duplicate `2 MiB` origin GETs! Never stalls any live request's critical path.
fn maybe_warm_r2_slab_in_background(
    source: &WorkerSource,
    path: &str,
    etag: Option<&str>,
    object_size: u64,
    slab_start: u64,
    slab_len: usize,
    slab_key: String,
) {
    let Some(cache) = &source.cache else {
        return;
    };
    if get_hot_r2_slab(&slab_key).is_some() {
        return;
    }
    if !try_claim_slab_warm(&slab_key) {
        return;
    }
    let mut bg_source = source.clone();
    bg_source.profile = None;
    let path_owned = path.to_string();
    let etag_owned = etag.map(str::to_string);
    cache.context.wait_until(async move {
        // 1. Check PoP Cache::default() first — avoids duplicate origin GETs across sibling isolates!
        if let Ok(Some(mut resp)) = Cache::default().get(slab_key.clone(), false).await {
            let cl = resp
                .headers()
                .get("Content-Length")
                .ok()
                .flatten()
                .and_then(|s| s.parse::<usize>().ok());
            if resp.status_code() == 200
                && cl == Some(slab_len)
                && let Ok(bytes) = resp.bytes().await
                && bytes.len() == slab_len
            {
                put_hot_r2_slab(slab_key.clone(), Rc::from(bytes.into_boxed_slice()));
                release_slab_warm(&slab_key);
                return;
            }
        }
        // 2. Origin miss — fetch aligned 2 MiB slab once and populate both PoP Cache and isolate RAM.
        if let Ok((bytes, fetched_etag, fetched_size)) = bg_source
            .get_range_with_meta(&path_owned, slab_start, slab_len)
            .await
        {
            let etag_ok = match etag_owned.as_deref() {
                None | Some("") | Some("\"*\"") | Some("*") => true,
                Some(expected) => fetched_etag == expected,
            };
            if bytes.len() == slab_len && fetched_size == object_size && etag_ok {
                if let Ok(mut cached_resp) = Response::from_bytes(bytes.clone()) {
                    let _ = cached_resp
                        .headers_mut()
                        .set("Cache-Control", BLOCK_CACHE_CONTROL);
                    let _ = cached_resp
                        .headers_mut()
                        .set("Content-Length", &slab_len.to_string());
                    let _ = Cache::default().put(slab_key.clone(), cached_resp).await;
                }
                put_hot_r2_slab(slab_key.clone(), Rc::from(bytes.into_boxed_slice()));
            }
        }
        release_slab_warm(&slab_key);
    });
}

/// Midpoint sequential read-ahead: when a slab HIT reaches the upper half of a `2 MiB` slab,
/// kick off ONE deduplicated background warm for the next `2 MiB` slab (`slab_start + 2 MiB`)
/// so sequential scans cross `2 MiB` boundaries with ZERO `200 ms` S3/R2 stalls!
fn maybe_readahead_next_r2_slab(
    source: &WorkerSource,
    path: &str,
    etag: Option<&str>,
    object_size: u64,
    slab_start: u64,
    rel_end: usize,
) {
    if rel_end < (R2_SLAB_BYTES as usize) / 2 {
        return;
    }
    let next_start = slab_start.saturating_add(R2_SLAB_BYTES);
    if next_start >= object_size {
        return;
    }
    let next_len = (object_size - next_start).min(R2_SLAB_BYTES) as usize;
    if next_len == 0 {
        return;
    }
    let Some(next_key) = r2_slab_cache_key(source, path, etag, object_size, next_start, next_len)
    else {
        return;
    };
    if get_hot_r2_slab(&next_key).is_some() {
        return;
    }
    maybe_warm_r2_slab_in_background(
        source,
        path,
        etag,
        object_size,
        next_start,
        next_len,
        next_key,
    );
}

/// Stitch a block that straddles a `2 MiB` slab boundary directly from isolate RAM when both
/// adjacent slabs are already hot (eliminates ~8% boundary misses on `ep800` sequential scans!).
fn try_get_cross_boundary_hot_slab(
    source: &WorkerSource,
    path: &str,
    offset: u64,
    len: usize,
    etag: Option<&str>,
    object_size: u64,
) -> Option<Vec<u8>> {
    if len == 0 || len > R2_SLAB_MAX_BLOCK_LEN || object_size == 0 {
        return None;
    }
    let end = offset.checked_add(len as u64)?;
    if end > object_size {
        return None;
    }
    let slab0_start = offset & !(R2_SLAB_BYTES - 1);
    let slab0_end = slab0_start.saturating_add(R2_SLAB_BYTES).min(object_size);
    if end <= slab0_end || slab0_end >= object_size {
        return None;
    }
    let slab0_len = usize::try_from(slab0_end - slab0_start).ok()?;
    let slab1_start = slab0_end;
    let slab1_end = slab1_start.saturating_add(R2_SLAB_BYTES).min(object_size);
    if end > slab1_end {
        return None;
    }
    let slab1_len = usize::try_from(slab1_end - slab1_start).ok()?;
    let key0 = r2_slab_cache_key(source, path, etag, object_size, slab0_start, slab0_len)?;
    let key1 = r2_slab_cache_key(source, path, etag, object_size, slab1_start, slab1_len)?;
    let s0 = get_hot_r2_slab(&key0)?;
    if s0.len() != slab0_len {
        return None;
    }
    let Some(s1) = get_hot_r2_slab(&key1) else {
        maybe_warm_r2_slab_in_background(
            source,
            path,
            etag,
            object_size,
            slab1_start,
            slab1_len,
            key1,
        );
        return None;
    };
    if s1.len() != slab1_len {
        return None;
    }
    let rel0 = usize::try_from(offset - slab0_start).ok()?;
    let head_len = slab0_len - rel0;
    let tail_len = len - head_len;
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(&s0[rel0..]);
    out.extend_from_slice(&s1[..tail_len]);
    source.storage_metrics.memory_hit();
    maybe_readahead_next_r2_slab(source, path, etag, object_size, slab1_start, tail_len);
    Some(out)
}

/// Adaptive `2 MiB` R2/S3 slab reader returning exact slice bytes `[offset..offset+len)`.
/// - On `ArchiveBackend::S3`, checks PoP `Cache::default()` on 1st touch too (saves 200+ ms
///   cross-ocean S3 RTT whenever a sibling isolate already warmed the slab), while still gating
///   origin background warming on 2nd touch (0% read amplification on random traffic).
/// - Triggers midpoint read-ahead of the next `2 MiB` slab on hits and stitches cross-boundary
///   blocks directly from RAM when adjacent slabs are hot.
pub(super) async fn try_get_r2_slab_bytes(
    source: &WorkerSource,
    path: &str,
    offset: u64,
    len: usize,
    etag: Option<&str>,
    object_size: u64,
) -> Option<Vec<u8>> {
    if !path.ends_with(".zstd") {
        return None;
    }
    let Some((slab_start, slab_len, rel_start)) = r2_slab_window(offset, len, object_size) else {
        return try_get_cross_boundary_hot_slab(source, path, offset, len, etag, object_size);
    };
    let slab_key = r2_slab_cache_key(source, path, etag, object_size, slab_start, slab_len)?;
    if let Some(slab) = get_hot_r2_slab(&slab_key) {
        if slab.len() == slab_len {
            source.storage_metrics.memory_hit();
            maybe_readahead_next_r2_slab(
                source,
                path,
                etag,
                object_size,
                slab_start,
                rel_start + len,
            );
            return Some(slab[rel_start..rel_start + len].to_vec());
        }
    }
    let touched = touch_r2_slab(path, slab_start);
    let is_s3 = matches!(source.backend, ArchiveBackend::S3(_));
    if !touched && !is_s3 {
        return None;
    }
    if let Ok(Some(mut resp)) = Cache::default().get(slab_key.clone(), false).await {
        let cl = resp
            .headers()
            .get("Content-Length")
            .ok()
            .flatten()
            .and_then(|s| s.parse::<usize>().ok());
        if resp.status_code() == 200
            && cl == Some(slab_len)
            && let Ok(bytes) = resp.bytes().await
            && bytes.len() == slab_len
        {
            source.storage_metrics.edge_hit();
            let slice = bytes[rel_start..rel_start + len].to_vec();
            put_hot_r2_slab(slab_key, Rc::from(bytes.into_boxed_slice()));
            maybe_readahead_next_r2_slab(
                source,
                path,
                etag,
                object_size,
                slab_start,
                rel_start + len,
            );
            return Some(slice);
        }
    }
    if touched {
        maybe_warm_r2_slab_in_background(
            source,
            path,
            etag,
            object_size,
            slab_start,
            slab_len,
            slab_key,
        );
    }
    None
}

/// Adaptive `2 MiB` R2/S3 slab reader returning a zero-WASM-copy native `ReadableStream` `Response`
/// for `.bin` bundles (`BZV3 v6`):
/// - On `ArchiveBackend::S3`, checks PoP `Cache::default()` on 1st touch so sibling isolates in
///   the same PoP share cached slabs immediately (`~2 ms` instead of `200+ ms` S3 RTT!).
/// - Triggers midpoint read-ahead of the next `2 MiB` slab on hits and stitches cross-boundary
///   blocks directly from RAM when adjacent slabs are hot.
#[cfg(target_arch = "wasm32")]
pub(super) async fn try_get_r2_slab_native_stream(
    source: &WorkerSource,
    path: &str,
    offset: u64,
    len: usize,
    etag: Option<&str>,
    object_size: u64,
) -> Option<Response> {
    if !path.ends_with(".zstd") {
        return None;
    }
    let Some((slab_start, slab_len, rel_start)) = r2_slab_window(offset, len, object_size) else {
        let stitched =
            try_get_cross_boundary_hot_slab(source, path, offset, len, etag, object_size)?;
        let bytes_resp = Response::from_bytes(stitched).ok()?;
        let web_resp: worker::web_sys::Response = bytes_resp.into();
        let stream = web_resp.body()?;
        return Response::from_body(worker::ResponseBody::Stream(stream)).ok();
    };
    let slab_key = r2_slab_cache_key(source, path, etag, object_size, slab_start, slab_len)?;
    if let Some(slab) = get_hot_r2_slab(&slab_key)
        && slab.len() == slab_len
    {
        source.storage_metrics.memory_hit();
        maybe_readahead_next_r2_slab(source, path, etag, object_size, slab_start, rel_start + len);
        let bytes_resp = Response::from_bytes(slab[rel_start..rel_start + len].to_vec()).ok()?;
        let web_resp: worker::web_sys::Response = bytes_resp.into();
        let stream = web_resp.body()?;
        return Response::from_body(worker::ResponseBody::Stream(stream)).ok();
    }
    let touched = touch_r2_slab(path, slab_start);
    let is_s3 = matches!(source.backend, ArchiveBackend::S3(_));
    if !touched && !is_s3 {
        return None;
    }
    if let Ok(Some(resp)) = Cache::default().get(slab_key.clone(), false).await {
        let cl = resp
            .headers()
            .get("Content-Length")
            .ok()
            .flatten()
            .and_then(|s| s.parse::<usize>().ok());
        if resp.status_code() == 200 && cl == Some(slab_len) {
            source.storage_metrics.edge_hit();
            maybe_warm_r2_slab_in_background(
                source,
                path,
                etag,
                object_size,
                slab_start,
                slab_len,
                slab_key.clone(),
            );
            maybe_readahead_next_r2_slab(
                source,
                path,
                etag,
                object_size,
                slab_start,
                rel_start + len,
            );
            let (_, body) = resp.into_parts();
            if let Ok(sliced) = super::stream_parts::slice_native_stream(body, rel_start, len) {
                return Some(sliced);
            }
        }
    }
    if touched {
        maybe_warm_r2_slab_in_background(
            source,
            path,
            etag,
            object_size,
            slab_start,
            slab_len,
            slab_key,
        );
    }
    None
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) async fn try_get_r2_slab_native_stream(
    source: &WorkerSource,
    path: &str,
    offset: u64,
    len: usize,
    etag: Option<&str>,
    object_size: u64,
) -> Option<Response> {
    let bytes = try_get_r2_slab_bytes(source, path, offset, len, etag, object_size).await?;
    Response::from_bytes(bytes).ok()
}
const MAX_REGISTRY_FAMILY_BYTES: usize = 4 * 1024 * 1024;
const MAX_REGISTRY_COALESCE_GAP_BYTES: usize = 32 * 1024;
const MAX_REGISTRY_RANGE_BYTES: usize = 256 * 1024;
const MAX_REGISTRY_REQUEST_BYTES: usize = 512 * 1024 * 1024;
const REGISTRY_CONCURRENCY: usize = 32;
const S3_MAX_REGISTRY_COALESCE_GAP_BYTES: usize = 512 * 1024;
const S3_MAX_REGISTRY_RANGE_BYTES: usize = 4 * 1024 * 1024;
const S3_MAX_REGISTRY_COALESCE_BUDGET_BYTES: usize = 512 * 1024 * 1024;
const S3_REGISTRY_CONCURRENCY: usize = 8;
const MAX_REFERENCES: usize = 2_097_152;
const MAX_RAW_REFERENCES: usize = 4 * 1024 * 1024;
const MAX_COMPRESSED_BLOCK_BYTES: usize = 96 * 1024 * 1024;
const MAX_UNCOMPRESSED_BLOCK_BYTES: usize = 96 * 1024 * 1024;
const MAX_SIGNATURE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
struct IndexHeader {
    rows: u64,
    blocks_bytes: u64,
    canonical_v3: bool,
    compact_hot_payload: bool,
}

struct LocatedRow {
    hot: ArchiveV2HotBlockIndexRow,
    blocks: u64,
    dense: Option<(SlotIndexHeader, SlotIndexRow)>,
    dense_v2: Option<(SlotIndexHeaderV2, SlotIndexRowV2)>,
    dense_v3: Option<(SlotIndexHeaderV3, SlotIndexRowV3, u64)>,
    canonical_v3: bool,
    compact_hot_payload: bool,
    inline_signatures: bool,
    blocks_short_name: bool,
}

impl LocatedRow {
    #[inline]
    fn blocks_file_name(&self) -> std::borrow::Cow<'static, str> {
        let shard_id = self.dense_v3.as_ref().and_then(|(h, r, _)| r.shard_id(h));
        crate::v3_resolution::v3_blocks_file_name(self.blocks_short_name, shard_id)
    }

    #[inline]
    fn known_blockhash_registry_bytes(&self) -> Option<u64> {
        self.dense
            .as_ref()
            .map(|(h, _)| h.blockhash_registry_bytes)
            .or_else(|| {
                self.dense_v2
                    .as_ref()
                    .map(|(h, _)| h.blockhash_registry_bytes)
            })
            .or_else(|| {
                self.dense_v3
                    .as_ref()
                    .map(|(h, _, _)| h.blockhash_registry_bytes())
            })
    }

    #[inline]
    fn known_registry_bytes(&self) -> Option<u64> {
        self.dense
            .as_ref()
            .map(|(h, _)| h.registry_bytes)
            .or_else(|| self.dense_v2.as_ref().map(|(h, _)| h.registry_bytes))
            .or_else(|| self.dense_v3.as_ref().map(|(h, _, _)| h.registry_bytes()))
    }

    #[inline]
    fn known_vote_hash_row_len(&self) -> Option<u8> {
        self.dense_v3.as_ref().map(|(h, _, _)| h.vote_hash_row_len)
    }

    #[inline]
    fn known_vote_hash_registry_bytes(&self) -> Option<u64> {
        self.dense_v3
            .as_ref()
            .map(|(h, _, _)| h.vote_hash_registry_bytes())
    }

    #[inline]
    fn frame0_compressed_len(&self) -> Option<u32> {
        self.dense_v3
            .as_ref()
            .map(|(_, r, _)| r.f0_len)
            .or_else(|| self.dense_v2.as_ref().map(|(_, r)| r.frame0_compressed_len))
            .filter(|&len| len > 0)
    }

    /// True when the index header allows transaction replay provenance bits (`X2`).
    /// For Definitive V3 (`BZSLOF3!`) this enforces header bit 6 strictly; for legacy
    /// indices without header bit 6 it defaults to `true`.
    #[inline]
    fn allows_replay_provenance(&self) -> bool {
        self.dense_v3
            .as_ref()
            .map_or(true, |(h, _, _)| h.has_replay_backfilled_metadata())
    }

    /// True when this slot uses `BZSLOF3! v4` (`40 B` row) + `BZV3 v6`.
    #[inline]
    fn is_v6_definitive(&self) -> bool {
        self.dense_v3
            .as_ref()
            .is_some_and(|(h, _, _)| h.frame0_v6())
    }

    /// True when the `BZSLOF3!` row sets `INCOMPLETE_METADATA` (`I6`/`X13`).
    #[inline]
    fn has_incomplete_metadata(&self) -> bool {
        self.dense_v3
            .as_ref()
            .is_some_and(|(h, r, _)| r.has_incomplete_metadata_for(h))
    }

    #[inline]
    fn frames_only_len(&self) -> std::result::Result<usize, String> {
        if let Some((h, r, _)) = &self.dense_v3
            && h.is_v4()
        {
            return Ok(r.frames_len_for(h)? as usize);
        }
        let total = self.hot.compressed_len as usize;
        if self.inline_signatures {
            let sig_bytes = (self.hot.signature_count as usize)
                .checked_mul(SIGNATURE_BYTES as usize)
                .ok_or_else(|| "inline signature byte length overflow".to_string())?;
            total
                .checked_sub(sig_bytes)
                .filter(|&n| n > 0)
                .ok_or_else(|| "inline signature bytes exceed compressed block length".to_string())
        } else {
            Ok(total)
        }
    }

    #[inline]
    fn frame0_context(&self) -> std::result::Result<Option<ArchiveV3Frame0Context>, String> {
        self.dense_v3
            .as_ref()
            .filter(|(h, _, _)| !h.is_v4())
            .map(|(h, r, parent_slot)| r.to_frame0_context(h, self.hot.slot, *parent_slot))
            .transpose()
    }

    #[inline]
    fn v6_block_context(
        &self,
    ) -> std::result::Result<Option<blockzilla_archive_v2::V6BlockContext>, String> {
        self.dense_v3
            .as_ref()
            .filter(|(h, _, _)| h.is_v4())
            .map(|(h, r, parent_slot)| r.to_v6_block_context(h, self.hot.slot, *parent_slot))
            .transpose()
    }
}

#[derive(Default)]
struct RegistryBudget {
    bytes: std::cell::Cell<usize>,
    active_reads: std::cell::Cell<usize>,
    waiters: RefCell<Vec<std::task::Waker>>,
}

struct RegistryPermit<'a>(&'a RegistryBudget);

impl Drop for RegistryPermit<'_> {
    fn drop(&mut self) {
        self.0.active_reads.set(self.0.active_reads.get() - 1);
        let waiters = self.0.waiters.take();
        for waiter in waiters {
            waiter.wake();
        }
    }
}

impl RegistryBudget {
    fn reserve(&self, bytes: usize) -> std::result::Result<(), String> {
        let total = self
            .bytes
            .get()
            .checked_add(bytes)
            .filter(|total| *total <= MAX_REGISTRY_REQUEST_BYTES)
            .ok_or_else(|| "block registry reads exceed the request byte limit".to_string())?;
        self.bytes.set(total);
        Ok(())
    }

    fn try_reserve(&self, bytes: usize) -> bool {
        self.try_reserve_up_to(bytes, MAX_REGISTRY_REQUEST_BYTES)
    }

    fn try_reserve_up_to(&self, bytes: usize, limit: usize) -> bool {
        let Some(total) = self
            .bytes
            .get()
            .checked_add(bytes)
            .filter(|total| *total <= limit)
        else {
            return false;
        };
        self.bytes.set(total);
        true
    }

    async fn acquire(&self) -> RegistryPermit<'_> {
        self.acquire_with_limit(REGISTRY_CONCURRENCY).await
    }

    async fn acquire_with_limit(&self, concurrency: usize) -> RegistryPermit<'_> {
        future::poll_fn(|context| {
            let active = self.active_reads.get();
            if active < concurrency {
                self.active_reads.set(active + 1);
                return std::task::Poll::Ready(RegistryPermit(self));
            }
            let mut waiters = self.waiters.borrow_mut();
            if !waiters
                .iter()
                .any(|waiter| waiter.will_wake(context.waker()))
            {
                waiters.push(context.waker().clone());
            }
            std::task::Poll::Pending
        })
        .await
    }
}

async fn prefetch_signatures(
    source: &WorkerSource,
    epoch: u64,
    row: &ArchiveV2HotBlockIndexRow,
    mode: AccessFetchMode,
) -> std::result::Result<Vec<u8>, String> {
    if matches!(mode, AccessFetchMode::None | AccessFetchMode::BlockhashOnly) {
        return Ok(Vec::new());
    }
    let offset = row
        .first_signature_ordinal
        .checked_mul(SIGNATURE_BYTES)
        .ok_or_else(|| "signature offset overflow".to_string())?;
    source
        .get_cached_range(
            &epoch_file(&source.signatures_prefix, epoch, ARCHIVE_V2_SIGNATURES_FILE),
            offset,
            row.signature_count as usize * SIGNATURE_BYTES as usize,
        )
        .await
}

/// Optimistic small `signatures.bin` prefetch in Wave 2 (overlapping BOTH `blocks.zstd`
/// and `bz-2 POST /v1/resolve-ids`!) when `only_tx_indices` targets low transaction indices
/// (`max_idx <= 8`, covering 100% of `tx=0` lookups with `<= 512 B` and `tx <= 8` with `<= 1,408 B`).
fn optimistic_surgical_sig_count(
    row: &ArchiveV2HotBlockIndexRow,
    only_tx_indices: &[u32],
) -> Option<u32> {
    let max_idx = *only_tx_indices.iter().max()?;
    if row.signature_count == 0 || max_idx > 8 {
        return None;
    }
    let want = if max_idx == 0 {
        8
    } else {
        (max_idx + 1).saturating_mul(2).saturating_add(4)
    };
    Some(row.signature_count.min(want))
}

fn surgical_signatures_end_ord(block: &HotBlockData, only_tx_indices: &[u32]) -> Option<usize> {
    let mut max_ti = None;
    for &idx in only_tx_indices {
        let i = idx as usize;
        if i < block.tx_rows.len() {
            max_ti = Some(max_ti.map_or(i, |cur: usize| cur.max(i)));
        }
    }
    let Some(max_ti) = max_ti else {
        return Some(0);
    };
    let mut end_ord = 0usize;
    for tx in block.tx_rows.iter().take(max_ti + 1) {
        end_ord = end_ord.checked_add(usize::from(tx.signature_count))?;
    }
    Some(end_ord)
}

async fn prefetch_optimistic_surgical_signatures(
    source: &WorkerSource,
    epoch: u64,
    location: &LocatedRow,
    sig_count: u32,
) -> std::result::Result<Vec<u8>, String> {
    let byte_len = sig_count as usize * SIGNATURE_BYTES as usize;
    if location.inline_signatures {
        let frames_len = location.frames_only_len()? as u64;
        let offset = location
            .hot
            .compressed_offset
            .checked_add(frames_len)
            .ok_or_else(|| "inline signature offset overflow".to_string())?;
        return source
            .get_cached_range(
                &epoch_file(&source.archive_prefix, epoch, &location.blocks_file_name()),
                offset,
                byte_len,
            )
            .await;
    }
    let offset = location
        .hot
        .first_signature_ordinal
        .checked_mul(SIGNATURE_BYTES)
        .ok_or_else(|| "signature offset overflow".to_string())?;
    source
        .get_cached_range(
            &epoch_file(&source.signatures_prefix, epoch, ARCHIVE_V2_SIGNATURES_FILE),
            offset,
            byte_len,
        )
        .await
}

/// Surgical signature range fetch for `only_tx_indices` (`1..=4` transactions):
/// computes exact `first_signature_ordinal + sum_{j < tx_index} sig_count[j]` from
/// `block.tx_rows` and reads ONLY the exact 64-byte (or narrow multi-tx) signature slice
/// instead of downloading the entire block's `signatures.bin` (~15–150 KB).
async fn fetch_surgical_signatures(
    source: &WorkerSource,
    epoch: u64,
    location: &LocatedRow,
    block: &HotBlockData,
    only_tx_indices: &[u32],
) -> std::result::Result<(usize, Vec<u8>), String> {
    let row = &location.hot;
    if row.signature_count == 0 || only_tx_indices.is_empty() {
        return Ok((0, Vec::new()));
    }
    let mut min_ti = usize::MAX;
    let mut max_ti = 0usize;
    let mut any_valid = false;
    for &idx in only_tx_indices {
        let idx_usize = idx as usize;
        if idx_usize < block.tx_rows.len() {
            min_ti = min_ti.min(idx_usize);
            max_ti = max_ti.max(idx_usize);
            any_valid = true;
        }
    }
    if !any_valid {
        return Ok((0, Vec::new()));
    }
    let mut running_ord = 0usize;
    let mut min_sig_ord = 0usize;
    let mut max_sig_end = 0usize;
    for (ti, tx) in block.tx_rows.iter().enumerate().take(max_ti + 1) {
        if ti == min_ti {
            min_sig_ord = running_ord;
        }
        running_ord = running_ord
            .checked_add(usize::from(tx.signature_count))
            .ok_or_else(|| "surgical signature ordinal overflow".to_string())?;
        if ti == max_ti {
            max_sig_end = running_ord;
        }
    }
    let count = max_sig_end.saturating_sub(min_sig_ord);
    if count == 0 {
        return Ok((min_sig_ord, Vec::new()));
    }
    let byte_len = count
        .checked_mul(SIGNATURE_BYTES as usize)
        .ok_or_else(|| "surgical signature length overflow".to_string())?;
    if location.inline_signatures {
        let frames_len = location.frames_only_len()? as u64;
        let inline_base = row
            .compressed_offset
            .checked_add(frames_len)
            .ok_or_else(|| "inline signature offset overflow".to_string())?;
        let (base_ord, read_off, read_len) = if byte_len <= 4096 {
            let off = inline_base
                .checked_add(
                    (min_sig_ord as u64)
                        .checked_mul(SIGNATURE_BYTES)
                        .ok_or("sig off overflow")?,
                )
                .ok_or("inline sig off overflow")?;
            (min_sig_ord, off, byte_len)
        } else {
            let full_len = (row.signature_count as usize)
                .checked_mul(SIGNATURE_BYTES as usize)
                .ok_or("inline sig full len overflow")?;
            (0, inline_base, full_len)
        };
        let bytes = source
            .get_cached_range(
                &epoch_file(&source.archive_prefix, epoch, &location.blocks_file_name()),
                read_off,
                read_len,
            )
            .await?;
        return Ok((base_ord, bytes));
    }
    if byte_len <= 4096 {
        let byte_offset = row
            .first_signature_ordinal
            .checked_add(min_sig_ord as u64)
            .and_then(|ord| ord.checked_mul(SIGNATURE_BYTES))
            .ok_or_else(|| "surgical signature offset overflow".to_string())?;
        let bytes = source
            .get_cached_range(
                &epoch_file(&source.signatures_prefix, epoch, ARCHIVE_V2_SIGNATURES_FILE),
                byte_offset,
                byte_len,
            )
            .await?;
        Ok((min_sig_ord, bytes))
    } else {
        let bytes = prefetch_signatures(source, epoch, row, AccessFetchMode::FullNoRewards).await?;
        Ok((0, bytes))
    }
}

async fn warm_registry_sizes(
    source: &WorkerSource,
    epoch: u64,
    location: &LocatedRow,
    mode: AccessFetchMode,
) -> std::result::Result<(), String> {
    if mode == AccessFetchMode::None
        || location.dense.is_some()
        || location.dense_v2.is_some()
        || location.dense_v3.is_some()
    {
        return Ok(());
    }
    let blockhash_path = epoch_file(
        &source.archive_prefix,
        epoch,
        ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
    );
    if mode.is_full() && location.hot.tx_count > 0 {
        let pubkey_path = epoch_file(
            &source.archive_prefix,
            epoch,
            ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
        );
        let vote_path = epoch_file(
            &source.archive_prefix,
            epoch,
            ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
        );
        if let Some(cache_key) = registry_prefix_cache_key(source, &pubkey_path)
            && let Some((cached_size, _)) = get_cached_registry_prefix(&cache_key)
        {
            source
                .object_sizes
                .borrow_mut()
                .insert(pubkey_path, cached_size);
            let _ = future::try_join(
                source.object_size(&blockhash_path),
                source.object_size(&vote_path),
            )
            .await?;
            return Ok(());
        }
        let _ = future::try_join3(
            source.object_size(&blockhash_path),
            source.object_size(&pubkey_path),
            source.object_size(&vote_path),
        )
        .await?;
    } else {
        let _ = source.object_size(&blockhash_path).await?;
    }
    Ok(())
}

pub(super) async fn fetch_block(
    source: &WorkerSource,
    slot: u64,
    access_mode: AccessFetchMode,
) -> std::result::Result<Option<FetchedHotBlock>, String> {
    fetch_block_with_direct_v3(source, slot, access_mode, false, false, true, true, None).await
}

/// Surgical single-tx / small-batch R2/S3 fetcher: works on BOTH Canonical Compact V3
/// 4-frame blocks and legacy Compact V2 blocks, resolving ONLY the pubkeys/blockhashes/
/// vote-hashes referenced by `tx_indices` (~3–30 pubkeys in ~2–8 parallel reads, `0` bz-2 calls).
pub(super) async fn fetch_block_for_tx_indices(
    source: &WorkerSource,
    slot: u64,
    tx_indices: &[u32],
) -> std::result::Result<Option<FetchedHotBlock>, String> {
    fetch_block_with_direct_v3(
        source,
        slot,
        AccessFetchMode::FullNoRewards,
        false,
        false,
        true,
        false,
        Some(tx_indices),
    )
    .await
}

pub(super) async fn fetch_block_direct_v3_with_votes(
    source: &WorkerSource,
    slot: u64,
    access_mode: AccessFetchMode,
    include_votes: bool,
    include_consensus: bool,
) -> std::result::Result<Option<FetchedHotBlock>, String> {
    fetch_block_with_direct_v3(
        source,
        slot,
        access_mode,
        true,
        false,
        include_votes,
        include_consensus,
        None,
    )
    .await
}

pub(super) async fn fetch_block_lite_direct_v3_with_votes(
    source: &WorkerSource,
    slot: u64,
    access_mode: AccessFetchMode,
    include_votes: bool,
    include_consensus: bool,
) -> std::result::Result<Option<FetchedHotBlock>, String> {
    fetch_block_with_direct_v3(
        source,
        slot,
        access_mode,
        true,
        true,
        include_votes,
        include_consensus,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn fetch_block_with_direct_v3(
    source: &WorkerSource,
    slot: u64,
    access_mode: AccessFetchMode,
    allow_direct_v3: bool,
    lite_only: bool,
    include_votes: bool,
    include_consensus: bool,
    only_tx_indices: Option<&[u32]>,
) -> std::result::Result<Option<FetchedHotBlock>, String> {
    let started = now_ms();
    let epoch = epoch_for_slot(slot);
    let Some(location) = find_index_row(source, epoch, slot).await? else {
        return Ok(None);
    };
    if location.is_v6_definitive() {
        return fetch_v6_block_direct(
            source,
            epoch,
            slot,
            location,
            access_mode,
            allow_direct_v3,
            lite_only,
            include_votes,
            include_consensus,
            only_tx_indices,
            started,
        )
        .await
        .map(Some);
    }
    let row = location.hot;
    let blocks_file_owned = location.blocks_file_name();
    let blocks_file: &str = &blocks_file_owned;
    let frames_only_len = location.frames_only_len()?;
    let f0_ctx = location.frame0_context()?;
    let schemas_fut = async {
        if location.canonical_v3 {
            Ok((MessageSchema::Current, MetadataSchema::Current))
        } else {
            select_schemas(source, epoch).await
        }
    };
    // Overlap signature range fetch with the ENTIRE (block read -> Frame 0 decode ->
    // registry/blockhash/vote reads + Frames 1..3 decode) critical path.
    // On `BZSLOF3!` (`location.inline_signatures == true`), signatures live directly at the end of
    // `[F0..F3][raw_sigs]` in `blocks.zstd`:
    //   - Full mode: 1 SINGLE R2 GET fetches frames + sigs together (`sig_fut` = 0 GETs!)
    //   - Lite mode: 1 GET if `sig_count == 0` or `f3_len <= 128 KiB`, else 2 exact parallel ranges
    //   - Signatures-only: exact `f0_len` + exact inline sigs in parallel (0 Frame 1 decode!)
    //   - Surgical tx: exact `frames_only_len` (no sibling sigs!) + tiny optimistic/wave-3 sig slice.
    let inline_lite_exact_end = if location.inline_signatures
        && lite_only
        && let Some((_, v3_row, _)) = &location.dense_v3
    {
        let need_f2 = access_mode.include_rewards() && v3_row.has_rewards_envelope();
        let end = (v3_row.f0_len as usize)
            .checked_add(v3_row.f1_len as usize)
            .and_then(|n| {
                if need_f2 {
                    n.checked_add(v3_row.f2_len as usize)
                } else {
                    Some(n)
                }
            })
            .ok_or_else(|| "BZSLOF3! lite end overflow".to_string())?;
        Some(end)
    } else {
        None
    };
    let inline_lite_single_get = inline_lite_exact_end.is_some_and(|end| {
        row.signature_count == 0 || frames_only_len.saturating_sub(end) <= 128 * 1024
    });
    let opt_sig_count = if location
        .dense_v3
        .as_ref()
        .is_some_and(|(h, r, _)| h.is_v4() && r.has_vote_lane_v4())
    {
        None
    } else {
        only_tx_indices.and_then(|indices| optimistic_surgical_sig_count(&row, indices))
    };
    // On `BZSLOF3!` (`inline_signatures`), `tx_index <= 8` optimistic signatures live immediately
    // after `frames_only_len` in the same `blocks-NNN.zstd` object. Extend `read_block_fut` by
    // `<= 1,408 B` to fetch frames + optimistic signatures in ONE single R2 GET instead of two
    // contiguous parallel GETs (halves R2 Class B reads and eliminates `max(R2_1, R2_2)` tail!).
    let inline_surgical_combined_len = if location.inline_signatures
        && only_tx_indices.is_some()
        && let Some(cnt) = opt_sig_count
    {
        let sig_bytes = (cnt as usize).saturating_mul(SIGNATURE_BYTES as usize);
        Some(
            frames_only_len
                .saturating_add(sig_bytes)
                .min(row.compressed_len as usize),
        )
    } else {
        None
    };
    let sig_fut = async {
        if location.inline_signatures {
            if only_tx_indices.is_some() {
                if inline_surgical_combined_len.is_some() {
                    Ok(Vec::new())
                } else if let Some(cnt) = opt_sig_count {
                    prefetch_optimistic_surgical_signatures(source, epoch, &location, cnt).await
                } else {
                    Ok(Vec::new())
                }
            } else if matches!(
                access_mode,
                AccessFetchMode::None | AccessFetchMode::BlockhashOnly
            ) {
                Ok(Vec::new())
            } else if access_mode == AccessFetchMode::Signatures
                || (inline_lite_exact_end.is_some() && !inline_lite_single_get)
            {
                read_inline_signatures_range(
                    source,
                    epoch,
                    blocks_file,
                    row.compressed_offset + frames_only_len as u64,
                    row.signature_count,
                )
                .await
            } else {
                // Full mode (or small-F3 lite mode): signatures come piggybacked in `read_block_fut`!
                Ok(Vec::new())
            }
        } else if only_tx_indices.is_some() {
            if let Some(cnt) = opt_sig_count {
                prefetch_optimistic_surgical_signatures(source, epoch, &location, cnt).await
            } else {
                Ok(Vec::new())
            }
        } else {
            prefetch_signatures(source, epoch, &row, access_mode).await
        }
    };
    let warm_reg_fut = async {
        if only_tx_indices.is_some() && source.foundation_lookup.is_some() {
            Ok(())
        } else {
            warm_registry_sizes(source, epoch, &location, access_mode).await
        }
    };
    let initial_prefix_cap = if location.inline_signatures {
        match access_mode {
            AccessFetchMode::None
            | AccessFetchMode::BlockhashOnly
            | AccessFetchMode::Signatures => Some(
                location
                    .frame0_compressed_len()
                    .map(|n| n as usize)
                    .unwrap_or(V3_FRAME0_PREFIX_BYTES),
            ),
            AccessFetchMode::Full | AccessFetchMode::FullNoRewards if lite_only => {
                if inline_lite_single_get {
                    if row.signature_count == 0 {
                        inline_lite_exact_end
                    } else {
                        None // 1 single GET covering frames + trailing inline signatures!
                    }
                } else {
                    inline_lite_exact_end
                }
            }
            AccessFetchMode::Full | AccessFetchMode::FullNoRewards if only_tx_indices.is_some() => {
                Some(inline_surgical_combined_len.unwrap_or(frames_only_len))
            }
            AccessFetchMode::Full | AccessFetchMode::FullNoRewards => None,
        }
    } else if location.canonical_v3 && location.compact_hot_payload {
        match access_mode {
            AccessFetchMode::None | AccessFetchMode::BlockhashOnly => Some(V3_FRAME0_PREFIX_BYTES),
            AccessFetchMode::Signatures => Some(V3_LEDGER_PREFIX_BYTES),
            AccessFetchMode::Full if lite_only => Some(V3_LITE_REWARDS_PREFIX_BYTES),
            AccessFetchMode::FullNoRewards if lite_only => Some(V3_LEDGER_PREFIX_BYTES),
            AccessFetchMode::Full | AccessFetchMode::FullNoRewards => None,
        }
    } else {
        None
    };
    let read_block_fut = async {
        if let Some(cap) = initial_prefix_cap {
            read_compressed_prefix(source, epoch, blocks_file, &row, cap).await
        } else {
            Ok((
                read_compressed(source, epoch, blocks_file, &row).await?,
                true,
            ))
        }
    };
    let bh_window_fut = async {
        // Pure-R2 Wave 2 optimization: when `BZBHR001` merged `blockhash_registry.bin` header
        // is already cached in isolate RAM, speculatively fetch the 4.8 KB `[cur-151..=cur]`
        // window IN PARALLEL with `blocks.zstd` -> 0 Wave 3 blockhash RTTs even on boundary slots!
        if access_mode == AccessFetchMode::None
            || (only_tx_indices.is_some() && source.foundation_lookup.is_some())
        {
            return Ok::<_, String>(());
        }
        let epoch_key = isolate_epoch_key(source, epoch);
        let Some(Some(hdr)) = get_cached_blockhash_header(&epoch_key) else {
            return Ok(());
        };
        let Ok((off, len, first_body)) =
            hdr.window_byte_range_for_block(row.block_id, location.blocks, 151)
        else {
            return Ok(());
        };
        let last_body = first_body + (len / 32) as u64 - 1;
        if has_cached_blockhash_window_range(&epoch_key, first_body, last_body) {
            source.storage_metrics.memory_hit();
            return Ok(());
        }
        let bh_path = epoch_file(
            &source.archive_prefix,
            epoch,
            ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
        );
        if let Ok(bytes) = source.get_cached_range(&bh_path, off, len).await
            && bytes.len() == len
        {
            put_cached_blockhash_window(epoch_key, first_body, Rc::from(bytes.into_boxed_slice()));
        }
        Ok(())
    };
    let core_fut = async {
        let mut row = row;
        let (schemas, (mut compressed, mut is_full_compressed), (), ()) =
            future::try_join4(schemas_fut, read_block_fut, warm_reg_fut, bh_window_fut).await?;

        // Fast probe of Frame 0 (~0.02ms via RFC 8878 + native node:zlib): unlocks selective
        // frame skipping, immediate R2 registry overlap, and zero-V2-reserialization streaming!
        let f0_started = now_ms();
        let mut inline_sigs: Option<Vec<u8>> = None;
        if location.inline_signatures && compressed.len() > frames_only_len {
            inline_sigs = Some(compressed.split_off(frames_only_len));
            is_full_compressed = true;
        }
        if !is_full_compressed && super::zstd_single_frame_compressed_len(&compressed).is_none() {
            compressed = read_compressed(source, epoch, blocks_file, &row).await?;
            if location.inline_signatures && compressed.len() > frames_only_len {
                inline_sigs = Some(compressed.split_off(frames_only_len));
            }
        }
        let (first_raw, first_consumed) = super::decode_one_zstd_frame_with_consumed(
            &compressed,
            MAX_UNCOMPRESSED_BLOCK_BYTES,
            MAX_UNCOMPRESSED_BLOCK_BYTES,
        )
        .map_err(|error| format!("decode stored zstd slot {slot}: {error}"))?;

        if is_v3_frame0(&first_raw) {
            let f0 = decode_v3_frame0_with_context(&first_raw, f0_ctx)
                .map_err(|error| format!("decode stored V3 Frame 0 slot {slot}: {error}"))?;
            if location.inline_signatures {
                row.tx_count = f0.tx_count;
            }
            validate_v3_frame0_vs_row(&f0, &row, first_consumed, frames_only_len)?;
            let expected_uncomp =
                (row.uncompressed_len > 0).then_some(row.uncompressed_len as usize);
            source.record_elapsed(
                "v3_frame0_decode",
                f0_started,
                first_raw.len() as u64,
                "zstd_v3_f0",
                None,
            );

            let stub_header = blockzilla_archive_v2::ArchiveV2HotBlockHeader {
                slot: f0.slot,
                parent_slot: f0.parent_slot,
                blockhash_id: f0.blockhash_id,
                previous_blockhash_id: f0.previous_blockhash_id,
                block_time: f0.block_time,
                block_height: f0.block_height,
                rewards: None,
            };
            let stub_block = HotBlockData::from(ArchiveV2HotBlockBlob {
                header: stub_header,
                tx_count: f0.tx_count,
                tx_rows: Vec::new(),
                message_bytes: Vec::new(),
                metadata_bytes: Vec::new(),
                consensus_block_id: None,
                block_markers: Vec::new(),
            });

            // 1. Header-only / None: SKIP Frames 1, 2, AND 3 (never downloaded or decompressed!).
            if matches!(
                access_mode,
                AccessFetchMode::None | AccessFetchMode::BlockhashOnly
            ) {
                let access = build_access_from_v3_frame0(
                    source,
                    epoch,
                    &location,
                    &f0,
                    access_mode,
                    Vec::new(),
                    Vec::new(),
                )
                .await?;
                return Ok::<_, String>((
                    "stored_v3_frame0_only",
                    inline_sigs,
                    FetchedHotBlock {
                        epoch,
                        index_row: ArchiveV2GetBlockIndexRow {
                            block_offset: row.compressed_offset,
                            block_len: row.compressed_len,
                            access_offset: 0,
                            access_len: 0,
                        },
                        row,
                        decoded_len: first_raw.len(),
                        block: stub_block,
                        v3_frames: None,
                        v6_frames: None,
                        access,
                        message_schema: schemas.0,
                        metadata_schema: schemas.1,
                    },
                ));
            }

            // 2. Signatures-only: use Frame 0 v3/v4 RLE signature counts directly when available
            //    (0 Frame 1 bytes & 0 Frame 1 decode!), otherwise overlap Frame 1 with blockhash read.
            if access_mode == AccessFetchMode::Signatures {
                let (lite_access, (decoded_len, sig_counts)) = if f0.has_signature_counts() {
                    let lite_access = build_access_from_v3_frame0(
                        source,
                        epoch,
                        &location,
                        &f0,
                        AccessFetchMode::BlockhashOnly,
                        Vec::new(),
                        Vec::new(),
                    )
                    .await?;
                    (lite_access, (first_raw.len(), f0.signature_counts.clone()))
                } else {
                    let f1_end = first_consumed
                        .checked_add(f0.slot_stored_lens[0] as usize)
                        .ok_or_else(|| "V3 Frame 1 end overflow".to_string())?;
                    if compressed.len() < f1_end {
                        let missing = f1_end - compressed.len();
                        let tail = source
                            .get_cached_range(
                                &epoch_file(&source.archive_prefix, epoch, blocks_file),
                                row.compressed_offset + compressed.len() as u64,
                                missing,
                            )
                            .await?;
                        compressed.extend_from_slice(&tail);
                    }
                    let f0_ref = &f0;
                    let comp_ref = &compressed;
                    let f0_raw_len = first_raw.len();
                    let access_fut = build_access_from_v3_frame0(
                        source,
                        epoch,
                        &location,
                        f0_ref,
                        AccessFetchMode::BlockhashOnly,
                        Vec::new(),
                        Vec::new(),
                    );
                    let f1_fut = async move {
                        let d_started = now_ms();
                        let (uncomp, f1_raw, _, _) = super::decode_v3_frames_raw(
                            comp_ref,
                            f0_ref,
                            f0_raw_len,
                            first_consumed,
                            MAX_UNCOMPRESSED_BLOCK_BYTES,
                            MAX_UNCOMPRESSED_BLOCK_BYTES,
                            None,
                            super::V3FrameSelection::Frame1Only,
                        )?;
                        let sig_counts =
                            blockzilla_archive_v2::extract_v3_frame1_sig_counts(f0_ref, &f1_raw)?;
                        source.record_elapsed(
                            "stored_block_decode",
                            d_started,
                            uncomp as u64,
                            "zstd_v3_ledger_only",
                            None,
                        );
                        Ok::<_, String>((uncomp, sig_counts))
                    };
                    future::try_join(access_fut, f1_fut).await?
                };
                let access = match lite_access {
                    Some(FetchedAccess::Lite(mut lite)) => {
                        lite.signature_counts = sig_counts;
                        Some(FetchedAccess::Lite(lite))
                    }
                    other => other,
                };
                return Ok((
                    "stored_v3_signatures",
                    inline_sigs,
                    FetchedHotBlock {
                        epoch,
                        index_row: ArchiveV2GetBlockIndexRow {
                            block_offset: row.compressed_offset,
                            block_len: row.compressed_len,
                            access_offset: 0,
                            access_len: 0,
                        },
                        row,
                        decoded_len,
                        block: stub_block,
                        v3_frames: None,
                        v6_frames: None,
                        access,
                        message_schema: schemas.0,
                        metadata_schema: schemas.1,
                    },
                ));
            }
            // 3. Lite V3 Direct Streaming path (`/block-lite/:slot`):
            //    NEVER downloads or decompresses Frame 3 (logs + innerInstructions)!
            //    Skips Frame 2 completely when `!include_rewards || !f0.has_rewards_envelope`,
            //    and resolves ONLY the subset of `f0.block_pubkey_ids` referenced by Frame 1
            //    (+ optional `block_rewards`), cutting cold R2 `registry.bin` GETs by 40-60%!
            if lite_only
                && allow_direct_v3
                && schemas.0 == MessageSchema::Current
                && schemas.1 == MetadataSchema::Current
            {
                let need_frame2 = access_mode.include_rewards() && f0.has_rewards_envelope;
                let needed_end = first_consumed
                    .checked_add(f0.slot_stored_lens[0] as usize)
                    .and_then(|n| {
                        if need_frame2 {
                            n.checked_add(f0.slot_stored_lens[1] as usize)
                        } else {
                            Some(n)
                        }
                    })
                    .ok_or_else(|| "V3 lite frame end overflow".to_string())?;
                if compressed.len() < needed_end {
                    let missing = needed_end - compressed.len();
                    let tail = source
                        .get_cached_range(
                            &epoch_file(&source.archive_prefix, epoch, blocks_file),
                            row.compressed_offset + compressed.len() as u64,
                            missing,
                        )
                        .await?;
                    compressed.extend_from_slice(&tail);
                }
                let d_started = now_ms();
                let (decoded_len, f1_raw, f2_raw, _) = super::decode_v3_frames_raw(
                    &compressed,
                    &f0,
                    first_raw.len(),
                    first_consumed,
                    MAX_UNCOMPRESSED_BLOCK_BYTES,
                    MAX_UNCOMPRESSED_BLOCK_BYTES,
                    None,
                    if need_frame2 {
                        super::V3FrameSelection::Frame1And2
                    } else {
                        super::V3FrameSelection::Frame1Only
                    },
                )?;
                let rewards_for_refs = match f2_raw.as_deref() {
                    Some(f2) => blockzilla_archive_v2::decode_v3_frame2_rewards_only(&f0, f2)?,
                    None => None,
                };
                let lite_pubkey_ids = blockzilla_archive_v2::extract_v3_frame1_lite_pubkey_ids(
                    &f0,
                    &f1_raw,
                    rewards_for_refs.as_ref(),
                )?;
                source.record_elapsed(
                    "stored_block_decode",
                    d_started,
                    decoded_len as u64,
                    if need_frame2 {
                        "zstd_v3_lite_f12"
                    } else {
                        "zstd_v3_lite_f1"
                    },
                    None,
                );
                drop(compressed);
                let access = build_access_from_v3_frame0_with_pubkeys(
                    source,
                    epoch,
                    &location,
                    &f0,
                    access_mode,
                    &lite_pubkey_ids,
                    Vec::new(),
                    Vec::new(),
                )
                .await?;
                return Ok((
                    "stored_v3_lite_direct",
                    inline_sigs,
                    FetchedHotBlock {
                        epoch,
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
                        access,
                        message_schema: schemas.0,
                        metadata_schema: schemas.1,
                    },
                ));
            }
            if compressed.len() < frames_only_len {
                let tail = source
                    .get_cached_range(
                        &epoch_file(&source.archive_prefix, epoch, blocks_file),
                        row.compressed_offset + compressed.len() as u64,
                        frames_only_len - compressed.len(),
                    )
                    .await?;
                compressed.extend_from_slice(&tail);
            }

            // 3. Full V3 Direct Streaming path:
            //    Future A (polled FIRST!) dispatches all R2 registry/blockhash/vote reads immediately
            //    from Frame 0, while Future B decompresses Frames 1..3 in native C++ `node:zlib`
            //    concurrently during the R2 RTT — with ZERO V2 wincode re-serialization!
            if allow_direct_v3
                && schemas.0 == MessageSchema::Current
                && schemas.1 == MetadataSchema::Current
            {
                let f0_ref = &f0;
                let comp_ref = &compressed;
                let f0_raw_len = first_raw.len();
                let access_fut = build_access_from_v3_frame0(
                    source,
                    epoch,
                    &location,
                    f0_ref,
                    access_mode,
                    Vec::new(),
                    Vec::new(),
                );
                let frames_fut = async move {
                    let d_started = now_ms();
                    let res = super::decode_v3_frames_123_raw(
                        comp_ref,
                        f0_ref,
                        f0_raw_len,
                        first_consumed,
                        MAX_UNCOMPRESSED_BLOCK_BYTES,
                        MAX_UNCOMPRESSED_BLOCK_BYTES,
                        expected_uncomp,
                        true,
                    )?;
                    source.record_elapsed(
                        "stored_block_decode",
                        d_started,
                        res.0 as u64,
                        "zstd_v3_direct_raw",
                        None,
                    );
                    Ok::<_, String>(res)
                };
                let (access, (decoded_len, f1_raw, f2_raw, f3_raw)) =
                    future::try_join(access_fut, frames_fut).await?;
                drop(compressed);
                return Ok((
                    "stored_v3_direct",
                    inline_sigs,
                    FetchedHotBlock {
                        epoch,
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
                        access,
                        message_schema: schemas.0,
                        metadata_schema: schemas.1,
                    },
                ));
            }

            // Surgical single-tx / small-batch path on V3 4-frame blocks:
            // 1. Decode ONLY `0..=max_tx_index` (no sibling stitching past target tx!).
            // 2. Overlap exact 64-byte signature range read with `bz-2` `POST /v1/resolve-ids`
            //    (resolving all cold pubkeys + blockhashes + vote hashes in 1 tiny mmap call, with
            //    seamless R2 fallback on uncovered epochs).
            if let Some(indices) = only_tx_indices {
                let d_started = now_ms();
                let max_ti = indices.iter().copied().max().map(|v| v as usize);
                let (decoded_len, f1_raw, f2_raw, f3_raw) = super::decode_v3_frames_123_raw(
                    &compressed,
                    &f0,
                    first_raw.len(),
                    first_consumed,
                    MAX_UNCOMPRESSED_BLOCK_BYTES,
                    MAX_UNCOMPRESSED_BLOCK_BYTES,
                    expected_uncomp,
                    true,
                )?;
                let mut v5_pre_access: Option<FetchedAccess> = None;
                let blob = if f0.is_v5() {
                    let pre = build_access_from_v3_frame0_with_pubkeys(
                        source,
                        epoch,
                        &location,
                        &f0,
                        AccessFetchMode::FullNoRewards,
                        &f0.block_pubkey_ids,
                        Vec::new(),
                        Vec::new(),
                    )
                    .await?;
                    let full_ref = pre.as_ref().and_then(FetchedAccess::full).ok_or_else(|| {
                        "V5 surgical decode requires full tx pubkey access".to_string()
                    })?;
                    let lookup = |pk: CompactPubkey| -> std::result::Result<[u8; 32], String> {
                        match pk {
                            CompactPubkey::Raw(k) => Ok(k),
                            CompactPubkey::Id(id) => {
                                super::full_access_lookup_pubkey_for_frame0(full_ref, &f0, id)
                                    .ok_or_else(|| format!("missing V5 pubkey id {id}"))
                            }
                        }
                    };
                    let b = super::with_v3_scratch(|scratch| {
                        blockzilla_archive_v2::decode_v3_frames_to_hot_block_prefix_with_keys_and_scratch(
                            &f0,
                            &f1_raw,
                            f2_raw.as_deref(),
                            f3_raw.as_deref(),
                            Some(blockzilla_archive_v2::V3KeySource::Resolver(&lookup)),
                            scratch,
                            max_ti,
                        )
                    })?;
                    v5_pre_access = pre;
                    b
                } else {
                    super::with_v3_scratch(|scratch| {
                        blockzilla_archive_v2::decode_v3_frames_to_hot_block_prefix_with_scratch(
                            &f0,
                            &f1_raw,
                            f2_raw.as_deref(),
                            f3_raw.as_deref(),
                            scratch,
                            max_ti,
                        )
                    })?
                };
                let _ = &v5_pre_access;
                let block = HotBlockData::from(blob);
                if block.tx_rows.len() == row.tx_count as usize {
                    validate_hot_block(&block, &row, true, location.allows_replay_provenance())?;
                } else if block.header.slot != row.slot || block.tx_count != row.tx_count {
                    return Err("decoded surgical V3 block header differs from index".to_string());
                }
                source.record_elapsed(
                    "stored_block_decode",
                    d_started,
                    decoded_len as u64,
                    "zstd_v3_4frame_surgical_prefix",
                    None,
                );
                drop(compressed);
                let opt_covers = opt_sig_count.is_some_and(|cap| {
                    surgical_signatures_end_ord(&block, indices)
                        .is_some_and(|need_ord| need_ord <= cap as usize)
                });
                let access = if opt_covers {
                    build_access(
                        source,
                        epoch,
                        &location,
                        &block,
                        None,
                        access_mode,
                        schemas,
                        None,
                        Some(indices),
                    )
                    .await?
                } else {
                    let ((sig_base_ord, sig_bytes), mut access) = future::try_join(
                        fetch_surgical_signatures(source, epoch, &location, &block, indices),
                        build_access(
                            source,
                            epoch,
                            &location,
                            &block,
                            None,
                            access_mode,
                            schemas,
                            None,
                            Some(indices),
                        ),
                    )
                    .await?;
                    if let Some(FetchedAccess::Full(ref mut full)) = access {
                        full.signatures = bytes::Bytes::from(sig_bytes);
                        full.signatures_base_ordinal = sig_base_ord;
                    }
                    access
                };
                return Ok((
                    "stored_v3_surgical",
                    inline_sigs,
                    FetchedHotBlock {
                        epoch,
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
                        access,
                        message_schema: schemas.0,
                        metadata_schema: schemas.1,
                    },
                ));
            }

            // Fallback V3 -> HotBlockData path (e.g. /block-lite): overlaps R2 reads with zstd
            // decompression, then stitches HotBlockData with v5 key-source support!
            let f0_ref = &f0;
            let comp_ref = &compressed;
            let f0_raw_len = first_raw.len();
            let access_fut = build_access_from_v3_frame0(
                source,
                epoch,
                &location,
                f0_ref,
                access_mode,
                Vec::new(),
                Vec::new(),
            );
            let decompress_fut = async move {
                let d_started = now_ms();
                let (uncomp, f1_raw, f2_raw, f3_raw) = super::decode_v3_frames_123_raw(
                    comp_ref,
                    f0_ref,
                    f0_raw_len,
                    first_consumed,
                    MAX_UNCOMPRESSED_BLOCK_BYTES,
                    MAX_UNCOMPRESSED_BLOCK_BYTES,
                    expected_uncomp,
                    true,
                )?;
                Ok::<_, String>((d_started, uncomp, f1_raw, f2_raw, f3_raw))
            };
            let (mut access, (d_started, decoded_len, f1_raw, f2_raw, f3_raw)) =
                future::try_join(access_fut, decompress_fut).await?;
            let blob = {
                let full_opt = access.as_ref().and_then(FetchedAccess::full);
                let lookup = |pk: CompactPubkey| -> std::result::Result<[u8; 32], String> {
                    match pk {
                        CompactPubkey::Raw(k) => Ok(k),
                        CompactPubkey::Id(id) => full_opt
                            .and_then(|fa| super::full_access_lookup_pubkey_for_frame0(fa, &f0, id))
                            .ok_or_else(|| format!("missing V5 pubkey id {id}")),
                    }
                };
                let ks = f0
                    .is_v5()
                    .then_some(blockzilla_archive_v2::V3KeySource::Resolver(&lookup));
                super::with_v3_scratch(|scratch| {
                    blockzilla_archive_v2::decode_v3_frames_to_hot_block_with_keys_and_scratch(
                        &f0,
                        &f1_raw,
                        f2_raw.as_deref(),
                        f3_raw.as_deref(),
                        ks,
                        scratch,
                    )
                })?
            };
            let block = HotBlockData::from(blob);
            validate_hot_block(&block, &row, true, location.allows_replay_provenance())?;
            source.record_elapsed(
                "stored_block_decode",
                d_started,
                decoded_len as u64,
                "zstd_v3_4frame",
                None,
            );
            drop(compressed);
            if let Some(FetchedAccess::Full(ref mut full)) = access {
                full.signature_counts = block.tx_rows.iter().map(|tx| tx.signature_count).collect();
            }
            return Ok((
                "stored_v3_overlap",
                inline_sigs,
                FetchedHotBlock {
                    epoch,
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
                    access,
                    message_schema: schemas.0,
                    metadata_schema: schemas.1,
                },
            ));
        }

        // Legacy single-frame V2 path (using already-decompressed `first_raw`)
        if first_consumed != compressed.len() {
            return Err(format!(
                "decode stored zstd slot {slot}: compressed range contains bytes after its zstd frame"
            ));
        }
        if first_raw.len() != row.uncompressed_len as usize {
            return Err(format!(
                "decode stored zstd slot {slot}: decoded length differs from its index"
            ));
        }
        let decoded_len = first_raw.len();
        let block = if location.canonical_v3 {
            HotBlockData::decode_bytes_v3(bytes::Bytes::from(first_raw))
        } else {
            HotBlockData::decode_bytes(bytes::Bytes::from(first_raw))
        }
        .map_err(|error| format!("decode stored hot block slot {slot}: {error}"))?;
        validate_hot_block(
            &block,
            &row,
            location.canonical_v3,
            location.allows_replay_provenance(),
        )?;
        source.record_elapsed(
            "stored_block_decode",
            f0_started,
            decoded_len as u64,
            "zstd_wincode",
            None,
        );
        drop(compressed);
        let access = if let Some(indices) = only_tx_indices {
            let opt_covers = opt_sig_count.is_some_and(|cap| {
                surgical_signatures_end_ord(&block, indices)
                    .is_some_and(|need_ord| need_ord <= cap as usize)
            });
            if opt_covers {
                build_access(
                    source,
                    epoch,
                    &location,
                    &block,
                    None,
                    access_mode,
                    schemas,
                    None,
                    Some(indices),
                )
                .await?
            } else {
                let ((sig_base_ord, sig_bytes), mut access) = future::try_join(
                    fetch_surgical_signatures(source, epoch, &location, &block, indices),
                    build_access(
                        source,
                        epoch,
                        &location,
                        &block,
                        None,
                        access_mode,
                        schemas,
                        None,
                        Some(indices),
                    ),
                )
                .await?;
                if let Some(FetchedAccess::Full(ref mut full)) = access {
                    full.signatures = bytes::Bytes::from(sig_bytes);
                    full.signatures_base_ordinal = sig_base_ord;
                }
                access
            }
        } else {
            build_access(
                source,
                epoch,
                &location,
                &block,
                None,
                access_mode,
                schemas,
                None,
                None,
            )
            .await?
        };
        Ok((
            "stored",
            None,
            FetchedHotBlock {
                epoch,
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
                access,
                message_schema: schemas.0,
                metadata_schema: schemas.1,
            },
        ))
    };

    let (prefetched_signatures, (profile_detail, inline_sigs, mut fetched)) =
        future::try_join(sig_fut, core_fut).await?;
    let final_signatures = inline_sigs.unwrap_or(prefetched_signatures);
    if only_tx_indices.is_none() {
        match fetched.access.as_mut() {
            Some(FetchedAccess::Full(full)) => {
                full.signatures = bytes::Bytes::from(final_signatures);
                if fetched.v3_frames.is_none() && fetched.v6_frames.is_none() {
                    validate_access_blob(full, &fetched.row)?;
                }
            }
            Some(FetchedAccess::Lite(lite)) => {
                lite.signatures = final_signatures;
            }
            None => {}
        }
    } else if !final_signatures.is_empty()
        && let Some(FetchedAccess::Full(full)) = fetched.access.as_mut()
        && full.signatures.is_empty()
    {
        full.signatures = bytes::Bytes::from(final_signatures);
        full.signatures_base_ordinal = 0;
    }
    source.record_elapsed(
        "fetch_block_total",
        started,
        fetched.decoded_len as u64,
        profile_detail,
        None,
    );
    Ok(Some(fetched))
}

pub(super) fn validate_v3_frame0_vs_row(
    f0: &ArchiveV3Frame0Header,
    row: &ArchiveV2HotBlockIndexRow,
    f0_zlen: usize,
    compressed_len: usize,
) -> std::result::Result<(), String> {
    if f0.slot != row.slot || f0.tx_count != row.tx_count {
        return Err(
            "decoded V3 Frame 0 identity or transaction count differs from its hot index".into(),
        );
    }
    if f0.slot == 0 {
        if f0.parent_slot != 0 || f0.previous_blockhash_id != 0 {
            return Err("genesis block has invalid parent or previous blockhash reference".into());
        }
    } else if f0.parent_slot >= f0.slot {
        return Err("block parent slot does not precede this block".into());
    }
    if f0.previous_blockhash_id >= f0.blockhash_id
        && !(f0.blockhash_id == 0 && f0.previous_blockhash_id == 0)
    {
        return Err("previous blockhash ID does not precede this block".into());
    }
    let total = f0_zlen
        .checked_add(f0.slot_stored_lens[0] as usize)
        .and_then(|n| n.checked_add(f0.slot_stored_lens[1] as usize))
        .and_then(|n| n.checked_add(f0.slot_stored_lens[2] as usize))
        .ok_or_else(|| "V3 4-frame compressed length overflow".to_string())?;
    if total != compressed_len {
        return Err(format!(
            "V3 4-frame compressed length {total} differs from index row {compressed_len}"
        ));
    }
    Ok(())
}

/// Fast zero-RAM scan over an epoch's cached `registry.bin[0..2 MiB]` (top-65,536 pubkeys)
/// mapping a 32-byte pubkey to its 1-based epoch `pubkey_id` (`~0.08 ms` with `u64` head reject).
fn scan_registry_prefix_for_pubkey(bytes: &[u8], raw: &[u8; 32]) -> Option<u32> {
    let head = u64::from_ne_bytes(raw[..8].try_into().unwrap());
    for (idx, chunk) in bytes.chunks_exact(32).enumerate() {
        if u64::from_ne_bytes(chunk[..8].try_into().unwrap()) == head && chunk == raw {
            return Some((idx as u32) + 1);
        }
    }
    None
}

/// Zero-cost isolate RAM lookup for an epoch's immutable `registry.bin[0..2 MiB]` 65k prefix.
pub(super) fn get_cached_epoch_registry_prefix(
    source: &WorkerSource,
    epoch: u64,
) -> Option<Rc<[u8]>> {
    let path = epoch_file(
        &source.archive_prefix,
        epoch,
        ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
    );
    let key = registry_prefix_cache_key(source, &path)?;
    get_cached_registry_prefix(&key).map(|(_, bytes)| bytes)
}

/// Load (or return isolate-cached) immutable `registry.bin[0..min(len, 2 MiB)]` 65k prefix.
pub(super) async fn load_epoch_registry_prefix(
    source: &WorkerSource,
    epoch: u64,
) -> std::result::Result<Option<Rc<[u8]>>, String> {
    load_registry_prefix_bytes(source, epoch).await
}

/// Deduplicated background warm of an epoch's `2 MiB` `registry.bin` hot-prefix dictionary into
/// isolate RAM via `ctx.wait_until` (0 ms impact on current request). Once warm, every subsequent
/// `bz-2` request for this epoch sends `X-BZ-Prefix-Ids: 65536`, cutting wire pubkeys by 48–100%.
pub(super) fn maybe_warm_registry_prefix_in_background(
    source: &WorkerSource,
    epoch: u64,
    ctx: &Rc<worker::Context>,
) {
    let path = epoch_file(
        &source.archive_prefix,
        epoch,
        ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
    );
    let Some(cache_key) = registry_prefix_cache_key(source, &path) else {
        return;
    };
    if get_cached_registry_prefix(&cache_key).is_some() {
        return;
    }
    let inserted = WARMING_REGISTRY_PREFIXES.with(|cell| {
        let mut set = cell.borrow_mut();
        if set.len() > 64 {
            set.clear();
        }
        set.insert(cache_key.clone())
    });
    if !inserted {
        return;
    }
    let mut bg_source = source.clone();
    bg_source.profile = None;
    ctx.wait_until(async move {
        let _ = load_registry_prefix_bytes(&bg_source, epoch).await;
        WARMING_REGISTRY_PREFIXES.with(|cell| {
            cell.borrow_mut().remove(&cache_key);
        });
    });
}

async fn load_registry_prefix_bytes(
    source: &WorkerSource,
    epoch: u64,
) -> std::result::Result<Option<Rc<[u8]>>, String> {
    let path = epoch_file(
        &source.archive_prefix,
        epoch,
        ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
    );
    let cache_key = registry_prefix_cache_key(source, &path);
    if let Some(key) = cache_key.as_deref()
        && let Some((_, bytes)) = get_cached_registry_prefix(key)
    {
        source.storage_metrics.memory_hit();
        return Ok(Some(bytes));
    }
    let Some((size, raw)) = source
        .get_optional_prefix_cached(&path, REGISTRY_HOT_PREFIX_BYTES)
        .await?
    else {
        return Ok(None);
    };
    let rc: Rc<[u8]> = Rc::from(raw.into_boxed_slice());
    if let Some(key) = cache_key {
        put_cached_registry_prefix(key, size, Rc::clone(&rc));
    }
    Ok(Some(rc))
}

/// Pure Frame-0 V3 inspection & 0%-FP address/program filter endpoint (`GET /v3/frame0/:slot`).
/// Fetches ONLY a 16 KiB prefix (fallback full if Frame 0 > 16 KiB), decompresses ONLY Frame 0
/// (~0.02ms), skips Frames 1..3 AND supports both numeric ID and Base58 `?pubkey=` / `?program=`!
pub(super) async fn fetch_v3_frame0_info(
    source: &WorkerSource,
    slot: u64,
    query_pubkey: Option<&str>,
    query_program: Option<&str>,
) -> std::result::Result<Option<Value>, String> {
    let epoch = epoch_for_slot(slot);
    let Some(location) = find_index_row(source, epoch, slot).await? else {
        return Ok(None);
    };
    let mut row = location.hot;
    let blocks_file_owned = location.blocks_file_name();
    let blocks_file: &str = &blocks_file_owned;
    let frames_only_len = location.frames_only_len()?;
    let f0_ctx = location.frame0_context()?;

    let decoded_pk_raw = query_pubkey.and_then(|pk| {
        if pk.parse::<u32>().is_ok() {
            return None;
        }
        let mut raw = [0u8; 32];
        five8::decode_32(pk.as_bytes(), &mut raw).ok().map(|_| raw)
    });
    let decoded_pg_raw = query_program.and_then(|pg| {
        if pg.parse::<u32>().is_ok() {
            return None;
        }
        let mut raw = [0u8; 32];
        five8::decode_32(pg.as_bytes(), &mut raw).ok().map(|_| raw)
    });
    let needs_prefix_lookup = decoded_pk_raw.is_some() || decoded_pg_raw.is_some();

    let reg_path = epoch_file(
        &source.archive_prefix,
        epoch,
        ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
    );
    let reverse_cache_key = registry_prefix_cache_key(source, &reg_path)
        .unwrap_or_else(|| format!("{}|{}", source.archive_prefix, epoch));
    let cached_prefix = if needs_prefix_lookup {
        registry_prefix_cache_key(source, &reg_path)
            .as_deref()
            .and_then(get_cached_registry_prefix)
            .map(|(_, bytes)| {
                source.storage_metrics.memory_hit();
                bytes
            })
    } else {
        None
    };

    // Fast pre-check when `registry.bin[0..2 MiB]` is already in isolate RAM: if a Base58
    // query misses the top-65,536 prefix (and reverse RAM cache), overlap the `bz2` MPHF
    // `/v1/pubkey-id` lookup with the 16 KiB R2 Frame-0 prefix fetch in 1 single RTT!
    let pre_pk_prefix = cached_prefix.as_deref().and_then(|b| {
        decoded_pk_raw
            .as_ref()
            .and_then(|r| scan_registry_prefix_for_pubkey(b, r))
    });
    let pre_pg_prefix = cached_prefix.as_deref().and_then(|b| {
        decoded_pg_raw
            .as_ref()
            .and_then(|r| scan_registry_prefix_for_pubkey(b, r))
    });
    let pre_pk_cached_rev = decoded_pk_raw
        .as_ref()
        .and_then(|r| get_cached_reverse_pubkey_id(&reverse_cache_key, r));
    let pre_pg_cached_rev = decoded_pg_raw
        .as_ref()
        .and_then(|r| get_cached_reverse_pubkey_id(&reverse_cache_key, r));

    let overlap_pk_mphf = cached_prefix.is_some()
        && decoded_pk_raw.is_some()
        && pre_pk_prefix.is_none()
        && pre_pk_cached_rev.is_none()
        && source.foundation_lookup.is_some();
    let overlap_pg_mphf = cached_prefix.is_some()
        && decoded_pg_raw.is_some()
        && pre_pg_prefix.is_none()
        && pre_pg_cached_rev.is_none()
        && source.foundation_lookup.is_some();

    let f0_prefix_len = location
        .frame0_compressed_len()
        .map(|n| n as usize)
        .unwrap_or(V3_FRAME0_PREFIX_BYTES);
    let block_fut = read_compressed_prefix(source, epoch, blocks_file, &row, f0_prefix_len);
    let prefix_fut = async {
        if let Some(bytes) = cached_prefix {
            Ok(Some(bytes))
        } else if needs_prefix_lookup {
            load_registry_prefix_bytes(source, epoch).await
        } else {
            Ok(None)
        }
    };
    let mphf_fut = async {
        let Some(cfg) = source.foundation_lookup.as_ref() else {
            return Ok::<_, String>((None, None));
        };
        let pk_f = async {
            if overlap_pk_mphf && let Some(pk) = query_pubkey {
                Some(cfg.lookup_pubkey_id(source, epoch, pk).await)
            } else {
                None
            }
        };
        let pg_f = async {
            if overlap_pg_mphf && let Some(pg) = query_program {
                Some(cfg.lookup_pubkey_id(source, epoch, pg).await)
            } else {
                None
            }
        };
        Ok(future::join(pk_f, pg_f).await)
    };
    let ((mut compressed, is_full), registry_prefix, (mut pk_mphf, mut pg_mphf)) =
        future::try_join3(block_fut, prefix_fut, mphf_fut).await?;
    if !is_full && super::zstd_single_frame_compressed_len(&compressed).is_none() {
        compressed = read_compressed(source, epoch, blocks_file, &row).await?;
    }
    let f0_started = now_ms();
    let (first_raw, f0_zlen) = super::decode_one_zstd_frame_with_consumed(
        &compressed,
        MAX_UNCOMPRESSED_BLOCK_BYTES,
        MAX_UNCOMPRESSED_BLOCK_BYTES,
    )
    .map_err(|error| format!("decode stored zstd slot {slot}: {error}"))?;
    if blockzilla_archive_v2::is_v3_frame0_v6(&first_raw) {
        let f0 = blockzilla_archive_v2::decode_v6_frame0(&first_raw, Some(slot))
            .map_err(|error| format!("decode V6 Frame 0 slot {slot}: {error}"))?;
        let (_, v3_row, _) = location
            .dense_v3
            .as_ref()
            .ok_or_else(|| "V6 Frame 0 requires BZSLOF3! v4 row".to_string())?;
        let ctx = location
            .v6_block_context()?
            .ok_or_else(|| "V6 Frame 0 missing V6BlockContext".to_string())?;
        let f0_ms = (now_ms() - f0_started).max(0.0);
        source.record_elapsed(
            "v3_frame0_decode",
            f0_started,
            first_raw.len() as u64,
            "frame0_v6_only",
            None,
        );
        if let (Some(raw), Some(res)) = (decoded_pk_raw, pk_mphf) {
            match res {
                foundation_first::PubkeyIdLookup::Found(id) => {
                    put_cached_reverse_pubkey_id(&reverse_cache_key, raw, Some(id));
                }
                foundation_first::PubkeyIdLookup::Absent => {
                    put_cached_reverse_pubkey_id(&reverse_cache_key, raw, None);
                }
                foundation_first::PubkeyIdLookup::Unavailable => {}
            }
        }
        if let (Some(raw), Some(res)) = (decoded_pg_raw, pg_mphf) {
            match res {
                foundation_first::PubkeyIdLookup::Found(id) => {
                    put_cached_reverse_pubkey_id(&reverse_cache_key, raw, Some(id));
                }
                foundation_first::PubkeyIdLookup::Absent => {
                    put_cached_reverse_pubkey_id(&reverse_cache_key, raw, None);
                }
                foundation_first::PubkeyIdLookup::Unavailable => {}
            }
        }
        let mut out = json!({
            "jsonrpc": "2.0",
            "result": {
                "slot": f0.slot,
                "parentSlot": ctx.parent_slot,
                "blockTime": rpc_block_time(ctx.block_time),
                "blockHeight": ctx.block_height,
                "txCount": f0.total_tx_count(),
                "mainTxCount": f0.main_tx_count,
                "voteTxCount": f0.vote_tx_count,
                "hasVoteLane": f0.has_vote_lane(),
                "hasConsensusMeta": ctx.has_consensus_meta,
                "incompleteMetadata": location.has_incomplete_metadata(),
                "rewardCount": if ctx.rewards_kind == slot_index::SLOT_INDEX_V3_REWARDS_NONEMPTY {
                    Value::Null
                } else {
                    json!(0)
                },
                "uniquePubkeyIds": f0.all_pubkey_count(),
                "uniquePubkeyRaws": 0,
                "uniquePrograms": f0.main_program_lids.len(),
                "uniqueMints": f0.block_mints.len(),
                "uniqueBlockhashes": f0.block_blockhash_ids.len(),
                "compressedBytes": row.compressed_len,
                "fetchedBytes": compressed.len(),
                "uncompressedBytes": 0,
                "frame0UncompressedBytes": first_raw.len(),
                "frameCompressedBytes": [f0_zlen, v3_row.f1a_len, v3_row.f2_len, v3_row.f1b_len, v3_row.f3_len, v3_row.c_len],
                "blockVersion": 6,
                "frame0DecodeMs": (f0_ms * 1000.0).round() / 1000.0,
            },
            "id": 1
        });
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
        if let Some(pk) = query_pubkey {
            if let Ok(id) = pk.parse::<u32>() {
                let hit = contains_id_v6(id);
                out["result"]["containsPubkey"] = json!(hit);
                out["result"]["containsPubkeyId"] = json!(hit);
                out["result"]["filterCoverage"] = json!("exact_id");
            } else if let Some(raw) = decoded_pk_raw {
                let prefix_id = pre_pk_prefix.or_else(|| {
                    registry_prefix
                        .as_deref()
                        .and_then(|bytes| scan_registry_prefix_for_pubkey(bytes, &raw))
                });
                if let Some(id) = prefix_id {
                    let hit = contains_id_v6(id);
                    out["result"]["containsPubkey"] = json!(hit);
                    out["result"]["containsPubkeyId"] = json!(hit);
                    out["result"]["matchedPubkeyId"] = json!(id);
                    out["result"]["containsPubkeyRaw"] = json!(false);
                    out["result"]["filterCoverage"] = json!("exact_top_65536");
                } else if let Some(foundation_first::PubkeyIdLookup::Found(id)) = pk_mphf {
                    let hit = contains_id_v6(id);
                    out["result"]["containsPubkey"] = json!(hit);
                    out["result"]["containsPubkeyId"] = json!(hit);
                    out["result"]["matchedPubkeyId"] = json!(id);
                    out["result"]["containsPubkeyRaw"] = json!(false);
                    out["result"]["filterCoverage"] = json!("exact_mphf");
                } else if matches!(pk_mphf, Some(foundation_first::PubkeyIdLookup::Absent)) {
                    out["result"]["containsPubkey"] = json!(false);
                    out["result"]["containsPubkeyId"] = json!(false);
                    out["result"]["filterCoverage"] = json!("exact_mphf_absent");
                } else {
                    out["result"]["containsPubkey"] = Value::Null;
                    out["result"]["filterCoverage"] = json!("unavailable_beyond_top_65536");
                }
            }
        }
        if let Some(pg) = query_program {
            if let Ok(id) = pg.parse::<u32>() {
                let hit = contains_prog_v6(id);
                out["result"]["containsProgram"] = json!(hit);
                out["result"]["containsProgramId"] = json!(hit);
                out["result"]["programFilterCoverage"] = json!("exact_id");
            } else if let Some(raw) = decoded_pg_raw {
                let is_vote_prog =
                    f0.has_vote_lane() && raw == blockzilla_primitives::VOTE_PROGRAM_ID;
                let prefix_id = pre_pg_prefix.or_else(|| {
                    registry_prefix
                        .as_deref()
                        .and_then(|bytes| scan_registry_prefix_for_pubkey(bytes, &raw))
                });
                if let Some(id) = prefix_id {
                    let hit = is_vote_prog || contains_prog_v6(id);
                    out["result"]["containsProgram"] = json!(hit);
                    out["result"]["containsProgramId"] = json!(hit);
                    out["result"]["matchedProgramId"] = json!(id);
                    out["result"]["programFilterCoverage"] = json!("exact_top_65536");
                } else if let Some(foundation_first::PubkeyIdLookup::Found(id)) = pg_mphf {
                    let hit = is_vote_prog || contains_prog_v6(id);
                    out["result"]["containsProgram"] = json!(hit);
                    out["result"]["containsProgramId"] = json!(hit);
                    out["result"]["matchedProgramId"] = json!(id);
                    out["result"]["programFilterCoverage"] = json!("exact_mphf");
                } else if is_vote_prog {
                    out["result"]["containsProgram"] = json!(true);
                    out["result"]["programFilterCoverage"] = json!("exact_vote_lane");
                } else if matches!(pg_mphf, Some(foundation_first::PubkeyIdLookup::Absent)) {
                    out["result"]["containsProgram"] = json!(false);
                    out["result"]["programFilterCoverage"] = json!("exact_mphf_absent");
                } else {
                    out["result"]["containsProgram"] = Value::Null;
                    out["result"]["programFilterCoverage"] = json!("unavailable_beyond_top_65536");
                }
            }
        }
        return Ok(Some(out));
    }
    if !is_v3_frame0(&first_raw) {
        return Err(format!(
            "slot {slot} is not a 4-frame Canonical Compact V3 block"
        ));
    }
    let f0 = decode_v3_frame0_with_context(&first_raw, f0_ctx)
        .map_err(|error| format!("decode V3 Frame 0 slot {slot}: {error}"))?;
    if location.inline_signatures {
        row.tx_count = f0.tx_count;
    }
    validate_v3_frame0_vs_row(&f0, &row, f0_zlen, frames_only_len)?;
    let f0_ms = (now_ms() - f0_started).max(0.0);
    source.record_elapsed(
        "v3_frame0_decode",
        f0_started,
        first_raw.len() as u64,
        "frame0_only",
        None,
    );

    // Cache overlapped MPHF results into isolate RAM.
    if let (Some(raw), Some(res)) = (decoded_pk_raw, pk_mphf) {
        match res {
            foundation_first::PubkeyIdLookup::Found(id) => {
                put_cached_reverse_pubkey_id(&reverse_cache_key, raw, Some(id));
            }
            foundation_first::PubkeyIdLookup::Absent => {
                put_cached_reverse_pubkey_id(&reverse_cache_key, raw, None);
            }
            foundation_first::PubkeyIdLookup::Unavailable => {}
        }
    }
    if let (Some(raw), Some(res)) = (decoded_pg_raw, pg_mphf) {
        match res {
            foundation_first::PubkeyIdLookup::Found(id) => {
                put_cached_reverse_pubkey_id(&reverse_cache_key, raw, Some(id));
            }
            foundation_first::PubkeyIdLookup::Absent => {
                put_cached_reverse_pubkey_id(&reverse_cache_key, raw, None);
            }
            foundation_first::PubkeyIdLookup::Unavailable => {}
        }
    }

    let mut out = json!({
        "jsonrpc": "2.0",
        "result": {
            "slot": f0.slot,
            "parentSlot": f0.parent_slot,
            "blockTime": rpc_block_time(f0.block_time),
            "blockHeight": f0.block_height,
            "txCount": f0.tx_count,
            "rewardCount": if f0.reward_count == ARCHIVE_V3_REWARD_COUNT_DEFERRED {
                Value::Null
            } else {
                json!(f0.reward_count)
            },
            "uniquePubkeyIds": f0.block_pubkey_ids.len(),
            "uniquePubkeyRaws": f0.block_pubkey_raws.len(),
            "uniquePrograms": f0.block_program_ids.len() + f0.block_program_raws.len(),
            "uniqueMints": f0.block_mints.len(),
            "uniqueBlockhashes": f0.block_blockhash_ids.len(),
            "compressedBytes": row.compressed_len,
            "fetchedBytes": compressed.len(),
            "uncompressedBytes": row.uncompressed_len,
            "frame0UncompressedBytes": first_raw.len(),
            "frameCompressedBytes": [f0_zlen, f0.slot_stored_lens[0], f0.slot_stored_lens[1], f0.slot_stored_lens[2]],
            "frame0DecodeMs": (f0_ms * 1000.0).round() / 1000.0,
        },
        "id": 1
    });
    if let Some(pk) = query_pubkey {
        if let Ok(id) = pk.parse::<u32>() {
            let hit = f0.contains_pubkey_id(id);
            out["result"]["containsPubkey"] = json!(hit);
            out["result"]["containsPubkeyId"] = json!(hit);
            out["result"]["filterCoverage"] = json!("exact_id");
        } else if let Some(raw) = decoded_pk_raw {
            let in_raw = f0.contains_pubkey_raw(&raw);
            let prefix_id = pre_pk_prefix.or_else(|| {
                registry_prefix
                    .as_deref()
                    .and_then(|bytes| scan_registry_prefix_for_pubkey(bytes, &raw))
            });
            if in_raw {
                out["result"]["containsPubkey"] = json!(true);
                out["result"]["containsPubkeyRaw"] = json!(true);
                out["result"]["filterCoverage"] = json!("exact_raw");
            } else if let Some(id) = prefix_id {
                let hit = f0.contains_pubkey_id(id);
                out["result"]["containsPubkey"] = json!(hit);
                out["result"]["containsPubkeyId"] = json!(hit);
                out["result"]["matchedPubkeyId"] = json!(id);
                out["result"]["containsPubkeyRaw"] = json!(false);
                out["result"]["filterCoverage"] = json!("exact_top_65536");
            } else {
                let resolved = if let Some(cached) = pre_pk_cached_rev {
                    match cached {
                        Some(id) => foundation_first::PubkeyIdLookup::Found(id),
                        None => foundation_first::PubkeyIdLookup::Absent,
                    }
                } else {
                    if pk_mphf.is_none()
                        && let Some(cfg) = source.foundation_lookup.as_ref()
                    {
                        let res = cfg.lookup_pubkey_id(source, epoch, pk).await;
                        match res {
                            foundation_first::PubkeyIdLookup::Found(id) => {
                                put_cached_reverse_pubkey_id(&reverse_cache_key, raw, Some(id));
                            }
                            foundation_first::PubkeyIdLookup::Absent => {
                                put_cached_reverse_pubkey_id(&reverse_cache_key, raw, None);
                            }
                            foundation_first::PubkeyIdLookup::Unavailable => {}
                        }
                        pk_mphf = Some(res);
                    }
                    pk_mphf.unwrap_or(foundation_first::PubkeyIdLookup::Unavailable)
                };
                match resolved {
                    foundation_first::PubkeyIdLookup::Found(id) => {
                        let hit = f0.contains_pubkey_id(id);
                        out["result"]["containsPubkey"] = json!(hit);
                        out["result"]["containsPubkeyId"] = json!(hit);
                        out["result"]["matchedPubkeyId"] = json!(id);
                        out["result"]["containsPubkeyRaw"] = json!(false);
                        out["result"]["filterCoverage"] = json!("exact_mphf");
                    }
                    foundation_first::PubkeyIdLookup::Absent => {
                        out["result"]["containsPubkey"] = json!(false);
                        out["result"]["containsPubkeyId"] = json!(false);
                        out["result"]["matchedPubkeyId"] = Value::Null;
                        out["result"]["containsPubkeyRaw"] = json!(false);
                        out["result"]["filterCoverage"] = json!("exact_mphf_absent");
                    }
                    foundation_first::PubkeyIdLookup::Unavailable => {
                        out["result"]["containsPubkey"] = Value::Null;
                        out["result"]["containsPubkeyRaw"] = json!(false);
                        out["result"]["filterCoverage"] = json!("unavailable_beyond_top_65536");
                    }
                }
            }
        }
    }
    if let Some(pg) = query_program {
        if let Ok(id) = pg.parse::<u32>() {
            let hit = f0.contains_program_id(id);
            out["result"]["containsProgram"] = json!(hit);
            out["result"]["containsProgramId"] = json!(hit);
            out["result"]["programFilterCoverage"] = json!("exact_id");
        } else if let Some(raw) = decoded_pg_raw {
            let in_raw = f0.contains_program_raw(&raw);
            let prefix_id = pre_pg_prefix.or_else(|| {
                registry_prefix
                    .as_deref()
                    .and_then(|bytes| scan_registry_prefix_for_pubkey(bytes, &raw))
            });
            if in_raw {
                out["result"]["containsProgram"] = json!(true);
                out["result"]["containsProgramRaw"] = json!(true);
                out["result"]["programFilterCoverage"] = json!("exact_raw");
            } else if let Some(id) = prefix_id {
                let hit = f0.contains_program_id(id);
                out["result"]["containsProgram"] = json!(hit);
                out["result"]["containsProgramId"] = json!(hit);
                out["result"]["matchedProgramId"] = json!(id);
                out["result"]["containsProgramRaw"] = json!(false);
                out["result"]["programFilterCoverage"] = json!("exact_top_65536");
            } else {
                let resolved = if let Some(cached) = pre_pg_cached_rev {
                    match cached {
                        Some(id) => foundation_first::PubkeyIdLookup::Found(id),
                        None => foundation_first::PubkeyIdLookup::Absent,
                    }
                } else {
                    if pg_mphf.is_none()
                        && let Some(cfg) = source.foundation_lookup.as_ref()
                    {
                        let res = cfg.lookup_pubkey_id(source, epoch, pg).await;
                        match res {
                            foundation_first::PubkeyIdLookup::Found(id) => {
                                put_cached_reverse_pubkey_id(&reverse_cache_key, raw, Some(id));
                            }
                            foundation_first::PubkeyIdLookup::Absent => {
                                put_cached_reverse_pubkey_id(&reverse_cache_key, raw, None);
                            }
                            foundation_first::PubkeyIdLookup::Unavailable => {}
                        }
                        pg_mphf = Some(res);
                    }
                    pg_mphf.unwrap_or(foundation_first::PubkeyIdLookup::Unavailable)
                };
                match resolved {
                    foundation_first::PubkeyIdLookup::Found(id) => {
                        let hit = f0.contains_program_id(id);
                        out["result"]["containsProgram"] = json!(hit);
                        out["result"]["containsProgramId"] = json!(hit);
                        out["result"]["matchedProgramId"] = json!(id);
                        out["result"]["containsProgramRaw"] = json!(false);
                        out["result"]["programFilterCoverage"] = json!("exact_mphf");
                    }
                    foundation_first::PubkeyIdLookup::Absent => {
                        out["result"]["containsProgram"] = json!(false);
                        out["result"]["containsProgramId"] = json!(false);
                        out["result"]["matchedProgramId"] = Value::Null;
                        out["result"]["containsProgramRaw"] = json!(false);
                        out["result"]["programFilterCoverage"] = json!("exact_mphf_absent");
                    }
                    foundation_first::PubkeyIdLookup::Unavailable => {
                        out["result"]["containsProgram"] = Value::Null;
                        out["result"]["containsProgramRaw"] = json!(false);
                        out["result"]["programFilterCoverage"] =
                            json!("unavailable_beyond_top_65536");
                    }
                }
            }
        }
    }
    Ok(Some(out))
}

/// Read raw 64-byte Ed25519 signatures for a slot from R2 `signatures.bin` without touching `blocks.zstd`.
pub(super) async fn read_signatures_range(
    source: &WorkerSource,
    epoch: u64,
    first_signature_ordinal: u64,
    signature_count: u32,
) -> std::result::Result<Vec<u8>, String> {
    if signature_count == 0 {
        return Ok(Vec::new());
    }
    let sig_offset = first_signature_ordinal
        .checked_mul(64)
        .ok_or("signature offset overflows")?;
    let sig_len = (signature_count as usize)
        .checked_mul(64)
        .ok_or("signature length overflows")?;
    let sig_path = epoch_file(
        &source.signatures_prefix,
        epoch,
        blockzilla_archive_v2::ARCHIVE_V2_SIGNATURES_FILE,
    );
    source.get_range(&sig_path, sig_offset, sig_len).await
}

/// Read raw 64-byte Ed25519 signatures stored inline at the tail of a `BZSLOF3!` block in `blocks.zstd`.
pub(super) async fn read_inline_signatures_range(
    source: &WorkerSource,
    epoch: u64,
    blocks_file: &str,
    byte_offset: u64,
    signature_count: u32,
) -> std::result::Result<Vec<u8>, String> {
    if signature_count == 0 {
        return Ok(Vec::new());
    }
    let sig_len = (signature_count as usize)
        .checked_mul(64)
        .ok_or("inline signature length overflows")?;
    let path = epoch_file(&source.archive_prefix, epoch, blocks_file);
    source.get_range(&path, byte_offset, sig_len).await
}

pub(super) async fn read_inline_bytes_range(
    source: &WorkerSource,
    epoch: u64,
    blocks_file: &str,
    byte_offset: u64,
    byte_len: usize,
) -> std::result::Result<Vec<u8>, String> {
    if byte_len == 0 {
        return Ok(Vec::new());
    }
    let path = epoch_file(&source.archive_prefix, epoch, blocks_file);
    source.get_range(&path, byte_offset, byte_len).await
}

pub(super) async fn fetch_bundle_with_mode(
    source: &WorkerSource,
    slot: u64,
    access_mode: BlockBinAccessMode,
    bin_mode: BlockBinMode,
    include_rewards: bool,
) -> std::result::Result<Option<Vec<u8>>, String> {
    let epoch = epoch_for_slot(slot);
    let Some(location) = find_index_row(source, epoch, slot).await? else {
        return Ok(None);
    };
    if location.is_v6_definitive() {
        return fetch_v6_bundle(
            source,
            epoch,
            slot,
            location,
            access_mode,
            bin_mode,
            include_rewards,
        )
        .await
        .map(Some);
    }
    let row = location.hot;
    let blocks_file_owned = location.blocks_file_name();
    let blocks_file: &str = &blocks_file_owned;
    let frames_only_len = location.frames_only_len()?;
    let f0_ctx = location.frame0_context()?;
    let mut hot_block_encoding = BlockzillaGetBlockBlobEncoding::ZstdWincode;
    let mut resolve_encoding = BlockzillaGetBlockBlobEncoding::Wincode;
    let mut resolve_bytes_override: Option<Vec<u8>> = None;
    let (mut hot_block, access) = if access_mode == BlockBinAccessMode::Include {
        let schemas_fut = async {
            if location.canonical_v3 {
                Ok((MessageSchema::Current, MetadataSchema::Current))
            } else {
                select_schemas(source, epoch).await
            }
        };
        // Overlap `signatures.bin` with the ENTIRE pipeline (0 extra GETs on `BZSLOF3!` inline sigs!).
        let sig_fut = async {
            if location.inline_signatures {
                Ok(Vec::new())
            } else {
                prefetch_signatures(source, epoch, &row, AccessFetchMode::Full).await
            }
        };
        let core_fut = async {
            let mut row = row;
            let (schemas, mut compressed, ()) = future::try_join3(
                schemas_fut,
                read_compressed(source, epoch, blocks_file, &row),
                warm_registry_sizes(source, epoch, &location, AccessFetchMode::Full),
            )
            .await?;
            let inline_sigs = if location.inline_signatures {
                Some(compressed.split_off(frames_only_len))
            } else {
                None
            };
            let include_state_and_trace =
                schemas.0 != MessageSchema::Current || schemas.1 != MetadataSchema::Current;

            // V3 fast bundle path: decompress ONLY Frame 0 (~0.02ms), overlap R2 registry reads
            // with Frame 1 sig-count scan, skip Frames 2 & 3 (~65%) AND skip HotBlockData allocation!
            let f0_started = now_ms();
            let (first_raw, first_consumed) = super::decode_one_zstd_frame_with_consumed(
                &compressed,
                MAX_UNCOMPRESSED_BLOCK_BYTES,
                MAX_UNCOMPRESSED_BLOCK_BYTES,
            )
            .map_err(|error| format!("decode stored zstd slot {slot}: {error}"))?;
            if !include_state_and_trace && is_v3_frame0(&first_raw) {
                let f0 = decode_v3_frame0_with_context(&first_raw, f0_ctx)
                    .map_err(|error| format!("decode V3 Frame 0 slot {slot}: {error}"))?;
                if location.inline_signatures {
                    row.tx_count = f0.tx_count;
                }
                validate_v3_frame0_vs_row(&f0, &row, first_consumed, compressed.len())?;
                source.record_elapsed(
                    "v3_frame0_decode",
                    f0_started,
                    first_raw.len() as u64,
                    "bundle_f0",
                    None,
                );

                let f0_ref = &f0;
                let comp_ref = &compressed;
                let f0_raw_len = first_raw.len();
                let access_fut = build_access_from_v3_frame0(
                    source,
                    epoch,
                    &location,
                    f0_ref,
                    AccessFetchMode::Full,
                    Vec::new(),
                    Vec::new(),
                );
                if location.inline_signatures {
                    // `O4` + `I8`: Emit `V3StoredFrames` (72-byte `BZV3FRM1` header + verbatim
                    // stored compressed `[F0..F3]`) decoding ONLY Frame 0 (~3 KB) on the Worker!
                    // 2.3–2.5× smaller on wire and well under Cloudflare's 128 MB RAM ceiling
                    // even on 1.3M-reward epoch-boundary blocks (epochs 500–700).
                    let sigs_fut = async move {
                        if f0_ref.has_signature_counts() {
                            return Ok::<_, String>(f0_ref.signature_counts.clone());
                        }
                        let (_, f1_raw, _, _) = super::decode_v3_frames_raw(
                            comp_ref,
                            f0_ref,
                            f0_raw_len,
                            first_consumed,
                            MAX_UNCOMPRESSED_BLOCK_BYTES,
                            MAX_UNCOMPRESSED_BLOCK_BYTES,
                            None,
                            super::V3FrameSelection::Frame1Only,
                        )?;
                        blockzilla_archive_v2::extract_v3_frame1_sig_counts(f0_ref, &f1_raw)
                    };
                    let (Some(FetchedAccess::Full(mut full_access)), sig_counts) =
                        future::try_join(access_fut, sigs_fut).await?
                    else {
                        return Err("stored binary response requires full access data".to_string());
                    };
                    full_access.signature_counts = sig_counts;
                    let ctx = f0_ctx.ok_or_else(|| {
                        "inline-signatures V3 bundle missing Frame 0 context".to_string()
                    })?;
                    let f0_zlen_u32 = u32::try_from(first_consumed)
                        .map_err(|_| "Frame 0 compressed length exceeds u32".to_string())?;
                    let hdr = blockzilla_archive_v2::encode_v3_stored_frames_header_ex(
                        &ctx,
                        f0_zlen_u32,
                        location.has_incomplete_metadata(),
                    );
                    let mut stored_frames = Vec::with_capacity(
                        blockzilla_archive_v2::V3_STORED_FRAMES_HEADER_LEN + compressed.len(),
                    );
                    stored_frames.extend_from_slice(&hdr);
                    stored_frames.extend_from_slice(&compressed);
                    Ok::<_, String>((
                        BlockzillaGetBlockBlobEncoding::V3StoredFrames,
                        stored_frames,
                        full_access,
                        inline_sigs,
                        row,
                        Some(f0),
                    ))
                } else {
                    let sigs_fut = async move {
                        if f0_ref.has_signature_counts() {
                            return Ok::<_, String>(f0_ref.signature_counts.clone());
                        }
                        let d_started = now_ms();
                        let (uncomp, f1_raw, _, _) = super::decode_v3_frames_raw(
                            comp_ref,
                            f0_ref,
                            f0_raw_len,
                            first_consumed,
                            MAX_UNCOMPRESSED_BLOCK_BYTES,
                            MAX_UNCOMPRESSED_BLOCK_BYTES,
                            None,
                            super::V3FrameSelection::Frame1Only,
                        )?;
                        let sig_counts =
                            blockzilla_archive_v2::extract_v3_frame1_sig_counts(f0_ref, &f1_raw)?;
                        source.record_elapsed(
                            "stored_block_decode",
                            d_started,
                            uncomp as u64,
                            "bundle_f1_sigs",
                            None,
                        );
                        Ok::<_, String>(sig_counts)
                    };
                    let (Some(FetchedAccess::Full(mut full_access)), sig_counts) =
                        future::try_join(access_fut, sigs_fut).await?
                    else {
                        return Err("stored binary response requires full access data".to_string());
                    };
                    full_access.signature_counts = sig_counts;
                    Ok::<_, String>((
                        BlockzillaGetBlockBlobEncoding::ZstdWincode,
                        compressed,
                        full_access,
                        inline_sigs,
                        row,
                        Some(f0),
                    ))
                }
            } else {
                let (_, v3_frame0, block) = decode_block_with_v3_frame0(
                    source,
                    slot,
                    &row,
                    &compressed,
                    location.canonical_v3,
                    include_state_and_trace,
                )?;
                let Some(FetchedAccess::Full(access)) = build_access(
                    source,
                    epoch,
                    &location,
                    &block,
                    v3_frame0.as_ref(),
                    AccessFetchMode::Full,
                    schemas,
                    None,
                    None,
                )
                .await?
                else {
                    return Err("stored binary response requires full access data".to_string());
                };
                let (enc, hot_block) = if schemas.0 != MessageSchema::Current
                    || schemas.1 != MetadataSchema::Current
                {
                    (
                        BlockzillaGetBlockBlobEncoding::Wincode,
                        normalize_historical_hot_block(block.into_owned(), schemas)?,
                    )
                } else {
                    drop(block);
                    (BlockzillaGetBlockBlobEncoding::ZstdWincode, compressed)
                };
                Ok((enc, hot_block, access, inline_sigs, row, None))
            }
        };
        let (
            prefetched_signatures,
            (enc, hot_block, mut full_access, inline_sigs, validated_row, v3_f0),
        ) = future::try_join(sig_fut, core_fut).await?;
        hot_block_encoding = enc;
        full_access.signatures = bytes::Bytes::from(inline_sigs.unwrap_or(prefetched_signatures));
        validate_access_blob(&full_access, &validated_row)?;
        if let Some(f0) = v3_f0 {
            let flat_resolve = build_v3_resolve_info_bytes(&f0, &full_access, true)?;
            resolve_encoding = BlockzillaGetBlockBlobEncoding::V3ResolveInfo;
            resolve_bytes_override = Some(flat_resolve);
            (hot_block, None)
        } else {
            (hot_block, Some(full_access))
        }
    } else if location.inline_signatures {
        let mut row = row;
        let (compressed, _) =
            read_compressed_prefix(source, epoch, blocks_file, &row, frames_only_len).await?;
        let (first_raw, first_consumed) = super::decode_one_zstd_frame_with_consumed(
            &compressed,
            MAX_UNCOMPRESSED_BLOCK_BYTES,
            MAX_UNCOMPRESSED_BLOCK_BYTES,
        )
        .map_err(|error| format!("decode stored zstd slot {slot}: {error}"))?;
        let f0 = decode_v3_frame0_with_context(&first_raw, f0_ctx)
            .map_err(|error| format!("decode V3 Frame 0 slot {slot}: {error}"))?;
        row.tx_count = f0.tx_count;
        validate_v3_frame0_vs_row(&f0, &row, first_consumed, compressed.len())?;
        let ctx = f0_ctx
            .ok_or_else(|| "inline-signatures V3 bundle missing Frame 0 context".to_string())?;
        let f0_zlen_u32 = u32::try_from(first_consumed)
            .map_err(|_| "Frame 0 compressed length exceeds u32".to_string())?;
        let hdr = blockzilla_archive_v2::encode_v3_stored_frames_header_ex(
            &ctx,
            f0_zlen_u32,
            location.has_incomplete_metadata(),
        );
        let mut stored_frames = Vec::with_capacity(
            blockzilla_archive_v2::V3_STORED_FRAMES_HEADER_LEN + compressed.len(),
        );
        stored_frames.extend_from_slice(&hdr);
        stored_frames.extend_from_slice(&compressed);
        hot_block_encoding = BlockzillaGetBlockBlobEncoding::V3StoredFrames;
        (stored_frames, None)
    } else {
        (
            read_compressed(source, epoch, blocks_file, &row).await?,
            None,
        )
    };
    let _ = &mut hot_block;
    if let Some(ref resolve_bytes) = resolve_bytes_override {
        encode_bundle_with_resolve_info(
            slot,
            hot_block_encoding,
            &hot_block,
            resolve_encoding,
            Some(resolve_bytes.as_slice()),
        )
        .map(Some)
        .map_err(|error| format!("encode stored V3 resolve bundle for slot {slot}: {error}"))
    } else {
        encode_bundle_single_pass(slot, hot_block_encoding, &hot_block, access.as_ref())
            .map(Some)
            .map_err(|error| format!("encode stored block bundle for slot {slot}: {error}"))
    }
}

pub(super) fn build_v3_resolve_info_bytes(
    f0: &ArchiveV3Frame0Header,
    access: &FullAccessData,
    include_reward_pubkeys: bool,
) -> std::result::Result<Vec<u8>, String> {
    let expected_ids = if include_reward_pubkeys {
        f0.all_pubkey_ids_sorted()
    } else {
        std::borrow::Cow::Borrowed(f0.block_pubkey_ids.as_slice())
    };
    let pubkeys_flat: std::borrow::Cow<'_, [[u8; 32]]> = if !access.v3_packed_pubkeys.is_empty()
        && access.v3_packed_pubkeys.len() == expected_ids.len()
    {
        std::borrow::Cow::Borrowed(access.v3_packed_pubkeys.as_slice())
    } else {
        if access.pubkeys.len() != expected_ids.len() {
            return Err(format!(
                "V3 resolve info pubkey count {} differs from Frame 0 expected {}",
                access.pubkeys.len(),
                expected_ids.len()
            ));
        }
        let mut flat = Vec::with_capacity(expected_ids.len());
        for (&expected_id, entry) in expected_ids.iter().zip(access.pubkeys.iter()) {
            if entry.id != expected_id {
                return Err(format!(
                    "V3 resolve info pubkey id {} differs from Frame 0 expected {expected_id}",
                    entry.id
                ));
            }
            flat.push(entry.pubkey);
        }
        std::borrow::Cow::Owned(flat)
    };
    let flat_bhs = blockzilla_archive_v2::flatten_blockhashes_for_frame0(f0, &access.blockhashes)?;
    let flat_vhs = blockzilla_archive_v2::flatten_vote_hashes_for_frame0(f0, &access.vote_hashes)?;
    let mut flags = if include_reward_pubkeys {
        blockzilla_archive_v2::V3_BLOCK_RESOLVE_FLAG_HAS_REWARD_PUBKEYS
    } else {
        0
    };
    let sig_counts_opt = if f0.has_signature_counts() {
        None
    } else {
        flags |= blockzilla_archive_v2::V3_BLOCK_RESOLVE_FLAG_HAS_SIGNATURE_COUNTS;
        Some(access.signature_counts.as_slice())
    };
    blockzilla_archive_v2::encode_v3_block_resolve_info_from_slices(
        flags,
        access.blockhash,
        access.previous_blockhash,
        &pubkeys_flat,
        &flat_bhs,
        &flat_vhs,
        access.signatures.as_ref(),
        sig_counts_opt,
    )
}

pub(super) fn encode_bundle_with_resolve_info(
    slot: u64,
    hot_block_encoding: BlockzillaGetBlockBlobEncoding,
    hot_block: &[u8],
    resolve_encoding: BlockzillaGetBlockBlobEncoding,
    resolve_bytes: Option<&[u8]>,
) -> std::result::Result<Vec<u8>, String> {
    let hot_tag = match hot_block_encoding {
        BlockzillaGetBlockBlobEncoding::Wincode => 0u8,
        BlockzillaGetBlockBlobEncoding::ZstdWincode => 1u8,
        BlockzillaGetBlockBlobEncoding::V3StoredFrames => 2u8,
        BlockzillaGetBlockBlobEncoding::V3ResolveInfo => {
            return Err("V3ResolveInfo is not a valid hot_block encoding".to_string());
        }
    };
    let resolve_tag = match resolve_encoding {
        BlockzillaGetBlockBlobEncoding::Wincode => 0u8,
        BlockzillaGetBlockBlobEncoding::ZstdWincode => 1u8,
        BlockzillaGetBlockBlobEncoding::V3StoredFrames => {
            return Err("V3StoredFrames is not a valid resolve_info encoding".to_string());
        }
        BlockzillaGetBlockBlobEncoding::V3ResolveInfo => 3u8,
    };
    let mut out =
        Vec::with_capacity(32 + hot_block.len() + resolve_bytes.map_or(0, |b| b.len() + 10));
    push_leb_u64(
        &mut out,
        u64::from(WINCODE_BLOCKZILLA_GET_BLOCK_BUNDLE_VERSION),
    );
    push_leb_u64(&mut out, slot);
    out.push(hot_tag);
    push_leb_u64(&mut out, hot_block.len() as u64);
    out.extend_from_slice(hot_block);
    out.push(resolve_tag);
    match resolve_bytes {
        Some(bytes) => {
            out.push(1u8);
            push_leb_u64(&mut out, bytes.len() as u64);
            out.extend_from_slice(bytes);
        }
        None => out.push(0u8),
    }
    Ok(out)
}

pub(super) fn encode_bundle_single_pass(
    slot: u64,
    hot_block_encoding: BlockzillaGetBlockBlobEncoding,
    hot_block: &[u8],
    access: Option<&FullAccessData>,
) -> std::result::Result<Vec<u8>, String> {
    let hot_tag = match hot_block_encoding {
        BlockzillaGetBlockBlobEncoding::Wincode => 0u8,
        BlockzillaGetBlockBlobEncoding::ZstdWincode => 1u8,
        BlockzillaGetBlockBlobEncoding::V3StoredFrames => 2u8,
        BlockzillaGetBlockBlobEncoding::V3ResolveInfo => {
            return Err("V3ResolveInfo is not a valid hot_block encoding".to_string());
        }
    };
    let access_tuple = access.map(|a| {
        (
            a.version,
            a.flags,
            a.blockhash,
            a.previous_blockhash,
            a.signature_counts.as_slice(),
            a.signatures.as_ref(),
            a.pubkeys.as_slice(),
            a.blockhashes.as_slice(),
            a.vote_hashes.as_slice(),
        )
    });
    let access_len = match &access_tuple {
        Some(tuple) => {
            let len = wincode::config::serialized_size(tuple, wincode_leb128_config())
                .map_err(|e| e.to_string())?;
            Some(usize::try_from(len).map_err(|_| "block access size overflow".to_string())?)
        }
        None => None,
    };
    let mut out =
        Vec::with_capacity(32 + hot_block.len() + access_len.map(|n| n + 10).unwrap_or(0));
    push_leb_u64(
        &mut out,
        u64::from(WINCODE_BLOCKZILLA_GET_BLOCK_BUNDLE_VERSION),
    );
    push_leb_u64(&mut out, slot);
    out.push(hot_tag);
    push_leb_u64(&mut out, hot_block.len() as u64);
    out.extend_from_slice(hot_block);
    out.push(0u8); // BlockzillaGetBlockBlobEncoding::Wincode
    match (access_tuple, access_len) {
        (Some(tuple), Some(len)) => {
            out.push(1u8);
            push_leb_u64(&mut out, len as u64);
            wincode::config::serialize_into(&mut out, &tuple, wincode_leb128_config())
                .map_err(|e| e.to_string())?;
        }
        _ => out.push(0u8),
    }
    Ok(out)
}

fn push_leb_u64(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

pub(super) fn normalize_historical_hot_block(
    mut block: ArchiveV2HotBlockBlob,
    schemas: Schemas,
) -> std::result::Result<Vec<u8>, String> {
    let mut messages = Vec::new();
    let mut metadata = Vec::new();
    let mut rows = Vec::with_capacity(block.tx_rows.len());
    for tx in &block.tx_rows {
        if tx.flags
            & (ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK | ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK)
            != 0
        {
            return Err(format!(
                "tx_index {} has raw fallback data that cannot be normalized",
                tx.tx_index
            ));
        }
        let message = decode_message_bytes(&block.message_bytes, tx, schemas.0)?;
        let message = wincode::config::serialize(&message, wincode_leb128_config())
            .map_err(|error| format!("normalize message tx_index {}: {error}", tx.tx_index))?;
        let mut row = *tx;
        (row.message_offset, row.message_len) = append_normalized_region(&mut messages, &message)?;
        if let Some(meta) = decode_metadata_bytes(&block.metadata_bytes, tx, schemas.1)? {
            let meta = wincode::config::serialize(&meta, wincode_leb128_config())
                .map_err(|error| format!("normalize metadata tx_index {}: {error}", tx.tx_index))?;
            (row.metadata_offset, row.metadata_len) =
                append_normalized_region(&mut metadata, &meta)?;
        } else {
            row.metadata_offset = metadata.len() as u32;
            row.metadata_len = 0;
        }
        rows.push(row);
    }
    block.tx_rows = rows;
    block.message_bytes = messages;
    block.metadata_bytes = metadata;
    let length = wincode::config::serialized_size(&block, wincode_leb128_config())
        .map_err(|error| format!("measure normalized historical hot block: {error}"))?;
    if length > MAX_UNCOMPRESSED_BLOCK_BYTES as u64 {
        return Err("normalized historical block exceeds the 32 MiB Worker limit".to_string());
    }
    let bytes = wincode::config::serialize(&block, wincode_leb128_config())
        .map_err(|error| format!("normalize historical hot block: {error}"))?;
    if bytes.len() > MAX_UNCOMPRESSED_BLOCK_BYTES {
        return Err("normalized historical block exceeds the 32 MiB Worker limit".to_string());
    }
    Ok(bytes)
}

fn append_normalized_region(
    region: &mut Vec<u8>,
    bytes: &[u8],
) -> std::result::Result<(u32, u32), String> {
    let start = region.len();
    let end = start
        .checked_add(bytes.len())
        .filter(|end| *end <= MAX_UNCOMPRESSED_BLOCK_BYTES)
        .ok_or_else(|| {
            "normalized historical block region exceeds the 32 MiB Worker limit".to_string()
        })?;
    region.extend_from_slice(bytes);
    Ok((start as u32, (end - start) as u32))
}

type Schemas = (MessageSchema, MetadataSchema);

async fn select_schemas(source: &WorkerSource, epoch: u64) -> std::result::Result<Schemas, String> {
    let mem_key = isolate_epoch_key(source, epoch);
    if let Some(cached) = get_cached_schemas(&mem_key) {
        source.storage_metrics.memory_hit();
        return Ok(cached);
    }
    let synthetic_path = epoch_file(
        &source.archive_prefix,
        epoch,
        "__worker-selected-schemas-v1",
    );
    let cache_key = source.range_cache_key(&synthetic_path, 0, 2);
    if let Some(key) = &cache_key {
        if let Some(bytes) = source.cached_bytes(key, 2).await {
            let message = match bytes[0] {
                0 => Some(MessageSchema::Current),
                1 => Some(MessageSchema::May24),
                _ => None,
            };
            let metadata = match bytes[1] {
                0 => Some(MetadataSchema::Current),
                1 => Some(MetadataSchema::Legacy),
                _ => None,
            };
            if let (Some(message), Some(metadata)) = (message, metadata) {
                put_cached_schemas(mem_key, (message, metadata));
                return Ok((message, metadata));
            }
        }
    }
    let current = epoch_file(&source.archive_prefix, epoch, CURRENT_MESSAGE_MARKER_FILE);
    let historical = epoch_file(&source.archive_prefix, epoch, MAY24_MESSAGE_MARKER_FILE);
    let metadata = epoch_file(&source.archive_prefix, epoch, LEGACY_METADATA_MARKER_FILE);
    let (current_marker, historical_marker, metadata_marker) = future::try_join3(
        source.get_optional_marker(&current, CURRENT_MESSAGE_MARKER_BYTES.len()),
        source.get_optional_marker(&historical, MAY24_MESSAGE_MARKER_BYTES.len()),
        source.get_optional_marker(&metadata, LEGACY_METADATA_MARKER_BYTES.len()),
    )
    .await?;
    if current_marker.is_some() && historical_marker.is_some() {
        return Err(format!(
            "epoch {epoch} has conflicting message-schema markers"
        ));
    }
    let message = if let Some((size, bytes)) = &historical_marker {
        validate_marker_bytes(&historical, *size, bytes, MAY24_MESSAGE_MARKER_BYTES)?;
        MessageSchema::May24
    } else if let Some((size, bytes)) = &current_marker {
        validate_marker_bytes(&current, *size, bytes, CURRENT_MESSAGE_MARKER_BYTES)?;
        MessageSchema::Current
    } else if let Some(schema) = source.message_schema_overrides.get(&epoch) {
        *schema
    } else if epoch <= 2 {
        return Err(format!(
            "epoch {epoch} needs an explicit message-schema marker"
        ));
    } else {
        MessageSchema::Current
    };
    if (historical_marker.is_some() || current_marker.is_some())
        && source
            .message_schema_overrides
            .get(&epoch)
            .is_some_and(|schema| *schema != message)
    {
        return Err("message schema declaration conflicts with the archive marker".into());
    }
    let metadata_schema = if let Some((size, bytes)) = &metadata_marker {
        validate_marker_bytes(&metadata, *size, bytes, LEGACY_METADATA_MARKER_BYTES)?;
        if source.metadata_schema_override == Some(MetadataSchema::Current) {
            return Err("metadata schema declaration conflicts with the archive marker".into());
        }
        MetadataSchema::Legacy
    } else {
        source
            .metadata_schema_override
            .unwrap_or(MetadataSchema::Current)
    };
    if let Some(key) = cache_key {
        let message_tag = match message {
            MessageSchema::Current => 0,
            MessageSchema::May24 => 1,
        };
        let metadata_tag = match metadata_schema {
            MetadataSchema::Current => 0,
            MetadataSchema::Legacy => 1,
        };
        source.cache_bytes(key, &[message_tag, metadata_tag]);
    }
    put_cached_schemas(mem_key, (message, metadata_schema));
    Ok((message, metadata_schema))
}

fn validate_marker_bytes(
    path: &str,
    actual_size: u64,
    bytes: &[u8],
    expected: &[u8],
) -> std::result::Result<(), String> {
    if actual_size != expected.len() as u64 {
        return Err(format!("invalid schema marker size: {path}"));
    }
    if bytes != expected {
        return Err(format!("invalid schema marker bytes: {path}"));
    }
    Ok(())
}

fn find_prev_produced_slot_in_v3_page(
    header: &SlotIndexHeaderV3,
    page_start: u64,
    page_bytes: &[u8],
    within: usize,
    page_prev_slot: Option<u64>,
    block_id: u32,
) -> Option<u64> {
    if block_id == 0 {
        return Some(header.prev_last_slot());
    }
    let row_len = header.row_len();
    let mut pos = within;
    while pos >= row_len {
        pos -= row_len;
        if slot_index::row_is_produced_for_header(header, &page_bytes[pos..pos + row_len]) {
            let idx = (pos / row_len) as u64;
            return Some(header.first_slot + page_start + idx);
        }
    }
    page_prev_slot
}

fn find_index_row_ram_only(
    source: &WorkerSource,
    epoch: u64,
    slot: u64,
) -> Option<Option<LocatedRow>> {
    let epoch_key = isolate_epoch_key(source, epoch);
    if source.use_dense_slot_index
        && let Some(cached_hdr) = get_cached_dense_header(&epoch_key)
        && let Some(ordinal) = slot
            .checked_sub(cached_hdr.header.first_slot())
            .filter(|ord| *ord < cached_hdr.header.slot_count())
    {
        match &cached_hdr.header {
            AnySlotIndexHeader::V1(h) => {
                let page_rows = 512u64;
                let page_start = (ordinal / page_rows) * page_rows;
                if let Some((page_bytes, _)) = get_cached_dense_page(&epoch_key, page_start) {
                    let within = (ordinal - page_start) as usize * slot_index::SLOT_INDEX_ROW_LEN;
                    if within + slot_index::SLOT_INDEX_ROW_LEN <= page_bytes.len() {
                        match slot_index::parse_row(
                            &page_bytes[within..within + slot_index::SLOT_INDEX_ROW_LEN],
                        ) {
                            Ok(Some(row)) => {
                                if slot_index::validate_row(h, slot, &row).is_ok()
                                    && validate_row_bounds(&row.hot, h.blocks_bytes).is_ok()
                                {
                                    return Some(Some(LocatedRow {
                                        hot: row.hot,
                                        blocks: h.block_count,
                                        dense: Some((h.clone(), row)),
                                        dense_v2: None,
                                        dense_v3: None,
                                        canonical_v3: cached_hdr.canonical_v3,
                                        compact_hot_payload: cached_hdr.compact_hot_payload,
                                        inline_signatures: false,
                                        blocks_short_name: false,
                                    }));
                                }
                            }
                            Ok(None) => return Some(None),
                            Err(_) => {}
                        }
                    }
                }
            }
            AnySlotIndexHeader::V2(h) => {
                let page_rows = 1024u64;
                let page_start = (ordinal / page_rows) * page_rows;
                if let Some((page_bytes, _)) = get_cached_dense_page(&epoch_key, page_start) {
                    let within =
                        (ordinal - page_start) as usize * slot_index::SLOT_INDEX_V2_ROW_LEN;
                    if within + slot_index::SLOT_INDEX_V2_ROW_LEN <= page_bytes.len() {
                        match slot_index::parse_row_v2(
                            &page_bytes[within..within + slot_index::SLOT_INDEX_V2_ROW_LEN],
                            slot,
                        ) {
                            Ok(Some(row)) => {
                                if slot_index::validate_row_v2(h, slot, &row).is_ok()
                                    && validate_row_bounds(&row.hot, h.blocks_bytes).is_ok()
                                {
                                    return Some(Some(LocatedRow {
                                        hot: row.hot,
                                        blocks: h.block_count,
                                        dense: None,
                                        dense_v2: Some((h.clone(), row)),
                                        dense_v3: None,
                                        canonical_v3: cached_hdr.canonical_v3,
                                        compact_hot_payload: cached_hdr.compact_hot_payload,
                                        inline_signatures: false,
                                        blocks_short_name: false,
                                    }));
                                }
                            }
                            Ok(None) => return Some(None),
                            Err(_) => {}
                        }
                    }
                }
            }
            AnySlotIndexHeader::V3(h) => {
                let row_len = h.row_len();
                let page_rows = V3_DENSE_PAGE_ROWS;
                let page_start = (ordinal / page_rows) * page_rows;
                if let Some((page_bytes, prev_slot)) = get_cached_dense_page(&epoch_key, page_start)
                {
                    let within = (ordinal - page_start) as usize * row_len;
                    if within + row_len <= page_bytes.len() {
                        match slot_index::parse_row_v3_for_header(
                            h,
                            &page_bytes[within..within + row_len],
                        ) {
                            Ok(Some(v3_row)) => {
                                let max_blocks = if h.sharded_blocks() {
                                    slot_index::SLOT_INDEX_V3_SHARD_MAX_BYTES
                                } else {
                                    h.blocks_bytes
                                };
                                if slot_index::validate_row_v3(h, slot, &v3_row).is_ok()
                                    && let Ok(hot) = v3_row.to_hot_row_for_header(h, slot, 0)
                                    && validate_row_bounds_with_options(&hot, max_blocks, true)
                                        .is_ok()
                                    && let Some(parent_slot) = find_prev_produced_slot_in_v3_page(
                                        h,
                                        page_start,
                                        &page_bytes,
                                        within,
                                        prev_slot,
                                        v3_row.block_id,
                                    )
                                {
                                    return Some(Some(LocatedRow {
                                        hot,
                                        blocks: u64::from(h.block_count),
                                        dense: None,
                                        dense_v2: None,
                                        dense_v3: Some((h.clone(), v3_row, parent_slot)),
                                        canonical_v3: true,
                                        compact_hot_payload: true,
                                        inline_signatures: h.inline_signatures(),
                                        blocks_short_name: true,
                                    }));
                                }
                            }
                            Ok(None) => return Some(None),
                            Err(_) => {}
                        }
                    }
                }
            }
        }
    }
    lookup_cached_index_page(&epoch_key, slot)
}

async fn find_index_row(
    source: &WorkerSource,
    epoch: u64,
    slot: u64,
) -> std::result::Result<Option<LocatedRow>, String> {
    let epoch_key = isolate_epoch_key(source, epoch);
    if let Some(hit) = find_index_row_ram_only(source, epoch, slot) {
        source.storage_metrics.memory_hit();
        return Ok(hit);
    }

    // Fast path: 1 inline `< 1 µs` mmap lookup on `bz-2` (`GET /v1/index-page/{slot}`),
    // returning 256 (BZIP v1) or 512 (BZIP v2 `BZSLOF3!`) neighbor rows + schemas with ZERO R2 reads!
    if let Some(cfg) = source.foundation_lookup.as_ref()
        && let Some(page) = cfg.fetch_index_page(source, slot).await
    {
        match page {
            foundation_first::FetchedIndexPage::V1 {
                message_schema,
                metadata_schema,
                flags,
                row_count,
                blocks_bytes,
                page_start,
                page_rows,
                raw_rows,
            } => {
                let schemas = (
                    if message_schema == 1 {
                        MessageSchema::May24
                    } else {
                        MessageSchema::Current
                    },
                    if metadata_schema == 1 {
                        MetadataSchema::Legacy
                    } else {
                        MetadataSchema::Current
                    },
                );
                put_cached_schemas(epoch_key.clone(), schemas);
                let canonical_v3 = (flags & 2) != 0;
                let compact_hot_payload = canonical_v3;
                let inline_signatures = (flags & 4) != 0;
                let blocks_short_name = (flags & 8) != 0;
                let path = epoch_file(&source.archive_prefix, epoch, ARCHIVE_V2_BLOCK_INDEX_FILE);
                put_cached_index_header(
                    source,
                    &path,
                    IndexHeader {
                        rows: row_count,
                        blocks_bytes,
                        canonical_v3,
                        compact_hot_payload,
                    },
                );
                if page_rows == 0 {
                    return Ok(None);
                }
                if let Ok(rows) = parse_index_page_with_options(
                    &raw_rows,
                    epoch,
                    u64::from(page_start),
                    blocks_bytes,
                    inline_signatures,
                ) {
                    let found = rows
                        .binary_search_by_key(&slot, |row| row.slot)
                        .ok()
                        .map(|idx| {
                            let hot = rows[idx];
                            validate_row_bounds_with_options(
                                &hot,
                                blocks_bytes,
                                inline_signatures,
                            )?;
                            Ok::<_, String>(LocatedRow {
                                hot,
                                blocks: row_count,
                                dense: None,
                                dense_v2: None,
                                dense_v3: None,
                                canonical_v3,
                                compact_hot_payload,
                                inline_signatures,
                                blocks_short_name,
                            })
                        })
                        .transpose()?;
                    put_cached_index_page(
                        epoch_key,
                        row_count,
                        blocks_bytes,
                        canonical_v3,
                        compact_hot_payload,
                        inline_signatures,
                        blocks_short_name,
                        rows,
                    );
                    return Ok(found);
                }
            }
            foundation_first::FetchedIndexPage::V2DenseV3 {
                message_schema,
                metadata_schema,
                flags,
                prev_produced_slot,
                page_start,
                header,
                raw_rows,
            } => {
                let schemas = (
                    if message_schema == 1 {
                        MessageSchema::May24
                    } else {
                        MessageSchema::Current
                    },
                    if metadata_schema == 1 {
                        MetadataSchema::Legacy
                    } else {
                        MetadataSchema::Current
                    },
                );
                put_cached_schemas(epoch_key.clone(), schemas);
                put_cached_blockhash_header(epoch_key.clone(), Some(header.bzbhr001_header()));
                put_cached_dense_header(
                    epoch_key.clone(),
                    CachedDenseHeader {
                        file_name: slot_index::SLOT_INDEX_V2_FILE,
                        header: AnySlotIndexHeader::V3(header.clone()),
                        canonical_v3: true,
                        compact_hot_payload: true,
                    },
                );
                let rc: Rc<[u8]> = Rc::from(raw_rows.into_boxed_slice());
                put_cached_dense_page(
                    epoch_key.clone(),
                    page_start,
                    Rc::clone(&rc),
                    Some(prev_produced_slot),
                );
                let Some(ordinal) = slot
                    .checked_sub(header.first_slot)
                    .filter(|ord| *ord < u64::from(header.slot_count))
                else {
                    return Ok(None);
                };
                if ordinal >= page_start {
                    let row_len = header.row_len();
                    let within = (ordinal - page_start) as usize * row_len;
                    if within + row_len <= rc.len() {
                        let Some(v3_row) = slot_index::parse_row_v3_for_header(
                            &header,
                            &rc[within..within + row_len],
                        )?
                        else {
                            return Ok(None);
                        };
                        slot_index::validate_row_v3(&header, slot, &v3_row)?;
                        let hot = v3_row.to_hot_row_for_header(&header, slot, 0)?;
                        let max_blocks = if header.sharded_blocks() {
                            slot_index::SLOT_INDEX_V3_SHARD_MAX_BYTES
                        } else {
                            header.blocks_bytes
                        };
                        validate_row_bounds_with_options(&hot, max_blocks, true)?;
                        let parent_slot = find_prev_produced_slot_in_v3_page(
                            &header,
                            page_start,
                            &rc,
                            within,
                            Some(prev_produced_slot),
                            v3_row.block_id,
                        )
                        .unwrap_or(prev_produced_slot);
                        return Ok(Some(LocatedRow {
                            hot,
                            blocks: u64::from(header.block_count),
                            dense: None,
                            dense_v2: None,
                            dense_v3: Some((header.clone(), v3_row, parent_slot)),
                            canonical_v3: true,
                            compact_hot_payload: true,
                            inline_signatures: header.inline_signatures(),
                            blocks_short_name: (flags & 8) != 0,
                        }));
                    }
                }
            }
        }
    }

    if source.use_dense_slot_index
        && let Some(res) = find_dense_row(source, epoch, slot).await?
    {
        return Ok(res);
    }

    let path = epoch_file(&source.archive_prefix, epoch, ARCHIVE_V2_BLOCK_INDEX_FILE);
    let header = if let Some(cached) = get_cached_index_header(source, &path) {
        source.storage_metrics.memory_hit();
        cached
    } else {
        let (header_bytes_opt, size) = future::try_join(
            async {
                match source
                    .get_cached_range(&path, 0, ARCHIVE_V2_HOT_INDEX_HEADER_LEN)
                    .await
                {
                    Ok(bytes) => Ok(Some(bytes)),
                    Err(err)
                        if err.contains("404")
                            || err.contains("not found")
                            || err.contains("missing") =>
                    {
                        Ok(None)
                    }
                    Err(err) => Err(err),
                }
            },
            source.object_size(&path),
        )
        .await?;
        let (Some(header_bytes), Some(size)) = (header_bytes_opt, size) else {
            return Err(format!(
                "epoch_not_available: epoch {epoch} is not available in this archive"
            ));
        };
        let parsed = parse_index_header(&header_bytes, size)?;
        put_cached_index_header(source, &path, parsed);
        parsed
    };
    let epoch_first_slot = epoch
        .checked_mul(SLOTS_PER_EPOCH)
        .ok_or_else(|| "epoch slot range overflows".to_string())?;
    let candidates =
        crate::slot_lookup::ordinal_window(epoch_first_slot, SLOTS_PER_EPOCH, header.rows, slot)?;
    let mut low = candidates.start;
    let mut high = candidates.end;
    let mut next_est: Option<u64> = if header.rows > 0 {
        let est = ((slot - epoch_first_slot) as u128 * header.rows as u128
            / SLOTS_PER_EPOCH as u128) as u64;
        Some(est)
    } else {
        None
    };
    let mut probe_step = 0u32;
    while low < high {
        let middle = if probe_step < 4
            && high - low > INDEX_PAGE_ROWS
            && let Some(est) = next_est
        {
            est.clamp(low, high - 1)
        } else {
            low + (high - low) / 2
        };
        probe_step += 1;
        let page_start = (middle / INDEX_PAGE_ROWS) * INDEX_PAGE_ROWS;
        let count = INDEX_PAGE_ROWS.min(header.rows - page_start);
        let offset = ARCHIVE_V2_HOT_INDEX_HEADER_LEN as u64
            + page_start * ARCHIVE_V2_HOT_INDEX_ROW_LEN as u64;
        let bytes = source
            .get_cached_range(&path, offset, count as usize * ARCHIVE_V2_HOT_INDEX_ROW_LEN)
            .await?;
        let rows = parse_index_page(&bytes, epoch, page_start, header.blocks_bytes)?;
        let first_slot = rows
            .first()
            .ok_or_else(|| "empty hot-index page".to_string())?
            .slot;
        let last_slot = rows
            .last()
            .ok_or_else(|| "empty hot-index page".to_string())?
            .slot;
        if slot < first_slot {
            put_cached_index_page(
                epoch_key.clone(),
                header.rows,
                header.blocks_bytes,
                header.canonical_v3,
                header.compact_hot_payload,
                false,
                false,
                rows,
            );
            high = page_start;
            let delta = ((first_slot - slot) as u128 * header.rows as u128
                / SLOTS_PER_EPOCH as u128) as u64;
            next_est = Some(page_start.saturating_sub(delta.max(1)));
        } else if slot > last_slot {
            put_cached_index_page(
                epoch_key.clone(),
                header.rows,
                header.blocks_bytes,
                header.canonical_v3,
                header.compact_hot_payload,
                false,
                false,
                rows,
            );
            low = page_start + count;
            let delta =
                ((slot - last_slot) as u128 * header.rows as u128 / SLOTS_PER_EPOCH as u128) as u64;
            next_est = Some((page_start + count).saturating_add(delta));
        } else {
            let found = rows
                .binary_search_by_key(&slot, |row| row.slot)
                .ok()
                .map(|index| {
                    let hot = rows[index];
                    validate_row_bounds(&hot, header.blocks_bytes)?;
                    Ok::<_, String>(LocatedRow {
                        hot,
                        blocks: header.rows,
                        dense: None,
                        dense_v2: None,
                        dense_v3: None,
                        canonical_v3: header.canonical_v3,
                        compact_hot_payload: header.compact_hot_payload,
                        inline_signatures: false,
                        blocks_short_name: false,
                    })
                })
                .transpose()?;
            put_cached_index_page(
                epoch_key,
                header.rows,
                header.blocks_bytes,
                header.canonical_v3,
                header.compact_hot_payload,
                false,
                false,
                rows,
            );
            return Ok(found);
        }
    }
    Ok(None)
}

/// Deduplicated background warm of the 1,024-slot `BZIP v2` (`slot_offsets.bin`) page
/// covering `slot` into isolate RAM via `ctx.wait_until` (0 ms latency impact on current request).
/// Every subsequent request in that 1,024-slot window hits `find_index_row_ram_only` in 0.00 ms
/// and fires `bz-2` + R2 in parallel at `t = 0 ms`!
pub(super) fn maybe_warm_dense_page_in_background(
    source: &WorkerSource,
    slot: u64,
    ctx: &Rc<worker::Context>,
) {
    if !source.use_dense_slot_index {
        return;
    }
    let Some(cfg) = source.foundation_lookup.clone() else {
        return;
    };
    let epoch = epoch_for_slot(slot);
    let epoch_key = isolate_epoch_key(source, epoch);
    let Some(ordinal) = slot.checked_sub(epoch.saturating_mul(SLOTS_PER_EPOCH)) else {
        return;
    };
    if ordinal >= SLOTS_PER_EPOCH {
        return;
    }
    let page_start = (ordinal / V3_DENSE_PAGE_ROWS) * V3_DENSE_PAGE_ROWS;
    if get_cached_dense_page(&epoch_key, page_start).is_some() {
        return;
    }
    let inflight_key = (epoch_key.clone(), page_start);
    let inserted = WARMING_DENSE_PAGES.with(|cell| {
        let mut set = cell.borrow_mut();
        if set.len() > 256 {
            set.clear();
        }
        set.insert(inflight_key.clone())
    });
    if !inserted {
        return;
    }
    let mut bg_source = source.clone();
    bg_source.profile = None;
    ctx.wait_until(async move {
        if let Some(foundation_first::FetchedIndexPage::V2DenseV3 {
            message_schema,
            metadata_schema,
            prev_produced_slot,
            page_start: fetched_page_start,
            header,
            raw_rows,
            ..
        }) = cfg.fetch_index_page(&bg_source, slot).await
        {
            let schemas = (
                if message_schema == 1 {
                    MessageSchema::May24
                } else {
                    MessageSchema::Current
                },
                if metadata_schema == 1 {
                    MetadataSchema::Legacy
                } else {
                    MetadataSchema::Current
                },
            );
            put_cached_schemas(epoch_key.clone(), schemas);
            put_cached_blockhash_header(epoch_key.clone(), Some(header.bzbhr001_header()));
            put_cached_dense_header(
                epoch_key.clone(),
                CachedDenseHeader {
                    file_name: slot_index::SLOT_INDEX_V2_FILE,
                    header: AnySlotIndexHeader::V3(header),
                    canonical_v3: true,
                    compact_hot_payload: true,
                },
            );
            let rc: Rc<[u8]> = Rc::from(raw_rows.into_boxed_slice());
            put_cached_dense_page(
                epoch_key.clone(),
                fetched_page_start,
                rc,
                Some(prev_produced_slot),
            );
        }
        WARMING_DENSE_PAGES.with(|cell| {
            cell.borrow_mut().remove(&inflight_key);
        });
    });
}

/// Zero-copy native R2 stream prefetch started concurrently with `bz-2 GET /v1/block/{slot}`
/// for `.bin` requests across all 4 `BlockBinMode`s (`Full`, `NoVotes`, `StateOnly`, `ConsensusOnly`).
/// Fires ONLY on isolate RAM index hit (`0.00 ms`) so cold lookups never stall behind `bz-2`.
pub(super) async fn prefetch_v6_bin_stream(
    source: &WorkerSource,
    slot: u64,
    bin_mode: BlockBinMode,
) -> Option<PrefetchedR2Native> {
    let epoch = epoch_for_slot(slot);
    let located = find_index_row_ram_only(source, epoch, slot)??;
    let (header, v3_row, _) = located.dense_v3.as_ref()?;
    if !header.frame0_v6() {
        return None;
    }
    let row = located.hot;
    let main_end = v3_row.main_end_for(header).ok()? as usize;
    let total_span = v3_row.compressed_len_for(header).ok()? as usize;
    let f0_f1a_f2 = (v3_row.f0_len as usize)
        .checked_add(v3_row.f1a_len as usize)?
        .checked_add(v3_row.f2_len as usize)?;
    let (range_offset, range_len) = match bin_mode {
        BlockBinMode::Full => (row.compressed_offset, total_span),
        BlockBinMode::NoVotes => (row.compressed_offset, main_end),
        BlockBinMode::StateOnly => (row.compressed_offset, f0_f1a_f2),
        BlockBinMode::ConsensusOnly => {
            if v3_row.c_len == 0 {
                return None;
            }
            (
                row.compressed_offset + main_end as u64,
                v3_row.c_len as usize,
            )
        }
    };
    if range_len == 0 {
        return None;
    }
    let block_path = epoch_file(&source.archive_prefix, epoch, &located.blocks_file_name());
    if let Some(known_size) = source.cached_object_size_ram(&block_path)
        && let Some(response) = try_get_r2_slab_native_stream(
            source,
            &block_path,
            range_offset,
            range_len,
            None,
            known_size,
        )
        .await
    {
        return Some(PrefetchedR2Native {
            slot,
            epoch,
            block_path,
            range_offset,
            range_len,
            blocks_etag: "\"*\"".to_string(),
            blocks_size: known_size,
            response,
        });
    }
    let (response, blocks_etag, blocks_size) = source
        .get_range_native_stream(&block_path, range_offset, range_len)
        .await
        .ok()?;
    Some(PrefetchedR2Native {
        slot,
        epoch,
        block_path,
        range_offset,
        range_len,
        blocks_etag,
        blocks_size,
        response,
    })
}

/// Option 2 parallel prefetch: look up the slot's hot-index row and fetch
/// `blocks.zstd` (+ `signatures.bin` on legacy) concurrently with `GET /v1/block/{slot}`.
/// Supports both `BZV3 v6` (`BZSLOF3! v4`) and legacy `BZV3 v3-v5` / V2 epochs.
/// When `bz-2` is configured, ONLY fires when the index row is already in isolate RAM
/// (`0.00 ms`) so cold R2/S3 index lookups never stall behind `bz-2`'s response.
pub(super) async fn prefetch_slot_payloads(
    source: &WorkerSource,
    slot: u64,
    mode: RouteBlockMode,
    include_rewards: bool,
    include_votes: bool,
    include_consensus: bool,
) -> Option<PrefetchedR2Block> {
    let epoch = epoch_for_slot(slot);
    let located = if source.foundation_lookup.is_some() {
        find_index_row_ram_only(source, epoch, slot)??
    } else {
        find_index_row(source, epoch, slot).await.ok()??
    };
    let row = located.hot;
    let block_path = epoch_file(&source.archive_prefix, epoch, &located.blocks_file_name());

    // Fast path for `BZV3 v6` (`BZSLOF3! v4`): mirror exact byte-range geometry used by
    // `fetch_v6_checked_block_mode` (including `votes=false` 1-GET `[0..main_end)` and
    // `/block-lite` skip-F3 when `f3_len > 64 KiB`).
    if let Some((header, v3_row, _)) = &located.dense_v3
        && header.frame0_v6()
    {
        let eff_votes = include_votes && v3_row.has_vote_lane_v4();
        let frames_only_len = v3_row.frames_len_for(header).ok()? as usize;
        let main_end = v3_row.main_end_for(header).ok()? as usize;
        let total_span = v3_row.compressed_len_for(header).ok()? as usize;
        let fetch_len = if eff_votes
            || (include_consensus && v3_row.has_consensus_meta_v4() && mode == RouteBlockMode::Full)
        {
            total_span
        } else {
            main_end
        };
        let f0_to_f1b = (v3_row.f0_len as usize)
            .checked_add(v3_row.f1a_len as usize)?
            .checked_add(v3_row.f2_len as usize)?
            .checked_add(v3_row.f1b_len as usize)?;
        let skip_f3_range = mode == RouteBlockMode::Lite && (v3_row.f3_len as usize) > 64 * 1024;
        if skip_f3_range {
            let tail_len = fetch_len.saturating_sub(frames_only_len);
            let ((head, etag, size), tail_opt) = future::try_join(
                source.get_range_with_meta(&block_path, row.compressed_offset, f0_to_f1b),
                async {
                    if tail_len == 0 {
                        Ok(Some(Vec::new()))
                    } else {
                        source
                            .get_range_with_meta(
                                &block_path,
                                row.compressed_offset + frames_only_len as u64,
                                tail_len,
                            )
                            .await
                            .map(|(b, _, _)| Some(b))
                    }
                },
            )
            .await
            .ok()?;
            if head.len() != f0_to_f1b || tail_opt.as_ref().map_or(0, Vec::len) != tail_len {
                return None;
            }
            return Some(PrefetchedR2Block {
                slot,
                epoch,
                row,
                blocks_etag: etag,
                blocks_size: size,
                signatures_etag: String::new(),
                signatures_size: 0,
                compressed_hot: head,
                is_full_hot: false,
                signatures: Vec::new(),
                v6_span_meta: Some((true, tail_opt, fetch_len)),
            });
        }
        if let Some(known_size) = source.cached_object_size_ram(&block_path)
            && let Some(span) = try_get_r2_slab_bytes(
                source,
                &block_path,
                row.compressed_offset,
                fetch_len,
                None,
                known_size,
            )
            .await
            && span.len() == fetch_len
        {
            return Some(PrefetchedR2Block {
                slot,
                epoch,
                row,
                blocks_etag: "\"*\"".to_string(),
                blocks_size: known_size,
                signatures_etag: String::new(),
                signatures_size: 0,
                compressed_hot: span,
                is_full_hot: fetch_len == total_span,
                signatures: Vec::new(),
                v6_span_meta: Some((false, None, fetch_len)),
            });
        }
        let (span, etag, size) = source
            .get_range_with_meta(&block_path, row.compressed_offset, fetch_len)
            .await
            .ok()?;
        if span.len() != fetch_len {
            return None;
        }
        return Some(PrefetchedR2Block {
            slot,
            epoch,
            row,
            blocks_etag: etag,
            blocks_size: size,
            signatures_etag: String::new(),
            signatures_size: 0,
            compressed_hot: span,
            is_full_hot: fetch_len == total_span,
            signatures: Vec::new(),
            v6_span_meta: Some((false, None, fetch_len)),
        });
    }

    let sig_len = (row.signature_count as usize).checked_mul(64)?;
    if located.inline_signatures {
        let frames_only_len = located.frames_only_len().ok()?;
        let lite_end = if mode == RouteBlockMode::Lite
            && let Some((_, v3_row, _)) = &located.dense_v3
        {
            let need_f2 = include_rewards && v3_row.has_rewards_envelope();
            let end = (v3_row.f0_len as usize)
                .checked_add(v3_row.f1_len as usize)?
                .checked_add(if need_f2 { v3_row.f2_len as usize } else { 0 })?;
            Some(end)
        } else {
            None
        };
        let (compressed_hot, is_full_hot, signatures, blocks_etag, blocks_size) =
            if let Some(end) = lite_end {
                if sig_len == 0 {
                    let (hot, etag, size) = source
                        .get_range_with_meta(&block_path, row.compressed_offset, end)
                        .await
                        .ok()?;
                    (hot, end == frames_only_len, Vec::new(), etag, size)
                } else if frames_only_len.saturating_sub(end) <= 128 * 1024 {
                    let (mut full, etag, size) = source
                        .get_range_with_meta(
                            &block_path,
                            row.compressed_offset,
                            row.compressed_len as usize,
                        )
                        .await
                        .ok()?;
                    if full.len() != row.compressed_len as usize {
                        return None;
                    }
                    let sigs = full.split_off(frames_only_len);
                    full.truncate(end);
                    (full, end == frames_only_len, sigs, etag, size)
                } else {
                    let ((hot, etag, size), (sigs, _, _)) = future::try_join(
                        source.get_range_with_meta(&block_path, row.compressed_offset, end),
                        source.get_range_with_meta(
                            &block_path,
                            row.compressed_offset + frames_only_len as u64,
                            sig_len,
                        ),
                    )
                    .await
                    .ok()?;
                    (hot, end == frames_only_len, sigs, etag, size)
                }
            } else {
                let (mut full, etag, size) = source
                    .get_range_with_meta(
                        &block_path,
                        row.compressed_offset,
                        row.compressed_len as usize,
                    )
                    .await
                    .ok()?;
                if full.len() != row.compressed_len as usize {
                    return None;
                }
                let sigs = full.split_off(frames_only_len);
                (full, true, sigs, etag, size)
            };
        if signatures.len() != sig_len {
            return None;
        }
        return Some(PrefetchedR2Block {
            slot,
            epoch,
            row,
            blocks_etag,
            blocks_size,
            signatures_etag: String::new(),
            signatures_size: 0,
            compressed_hot,
            is_full_hot,
            signatures,
            v6_span_meta: None,
        });
    }
    let sig_path = epoch_file(
        &source.signatures_prefix,
        epoch,
        blockzilla_archive_v2::ARCHIVE_V2_SIGNATURES_FILE,
    );
    let full_hot_len = row.compressed_len as usize;
    let fetch_hot_len = if mode == RouteBlockMode::Lite {
        let cap = if include_rewards {
            V3_LITE_REWARDS_PREFIX_BYTES
        } else {
            V3_LEDGER_PREFIX_BYTES
        };
        full_hot_len.min(cap)
    } else {
        full_hot_len
    };
    let is_full_hot = fetch_hot_len == full_hot_len;
    let sig_off = row.first_signature_ordinal.checked_mul(64)?;
    let hot_fut = source.get_range_with_meta(&block_path, row.compressed_offset, fetch_hot_len);
    let sig_fut = async {
        if sig_len == 0 {
            Ok((Vec::new(), String::new(), 0u64))
        } else {
            source
                .get_range_with_meta(&sig_path, sig_off, sig_len)
                .await
        }
    };
    let (
        (compressed_hot, blocks_etag, blocks_size),
        (signatures, signatures_etag, signatures_size),
    ) = future::try_join(hot_fut, sig_fut).await.ok()?;
    if compressed_hot.len() != fetch_hot_len || signatures.len() != sig_len {
        return None;
    }
    Some(PrefetchedR2Block {
        slot,
        epoch,
        row,
        blocks_etag,
        blocks_size,
        signatures_etag,
        signatures_size,
        compressed_hot,
        is_full_hot,
        signatures,
        v6_span_meta: None,
    })
}

async fn find_dense_row(
    source: &WorkerSource,
    epoch: u64,
    slot: u64,
) -> std::result::Result<Option<Option<LocatedRow>>, String> {
    let epoch_key = isolate_epoch_key(source, epoch);
    let cached_hdr = if let Some(cached) = get_cached_dense_header(&epoch_key) {
        source.storage_metrics.memory_hit();
        cached
    } else {
        let mut loaded: Option<(&'static str, Vec<u8>, u64)> = None;
        for candidate in [slot_index::SLOT_INDEX_V2_FILE, slot_index::SLOT_INDEX_FILE] {
            let candidate_path = epoch_file(&source.archive_prefix, epoch, candidate);
            let (hdr_res, size) = future::try_join(
                async {
                    match source
                        .get_cached_range(&candidate_path, 0, slot_index::SLOT_INDEX_HEADER_LEN)
                        .await
                    {
                        Ok(b) => Ok(Some(b)),
                        Err(err)
                            if err.contains("404")
                                || err.contains("not found")
                                || err.contains("missing") =>
                        {
                            Ok(None)
                        }
                        Err(err) => Err(err),
                    }
                },
                source.object_size(&candidate_path),
            )
            .await?;
            if let (Some(bytes), Some(actual_size)) = (hdr_res, size) {
                loaded = Some((candidate, bytes, actual_size));
                break;
            }
        }
        let Some((file_name, bytes, actual_size)) = loaded else {
            return Ok(None);
        };
        let header = slot_index::parse_any_header(&bytes)?;
        if actual_size != header.file_len()? {
            return Err("slot-index object length differs from its header geometry".to_string());
        }
        if header.epoch() != epoch
            || header.slot_count() != SLOTS_PER_EPOCH
            || header.first_slot()
                != epoch
                    .checked_mul(SLOTS_PER_EPOCH)
                    .ok_or_else(|| "slot-index epoch overflow".to_string())?
        {
            return Err("slot-index header does not match the requested epoch".to_string());
        }
        let (canonical_v3, compact_hot_payload) = match &header {
            AnySlotIndexHeader::V3(h) => {
                // Seed `BZBHR001` header immediately from `BZSLOF3!` so Wave 2 speculative
                // blockhash window prefetch fires on the VERY FIRST cold request (0 header RTTs!).
                put_cached_blockhash_header(epoch_key.clone(), Some(h.bzbhr001_header()));
                (h.canonical_v3(), h.compact_hot_payload())
            }
            AnySlotIndexHeader::V2(h) => (h.canonical_v3(), h.compact_hot_payload()),
            AnySlotIndexHeader::V1(h) => {
                let hot_idx_path =
                    epoch_file(&source.archive_prefix, epoch, ARCHIVE_V2_BLOCK_INDEX_FILE);
                source
                    .get_cached_range(&hot_idx_path, 0, ARCHIVE_V2_HOT_INDEX_HEADER_LEN)
                    .await
                    .ok()
                    .as_deref()
                    .and_then(|b| parse_index_header(b, h.source_index_bytes).ok())
                    .map(|ih| (ih.canonical_v3, ih.compact_hot_payload))
                    .unwrap_or((false, false))
            }
        };
        let entry = CachedDenseHeader {
            file_name,
            header,
            canonical_v3,
            compact_hot_payload,
        };
        put_cached_dense_header(epoch_key.clone(), entry.clone());
        entry
    };
    let path = epoch_file(&source.archive_prefix, epoch, cached_hdr.file_name);
    let ordinal = slot
        .checked_sub(cached_hdr.header.first_slot())
        .filter(|ordinal| *ordinal < cached_hdr.header.slot_count())
        .ok_or_else(|| "requested slot is outside the slot index".to_string())?;
    match cached_hdr.header {
        AnySlotIndexHeader::V1(header) => {
            let page_rows = 512u64;
            let page_start = ordinal / page_rows * page_rows;
            let count = page_rows.min(header.slot_count - page_start);
            let page_bytes =
                if let Some((cached, _)) = get_cached_dense_page(&epoch_key, page_start) {
                    source.storage_metrics.memory_hit();
                    cached
                } else {
                    let offset = slot_index::SLOT_INDEX_HEADER_LEN as u64
                        + page_start * slot_index::SLOT_INDEX_ROW_LEN as u64;
                    let bytes = source
                        .get_cached_range(
                            &path,
                            offset,
                            count as usize * slot_index::SLOT_INDEX_ROW_LEN,
                        )
                        .await?;
                    let rc: Rc<[u8]> = Rc::from(bytes.into_boxed_slice());
                    put_cached_dense_page(epoch_key, page_start, Rc::clone(&rc), None);
                    rc
                };
            let within = (ordinal - page_start) as usize * slot_index::SLOT_INDEX_ROW_LEN;
            let Some(row) = slot_index::parse_row(
                &page_bytes[within..within + slot_index::SLOT_INDEX_ROW_LEN],
            )?
            else {
                return Ok(Some(None));
            };
            slot_index::validate_row(&header, slot, &row)?;
            validate_row_bounds(&row.hot, header.blocks_bytes)?;
            Ok(Some(Some(LocatedRow {
                hot: row.hot,
                blocks: header.block_count,
                dense: Some((header, row)),
                dense_v2: None,
                dense_v3: None,
                canonical_v3: cached_hdr.canonical_v3,
                compact_hot_payload: cached_hdr.compact_hot_payload,
                inline_signatures: false,
                blocks_short_name: false,
            })))
        }
        AnySlotIndexHeader::V2(header) => {
            let page_rows = 1024u64;
            let page_start = ordinal / page_rows * page_rows;
            let count = page_rows.min(header.slot_count - page_start);
            let page_bytes =
                if let Some((cached, _)) = get_cached_dense_page(&epoch_key, page_start) {
                    source.storage_metrics.memory_hit();
                    cached
                } else {
                    let offset = slot_index::SLOT_INDEX_HEADER_LEN as u64
                        + page_start * slot_index::SLOT_INDEX_V2_ROW_LEN as u64;
                    let bytes = source
                        .get_cached_range(
                            &path,
                            offset,
                            count as usize * slot_index::SLOT_INDEX_V2_ROW_LEN,
                        )
                        .await?;
                    let rc: Rc<[u8]> = Rc::from(bytes.into_boxed_slice());
                    put_cached_dense_page(epoch_key, page_start, Rc::clone(&rc), None);
                    rc
                };
            let within = (ordinal - page_start) as usize * slot_index::SLOT_INDEX_V2_ROW_LEN;
            let Some(row) = slot_index::parse_row_v2(
                &page_bytes[within..within + slot_index::SLOT_INDEX_V2_ROW_LEN],
                slot,
            )?
            else {
                return Ok(Some(None));
            };
            slot_index::validate_row_v2(&header, slot, &row)?;
            validate_row_bounds(&row.hot, header.blocks_bytes)?;
            Ok(Some(Some(LocatedRow {
                hot: row.hot,
                blocks: header.block_count,
                dense: None,
                dense_v2: Some((header, row)),
                dense_v3: None,
                canonical_v3: cached_hdr.canonical_v3,
                compact_hot_payload: cached_hdr.compact_hot_payload,
                inline_signatures: false,
                blocks_short_name: false,
            })))
        }
        AnySlotIndexHeader::V3(header) => {
            let row_len = header.row_len();
            let page_rows = V3_DENSE_PAGE_ROWS;
            let page_start = ordinal / page_rows * page_rows;
            let count = page_rows.min(u64::from(header.slot_count) - page_start);
            let (page_bytes, page_prev_slot) = if let Some((cached, prev)) =
                get_cached_dense_page(&epoch_key, page_start)
            {
                source.storage_metrics.memory_hit();
                (cached, prev)
            } else {
                let offset = slot_index::SLOT_INDEX_HEADER_LEN as u64 + page_start * row_len as u64;
                let bytes = source
                    .get_cached_range(&path, offset, count as usize * row_len)
                    .await?;
                let rc: Rc<[u8]> = Rc::from(bytes.into_boxed_slice());
                put_cached_dense_page(epoch_key.clone(), page_start, Rc::clone(&rc), None);
                (rc, None)
            };
            let within = (ordinal - page_start) as usize * row_len;
            let Some(v3_row) = slot_index::parse_row_v3_for_header(
                &header,
                &page_bytes[within..within + row_len],
            )?
            else {
                return Ok(Some(None));
            };
            slot_index::validate_row_v3(&header, slot, &v3_row)?;
            let hot = v3_row.to_hot_row_for_header(&header, slot, 0)?;
            let max_blocks = if header.sharded_blocks() {
                slot_index::SLOT_INDEX_V3_SHARD_MAX_BYTES
            } else {
                header.blocks_bytes
            };
            validate_row_bounds_with_options(&hot, max_blocks, true)?;
            let parent_slot = if let Some(ps) = find_prev_produced_slot_in_v3_page(
                &header,
                page_start,
                &page_bytes,
                within,
                page_prev_slot,
                v3_row.block_id,
            ) {
                ps
            } else {
                // Rare cross-page skip streak: walk back 512-slot pages until a produced slot is found.
                let mut found_prev = header.prev_last_slot();
                let mut cur_page_start = page_start;
                'walk: while cur_page_start > 0 {
                    let prev_start = cur_page_start.saturating_sub(page_rows);
                    let prev_count = page_rows.min(u64::from(header.slot_count) - prev_start);
                    let prev_bytes = if let Some((cached, _)) =
                        get_cached_dense_page(&epoch_key, prev_start)
                    {
                        source.storage_metrics.memory_hit();
                        cached
                    } else {
                        let off =
                            slot_index::SLOT_INDEX_HEADER_LEN as u64 + prev_start * row_len as u64;
                        let bytes = source
                            .get_cached_range(&path, off, prev_count as usize * row_len)
                            .await?;
                        let rc: Rc<[u8]> = Rc::from(bytes.into_boxed_slice());
                        put_cached_dense_page(epoch_key.clone(), prev_start, Rc::clone(&rc), None);
                        rc
                    };
                    let mut p = prev_bytes.len();
                    while p >= row_len {
                        p -= row_len;
                        if slot_index::row_is_produced_for_header(
                            &header,
                            &prev_bytes[p..p + row_len],
                        ) {
                            let idx = (p / row_len) as u64;
                            found_prev = header.first_slot + prev_start + idx;
                            break 'walk;
                        }
                    }
                    cur_page_start = prev_start;
                }
                put_cached_dense_page(
                    epoch_key,
                    page_start,
                    Rc::clone(&page_bytes),
                    Some(found_prev),
                );
                found_prev
            };
            Ok(Some(Some(LocatedRow {
                hot,
                blocks: u64::from(header.block_count),
                dense: None,
                dense_v2: None,
                dense_v3: Some((header.clone(), v3_row, parent_slot)),
                canonical_v3: true,
                compact_hot_payload: true,
                inline_signatures: header.inline_signatures(),
                blocks_short_name: true,
            })))
        }
    }
}

fn parse_index_header(bytes: &[u8], actual_size: u64) -> std::result::Result<IndexHeader, String> {
    if bytes.len() != ARCHIVE_V2_HOT_INDEX_HEADER_LEN
        || &bytes[..8] != ARCHIVE_V2_HOT_INDEX_MAGIC
        || bytes[10..12] != [0, 0]
    {
        return Err("invalid Compact V2 hot-index header".to_string());
    }
    let version = u16::from_le_bytes(bytes[8..10].try_into().unwrap());
    let canonical_v3 = match version {
        ARCHIVE_V2_HOT_INDEX_VERSION => false,
        ARCHIVE_V3_HOT_INDEX_VERSION => true,
        _ => return Err("invalid Compact V2 hot-index header".to_string()),
    };
    let rows = u64::from_le_bytes(bytes[12..20].try_into().unwrap());
    let blocks_bytes = u64::from_le_bytes(bytes[20..28].try_into().unwrap());
    let level = i32::from_le_bytes(bytes[28..32].try_into().unwrap());
    let flags = u32::from_le_bytes(bytes[32..36].try_into().unwrap());
    let allowed_flags = if canonical_v3 {
        ARCHIVE_V3_HOT_INDEX_KNOWN_FLAGS
    } else {
        0
    };
    if flags & !allowed_flags != 0 {
        return Err(format!(
            "unsupported Compact V2 hot-index flags {flags:#x}; independent zstd frames are required"
        ));
    }
    if canonical_v3 && !is_valid_archive_v3_zstd_level(level) {
        return Err(format!(
            "Canonical V3 hot-index requires zstd level 3, 6, or -1, got {level}"
        ));
    }
    if rows > SLOTS_PER_EPOCH {
        return Err(format!("hot-index row count {rows} exceeds an epoch"));
    }
    let expected_size =
        ARCHIVE_V2_HOT_INDEX_HEADER_LEN as u64 + rows * ARCHIVE_V2_HOT_INDEX_ROW_LEN as u64;
    if actual_size != expected_size {
        return Err(format!(
            "hot-index length {actual_size} does not match {rows} rows ({expected_size} bytes)"
        ));
    }
    Ok(IndexHeader {
        rows,
        blocks_bytes,
        canonical_v3,
        compact_hot_payload: (flags & ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD) != 0,
    })
}

fn parse_index_page(
    bytes: &[u8],
    epoch: u64,
    first_ordinal: u64,
    blocks_bytes: u64,
) -> std::result::Result<Vec<ArchiveV2HotBlockIndexRow>, String> {
    parse_index_page_with_options(bytes, epoch, first_ordinal, blocks_bytes, false)
}

fn parse_index_page_with_options(
    bytes: &[u8],
    epoch: u64,
    first_ordinal: u64,
    blocks_bytes: u64,
    inline_signatures: bool,
) -> std::result::Result<Vec<ArchiveV2HotBlockIndexRow>, String> {
    if !bytes.len().is_multiple_of(ARCHIVE_V2_HOT_INDEX_ROW_LEN) {
        return Err("invalid hot-index page length".to_string());
    }
    let mut rows: Vec<ArchiveV2HotBlockIndexRow> =
        Vec::with_capacity(bytes.len() / ARCHIVE_V2_HOT_INDEX_ROW_LEN);
    for (index, bytes) in bytes.chunks_exact(ARCHIVE_V2_HOT_INDEX_ROW_LEN).enumerate() {
        let row = ArchiveV2HotBlockIndexRow {
            block_id: u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
            slot: u64::from_le_bytes(bytes[4..12].try_into().unwrap()),
            compressed_offset: u64::from_le_bytes(bytes[12..20].try_into().unwrap()),
            compressed_len: u32::from_le_bytes(bytes[20..24].try_into().unwrap()),
            uncompressed_len: u32::from_le_bytes(bytes[24..28].try_into().unwrap()),
            tx_count: u32::from_le_bytes(bytes[28..32].try_into().unwrap()),
            first_tx_ordinal: u64::from_le_bytes(bytes[32..40].try_into().unwrap()),
            first_signature_ordinal: u64::from_le_bytes(bytes[40..48].try_into().unwrap()),
            signature_count: u32::from_le_bytes(bytes[48..52].try_into().unwrap()),
        };
        if u64::from(row.block_id) != first_ordinal + index as u64
            || epoch_for_slot(row.slot) != epoch
        {
            return Err("hot-index row identity does not match its epoch and ordinal".to_string());
        }
        validate_index_row_integrity_with_options(&row, blocks_bytes, inline_signatures)?;
        if let Some(previous) = rows.last() {
            if previous.slot >= row.slot
                || previous
                    .compressed_offset
                    .checked_add(u64::from(previous.compressed_len))
                    != Some(row.compressed_offset)
                || (!inline_signatures
                    && (previous
                        .first_tx_ordinal
                        .checked_add(u64::from(previous.tx_count))
                        != Some(row.first_tx_ordinal)
                        || previous
                            .first_signature_ordinal
                            .checked_add(u64::from(previous.signature_count))
                            != Some(row.first_signature_ordinal)))
            {
                return Err("hot-index page rows are not contiguous and ascending".to_string());
            }
        }
        rows.push(row);
    }
    Ok(rows)
}

fn validate_index_row_integrity_with_options(
    row: &ArchiveV2HotBlockIndexRow,
    blocks_bytes: u64,
    inline_signatures: bool,
) -> std::result::Result<(), String> {
    let inline_sig_bytes = if inline_signatures {
        u64::from(row.signature_count).checked_mul(SIGNATURE_BYTES)
    } else {
        Some(0)
    };
    if row.compressed_len == 0
        || (!inline_signatures && row.uncompressed_len == 0)
        || inline_sig_bytes.is_none_or(|b| b >= u64::from(row.compressed_len))
        || row
            .compressed_offset
            .checked_add(u64::from(row.compressed_len))
            .is_none_or(|end| end > blocks_bytes)
        || row
            .first_signature_ordinal
            .checked_add(u64::from(row.signature_count))
            .is_none()
        || row
            .first_tx_ordinal
            .checked_add(u64::from(row.tx_count))
            .is_none()
    {
        return Err(format!("slot {} has invalid stored index bounds", row.slot));
    }
    Ok(())
}

fn validate_row_bounds(
    row: &ArchiveV2HotBlockIndexRow,
    blocks_bytes: u64,
) -> std::result::Result<(), String> {
    validate_row_bounds_with_options(row, blocks_bytes, false)
}

fn validate_row_bounds_with_options(
    row: &ArchiveV2HotBlockIndexRow,
    blocks_bytes: u64,
    inline_signatures: bool,
) -> std::result::Result<(), String> {
    validate_index_row_integrity_with_options(row, blocks_bytes, inline_signatures)?;
    if row.compressed_len as usize > MAX_COMPRESSED_BLOCK_BYTES
        || row.uncompressed_len as usize > MAX_UNCOMPRESSED_BLOCK_BYTES
        || u64::from(row.signature_count) * SIGNATURE_BYTES > MAX_SIGNATURE_BYTES as u64
    {
        return Err(format!("slot {} exceeds stored block bounds", row.slot));
    }
    Ok(())
}

async fn read_compressed(
    source: &WorkerSource,
    epoch: u64,
    blocks_file: &str,
    row: &ArchiveV2HotBlockIndexRow,
) -> std::result::Result<Vec<u8>, String> {
    let path = epoch_file(&source.archive_prefix, epoch, blocks_file);
    source
        .get_cached_range(&path, row.compressed_offset, row.compressed_len as usize)
        .await
}

async fn read_compressed_prefix(
    source: &WorkerSource,
    epoch: u64,
    blocks_file: &str,
    row: &ArchiveV2HotBlockIndexRow,
    max_prefix_bytes: usize,
) -> std::result::Result<(Vec<u8>, bool), String> {
    let full_len = row.compressed_len as usize;
    let read_len = full_len.min(max_prefix_bytes);
    let path = epoch_file(&source.archive_prefix, epoch, blocks_file);
    let bytes = source
        .get_cached_range(&path, row.compressed_offset, read_len)
        .await?;
    Ok((bytes, read_len == full_len))
}

pub(super) fn decode_block(
    source: &WorkerSource,
    slot: u64,
    row: &ArchiveV2HotBlockIndexRow,
    compressed: &[u8],
    canonical_v3: bool,
) -> std::result::Result<(usize, HotBlockData), String> {
    let (decoded_len, _f0, block) =
        decode_block_with_v3_frame0(source, slot, row, compressed, canonical_v3, true)?;
    Ok((decoded_len, block))
}

fn decode_block_with_v3_frame0(
    source: &WorkerSource,
    slot: u64,
    row: &ArchiveV2HotBlockIndexRow,
    compressed: &[u8],
    canonical_v3: bool,
    include_state_and_trace: bool,
) -> std::result::Result<(usize, Option<ArchiveV3Frame0Header>, HotBlockData), String> {
    let started = now_ms();
    let (first_raw, first_consumed) = super::decode_one_zstd_frame_with_consumed(
        compressed,
        MAX_UNCOMPRESSED_BLOCK_BYTES,
        MAX_UNCOMPRESSED_BLOCK_BYTES,
    )
    .map_err(|error| format!("decode stored zstd slot {slot}: {error}"))?;
    let (decoded_len, v3_frame0, block) = if is_v3_frame0(&first_raw) {
        let (uncomp_len, f0, blob) = super::decode_v3_zstd_4frames_reusable(
            compressed,
            &first_raw,
            first_consumed,
            MAX_UNCOMPRESSED_BLOCK_BYTES,
            MAX_UNCOMPRESSED_BLOCK_BYTES,
            Some(row.uncompressed_len as usize),
            include_state_and_trace,
        )
        .map_err(|error| format!("decode stored V3 hot block slot {slot}: {error}"))?;
        (uncomp_len, Some(f0), HotBlockData::from(blob))
    } else {
        if first_consumed != compressed.len() {
            return Err(format!(
                "decode stored zstd slot {slot}: compressed range contains bytes after its zstd frame"
            ));
        }
        if first_raw.len() != row.uncompressed_len as usize {
            return Err(format!(
                "decode stored zstd slot {slot}: decoded length differs from its index"
            ));
        }
        let decoded_len = first_raw.len();
        let block = if canonical_v3 {
            HotBlockData::decode_bytes_v3(bytes::Bytes::from(first_raw))
        } else {
            HotBlockData::decode_bytes(bytes::Bytes::from(first_raw))
        }
        .map_err(|error| format!("decode stored hot block slot {slot}: {error}"))?;
        (decoded_len, None, block)
    };
    validate_hot_block(&block, row, canonical_v3 || v3_frame0.is_some(), true)?;
    source.record_elapsed(
        "stored_block_decode",
        started,
        decoded_len as u64,
        if v3_frame0.is_some() {
            "zstd_v3_4frame"
        } else {
            "zstd_wincode"
        },
        None,
    );
    Ok((decoded_len, v3_frame0, block))
}

#[cfg(test)]
fn validate_block(
    block: &ArchiveV2HotBlockBlob,
    row: &ArchiveV2HotBlockIndexRow,
    canonical_v3: bool,
) -> std::result::Result<(), String> {
    validate_hot_block_parts(
        &block.header,
        block.tx_count,
        block.tx_rows.len(),
        block.tx_rows.iter().copied(),
        &block.message_bytes,
        &block.metadata_bytes,
        row,
        canonical_v3,
        true,
    )
}

fn validate_hot_block(
    block: &HotBlockData,
    row: &ArchiveV2HotBlockIndexRow,
    canonical_v3: bool,
    allow_replay_provenance: bool,
) -> std::result::Result<(), String> {
    validate_hot_block_parts(
        &block.header,
        block.tx_count,
        block.tx_rows.len(),
        block.tx_rows.iter(),
        &block.message_bytes,
        &block.metadata_bytes,
        row,
        canonical_v3,
        allow_replay_provenance,
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_hot_block_parts(
    header: &blockzilla_archive_v2::ArchiveV2HotBlockHeader,
    tx_count: u32,
    tx_rows_len: usize,
    tx_rows: impl IntoIterator<Item = ArchiveV2HotTxRow>,
    message_bytes: &[u8],
    metadata_bytes: &[u8],
    row: &ArchiveV2HotBlockIndexRow,
    canonical_v3: bool,
    allow_replay_provenance: bool,
) -> std::result::Result<(), String> {
    if header.slot != row.slot || tx_count != row.tx_count || tx_rows_len != row.tx_count as usize {
        return Err(
            "decoded block identity or transaction count differs from its hot index".to_string(),
        );
    }
    if header.slot == 0 {
        if header.parent_slot != 0 || header.previous_blockhash_id != 0 {
            return Err(
                "genesis block has an invalid parent or previous blockhash reference".to_string(),
            );
        }
    } else if header.parent_slot >= header.slot {
        return Err("block parent slot does not precede this block".to_string());
    }
    if header.previous_blockhash_id >= header.blockhash_id
        && !(header.blockhash_id == 0 && header.previous_blockhash_id == 0)
    {
        return Err("previous blockhash ID does not precede this block".to_string());
    }
    let mut signatures = 0u32;
    for (index, tx) in tx_rows.into_iter().enumerate() {
        if tx.tx_index as usize != index || tx.reserved != [0; 3] {
            return Err("decoded transaction index or reserved bytes are invalid".to_string());
        }
        if canonical_v3 {
            if tx.flags & !ARCHIVE_V3_KNOWN_TX_FLAGS != 0 {
                return Err(format!(
                    "Canonical V3 transaction {} has unsupported flags {:#x}",
                    tx.tx_index, tx.flags
                ));
            }
            if tx.flags
                & (ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK | ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK)
                != 0
            {
                return Err(format!(
                    "Canonical V3 transaction {} forbids raw fallback flags {:#x}",
                    tx.tx_index, tx.flags
                ));
            }
            if tx.flags & ARCHIVE_V3_REPLAY_PROVENANCE_TX_FLAGS != 0 {
                if !allow_replay_provenance {
                    return Err(format!(
                        "Canonical V3 transaction {} sets replay provenance bits without header HAS_REPLAY_BACKFILLED_METADATA (X2)",
                        tx.tx_index
                    ));
                }
                if tx.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA == 0 {
                    return Err(format!(
                        "Canonical V3 transaction {} sets replay provenance bits without HAS_METADATA",
                        tx.tx_index
                    ));
                }
            }
        }
        region_slice(
            message_bytes,
            tx.message_offset,
            tx.message_len,
            "message",
            tx.tx_index,
        )?;
        region_slice(
            metadata_bytes,
            tx.metadata_offset,
            tx.metadata_len,
            "metadata",
            tx.tx_index,
        )?;
        signatures = signatures
            .checked_add(u32::from(tx.signature_count))
            .ok_or_else(|| "signature count overflow".to_string())?;
    }
    if signatures != row.signature_count {
        return Err("decoded signature count differs from its hot index".to_string());
    }
    Ok(())
}

/// Resolve `vote_ids` supporting `BZVHR002` (omitted `0 B`, `32 B` bank-only, `64 B` dual)
/// as well as legacy `65 B` `vote_hash_registry.bin`.
async fn read_vote_hashes(
    source: &WorkerSource,
    epoch: u64,
    location: &LocatedRow,
    vote_ids: &[u32],
    budget: &RegistryBudget,
) -> std::result::Result<Vec<ArchiveV2BlockAccessVoteHash>, String> {
    if vote_ids.is_empty() {
        return Ok(Vec::new());
    }
    let vote_path = epoch_file(
        &source.archive_prefix,
        epoch,
        ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
    );
    match location.known_vote_hash_row_len() {
        Some(0) => Ok(vote_ids
            .iter()
            .copied()
            .map(|block_id| ArchiveV2BlockAccessVoteHash {
                block_id,
                bank_hash: None,
                block_id_hash: None,
            })
            .collect()),
        Some(32) => {
            // `64 B` header == `2 × 32 B`, so row `block_id` sits at 32-byte record `block_id + 2`.
            let shifted: Vec<u64> = vote_ids.iter().map(|&id| u64::from(id) + 2).collect();
            let raw = read_records::<32>(
                source,
                &vote_path,
                &shifted,
                budget,
                location.known_vote_hash_registry_bytes(),
            )
            .await?;
            vote_ids
                .iter()
                .copied()
                .map(|block_id| {
                    let needle = u64::from(block_id) + 2;
                    let bytes = raw
                        .binary_search_by_key(&needle, |(k, _)| *k)
                        .ok()
                        .map(|idx| &raw[idx].1)
                        .ok_or_else(|| "missing resolved BZVHR002 bank vote hash".to_string())?;
                    let (bank_hash, block_id_hash) = decode_vote_hash_row_v2(bytes, 32)?;
                    Ok(ArchiveV2BlockAccessVoteHash {
                        block_id,
                        bank_hash,
                        block_id_hash,
                    })
                })
                .collect()
        }
        Some(64) => {
            // `64 B` header == `1 × 64 B`, so row `block_id` sits at 64-byte record `block_id + 1`.
            let shifted: Vec<u64> = vote_ids.iter().map(|&id| u64::from(id) + 1).collect();
            let raw = read_records::<64>(
                source,
                &vote_path,
                &shifted,
                budget,
                location.known_vote_hash_registry_bytes(),
            )
            .await?;
            vote_ids
                .iter()
                .copied()
                .map(|block_id| {
                    let needle = u64::from(block_id) + 1;
                    let bytes = raw
                        .binary_search_by_key(&needle, |(k, _)| *k)
                        .ok()
                        .map(|idx| &raw[idx].1)
                        .ok_or_else(|| "missing resolved BZVHR002 dual vote hash".to_string())?;
                    let (bank_hash, block_id_hash) = decode_vote_hash_row_v2(bytes, 64)?;
                    Ok(ArchiveV2BlockAccessVoteHash {
                        block_id,
                        bank_hash,
                        block_id_hash,
                    })
                })
                .collect()
        }
        _ => {
            let ids = vote_ids.iter().copied().map(u64::from).collect::<Vec<_>>();
            let votes = read_records::<65>(
                source,
                &vote_path,
                &ids,
                budget,
                location.known_vote_hash_registry_bytes(),
            )
            .await?;
            vote_ids
                .iter()
                .copied()
                .map(|block_id| {
                    let needle = u64::from(block_id);
                    let bytes = votes
                        .binary_search_by_key(&needle, |(k, _)| *k)
                        .ok()
                        .map(|idx| &votes[idx].1)
                        .ok_or_else(|| "missing resolved vote hash".to_string())?;
                    if bytes[0] & !3 != 0 {
                        return Err("invalid vote-hash registry flags".to_string());
                    }
                    Ok(ArchiveV2BlockAccessVoteHash {
                        block_id,
                        bank_hash: (bytes[0] & 1 != 0).then(|| bytes[1..33].try_into().unwrap()),
                        block_id_hash: (bytes[0] & 2 != 0)
                            .then(|| bytes[33..65].try_into().unwrap()),
                    })
                })
                .collect()
        }
    }
}

async fn build_access_from_v3_frame0(
    source: &WorkerSource,
    epoch: u64,
    location: &LocatedRow,
    f0: &ArchiveV3Frame0Header,
    mode: AccessFetchMode,
    signatures: Vec<u8>,
    signature_counts: Vec<u8>,
) -> std::result::Result<Option<FetchedAccess>, String> {
    let pubkey_ids: std::borrow::Cow<'_, [u32]> = if !mode.is_full() {
        std::borrow::Cow::Borrowed(&[])
    } else if mode.include_rewards() {
        f0.all_pubkey_ids_sorted()
    } else {
        // `I8`: On BZV3 v5 with `rewards=false`, skip `reward_only_pubkey_ids` completely!
        std::borrow::Cow::Borrowed(&f0.block_pubkey_ids)
    };
    build_access_from_v3_frame0_with_pubkeys(
        source,
        epoch,
        location,
        f0,
        mode,
        &pubkey_ids,
        signatures,
        signature_counts,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn build_access_from_v3_frame0_with_pubkeys(
    source: &WorkerSource,
    epoch: u64,
    location: &LocatedRow,
    f0: &ArchiveV3Frame0Header,
    mode: AccessFetchMode,
    pubkey_ids: &[u32],
    signatures: Vec<u8>,
    signature_counts: Vec<u8>,
) -> std::result::Result<Option<FetchedAccess>, String> {
    if mode == AccessFetchMode::None {
        return Ok(None);
    }
    let row = &location.hot;
    if let Some((header, dense)) = &location.dense {
        if f0.parent_slot != dense.parent_slot {
            return Err("decoded block parent differs from the slot index".to_string());
        }
        validate_hash_ordinal(
            f0.blockhash_id,
            row.block_id,
            header.block_count,
            header.blockhash_registry_bytes,
            true,
        )?;
    } else if let Some((header, _)) = &location.dense_v2 {
        if row.block_id == 0
            && header.prev_last_slot != 0
            && f0.parent_slot != header.prev_last_slot
        {
            return Err("decoded first block parent differs from BZSLOF2! header".to_string());
        }
        validate_hash_ordinal(
            f0.blockhash_id,
            row.block_id,
            header.block_count,
            header.blockhash_registry_bytes,
            true,
        )?;
    } else if let Some((header, _, parent_slot)) = &location.dense_v3 {
        if f0.parent_slot != *parent_slot {
            return Err("decoded block parent differs from BZSLOF3! index".to_string());
        }
        let bh_bytes = header.blockhash_registry_bytes();
        validate_hash_ordinal(
            f0.blockhash_id,
            row.block_id,
            u64::from(header.block_count),
            bh_bytes,
            true,
        )?;
    }
    let blockhash_id =
        i32::try_from(f0.blockhash_id).map_err(|_| "blockhash ID exceeds i32".to_string())?;
    let previous_id = i32::try_from(f0.previous_blockhash_id)
        .map_err(|_| "previous blockhash ID exceeds i32".to_string())?;
    let mut blockhash_ids = Vec::with_capacity(
        2 + if mode.is_full() {
            f0.block_blockhash_ids.len()
        } else {
            0
        },
    );
    blockhash_ids.push(blockhash_id);
    if previous_id != blockhash_id {
        blockhash_ids.push(previous_id);
    }
    let mut vote_ids = Vec::new();
    if mode.is_full() {
        blockhash_ids.extend_from_slice(&f0.block_blockhash_ids);
        vote_ids.extend(f0.block_vote_refs.iter().map(|v| v.block_id));
    }
    blockhash_ids.sort_unstable();
    blockhash_ids.dedup();
    vote_ids.sort_unstable();
    vote_ids.dedup();
    if [pubkey_ids.len(), blockhash_ids.len(), vote_ids.len()]
        .into_iter()
        .any(|len| len > MAX_REFERENCES)
    {
        return Err("block has too many distinct registry references".to_string());
    }
    if location.dense.is_some() {
        blockhash_ids.retain(|id| *id != blockhash_id && *id != previous_id);
    }
    let genesis = f0.slot == 0;
    if epoch == 0 && blockhash_ids.iter().any(|id| *id < 0) {
        return Err("genesis epoch cannot reference a previous-epoch blockhash tail".to_string());
    }
    let needs_tail = blockhash_ids.iter().any(|id| *id < 0)
        || (location.dense.is_none() && !genesis && blockhash_id == 0 && previous_id == 0);
    let positive_hash_count = blockhash_ids.iter().filter(|id| **id >= 0).count();
    let reserved_tail_bytes = if needs_tail {
        ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN + 300 * 40
    } else {
        0
    };
    let mandatory_bytes = pubkey_ids
        .len()
        .checked_mul(32)
        .and_then(|total| {
            positive_hash_count
                .checked_mul(32)
                .and_then(|bytes| total.checked_add(bytes))
        })
        .and_then(|total| {
            vote_ids
                .len()
                .checked_mul(65)
                .and_then(|bytes| total.checked_add(bytes))
        })
        .and_then(|total| total.checked_add(reserved_tail_bytes))
        .ok_or_else(|| "block registry byte count overflow".to_string())?;
    let budget = RegistryBudget::default();
    budget.reserve(mandatory_bytes)?;
    let hashes_future = resolve_blockhashes(
        source,
        epoch,
        &blockhash_ids,
        needs_tail,
        &budget,
        (f0.blockhash_id, row.block_id, location.blocks),
        location.known_blockhash_registry_bytes(),
        true,
    );
    let keys_future = async {
        let ids = pubkey_ids
            .iter()
            .map(|id| {
                u64::from(*id)
                    .checked_sub(1)
                    .ok_or_else(|| "pubkey ID zero is reserved".to_string())
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        read_records::<32>(
            source,
            &epoch_file(
                &source.archive_prefix,
                epoch,
                ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
            ),
            &ids,
            &budget,
            location.known_registry_bytes(),
        )
        .await
    };
    let votes_future = read_vote_hashes(source, epoch, location, &vote_ids, &budget);
    let ((mut hashes, tail), keys, vote_hashes) =
        future::try_join3(hashes_future, keys_future, votes_future).await?;
    if let Some((_, dense)) = &location.dense {
        hashes.insert(blockhash_id, dense.blockhash);
        if blockhash_id != previous_id {
            hashes.insert(previous_id, dense.previous_blockhash);
        }
    }
    let blockhash = *hashes
        .get(&blockhash_id)
        .ok_or_else(|| "missing block hash".to_string())?;
    let previous_blockhash = if genesis {
        [0; 32]
    } else if let Some((_, dense)) = &location.dense {
        dense.previous_blockhash
    } else if blockhash_id == 0 && previous_id == 0 {
        tail.last()
            .map(|entry| entry.0)
            .ok_or_else(|| "first legacy block has no predecessor tail".to_string())?
    } else {
        *hashes
            .get(&previous_id)
            .ok_or_else(|| "missing previous block hash".to_string())?
    };
    if !mode.is_full() {
        return Ok(Some(FetchedAccess::Lite(FetchedAccessLite {
            blockhash,
            previous_blockhash,
            signature_counts,
            signatures,
        })));
    }
    if keys.len() != pubkey_ids.len() {
        return Err("resolved pubkey count differs from V3 Frame 0".to_string());
    }
    let pubkeys = pubkey_ids
        .iter()
        .zip(keys.iter())
        .map(|(&id, &(k, bytes))| {
            if k != u64::from(id) - 1 {
                return Err("resolved pubkey order differs from V3 Frame 0".to_string());
            }
            Ok(ArchiveV2BlockAccessPubkey { id, pubkey: bytes })
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let blockhashes = hashes
        .into_iter()
        .map(|(id, blockhash)| ArchiveV2BlockAccessBlockhash { id, blockhash })
        .collect();
    let access = FullAccessData {
        version: WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
        flags: 0,
        blockhash,
        previous_blockhash,
        signature_counts,
        signatures: bytes::Bytes::from(signatures),
        signatures_base_ordinal: 0,
        pubkeys,
        v3_packed_pubkeys: Vec::new(),
        blockhashes,
        vote_hashes,
    };
    Ok(Some(FetchedAccess::Full(access)))
}

#[allow(clippy::too_many_arguments)]
async fn build_access_from_v6_frame0(
    source: &WorkerSource,
    epoch: u64,
    location: &LocatedRow,
    f0: &blockzilla_archive_v2::ArchiveV3Frame0V6,
    ctx: &blockzilla_archive_v2::V6BlockContext,
    mode: AccessFetchMode,
    include_votes: bool,
    signatures: Vec<u8>,
    signature_counts: Vec<u8>,
) -> std::result::Result<Option<FetchedAccess>, String> {
    if mode == AccessFetchMode::None {
        return Ok(None);
    }
    let row = &location.hot;
    let (header, _, parent_slot) = location
        .dense_v3
        .as_ref()
        .ok_or_else(|| "V6 access requires BZSLOF3! v4 row".to_string())?;
    if ctx.parent_slot != *parent_slot {
        return Err("decoded v6 block parent differs from BZSLOF3! v4 index".to_string());
    }
    validate_hash_ordinal(
        ctx.blockhash_id,
        row.block_id,
        u64::from(header.block_count),
        header.blockhash_registry_bytes(),
        true,
    )?;

    let eff_votes = include_votes && f0.has_vote_lane();
    let eff_rewards = mode.include_rewards();
    let eff_vote_pks = eff_votes
        || (eff_rewards
            && f0.has_vote_lane()
            && ctx.rewards_kind != slot_index::SLOT_INDEX_V3_REWARDS_NONE
            && !f0.vote_only_pubkey_ids.is_empty());
    let mut pubkey_ids: Vec<u32> = Vec::new();
    if mode.is_full() {
        let cap = f0.main_pubkey_ids.len()
            + if eff_vote_pks {
                f0.vote_only_pubkey_ids.len()
            } else {
                0
            }
            + if eff_rewards {
                f0.reward_only_pubkey_ids.len()
            } else {
                0
            };
        pubkey_ids.reserve(cap);
        pubkey_ids.extend_from_slice(&f0.main_pubkey_ids);
        if eff_vote_pks {
            pubkey_ids.extend_from_slice(&f0.vote_only_pubkey_ids);
        }
        if eff_rewards {
            pubkey_ids.extend_from_slice(&f0.reward_only_pubkey_ids);
        }
        pubkey_ids.sort_unstable();
        pubkey_ids.dedup();
    }

    let blockhash_id =
        i32::try_from(ctx.blockhash_id).map_err(|_| "v6 blockhash ID exceeds i32".to_string())?;
    let previous_id = i32::try_from(ctx.previous_blockhash_id)
        .map_err(|_| "v6 previous blockhash ID exceeds i32".to_string())?;
    let mut blockhash_ids = Vec::with_capacity(
        2 + if mode.is_full() {
            f0.block_blockhash_ids.len()
        } else {
            0
        },
    );
    blockhash_ids.push(blockhash_id);
    if previous_id != blockhash_id {
        blockhash_ids.push(previous_id);
    }
    let mut vote_ids = Vec::new();
    if mode.is_full() {
        blockhash_ids.extend_from_slice(&f0.block_blockhash_ids);
        if eff_votes {
            vote_ids.extend(f0.block_vote_refs.iter().map(|v| v.block_id));
        }
    }
    blockhash_ids.sort_unstable();
    blockhash_ids.dedup();
    vote_ids.sort_unstable();
    vote_ids.dedup();
    if [pubkey_ids.len(), blockhash_ids.len(), vote_ids.len()]
        .into_iter()
        .any(|len| len > MAX_REFERENCES)
    {
        return Err("v6 block has too many distinct registry references".to_string());
    }
    let genesis = ctx.slot == 0;
    if epoch == 0 && blockhash_ids.iter().any(|id| *id < 0) {
        return Err("genesis epoch cannot reference a previous-epoch blockhash tail".to_string());
    }
    let needs_tail = blockhash_ids.iter().any(|id| *id < 0);
    let positive_hash_count = blockhash_ids.iter().filter(|id| **id >= 0).count();
    let reserved_tail_bytes = if needs_tail {
        ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN + 300 * 40
    } else {
        0
    };
    let mandatory_bytes = pubkey_ids
        .len()
        .checked_mul(32)
        .and_then(|total| {
            positive_hash_count
                .checked_mul(32)
                .and_then(|bytes| total.checked_add(bytes))
        })
        .and_then(|total| {
            vote_ids
                .len()
                .checked_mul(65)
                .and_then(|bytes| total.checked_add(bytes))
        })
        .and_then(|total| total.checked_add(reserved_tail_bytes))
        .ok_or_else(|| "v6 block registry byte count overflow".to_string())?;
    let budget = RegistryBudget::default();
    budget.reserve(mandatory_bytes)?;
    let hashes_future = resolve_blockhashes(
        source,
        epoch,
        &blockhash_ids,
        needs_tail,
        &budget,
        (ctx.blockhash_id, row.block_id, location.blocks),
        location.known_blockhash_registry_bytes(),
        true,
    );
    let keys_future = async {
        let ids = pubkey_ids
            .iter()
            .map(|id| {
                u64::from(*id)
                    .checked_sub(1)
                    .ok_or_else(|| "v6 pubkey ID zero is reserved".to_string())
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        read_records::<32>(
            source,
            &epoch_file(
                &source.archive_prefix,
                epoch,
                ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
            ),
            &ids,
            &budget,
            location.known_registry_bytes(),
        )
        .await
    };
    let votes_future = read_vote_hashes(source, epoch, location, &vote_ids, &budget);
    let ((hashes, _tail), keys, vote_hashes) =
        future::try_join3(hashes_future, keys_future, votes_future).await?;
    let blockhash = *hashes
        .get(&blockhash_id)
        .ok_or_else(|| "v6 missing block hash".to_string())?;
    let previous_blockhash = if genesis {
        [0; 32]
    } else {
        *hashes
            .get(&previous_id)
            .ok_or_else(|| "v6 missing previous block hash".to_string())?
    };
    if !mode.is_full() {
        return Ok(Some(FetchedAccess::Lite(FetchedAccessLite {
            blockhash,
            previous_blockhash,
            signature_counts,
            signatures,
        })));
    }
    if keys.len() != pubkey_ids.len() {
        return Err("resolved pubkey count differs from V6 Frame 0".to_string());
    }
    let pubkeys = pubkey_ids
        .iter()
        .zip(keys.iter())
        .map(|(&id, &(k, bytes))| {
            if k != u64::from(id) - 1 {
                return Err("resolved pubkey order differs from V6 Frame 0".to_string());
            }
            Ok(ArchiveV2BlockAccessPubkey { id, pubkey: bytes })
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let blockhashes = hashes
        .into_iter()
        .map(|(id, blockhash)| ArchiveV2BlockAccessBlockhash { id, blockhash })
        .collect();
    let access = FullAccessData {
        version: WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
        flags: 0,
        blockhash,
        previous_blockhash,
        signature_counts,
        signatures: bytes::Bytes::from(signatures),
        signatures_base_ordinal: 0,
        pubkeys,
        v3_packed_pubkeys: Vec::new(),
        blockhashes,
        vote_hashes,
    };
    Ok(Some(FetchedAccess::Full(access)))
}

#[allow(clippy::too_many_arguments)]
async fn fetch_v6_block_direct(
    source: &WorkerSource,
    epoch: u64,
    slot: u64,
    location: LocatedRow,
    access_mode: AccessFetchMode,
    allow_direct_v3: bool,
    lite_only: bool,
    include_votes: bool,
    include_consensus: bool,
    only_tx_indices: Option<&[u32]>,
    started: f64,
) -> std::result::Result<FetchedHotBlock, String> {
    let (header, v3_row, _) = location
        .dense_v3
        .as_ref()
        .ok_or_else(|| "V6 block fetch requires BZSLOF3! v4 row".to_string())?
        .clone();
    let ctx = location
        .v6_block_context()?
        .ok_or_else(|| "V6 block fetch missing V6BlockContext".to_string())?;
    let mut row = location.hot;
    let blocks_file_owned = location.blocks_file_name();
    let blocks_file: &str = &blocks_file_owned;
    let frames_only_len = v3_row.frames_len_for(&header)? as usize;
    let main_end = v3_row.main_end_for(&header)? as usize;
    let total_span = v3_row.compressed_len_for(&header)? as usize;
    let f0_len = v3_row.f0_len as usize;
    let eff_votes = include_votes && v3_row.has_vote_lane_v4();

    // Header-only / None: fetch ONLY Frame 0 (0 other frames!).
    if matches!(
        access_mode,
        AccessFetchMode::None | AccessFetchMode::BlockhashOnly
    ) {
        let (f0_comp, _) = read_compressed_prefix(source, epoch, blocks_file, &row, f0_len).await?;
        let (f0_raw, consumed) = super::decode_one_zstd_frame_with_consumed(
            &f0_comp,
            MAX_UNCOMPRESSED_BLOCK_BYTES,
            MAX_UNCOMPRESSED_BLOCK_BYTES,
        )?;
        if consumed != f0_len {
            return Err("v6 Frame 0 length mismatch".to_string());
        }
        let f0 = blockzilla_archive_v2::decode_v6_frame0(&f0_raw, Some(slot))?;
        let access = build_access_from_v6_frame0(
            source,
            epoch,
            &location,
            &f0,
            &ctx,
            access_mode,
            false,
            Vec::new(),
            Vec::new(),
        )
        .await?;
        row.tx_count = f0.total_tx_count();
        row.signature_count = f0.total_sig_count();
        let stub_block = HotBlockData::from(ArchiveV2HotBlockBlob {
            header: blockzilla_archive_v2::ArchiveV2HotBlockHeader {
                slot: ctx.slot,
                parent_slot: ctx.parent_slot,
                blockhash_id: ctx.blockhash_id,
                previous_blockhash_id: ctx.previous_blockhash_id,
                block_time: ctx.block_time,
                block_height: ctx.block_height,
                rewards: None,
            },
            tx_count: row.tx_count,
            tx_rows: Vec::new(),
            message_bytes: Vec::new(),
            metadata_bytes: Vec::new(),
            consensus_block_id: None,
            block_markers: Vec::new(),
        });
        source.record_elapsed(
            "stored_fetch_total",
            started,
            f0_raw.len() as u64,
            "v6_f0_only",
            None,
        );
        return Ok(FetchedHotBlock {
            epoch,
            index_row: ArchiveV2GetBlockIndexRow {
                block_offset: row.compressed_offset,
                block_len: row.compressed_len,
                access_offset: 0,
                access_len: 0,
            },
            row,
            decoded_len: f0_raw.len(),
            block: stub_block,
            v3_frames: None,
            v6_frames: None,
            access,
            message_schema: MessageSchema::Current,
            metadata_schema: MetadataSchema::Current,
        });
    }

    // Signatures-only: coalesce into 1 single R2 GET when `F1a..F3 <= 128 KiB`, or 2 parallel
    // R2 GETs (`[0..f0_len)` + contiguous `[frames_only_len..sigs_end)`) instead of 3!
    if access_mode == AccessFetchMode::Signatures {
        let has_c_votes = v3_row.has_vote_lane_v4() && v3_row.c_len > 0;
        let sigs_end = if has_c_votes { total_span } else { main_end };
        let main_sigs_bytes = main_end - frames_only_len;
        let tail_len = sigs_end - frames_only_len;
        let (f0_raw_len, f0, sig_counts, sigs) = if sigs_end <= f0_len.saturating_add(128 * 1024) {
            let (span, _) =
                read_compressed_prefix(source, epoch, blocks_file, &row, sigs_end).await?;
            let (f0_raw, consumed) = super::decode_one_zstd_frame_with_consumed(
                &span[..f0_len],
                MAX_UNCOMPRESSED_BLOCK_BYTES,
                MAX_UNCOMPRESSED_BLOCK_BYTES,
            )?;
            if consumed != f0_len {
                return Err("v6 Frame 0 length mismatch".to_string());
            }
            let f0 = blockzilla_archive_v2::decode_v6_frame0(&f0_raw, Some(slot))?;
            let main_sigs = &span[frames_only_len..main_end];
            let (sig_counts, sigs) = if f0.has_vote_lane() {
                let c_raw_span = &span[main_end..total_span];
                let (_, vote_sigs) = blockzilla_archive_v2::split_v6_frame_c_compressed(
                    c_raw_span,
                    f0.vote_sig_total(),
                )?;
                let mut out = Vec::with_capacity(main_sigs.len() + vote_sigs.len());
                blockzilla_archive_v2::interleave_sigs_by_vote_bitmap(
                    main_sigs, vote_sigs, &f0, &mut out,
                )?;
                (f0.all_sig_counts_interleaved(), out)
            } else {
                (f0.main_sig_counts.clone(), main_sigs.to_vec())
            };
            (f0_raw.len(), f0, sig_counts, sigs)
        } else {
            let f0_fut = read_compressed_prefix(source, epoch, blocks_file, &row, f0_len);
            let tail_fut = async {
                if tail_len == 0 {
                    Ok(Vec::new())
                } else {
                    source
                        .get_range(
                            &epoch_file(&source.archive_prefix, epoch, blocks_file),
                            row.compressed_offset + frames_only_len as u64,
                            tail_len,
                        )
                        .await
                }
            };
            let ((f0_comp, _), tail_span) = future::try_join(f0_fut, tail_fut).await?;
            let (f0_raw, consumed) = super::decode_one_zstd_frame_with_consumed(
                &f0_comp,
                MAX_UNCOMPRESSED_BLOCK_BYTES,
                MAX_UNCOMPRESSED_BLOCK_BYTES,
            )?;
            if consumed != f0_len {
                return Err("v6 Frame 0 length mismatch".to_string());
            }
            let f0 = blockzilla_archive_v2::decode_v6_frame0(&f0_raw, Some(slot))?;
            let (sig_counts, sigs) = if f0.has_vote_lane() {
                let main_sigs = &tail_span[..main_sigs_bytes];
                let c_raw_span = &tail_span[main_sigs_bytes..];
                let (_, vote_sigs) = blockzilla_archive_v2::split_v6_frame_c_compressed(
                    c_raw_span,
                    f0.vote_sig_total(),
                )?;
                let mut out = Vec::with_capacity(main_sigs.len() + vote_sigs.len());
                blockzilla_archive_v2::interleave_sigs_by_vote_bitmap(
                    main_sigs, vote_sigs, &f0, &mut out,
                )?;
                (f0.all_sig_counts_interleaved(), out)
            } else {
                (f0.main_sig_counts.clone(), tail_span)
            };
            (f0_raw.len(), f0, sig_counts, sigs)
        };
        let access = build_access_from_v6_frame0(
            source,
            epoch,
            &location,
            &f0,
            &ctx,
            AccessFetchMode::Signatures,
            true,
            sigs,
            sig_counts,
        )
        .await?;
        row.tx_count = f0.total_tx_count();
        row.signature_count = f0.total_sig_count();
        let stub_block = HotBlockData::from(ArchiveV2HotBlockBlob {
            header: blockzilla_archive_v2::ArchiveV2HotBlockHeader {
                slot: ctx.slot,
                parent_slot: ctx.parent_slot,
                blockhash_id: ctx.blockhash_id,
                previous_blockhash_id: ctx.previous_blockhash_id,
                block_time: ctx.block_time,
                block_height: ctx.block_height,
                rewards: None,
            },
            tx_count: row.tx_count,
            tx_rows: Vec::new(),
            message_bytes: Vec::new(),
            metadata_bytes: Vec::new(),
            consensus_block_id: None,
            block_markers: Vec::new(),
        });
        source.record_elapsed(
            "stored_fetch_total",
            started,
            f0_raw_len as u64,
            "v6_signatures",
            None,
        );
        return Ok(FetchedHotBlock {
            epoch,
            index_row: ArchiveV2GetBlockIndexRow {
                block_offset: row.compressed_offset,
                block_len: row.compressed_len,
                access_offset: 0,
                access_len: 0,
            },
            row,
            decoded_len: f0_raw_len,
            block: stub_block,
            v3_frames: None,
            v6_frames: None,
            access,
            message_schema: MessageSchema::Current,
            metadata_schema: MetadataSchema::Current,
        });
    }

    // Single-GET fetch of `[0..main_end)` (when `!eff_votes && !need_c`) or `[0..total_span)`.
    let need_c = eff_votes
        || (include_consensus && v3_row.has_consensus_meta_v4() && !lite_only)
        || only_tx_indices.is_some();
    let fetch_len = if need_c && v3_row.c_len > 0 {
        total_span
    } else {
        main_end
    };
    let span = if only_tx_indices.is_some() {
        // Surgical single-tx path resolves via `bz-2 POST /v1/resolve-ids` (0 R2 registry reads!),
        // so skip `warm_registry_sizes` HEAD/GETs completely.
        read_compressed_prefix(source, epoch, blocks_file, &row, fetch_len)
            .await?
            .0
    } else {
        let ((bytes, _), ()) = future::try_join(
            read_compressed_prefix(source, epoch, blocks_file, &row, fetch_len),
            warm_registry_sizes(source, epoch, &location, access_mode),
        )
        .await?;
        bytes
    };

    let (f0_raw, consumed) = super::decode_one_zstd_frame_with_consumed(
        &span[..f0_len],
        MAX_UNCOMPRESSED_BLOCK_BYTES,
        MAX_UNCOMPRESSED_BLOCK_BYTES,
    )?;
    if consumed != f0_len || !blockzilla_archive_v2::is_v3_frame0_v6(&f0_raw) {
        return Err(format!("slot {slot} invalid BZV3 v6 Frame 0"));
    }
    let f0 = blockzilla_archive_v2::decode_v6_frame0(&f0_raw, Some(slot))?;
    if f0.has_vote_lane() != v3_row.has_vote_lane_v4()
        || f0.main_sig_total() != v3_row.signature_count
    {
        return Err(format!(
            "slot {slot} BZSLOF3! v4 row disagrees with BZV3 v6 Frame 0"
        ));
    }

    let main_sigs_slice = &span[frames_only_len..main_end];
    let (c_zstd_slice, vote_sigs_slice) = if fetch_len > main_end && v3_row.c_len > 0 {
        blockzilla_archive_v2::split_v6_frame_c_compressed(
            &span[main_end..total_span],
            f0.vote_sig_total(),
        )?
    } else {
        (&[][..], &[][..])
    };

    // Surgical single-tx / small-batch fast path for `BZV3 v6`:
    // 1. Decompresses ONLY frames needed for `0..=max_tx_index` (skips Frame C when prefix has no votes!).
    // 2. Prefix-decodes ONLY `0..=max_tx_index` (~0.05 ms for tx 0) to discover ONLY that tx's ~15 keys.
    // 3. Resolves ONLY those ~15 keys via `bz-2 POST /v1/resolve-ids` (0 R2 registry GETs! vs 424 R2 GETs!).
    // 4. Slices inline signatures directly from `span` (0 extra R2 GETs!).
    if let Some(indices) = only_tx_indices {
        let total_txs = f0.total_tx_count() as usize;
        let any_vote_target = f0.has_vote_lane()
            && indices
                .iter()
                .any(|&ti| (ti as usize) < total_txs && f0.is_vote_tx(ti as usize));
        let any_main_target = indices.iter().any(|&ti| {
            (ti as usize) < total_txs && !(f0.has_vote_lane() && f0.is_vote_tx(ti as usize))
        });
        let decode_c_surg = any_vote_target && !c_zstd_slice.is_empty();

        let d_started = now_ms();
        let (decoded_len, f1a_raw, f2_raw, f1b_raw, f3_raw, frame_c_raw) =
            super::decode_v6_frames_raw_ex(
                &span[..frames_only_len],
                f0_raw.len(),
                f0_len,
                v3_row.f1a_len,
                v3_row.f2_len,
                v3_row.f1b_len,
                v3_row.f3_len,
                if decode_c_surg { c_zstd_slice } else { &[] },
                MAX_UNCOMPRESSED_BLOCK_BYTES,
                MAX_UNCOMPRESSED_BLOCK_BYTES,
                any_main_target,
                any_main_target,
                any_main_target,
                any_main_target,
                decode_c_surg,
            )?;
        let f1b_slice = f1b_raw.as_deref().unwrap_or(&[]);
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
        let had_key_patches = super::with_v6_scratch(|scratch| {
            blockzilla_archive_v2::decode_v6_frames_prefix_surgical_into(
                &f0,
                ctx,
                &f1a_raw,
                f2_raw.as_deref(),
                f1b_slice,
                f3_raw.as_deref(),
                frame_c_raw.as_deref(),
                f0.has_vote_lane(),
                indices,
                None,
                scratch,
                &mut blob,
            )
        })?;
        let mut block = HotBlockData::from(blob);
        row.tx_count = f0.total_tx_count();
        row.signature_count = f0.total_sig_count();

        // Slice inline signatures for `0..block.tx_rows.len()` directly from `span` (0 extra R2 GETs!).
        let prefix_len = block.tx_rows.len();
        let mut prefix_sigs = Vec::new();
        {
            let mut mi = 0usize;
            let mut vi = 0usize;
            let mut m_off = 0usize;
            let mut v_off = 0usize;
            for ti in 0..prefix_len {
                if f0.has_vote_lane() && f0.is_vote_tx(ti) {
                    let bytes = usize::from(f0.vote_sig_counts[vi]) * 64;
                    let slice = vote_sigs_slice
                        .get(v_off..v_off + bytes)
                        .ok_or("v6 surgical vote_sigs slice out of bounds")?;
                    prefix_sigs.extend_from_slice(slice);
                    vi += 1;
                    v_off += bytes;
                } else {
                    let bytes = usize::from(f0.main_sig_counts[mi]) * 64;
                    let slice = main_sigs_slice
                        .get(m_off..m_off + bytes)
                        .ok_or("v6 surgical main_sigs slice out of bounds")?;
                    prefix_sigs.extend_from_slice(slice);
                    mi += 1;
                    m_off += bytes;
                }
            }
        }
        drop(span);

        let mut access = build_access(
            source,
            epoch,
            &location,
            &block,
            None,
            AccessFetchMode::FullNoRewards,
            (MessageSchema::Current, MetadataSchema::Current),
            Some(prefix_sigs),
            Some(indices),
        )
        .await?;

        // Pass 2 (~0.05 ms): only when a target tx used a Frame 3 32-byte key patch or is a vote tx!
        if had_key_patches || any_vote_target {
            let resolved_pairs: Vec<(u32, [u8; 32])> = access
                .as_ref()
                .and_then(FetchedAccess::full)
                .map(|fa| fa.pubkeys.iter().map(|e| (e.id, e.pubkey)).collect())
                .unwrap_or_default();
            let mut blob2 = ArchiveV2HotBlockBlob {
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
            super::with_v6_scratch(|scratch| {
                blockzilla_archive_v2::decode_v6_frames_prefix_surgical_into(
                    &f0,
                    ctx,
                    &f1a_raw,
                    f2_raw.as_deref(),
                    f1b_slice,
                    f3_raw.as_deref(),
                    frame_c_raw.as_deref(),
                    f0.has_vote_lane(),
                    indices,
                    Some(&resolved_pairs),
                    scratch,
                    &mut blob2,
                )
            })?;
            block = HotBlockData::from(blob2);
        }
        if let Some(FetchedAccess::Full(ref mut full)) = access {
            full.signatures_base_ordinal = 0;
        }
        source.record_elapsed(
            "stored_block_decode",
            d_started,
            decoded_len as u64,
            "zstd_v6_surgical_prefix",
            None,
        );
        source.record_elapsed(
            "stored_fetch_total",
            started,
            decoded_len as u64,
            "v6_surgical_prefix",
            None,
        );
        return Ok(FetchedHotBlock {
            epoch,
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
            access,
            message_schema: MessageSchema::Current,
            metadata_schema: MetadataSchema::Current,
        });
    }
    let need_f2 = !lite_only
        || (access_mode.include_rewards()
            && v3_row.rewards_kind != slot_index::SLOT_INDEX_V3_REWARDS_NONE);
    let need_f3 = !lite_only;
    let decode_c = need_c && !c_zstd_slice.is_empty();

    let (sig_counts, sigs) = if eff_votes && f0.has_vote_lane() {
        let mut interleaved = Vec::with_capacity(main_sigs_slice.len() + vote_sigs_slice.len());
        blockzilla_archive_v2::interleave_sigs_by_vote_bitmap(
            main_sigs_slice,
            vote_sigs_slice,
            &f0,
            &mut interleaved,
        )?;
        (f0.all_sig_counts_interleaved(), interleaved)
    } else {
        (f0.main_sig_counts.clone(), main_sigs_slice.to_vec())
    };

    let access_fut = build_access_from_v6_frame0(
        source,
        epoch,
        &location,
        &f0,
        &ctx,
        access_mode,
        eff_votes,
        sigs,
        sig_counts,
    );
    let frames_fut = async {
        super::decode_v6_frames_raw(
            &span[..frames_only_len],
            f0_raw.len(),
            f0_len,
            v3_row.f1a_len,
            v3_row.f2_len,
            v3_row.f1b_len,
            v3_row.f3_len,
            if decode_c { c_zstd_slice } else { &[] },
            MAX_UNCOMPRESSED_BLOCK_BYTES,
            MAX_UNCOMPRESSED_BLOCK_BYTES,
            need_f2,
            true,
            need_f3,
            decode_c,
        )
    };
    let (access, (decoded_len, f1a_raw, f2_raw, f1b_raw, f3_raw, frame_c_raw)) =
        future::try_join(access_fut, frames_fut).await?;

    row.tx_count = if eff_votes {
        f0.total_tx_count()
    } else {
        f0.main_tx_count
    };
    row.signature_count = if eff_votes {
        f0.total_sig_count()
    } else {
        f0.main_sig_total()
    };

    let has_vote_pubkeys = eff_votes
        || (access_mode.include_rewards()
            && f0.has_vote_lane()
            && ctx.rewards_kind != slot_index::SLOT_INDEX_V3_REWARDS_NONE
            && !f0.vote_only_pubkey_ids.is_empty());

    if allow_direct_v3 && only_tx_indices.is_none() {
        let stub_block = HotBlockData::from(ArchiveV2HotBlockBlob {
            header: blockzilla_archive_v2::ArchiveV2HotBlockHeader {
                slot: ctx.slot,
                parent_slot: ctx.parent_slot,
                blockhash_id: ctx.blockhash_id,
                previous_blockhash_id: ctx.previous_blockhash_id,
                block_time: ctx.block_time,
                block_height: ctx.block_height,
                rewards: None,
            },
            tx_count: row.tx_count,
            tx_rows: Vec::new(),
            message_bytes: Vec::new(),
            metadata_bytes: Vec::new(),
            consensus_block_id: None,
            block_markers: Vec::new(),
        });
        source.record_elapsed(
            "stored_fetch_total",
            started,
            decoded_len as u64,
            if eff_votes {
                "v6_direct"
            } else {
                "v6_direct_no_votes"
            },
            None,
        );
        return Ok(FetchedHotBlock {
            epoch,
            index_row: ArchiveV2GetBlockIndexRow {
                block_offset: row.compressed_offset,
                block_len: row.compressed_len,
                access_offset: 0,
                access_len: 0,
            },
            row,
            decoded_len,
            block: stub_block,
            v3_frames: None,
            v6_frames: Some(V6DecodedFrames {
                frame0: f0,
                ctx,
                f1a_raw,
                f2_raw,
                f1b_raw,
                f3_raw,
                frame_c_raw,
                include_votes: eff_votes,
                has_vote_pubkeys,
            }),
            access,
            message_schema: MessageSchema::Current,
            metadata_schema: MetadataSchema::Current,
        });
    }

    // Materialize `HotBlockData` for non-direct callers.
    let full_ref = access
        .as_ref()
        .and_then(FetchedAccess::full)
        .ok_or_else(|| "V6 materialized decode requires full access".to_string())?;
    let lookup = |pk: CompactPubkey| -> std::result::Result<[u8; 32], String> {
        match pk {
            CompactPubkey::Raw(k) => Ok(k),
            CompactPubkey::Id(id) => {
                super::full_access_lookup_pubkey_for_frame0_v6(full_ref, &f0, has_vote_pubkeys, id)
                    .ok_or_else(|| format!("missing V6 pubkey id {id}"))
            }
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
    super::with_v6_scratch(|scratch| {
        blockzilla_archive_v2::decode_v6_frames_selective_into(
            &f0,
            ctx,
            &f1a_raw,
            f2_raw.as_deref(),
            &f1b_raw.unwrap_or_default(),
            f3_raw.as_deref(),
            frame_c_raw.as_deref(),
            eff_votes,
            !access_mode.include_rewards(),
            Some(blockzilla_archive_v2::V3KeySource::Resolver(&lookup)),
            scratch,
            &mut blob,
        )
    })?;
    let block = HotBlockData::from(blob);
    source.record_elapsed(
        "stored_fetch_total",
        started,
        decoded_len as u64,
        "v6_materialized",
        None,
    );
    Ok(FetchedHotBlock {
        epoch,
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
        access,
        message_schema: MessageSchema::Current,
        metadata_schema: MetadataSchema::Current,
    })
}

async fn fetch_v6_bundle(
    source: &WorkerSource,
    epoch: u64,
    slot: u64,
    location: LocatedRow,
    access_mode: BlockBinAccessMode,
    bin_mode: BlockBinMode,
    include_rewards: bool,
) -> std::result::Result<Vec<u8>, String> {
    let (header, v3_row, _) = location
        .dense_v3
        .as_ref()
        .ok_or_else(|| "V6 bundle requires BZSLOF3! v4 row".to_string())?
        .clone();
    let ctx = location
        .v6_block_context()?
        .ok_or_else(|| "V6 bundle missing V6BlockContext".to_string())?;
    let row = location.hot;
    let blocks_file_owned = location.blocks_file_name();
    let blocks_file: &str = &blocks_file_owned;
    let f0_len = v3_row.f0_len as usize;
    let frames_only_len = v3_row.frames_len_for(&header)? as usize;
    let main_end = v3_row.main_end_for(&header)? as usize;
    let f0_f1a_f2 = v3_row.f0_f1a_f2_len() as usize;
    let total_span = v3_row.compressed_len_for(&header)? as usize;

    let mut base_flags = 0u8;
    if v3_row.has_vote_lane_v4() {
        base_flags |= blockzilla_archive_v2::V3_STORED_FRAMES_V2_FLAG_HAS_VOTE_LANE;
    }
    if v3_row.has_consensus_meta_v4() {
        base_flags |= blockzilla_archive_v2::V3_STORED_FRAMES_V2_FLAG_HAS_CONSENSUS_META;
    }
    if v3_row.has_incomplete_metadata_for(&header) {
        base_flags |= blockzilla_archive_v2::V3_STORED_FRAMES_V2_FLAG_INCOMPLETE_METADATA;
    }

    let eff_votes = matches!(bin_mode, BlockBinMode::Full | BlockBinMode::ConsensusOnly)
        && v3_row.has_vote_lane_v4();
    let eff_rewards = include_rewards && bin_mode != BlockBinMode::ConsensusOnly;

    let fetch_len = match bin_mode {
        BlockBinMode::Full => total_span,
        BlockBinMode::NoVotes => main_end,
        BlockBinMode::StateOnly => f0_f1a_f2,
        BlockBinMode::ConsensusOnly => {
            if v3_row.has_vote_lane_v4() && access_mode == BlockBinAccessMode::Include {
                total_span
            } else {
                0
            }
        }
    };

    let (span_bytes, c_only_bytes) = if bin_mode == BlockBinMode::ConsensusOnly && fetch_len == 0 {
        let c_bytes = if v3_row.c_len > 0 {
            source
                .get_range(
                    &epoch_file(&source.archive_prefix, epoch, blocks_file),
                    row.compressed_offset + main_end as u64,
                    v3_row.c_len as usize,
                )
                .await?
        } else {
            Vec::new()
        };
        (Vec::new(), c_bytes)
    } else {
        let ((bytes, _), ()) = future::try_join(
            read_compressed_prefix(source, epoch, blocks_file, &row, fetch_len),
            warm_registry_sizes(
                source,
                epoch,
                &location,
                if access_mode == BlockBinAccessMode::Include {
                    if eff_rewards {
                        AccessFetchMode::Full
                    } else {
                        AccessFetchMode::FullNoRewards
                    }
                } else {
                    AccessFetchMode::None
                },
            ),
        )
        .await?;
        (bytes, Vec::new())
    };

    if bin_mode == BlockBinMode::ConsensusOnly && span_bytes.is_empty() {
        let hdr = blockzilla_archive_v2::V3StoredFramesV2Header {
            slot,
            parent_slot: ctx.parent_slot,
            block_time: ctx.block_time,
            block_height: ctx.block_height,
            f0_len: 0,
            f1a_len: 0,
            f2_len: 0,
            f1b_len: 0,
            f3_len: 0,
            c_zstd_len: c_only_bytes.len() as u32,
            rewards_kind: v3_row.rewards_kind,
            flags: base_flags
                | blockzilla_archive_v2::V3_STORED_FRAMES_V2_FLAG_PARTIAL_CONSENSUS_ONLY,
        };
        let hdr_bytes = blockzilla_archive_v2::encode_v3_stored_frames_v2_header(&hdr)?;
        let mut stored_frames = Vec::with_capacity(hdr_bytes.len() + c_only_bytes.len());
        stored_frames.extend_from_slice(&hdr_bytes);
        stored_frames.extend_from_slice(&c_only_bytes);
        let resolve_opt = if access_mode == BlockBinAccessMode::Include {
            let empty_f0 = blockzilla_archive_v2::ArchiveV3Frame0V6 {
                slot,
                ..Default::default()
            };
            let Some(FetchedAccess::Lite(lite)) = build_access_from_v6_frame0(
                source,
                epoch,
                &location,
                &empty_f0,
                &ctx,
                AccessFetchMode::BlockhashOnly,
                false,
                Vec::new(),
                Vec::new(),
            )
            .await?
            else {
                return Err("v6 consensus bundle missing blockhash access".to_string());
            };
            Some(
                blockzilla_archive_v2::encode_v3_block_resolve_info_v2_from_slices(
                    0,
                    lite.blockhash,
                    lite.previous_blockhash,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                )?,
            )
        } else {
            None
        };
        return encode_bundle_with_resolve_info(
            slot,
            BlockzillaGetBlockBlobEncoding::V3StoredFrames,
            &stored_frames,
            BlockzillaGetBlockBlobEncoding::V3ResolveInfo,
            resolve_opt.as_deref(),
        );
    }

    let (f0_raw, consumed) = super::decode_one_zstd_frame_with_consumed(
        &span_bytes[..f0_len],
        MAX_UNCOMPRESSED_BLOCK_BYTES,
        MAX_UNCOMPRESSED_BLOCK_BYTES,
    )?;
    if consumed != f0_len || !blockzilla_archive_v2::is_v3_frame0_v6(&f0_raw) {
        return Err(format!("slot {slot} invalid BZV3 v6 Frame 0 in bundle"));
    }
    let f0 = blockzilla_archive_v2::decode_v6_frame0(&f0_raw, Some(slot))?;

    let (hdr, frames_payload, main_sigs, vote_sigs) = match bin_mode {
        BlockBinMode::Full => {
            let main_sigs = span_bytes[frames_only_len..main_end].to_vec();
            let (c_zstd, vote_sigs) = if v3_row.c_len > 0 {
                let (cz, vs) = blockzilla_archive_v2::split_v6_frame_c_compressed(
                    &span_bytes[main_end..total_span],
                    f0.vote_sig_total(),
                )?;
                (cz, vs.to_vec())
            } else {
                (&[][..], Vec::new())
            };
            let mut frames_out = Vec::with_capacity(frames_only_len + c_zstd.len());
            frames_out.extend_from_slice(&span_bytes[..frames_only_len]);
            frames_out.extend_from_slice(c_zstd);
            let hdr = blockzilla_archive_v2::V3StoredFramesV2Header {
                slot,
                parent_slot: ctx.parent_slot,
                block_time: ctx.block_time,
                block_height: ctx.block_height,
                f0_len: v3_row.f0_len,
                f1a_len: v3_row.f1a_len,
                f2_len: v3_row.f2_len,
                f1b_len: v3_row.f1b_len,
                f3_len: v3_row.f3_len,
                c_zstd_len: c_zstd.len() as u32,
                rewards_kind: v3_row.rewards_kind,
                flags: base_flags,
            };
            (hdr, frames_out, main_sigs, vote_sigs)
        }
        BlockBinMode::NoVotes => {
            let main_sigs = span_bytes[frames_only_len..main_end].to_vec();
            let frames_out = span_bytes[..frames_only_len].to_vec();
            let hdr = blockzilla_archive_v2::V3StoredFramesV2Header {
                slot,
                parent_slot: ctx.parent_slot,
                block_time: ctx.block_time,
                block_height: ctx.block_height,
                f0_len: v3_row.f0_len,
                f1a_len: v3_row.f1a_len,
                f2_len: v3_row.f2_len,
                f1b_len: v3_row.f1b_len,
                f3_len: v3_row.f3_len,
                c_zstd_len: 0,
                rewards_kind: v3_row.rewards_kind,
                flags: base_flags
                    | blockzilla_archive_v2::V3_STORED_FRAMES_V2_FLAG_PARTIAL_NO_VOTES,
            };
            (hdr, frames_out, main_sigs, Vec::new())
        }
        BlockBinMode::StateOnly => {
            let hdr = blockzilla_archive_v2::V3StoredFramesV2Header {
                slot,
                parent_slot: ctx.parent_slot,
                block_time: ctx.block_time,
                block_height: ctx.block_height,
                f0_len: v3_row.f0_len,
                f1a_len: v3_row.f1a_len,
                f2_len: v3_row.f2_len,
                f1b_len: 0,
                f3_len: 0,
                c_zstd_len: 0,
                rewards_kind: v3_row.rewards_kind,
                flags: base_flags
                    | blockzilla_archive_v2::V3_STORED_FRAMES_V2_FLAG_PARTIAL_STATE_ONLY,
            };
            (hdr, span_bytes, Vec::new(), Vec::new())
        }
        BlockBinMode::ConsensusOnly => {
            let (c_zstd, vote_sigs) = if v3_row.c_len > 0 {
                let (cz, vs) = blockzilla_archive_v2::split_v6_frame_c_compressed(
                    &span_bytes[main_end..total_span],
                    f0.vote_sig_total(),
                )?;
                (cz.to_vec(), vs.to_vec())
            } else {
                (Vec::new(), Vec::new())
            };
            let hdr = blockzilla_archive_v2::V3StoredFramesV2Header {
                slot,
                parent_slot: ctx.parent_slot,
                block_time: ctx.block_time,
                block_height: ctx.block_height,
                f0_len: 0,
                f1a_len: 0,
                f2_len: 0,
                f1b_len: 0,
                f3_len: 0,
                c_zstd_len: c_zstd.len() as u32,
                rewards_kind: v3_row.rewards_kind,
                flags: base_flags
                    | blockzilla_archive_v2::V3_STORED_FRAMES_V2_FLAG_PARTIAL_CONSENSUS_ONLY,
            };
            (hdr, c_zstd, Vec::new(), vote_sigs)
        }
    };

    let resolve_opt = if access_mode == BlockBinAccessMode::Include {
        let am = if eff_rewards {
            AccessFetchMode::Full
        } else {
            AccessFetchMode::FullNoRewards
        };
        let Some(FetchedAccess::Full(full_access)) = build_access_from_v6_frame0(
            source,
            epoch,
            &location,
            &f0,
            &ctx,
            am,
            eff_votes,
            Vec::new(),
            Vec::new(),
        )
        .await?
        else {
            return Err("v6 stored binary response requires full access data".to_string());
        };
        let eff_vote_pks = eff_votes
            || (eff_rewards
                && f0.has_vote_lane()
                && ctx.rewards_kind != slot_index::SLOT_INDEX_V3_REWARDS_NONE
                && !f0.vote_only_pubkey_ids.is_empty());
        let mut flat_pks = Vec::with_capacity(if bin_mode == BlockBinMode::ConsensusOnly {
            0
        } else {
            f0.main_pubkey_ids.len()
                + if eff_vote_pks {
                    f0.vote_only_pubkey_ids.len()
                } else {
                    0
                }
                + if eff_rewards {
                    f0.reward_only_pubkey_ids.len()
                } else {
                    0
                }
        });
        let lookup_sorted = |id: u32| -> std::result::Result<[u8; 32], String> {
            full_access
                .pubkeys
                .binary_search_by_key(&id, |e| e.id)
                .map(|i| full_access.pubkeys[i].pubkey)
                .map_err(|_| format!("BZV3RSV2 missing pubkey id {id}"))
        };
        if bin_mode != BlockBinMode::ConsensusOnly {
            for &id in &f0.main_pubkey_ids {
                flat_pks.push(lookup_sorted(id)?);
            }
            if eff_vote_pks {
                for &id in &f0.vote_only_pubkey_ids {
                    flat_pks.push(lookup_sorted(id)?);
                }
            }
            if eff_rewards {
                for &id in &f0.reward_only_pubkey_ids {
                    flat_pks.push(lookup_sorted(id)?);
                }
            }
        }
        let flat_bhs = if bin_mode == BlockBinMode::ConsensusOnly {
            Vec::new()
        } else {
            blockzilla_archive_v2::flatten_blockhashes_for_frame0_v6(&f0, &full_access.blockhashes)?
        };
        let flat_vhs = if eff_votes {
            blockzilla_archive_v2::flatten_vote_hashes_for_frame0_v6(&f0, &full_access.vote_hashes)?
        } else {
            Vec::new()
        };
        let mut rsv_flags = 0u32;
        if bin_mode != BlockBinMode::ConsensusOnly {
            if eff_vote_pks {
                rsv_flags |= blockzilla_archive_v2::V3_BLOCK_RESOLVE_V2_FLAG_HAS_VOTE_PUBKEYS;
            }
            if eff_rewards {
                rsv_flags |= blockzilla_archive_v2::V3_BLOCK_RESOLVE_V2_FLAG_HAS_REWARD_PUBKEYS;
            }
        }
        Some(
            blockzilla_archive_v2::encode_v3_block_resolve_info_v2_from_slices(
                rsv_flags,
                full_access.blockhash,
                full_access.previous_blockhash,
                &flat_pks,
                &flat_bhs,
                &flat_vhs,
                &main_sigs,
                &vote_sigs,
            )?,
        )
    } else {
        None
    };

    let hdr_bytes = blockzilla_archive_v2::encode_v3_stored_frames_v2_header(&hdr)?;
    let mut stored_frames = Vec::with_capacity(hdr_bytes.len() + frames_payload.len());
    stored_frames.extend_from_slice(&hdr_bytes);
    stored_frames.extend_from_slice(&frames_payload);
    encode_bundle_with_resolve_info(
        slot,
        BlockzillaGetBlockBlobEncoding::V3StoredFrames,
        &stored_frames,
        BlockzillaGetBlockBlobEncoding::V3ResolveInfo,
        resolve_opt.as_deref(),
    )
}

#[allow(clippy::too_many_arguments)]
async fn build_access(
    source: &WorkerSource,
    epoch: u64,
    location: &LocatedRow,
    block: &HotBlockData,
    v3_frame0: Option<&ArchiveV3Frame0Header>,
    mode: AccessFetchMode,
    schemas: Schemas,
    signatures: Option<Vec<u8>>,
    only_tx_indices: Option<&[u32]>,
) -> std::result::Result<Option<FetchedAccess>, String> {
    if mode == AccessFetchMode::None {
        return Ok(None);
    }
    let row = &location.hot;
    if let Some((header, dense)) = &location.dense {
        if block.header.parent_slot != dense.parent_slot {
            return Err("decoded block parent differs from the slot index".to_string());
        }
        validate_hash_ordinal(
            block.header.blockhash_id,
            row.block_id,
            header.block_count,
            header.blockhash_registry_bytes,
            location.canonical_v3,
        )?;
        if block.header.previous_blockhash_id >= block.header.blockhash_id
            && !(block.header.blockhash_id == 0 && block.header.previous_blockhash_id == 0)
        {
            return Err("decoded previous blockhash ID does not precede this block".to_string());
        }
    } else if let Some((header, _)) = &location.dense_v2 {
        if row.block_id == 0
            && header.prev_last_slot != 0
            && block.header.parent_slot != header.prev_last_slot
        {
            return Err("decoded first block parent differs from BZSLOF2! header".to_string());
        }
        validate_hash_ordinal(
            block.header.blockhash_id,
            row.block_id,
            header.block_count,
            header.blockhash_registry_bytes,
            location.canonical_v3,
        )?;
        if block.header.previous_blockhash_id >= block.header.blockhash_id
            && !(block.header.blockhash_id == 0 && block.header.previous_blockhash_id == 0)
        {
            return Err("decoded previous blockhash ID does not precede this block".to_string());
        }
    } else if let Some((header, _, parent_slot)) = &location.dense_v3 {
        if block.header.parent_slot != *parent_slot {
            return Err("decoded block parent differs from BZSLOF3! index".to_string());
        }
        let bh_bytes = header.blockhash_registry_bytes();
        validate_hash_ordinal(
            block.header.blockhash_id,
            row.block_id,
            u64::from(header.block_count),
            bh_bytes,
            true,
        )?;
        if block.header.previous_blockhash_id >= block.header.blockhash_id
            && !(block.header.blockhash_id == 0 && block.header.previous_blockhash_id == 0)
        {
            return Err("decoded previous blockhash ID does not precede this block".to_string());
        }
    }
    let blockhash_id = i32::try_from(block.header.blockhash_id)
        .map_err(|_| "blockhash ID exceeds i32".to_string())?;
    let previous_id = i32::try_from(block.header.previous_blockhash_id)
        .map_err(|_| "previous blockhash ID exceeds i32".to_string())?;
    let mut pubkey_ids = Vec::with_capacity(if !mode.is_full() {
        0
    } else if only_tx_indices.is_some() {
        32
    } else {
        v3_frame0
            .map(|f0| f0.block_pubkey_ids.len())
            .unwrap_or_else(|| block.tx_rows.len().saturating_mul(4).min(32_768))
    });
    let mut blockhash_ids = vec![blockhash_id, previous_id];
    let mut vote_ids = Vec::with_capacity(if mode.is_full() {
        v3_frame0.map(|f0| f0.block_vote_refs.len()).unwrap_or(16)
    } else {
        0
    });
    if mode.is_full() {
        if let Some(f0) = v3_frame0
            && only_tx_indices.is_none()
        {
            // O(1) cold-Worker resolver fast path: Frame 0 already holds the exact sorted
            // union of pubkeys, blockhashes, and vote refs across Frames 0..=3!
            if mode.include_rewards() {
                pubkey_ids.extend_from_slice(&f0.all_pubkey_ids_sorted());
            } else {
                pubkey_ids.extend_from_slice(&f0.block_pubkey_ids);
            }
            blockhash_ids.extend_from_slice(&f0.block_blockhash_ids);
            vote_ids.extend(f0.block_vote_refs.iter().map(|v| v.block_id));
        } else {
            let include_rewards = mode.include_rewards();
            if include_rewards && let Some(rewards) = &block.header.rewards {
                for reward in &rewards.decoded {
                    collect_access_pubkey_id(reward.pubkey, &mut pubkey_ids);
                }
            }
            if schemas.0 == MessageSchema::Current && schemas.1 == MetadataSchema::Current {
                let scan_one_tx_fast = |tx: &ArchiveV2HotTxRow,
                                        pubkey_ids: &mut Vec<u32>,
                                        blockhash_ids: &mut Vec<i32>,
                                        vote_ids: &mut Vec<u32>|
                 -> std::result::Result<(), String> {
                    if tx.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK != 0 {
                        return Err(format!(
                            "tx_index {} has an unsupported raw transaction",
                            tx.tx_index
                        ));
                    }
                    if tx.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK != 0 {
                        return Err(format!(
                            "tx_index {} has raw metadata fallback; complete JSON access is unavailable",
                            tx.tx_index
                        ));
                    }
                    let msg_slice = region_slice(
                        &block.message_bytes,
                        tx.message_offset,
                        tx.message_len,
                        "message",
                        tx.tx_index,
                    )?;
                    crate::wire_decode::scan_message_refs_current(
                        msg_slice,
                        |k| {
                            collect_access_pubkey_id(k, pubkey_ids);
                            Ok(())
                        },
                        |bh_id| {
                            blockhash_ids.push(bh_id);
                            Ok(())
                        },
                        |v, _mask| {
                            if let blockzilla_archive_v2::ArchiveV2VoteHashRef::Block(id) = v {
                                vote_ids.push(id);
                            }
                            Ok(())
                        },
                    )?;
                    if tx.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA != 0 {
                        let meta_slice = region_slice(
                            &block.metadata_bytes,
                            tx.metadata_offset,
                            tx.metadata_len,
                            "metadata",
                            tx.tx_index,
                        )?;
                        ACCESS_META_SCRATCH.with(|cell| {
                            let mut scratch = cell.borrow_mut();
                            crate::wire_decode::scan_metadata_refs_current(
                                meta_slice,
                                &mut scratch,
                                |k| {
                                    collect_access_pubkey_id(k, pubkey_ids);
                                    Ok(())
                                },
                            )
                        })?;
                    }
                    if pubkey_ids.len() > MAX_RAW_REFERENCES
                        || blockhash_ids.len() > MAX_RAW_REFERENCES
                        || vote_ids.len() > MAX_RAW_REFERENCES
                    {
                        return Err("block has too many registry references".to_string());
                    }
                    Ok(())
                };
                if let Some(indices) = only_tx_indices {
                    for &tx_idx in indices {
                        if let Some(tx) = block.tx_rows.get(tx_idx as usize) {
                            scan_one_tx_fast(
                                &tx,
                                &mut pubkey_ids,
                                &mut blockhash_ids,
                                &mut vote_ids,
                            )?;
                        }
                    }
                } else {
                    for tx in &block.tx_rows {
                        scan_one_tx_fast(&tx, &mut pubkey_ids, &mut blockhash_ids, &mut vote_ids)?;
                    }
                }
            } else {
                let scan_one_tx = |tx: &ArchiveV2HotTxRow,
                                   pubkey_ids: &mut Vec<u32>,
                                   blockhash_ids: &mut Vec<i32>,
                                   vote_ids: &mut Vec<u32>|
                 -> std::result::Result<(), String> {
                    let message = decode_message(block, tx, schemas.0)?;
                    collect_access_message_refs(&message, pubkey_ids, blockhash_ids);
                    collect_access_message_vote_hash_refs(&message, vote_ids);
                    if tx.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK != 0 {
                        return Err(format!(
                            "tx_index {} uses raw metadata fallback; complete JSON access is unavailable",
                            tx.tx_index
                        ));
                    }
                    if let Some(meta) = decode_metadata(block, tx, schemas.1)? {
                        collect_access_metadata_refs(&meta, pubkey_ids, include_rewards);
                    }
                    if pubkey_ids.len() > MAX_RAW_REFERENCES
                        || blockhash_ids.len() > MAX_RAW_REFERENCES
                        || vote_ids.len() > MAX_RAW_REFERENCES
                    {
                        return Err("block has too many registry references".to_string());
                    }
                    Ok(())
                };
                if let Some(indices) = only_tx_indices {
                    for &tx_idx in indices {
                        if let Some(tx) = block.tx_rows.get(tx_idx as usize) {
                            scan_one_tx(&tx, &mut pubkey_ids, &mut blockhash_ids, &mut vote_ids)?;
                        }
                    }
                } else {
                    for tx in &block.tx_rows {
                        scan_one_tx(&tx, &mut pubkey_ids, &mut blockhash_ids, &mut vote_ids)?;
                    }
                }
            }
        }
    }
    pubkey_ids.sort_unstable();
    pubkey_ids.dedup();
    blockhash_ids.sort_unstable();
    blockhash_ids.dedup();
    vote_ids.sort_unstable();
    vote_ids.dedup();
    if [pubkey_ids.len(), blockhash_ids.len(), vote_ids.len()]
        .into_iter()
        .any(|len| len > MAX_REFERENCES)
    {
        return Err("block has too many distinct registry references".to_string());
    }
    if location.dense.is_some() {
        blockhash_ids.retain(|id| *id != blockhash_id && *id != previous_id);
    }
    let genesis = block.header.slot == 0;
    if epoch == 0 && blockhash_ids.iter().any(|id| *id < 0) {
        return Err("genesis epoch cannot reference a previous-epoch blockhash tail".to_string());
    }
    let needs_tail = blockhash_ids.iter().any(|id| *id < 0)
        || (location.dense.is_none() && !genesis && blockhash_id == 0 && previous_id == 0);

    // Fast path for surgical single-tx / small-batch fetches (`only_tx_indices.is_some()`):
    // Resolve ALL cold pubkeys + blockhashes + vote hashes in 1 single tiny binary HTTP/2
    // `POST /v1/resolve-ids` call straight against `bz-2`'s `mmap`ped registries (0 R2 registry
    // GETs!), while serving warm isolate-RAM pubkeys in 0 ns. Seamlessly falls back to R2/S3
    // `read_records` if the epoch is not mirrored on `bz-2` or the resolver is unreachable.
    if mode.is_full()
        && only_tx_indices.is_some()
        && let Some(cfg) = source.foundation_lookup.as_ref()
    {
        let reg_path = epoch_file(
            &source.archive_prefix,
            epoch,
            ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
        );
        let cache_key = registry_prefix_cache_key(source, &reg_path);
        let cached_prefix = cache_key
            .as_deref()
            .and_then(get_cached_registry_prefix)
            .map(|(_, bytes)| bytes);
        let mut resolved_pks: Vec<ArchiveV2BlockAccessPubkey> =
            Vec::with_capacity(pubkey_ids.len());
        let mut after_prefix_zero_based: Vec<u64> = Vec::with_capacity(pubkey_ids.len());
        for &id in &pubkey_ids {
            let zero_id = u64::from(id)
                .checked_sub(1)
                .ok_or_else(|| "pubkey ID zero is reserved".to_string())?;
            if let Some(ref pref) = cached_prefix
                && let Some(off) = (zero_id as usize).checked_mul(32)
                && off + 32 <= pref.len()
            {
                resolved_pks.push(ArchiveV2BlockAccessPubkey {
                    id,
                    pubkey: pref[off..off + 32].try_into().unwrap(),
                });
                source.storage_metrics.memory_hit();
            } else {
                after_prefix_zero_based.push(zero_id);
            }
        }
        let mut miss_pubkey_ids: Vec<u32> = Vec::with_capacity(after_prefix_zero_based.len());
        if !after_prefix_zero_based.is_empty() {
            if let Some(ck) = cache_key.as_deref() {
                let mut tail_hits: Vec<(u64, [u8; 32])> = Vec::new();
                let mut tail_misses: Vec<u64> = Vec::with_capacity(after_prefix_zero_based.len());
                let hits = lookup_cached_tail_pubkeys(
                    ck,
                    &after_prefix_zero_based,
                    &mut tail_hits,
                    &mut tail_misses,
                );
                if hits > 0 {
                    source.storage_metrics.memory_hit();
                    for (z_id, pk) in tail_hits {
                        resolved_pks.push(ArchiveV2BlockAccessPubkey {
                            id: (z_id + 1) as u32,
                            pubkey: pk,
                        });
                    }
                }
                for z_id in tail_misses {
                    miss_pubkey_ids.push((z_id + 1) as u32);
                }
            } else {
                for z_id in after_prefix_zero_based {
                    miss_pubkey_ids.push((z_id + 1) as u32);
                }
            }
        }

        let need_legacy_tail_prev =
            location.dense.is_none() && !genesis && blockhash_id == 0 && previous_id == 0;
        let mut bh_query = blockhash_ids.clone();
        if need_legacy_tail_prev && !bh_query.contains(&-1) {
            bh_query.push(-1);
        }

        if let Some((bz2_pks, bz2_bhs, bz2_vts)) = cfg
            .resolve_ids_batch(source, epoch, &miss_pubkey_ids, &bh_query, &vote_ids)
            .await
        {
            if let Some(ck) = cache_key
                && !miss_pubkey_ids.is_empty()
            {
                let to_cache: Vec<(u64, [u8; 32])> = miss_pubkey_ids
                    .iter()
                    .zip(bz2_pks.iter())
                    .map(|(&id, &pk)| (u64::from(id) - 1, pk))
                    .collect();
                store_cached_tail_pubkeys(ck, &to_cache);
            }
            for (&id, pk) in miss_pubkey_ids.iter().zip(bz2_pks.into_iter()) {
                resolved_pks.push(ArchiveV2BlockAccessPubkey { id, pubkey: pk });
            }
            resolved_pks.sort_unstable_by_key(|e| e.id);

            let mut bh_map: rustc_hash::FxHashMap<i32, [u8; 32]> =
                rustc_hash::FxHashMap::with_capacity_and_hasher(
                    bh_query.len() + 2,
                    Default::default(),
                );
            for (&id, bh) in bh_query.iter().zip(bz2_bhs.into_iter()) {
                bh_map.insert(id, bh);
            }
            if let Some((_, dense)) = &location.dense {
                bh_map.insert(blockhash_id, dense.blockhash);
                if blockhash_id != previous_id {
                    bh_map.insert(previous_id, dense.previous_blockhash);
                }
            }
            let blockhash = *bh_map
                .get(&blockhash_id)
                .ok_or_else(|| "missing bz2 block hash".to_string())?;
            let previous_blockhash = if genesis {
                [0; 32]
            } else if let Some((_, dense)) = &location.dense {
                dense.previous_blockhash
            } else if need_legacy_tail_prev {
                *bh_map
                    .get(&-1)
                    .ok_or_else(|| "missing bz2 legacy previous tail hash".to_string())?
            } else {
                *bh_map
                    .get(&previous_id)
                    .ok_or_else(|| "missing bz2 previous block hash".to_string())?
            };
            let mut blockhashes: Vec<ArchiveV2BlockAccessBlockhash> = bh_map
                .into_iter()
                .map(|(id, blockhash)| ArchiveV2BlockAccessBlockhash { id, blockhash })
                .collect();
            blockhashes.sort_unstable_by_key(|e| e.id);

            let mut vote_hashes = Vec::with_capacity(vote_ids.len());
            for (&block_id, bytes) in vote_ids.iter().zip(bz2_vts.iter()) {
                if bytes[0] & !3 != 0 {
                    return Err("invalid bz2 vote-hash registry flags".to_string());
                }
                vote_hashes.push(ArchiveV2BlockAccessVoteHash {
                    block_id,
                    bank_hash: (bytes[0] & 1 != 0).then(|| bytes[1..33].try_into().unwrap()),
                    block_id_hash: (bytes[0] & 2 != 0).then(|| bytes[33..65].try_into().unwrap()),
                });
            }
            let access = FullAccessData {
                version: WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
                flags: 0,
                blockhash,
                previous_blockhash,
                signature_counts: block.tx_rows.iter().map(|tx| tx.signature_count).collect(),
                signatures: bytes::Bytes::from(signatures.unwrap_or_default()),
                signatures_base_ordinal: 0,
                pubkeys: resolved_pks,
                v3_packed_pubkeys: Vec::new(),
                blockhashes,
                vote_hashes,
            };
            return Ok(Some(FetchedAccess::Full(access)));
        }

        // bz-2 fallback (uncovered epoch or transport error): warm R2 registry sizes before fallback.
        warm_registry_sizes(source, epoch, location, mode).await?;
    }
    // Pre-reserve the exact minimum required bytes for every concurrent family
    // (plus the bounded predecessor tail) before launching `try_join3`. That
    // guarantees optional page-rounding or S3 gap-coalescing in one family can
    // never starve another family's mandatory read.
    let positive_hash_count = blockhash_ids.iter().filter(|id| **id >= 0).count();
    let reserved_tail_bytes = if needs_tail {
        ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN + 300 * 40
    } else {
        0
    };
    let mandatory_bytes = pubkey_ids
        .len()
        .checked_mul(32)
        .and_then(|total| {
            positive_hash_count
                .checked_mul(32)
                .and_then(|bytes| total.checked_add(bytes))
        })
        .and_then(|total| {
            vote_ids
                .len()
                .checked_mul(65)
                .and_then(|bytes| total.checked_add(bytes))
        })
        .and_then(|total| total.checked_add(reserved_tail_bytes))
        .ok_or_else(|| "block registry byte count overflow".to_string())?;
    let budget = RegistryBudget::default();
    budget.reserve(mandatory_bytes)?;
    let hashes_future = resolve_blockhashes(
        source,
        epoch,
        &blockhash_ids,
        needs_tail,
        &budget,
        (block.header.blockhash_id, row.block_id, location.blocks),
        location.known_blockhash_registry_bytes(),
        location.canonical_v3,
    );
    let keys_future = async {
        let ids = pubkey_ids
            .iter()
            .map(|id| {
                u64::from(*id)
                    .checked_sub(1)
                    .ok_or_else(|| "pubkey ID zero is reserved".to_string())
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        read_records::<32>(
            source,
            &epoch_file(
                &source.archive_prefix,
                epoch,
                ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
            ),
            &ids,
            &budget,
            location.known_registry_bytes(),
        )
        .await
    };
    let votes_future = read_vote_hashes(source, epoch, location, &vote_ids, &budget);
    let ((mut hashes, tail), keys, vote_hashes) =
        future::try_join3(hashes_future, keys_future, votes_future).await?;
    if let Some((_, dense)) = &location.dense {
        hashes.insert(blockhash_id, dense.blockhash);
        if blockhash_id != previous_id {
            hashes.insert(previous_id, dense.previous_blockhash);
        }
    }
    let blockhash = *hashes
        .get(&blockhash_id)
        .ok_or_else(|| "missing block hash".to_string())?;
    let previous_blockhash = if genesis {
        [0; 32]
    } else if let Some((_, dense)) = &location.dense {
        dense.previous_blockhash
    } else if blockhash_id == 0 && previous_id == 0 {
        if tail
            .last()
            .and_then(|entry| entry.1)
            .is_some_and(|slot| slot != block.header.parent_slot)
        {
            return Err("legacy predecessor-tail slot differs from the block parent".to_string());
        }
        tail.last()
            .map(|entry| entry.0)
            .ok_or_else(|| "first legacy block has no predecessor tail".to_string())?
    } else {
        *hashes
            .get(&previous_id)
            .ok_or_else(|| "missing previous block hash".to_string())?
    };
    if !mode.is_full() {
        return Ok(Some(FetchedAccess::Lite(FetchedAccessLite {
            blockhash,
            previous_blockhash,
            signature_counts: block.tx_rows.iter().map(|tx| tx.signature_count).collect(),
            signatures: signatures.unwrap_or_default(),
        })));
    }
    let pubkeys = pubkey_ids
        .into_iter()
        .map(|id| {
            let needle = u64::from(id) - 1;
            keys.binary_search_by_key(&needle, |(k, _)| *k)
                .ok()
                .map(|idx| ArchiveV2BlockAccessPubkey {
                    id,
                    pubkey: keys[idx].1,
                })
                .ok_or_else(|| "missing resolved pubkey".to_string())
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let blockhashes = hashes
        .into_iter()
        .map(|(id, blockhash)| ArchiveV2BlockAccessBlockhash { id, blockhash })
        .collect();
    let has_signatures = signatures.is_some();
    let access = FullAccessData {
        version: WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
        flags: 0,
        blockhash,
        previous_blockhash,
        signature_counts: block.tx_rows.iter().map(|tx| tx.signature_count).collect(),
        signatures: bytes::Bytes::from(signatures.unwrap_or_default()),
        signatures_base_ordinal: 0,
        pubkeys,
        v3_packed_pubkeys: Vec::new(),
        blockhashes,
        vote_hashes,
    };
    if has_signatures {
        validate_access_blob(&access, row)?;
    }
    Ok(Some(FetchedAccess::Full(access)))
}

struct RegistryPage {
    first: u64,
    count: u64,
    ids: Vec<u64>,
}

struct RegistryRange {
    first: u64,
    count: u64,
    pages: Vec<RegistryPage>,
}

#[cfg(test)]
fn plan_registry_pages<const N: usize>(
    ids: &[u64],
    records: u64,
) -> std::result::Result<Vec<RegistryPage>, String> {
    plan_registry_pages_with_size::<N>(ids, records, REGISTRY_PAGE_BYTES)
}

fn plan_registry_pages_with_size<const N: usize>(
    ids: &[u64],
    records: u64,
    page_bytes: usize,
) -> std::result::Result<Vec<RegistryPage>, String> {
    if ids.len() > MAX_REFERENCES {
        return Err("too many registry records".to_string());
    }
    if N == 0 {
        return Err("registry record width must be nonzero".to_string());
    }
    let page_rows = (page_bytes / N).max(1) as u64;
    let mut pages: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for id in ids {
        if *id >= records {
            return Err(format!("registry ID {id} is outside {records} records"));
        }
        pages.entry(*id / page_rows).or_default().push(*id);
    }
    Ok(pages
        .into_iter()
        .map(|(page, ids)| {
            let first = page * page_rows;
            RegistryPage {
                first,
                count: page_rows.min(records - first),
                ids,
            }
        })
        .collect())
}

fn planned_registry_bytes<const N: usize>(
    pages: &[RegistryPage],
) -> std::result::Result<usize, String> {
    pages.iter().try_fold(0usize, |total, page| {
        let bytes = usize::try_from(page.count)
            .ok()
            .and_then(|count| count.checked_mul(N))
            .ok_or_else(|| "registry page length overflow".to_string())?;
        total
            .checked_add(bytes)
            .ok_or_else(|| "registry plan length overflow".to_string())
    })
}

/// Select the largest fixed page geometry that admits this registry family.
/// Page boundaries depend only on geometry and record width, never on the
/// particular block. Thus every selected page still has a reusable cache key.
#[cfg(test)]
fn plan_adaptive_registry_pages<const N: usize>(
    ids: &[u64],
    records: u64,
) -> std::result::Result<(Vec<RegistryPage>, usize), String> {
    let (pages, bytes, _) = plan_adaptive_registry_pages_with_geometry::<N>(ids, records)?;
    Ok((pages, bytes))
}

fn plan_adaptive_registry_pages_with_geometry<const N: usize>(
    ids: &[u64],
    records: u64,
) -> std::result::Result<(Vec<RegistryPage>, usize, usize), String> {
    for page_bytes in [REGISTRY_PAGE_BYTES, 16 * 1024, 4 * 1024, 1024, 256, 64, N] {
        let pages = plan_registry_pages_with_size::<N>(ids, records, page_bytes)?;
        let bytes = planned_registry_bytes::<N>(&pages)?;
        if bytes <= MAX_REGISTRY_FAMILY_BYTES {
            return Ok((pages, bytes, page_bytes));
        }
    }
    Err("required registry records exceed the 4 MiB family limit".to_string())
}

#[cfg(test)]
fn coalesce_registry_pages<const N: usize>(pages: Vec<RegistryPage>) -> Vec<RegistryRange> {
    let budget = RegistryBudget::default();
    coalesce_registry_pages_with_budget::<N>(pages, &budget, MAX_REGISTRY_COALESCE_GAP_BYTES)
}

fn coalesce_registry_pages_with_budget<const N: usize>(
    pages: Vec<RegistryPage>,
    budget: &RegistryBudget,
    max_gap_bytes: usize,
) -> Vec<RegistryRange> {
    let mut ranges: Vec<RegistryRange> = Vec::new();
    for page in pages {
        if let Some(range) = ranges.last_mut() {
            let range_end = range.first + range.count;
            let page_end = page.first + page.count;
            if page.first >= range_end {
                let gap_records = page.first - range_end;
                let gap_bytes = (gap_records as usize).saturating_mul(N);
                let combined_records = page_end - range.first;
                let combined_bytes = (combined_records as usize).saturating_mul(N);
                if gap_bytes <= max_gap_bytes
                    && combined_bytes <= MAX_REGISTRY_RANGE_BYTES
                    && (gap_bytes == 0 || budget.try_reserve(gap_bytes))
                {
                    range.count = combined_records;
                    range.pages.push(page);
                    continue;
                }
            }
        }
        ranges.push(RegistryRange {
            first: page.first,
            count: page.count,
            pages: vec![page],
        });
    }
    ranges
}

fn coalesce_registry_pages_smallest_gap_first<const N: usize>(
    pages: Vec<RegistryPage>,
    budget: &RegistryBudget,
    max_gap_bytes: usize,
    max_range_bytes: usize,
    max_budget_bytes: usize,
) -> Vec<RegistryRange> {
    use core::cmp::Reverse;
    use std::collections::BinaryHeap;

    struct Node {
        first: u64,
        count: u64,
        pages: Vec<RegistryPage>,
        prev: Option<usize>,
        next: Option<usize>,
        ver: u64,
        alive: bool,
    }

    fn merge_candidate<const N: usize>(
        left: &Node,
        right: &Node,
        max_gap_bytes: usize,
        max_range_bytes: usize,
    ) -> Option<(usize, u64)> {
        let left_end = left.first.checked_add(left.count)?;
        let right_end = right.first.checked_add(right.count)?;
        if right.first < left_end {
            return None;
        }
        let gap_records = right.first - left_end;
        let gap_bytes = usize::try_from(gap_records)
            .ok()
            .and_then(|r| r.checked_mul(N))?;
        let combined_records = right_end - left.first;
        let combined_bytes = usize::try_from(combined_records)
            .ok()
            .and_then(|r| r.checked_mul(N))?;
        if gap_bytes <= max_gap_bytes && combined_bytes <= max_range_bytes {
            Some((gap_bytes, combined_records))
        } else {
            None
        }
    }

    let n = pages.len();
    if n <= 1 {
        return pages
            .into_iter()
            .map(|page| RegistryRange {
                first: page.first,
                count: page.count,
                pages: vec![page],
            })
            .collect();
    }
    let mut nodes: Vec<Node> = pages
        .into_iter()
        .enumerate()
        .map(|(i, page)| Node {
            first: page.first,
            count: page.count,
            pages: vec![page],
            prev: i.checked_sub(1),
            next: (i + 1 < n).then_some(i + 1),
            ver: 0,
            alive: true,
        })
        .collect();
    let mut heap: BinaryHeap<Reverse<(usize, usize, u64, u64)>> = BinaryHeap::with_capacity(n);
    for i in 0..n - 1 {
        if let Some((gap_bytes, _)) =
            merge_candidate::<N>(&nodes[i], &nodes[i + 1], max_gap_bytes, max_range_bytes)
        {
            heap.push(Reverse((gap_bytes, i, 0, 0)));
        }
    }
    while let Some(Reverse((gap_bytes, left_idx, left_ver, right_ver))) = heap.pop() {
        if !nodes[left_idx].alive || nodes[left_idx].ver != left_ver {
            continue;
        }
        let Some(right_idx) = nodes[left_idx].next else {
            continue;
        };
        if !nodes[right_idx].alive || nodes[right_idx].ver != right_ver {
            continue;
        }
        let Some((actual_gap, combined_records)) = merge_candidate::<N>(
            &nodes[left_idx],
            &nodes[right_idx],
            max_gap_bytes,
            max_range_bytes,
        ) else {
            continue;
        };
        if actual_gap != gap_bytes {
            continue;
        }
        if gap_bytes > 0 && !budget.try_reserve_up_to(gap_bytes, max_budget_bytes) {
            // Candidates pop in non-decreasing gap_bytes order; no remaining gap can fit.
            break;
        }
        let right_pages = core::mem::take(&mut nodes[right_idx].pages);
        let right_next = nodes[right_idx].next;
        nodes[right_idx].alive = false;
        nodes[left_idx].count = combined_records;
        nodes[left_idx].pages.extend(right_pages);
        nodes[left_idx].next = right_next;
        nodes[left_idx].ver += 1;
        let new_ver = nodes[left_idx].ver;
        if let Some(nn) = right_next {
            nodes[nn].prev = Some(left_idx);
            if let Some((g, _)) =
                merge_candidate::<N>(&nodes[left_idx], &nodes[nn], max_gap_bytes, max_range_bytes)
            {
                heap.push(Reverse((g, left_idx, new_ver, nodes[nn].ver)));
            }
        }
        if let Some(pp) = nodes[left_idx].prev
            && let Some((g, _)) =
                merge_candidate::<N>(&nodes[pp], &nodes[left_idx], max_gap_bytes, max_range_bytes)
        {
            heap.push(Reverse((g, pp, nodes[pp].ver, new_ver)));
        }
    }
    nodes
        .into_iter()
        .filter(|node| node.alive)
        .map(|node| RegistryRange {
            first: node.first,
            count: node.count,
            pages: node.pages,
        })
        .collect()
}

#[cfg_attr(not(any(test, feature = "cli")), allow(dead_code))]
pub(crate) fn bench_plan_registry_ranges<const N: usize>(
    ids: &[u64],
    records: u64,
    bridge_gaps: bool,
) -> std::result::Result<(usize, usize, usize, usize, usize), String> {
    let budget = RegistryBudget::default();
    let (pages, planned_bytes, page_bytes) =
        plan_adaptive_registry_pages_with_geometry::<N>(ids, records)?;
    budget.reserve(planned_bytes)?;
    let page_count = pages.len();
    let edge_cache_probes = if page_bytes >= MIN_EDGE_CACHE_PAGE_BYTES {
        page_count
    } else {
        0
    };
    let ranges = coalesce_registry_pages_with_budget::<N>(
        pages,
        &budget,
        if bridge_gaps {
            MAX_REGISTRY_COALESCE_GAP_BYTES
        } else {
            0
        },
    );
    let total_range_bytes = ranges.iter().map(|r| r.count as usize * N).sum::<usize>();
    Ok((
        page_bytes,
        page_count,
        edge_cache_probes,
        ranges.len(),
        total_range_bytes,
    ))
}

#[cfg_attr(not(any(test, feature = "cli")), allow(dead_code))]
pub(crate) fn bench_plan_registry_ranges_s3<const N: usize>(
    ids: &[u64],
    records: u64,
) -> std::result::Result<(usize, usize, usize, usize, usize), String> {
    let ranges = crate::range_resolver::plan_ranges::<N>(
        ids,
        records,
        crate::range_resolver::RangePlanConfig::S3_HTTP_RANGE,
    )?;
    let total_range_bytes = crate::range_resolver::total_planned_bytes::<N>(&ranges)?;
    Ok((N, ids.len(), 0, ranges.len(), total_range_bytes))
}

fn extract_records<const N: usize>(
    bytes: &[u8],
    first: u64,
    ids: &[u64],
) -> std::result::Result<Vec<(u64, [u8; N])>, String> {
    ids.iter()
        .map(|id| {
            let offset = (id - first) as usize * N;
            let record = bytes
                .get(offset..offset + N)
                .ok_or_else(|| "truncated registry page".to_string())?;
            Ok((*id, record.try_into().unwrap()))
        })
        .collect()
}

async fn read_records<const N: usize>(
    source: &WorkerSource,
    path: &str,
    ids: &[u64],
    budget: &RegistryBudget,
    known_size: Option<u64>,
) -> std::result::Result<Vec<(u64, [u8; N])>, String> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    if ids.len() > MAX_REFERENCES {
        return Err("too many registry records".to_string());
    }
    let min_family_bytes = ids
        .len()
        .checked_mul(N)
        .ok_or_else(|| "registry family byte count overflow".to_string())?;
    let fast_r2 = source.is_r2_backed_path(path);
    let budget_limit = if fast_r2 {
        MAX_REGISTRY_REQUEST_BYTES
    } else {
        S3_MAX_REGISTRY_COALESCE_BUDGET_BYTES
    };
    if min_family_bytes > budget_limit {
        return Err("required registry records exceed the request byte limit".to_string());
    }
    // Hot 2 MiB Prefix Cache for `registry.bin` ONLY (exact filename check so
    // `blockhash_registry.bin` / `vote_hash_registry.bin` never download 2 MiB!).
    let is_pubkey_registry = N == 32
        && path
            .rsplit('/')
            .next()
            .is_some_and(|name| name == ARCHIVE_V2_PUBKEY_REGISTRY_FILE);
    let prefix_cache_key = is_pubkey_registry
        .then(|| registry_prefix_cache_key(source, path))
        .flatten();
    let cached_prefix = prefix_cache_key
        .as_deref()
        .and_then(get_cached_registry_prefix);
    let size = match (known_size, cached_prefix.as_ref()) {
        (Some(size), _) => size,
        (None, Some((cached_size, _))) => *cached_size,
        (None, None) => source
            .object_size(path)
            .await?
            .ok_or_else(|| format!("missing registry object {path}"))?,
    };
    if !size.is_multiple_of(N as u64) {
        return Err(format!("registry {path} has an invalid record width"));
    }
    let total_records = size / N as u64;
    let concurrency = if fast_r2 {
        REGISTRY_CONCURRENCY
    } else {
        S3_REGISTRY_CONCURRENCY
    };

    let mut prefix_out: Vec<(u64, [u8; N])> = Vec::new();
    let mut deferred_prefix_hot: Option<(&[u64], usize)> = None;
    let ids = if is_pubkey_registry {
        let split = ids.partition_point(|&id| id < REGISTRY_HOT_PREFIX_RECORDS);
        let hot_ids = &ids[..split];
        let cold_ids = &ids[split..];
        if !hot_ids.is_empty() {
            if let Some((_, bytes)) = cached_prefix {
                let p_started = now_ms();
                source.storage_metrics.memory_hit();
                prefix_out = extract_records::<N>(&bytes, 0, hot_ids)?;
                source
                    .storage_metrics
                    .record_registry_prefix(hot_ids.len(), cold_ids.len(), true);
                source.record_elapsed(
                    "registry_prefix",
                    p_started,
                    (hot_ids.len() * N) as u64,
                    "ram_hit",
                    None,
                );
                if cold_ids.is_empty() {
                    return Ok(prefix_out);
                }
            } else {
                let prefix_len = usize::try_from(size)
                    .unwrap_or(REGISTRY_HOT_PREFIX_BYTES)
                    .min(REGISTRY_HOT_PREFIX_BYTES);
                if cold_ids.is_empty() {
                    let p_started = now_ms();
                    let raw = source.get_cached_range(path, 0, prefix_len).await?;
                    let rc: Rc<[u8]> = Rc::from(raw.into_boxed_slice());
                    if let Some(key) = prefix_cache_key.clone() {
                        put_cached_registry_prefix(key, size, Rc::clone(&rc));
                    }
                    prefix_out = extract_records::<N>(&rc, 0, hot_ids)?;
                    source
                        .storage_metrics
                        .record_registry_prefix(hot_ids.len(), 0, false);
                    source.record_elapsed(
                        "registry_prefix",
                        p_started,
                        (hot_ids.len() * N) as u64,
                        "prefix_fill",
                        None,
                    );
                    return Ok(prefix_out);
                } else {
                    // Overlap 2 MiB prefix fill CONCURRENTLY with cold-ID range fetches below!
                    deferred_prefix_hot = Some((hot_ids, prefix_len));
                }
            }
        } else {
            source
                .storage_metrics
                .record_registry_prefix(0, cold_ids.len(), false);
        }
        cold_ids
    } else {
        ids
    };

    let mut tail_miss_ids: Vec<u64> = Vec::new();
    let ids: &[u64] = if is_pubkey_registry
        && !ids.is_empty()
        && let Some(cache_key) = prefix_cache_key.as_deref()
    {
        // Safety: `is_pubkey_registry` guarantees `N == 32`.
        let mut tail_hits_32: Vec<(u64, [u8; 32])> = Vec::new();
        tail_miss_ids.reserve(ids.len());
        let hit_n =
            lookup_cached_tail_pubkeys(cache_key, ids, &mut tail_hits_32, &mut tail_miss_ids);
        if hit_n > 0 {
            source.storage_metrics.memory_hit();
            prefix_out.reserve(hit_n);
            for (id, pk32) in tail_hits_32 {
                let arr: [u8; N] = pk32[..N].try_into().expect("N == 32");
                prefix_out.push((id, arr));
            }
        }
        if tail_miss_ids.is_empty() && deferred_prefix_hot.is_none() {
            prefix_out.sort_unstable_by_key(|(id, _)| *id);
            return Ok(prefix_out);
        }
        &tail_miss_ids
    } else {
        ids
    };

    // Check whether canonical >= 4 KiB Edge Cache pages apply when Edge Cache is active.
    // Skip for `registry.bin` cold tail IDs (already bypassed hot 2 MiB prefix above)
    // so sparse tail lookups go straight to the O(K) DP R2 range planner without
    // spending hundreds of Edge Cache match/put calls.
    let edge_plan = if !is_pubkey_registry
        && source.cache.is_some()
        && min_family_bytes <= MAX_REGISTRY_FAMILY_BYTES
        && ids.len() <= 16_384
    {
        plan_adaptive_registry_pages_with_geometry::<N>(ids, total_records)
            .ok()
            .filter(|(_, _, page_bytes)| *page_bytes >= MIN_EDGE_CACHE_PAGE_BYTES)
            .filter(|(_, planned_bytes, _)| {
                let extra = planned_bytes.saturating_sub(min_family_bytes);
                extra == 0 || budget.try_reserve_up_to(extra, budget_limit)
            })
    } else {
        None
    };

    if let Some((pages, _, _)) = edge_plan {
        let mut out = Vec::with_capacity(ids.len());
        let mut missing = Vec::new();
        let cached = stream::iter(pages.into_iter().map(|page| async move {
            let _permit = budget.acquire().await;
            let key = source.range_cache_key(path, page.first * N as u64, page.count as usize * N);
            let records = if let Some(key) = key {
                source
                    .cached_bytes(&key, page.count as usize * N)
                    .await
                    .map(|bytes| extract_records::<N>(&bytes, page.first, &page.ids))
                    .transpose()?
            } else {
                None
            };
            Ok::<_, String>((page, records))
        }))
        .buffer_unordered(REGISTRY_CONCURRENCY)
        .try_collect::<Vec<_>>()
        .await?;
        for (page, records) in cached {
            if let Some(records) = records {
                out.extend(records);
            } else {
                missing.push(page);
            }
        }
        missing.sort_unstable_by_key(|page| page.first);
        let ranges = if fast_r2 {
            coalesce_registry_pages_with_budget::<N>(
                missing,
                budget,
                MAX_REGISTRY_COALESCE_GAP_BYTES,
            )
        } else {
            coalesce_registry_pages_smallest_gap_first::<N>(
                missing,
                budget,
                S3_MAX_REGISTRY_COALESCE_GAP_BYTES,
                S3_MAX_REGISTRY_RANGE_BYTES,
                S3_MAX_REGISTRY_COALESCE_BUDGET_BYTES,
            )
        };
        let mut fetches = std::pin::pin!(
            stream::iter(ranges.into_iter().map(|range| async move {
                let _permit = budget.acquire_with_limit(concurrency).await;
                let bytes = source
                    .get_range(path, range.first * N as u64, range.count as usize * N)
                    .await?;
                let mut records = Vec::new();
                for page in range.pages {
                    let offset = (page.first - range.first) as usize * N;
                    let page_bytes = bytes
                        .get(offset..offset + page.count as usize * N)
                        .ok_or_else(|| "truncated coalesced registry range".to_string())?;
                    if let Some(key) =
                        source.range_cache_key(path, page.first * N as u64, page.count as usize * N)
                    {
                        source.cache_bytes(key, page_bytes);
                    }
                    records.extend(extract_records::<N>(page_bytes, page.first, &page.ids)?);
                }
                Ok::<_, String>(records)
            }))
            .buffer_unordered(concurrency)
        );
        while let Some(batch) = fetches.try_next().await? {
            out.extend(batch);
        }
        out.sort_unstable_by_key(|(id, _)| *id);
        return Ok(out);
    }

    // Direct O(K) monotonic-deque DP range resolver over exact sorted IDs:
    // avoids inflating isolated IDs to page grids and splits dense runs at
    // their widest internal gap instead of leaving tiny orphan tail chunks.
    // `min_family_bytes` is already pre-reserved in `budget`, so `plan_ranges`
    // can spend up to `min_family_bytes + remaining_slack` and is guaranteed
    // to fit even when slack is zero (`alpha = 0`).
    let remaining_slack = budget_limit.saturating_sub(budget.bytes.get());
    let mut plan_cfg = if fast_r2 {
        crate::range_resolver::RangePlanConfig::R2_RANGE
    } else {
        crate::range_resolver::RangePlanConfig::S3_HTTP_RANGE
    };
    plan_cfg.max_total_bytes = plan_cfg
        .max_total_bytes
        .max(min_family_bytes)
        .min(min_family_bytes.saturating_add(remaining_slack));
    let planned = crate::range_resolver::plan_ranges::<N>(ids, total_records, plan_cfg)?;
    let total_bytes = crate::range_resolver::total_planned_bytes::<N>(&planned)?;
    let extra_bytes = total_bytes.saturating_sub(min_family_bytes);
    if extra_bytes > 0 && !budget.try_reserve_up_to(extra_bytes, budget_limit) {
        return Err("block registry reads exceed the request byte limit".to_string());
    }

    let mut out = if prefix_out.is_empty() {
        Vec::with_capacity(ids.len())
    } else {
        prefix_out.reserve(ids.len());
        prefix_out
    };
    let mut to_fetch = Vec::with_capacity(planned.len());
    for range in planned {
        let byte_offset = range
            .byte_offset::<N>()
            .ok_or_else(|| "registry range offset overflow".to_string())?;
        let byte_len = range
            .byte_len::<N>()
            .ok_or_else(|| "registry range length overflow".to_string())?;
        // Unaligned DP spans for cold `registry.bin` tail IDs are block-specific (0% cross-block
        // hit rate): skip `ARCHIVE_BYTES` to avoid hundreds of SHA-256 keys, O(N) LRU scans, and
        // evicting reusable index / blockhash / vote-hash pages.
        let mem_hit = (!is_pubkey_registry && byte_len <= 64 * 1024)
            .then(|| source.range_cache_key(path, byte_offset, byte_len))
            .flatten()
            .and_then(|key| {
                ARCHIVE_BYTES.with(|cache| {
                    cache
                        .borrow_mut()
                        .get_shared(&key)
                        .filter(|b| b.len() == byte_len)
                })
            });
        if let Some(bytes) = mem_hit {
            source.storage_metrics.memory_hit();
            out.extend(extract_records::<N>(
                &bytes,
                range.first_record,
                &ids[range.id_range],
            )?);
        } else {
            to_fetch.push(range);
        }
    }

    let prefix_fill_fut = async {
        let Some((hot_ids, prefix_len)) = deferred_prefix_hot else {
            return Ok::<Vec<(u64, [u8; N])>, String>(Vec::new());
        };
        let p_started = now_ms();
        let raw = source.get_cached_range(path, 0, prefix_len).await?;
        let rc: Rc<[u8]> = Rc::from(raw.into_boxed_slice());
        if let Some(key) = prefix_cache_key.clone() {
            put_cached_registry_prefix(key, size, Rc::clone(&rc));
        }
        let extracted = extract_records::<N>(&rc, 0, hot_ids)?;
        source
            .storage_metrics
            .record_registry_prefix(hot_ids.len(), ids.len(), false);
        source.record_elapsed(
            "registry_prefix",
            p_started,
            (hot_ids.len() * N) as u64,
            "prefix_fill",
            None,
        );
        Ok(extracted)
    };
    let cold_fetches_fut = async {
        if to_fetch.is_empty() {
            return Ok::<Vec<(u64, [u8; N])>, String>(Vec::new());
        }
        if is_pubkey_registry
            && let Some(batch_res) = source
                .try_fetch_r2_records_batch::<N>(path, &to_fetch, ids, concurrency)
                .await
        {
            return batch_res;
        }
        let mut fetched = Vec::with_capacity(ids.len());
        let mut fetches = std::pin::pin!(
            stream::iter(to_fetch.into_iter().map(|range| async move {
                let _permit = budget.acquire_with_limit(concurrency).await;
                let byte_offset = range
                    .byte_offset::<N>()
                    .ok_or_else(|| "registry range offset overflow".to_string())?;
                let byte_len = range
                    .byte_len::<N>()
                    .ok_or_else(|| "registry range length overflow".to_string())?;
                let bytes = source.get_range(path, byte_offset, byte_len).await?;
                if !is_pubkey_registry
                    && byte_len <= 64 * 1024
                    && let Some(key) = source.range_cache_key(path, byte_offset, byte_len)
                {
                    ARCHIVE_BYTES.with(|cache| cache.borrow_mut().insert(key, bytes.clone()));
                }
                extract_records::<N>(&bytes, range.first_record, &ids[range.id_range])
            }))
            .buffer_unordered(concurrency)
        );
        while let Some(batch) = fetches.try_next().await? {
            fetched.extend(batch);
        }
        Ok::<Vec<(u64, [u8; N])>, String>(fetched)
    };
    let (filled_prefix, cold_fetched) = future::try_join(prefix_fill_fut, cold_fetches_fut).await?;
    if is_pubkey_registry
        && !cold_fetched.is_empty()
        && let Some(cache_key) = prefix_cache_key
    {
        let mut to_store = Vec::with_capacity(cold_fetched.len());
        for &(id, rec) in &cold_fetched {
            let pk32: [u8; 32] = rec[..32].try_into().expect("N == 32");
            to_store.push((id, pk32));
        }
        store_cached_tail_pubkeys(cache_key, &to_store);
    }
    if !filled_prefix.is_empty() {
        out.extend(filled_prefix);
    }
    out.extend(cold_fetched);
    out.sort_unstable_by_key(|(id, _)| *id);
    Ok(out)
}

type TailEntry = ([u8; 32], Option<u64>);

async fn load_blockhash_registry_header(
    source: &WorkerSource,
    epoch: u64,
    path: &str,
    size: u64,
    blocks: u64,
) -> std::result::Result<Option<ArchiveV3BlockhashRegistryHeader>, String> {
    let epoch_key = isolate_epoch_key(source, epoch);
    if let Some(cached) = get_cached_blockhash_header(&epoch_key) {
        source.storage_metrics.memory_hit();
        return Ok(cached);
    }
    if size < ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN as u64 {
        put_cached_blockhash_header(epoch_key, None);
        return Ok(None);
    }
    let hdr_bytes = source
        .get_cached_range(path, 0, ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN)
        .await?;
    let parsed = if is_merged_blockhash_registry_v3(&hdr_bytes) {
        let hdr =
            decode_merged_blockhash_registry_header_v3(&hdr_bytes, Some(epoch), SLOTS_PER_EPOCH)
                .map_err(|e| format!("invalid BZBHR001 blockhash_registry.bin header: {e}"))?;
        let expected = hdr
            .expected_file_bytes(blocks)
            .ok_or_else(|| "BZBHR001 expected file bytes overflow".to_string())?;
        if size != expected {
            return Err(format!(
                "BZBHR001 blockhash_registry.bin size {size} differs from expected {expected}"
            ));
        }
        Some(hdr)
    } else {
        None
    };
    put_cached_blockhash_header(epoch_key, parsed);
    Ok(parsed)
}

async fn resolve_blockhashes(
    source: &WorkerSource,
    epoch: u64,
    ids: &[i32],
    needs_tail: bool,
    budget: &RegistryBudget,
    identity: (u32, u32, u64),
    known_size: Option<u64>,
    canonical_v3: bool,
) -> std::result::Result<(BTreeMap<i32, [u8; 32]>, Vec<TailEntry>), String> {
    let path = epoch_file(
        &source.archive_prefix,
        epoch,
        ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
    );
    let size = match known_size {
        Some(size) => size,
        None => source
            .object_size(&path)
            .await?
            .ok_or_else(|| "missing blockhash registry".to_string())?,
    };
    let merged_hdr = load_blockhash_registry_header(source, epoch, &path, size, identity.2).await?;
    if let Some(hdr) = merged_hdr {
        let expected_id = u64::from(identity.1) + u64::from(hdr.has_boundary_id_zero());
        if identity.2 == 0
            || u64::from(identity.1) >= identity.2
            || u64::from(identity.0) != expected_id
        {
            return Err("decoded blockhash ID differs from merged BZBHR001 ordinal".to_string());
        }
        let epoch_key = isolate_epoch_key(source, epoch);
        let mut out = BTreeMap::new();
        let mut miss_pairs: Vec<(i32, u64)> = Vec::new();
        for &id in ids {
            let body_idx = hdr.record_index_for_id(id, identity.2)?;
            if let Some(cached_hash) = lookup_cached_blockhash_window(&epoch_key, body_idx) {
                source.storage_metrics.memory_hit();
                out.insert(id, cached_hash);
            } else {
                miss_pairs.push((id, body_idx + 1));
            }
        }
        let records = if miss_pairs.is_empty() {
            Vec::new()
        } else {
            let mut sorted_phys: Vec<u64> = miss_pairs.iter().map(|&(_, p)| p).collect();
            sorted_phys.sort_unstable();
            sorted_phys.dedup();
            let recs = read_records::<32>(source, &path, &sorted_phys, budget, Some(size)).await?;
            for &(id, phys) in &miss_pairs {
                let hash = recs
                    .binary_search_by_key(&phys, |(k, _)| *k)
                    .ok()
                    .map(|idx| recs[idx].1)
                    .ok_or_else(|| format!("missing merged BZBHR001 blockhash id {id}"))?;
                out.insert(id, hash);
            }
            recs
        };
        let mut tail = Vec::new();
        if needs_tail
            && identity.0 == 0
            && let Some(last_off) = hdr.prev_last_hash_byte_offset()
        {
            let last_phys = last_off / 32;
            let last_hash = if let Ok(idx) = records.binary_search_by_key(&last_phys, |(k, _)| *k) {
                records[idx].1
            } else {
                let raw = source.get_cached_range(&path, last_off, 32).await?;
                raw.try_into()
                    .map_err(|_| "short merged BZBHR001 prev_last hash".to_string())?
            };
            tail.push((
                last_hash,
                (hdr.prev_last_slot != 0).then_some(hdr.prev_last_slot),
            ));
        }
        return Ok((out, tail));
    }

    let positive_ids = ids
        .iter()
        .filter(|id| **id >= 0)
        .map(|id| *id as u64)
        .collect::<Vec<_>>();
    validate_hash_ordinal(identity.0, identity.1, identity.2, size, canonical_v3)?;
    let tail_future = async {
        if !needs_tail {
            return Ok(Vec::new());
        }
        let path = epoch_file(
            &source.archive_prefix,
            epoch,
            ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
        );
        let size = source
            .object_size(&path)
            .await?
            .ok_or_else(|| "required previous-blockhash tail is missing".to_string())?;
        let max_tail = (ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN + 300 * 40) as u64;
        if size == 0 || size > max_tail {
            return Err("previous-blockhash tail exceeds its 300-record bound".to_string());
        }
        let _permit = budget.acquire().await;
        let bytes = source.get_cached_range(&path, 0, size as usize).await?;
        parse_tail(&bytes, epoch, canonical_v3)
    };
    let (positive, tail) = future::try_join(
        read_records::<32>(source, &path, &positive_ids, budget, Some(size)),
        tail_future,
    )
    .await?;
    let mut out = BTreeMap::new();
    for id in ids {
        let hash = if *id >= 0 {
            let needle = *id as u64;
            positive
                .binary_search_by_key(&needle, |(k, _)| *k)
                .ok()
                .map(|idx| positive[idx].1)
                .ok_or_else(|| "missing current blockhash".to_string())?
        } else {
            let index = i64::try_from(tail.len()).unwrap() + i64::from(*id);
            let index = usize::try_from(index)
                .map_err(|_| "negative blockhash ID is outside the previous tail".to_string())?;
            tail.get(index)
                .map(|entry| entry.0)
                .ok_or_else(|| "negative blockhash ID is outside the previous tail".to_string())?
        };
        out.insert(*id, hash);
    }
    Ok((out, tail))
}

fn validate_hash_ordinal(
    blockhash_id: u32,
    block_ordinal: u32,
    blocks: u64,
    registry_bytes: u64,
    canonical_v3: bool,
) -> std::result::Result<(), String> {
    if !registry_bytes.is_multiple_of(32) {
        return Err("blockhash registry has an invalid record width".to_string());
    }
    let records = registry_bytes / 32;
    // Merged `BZBHR001` files have `1 + tail_count + blocks` 32 B records (`tail_count <= 300`).
    let is_merged_v3_len = canonical_v3
        && records >= blocks + 2
        && records <= blocks + 1 + u64::from(ARCHIVE_V3_BLOCKHASH_REGISTRY_MAX_TAIL_ROWS);
    let valid_records = if canonical_v3 {
        records == blocks + 1 || is_merged_v3_len
    } else {
        records == blocks || records == blocks + 1
    };
    if blocks == 0 || u64::from(block_ordinal) >= blocks || !valid_records {
        return Err("blockhash registry count differs from the hot index".to_string());
    }
    if is_merged_v3_len {
        let ord = u64::from(block_ordinal);
        let bh = u64::from(blockhash_id);
        if bh != ord && bh != ord + 1 {
            return Err("decoded blockhash ID differs from the hot-index ordinal".to_string());
        }
    } else if u64::from(blockhash_id) != u64::from(block_ordinal) + records - blocks {
        return Err("decoded blockhash ID differs from the hot-index ordinal".to_string());
    }
    Ok(())
}

fn parse_tail(
    bytes: &[u8],
    epoch: u64,
    canonical_v3: bool,
) -> std::result::Result<Vec<TailEntry>, String> {
    if is_prev_blockhash_tail_v3(bytes) {
        let entries = decode_prev_blockhash_tail_v3(bytes, epoch, SLOTS_PER_EPOCH)
            .map_err(|e| format!("invalid BZPHT001 previous-blockhash tail: {e}"))?;
        return Ok(entries
            .into_iter()
            .map(|entry| (entry.hash, Some(entry.slot)))
            .collect());
    }
    if canonical_v3 {
        return Err("Canonical V3 requires BZPHT001 previous-blockhash tail".to_string());
    }
    let epoch_start = epoch
        .checked_mul(SLOTS_PER_EPOCH)
        .ok_or_else(|| "previous-tail epoch overflow".to_string())?;
    let previous_start = epoch
        .checked_sub(1)
        .and_then(|epoch| epoch.checked_mul(SLOTS_PER_EPOCH))
        .ok_or_else(|| "genesis cannot use a previous-epoch tail".to_string())?;
    let current = if !bytes.is_empty() && bytes.len().is_multiple_of(40) && bytes.len() / 40 <= 300
    {
        let rows = bytes
            .chunks_exact(40)
            .map(|row| {
                (
                    row[..32].try_into().unwrap(),
                    Some(u64::from_le_bytes(row[32..40].try_into().unwrap())),
                )
            })
            .collect::<Vec<TailEntry>>();
        let valid_slots = rows.iter().all(|entry| {
            entry
                .1
                .is_some_and(|slot| (previous_start..epoch_start).contains(&slot))
        });
        let ascending = rows.windows(2).all(|pair| pair[0].1 < pair[1].1);
        (valid_slots && ascending).then_some(rows)
    } else {
        None
    };
    let legacy = if !bytes.is_empty() && bytes.len().is_multiple_of(32) && bytes.len() / 32 <= 300 {
        Some(
            bytes
                .chunks_exact(32)
                .map(|hash| (hash.try_into().unwrap(), None))
                .collect::<Vec<TailEntry>>(),
        )
    } else {
        None
    };
    match (current, legacy) {
        (Some(tail), None) | (None, Some(tail)) => Ok(tail),
        (Some(_), Some(_)) => Err("previous-blockhash tail schema is ambiguous".to_string()),
        (None, None) => Err("invalid previous-blockhash tail".to_string()),
    }
}

fn collect_access_message_refs(
    message: &ArchiveV2HotMessagePayload,
    pubkey_ids: &mut Vec<u32>,
    blockhash_ids: &mut Vec<i32>,
) {
    match message {
        ArchiveV2HotMessagePayload::Legacy(message) => {
            collect_access_pubkeys(message.account_keys.iter().copied(), pubkey_ids);
            collect_access_recent_blockhash_id(&message.recent_blockhash, blockhash_ids);
        }
        ArchiveV2HotMessagePayload::V0(message) => {
            collect_access_pubkeys(message.account_keys.iter().copied(), pubkey_ids);
            collect_access_recent_blockhash_id(&message.recent_blockhash, blockhash_ids);
            for lookup in &message.address_table_lookups {
                collect_access_pubkey_id(lookup.account_key, pubkey_ids);
            }
        }
        ArchiveV2HotMessagePayload::V1(message) => {
            collect_access_pubkeys(message.account_keys.iter().copied(), pubkey_ids);
            collect_access_recent_blockhash_id(&message.recent_blockhash, blockhash_ids);
        }
    }
}

fn collect_access_message_vote_hash_refs(
    message: &ArchiveV2HotMessagePayload,
    vote_hash_block_ids: &mut Vec<u32>,
) {
    let instructions = match message {
        ArchiveV2HotMessagePayload::Legacy(message) => message.instructions.as_slice(),
        ArchiveV2HotMessagePayload::V0(message) => message.instructions.as_slice(),
        ArchiveV2HotMessagePayload::V1(message) => message.instructions.as_slice(),
    };
    for instruction in instructions {
        collect_access_instruction_vote_hash_refs(&instruction.data, vote_hash_block_ids);
    }
}

fn collect_access_instruction_vote_hash_refs(
    data: &ArchiveV2HotInstructionData,
    vote_hash_block_ids: &mut Vec<u32>,
) {
    match data {
        ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(update) => {
            collect_access_vote_hash_ref(update.hash, vote_hash_block_ids);
        }
        ArchiveV2HotInstructionData::VoteCompactUpdateVoteStateSwitch { update, .. } => {
            collect_access_vote_hash_ref(update.hash, vote_hash_block_ids);
        }
        ArchiveV2HotInstructionData::VoteTowerSync(tower) => {
            collect_access_vote_hash_ref(tower.update.hash, vote_hash_block_ids);
            collect_access_vote_hash_ref(tower.block_id_hash, vote_hash_block_ids);
        }
        ArchiveV2HotInstructionData::VoteTowerSyncSwitch { tower, .. } => {
            collect_access_vote_hash_ref(tower.update.hash, vote_hash_block_ids);
            collect_access_vote_hash_ref(tower.block_id_hash, vote_hash_block_ids);
        }
        ArchiveV2HotInstructionData::Raw(_)
        | ArchiveV2HotInstructionData::UnknownSystem(_)
        | ArchiveV2HotInstructionData::UnknownVote(_)
        | ArchiveV2HotInstructionData::ComputeBudget(_)
        | ArchiveV2HotInstructionData::System(_) => {}
    }
}

fn collect_access_vote_hash_ref(value: ArchiveV2VoteHashRef, vote_hash_block_ids: &mut Vec<u32>) {
    if let ArchiveV2VoteHashRef::Block(block_id) = value {
        vote_hash_block_ids.push(block_id);
    }
}

fn collect_access_metadata_refs(
    metadata: &CompactMetaV1,
    pubkey_ids: &mut Vec<u32>,
    include_rewards: bool,
) {
    collect_access_pubkeys(
        metadata
            .loaded_writable_addresses
            .iter()
            .chain(metadata.loaded_readonly_addresses.iter())
            .copied(),
        pubkey_ids,
    );
    for balance in metadata
        .pre_token_balances
        .iter()
        .chain(metadata.post_token_balances.iter())
    {
        if let Some(key) = balance.mint {
            collect_access_pubkey_id(key, pubkey_ids);
        }
        if let Some(key) = balance.owner {
            collect_access_pubkey_id(key, pubkey_ids);
        }
        if let Some(key) = balance.program_id {
            collect_access_pubkey_id(key, pubkey_ids);
        }
    }
    if include_rewards {
        for reward in &metadata.rewards {
            collect_access_pubkey_id(reward.pubkey, pubkey_ids);
        }
    }
    if let Some(return_data) = &metadata.return_data {
        collect_access_pubkey_id(return_data.program_id, pubkey_ids);
    }
    if let Some(logs) = &metadata.logs {
        collect_access_log_refs(logs, pubkey_ids);
    }
}

fn collect_access_pubkeys(keys: impl Iterator<Item = CompactPubkey>, pubkey_ids: &mut Vec<u32>) {
    for key in keys {
        collect_access_pubkey_id(key, pubkey_ids);
    }
}

fn collect_access_pubkey_id(key: CompactPubkey, pubkey_ids: &mut Vec<u32>) {
    if let CompactPubkey::Id(id) = key {
        pubkey_ids.push(id);
    }
}

fn collect_access_log_refs(logs: &CompactLogStream, pubkey_ids: &mut Vec<u32>) {
    for event in &logs.events {
        match event {
            LogEvent::LoaderUpgradedProgram { program }
            | LogEvent::BpfInvoke { program }
            | LogEvent::Consumed { program, .. }
            | LogEvent::Success { program }
            | LogEvent::BpfSuccess { program }
            | LogEvent::Failure { program, .. }
            | LogEvent::BpfFailure { program, .. }
            | LogEvent::FailureCustomProgramError { program, .. }
            | LogEvent::BpfFailureCustomProgramError { program, .. }
            | LogEvent::FailureInvalidAccountData { program }
            | LogEvent::BpfFailureInvalidAccountData { program }
            | LogEvent::FailureInvalidProgramArgument { program }
            | LogEvent::BpfFailureInvalidProgramArgument { program }
            | LogEvent::Return { program, .. }
            | LogEvent::Invoke { program, .. } => collect_access_pubkey_id(*program, pubkey_ids),
            LogEvent::LoaderFinalizedAccount { account }
            | LogEvent::RuntimeWritablePrivilegeEscalated { account }
            | LogEvent::RuntimeSignerPrivilegeEscalated { account }
            | LogEvent::RuntimeAccountOwnerBalanceVerificationFailed { account } => {
                collect_access_pubkey_id(*account, pubkey_ids)
            }
            LogEvent::ProgramIdLog { program, log } => {
                collect_access_pubkey_id(*program, pubkey_ids);
                collect_access_program_log_refs(log, pubkey_ids);
            }
            LogEvent::ProgramLog(log) | LogEvent::ProgramPlainLog(log) => {
                collect_access_program_log_refs(log, pubkey_ids);
            }
            LogEvent::ProgramNotDeployed { program } | LogEvent::ProgramNotCached { program } => {
                if let Some(program) = program {
                    collect_access_pubkey_id(*program, pubkey_ids);
                }
            }
            LogEvent::System(log) => collect_access_system_log_refs(log, pubkey_ids),
            LogEvent::LogTruncated
            | LogEvent::StakeMergingAccounts
            | LogEvent::ProgramLogError { .. }
            | LogEvent::ProgramAccountNotWritable
            | LogEvent::ProgramIdMismatch
            | LogEvent::ProgramNotUpgradeable
            | LogEvent::ProgramAndProgramDataAccountMismatch
            | LogEvent::ProgramWasExtendedInThisBlockAlready
            | LogEvent::BpfConsumed { .. }
            | LogEvent::FailedToComplete { .. }
            | LogEvent::CustomProgramError { .. }
            | LogEvent::Data { .. }
            | LogEvent::Consumption { .. }
            | LogEvent::CbRequestUnits { .. }
            | LogEvent::UnknownProgram { .. }
            | LogEvent::UnknownAccount { .. }
            | LogEvent::VerifyEd25519
            | LogEvent::VerifySecp256k1
            | LogEvent::CloseContextState
            | LogEvent::Plain { .. }
            | LogEvent::Unparsed { .. } => {}
        }
    }
}

fn collect_access_program_log_refs(log: &ProgramLog, pubkey_ids: &mut Vec<u32>) {
    if let ProgramLog::Token2022(
        Token2022Log::ErrorHarvestingFrom { account_key, .. }
        | Token2022Log::ErrorHarvestingFrom2 { account_key, .. }
        | Token2022Log::ErrorHarvestingFrom3 { account_key, .. }
        | Token2022Log::ErrorHarvestingFrom4 { account_key, .. },
    ) = log
    {
        collect_access_pubkey_id(*account_key, pubkey_ids);
    }
}

fn collect_access_system_log_refs(log: &SystemProgramLog, pubkey_ids: &mut Vec<u32>) {
    match log {
        SystemProgramLog::CreateAddressMismatch {
            provided_addr,
            derived_addr,
        }
        | SystemProgramLog::TransferFromAddressMismatch {
            provided_addr,
            derived_addr,
        } => {
            collect_access_pubkey_id(*provided_addr, pubkey_ids);
            collect_access_pubkey_or_string_ref(*derived_addr, pubkey_ids);
        }
        SystemProgramLog::CreateAccountAlreadyInUse { addr }
        | SystemProgramLog::AllocateAlreadyInUse { addr }
        | SystemProgramLog::AllocateToMustSign { addr }
        | SystemProgramLog::AllocateAccountAlreadyInUse { addr }
        | SystemProgramLog::AssignAccountMustSign { addr }
        | SystemProgramLog::CreateAccountAccountAlreadyInUse { addr } => {
            collect_access_system_address_refs(*addr, pubkey_ids);
        }
        SystemProgramLog::TransferFromMustSign { from } => {
            collect_access_pubkey_id(*from, pubkey_ids);
        }
        SystemProgramLog::NonceAccountMustBeWriteable { account, .. }
        | SystemProgramLog::NonceAccountMustBeSigner { account, .. }
        | SystemProgramLog::NonceAccountMustSign { account, .. }
        | SystemProgramLog::NonceAccountStateInvalid { account, .. } => {
            collect_access_pubkey_or_string_ref(*account, pubkey_ids);
        }
        SystemProgramLog::Instruction(_)
        | SystemProgramLog::AllocateRequestedTooLarge { .. }
        | SystemProgramLog::CreateAccountDataSizeLimitedInInnerInstructions { .. }
        | SystemProgramLog::TransferFromMustNotCarryData
        | SystemProgramLog::TransferInsufficient { .. }
        | SystemProgramLog::AdvanceNonceRecentBlockhashesEmpty
        | SystemProgramLog::InitializeNonceRecentBlockhashesEmpty
        | SystemProgramLog::AuthorizeNonceAccount { .. }
        | SystemProgramLog::NonceInsufficientLamports { .. }
        | SystemProgramLog::NonceCanOnlyAdvanceOncePerSlot { .. } => {}
    }
}

fn collect_access_system_address_refs(address: SystemAddress, pubkey_ids: &mut Vec<u32>) {
    match address {
        SystemAddress::Pubkey(pubkey) => collect_access_pubkey_or_string_ref(pubkey, pubkey_ids),
        SystemAddress::Debug { address, base } => {
            collect_access_pubkey_or_string_ref(address, pubkey_ids);
            if let Some(base) = base {
                collect_access_pubkey_or_string_ref(base, pubkey_ids);
            }
        }
    }
}

fn collect_access_pubkey_or_string_ref(value: PubkeyOrString, pubkey_ids: &mut Vec<u32>) {
    if let PubkeyOrString::Pubkey(pubkey) = value {
        collect_access_pubkey_id(pubkey, pubkey_ids);
    }
}

fn collect_access_recent_blockhash_id(
    value: &OwnedCompactRecentBlockhash,
    blockhash_ids: &mut Vec<i32>,
) {
    if let OwnedCompactRecentBlockhash::Id(id) = value {
        collect_access_blockhash_id(*id, blockhash_ids);
    }
}

fn collect_access_blockhash_id(id: i32, blockhash_ids: &mut Vec<i32>) {
    blockhash_ids.push(id);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: u32, slot: u64) -> ArchiveV2HotBlockIndexRow {
        ArchiveV2HotBlockIndexRow {
            block_id: id,
            slot,
            compressed_offset: u64::from(id) * 100,
            compressed_len: 100,
            uncompressed_len: 200,
            tx_count: 1,
            first_tx_ordinal: u64::from(id),
            first_signature_ordinal: u64::from(id),
            signature_count: 1,
        }
    }

    fn row_bytes(row: &ArchiveV2HotBlockIndexRow) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(row.block_id.to_le_bytes());
        bytes.extend(row.slot.to_le_bytes());
        bytes.extend(row.compressed_offset.to_le_bytes());
        bytes.extend(row.compressed_len.to_le_bytes());
        bytes.extend(row.uncompressed_len.to_le_bytes());
        bytes.extend(row.tx_count.to_le_bytes());
        bytes.extend(row.first_tx_ordinal.to_le_bytes());
        bytes.extend(row.first_signature_ordinal.to_le_bytes());
        bytes.extend(row.signature_count.to_le_bytes());
        bytes
    }

    #[test]
    fn index_header_checks_exact_object_length_and_frame_mode() {
        let mut bytes = vec![0; ARCHIVE_V2_HOT_INDEX_HEADER_LEN];
        bytes[..8].copy_from_slice(ARCHIVE_V2_HOT_INDEX_MAGIC);
        bytes[8..10].copy_from_slice(&ARCHIVE_V2_HOT_INDEX_VERSION.to_le_bytes());
        bytes[12..20].copy_from_slice(&2u64.to_le_bytes());
        bytes[20..28].copy_from_slice(&200u64.to_le_bytes());
        let size = (ARCHIVE_V2_HOT_INDEX_HEADER_LEN + 2 * ARCHIVE_V2_HOT_INDEX_ROW_LEN) as u64;
        assert_eq!(parse_index_header(&bytes, size).unwrap().rows, 2);
        assert!(parse_index_header(&bytes, size - 1).is_err());
        bytes[32] = 1;
        assert!(parse_index_header(&bytes, size).is_err());

        // Canonical V3 index header (version 2) accepts level 3, 6, or -1 and flags = 0.
        let mut v3 = vec![0; ARCHIVE_V2_HOT_INDEX_HEADER_LEN];
        v3[..8].copy_from_slice(ARCHIVE_V2_HOT_INDEX_MAGIC);
        v3[8..10].copy_from_slice(&ARCHIVE_V3_HOT_INDEX_VERSION.to_le_bytes());
        v3[12..20].copy_from_slice(&2u64.to_le_bytes());
        v3[28..32].copy_from_slice(&blockzilla_archive_v2::ARCHIVE_V3_ZSTD_LEVEL.to_le_bytes());
        let parsed_v3 = parse_index_header(&v3, size).unwrap();
        assert_eq!(parsed_v3.rows, 2);
        assert!(parsed_v3.canonical_v3);
        v3[28..32].copy_from_slice(
            &blockzilla_archive_v2::ARCHIVE_V3_ZSTD_LEVEL_HIGH_DENSITY.to_le_bytes(),
        );
        assert!(parse_index_header(&v3, size).unwrap().canonical_v3);
        v3[28..32].copy_from_slice(&1i32.to_le_bytes());
        assert!(parse_index_header(&v3, size).is_err());
        v3[28..32].copy_from_slice(&blockzilla_archive_v2::ARCHIVE_V3_ZSTD_LEVEL.to_le_bytes());
        v3[32] = 1;
        assert!(parse_index_header(&v3, size).is_err());
    }

    #[test]
    fn sparse_page_accepts_skipped_slots_and_checks_offsets_and_ordinals() {
        let mut bytes = row_bytes(&row(0, 432_000));
        bytes.extend(row_bytes(&row(1, 432_002)));
        let rows = parse_index_page(&bytes, 1, 0, 200).unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.binary_search_by_key(&432_001, |row| row.slot).is_err());
        assert!(parse_index_page(&bytes, 1, 1, 200).is_err());
        assert!(parse_index_page(&bytes, 1, 0, 199).is_err());
        bytes[ARCHIVE_V2_HOT_INDEX_ROW_LEN + 12] = 101;
        assert!(parse_index_page(&bytes, 1, 0, 201).is_err());
    }

    #[test]
    fn request_budget_is_shared_across_registry_kinds() {
        let budget = RegistryBudget::default();
        budget
            .reserve(MAX_REGISTRY_REQUEST_BYTES - 4 * 1024 * 1024)
            .unwrap();
        budget.reserve(4 * 1024 * 1024).unwrap();
        assert!(budget.reserve(1).is_err());
        assert_eq!(budget.bytes.get(), MAX_REGISTRY_REQUEST_BYTES);
    }

    #[test]
    fn sparse_hash_ordinal_binds_legacy_and_boundary_prefixed_registries() {
        validate_hash_ordinal(0, 0, 2, 64, false).unwrap();
        validate_hash_ordinal(1, 1, 2, 64, false).unwrap();
        validate_hash_ordinal(1, 0, 2, 96, false).unwrap();
        validate_hash_ordinal(2, 1, 2, 96, false).unwrap();
        assert!(validate_hash_ordinal(0, 0, 2, 96, false).is_err());
        assert!(validate_hash_ordinal(1, 0, 2, 64, false).is_err());
        assert!(validate_hash_ordinal(1, 0, 2, 128, false).is_err());
        assert!(validate_hash_ordinal(1, 0, 2, 95, false).is_err());
        assert!(validate_hash_ordinal(2, 2, 2, 96, false).is_err());
        // Canonical V3 requires boundary-prefixed (blocks + 1) * 32.
        validate_hash_ordinal(1, 0, 2, 96, true).unwrap();
        assert!(validate_hash_ordinal(0, 0, 2, 64, true).is_err());
    }

    #[test]
    fn registry_pages_have_stable_keys_and_only_missing_neighbors_are_coalesced() {
        let pages = plan_registry_pages::<32>(&[2048, 4096, 10_240], 20_000).unwrap();
        assert_eq!(
            pages
                .iter()
                .map(|page| (page.first, page.count))
                .collect::<Vec<_>>(),
            vec![(2048, 2048), (4096, 2048), (10_240, 2048)]
        );
        let single = plan_registry_pages::<32>(&[4097], 20_000).unwrap();
        assert_eq!(
            (single[0].first, single[0].count),
            (pages[1].first, pages[1].count)
        );
        let ranges = coalesce_registry_pages::<32>(pages);
        assert_eq!(ranges.len(), 2);
        assert_eq!(
            (ranges[0].first, ranges[0].count, ranges[0].pages.len()),
            (2048, 4096, 2)
        );
        let all = plan_registry_pages::<32>(&[0, 2048, 4096, 6144, 8192], 20_000).unwrap();
        let ranges = coalesce_registry_pages::<32>(all);
        assert_eq!(ranges[0].count as usize * 32, MAX_REGISTRY_RANGE_BYTES);
        assert_eq!(ranges.len(), 2);
        assert!(plan_registry_pages::<32>(&[20_000], 20_000).is_err());
    }

    #[test]
    fn adaptive_registry_pages_admit_wide_ids_without_losing_references() {
        let ids = (0..1024).map(|id| id * 2048).collect::<Vec<_>>();
        let records = ids.last().unwrap() + 2048;
        let (pages, bytes) = plan_adaptive_registry_pages::<32>(&ids, records).unwrap();
        assert_eq!(bytes, MAX_REGISTRY_FAMILY_BYTES);
        assert_eq!(pages.len(), ids.len());
        // 64 KiB and 16 KiB pages exceed the family limit; 4 KiB fits.
        assert!(pages.iter().all(|page| page.count == 128));
        assert_eq!(
            pages
                .iter()
                .flat_map(|page| page.ids.iter().copied())
                .collect::<Vec<_>>(),
            ids
        );
        let same_page = plan_registry_pages_with_size::<32>(&[2049], records, 4096).unwrap();
        assert_eq!(
            (same_page[0].first, same_page[0].count),
            (pages[1].first, pages[1].count)
        );
    }

    #[test]
    fn adaptive_registry_pages_keep_the_largest_geometry_when_dense() {
        let ids = (0..65_536).collect::<Vec<_>>();
        let (pages, bytes) = plan_adaptive_registry_pages::<32>(&ids, 1_000_000).unwrap();
        assert_eq!(bytes, 2 * 1024 * 1024);
        assert_eq!(pages.len(), 32);
        assert!(
            pages
                .iter()
                .all(|page| page.count == (REGISTRY_PAGE_BYTES / 32) as u64)
        );
        assert_eq!(
            pages
                .iter()
                .flat_map(|page| page.ids.iter().copied())
                .collect::<Vec<_>>(),
            ids
        );
    }

    #[test]
    fn adaptive_registry_pages_respect_vote_record_width_and_coalesced_bounds() {
        let ids = (0..4096).map(|id| id * 1024).collect::<Vec<_>>();
        let records = ids.last().unwrap() + 1024;
        let (pages, bytes) = plan_adaptive_registry_pages::<65>(&ids, records).unwrap();
        // 4 KiB would exceed the limit; 1 KiB contains fifteen 65-byte records.
        assert!(pages.iter().all(|page| page.count == 15));
        assert_eq!(bytes, 4096 * 15 * 65);
        assert!(bytes <= MAX_REGISTRY_FAMILY_BYTES);
        assert_eq!(
            pages
                .iter()
                .flat_map(|page| page.ids.iter().copied())
                .collect::<Vec<_>>(),
            ids
        );
        assert!(
            coalesce_registry_pages::<65>(pages)
                .iter()
                .all(|range| range.count as usize * 65 <= MAX_REGISTRY_RANGE_BYTES)
        );
    }

    #[test]
    fn adaptive_registry_pages_reject_required_records_above_family_quota() {
        let ids = (0..65_536).collect::<Vec<_>>();
        let error = plan_adaptive_registry_pages::<65>(&ids, 65_536)
            .err()
            .unwrap();
        assert!(error.contains("4 MiB family limit"));
        assert!(plan_adaptive_registry_pages::<32>(&[10], 10).is_err());
        assert!(plan_adaptive_registry_pages::<0>(&[], 10).is_err());
    }

    #[test]
    fn registry_concurrency_limit_is_shared_and_releases_cancelled_reads() {
        use std::{
            future::Future,
            task::{Context, Poll},
        };
        let budget = RegistryBudget::default();
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);
        let mut permits = Vec::new();
        for _ in 0..REGISTRY_CONCURRENCY {
            let mut future = Box::pin(budget.acquire());
            let Poll::Ready(permit) = future.as_mut().poll(&mut context) else {
                panic!("available permit was blocked");
            };
            permits.push(permit);
        }
        let mut waiting = Box::pin(budget.acquire());
        assert!(waiting.as_mut().poll(&mut context).is_pending());
        permits.pop();
        assert!(waiting.as_mut().poll(&mut context).is_ready());
    }

    #[test]
    fn tail_accepts_exact_schemas_and_rejects_ambiguous_or_wrong_epoch_rows() {
        let mut current = vec![7; 32];
        current.extend(431_999u64.to_le_bytes());
        assert_eq!(
            parse_tail(&current, 1, false).unwrap(),
            vec![([7; 32], Some(431_999))]
        );
        assert_eq!(
            parse_tail(&[8; 32], 1, false).unwrap(),
            vec![([8; 32], None)]
        );
        assert!(parse_tail(&current, 0, false).is_err());
        current[32..40].copy_from_slice(&432_000u64.to_le_bytes());
        assert!(parse_tail(&current, 1, false).is_err());
        let mut ambiguous = Vec::new();
        for slot in 431_996u64..432_000 {
            ambiguous.extend([9; 32]);
            ambiguous.extend(slot.to_le_bytes());
        }
        assert!(
            parse_tail(&ambiguous, 1, false)
                .unwrap_err()
                .contains("ambiguous")
        );

        let v3_tail = blockzilla_archive_v2::encode_prev_blockhash_tail_v3(
            1,
            &[blockzilla_archive_v2::ArchiveV3PrevBlockhashTailEntry {
                hash: [5; 32],
                slot: 431_999,
            }],
            SLOTS_PER_EPOCH,
        )
        .unwrap();
        assert_eq!(
            parse_tail(&v3_tail, 1, true).unwrap(),
            vec![([5; 32], Some(431_999))]
        );
        assert!(parse_tail(&ambiguous, 1, true).is_err());
    }

    #[test]
    fn block_validation_checks_index_signature_count_and_transaction_regions() {
        let index = row(0, 432_000);
        let mut block = ArchiveV2HotBlockBlob {
            consensus_block_id: None,
            block_markers: Vec::new(),
            header: blockzilla_archive_v2::ArchiveV2HotBlockHeader {
                slot: 432_000,
                parent_slot: 431_999,
                blockhash_id: 1,
                previous_blockhash_id: 0,
                block_time: None,
                block_height: None,
                rewards: None,
            },
            tx_count: 1,
            tx_rows: vec![ArchiveV2HotTxRow {
                signature_count: 1,
                ..Default::default()
            }],
            message_bytes: Vec::new(),
            metadata_bytes: Vec::new(),
        };
        validate_block(&block, &index, false).unwrap();
        validate_block(&block, &index, true).unwrap();
        block.tx_rows[0].flags = ARCHIVE_V2_TX_FLAG_HAS_METADATA
            | blockzilla_archive_v2::ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED;
        validate_block(&block, &index, true).unwrap();
        block.tx_rows[0].flags = blockzilla_archive_v2::ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED;
        assert!(validate_block(&block, &index, true).is_err());
        block.tx_rows[0].flags =
            ARCHIVE_V2_TX_FLAG_HAS_METADATA | ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK;
        assert!(validate_block(&block, &index, true).is_err());
        block.tx_rows[0].flags = ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK;
        assert!(validate_block(&block, &index, true).is_err());
        block.tx_rows[0].flags = 0;
        block.tx_rows[0].signature_count = 2;
        assert!(validate_block(&block, &index, false).is_err());
        block.tx_rows[0].signature_count = 1;
        block.tx_rows[0].message_len = 1;
        assert!(validate_block(&block, &index, false).is_err());
    }

    #[test]
    fn sparse_genesis_has_an_explicit_zero_parent_without_a_previous_epoch() {
        let index = row(0, 0);
        let mut block = ArchiveV2HotBlockBlob {
            consensus_block_id: None,
            block_markers: Vec::new(),
            header: blockzilla_archive_v2::ArchiveV2HotBlockHeader {
                slot: 0,
                parent_slot: 0,
                blockhash_id: 0,
                previous_blockhash_id: 0,
                block_time: None,
                block_height: None,
                rewards: None,
            },
            tx_count: 1,
            tx_rows: vec![ArchiveV2HotTxRow {
                signature_count: 1,
                ..Default::default()
            }],
            message_bytes: Vec::new(),
            metadata_bytes: Vec::new(),
        };
        validate_block(&block, &index, false).unwrap();
        block.header.parent_slot = 1;
        assert!(validate_block(&block, &index, false).is_err());
        block.header.parent_slot = 0;
        block.header.previous_blockhash_id = 1;
        assert!(validate_block(&block, &index, false).is_err());
    }

    #[test]
    fn historical_full_bundle_normalizes_exact_records_and_repairs_region_offsets() {
        // Real source records also checked by the native reader and schema codec.
        let hex = "0002010206121813150e0d00c0e60c02040202000209ccf1736d29ad6e301871d2d5a34e01709272ebdc60b9b855a31b7c3036fae9360131c80106a1d8179137542a983437bdfe2a7ab2557f535c8a78722b68a49dc0000000000503030201000c030000000080c6a47e8d0300";
        let message = hex
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect::<Vec<_>>();
        let metadata = vec![
            0x01, 0x0d, 0x08, 0x00, 0x00, 0x00, 0x00, 0x19, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x90, 0x4e, 0x03, 0xcc, 0xef, 0xf0, 0xf2, 0x32, 0x80, 0xf6, 0xed, 0xdf, 0x09,
            0x01, 0x03, 0xbc, 0xa1, 0xf0, 0xf2, 0x32, 0x80, 0xf6, 0xed, 0xdf, 0x09, 0x01, 0x01,
            0x00, 0x01, 0x02, 0x0e, 0x03, 0x01, 0x16, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xb4, 0x10, 0x01, 0xe4, 0x1a,
        ];
        let mut block = ArchiveV2HotBlockBlob {
            consensus_block_id: None,
            block_markers: Vec::new(),
            header: blockzilla_archive_v2::ArchiveV2HotBlockHeader {
                slot: 432_000,
                parent_slot: 431_999,
                blockhash_id: 1,
                previous_blockhash_id: 0,
                block_time: None,
                block_height: None,
                rewards: None,
            },
            tx_count: 2,
            tx_rows: Vec::new(),
            message_bytes: vec![0xff],
            metadata_bytes: vec![0xee],
        };
        for tx_index in 0..2 {
            block.tx_rows.push(ArchiveV2HotTxRow {
                tx_index,
                flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA,
                message_offset: block.message_bytes.len() as u32,
                message_len: message.len() as u32,
                metadata_offset: block.metadata_bytes.len() as u32,
                metadata_len: metadata.len() as u32,
                signature_count: 2,
                reserved: [0; 3],
            });
            block.message_bytes.extend(&message);
            block.message_bytes.push(0xff);
            block.metadata_bytes.extend(&metadata);
            block.metadata_bytes.push(0xee);
        }
        let bytes =
            normalize_historical_hot_block(block, (MessageSchema::May24, MetadataSchema::Legacy))
                .unwrap();
        let normalized: ArchiveV2HotBlockBlob =
            wincode::config::deserialize_exact(&bytes, wincode_leb128_config()).unwrap();
        assert_eq!(normalized.tx_rows[0].message_offset, 0);
        assert_eq!(normalized.tx_rows[0].metadata_offset, 0);
        assert_eq!(
            normalized.tx_rows[1].message_offset,
            normalized.tx_rows[0].message_len
        );
        assert_eq!(
            normalized.tx_rows[1].metadata_offset,
            normalized.tx_rows[0].metadata_len
        );
        assert_eq!(normalized.tx_rows[1].signature_count, 2);
        for row in &normalized.tx_rows {
            let ArchiveV2HotMessagePayload::Legacy(message) =
                decode_message_bytes(&normalized.message_bytes, row, MessageSchema::Current)
                    .unwrap()
            else {
                panic!("expected legacy message");
            };
            assert!(
                matches!(&message.instructions[0].data, ArchiveV2HotInstructionData::System(blockzilla_archive_v2::ArchiveV2SystemInstructionData::AllocateWithSeed { space: 200, seed, .. }) if seed == "1")
            );
            let meta =
                decode_metadata_bytes(&normalized.metadata_bytes, row, MetadataSchema::Current)
                    .unwrap()
                    .unwrap();
            assert_eq!(meta.fee, 10_000);
            assert!(matches!(
                meta.err,
                Some(StoredTransactionError::InstructionError(
                    0,
                    InstructionError::Custom(0)
                ))
            ));
            assert_eq!(meta.compute_units_consumed, Some(2_100));
        }
    }

    #[test]
    fn single_pass_bundle_matches_wincode_bundle_byte_for_byte() {
        let hot = vec![1u8, 2, 3, 4, 5, 6, 7, 8, 9];
        let access_blob = ArchiveV2BlockAccessBlob {
            version: WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
            flags: 3,
            blockhash: [0x11; 32],
            previous_blockhash: [0x22; 32],
            signature_counts: vec![1, 2],
            signatures: vec![0xaa; 192],
            pubkeys: vec![ArchiveV2BlockAccessPubkey {
                id: 7,
                pubkey: [0x33; 32],
            }],
            blockhashes: vec![ArchiveV2BlockAccessBlockhash {
                id: 9,
                blockhash: [0x44; 32],
            }],
            vote_hashes: vec![ArchiveV2BlockAccessVoteHash {
                block_id: 12,
                bank_hash: Some([0x55; 32]),
                block_id_hash: Some([0x66; 32]),
            }],
        };
        let access_bytes =
            wincode::config::serialize(&access_blob, wincode_leb128_config()).unwrap();
        let full_access = FullAccessData::from(access_blob);

        for (encoding, with_access) in [
            (BlockzillaGetBlockBlobEncoding::ZstdWincode, true),
            (BlockzillaGetBlockBlobEncoding::Wincode, true),
            (BlockzillaGetBlockBlobEncoding::ZstdWincode, false),
            (BlockzillaGetBlockBlobEncoding::V3StoredFrames, true),
            (BlockzillaGetBlockBlobEncoding::V3StoredFrames, false),
        ] {
            let expected = wincode::config::serialize(
                &BlockzillaGetBlockBundleV1 {
                    version: WINCODE_BLOCKZILLA_GET_BLOCK_BUNDLE_VERSION,
                    slot: 438_782_541,
                    hot_block_encoding: encoding,
                    hot_block: hot.clone(),
                    block_access_encoding: BlockzillaGetBlockBlobEncoding::Wincode,
                    block_access: with_access.then(|| access_bytes.clone()),
                },
                wincode_leb128_config(),
            )
            .unwrap();
            let actual = encode_bundle_single_pass(
                438_782_541,
                encoding,
                &hot,
                with_access.then_some(&full_access),
            )
            .unwrap();
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn gap_bridging_coalesces_dense_scatter_and_skips_tiny_edge_cache() {
        let mut ids = Vec::with_capacity(2_000);
        // 1,600 clustered recent accounts with <= 256-record (8 KiB) gaps,
        // plus 400 scattered historical accounts forcing 1 KiB page geometry.
        for i in 0..1_600u64 {
            ids.push(50_000_000 + i * 160);
        }
        for i in 0..400u64 {
            ids.push(i * 100_000);
        }
        ids.sort_unstable();
        ids.dedup();
        let records = 120_000_000u64;

        let (page_bytes, page_count, edge_probes_before, ranges_before, _) =
            bench_plan_registry_ranges::<32>(&ids, records, false).unwrap();
        let (_, _, edge_probes_after, ranges_after, bytes_after) =
            bench_plan_registry_ranges::<32>(&ids, records, true).unwrap();

        assert!(page_bytes < MIN_EDGE_CACHE_PAGE_BYTES);
        assert_eq!(edge_probes_before, 0);
        assert_eq!(edge_probes_after, 0);
        assert!(ranges_before > 1_500, "ranges_before={ranges_before}");
        assert!(
            ranges_after < page_count / 3,
            "ranges_after={ranges_after} page_count={page_count}"
        );
        assert!(bytes_after <= MAX_REGISTRY_REQUEST_BYTES);

        // S3 smallest-gap-first coalescing spends remaining budget on the
        // cheapest gaps first, cutting HTTP/1.1 GET count dramatically further.
        let (_, _, s3_probes, s3_ranges, s3_bytes) =
            bench_plan_registry_ranges_s3::<32>(&ids, records).unwrap();
        assert_eq!(s3_probes, 0);
        assert!(
            s3_ranges < ranges_after,
            "s3_ranges={s3_ranges} ranges_after={ranges_after}"
        );
        assert!(s3_bytes <= S3_MAX_REGISTRY_COALESCE_BUDGET_BYTES);
    }

    #[test]
    fn smallest_gap_first_prefers_cheaper_later_gaps_under_tight_budget() {
        // Pages: [0..10], [50..60] (gap 40 records = 1280B), [62..72] (gap 2 records = 64B),
        // [75..85] (gap 3 records = 96B). Under a 500-byte extra budget, left-to-right
        // cannot merge the 1280B gap first, while smallest-gap-first merges the 64B and
        // 96B gaps into a single [50..85] range and preserves exact page order.
        let pages = vec![
            RegistryPage {
                first: 0,
                count: 10,
                ids: vec![0],
            },
            RegistryPage {
                first: 50,
                count: 10,
                ids: vec![50],
            },
            RegistryPage {
                first: 62,
                count: 10,
                ids: vec![62],
            },
            RegistryPage {
                first: 75,
                count: 10,
                ids: vec![75],
            },
        ];
        let budget = RegistryBudget::default();
        budget.reserve(40 * 32).unwrap();
        let ranges = coalesce_registry_pages_smallest_gap_first::<32>(
            pages,
            &budget,
            2048,
            64 * 1024,
            40 * 32 + 500,
        );
        assert_eq!(ranges.len(), 2);
        assert_eq!((ranges[0].first, ranges[0].count), (0, 10));
        assert_eq!((ranges[1].first, ranges[1].count), (50, 35));
        assert_eq!(
            ranges[1].pages.iter().map(|p| p.first).collect::<Vec<_>>(),
            vec![50, 62, 75]
        );
    }

    #[test]
    fn prereserved_mandatory_bytes_prevent_coalescing_from_starving_other_families() {
        // Simulate keys coalescing consuming the entire optional slack up to
        // S3_MAX_REGISTRY_COALESCE_BUDGET_BYTES after mandatory bytes for keys,
        // hashes, and votes were pre-reserved.
        let key_ids: Vec<u64> = (0..100).map(|i| i * 20_000).collect();
        let vote_ids: Vec<u64> = vec![10, 50_000, 120_000];
        let hash_ids: Vec<u64> = vec![100, 101];
        let mandatory = key_ids.len() * 32 + vote_ids.len() * 65 + hash_ids.len() * 32;
        let budget = RegistryBudget::default();
        budget.reserve(mandatory).unwrap();

        // Exhaust all optional slack via key coalescing.
        let slack = S3_MAX_REGISTRY_COALESCE_BUDGET_BYTES - budget.bytes.get();
        assert!(budget.try_reserve_up_to(slack, S3_MAX_REGISTRY_COALESCE_BUDGET_BYTES));
        assert_eq!(budget.bytes.get(), S3_MAX_REGISTRY_COALESCE_BUDGET_BYTES);

        // Concurrent votes family still fits cleanly via exact-ID DP with 0 slack.
        let min_vote_bytes = vote_ids.len() * 65;
        let remaining_slack =
            S3_MAX_REGISTRY_COALESCE_BUDGET_BYTES.saturating_sub(budget.bytes.get());
        let mut cfg = crate::range_resolver::RangePlanConfig::S3_HTTP_RANGE;
        cfg.max_total_bytes = cfg
            .max_total_bytes
            .min(min_vote_bytes.saturating_add(remaining_slack));
        let planned = crate::range_resolver::plan_ranges::<65>(&vote_ids, 200_000, cfg).unwrap();
        let total = crate::range_resolver::total_planned_bytes::<65>(&planned).unwrap();
        assert_eq!(total, min_vote_bytes);
    }

    #[test]
    fn epoch_boundary_large_reward_pubkey_table_plans_within_limits() {
        // Epoch-0 staking-reward blocks (e.g. slot 180144000) can reference
        // 500k+ contiguous pubkey IDs at the start of the epoch registry.
        let ids: Vec<u64> = (0..500_000u64).collect();
        let planned = crate::range_resolver::plan_ranges::<32>(
            &ids,
            1_000_000,
            crate::range_resolver::RangePlanConfig::S3_HTTP_RANGE,
        )
        .unwrap();
        assert_eq!(
            crate::range_resolver::total_planned_bytes::<32>(&planned).unwrap(),
            500_000 * 32
        );
        assert_eq!(planned.len(), 4); // 16 MiB / 4 MiB max S3 range
    }

    #[test]
    fn parse_index_page_does_not_reject_sibling_rows_when_one_row_exceeds_worker_bounds() {
        let mut page = Vec::new();
        let mut huge_row = row(0, 180_144_000);
        huge_row.compressed_len = 1_000;
        huge_row.uncompressed_len = (MAX_UNCOMPRESSED_BLOCK_BYTES + 1) as u32;
        let mut normal_row = row(1, 180_144_001);
        normal_row.compressed_offset = 1_000;
        normal_row.compressed_len = 500;
        normal_row.uncompressed_len = 2_000;
        normal_row.first_tx_ordinal = huge_row.tx_count as u64;
        normal_row.first_signature_ordinal = huge_row.signature_count as u64;

        for r in [huge_row, normal_row] {
            page.extend(r.block_id.to_le_bytes());
            page.extend(r.slot.to_le_bytes());
            page.extend(r.compressed_offset.to_le_bytes());
            page.extend(r.compressed_len.to_le_bytes());
            page.extend(r.uncompressed_len.to_le_bytes());
            page.extend(r.tx_count.to_le_bytes());
            page.extend(r.first_tx_ordinal.to_le_bytes());
            page.extend(r.first_signature_ordinal.to_le_bytes());
            page.extend(r.signature_count.to_le_bytes());
        }

        let parsed = parse_index_page(&page, 417, 0, 10_000).unwrap();
        assert_eq!(parsed.len(), 2);
        assert!(validate_row_bounds(&parsed[0], 10_000).is_err());
        assert!(validate_row_bounds(&parsed[1], 10_000).is_ok());
    }

    #[test]
    fn scan_registry_prefix_finds_exact_1_based_id_and_rejects_missing() {
        let mut prefix = vec![0u8; 4 * 32];
        let mut k1 = [0u8; 32];
        k1[0] = 1;
        let mut k2 = [0u8; 32];
        k2[0] = 1;
        k2[31] = 2; // Same 8-byte head as k1, different tail!
        let mut k4 = [9u8; 32];
        k4[15] = 42;
        prefix[0..32].copy_from_slice(&k1);
        prefix[32..64].copy_from_slice(&k2);
        prefix[96..128].copy_from_slice(&k4);

        assert_eq!(scan_registry_prefix_for_pubkey(&prefix, &k1), Some(1));
        assert_eq!(scan_registry_prefix_for_pubkey(&prefix, &k2), Some(2));
        assert_eq!(scan_registry_prefix_for_pubkey(&prefix, &k4), Some(4));
        assert_eq!(scan_registry_prefix_for_pubkey(&prefix, &[7u8; 32]), None);
    }
}
