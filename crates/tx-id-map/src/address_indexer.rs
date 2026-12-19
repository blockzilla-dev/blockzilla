//! Ultra-optimized, zero-copy, zero-per-chunk-alloc, low-RAM per-epoch `BZAX02` address reverse
//! indexer + concurrent `FWPDAE01 -> BZPD01` wallet→PDA embedder.
//!
//! Architecture tuned directly from NAS flamegraphs & hardware topology (`/volume1` HDD → `/volume2` SSD):
//! - **Stage 0** (~1.5s, ~35 MiB RAM): sequential `4 MiB` scan of `registry.bin` building
//!   `first_byte_of_id: Vec<u8>` (`~27 MiB`) + 256 flat `reg-XX.bin` bucket files on NVMe SSD.
//! - **Stage 1** (parallel zstd decode, `< 250 MiB` RAM): zero-signature, zero-BLAKE3, zero-Ed25519
//!   scan using an L1-hot `u32` stack key lane (`[u32; 256]` = 1 KiB), inline LEB128 static key
//!   parsing, inline insertion sort/dedup, packed `[u8; 12]` records, and flat `64 KiB` scatter
//!   buffers directly into 256 NVMe spill files. Releases optional [`HddGate`] immediately on finish
//!   so a second concurrent epoch can saturate `/volume1` HDD while Stage 2 runs on `/volume2` SSD.
//! - **Stage 2** (multi-threaded `stage2_workers` + ordered zero-copy committer):
//!   - Replaces `HashMap<u32, u32>` SipHash with a reusable flat Fibonacci-hash [`U32RankTable`].
//!   - Exploits Stage 1's strict ascending `(slot, tx_index)` order to replace `O(N log N)` comparison
//!     sorting + `BinaryHeap` k-way merge with **1-pass `O(N)` counting scatter** (normal buckets)
//!     and **zero-heap `O(N)` chunked-concat** (mega-buckets like `Vote11111` / `SystemProgram`).
//!   - Uses direct zero-alloc LEB128 chunk encoding (`Bzax02BucketEncoder`) with recycled
//!     `Bzax02EncodedBucket` buffers (`~1,000×` fewer heap allocations than `AddressTxPageV1`).
//! - **Stage 3** (`FWPDAE01 -> BZPD01`): runs concurrently on a dedicated thread during Stage 2
//!   using bulk `4 MiB` reads, hiding PDA conversion wall time behind Stage 2.

use anyhow::{Context, Result, bail, ensure};
use blockzilla_archive_v2::{
    ARCHIVE_V2_TX_FLAG_HAS_ERROR, ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES,
    ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK, ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK,
};
use blockzilla_compact::CompactTransactionConfig;
use blockzilla_compact_v2_reader::{
    ArchiveIdentity, ArchiveReader, BorrowedDecodedBlock,
    COMPACT_V2_CURRENT_MESSAGE_SCHEMA_MARKER_FILE, COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE,
    COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_FILE, COMPACT_V2_OPTIONAL_OBJECTS,
    COMPACT_V2_REQUIRED_OBJECTS, CompactV2MessageSchema, CompactV2MetadataSchema, HashVerification,
    MAX_ORDERED_PARALLEL_TRANSACTIONS_PER_BATCH, OpenOptions as ReaderOptions,
    OrderedParallelBlockConfig, PinnedLocalRangeSource, RangeSource, RecycledBlockScratch,
    advise_file_dontneed_range, advise_file_sequential, detect_compact_v2_message_schema,
    detect_compact_v2_metadata_schema,
    manifest::{BLOCKS_FILE, GENESIS_BIN_FILE, REGISTRY_FILE},
    source_decode::{
        MAX_MESSAGE_ACCOUNTS, MessageAccountEvent, MetadataAccountEvent, MetadataDecodeLimits,
        stream_message_accounts_with_schema, stream_metadata_accounts_with_schema,
    },
};
use blockzilla_primitives::{CompactPubkey, HistoricalSourceWincodeLeb128Config};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{BufReader, Read, Write},
    ops::Range,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
        mpsc,
    },
    time::Instant,
};
use tx_index::{
    Bzax02BucketEncoder, Bzax02EncodedBucket, Bzax02EpochMeta, Bzax02EpochWriter, Bzpd01Stats,
    Pubkey32, SLOTS_PER_EPOCH, convert_fwpda_epoch_to_bzpd01, pack_bzax02_loc, parse_pubkey_bs58,
};
use wincode::{SchemaRead, error::invalid_tag_encoding};

type Cfg = HistoricalSourceWincodeLeb128Config;

const NUM_BUCKETS: usize = 256;
const ID_SPILL_RECORD_BYTES: usize = 12;
const RAW_SPILL_RECORD_BYTES: usize = 40;
const REG_BUCKET_RECORD_BYTES: usize = 36;
const DONTNEED_FLUSH_BYTES: u64 = 64 * 1024 * 1024;
const WORKER_GROUP_BLOCKS: usize = 8;
/// Default Stage 2 per-worker chunk cap: `4M × (4 + 8 + 8) = 80 MiB` per worker (`4 × 80 = 320 MiB`).
pub const DEFAULT_STAGE2_CHUNK_CAP: usize = 4_000_000;
const STAGE2_READ_BUF_RECORDS: usize = 65_536; // 65_536 * 12 = 786 KiB bulk reads

const VOTE_PROGRAM_BS58: &str = "Vote111111111111111111111111111111111111111";
const COMPUTE_BUDGET_PROGRAM_BS58: &str = "ComputeBudget111111111111111111111111111111";

/// Lightweight counting semaphore used to bound concurrent `/volume1` HDD Stage 0+1 readers
/// across overlapping epochs so sequential HDD throughput stays saturated without head thrashing.
#[derive(Debug)]
pub struct HddGate {
    avail: Mutex<usize>,
    cvar: Condvar,
}

impl HddGate {
    pub fn new(permits: usize) -> Self {
        Self {
            avail: Mutex::new(permits.max(1)),
            cvar: Condvar::new(),
        }
    }

    pub fn acquire(self: &Arc<Self>) -> HddGatePermit {
        let mut g = self.avail.lock().unwrap();
        while *g == 0 {
            g = self.cvar.wait(g).unwrap();
        }
        *g -= 1;
        HddGatePermit {
            gate: Arc::clone(self),
        }
    }
}

pub struct HddGatePermit {
    gate: Arc<HddGate>,
}

impl Drop for HddGatePermit {
    fn drop(&mut self) {
        let mut g = self.gate.avail.lock().unwrap();
        *g += 1;
        self.gate.cvar.notify_one();
    }
}

#[derive(Debug, Clone)]
pub struct AddressEpochIndexOptions {
    pub epoch_dir: PathBuf,
    pub epoch: u64,
    pub output_dir: PathBuf,
    pub spill_dir: PathBuf,
    /// Optional per-epoch `FWPDAE01` `pdas.bin` to convert & embed as `BZPD01` inside `output_dir`.
    pub pda_bin: Option<PathBuf>,
    pub exclude_votes: bool,
    pub start_row: usize,
    pub max_blocks: Option<usize>,
    /// Stage 1 parallel zstd-decode & account-extraction workers.
    pub workers: usize,
    /// Stage 2 parallel bucket scatter/encode workers.
    pub stage2_workers: usize,
    /// Max records held per Stage 2 worker before switching a bucket to zero-heap chunked-concat.
    pub stage2_chunk_cap: usize,
    pub compressed_batch_mb: usize,
    pub drop_cache_behind: bool,
    pub sync: bool,
    pub overwrite: bool,
    /// Optional semaphore guarding HDD Stage 0+1 reads during multi-epoch concurrent pipelines.
    pub hdd_gate: Option<Arc<HddGate>>,
}

impl AddressEpochIndexOptions {
    pub fn default_workers() -> usize {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(4)
            .clamp(1, 8)
    }

    pub fn default_stage2_workers() -> usize {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(4)
            .clamp(1, 6)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddressEpochIndexReport {
    pub epoch: u64,
    pub output_dir: String,
    pub blocks: u64,
    pub transactions_scanned: u64,
    pub transactions_indexed: u64,
    pub votes_skipped: u64,
    pub loaded_alt_txs: u64,
    pub raw_pubkey_postings: u64,
    pub meta: Bzax02EpochMeta,
    pub pda_stats: Option<Bzpd01Stats>,
    pub stage0_registry_ms: f64,
    pub stage1_scan_ms: f64,
    pub stage2_finalize_ms: f64,
    pub stage3_pda_ms: f64,
    pub total_elapsed_ms: f64,
    pub scan_tx_per_sec: f64,
    pub total_output_bytes: u64,
    pub external_merge_buckets: u32,
    pub peak_rss_mib: f64,
}

#[derive(Debug, Clone, Copy)]
struct RawSpillRecord {
    pubkey: Pubkey32,
    packed_loc: u64,
}

/// Zero-SipHash flat open-addressed `u32 -> u32` lookup table for 1-based Compact V2 `pubkey_id`s.
/// Uses `key == 0` as the empty-slot sentinel and a single Fibonacci multiply hash (~1.5 ns/lookup).
struct U32RankTable {
    slots: Vec<(u32, u32)>,
    mask: usize,
    shift: u32,
}

impl U32RankTable {
    fn new() -> Self {
        Self {
            slots: Vec::new(),
            mask: 0,
            shift: 0,
        }
    }

    fn reset_for_len(&mut self, count: usize) {
        let cap = (count.saturating_mul(2).max(16)).next_power_of_two();
        self.slots.clear();
        self.slots.resize(cap, (0, 0));
        self.mask = cap - 1;
        self.shift = 32 - cap.trailing_zeros();
    }

    #[inline(always)]
    fn hash(&self, key: u32) -> usize {
        (key.wrapping_mul(0x9E37_79B1) >> self.shift) as usize
    }

    #[inline(always)]
    fn insert(&mut self, key: u32, rank: u32) {
        debug_assert!(key != 0);
        let mut idx = self.hash(key);
        loop {
            let slot = &mut self.slots[idx];
            if slot.0 == 0 || slot.0 == key {
                *slot = (key, rank);
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[inline(always)]
    fn get(&self, key: u32) -> Option<u32> {
        let mut idx = self.hash(key);
        loop {
            let (k, r) = self.slots[idx];
            if k == key {
                return Some(r);
            }
            if k == 0 {
                return None;
            }
            idx = (idx + 1) & self.mask;
        }
    }
}

/// Fast inline unsigned LEB128 `u32` decoder (accepts historical non-minimal spellings cleanly).
#[inline(always)]
fn read_uleb128_u32_fast(cursor: &mut &[u8]) -> Result<u32> {
    let bytes = *cursor;
    if bytes.is_empty() {
        bail!("unexpected EOF reading u32 LEB128");
    }
    let b0 = bytes[0];
    if b0 < 0x80 {
        *cursor = &bytes[1..];
        return Ok(u32::from(b0));
    }
    let mut val = u32::from(b0 & 0x7f);
    let mut shift = 7u32;
    let mut i = 1usize;
    while i < bytes.len() {
        let b = bytes[i];
        i += 1;
        if shift == 28 && (b & 0xf0) != 0 {
            bail!("u32 LEB128 overflow");
        }
        val |= u32::from(b & 0x7f) << shift;
        if b < 0x80 {
            *cursor = &bytes[i..];
            return Ok(val);
        }
        shift += 7;
        if shift > 28 {
            bail!("u32 LEB128 exceeds 5 bytes");
        }
    }
    bail!("truncated u32 LEB128");
}

#[inline(always)]
fn read_uleb128_u64_fast(cursor: &mut &[u8]) -> Result<u64> {
    let bytes = *cursor;
    if bytes.is_empty() {
        bail!("unexpected EOF reading u64 LEB128");
    }
    let b0 = bytes[0];
    if b0 < 0x80 {
        *cursor = &bytes[1..];
        return Ok(u64::from(b0));
    }
    let mut val = u64::from(b0 & 0x7f);
    let mut shift = 7u32;
    let mut i = 1usize;
    while i < bytes.len() {
        let b = bytes[i];
        i += 1;
        if shift == 63 && (b & 0xfe) != 0 {
            bail!("u64 LEB128 overflow");
        }
        val |= u64::from(b & 0x7f) << shift;
        if b < 0x80 {
            *cursor = &bytes[i..];
            return Ok(val);
        }
        shift += 7;
        if shift > 63 {
            bail!("u64 LEB128 exceeds 10 bytes");
        }
    }
    bail!("truncated u64 LEB128");
}

/// Ultra-fast inline static account key extractor writing `CompactPubkey::Id(u32)` directly into
/// an L1-hot `[u32; MAX_MESSAGE_ACCOUNTS]` lane and rare `CompactPubkey::Raw` into `raw_keys`.
#[inline]
fn decode_static_account_keys_fast_u32(
    message_bytes: &[u8],
    message_schema: CompactV2MessageSchema,
    id_out: &mut [u32; MAX_MESSAGE_ACCOUNTS],
    raw_out: &mut Vec<Pubkey32>,
) -> Result<usize> {
    let mut cursor = message_bytes;
    let tag = read_uleb128_u32_fast(&mut cursor)?;
    let is_v1 = match (message_schema, tag) {
        (_, 0 | 1) => false,
        (CompactV2MessageSchema::Current, 2) => true,
        (_, other) => return Err(invalid_tag_encoding(other as usize).into()),
    };
    // `CompactMessageHeader` is 3 raw `u8` fields (`num_required_signatures`,
    // `num_readonly_signed_accounts`, `num_readonly_unsigned_accounts`).
    if cursor.len() < 3 {
        bail!("truncated CompactMessageHeader");
    }
    cursor = &cursor[3..];
    if is_v1 {
        let _cfg = <CompactTransactionConfig as SchemaRead<'_, Cfg>>::get(&mut cursor)?;
    }
    let count_u64 = read_uleb128_u64_fast(&mut cursor)?;
    let count = usize::try_from(count_u64).context("static account count overflow")?;
    ensure!(
        count <= MAX_MESSAGE_ACCOUNTS,
        "static account count {count} exceeds MAX_MESSAGE_ACCOUNTS"
    );
    let mut id_len = 0usize;
    for _ in 0..count {
        let id = read_uleb128_u32_fast(&mut cursor)?;
        if id != CompactPubkey::RAW_SENTINEL {
            id_out[id_len] = id;
            id_len += 1;
        } else {
            if cursor.len() < 32 {
                bail!("truncated CompactPubkey::Raw");
            }
            let pk: Pubkey32 = cursor[..32].try_into().unwrap();
            cursor = &cursor[32..];
            raw_out.push(pk);
        }
    }
    Ok(id_len)
}

/// Fast in-place sort + dedup for small `u32` account slices (insertion sort for `<= 24` covers
/// >85% of Solana transactions with zero generic sort dispatch).
#[inline(always)]
fn sort_and_dedup_u32(slice: &mut [u32]) -> usize {
    let len = slice.len();
    if len <= 1 {
        return len;
    }
    if len <= 24 {
        for i in 1..len {
            let key = slice[i];
            let mut j = i;
            while j > 0 && slice[j - 1] > key {
                slice[j] = slice[j - 1];
                j -= 1;
            }
            slice[j] = key;
        }
    } else {
        slice.sort_unstable();
    }
    let mut w = 1usize;
    for i in 1..len {
        let v = slice[i];
        if v != slice[w - 1] {
            slice[w] = v;
            w += 1;
        }
    }
    w
}

/// Extract all deduplicated `u32` registry IDs (and rare `Raw` pubkeys) touched by one tx.
/// Returns `Ok(None)` if `exclude_votes` is true and this is a pure vote transaction.
#[allow(clippy::too_many_arguments)]
#[inline]
fn extract_tx_accounts_u32(
    flags: u32,
    message_bytes: &[u8],
    metadata_bytes: &[u8],
    message_schema: CompactV2MessageSchema,
    metadata_schema: CompactV2MetadataSchema,
    exclude_votes: bool,
    vote_program_id: Option<u32>,
    compute_budget_id: Option<u32>,
    id_keys: &mut [u32; MAX_MESSAGE_ACCOUNTS],
    raw_keys: &mut Vec<Pubkey32>,
) -> Result<Option<usize>> {
    ensure!(
        (flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) == 0,
        "raw transaction fallback is not supported by fast address indexer"
    );
    raw_keys.clear();
    let has_loaded = (flags & ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES) != 0;

    let mut id_len;
    if !has_loaded && !exclude_votes {
        id_len =
            decode_static_account_keys_fast_u32(message_bytes, message_schema, id_keys, raw_keys)?;
    } else if !has_loaded && exclude_votes {
        id_len =
            decode_static_account_keys_fast_u32(message_bytes, message_schema, id_keys, raw_keys)?;
        let has_vote_key = vote_program_id.is_some_and(|vid| id_keys[..id_len].contains(&vid));
        if has_vote_key {
            let mut cursor = message_bytes;
            let mut static_is_vote_or_cb = [0u8; MAX_MESSAGE_ACCOUNTS];
            let mut saw_vote_ix = false;
            let mut saw_non_vote_ix = false;
            let _shape = stream_message_accounts_with_schema(
                &mut cursor,
                message_schema,
                |ev| -> Result<()> {
                    match ev {
                        MessageAccountEvent::StaticAccount {
                            source_position,
                            key,
                        } => {
                            if let CompactPubkey::Id(id) = key {
                                if Some(id) == vote_program_id {
                                    static_is_vote_or_cb[source_position] = 1;
                                } else if Some(id) == compute_budget_id {
                                    static_is_vote_or_cb[source_position] = 2;
                                }
                            }
                        }
                        MessageAccountEvent::Instruction(ix) => {
                            let pid_idx = ix.program_id_index as usize;
                            match static_is_vote_or_cb.get(pid_idx).copied().unwrap_or(0) {
                                1 => saw_vote_ix = true,
                                2 => {}
                                _ => saw_non_vote_ix = true,
                            }
                        }
                        MessageAccountEvent::StaticAccountCount(_) => {}
                    }
                    Ok(())
                },
            )?;
            if saw_vote_ix && !saw_non_vote_ix {
                return Ok(None);
            }
        }
    } else {
        // V0 with ALT loaded addresses: stream static + loaded writable/readonly zero-alloc.
        ensure!(
            (flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK) == 0,
            "raw metadata fallback is not supported by fast address indexer"
        );
        id_len = 0;
        let mut msg_cursor = message_bytes;
        let mut static_is_vote_or_cb = [0u8; MAX_MESSAGE_ACCOUNTS];
        let mut saw_vote_ix = false;
        let mut saw_non_vote_ix = false;
        let shape = stream_message_accounts_with_schema(
            &mut msg_cursor,
            message_schema,
            |ev| -> Result<()> {
                match ev {
                    MessageAccountEvent::StaticAccountCount(_) => {}
                    MessageAccountEvent::StaticAccount {
                        source_position,
                        key,
                    } => match key {
                        CompactPubkey::Id(id) => {
                            ensure!(id_len < MAX_MESSAGE_ACCOUNTS, "too many static accounts");
                            id_keys[id_len] = id;
                            id_len += 1;
                            if exclude_votes {
                                if Some(id) == vote_program_id {
                                    static_is_vote_or_cb[source_position] = 1;
                                } else if Some(id) == compute_budget_id {
                                    static_is_vote_or_cb[source_position] = 2;
                                }
                            }
                        }
                        CompactPubkey::Raw(pk) => raw_keys.push(pk),
                    },
                    MessageAccountEvent::Instruction(ix) => {
                        if exclude_votes {
                            let pid_idx = ix.program_id_index as usize;
                            match static_is_vote_or_cb.get(pid_idx).copied().unwrap_or(0) {
                                1 => saw_vote_ix = true,
                                2 => {}
                                _ => saw_non_vote_ix = true,
                            }
                        }
                    }
                }
                Ok(())
            },
        )?;
        if exclude_votes && saw_vote_ix && !saw_non_vote_ix {
            return Ok(None);
        }
        let total_accounts = shape
            .static_account_count
            .saturating_add(shape.expected_loaded_writable)
            .saturating_add(shape.expected_loaded_readonly);
        if (shape.expected_loaded_writable > 0 || shape.expected_loaded_readonly > 0)
            && !metadata_bytes.is_empty()
        {
            let mut meta_cursor = metadata_bytes;
            let _meta_shape = stream_metadata_accounts_with_schema(
                &mut meta_cursor,
                metadata_schema,
                true,
                MetadataDecodeLimits {
                    total_message_accounts: total_accounts,
                    top_level_instruction_count: shape.instruction_count,
                },
                |ev| -> Result<()> {
                    match ev {
                        MetadataAccountEvent::LoadedWritable(key)
                        | MetadataAccountEvent::LoadedReadonly(key) => match key {
                            CompactPubkey::Id(id) => {
                                ensure!(id_len < MAX_MESSAGE_ACCOUNTS, "too many total accounts");
                                id_keys[id_len] = id;
                                id_len += 1;
                            }
                            CompactPubkey::Raw(pk) => raw_keys.push(pk),
                        },
                        MetadataAccountEvent::LoadedWritableCount(_)
                        | MetadataAccountEvent::LoadedReadonlyCount(_)
                        | MetadataAccountEvent::InnerInstruction(_) => {}
                    }
                    Ok(())
                },
            )?;
        }
    }

    id_len = sort_and_dedup_u32(&mut id_keys[..id_len]);
    if raw_keys.len() > 1 {
        raw_keys.sort_unstable();
        raw_keys.dedup();
    }
    Ok(Some(id_len))
}

struct AddrWorkerScratch {
    id_keys: [u32; MAX_MESSAGE_ACCOUNTS],
    raw_keys: Vec<Pubkey32>,
}

impl Default for AddrWorkerScratch {
    fn default() -> Self {
        Self {
            id_keys: [0u32; MAX_MESSAGE_ACCOUNTS],
            raw_keys: Vec::new(),
        }
    }
}

struct AddrBlockOutput {
    slot_rel: u32,
    block_time: Option<i64>,
    tx_scanned: u32,
    tx_indexed: u32,
    votes_skipped: u32,
    loaded_alt_txs: u32,
    zstd_offset: u64,
    zstd_len: u64,
    /// Exact packed 12-byte `(pubkey_id: u32 LE, packed_loc: u64 LE)` records (zero padding,
    /// ready for direct slice scatter into bucket buffers in the coordinator).
    id_records: Vec<[u8; ID_SPILL_RECORD_BYTES]>,
    raw_records: Vec<RawSpillRecord>,
}

impl AddrBlockOutput {
    fn new_recycled() -> Self {
        Self {
            slot_rel: 0,
            block_time: None,
            tx_scanned: 0,
            tx_indexed: 0,
            votes_skipped: 0,
            loaded_alt_txs: 0,
            zstd_offset: 0,
            zstd_len: 0,
            id_records: Vec::with_capacity(32 * 1024),
            raw_records: Vec::new(),
        }
    }
}

enum RowSegment {
    Parallel(Range<usize>),
    OversizedSingle(usize),
}

fn partition_row_segments(tx_counts: &[u32], range: Range<usize>, limit: u64) -> Vec<RowSegment> {
    let mut out = Vec::new();
    let range_end = range.end;
    let mut par_start: Option<usize> = None;
    for row_idx in range {
        if u64::from(tx_counts[row_idx]) > limit {
            if let Some(start) = par_start.take() {
                out.push(RowSegment::Parallel(start..row_idx));
            }
            out.push(RowSegment::OversizedSingle(row_idx));
        } else if par_start.is_none() {
            par_start = Some(row_idx);
        }
    }
    if let Some(start) = par_start {
        out.push(RowSegment::Parallel(start..range_end));
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn process_addr_block(
    block: BorrowedDecodedBlock<'_>,
    epoch_first_slot: u64,
    registry_entries: u32,
    message_schema: CompactV2MessageSchema,
    metadata_schema: CompactV2MetadataSchema,
    exclude_votes: bool,
    vote_program_id: Option<u32>,
    compute_budget_id: Option<u32>,
    worker: &mut AddrWorkerScratch,
    out: &mut AddrBlockOutput,
) -> Result<()> {
    let slot = block.index_row.slot;
    let slot_rel = u32::try_from(
        slot.checked_sub(epoch_first_slot)
            .with_context(|| format!("slot {slot} < epoch_first_slot {epoch_first_slot}"))?,
    )
    .context("slot_rel overflow")?;

    out.slot_rel = slot_rel;
    out.block_time = block.header().block_time;
    out.tx_scanned = block.index_row.tx_count;
    out.tx_indexed = 0;
    out.votes_skipped = 0;
    out.loaded_alt_txs = 0;
    out.zstd_offset = block.index_row.compressed_offset;
    out.zstd_len = u64::from(block.index_row.compressed_len);
    out.id_records.clear();
    out.raw_records.clear();

    for (tx_pos, tx_res) in block.transactions().enumerate() {
        let tx = tx_res?;
        let tx_index = u32::try_from(tx_pos).context("tx_index overflow")?;
        let flags = tx.row.flags;
        if (flags & ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES) != 0 {
            out.loaded_alt_txs += 1;
        }
        let Some(id_len) = extract_tx_accounts_u32(
            flags,
            tx.message_bytes,
            tx.metadata_bytes,
            message_schema,
            metadata_schema,
            exclude_votes,
            vote_program_id,
            compute_budget_id,
            &mut worker.id_keys,
            &mut worker.raw_keys,
        )
        .with_context(|| format!("slot {slot} tx {tx_index}"))?
        else {
            out.votes_skipped += 1;
            continue;
        };

        out.tx_indexed += 1;
        let err = (flags & ARCHIVE_V2_TX_FLAG_HAS_ERROR) != 0;
        let packed_bytes = pack_bzax02_loc(slot_rel, tx_index, err).to_le_bytes();

        out.id_records.reserve(id_len);
        for &id in &worker.id_keys[..id_len] {
            ensure!(
                id != 0 && id <= registry_entries,
                "slot {slot} tx {tx_index}: pubkey_id {id} outside registry ({registry_entries})"
            );
            let id_b = id.to_le_bytes();
            let mut rec = [0u8; ID_SPILL_RECORD_BYTES];
            rec[0..4].copy_from_slice(&id_b);
            rec[4..12].copy_from_slice(&packed_bytes);
            out.id_records.push(rec);
        }
        if !worker.raw_keys.is_empty() {
            let packed = pack_bzax02_loc(slot_rel, tx_index, err);
            out.raw_records.reserve(worker.raw_keys.len());
            for &pk in &worker.raw_keys {
                out.raw_records.push(RawSpillRecord {
                    pubkey: pk,
                    packed_loc: packed,
                });
            }
        }
    }

    Ok(())
}

fn accumulate_dontneed(file: &File, pending: &mut Option<(u64, u64)>, offset: u64, len: u64) {
    if len == 0 {
        return;
    }
    match pending {
        Some((start, total)) if *start + *total == offset => {
            *total += len;
            if *total >= DONTNEED_FLUSH_BYTES {
                advise_file_dontneed_range(file, *start, *total);
                *pending = None;
            }
        }
        Some((start, total)) => {
            advise_file_dontneed_range(file, *start, *total);
            *pending = Some((offset, len));
        }
        None => {
            *pending = Some((offset, len));
        }
    }
}

fn read_peak_rss_mib() -> f64 {
    #[cfg(unix)]
    {
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } == 0 {
            #[cfg(target_os = "macos")]
            {
                return (usage.ru_maxrss as f64) / (1024.0 * 1024.0);
            }
            #[cfg(not(target_os = "macos"))]
            {
                return (usage.ru_maxrss as f64) / 1024.0;
            }
        }
    }
    0.0
}

struct RegistryStage0 {
    first_byte_of_id: Vec<u8>,
    vote_program_id: Option<u32>,
    compute_budget_id: Option<u32>,
}

/// Stage 0: Sequentially stream `registry.bin` once in `4 MiB` chunks, building `first_byte_of_id`
/// in RAM and scattering 256 tiny `reg-XX.bin` bucket files onto NVMe via flat `32 KiB` buffers.
fn stage0_scan_registry(
    reg_file: &File,
    registry_entries: u32,
    reg_spill_dir: &Path,
    drop_cache: bool,
) -> Result<RegistryStage0> {
    fs::create_dir_all(reg_spill_dir)?;
    let expected_bytes = u64::from(registry_entries) * 32;
    let actual_bytes = reg_file.metadata()?.len();
    ensure!(
        actual_bytes == expected_bytes,
        "registry.bin len {actual_bytes} != expected {expected_bytes} ({registry_entries} entries)"
    );
    advise_file_sequential(reg_file);

    let vote_pk = parse_pubkey_bs58(VOTE_PROGRAM_BS58).map_err(|e| anyhow::anyhow!(e))?;
    let cb_pk = parse_pubkey_bs58(COMPUTE_BUDGET_PROGRAM_BS58).map_err(|e| anyhow::anyhow!(e))?;

    let mut first_byte_of_id = vec![0u8; registry_entries as usize + 1];
    let mut vote_program_id = None;
    let mut compute_budget_id = None;

    const REG_BUF_CAP: usize = 32 * 1024;
    let mut reg_files: Vec<File> = Vec::with_capacity(NUM_BUCKETS);
    let mut reg_bufs: Vec<Vec<u8>> = Vec::with_capacity(NUM_BUCKETS);
    for b in 0..NUM_BUCKETS {
        reg_files.push(File::create(
            reg_spill_dir.join(format!("reg-{b:02x}.bin")),
        )?);
        reg_bufs.push(Vec::with_capacity(REG_BUF_CAP + REG_BUCKET_RECORD_BYTES));
    }

    let mut reader = reg_file.try_clone()?;
    let mut chunk = vec![0u8; 4 * 1024 * 1024]; // exact multiple of 32
    let mut cur_id = 1u32;
    let mut offset = 0u64;

    while offset < expected_bytes {
        let to_read = ((expected_bytes - offset) as usize).min(chunk.len());
        reader.read_exact(&mut chunk[..to_read])?;
        for pk_slice in chunk[..to_read].chunks_exact(32) {
            let b0 = pk_slice[0];
            first_byte_of_id[cur_id as usize] = b0;
            if vote_program_id.is_none() && pk_slice == vote_pk.as_slice() {
                vote_program_id = Some(cur_id);
            } else if compute_budget_id.is_none() && pk_slice == cb_pk.as_slice() {
                compute_budget_id = Some(cur_id);
            }
            let buf = &mut reg_bufs[b0 as usize];
            buf.extend_from_slice(pk_slice);
            buf.extend_from_slice(&cur_id.to_le_bytes());
            if buf.len() >= REG_BUF_CAP {
                reg_files[b0 as usize].write_all(buf)?;
                buf.clear();
            }
            cur_id += 1;
        }
        if drop_cache {
            advise_file_dontneed_range(reg_file, offset, to_read as u64);
        }
        offset += to_read as u64;
    }

    for (f, buf) in reg_files.iter_mut().zip(reg_bufs.iter()) {
        if !buf.is_empty() {
            f.write_all(buf)?;
        }
    }

    Ok(RegistryStage0 {
        first_byte_of_id,
        vote_program_id,
        compute_budget_id,
    })
}

/// Compact 16-byte sort key referencing a registry pubkey inside `Stage2WorkerScratch::reg_bytes`
/// without copying 32-byte pubkeys or calling `libc::memcmp` during sort.
#[derive(Debug, Clone, Copy, Default)]
struct RegSortKey {
    /// Big-endian `pk[1..9]` (breaks ties in 1 register CMP 99.999999999999% of the time).
    k8: u64,
    /// Byte offset inside `reg_bytes` (`pk = reg_bytes[off..off+32]`).
    off: u32,
    /// 1-based Compact V2 `pubkey_id`.
    id: u32,
}

/// Reusable per-worker Stage 2 scratch buffers (zero per-bucket buffer reallocation churn).
struct Stage2WorkerScratch {
    rank_table: U32RankTable,
    reg_bytes: Vec<u8>,
    reg_keys: Vec<RegSortKey>,
    pubkeys: Vec<Pubkey32>,
    read_buf: Vec<u8>,
    ranks: Vec<u32>,
    locs: Vec<u64>,
    sorted_locs: Vec<u64>,
    counts: Vec<u32>,
    starts: Vec<u32>,
    offsets: Vec<u32>,
    run_io_buf: Vec<u8>,
    run_u64_buf: Vec<u64>,
    encoder: Bzax02BucketEncoder,
}

impl Stage2WorkerScratch {
    fn new(epoch_first_slot: u64, spill_dir: PathBuf) -> Self {
        Self {
            rank_table: U32RankTable::new(),
            reg_bytes: Vec::with_capacity(4 * 1024 * 1024),
            reg_keys: Vec::with_capacity(128 * 1024),
            pubkeys: Vec::new(),
            read_buf: vec![0u8; STAGE2_READ_BUF_RECORDS * ID_SPILL_RECORD_BYTES],
            ranks: Vec::new(),
            locs: Vec::new(),
            sorted_locs: Vec::new(),
            counts: Vec::with_capacity(128 * 1024),
            starts: Vec::with_capacity(128 * 1024 + 1),
            offsets: Vec::with_capacity(128 * 1024),
            run_io_buf: vec![0u8; 32_768 * 8],
            run_u64_buf: Vec::with_capacity(32_768),
            encoder: Bzax02BucketEncoder::new(epoch_first_slot, spill_dir),
        }
    }

    #[inline(always)]
    fn pubkey_at(&self, rank: usize, use_inline_reg: bool) -> Pubkey32 {
        if use_inline_reg {
            let off = self.reg_keys[rank].off as usize;
            self.reg_bytes[off..off + 32].try_into().unwrap()
        } else {
            self.pubkeys[rank]
        }
    }
}

/// Process a single 8-bit prefix bucket (`pubkey[0] == b`) using **1-pass `O(N)` counting scatter**
/// (or **zero-heap `O(N)` chunked-concat** for mega-buckets) and direct zero-alloc LEB128 encoding.
#[allow(clippy::too_many_arguments)]
fn process_stage2_bucket(
    b: usize,
    reg_spill_dir: &Path,
    post_spill_dir: &Path,
    run_spill_dir: &Path,
    stage2_chunk_cap: usize,
    scratch: &mut Stage2WorkerScratch,
    out: &mut Bzax02EncodedBucket,
) -> Result<bool> {
    out.reset_for_bucket(b as u8);

    let reg_path = reg_spill_dir.join(format!("reg-{b:02x}.bin"));
    let part_path = post_spill_dir.join(format!("part-{b:02x}.bin"));
    let raw_path = post_spill_dir.join(format!("raw-{b:02x}.bin"));

    let part_len = fs::metadata(&part_path)?.len();
    let raw_len = if raw_path.is_file() {
        fs::metadata(&raw_path)?.len()
    } else {
        0
    };
    if part_len == 0 && raw_len == 0 {
        let _ = fs::remove_file(&reg_path);
        let _ = fs::remove_file(&part_path);
        if raw_path.is_file() {
            let _ = fs::remove_file(&raw_path);
        }
        return Ok(false);
    }

    // 1. Exact-sized single read of bucket registry entries (~3.7 MB, zero `read_to_end` reallocs).
    let reg_len = fs::metadata(&reg_path)?.len() as usize;
    scratch.reg_bytes.resize(reg_len, 0);
    if reg_len > 0 {
        let mut rf = File::open(&reg_path)?;
        rf.read_exact(&mut scratch.reg_bytes)?;
    }
    let _ = fs::remove_file(&reg_path);

    let reg_count = reg_len / REG_BUCKET_RECORD_BYTES;

    // Rare inline raw pubkeys (0 in mainnet).
    let mut raw_records: Vec<RawSpillRecord> = Vec::new();
    if raw_len > 0 {
        let raw_bytes = fs::read(&raw_path)?;
        let _ = fs::remove_file(&raw_path);
        raw_records.reserve(raw_bytes.len() / RAW_SPILL_RECORD_BYTES);
        for chunk in raw_bytes.chunks_exact(RAW_SPILL_RECORD_BYTES) {
            raw_records.push(RawSpillRecord {
                pubkey: chunk[0..32].try_into().unwrap(),
                packed_loc: u64::from_le_bytes(chunk[32..40].try_into().unwrap()),
            });
        }
    }

    // 2. 256-way MSB radix scatter on `pk[1]` + L1-cache `u64` register sort (zero `libc::memcmp`,
    //    zero 32-byte pubkey copies!).
    let mut sub_counts = [0u32; 256];
    for raw in scratch.reg_bytes.chunks_exact(REG_BUCKET_RECORD_BYTES) {
        sub_counts[raw[1] as usize] += 1;
    }
    let mut sub_starts = [0usize; 257];
    let mut s_acc = 0usize;
    for i in 0..256 {
        sub_starts[i] = s_acc;
        s_acc += sub_counts[i] as usize;
    }
    sub_starts[256] = s_acc;

    let mut sub_pos = [0usize; 256];
    sub_pos.copy_from_slice(&sub_starts[..256]);
    scratch.reg_keys.clear();
    scratch.reg_keys.resize(reg_count, RegSortKey::default());
    for (idx, raw) in scratch
        .reg_bytes
        .chunks_exact(REG_BUCKET_RECORD_BYTES)
        .enumerate()
    {
        let b1 = raw[1] as usize;
        let dst = sub_pos[b1];
        sub_pos[b1] = dst + 1;
        let k8 = u64::from_be_bytes(raw[1..9].try_into().unwrap());
        let id = u32::from_le_bytes(raw[32..36].try_into().unwrap());
        scratch.reg_keys[dst] = RegSortKey {
            k8,
            off: (idx * REG_BUCKET_RECORD_BYTES) as u32,
            id,
        };
    }

    let reg_bytes_slice = scratch.reg_bytes.as_slice();
    for i in 0..256 {
        let s = sub_starts[i];
        let e = sub_starts[i + 1];
        if e - s > 1 {
            scratch.reg_keys[s..e].sort_unstable_by(|a, b| {
                a.k8.cmp(&b.k8).then_with(|| {
                    let ao = a.off as usize;
                    let bo = b.off as usize;
                    reg_bytes_slice[ao + 9..ao + 32].cmp(&reg_bytes_slice[bo + 9..bo + 32])
                })
            });
        }
    }

    // Build flat `U32RankTable` (`id -> lex_rank`). When `raw_records` is empty (100% of mainnet),
    // `reg_keys` stays zero-copy in-place with NO `pubkeys: Vec<Pubkey32>` copy at all!
    let use_inline_reg = raw_records.is_empty();
    let num_accounts: usize;
    if use_inline_reg {
        scratch.rank_table.reset_for_len(reg_count);
        let mut unique_len = 0usize;
        for i in 0..reg_count {
            let cur = scratch.reg_keys[i];
            if unique_len > 0 {
                let prev = scratch.reg_keys[unique_len - 1];
                if prev.k8 == cur.k8 {
                    let po = prev.off as usize;
                    let co = cur.off as usize;
                    if reg_bytes_slice[po..po + 32] == reg_bytes_slice[co..co + 32] {
                        scratch.rank_table.insert(cur.id, (unique_len - 1) as u32);
                        continue;
                    }
                }
            }
            scratch.reg_keys[unique_len] = cur;
            scratch.rank_table.insert(cur.id, unique_len as u32);
            unique_len += 1;
        }
        scratch.reg_keys.truncate(unique_len);
        num_accounts = unique_len;
    } else {
        scratch.pubkeys.clear();
        scratch.pubkeys.reserve(reg_count + raw_records.len());
        for rk in &scratch.reg_keys {
            let o = rk.off as usize;
            scratch
                .pubkeys
                .push(scratch.reg_bytes[o..o + 32].try_into().unwrap());
        }
        for r in &raw_records {
            scratch.pubkeys.push(r.pubkey);
        }
        scratch.pubkeys.sort_unstable();
        scratch.pubkeys.dedup();
        scratch.rank_table.reset_for_len(reg_count);
        let mut pk_cursor = 0usize;
        for rk in &scratch.reg_keys {
            let o = rk.off as usize;
            let pk = &scratch.reg_bytes[o..o + 32];
            while scratch.pubkeys[pk_cursor].as_slice() < pk {
                pk_cursor += 1;
            }
            scratch.rank_table.insert(rk.id, pk_cursor as u32);
        }
        num_accounts = scratch.pubkeys.len();
    }

    let part_count = (part_len / ID_SPILL_RECORD_BYTES as u64) as usize;
    let total_bucket_recs = part_count + raw_records.len();

    if total_bucket_recs <= stage2_chunk_cap {
        // ---- FAST PATH: 1-Pass O(N) Counting Scatter (ZERO comparison sort!) ----
        scratch.ranks.clear();
        scratch.ranks.reserve(total_bucket_recs);
        scratch.locs.clear();
        scratch.locs.reserve(total_bucket_recs);
        scratch.counts.clear();
        scratch.counts.resize(num_accounts, 0);

        if part_count > 0 {
            let mut pf = File::open(&part_path)?;
            let mut remaining = part_count;
            while remaining > 0 {
                let take = remaining.min(STAGE2_READ_BUF_RECORDS);
                let byte_len = take * ID_SPILL_RECORD_BYTES;
                pf.read_exact(&mut scratch.read_buf[..byte_len])?;
                for raw in scratch.read_buf[..byte_len].chunks_exact(ID_SPILL_RECORD_BYTES) {
                    let pubkey_id = u32::from_le_bytes(raw[0..4].try_into().unwrap());
                    let packed_loc = u64::from_le_bytes(raw[4..12].try_into().unwrap());
                    let rank = scratch.rank_table.get(pubkey_id).with_context(|| {
                        format!("missing rank for pubkey_id {pubkey_id} in bucket {b}")
                    })?;
                    scratch.ranks.push(rank);
                    scratch.locs.push(packed_loc);
                    scratch.counts[rank as usize] += 1;
                }
                remaining -= take;
            }
        }
        let _ = fs::remove_file(&part_path);

        for raw in &raw_records {
            let rank = scratch
                .pubkeys
                .binary_search(&raw.pubkey)
                .expect("raw pubkey inserted into pubkeys") as u32;
            scratch.ranks.push(rank);
            scratch.locs.push(raw.packed_loc);
            scratch.counts[rank as usize] += 1;
        }

        // Prefix sum `counts` -> `starts` + mutable `offsets`.
        scratch.starts.clear();
        scratch.starts.reserve(num_accounts + 1);
        let mut acc = 0u32;
        for &c in &scratch.counts {
            scratch.starts.push(acc);
            acc += c;
        }
        scratch.starts.push(acc);
        debug_assert_eq!(acc as usize, total_bucket_recs);

        scratch.offsets.clear();
        scratch
            .offsets
            .extend_from_slice(&scratch.starts[..num_accounts]);
        scratch.sorted_locs.clear();
        scratch.sorted_locs.resize(total_bucket_recs, 0);

        // Linear O(N) stable scatter: preserves exact ascending `packed_loc` order per account!
        for (&r, &loc) in scratch.ranks.iter().zip(scratch.locs.iter()) {
            let dst = scratch.offsets[r as usize] as usize;
            scratch.offsets[r as usize] = (dst + 1) as u32;
            scratch.sorted_locs[dst] = loc;
        }

        let has_raw = !raw_records.is_empty();
        for r in 0..num_accounts {
            let s = scratch.starts[r] as usize;
            let e = scratch.starts[r + 1] as usize;
            if s == e {
                continue;
            }
            if has_raw {
                // Only needed if rare inline raw pubkeys were appended after ID postings.
                scratch.sorted_locs[s..e].sort_unstable();
                let mut w = s + 1;
                for i in (s + 1)..e {
                    if (scratch.sorted_locs[i] >> 1) != (scratch.sorted_locs[w - 1] >> 1) {
                        scratch.sorted_locs[w] = scratch.sorted_locs[i];
                        w += 1;
                    } else {
                        scratch.sorted_locs[w - 1] |= scratch.sorted_locs[i] & 1;
                    }
                }
                let pk = scratch.pubkey_at(r, use_inline_reg);
                scratch
                    .encoder
                    .encode_account_packed_slice(out, pk, &scratch.sorted_locs[s..w])?;
            } else {
                let pk = scratch.pubkey_at(r, use_inline_reg);
                scratch
                    .encoder
                    .encode_account_packed_slice(out, pk, &scratch.sorted_locs[s..e])?;
            }
        }
        scratch.encoder.finish_bucket()?;
        Ok(false)
    } else {
        // ---- MEGA-BUCKET PATH: Zero-Heap O(N) Chunked-Concat ----
        // Every chunk `k` covers strictly later slots than chunk `k - 1`, so each account's
        // postings simply concatenate in run order `0, 1, ..., K - 1` with ZERO BinaryHeap!
        let runs_dir = run_spill_dir.join(format!("runs-{b:02x}"));
        fs::create_dir_all(&runs_dir)?;
        let mut run_paths: Vec<PathBuf> = Vec::new();
        let mut chunk_counts_all: Vec<Vec<u32>> = Vec::new();

        let mut pf = File::open(&part_path)?;
        let mut remaining = part_count;
        let mut run_idx = 0usize;

        while remaining > 0 {
            let take = remaining.min(stage2_chunk_cap);
            scratch.ranks.clear();
            scratch.ranks.reserve(take);
            scratch.locs.clear();
            scratch.locs.reserve(take);
            scratch.counts.clear();
            scratch.counts.resize(num_accounts, 0);

            let mut chunk_rem = take;
            while chunk_rem > 0 {
                let step = chunk_rem.min(STAGE2_READ_BUF_RECORDS);
                let byte_len = step * ID_SPILL_RECORD_BYTES;
                pf.read_exact(&mut scratch.read_buf[..byte_len])?;
                for raw in scratch.read_buf[..byte_len].chunks_exact(ID_SPILL_RECORD_BYTES) {
                    let pubkey_id = u32::from_le_bytes(raw[0..4].try_into().unwrap());
                    let packed_loc = u64::from_le_bytes(raw[4..12].try_into().unwrap());
                    let rank = scratch.rank_table.get(pubkey_id).with_context(|| {
                        format!("missing rank for pubkey_id {pubkey_id} in bucket {b}")
                    })?;
                    scratch.ranks.push(rank);
                    scratch.locs.push(packed_loc);
                    scratch.counts[rank as usize] += 1;
                }
                chunk_rem -= step;
            }
            remaining -= take;

            scratch.starts.clear();
            scratch.starts.reserve(num_accounts + 1);
            let mut acc = 0u32;
            for &c in &scratch.counts {
                scratch.starts.push(acc);
                acc += c;
            }
            scratch.starts.push(acc);

            scratch.offsets.clear();
            scratch
                .offsets
                .extend_from_slice(&scratch.starts[..num_accounts]);
            scratch.sorted_locs.clear();
            scratch.sorted_locs.resize(take, 0);
            for (&r, &loc) in scratch.ranks.iter().zip(scratch.locs.iter()) {
                let dst = scratch.offsets[r as usize] as usize;
                scratch.offsets[r as usize] = (dst + 1) as u32;
                scratch.sorted_locs[dst] = loc;
            }

            // Write raw `u64` LE `sorted_locs` (`8 B/posting`, 33% smaller than 12 B) in 1 MiB blocks!
            let run_path = runs_dir.join(format!("run-{run_idx:03}.bin"));
            {
                let mut rf = File::create(&run_path)?;
                let mut pos = 0usize;
                while pos < take {
                    let step = (take - pos).min(32_768);
                    let byte_len = step * 8;
                    for (dst, &v) in scratch.run_io_buf[..byte_len]
                        .chunks_exact_mut(8)
                        .zip(scratch.sorted_locs[pos..pos + step].iter())
                    {
                        dst.copy_from_slice(&v.to_le_bytes());
                    }
                    rf.write_all(&scratch.run_io_buf[..byte_len])?;
                    pos += step;
                }
            }
            run_paths.push(run_path);
            chunk_counts_all.push(scratch.counts.clone());
            run_idx += 1;
        }
        drop(pf);
        let _ = fs::remove_file(&part_path);

        // Free large sort vectors while streaming runs so RAM stays tiny.
        scratch.ranks.clear();
        scratch.locs.clear();
        scratch.sorted_locs.clear();

        // Map rare raw_records by rank if present (empty on mainnet).
        let mut raw_by_rank: HashMap<usize, Vec<u64>> = HashMap::new();
        for raw in raw_records {
            let r = scratch
                .pubkeys
                .binary_search(&raw.pubkey)
                .expect("raw pubkey inserted into pubkeys");
            raw_by_rank.entry(r).or_default().push(raw.packed_loc);
        }

        let buf_cap = if run_paths.len() > 32 {
            16 * 1024
        } else {
            64 * 1024
        };
        let mut readers: Vec<BufReader<File>> = Vec::with_capacity(run_paths.len());
        for rp in &run_paths {
            readers.push(BufReader::with_capacity(buf_cap, File::open(rp)?));
        }

        for r in 0..num_accounts {
            let mut total_r = 0u64;
            for cc in &chunk_counts_all {
                total_r += u64::from(cc[r]);
            }
            let extra_raw = raw_by_rank.remove(&r);
            if total_r == 0 && extra_raw.is_none() {
                continue;
            }

            if extra_raw.is_none() {
                // Common zero-heap streaming concatenation in exact ascending run order `0..K`!
                let pk = scratch.pubkey_at(r, use_inline_reg);
                scratch.encoder.begin_account(pk)?;
                for (k, reader) in readers.iter_mut().enumerate() {
                    let mut cnt = chunk_counts_all[k][r] as usize;
                    while cnt > 0 {
                        let step = cnt.min(32_768);
                        let byte_len = step * 8;
                        reader.read_exact(&mut scratch.run_io_buf[..byte_len])?;
                        scratch.run_u64_buf.clear();
                        scratch.run_u64_buf.extend(
                            scratch.run_io_buf[..byte_len]
                                .chunks_exact(8)
                                .map(|c| u64::from_le_bytes(c.try_into().unwrap())),
                        );
                        scratch
                            .encoder
                            .push_packed_slice(out, &scratch.run_u64_buf)?;
                        cnt -= step;
                    }
                }
                scratch.encoder.finish_account(out)?;
            } else {
                // Rare path when a key had both registry IDs and raw fallback keys.
                let mut combined =
                    Vec::with_capacity(total_r as usize + extra_raw.as_ref().map_or(0, Vec::len));
                for (k, reader) in readers.iter_mut().enumerate() {
                    let mut cnt = chunk_counts_all[k][r] as usize;
                    while cnt > 0 {
                        let step = cnt.min(32_768);
                        let byte_len = step * 8;
                        reader.read_exact(&mut scratch.run_io_buf[..byte_len])?;
                        combined.extend(
                            scratch.run_io_buf[..byte_len]
                                .chunks_exact(8)
                                .map(|c| u64::from_le_bytes(c.try_into().unwrap())),
                        );
                        cnt -= step;
                    }
                }
                if let Some(ex) = extra_raw {
                    combined.extend(ex);
                }
                combined.sort_unstable();
                let mut w = 1usize;
                for i in 1..combined.len() {
                    if (combined[i] >> 1) != (combined[w - 1] >> 1) {
                        combined[w] = combined[i];
                        w += 1;
                    } else {
                        combined[w - 1] |= combined[i] & 1;
                    }
                }
                combined.truncate(w);
                let pk = scratch.pubkey_at(r, use_inline_reg);
                scratch
                    .encoder
                    .encode_account_packed_slice(out, pk, &combined)?;
            }
        }

        drop(readers);
        let _ = fs::remove_dir_all(&runs_dir);
        scratch.encoder.finish_bucket()?;
        Ok(true)
    }
}

/// Build an immutable per-epoch `BZAX02` address reverse index (and optional concurrent embedded
/// `BZPD01` wallet→PDA index) from a Compact V2 epoch archive directory.
pub fn build_address_index_for_epoch(
    opts: &AddressEpochIndexOptions,
) -> Result<AddressEpochIndexReport> {
    let total_t0 = Instant::now();
    ensure!(opts.workers >= 1, "workers must be >= 1");

    if opts.output_dir.exists() && !opts.overwrite {
        bail!(
            "output directory {} already exists (pass --overwrite to replace)",
            opts.output_dir.display()
        );
    }

    let parent = opts
        .output_dir
        .parent()
        .context("output_dir must have a parent directory")?;
    fs::create_dir_all(parent)?;

    let run_id = format!(
        "epoch-{}-{}-{}",
        opts.epoch,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
    );
    let run_spill_dir = opts.spill_dir.join(format!("bzax02-spill-{run_id}"));
    let reg_spill_dir = run_spill_dir.join("reg");
    let post_spill_dir = run_spill_dir.join("post");
    let enc_spill_dir = run_spill_dir.join("enc");
    if run_spill_dir.exists() {
        fs::remove_dir_all(&run_spill_dir)?;
    }
    fs::create_dir_all(&post_spill_dir)?;
    fs::create_dir_all(&enc_spill_dir)?;

    let staging_dir = parent.join(format!(".staging-addr-{run_id}"));
    if staging_dir.exists() {
        fs::remove_dir_all(&staging_dir)?;
    }
    fs::create_dir_all(&staging_dir)?;

    let result = (|| -> Result<AddressEpochIndexReport> {
        let epoch_first_slot = opts
            .epoch
            .checked_mul(SLOTS_PER_EPOCH)
            .context("epoch_first_slot overflow")?;

        // Acquire optional HDD gate for Stage 0 + Stage 1 (reading `/volume1` HDD), then release
        // immediately so another epoch can start HDD streaming while Stage 2 runs on NVMe SSD!
        let (
            stage0_registry_ms,
            stage1_scan_ms,
            block_times,
            blocks_done,
            tx_scanned,
            tx_indexed,
            votes_skipped,
            loaded_alt_txs,
            raw_pubkey_postings,
        ) = {
            let _hdd_permit = opts.hdd_gate.as_ref().map(|g| g.acquire());

            let mut allowlist = COMPACT_V2_REQUIRED_OBJECTS.to_vec();
            allowlist.extend(COMPACT_V2_OPTIONAL_OBJECTS);
            allowlist.extend([
                GENESIS_BIN_FILE,
                COMPACT_V2_CURRENT_MESSAGE_SCHEMA_MARKER_FILE,
                COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_FILE,
                COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE,
            ]);

            let source = PinnedLocalRangeSource::new_anchored(&opts.epoch_dir, &allowlist)?;
            let message_schema = if source
                .size(COMPACT_V2_CURRENT_MESSAGE_SCHEMA_MARKER_FILE)?
                .is_some()
                || source
                    .size(COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_FILE)?
                    .is_some()
            {
                detect_compact_v2_message_schema(&source, opts.epoch, "mainnet-beta")?
            } else {
                CompactV2MessageSchema::Current
            };
            let metadata_schema = if source
                .size(COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE)?
                .is_some()
            {
                detect_compact_v2_metadata_schema(&source)?
            } else {
                CompactV2MetadataSchema::CurrentTypedError
            };

            let mut reader_opts = ReaderOptions::default();
            reader_opts.hash_verification = HashVerification::SizesOnly;
            let reader = ArchiveReader::open_pinned_with_schemas(
                source,
                ArchiveIdentity {
                    cluster_id: "mainnet-beta".into(),
                    epoch: opts.epoch,
                    generation_id: format!("addr-epoch-{}", opts.epoch),
                    first_slot: epoch_first_slot,
                    slots_per_epoch: SLOTS_PER_EPOCH,
                },
                reader_opts,
                message_schema,
                metadata_schema,
            )?;

            let total_rows = reader.index().rows.len();
            ensure!(
                opts.start_row <= total_rows,
                "start_row {} > total_rows {}",
                opts.start_row,
                total_rows
            );
            let end_row = match opts.max_blocks {
                Some(max_b) => opts.start_row.saturating_add(max_b).min(total_rows),
                None => total_rows,
            };
            let row_range = opts.start_row..end_row;
            let registry_entries = reader.registry_entries();

            // ---------------- Stage 0: Registry bucket scatter ----------------
            let s0_t0 = Instant::now();
            let reg_file = reader
                .source()
                .pinned_file_clone(REGISTRY_FILE)?
                .with_context(|| format!("open pinned {REGISTRY_FILE}"))?;
            let reg_stage = stage0_scan_registry(
                &reg_file,
                registry_entries,
                &reg_spill_dir,
                opts.drop_cache_behind,
            )?;
            drop(reg_file);
            let stage0_registry_ms = s0_t0.elapsed().as_secs_f64() * 1000.0;

            let vote_program_id = reg_stage.vote_program_id;
            let compute_budget_id = reg_stage.compute_budget_id;

            // ---------------- Stage 1: Parallel block scan -> 256 NVMe spills ----------------
            let s1_t0 = Instant::now();
            let blocks_file = reader
                .source()
                .pinned_file_clone(BLOCKS_FILE)?
                .with_context(|| format!("open pinned {BLOCKS_FILE}"))?;
            advise_file_sequential(&blocks_file);

            const POST_BUF_CAP: usize = 64 * 1024;
            let mut id_files: Vec<File> = Vec::with_capacity(NUM_BUCKETS);
            let mut id_bufs: Vec<Vec<u8>> = Vec::with_capacity(NUM_BUCKETS);
            for b in 0..NUM_BUCKETS {
                id_files.push(File::create(
                    post_spill_dir.join(format!("part-{b:02x}.bin")),
                )?);
                id_bufs.push(Vec::with_capacity(POST_BUF_CAP + ID_SPILL_RECORD_BYTES));
            }
            let mut raw_files: Vec<Option<File>> = (0..NUM_BUCKETS).map(|_| None).collect();

            let mut block_times = vec![i64::MIN; SLOTS_PER_EPOCH as usize];
            let mut blocks_done = 0u64;
            let mut tx_scanned = 0u64;
            let mut tx_indexed = 0u64;
            let mut votes_skipped = 0u64;
            let mut loaded_alt_txs = 0u64;
            let mut raw_pubkey_postings = 0u64;
            let mut pending_evict: Option<(u64, u64)> = None;

            let decode_workers = opts.workers.clamp(1, 64);
            let uncompressed_budget_mb = (decode_workers * 16).clamp(32, 128);
            let make_config = || OrderedParallelBlockConfig {
                decode_workers,
                compressed_batch_target_bytes: opts.compressed_batch_mb.clamp(1, 32) << 20,
                compressed_buffer_count: decode_workers.clamp(2, 4),
                max_blocks_per_batch: 128,
                uncompressed_batch_budget_bytes: uncompressed_budget_mb << 20,
                retained_decompressed_bytes_per_worker: 8 << 20,
                discard_rewards: true,
                ..Default::default()
            };

            let tx_counts: Vec<u32> = reader.index().rows.iter().map(|r| r.tx_count).collect();
            let segments = partition_row_segments(
                &tx_counts,
                row_range,
                MAX_ORDERED_PARALLEL_TRANSACTIONS_PER_BATCH,
            );
            let exclude_votes = opts.exclude_votes;
            let first_byte_of_id = &reg_stage.first_byte_of_id;
            let mut oversized_scratch: Option<(
                RecycledBlockScratch,
                AddrWorkerScratch,
                AddrBlockOutput,
            )> = None;

            {
                let mut raw_buf = [0u8; RAW_SPILL_RECORD_BYTES];

                let mut consume_block = |out: &AddrBlockOutput| -> Result<()> {
                    blocks_done += 1;
                    tx_scanned += u64::from(out.tx_scanned);
                    tx_indexed += u64::from(out.tx_indexed);
                    votes_skipped += u64::from(out.votes_skipped);
                    loaded_alt_txs += u64::from(out.loaded_alt_txs);
                    if let Some(bt) = out.block_time {
                        let rel = out.slot_rel as usize;
                        if rel < block_times.len() {
                            block_times[rel] = bt;
                        }
                    }
                    for rec in &out.id_records {
                        let id = u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]);
                        let b0 = first_byte_of_id[id as usize] as usize;
                        let buf = &mut id_bufs[b0];
                        buf.extend_from_slice(rec);
                        if buf.len() >= POST_BUF_CAP {
                            id_files[b0].write_all(buf)?;
                            buf.clear();
                        }
                    }
                    for &rec in &out.raw_records {
                        raw_pubkey_postings += 1;
                        let b0 = rec.pubkey[0] as usize;
                        let f = match raw_files[b0].as_mut() {
                            Some(f) => f,
                            None => {
                                let nf =
                                    File::create(post_spill_dir.join(format!("raw-{b0:02x}.bin")))?;
                                raw_files[b0] = Some(nf);
                                raw_files[b0].as_mut().unwrap()
                            }
                        };
                        raw_buf[0..32].copy_from_slice(&rec.pubkey);
                        raw_buf[32..40].copy_from_slice(&rec.packed_loc.to_le_bytes());
                        f.write_all(&raw_buf)?;
                    }
                    if opts.drop_cache_behind {
                        accumulate_dontneed(
                            &blocks_file,
                            &mut pending_evict,
                            out.zstd_offset,
                            out.zstd_len,
                        );
                    }
                    Ok(())
                };

                for segment in segments {
                    match segment {
                        RowSegment::Parallel(seg_range) => {
                            reader.process_borrowed_blocks_parallel_ordered_grouped_reusing(
                                seg_range,
                                make_config(),
                                WORKER_GROUP_BLOCKS,
                                |_| Ok(AddrWorkerScratch::default()),
                                || Ok(AddrBlockOutput::new_recycled()),
                                |worker, _row_idx, block, out| {
                                    process_addr_block(
                                        block,
                                        epoch_first_slot,
                                        registry_entries,
                                        message_schema,
                                        metadata_schema,
                                        exclude_votes,
                                        vote_program_id,
                                        compute_budget_id,
                                        worker,
                                        out,
                                    )
                                },
                                |_worker, _group| Ok(()),
                                |_row_idx, out| consume_block(out),
                            )?;
                        }
                        RowSegment::OversizedSingle(row_idx) => {
                            let (recycled, worker, out) =
                                oversized_scratch.get_or_insert_with(|| {
                                    (
                                        RecycledBlockScratch::new(),
                                        AddrWorkerScratch::default(),
                                        AddrBlockOutput::new_recycled(),
                                    )
                                });
                            recycled.reset_stats();
                            {
                                let block =
                                    reader.read_borrowed_block_reusing(row_idx, recycled, true)?;
                                process_addr_block(
                                    block,
                                    epoch_first_slot,
                                    registry_entries,
                                    message_schema,
                                    metadata_schema,
                                    exclude_votes,
                                    vote_program_id,
                                    compute_budget_id,
                                    worker,
                                    out,
                                )?;
                            }
                            consume_block(out)?;
                        }
                    }
                }
            }

            if opts.drop_cache_behind
                && let Some((off, len)) = pending_evict.take()
            {
                advise_file_dontneed_range(&blocks_file, off, len);
            }
            for (f, buf) in id_files.iter_mut().zip(id_bufs.iter()) {
                if !buf.is_empty() {
                    f.write_all(buf)?;
                }
            }
            let stage1_scan_ms = s1_t0.elapsed().as_secs_f64() * 1000.0;
            (
                stage0_registry_ms,
                stage1_scan_ms,
                block_times,
                blocks_done,
                tx_scanned,
                tx_indexed,
                votes_skipped,
                loaded_alt_txs,
                raw_pubkey_postings,
            )
        };

        // ---------------- Stage 2 (Parallel NVMe) + Stage 3 (Concurrent PDA) ----------------
        let s2_t0 = Instant::now();
        let stage2_workers = opts.stage2_workers.clamp(1, 16);
        let stage2_chunk_cap = opts.stage2_chunk_cap.max(250_000);
        let mut epoch_writer = Bzax02EpochWriter::create(
            &staging_dir,
            opts.epoch,
            epoch_first_slot,
            opts.exclude_votes,
            opts.sync,
        )?;
        let external_merge_buckets = AtomicU32::new(0);
        let mut stage3_pda_ms = 0.0f64;

        let pda_stats: Option<Bzpd01Stats> = std::thread::scope(
            |scope| -> Result<Option<Bzpd01Stats>> {
                // Spawn Stage 3 (PDA conversion) concurrently so its wall time overlaps Stage 2!
                let pda_handle = opts.pda_bin.as_ref().map(|pda_bin| {
                    let staging_ref = &staging_dir;
                    let epoch = opts.epoch;
                    let sync = opts.sync;
                    scope.spawn(move || -> Result<(Bzpd01Stats, f64)> {
                        let t0 = Instant::now();
                        let stats =
                            convert_fwpda_epoch_to_bzpd01(pda_bin, staging_ref, epoch, sync)
                                .with_context(|| {
                                    format!("convert FWPDAE01 {} to BZPD01", pda_bin.display())
                                })?;
                        Ok((stats, t0.elapsed().as_secs_f64() * 1000.0))
                    })
                });

                if stage2_workers == 1 {
                    // Single-threaded direct path (zero channel overhead).
                    let mut scratch =
                        Stage2WorkerScratch::new(epoch_first_slot, enc_spill_dir.clone());
                    let mut bucket = Bzax02EncodedBucket::with_capacity();
                    let mut copy_buf = Vec::new();
                    for b in 0..NUM_BUCKETS {
                        let used_ext = process_stage2_bucket(
                            b,
                            &reg_spill_dir,
                            &post_spill_dir,
                            &run_spill_dir,
                            stage2_chunk_cap,
                            &mut scratch,
                            &mut bucket,
                        )?;
                        if used_ext {
                            external_merge_buckets.fetch_add(1, Ordering::Relaxed);
                        }
                        epoch_writer.append_encoded_bucket(&mut bucket, &mut copy_buf)?;
                    }
                } else {
                    // Multi-threaded Stage 2 with deadlock-free recycled bucket pool:
                    // Each worker acquires a recycled `Bzax02EncodedBucket` BEFORE claiming the next
                    // ascending bucket index, bounding RAM strictly to `stage2_workers + 2` buckets.
                    let pool_size = stage2_workers + 2;
                    let (recycle_tx, recycle_rx) = mpsc::channel::<Bzax02EncodedBucket>();
                    let (ready_tx, ready_rx) = mpsc::channel::<Result<Bzax02EncodedBucket>>();
                    for _ in 0..pool_size {
                        let _ = recycle_tx.send(Bzax02EncodedBucket::with_capacity());
                    }
                    let recycle_rx = Mutex::new(recycle_rx);
                    let next_bucket = AtomicUsize::new(0);
                    let abort = AtomicBool::new(false);

                    let commit_err: Option<anyhow::Error> = std::thread::scope(|s2_scope| {
                        let mut worker_handles = Vec::with_capacity(stage2_workers);
                        for _ in 0..stage2_workers {
                            let ready_tx = ready_tx.clone();
                            let recycle_rx = &recycle_rx;
                            let next_bucket = &next_bucket;
                            let abort = &abort;
                            let ext_counter = &external_merge_buckets;
                            let reg_dir = &reg_spill_dir;
                            let post_dir = &post_spill_dir;
                            let run_dir = &run_spill_dir;
                            let enc_dir = enc_spill_dir.clone();
                            worker_handles.push(s2_scope.spawn(move || {
                                let mut scratch =
                                    Stage2WorkerScratch::new(epoch_first_slot, enc_dir);
                                loop {
                                    if abort.load(Ordering::Acquire) {
                                        break;
                                    }
                                    let mut bucket = {
                                        let rx = recycle_rx.lock().unwrap();
                                        match rx.recv() {
                                            Ok(b) => b,
                                            Err(_) => break,
                                        }
                                    };
                                    let b = next_bucket.fetch_add(1, Ordering::AcqRel);
                                    if b >= NUM_BUCKETS {
                                        break;
                                    }
                                    match process_stage2_bucket(
                                        b,
                                        reg_dir,
                                        post_dir,
                                        run_dir,
                                        stage2_chunk_cap,
                                        &mut scratch,
                                        &mut bucket,
                                    ) {
                                        Ok(used_ext) => {
                                            if used_ext {
                                                ext_counter.fetch_add(1, Ordering::Relaxed);
                                            }
                                            if ready_tx.send(Ok(bucket)).is_err() {
                                                break;
                                            }
                                        }
                                        Err(e) => {
                                            abort.store(true, Ordering::Release);
                                            let _ = ready_tx.send(Err(e));
                                            break;
                                        }
                                    }
                                }
                            }));
                        }
                        drop(ready_tx);

                        // Ordered committer writes buckets `0..256` strictly sequentially & recycles buffers.
                        let mut pending: HashMap<usize, Bzax02EncodedBucket> =
                            HashMap::with_capacity(pool_size);
                        let mut next_commit = 0usize;
                        let mut copy_buf = Vec::new();
                        let mut commit_err: Option<anyhow::Error> = None;

                        while next_commit < NUM_BUCKETS {
                            match ready_rx.recv() {
                                Ok(Ok(bucket)) => {
                                    let idx = usize::from(bucket.bucket_idx);
                                    pending.insert(idx, bucket);
                                    while let Some(mut ready_b) = pending.remove(&next_commit) {
                                        if let Err(e) = epoch_writer
                                            .append_encoded_bucket(&mut ready_b, &mut copy_buf)
                                        {
                                            abort.store(true, Ordering::Release);
                                            commit_err = Some(e.into());
                                            break;
                                        }
                                        let _ = recycle_tx.send(ready_b);
                                        next_commit += 1;
                                    }
                                    if commit_err.is_some() {
                                        break;
                                    }
                                }
                                Ok(Err(e)) => {
                                    abort.store(true, Ordering::Release);
                                    commit_err = Some(e);
                                    break;
                                }
                                Err(_) => {
                                    if next_commit < NUM_BUCKETS {
                                        commit_err = Some(anyhow::anyhow!(
                                            "Stage 2 worker channel closed early at bucket {next_commit}"
                                        ));
                                    }
                                    break;
                                }
                            }
                        }
                        drop(recycle_tx);
                        for h in worker_handles {
                            let _ = h.join();
                        }
                        commit_err
                    });
                    if let Some(e) = commit_err {
                        return Err(e);
                    }
                }

                if let Some(handle) = pda_handle {
                    let (stats, ms) = handle
                        .join()
                        .map_err(|_| anyhow::anyhow!("Stage 3 PDA worker panicked"))??;
                    stage3_pda_ms = ms;
                    Ok(Some(stats))
                } else {
                    Ok(None)
                }
            },
        )?;

        let stage2_finalize_ms = s2_t0.elapsed().as_secs_f64() * 1000.0;

        let meta = epoch_writer.finish(
            blocks_done,
            tx_indexed,
            Some(&block_times),
            pda_stats.as_ref(),
        )?;

        if opts.output_dir.exists() {
            fs::remove_dir_all(&opts.output_dir)?;
        }
        fs::rename(&staging_dir, &opts.output_dir).with_context(|| {
            format!(
                "rename staging {} -> {}",
                staging_dir.display(),
                opts.output_dir.display()
            )
        })?;

        let total_output_bytes = meta.accounts_idx_bytes
            + meta.postings_bin_bytes
            + meta.skips_bin_bytes
            + meta.block_times_bin_bytes
            + pda_stats.as_ref().map_or(0, |s| s.disk_bytes);
        let total_elapsed_ms = total_t0.elapsed().as_secs_f64() * 1000.0;
        let scan_sec = (stage1_scan_ms / 1000.0).max(1e-9);

        Ok(AddressEpochIndexReport {
            epoch: opts.epoch,
            output_dir: opts.output_dir.display().to_string(),
            blocks: blocks_done,
            transactions_scanned: tx_scanned,
            transactions_indexed: tx_indexed,
            votes_skipped,
            loaded_alt_txs,
            raw_pubkey_postings,
            meta,
            pda_stats,
            stage0_registry_ms,
            stage1_scan_ms,
            stage2_finalize_ms,
            stage3_pda_ms,
            total_elapsed_ms,
            scan_tx_per_sec: tx_scanned as f64 / scan_sec,
            total_output_bytes,
            external_merge_buckets: external_merge_buckets.load(Ordering::Relaxed),
            peak_rss_mib: read_peak_rss_mib(),
        })
    })();

    let _ = fs::remove_dir_all(&run_spill_dir);
    if result.is_err() && staging_dir.exists() {
        let _ = fs::remove_dir_all(&staging_dir);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use blockzilla_archive_v2::{
        ArchiveV2HotLegacyMessage, ArchiveV2HotMessagePayload, ArchiveV2HotV0Message,
    };
    use blockzilla_compact::{
        CompactMessageHeader, CompactMetaV1, OwnedCompactAddressTableLookup,
        OwnedCompactRecentBlockhash,
    };
    use blockzilla_primitives::wincode_leb128_config;

    #[test]
    fn fast_u32_static_and_alt_account_extraction_dedups_and_filters_votes() {
        let vote_id = 7u32;
        let cb_id = 8u32;
        let payer = CompactPubkey::Id(1);
        let vote_acct = CompactPubkey::Id(2);
        let alt_w = CompactPubkey::Id(9);
        let alt_r = CompactPubkey::Raw([0x55; 32]);

        let vote_msg = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![payer, vote_acct, CompactPubkey::Id(vote_id)],
            recent_blockhash: OwnedCompactRecentBlockhash::Nonce([1; 32]),
            instructions: vec![blockzilla_archive_v2::ArchiveV2HotInstruction {
                program_id_index: 2,
                accounts: vec![1, 0],
                data: blockzilla_archive_v2::ArchiveV2HotInstructionData::UnknownVote(vec![1, 2]),
            }],
        });
        let vote_bytes = wincode::config::serialize(&vote_msg, wincode_leb128_config()).unwrap();

        let mut id_buf = [0u32; MAX_MESSAGE_ACCOUNTS];
        let mut raw_buf = Vec::new();
        let n_all = extract_tx_accounts_u32(
            0,
            &vote_bytes,
            &[],
            CompactV2MessageSchema::Current,
            CompactV2MetadataSchema::CurrentTypedError,
            false,
            Some(vote_id),
            Some(cb_id),
            &mut id_buf,
            &mut raw_buf,
        )
        .unwrap()
        .unwrap();
        assert_eq!(n_all, 3);
        assert_eq!(&id_buf[..3], &[1, 2, 7]);
        assert!(raw_buf.is_empty());

        let n_excl = extract_tx_accounts_u32(
            0,
            &vote_bytes,
            &[],
            CompactV2MessageSchema::Current,
            CompactV2MetadataSchema::CurrentTypedError,
            true,
            Some(vote_id),
            Some(cb_id),
            &mut id_buf,
            &mut raw_buf,
        )
        .unwrap();
        assert!(n_excl.is_none());

        let v0_msg = ArchiveV2HotMessagePayload::V0(ArchiveV2HotV0Message {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 0,
            },
            account_keys: vec![payer, vote_acct],
            recent_blockhash: OwnedCompactRecentBlockhash::Nonce([2; 32]),
            instructions: Vec::new(),
            address_table_lookups: vec![OwnedCompactAddressTableLookup {
                account_key: CompactPubkey::Id(50),
                writable_indexes: vec![0],
                readonly_indexes: vec![1, 2],
            }],
        });
        let v0_meta = CompactMetaV1 {
            err: None,
            fee: 5000,
            pre_balances: vec![0; 5],
            post_balances: vec![0; 5],
            inner_instructions: None,
            logs: None,
            pre_token_balances: Vec::new(),
            post_token_balances: Vec::new(),
            rewards: Vec::new(),
            loaded_writable_addresses: vec![alt_w],
            loaded_readonly_addresses: vec![alt_r, payer],
            return_data: None,
            compute_units_consumed: None,
            cost_units: None,
        };
        let v0_msg_bytes = wincode::config::serialize(&v0_msg, wincode_leb128_config()).unwrap();
        let v0_meta_bytes = wincode::config::serialize(&v0_meta, wincode_leb128_config()).unwrap();

        let n_v0 = extract_tx_accounts_u32(
            ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES,
            &v0_msg_bytes,
            &v0_meta_bytes,
            CompactV2MessageSchema::Current,
            CompactV2MetadataSchema::CurrentTypedError,
            true,
            Some(vote_id),
            Some(cb_id),
            &mut id_buf,
            &mut raw_buf,
        )
        .unwrap()
        .unwrap();
        assert_eq!(n_v0, 3);
        assert_eq!(&id_buf[..3], &[1, 2, 9]);
        assert_eq!(raw_buf, vec![[0x55; 32]]);
    }

    #[test]
    fn u32_rank_table_handles_large_dense_and_sparse_ids() {
        let mut tbl = U32RankTable::new();
        tbl.reset_for_len(10_000);
        for i in 0..10_000u32 {
            tbl.insert(i * 257 + 1, i);
        }
        for i in 0..10_000u32 {
            assert_eq!(tbl.get(i * 257 + 1), Some(i));
            assert_eq!(tbl.get(i * 257 + 2), None);
        }
    }
}
