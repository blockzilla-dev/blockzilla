use std::{
    collections::{HashMap, HashSet},
    io::Read,
    ops::Range,
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread,
    time::{Duration, Instant},
};

use blockzilla_archive_v2::{
    ARCHIVE_V2_BLOCK_ACCESS_FILE, ARCHIVE_V2_BLOCK_ACCESS_INDEX_FILE,
    ARCHIVE_V2_BLOCKHASH_INDEX_V3_FILE, ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
    ARCHIVE_V2_FIRST_SEEN_REGISTRY_MANIFEST_FILE, ARCHIVE_V2_GET_BLOCK_INDEX_FILE,
    ARCHIVE_V2_HOT_INDEX_FLAG_DICTIONARY, ARCHIVE_V2_HOT_INDEX_FLAG_RAW_BLOCKS,
    ARCHIVE_V2_HOT_INDEX_HEADER_LEN, ARCHIVE_V2_HOT_INDEX_MAGIC, ARCHIVE_V2_HOT_INDEX_ROW_LEN,
    ARCHIVE_V2_HOT_INDEX_VERSION, ARCHIVE_V2_POH_FILE, ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
    ARCHIVE_V2_PUBKEY_HOT_SEED_FILE, ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE, ARCHIVE_V2_SHREDDING_FILE,
    ARCHIVE_V2_TX_FLAG_HAS_INNER_IX, ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES,
    ARCHIVE_V2_TX_FLAG_HAS_METADATA, ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES,
    ARCHIVE_V2_TX_FLAG_MESSAGE_V0, ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK,
    ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK, ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
    ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN,
    ARCHIVE_V3_DEFINITIVE_SERVING_NON_BLOCK_REQUIRED_FILES, ARCHIVE_V3_FRAME0_VERSION_V5,
    ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD, ARCHIVE_V3_HOT_INDEX_KNOWN_FLAGS,
    ARCHIVE_V3_HOT_INDEX_VERSION, ARCHIVE_V3_KNOWN_TX_FLAGS,
    ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN, ARCHIVE_V3_REGISTRY_ORDER_FIRST_SEEN,
    ARCHIVE_V3_REPLAY_PROVENANCE_TX_FLAGS, ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN,
    ARCHIVE_V3_SLOT_OFFSETS_MAX_SLOT_COUNT, ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN_V4,
    ArchiveV2HotBlockBlob, ArchiveV2HotBlockHeader, ArchiveV2HotBlockIndex,
    ArchiveV2HotBlockIndexRow, ArchiveV2HotMessagePayload, ArchiveV2HotMetaRecord,
    ArchiveV2HotTxRow, ArchiveV2HotTxRowIter, ArchiveV3Frame0Header, ArchiveV3Frame0V6,
    ArchiveV3SlotOffsetsEntry, ArchiveV3SlotOffsetsHeader, BorrowedArchiveV2HotBlockBlob,
    BorrowedArchiveV2HotBlockBlobWithoutRewards, CAR_SLOT_META_FILE, FRAME0_SIDECAR_DATA,
    FRAME0_SIDECAR_V3_HEADER_LEN, V3DecodeScratch, V3Frame0BlockFilter, V3KeySource,
    V3TxAccountScanMode, V3TxAccountScanScratch, V3TxAccountsRef, V6BlockContext, V6ConsensusMeta,
    V6DecodeScratch, V6F1aScanScratch, V6TxAccountLidsRef,
    WINCODE_ARCHIVE_V2_FLAG_ALL_PUBKEY_REF_COUNTS, WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY,
    WINCODE_ARCHIVE_V2_FLAG_LEB128, WINCODE_ARCHIVE_V2_FLAG_NO_REGISTRY,
    WINCODE_ARCHIVE_V2_HOT_BLOCK_VERSION, WINCODE_ARCHIVE_V3_FLAG_COMPACT_HOT_PAYLOAD,
    WINCODE_ARCHIVE_V3_FLAG_HAS_REPLAY_BACKFILLED_METADATA, WINCODE_ARCHIVE_V3_HOT_BLOCK_VERSION,
    WINCODE_ARCHIVE_V3_KNOWN_META_FLAGS, WincodeArchiveV2Footer, WincodeArchiveV2Genesis,
    archive_v3_blocks_file_name, archive_v3_blocks_shard_file_name, decode_frame0_v3_header,
    decode_merged_blockhash_registry_header_v3, decode_slot_offsets_v3_header,
    decode_v3_concat_uncompressed_with_context_and_scratch,
    decode_v3_concat_uncompressed_with_keys_and_scratch,
    decode_v3_concat_uncompressed_with_scratch, decode_v3_frame0,
    decode_v3_frame0_into_with_context, decode_v3_frame0_prefix_with_context,
    decode_v3_frame0_with_context, decode_v3_frames_to_hot_block_with_keys_and_scratch,
    decode_v3_frames_to_hot_block_with_scratch, decode_v6_frame_c_consensus_only, decode_v6_frame0,
    decode_v6_frame0_into, decode_v6_frames_selective_into, deserialize_archive_v2_hot_block_blob,
    deserialize_archive_v2_hot_block_blob_borrowed_current,
    deserialize_archive_v2_hot_block_blob_borrowed_current_without_rewards,
    deserialize_archive_v3_hot_block_blob, deserialize_archive_v3_hot_block_blob_borrowed,
    deserialize_archive_v3_hot_block_blob_borrowed_without_rewards, empty_hot_block_blob,
    find_v6_f1a_matching_txs, find_v6_frame_c_matching_vote_txs, frame0_v3_data_offset,
    frame0_v3_expected_file_len, interleave_sigs_by_vote_bitmap, is_frame0_v3,
    is_merged_blockhash_registry_v3, is_prev_blockhash_tail_v3, is_v3_frame0_v5,
    is_valid_archive_v3_zstd_level, parse_slot_offsets_v3_file, slot_offsets_v3_shard_lengths,
    split_v6_frame_c_compressed, v3_frame0_matches_filter_raw_for_slot_with_scratch,
    v6_frame0_matches_filter_raw, visit_v3_block_tx_accounts_from_f1a_only_with_scratch,
    visit_v3_block_tx_accounts_with_scratch, visit_v6_f1a_accounts,
};
use blockzilla_compact::CompactMetaV1;
use blockzilla_primitives::{CompactPubkey, VOTE_PROGRAM_ID, wincode_leb128_config};
use sha2::{Digest, Sha256};

use crate::{
    BlockhashResolver, Error, MAX_BLOCKHASH_REGISTRY_BYTES, PREVIOUS_BLOCKHASH_CURRENT_RECORD_LEN,
    PREVIOUS_BLOCKHASH_TAIL_CAPACITY, PreviousBlockhashTail, PreviousBlockhashTailSchema, Result,
    VoteHashRegistry,
    descriptor::{
        ArchiveDescriptor, ArchiveIdentity, ArchiveSourceBinding, COMPACT_V2_OPTIONAL_OBJECTS,
        COMPACT_V2_REQUIRED_OBJECTS,
    },
    detect_previous_blockhash_tail,
    manifest::{
        BLOCK_INDEX_FILE, BLOCKS_FILE, DEFINITIVE_V3_GENERATION_MANIFEST_FILE,
        GENERATION_MANIFEST_FILE, GENESIS_BIN_FILE, GenerationManifest, META_FILE,
        OperatorTrustedLocalDescriptor, REGISTRY_FILE, REQUIRED_GENERATION_FILES, SIGNATURES_FILE,
        V3_BLOCKS_FILE, V3_SLOT_OFFSETS_FILE, decode_sha256, hex_lower,
    },
    message_schema::{
        CompactV2MessageSchema, CompactV2MessageSchemaError, decode_compact_v2_message,
        select_compact_v2_message_schema,
    },
    metadata_schema::{
        CompactV2MetadataSchema, CompactV2MetadataSchemaError, decode_compact_v2_metadata,
        select_compact_v2_metadata_schema,
    },
    pubkey_registry::MmapPubkeyRegistry,
    source::{PinnedLocalRangeSource, RangeSource, RangeSourceReader},
};

const DEFAULT_IO_CHUNK_SIZE: usize = 8 * 1024 * 1024;
const DEFAULT_MAX_BLOCK_BYTES: usize = 256 * 1024 * 1024;
const DEFAULT_MAX_COMPRESSED_FRAME_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_PREFETCH_BYTES: usize = 64 * 1024 * 1024;
const MAX_GATEWAY_RANGE_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_MAX_META_FRAME_BYTES: usize = 256 * 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_GENESIS_BIN_BYTES: usize = 10_000_000;
const KNOWN_HOT_TX_FLAGS: u32 = (1 << 11) - 1;
/// Tag bit in `SignatureReference.first_ordinal` for `BZSLOF3! v4` (`BZV3 v6`) archives,
/// packing `(block_id << 24) | local_sig_index` so per-tx signature reads stay exact even when
/// `slot_offsets.bin` v4 stores only `main_sig_units` and votes live in Frame `C`.
const V6_PACKED_SIG_ORDINAL_BIT: u64 = 1u64 << 63;
const ARCHIVE_V2_HOT_META_GENESIS_TAG: u8 = 1;
const HISTORICAL_EPOCH0_HOT_META_GENESIS_TAG: u8 = 4;

/// Reusable storage for independent borrowed block reads.
///
/// Create one scratch value per worker. Compressed input, the zstd decoder and
/// decompressed output stay with that worker and are reused for every block.
/// A block returned by [`ArchiveReader::read_borrowed_block_reusing`] borrows
/// this storage, so it cannot be queued or retained across the next read.
#[derive(Default)]
pub struct RecycledBlockScratch {
    compressed: Vec<u8>,
    decompressor: Option<zstd::bulk::Decompressor<'static>>,
    decompressed: Vec<u8>,
    v3_scratch: V3DecodeScratch,
    stats: RecycledBlockStats,
}

impl RecycledBlockScratch {
    pub fn new() -> Self {
        Self::default()
    }

    /// Measurements accumulated since construction or [`Self::reset_stats`].
    pub fn stats(&self) -> RecycledBlockStats {
        self.stats
    }

    /// Clear measurements without releasing the recycled allocations.
    pub fn reset_stats(&mut self) {
        self.stats = RecycledBlockStats::default();
    }
}

/// Coarse measurements for one worker's recycled borrowed reads.
///
/// Timers surround each source read and each exact zstd/decode operation. No
/// timing is added inside message or metadata loops.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RecycledBlockStats {
    pub block_count: u64,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    pub source_read_wall_time: Duration,
    pub decompress_decode_wall_time: Duration,
    pub compressed_buffer_growths: u64,
    pub decompressed_buffer_growths: u64,
    pub compressed_buffer_capacity: usize,
    pub decompressed_buffer_capacity: usize,
}

pub const MAX_ORDERED_PARALLEL_DECODE_WORKERS: usize = 128;
pub const MAX_ORDERED_PARALLEL_COMPRESSED_BUFFERS: usize = 16;
pub const MAX_ORDERED_PARALLEL_BLOCKS_PER_BATCH: usize = 65_536;
/// Hard bound for caller-owned transaction projections retained in one batch.
pub const MAX_ORDERED_PARALLEL_TRANSACTIONS_PER_BATCH: u64 = 131_072;
pub const MAX_ORDERED_PARALLEL_UNCOMPRESSED_BATCH_BYTES: usize = 1024 * 1024 * 1024;
pub const MAX_ORDERED_PARALLEL_RETAINED_DECOMPRESSED_BYTES: usize = 4 * 1024 * 1024 * 1024;
/// Largest [`NetworkInputConfig::workers`] value.
///
/// An object store with a high time to first byte needs many range requests
/// in flight. `max_buffer_bytes` still limits the compressed memory: the
/// reader starts at most `max_buffer_bytes / largest_range` workers.
pub const MAX_NETWORK_INPUT_WORKERS: usize = 256;
/// Largest [`NetworkInputConfig::max_buffer_bytes`] value.
pub const MAX_NETWORK_INPUT_BUFFER_BYTES: usize = 16 * 1024 * 1024 * 1024;

static NEXT_READER_ID: AtomicU64 = AtomicU64::new(1);

/// Network download geometry, independent of decoded-block admission limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkInputConfig {
    /// Concurrent range requests, in `1..=MAX_NETWORK_INPUT_WORKERS`. Each
    /// request owns one compressed buffer. The reader starts at most
    /// `max_buffer_bytes / largest_range` workers, and not more workers than
    /// planned ranges.
    pub workers: usize,
    /// Target range size; must not exceed `max_buffer_bytes`.
    pub range_bytes: usize,
    /// Includes free, downloading, queued and decoder-held compressed buffers.
    /// At most [`MAX_NETWORK_INPUT_BUFFER_BYTES`].
    pub max_buffer_bytes: usize,
}

impl Default for NetworkInputConfig {
    fn default() -> Self {
        Self {
            workers: 8,
            range_bytes: 32 * 1024 * 1024,
            max_buffer_bytes: 256 * 1024 * 1024,
        }
    }
}

/// Bounded resources for monotonic block I/O with parallel borrowed decoding.
///
/// Local input reads frame-aligned ranges serially. Remote input uses bounded
/// concurrent reads and publishes them in offset order. Private worker
/// threads project the blocks in parallel, and the coordinator
/// publishes owned projection results in exact block-index order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrderedParallelBlockConfig {
    /// Opt-in remote input window. Local sources keep their existing read plan.
    pub network_input: Option<NetworkInputConfig>,
    /// Target compressed bytes in one frame-aligned read. The reader's
    /// admitted `prefetch_bytes` option is an additional upper bound. One
    /// frame is always admitted when it alone is larger than this target.
    pub compressed_batch_target_bytes: usize,
    /// Maximum declared uncompressed bytes in one batch. One oversized block
    /// is still admitted by itself.
    pub uncompressed_batch_budget_bytes: usize,
    /// Maximum blocks in one compressed read batch. The rolling result window
    /// is at most twice the smaller of this limit and four blocks per worker.
    pub max_blocks_per_batch: usize,
    /// Number of compressed `Vec` tokens recycled between producer and
    /// workers. Three permits one fill, one decode, and one queued batch.
    /// When `network_input` applies, the network window sets the token count
    /// (see [`NetworkInputConfig::workers`]).
    pub compressed_buffer_count: usize,
    /// Private threads for borrowed decoding and projection.
    pub decode_workers: usize,
    /// Largest decompression-buffer capacity retained by each worker between
    /// blocks. Larger buffers are released after their projection completes.
    pub retained_decompressed_bytes_per_worker: usize,
    /// Validate current-schema rewards but do not retain them. An exact archive
    /// converter must keep this false.
    pub discard_rewards: bool,
}

impl Default for OrderedParallelBlockConfig {
    fn default() -> Self {
        Self {
            network_input: None,
            compressed_batch_target_bytes: DEFAULT_PREFETCH_BYTES,
            uncompressed_batch_budget_bytes: DEFAULT_MAX_BLOCK_BYTES,
            max_blocks_per_batch: 8_192,
            compressed_buffer_count: 3,
            decode_workers: 4,
            retained_decompressed_bytes_per_worker: 32 * 1024 * 1024,
            discard_rewards: false,
        }
    }
}

/// Coarse measurements from one ordered parallel block pass.
///
/// Durations are measured around reads, block callbacks, and queue waits. No timing is added to
/// message, metadata, or transaction loops.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OrderedParallelBlockStats {
    pub input_workers: usize,
    pub input_buffer_count: usize,
    /// Reserved compressed capacity for the remote window, zero for legacy input.
    pub input_buffer_capacity_bytes: usize,
    pub block_count: u64,
    pub batch_count: u64,
    /// Distinct private workers that decoded at least one block.
    pub effective_workers: usize,
    /// Peak simultaneous decode-and-project callbacks.
    pub max_active_workers: usize,
    /// Largest logical admission group (at most four blocks per worker).
    pub max_blocks_per_batch: usize,
    /// Largest transaction count in one logical admission group.
    pub max_transactions_per_batch: u64,
    /// Peak admitted blocks, including the output held by the ordered sink.
    pub max_in_flight_blocks: usize,
    /// Peak declared transactions admitted but not yet consumed.
    pub max_in_flight_transactions: u64,
    /// Peak declared uncompressed bytes admitted but not yet consumed. This is
    /// input geometry, not retained heap size or process memory usage.
    pub max_in_flight_declared_uncompressed_bytes: u64,
    pub read_call_count: u64,
    pub compressed_bytes: u64,
    /// Sum of input request durations; concurrent requests overlap in wall time.
    pub producer_read_wall_time: Duration,
    /// Elapsed span from first admission to last projection completion,
    /// including gaps waiting for input or ordered-consumer capacity.
    pub coordinator_decode_project_wall_time: Duration,
    /// Ordered sink time; overlaps decode/projection within the rolling window.
    pub coordinator_consume_wall_time: Duration,
    /// Dispatcher time waiting for the ordered consumer to release admission capacity.
    pub coordinator_wait_for_projection_buffer_time: Duration,
    /// Zero for the rolling pipeline: workers publish into reserved result slots.
    pub coordinator_wait_to_send_result_time: Duration,
    /// Sum of worker time spent in zstd expansion and the exact outer block
    /// decode. This can exceed wall time because workers run in parallel.
    pub worker_decompress_decode_sum_time: Duration,
    /// Sum of caller projection time after the borrowed block is ready. This
    /// can exceed wall time because workers run in parallel.
    pub worker_projection_sum_time: Duration,
    pub producer_wait_for_free_buffer_time: Duration,
    pub coordinator_wait_for_ready_batch_time: Duration,
    pub max_compressed_batch_bytes: usize,
    pub max_declared_uncompressed_batch_bytes: u64,
    /// Largest decompression allocation retained by any worker after applying
    /// `retained_decompressed_bytes_per_worker`.
    pub max_retained_decompressed_buffer_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashVerification {
    /// Check object presence and exact lengths, then hash every manifest file.
    AllFiles,
    /// Hash the downloaded/cacheable control plane (`registry.bin`, the block
    /// index and publication metadata), while size-checking remote blocks and
    /// signatures. This is the intended HTTP streaming policy. The gateway
    /// must serve an immutable generation over authenticated TLS.
    ControlFiles,
    /// Check object presence and exact lengths only. This is useful when the
    /// transport already verified downloaded immutable files; block decoding
    /// and all structural checks remain enabled.
    SizesOnly,
}

/// How an [`ArchiveReader`] obtained its generation identity.
///
/// A published reader parsed a generation manifest. An operator-trusted
/// reader used caller-supplied identity and structural checks only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveReaderSourceKind {
    PublishedManifest,
    OperatorTrusted,
    ObjectSetBound,
}

/// Identity and inventory used by one open Compact V2 reader.
///
/// The local variant is intentionally not a publication manifest. It contains
/// operator-supplied identity and sizes observed through a pinned local source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveGenerationDescriptor {
    PublishedManifest(GenerationManifest),
    OperatorTrustedLocal(OperatorTrustedLocalDescriptor),
    ObjectSet(ArchiveDescriptor),
}

#[derive(Debug, Clone)]
pub struct OpenOptions {
    pub hash_verification: HashVerification,
    /// Exact first slot for the epoch when the caller has an authoritative
    /// warm-up-aware schedule. When absent, the schema-v1 manifest's legacy
    /// fixed-width epoch window is used for compatibility.
    pub epoch_first_slot: Option<u64>,
    pub io_chunk_size: usize,
    pub max_block_bytes: usize,
    pub max_compressed_frame_bytes: usize,
    pub max_meta_frame_bytes: usize,
    /// Maximum contiguous blocks range fetched by sequential iterators. The
    /// gateway contract caps a single range at 64 MiB.
    pub prefetch_bytes: usize,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self {
            hash_verification: HashVerification::AllFiles,
            epoch_first_slot: None,
            io_chunk_size: DEFAULT_IO_CHUNK_SIZE,
            max_block_bytes: DEFAULT_MAX_BLOCK_BYTES,
            max_compressed_frame_bytes: DEFAULT_MAX_COMPRESSED_FRAME_BYTES,
            max_meta_frame_bytes: DEFAULT_MAX_META_FRAME_BYTES,
            prefetch_bytes: DEFAULT_PREFETCH_BYTES,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GenerationBinding {
    pub generation_digest: [u8; 32],
    pub registry_sha256: [u8; 32],
}

/// The registry IDs of one compiled filter, sorted for a lookup without allocation.
///
/// A filtered scan checks each account reference of each transaction here.
/// An ID outside `[minimum, maximum]` returns after two compares. Small sets
/// use a linear scan. Larger sets use a binary search. Membership is equal to
/// the membership of a `HashSet<u32>` with the same IDs.
#[derive(Debug, Clone)]
struct RegistryIdSet {
    sorted: Box<[u32]>,
    minimum: u32,
    maximum: u32,
}

impl RegistryIdSet {
    const LINEAR_LIMIT: usize = 16;

    fn new(ids: impl IntoIterator<Item = u32>) -> Self {
        let mut sorted: Vec<u32> = ids.into_iter().collect();
        sorted.sort_unstable();
        sorted.dedup();
        let (minimum, maximum) = match (sorted.first(), sorted.last()) {
            (Some(&minimum), Some(&maximum)) => (minimum, maximum),
            // An empty set: no ID satisfies minimum <= id <= maximum.
            _ => (u32::MAX, 0),
        };
        Self {
            sorted: sorted.into_boxed_slice(),
            minimum,
            maximum,
        }
    }

    #[inline]
    fn contains(&self, id: &u32) -> bool {
        let id = *id;
        if id < self.minimum || id > self.maximum {
            return false;
        }
        if self.sorted.len() <= Self::LINEAR_LIMIT {
            // The IDs are sorted, so the first ID at or above `id` decides.
            for &candidate in self.sorted.iter() {
                if candidate >= id {
                    return candidate == id;
                }
            }
            false
        } else {
            self.sorted.binary_search(&id).is_ok()
        }
    }

    fn len(&self) -> usize {
        self.sorted.len()
    }
}

/// Selective V3 frame-decoding mode for [`ArchiveReader::read_block_frames`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V3FrameMode {
    /// Frames 0 + 1 only (Header + Ledger messages/tx_flags); skips State (F2) & Trace (F3) (~60% smaller).
    LedgerOnly,
    /// Frames 0 + 1 + 2 (Ledger + State/balances/rewards); skips Execution Trace (F3, ~40% smaller).
    StateWithoutTrace,
    /// All 4 Zstd frames (F0..F3), omitting trailing uncompressed `raw_sigs`.
    Full,
}

struct TlsDecodeState {
    decompressor: Option<zstd::bulk::Decompressor<'static>>,
    compressed_buf: Vec<u8>,
    buf: Vec<u8>,
    f0_buf: Vec<u8>,
    f1_buf: Vec<u8>,
    f1b_buf: Vec<u8>,
    f2_buf: Vec<u8>,
    f3_buf: Vec<u8>,
    fc_buf: Vec<u8>,
    f0_header: ArchiveV3Frame0Header,
    f0_v6: ArchiveV3Frame0V6,
    f0_pubkey_scratch: Vec<u32>,
    v3_scratch: V3DecodeScratch,
    v6_scratch: V6DecodeScratch,
    v3_tx_acct_scratch: V3TxAccountScanScratch,
    v6_f1a_scan_scratch: V6F1aScanScratch,
}

impl TlsDecodeState {
    fn new() -> Self {
        Self {
            decompressor: None,
            compressed_buf: Vec::new(),
            buf: Vec::new(),
            f0_buf: Vec::new(),
            f1_buf: Vec::new(),
            f1b_buf: Vec::new(),
            f2_buf: Vec::new(),
            f3_buf: Vec::new(),
            fc_buf: Vec::new(),
            f0_header: ArchiveV3Frame0Header::default(),
            f0_v6: ArchiveV3Frame0V6::default(),
            f0_pubkey_scratch: Vec::new(),
            v3_scratch: V3DecodeScratch::default(),
            v6_scratch: V6DecodeScratch::default(),
            v3_tx_acct_scratch: V3TxAccountScanScratch::default(),
            v6_f1a_scan_scratch: V6F1aScanScratch::default(),
        }
    }

    fn decompress_into_vec(
        decompressor: &mut Option<zstd::bulk::Decompressor<'static>>,
        target: &mut Vec<u8>,
        slot: u64,
        src: &[u8],
        expected_len: usize,
    ) -> Result<()> {
        if decompressor.is_none() {
            *decompressor =
                Some(
                    zstd::bulk::Decompressor::new().map_err(|error| Error::DecodeBlock {
                        slot,
                        message: format!("create zstd decompressor: {error}"),
                    })?,
                );
        }
        target.clear();
        if target.capacity() < expected_len {
            target.reserve_exact(expected_len);
        }
        let written = decompressor
            .as_mut()
            .expect("initialized above")
            .decompress_to_buffer(src, target)
            .map_err(|error| Error::DecodeBlock {
                slot,
                message: format!("zstd frame: {error}"),
            })?;
        if written != target.len() {
            return Err(Error::DecodeBlock {
                slot,
                message: format!("zstd reported {written} output bytes, got {}", target.len()),
            });
        }
        Ok(())
    }

    fn decompress_into(&mut self, slot: u64, src: &[u8], expected_len: usize) -> Result<&[u8]> {
        Self::decompress_into_vec(
            &mut self.decompressor,
            &mut self.buf,
            slot,
            src,
            expected_len,
        )?;
        Ok(&self.buf)
    }
}

thread_local! {
    static TLS_DECODE_STATE: std::cell::RefCell<Option<TlsDecodeState>> =
        std::cell::RefCell::new(Some(TlsDecodeState::new()));
}

/// Borrow the thread-local [`TlsDecodeState`] without holding a `RefCell` borrow across user
/// callbacks (`I11`). Fast path moves the state out of the TLS slot with zero allocation and puts
/// it back on drop; re-entrant calls inside a callback receive a fresh scratch state instead of
/// panicking with `BorrowMutError`.
#[inline]
fn with_tls_decode_state<R>(f: impl FnOnce(&mut TlsDecodeState) -> R) -> R {
    struct Guard(Option<TlsDecodeState>);
    impl Drop for Guard {
        fn drop(&mut self) {
            if let Some(state) = self.0.take() {
                let _ = TLS_DECODE_STATE.try_with(|cell| {
                    if let Ok(mut slot) = cell.try_borrow_mut()
                        && slot.is_none()
                    {
                        *slot = Some(state);
                    }
                });
            }
        }
    }
    let state = TLS_DECODE_STATE
        .try_with(|cell| cell.borrow_mut().take())
        .ok()
        .flatten()
        .unwrap_or_else(TlsDecodeState::new);
    let mut guard = Guard(Some(state));
    f(guard.0.as_mut().expect("tls decode state present"))
}

/// Verify Frame 0's embedded `signature_counts` sum against the index row's `signature_count`
/// on partial-read paths (`I11`).
#[inline]
fn validate_v3_frame0_sig_count(
    slot: u64,
    f0: &ArchiveV3Frame0Header,
    expected_sig_count: u32,
) -> Result<()> {
    if let Some(f0_sigs) = f0
        .checked_total_signatures()
        .map_err(|message| Error::DecodeBlock { slot, message })?
        && f0_sigs != expected_sig_count
    {
        return Err(Error::InvalidBlock {
            slot,
            message: format!(
                "V3 Frame 0 signature count mismatch: header sig_count={f0_sigs}, index sig_count={expected_sig_count}"
            ),
        });
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct CompiledPubkeyFilter {
    reader_id: u64,
    binding: GenerationBinding,
    registry_ids: RegistryIdSet,
    raw_pubkeys: HashSet<[u8; 32]>,
    resolved_ids: HashMap<[u8; 32], u32>,
}

impl CompiledPubkeyFilter {
    pub fn reader_id(&self) -> u64 {
        self.reader_id
    }

    pub fn binding(&self) -> GenerationBinding {
        self.binding
    }

    pub fn pubkey_count(&self) -> usize {
        self.raw_pubkeys.len()
    }

    pub fn registry_id_count(&self) -> usize {
        self.registry_ids.len()
    }

    /// Return the generation-local registry ID for one requested pubkey.
    pub fn registry_id_for(&self, pubkey: &[u8; 32]) -> Option<u32> {
        self.resolved_ids.get(pubkey).copied()
    }

    /// Build a zero-false-negative V3 Frame 0 block-level prefilter from this compiled pubkey set.
    pub fn to_v3_frame0_filter(&self, is_definitive_v3: bool) -> V3Frame0BlockFilter {
        if is_definitive_v3 && self.registry_ids.len() == 0 && !self.raw_pubkeys.is_empty() {
            return V3Frame0BlockFilter {
                impossible: true,
                ..V3Frame0BlockFilter::default()
            };
        }
        V3Frame0BlockFilter::for_pubkeys(
            self.registry_ids.sorted.iter().copied(),
            if is_definitive_v3 {
                Vec::new()
            } else {
                self.raw_pubkeys.iter().copied().collect()
            },
        )
    }

    /// Build a zero-false-negative V3 Frame 0 program prefilter from this compiled pubkey set.
    pub fn to_v3_frame0_program_filter(&self, is_definitive_v3: bool) -> V3Frame0BlockFilter {
        if is_definitive_v3 && self.registry_ids.len() == 0 && !self.raw_pubkeys.is_empty() {
            return V3Frame0BlockFilter {
                impossible: true,
                ..V3Frame0BlockFilter::default()
            };
        }
        V3Frame0BlockFilter::for_programs(
            self.registry_ids.sorted.iter().copied(),
            if is_definitive_v3 {
                Vec::new()
            } else {
                self.raw_pubkeys.iter().copied().collect()
            },
        )
    }

    /// Match one compact reference against one exact requested pubkey.
    ///
    /// The reference is valid only for the generation bound to this filter.
    pub fn matches_reference(&self, reference: &CompactPubkey, pubkey: &[u8; 32]) -> bool {
        match reference {
            CompactPubkey::Id(id) => self.registry_id_for(pubkey) == Some(*id),
            CompactPubkey::Raw(raw) => raw == pubkey && self.raw_pubkeys.contains(pubkey),
        }
    }

    /// Classify one reference against all pubkeys compiled into this filter.
    pub fn classify_reference(
        &self,
        reference: &CompactPubkey,
        registry_entries: u32,
    ) -> PubkeyReferenceMatch {
        match reference {
            CompactPubkey::Id(id) if *id == 0 || *id > registry_entries => {
                PubkeyReferenceMatch::InvalidRegistryReference
            }
            CompactPubkey::Id(id) if self.registry_ids.contains(id) => PubkeyReferenceMatch::Match,
            CompactPubkey::Raw(pubkey) if self.raw_pubkeys.contains(pubkey) => {
                PubkeyReferenceMatch::Match
            }
            CompactPubkey::Id(_) | CompactPubkey::Raw(_) => PubkeyReferenceMatch::NoMatch,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PubkeyReferenceMatch {
    Match,
    NoMatch,
    InvalidRegistryReference,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectorIndeterminateReason {
    RawTransactionFallback,
    RawMetadataFallback,
    MessageUnavailable,
    MetadataUnavailable,
    InvalidRegistryReference,
    InvalidAccountReference,
    TokenMintUnavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectorOutcome<T> {
    Match(T),
    NoMatch,
    Indeterminate(SelectorIndeterminateReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramInvocationMatch {
    pub direct_count: u32,
    pub cpi_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenBalanceMatch {
    pub pre_count: u32,
    pub post_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndeterminateReason {
    RawTransactionFallback,
    InvalidRegistryReference,
    V0LoadedAddressesUnavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionMatch {
    Match {
        static_account: bool,
        loaded_address: bool,
    },
    NoMatch,
    Indeterminate(IndeterminateReason),
}

#[derive(Debug)]
pub enum MetadataState {
    NotRead,
    Absent,
    RawFallback,
    Decoded(Box<CompactMetaV1>),
}

impl MetadataState {
    pub fn decoded(&self) -> Option<&CompactMetaV1> {
        match self {
            Self::Decoded(metadata) => Some(metadata),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureReference {
    pub reader_id: u64,
    pub first_ordinal: u64,
    pub count: u8,
}

#[derive(Debug)]
pub struct ScannedTransaction {
    pub slot: u64,
    pub tx_index: u32,
    pub row: ArchiveV2HotTxRow,
    pub outcome: TransactionMatch,
    pub message: Option<ArchiveV2HotMessagePayload>,
    pub metadata: MetadataState,
    pub signatures: SignatureReference,
}

#[derive(Debug)]
pub struct ScannedBlock {
    pub block_id: u32,
    pub slot: u64,
    pub parent_slot: u64,
    pub block_time: Option<i64>,
    pub block_height: Option<u64>,
    pub transactions: Vec<ScannedTransaction>,
}

#[derive(Debug)]
pub struct DecodedBlock {
    pub index_row: ArchiveV2HotBlockIndexRow,
    pub block: ArchiveV2HotBlockBlob,
}

/// One decoded block lent by [`BorrowedBlockStream`].
///
/// Current-schema blocks borrow transaction rows, messages and metadata from the stream's reused
/// decompression buffer. Historical schemas use the existing owned decoder as a compatibility
/// fallback. Holding this value prevents calling `next_block` again until it is dropped.
#[derive(Debug)]
pub struct BorrowedDecodedBlock<'a> {
    pub index_row: ArchiveV2HotBlockIndexRow,
    block: BorrowedDecodedBlockPayload<'a>,
    /// Zero-copy raw inline signatures slice (`signature_count * 64 B`) when decoded from
    /// Definitive V3 `blocks[-NNN].zstd`, eliminating redundant signature range reads (`I9`).
    inline_signatures: Option<&'a [u8]>,
}

/// One transaction's compact row and byte lanes, borrowed from a decoded block.
#[derive(Debug, Clone, Copy)]
pub struct BorrowedTransaction<'a> {
    pub row: ArchiveV2HotTxRow,
    pub message_bytes: &'a [u8],
    /// Empty when the transaction has no metadata. Use the row flags to check coverage.
    pub metadata_bytes: &'a [u8],
    pub first_signature_ordinal: u64,
}

#[derive(Debug)]
enum BorrowedDecodedBlockPayload<'a> {
    Current(BorrowedArchiveV2HotBlockBlob<'a>),
    CurrentWithoutRewards(BorrowedArchiveV2HotBlockBlobWithoutRewards<'a>),
    CompactV3(ArchiveV2HotBlockBlob),
    OwnedFallback(ArchiveV2HotBlockBlob),
}

impl<'a> BorrowedDecodedBlock<'a> {
    /// Raw inline signature bytes (`signature_count * 64 B`) already present in RAM for Definitive V3.
    #[inline]
    pub fn inline_signatures(&self) -> Option<&'a [u8]> {
        self.inline_signatures
    }
}

impl BorrowedDecodedBlock<'_> {
    #[inline]
    pub fn header(&self) -> &ArchiveV2HotBlockHeader {
        match &self.block {
            BorrowedDecodedBlockPayload::Current(block) => &block.header,
            BorrowedDecodedBlockPayload::CurrentWithoutRewards(block) => &block.header,
            BorrowedDecodedBlockPayload::CompactV3(block)
            | BorrowedDecodedBlockPayload::OwnedFallback(block) => &block.header,
        }
    }

    #[inline]
    pub fn tx_count(&self) -> u32 {
        match &self.block {
            BorrowedDecodedBlockPayload::Current(block) => block.tx_count,
            BorrowedDecodedBlockPayload::CurrentWithoutRewards(block) => block.tx_count,
            BorrowedDecodedBlockPayload::CompactV3(block)
            | BorrowedDecodedBlockPayload::OwnedFallback(block) => block.tx_count,
        }
    }

    #[inline]
    pub fn tx_rows_len(&self) -> usize {
        match &self.block {
            BorrowedDecodedBlockPayload::Current(block) => block.tx_rows_len(),
            BorrowedDecodedBlockPayload::CurrentWithoutRewards(block) => block.tx_rows_len(),
            BorrowedDecodedBlockPayload::CompactV3(block)
            | BorrowedDecodedBlockPayload::OwnedFallback(block) => block.tx_rows.len(),
        }
    }

    #[inline]
    pub fn tx_rows(&self) -> BorrowedDecodedTxRowIter<'_> {
        match &self.block {
            BorrowedDecodedBlockPayload::Current(block) => {
                BorrowedDecodedTxRowIter::Current(block.tx_rows())
            }
            BorrowedDecodedBlockPayload::CurrentWithoutRewards(block) => {
                BorrowedDecodedTxRowIter::Current(block.tx_rows())
            }
            BorrowedDecodedBlockPayload::CompactV3(block)
            | BorrowedDecodedBlockPayload::OwnedFallback(block) => {
                BorrowedDecodedTxRowIter::OwnedFallback(block.tx_rows.iter().copied())
            }
        }
    }

    #[inline]
    pub fn message_bytes(&self) -> &[u8] {
        match &self.block {
            BorrowedDecodedBlockPayload::Current(block) => block.message_bytes,
            BorrowedDecodedBlockPayload::CurrentWithoutRewards(block) => block.message_bytes,
            BorrowedDecodedBlockPayload::CompactV3(block)
            | BorrowedDecodedBlockPayload::OwnedFallback(block) => &block.message_bytes,
        }
    }

    #[inline]
    pub fn metadata_bytes(&self) -> &[u8] {
        match &self.block {
            BorrowedDecodedBlockPayload::Current(block) => block.metadata_bytes,
            BorrowedDecodedBlockPayload::CurrentWithoutRewards(block) => block.metadata_bytes,
            BorrowedDecodedBlockPayload::CompactV3(block)
            | BorrowedDecodedBlockPayload::OwnedFallback(block) => &block.metadata_bytes,
        }
    }

    /// Lend each compact transaction without decoding its message, metadata, or signatures.
    pub fn transactions(
        &self,
    ) -> impl ExactSizeIterator<Item = Result<BorrowedTransaction<'_>>> + '_ {
        let mut ordinal = self.index_row.first_signature_ordinal;
        let slot = self.index_row.slot;
        let messages = self.message_bytes();
        let metadata = self.metadata_bytes();
        self.tx_rows().map(move |row| {
            let first_signature_ordinal = ordinal;
            ordinal = ordinal
                .checked_add(u64::from(row.signature_count))
                .ok_or(Error::Overflow("borrowed transaction signature ordinal"))?;
            let message_bytes = checked_region(
                messages,
                row.message_offset,
                row.message_len,
                "message",
                row.tx_index,
                slot,
            )?;
            let metadata_bytes = if row.metadata_len == 0 {
                &[]
            } else {
                checked_region(
                    metadata,
                    row.metadata_offset,
                    row.metadata_len,
                    "metadata",
                    row.tx_index,
                    slot,
                )?
            };
            Ok(BorrowedTransaction {
                row,
                message_bytes,
                metadata_bytes,
                first_signature_ordinal,
            })
        })
    }

    /// Return the exact encoded `Option<ArchiveV2HotRewards>` field from the source block.
    ///
    /// This is available only when the block used the current-schema reward-discarding decoder.
    /// Decoded rewards and historical owned fallbacks do not retain their original wire slice.
    pub fn rewards_field_bytes(&self) -> Result<&[u8]> {
        match &self.block {
            BorrowedDecodedBlockPayload::CurrentWithoutRewards(block) => {
                Ok(block.rewards_field_bytes())
            }
            BorrowedDecodedBlockPayload::Current(_) => Err(Error::InvalidBlock {
                slot: self.index_row.slot,
                message: "exact reward field bytes are unavailable after decoding rewards".into(),
            }),
            BorrowedDecodedBlockPayload::CompactV3(_) => Err(Error::InvalidBlock {
                slot: self.index_row.slot,
                message: "exact reward field bytes are unavailable for a 4-frame Compact V3 block"
                    .into(),
            }),
            BorrowedDecodedBlockPayload::OwnedFallback(_) => Err(Error::InvalidBlock {
                slot: self.index_row.slot,
                message: "exact reward field bytes are unavailable for an owned fallback".into(),
            }),
        }
    }

    /// Whether this block required the allocation-preserving historical-schema decoder.
    #[inline]
    pub fn uses_owned_fallback(&self) -> bool {
        matches!(&self.block, BorrowedDecodedBlockPayload::OwnedFallback(_))
    }

    /// Convert this lent block into the existing owned block representation.
    ///
    /// For the current schema, the decoded header and rewards move directly
    /// into the result. Only the compact transaction rows and the two borrowed
    /// byte lanes are copied. A historical owned fallback passes through with
    /// no copy or second decode. A reward-discarding view cannot produce an
    /// exact owned block and is rejected.
    pub fn into_owned(self) -> Result<DecodedBlock> {
        let index_row = self.index_row;
        let block = match self.block {
            BorrowedDecodedBlockPayload::Current(block) => {
                let tx_rows = block.tx_rows().collect();
                let message_bytes = block.message_bytes.to_vec();
                let metadata_bytes = block.metadata_bytes.to_vec();
                ArchiveV2HotBlockBlob {
                    header: block.header,
                    tx_count: block.tx_count,
                    tx_rows,
                    message_bytes,
                    metadata_bytes,
                    consensus_block_id: block.consensus_block_id,
                    block_markers: block.block_markers.to_vec(),
                }
            }
            BorrowedDecodedBlockPayload::CurrentWithoutRewards(_) => {
                return Err(Error::InvalidBlock {
                    slot: index_row.slot,
                    message: "cannot create an exact owned block after rewards were discarded"
                        .into(),
                });
            }
            BorrowedDecodedBlockPayload::CompactV3(block)
            | BorrowedDecodedBlockPayload::OwnedFallback(block) => block,
        };
        Ok(DecodedBlock { index_row, block })
    }
}

/// Exact transaction-row iterator for either a current borrowed block or a historical fallback.
#[derive(Debug, Clone)]
pub enum BorrowedDecodedTxRowIter<'a> {
    Current(ArchiveV2HotTxRowIter<'a>),
    OwnedFallback(std::iter::Copied<std::slice::Iter<'a, ArchiveV2HotTxRow>>),
}

impl Iterator for BorrowedDecodedTxRowIter<'_> {
    type Item = ArchiveV2HotTxRow;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Current(rows) => rows.next(),
            Self::OwnedFallback(rows) => rows.next(),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Current(rows) => rows.size_hint(),
            Self::OwnedFallback(rows) => rows.size_hint(),
        }
    }
}

impl DoubleEndedIterator for BorrowedDecodedTxRowIter<'_> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        match self {
            Self::Current(rows) => rows.next_back(),
            Self::OwnedFallback(rows) => rows.next_back(),
        }
    }
}

impl ExactSizeIterator for BorrowedDecodedTxRowIter<'_> {}

impl std::iter::FusedIterator for BorrowedDecodedTxRowIter<'_> {}

/// Structural publication audit shared by the gateway publisher and readers.
///
/// The helper validates the candidate manifest, required object sizes/hashes,
/// registry layout, hot index, optional signature length, and the metadata
/// footer. It does not require the manifest JSON itself to have been published.
/// Wire format generation of an opened Blockzilla archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormatVersion {
    V2,
    CanonicalV3,
}

/// Parsed Definitive V3 (`BZSLOF3!`) slot offsets table held by [`ArchiveReader`].
#[derive(Debug, Clone)]
pub struct DefinitiveV3SlotIndex {
    pub header: ArchiveV3SlotOffsetsHeader,
    pub entries: Vec<ArchiveV3SlotOffsetsEntry>,
    /// Exact per-shard byte lengths for sharded `BZSLOF3!` epochs (`empty` when monolithic).
    pub shard_lengths: Vec<u64>,
}

#[derive(Debug)]
pub struct ValidatedGeneration {
    pub format_version: ArchiveFormatVersion,
    pub meta_flags: u32,
    pub index: ArchiveV2HotBlockIndex,
    pub slot_offsets_v3: Option<DefinitiveV3SlotIndex>,
    pub genesis: Option<WincodeArchiveV2Genesis>,
    pub genesis_bin: Option<Vec<u8>>,
    pub metadata_footer: WincodeArchiveV2Footer,
    pub binding: GenerationBinding,
    pub registry_entries: u32,
    pub total_signatures: u64,
    pub signatures_available: bool,
}

fn validate_open_format_invariants(
    validated: &ValidatedGeneration,
    manifest: Option<&GenerationManifest>,
    epoch: u64,
    message_schema: CompactV2MessageSchema,
    metadata_schema: CompactV2MetadataSchema,
) -> Result<()> {
    if let Some(manifest) = manifest {
        let manifest_v3 = manifest.is_canonical_v3();
        let data_v3 = validated.format_version == ArchiveFormatVersion::CanonicalV3;
        if manifest_v3 != data_v3 {
            return Err(Error::InvalidManifest(format!(
                "generation manifest format ({}) disagrees with binary archive format ({:?})",
                manifest.schema_version, validated.format_version
            )));
        }
        if manifest.is_definitive_v3() != validated.slot_offsets_v3.is_some() {
            return Err(Error::InvalidManifest(format!(
                "generation manifest schema_version ({}) disagrees with Definitive V3 slot_offsets.bin presence ({})",
                manifest.schema_version,
                validated.slot_offsets_v3.is_some()
            )));
        }
        if manifest_v3 {
            let manifest_replay = manifest.has_replay_metadata_provenance();
            let meta_replay = (validated.meta_flags
                & WINCODE_ARCHIVE_V3_FLAG_HAS_REPLAY_BACKFILLED_METADATA)
                != 0;
            if manifest_replay != meta_replay {
                return Err(Error::InvalidManifest(format!(
                    "Canonical V3 manifest replay_metadata_provenance ({manifest_replay}) disagrees with meta.wincode replay flag ({meta_replay})"
                )));
            }
            if manifest.zstd_level != Some(validated.index.level) {
                return Err(Error::InvalidManifest(format!(
                    "Canonical V3 manifest zstd_level ({:?}) disagrees with index level ({})",
                    manifest.zstd_level, validated.index.level
                )));
            }
            let manifest_first_seen =
                manifest.registry_order.as_deref() == Some(ARCHIVE_V3_REGISTRY_ORDER_FIRST_SEEN);
            let meta_first_seen =
                (validated.meta_flags & WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY) != 0;
            if manifest_first_seen != meta_first_seen {
                return Err(Error::InvalidManifest(format!(
                    "Canonical V3 manifest registry_order ({:?}) disagrees with meta.wincode first-seen flag ({meta_first_seen})",
                    manifest.registry_order
                )));
            }
        }
    }
    if validated.format_version == ArchiveFormatVersion::CanonicalV3 {
        let index_compact =
            (validated.index.flags & ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD) != 0;
        let meta_compact =
            (validated.meta_flags & WINCODE_ARCHIVE_V3_FLAG_COMPACT_HOT_PAYLOAD) != 0;
        if index_compact != meta_compact {
            return Err(Error::InvalidMetadata(format!(
                "Canonical V3 index COMPACT_HOT_PAYLOAD ({index_compact}) disagrees with meta.wincode flag ({meta_compact})"
            )));
        }
        if message_schema != CompactV2MessageSchema::Current
            || metadata_schema != CompactV2MetadataSchema::CurrentTypedError
        {
            return Err(Error::InvalidManifest(
                "Canonical V3 archive forbids legacy message or metadata schemas".into(),
            ));
        }
        if !validated.signatures_available {
            return Err(Error::InvalidManifest(
                "Canonical V3 archive requires signatures.bin".into(),
            ));
        }
        if epoch == 0 && validated.genesis_bin.is_none() {
            return Err(Error::InvalidMetadata(
                "Canonical V3 epoch 0 requires genesis.bin".into(),
            ));
        }
    }
    Ok(())
}

/// Read the first Compact V2/V3 block slot without opening the full archive.
///
/// This small structural probe is useful when an application selects a known
/// epoch schedule from the first indexed slot. The full reader still validates
/// the complete index before it exposes blocks.
pub fn compact_v2_first_slot<S: RangeSource>(source: &S) -> Result<Option<u64>> {
    if let Some(slot_offsets_size) = source.size(V3_SLOT_OFFSETS_FILE)? {
        let max_size = (ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN as u64)
            + ARCHIVE_V3_SLOT_OFFSETS_MAX_SLOT_COUNT * (ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN_V4 as u64);
        if slot_offsets_size < ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN as u64
            || slot_offsets_size > max_size
        {
            return Err(Error::InvalidIndex(format!(
                "slot_offsets.bin size {slot_offsets_size} is out of bounds"
            )));
        }
        let header_bytes =
            source.read_range(V3_SLOT_OFFSETS_FILE, 0, ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN)?;
        let header = decode_slot_offsets_v3_header(&header_bytes).map_err(Error::InvalidIndex)?;
        let expected_size = header.file_len().map_err(Error::InvalidIndex)?;
        if slot_offsets_size != expected_size {
            return Err(Error::InvalidIndex(format!(
                "slot_offsets.bin is {slot_offsets_size} bytes, expected {expected_size}"
            )));
        }
        let row_len = usize::from(header.row_len());
        let chunk_rows = 4096usize;
        let mut slot_rel = 0u64;
        while slot_rel < u64::from(header.slot_count) {
            let take = ((u64::from(header.slot_count) - slot_rel) as usize).min(chunk_rows);
            let off = ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN as u64 + slot_rel * row_len as u64;
            let bytes = source.read_range(V3_SLOT_OFFSETS_FILE, off, take * row_len)?;
            for (idx, chunk) in bytes.chunks_exact(row_len).enumerate() {
                if chunk.iter().any(|&b| b != 0) {
                    return Ok(Some(header.first_slot + slot_rel + idx as u64));
                }
            }
            slot_rel += take as u64;
        }
        return Ok(None);
    }
    let index_size = source
        .size(BLOCK_INDEX_FILE)?
        .ok_or_else(|| Error::MissingLocalFile(BLOCK_INDEX_FILE.to_owned()))?;
    if index_size < ARCHIVE_V2_HOT_INDEX_HEADER_LEN as u64 {
        return Err(Error::InvalidIndex("index header is truncated".into()));
    }
    let header = source.read_range(BLOCK_INDEX_FILE, 0, ARCHIVE_V2_HOT_INDEX_HEADER_LEN)?;
    if &header[..8] != ARCHIVE_V2_HOT_INDEX_MAGIC {
        return Err(Error::InvalidIndex("bad index magic".into()));
    }
    let version = u16::from_le_bytes(header[8..10].try_into().expect("two bytes"));
    if version != ARCHIVE_V2_HOT_INDEX_VERSION && version != ARCHIVE_V3_HOT_INDEX_VERSION {
        return Err(Error::InvalidIndex("unsupported index version".into()));
    }
    let row_count = u64::from_le_bytes(header[12..20].try_into().expect("eight bytes"));
    if row_count == 0 {
        return Ok(None);
    }
    let minimum = (ARCHIVE_V2_HOT_INDEX_HEADER_LEN + 12) as u64;
    if index_size < minimum {
        return Err(Error::InvalidIndex("first index row is truncated".into()));
    }
    let prefix = source.read_range(BLOCK_INDEX_FILE, ARCHIVE_V2_HOT_INDEX_HEADER_LEN as u64, 12)?;
    Ok(Some(u64::from_le_bytes(
        prefix[4..12].try_into().expect("eight bytes"),
    )))
}

#[derive(Debug, Clone, Copy)]
struct SelectedCompactV2Schemas {
    message: CompactV2MessageSchema,
    metadata: CompactV2MetadataSchema,
}

#[derive(Debug)]
pub struct ArchiveReader<S> {
    source: S,
    generation: ArchiveGenerationDescriptor,
    reader_id: u64,
    format_version: ArchiveFormatVersion,
    meta_flags: u32,
    index: ArchiveV2HotBlockIndex,
    slot_offsets_v3: Option<DefinitiveV3SlotIndex>,
    genesis: Option<WincodeArchiveV2Genesis>,
    genesis_bin: Option<Vec<u8>>,
    metadata_footer: WincodeArchiveV2Footer,
    binding: GenerationBinding,
    registry_entries: u32,
    total_signatures: u64,
    signatures_available: bool,
    message_schema: CompactV2MessageSchema,
    metadata_schema: CompactV2MetadataSchema,
    source_kind: ArchiveReaderSourceKind,
    options: OpenOptions,
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    cached_mphf_index: OnceLock<blockzilla_registry::CompactMphfIndex>,
    cached_registry_prefix: OnceLock<Arc<[u8]>>,
    #[cfg(not(target_arch = "wasm32"))]
    cached_registry_mmap: OnceLock<MmapPubkeyRegistry>,
}

impl<S: RangeSource> ArchiveReader<S> {
    /// Open a pinned local Compact V2 object set with the current grammars.
    ///
    /// Admission uses the fixed format object list, exact sizes, structural
    /// validation, and the source's pinned regular-file identity. It does not
    /// read a publication file or hash archive payloads.
    pub fn open_pinned(
        source: S,
        identity: ArchiveIdentity,
        mut options: OpenOptions,
    ) -> Result<Self> {
        options.hash_verification = HashVerification::SizesOnly;
        Self::open_pinned_with_schemas(
            source,
            identity,
            options,
            CompactV2MessageSchema::Current,
            CompactV2MetadataSchema::CurrentTypedError,
        )
    }

    /// Open a pinned local object set with explicit Compact V2 grammars.
    pub fn open_pinned_with_schemas(
        source: S,
        identity: ArchiveIdentity,
        mut options: OpenOptions,
        message_schema: CompactV2MessageSchema,
        metadata_schema: CompactV2MetadataSchema,
    ) -> Result<Self> {
        options.hash_verification = HashVerification::SizesOnly;
        let epoch = identity.epoch;
        let descriptor =
            discover_archive_descriptor(&source, identity, ArchiveSourceBinding::PinnedLocal)?;
        let validated = validate_archive_descriptor_structure(&source, &descriptor, &options)?;
        validate_open_format_invariants(&validated, None, epoch, message_schema, metadata_schema)?;
        let reader_id = NEXT_READER_ID.fetch_add(1, Ordering::SeqCst);
        Ok(Self {
            source,
            reader_id,
            format_version: validated.format_version,
            meta_flags: validated.meta_flags,
            generation: ArchiveGenerationDescriptor::ObjectSet(descriptor),
            index: validated.index,
            slot_offsets_v3: validated.slot_offsets_v3,
            genesis: validated.genesis,
            genesis_bin: validated.genesis_bin,
            metadata_footer: validated.metadata_footer,
            binding: validated.binding,
            registry_entries: validated.registry_entries,
            total_signatures: validated.total_signatures,
            signatures_available: validated.signatures_available,
            message_schema,
            metadata_schema,
            source_kind: ArchiveReaderSourceKind::OperatorTrusted,
            options,
            #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
            cached_mphf_index: OnceLock::new(),
            cached_registry_prefix: OnceLock::new(),
            #[cfg(not(target_arch = "wasm32"))]
            cached_registry_mmap: OnceLock::new(),
        })
    }

    pub fn open(source: S) -> Result<Self> {
        Self::open_with_options(source, OpenOptions::default())
    }

    pub fn open_with_options(source: S, options: OpenOptions) -> Result<Self> {
        let (manifest_file, expect_definitive_v3) = if source
            .size(DEFINITIVE_V3_GENERATION_MANIFEST_FILE)?
            .is_some()
        {
            (DEFINITIVE_V3_GENERATION_MANIFEST_FILE, true)
        } else {
            (GENERATION_MANIFEST_FILE, false)
        };
        let manifest_bytes = source.read_all_bounded(manifest_file, MAX_MANIFEST_BYTES)?;
        let manifest = GenerationManifest::parse(&manifest_bytes)?;
        if manifest.is_definitive_v3() != expect_definitive_v3 {
            return Err(Error::InvalidManifest(format!(
                "{manifest_file} declares schema_version {} (definitive_v3={})",
                manifest.schema_version,
                manifest.is_definitive_v3()
            )));
        }
        let message_schema = select_compact_v2_message_schema(&source, &manifest)?;
        let metadata_schema = select_compact_v2_metadata_schema(&source, &manifest)?;
        let validated = validate_generation_structure(&source, &manifest, &options)?;
        validate_open_format_invariants(
            &validated,
            Some(&manifest),
            manifest.epoch,
            message_schema,
            metadata_schema,
        )?;

        let reader_id = NEXT_READER_ID.fetch_add(1, Ordering::SeqCst);
        Ok(Self {
            source,
            reader_id,
            format_version: validated.format_version,
            meta_flags: validated.meta_flags,
            generation: ArchiveGenerationDescriptor::PublishedManifest(manifest),
            index: validated.index,
            slot_offsets_v3: validated.slot_offsets_v3,
            genesis: validated.genesis,
            genesis_bin: validated.genesis_bin,
            metadata_footer: validated.metadata_footer,
            binding: validated.binding,
            registry_entries: validated.registry_entries,
            total_signatures: validated.total_signatures,
            signatures_available: validated.signatures_available,
            message_schema,
            metadata_schema,
            source_kind: ArchiveReaderSourceKind::PublishedManifest,
            options,
            #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
            cached_mphf_index: OnceLock::new(),
            cached_registry_prefix: OnceLock::new(),
            #[cfg(not(target_arch = "wasm32"))]
            cached_registry_mmap: OnceLock::new(),
        })
    }

    /// Open a generation without a published `archive-v2-generation.json` and
    /// without hashing any file content, for a source the caller already
    /// trusts (e.g. a local NAS directory).
    ///
    /// This does not load or synthesize a generation manifest. `identity` is
    /// taken as given and is not verified against file content. The reader
    /// builds a separate in-memory local descriptor from exact file sizes.
    /// Structural validation (index/metadata bounds, registry shape, footer
    /// totals, signature length, and epoch geometry) still runs. Requires
    /// `options.hash_verification == HashVerification::SizesOnly` because the
    /// local descriptor has no content-digest fields.
    pub fn open_trusted(
        source: S,
        identity: crate::manifest::TrustedGenerationIdentity,
        options: OpenOptions,
    ) -> Result<Self> {
        Self::open_trusted_with_schemas(
            source,
            identity,
            options,
            CompactV2MessageSchema::Current,
            CompactV2MetadataSchema::CurrentTypedError,
        )
    }

    /// Open a trusted unpublished generation with explicit wire grammars.
    ///
    /// Use this method for historical local generations. The caller selects
    /// one message grammar and one metadata grammar for the full generation;
    /// the reader never infers a grammar from individual records.
    pub fn open_trusted_with_schemas(
        source: S,
        identity: crate::manifest::TrustedGenerationIdentity,
        options: OpenOptions,
        message_schema: CompactV2MessageSchema,
        metadata_schema: CompactV2MetadataSchema,
    ) -> Result<Self> {
        if options.hash_verification != HashVerification::SizesOnly {
            return Err(Error::InvalidLocalDescriptor(
                "open_trusted requires HashVerification::SizesOnly".into(),
            ));
        }

        let mut files = Vec::with_capacity(REQUIRED_GENERATION_FILES.len() + 8);
        if let Some(slot_offsets_size) = source.size(V3_SLOT_OFFSETS_FILE)? {
            for name in ARCHIVE_V3_DEFINITIVE_SERVING_NON_BLOCK_REQUIRED_FILES {
                let size = source
                    .size(name)?
                    .ok_or_else(|| Error::MissingLocalFile(name.to_owned()))?;
                files.push((name.to_owned(), size));
            }
            if slot_offsets_size < ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN as u64 {
                return Err(Error::InvalidIndex(format!(
                    "slot_offsets.bin is truncated ({slot_offsets_size} bytes)"
                )));
            }
            let header_bytes =
                source.read_range(V3_SLOT_OFFSETS_FILE, 0, ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN)?;
            let header =
                decode_slot_offsets_v3_header(&header_bytes).map_err(Error::InvalidIndex)?;
            if header.sharded_blocks() {
                for sid in 0..header.shard_count {
                    let name = archive_v3_blocks_shard_file_name(sid);
                    let size = source
                        .size(&name)?
                        .ok_or_else(|| Error::MissingLocalFile(name.clone()))?;
                    files.push((name, size));
                }
            } else {
                let size = source
                    .size(V3_BLOCKS_FILE)?
                    .ok_or_else(|| Error::MissingLocalFile(V3_BLOCKS_FILE.to_owned()))?;
                files.push((V3_BLOCKS_FILE.to_owned(), size));
            }
            for name in [
                ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
                ARCHIVE_V2_POH_FILE,
                ARCHIVE_V2_SHREDDING_FILE,
                ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE,
                ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE,
                FRAME0_SIDECAR_DATA,
                CAR_SLOT_META_FILE,
            ] {
                if let Some(size) = source.size(name)? {
                    files.push((name.to_owned(), size));
                }
            }
        } else {
            for name in REQUIRED_GENERATION_FILES {
                let size = source
                    .size(name)?
                    .ok_or_else(|| Error::MissingLocalFile(name.to_owned()))?;
                files.push((name.to_owned(), size));
            }
            for name in [
                SIGNATURES_FILE,
                ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
                ARCHIVE_V2_BLOCKHASH_INDEX_V3_FILE,
                ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
                ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
                ARCHIVE_V2_POH_FILE,
                ARCHIVE_V2_SHREDDING_FILE,
                ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE,
                ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE,
                ARCHIVE_V2_FIRST_SEEN_REGISTRY_MANIFEST_FILE,
                ARCHIVE_V2_PUBKEY_HOT_SEED_FILE,
                ARCHIVE_V2_BLOCK_ACCESS_FILE,
                ARCHIVE_V2_BLOCK_ACCESS_INDEX_FILE,
                ARCHIVE_V2_GET_BLOCK_INDEX_FILE,
            ] {
                if files.iter().any(|(present, _)| present == name) {
                    continue;
                }
                if let Some(size) = source.size(name)? {
                    files.push((name.to_owned(), size));
                }
            }
        }
        if identity.epoch == 0
            && let Some(size) = source.size(GENESIS_BIN_FILE)?
        {
            files.push((GENESIS_BIN_FILE.to_owned(), size));
        }

        let epoch = identity.epoch;
        let descriptor = OperatorTrustedLocalDescriptor::new(identity, files)?;
        let validated = validate_operator_trusted_local_structure(&source, &descriptor, &options)?;
        validate_open_format_invariants(&validated, None, epoch, message_schema, metadata_schema)?;

        let reader_id = NEXT_READER_ID.fetch_add(1, Ordering::SeqCst);
        Ok(Self {
            source,
            reader_id,
            format_version: validated.format_version,
            meta_flags: validated.meta_flags,
            generation: ArchiveGenerationDescriptor::OperatorTrustedLocal(descriptor),
            index: validated.index,
            slot_offsets_v3: validated.slot_offsets_v3,
            genesis: validated.genesis,
            genesis_bin: validated.genesis_bin,
            metadata_footer: validated.metadata_footer,
            binding: validated.binding,
            registry_entries: validated.registry_entries,
            total_signatures: validated.total_signatures,
            signatures_available: validated.signatures_available,
            message_schema,
            metadata_schema,
            source_kind: ArchiveReaderSourceKind::OperatorTrusted,
            options,
            #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
            cached_mphf_index: OnceLock::new(),
            cached_registry_prefix: OnceLock::new(),
            #[cfg(not(target_arch = "wasm32"))]
            cached_registry_mmap: OnceLock::new(),
        })
    }

    /// Open a format-defined object set whose HTTP lengths and strong ETags
    /// were pinned by the caller.
    ///
    /// `object_set_id` is an opaque label for those validators. No object is
    /// read only to compute a content hash.
    pub fn open_object_set(
        source: S,
        identity: ArchiveIdentity,
        object_set_id: impl Into<String>,
        options: OpenOptions,
    ) -> Result<Self> {
        Self::open_object_set_with_schemas(
            source,
            identity,
            object_set_id,
            options,
            CompactV2MessageSchema::Current,
            CompactV2MetadataSchema::CurrentTypedError,
        )
    }

    /// Open a strongly bound object set with explicit Compact V2 grammars.
    pub fn open_object_set_with_schemas(
        source: S,
        identity: ArchiveIdentity,
        object_set_id: impl Into<String>,
        options: OpenOptions,
        message_schema: CompactV2MessageSchema,
        metadata_schema: CompactV2MetadataSchema,
    ) -> Result<Self> {
        if options.hash_verification != HashVerification::SizesOnly {
            return Err(Error::InvalidLocalDescriptor(
                "object-set readers require size-only structural admission".into(),
            ));
        }
        let epoch = identity.epoch;
        let descriptor = discover_archive_descriptor(
            &source,
            identity,
            ArchiveSourceBinding::StrongEtags {
                object_set_id: object_set_id.into(),
            },
        )?;
        let validated = validate_archive_descriptor_structure(&source, &descriptor, &options)?;
        validate_open_format_invariants(&validated, None, epoch, message_schema, metadata_schema)?;

        let reader_id = NEXT_READER_ID.fetch_add(1, Ordering::SeqCst);
        Ok(Self {
            source,
            reader_id,
            format_version: validated.format_version,
            meta_flags: validated.meta_flags,
            generation: ArchiveGenerationDescriptor::ObjectSet(descriptor),
            index: validated.index,
            slot_offsets_v3: validated.slot_offsets_v3,
            genesis: validated.genesis,
            genesis_bin: validated.genesis_bin,
            metadata_footer: validated.metadata_footer,
            binding: validated.binding,
            registry_entries: validated.registry_entries,
            total_signatures: validated.total_signatures,
            signatures_available: validated.signatures_available,
            message_schema,
            metadata_schema,
            source_kind: ArchiveReaderSourceKind::ObjectSetBound,
            options,
            #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
            cached_mphf_index: OnceLock::new(),
            cached_registry_prefix: OnceLock::new(),
            #[cfg(not(target_arch = "wasm32"))]
            cached_registry_mmap: OnceLock::new(),
        })
    }

    pub fn source(&self) -> &S {
        &self.source
    }

    /// Stream exact CAR metadata in compact block order, with full index/EOF
    /// validation. `false` means a legacy/native source has no admitted sidecar;
    /// it is not a claim that those source blocks had no Alpenglow fields.
    pub fn visit_car_slot_meta(
        &self,
        mut visit: impl FnMut(&blockzilla_archive_v2::CarSlotMetaRecord) -> Result<()>,
    ) -> Result<bool> {
        use blockzilla_archive_v2::{CAR_SLOT_META_FILE, CarSlotMetaReader};
        let Some(size) = self.file_size(CAR_SLOT_META_FILE) else {
            return Ok(false);
        };
        let source = RangeSourceReader::new(
            &self.source,
            CAR_SLOT_META_FILE,
            size,
            self.options.io_chunk_size,
        );
        let invalid =
            |error: anyhow::Error| Error::InvalidMetadata(format!("CAR SlotMeta: {error:#}"));
        let mut reader = CarSlotMetaReader::new(source).map_err(invalid)?;
        if reader.rows != self.index.rows.len() as u64 {
            return Err(Error::InvalidMetadata(
                "CAR SlotMeta count differs from block index".into(),
            ));
        }
        for row in &self.index.rows {
            let meta = reader
                .read_record()
                .map_err(invalid)?
                .ok_or_else(|| Error::InvalidMetadata("CAR SlotMeta row missing".into()))?;
            if meta.ordinal != u64::from(row.block_id) || meta.slot != row.slot {
                return Err(Error::InvalidMetadata(
                    "CAR SlotMeta differs from block index".into(),
                ));
            }
            visit(&meta)?;
        }
        if reader.read_record().map_err(invalid)?.is_some() {
            return Err(Error::InvalidMetadata("CAR SlotMeta has extra rows".into()));
        }
        Ok(true)
    }

    /// Return the opaque runtime identifier for this reader instance.
    pub const fn reader_id(&self) -> u64 {
        self.reader_id
    }

    pub const fn format_version(&self) -> ArchiveFormatVersion {
        self.format_version
    }

    pub const fn is_canonical_v3(&self) -> bool {
        matches!(self.format_version, ArchiveFormatVersion::CanonicalV3)
    }

    pub const fn is_definitive_v3(&self) -> bool {
        self.slot_offsets_v3.is_some()
    }

    /// True iff this archive uses `BZSLOF3! v4` (`40 B` row) + `BZV3 v6` (Dedicated Consensus Frame `C`).
    pub fn is_v6_definitive(&self) -> bool {
        self.slot_offsets_v3
            .as_ref()
            .is_some_and(|idx| idx.header.is_v4())
    }

    pub fn slot_offsets_v3(&self) -> Option<&DefinitiveV3SlotIndex> {
        self.slot_offsets_v3.as_ref()
    }

    pub const fn blocks_file_name(&self) -> &'static str {
        if self.slot_offsets_v3.is_some() {
            V3_BLOCKS_FILE
        } else {
            BLOCKS_FILE
        }
    }

    pub fn is_sharded_v3(&self) -> bool {
        self.slot_offsets_v3
            .as_ref()
            .is_some_and(|idx| idx.header.sharded_blocks())
    }

    #[inline]
    pub fn block_shard_id(&self, row_number: usize) -> Option<u16> {
        let slot_index = self.slot_offsets_v3.as_ref()?;
        slot_index
            .entries
            .get(row_number)
            .and_then(|e| e.row.shard_id(&slot_index.header))
    }

    #[inline]
    pub fn blocks_file_name_for_row(&self, row_number: usize) -> std::borrow::Cow<'static, str> {
        if let Some(slot_index) = &self.slot_offsets_v3 {
            let sid = slot_index
                .entries
                .get(row_number)
                .and_then(|e| e.row.shard_id(&slot_index.header));
            archive_v3_blocks_file_name(sid)
        } else {
            std::borrow::Cow::Borrowed(BLOCKS_FILE)
        }
    }

    /// Return `(object_name, byte_offset, byte_len)` for all raw 64-byte signatures belonging to
    /// `block_id` (inside `blocks.zstd` / `blocks-NNN.zstd` for Definitive V3, or `signatures.bin` for V2/Early V3).
    pub fn block_signature_location(
        &self,
        block_id: usize,
    ) -> Result<(std::borrow::Cow<'static, str>, u64, usize)> {
        if !self.signatures_available {
            return Err(Error::SignaturesUnavailable);
        }
        if let Some(slot_index) = &self.slot_offsets_v3 {
            let entry = slot_index.entries.get(block_id).ok_or_else(|| {
                Error::InvalidIndex(format!("block row {block_id} is out of bounds"))
            })?;
            let frames_len = entry.row.frames_len().map_err(Error::InvalidIndex)?;
            let sig_offset = entry
                .row
                .byte_offset(&slot_index.header)
                .checked_add(u64::from(frames_len))
                .ok_or(Error::Overflow("inline signature offset"))?;
            let sig_bytes = usize::try_from(entry.row.main_sigs_bytes_for(&slot_index.header))
                .map_err(|_| Error::Overflow("inline signature byte length"))?;
            let obj = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
            return Ok((obj, sig_offset, sig_bytes));
        }
        let row =
            self.index.rows.get(block_id).ok_or_else(|| {
                Error::InvalidIndex(format!("block row {block_id} is out of bounds"))
            })?;
        let offset = row
            .first_signature_ordinal
            .checked_mul(64)
            .ok_or(Error::Overflow("signature byte offset"))?;
        let byte_len = usize::try_from(row.signature_count)
            .ok()
            .and_then(|count| count.checked_mul(64))
            .ok_or(Error::Overflow("signature byte length"))?;
        Ok((
            std::borrow::Cow::Borrowed(SIGNATURES_FILE),
            offset,
            byte_len,
        ))
    }

    /// Read all raw 64-byte signatures for `block_id` in exact block transaction order into
    /// `destination`, reusing its allocation. Automatically interleaves `[main_sigs]` and Frame `C`
    /// `[vote_sigs]` on `BZV3 v6` vote-lane blocks.
    pub fn read_block_signatures_into(
        &self,
        block_id: usize,
        destination: &mut Vec<u8>,
    ) -> Result<()> {
        if !self.signatures_available {
            return Err(Error::SignaturesUnavailable);
        }
        if let Some(slot_index) = &self.slot_offsets_v3
            && slot_index.header.is_v4()
            && let Some(entry) = slot_index.entries.get(block_id)
            && entry.row.has_vote_lane_v4()
        {
            let obj = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
            let base_off = entry.row.byte_offset(&slot_index.header);
            let f0_len = entry.row.f0_len as usize;
            let frames_len = entry.row.frames_len().map_err(Error::InvalidIndex)? as usize;
            let main_sig_bytes = entry.row.main_sigs_bytes_for(&slot_index.header) as usize;
            let c_len = entry.row.c_len as usize;
            let f0 = self
                .read_v3_frame0_v6(block_id)?
                .ok_or_else(|| Error::InvalidBlock {
                    slot: entry.slot,
                    message: "missing BZV3 v6 Frame 0".into(),
                })?;
            let tail_len = main_sig_bytes + c_len;
            let tail_bytes =
                self.source
                    .read_range(&obj, base_off + frames_len as u64, tail_len)?;
            let main_sigs = &tail_bytes[..main_sig_bytes];
            let (_c_zstd, vote_sigs) =
                split_v6_frame_c_compressed(&tail_bytes[main_sig_bytes..], f0.vote_sig_total())
                    .map_err(|message| Error::DecodeBlock {
                        slot: entry.slot,
                        message,
                    })?;
            let _ = f0_len;
            interleave_sigs_by_vote_bitmap(main_sigs, vote_sigs, &f0, destination).map_err(
                |message| Error::DecodeBlock {
                    slot: entry.slot,
                    message,
                },
            )?;
            return Ok(());
        }
        let (object, offset, byte_len) = self.block_signature_location(block_id)?;
        if byte_len == 0 {
            destination.clear();
            return Ok(());
        }
        self.source
            .read_range_into(&object, offset, byte_len, destination)?;
        if destination.len() != byte_len {
            return Err(Error::InvalidIndex(format!(
                "short block signature read: expected {byte_len} bytes, got {}",
                destination.len()
            )));
        }
        Ok(())
    }

    /// Convenience wrapper returning all raw 64-byte signatures for `block_id` in exact block
    /// transaction order (interleaving Main + Vote lanes on `BZV3 v6`).
    pub fn read_block_signatures_interleaved(&self, block_id: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.read_block_signatures_into(block_id, &mut out)?;
        Ok(out)
    }

    /// Read and decode ONLY Frame 0 (`BZV3 v6`) of a `BZSLOF3! v4` block (~2–3 KB, ~0.04 ms).
    /// Returns `Ok(None)` for pre-v6 archives.
    pub fn read_v3_frame0_v6(&self, row_number: usize) -> Result<Option<ArchiveV3Frame0V6>> {
        let Some(slot_index) = &self.slot_offsets_v3 else {
            return Ok(None);
        };
        if !slot_index.header.is_v4() {
            return Ok(None);
        }
        let entry = slot_index.entries.get(row_number).ok_or_else(|| {
            Error::InvalidIndex(format!("block row {row_number} is out of bounds"))
        })?;
        let f0_len = entry.row.f0_len as usize;
        if f0_len == 0 {
            return Ok(None);
        }
        let obj = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
        let f0 = with_tls_decode_state(|state| {
            let TlsDecodeState {
                decompressor,
                compressed_buf,
                f0_buf,
                ..
            } = state;
            self.source.read_range_into(
                &obj,
                entry.row.byte_offset(&slot_index.header),
                f0_len,
                compressed_buf,
            )?;
            let f0_uncompressed = zstd_frame_exact_content_size(
                entry.slot,
                0,
                compressed_buf,
                self.options.max_block_bytes,
            )?;
            TlsDecodeState::decompress_into_vec(
                decompressor,
                f0_buf,
                entry.slot,
                compressed_buf,
                f0_uncompressed,
            )?;
            decode_v6_frame0(f0_buf, Some(entry.slot)).map_err(|message| Error::DecodeBlock {
                slot: entry.slot,
                message,
            })
        })?;
        if f0.main_sig_total() != entry.row.signature_count {
            return Err(Error::InvalidBlock {
                slot: entry.slot,
                message: format!(
                    "BZV3 v6 Frame 0 main_sig_total {} != row main_sig_units {}",
                    f0.main_sig_total(),
                    entry.row.signature_count
                ),
            });
        }
        Ok(Some(f0))
    }

    pub const fn is_compact_hot_payload(&self) -> bool {
        (self.index.flags & ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD) != 0
    }

    pub const fn is_first_seen_registry(&self) -> bool {
        (self.meta_flags & WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY) != 0
    }

    /// Read and decode ONLY Frame 0 of a 4-frame Canonical V3 (`COMPACT_HOT_PAYLOAD`) block
    /// without decompressing Frames 1, 2, or 3 (~3 KB, ~0.04 ms).
    /// Returns `Ok(None)` for V2 or legacy single-frame V3 archives.
    pub fn read_v3_frame0(&self, row_number: usize) -> Result<Option<ArchiveV3Frame0Header>> {
        if !self.is_compact_hot_payload() {
            return Ok(None);
        }
        if let Some(slot_index) = &self.slot_offsets_v3 {
            if slot_index.header.is_v4() {
                return Ok(None);
            }
            let entry = slot_index.entries.get(row_number).ok_or_else(|| {
                Error::InvalidIndex(format!("block row {row_number} is out of bounds"))
            })?;
            let f0_len = entry.row.f0_len as usize;
            let obj = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
            let ctx = entry
                .row
                .to_frame0_context(&slot_index.header, entry.slot, entry.parent_slot)
                .map_err(Error::InvalidIndex)?;
            let f0 = with_tls_decode_state(|state| {
                let TlsDecodeState {
                    decompressor,
                    compressed_buf,
                    f0_buf,
                    ..
                } = state;
                self.source.read_range_into(
                    &obj,
                    entry.row.byte_offset(&slot_index.header),
                    f0_len,
                    compressed_buf,
                )?;
                let f0_uncompressed = zstd_frame_exact_content_size(
                    entry.slot,
                    0,
                    compressed_buf,
                    self.options.max_block_bytes,
                )?;
                TlsDecodeState::decompress_into_vec(
                    decompressor,
                    f0_buf,
                    entry.slot,
                    compressed_buf,
                    f0_uncompressed,
                )?;
                decode_v3_frame0_with_context(f0_buf, Some(ctx)).map_err(|message| {
                    Error::DecodeBlock {
                        slot: entry.slot,
                        message,
                    }
                })
            })?;
            if f0.slot != entry.slot {
                return Err(Error::InvalidBlock {
                    slot: entry.slot,
                    message: format!(
                        "V3 Frame 0 slot mismatch: header slot={}, index slot={}",
                        f0.slot, entry.slot
                    ),
                });
            }
            validate_v3_frame0_sig_count(entry.slot, &f0, entry.row.signature_count)?;
            return Ok(Some(f0));
        }
        let row = *self.index.rows.get(row_number).ok_or_else(|| {
            Error::InvalidIndex(format!("block row {row_number} is out of bounds"))
        })?;
        let total_len = row.compressed_len as usize;
        let probe_len = total_len.min(16 * 1024);
        let mut buf = self
            .source
            .read_range(BLOCKS_FILE, row.compressed_offset, probe_len)?;
        let f0_zlen = match zstd::zstd_safe::find_frame_compressed_size(&buf) {
            Ok(len) if len <= buf.len() => len,
            _ if probe_len < total_len => {
                buf = self
                    .source
                    .read_range(BLOCKS_FILE, row.compressed_offset, total_len)?;
                zstd::zstd_safe::find_frame_compressed_size(&buf).map_err(|code| {
                    Error::DecodeBlock {
                        slot: row.slot,
                        message: format!(
                            "invalid V3 Frame 0 zstd frame: {}",
                            zstd::zstd_safe::get_error_name(code)
                        ),
                    }
                })?
            }
            Err(code) => {
                return Err(Error::DecodeBlock {
                    slot: row.slot,
                    message: format!(
                        "invalid V3 Frame 0 zstd frame: {}",
                        zstd::zstd_safe::get_error_name(code)
                    ),
                });
            }
            Ok(_) => {
                return Err(Error::InvalidBlock {
                    slot: row.slot,
                    message: "V3 Frame 0 exceeds row compressed length".into(),
                });
            }
        };
        let f0 = with_tls_decode_state(|state| {
            let f0_raw =
                state.decompress_into(row.slot, &buf[..f0_zlen], row.uncompressed_len as usize)?;
            decode_v3_frame0(f0_raw).map_err(|message| Error::DecodeBlock {
                slot: row.slot,
                message,
            })
        })?;
        if f0.slot != row.slot || f0.tx_count != row.tx_count {
            return Err(Error::InvalidBlock {
                slot: row.slot,
                message: format!(
                    "V3 Frame 0 identity mismatch: header slot={} tx_count={}, index slot={} tx_count={}",
                    f0.slot, f0.tx_count, row.slot, row.tx_count
                ),
            });
        }
        validate_v3_frame0_sig_count(row.slot, &f0, row.signature_count)?;
        let expected_total = (f0_zlen as u64)
            + u64::from(f0.slot_stored_lens[0])
            + u64::from(f0.slot_stored_lens[1])
            + u64::from(f0.slot_stored_lens[2]);
        if expected_total != u64::from(row.compressed_len) {
            return Err(Error::InvalidBlock {
                slot: row.slot,
                message: format!(
                    "V3 Frame 0 slot_stored_lens sum ({expected_total}) != row.compressed_len ({})",
                    row.compressed_len
                ),
            });
        }
        Ok(Some(f0))
    }

    /// All mainnet Compact V2 and Canonical V3 archives now store `VoteTowerSync*`
    /// exclusively in the canonical wire form (the two historical mainnet votes in
    /// epochs 935 and 947 were patched to verbatim `UnknownVote` payloads).
    pub const fn tower_sync_canonical(&self) -> bool {
        true
    }

    pub const fn has_replay_backfilled_metadata(&self) -> bool {
        (self.meta_flags & WINCODE_ARCHIVE_V3_FLAG_HAS_REPLAY_BACKFILLED_METADATA) != 0
    }

    /// Return the published manifest.
    ///
    /// This legacy accessor is only valid for a published reader. New code
    /// that can receive a local reader must use [`Self::published_manifest`]
    /// or the common descriptor accessors.
    pub fn manifest(&self) -> &GenerationManifest {
        self.published_manifest()
            .expect("operator-trusted local readers have no published manifest")
    }

    pub fn published_manifest(&self) -> Option<&GenerationManifest> {
        match &self.generation {
            ArchiveGenerationDescriptor::PublishedManifest(manifest) => Some(manifest),
            ArchiveGenerationDescriptor::OperatorTrustedLocal(_)
            | ArchiveGenerationDescriptor::ObjectSet(_) => None,
        }
    }

    pub fn local_descriptor(&self) -> Option<&OperatorTrustedLocalDescriptor> {
        match &self.generation {
            ArchiveGenerationDescriptor::PublishedManifest(_) => None,
            ArchiveGenerationDescriptor::OperatorTrustedLocal(descriptor) => Some(descriptor),
            ArchiveGenerationDescriptor::ObjectSet(_) => None,
        }
    }

    pub fn archive_descriptor(&self) -> Option<&ArchiveDescriptor> {
        match &self.generation {
            ArchiveGenerationDescriptor::ObjectSet(descriptor) => Some(descriptor),
            ArchiveGenerationDescriptor::PublishedManifest(_)
            | ArchiveGenerationDescriptor::OperatorTrustedLocal(_) => None,
        }
    }

    pub const fn generation_descriptor(&self) -> &ArchiveGenerationDescriptor {
        &self.generation
    }

    pub fn cluster_id(&self) -> &str {
        match &self.generation {
            ArchiveGenerationDescriptor::PublishedManifest(manifest) => &manifest.cluster_id,
            ArchiveGenerationDescriptor::OperatorTrustedLocal(descriptor) => {
                &descriptor.identity.cluster_id
            }
            ArchiveGenerationDescriptor::ObjectSet(descriptor) => &descriptor.identity.cluster_id,
        }
    }

    pub fn epoch(&self) -> u64 {
        match &self.generation {
            ArchiveGenerationDescriptor::PublishedManifest(manifest) => manifest.epoch,
            ArchiveGenerationDescriptor::OperatorTrustedLocal(descriptor) => {
                descriptor.identity.epoch
            }
            ArchiveGenerationDescriptor::ObjectSet(descriptor) => descriptor.identity.epoch,
        }
    }

    pub fn generation_label(&self) -> &str {
        match &self.generation {
            ArchiveGenerationDescriptor::PublishedManifest(manifest) => &manifest.generation_id,
            ArchiveGenerationDescriptor::OperatorTrustedLocal(descriptor) => {
                &descriptor.identity.generation_id
            }
            ArchiveGenerationDescriptor::ObjectSet(descriptor) => {
                &descriptor.identity.generation_id
            }
        }
    }

    pub fn slots_per_epoch(&self) -> u64 {
        match &self.generation {
            ArchiveGenerationDescriptor::PublishedManifest(manifest) => manifest.slots_per_epoch,
            ArchiveGenerationDescriptor::OperatorTrustedLocal(descriptor) => {
                descriptor.identity.slots_per_epoch
            }
            ArchiveGenerationDescriptor::ObjectSet(descriptor) => {
                descriptor.identity.slots_per_epoch
            }
        }
    }

    pub fn file_size(&self, name: &str) -> Option<u64> {
        match &self.generation {
            ArchiveGenerationDescriptor::PublishedManifest(manifest) => {
                manifest.file(name).map(|file| file.size)
            }
            ArchiveGenerationDescriptor::OperatorTrustedLocal(descriptor) => {
                descriptor.file(name).map(|file| file.size)
            }
            ArchiveGenerationDescriptor::ObjectSet(descriptor) => {
                descriptor.object(name).map(|object| object.size)
            }
        }
    }

    pub fn required_file_size(&self, name: &str) -> Result<u64> {
        match &self.generation {
            ArchiveGenerationDescriptor::PublishedManifest(manifest) => {
                Ok(manifest.required_file(name)?.size)
            }
            ArchiveGenerationDescriptor::OperatorTrustedLocal(descriptor) => {
                Ok(descriptor.required_file(name)?.size)
            }
            ArchiveGenerationDescriptor::ObjectSet(descriptor) => {
                Ok(descriptor.required_object(name)?.size)
            }
        }
    }

    pub fn index(&self) -> &ArchiveV2HotBlockIndex {
        &self.index
    }

    pub fn metadata_footer(&self) -> &WincodeArchiveV2Footer {
        &self.metadata_footer
    }

    /// Return the epoch-0 genesis payload embedded in compact metadata.
    ///
    /// Completed generations for epochs after zero do not carry this record.
    pub fn genesis(&self) -> Option<&WincodeArchiveV2Genesis> {
        self.genesis.as_ref()
    }

    /// Return exact, digest-bound `genesis.bin` bytes when the epoch-0
    /// generation publishes the backwards-compatible runtime sidecar.
    pub fn genesis_bin(&self) -> Option<&[u8]> {
        self.genesis_bin.as_deref()
    }

    pub fn binding(&self) -> GenerationBinding {
        self.binding
    }

    pub fn registry_entries(&self) -> u32 {
        self.registry_entries
    }

    pub fn total_signatures(&self) -> u64 {
        self.total_signatures
    }

    pub fn signatures_available(&self) -> bool {
        self.signatures_available
    }

    pub fn message_schema(&self) -> CompactV2MessageSchema {
        self.message_schema
    }

    pub fn metadata_schema(&self) -> CompactV2MetadataSchema {
        self.metadata_schema
    }

    pub const fn source_kind(&self) -> ArchiveReaderSourceKind {
        self.source_kind
    }

    /// Decode one complete transaction message with this generation's grammar.
    pub fn decode_message(
        &self,
        bytes: &[u8],
    ) -> std::result::Result<ArchiveV2HotMessagePayload, CompactV2MessageSchemaError> {
        decode_compact_v2_message(self.message_schema, bytes)
    }

    /// Decode one complete transaction metadata record with this generation's grammar.
    pub fn decode_metadata(
        &self,
        bytes: &[u8],
    ) -> std::result::Result<CompactMetaV1, CompactV2MetadataSchemaError> {
        decode_compact_v2_metadata(self.metadata_schema, bytes)
    }

    /// Load and validate `blockhash_registry.bin` and optional predecessor tail for signed-message
    /// resolution.
    pub fn load_blockhash_resolver(&self) -> Result<BlockhashResolver> {
        let current = self.source.read_all_bounded(
            ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
            MAX_BLOCKHASH_REGISTRY_BYTES,
        )?;
        if is_merged_blockhash_registry_v3(&current) {
            let hdr = decode_merged_blockhash_registry_header_v3(
                &current,
                Some(self.epoch()),
                self.slots_per_epoch(),
            )
            .map_err(|err| {
                Error::InvalidManifest(format!("invalid BZBHR001 blockhash_registry.bin: {err}"))
            })?;
            let expected = hdr
                .expected_file_bytes(self.index().rows.len() as u64)
                .ok_or_else(|| Error::Overflow("BZBHR001 expected file bytes"))?;
            if current.len() as u64 != expected {
                return Err(Error::InvalidManifest(format!(
                    "BZBHR001 blockhash_registry.bin length {} != expected {expected}",
                    current.len()
                )));
            }
            let empty_previous = PreviousBlockhashTail {
                schema: PreviousBlockhashTailSchema::CurrentHashAndSlot,
                entries: Vec::new(),
            };
            return BlockhashResolver::from_bytes_for_epoch(
                &current,
                empty_previous,
                Some(self.epoch()),
                self.slots_per_epoch(),
            )
            .map_err(|err| Error::InvalidManifest(format!("invalid blockhash registry: {err}")));
        }
        let has_tail = self
            .source
            .size(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE)?
            .is_some();
        let previous = if self.epoch() == 0 || !has_tail {
            PreviousBlockhashTail {
                schema: PreviousBlockhashTailSchema::CurrentHashAndSlot,
                entries: Vec::new(),
            }
        } else {
            let max_tail = ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN
                + PREVIOUS_BLOCKHASH_TAIL_CAPACITY * PREVIOUS_BLOCKHASH_CURRENT_RECORD_LEN;
            let bytes = self
                .source
                .read_all_bounded(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE, max_tail)?;
            if self.is_canonical_v3() && !is_prev_blockhash_tail_v3(&bytes) {
                return Err(Error::InvalidManifest(
                    "Canonical V3 epoch requires merged BZBHR001 blockhash_registry.bin (or legacy BZPHT001 prev_blockhash_tail.bin)"
                        .into(),
                ));
            }
            detect_previous_blockhash_tail(&bytes, self.epoch(), self.slots_per_epoch())
                .map_err(|err| Error::InvalidManifest(format!("invalid blockhash tail: {err}")))?
        };
        BlockhashResolver::from_bytes_for_epoch(
            &current,
            previous,
            Some(self.epoch()),
            self.slots_per_epoch(),
        )
        .map_err(|err| Error::InvalidManifest(format!("invalid blockhash registry: {err}")))
    }

    /// Load and validate optional `vote_hash_registry.bin` for typed vote reconstruction.
    pub fn load_vote_hash_registry(&self) -> Result<Option<VoteHashRegistry>> {
        if self
            .source
            .size(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE)?
            .is_none()
        {
            return Ok(None);
        }
        let bytes = self.source.read_all_bounded(
            ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
            crate::MAX_VOTE_HASH_REGISTRY_BYTES,
        )?;
        let registry = VoteHashRegistry::from_bytes(&bytes)
            .map_err(|err| Error::InvalidManifest(format!("invalid vote-hash registry: {err}")))?;
        Ok(Some(registry))
    }

    /// Compile an include-any pubkey filter.
    ///
    /// When `registry.mphf` is present in `self.source` and the queried set is bounded
    /// (`<= 4,096` keys), resolves every key in **O(1)** via the cached `CompactMphfIndex`
    /// (`~7.5 MiB` MPHF tail loaded once) and verifies each positive ID directly against
    /// `registry.bin` (fail-closed) — turning `~550 ms` (`751 MiB` linear scan) into `~10 µs`!
    /// Falls back cleanly to a single streaming scan of `registry.bin` when `registry.mphf`
    /// is absent or the query batch is very large.
    pub fn compile_pubkey_filter(
        &self,
        pubkeys: impl IntoIterator<Item = [u8; 32]>,
    ) -> Result<CompiledPubkeyFilter> {
        let raw_pubkeys: HashSet<[u8; 32]> = pubkeys.into_iter().collect();
        if raw_pubkeys.is_empty() || self.registry_entries == 0 {
            return Ok(self.bind_pubkey_filter(raw_pubkeys, HashMap::new()));
        }
        #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
        if raw_pubkeys.len() <= 4096
            && let Some(resolved_ids) = self.try_resolve_pubkeys_via_mphf(&raw_pubkeys)?
        {
            return Ok(self.bind_pubkey_filter(raw_pubkeys, resolved_ids));
        }
        self.scan_pubkey_filter(raw_pubkeys, usize::MAX, |_| {})
    }

    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    fn try_resolve_pubkeys_via_mphf(
        &self,
        raw_pubkeys: &HashSet<[u8; 32]>,
    ) -> Result<Option<HashMap<[u8; 32], u32>>> {
        struct MphfSourceAdapter<'a, S> {
            source: &'a S,
            len: u64,
        }
        impl<S: RangeSource> blockzilla_registry::KeyIndexRangeSource for MphfSourceAdapter<'_, S> {
            fn object_len(&self) -> anyhow::Result<u64> {
                Ok(self.len)
            }
            fn read_exact_range(&self, offset: u64, length: usize) -> anyhow::Result<Vec<u8>> {
                self.source
                    .read_range(ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE, offset, length)
                    .map_err(|e| anyhow::anyhow!("{e}"))
            }
            fn read_exact_range_into(&self, offset: u64, dst: &mut [u8]) -> anyhow::Result<()> {
                self.source
                    .read_range_into_slice(ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE, offset, dst)
                    .map_err(|e| anyhow::anyhow!("{e}"))
            }
        }

        let Some(mphf_len) = self
            .source
            .size(ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE)
            .ok()
            .flatten()
        else {
            return Ok(None);
        };
        let adapter = MphfSourceAdapter {
            source: &self.source,
            len: mphf_len,
        };
        // `B10`: never cache failed MPHF opens for the lifetime of the reader.
        let mphf: &blockzilla_registry::CompactMphfIndex =
            if let Some(idx) = self.cached_mphf_index.get() {
                idx
            } else {
                let Ok(idx) = blockzilla_registry::CompactMphfIndex::open(&adapter) else {
                    return Ok(None);
                };
                if idx.len() != self.registry_entries as usize {
                    return Ok(None);
                }
                let _ = self.cached_mphf_index.set(idx);
                self.cached_mphf_index.get().expect("OnceLock initialized")
            };

        let mut resolved_ids = HashMap::with_capacity(raw_pubkeys.len());
        let mut verify_key = [0u8; 32];
        for &key in raw_pubkeys {
            let Ok(maybe_id) = mphf.lookup(&adapter, &key) else {
                return Ok(None);
            };
            if let Some(id) = maybe_id {
                let offset = u64::from(id - 1)
                    .checked_mul(32)
                    .ok_or(Error::Overflow("registry pubkey offset"))?;
                self.source
                    .read_range_into_slice(REGISTRY_FILE, offset, &mut verify_key)?;
                if verify_key != key {
                    if mphf.is_compact_v3() {
                        // Compact V3 uses 1-byte tags (~1/256 false positive on absent keys):
                        // full 32-byte key mismatch simply proves this key is absent.
                        continue;
                    }
                    // Fail closed on 8-byte tag disagreement: fall back to exact linear scan.
                    return Ok(None);
                }
                resolved_ids.insert(key, id);
            }
        }
        Ok(Some(resolved_ids))
    }

    pub(crate) fn scan_pubkey_filter(
        &self,
        raw_pubkeys: HashSet<[u8; 32]>,
        max_chunk_size: usize,
        mut observe: impl FnMut(&[u8]),
    ) -> Result<CompiledPubkeyFilter> {
        let mut resolved_ids = HashMap::with_capacity(raw_pubkeys.len());
        let mut offset = 0u64;
        let registry_size = self.required_file_size(REGISTRY_FILE)?;
        let chunk_size = (self.options.io_chunk_size.min(max_chunk_size) / 32).max(1) * 32;
        let single_target: Option<[u8; 32]> =
            (raw_pubkeys.len() == 1).then(|| *raw_pubkeys.iter().next().expect("checked len == 1"));
        let mut bytes = Vec::new();
        while offset < registry_size {
            let length = usize::try_from((registry_size - offset).min(chunk_size as u64))
                .expect("registry chunk is bounded by usize");
            self.source
                .read_range_into(REGISTRY_FILE, offset, length, &mut bytes)?;
            if bytes.len() != length || bytes.len() % 32 != 0 {
                return Err(Error::InvalidRegistry(
                    "range source gave an invalid registry chunk length".into(),
                ));
            }
            observe(&bytes);
            if let Some(target) = single_target {
                for (position, key) in bytes.as_chunks::<32>().0.iter().enumerate() {
                    if *key == target {
                        let zero_based = offset / 32 + position as u64;
                        let id = u32::try_from(zero_based + 1)
                            .map_err(|_| Error::InvalidRegistry("registry id overflow".into()))?;
                        if resolved_ids.insert(*key, id).is_some() {
                            return Err(Error::InvalidRegistry(
                                "a requested pubkey occurs more than once in registry.bin".into(),
                            ));
                        }
                    }
                }
            } else {
                for (position, key) in bytes.as_chunks::<32>().0.iter().enumerate() {
                    if raw_pubkeys.contains(key) {
                        let zero_based = offset / 32 + position as u64;
                        let id = u32::try_from(zero_based + 1)
                            .map_err(|_| Error::InvalidRegistry("registry id overflow".into()))?;
                        if resolved_ids.insert(*key, id).is_some() {
                            return Err(Error::InvalidRegistry(
                                "a requested pubkey occurs more than once in registry.bin".into(),
                            ));
                        }
                    }
                }
            }
            offset += length as u64;
        }
        Ok(self.bind_pubkey_filter(raw_pubkeys, resolved_ids))
    }

    pub(crate) fn bind_pubkey_filter(
        &self,
        raw_pubkeys: HashSet<[u8; 32]>,
        resolved_ids: HashMap<[u8; 32], u32>,
    ) -> CompiledPubkeyFilter {
        CompiledPubkeyFilter {
            reader_id: self.reader_id,
            binding: self.binding,
            registry_ids: RegistryIdSet::new(resolved_ids.values().copied()),
            raw_pubkeys,
            resolved_ids,
        }
    }

    /// Resolve one compact pubkey with one exact bounded registry read.
    pub fn resolve_pubkey(&self, reference: &CompactPubkey) -> Result<[u8; 32]> {
        match reference {
            CompactPubkey::Raw(pubkey) => Ok(*pubkey),
            CompactPubkey::Id(id) => {
                if *id == 0 || *id > self.registry_entries {
                    return Err(Error::InvalidRegistry(format!(
                        "registry id {id} is outside 1..={}",
                        self.registry_entries
                    )));
                }
                let offset = u64::from(*id - 1)
                    .checked_mul(32)
                    .ok_or(Error::Overflow("registry pubkey offset"))?;
                let mut pubkey = [0u8; 32];
                self.source
                    .read_range_into_slice(REGISTRY_FILE, offset, &mut pubkey)?;
                Ok(pubkey)
            }
        }
    }

    /// Select transactions that invoke a requested program directly or by CPI.
    ///
    /// A required raw or missing component returns `Indeterminate`; it never
    /// becomes a silent non-match.
    pub fn select_program_invocations(
        &self,
        filter: &CompiledPubkeyFilter,
        row: &ArchiveV2HotTxRow,
        message: Option<&ArchiveV2HotMessagePayload>,
        metadata: Option<&CompactMetaV1>,
    ) -> Result<SelectorOutcome<ProgramInvocationMatch>> {
        self.ensure_filter_binding(filter)?;
        Ok(select_program_invocations(
            filter,
            self.registry_entries,
            row,
            message,
            metadata,
        ))
    }

    /// Select transactions with pre- or post-token balances for a mint.
    ///
    /// This selector uses recorded token-balance mints. It does not infer a
    /// mint from instruction bytes or token account addresses.
    pub fn select_token_balances(
        &self,
        filter: &CompiledPubkeyFilter,
        row: &ArchiveV2HotTxRow,
        metadata: Option<&CompactMetaV1>,
    ) -> Result<SelectorOutcome<TokenBalanceMatch>> {
        self.ensure_filter_binding(filter)?;
        Ok(select_token_balances(
            filter,
            self.registry_entries,
            row,
            metadata,
        ))
    }

    pub fn blocks(&self) -> BlockIterator<'_, S> {
        BlockIterator {
            archive: self,
            next: 0,
            end: self.index.rows.len(),
            batch_first: 0,
            batch_end: 0,
            batch_offset: 0,
            batch: Vec::new(),
            decompressor: None,
            decompressed: Vec::new(),
            v3_scratch: V3DecodeScratch::default(),
        }
    }

    /// Iterate a bounded index-row range in archive order while coalescing
    /// adjacent compressed frames into the configured prefetch buffer.
    ///
    /// Unlike calling [`Iterator::skip`] on [`Self::blocks`], rows before
    /// `range.start` are neither fetched nor decoded.
    pub fn blocks_range(&self, range: Range<usize>) -> Result<BlockIterator<'_, S>> {
        let row_count = self.index.rows.len();
        if range.start > range.end || range.end > row_count {
            return Err(Error::InvalidIndex(format!(
                "block row range {}..{} is outside 0..{row_count}",
                range.start, range.end,
            )));
        }
        Ok(BlockIterator {
            archive: self,
            next: range.start,
            end: range.end,
            batch_first: range.start,
            batch_end: range.start,
            batch_offset: 0,
            batch: Vec::new(),
            decompressor: None,
            decompressed: Vec::new(),
            v3_scratch: V3DecodeScratch::default(),
        })
    }

    /// Lend every block in archive order while reusing the prefetch and decompression buffers.
    ///
    /// Unlike [`Self::blocks`], this stream deliberately does not implement [`Iterator`]: the
    /// returned block borrows from the stream and must be consumed before `next_block` is called
    /// again.
    pub fn borrowed_blocks(&self) -> BorrowedBlockStream<'_, S> {
        BorrowedBlockStream {
            archive: self,
            discard_rewards: false,
            next: 0,
            end: self.index.rows.len(),
            batch_first: 0,
            batch_end: 0,
            batch_offset: 0,
            batch: Vec::new(),
            decompressor: None,
            decompressed: Vec::new(),
            v3_scratch: V3DecodeScratch::default(),
            io_stats: BorrowedBlockStreamIoStats::default(),
        }
    }

    /// Lend a bounded index-row range while coalescing adjacent compressed-frame reads.
    pub fn borrowed_blocks_range(&self, range: Range<usize>) -> Result<BorrowedBlockStream<'_, S>> {
        let row_count = self.index.rows.len();
        if range.start > range.end || range.end > row_count {
            return Err(Error::InvalidIndex(format!(
                "block row range {}..{} is outside 0..{row_count}",
                range.start, range.end,
            )));
        }
        Ok(BorrowedBlockStream {
            archive: self,
            discard_rewards: false,
            next: range.start,
            end: range.end,
            batch_first: range.start,
            batch_end: range.start,
            batch_offset: 0,
            batch: Vec::new(),
            decompressor: None,
            decompressed: Vec::new(),
            v3_scratch: V3DecodeScratch::default(),
            io_stats: BorrowedBlockStreamIoStats::default(),
        })
    }

    /// Open a seekable cursor over absolute index rows. It omits current-schema rewards.
    pub fn block_cursor(&self, range: Range<usize>) -> Result<crate::BlockCursor<'_, S>> {
        crate::BlockCursor::new(self, range)
    }

    /// Lend a bounded row range while decoding and validating, but not retaining, current-schema
    /// block rewards.
    ///
    /// This is an execution-projection API for replay paths that intentionally do not apply
    /// rewards. Existing borrowed block methods retain their full-reward behavior. Historical hot
    /// schemas continue through the owned compatibility decoder.
    pub fn borrowed_blocks_without_rewards_range(
        &self,
        range: Range<usize>,
    ) -> Result<BorrowedBlockStream<'_, S>> {
        let row_count = self.index.rows.len();
        if range.start > range.end || range.end > row_count {
            return Err(Error::InvalidIndex(format!(
                "block row range {}..{} is outside 0..{row_count}",
                range.start, range.end,
            )));
        }
        Ok(BorrowedBlockStream {
            archive: self,
            discard_rewards: true,
            next: range.start,
            end: range.end,
            batch_first: range.start,
            batch_end: range.start,
            batch_offset: 0,
            batch: Vec::new(),
            decompressor: None,
            decompressed: Vec::new(),
            v3_scratch: V3DecodeScratch::default(),
            io_stats: BorrowedBlockStreamIoStats::default(),
        })
    }

    /// Read, decompress, validate and lend one indexed block with worker-local
    /// recycled buffers.
    ///
    /// This is the random-access companion to [`Self::borrowed_blocks_range`].
    /// It is intended for an existing ordered worker pipeline: give each
    /// worker one [`RecycledBlockScratch`], then transform the borrowed block
    /// into an owned result before the worker returns. The returned block
    /// cannot outlive `scratch`, which prevents a borrowed source lane from
    /// entering an ordered result queue. Historical outer schemas can still
    /// use the SDK's owned compatibility fallback; a converter that admits
    /// only the current outer schema must reject
    /// [`BorrowedDecodedBlock::uses_owned_fallback`].
    pub fn read_borrowed_block_reusing<'scratch>(
        &self,
        row_number: usize,
        scratch: &'scratch mut RecycledBlockScratch,
        discard_rewards: bool,
    ) -> Result<BorrowedDecodedBlock<'scratch>> {
        let row = *self.index.rows.get(row_number).ok_or_else(|| {
            Error::InvalidIndex(format!("block row {row_number} is out of bounds"))
        })?;
        let RecycledBlockScratch {
            compressed,
            decompressor,
            decompressed,
            v3_scratch,
            stats,
        } = scratch;

        let old_compressed_capacity = compressed.capacity();
        let read_started = Instant::now();
        let block_file = self.blocks_file_name_for_row(row_number);
        self.source.read_range_into(
            &block_file,
            row.compressed_offset,
            row.compressed_len as usize,
            compressed,
        )?;
        stats.source_read_wall_time = stats
            .source_read_wall_time
            .saturating_add(read_started.elapsed());
        if compressed.capacity() > old_compressed_capacity {
            stats.compressed_buffer_growths = stats
                .compressed_buffer_growths
                .checked_add(1)
                .ok_or(Error::Overflow("compressed buffer growth count"))?;
        }
        stats.compressed_buffer_capacity = compressed.capacity();

        if decompressor.is_none() {
            *decompressor =
                Some(
                    zstd::bulk::Decompressor::new().map_err(|error| Error::DecodeBlock {
                        slot: row.slot,
                        message: format!("create zstd decompressor: {error}"),
                    })?,
                );
        }
        let old_decompressed_capacity = decompressed.capacity();
        let expected_decompressed_capacity = row.uncompressed_len as usize;
        if old_decompressed_capacity < expected_decompressed_capacity {
            decompressed.reserve_exact(expected_decompressed_capacity);
            stats.decompressed_buffer_growths = stats
                .decompressed_buffer_growths
                .checked_add(1)
                .ok_or(Error::Overflow("decompressed buffer growth count"))?;
        }
        stats.decompressed_buffer_capacity = decompressed.capacity();
        let decode_started = Instant::now();
        let block = self.decode_compressed_block_borrowed_reusing(
            row,
            compressed,
            decompressor
                .as_mut()
                .expect("decompressor was initialized above"),
            decompressed,
            v3_scratch,
            discard_rewards,
        )?;
        stats.decompress_decode_wall_time = stats
            .decompress_decode_wall_time
            .saturating_add(decode_started.elapsed());
        stats.block_count = stats
            .block_count
            .checked_add(1)
            .ok_or(Error::Overflow("recycled block count"))?;
        stats.compressed_bytes = stats
            .compressed_bytes
            .checked_add(u64::from(row.compressed_len))
            .ok_or(Error::Overflow("recycled compressed byte count"))?;
        stats.uncompressed_bytes = stats
            .uncompressed_bytes
            .checked_add(u64::from(block.index_row.uncompressed_len))
            .ok_or(Error::Overflow("recycled uncompressed byte count"))?;
        Ok(block)
    }

    /// Read blocks through one monotonic I/O stream, project borrowed blocks
    /// on fixed private worker threads, and publish owned results in exact
    /// index order. Each worker keeps its caller state and decode buffer.
    ///
    /// `make_worker_state` creates all caller states before any block read.
    /// `project` runs in parallel with a block backed by its worker's recycled
    /// decompression buffer. The block cannot escape the callback. `Output`
    /// must own all data that `consume_ordered` needs.
    ///
    /// The rolling output window holds at most twice the smaller of
    /// `max_blocks_per_batch` and four blocks per worker. Its transaction and
    /// declared-byte budgets are twice the corresponding read-batch budgets.
    /// One block larger than one read-batch byte budget runs by itself. Credits
    /// remain held until the ordered sink returns, including while it blocks.
    ///
    /// A projection error is selected by row order, not worker completion
    /// order. No later result is delivered after that error. On cancellation,
    /// all started callbacks finish and all private threads are joined.
    pub fn process_borrowed_blocks_parallel_ordered<
        WorkerState,
        Output,
        E,
        MakeWorkerState,
        Project,
        Consume,
    >(
        &self,
        range: Range<usize>,
        config: OrderedParallelBlockConfig,
        make_worker_state: MakeWorkerState,
        project: Project,
        mut consume_ordered: Consume,
    ) -> std::result::Result<OrderedParallelBlockStats, E>
    where
        WorkerState: Send,
        Output: Send,
        E: From<Error> + Send,
        MakeWorkerState: FnMut(usize) -> std::result::Result<WorkerState, E>,
        Project: for<'block> Fn(
                &mut WorkerState,
                usize,
                BorrowedDecodedBlock<'block>,
            ) -> std::result::Result<Output, E>
            + Send
            + Sync,
        Consume: FnMut(usize, Output) -> std::result::Result<(), E>,
    {
        self.process_borrowed_blocks_parallel_ordered_reusing(
            range,
            config,
            make_worker_state,
            || Ok(None::<Output>),
            |worker, row_number, block, slot| {
                *slot = Some(project(worker, row_number, block)?);
                Ok(())
            },
            |row_number, slot| {
                consume_ordered(
                    row_number,
                    slot.take()
                        .expect("ordered parallel projection populated output"),
                )
            },
        )
    }

    /// Like [`Self::process_borrowed_blocks_parallel_ordered`], but recycles a bounded pool of
    /// `Output` buffers between the ordered coordinator and workers.
    ///
    /// `make_output` initializes one output buffer per slot in the rolling window (at most `2 *
    /// min(max_blocks_per_batch, 4 * decode_workers)`). Workers populate `&mut Output` in `project`,
    /// and after `consume_ordered` drains the slot, the same `Output` returns to the freelist with
    /// its heap capacities intact.
    pub fn process_borrowed_blocks_parallel_ordered_reusing<
        WorkerState,
        Output,
        E,
        MakeWorkerState,
        MakeOutput,
        Project,
        Consume,
    >(
        &self,
        range: Range<usize>,
        config: OrderedParallelBlockConfig,
        make_worker_state: MakeWorkerState,
        make_output: MakeOutput,
        project: Project,
        consume_ordered: Consume,
    ) -> std::result::Result<OrderedParallelBlockStats, E>
    where
        WorkerState: Send,
        Output: Send,
        E: From<Error> + Send,
        MakeWorkerState: FnMut(usize) -> std::result::Result<WorkerState, E>,
        MakeOutput: FnMut() -> std::result::Result<Output, E>,
        Project: for<'block> Fn(
                &mut WorkerState,
                usize,
                BorrowedDecodedBlock<'block>,
                &mut Output,
            ) -> std::result::Result<(), E>
            + Send
            + Sync,
        Consume: FnMut(usize, &mut Output) -> std::result::Result<(), E>,
    {
        self.process_borrowed_blocks_parallel_ordered_grouped_reusing(
            range,
            config,
            1,
            make_worker_state,
            make_output,
            project,
            |_, _| Ok(()),
            consume_ordered,
        )
    }

    /// Process a contiguous range of blocks across bounded worker threads while allowing each
    /// worker to project up to `group_blocks` consecutive blocks and run `flush_group` (e.g. for
    /// cross-block batch verification) before publishing all grouped outputs in ascending order.
    #[allow(clippy::too_many_arguments)]
    pub fn process_borrowed_blocks_parallel_ordered_grouped_reusing<
        WorkerState,
        Output,
        E,
        MakeWorkerState,
        MakeOutput,
        Project,
        FlushGroup,
        Consume,
    >(
        &self,
        range: Range<usize>,
        config: OrderedParallelBlockConfig,
        group_blocks: usize,
        mut make_worker_state: MakeWorkerState,
        mut make_output: MakeOutput,
        project: Project,
        flush_group: FlushGroup,
        mut consume_ordered: Consume,
    ) -> std::result::Result<OrderedParallelBlockStats, E>
    where
        WorkerState: Send,
        Output: Send,
        E: From<Error> + Send,
        MakeWorkerState: FnMut(usize) -> std::result::Result<WorkerState, E>,
        MakeOutput: FnMut() -> std::result::Result<Output, E>,
        Project: for<'block> Fn(
                &mut WorkerState,
                usize,
                BorrowedDecodedBlock<'block>,
                &mut Output,
            ) -> std::result::Result<(), E>
            + Send
            + Sync,
        FlushGroup: Fn(&mut WorkerState, &mut [Output]) -> std::result::Result<(), E> + Send + Sync,
        Consume: FnMut(usize, &mut Output) -> std::result::Result<(), E>,
    {
        let group_blocks = group_blocks.max(1);
        let row_count = self.index.rows.len();
        if range.start > range.end || range.end > row_count {
            return Err(E::from(Error::InvalidIndex(format!(
                "block row range {}..{} is outside 0..{row_count}",
                range.start, range.end,
            ))));
        }
        validate_ordered_parallel_config(config).map_err(E::from)?;
        if range.is_empty() {
            return Ok(OrderedParallelBlockStats::default());
        }
        let source_concurrency = self.source.recommended_read_concurrency();
        let remote = config.network_input.filter(|_| source_concurrency > 1);
        let mut plans = ordered_parallel_batch_plans(
            &self.index.rows,
            self.slot_offsets_v3.as_ref(),
            range.clone(),
            config
                .compressed_batch_target_bytes
                .min(self.options.prefetch_bytes)
                .min(remote.map_or(usize::MAX, |network| network.range_bytes)),
            config.uncompressed_batch_budget_bytes,
            config.max_blocks_per_batch,
        )
        .map_err(E::from)?;
        let (input_workers, buffer_count, buffer_capacity, serial_input) = if let Some(remote) =
            remote
        {
            plans =
                coalesce_network_plans(&plans, remote.range_bytes.min(self.options.prefetch_bytes))
                    .map_err(E::from)?;
            let capacity = plans.iter().map(|p| p.compressed_len).max().unwrap_or(0);
            if capacity > remote.max_buffer_bytes {
                return Err(E::from(Error::InvalidManifest(
                    "one compressed frame exceeds the network input byte budget".into(),
                )));
            }
            let window = remote.workers.min(remote.max_buffer_bytes / capacity);
            let count = window.min(plans.len());
            (count, count, capacity, window == 1)
        } else {
            let readers = source_concurrency.clamp(1, config.compressed_buffer_count.min(8));
            (readers, config.compressed_buffer_count, 0, readers == 1)
        };
        let workers: Vec<_> = (0..config.decode_workers)
            .map(|worker| {
                make_worker_state(worker).map(|caller| OrderedParallelWorker {
                    decompressor: None,
                    decompressed: Vec::new(),
                    v3_scratch: V3DecodeScratch::default(),
                    caller,
                    used: false,
                    max_retained_decompressed_buffer_bytes: 0,
                    decompress_decode_sum_time: Duration::ZERO,
                    projection_sum_time: Duration::ZERO,
                })
            })
            .collect::<std::result::Result<_, E>>()?;
        let slot_count = (range.end - range.start).min(
            2 * config
                .max_blocks_per_batch
                .min(group_blocks.max(4) * config.decode_workers),
        );
        let mut initial_outputs = Vec::with_capacity(slot_count);
        for _ in 0..slot_count {
            initial_outputs.push(make_output()?);
        }
        let (free_sender, free_receiver) = sync_channel(buffer_count);
        for _ in 0..buffer_count {
            free_sender
                .send(Some(Vec::with_capacity(buffer_capacity)))
                .expect("the new recycled-buffer channel has a receiver");
        }
        let (ready_sender, ready_receiver) = sync_channel(buffer_count);
        let window = OrderedRollingWindow::<Output, E>::new(
            range.clone(),
            config,
            free_sender,
            initial_outputs,
        );
        let active_workers = AtomicUsize::new(0);
        let max_active_workers = AtomicUsize::new(0);

        thread::scope(|scope| {
            let mut shutdown = OrderedRollingShutdown {
                window: &window,
                armed: true,
            };
            let mut worker_handles = Vec::with_capacity(workers.len());
            for (worker_number, mut worker) in workers.into_iter().enumerate() {
                let window = &window;
                let project = &project;
                let flush_group = &flush_group;
                let active_workers = &active_workers;
                let max_active_workers = &max_active_workers;
                worker_handles.push(
                    thread::Builder::new()
                        .name(format!("blockzilla-block-decode-{worker_number}"))
                        .spawn_scoped(scope, move || {
                            let mut shutdown = OrderedRollingShutdown {
                                window,
                                armed: true,
                            };
                            let mut pulled = Vec::with_capacity(group_blocks);
                            let mut group_rows = Vec::with_capacity(group_blocks);
                            let mut group_outputs = Vec::with_capacity(group_blocks);
                            while window.next_job_group(group_blocks, &mut pulled) {
                                worker.used = true;
                                let active = active_workers.fetch_add(1, Ordering::AcqRel) + 1;
                                max_active_workers.fetch_max(active, Ordering::Relaxed);

                                group_rows.clear();
                                group_outputs.clear();
                                let mut first_error: Option<E> = None;

                                for (job, mut output) in pulled.drain(..) {
                                    let row_number = job.row_number;
                                    if first_error.is_none() {
                                        let step_res = (|| {
                                            let start = job
                                                .row
                                                .compressed_offset
                                                .checked_sub(job.batch.plan.compressed_offset)
                                                .and_then(|offset| usize::try_from(offset).ok())
                                                .ok_or_else(|| {
                                                    E::from(Error::Overflow("parallel frame offset"))
                                                })?;
                                            let end = start
                                                .checked_add(job.row.compressed_len as usize)
                                                .ok_or_else(|| {
                                                    E::from(Error::Overflow("parallel frame end"))
                                                })?;
                                            let compressed =
                                                job.batch.bytes.get(start..end).ok_or_else(|| {
                                                    E::from(Error::InvalidIndex(format!(
                                                        "ordered block row {} is outside its compressed batch",
                                                        job.row_number,
                                                    )))
                                                })?;
                                            worker.decode_and_project(
                                                self,
                                                job.row,
                                                compressed,
                                                job.row_number,
                                                config.discard_rewards,
                                                config.retained_decompressed_bytes_per_worker,
                                                &mut output,
                                                project,
                                            )
                                        })();
                                        if let Err(err) = step_res {
                                            first_error = Some(err);
                                        }
                                    }
                                    drop(job);
                                    group_rows.push(row_number);
                                    group_outputs.push(output);
                                }

                                let group_result = match first_error {
                                    Some(err) => Err(err),
                                    None => {
                                        let flush_started = Instant::now();
                                        let res = flush_group(&mut worker.caller, &mut group_outputs);
                                        worker.projection_sum_time = worker
                                            .projection_sum_time
                                            .saturating_add(flush_started.elapsed());
                                        res
                                    }
                                };

                                active_workers.fetch_sub(1, Ordering::AcqRel);
                                window.publish_group(
                                    &group_rows,
                                    &mut group_outputs,
                                    group_result,
                                );
                            }
                            shutdown.armed = false;
                            worker
                        })
                        .map_err(|error| {
                            E::from(Error::InvalidManifest(format!(
                                "cannot create ordered block worker thread: {error}"
                            )))
                        })?,
                );
            }
            let window_ref = &window;
            let plans_ref = &plans;
            let dispatcher = thread::Builder::new()
                .name("blockzilla-block-dispatch".into())
                .spawn_scoped(scope, move || {
                    let mut shutdown = OrderedRollingShutdown {
                        window: window_ref,
                        armed: true,
                    };
                    let result = dispatch_ordered_compressed_batches(
                        &self.index.rows,
                        plans_ref,
                        config,
                        ready_receiver,
                        window_ref,
                    );
                    window_ref.finish_dispatch();
                    let _ = window_ref.free_sender.try_send(None);
                    shutdown.armed = false;
                    result
                })
                .map_err(|error| {
                    E::from(Error::InvalidManifest(format!(
                        "cannot create ordered block dispatcher thread: {error}"
                    )))
                })?;
            let producer = thread::Builder::new()
                .name("blockzilla-block-read".into())
                .spawn_scoped(scope, || {
                    let mut shutdown = OrderedRollingShutdown {
                        window: &window,
                        armed: true,
                    };
                    let result = if serial_input {
                        produce_ordered_compressed_batches(
                            self,
                            &plans,
                            free_receiver,
                            ready_sender,
                            &window.cancelled,
                        )
                    } else {
                        produce_concurrent_compressed_batches(
                            self,
                            &plans,
                            free_receiver,
                            ready_sender,
                            &window.cancelled,
                            input_workers,
                        )
                    };
                    shutdown.armed = false;
                    result
                })
                .map_err(|error| {
                    E::from(Error::InvalidManifest(format!(
                        "cannot create ordered block producer thread: {error}"
                    )))
                })?;

            let mut consume_time = Duration::ZERO;
            let delivery = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                while let Some((row_number, mut output, result)) = window.next_result() {
                    result?;
                    let started = Instant::now();
                    let consumed = consume_ordered(row_number, &mut output);
                    consume_time = consume_time.saturating_add(started.elapsed());
                    consumed?;
                    window.release(row_number, output);
                }
                Ok::<(), E>(())
            }));
            if !matches!(delivery, Ok(Ok(()))) {
                window.cancel();
            }

            let mut stats = OrderedParallelBlockStats::default();
            let mut worker_error = None;
            for worker in worker_handles {
                match worker.join() {
                    Ok(worker) => {
                        stats.effective_workers += usize::from(worker.used);
                        stats.max_retained_decompressed_buffer_bytes = stats
                            .max_retained_decompressed_buffer_bytes
                            .max(worker.max_retained_decompressed_buffer_bytes);
                        stats.worker_decompress_decode_sum_time = stats
                            .worker_decompress_decode_sum_time
                            .saturating_add(worker.decompress_decode_sum_time);
                        stats.worker_projection_sum_time = stats
                            .worker_projection_sum_time
                            .saturating_add(worker.projection_sum_time);
                    }
                    Err(_) => {
                        worker_error.get_or_insert_with(|| {
                            Error::InvalidIndex("ordered block worker thread panicked".into())
                        });
                    }
                }
            }
            let dispatched = dispatcher.join();
            let produced = producer.join();
            shutdown.armed = false;
            match delivery {
                Err(panic) => {
                    window.discard_results();
                    std::panic::resume_unwind(panic);
                }
                Ok(Err(error)) => return Err(error),
                Ok(Ok(())) => {}
            }
            if let Some(error) = worker_error {
                return Err(E::from(error));
            }
            let dispatch_stats = dispatched
                .map_err(|_| {
                    E::from(Error::InvalidIndex(
                        "ordered block dispatcher thread panicked".into(),
                    ))
                })?
                .map_err(E::from)?;
            let producer_stats = produced
                .map_err(|_| {
                    E::from(Error::InvalidIndex(
                        "ordered block producer thread panicked".into(),
                    ))
                })?
                .map_err(E::from)?;
            let state = window
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if state.next_consume != range.end {
                return Err(E::from(Error::InvalidIndex(
                    "ordered block producer stopped before the requested range was complete".into(),
                )));
            }
            stats.input_workers = input_workers;
            stats.input_buffer_count = buffer_count;
            stats.input_buffer_capacity_bytes = buffer_count * buffer_capacity;
            stats.block_count = (range.end - range.start) as u64;
            stats.batch_count = dispatch_stats.batch_count;
            stats.max_blocks_per_batch = dispatch_stats.max_blocks_per_batch;
            stats.max_transactions_per_batch = dispatch_stats.max_transactions_per_batch;
            stats.coordinator_wait_for_ready_batch_time =
                dispatch_stats.coordinator_wait_for_ready_batch_time;
            stats.coordinator_wait_for_projection_buffer_time =
                dispatch_stats.coordinator_wait_for_projection_buffer_time;
            stats.max_in_flight_blocks = state.max_in_flight_blocks;
            stats.max_in_flight_transactions = state.max_in_flight_transactions;
            stats.max_in_flight_declared_uncompressed_bytes =
                state.max_in_flight_declared_uncompressed_bytes;
            if let (Some(first), Some(last)) = (state.first_admission, state.last_completion) {
                stats.coordinator_decode_project_wall_time = last.saturating_duration_since(first);
            }
            stats.coordinator_consume_wall_time = consume_time;
            stats.max_active_workers = max_active_workers.load(Ordering::Relaxed);
            stats.read_call_count = producer_stats.read_call_count;
            stats.compressed_bytes = producer_stats.compressed_bytes;
            stats.producer_read_wall_time = producer_stats.read_wall_time;
            stats.producer_wait_for_free_buffer_time = producer_stats.wait_for_free_buffer_time;
            stats.max_compressed_batch_bytes = producer_stats.max_compressed_batch_bytes;
            stats.max_declared_uncompressed_batch_bytes =
                producer_stats.max_declared_uncompressed_batch_bytes;
            Ok(stats)
        })
    }

    pub fn scan<'a>(&'a self, filter: &'a CompiledPubkeyFilter) -> Result<ScanIterator<'a, S>> {
        self.ensure_filter_binding(filter)?;
        Ok(ScanIterator {
            archive: self,
            filter,
            blocks: self.blocks(),
        })
    }

    fn resolve_v6_frame0_tx_pubkeys(
        &self,
        f0: &ArchiveV3Frame0V6,
        include_votes: bool,
    ) -> Result<Vec<[u8; 32]>> {
        const HOT_PREFIX_KEYS: usize = 65_536;
        // `B10`: never cache failed prefix reads; propagate transient errors and retry cleanly.
        let prefix: &[u8] = if let Some(p) = self.cached_registry_prefix.get() {
            p
        } else {
            let entries = (self.registry_entries as usize).min(HOT_PREFIX_KEYS);
            let loaded: Arc<[u8]> = if entries == 0 {
                Arc::from([])
            } else {
                Arc::from(self.source.read_range(REGISTRY_FILE, 0, entries * 32)?)
            };
            let _ = self.cached_registry_prefix.set(loaded);
            self.cached_registry_prefix
                .get()
                .expect("OnceLock initialized")
        };
        let prefix_entries = prefix.len() / 32;
        let total = if include_votes && f0.has_vote_lane() {
            f0.tx_pubkey_count()
        } else {
            f0.main_pubkey_ids.len()
        };
        let mut out = Vec::with_capacity(total);
        let slices: [&[u32]; 2] = if include_votes && f0.has_vote_lane() {
            [&f0.main_pubkey_ids, &f0.vote_only_pubkey_ids]
        } else {
            [&f0.main_pubkey_ids, &[]]
        };
        for ids in slices {
            let mut i = 0usize;
            while i < ids.len() {
                let id = ids[i];
                if id == 0 || id > self.registry_entries {
                    return Err(Error::InvalidBlock {
                        slot: f0.slot,
                        message: format!(
                            "BZV3 v6 Frame 0 pubkey id {id} out of range 1..={}",
                            self.registry_entries
                        ),
                    });
                }
                let idx = (id - 1) as usize;
                if idx < prefix_entries {
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(&prefix[idx * 32..(idx + 1) * 32]);
                    out.push(pk);
                    i += 1;
                } else {
                    let run_start = i;
                    let mut run_end = i + 1;
                    while run_end < ids.len()
                        && ids[run_end] == ids[run_end - 1].saturating_add(1)
                        && (run_end - run_start) < 256
                    {
                        run_end += 1;
                    }
                    let run_len = run_end - run_start;
                    let off = u64::from(id - 1)
                        .checked_mul(32)
                        .ok_or(Error::Overflow("BZV3 v6 registry pubkey offset"))?;
                    let bytes = self.source.read_range(REGISTRY_FILE, off, run_len * 32)?;
                    for chunk in bytes.chunks_exact(32) {
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(chunk);
                        out.push(pk);
                    }
                    i = run_end;
                }
            }
        }
        Ok(out)
    }

    /// Decode a `BZV3 v6` block span slice (full `compressed_len_for`, `main_end_for`, or
    /// selective `f0..f1b` prefix when `!include_trace && c_len == 0`) using reusable TLS buffers.
    #[allow(clippy::too_many_arguments)]
    fn decode_v6_span_slice_with_tls(
        &self,
        slot_index: &DefinitiveV3SlotIndex,
        entry: &ArchiveV3SlotOffsetsEntry,
        span: &[u8],
        include_votes: bool,
        include_state: bool,
        include_trace: bool,
        discard_rewards: bool,
        mut out_interleaved_sigs: Option<&mut Vec<u8>>,
    ) -> Result<(ArchiveV2HotBlockBlob, u32, usize)> {
        let hdr = &slot_index.header;
        let row = &entry.row;
        let f0_len = row.f0_len as usize;
        let f1a_len = row.f1a_len as usize;
        let f2_len = row.f2_len as usize;
        let f1b_len = row.f1b_len as usize;
        let f3_len = row.f3_len as usize;
        let frames_len = row.frames_len().map_err(Error::InvalidIndex)? as usize;
        let main_sig_bytes = row.main_sigs_bytes_for(hdr) as usize;
        let main_end = row.main_end_for(hdr).map_err(Error::InvalidIndex)? as usize;
        let c_len = row.c_len as usize;
        let full_len = row.compressed_len_for(hdr).map_err(Error::InvalidIndex)? as usize;

        let o1a = f0_len;
        let o2 = o1a + f1a_len;
        let o1b = o2 + f2_len;
        let o3 = o1b + f1b_len;
        if o3 + f3_len != frames_len {
            return Err(Error::InvalidBlock {
                slot: entry.slot,
                message: format!(
                    "BZV3 v6 frames sum {} != frames_len {frames_len}",
                    o3 + f3_len
                ),
            });
        }

        let have_c = span.len() == full_len && c_len > 0;
        let valid_len = span.len() == full_len
            || (!include_votes && span.len() == main_end)
            || (!include_votes && span.len() == frames_len && out_interleaved_sigs.is_none())
            || (!include_trace && c_len == 0 && span.len() == o3 && out_interleaved_sigs.is_none());
        if !valid_len {
            return Err(Error::InvalidBlock {
                slot: entry.slot,
                message: format!(
                    "BZV3 v6 span len {} != expected full={full_len} or main_end={main_end}",
                    span.len()
                ),
            });
        }
        if include_votes && c_len > 0 && !have_c {
            return Err(Error::InvalidBlock {
                slot: entry.slot,
                message: "BZV3 v6 full decode requires full span including Frame C".into(),
            });
        }

        let f0_z = &span[..o1a];
        let f1a_z = &span[o1a..o2];
        let f2_z = &span[o2..o1b];
        let f1b_z = &span[o1b..o3];
        let f3_z = if span.len() >= frames_len {
            &span[o3..frames_len]
        } else {
            &[]
        };
        let main_sigs = if span.len() >= main_end {
            &span[frames_len..main_end]
        } else {
            &[]
        };
        let c_raw = if have_c {
            &span[main_end..full_len]
        } else {
            &[]
        };

        let ctx = V6BlockContext::from_slot_offsets(hdr, row, entry.slot, entry.parent_slot)
            .map_err(Error::InvalidIndex)?;
        let max_bytes = self.options.max_block_bytes;

        with_tls_decode_state(|state| -> Result<(ArchiveV2HotBlockBlob, u32, usize)> {
            let TlsDecodeState {
                decompressor,
                f0_buf,
                f1_buf,
                f1b_buf,
                f2_buf,
                f3_buf,
                fc_buf,
                f0_v6,
                v6_scratch,
                ..
            } = &mut *state;

            let mut total_unc = 0usize;
            let mut add_unc = |n: usize| -> Result<()> {
                total_unc = total_unc
                    .checked_add(n)
                    .filter(|&sum| sum <= max_bytes)
                    .ok_or_else(|| Error::InvalidBlock {
                        slot: entry.slot,
                        message: format!(
                            "BZV3 v6 block uncompressed size exceeds max_block_bytes ({max_bytes})"
                        ),
                    })?;
                Ok(())
            };

            let decompress_opt = |decompressor: &mut Option<zstd::bulk::Decompressor<'static>>,
                                  dst: &mut Vec<u8>,
                                  frame_idx: usize,
                                  src: &[u8]|
             -> Result<usize> {
                if src.is_empty() {
                    dst.clear();
                    return Ok(0);
                }
                let actual = zstd::zstd_safe::find_frame_compressed_size(src).map_err(|code| {
                    Error::DecodeBlock {
                        slot: entry.slot,
                        message: format!(
                            "invalid BZV3 v6 zstd frame {frame_idx}: {}",
                            zstd::zstd_safe::get_error_name(code)
                        ),
                    }
                })?;
                if actual != src.len() {
                    return Err(Error::InvalidBlock {
                        slot: entry.slot,
                        message: format!(
                            "BZV3 v6 zstd frame {frame_idx} length {actual} != slot_offsets length {}",
                            src.len()
                        ),
                    });
                }
                let unc = zstd_frame_exact_content_size(entry.slot, frame_idx, src, max_bytes)?;
                TlsDecodeState::decompress_into_vec(decompressor, dst, entry.slot, src, unc)?;
                Ok(unc)
            };

            add_unc(decompress_opt(decompressor, f0_buf, 0, f0_z)?)?;
            decode_v6_frame0_into(f0_buf, Some(entry.slot), f0_v6).map_err(|message| {
                Error::DecodeBlock {
                    slot: entry.slot,
                    message,
                }
            })?;
            if f0_v6.main_sig_total() != row.signature_count {
                return Err(Error::InvalidBlock {
                    slot: entry.slot,
                    message: format!(
                        "BZV3 v6 Frame 0 main_sig_total {} != row main_sig_units {}",
                        f0_v6.main_sig_total(),
                        row.signature_count
                    ),
                });
            }
            if f0_v6.has_vote_lane() != row.has_vote_lane_v4() {
                return Err(Error::InvalidBlock {
                    slot: entry.slot,
                    message: "BZV3 v6 Frame 0 HAS_VOTE_LANE disagrees with slot_offsets row".into(),
                });
            }

            add_unc(decompress_opt(decompressor, f1_buf, 1, f1a_z)?)?;
            add_unc(decompress_opt(decompressor, f1b_buf, 1, f1b_z)?)?;
            if include_state {
                add_unc(decompress_opt(decompressor, f2_buf, 2, f2_z)?)?;
            } else {
                f2_buf.clear();
            }
            if include_state && include_trace {
                add_unc(decompress_opt(decompressor, f3_buf, 3, f3_z)?)?;
            } else {
                f3_buf.clear();
            }

            let vote_sigs: &[u8] = if have_c && (include_votes || row.has_consensus_meta_v4()) {
                let (c_zstd, vsigs) = split_v6_frame_c_compressed(c_raw, f0_v6.vote_sig_total())
                    .map_err(|message| Error::DecodeBlock {
                        slot: entry.slot,
                        message,
                    })?;
                add_unc(decompress_opt(decompressor, fc_buf, 4, c_zstd)?)?;
                vsigs
            } else {
                fc_buf.clear();
                &[]
            };

            let mut block = empty_hot_block_blob();
            let need_keys = include_trace || (include_votes && f0_v6.has_vote_lane());
            if need_keys {
                #[cfg(not(target_arch = "wasm32"))]
                let mmap_reg = self.get_or_init_local_registry_mmap();
                #[cfg(target_arch = "wasm32")]
                let mmap_reg: Option<&MmapPubkeyRegistry> = None;

                if let Some(reg) = mmap_reg {
                    decode_v6_frames_selective_into(
                        f0_v6,
                        ctx,
                        f1_buf,
                        include_state.then_some(f2_buf.as_slice()),
                        f1b_buf,
                        (include_state && include_trace).then_some(f3_buf.as_slice()),
                        (!fc_buf.is_empty()).then_some(fc_buf.as_slice()),
                        include_votes,
                        discard_rewards,
                        Some(V3KeySource::PostRemapRegistry(reg.as_bytes())),
                        v6_scratch,
                        &mut block,
                    )
                    .map_err(|message| Error::DecodeBlock {
                        slot: entry.slot,
                        message,
                    })?;
                } else {
                    let resolved = self.resolve_v6_frame0_tx_pubkeys(f0_v6, include_votes)?;
                    decode_v6_frames_selective_into(
                        f0_v6,
                        ctx,
                        f1_buf,
                        include_state.then_some(f2_buf.as_slice()),
                        f1b_buf,
                        (include_state && include_trace).then_some(f3_buf.as_slice()),
                        (!fc_buf.is_empty()).then_some(fc_buf.as_slice()),
                        include_votes,
                        discard_rewards,
                        Some(V3KeySource::Frame0Resolved(&resolved)),
                        v6_scratch,
                        &mut block,
                    )
                    .map_err(|message| Error::DecodeBlock {
                        slot: entry.slot,
                        message,
                    })?;
                }
            } else {
                decode_v6_frames_selective_into(
                    f0_v6,
                    ctx,
                    f1_buf,
                    include_state.then_some(f2_buf.as_slice()),
                    f1b_buf,
                    None,
                    (!fc_buf.is_empty()).then_some(fc_buf.as_slice()),
                    include_votes,
                    discard_rewards,
                    None,
                    v6_scratch,
                    &mut block,
                )
                .map_err(|message| Error::DecodeBlock {
                    slot: entry.slot,
                    message,
                })?;
            }

            if let Some(sig_dst) = out_interleaved_sigs.as_deref_mut() {
                if include_votes && f0_v6.has_vote_lane() {
                    interleave_sigs_by_vote_bitmap(main_sigs, vote_sigs, f0_v6, sig_dst).map_err(
                        |message| Error::DecodeBlock {
                            slot: entry.slot,
                            message,
                        },
                    )?;
                } else {
                    if main_sigs.len() != main_sig_bytes {
                        return Err(Error::InvalidBlock {
                            slot: entry.slot,
                            message: format!(
                                "BZV3 v6 main_sigs length {} != expected {main_sig_bytes}",
                                main_sigs.len()
                            ),
                        });
                    }
                    sig_dst.clear();
                    sig_dst.extend_from_slice(main_sigs);
                }
            }

            let effective_sigs = if include_votes {
                f0_v6.total_sig_count()
            } else {
                f0_v6.main_sig_total()
            };
            Ok((block, effective_sigs, total_unc))
        })
    }

    pub fn read_block(&self, row_number: usize) -> Result<DecodedBlock> {
        let mut row = *self.index.rows.get(row_number).ok_or_else(|| {
            Error::InvalidIndex(format!("block row {row_number} is out of bounds"))
        })?;
        // Fast Definitive V3 path: reuse `TLS_DECODE_STATE.compressed_buf`, decompress the exact
        // frame slices directly into `f0_buf..fc_buf`.
        if let Some(slot_index) = &self.slot_offsets_v3 {
            let entry = slot_index.entries.get(row_number).ok_or_else(|| {
                Error::InvalidIndex(format!("Definitive V3 row {row_number} is out of bounds"))
            })?;
            if slot_index.header.is_v4() {
                let full_len = entry
                    .row
                    .compressed_len_for(&slot_index.header)
                    .map_err(Error::InvalidIndex)? as usize;
                let block_file =
                    archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
                let span = self.source.read_range(
                    &block_file,
                    entry.row.byte_offset(&slot_index.header),
                    full_len,
                )?;
                let (block, effective_sigs, total_unc) = self.decode_v6_span_slice_with_tls(
                    slot_index, entry, &span, true, true, true, false, None,
                )?;
                row.tx_count = block.tx_count;
                row.signature_count = effective_sigs;
                row.uncompressed_len = u32::try_from(total_unc)
                    .map_err(|_| Error::Overflow("BZV3 v6 uncompressed_len"))?;
                validate_decoded_block(&row, &block, self.format_version, self.meta_flags)?;
                return Ok(DecodedBlock {
                    index_row: row,
                    block,
                });
            }
            let f0_len = entry.row.f0_len as usize;
            let f1_len = entry.row.f1_len as usize;
            let f2_len = entry.row.f2_len as usize;
            let f3_len = entry.row.f3_len as usize;
            let frames_len = entry.row.frames_len().map_err(Error::InvalidIndex)? as usize;
            let block_file = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
            let ctx = entry
                .row
                .to_frame0_context(&slot_index.header, entry.slot, entry.parent_slot)
                .map_err(Error::InvalidIndex)?;
            let (block, total_uncompressed) = with_tls_decode_state(
                |state| -> Result<(ArchiveV2HotBlockBlob, usize)> {
                    let TlsDecodeState {
                        decompressor,
                        compressed_buf,
                        f0_buf,
                        f1_buf,
                        f2_buf,
                        f3_buf,
                        f0_header,
                        v3_scratch,
                        ..
                    } = &mut *state;
                    self.source.read_range_into(
                        &block_file,
                        row.compressed_offset,
                        frames_len,
                        compressed_buf,
                    )?;
                    let o1 = f0_len;
                    let o2 = o1 + f1_len;
                    let o3 = o2 + f2_len;
                    if o3 + f3_len != frames_len {
                        return Err(Error::InvalidBlock {
                            slot: row.slot,
                            message: format!(
                                "Definitive V3 4 frames total {} != frames_len {frames_len}",
                                o3 + f3_len
                            ),
                        });
                    }
                    let f0_z = &compressed_buf[..o1];
                    let f1_z = &compressed_buf[o1..o2];
                    let f2_z = &compressed_buf[o2..o3];
                    let f3_z = &compressed_buf[o3..frames_len];
                    let f0_unc = zstd_frame_exact_content_size(
                        entry.slot,
                        0,
                        f0_z,
                        self.options.max_block_bytes,
                    )?;
                    let f2_unc = zstd_frame_exact_content_size(
                        entry.slot,
                        2,
                        f2_z,
                        self.options.max_block_bytes,
                    )?;
                    let f3_unc = zstd_frame_exact_content_size(
                        entry.slot,
                        3,
                        f3_z,
                        self.options.max_block_bytes,
                    )?;
                    TlsDecodeState::decompress_into_vec(
                        decompressor,
                        f0_buf,
                        entry.slot,
                        f0_z,
                        f0_unc,
                    )?;
                    decode_v3_frame0_into_with_context(f0_buf, Some(ctx), f0_header).map_err(
                        |message| Error::DecodeBlock {
                            slot: entry.slot,
                            message,
                        },
                    )?;
                    let (f1_unc, _) = zstd_v3_frame1_exact_content_size(
                        entry.slot,
                        f1_z,
                        f0_header.is_v5(),
                        f0_header
                            .is_v5()
                            .then_some(f0_header.frame1a_compressed_len),
                        self.options.max_block_bytes,
                    )?;
                    let total_unc = f0_unc
                        .checked_add(f1_unc)
                        .and_then(|s| s.checked_add(f2_unc))
                        .and_then(|s| s.checked_add(f3_unc))
                        .filter(|&sum| sum <= self.options.max_block_bytes)
                        .ok_or_else(|| Error::InvalidBlock {
                            slot: row.slot,
                            message: format!(
                                "Definitive V3 block uncompressed size exceeds max_block_bytes ({})",
                                self.options.max_block_bytes
                            ),
                        })?;
                    TlsDecodeState::decompress_into_vec(
                        decompressor,
                        f1_buf,
                        entry.slot,
                        f1_z,
                        f1_unc,
                    )?;
                    TlsDecodeState::decompress_into_vec(
                        decompressor,
                        f2_buf,
                        entry.slot,
                        f2_z,
                        f2_unc,
                    )?;
                    TlsDecodeState::decompress_into_vec(
                        decompressor,
                        f3_buf,
                        entry.slot,
                        f3_z,
                        f3_unc,
                    )?;
                    let block = self.decode_v3_frames_for_reader(
                        entry.slot,
                        f0_header,
                        f1_buf,
                        Some(f2_buf.as_slice()),
                        Some(f3_buf.as_slice()),
                        v3_scratch,
                    )?;
                    Ok((block, total_unc))
                },
            )?;
            row.tx_count = block.tx_count;
            row.uncompressed_len = u32::try_from(total_uncompressed)
                .map_err(|_| Error::Overflow("Definitive V3 uncompressed_len"))?;
            validate_decoded_block(&row, &block, self.format_version, self.meta_flags)?;
            return Ok(DecodedBlock {
                index_row: row,
                block,
            });
        }
        let block_file = self.blocks_file_name_for_row(row_number);
        let compressed = self.source.read_range(
            &block_file,
            row.compressed_offset,
            row.compressed_len as usize,
        )?;
        self.decode_compressed_block(row, &compressed)
    }

    /// Read a block WITHOUT consensus vote transactions (`votes=false`):
    /// - On `BZSLOF3! v4` (`BZV3 v6`) blocks with a Vote Lane, performs **1 single range GET** of
    ///   `[0..main_end)` — downloading **0 bytes** of Frame `C` (`[C_zstd][raw_vote_sigs]`)!
    /// - On `v4` blocks without a Vote Lane (e.g. Alpenglow epochs 1065+), reads full span so
    ///   Alpenglow `consensus_block_id` / `block_markers` are still included.
    /// - On pre-v6 archives, falls back to [`Self::read_block`].
    pub fn read_block_without_votes(&self, row_number: usize) -> Result<DecodedBlock> {
        let Some(slot_index) = &self.slot_offsets_v3 else {
            return self.read_block(row_number);
        };
        if !slot_index.header.is_v4() {
            return self.read_block(row_number);
        }
        let mut row = *self.index.rows.get(row_number).ok_or_else(|| {
            Error::InvalidIndex(format!("block row {row_number} is out of bounds"))
        })?;
        let entry = slot_index.entries.get(row_number).ok_or_else(|| {
            Error::InvalidIndex(format!("Definitive V3 row {row_number} is out of bounds"))
        })?;
        let fetch_len = if entry.row.has_vote_lane_v4() {
            entry
                .row
                .main_end_for(&slot_index.header)
                .map_err(Error::InvalidIndex)? as usize
        } else {
            entry
                .row
                .compressed_len_for(&slot_index.header)
                .map_err(Error::InvalidIndex)? as usize
        };
        let block_file = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
        let span = self.source.read_range(
            &block_file,
            entry.row.byte_offset(&slot_index.header),
            fetch_len,
        )?;
        let (block, effective_sigs, total_unc) = self.decode_v6_span_slice_with_tls(
            slot_index, entry, &span, false, true, true, false, None,
        )?;
        row.tx_count = block.tx_count;
        row.signature_count = effective_sigs;
        row.uncompressed_len = u32::try_from(total_unc)
            .map_err(|_| Error::Overflow("BZV3 v6 votes=false uncompressed_len"))?;
        validate_decoded_block(&row, &block, self.format_version, self.meta_flags)?;
        Ok(DecodedBlock {
            index_row: row,
            block,
        })
    }

    /// Standalone `mode=consensus` reader on `BZSLOF3! v4` (`BZV3 v6`):
    /// decodes ONLY `consensus_block_id` and `block_markers` from Frame `C` with ZERO Main-Lane
    /// bytes and (when `!has_vote_lane_v4()`) ZERO Frame-0 or `registry.bin` reads!
    pub fn read_block_consensus_only(&self, row_number: usize) -> Result<Option<V6ConsensusMeta>> {
        let Some(slot_index) = &self.slot_offsets_v3 else {
            return Ok(None);
        };
        if !slot_index.header.is_v4() {
            return Ok(None);
        }
        let entry = slot_index.entries.get(row_number).ok_or_else(|| {
            Error::InvalidIndex(format!("Definitive V3 row {row_number} is out of bounds"))
        })?;
        if entry.row.c_len == 0 {
            return Ok(None);
        }
        let (c_rel_off, c_len) = entry
            .row
            .consensus_c_range_for(&slot_index.header)
            .map_err(Error::InvalidIndex)?;
        let obj = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
        let base_off = entry.row.byte_offset(&slot_index.header);
        let vote_sig_bytes = if entry.row.has_vote_lane_v4() {
            let f0 = self
                .read_v3_frame0_v6(row_number)?
                .ok_or_else(|| Error::InvalidBlock {
                    slot: entry.slot,
                    message: "missing BZV3 v6 Frame 0 for consensus_only vote_sig_total".into(),
                })?;
            (f0.vote_sig_total() as usize)
                .checked_mul(64)
                .ok_or(Error::Overflow("BZV3 v6 vote_sig_bytes"))?
        } else {
            0
        };
        let c_zstd_len = (c_len as usize)
            .checked_sub(vote_sig_bytes)
            .ok_or_else(|| Error::InvalidBlock {
                slot: entry.slot,
                message: format!("BZV3 v6 c_len {c_len} < vote_sig_bytes {vote_sig_bytes}"),
            })?;
        if c_zstd_len == 0 {
            return Err(Error::InvalidBlock {
                slot: entry.slot,
                message: "BZV3 v6 Frame C has empty C_zstd".into(),
            });
        }
        let meta = with_tls_decode_state(|state| -> Result<V6ConsensusMeta> {
            let TlsDecodeState {
                decompressor,
                compressed_buf,
                fc_buf,
                ..
            } = state;
            self.source.read_range_into(
                &obj,
                base_off + u64::from(c_rel_off),
                c_zstd_len,
                compressed_buf,
            )?;
            let c_unc = zstd_frame_exact_content_size(
                entry.slot,
                4,
                compressed_buf,
                self.options.max_block_bytes,
            )?;
            TlsDecodeState::decompress_into_vec(
                decompressor,
                fc_buf,
                entry.slot,
                compressed_buf,
                c_unc,
            )?;
            decode_v6_frame_c_consensus_only(fc_buf).map_err(|message| Error::DecodeBlock {
                slot: entry.slot,
                message,
            })
        })?;
        Ok(Some(meta))
    }

    /// Ultra-fast Two-Stage Account Filter for a single `BZSLOF3! v4` (`BZV3 v6`) block:
    /// - Stage 1 (`F0`): checks `account_ids` against `7a` (and `7b` if `include_votes`) using
    ///   `max_main_id` / `max_vote_id` fast reject. On miss, downloads **0 bytes** of `F1a`/`C`!
    /// - Stage 2 (`F1a` SoA + optional `C_zstd`): scans ONLY `accounts_arena` (skipping
    ///   `exec_meta_arena`, `F2`, `F1b`, `F3`, and raw signatures completely!), with O(1)
    ///   `exclude_failed` filtering via `tx_flags[i]`.
    /// Returns exact matching block `tx_index` values in ascending order.
    pub fn find_v6_block_matching_txs(
        &self,
        row_number: usize,
        account_ids: &[u32],
        include_votes: bool,
        exclude_failed: bool,
    ) -> Result<Vec<u32>> {
        let Some(slot_index) = &self.slot_offsets_v3 else {
            return Err(Error::InvalidIndex(
                "find_v6_block_matching_txs requires a BZSLOF3! v4 archive".into(),
            ));
        };
        if !slot_index.header.is_v4() {
            return Err(Error::InvalidIndex(
                "find_v6_block_matching_txs requires a BZSLOF3! v4 archive".into(),
            ));
        }
        if account_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut sorted_ids = account_ids.to_vec();
        sorted_ids.sort_unstable();
        sorted_ids.dedup();
        let entry = slot_index.entries.get(row_number).ok_or_else(|| {
            Error::InvalidIndex(format!("Definitive V3 row {row_number} is out of bounds"))
        })?;
        let obj = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
        let base_off = entry.row.byte_offset(&slot_index.header);
        let f0_len = entry.row.f0_len as usize;
        let f1a_len = entry.row.f1a_len as usize;
        let max_bytes = self.options.max_block_bytes;

        with_tls_decode_state(|state| -> Result<Vec<u32>> {
            let TlsDecodeState {
                decompressor,
                compressed_buf,
                f0_buf,
                f1_buf,
                fc_buf,
                f0_v6,
                v6_f1a_scan_scratch,
                ..
            } = state;

            self.source
                .read_range_into(&obj, base_off, f0_len, compressed_buf)?;
            let f0_unc = zstd_frame_exact_content_size(entry.slot, 0, compressed_buf, max_bytes)?;
            TlsDecodeState::decompress_into_vec(
                decompressor,
                f0_buf,
                entry.slot,
                compressed_buf,
                f0_unc,
            )?;

            let mut main_target_lids = Vec::new();
            let mut vote_target_lids = Vec::new();
            let f0_hit = v6_frame0_matches_filter_raw(
                f0_buf,
                Some(entry.slot),
                &sorted_ids,
                &[],
                &[],
                None,
                include_votes,
                false,
                Some(&mut main_target_lids),
                Some(&mut vote_target_lids),
            )
            .map_err(|message| Error::DecodeBlock {
                slot: entry.slot,
                message,
            })?;
            if !f0_hit.main_account_hit && !(include_votes && f0_hit.vote_account_hit) {
                return Ok(Vec::new());
            }

            decode_v6_frame0_into(f0_buf, Some(entry.slot), f0_v6).map_err(|message| {
                Error::DecodeBlock {
                    slot: entry.slot,
                    message,
                }
            })?;
            let mut matched = Vec::new();
            if f0_hit.main_account_hit && f1a_len > 0 {
                self.source.read_range_into(
                    &obj,
                    base_off + f0_len as u64,
                    f1a_len,
                    compressed_buf,
                )?;
                let f1a_unc =
                    zstd_frame_exact_content_size(entry.slot, 1, compressed_buf, max_bytes)?;
                TlsDecodeState::decompress_into_vec(
                    decompressor,
                    f1_buf,
                    entry.slot,
                    compressed_buf,
                    f1a_unc,
                )?;
                find_v6_f1a_matching_txs(
                    f0_v6,
                    f1_buf,
                    &main_target_lids,
                    exclude_failed,
                    v6_f1a_scan_scratch,
                    &mut matched,
                )
                .map_err(|message| Error::DecodeBlock {
                    slot: entry.slot,
                    message,
                })?;
            }
            if include_votes && f0_v6.has_vote_lane() && entry.row.c_len > 0 {
                let mut all_tx_lids = main_target_lids;
                all_tx_lids.extend_from_slice(&vote_target_lids);
                all_tx_lids.sort_unstable();
                all_tx_lids.dedup();
                if !all_tx_lids.is_empty() {
                    let (c_rel_off, c_len) = entry
                        .row
                        .consensus_c_range_for(&slot_index.header)
                        .map_err(Error::InvalidIndex)?;
                    let vote_sig_bytes = (f0_v6.vote_sig_total() as usize) * 64;
                    let c_zstd_len =
                        (c_len as usize)
                            .checked_sub(vote_sig_bytes)
                            .ok_or_else(|| Error::InvalidBlock {
                                slot: entry.slot,
                                message: "BZV3 v6 c_len < vote_sig_bytes".into(),
                            })?;
                    self.source.read_range_into(
                        &obj,
                        base_off + u64::from(c_rel_off),
                        c_zstd_len,
                        compressed_buf,
                    )?;
                    let c_unc =
                        zstd_frame_exact_content_size(entry.slot, 4, compressed_buf, max_bytes)?;
                    TlsDecodeState::decompress_into_vec(
                        decompressor,
                        fc_buf,
                        entry.slot,
                        compressed_buf,
                        c_unc,
                    )?;
                    let mut vote_matched = Vec::new();
                    find_v6_frame_c_matching_vote_txs(
                        f0_v6,
                        fc_buf,
                        &all_tx_lids,
                        exclude_failed,
                        &mut vote_matched,
                    )
                    .map_err(|message| Error::DecodeBlock {
                        slot: entry.slot,
                        message,
                    })?;
                    if !vote_matched.is_empty() {
                        matched.extend_from_slice(&vote_matched);
                        matched.sort_unstable();
                    }
                }
            }
            Ok(matched)
        })
    }

    /// Zero-materialization Stage-2 Main-Lane account visitor on `BZSLOF3! v4` (`BZV3 v6`):
    /// fetches ONLY `[F0][F1a]` in **1 single contiguous range GET** (0 bytes of `F2`, `F1b`, `F3`,
    /// `main_sigs`, or `C`) and visits every Main-Lane transaction's static, LUT-table, and loaded
    /// local pubkey IDs without parsing `exec_meta_arena`!
    pub fn visit_v6_block_tx_accounts<F, G, R>(
        &self,
        row_number: usize,
        mut on_tx: F,
        on_done: G,
    ) -> Result<R>
    where
        F: FnMut(&ArchiveV3Frame0V6, V6TxAccountLidsRef<'_>) -> Result<()>,
        G: FnOnce(&ArchiveV3Frame0V6) -> R,
    {
        enum VisitErr {
            Decode(String),
            Reader(Error),
        }
        impl From<String> for VisitErr {
            fn from(value: String) -> Self {
                Self::Decode(value)
            }
        }
        let Some(slot_index) = &self.slot_offsets_v3 else {
            return Err(Error::InvalidIndex(
                "visit_v6_block_tx_accounts requires a BZSLOF3! v4 archive".into(),
            ));
        };
        if !slot_index.header.is_v4() {
            return Err(Error::InvalidIndex(
                "visit_v6_block_tx_accounts requires a BZSLOF3! v4 archive".into(),
            ));
        }
        let entry = slot_index.entries.get(row_number).ok_or_else(|| {
            Error::InvalidIndex(format!("Definitive V3 row {row_number} is out of bounds"))
        })?;
        let f0_len = entry.row.f0_len as usize;
        let f1a_len = entry.row.f1a_len as usize;
        let fetch_len = entry.row.f0_f1a_len().map_err(Error::InvalidIndex)? as usize;
        let obj = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
        let max_bytes = self.options.max_block_bytes;

        with_tls_decode_state(|state| -> Result<R> {
            let TlsDecodeState {
                decompressor,
                compressed_buf,
                f0_buf,
                f1_buf,
                f0_v6,
                v6_f1a_scan_scratch,
                ..
            } = state;
            self.source.read_range_into(
                &obj,
                entry.row.byte_offset(&slot_index.header),
                fetch_len,
                compressed_buf,
            )?;
            let f0_z = &compressed_buf[..f0_len];
            let f1a_z = &compressed_buf[f0_len..f0_len + f1a_len];
            let f0_unc = zstd_frame_exact_content_size(entry.slot, 0, f0_z, max_bytes)?;
            TlsDecodeState::decompress_into_vec(decompressor, f0_buf, entry.slot, f0_z, f0_unc)?;
            decode_v6_frame0_into(f0_buf, Some(entry.slot), f0_v6).map_err(|message| {
                Error::DecodeBlock {
                    slot: entry.slot,
                    message,
                }
            })?;
            if f1a_len > 0 {
                let f1a_unc = zstd_frame_exact_content_size(entry.slot, 1, f1a_z, max_bytes)?;
                TlsDecodeState::decompress_into_vec(
                    decompressor,
                    f1_buf,
                    entry.slot,
                    f1a_z,
                    f1a_unc,
                )?;
            } else {
                f1_buf.clear();
            }
            visit_v6_f1a_accounts(f0_v6, f1_buf, v6_f1a_scan_scratch, |tx| {
                on_tx(f0_v6, tx).map_err(VisitErr::Reader)
            })
            .map_err(|err| match err {
                VisitErr::Decode(message) => Error::DecodeBlock {
                    slot: entry.slot,
                    message,
                },
                VisitErr::Reader(e) => e,
            })?;
            Ok(on_done(f0_v6))
        })
    }

    /// Read one block and its raw Ed25519 signatures in **1 single range read** on Definitive V3
    /// (splitting trailing inline signatures at `frames_len`, and interleaving Frame `C` vote
    /// signatures on `BZV3 v6`), falling back to `read_block` + `read_block_signatures_into` on
    /// legacy V2/early V3 archives.
    pub fn read_block_with_signatures(
        &self,
        row_number: usize,
    ) -> Result<(DecodedBlock, Vec<[u8; 64]>)> {
        if !self.signatures_available {
            return Err(Error::SignaturesUnavailable);
        }
        let mut row = *self.index.rows.get(row_number).ok_or_else(|| {
            Error::InvalidIndex(format!("block row {row_number} is out of bounds"))
        })?;
        if let Some(slot_index) = &self.slot_offsets_v3 {
            let entry = slot_index.entries.get(row_number).ok_or_else(|| {
                Error::InvalidIndex(format!("Definitive V3 row {row_number} is out of bounds"))
            })?;
            if slot_index.header.is_v4() {
                let full_len = entry
                    .row
                    .compressed_len_for(&slot_index.header)
                    .map_err(Error::InvalidIndex)? as usize;
                let block_file =
                    archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
                let span = self.source.read_range(
                    &block_file,
                    entry.row.byte_offset(&slot_index.header),
                    full_len,
                )?;
                let mut sig_raw = Vec::new();
                let (block, effective_sigs, total_unc) = self.decode_v6_span_slice_with_tls(
                    slot_index,
                    entry,
                    &span,
                    true,
                    true,
                    true,
                    false,
                    Some(&mut sig_raw),
                )?;
                row.tx_count = block.tx_count;
                row.signature_count = effective_sigs;
                row.uncompressed_len = u32::try_from(total_unc)
                    .map_err(|_| Error::Overflow("BZV3 v6 uncompressed_len"))?;
                validate_decoded_block(&row, &block, self.format_version, self.meta_flags)?;
                let mut sigs = Vec::with_capacity(sig_raw.len() / 64);
                for chunk in sig_raw.chunks_exact(64) {
                    let mut sig = [0u8; 64];
                    sig.copy_from_slice(chunk);
                    sigs.push(sig);
                }
                return Ok((
                    DecodedBlock {
                        index_row: row,
                        block,
                    },
                    sigs,
                ));
            }
            let frames_len = entry.row.frames_len().map_err(Error::InvalidIndex)? as usize;
            let block_file = self.blocks_file_name_for_row(row_number);
            let compressed = self.source.read_range(
                &block_file,
                row.compressed_offset,
                row.compressed_len as usize,
            )?;
            let sig_bytes = compressed
                .get(frames_len..)
                .ok_or_else(|| Error::InvalidBlock {
                    slot: row.slot,
                    message: "Definitive V3 block ended before trailing inline signatures".into(),
                })?;
            let expected_sigs = entry.row.signature_count as usize;
            if sig_bytes.len() != expected_sigs * 64 {
                return Err(Error::InvalidBlock {
                    slot: row.slot,
                    message: format!(
                        "Definitive V3 inline signatures length {} != {}",
                        sig_bytes.len(),
                        expected_sigs * 64
                    ),
                });
            }
            let decoded = self.decode_compressed_block(row, &compressed[..frames_len])?;
            let mut sigs = Vec::with_capacity(expected_sigs);
            for chunk in sig_bytes.chunks_exact(64) {
                let mut sig = [0u8; 64];
                sig.copy_from_slice(chunk);
                sigs.push(sig);
            }
            return Ok((decoded, sigs));
        }
        let decoded = self.read_block(row_number)?;
        let sigs = self.read_block_signatures(row_number)?;
        Ok((decoded, sigs))
    }

    /// Read all 64-byte signatures for `row_number` in transaction order.
    pub fn read_block_signatures(&self, row_number: usize) -> Result<Vec<[u8; 64]>> {
        let mut raw = Vec::new();
        self.read_block_signatures_into(row_number, &mut raw)?;
        let mut sigs = Vec::with_capacity(raw.len() / 64);
        for chunk in raw.chunks_exact(64) {
            let mut sig = [0u8; 64];
            sig.copy_from_slice(chunk);
            sigs.push(sig);
        }
        Ok(sigs)
    }

    /// Surgical O(1) single-transaction signature read using Frame 0 v3/v4/v5/v6 RLE
    /// `signature_counts`: fetches ONLY `sig_count * 64 B` without decoding Frames 1–3 or `C_zstd`.
    pub fn read_transaction_signatures_by_row(
        &self,
        row_number: usize,
        tx_index: usize,
    ) -> Result<Vec<[u8; 64]>> {
        if !self.signatures_available {
            return Err(Error::SignaturesUnavailable);
        }
        if let Some(slot_index) = &self.slot_offsets_v3
            && slot_index.header.is_v4()
        {
            let entry = slot_index.entries.get(row_number).ok_or_else(|| {
                Error::InvalidIndex(format!("Definitive V3 row {row_number} is out of bounds"))
            })?;
            let f0 = self
                .read_v3_frame0_v6(row_number)?
                .ok_or_else(|| Error::InvalidBlock {
                    slot: entry.slot,
                    message: "missing BZV3 v6 Frame 0".into(),
                })?;
            let (is_vote, _lane_tx_idx, local_sig_start, sig_count) = f0
                .tx_index_to_lane_and_sig_offset(tx_index)
                .map_err(Error::InvalidIndex)?;
            if sig_count == 0 {
                return Ok(Vec::new());
            }
            let local_sig_start_u64 =
                u64::try_from(local_sig_start).map_err(|_| Error::Overflow("v6 sig start"))?;
            let base_off = entry.row.byte_offset(&slot_index.header);
            let off = if is_vote {
                let (c_rel_off, c_len) = entry
                    .row
                    .consensus_c_range_for(&slot_index.header)
                    .map_err(Error::InvalidIndex)?;
                let vote_sig_bytes = u64::from(f0.vote_sig_total())
                    .checked_mul(64)
                    .ok_or(Error::Overflow("v6 vote sig bytes"))?;
                let vote_sigs_start = base_off
                    .checked_add(u64::from(c_rel_off))
                    .and_then(|v| v.checked_add(u64::from(c_len)))
                    .and_then(|v| v.checked_sub(vote_sig_bytes))
                    .ok_or(Error::Overflow("v6 surgical vote sig offset"))?;
                vote_sigs_start
                    .checked_add(
                        local_sig_start_u64
                            .checked_mul(64)
                            .ok_or(Error::Overflow("v6 surgical vote sig offset"))?,
                    )
                    .ok_or(Error::Overflow("v6 surgical vote sig offset"))?
            } else {
                let frames_len = entry.row.frames_len().map_err(Error::InvalidIndex)?;
                base_off
                    .checked_add(u64::from(frames_len))
                    .and_then(|v| v.checked_add(local_sig_start_u64.checked_mul(64)?))
                    .ok_or(Error::Overflow("v6 surgical main sig offset"))?
            };
            let object = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
            let bytes = self
                .source
                .read_range(&object, off, usize::from(sig_count) * 64)?;
            let mut out = Vec::with_capacity(usize::from(sig_count));
            for chunk in bytes.chunks_exact(64) {
                let mut sig = [0u8; 64];
                sig.copy_from_slice(chunk);
                out.push(sig);
            }
            return Ok(out);
        }
        if let Some(f0) = self.read_v3_frame0(row_number)?
            && let Some((local_start, sig_count)) = f0.tx_signature_slice_range(tx_index)
        {
            if sig_count == 0 {
                return Ok(Vec::new());
            }
            let (object, offset) = if let Some(slot_index) = &self.slot_offsets_v3 {
                let entry = &slot_index.entries[row_number];
                let frames_len = entry.row.frames_len().map_err(Error::InvalidIndex)?;
                let off = entry
                    .row
                    .byte_offset(&slot_index.header)
                    .checked_add(u64::from(frames_len))
                    .and_then(|base| base.checked_add(local_start.checked_mul(64)?))
                    .ok_or(Error::Overflow("surgical inline signature offset"))?;
                (
                    archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header)),
                    off,
                )
            } else {
                let row = &self.index.rows[row_number];
                let off = row
                    .first_signature_ordinal
                    .checked_add(local_start)
                    .and_then(|ord| ord.checked_mul(64))
                    .ok_or(Error::Overflow("surgical signature byte offset"))?;
                (std::borrow::Cow::Borrowed(SIGNATURES_FILE), off)
            };
            let bytes = self
                .source
                .read_range(&object, offset, (sig_count as usize) * 64)?;
            let mut out = Vec::with_capacity(sig_count as usize);
            for chunk in bytes.chunks_exact(64) {
                let mut sig = [0u8; 64];
                sig.copy_from_slice(chunk);
                out.push(sig);
            }
            return Ok(out);
        }
        let decoded = self.read_block(row_number)?;
        let tx_row = decoded.block.tx_rows.get(tx_index).ok_or_else(|| {
            Error::InvalidIndex(format!(
                "tx_index {tx_index} out of bounds for row {row_number}"
            ))
        })?;
        let mut local_start = 0u64;
        for prior in &decoded.block.tx_rows[..tx_index] {
            local_start += u64::from(prior.signature_count);
        }
        let reference = SignatureReference {
            reader_id: self.reader_id,
            first_ordinal: decoded.index_row.first_signature_ordinal + local_start,
            count: tx_row.signature_count,
        };
        self.read_transaction_signatures(reference)
    }

    /// Pure O(1) 64-byte read of a Main-Lane signature on `BZSLOF3! v4` (`BZV3 v6`) directly from
    /// the 40-byte index row (zero Frame 0 decompression, zero allocations). Falls back to
    /// [`Self::read_single_signature_by_row`] on non-v4 archives.
    pub fn read_v6_main_signature_by_row(
        &self,
        row_number: usize,
        main_sig_offset: u64,
    ) -> Result<[u8; 64]> {
        if !self.signatures_available {
            return Err(Error::SignaturesUnavailable);
        }
        let Some(slot_index) = &self.slot_offsets_v3 else {
            return self.read_single_signature_by_row(row_number, main_sig_offset);
        };
        if !slot_index.header.is_v4() {
            return self.read_single_signature_by_row(row_number, main_sig_offset);
        }
        let entry = slot_index.entries.get(row_number).ok_or_else(|| {
            Error::InvalidIndex(format!("Definitive V3 row {row_number} is out of bounds"))
        })?;
        if main_sig_offset >= u64::from(entry.row.signature_count) {
            return Err(Error::InvalidIndex(format!(
                "v6 main signature offset {main_sig_offset} out of bounds for slot {} ({} main sigs)",
                entry.slot, entry.row.signature_count
            )));
        }
        let frames_len = entry.row.frames_len().map_err(Error::InvalidIndex)?;
        let off = entry
            .row
            .byte_offset(&slot_index.header)
            .checked_add(u64::from(frames_len))
            .and_then(|base| base.checked_add(main_sig_offset.checked_mul(64)?))
            .ok_or(Error::Overflow("v6 surgical main signature offset"))?;
        let obj = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
        let mut sig = [0u8; 64];
        self.source.read_range_into_slice(&obj, off, &mut sig)?;
        Ok(sig)
    }

    /// Surgical O(1) read of a single 64-byte signature at `local_sig_offset` within `row_number`,
    /// avoiding Frame 0 re-reads when the caller already tracked the transaction's signature offset.
    pub fn read_single_signature_by_row(
        &self,
        row_number: usize,
        local_sig_offset: u64,
    ) -> Result<[u8; 64]> {
        if !self.signatures_available {
            return Err(Error::SignaturesUnavailable);
        }
        let (object, offset) = if let Some(slot_index) = &self.slot_offsets_v3 {
            let entry = slot_index.entries.get(row_number).ok_or_else(|| {
                Error::InvalidIndex(format!("Definitive V3 row {row_number} is out of bounds"))
            })?;
            if slot_index.header.is_v4() && entry.row.has_vote_lane_v4() {
                let obj = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
                let base_off = entry.row.byte_offset(&slot_index.header);
                let f0_len = entry.row.f0_len as usize;
                let (is_vote, lane_sig_off, vote_sig_total) = with_tls_decode_state(|state| {
                    let TlsDecodeState {
                        decompressor,
                        compressed_buf,
                        f0_buf,
                        f0_v6,
                        ..
                    } = state;
                    self.source
                        .read_range_into(&obj, base_off, f0_len, compressed_buf)?;
                    let f0_unc = zstd_frame_exact_content_size(
                        entry.slot,
                        0,
                        compressed_buf,
                        self.options.max_block_bytes,
                    )?;
                    TlsDecodeState::decompress_into_vec(
                        decompressor,
                        f0_buf,
                        entry.slot,
                        compressed_buf,
                        f0_unc,
                    )?;
                    decode_v6_frame0_into(f0_buf, Some(entry.slot), f0_v6).map_err(|message| {
                        Error::DecodeBlock {
                            slot: entry.slot,
                            message,
                        }
                    })?;
                    let total_txs = f0_v6.total_tx_count() as usize;
                    let mut block_sig_pos = 0u64;
                    let mut main_sig_pos = 0u64;
                    let mut vote_sig_pos = 0u64;
                    let mut main_idx = 0usize;
                    let mut vote_idx = 0usize;
                    for ti in 0..total_txs {
                        let is_v = f0_v6.is_vote_tx(ti);
                        let sc = if is_v {
                            let c = u64::from(f0_v6.vote_sig_counts[vote_idx]);
                            vote_idx += 1;
                            c
                        } else {
                            let c = u64::from(f0_v6.main_sig_counts[main_idx]);
                            main_idx += 1;
                            c
                        };
                        if local_sig_offset < block_sig_pos + sc {
                            let within = local_sig_offset - block_sig_pos;
                            let lane_off = if is_v {
                                vote_sig_pos + within
                            } else {
                                main_sig_pos + within
                            };
                            return Ok((is_v, lane_off, u64::from(f0_v6.vote_sig_total())));
                        }
                        block_sig_pos += sc;
                        if is_v {
                            vote_sig_pos += sc;
                        } else {
                            main_sig_pos += sc;
                        }
                    }
                    Err(Error::InvalidIndex(format!(
                        "signature offset {local_sig_offset} out of bounds for slot {} ({block_sig_pos} sigs)",
                        entry.slot
                    )))
                })?;
                let sig_off = if !is_vote {
                    let frames_len = entry.row.frames_len().map_err(Error::InvalidIndex)?;
                    base_off
                        .checked_add(u64::from(frames_len))
                        .and_then(|b| b.checked_add(lane_sig_off.checked_mul(64)?))
                        .ok_or(Error::Overflow("v6 surgical main signature offset"))?
                } else {
                    let span_len = entry
                        .row
                        .compressed_len_for(&slot_index.header)
                        .map_err(Error::InvalidIndex)?;
                    let vote_sigs_bytes = vote_sig_total
                        .checked_mul(64)
                        .ok_or(Error::Overflow("v6 vote sigs bytes"))?;
                    let tail_from_end = (vote_sig_total - lane_sig_off)
                        .checked_mul(64)
                        .ok_or(Error::Overflow("v6 vote sig offset"))?;
                    if vote_sigs_bytes > u64::from(entry.row.c_len) {
                        return Err(Error::InvalidBlock {
                            slot: entry.slot,
                            message: "v6 vote_sigs_bytes exceeds c_len".into(),
                        });
                    }
                    base_off
                        .checked_add(u64::from(span_len))
                        .and_then(|end| end.checked_sub(tail_from_end))
                        .ok_or(Error::Overflow("v6 surgical vote signature offset"))?
                };
                let mut sig = [0u8; 64];
                self.source.read_range_into_slice(&obj, sig_off, &mut sig)?;
                return Ok(sig);
            }
            if local_sig_offset >= u64::from(entry.row.signature_count) {
                return Err(Error::InvalidIndex(format!(
                    "signature offset {local_sig_offset} out of bounds for slot {} ({} sigs)",
                    entry.slot, entry.row.signature_count
                )));
            }
            let frames_len = entry.row.frames_len().map_err(Error::InvalidIndex)?;
            let off = entry
                .row
                .byte_offset(&slot_index.header)
                .checked_add(u64::from(frames_len))
                .and_then(|base| base.checked_add(local_sig_offset.checked_mul(64)?))
                .ok_or(Error::Overflow("surgical inline signature offset"))?;
            (
                archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header)),
                off,
            )
        } else {
            let row = self.index.rows.get(row_number).ok_or_else(|| {
                Error::InvalidIndex(format!("block row {row_number} is out of bounds"))
            })?;
            let ord = row
                .first_signature_ordinal
                .checked_add(local_sig_offset)
                .ok_or(Error::Overflow("surgical signature ordinal"))?;
            if ord >= self.total_signatures {
                return Err(Error::InvalidIndex(format!(
                    "signature ordinal {ord} exceeds total_signatures {}",
                    self.total_signatures
                )));
            }
            let off = ord
                .checked_mul(64)
                .ok_or(Error::Overflow("surgical signature byte offset"))?;
            (std::borrow::Cow::Borrowed(SIGNATURES_FILE), off)
        };
        let mut sig = [0u8; 64];
        self.source
            .read_range_into_slice(&object, offset, &mut sig)?;
        Ok(sig)
    }

    /// Selectively download and decode only the requested V3 frames (`LedgerOnly` = F0+F1,
    /// `StateWithoutTrace` = F0+F1+F2, `Full` = F0..F3) on Definitive V3 (`BZSLOF3!`).
    pub fn read_block_frames(&self, row_number: usize, mode: V3FrameMode) -> Result<DecodedBlock> {
        if mode == V3FrameMode::Full || self.slot_offsets_v3.is_none() {
            return self.read_block(row_number);
        }
        let slot_index = self.slot_offsets_v3.as_ref().expect("checked");
        let mut row = *self.index.rows.get(row_number).ok_or_else(|| {
            Error::InvalidIndex(format!("block row {row_number} is out of bounds"))
        })?;
        let entry = slot_index.entries.get(row_number).ok_or_else(|| {
            Error::InvalidIndex(format!("Definitive V3 row {row_number} is out of bounds"))
        })?;
        if slot_index.header.is_v4() {
            let include_state = mode == V3FrameMode::StateWithoutTrace;
            let obj = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
            let base_off = entry.row.byte_offset(&slot_index.header);
            let fetch_len = if entry.row.c_len == 0 {
                entry
                    .row
                    .f0_f1a_f2_len()
                    .and_then(|n| {
                        n.checked_add(entry.row.f1b_len)
                            .ok_or_else(|| "v6 f0..f1b overflow".into())
                    })
                    .map_err(Error::InvalidIndex)? as usize
            } else {
                entry
                    .row
                    .compressed_len_for(&slot_index.header)
                    .map_err(Error::InvalidIndex)? as usize
            };
            let span = self.source.read_range(&obj, base_off, fetch_len)?;
            let (block, effective_sigs, total_unc) = self.decode_v6_span_slice_with_tls(
                slot_index,
                entry,
                &span,
                true,
                include_state,
                false,
                false,
                None,
            )?;
            row.tx_count = block.tx_count;
            row.signature_count = effective_sigs;
            row.uncompressed_len = u32::try_from(total_unc)
                .map_err(|_| Error::Overflow("BZV3 v6 selective uncompressed_len"))?;
            return Ok(DecodedBlock {
                index_row: row,
                block,
            });
        }
        let f0_len = entry.row.f0_len as usize;
        let f1_len = entry.row.f1_len as usize;
        let f2_len = entry.row.f2_len as usize;
        let include_f2 = mode == V3FrameMode::StateWithoutTrace;
        let fetch_len = f0_len + f1_len + if include_f2 { f2_len } else { 0 };
        let obj = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
        let ctx = entry
            .row
            .to_frame0_context(&slot_index.header, entry.slot, entry.parent_slot)
            .map_err(Error::InvalidIndex)?;
        let (block, total_unc) =
            with_tls_decode_state(|state| -> Result<(ArchiveV2HotBlockBlob, usize)> {
                let TlsDecodeState {
                    decompressor,
                    compressed_buf,
                    f0_buf,
                    f1_buf,
                    f2_buf,
                    f0_header,
                    v3_scratch,
                    ..
                } = &mut *state;
                self.source.read_range_into(
                    &obj,
                    entry.row.byte_offset(&slot_index.header),
                    fetch_len,
                    compressed_buf,
                )?;
                let f0_z = &compressed_buf[..f0_len];
                let f1_z = &compressed_buf[f0_len..f0_len + f1_len];
                let f2_z = include_f2.then(|| &compressed_buf[f0_len + f1_len..fetch_len]);
                let f0_unc = zstd_frame_exact_content_size(
                    entry.slot,
                    0,
                    f0_z,
                    self.options.max_block_bytes,
                )?;
                let f2_unc = match f2_z {
                    Some(s) => zstd_frame_exact_content_size(
                        entry.slot,
                        2,
                        s,
                        self.options.max_block_bytes,
                    )?,
                    None => 0,
                };
                TlsDecodeState::decompress_into_vec(
                    decompressor,
                    f0_buf,
                    entry.slot,
                    f0_z,
                    f0_unc,
                )?;
                decode_v3_frame0_into_with_context(f0_buf, Some(ctx), f0_header).map_err(
                    |message| Error::DecodeBlock {
                        slot: entry.slot,
                        message,
                    },
                )?;
                validate_v3_frame0_sig_count(entry.slot, f0_header, entry.row.signature_count)?;
                let (f1_unc, _) = zstd_v3_frame1_exact_content_size(
                    entry.slot,
                    f1_z,
                    f0_header.is_v5(),
                    f0_header
                        .is_v5()
                        .then_some(f0_header.frame1a_compressed_len),
                    self.options.max_block_bytes,
                )?;
                TlsDecodeState::decompress_into_vec(
                    decompressor,
                    f1_buf,
                    entry.slot,
                    f1_z,
                    f1_unc,
                )?;
                let f2_slice = match f2_z {
                    Some(s) => {
                        TlsDecodeState::decompress_into_vec(
                            decompressor,
                            f2_buf,
                            entry.slot,
                            s,
                            f2_unc,
                        )?;
                        Some(f2_buf.as_slice())
                    }
                    None => None,
                };
                let block = decode_v3_frames_to_hot_block_with_scratch(
                    f0_header, f1_buf, f2_slice, None, v3_scratch,
                )
                .map_err(|message| Error::DecodeBlock {
                    slot: entry.slot,
                    message,
                })?;
                Ok((block, f0_unc + f1_unc + f2_unc))
            })?;
        row.tx_count = block.tx_count;
        row.uncompressed_len = u32::try_from(total_unc)
            .map_err(|_| Error::Overflow("Definitive V3 selective uncompressed_len"))?;
        Ok(DecodedBlock {
            index_row: row,
            block,
        })
    }

    /// Zero-allocation streaming V3 account→transaction scanner over Frames 0 + 1 (+ optional 2)
    /// that borrows the reusable thread-local `ArchiveV3Frame0Header` (zero per-block Frame 0
    /// or compressed-buffer heap allocations).
    pub fn visit_v3_block_tx_accounts_borrowed<F, G, R>(
        &self,
        row_number: usize,
        mode: V3TxAccountScanMode,
        fetch_frame2: bool,
        mut on_tx: F,
        on_done: G,
    ) -> Result<R>
    where
        F: FnMut(&ArchiveV3Frame0Header, V3TxAccountsRef<'_>) -> Result<()>,
        G: FnOnce(&ArchiveV3Frame0Header) -> R,
    {
        enum VisitErr {
            Decode(String),
            Reader(Error),
        }
        impl From<String> for VisitErr {
            fn from(value: String) -> Self {
                Self::Decode(value)
            }
        }

        if !self.is_compact_hot_payload() {
            let slot = self.index.rows.get(row_number).map_or(0, |r| r.slot);
            return Err(Error::InvalidBlock {
                slot,
                message:
                    "visit_v3_block_tx_accounts requires a 4-frame Canonical/Definitive V3 archive"
                        .into(),
            });
        }

        if let Some(slot_index) = &self.slot_offsets_v3 {
            if slot_index.header.is_v4() {
                return Err(Error::InvalidIndex(
                    "visit_v3_block_tx_accounts_borrowed is for pre-v6 archives; use visit_v6_block_tx_accounts for BZSLOF3! v4"
                        .into(),
                ));
            }
            let entry = slot_index.entries.get(row_number).ok_or_else(|| {
                Error::InvalidIndex(format!("Definitive V3 row {row_number} is out of bounds"))
            })?;
            let f0_len = entry.row.f0_len as usize;
            let f1_len = entry.row.f1_len as usize;
            let f2_len = entry.row.f2_len as usize;
            let base_offset = entry.row.byte_offset(&slot_index.header);
            let obj = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
            let ctx = entry
                .row
                .to_frame0_context(&slot_index.header, entry.slot, entry.parent_slot)
                .map_err(Error::InvalidIndex)?;
            let is_v5_epoch = slot_index.header.frame0_v5();
            return with_tls_decode_state(|state| -> Result<R> {
                let TlsDecodeState {
                    decompressor,
                    compressed_buf,
                    f0_buf,
                    f1_buf,
                    f2_buf,
                    f0_header,
                    v3_tx_acct_scratch,
                    ..
                } = state;
                let f2_slice = if is_v5_epoch {
                    // `1b-2F`: read Frame 0 -> read ONLY F1a (per-tx static + LUT accounts +
                    // outer programs, skipping F1b instructions completely!), and read Frame 2
                    // ONLY for `WithTokenBalances`.
                    let need_f2 = fetch_frame2 && mode == V3TxAccountScanMode::WithTokenBalances;
                    self.source
                        .read_range_into(&obj, base_offset, f0_len, compressed_buf)?;
                    let f0_unc = zstd_frame_exact_content_size(
                        entry.slot,
                        0,
                        compressed_buf,
                        self.options.max_block_bytes,
                    )?;
                    TlsDecodeState::decompress_into_vec(
                        decompressor,
                        f0_buf,
                        entry.slot,
                        compressed_buf,
                        f0_unc,
                    )?;
                    decode_v3_frame0_into_with_context(f0_buf, Some(ctx), f0_header).map_err(
                        |message| Error::DecodeBlock {
                            slot: entry.slot,
                            message,
                        },
                    )?;
                    validate_v3_frame0_sig_count(entry.slot, f0_header, entry.row.signature_count)?;
                    let f1a_zlen = f0_header.frame1a_compressed_len as usize;
                    if f1a_zlen == 0 || f1a_zlen >= f1_len {
                        return Err(Error::InvalidBlock {
                            slot: entry.slot,
                            message: format!(
                                "Definitive V3 v5 invalid frame1a_compressed_len {f1a_zlen} for f1_len {f1_len}"
                            ),
                        });
                    }
                    self.source.read_range_into(
                        &obj,
                        base_offset + f0_len as u64,
                        f1a_zlen,
                        compressed_buf,
                    )?;
                    let actual_f1a = zstd::zstd_safe::find_frame_compressed_size(compressed_buf)
                        .map_err(|code| Error::DecodeBlock {
                            slot: entry.slot,
                            message: format!(
                                "invalid Definitive V3 v5 F1a zstd frame: {}",
                                zstd::zstd_safe::get_error_name(code)
                            ),
                        })?;
                    if actual_f1a != f1a_zlen {
                        return Err(Error::InvalidBlock {
                            slot: entry.slot,
                            message: format!(
                                "Definitive V3 v5 F1a zstd length {actual_f1a} != frame1a_compressed_len {f1a_zlen}"
                            ),
                        });
                    }
                    let f1a_unc = zstd_frame_exact_content_size(
                        entry.slot,
                        1,
                        compressed_buf,
                        self.options.max_block_bytes,
                    )?;
                    TlsDecodeState::decompress_into_vec(
                        decompressor,
                        f1_buf,
                        entry.slot,
                        compressed_buf,
                        f1a_unc,
                    )?;
                    if need_f2 {
                        self.source.read_range_into(
                            &obj,
                            base_offset + (f0_len + f1_len) as u64,
                            f2_len,
                            compressed_buf,
                        )?;
                        let f2_unc = zstd_frame_exact_content_size(
                            entry.slot,
                            2,
                            compressed_buf,
                            self.options.max_block_bytes,
                        )?;
                        TlsDecodeState::decompress_into_vec(
                            decompressor,
                            f2_buf,
                            entry.slot,
                            compressed_buf,
                            f2_unc,
                        )?;
                        Some(f2_buf.as_slice())
                    } else {
                        None
                    }
                } else {
                    let fetch_len = f0_len + f1_len + if fetch_frame2 { f2_len } else { 0 };
                    self.source
                        .read_range_into(&obj, base_offset, fetch_len, compressed_buf)?;
                    let f0_z = &compressed_buf[..f0_len];
                    let f1_z = &compressed_buf[f0_len..f0_len + f1_len];
                    let f2_z = fetch_frame2.then(|| &compressed_buf[f0_len + f1_len..fetch_len]);
                    let f0_unc = zstd_frame_exact_content_size(
                        entry.slot,
                        0,
                        f0_z,
                        self.options.max_block_bytes,
                    )?;
                    let f1_unc = zstd_frame_exact_content_size(
                        entry.slot,
                        1,
                        f1_z,
                        self.options.max_block_bytes,
                    )?;
                    let f2_unc = match f2_z {
                        Some(s) => zstd_frame_exact_content_size(
                            entry.slot,
                            2,
                            s,
                            self.options.max_block_bytes,
                        )?,
                        None => 0,
                    };
                    TlsDecodeState::decompress_into_vec(
                        decompressor,
                        f0_buf,
                        entry.slot,
                        f0_z,
                        f0_unc,
                    )?;
                    decode_v3_frame0_into_with_context(f0_buf, Some(ctx), f0_header).map_err(
                        |message| Error::DecodeBlock {
                            slot: entry.slot,
                            message,
                        },
                    )?;
                    validate_v3_frame0_sig_count(entry.slot, f0_header, entry.row.signature_count)?;
                    TlsDecodeState::decompress_into_vec(
                        decompressor,
                        f1_buf,
                        entry.slot,
                        f1_z,
                        f1_unc,
                    )?;
                    match f2_z {
                        Some(s) => {
                            TlsDecodeState::decompress_into_vec(
                                decompressor,
                                f2_buf,
                                entry.slot,
                                s,
                                f2_unc,
                            )?;
                            Some(f2_buf.as_slice())
                        }
                        None => None,
                    }
                };
                if is_v5_epoch {
                    visit_v3_block_tx_accounts_from_f1a_only_with_scratch(
                        f0_header,
                        f1_buf,
                        f2_slice,
                        mode,
                        v3_tx_acct_scratch,
                        |tx| on_tx(f0_header, tx).map_err(VisitErr::Reader),
                    )
                } else {
                    visit_v3_block_tx_accounts_with_scratch(
                        f0_header,
                        f1_buf,
                        f2_slice,
                        mode,
                        v3_tx_acct_scratch,
                        |tx| on_tx(f0_header, tx).map_err(VisitErr::Reader),
                    )
                }
                .map_err(|err| match err {
                    VisitErr::Decode(message) => Error::DecodeBlock {
                        slot: entry.slot,
                        message,
                    },
                    VisitErr::Reader(e) => e,
                })?;
                Ok(on_done(f0_header))
            });
        }

        let f0 = self.visit_v3_block_tx_accounts(row_number, mode, fetch_frame2, on_tx)?;
        Ok(on_done(&f0))
    }

    /// Zero-materialization streaming V3 account→transaction scanner over Frames 0 + 1 (+ optional 2).
    ///
    /// - Never reads or decompresses Frame 3 (`41.4%` CPI + logs) or trailing inline `raw_sigs`.
    /// - Never materializes `ArchiveV2HotBlockBlob`, `CompactMetaV1`, SOL balance vectors, or rewards.
    /// - Works on both Definitive V3 (`BZSLOF3!`, single range read) and Legacy 4-frame V3.
    /// - Returns the decoded Frame 0 header after visiting every transaction in ascending `tx_index` order.
    pub fn visit_v3_block_tx_accounts<F>(
        &self,
        row_number: usize,
        mode: V3TxAccountScanMode,
        fetch_frame2: bool,
        mut on_tx: F,
    ) -> Result<ArchiveV3Frame0Header>
    where
        F: FnMut(&ArchiveV3Frame0Header, V3TxAccountsRef<'_>) -> Result<()>,
    {
        if self.slot_offsets_v3.is_some() {
            return self.visit_v3_block_tx_accounts_borrowed(
                row_number,
                mode,
                fetch_frame2,
                on_tx,
                |f0| f0.clone(),
            );
        }
        enum VisitErr {
            Decode(String),
            Reader(Error),
        }
        impl From<String> for VisitErr {
            fn from(value: String) -> Self {
                Self::Decode(value)
            }
        }

        if !self.is_compact_hot_payload() {
            let slot = self.index.rows.get(row_number).map_or(0, |r| r.slot);
            return Err(Error::InvalidBlock {
                slot,
                message:
                    "visit_v3_block_tx_accounts requires a 4-frame Canonical/Definitive V3 archive"
                        .into(),
            });
        }

        // Legacy 4-frame Canonical V3 (`archive-v2-blocks.zstd`): probe Frame 0 to discover
        // `slot_stored_lens[0..=1]` and fetch ONLY Frame 1 (+ Frame 2), skipping Frame 3!
        let row = *self.index.rows.get(row_number).ok_or_else(|| {
            Error::InvalidIndex(format!("block row {row_number} is out of bounds"))
        })?;
        let total_len = row.compressed_len as usize;
        let probe_len = total_len.min(16 * 1024);
        let mut buf = self
            .source
            .read_range(BLOCKS_FILE, row.compressed_offset, probe_len)?;
        let f0_zlen = match zstd::zstd_safe::find_frame_compressed_size(&buf) {
            Ok(len) if len <= buf.len() => len,
            _ if probe_len < total_len => {
                buf = self
                    .source
                    .read_range(BLOCKS_FILE, row.compressed_offset, total_len)?;
                zstd::zstd_safe::find_frame_compressed_size(&buf).map_err(|code| {
                    Error::DecodeBlock {
                        slot: row.slot,
                        message: format!(
                            "invalid V3 Frame 0 zstd frame: {}",
                            zstd::zstd_safe::get_error_name(code)
                        ),
                    }
                })?
            }
            Err(code) => {
                return Err(Error::DecodeBlock {
                    slot: row.slot,
                    message: format!(
                        "invalid V3 Frame 0 zstd frame: {}",
                        zstd::zstd_safe::get_error_name(code)
                    ),
                });
            }
            Ok(_) => {
                return Err(Error::InvalidBlock {
                    slot: row.slot,
                    message: "V3 Frame 0 exceeds row compressed length".into(),
                });
            }
        };
        let f0_unc = zstd_frame_exact_content_size(
            row.slot,
            0,
            &buf[..f0_zlen],
            self.options.max_block_bytes,
        )?;
        let f0 = with_tls_decode_state(|state| -> Result<ArchiveV3Frame0Header> {
            let TlsDecodeState {
                decompressor,
                f0_buf,
                ..
            } = state;
            TlsDecodeState::decompress_into_vec(
                decompressor,
                f0_buf,
                row.slot,
                &buf[..f0_zlen],
                f0_unc,
            )?;
            decode_v3_frame0(f0_buf).map_err(|message| Error::DecodeBlock {
                slot: row.slot,
                message,
            })
        })?;
        validate_v3_frame0_sig_count(row.slot, &f0, row.signature_count)?;
        let f1_len = f0.slot_stored_lens[0] as usize;
        let f2_len = f0.slot_stored_lens[1] as usize;
        let is_v5 = f0.is_v5();
        let need_f2 = if is_v5 {
            fetch_frame2 && mode == V3TxAccountScanMode::WithTokenBalances
        } else {
            fetch_frame2
        };
        let f1_read_len = if is_v5 {
            let f1a = f0.frame1a_compressed_len as usize;
            if f1a == 0 || f1a >= f1_len {
                return Err(Error::InvalidBlock {
                    slot: row.slot,
                    message: format!(
                        "V3 v5 invalid frame1a_compressed_len {f1a} for f1_len {f1_len}"
                    ),
                });
            }
            f1a
        } else {
            f1_len
        };
        let tail_len = if need_f2 {
            f1_len + f2_len
        } else {
            f1_read_len
        };
        let needed_end = f0_zlen
            .checked_add(tail_len)
            .ok_or(Error::Overflow("v3 frame tail"))?;
        if needed_end > total_len {
            return Err(Error::InvalidBlock {
                slot: row.slot,
                message: format!(
                    "V3 Frame 0+1+2 length {needed_end} exceeds compressed_len {total_len}"
                ),
            });
        }
        let tail_owned;
        let tail = if buf.len() >= needed_end {
            &buf[f0_zlen..needed_end]
        } else {
            tail_owned = self.source.read_range(
                BLOCKS_FILE,
                row.compressed_offset + f0_zlen as u64,
                tail_len,
            )?;
            tail_owned.as_slice()
        };
        let f1_z = &tail[..f1_read_len];
        let f2_z = need_f2.then(|| &tail[f1_len..f1_len + f2_len]);
        let f1_unc =
            zstd_frame_exact_content_size(row.slot, 1, f1_z, self.options.max_block_bytes)?;
        let f2_unc = match f2_z {
            Some(s) => zstd_frame_exact_content_size(row.slot, 2, s, self.options.max_block_bytes)?,
            None => 0,
        };
        with_tls_decode_state(|state| -> Result<ArchiveV3Frame0Header> {
            let TlsDecodeState {
                decompressor,
                f1_buf,
                f2_buf,
                v3_tx_acct_scratch,
                ..
            } = state;
            TlsDecodeState::decompress_into_vec(decompressor, f1_buf, row.slot, f1_z, f1_unc)?;
            let f2_slice = match f2_z {
                Some(s) => {
                    TlsDecodeState::decompress_into_vec(decompressor, f2_buf, row.slot, s, f2_unc)?;
                    Some(f2_buf.as_slice())
                }
                None => None,
            };
            if is_v5 {
                visit_v3_block_tx_accounts_from_f1a_only_with_scratch(
                    &f0,
                    f1_buf,
                    f2_slice,
                    mode,
                    v3_tx_acct_scratch,
                    |tx| on_tx(&f0, tx).map_err(VisitErr::Reader),
                )
            } else {
                visit_v3_block_tx_accounts_with_scratch(
                    &f0,
                    f1_buf,
                    f2_slice,
                    mode,
                    v3_tx_acct_scratch,
                    |tx| on_tx(&f0, tx).map_err(VisitErr::Reader),
                )
            }
            .map_err(|err| match err {
                VisitErr::Decode(message) => Error::DecodeBlock {
                    slot: row.slot,
                    message,
                },
                VisitErr::Reader(e) => e,
            })?;
            Ok(f0)
        })
    }

    /// Filter block row numbers in `range` using V3 Frame 0's 0%-false-negative block-level
    /// account/program/mint index without decompressing Frames 1, 2, or 3.
    /// Automatically uses sequential `BZF003` `frame0.zstd` when present in `self.source`.
    /// Load validated `BZF003` `frame0.zstd` offset table for `range` once so single-thread and
    /// multi-thread Frame 0 filtering share the parsed offset slice with zero redundant reads.
    fn try_load_bzf003_offsets(&self, range: Range<usize>) -> Result<Option<Vec<u64>>> {
        let Some(slot_index) = &self.slot_offsets_v3 else {
            return Ok(None);
        };
        let Some(f0_file_len) = self.source.size(FRAME0_SIDECAR_DATA)? else {
            return Ok(None);
        };
        if f0_file_len < FRAME0_SIDECAR_V3_HEADER_LEN as u64 {
            return Err(Error::InvalidIndex(format!(
                "frame0.zstd is truncated ({f0_file_len} bytes < {FRAME0_SIDECAR_V3_HEADER_LEN})"
            )));
        }
        let mut hdr_raw = [0u8; FRAME0_SIDECAR_V3_HEADER_LEN];
        self.source
            .read_range_into_slice(FRAME0_SIDECAR_DATA, 0, &mut hdr_raw)?;
        if !is_frame0_v3(&hdr_raw) {
            return Err(Error::InvalidIndex(
                "frame0.zstd does not have BZF003 magic".into(),
            ));
        }
        let hdr = decode_frame0_v3_header(&hdr_raw)
            .map_err(|m| Error::InvalidIndex(format!("frame0.zstd: {m}")))?;
        // `I9` + `I4`: verify epoch, row count, build_id, total length, and every per-block frame length!
        if u64::from(hdr.epoch) != self.epoch() {
            return Err(Error::InvalidIndex(format!(
                "frame0.zstd epoch {} != archive epoch {}",
                hdr.epoch,
                self.epoch()
            )));
        }
        let row_count = self.index.rows.len();
        if hdr.row_count as usize != row_count {
            return Err(Error::InvalidIndex(format!(
                "frame0.zstd row_count {} != slot_offsets.bin block_count {row_count}",
                hdr.row_count
            )));
        }
        if slot_index.header.has_build_id()
            && hdr.build_id != [0u8; 16]
            && hdr.build_id != slot_index.header.build_id
        {
            return Err(Error::InvalidIndex(
                "frame0.zstd build_id disagrees with slot_offsets.bin (I4)".into(),
            ));
        }
        let expected_len = frame0_v3_expected_file_len(hdr.row_count, hdr.data_bytes)
            .map_err(Error::InvalidIndex)?;
        if expected_len != f0_file_len {
            return Err(Error::InvalidIndex(format!(
                "frame0.zstd size {f0_file_len} != expected {expected_len}"
            )));
        }
        let offsets_start = (FRAME0_SIDECAR_V3_HEADER_LEN as u64) + (range.start as u64) * 8;
        let count = range.end - range.start;
        let off_raw =
            self.source
                .read_range(FRAME0_SIDECAR_DATA, offsets_start, (count + 1) * 8)?;
        let data_start = frame0_v3_data_offset(hdr.row_count).map_err(Error::InvalidIndex)?;
        let mut offsets = Vec::with_capacity(count + 1);
        for c in off_raw.chunks_exact(8) {
            let off = u64::from_le_bytes(c.try_into().unwrap());
            if off < data_start || off > f0_file_len {
                return Err(Error::InvalidIndex("BZF003 offset out of range".into()));
            }
            offsets.push(off);
        }
        if range.start == 0 && offsets[0] != data_start {
            return Err(Error::InvalidIndex(format!(
                "BZF003 f0_offsets[0] {} != data_start {data_start}",
                offsets[0]
            )));
        }
        for i in 0..count {
            let span = offsets[i + 1]
                .checked_sub(offsets[i])
                .ok_or_else(|| Error::InvalidIndex("BZF003 offsets not monotonic".into()))?;
            let expected_f0_len = u64::from(slot_index.entries[range.start + i].row.f0_len);
            if span != expected_f0_len {
                return Err(Error::InvalidIndex(format!(
                    "BZF003 frame {} len {span} != slot_offsets.bin f0_len {expected_f0_len}",
                    range.start + i
                )));
            }
        }
        Ok(Some(offsets))
    }

    /// Resolve `VOTE_PROGRAM_ID` epoch ID if it appears in `program_ids` (O(program_ids.len()),
    /// typically 1-4 lookups, so `v6_frame0_matches_filter_raw` matches Vote-Lane blocks even when
    /// `VOTE_PROGRAM_ID` is not in `main_program_lids`).
    fn resolve_v6_vote_program_epoch_id(&self, program_ids: &[u32]) -> Result<Option<u32>> {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(reg) = self.get_or_init_local_registry_mmap() {
            for &pid in program_ids {
                if pid > 0
                    && pid <= self.registry_entries
                    && reg.resolve_id(pid) == Some(&VOTE_PROGRAM_ID)
                {
                    return Ok(Some(pid));
                }
            }
            return Ok(None);
        }
        for &pid in program_ids {
            if pid > 0
                && pid <= self.registry_entries
                && self.resolve_pubkey(&CompactPubkey::Id(pid))? == VOTE_PROGRAM_ID
            {
                return Ok(Some(pid));
            }
        }
        Ok(None)
    }

    fn filter_bzf003_slice(
        &self,
        slot_index: &DefinitiveV3SlotIndex,
        base_row: usize,
        offsets: &[u64],
        filter: &V3Frame0BlockFilter,
    ) -> Result<Vec<usize>> {
        const BATCH_TARGET: usize = 4 * 1024 * 1024;
        let is_v4 = slot_index.header.is_v4();
        let norm_filter = is_v4.then(|| filter.clone().normalized());
        let vote_prog_eid = match &norm_filter {
            Some(nf) if !nf.any_program_ids.is_empty() => {
                self.resolve_v6_vote_program_epoch_id(&nf.any_program_ids)?
            }
            _ => None,
        };
        let count = offsets.len().saturating_sub(1);
        let mut matched = Vec::new();
        let mut batch_buf = Vec::new();
        let mut idx = 0usize;
        with_tls_decode_state(|state| -> Result<()> {
            let TlsDecodeState {
                decompressor,
                f0_buf,
                f0_header,
                f0_pubkey_scratch,
                ..
            } = &mut *state;
            while idx < count {
                let batch_start_off = offsets[idx];
                let mut end_idx = idx + 1;
                while end_idx < count
                    && (offsets[end_idx + 1] - batch_start_off) as usize <= BATCH_TARGET
                {
                    end_idx += 1;
                }
                let batch_len = (offsets[end_idx] - batch_start_off) as usize;
                self.source.read_range_into(
                    FRAME0_SIDECAR_DATA,
                    batch_start_off,
                    batch_len,
                    &mut batch_buf,
                )?;
                for local in idx..end_idx {
                    let row_number = base_row + local;
                    let entry = &slot_index.entries[row_number];
                    if entry.row.has_incomplete_metadata_for(&slot_index.header) {
                        matched.push(row_number);
                        continue;
                    }
                    let rel_start = (offsets[local] - batch_start_off) as usize;
                    let rel_end = (offsets[local + 1] - batch_start_off) as usize;
                    let f0_z = &batch_buf[rel_start..rel_end];
                    let f0_unc = zstd_frame_exact_content_size(
                        entry.slot,
                        0,
                        f0_z,
                        self.options.max_block_bytes,
                    )?;
                    TlsDecodeState::decompress_into_vec(
                        decompressor,
                        f0_buf,
                        entry.slot,
                        f0_z,
                        f0_unc,
                    )?;
                    let hit = if let Some(nf) = &norm_filter {
                        v6_frame0_matches_filter_raw(
                            f0_buf,
                            Some(entry.slot),
                            &nf.any_pubkey_ids,
                            &nf.any_program_ids,
                            &nf.any_mint_ids,
                            vote_prog_eid,
                            true,
                            true,
                            None,
                            None,
                        )
                        .map_err(|message| Error::DecodeBlock {
                            slot: entry.slot,
                            message,
                        })?
                        .matched
                    } else {
                        v3_frame0_matches_filter_raw_for_slot_with_scratch(
                            f0_buf,
                            Some(entry.slot),
                            filter,
                            f0_pubkey_scratch,
                            f0_header,
                        )
                        .map_err(|message| Error::DecodeBlock {
                            slot: entry.slot,
                            message,
                        })?
                    };
                    if hit {
                        matched.push(row_number);
                    }
                }
                idx = end_idx;
            }
            Ok(())
        })?;
        Ok(matched)
    }

    fn filter_inline_v3_range(
        &self,
        range: Range<usize>,
        filter: &V3Frame0BlockFilter,
    ) -> Result<Vec<usize>> {
        let mut matched = Vec::new();
        if let Some(slot_index) = &self.slot_offsets_v3 {
            let is_v4 = slot_index.header.is_v4();
            let norm_filter = is_v4.then(|| filter.clone().normalized());
            let vote_prog_eid = match &norm_filter {
                Some(nf) if !nf.any_program_ids.is_empty() => {
                    self.resolve_v6_vote_program_epoch_id(&nf.any_program_ids)?
                }
                _ => None,
            };
            with_tls_decode_state(|state| -> Result<()> {
                let TlsDecodeState {
                    decompressor,
                    compressed_buf,
                    f0_buf,
                    f0_header,
                    f0_pubkey_scratch,
                    ..
                } = &mut *state;
                for row_number in range {
                    let entry = &slot_index.entries[row_number];
                    if entry.row.has_incomplete_metadata_for(&slot_index.header) {
                        matched.push(row_number);
                        continue;
                    }
                    let f0_len = entry.row.f0_len as usize;
                    let obj = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
                    self.source.read_range_into(
                        &obj,
                        entry.row.byte_offset(&slot_index.header),
                        f0_len,
                        compressed_buf,
                    )?;
                    let f0_unc = zstd_frame_exact_content_size(
                        entry.slot,
                        0,
                        compressed_buf,
                        self.options.max_block_bytes,
                    )?;
                    TlsDecodeState::decompress_into_vec(
                        decompressor,
                        f0_buf,
                        entry.slot,
                        compressed_buf,
                        f0_unc,
                    )?;
                    let hit = if let Some(nf) = &norm_filter {
                        v6_frame0_matches_filter_raw(
                            f0_buf,
                            Some(entry.slot),
                            &nf.any_pubkey_ids,
                            &nf.any_program_ids,
                            &nf.any_mint_ids,
                            vote_prog_eid,
                            true,
                            true,
                            None,
                            None,
                        )
                        .map_err(|message| Error::DecodeBlock {
                            slot: entry.slot,
                            message,
                        })?
                        .matched
                    } else {
                        v3_frame0_matches_filter_raw_for_slot_with_scratch(
                            f0_buf,
                            Some(entry.slot),
                            filter,
                            f0_pubkey_scratch,
                            f0_header,
                        )
                        .map_err(|message| Error::DecodeBlock {
                            slot: entry.slot,
                            message,
                        })?
                    };
                    if hit {
                        matched.push(row_number);
                    }
                }
                Ok(())
            })?;
            return Ok(matched);
        }
        for row_number in range {
            if let Some(f0) = self.read_v3_frame0(row_number)? {
                if filter.matches(&f0) {
                    matched.push(row_number);
                }
            } else {
                matched.push(row_number);
            }
        }
        Ok(matched)
    }

    pub fn filter_matching_v3_rows(
        &self,
        range: Range<usize>,
        filter: &V3Frame0BlockFilter,
    ) -> Result<Vec<usize>> {
        let row_count = self.index.rows.len();
        if range.start > range.end || range.end > row_count {
            return Err(Error::InvalidIndex(format!(
                "block row range {}..{} is outside 0..{row_count}",
                range.start, range.end
            )));
        }
        if range.is_empty() {
            return Ok(Vec::new());
        }
        if filter.impossible {
            if let Some(slot_index) = &self.slot_offsets_v3 {
                let incomplete: Vec<usize> = range
                    .filter(|&row| {
                        slot_index.entries[row]
                            .row
                            .has_incomplete_metadata_for(&slot_index.header)
                    })
                    .collect();
                return Ok(incomplete);
            }
            return Ok(Vec::new());
        }
        if !filter.is_active() || !self.is_compact_hot_payload() {
            return Ok(range.collect());
        }
        if let Some(slot_index) = &self.slot_offsets_v3
            && let Some(offsets) = self.try_load_bzf003_offsets(range.clone())?
        {
            return self.filter_bzf003_slice(slot_index, range.start, &offsets, filter);
        }
        self.filter_inline_v3_range(range, filter)
    }

    /// Parallel version of [`Self::filter_matching_v3_rows`]: parses `BZF003` `frame0.zstd`
    /// offsets ONCE on the caller thread, fans out sequential 4 MiB chunk reads across `workers`
    /// threads using zero-allocation raw Frame 0 filtering, and returns matching row indices in
    /// strict ascending order.
    pub fn filter_matching_v3_rows_parallel(
        &self,
        range: Range<usize>,
        filter: &V3Frame0BlockFilter,
        workers: usize,
    ) -> Result<Vec<usize>> {
        let row_count = self.index.rows.len();
        if range.start > range.end || range.end > row_count {
            return Err(Error::InvalidIndex(format!(
                "block row range {}..{} is outside 0..{row_count}",
                range.start, range.end
            )));
        }
        if range.is_empty() {
            return Ok(Vec::new());
        }
        if filter.impossible {
            if let Some(slot_index) = &self.slot_offsets_v3 {
                let incomplete: Vec<usize> = range
                    .filter(|&row| {
                        slot_index.entries[row]
                            .row
                            .has_incomplete_metadata_for(&slot_index.header)
                    })
                    .collect();
                return Ok(incomplete);
            }
            return Ok(Vec::new());
        }
        if !filter.is_active() || !self.is_compact_hot_payload() {
            return Ok(range.collect());
        }
        let workers = workers.min(range.len()).min(64);
        if workers <= 1 {
            return self.filter_matching_v3_rows(range, filter);
        }
        // Parse BZF003 header + offsets ONCE on the parent thread, partition into byte-balanced
        // ~2 MiB sequential batches, and dynamically work-steal across `workers` threads!
        // Dynamic stealing eliminates stragglers from dense Solana slots AND keeps hybrid
        // P-core + E-core CPUs 100% utilized until the final batch.
        if let Some(slot_index) = &self.slot_offsets_v3
            && let Some(offsets) = self.try_load_bzf003_offsets(range.clone())?
        {
            const STEAL_BATCH_BYTES: usize = 2 * 1024 * 1024;
            let is_v4 = slot_index.header.is_v4();
            let norm_filter = is_v4.then(|| filter.clone().normalized());
            let vote_prog_eid = match &norm_filter {
                Some(nf) if !nf.any_program_ids.is_empty() => {
                    self.resolve_v6_vote_program_epoch_id(&nf.any_program_ids)?
                }
                _ => None,
            };
            let count = range.len();
            let mut batches: Vec<(usize, usize)> = Vec::new();
            let mut cur = 0usize;
            while cur < count {
                let start_off = offsets[cur];
                let mut end = cur + 1;
                while end < count && (offsets[end + 1] - start_off) as usize <= STEAL_BATCH_BYTES {
                    end += 1;
                }
                batches.push((cur, end));
                cur = end;
            }
            let active_workers = workers.min(batches.len());
            if active_workers <= 1 {
                return self.filter_bzf003_slice(slot_index, range.start, &offsets, filter);
            }
            let next_batch = AtomicUsize::new(0);
            let mut batch_results: Vec<Option<Result<Vec<usize>>>> =
                (0..batches.len()).map(|_| None).collect();
            let results_mutex = Mutex::new(&mut batch_results);
            let norm_filter_ref = norm_filter.as_ref();
            thread::scope(|scope| {
                let mut handles = Vec::with_capacity(active_workers);
                for _ in 0..active_workers {
                    let next_batch = &next_batch;
                    let batches = &batches;
                    let offsets = &offsets;
                    let results_mutex = &results_mutex;
                    handles.push(scope.spawn(move || {
                        let mut batch_buf = Vec::new();
                        with_tls_decode_state(|state| {
                            let TlsDecodeState {
                                decompressor,
                                f0_buf,
                                f0_header,
                                f0_pubkey_scratch,
                                ..
                            } = &mut *state;
                            loop {
                                let bi = next_batch.fetch_add(1, Ordering::Relaxed);
                                let Some(&(local_start, local_end)) = batches.get(bi) else {
                                    break;
                                };
                                let res = (|| -> Result<Vec<usize>> {
                                    let batch_start_off = offsets[local_start];
                                    let batch_len = (offsets[local_end] - batch_start_off) as usize;
                                    self.source.read_range_into(
                                        FRAME0_SIDECAR_DATA,
                                        batch_start_off,
                                        batch_len,
                                        &mut batch_buf,
                                    )?;
                                    let mut local_matched = Vec::new();
                                    for local in local_start..local_end {
                                        let row_number = range.start + local;
                                        let entry = &slot_index.entries[row_number];
                                        if entry.row.has_incomplete_metadata_for(&slot_index.header)
                                        {
                                            local_matched.push(row_number);
                                            continue;
                                        }
                                        let rel_start = (offsets[local] - batch_start_off) as usize;
                                        let rel_end =
                                            (offsets[local + 1] - batch_start_off) as usize;
                                        let f0_z = &batch_buf[rel_start..rel_end];
                                        let f0_unc = zstd_frame_exact_content_size(
                                            entry.slot,
                                            0,
                                            f0_z,
                                            self.options.max_block_bytes,
                                        )?;
                                        TlsDecodeState::decompress_into_vec(
                                            decompressor,
                                            f0_buf,
                                            entry.slot,
                                            f0_z,
                                            f0_unc,
                                        )?;
                                        let hit =
                                            if let Some(nf) = norm_filter_ref {
                                                v6_frame0_matches_filter_raw(
                                                    f0_buf,
                                                    Some(entry.slot),
                                                    &nf.any_pubkey_ids,
                                                    &nf.any_program_ids,
                                                    &nf.any_mint_ids,
                                                    vote_prog_eid,
                                                    true,
                                                    true,
                                                    None,
                                                    None,
                                                )
                                                .map_err(|message| Error::DecodeBlock {
                                                    slot: entry.slot,
                                                    message,
                                                })?
                                                .matched
                                            } else {
                                                v3_frame0_matches_filter_raw_for_slot_with_scratch(
                                                    f0_buf,
                                                    Some(entry.slot),
                                                    filter,
                                                    f0_pubkey_scratch,
                                                    f0_header,
                                                )
                                                .map_err(|message| Error::DecodeBlock {
                                                    slot: entry.slot,
                                                    message,
                                                })?
                                            };
                                        if hit {
                                            local_matched.push(row_number);
                                        }
                                    }
                                    Ok(local_matched)
                                })();
                                results_mutex.lock().unwrap()[bi] = Some(res);
                            }
                        });
                    }));
                }
                for h in handles {
                    h.join().expect("frame0 filter worker panicked");
                }
            });
            let mut matched = Vec::new();
            for part in batch_results {
                matched.extend(part.expect("every batch completed")?);
            }
            return Ok(matched);
        }
        let chunk_len = range.len().div_ceil(workers);
        let mut results: Vec<Result<Vec<usize>>> = Vec::with_capacity(workers);
        thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            let mut cur = range.start;
            while cur < range.end {
                let end = (cur + chunk_len).min(range.end);
                handles.push(scope.spawn(move || self.filter_inline_v3_range(cur..end, filter)));
                cur = end;
            }
            for h in handles {
                results.push(h.join().unwrap_or_else(|_| {
                    Err(Error::InvalidIndex("frame0 filter worker panicked".into()))
                }));
            }
        });
        let mut matched = Vec::new();
        for part in results {
            matched.extend(part?);
        }
        Ok(matched)
    }

    /// Frame-0-accelerated pubkey scan over `range`: skips non-matching V3 blocks at Frame 0.
    pub fn scan_matching_range(
        &self,
        range: Range<usize>,
        filter: &CompiledPubkeyFilter,
    ) -> Result<Vec<ScannedBlock>> {
        self.ensure_filter_binding(filter)?;
        let f0_filter = filter.to_v3_frame0_filter(self.is_definitive_v3());
        let rows = self.filter_matching_v3_rows(range, &f0_filter)?;
        let mut out = Vec::with_capacity(rows.len());
        for row_number in rows {
            let decoded = self.read_block(row_number)?;
            out.push(self.scan_decoded_block(filter, decoded)?);
        }
        Ok(out)
    }

    /// Frame-0-accelerated pubkey scan across the entire archive.
    pub fn scan_matching(&self, filter: &CompiledPubkeyFilter) -> Result<Vec<ScannedBlock>> {
        self.scan_matching_range(0..self.index.rows.len(), filter)
    }

    fn prepare_compressed_frames<'a>(
        &self,
        row: &ArchiveV2HotBlockIndexRow,
        compressed: &'a [u8],
    ) -> Result<(&'a [u8], usize, Option<[u32; 3]>, Option<u32>)> {
        if let Some(slot_index) = &self.slot_offsets_v3 {
            let entry = slot_index
                .entries
                .get(row.block_id as usize)
                .ok_or_else(|| {
                    Error::InvalidIndex(format!(
                        "Definitive V3 block_id {} out of bounds",
                        row.block_id
                    ))
                })?;
            let frames_len = entry.row.frames_len().map_err(Error::InvalidIndex)? as usize;
            let expected_sig_bytes = entry.row.signature_bytes() as usize;
            if compressed.len() != frames_len && compressed.len() != row.compressed_len as usize {
                return Err(Error::InvalidBlock {
                    slot: row.slot,
                    message: format!(
                        "compressed block slice is {} bytes, expected frames_len={frames_len} or compressed_len={}",
                        compressed.len(),
                        row.compressed_len
                    ),
                });
            }
            if compressed.len() == row.compressed_len as usize
                && (frames_len > compressed.len()
                    || compressed.len() - frames_len != expected_sig_bytes)
            {
                return Err(Error::InvalidBlock {
                    slot: row.slot,
                    message: format!(
                        "Definitive V3 block frames_len={frames_len} + sig_bytes={expected_sig_bytes} != compressed_len={}",
                        compressed.len()
                    ),
                });
            }
            let frames_compressed = &compressed[..frames_len];
            let declared_lens = [
                entry.row.f0_len as usize,
                entry.row.f1_len as usize,
                entry.row.f2_len as usize,
                entry.row.f3_len as usize,
            ];
            let is_v5_epoch = slot_index.header.frame0_v5();
            let mut offset = 0usize;
            let mut total_uncompressed = 0usize;
            let mut measured_f1a_zlen = None;
            for (frame_idx, &declared_len) in declared_lens.iter().enumerate() {
                let rem = frames_compressed
                    .get(offset..)
                    .ok_or_else(|| Error::InvalidBlock {
                        slot: row.slot,
                        message: format!("truncated Definitive V3 frame {frame_idx}"),
                    })?;
                let frame_uncompressed = if frame_idx == 1 && is_v5_epoch {
                    let f1_slice = rem.get(..declared_len).ok_or_else(|| Error::InvalidBlock {
                        slot: row.slot,
                        message: format!(
                            "truncated Definitive V3 v5 Frame 1 (need {declared_len}, have {})",
                            rem.len()
                        ),
                    })?;
                    let (unc, f1a_zlen) = zstd_v3_frame1_exact_content_size(
                        row.slot,
                        f1_slice,
                        true,
                        None,
                        self.options.max_block_bytes,
                    )?;
                    measured_f1a_zlen = f1a_zlen;
                    unc
                } else {
                    let actual_len =
                        zstd::zstd_safe::find_frame_compressed_size(rem).map_err(|code| {
                            Error::DecodeBlock {
                                slot: row.slot,
                                message: format!(
                                    "invalid Definitive V3 zstd frame {frame_idx}: {}",
                                    zstd::zstd_safe::get_error_name(code)
                                ),
                            }
                        })?;
                    if actual_len != declared_len {
                        return Err(Error::InvalidBlock {
                            slot: row.slot,
                            message: format!(
                                "Definitive V3 zstd frame {frame_idx} length {actual_len} != slot_offsets length {declared_len}"
                            ),
                        });
                    }
                    zstd_frame_exact_content_size(
                        row.slot,
                        frame_idx,
                        &rem[..actual_len],
                        self.options.max_block_bytes,
                    )?
                };
                total_uncompressed = total_uncompressed
                    .checked_add(frame_uncompressed)
                    .filter(|&sum| sum <= self.options.max_block_bytes)
                    .ok_or_else(|| Error::InvalidBlock {
                        slot: row.slot,
                        message: format!(
                            "Definitive V3 block uncompressed size exceeds max_block_bytes ({})",
                            self.options.max_block_bytes
                        ),
                    })?;
                offset += declared_len;
            }
            if offset != frames_len {
                return Err(Error::InvalidBlock {
                    slot: row.slot,
                    message: format!(
                        "Definitive V3 4 frames consumed {offset} bytes, expected {frames_len}"
                    ),
                });
            }
            return Ok((
                frames_compressed,
                total_uncompressed,
                Some(entry.row.slot_stored_lens()),
                measured_f1a_zlen,
            ));
        }
        let expected_slot_lens =
            validate_exact_zstd_frame(row, compressed, self.is_compact_hot_payload())?;
        Ok((
            compressed,
            row.uncompressed_len as usize,
            expected_slot_lens,
            None,
        ))
    }

    fn decode_compressed_block(
        &self,
        mut row: ArchiveV2HotBlockIndexRow,
        compressed: &[u8],
    ) -> Result<DecodedBlock> {
        if let Some(slot_index) = &self.slot_offsets_v3
            && slot_index.header.is_v4()
        {
            let entry = slot_index
                .entries
                .get(row.block_id as usize)
                .ok_or_else(|| {
                    Error::InvalidIndex(format!(
                        "Definitive V3 block_id {} out of bounds",
                        row.block_id
                    ))
                })?;
            let (block, effective_sigs, total_unc) = self.decode_v6_span_slice_with_tls(
                slot_index, entry, compressed, true, true, true, false, None,
            )?;
            row.tx_count = block.tx_count;
            row.signature_count = effective_sigs;
            row.uncompressed_len = u32::try_from(total_unc)
                .map_err(|_| Error::Overflow("BZV3 v6 uncompressed_len"))?;
            validate_decoded_block(&row, &block, self.format_version, self.meta_flags)?;
            return Ok(DecodedBlock {
                index_row: row,
                block,
            });
        }
        let (frames_compressed, expected_length, expected_slot_lens, expected_f1a_zlen) =
            self.prepare_compressed_frames(&row, compressed)?;
        with_tls_decode_state(|state| {
            if state.decompressor.is_none() {
                state.decompressor =
                    Some(
                        zstd::bulk::Decompressor::new().map_err(|error| Error::DecodeBlock {
                            slot: row.slot,
                            message: format!("create zstd decompressor: {error}"),
                        })?,
                    );
            }
            let TlsDecodeState {
                decompressor,
                buf,
                v3_scratch,
                ..
            } = state;
            buf.clear();
            if buf.capacity() < expected_length {
                buf.reserve_exact(expected_length);
            }
            let written = decompressor
                .as_mut()
                .expect("initialized above")
                .decompress_to_buffer(frames_compressed, buf)
                .map_err(|error| Error::DecodeBlock {
                    slot: row.slot,
                    message: format!("zstd frame: {error}"),
                })?;
            if written != buf.len() {
                return Err(Error::DecodeBlock {
                    slot: row.slot,
                    message: format!("zstd reported {written} output bytes, got {}", buf.len()),
                });
            }
            self.decode_uncompressed_block_with_v3_scratch(
                row,
                buf,
                expected_length,
                expected_slot_lens,
                expected_f1a_zlen,
                v3_scratch,
            )
        })
    }

    fn decode_compressed_block_reusing(
        &self,
        mut row: ArchiveV2HotBlockIndexRow,
        compressed: &[u8],
        decompressor: &mut zstd::bulk::Decompressor<'static>,
        decompressed: &mut Vec<u8>,
        v3_scratch: &mut V3DecodeScratch,
    ) -> Result<DecodedBlock> {
        if let Some(slot_index) = &self.slot_offsets_v3
            && slot_index.header.is_v4()
        {
            let entry = slot_index
                .entries
                .get(row.block_id as usize)
                .ok_or_else(|| {
                    Error::InvalidIndex(format!(
                        "Definitive V3 block_id {} out of bounds",
                        row.block_id
                    ))
                })?;
            let (block, effective_sigs, total_unc) = self.decode_v6_span_slice_with_tls(
                slot_index, entry, compressed, true, true, true, false, None,
            )?;
            row.tx_count = block.tx_count;
            row.signature_count = effective_sigs;
            row.uncompressed_len = u32::try_from(total_unc)
                .map_err(|_| Error::Overflow("BZV3 v6 uncompressed_len"))?;
            validate_decoded_block(&row, &block, self.format_version, self.meta_flags)?;
            return Ok(DecodedBlock {
                index_row: row,
                block,
            });
        }
        let (frames_compressed, expected_length, expected_slot_lens, expected_f1a_zlen) =
            self.prepare_compressed_frames(&row, compressed)?;
        decompressed.clear();
        if decompressed.capacity() < expected_length {
            // `reserve_exact` is relative to the current length, which is zero
            // after `clear`, not relative to the retained capacity.
            decompressed.reserve_exact(expected_length);
        }
        let written = decompressor
            .decompress_to_buffer(frames_compressed, decompressed)
            .map_err(|error| Error::DecodeBlock {
                slot: row.slot,
                message: format!("zstd frame: {error}"),
            })?;
        if written != decompressed.len() {
            return Err(Error::DecodeBlock {
                slot: row.slot,
                message: format!(
                    "zstd reported {written} output bytes but exposed {}",
                    decompressed.len()
                ),
            });
        }
        self.decode_uncompressed_block_with_v3_scratch(
            row,
            decompressed,
            expected_length,
            expected_slot_lens,
            expected_f1a_zlen,
            v3_scratch,
        )
    }

    fn decode_compressed_block_borrowed_reusing<'a>(
        &self,
        mut row: ArchiveV2HotBlockIndexRow,
        compressed: &'a [u8],
        decompressor: &mut zstd::bulk::Decompressor<'static>,
        decompressed: &'a mut Vec<u8>,
        v3_scratch: &mut V3DecodeScratch,
        discard_rewards: bool,
    ) -> Result<BorrowedDecodedBlock<'a>> {
        if let Some(slot_index) = &self.slot_offsets_v3
            && slot_index.header.is_v4()
        {
            let entry = slot_index
                .entries
                .get(row.block_id as usize)
                .ok_or_else(|| {
                    Error::InvalidIndex(format!(
                        "Definitive V3 block_id {} out of bounds",
                        row.block_id
                    ))
                })?;
            let has_vote = entry.row.has_vote_lane_v4();
            let (block, effective_sigs, total_unc) = if has_vote {
                self.decode_v6_span_slice_with_tls(
                    slot_index,
                    entry,
                    compressed,
                    true,
                    true,
                    true,
                    discard_rewards,
                    Some(&mut *decompressed),
                )?
            } else {
                self.decode_v6_span_slice_with_tls(
                    slot_index,
                    entry,
                    compressed,
                    true,
                    true,
                    true,
                    discard_rewards,
                    None,
                )?
            };
            let inline_signatures = if has_vote {
                Some(decompressed.as_slice())
            } else {
                let frames_len = entry.row.frames_len().map_err(Error::InvalidIndex)? as usize;
                let main_end = entry
                    .row
                    .main_end_for(&slot_index.header)
                    .map_err(Error::InvalidIndex)? as usize;
                compressed.get(frames_len..main_end)
            };
            row.tx_count = block.tx_count;
            row.signature_count = effective_sigs;
            row.uncompressed_len = u32::try_from(total_unc)
                .map_err(|_| Error::Overflow("BZV3 v6 uncompressed_len"))?;
            let payload = BorrowedDecodedBlockPayload::CompactV3(block);
            validate_borrowed_decoded_block(&row, &payload, self.format_version, self.meta_flags)?;
            return Ok(BorrowedDecodedBlock {
                index_row: row,
                block: payload,
                inline_signatures,
            });
        }
        let (frames_compressed, expected_length, expected_slot_lens, expected_f1a_zlen) =
            self.prepare_compressed_frames(&row, compressed)?;
        let inline_signatures = self
            .slot_offsets_v3
            .as_ref()
            .map(|_| &compressed[frames_compressed.len()..]);
        decompressed.clear();
        if decompressed.capacity() < expected_length {
            decompressed.reserve_exact(expected_length);
        }
        let written = decompressor
            .decompress_to_buffer(frames_compressed, &mut *decompressed)
            .map_err(|error| Error::DecodeBlock {
                slot: row.slot,
                message: format!("zstd frame: {error}"),
            })?;
        if written != decompressed.len() {
            return Err(Error::DecodeBlock {
                slot: row.slot,
                message: format!(
                    "zstd reported {written} output bytes but exposed {}",
                    decompressed.len()
                ),
            });
        }
        let mut decoded = self.decode_uncompressed_block_borrowed_with_v3_scratch(
            row,
            decompressed,
            expected_length,
            expected_slot_lens,
            expected_f1a_zlen,
            v3_scratch,
            discard_rewards,
        )?;
        decoded.inline_signatures = inline_signatures;
        Ok(decoded)
    }

    #[cfg(test)]
    fn decode_uncompressed_block(
        &self,
        row: ArchiveV2HotBlockIndexRow,
        bytes: &[u8],
    ) -> Result<DecodedBlock> {
        let mut scratch = V3DecodeScratch::default();
        self.decode_uncompressed_block_with_v3_scratch(
            row,
            bytes,
            row.uncompressed_len as usize,
            None,
            None,
            &mut scratch,
        )
    }

    #[cfg(test)]
    fn decode_uncompressed_block_borrowed<'a>(
        &self,
        row: ArchiveV2HotBlockIndexRow,
        bytes: &'a [u8],
        discard_rewards: bool,
    ) -> Result<BorrowedDecodedBlock<'a>> {
        let mut scratch = V3DecodeScratch::default();
        self.decode_uncompressed_block_borrowed_with_v3_scratch(
            row,
            bytes,
            row.uncompressed_len as usize,
            None,
            None,
            &mut scratch,
            discard_rewards,
        )
    }

    fn decode_uncompressed_block_with_v3_scratch(
        &self,
        mut row: ArchiveV2HotBlockIndexRow,
        bytes: &[u8],
        expected_length: usize,
        expected_slot_lens: Option<[u32; 3]>,
        expected_f1a_zlen: Option<u32>,
        v3_scratch: &mut V3DecodeScratch,
    ) -> Result<DecodedBlock> {
        if bytes.len() != expected_length {
            return Err(Error::InvalidBlock {
                slot: row.slot,
                message: format!(
                    "zstd output is {} bytes, expected {}",
                    bytes.len(),
                    expected_length
                ),
            });
        }
        let block = if let Some(slot_index) = &self.slot_offsets_v3 {
            let entry = slot_index
                .entries
                .get(row.block_id as usize)
                .ok_or_else(|| {
                    Error::InvalidIndex(format!(
                        "Definitive V3 block_id {} out of bounds",
                        row.block_id
                    ))
                })?;
            let ctx = entry
                .row
                .to_frame0_context(&slot_index.header, entry.slot, entry.parent_slot)
                .map_err(Error::InvalidIndex)?;
            let (frame0, block) = self.decode_v3_concat_for_reader(
                row.slot,
                bytes,
                Some(ctx),
                true,
                true,
                v3_scratch,
            )?;
            if let Some(expected_lens) = expected_slot_lens
                && frame0.slot_stored_lens != expected_lens
            {
                return Err(Error::InvalidBlock {
                    slot: row.slot,
                    message: format!(
                        "V3 Frame 0 slot_stored_lens {:?} != compressed frame lengths {:?}",
                        frame0.slot_stored_lens, expected_lens
                    ),
                });
            }
            if let Some(actual_f1a) = expected_f1a_zlen
                && frame0.is_v5()
                && frame0.frame1a_compressed_len != actual_f1a
            {
                return Err(Error::InvalidBlock {
                    slot: row.slot,
                    message: format!(
                        "Definitive V3 v5 F1a zstd length {actual_f1a} != Frame 0 frame1a_compressed_len {}",
                        frame0.frame1a_compressed_len
                    ),
                });
            }
            row.tx_count = block.tx_count;
            row.uncompressed_len = u32::try_from(bytes.len())
                .map_err(|_| Error::Overflow("Definitive V3 uncompressed_len"))?;
            block
        } else if self.is_compact_hot_payload() {
            let (frame0, block) = decode_v3_concat_uncompressed_with_scratch(
                bytes, true, true, v3_scratch,
            )
            .map_err(|message| Error::DecodeBlock {
                slot: row.slot,
                message,
            })?;
            if let Some(expected_lens) = expected_slot_lens
                && frame0.slot_stored_lens != expected_lens
            {
                return Err(Error::InvalidBlock {
                    slot: row.slot,
                    message: format!(
                        "V3 Frame 0 slot_stored_lens {:?} != compressed frame lengths {:?}",
                        frame0.slot_stored_lens, expected_lens
                    ),
                });
            }
            block
        } else if self.is_canonical_v3() {
            deserialize_archive_v3_hot_block_blob(bytes).map_err(|error| Error::DecodeBlock {
                slot: row.slot,
                message: error.to_string(),
            })?
        } else {
            deserialize_archive_v2_hot_block_blob(bytes).map_err(|error| Error::DecodeBlock {
                slot: row.slot,
                message: error.to_string(),
            })?
        };
        validate_decoded_block(&row, &block, self.format_version, self.meta_flags)?;
        Ok(DecodedBlock {
            index_row: row,
            block,
        })
    }

    fn decode_uncompressed_block_borrowed_with_v3_scratch<'a>(
        &self,
        mut row: ArchiveV2HotBlockIndexRow,
        bytes: &'a [u8],
        expected_length: usize,
        expected_slot_lens: Option<[u32; 3]>,
        expected_f1a_zlen: Option<u32>,
        v3_scratch: &mut V3DecodeScratch,
        discard_rewards: bool,
    ) -> Result<BorrowedDecodedBlock<'a>> {
        if bytes.len() != expected_length {
            return Err(Error::InvalidBlock {
                slot: row.slot,
                message: format!(
                    "zstd output is {} bytes, expected {}",
                    bytes.len(),
                    expected_length
                ),
            });
        }
        let block = if let Some(slot_index) = &self.slot_offsets_v3 {
            let entry = slot_index
                .entries
                .get(row.block_id as usize)
                .ok_or_else(|| {
                    Error::InvalidIndex(format!(
                        "Definitive V3 block_id {} out of bounds",
                        row.block_id
                    ))
                })?;
            let ctx = entry
                .row
                .to_frame0_context(&slot_index.header, entry.slot, entry.parent_slot)
                .map_err(Error::InvalidIndex)?;
            let (frame0, mut block) = self.decode_v3_concat_for_reader(
                row.slot,
                bytes,
                Some(ctx),
                true,
                true,
                v3_scratch,
            )?;
            if let Some(expected_lens) = expected_slot_lens
                && frame0.slot_stored_lens != expected_lens
            {
                return Err(Error::InvalidBlock {
                    slot: row.slot,
                    message: format!(
                        "V3 Frame 0 slot_stored_lens {:?} != compressed frame lengths {:?}",
                        frame0.slot_stored_lens, expected_lens
                    ),
                });
            }
            if let Some(actual_f1a) = expected_f1a_zlen
                && frame0.is_v5()
                && frame0.frame1a_compressed_len != actual_f1a
            {
                return Err(Error::InvalidBlock {
                    slot: row.slot,
                    message: format!(
                        "Definitive V3 v5 F1a zstd length {actual_f1a} != Frame 0 frame1a_compressed_len {}",
                        frame0.frame1a_compressed_len
                    ),
                });
            }
            if discard_rewards {
                block.header.rewards = None;
            }
            row.tx_count = block.tx_count;
            row.uncompressed_len = u32::try_from(bytes.len())
                .map_err(|_| Error::Overflow("Definitive V3 uncompressed_len"))?;
            BorrowedDecodedBlockPayload::CompactV3(block)
        } else if self.is_compact_hot_payload() {
            let (frame0, mut block) = decode_v3_concat_uncompressed_with_scratch(
                bytes, true, true, v3_scratch,
            )
            .map_err(|message| Error::DecodeBlock {
                slot: row.slot,
                message,
            })?;
            if let Some(expected_lens) = expected_slot_lens
                && frame0.slot_stored_lens != expected_lens
            {
                return Err(Error::InvalidBlock {
                    slot: row.slot,
                    message: format!(
                        "V3 Frame 0 slot_stored_lens {:?} != compressed frame lengths {:?}",
                        frame0.slot_stored_lens, expected_lens
                    ),
                });
            }
            if let Some(actual_f1a) = expected_f1a_zlen
                && frame0.is_v5()
                && frame0.frame1a_compressed_len != actual_f1a
            {
                return Err(Error::InvalidBlock {
                    slot: row.slot,
                    message: format!(
                        "Definitive V3 v5 F1a zstd length {actual_f1a} != Frame 0 frame1a_compressed_len {}",
                        frame0.frame1a_compressed_len
                    ),
                });
            }
            if discard_rewards {
                block.header.rewards = None;
            }
            BorrowedDecodedBlockPayload::CompactV3(block)
        } else if self.is_canonical_v3() {
            if discard_rewards {
                deserialize_archive_v3_hot_block_blob_borrowed_without_rewards(bytes)
                    .map(BorrowedDecodedBlockPayload::CurrentWithoutRewards)
            } else {
                deserialize_archive_v3_hot_block_blob_borrowed(bytes)
                    .map(BorrowedDecodedBlockPayload::Current)
            }
            .map_err(|error| Error::DecodeBlock {
                slot: row.slot,
                message: error.to_string(),
            })?
        } else {
            let current = if discard_rewards {
                deserialize_archive_v2_hot_block_blob_borrowed_current_without_rewards(bytes)
                    .map(BorrowedDecodedBlockPayload::CurrentWithoutRewards)
            } else {
                deserialize_archive_v2_hot_block_blob_borrowed_current(bytes)
                    .map(BorrowedDecodedBlockPayload::Current)
            };
            match current {
                Ok(block) => block,
                Err(_) => BorrowedDecodedBlockPayload::OwnedFallback(
                    deserialize_archive_v2_hot_block_blob(bytes).map_err(|error| {
                        Error::DecodeBlock {
                            slot: row.slot,
                            message: error.to_string(),
                        }
                    })?,
                ),
            }
        };
        validate_borrowed_decoded_block(&row, &block, self.format_version, self.meta_flags)?;
        Ok(BorrowedDecodedBlock {
            index_row: row,
            block,
            inline_signatures: None,
        })
    }

    pub fn scan_decoded_block(
        &self,
        filter: &CompiledPubkeyFilter,
        decoded: DecodedBlock,
    ) -> Result<ScannedBlock> {
        self.scan_decoded_block_inner(filter, &decoded, false)
    }

    /// Return matches and indeterminate rows in original transaction order.
    /// A validated compact-key miss does not need an owned message or metadata.
    /// All other rows use the same decoder and outcome rules as `scan_decoded_block`.
    pub fn scan_matching_decoded_block(
        &self,
        filter: &CompiledPubkeyFilter,
        decoded: &DecodedBlock,
    ) -> Result<ScannedBlock> {
        self.scan_decoded_block_inner(filter, decoded, true)
    }

    /// [`Self::scan_matching_decoded_block`] for a block lent by a
    /// [`BorrowedBlockStream`], by [`Self::read_borrowed_block_reusing`] or to
    /// the `project` callback of [`Self::process_borrowed_blocks_parallel_ordered`].
    ///
    /// The result is equal to the result for the owned [`DecodedBlock`] of the
    /// same row, errors included. The scan reads the transaction rows and the
    /// byte lanes in the lent decompression buffer, so the caller does not
    /// copy the message and metadata lanes of each block. Matched and
    /// indeterminate transactions still get an owned message and metadata.
    pub fn scan_matching_borrowed_block(
        &self,
        filter: &CompiledPubkeyFilter,
        decoded: &BorrowedDecodedBlock<'_>,
    ) -> Result<ScannedBlock> {
        self.scan_block_rows(
            filter,
            &decoded.index_row,
            decoded.header(),
            decoded.tx_rows(),
            BlockLanes {
                message_bytes: decoded.message_bytes(),
                metadata_bytes: decoded.metadata_bytes(),
            },
            true,
        )
    }

    fn scan_decoded_block_inner(
        &self,
        filter: &CompiledPubkeyFilter,
        decoded: &DecodedBlock,
        matching_only: bool,
    ) -> Result<ScannedBlock> {
        let DecodedBlock { index_row, block } = decoded;
        self.scan_block_rows(
            filter,
            index_row,
            &block.header,
            block.tx_rows.iter().copied(),
            BlockLanes::of(block),
            matching_only,
        )
    }

    /// Scan one block for the owned and the borrowed forms. Both forms give
    /// the same rows and the same byte lanes, so they give the same result.
    fn scan_block_rows(
        &self,
        filter: &CompiledPubkeyFilter,
        index_row: &ArchiveV2HotBlockIndexRow,
        header: &ArchiveV2HotBlockHeader,
        rows: impl ExactSizeIterator<Item = ArchiveV2HotTxRow>,
        lanes: BlockLanes<'_>,
        matching_only: bool,
    ) -> Result<ScannedBlock> {
        self.ensure_filter_binding(filter)?;
        let schemas = SelectedCompactV2Schemas {
            message: self.message_schema,
            metadata: self.metadata_schema,
        };
        let projectors = matching_only.then(|| {
            (
                crate::CompactV2MessageProjector::new(schemas.message, self.registry_entries),
                crate::CompactV2MetadataProjector::new(schemas.metadata, self.registry_entries),
            )
        });
        let is_v6 = self.is_v6_definitive();
        let mut first_signature_ordinal = index_row.first_signature_ordinal;
        let mut local_sig_idx = 0u64;
        let mut transactions = if matching_only {
            Vec::new()
        } else {
            Vec::with_capacity(rows.len())
        };
        for row in rows {
            let sig_ord = if is_v6 {
                V6_PACKED_SIG_ORDINAL_BIT | (u64::from(index_row.block_id) << 24) | local_sig_idx
            } else {
                first_signature_ordinal
            };
            let signatures = SignatureReference {
                reader_id: self.reader_id,
                first_ordinal: sig_ord,
                count: row.signature_count,
            };
            local_sig_idx = local_sig_idx
                .checked_add(u64::from(row.signature_count))
                .ok_or(Error::Overflow("transaction local signature index"))?;
            first_signature_ordinal = first_signature_ordinal
                .checked_add(u64::from(row.signature_count))
                .ok_or(Error::Overflow("transaction signature ordinal"))?;
            if let Some((message, metadata)) = projectors
                && compact_keys_prove_no_match(
                    index_row.slot,
                    &row,
                    lanes,
                    filter,
                    message,
                    metadata,
                )?
            {
                continue;
            }
            let scanned = scan_transaction(
                index_row.slot,
                row,
                lanes,
                filter,
                self.registry_entries,
                schemas,
                signatures,
            )?;
            if !matching_only || scanned.outcome != TransactionMatch::NoMatch {
                transactions.push(scanned);
            }
        }
        Ok(ScannedBlock {
            block_id: index_row.block_id,
            slot: header.slot,
            parent_slot: header.parent_slot,
            block_time: header.block_time,
            block_height: header.block_height,
            transactions,
        })
    }

    fn resolve_inline_signature_block(&self, ordinal: u64) -> Result<(usize, u64)> {
        let idx = self
            .index
            .rows
            .partition_point(|row| row.first_signature_ordinal <= ordinal)
            .checked_sub(1)
            .ok_or_else(|| {
                Error::InvalidIndex(format!(
                    "signature ordinal {ordinal} not mapped to any block"
                ))
            })?;
        let row = &self.index.rows[idx];
        let local = ordinal - row.first_signature_ordinal;
        if local >= u64::from(row.signature_count) {
            return Err(Error::InvalidIndex(format!(
                "signature ordinal {ordinal} falls outside block {idx} signature_count {}",
                row.signature_count
            )));
        }
        Ok((idx, local))
    }

    pub fn read_signature_ordinal(&self, ordinal: u64) -> Result<[u8; 64]> {
        if !self.signatures_available {
            return Err(Error::SignaturesUnavailable);
        }
        if self.is_v6_definitive() && (ordinal & V6_PACKED_SIG_ORDINAL_BIT) != 0 {
            let block_id = ((ordinal >> 24) & 0x7FFF_FFFF) as usize;
            let local = ordinal & 0xFF_FFFF;
            return self.read_single_signature_by_row(block_id, local);
        }
        if ordinal >= self.total_signatures {
            return Err(Error::InvalidIndex(format!(
                "signature ordinal {ordinal} is outside {} signatures",
                self.total_signatures
            )));
        }
        let (object, offset) = if self.slot_offsets_v3.is_some() {
            let (block_id, local) = self.resolve_inline_signature_block(ordinal)?;
            let (obj, base_off, _) = self.block_signature_location(block_id)?;
            let off = base_off
                .checked_add(
                    local
                        .checked_mul(64)
                        .ok_or(Error::Overflow("inline signature byte offset"))?,
                )
                .ok_or(Error::Overflow("inline signature byte offset"))?;
            (obj, off)
        } else {
            let off = ordinal
                .checked_mul(64)
                .ok_or(Error::Overflow("signature byte offset"))?;
            (std::borrow::Cow::Borrowed(SIGNATURES_FILE), off)
        };
        let bytes = self.source.read_range(&object, offset, 64)?;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes);
        Ok(signature)
    }

    /// Read `count` contiguous 64-byte signatures starting at `first_ordinal`
    /// into `destination`, reusing its heap allocation.
    pub fn read_signature_range_into(
        &self,
        first_ordinal: u64,
        count: usize,
        destination: &mut Vec<u8>,
    ) -> Result<()> {
        if !self.signatures_available {
            return Err(Error::SignaturesUnavailable);
        }
        if self.is_v6_definitive() && (first_ordinal & V6_PACKED_SIG_ORDINAL_BIT) != 0 {
            let block_id = ((first_ordinal >> 24) & 0x7FFF_FFFF) as usize;
            let local = (first_ordinal & 0xFF_FFFF) as usize;
            if count == 0 {
                destination.clear();
                return Ok(());
            }
            let interleaved = self.read_block_signatures_interleaved(block_id)?;
            let start = local
                .checked_mul(64)
                .ok_or(Error::Overflow("v6 packed sig start"))?;
            let end = local
                .checked_add(count)
                .and_then(|n| n.checked_mul(64))
                .ok_or(Error::Overflow("v6 packed sig end"))?;
            let slice = interleaved.get(start..end).ok_or_else(|| {
                Error::InvalidIndex(format!(
                    "v6 signature range {local}..{} outside block {block_id} ({} sigs)",
                    local + count,
                    interleaved.len() / 64
                ))
            })?;
            destination.clear();
            destination.extend_from_slice(slice);
            return Ok(());
        }
        let count_u64 = u64::try_from(count).map_err(|_| Error::Overflow("signature count"))?;
        let end = first_ordinal
            .checked_add(count_u64)
            .ok_or(Error::Overflow("signature range"))?;
        if end > self.total_signatures {
            return Err(Error::InvalidIndex(format!(
                "signature range {first_ordinal}..{end} is outside {} signatures",
                self.total_signatures
            )));
        }
        if count == 0 {
            destination.clear();
            return Ok(());
        }
        let byte_len = count
            .checked_mul(64)
            .ok_or(Error::Overflow("signature byte length"))?;
        if self.slot_offsets_v3.is_some() {
            destination.clear();
            destination.reserve(byte_len);
            let mut cur = first_ordinal;
            let mut remaining = count_u64;
            while remaining > 0 {
                let (block_id, local) = self.resolve_inline_signature_block(cur)?;
                let row = &self.index.rows[block_id];
                let avail_in_block = u64::from(row.signature_count) - local;
                let take = remaining.min(avail_in_block);
                let take_bytes = usize::try_from(take)
                    .ok()
                    .and_then(|n| n.checked_mul(64))
                    .ok_or(Error::Overflow("inline signature chunk bytes"))?;
                let (obj, base_off, _) = self.block_signature_location(block_id)?;
                let off = base_off
                    .checked_add(
                        local
                            .checked_mul(64)
                            .ok_or(Error::Overflow("inline signature byte offset"))?,
                    )
                    .ok_or(Error::Overflow("inline signature byte offset"))?;
                let start_len = destination.len();
                destination.resize(start_len + take_bytes, 0);
                self.source
                    .read_range_into_slice(&obj, off, &mut destination[start_len..])?;
                cur += take;
                remaining -= take;
            }
            return Ok(());
        }
        let offset = first_ordinal
            .checked_mul(64)
            .ok_or(Error::Overflow("signature byte offset"))?;
        self.source
            .read_range_into(SIGNATURES_FILE, offset, byte_len, destination)?;
        if destination.len() != byte_len {
            return Err(Error::InvalidIndex(format!(
                "short signature range read: expected {byte_len} bytes, got {}",
                destination.len()
            )));
        }
        Ok(())
    }

    pub fn read_transaction_signatures(
        &self,
        reference: SignatureReference,
    ) -> Result<Vec<[u8; 64]>> {
        let _ = self.transaction_signature_offset(reference)?;
        let mut bytes = Vec::new();
        self.read_signature_range_into(
            reference.first_ordinal,
            usize::from(reference.count),
            &mut bytes,
        )?;
        Ok(bytes
            .chunks_exact(64)
            .map(|bytes| {
                let mut signature = [0u8; 64];
                signature.copy_from_slice(bytes);
                signature
            })
            .collect())
    }

    /// Read the first signature after validating the complete transaction signature range.
    /// A valid reference with no signatures returns `None` without a range read.
    pub fn read_first_transaction_signature(
        &self,
        reference: SignatureReference,
    ) -> Result<Option<[u8; 64]>> {
        let offset = self.transaction_signature_offset(reference)?;
        if reference.count == 0 {
            return Ok(None);
        }
        if self.slot_offsets_v3.is_some() {
            return Ok(Some(self.read_signature_ordinal(reference.first_ordinal)?));
        }
        let mut signature = [0u8; 64];
        self.source
            .read_range_into_slice(SIGNATURES_FILE, offset, &mut signature)?;
        Ok(Some(signature))
    }

    fn transaction_signature_offset(&self, reference: SignatureReference) -> Result<u64> {
        if reference.reader_id != self.reader_id {
            return Err(Error::FilterBindingMismatch);
        }
        if !self.signatures_available {
            return Err(Error::SignaturesUnavailable);
        }
        if self.is_v6_definitive() && (reference.first_ordinal & V6_PACKED_SIG_ORDINAL_BIT) != 0 {
            return Ok(reference.first_ordinal);
        }
        let end = reference
            .first_ordinal
            .checked_add(u64::from(reference.count))
            .ok_or(Error::Overflow("transaction signature range"))?;
        if end > self.total_signatures {
            return Err(Error::InvalidIndex(format!(
                "signature range {}..{} is outside {} signatures",
                reference.first_ordinal, end, self.total_signatures
            )));
        }
        reference
            .first_ordinal
            .checked_mul(64)
            .ok_or(Error::Overflow("signature byte offset"))
    }

    fn ensure_filter_binding(&self, filter: &CompiledPubkeyFilter) -> Result<()> {
        if filter.reader_id != self.reader_id || filter.binding != self.binding {
            return Err(Error::FilterBindingMismatch);
        }
        Ok(())
    }
}

fn zstd_frame_exact_content_size(
    slot: u64,
    frame_idx: usize,
    frame_slice: &[u8],
    max_block_bytes: usize,
) -> Result<usize> {
    let content_size = zstd::zstd_safe::get_frame_content_size(frame_slice)
        .map_err(|_| Error::DecodeBlock {
            slot,
            message: format!("Definitive V3 zstd frame {frame_idx} content size header error"),
        })?
        .ok_or_else(|| Error::InvalidBlock {
            slot,
            message: format!(
                "Definitive V3 zstd frame {frame_idx} missing required Frame_Content_Size"
            ),
        })?;
    let size = usize::try_from(content_size)
        .map_err(|_| Error::Overflow("Definitive V3 frame uncompressed size"))?;
    if size > max_block_bytes {
        return Err(Error::InvalidBlock {
            slot,
            message: format!(
                "Definitive V3 zstd frame {frame_idx} content size {size} exceeds max_block_bytes ({max_block_bytes})"
            ),
        });
    }
    Ok(size)
}

fn zstd_v3_frame1_exact_content_size(
    slot: u64,
    f1_z: &[u8],
    is_v5: bool,
    expected_f1a_zlen: Option<u32>,
    max_block_bytes: usize,
) -> Result<(usize, Option<u32>)> {
    if !is_v5 {
        return Ok((
            zstd_frame_exact_content_size(slot, 1, f1_z, max_block_bytes)?,
            None,
        ));
    }
    let f1a_zlen =
        zstd::zstd_safe::find_frame_compressed_size(f1_z).map_err(|code| Error::DecodeBlock {
            slot,
            message: format!(
                "invalid Definitive V3 v5 F1a zstd frame: {}",
                zstd::zstd_safe::get_error_name(code)
            ),
        })?;
    if f1a_zlen == f1_z.len() {
        return Err(Error::InvalidBlock {
            slot,
            message: format!(
                "Definitive V3 v5 Frame 1 is a single unsplit zstd frame ({f1a_zlen} bytes); legacy unpublished pre-split v5 layout is unsupported"
            ),
        });
    }
    if let Some(exp) = expected_f1a_zlen
        && f1a_zlen != exp as usize
    {
        return Err(Error::InvalidBlock {
            slot,
            message: format!(
                "Definitive V3 v5 F1a zstd length {f1a_zlen} != Frame 0 frame1a_compressed_len {exp}"
            ),
        });
    }
    if f1a_zlen == 0 || f1a_zlen >= f1_z.len() {
        return Err(Error::InvalidBlock {
            slot,
            message: format!(
                "Definitive V3 v5 split Frame 1 invalid F1a length {f1a_zlen} for f1_len {}",
                f1_z.len()
            ),
        });
    }
    let f1b_z = &f1_z[f1a_zlen..];
    let f1b_zlen =
        zstd::zstd_safe::find_frame_compressed_size(f1b_z).map_err(|code| Error::DecodeBlock {
            slot,
            message: format!(
                "invalid Definitive V3 v5 F1b zstd frame: {}",
                zstd::zstd_safe::get_error_name(code)
            ),
        })?;
    if f1a_zlen + f1b_zlen != f1_z.len() {
        return Err(Error::InvalidBlock {
            slot,
            message: format!(
                "Definitive V3 v5 split Frame 1 trailing bytes: f1a({f1a_zlen}) + f1b({f1b_zlen}) != f1({})",
                f1_z.len()
            ),
        });
    }
    let f1a_unc = zstd_frame_exact_content_size(slot, 1, &f1_z[..f1a_zlen], max_block_bytes)?;
    let f1b_unc = zstd_frame_exact_content_size(slot, 1, f1b_z, max_block_bytes)?;
    let total = f1a_unc
        .checked_add(f1b_unc)
        .filter(|&sum| sum <= max_block_bytes)
        .ok_or_else(|| Error::InvalidBlock {
            slot,
            message: format!(
                "Definitive V3 v5 split Frame 1 uncompressed size exceeds max_block_bytes ({max_block_bytes})"
            ),
        })?;
    let f1a_u32 = u32::try_from(f1a_zlen).map_err(|_| Error::Overflow("V3 v5 F1a zstd len"))?;
    Ok((total, Some(f1a_u32)))
}

fn validate_exact_zstd_frame(
    row: &ArchiveV2HotBlockIndexRow,
    compressed: &[u8],
    compact_hot_payload: bool,
) -> Result<Option<[u32; 3]>> {
    if compressed.len() != row.compressed_len as usize {
        return Err(Error::InvalidBlock {
            slot: row.slot,
            message: format!(
                "compressed frame is {} bytes, expected {}",
                compressed.len(),
                row.compressed_len
            ),
        });
    }
    if !compact_hot_payload {
        let first_frame_len =
            zstd::zstd_safe::find_frame_compressed_size(compressed).map_err(|error_code| {
                Error::DecodeBlock {
                    slot: row.slot,
                    message: format!(
                        "invalid zstd frame: {}",
                        zstd::zstd_safe::get_error_name(error_code)
                    ),
                }
            })?;
        if first_frame_len != compressed.len() {
            return Err(Error::InvalidBlock {
                slot: row.slot,
                message: format!(
                    "first zstd frame is {first_frame_len} bytes, but the index row contains {} bytes",
                    compressed.len()
                ),
            });
        }
        return Ok(None);
    }

    let mut offset = 0usize;
    let mut lens = [0u32; 4];
    let mut frame_count = 0usize;
    while offset < compressed.len() {
        if frame_count >= 4 {
            return Err(Error::InvalidBlock {
                slot: row.slot,
                message: format!(
                    "legacy V3 block contains more than 4 zstd frames in {} bytes",
                    compressed.len()
                ),
            });
        }
        let rem = &compressed[offset..];
        let frame_len = zstd::zstd_safe::find_frame_compressed_size(rem).map_err(|error_code| {
            Error::DecodeBlock {
                slot: row.slot,
                message: format!(
                    "invalid V3 zstd frame {frame_count}: {}",
                    zstd::zstd_safe::get_error_name(error_code)
                ),
            }
        })?;
        let next_offset = offset
            .checked_add(frame_len)
            .ok_or(Error::Overflow("zstd frame offset"))?;
        if next_offset > compressed.len() {
            return Err(Error::InvalidBlock {
                slot: row.slot,
                message: format!("V3 zstd frame {frame_count} exceeds row compressed_len"),
            });
        }
        lens[frame_count] =
            u32::try_from(frame_len).map_err(|_| Error::Overflow("V3 zstd frame len"))?;
        frame_count += 1;
        offset = next_offset;
    }
    match frame_count {
        4 => Ok(Some([lens[1], lens[2], lens[3]])),
        _ => Err(Error::InvalidBlock {
            slot: row.slot,
            message: format!(
                "legacy V3 block has {frame_count} zstd frames (expected 4; v5 split Frame 1 requires Definitive V3 slot_offsets.bin)"
            ),
        }),
    }
}

fn validate_ordered_parallel_config(config: OrderedParallelBlockConfig) -> Result<()> {
    if config.compressed_batch_target_bytes == 0
        || config.uncompressed_batch_budget_bytes == 0
        || config.max_blocks_per_batch == 0
        || config.compressed_buffer_count == 0
        || config.decode_workers == 0
    {
        return Err(Error::InvalidManifest(
            "ordered parallel block limits and worker counts must be non-zero".into(),
        ));
    }
    if let Some(network) = config.network_input
        && (!(1..=MAX_NETWORK_INPUT_WORKERS).contains(&network.workers)
            || network.range_bytes == 0
            || network.range_bytes > MAX_GATEWAY_RANGE_BYTES
            || network.range_bytes > network.max_buffer_bytes
            || network.max_buffer_bytes == 0
            || network.max_buffer_bytes > MAX_NETWORK_INPUT_BUFFER_BYTES)
    {
        return Err(Error::InvalidManifest(
            "invalid network input workers, range, or byte budget (range must fit the budget)"
                .into(),
        ));
    }
    if config.decode_workers > MAX_ORDERED_PARALLEL_DECODE_WORKERS {
        return Err(Error::InvalidManifest(format!(
            "ordered parallel decode_workers {} exceeds the {MAX_ORDERED_PARALLEL_DECODE_WORKERS} worker limit",
            config.decode_workers,
        )));
    }
    if config.compressed_buffer_count > MAX_ORDERED_PARALLEL_COMPRESSED_BUFFERS {
        return Err(Error::InvalidManifest(format!(
            "ordered parallel compressed_buffer_count {} exceeds the {MAX_ORDERED_PARALLEL_COMPRESSED_BUFFERS} buffer limit",
            config.compressed_buffer_count,
        )));
    }
    if config.max_blocks_per_batch > MAX_ORDERED_PARALLEL_BLOCKS_PER_BATCH {
        return Err(Error::InvalidManifest(format!(
            "ordered parallel max_blocks_per_batch {} exceeds the {MAX_ORDERED_PARALLEL_BLOCKS_PER_BATCH} block limit",
            config.max_blocks_per_batch,
        )));
    }
    if config.uncompressed_batch_budget_bytes > MAX_ORDERED_PARALLEL_UNCOMPRESSED_BATCH_BYTES {
        return Err(Error::InvalidManifest(format!(
            "ordered parallel uncompressed batch budget {} exceeds the {MAX_ORDERED_PARALLEL_UNCOMPRESSED_BATCH_BYTES} byte limit",
            config.uncompressed_batch_budget_bytes,
        )));
    }
    let retained_total = config
        .retained_decompressed_bytes_per_worker
        .checked_mul(config.decode_workers)
        .ok_or(Error::Overflow(
            "ordered parallel retained decompression capacity",
        ))?;
    if retained_total > MAX_ORDERED_PARALLEL_RETAINED_DECOMPRESSED_BYTES {
        return Err(Error::InvalidManifest(format!(
            "ordered parallel retained decompression capacity {retained_total} exceeds the {MAX_ORDERED_PARALLEL_RETAINED_DECOMPRESSED_BYTES} byte limit",
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OrderedParallelBatchPlan {
    row_start: usize,
    row_end: usize,
    shard_id: Option<u16>,
    compressed_offset: u64,
    compressed_len: usize,
    declared_uncompressed_bytes: u64,
    transaction_count: u64,
}

fn ordered_parallel_batch_plans(
    rows: &[ArchiveV2HotBlockIndexRow],
    slot_offsets_v3: Option<&DefinitiveV3SlotIndex>,
    range: Range<usize>,
    compressed_target: usize,
    uncompressed_budget: usize,
    max_blocks_per_batch: usize,
) -> Result<Vec<OrderedParallelBatchPlan>> {
    let shard_of = |idx: usize| -> Option<u16> {
        let so = slot_offsets_v3?;
        so.entries.get(idx).and_then(|e| e.row.shard_id(&so.header))
    };
    let mut plans = Vec::new();
    let mut start = range.start;
    let uncompressed_budget = u64::try_from(uncompressed_budget)
        .map_err(|_| Error::Overflow("parallel uncompressed batch budget"))?;
    while start < range.end {
        let first = rows[start];
        let batch_shard = shard_of(start);
        let mut end = start;
        let mut compressed_len = 0usize;
        let mut declared_uncompressed_bytes = 0u64;
        let mut transaction_count = 0u64;
        while end < range.end {
            if end > start && shard_of(end) != batch_shard {
                break;
            }
            let row = rows[end];
            if u64::from(row.tx_count) > MAX_ORDERED_PARALLEL_TRANSACTIONS_PER_BATCH {
                return Err(Error::InvalidIndex(format!(
                    "slot {} has {} transactions, above the ordered parallel per-batch limit {}",
                    row.slot, row.tx_count, MAX_ORDERED_PARALLEL_TRANSACTIONS_PER_BATCH,
                )));
            }
            let expected_offset = first
                .compressed_offset
                .checked_add(
                    u64::try_from(compressed_len)
                        .map_err(|_| Error::Overflow("parallel compressed batch offset"))?,
                )
                .ok_or(Error::Overflow("parallel compressed batch offset"))?;
            if row.compressed_offset != expected_offset {
                return Err(Error::InvalidIndex(format!(
                    "slot {} starts at {}, expected monotonic batch offset {expected_offset}",
                    row.slot, row.compressed_offset,
                )));
            }
            let next_compressed = compressed_len
                .checked_add(row.compressed_len as usize)
                .ok_or(Error::Overflow("parallel compressed batch length"))?;
            // `I9`: Definitive V3 index rows omit `uncompressed_len` / `tx_count` (0); use
            // conservative estimates (`frames_len * 4` and `signature_count.max(1)`) so batch
            // memory & transaction caps still bound V3 parallel scans.
            let est_uncompressed = if row.uncompressed_len == 0
                && let Some(so) = slot_offsets_v3
                && let Some(ent) = so.entries.get(end)
            {
                u64::from(ent.row.frames_len().unwrap_or(row.compressed_len)).saturating_mul(4)
            } else {
                u64::from(row.uncompressed_len)
            };
            let est_txs = if row.tx_count == 0 && slot_offsets_v3.is_some() {
                u64::from(row.signature_count).max(1)
            } else {
                u64::from(row.tx_count)
            };
            let next_uncompressed = declared_uncompressed_bytes
                .checked_add(est_uncompressed)
                .ok_or(Error::Overflow("parallel uncompressed batch length"))?;
            let next_transactions = transaction_count
                .checked_add(est_txs)
                .ok_or(Error::Overflow("parallel transaction batch count"))?;
            if end > start
                && (end - start >= max_blocks_per_batch
                    || next_compressed > compressed_target
                    || next_uncompressed > uncompressed_budget
                    || next_transactions > MAX_ORDERED_PARALLEL_TRANSACTIONS_PER_BATCH)
            {
                break;
            }
            compressed_len = next_compressed;
            declared_uncompressed_bytes = next_uncompressed;
            transaction_count = next_transactions;
            end += 1;
        }
        plans.push(OrderedParallelBatchPlan {
            row_start: start,
            row_end: end,
            shard_id: batch_shard,
            compressed_offset: first.compressed_offset,
            compressed_len,
            declared_uncompressed_bytes,
            transaction_count,
        });
        start = end;
    }
    Ok(plans)
}

// Merge already validated decode plans without enlarging the rolling output
// window. Frames remain indivisible and adjacent; no unselected gap is fetched.
fn coalesce_network_plans(
    plans: &[OrderedParallelBatchPlan],
    target: usize,
) -> Result<Vec<OrderedParallelBatchPlan>> {
    let mut merged: Vec<OrderedParallelBatchPlan> = Vec::with_capacity(plans.len());
    for plan in plans {
        if let Some(last) = merged.last_mut() {
            let bytes = last
                .compressed_len
                .checked_add(plan.compressed_len)
                .ok_or(Error::Overflow("network compressed range"))?;
            if last.row_end == plan.row_start
                && last.shard_id == plan.shard_id
                && last
                    .compressed_offset
                    .checked_add(last.compressed_len as u64)
                    == Some(plan.compressed_offset)
                && bytes <= target
            {
                last.row_end = plan.row_end;
                last.compressed_len = bytes;
                last.declared_uncompressed_bytes = last
                    .declared_uncompressed_bytes
                    .checked_add(plan.declared_uncompressed_bytes)
                    .ok_or(Error::Overflow("network declared bytes"))?;
                last.transaction_count = last
                    .transaction_count
                    .checked_add(plan.transaction_count)
                    .ok_or(Error::Overflow("network transaction count"))?;
                continue;
            }
        }
        merged.push(*plan);
    }
    Ok(merged)
}

struct OrderedReadyBatch {
    plan: OrderedParallelBatchPlan,
    bytes: Vec<u8>,
}

#[derive(Debug, Default)]
struct OrderedProducerStats {
    read_call_count: u64,
    compressed_bytes: u64,
    read_wall_time: Duration,
    wait_for_free_buffer_time: Duration,
    max_compressed_batch_bytes: usize,
    max_declared_uncompressed_batch_bytes: u64,
}

/// Fetch independent indexed batches concurrently without changing the number
/// of live compressed buffers. Input workers publish in index order, so source
/// errors have the same ordering as the serial producer.
fn produce_concurrent_compressed_batches<S: RangeSource>(
    archive: &ArchiveReader<S>,
    plans: &[OrderedParallelBatchPlan],
    free_receiver: Receiver<Option<Vec<u8>>>,
    ready_sender: SyncSender<OrderedReadyBatch>,
    cancelled: &AtomicBool,
    workers: usize,
) -> Result<OrderedProducerStats> {
    struct PublishState {
        next: usize,
        error: Option<Error>,
    }
    struct StopOnDrop<'a> {
        stopped: &'a AtomicBool,
        changed: &'a Condvar,
    }
    impl Drop for StopOnDrop<'_> {
        fn drop(&mut self) {
            self.stopped.store(true, Ordering::Release);
            self.changed.notify_all();
        }
    }
    let claim = Mutex::new((0_usize, free_receiver));
    let publish = Mutex::new(PublishState {
        next: 0,
        error: None,
    });
    let changed = Condvar::new();
    let stopped = AtomicBool::new(false);
    let stats = thread::scope(|scope| {
        // Also wakes workers after a partial thread-creation failure.
        let _stop = StopOnDrop {
            stopped: &stopped,
            changed: &changed,
        };
        let mut handles = Vec::with_capacity(workers);
        for worker in 0..workers {
            let claim = &claim;
            let publish = &publish;
            let changed = &changed;
            let stopped = &stopped;
            let ready_sender = &ready_sender;
            handles.push(
                thread::Builder::new()
                    .name(format!("blockzilla-range-read-{worker}"))
                    .spawn_scoped(scope, move || {
                        let mut stats = OrderedProducerStats::default();
                        loop {
                            let wait = Instant::now();
                            let task = {
                                // Claim the earliest unassigned plan only after
                                // obtaining a buffer. Later reads cannot consume
                                // all tokens before the earliest read is admitted.
                                let mut claim = claim.lock().unwrap();
                                loop {
                                    if stopped.load(Ordering::Acquire)
                                        || cancelled.load(Ordering::Acquire)
                                        || claim.0 == plans.len()
                                    {
                                        break None;
                                    }
                                    match claim.1.recv_timeout(Duration::from_millis(25)) {
                                        Ok(Some(bytes)) => {
                                            let sequence = claim.0;
                                            claim.0 += 1;
                                            break Some((sequence, bytes));
                                        }
                                        Ok(None)
                                        | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                                            break None;
                                        }
                                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                                    }
                                }
                            };
                            stats.wait_for_free_buffer_time += wait.elapsed();
                            let Some((sequence, mut bytes)) = task else {
                                break;
                            };
                            let plan = plans[sequence];
                            let started = Instant::now();
                            let read =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    let block_file =
                                        archive.blocks_file_name_for_row(plan.row_start);
                                    archive
                                        .source
                                        .read_range_into(
                                            &block_file,
                                            plan.compressed_offset,
                                            plan.compressed_len,
                                            &mut bytes,
                                        )
                                        .map_err(Error::from)?;
                                    if bytes.len() != plan.compressed_len {
                                        return Err(Error::InvalidIndex(format!(
                                            "ordered block range returned {} bytes, expected {}",
                                            bytes.len(),
                                            plan.compressed_len
                                        )));
                                    }
                                    Ok(())
                                }))
                                .unwrap_or_else(|_| {
                                    Err(Error::InvalidManifest(
                                        "parallel input source panicked".into(),
                                    ))
                                });
                            stats.read_wall_time += started.elapsed();
                            let mut state = publish.lock().unwrap();
                            while state.next != sequence
                                && !stopped.load(Ordering::Acquire)
                                && !cancelled.load(Ordering::Acquire)
                            {
                                state = changed
                                    .wait_timeout(state, Duration::from_millis(25))
                                    .unwrap()
                                    .0;
                            }
                            if stopped.load(Ordering::Acquire) || cancelled.load(Ordering::Acquire)
                            {
                                break;
                            }
                            if let Err(error) = read {
                                state.error = Some(error);
                                stopped.store(true, Ordering::Release);
                                changed.notify_all();
                                break;
                            }
                            stats.read_call_count += 1;
                            stats.compressed_bytes += bytes.len() as u64;
                            stats.max_compressed_batch_bytes =
                                stats.max_compressed_batch_bytes.max(bytes.len());
                            stats.max_declared_uncompressed_batch_bytes = stats
                                .max_declared_uncompressed_batch_bytes
                                .max(plan.declared_uncompressed_bytes);
                            // Every queued item owns one of the original buffer
                            // tokens. The ready channel can hold all such tokens.
                            if ready_sender
                                .send(OrderedReadyBatch { plan, bytes })
                                .is_err()
                            {
                                stopped.store(true, Ordering::Release);
                                changed.notify_all();
                                break;
                            }
                            state.next += 1;
                            changed.notify_all();
                        }
                        stats
                    })
                    .map_err(|error| {
                        Error::InvalidManifest(format!("cannot create input worker: {error}"))
                    })?,
            );
        }
        let mut total = OrderedProducerStats::default();
        for handle in handles {
            let s = handle
                .join()
                .map_err(|_| Error::InvalidManifest("input worker panicked".into()))?;
            total.read_call_count += s.read_call_count;
            total.compressed_bytes += s.compressed_bytes;
            // Parallel durations are sums over requests, not elapsed scan time.
            total.read_wall_time += s.read_wall_time;
            total.wait_for_free_buffer_time += s.wait_for_free_buffer_time;
            total.max_compressed_batch_bytes = total
                .max_compressed_batch_bytes
                .max(s.max_compressed_batch_bytes);
            total.max_declared_uncompressed_batch_bytes = total
                .max_declared_uncompressed_batch_bytes
                .max(s.max_declared_uncompressed_batch_bytes);
        }
        Ok::<_, Error>(total)
    })?;
    match publish.into_inner().unwrap().error {
        Some(error) => Err(error),
        None => Ok(stats),
    }
}

fn produce_ordered_compressed_batches<S: RangeSource>(
    archive: &ArchiveReader<S>,
    plans: &[OrderedParallelBatchPlan],
    free_receiver: Receiver<Option<Vec<u8>>>,
    ready_sender: SyncSender<OrderedReadyBatch>,
    cancelled: &AtomicBool,
) -> Result<OrderedProducerStats> {
    let mut stats = OrderedProducerStats::default();
    for plan in plans {
        if cancelled.load(Ordering::Acquire) {
            return Ok(stats);
        }
        let wait_started = Instant::now();
        let Ok(Some(mut bytes)) = free_receiver.recv() else {
            // The coordinator stopped after an earlier ordered error.
            return Ok(stats);
        };
        stats.wait_for_free_buffer_time = stats
            .wait_for_free_buffer_time
            .saturating_add(wait_started.elapsed());

        if cancelled.load(Ordering::Acquire) {
            return Ok(stats);
        }
        let read_started = Instant::now();
        let block_file = archive.blocks_file_name_for_row(plan.row_start);
        let read_result = archive.source.read_range_into(
            &block_file,
            plan.compressed_offset,
            plan.compressed_len,
            &mut bytes,
        );
        stats.read_wall_time = stats.read_wall_time.saturating_add(read_started.elapsed());
        read_result?;
        if bytes.len() != plan.compressed_len {
            return Err(Error::InvalidIndex(format!(
                "ordered block range returned {} bytes, expected {}",
                bytes.len(),
                plan.compressed_len,
            )));
        }
        stats.read_call_count = stats
            .read_call_count
            .checked_add(1)
            .ok_or(Error::Overflow("parallel range-read count"))?;
        stats.compressed_bytes = stats
            .compressed_bytes
            .checked_add(
                u64::try_from(bytes.len())
                    .map_err(|_| Error::Overflow("parallel compressed byte count"))?,
            )
            .ok_or(Error::Overflow("parallel compressed byte count"))?;
        stats.max_compressed_batch_bytes = stats.max_compressed_batch_bytes.max(bytes.len());
        stats.max_declared_uncompressed_batch_bytes = stats
            .max_declared_uncompressed_batch_bytes
            .max(plan.declared_uncompressed_bytes);

        if ready_sender
            .send(OrderedReadyBatch { plan: *plan, bytes })
            .is_err()
        {
            // The coordinator selected an earlier row-order error.
            return Ok(stats);
        }
    }
    Ok(stats)
}

// The ring owns every admission credit through the return of its sink callback.
// Jobs and results reuse these slots; only the compressed batch Arc allocates
// during dispatch. Arc clones for individual jobs do not allocate.
struct OrderedRollingSlot<Output, E> {
    sequence: Option<usize>,
    transactions: u64,
    declared_bytes: u64,
    job: Option<OrderedRollingJob>,
    result: Option<(Output, std::result::Result<(), E>)>,
}

struct OrderedRollingJob {
    row_number: usize,
    row: ArchiveV2HotBlockIndexRow,
    batch: Arc<OrderedSharedCompressedBatch>,
}

struct OrderedSharedCompressedBatch {
    plan: OrderedParallelBatchPlan,
    bytes: Vec<u8>,
    free_sender: SyncSender<Option<Vec<u8>>>,
}

impl Drop for OrderedSharedCompressedBatch {
    fn drop(&mut self) {
        // A cancellation sentinel can fill the channel. Never block while
        // releasing a last Arc, including during a panic or under the ring lock.
        let _ = self
            .free_sender
            .try_send(Some(std::mem::take(&mut self.bytes)));
    }
}

struct OrderedRollingState<Output, E> {
    slots: Vec<OrderedRollingSlot<Output, E>>,
    free_outputs: Vec<Output>,
    next_admit: usize,
    next_start: usize,
    next_consume: usize,
    dispatcher_finished: bool,
    in_flight_blocks: usize,
    in_flight_transactions: u64,
    in_flight_declared_bytes: u64,
    oversized_active: bool,
    max_in_flight_blocks: usize,
    max_in_flight_transactions: u64,
    max_in_flight_declared_uncompressed_bytes: u64,
    first_admission: Option<Instant>,
    last_completion: Option<Instant>,
}

struct OrderedRollingWindow<Output, E> {
    state: Mutex<OrderedRollingState<Output, E>>,
    jobs_ready: Condvar,
    results_ready: Condvar,
    admission_ready: Condvar,
    cancelled: AtomicBool,
    uncompressed_batch_budget: u64,
    free_sender: SyncSender<Option<Vec<u8>>>,
}

impl<Output, E> OrderedRollingWindow<Output, E> {
    fn new(
        range: Range<usize>,
        config: OrderedParallelBlockConfig,
        free_sender: SyncSender<Option<Vec<u8>>>,
        free_outputs: Vec<Output>,
    ) -> Self {
        let slots = free_outputs.len();
        debug_assert!(slots > 0 || range.is_empty());
        Self {
            state: Mutex::new(OrderedRollingState {
                slots: (0..slots)
                    .map(|_| OrderedRollingSlot {
                        sequence: None,
                        transactions: 0,
                        declared_bytes: 0,
                        job: None,
                        result: None,
                    })
                    .collect(),
                free_outputs,
                next_admit: range.start,
                next_start: range.start,
                next_consume: range.start,
                dispatcher_finished: false,
                in_flight_blocks: 0,
                in_flight_transactions: 0,
                in_flight_declared_bytes: 0,
                oversized_active: false,
                max_in_flight_blocks: 0,
                max_in_flight_transactions: 0,
                max_in_flight_declared_uncompressed_bytes: 0,
                first_admission: None,
                last_completion: None,
            }),
            jobs_ready: Condvar::new(),
            results_ready: Condvar::new(),
            admission_ready: Condvar::new(),
            cancelled: AtomicBool::new(false),
            uncompressed_batch_budget: config.uncompressed_batch_budget_bytes as u64,
            free_sender,
        }
    }

    fn can_admit(
        &self,
        state: &OrderedRollingState<Output, E>,
        row: ArchiveV2HotBlockIndexRow,
    ) -> bool {
        if state.in_flight_blocks >= state.slots.len() || state.oversized_active {
            return false;
        }
        let bytes = u64::from(row.uncompressed_len);
        if bytes > self.uncompressed_batch_budget {
            return state.in_flight_blocks == 0;
        }
        state.in_flight_transactions + u64::from(row.tx_count)
            <= 2 * MAX_ORDERED_PARALLEL_TRANSACTIONS_PER_BATCH
            && state.in_flight_declared_bytes + bytes <= 2 * self.uncompressed_batch_budget
    }

    fn admit(&self, job: OrderedRollingJob, wait_time: &mut Duration) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if !self.can_admit(&state, job.row) && !self.cancelled.load(Ordering::Acquire) {
            let started = Instant::now();
            while !self.can_admit(&state, job.row) && !self.cancelled.load(Ordering::Acquire) {
                state = self
                    .admission_ready
                    .wait(state)
                    .unwrap_or_else(|error| error.into_inner());
            }
            *wait_time = wait_time.saturating_add(started.elapsed());
        }
        if self.cancelled.load(Ordering::Acquire) {
            return false;
        }
        debug_assert_eq!(job.row_number, state.next_admit);
        let index = job.row_number % state.slots.len();
        debug_assert!(state.slots[index].sequence.is_none());
        let transactions = u64::from(job.row.tx_count);
        let declared_bytes = u64::from(job.row.uncompressed_len);
        state.slots[index] = OrderedRollingSlot {
            sequence: Some(job.row_number),
            transactions,
            declared_bytes,
            job: Some(job),
            result: None,
        };
        state.next_admit += 1;
        state.in_flight_blocks += 1;
        state.in_flight_transactions += transactions;
        state.in_flight_declared_bytes += declared_bytes;
        state.oversized_active = declared_bytes > self.uncompressed_batch_budget;
        state.max_in_flight_blocks = state.max_in_flight_blocks.max(state.in_flight_blocks);
        state.max_in_flight_transactions = state
            .max_in_flight_transactions
            .max(state.in_flight_transactions);
        state.max_in_flight_declared_uncompressed_bytes = state
            .max_in_flight_declared_uncompressed_bytes
            .max(state.in_flight_declared_bytes);
        state.first_admission.get_or_insert_with(Instant::now);
        drop(state);
        self.jobs_ready.notify_one();
        true
    }

    fn next_job_group(
        &self,
        group_blocks: usize,
        out_group: &mut Vec<(OrderedRollingJob, Output)>,
    ) -> bool {
        out_group.clear();
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        loop {
            if self.cancelled.load(Ordering::Acquire) {
                return false;
            }
            if state.next_start < state.next_admit {
                let want = group_blocks.max(1);
                while out_group.len() < want && state.next_start < state.next_admit {
                    let index = state.next_start % state.slots.len();
                    let job = state.slots[index]
                        .job
                        .take()
                        .expect("admitted job remains in its reserved slot");
                    let output = state
                        .free_outputs
                        .pop()
                        .expect("admission credit guarantees a free recycled output buffer");
                    state.next_start += 1;
                    out_group.push((job, output));
                }
                return true;
            }
            if state.dispatcher_finished {
                return false;
            }
            state = self
                .jobs_ready
                .wait(state)
                .unwrap_or_else(|error| error.into_inner());
        }
    }

    fn publish_group(
        &self,
        row_numbers: &[usize],
        outputs: &mut Vec<Output>,
        result: std::result::Result<(), E>,
    ) {
        debug_assert_eq!(row_numbers.len(), outputs.len());
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if self.cancelled.load(Ordering::Acquire) {
            // Caller-owned output destructors must never run under this lock.
            drop(state);
            outputs.clear();
            drop(result);
            return;
        }
        let mut first_result = Some(result);
        let mut notify_next = false;
        let slots_len = state.slots.len();
        for (&row_number, output) in row_numbers.iter().zip(outputs.drain(..)) {
            let index = row_number % slots_len;
            debug_assert_eq!(state.slots[index].sequence, Some(row_number));
            debug_assert!(state.slots[index].result.is_none());
            // Put any group error on the lowest row in this contiguous group so the ordered
            // consumer encounters it first before reading any sibling output.
            let slot_res = first_result.take().unwrap_or(Ok(()));
            state.slots[index].result = Some((output, slot_res));
            if row_number == state.next_consume {
                notify_next = true;
            }
        }
        state.last_completion = Some(Instant::now());
        drop(state);
        if notify_next {
            self.results_ready.notify_one();
        }
    }

    fn next_result(&self) -> Option<(usize, Output, std::result::Result<(), E>)> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        loop {
            if state.next_consume < state.next_admit {
                let index = state.next_consume % state.slots.len();
                if let Some((output, result)) = state.slots[index].result.take() {
                    return Some((state.next_consume, output, result));
                }
            }
            if self.cancelled.load(Ordering::Acquire)
                || (state.dispatcher_finished && state.next_consume == state.next_admit)
            {
                return None;
            }
            state = self
                .results_ready
                .wait(state)
                .unwrap_or_else(|error| error.into_inner());
        }
    }

    fn release(&self, row_number: usize, output: Output) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        debug_assert_eq!(state.next_consume, row_number);
        let index = row_number % state.slots.len();
        let slot = &mut state.slots[index];
        debug_assert_eq!(slot.sequence, Some(row_number));
        debug_assert!(slot.job.is_none() && slot.result.is_none());
        slot.sequence = None;
        let (transactions, declared_bytes) = (slot.transactions, slot.declared_bytes);
        state.free_outputs.push(output);
        state.in_flight_blocks -= 1;
        state.in_flight_transactions -= transactions;
        state.in_flight_declared_bytes -= declared_bytes;
        state.oversized_active = false;
        state.next_consume += 1;
        drop(state);
        self.admission_ready.notify_one();
    }

    fn finish_dispatch(&self) {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .dispatcher_finished = true;
        self.jobs_ready.notify_all();
        self.results_ready.notify_one();
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        // Jobs only contain archive geometry and shared input. Caller outputs
        // remain intact until all callbacks stop and the ring is dropped.
        for slot in &mut state.slots {
            slot.job.take();
        }
        drop(state);
        self.jobs_ready.notify_all();
        self.results_ready.notify_all();
        self.admission_ready.notify_all();
        let _ = self.free_sender.try_send(None);
    }

    fn discard_results(&self) {
        let free = std::mem::take(
            &mut self
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .free_outputs,
        );
        drop(free);
        let count = self
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .slots
            .len();
        for index in 0..count {
            let result = self
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .slots[index]
                .result
                .take();
            drop(result);
        }
    }
}

struct OrderedRollingShutdown<'a, Output, E> {
    window: &'a OrderedRollingWindow<Output, E>,
    armed: bool,
}

impl<Output, E> Drop for OrderedRollingShutdown<'_, Output, E> {
    fn drop(&mut self) {
        if self.armed {
            self.window.cancel();
        }
    }
}

fn dispatch_ordered_compressed_batches<Output, E>(
    rows: &[ArchiveV2HotBlockIndexRow],
    plans: &[OrderedParallelBatchPlan],
    config: OrderedParallelBlockConfig,
    ready_receiver: Receiver<OrderedReadyBatch>,
    window: &OrderedRollingWindow<Output, E>,
) -> Result<OrderedParallelBlockStats> {
    let mut stats = OrderedParallelBlockStats::default();
    for expected in plans {
        if window.cancelled.load(Ordering::Acquire) {
            break;
        }
        let started = Instant::now();
        let Ok(ready) = ready_receiver.recv() else {
            break;
        };
        stats.coordinator_wait_for_ready_batch_time = stats
            .coordinator_wait_for_ready_batch_time
            .saturating_add(started.elapsed());
        if ready.plan != *expected {
            return Err(Error::InvalidIndex(format!(
                "ordered block producer returned rows {}..{}, expected {}..{}",
                ready.plan.row_start, ready.plan.row_end, expected.row_start, expected.row_end,
            )));
        }
        stats.batch_count += 1;
        let batch = Arc::new(OrderedSharedCompressedBatch {
            plan: ready.plan,
            bytes: ready.bytes,
            free_sender: window.free_sender.clone(),
        });
        // Logical groups retain the existing batch statistics. They no longer
        // impose a completion or delivery barrier between adjacent groups.
        for group_start in (expected.row_start..expected.row_end)
            .step_by(config.max_blocks_per_batch.min(4 * config.decode_workers))
        {
            let group_end = (group_start
                + config.max_blocks_per_batch.min(4 * config.decode_workers))
            .min(expected.row_end);
            stats.max_blocks_per_batch = stats.max_blocks_per_batch.max(group_end - group_start);
            stats.max_transactions_per_batch = stats.max_transactions_per_batch.max(
                rows[group_start..group_end]
                    .iter()
                    .map(|row| u64::from(row.tx_count))
                    .sum(),
            );
            for row_number in group_start..group_end {
                if !window.admit(
                    OrderedRollingJob {
                        row_number,
                        row: rows[row_number],
                        batch: Arc::clone(&batch),
                    },
                    &mut stats.coordinator_wait_for_projection_buffer_time,
                ) {
                    return Ok(stats);
                }
            }
        }
    }
    Ok(stats)
}

struct OrderedParallelWorker<T> {
    decompressor: Option<zstd::bulk::Decompressor<'static>>,
    decompressed: Vec<u8>,
    v3_scratch: V3DecodeScratch,
    caller: T,
    used: bool,
    max_retained_decompressed_buffer_bytes: usize,
    decompress_decode_sum_time: Duration,
    projection_sum_time: Duration,
}

impl<T> OrderedParallelWorker<T> {
    #[allow(clippy::too_many_arguments)]
    fn decode_and_project<S, Output, E, Project>(
        &mut self,
        archive: &ArchiveReader<S>,
        row: ArchiveV2HotBlockIndexRow,
        compressed: &[u8],
        row_number: usize,
        discard_rewards: bool,
        retained_decompressed_bytes: usize,
        output: &mut Output,
        project: &Project,
    ) -> std::result::Result<(), E>
    where
        S: RangeSource,
        E: From<Error>,
        Project: for<'block> Fn(
            &mut T,
            usize,
            BorrowedDecodedBlock<'block>,
            &mut Output,
        ) -> std::result::Result<(), E>,
    {
        let result = (|| {
            if self.decompressor.is_none() {
                self.decompressor = Some(
                    zstd::bulk::Decompressor::new()
                        .map_err(|error| Error::DecodeBlock {
                            slot: row.slot,
                            message: format!("create zstd decompressor: {error}"),
                        })
                        .map_err(E::from)?,
                );
            }
            let decode_started = Instant::now();
            let block_result = archive.decode_compressed_block_borrowed_reusing(
                row,
                compressed,
                self.decompressor
                    .as_mut()
                    .expect("decompressor was initialized above"),
                &mut self.decompressed,
                &mut self.v3_scratch,
                discard_rewards,
            );
            self.decompress_decode_sum_time = self
                .decompress_decode_sum_time
                .saturating_add(decode_started.elapsed());
            let block = block_result.map_err(E::from)?;
            let projection_started = Instant::now();
            let projected = project(&mut self.caller, row_number, block, output);
            self.projection_sum_time = self
                .projection_sum_time
                .saturating_add(projection_started.elapsed());
            projected
        })();
        if self.decompressed.capacity() > retained_decompressed_bytes {
            self.decompressed.clear();
            self.decompressed.shrink_to(retained_decompressed_bytes);
        } else {
            self.max_retained_decompressed_buffer_bytes = self
                .max_retained_decompressed_buffer_bytes
                .max(self.decompressed.capacity());
        }
        result
    }
}

impl<S: RangeSource> ArchiveReader<S> {
    #[cfg(not(target_arch = "wasm32"))]
    fn get_or_init_local_registry_mmap(&self) -> Option<&MmapPubkeyRegistry> {
        // `N9` + `N15`: use pure `MADV_RANDOM` (no multi-GiB read-ahead), only map pinned local
        // descriptors (`local_file_clone` is `None` for unpinned/remote sources), and never cache
        // transient I/O errors for the reader's lifetime. Lock-free `OnceLock` eliminates 64-thread
        // mutex contention on every block decode.
        if let Some(existing) = self.cached_registry_mmap.get() {
            return Some(existing);
        }
        let file = self.source.local_file_clone(REGISTRY_FILE).ok()??;
        let reg =
            MmapPubkeyRegistry::open_from_file_random_access(file, self.registry_entries).ok()?;
        let _ = self.cached_registry_mmap.set(reg);
        self.cached_registry_mmap.get()
    }

    fn resolve_v3_frame0_pubkeys(&self, frame0: &ArchiveV3Frame0Header) -> Result<Vec<[u8; 32]>> {
        const HOT_PREFIX_KEYS: usize = 65_536;
        // `B10`: never cache failed prefix reads; propagate transient errors and retry cleanly.
        let prefix: &[u8] = if let Some(p) = self.cached_registry_prefix.get() {
            p
        } else {
            let entries = (self.registry_entries as usize).min(HOT_PREFIX_KEYS);
            let loaded: Arc<[u8]> = if entries == 0 {
                Arc::from([])
            } else {
                Arc::from(self.source.read_range(REGISTRY_FILE, 0, entries * 32)?)
            };
            let _ = self.cached_registry_prefix.set(loaded);
            self.cached_registry_prefix
                .get()
                .expect("OnceLock initialized")
        };
        let prefix_entries = prefix.len() / 32;
        let ids = &frame0.block_pubkey_ids;
        let mut out = Vec::with_capacity(ids.len() + frame0.block_pubkey_raws.len());
        let mut i = 0usize;
        while i < ids.len() {
            let id = ids[i];
            if id == 0 || id > self.registry_entries {
                return Err(Error::InvalidBlock {
                    slot: frame0.slot,
                    message: format!(
                        "V3 Frame 0 pubkey id {id} out of range 1..={}",
                        self.registry_entries
                    ),
                });
            }
            let idx = (id - 1) as usize;
            if idx < prefix_entries {
                let mut pk = [0u8; 32];
                pk.copy_from_slice(&prefix[idx * 32..(idx + 1) * 32]);
                out.push(pk);
                i += 1;
            } else {
                let run_start = i;
                let mut run_end = i + 1;
                while run_end < ids.len()
                    && ids[run_end] == ids[run_end - 1].saturating_add(1)
                    && (run_end - run_start) < 256
                {
                    run_end += 1;
                }
                let run_len = run_end - run_start;
                let off = u64::from(id - 1)
                    .checked_mul(32)
                    .ok_or(Error::Overflow("V3 registry pubkey offset"))?;
                let bytes = self.source.read_range(REGISTRY_FILE, off, run_len * 32)?;
                for chunk in bytes.chunks_exact(32) {
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(chunk);
                    out.push(pk);
                }
                i = run_end;
            }
        }
        out.extend_from_slice(&frame0.block_pubkey_raws);
        Ok(out)
    }

    fn decode_v3_frames_for_reader(
        &self,
        slot: u64,
        f0_header: &ArchiveV3Frame0Header,
        f1_buf: &[u8],
        f2_slice: Option<&[u8]>,
        f3_slice: Option<&[u8]>,
        v3_scratch: &mut V3DecodeScratch,
    ) -> Result<ArchiveV2HotBlockBlob> {
        if f0_header.format_version == ARCHIVE_V3_FRAME0_VERSION_V5 && f3_slice.is_some() {
            #[cfg(not(target_arch = "wasm32"))]
            if let Some(reg) = self.get_or_init_local_registry_mmap() {
                return decode_v3_frames_to_hot_block_with_keys_and_scratch(
                    f0_header,
                    f1_buf,
                    f2_slice,
                    f3_slice,
                    Some(V3KeySource::PostRemapRegistry(reg.as_bytes())),
                    v3_scratch,
                )
                .map_err(|message| Error::DecodeBlock { slot, message });
            }
            let resolved = self.resolve_v3_frame0_pubkeys(f0_header)?;
            return decode_v3_frames_to_hot_block_with_keys_and_scratch(
                f0_header,
                f1_buf,
                f2_slice,
                f3_slice,
                Some(V3KeySource::Frame0Resolved(&resolved)),
                v3_scratch,
            )
            .map_err(|message| Error::DecodeBlock { slot, message });
        }
        decode_v3_frames_to_hot_block_with_scratch(
            f0_header, f1_buf, f2_slice, f3_slice, v3_scratch,
        )
        .map_err(|message| Error::DecodeBlock { slot, message })
    }

    fn decode_v3_concat_for_reader(
        &self,
        slot: u64,
        bytes: &[u8],
        ctx: Option<blockzilla_archive_v2::ArchiveV3Frame0Context>,
        include_state: bool,
        include_trace: bool,
        v3_scratch: &mut V3DecodeScratch,
    ) -> Result<(ArchiveV3Frame0Header, ArchiveV2HotBlockBlob)> {
        if is_v3_frame0_v5(bytes) && include_trace {
            #[cfg(not(target_arch = "wasm32"))]
            if let Some(reg) = self.get_or_init_local_registry_mmap() {
                return decode_v3_concat_uncompressed_with_keys_and_scratch(
                    bytes,
                    ctx,
                    include_state,
                    include_trace,
                    Some(V3KeySource::PostRemapRegistry(reg.as_bytes())),
                    v3_scratch,
                )
                .map_err(|message| Error::DecodeBlock { slot, message });
            }
            let mut peek = bytes;
            let f0_peek = decode_v3_frame0_prefix_with_context(&mut peek, ctx)
                .map_err(|message| Error::DecodeBlock { slot, message })?;
            let resolved = self.resolve_v3_frame0_pubkeys(&f0_peek)?;
            return decode_v3_concat_uncompressed_with_keys_and_scratch(
                bytes,
                ctx,
                include_state,
                include_trace,
                Some(V3KeySource::Frame0Resolved(&resolved)),
                v3_scratch,
            )
            .map_err(|message| Error::DecodeBlock { slot, message });
        }
        decode_v3_concat_uncompressed_with_context_and_scratch(
            bytes,
            ctx,
            include_state,
            include_trace,
            v3_scratch,
        )
        .map_err(|message| Error::DecodeBlock { slot, message })
    }
}

impl ArchiveReader<PinnedLocalRangeSource> {
    /// Open and optionally pre-warm `registry.bin` using the source's pinned file descriptor
    /// so memory mapping uses the exact verified inode without a pathname-replacement race.
    pub fn open_mmap_pubkey_registry(
        &self,
        prewarm: bool,
    ) -> Result<(MmapPubkeyRegistry, Duration)> {
        self.open_mmap_pubkey_registry_staged(None, u64::MAX, prewarm)
    }

    /// Open `registry.bin` from the pinned descriptor, optionally staging files `>= stage_threshold_bytes`
    /// sequentially onto `stage_dir` (e.g. NVMe) to prevent HDD random page-fault stalls.
    pub fn open_mmap_pubkey_registry_staged(
        &self,
        stage_dir: Option<&std::path::Path>,
        stage_threshold_bytes: u64,
        prewarm: bool,
    ) -> Result<(MmapPubkeyRegistry, Duration)> {
        let file = self
            .source
            .pinned_file_clone(REGISTRY_FILE)?
            .ok_or_else(|| Error::MissingLocalFile(REGISTRY_FILE.to_owned()))?;
        MmapPubkeyRegistry::open_from_file_staged_with_prewarm(
            file,
            stage_dir,
            stage_threshold_bytes,
            self.registry_entries,
            prewarm,
        )
    }

    /// Pre-populate the cached local `registry.bin` mmap (with bounded read-ahead budget) for
    /// zero-syscall BZV3 v5 Frame 3 decoding.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn prime_mmap_registry(&self) {
        if self.cached_registry_mmap.get().is_none()
            && let Ok((reg, _)) = self.open_mmap_pubkey_registry_staged(None, u64::MAX, false)
        {
            let _ = self.cached_registry_mmap.set(reg);
        }
    }
}

pub struct BlockIterator<'a, S> {
    archive: &'a ArchiveReader<S>,
    next: usize,
    end: usize,
    batch_first: usize,
    batch_end: usize,
    batch_offset: u64,
    batch: Vec<u8>,
    decompressor: Option<zstd::bulk::Decompressor<'static>>,
    decompressed: Vec<u8>,
    v3_scratch: V3DecodeScratch,
}

impl<S: RangeSource> Iterator for BlockIterator<'_, S> {
    type Item = Result<DecodedBlock>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next == self.end {
            return None;
        }
        if self.next < self.batch_first || self.next >= self.batch_end {
            match self.refill() {
                Ok(()) => {}
                Err(error) => {
                    self.next = self.end;
                    return Some(Err(error));
                }
            }
        }
        let row_number = self.next;
        self.next += 1;
        let row = self.archive.index.rows[row_number];
        let relative_offset = match row.compressed_offset.checked_sub(self.batch_offset) {
            Some(offset) => offset as usize,
            None => {
                return Some(Err(Error::InvalidIndex(
                    "prefetched block offset underflow".into(),
                )));
            }
        };
        let end = match relative_offset.checked_add(row.compressed_len as usize) {
            Some(end) => end,
            None => return Some(Err(Error::Overflow("prefetched block range"))),
        };
        let Some(compressed) = self.batch.get(relative_offset..end) else {
            return Some(Err(Error::InvalidIndex(
                "prefetched block range is outside batch".into(),
            )));
        };
        if self.decompressor.is_none() {
            match zstd::bulk::Decompressor::new() {
                Ok(decompressor) => self.decompressor = Some(decompressor),
                Err(error) => {
                    self.next = self.end;
                    return Some(Err(Error::DecodeBlock {
                        slot: row.slot,
                        message: format!("create zstd decompressor: {error}"),
                    }));
                }
            }
        }
        Some(
            self.archive.decode_compressed_block_reusing(
                row,
                compressed,
                self.decompressor
                    .as_mut()
                    .expect("decompressor was initialized above"),
                &mut self.decompressed,
                &mut self.v3_scratch,
            ),
        )
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.end - self.next;
        (remaining, Some(remaining))
    }
}

impl<S: RangeSource> ExactSizeIterator for BlockIterator<'_, S> {}

impl<S: RangeSource> BlockIterator<'_, S> {
    fn refill(&mut self) -> Result<()> {
        self.batch_first = self.next;
        let first = self.archive.index.rows[self.next];
        let batch_shard = self.archive.block_shard_id(self.next);
        let mut end = self.next + 1;
        let mut length = first.compressed_len as usize;
        while end < self.end {
            if self.archive.block_shard_id(end) != batch_shard {
                break;
            }
            let next_length = self.archive.index.rows[end].compressed_len as usize;
            let Some(combined) = length.checked_add(next_length) else {
                break;
            };
            if combined > self.archive.options.prefetch_bytes {
                break;
            }
            length = combined;
            end += 1;
        }
        self.batch_offset = first.compressed_offset;
        let block_file = self.archive.blocks_file_name_for_row(self.next);
        self.archive.source.read_range_into(
            &block_file,
            self.batch_offset,
            length,
            &mut self.batch,
        )?;
        if self.batch.len() != length {
            return Err(Error::InvalidIndex(format!(
                "prefetched block range returned {} bytes, expected {length}",
                self.batch.len()
            )));
        }
        self.batch_end = end;
        Ok(())
    }
}

/// A lending block stream backed by reusable coalesced-read and decompression buffers.
///
/// This type intentionally does not implement [`Iterator`], because each returned block borrows
/// the decompressed bytes held by the stream.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BorrowedBlockStreamIoStats {
    /// Exact coalesced reads made against `blocks.wincode.zst`.
    pub source_read_calls: u64,
    /// Exact compressed bytes returned by those reads.
    pub source_read_bytes: u64,
    /// Exact bytes produced by successful block decompressions.
    pub decoded_bytes: u64,
}

pub struct BorrowedBlockStream<'a, S> {
    archive: &'a ArchiveReader<S>,
    discard_rewards: bool,
    next: usize,
    end: usize,
    batch_first: usize,
    batch_end: usize,
    batch_offset: u64,
    batch: Vec<u8>,
    decompressor: Option<zstd::bulk::Decompressor<'static>>,
    decompressed: Vec<u8>,
    v3_scratch: V3DecodeScratch,
    io_stats: BorrowedBlockStreamIoStats,
}

impl<S: RangeSource> BorrowedBlockStream<'_, S> {
    /// Return exact I/O totals accumulated by this stream.
    pub const fn io_stats(&self) -> BorrowedBlockStreamIoStats {
        self.io_stats
    }

    pub(crate) fn seek_row(&mut self, row: usize) {
        debug_assert!(row <= self.end);
        self.next = row;
    }

    /// Decode and lend the next block. The returned value must be dropped before this method can
    /// be called again, which makes reuse of the decompression buffer safe without self-references.
    pub fn next_block(&mut self) -> Option<Result<BorrowedDecodedBlock<'_>>> {
        if self.next == self.end {
            return None;
        }
        if self.next < self.batch_first || self.next >= self.batch_end {
            match self.refill() {
                Ok(()) => {}
                Err(error) => {
                    self.next = self.end;
                    return Some(Err(error));
                }
            }
        }
        let row_number = self.next;
        self.next += 1;
        let row = self.archive.index.rows[row_number];
        let relative_offset = match row.compressed_offset.checked_sub(self.batch_offset) {
            Some(offset) => offset as usize,
            None => {
                return Some(Err(Error::InvalidIndex(
                    "prefetched block offset underflow".into(),
                )));
            }
        };
        let end = match relative_offset.checked_add(row.compressed_len as usize) {
            Some(end) => end,
            None => return Some(Err(Error::Overflow("prefetched block range"))),
        };
        let Some(compressed) = self.batch.get(relative_offset..end) else {
            return Some(Err(Error::InvalidIndex(
                "prefetched block range is outside batch".into(),
            )));
        };
        if self.decompressor.is_none() {
            match zstd::bulk::Decompressor::new() {
                Ok(decompressor) => self.decompressor = Some(decompressor),
                Err(error) => {
                    self.next = self.end;
                    return Some(Err(Error::DecodeBlock {
                        slot: row.slot,
                        message: format!("create zstd decompressor: {error}"),
                    }));
                }
            }
        }
        let decoded = self.archive.decode_compressed_block_borrowed_reusing(
            row,
            compressed,
            self.decompressor
                .as_mut()
                .expect("decompressor was initialized above"),
            &mut self.decompressed,
            &mut self.v3_scratch,
            self.discard_rewards,
        );
        if let Ok(ref block) = decoded {
            self.io_stats.decoded_bytes = match self
                .io_stats
                .decoded_bytes
                .checked_add(u64::from(block.index_row.uncompressed_len))
            {
                Some(total) => total,
                None => {
                    self.next = self.end;
                    return Some(Err(Error::Overflow("borrowed block decoded-byte count")));
                }
            };
        }
        Some(decoded)
    }

    /// Number of blocks not yet requested from the stream.
    pub fn len(&self) -> usize {
        self.end - self.next
    }

    pub fn is_empty(&self) -> bool {
        self.next == self.end
    }

    fn refill(&mut self) -> Result<()> {
        self.batch_first = self.next;
        self.batch_end = self.next;
        let first = self.archive.index.rows[self.next];
        let batch_shard = self.archive.block_shard_id(self.next);
        let mut end = self.next + 1;
        let mut length = first.compressed_len as usize;
        while end < self.end {
            if self.archive.block_shard_id(end) != batch_shard {
                break;
            }
            let next_length = self.archive.index.rows[end].compressed_len as usize;
            let Some(combined) = length.checked_add(next_length) else {
                break;
            };
            if combined > self.archive.options.prefetch_bytes {
                break;
            }
            length = combined;
            end += 1;
        }
        self.batch_offset = first.compressed_offset;
        let block_file = self.archive.blocks_file_name_for_row(self.next);
        self.archive.source.read_range_into(
            &block_file,
            self.batch_offset,
            length,
            &mut self.batch,
        )?;
        if self.batch.len() != length {
            return Err(Error::InvalidIndex(format!(
                "prefetched block range returned {} bytes, expected {length}",
                self.batch.len()
            )));
        }
        self.io_stats.source_read_calls = self
            .io_stats
            .source_read_calls
            .checked_add(1)
            .ok_or(Error::Overflow("borrowed block source-read count"))?;
        self.io_stats.source_read_bytes = self
            .io_stats
            .source_read_bytes
            .checked_add(
                u64::try_from(length)
                    .map_err(|_| Error::Overflow("borrowed block source-read bytes"))?,
            )
            .ok_or(Error::Overflow("borrowed block source-read bytes"))?;
        self.batch_end = end;
        Ok(())
    }
}

pub struct ScanIterator<'a, S> {
    archive: &'a ArchiveReader<S>,
    filter: &'a CompiledPubkeyFilter,
    blocks: BlockIterator<'a, S>,
}

impl<S: RangeSource> Iterator for ScanIterator<'_, S> {
    type Item = Result<ScannedBlock>;

    fn next(&mut self) -> Option<Self::Item> {
        self.blocks.next().map(|block| {
            block.and_then(|block| self.archive.scan_decoded_block(self.filter, block))
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.blocks.size_hint()
    }
}

impl<S: RangeSource> ExactSizeIterator for ScanIterator<'_, S> {}

pub fn validate_generation_structure<S: RangeSource>(
    source: &S,
    manifest: &GenerationManifest,
    options: &OpenOptions,
) -> Result<ValidatedGeneration> {
    validate_options(options)?;
    manifest.validate()?;
    if !manifest.complete {
        return Err(Error::IncompleteGeneration);
    }
    let required: &[&str] = if manifest.is_definitive_v3() {
        &ARCHIVE_V3_DEFINITIVE_SERVING_NON_BLOCK_REQUIRED_FILES
    } else {
        &REQUIRED_GENERATION_FILES
    };
    for required in required {
        manifest.required_file(required)?;
    }
    validate_manifest_files(source, manifest, options)?;

    validate_generation_layout(source, GenerationLayout::Published(manifest), options)
}

fn validate_operator_trusted_local_structure<S: RangeSource>(
    source: &S,
    descriptor: &OperatorTrustedLocalDescriptor,
    options: &OpenOptions,
) -> Result<ValidatedGeneration> {
    validate_options(options)?;
    if options.hash_verification != HashVerification::SizesOnly {
        return Err(Error::InvalidLocalDescriptor(
            "operator-trusted local readers require HashVerification::SizesOnly".into(),
        ));
    }
    descriptor.validate()?;
    validate_local_descriptor_files(source, descriptor)?;
    validate_generation_layout(source, GenerationLayout::Local(descriptor), options)
}

fn discover_archive_descriptor<S: RangeSource>(
    source: &S,
    identity: ArchiveIdentity,
    source_binding: ArchiveSourceBinding,
) -> Result<ArchiveDescriptor> {
    let mut objects = Vec::with_capacity(
        COMPACT_V2_REQUIRED_OBJECTS.len() + COMPACT_V2_OPTIONAL_OBJECTS.len() + 1,
    );
    if let Some(slot_offsets_size) = source.size(V3_SLOT_OFFSETS_FILE)? {
        for name in ARCHIVE_V3_DEFINITIVE_SERVING_NON_BLOCK_REQUIRED_FILES {
            let size = source
                .size(name)?
                .ok_or_else(|| Error::MissingLocalFile(name.to_owned()))?;
            objects.push((name.to_owned(), size));
        }
        if slot_offsets_size < ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN as u64 {
            return Err(Error::InvalidIndex(format!(
                "slot_offsets.bin is truncated ({slot_offsets_size} bytes)"
            )));
        }
        let header_bytes =
            source.read_range(V3_SLOT_OFFSETS_FILE, 0, ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN)?;
        let header = decode_slot_offsets_v3_header(&header_bytes).map_err(Error::InvalidIndex)?;
        if header.sharded_blocks() {
            for sid in 0..header.shard_count {
                let name = archive_v3_blocks_shard_file_name(sid);
                let size = source
                    .size(&name)?
                    .ok_or_else(|| Error::MissingLocalFile(name.clone()))?;
                objects.push((name, size));
            }
        } else {
            let size = source
                .size(V3_BLOCKS_FILE)?
                .ok_or_else(|| Error::MissingLocalFile(V3_BLOCKS_FILE.to_owned()))?;
            objects.push((V3_BLOCKS_FILE.to_owned(), size));
        }
        for name in [
            ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
            ARCHIVE_V2_POH_FILE,
            ARCHIVE_V2_SHREDDING_FILE,
            ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE,
            ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE,
            FRAME0_SIDECAR_DATA,
            CAR_SLOT_META_FILE,
        ] {
            if let Some(size) = source.size(name)? {
                objects.push((name.to_owned(), size));
            }
        }
    } else {
        for name in COMPACT_V2_REQUIRED_OBJECTS {
            let size = source
                .size(name)?
                .ok_or_else(|| Error::MissingLocalFile(name.to_owned()))?;
            objects.push((name.to_owned(), size));
        }
        for name in COMPACT_V2_OPTIONAL_OBJECTS {
            if let Some(size) = source.size(name)? {
                objects.push((name.to_owned(), size));
            }
        }
    }
    if identity.epoch == 0
        && let Some(size) = source.size(GENESIS_BIN_FILE)?
    {
        objects.push((GENESIS_BIN_FILE.to_owned(), size));
    }
    ArchiveDescriptor::new(identity, objects, source_binding)
}

fn validate_archive_descriptor_structure<S: RangeSource>(
    source: &S,
    descriptor: &ArchiveDescriptor,
    options: &OpenOptions,
) -> Result<ValidatedGeneration> {
    validate_options(options)?;
    descriptor.validate()?;
    for object in &descriptor.objects {
        let actual = source
            .size(&object.name)?
            .ok_or_else(|| Error::MissingLocalFile(object.name.clone()))?;
        if actual != object.size {
            return Err(Error::FileSize {
                name: object.name.clone(),
                expected: object.size,
                actual,
            });
        }
    }
    validate_generation_layout(source, GenerationLayout::ObjectSet(descriptor), options)
}

#[derive(Clone, Copy)]
enum GenerationLayout<'a> {
    Published(&'a GenerationManifest),
    Local(&'a OperatorTrustedLocalDescriptor),
    ObjectSet(&'a ArchiveDescriptor),
}

impl GenerationLayout<'_> {
    fn epoch(self) -> u64 {
        match self {
            Self::Published(manifest) => manifest.epoch,
            Self::Local(descriptor) => descriptor.identity.epoch,
            Self::ObjectSet(descriptor) => descriptor.identity.epoch,
        }
    }

    fn slots_per_epoch(self) -> u64 {
        match self {
            Self::Published(manifest) => manifest.slots_per_epoch,
            Self::Local(descriptor) => descriptor.identity.slots_per_epoch,
            Self::ObjectSet(descriptor) => descriptor.identity.slots_per_epoch,
        }
    }

    fn epoch_start_slot(self) -> u64 {
        match self {
            Self::Published(manifest) => manifest.epoch_start_slot(),
            Self::Local(descriptor) => descriptor.epoch_start_slot(),
            Self::ObjectSet(descriptor) => descriptor.epoch_start_slot(),
        }
    }

    fn file_size(self, name: &str) -> Option<u64> {
        match self {
            Self::Published(manifest) => manifest.file(name).map(|file| file.size),
            Self::Local(descriptor) => descriptor.file(name).map(|file| file.size),
            Self::ObjectSet(descriptor) => descriptor.object(name).map(|object| object.size),
        }
    }

    fn required_file_size(self, name: &str) -> Result<u64> {
        match self {
            Self::Published(manifest) => Ok(manifest.required_file(name)?.size),
            Self::Local(descriptor) => Ok(descriptor.required_file(name)?.size),
            Self::ObjectSet(descriptor) => Ok(descriptor.required_object(name)?.size),
        }
    }

    fn binding(self) -> Result<GenerationBinding> {
        match self {
            Self::Published(manifest) => {
                let registry = manifest.required_file(REGISTRY_FILE)?;
                Ok(GenerationBinding {
                    generation_digest: decode_sha256(&manifest.generation_digest)
                        .map_err(Error::InvalidManifest)?,
                    registry_sha256: decode_sha256(&registry.sha256)
                        .map_err(Error::InvalidManifest)?,
                })
            }
            Self::Local(descriptor) => Ok(operator_trusted_runtime_binding(descriptor)),
            Self::ObjectSet(descriptor) => Ok(object_set_runtime_binding(descriptor)),
        }
    }
}

fn validate_generation_layout<S: RangeSource>(
    source: &S,
    generation: GenerationLayout<'_>,
    options: &OpenOptions,
) -> Result<ValidatedGeneration> {
    let registry_size = generation.required_file_size(REGISTRY_FILE)?;

    if registry_size % 32 != 0 {
        return Err(Error::InvalidRegistry(format!(
            "registry.bin is {} bytes, not a multiple of 32",
            registry_size
        )));
    }
    let registry_entries_u64 = registry_size / 32;
    let registry_entries = u32::try_from(registry_entries_u64).map_err(|_| {
        Error::InvalidRegistry(format!(
            "registry has {registry_entries_u64} entries, exceeding the u32 id space"
        ))
    })?;

    if let Some(slot_offsets_size) = generation.file_size(V3_SLOT_OFFSETS_FILE) {
        return validate_definitive_v3_layout(
            source,
            generation,
            slot_offsets_size,
            registry_entries,
            options,
        );
    }

    let index_size = generation.required_file_size(BLOCK_INDEX_FILE)?;
    let max_index_size = (ARCHIVE_V2_HOT_INDEX_HEADER_LEN as u64)
        .checked_add(
            generation
                .slots_per_epoch()
                .checked_mul(ARCHIVE_V2_HOT_INDEX_ROW_LEN as u64)
                .ok_or(Error::Overflow("maximum block index size"))?,
        )
        .ok_or(Error::Overflow("maximum block index size"))?;
    if index_size > max_index_size {
        return Err(Error::InvalidIndex(format!(
            "index is {} bytes, above the epoch maximum {}",
            index_size, max_index_size
        )));
    }
    let index_length = usize::try_from(index_size)
        .map_err(|_| Error::InvalidIndex("index size exceeds usize".into()))?;
    let index_bytes = source.read_range(BLOCK_INDEX_FILE, 0, index_length)?;
    let blocks_size = generation.required_file_size(BLOCKS_FILE)?;
    let (index, total_signatures, format_version) = parse_and_validate_index(
        &index_bytes,
        blocks_size,
        generation.epoch(),
        generation.slots_per_epoch(),
        generation.epoch_start_slot(),
        options,
    )?;

    let signatures_available = if let Some(signatures_size) = generation.file_size(SIGNATURES_FILE)
    {
        let expected = total_signatures
            .checked_mul(64)
            .ok_or(Error::Overflow("signature sidecar size"))?;
        if signatures_size != expected {
            return Err(Error::InvalidIndex(format!(
                "signatures.bin is {} bytes, expected {} for {} signatures",
                signatures_size, expected, total_signatures
            )));
        }
        true
    } else {
        false
    };

    let metadata_footer = generation.required_file_size(META_FILE)?;
    let (metadata_footer, genesis, meta_flags) = validate_metadata(
        source,
        metadata_footer,
        generation.epoch(),
        &index,
        format_version,
        options,
    )?;
    let genesis_bin = validate_genesis_bin(
        source,
        generation.file_size(GENESIS_BIN_FILE),
        generation.epoch(),
        genesis.as_ref(),
    )?;
    let binding = generation.binding()?;
    Ok(ValidatedGeneration {
        format_version,
        meta_flags,
        index,
        slot_offsets_v3: None,
        genesis,
        genesis_bin,
        metadata_footer,
        binding,
        registry_entries,
        total_signatures,
        signatures_available,
    })
}

fn validate_definitive_v3_layout<S: RangeSource>(
    source: &S,
    generation: GenerationLayout<'_>,
    slot_offsets_size: u64,
    registry_entries: u32,
    _options: &OpenOptions,
) -> Result<ValidatedGeneration> {
    let max_slot_offsets_size = (ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN as u64)
        .checked_add(
            generation
                .slots_per_epoch()
                .checked_mul(ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN_V4 as u64)
                .ok_or(Error::Overflow("maximum slot_offsets size"))?,
        )
        .ok_or(Error::Overflow("maximum slot_offsets size"))?;
    if slot_offsets_size > max_slot_offsets_size {
        return Err(Error::InvalidIndex(format!(
            "slot_offsets.bin is {slot_offsets_size} bytes, above epoch maximum {max_slot_offsets_size}"
        )));
    }
    let slot_offsets_len = usize::try_from(slot_offsets_size)
        .map_err(|_| Error::InvalidIndex("slot_offsets.bin size exceeds usize".into()))?;
    let slot_offsets_bytes = source.read_range(V3_SLOT_OFFSETS_FILE, 0, slot_offsets_len)?;
    let (header, entries) =
        parse_slot_offsets_v3_file(&slot_offsets_bytes).map_err(Error::InvalidIndex)?;

    if u64::from(header.epoch) != generation.epoch() {
        return Err(Error::InvalidIndex(format!(
            "slot_offsets.bin epoch {} != expected {}",
            header.epoch,
            generation.epoch()
        )));
    }
    if u64::from(header.slot_count) != generation.slots_per_epoch() {
        return Err(Error::InvalidIndex(format!(
            "slot_offsets.bin slot_count {} != expected {}",
            header.slot_count,
            generation.slots_per_epoch()
        )));
    }
    if header.first_slot != generation.epoch_start_slot() {
        return Err(Error::InvalidIndex(format!(
            "slot_offsets.bin first_slot {} != expected {}",
            header.first_slot,
            generation.epoch_start_slot()
        )));
    }
    if !header.canonical_v3()
        || !header.compact_hot_payload()
        || !header.inline_signatures()
        || !(header.frame0_v4() || header.frame0_v5() || header.frame0_v6())
    {
        return Err(Error::InvalidIndex(format!(
            "slot_offsets.bin missing required Definitive V3 flags: {:#x}",
            header.flags
        )));
    }
    if header.registry_pubkey_count != registry_entries {
        return Err(Error::InvalidRegistry(format!(
            "slot_offsets.bin registry_pubkey_count {} != registry.bin entries {registry_entries}",
            header.registry_pubkey_count
        )));
    }
    let shard_lengths =
        slot_offsets_v3_shard_lengths(&header, &entries).map_err(Error::InvalidIndex)?;
    let blocks_size = if header.sharded_blocks() {
        if generation.file_size(V3_BLOCKS_FILE).is_some() {
            return Err(Error::InvalidIndex(
                "sharded Definitive V3 archive cannot also contain monolithic blocks.zstd".into(),
            ));
        }
        let mut total = 0u64;
        for (sid, &expected_len) in shard_lengths.iter().enumerate() {
            let shard_name = archive_v3_blocks_shard_file_name(sid as u16);
            let actual_len = generation.required_file_size(&shard_name)?;
            if actual_len != expected_len {
                return Err(Error::InvalidIndex(format!(
                    "slot_offsets.bin expects {shard_name} to be {expected_len} bytes, actual {actual_len}"
                )));
            }
            total = total
                .checked_add(actual_len)
                .ok_or(Error::Overflow("sharded blocks total bytes"))?;
        }
        // Fail closed if an extra shard beyond shard_count is listed.
        if header.shard_count < blockzilla_archive_v2::ARCHIVE_V3_SLOT_OFFSETS_MAX_SHARDS {
            let extra = archive_v3_blocks_shard_file_name(header.shard_count);
            if generation.file_size(&extra).is_some() {
                return Err(Error::InvalidIndex(format!(
                    "unexpected extra shard {extra} beyond slot_offsets shard_count {}",
                    header.shard_count
                )));
            }
        }
        total
    } else {
        if generation
            .file_size(&archive_v3_blocks_shard_file_name(0))
            .is_some()
        {
            return Err(Error::InvalidIndex(
                "monolithic Definitive V3 archive cannot contain sharded blocks-000.zstd".into(),
            ));
        }
        generation.required_file_size(V3_BLOCKS_FILE)?
    };
    if header.blocks_bytes != blocks_size {
        return Err(Error::InvalidIndex(format!(
            "slot_offsets.bin blocks_bytes {} != blocks size {blocks_size}",
            header.blocks_bytes
        )));
    }
    let bhr_size = generation.required_file_size(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE)?;
    if header.blockhash_registry_bytes() != bhr_size {
        return Err(Error::InvalidIndex(format!(
            "slot_offsets.bin expects blockhash_registry.bin {} bytes, actual {bhr_size}",
            header.blockhash_registry_bytes()
        )));
    }
    let vhr_actual = generation.file_size(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE);
    if header.vote_hash_row_len == 0 {
        if vhr_actual.is_some() {
            return Err(Error::InvalidIndex(
                "slot_offsets.bin declares vote_hash_row_len == 0, but vote_hash_registry.bin is present"
                    .into(),
            ));
        }
    } else {
        let Some(actual) = vhr_actual else {
            return Err(Error::MissingFile(
                ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE.to_owned(),
            ));
        };
        if header.vote_hash_registry_bytes() != actual {
            return Err(Error::InvalidIndex(format!(
                "slot_offsets.bin expects vote_hash_registry.bin {} bytes, actual {actual}",
                header.vote_hash_registry_bytes()
            )));
        }
    }

    let mut rows = Vec::with_capacity(entries.len());
    let mut total_signatures = 0u64;
    for entry in &entries {
        let compressed_len = entry
            .row
            .compressed_len_for(&header)
            .map_err(Error::InvalidIndex)?;
        rows.push(ArchiveV2HotBlockIndexRow {
            block_id: entry.row.block_id,
            slot: entry.slot,
            compressed_offset: entry.row.byte_offset(&header),
            compressed_len,
            uncompressed_len: 0,
            tx_count: 0,
            first_tx_ordinal: 0,
            signature_count: entry.row.signature_count,
            first_signature_ordinal: total_signatures,
        });
        total_signatures = total_signatures
            .checked_add(u64::from(entry.row.signature_count))
            .ok_or(Error::Overflow("Definitive V3 total signatures"))?;
    }

    let mut meta_flags = WINCODE_ARCHIVE_V2_FLAG_LEB128
        | WINCODE_ARCHIVE_V2_FLAG_ALL_PUBKEY_REF_COUNTS
        | WINCODE_ARCHIVE_V3_FLAG_COMPACT_HOT_PAYLOAD;
    if header.first_seen_registry() {
        meta_flags |= WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY;
    }
    if header.has_replay_backfilled_metadata() {
        meta_flags |= WINCODE_ARCHIVE_V3_FLAG_HAS_REPLAY_BACKFILLED_METADATA;
    }

    let index = ArchiveV2HotBlockIndex {
        level: i32::from(header.zstd_level),
        flags: ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD,
        blob_file_bytes: blocks_size,
        rows,
    };

    let genesis_bin = if let Some(file_size) = generation.file_size(GENESIS_BIN_FILE) {
        if generation.epoch() != 0 {
            return Err(Error::InvalidMetadata(format!(
                "{GENESIS_BIN_FILE} is only valid for epoch 0"
            )));
        }
        let length = usize::try_from(file_size)
            .map_err(|_| Error::InvalidMetadata("genesis.bin size exceeds usize".into()))?;
        if length == 0 || length > MAX_GENESIS_BIN_BYTES {
            return Err(Error::InvalidMetadata(format!(
                "{GENESIS_BIN_FILE} size {length} is invalid (must be 1..={MAX_GENESIS_BIN_BYTES})"
            )));
        }
        let bytes = source.read_range(GENESIS_BIN_FILE, 0, length)?;
        if header.hash_prefix() == 1
            && bhr_size >= (ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN + 32) as u64
        {
            let bhr_genesis = source.read_range(
                ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
                ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN as u64,
                32,
            )?;
            let actual_hash: [u8; 32] = Sha256::digest(&bytes).into();
            if bhr_genesis.as_slice() != actual_hash {
                return Err(Error::InvalidMetadata(
                    "Definitive V3 epoch 0 genesis.bin SHA-256 does not match BZBHR001 record 0"
                        .into(),
                ));
            }
        }
        Some(bytes)
    } else {
        None
    };

    let metadata_footer = WincodeArchiveV2Footer {
        blocks: entries.len() as u64,
        transactions: 0,
        entries: 0,
        rewards: 0,
        dataframes: 0,
        subset_nodes_ignored: 0,
        epoch_nodes_ignored: 0,
        car_entries: 0,
        car_payload_bytes: 0,
        decoded_node_payload_bytes: 0,
        tx_source_bytes: 0,
        metadata_source_bytes: 0,
        rewards_source_bytes: 0,
        tx_raw_fallbacks: 0,
        metadata_raw_fallbacks: 0,
        rewards_raw_fallbacks: 0,
        nonce_recent_blockhashes: 0,
        decode_errors: Vec::new(),
    };
    let binding = generation.binding()?;
    Ok(ValidatedGeneration {
        format_version: ArchiveFormatVersion::CanonicalV3,
        meta_flags,
        index,
        slot_offsets_v3: Some(DefinitiveV3SlotIndex {
            header,
            entries,
            shard_lengths,
        }),
        genesis: None,
        genesis_bin,
        metadata_footer,
        binding,
        registry_entries,
        total_signatures,
        signatures_available: true,
    })
}

fn validate_local_descriptor_files<S: RangeSource>(
    source: &S,
    descriptor: &OperatorTrustedLocalDescriptor,
) -> Result<()> {
    for file in &descriptor.files {
        let actual = source
            .size(&file.name)?
            .ok_or_else(|| Error::MissingLocalFile(file.name.clone()))?;
        if actual != file.size {
            return Err(Error::FileSize {
                name: file.name.clone(),
                expected: file.size,
                actual,
            });
        }
    }
    Ok(())
}

fn operator_trusted_runtime_binding(
    descriptor: &OperatorTrustedLocalDescriptor,
) -> GenerationBinding {
    const DOMAIN: &[u8] = b"blockzilla/operator-trusted-local-runtime-binding/v1\0";
    let mut files: Vec<_> = descriptor.files.iter().collect();
    files.sort_unstable_by(|left, right| left.name.as_bytes().cmp(right.name.as_bytes()));
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN);
    for value in [
        descriptor.identity.cluster_id.as_bytes(),
        descriptor.identity.generation_id.as_bytes(),
    ] {
        hasher.update((value.len() as u64).to_le_bytes());
        hasher.update(value);
    }
    hasher.update(descriptor.identity.epoch.to_le_bytes());
    hasher.update(descriptor.identity.slots_per_epoch.to_le_bytes());
    for file in files {
        hasher.update((file.name.len() as u64).to_le_bytes());
        hasher.update(file.name.as_bytes());
        hasher.update(file.size.to_le_bytes());
    }
    let generation_digest: [u8; 32] = hasher.finalize().into();

    let mut registry_hasher = Sha256::new();
    registry_hasher.update(DOMAIN);
    registry_hasher.update(b"registry-size\0");
    registry_hasher.update(generation_digest);
    registry_hasher.update(
        descriptor
            .required_file(REGISTRY_FILE)
            .expect("validated local descriptor has registry.bin")
            .size
            .to_le_bytes(),
    );
    GenerationBinding {
        generation_digest,
        registry_sha256: registry_hasher.finalize().into(),
    }
}

fn object_set_runtime_binding(descriptor: &ArchiveDescriptor) -> GenerationBinding {
    const OBJECT_SET_DOMAIN: &[u8] = b"blockzilla/compact-v2/object-set-runtime-binding/v1\0";
    const PINNED_LOCAL_DOMAIN: &[u8] = b"blockzilla/compact-v2/pinned-local-runtime-binding/v1\0";
    let mut objects: Vec<_> = descriptor.objects.iter().collect();
    objects.sort_unstable_by(|left, right| left.name.as_bytes().cmp(right.name.as_bytes()));
    let mut hasher = Sha256::new();
    let source_id = match &descriptor.source_binding {
        ArchiveSourceBinding::PinnedLocal => {
            hasher.update(PINNED_LOCAL_DOMAIN);
            None
        }
        ArchiveSourceBinding::StrongEtags { object_set_id } => {
            hasher.update(OBJECT_SET_DOMAIN);
            Some(object_set_id.as_bytes())
        }
    };
    for value in [
        descriptor.identity.cluster_id.as_bytes(),
        descriptor.identity.generation_id.as_bytes(),
    ] {
        hasher.update((value.len() as u64).to_le_bytes());
        hasher.update(value);
    }
    if let Some(source_id) = source_id {
        hasher.update((source_id.len() as u64).to_le_bytes());
        hasher.update(source_id);
    }
    hasher.update(descriptor.identity.epoch.to_le_bytes());
    hasher.update(descriptor.identity.slots_per_epoch.to_le_bytes());
    for object in objects {
        hasher.update((object.name.len() as u64).to_le_bytes());
        hasher.update(object.name.as_bytes());
        hasher.update(object.size.to_le_bytes());
    }
    let generation_digest: [u8; 32] = hasher.finalize().into();

    let mut registry_binding = Sha256::new();
    registry_binding.update(match &descriptor.source_binding {
        ArchiveSourceBinding::PinnedLocal => PINNED_LOCAL_DOMAIN,
        ArchiveSourceBinding::StrongEtags { .. } => OBJECT_SET_DOMAIN,
    });
    registry_binding.update(b"registry-object\0");
    registry_binding.update(generation_digest);
    registry_binding.update(
        descriptor
            .required_object(REGISTRY_FILE)
            .expect("validated descriptor has registry.bin")
            .size
            .to_le_bytes(),
    );
    GenerationBinding {
        generation_digest,
        registry_sha256: registry_binding.finalize().into(),
    }
}

fn validate_options(options: &OpenOptions) -> Result<()> {
    if options.io_chunk_size == 0
        || options.max_block_bytes == 0
        || options.max_compressed_frame_bytes == 0
        || options.max_meta_frame_bytes == 0
        || options.prefetch_bytes == 0
    {
        return Err(Error::InvalidManifest(
            "reader size limits must be non-zero".into(),
        ));
    }
    if options.prefetch_bytes > MAX_GATEWAY_RANGE_BYTES {
        return Err(Error::InvalidManifest(format!(
            "prefetch_bytes {} exceeds the gateway's {} byte range limit",
            options.prefetch_bytes, MAX_GATEWAY_RANGE_BYTES
        )));
    }
    Ok(())
}

fn validate_manifest_files<S: RangeSource>(
    source: &S,
    manifest: &GenerationManifest,
    options: &OpenOptions,
) -> Result<()> {
    for file in &manifest.files {
        let actual = source
            .size(&file.name)?
            .ok_or_else(|| Error::MissingFile(file.name.clone()))?;
        if actual != file.size {
            return Err(Error::FileSize {
                name: file.name.clone(),
                expected: file.size,
                actual,
            });
        }
        let verify_hash = match options.hash_verification {
            HashVerification::AllFiles => true,
            HashVerification::ControlFiles => {
                matches!(
                    file.name.as_str(),
                    BLOCK_INDEX_FILE
                        | META_FILE
                        | REGISTRY_FILE
                        | GENESIS_BIN_FILE
                        | V3_SLOT_OFFSETS_FILE
                        | ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE
                        | ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE
                )
            }
            HashVerification::SizesOnly => false,
        };
        if verify_hash {
            let actual_hash =
                hash_source_file(source, &file.name, file.size, options.io_chunk_size)?;
            if actual_hash != file.sha256 {
                return Err(Error::FileHash {
                    name: file.name.clone(),
                    expected: file.sha256.clone(),
                    actual: actual_hash,
                });
            }
        }
    }
    Ok(())
}

fn validate_genesis_bin<S: RangeSource>(
    source: &S,
    file_size: Option<u64>,
    epoch: u64,
    inline: Option<&WincodeArchiveV2Genesis>,
) -> Result<Option<Vec<u8>>> {
    let Some(file_size) = file_size else {
        return Ok(None);
    };
    if epoch != 0 {
        return Err(Error::InvalidMetadata(format!(
            "{GENESIS_BIN_FILE} is only valid for epoch 0"
        )));
    }
    let inline = inline.ok_or_else(|| {
        Error::InvalidMetadata(format!(
            "{GENESIS_BIN_FILE} is published without inline genesis metadata"
        ))
    })?;
    let length = usize::try_from(file_size)
        .map_err(|_| Error::InvalidMetadata("genesis.bin size exceeds usize".into()))?;
    if length > MAX_GENESIS_BIN_BYTES {
        return Err(Error::InvalidMetadata(format!(
            "{GENESIS_BIN_FILE} is {length} bytes, above the {MAX_GENESIS_BIN_BYTES} byte limit"
        )));
    }
    if file_size != inline.genesis_bin_len {
        return Err(Error::InvalidMetadata(format!(
            "{GENESIS_BIN_FILE} is {} bytes, inline genesis reports {}",
            file_size, inline.genesis_bin_len
        )));
    }
    let bytes = source.read_range(GENESIS_BIN_FILE, 0, length)?;
    let hash: [u8; 32] = Sha256::digest(&bytes).into();
    if hash != inline.genesis_hash {
        return Err(Error::InvalidMetadata(format!(
            "{GENESIS_BIN_FILE} hash does not match inline genesis metadata"
        )));
    }
    Ok(Some(bytes))
}

fn hash_source_file<S: RangeSource>(
    source: &S,
    name: &str,
    size: u64,
    chunk_size: usize,
) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut offset = 0u64;
    while offset < size {
        let length = usize::try_from((size - offset).min(chunk_size as u64))
            .expect("hash chunk is bounded by usize");
        hasher.update(source.read_range(name, offset, length)?);
        offset += length as u64;
    }
    Ok(hex_lower(&hasher.finalize()))
}

pub(crate) fn parse_and_validate_index(
    bytes: &[u8],
    blocks_size: u64,
    epoch: u64,
    slots_per_epoch: u64,
    default_epoch_first_slot: u64,
    options: &OpenOptions,
) -> Result<(ArchiveV2HotBlockIndex, u64, ArchiveFormatVersion)> {
    if bytes.len() < ARCHIVE_V2_HOT_INDEX_HEADER_LEN {
        return Err(Error::InvalidIndex("index header is truncated".into()));
    }
    if &bytes[..8] != ARCHIVE_V2_HOT_INDEX_MAGIC {
        return Err(Error::InvalidIndex("bad index magic".into()));
    }
    let version = u16::from_le_bytes(bytes[8..10].try_into().unwrap());
    let format_version = match version {
        ARCHIVE_V2_HOT_INDEX_VERSION => ArchiveFormatVersion::V2,
        ARCHIVE_V3_HOT_INDEX_VERSION => ArchiveFormatVersion::CanonicalV3,
        _ => {
            return Err(Error::InvalidIndex(format!(
                "unsupported index version {version}"
            )));
        }
    };
    if bytes[10..12] != [0, 0] {
        return Err(Error::InvalidIndex(
            "index header reserved bytes are non-zero".into(),
        ));
    }
    let row_count = u64::from_le_bytes(bytes[12..20].try_into().unwrap());
    let blob_file_bytes = u64::from_le_bytes(bytes[20..28].try_into().unwrap());
    let level = i32::from_le_bytes(bytes[28..32].try_into().unwrap());
    let flags = u32::from_le_bytes(bytes[32..36].try_into().unwrap());
    if format_version == ArchiveFormatVersion::CanonicalV3 && !is_valid_archive_v3_zstd_level(level)
    {
        return Err(Error::InvalidIndex(format!(
            "Canonical V3 index requires zstd level 3, 6, or -1, got {level}"
        )));
    }
    let unsupported_flags =
        flags & (ARCHIVE_V2_HOT_INDEX_FLAG_DICTIONARY | ARCHIVE_V2_HOT_INDEX_FLAG_RAW_BLOCKS);
    if unsupported_flags != 0 {
        return Err(Error::InvalidIndex(format!(
            "reader requires independent dictionary-free zstd frames; flags={flags:#x}"
        )));
    }
    let allowed_flags = if format_version == ArchiveFormatVersion::CanonicalV3 {
        ARCHIVE_V3_HOT_INDEX_KNOWN_FLAGS
    } else {
        0
    };
    if flags & !allowed_flags != 0 {
        return Err(Error::InvalidIndex(format!(
            "unknown index flags {flags:#x}"
        )));
    }
    if blob_file_bytes != blocks_size {
        return Err(Error::InvalidIndex(format!(
            "index declares {blob_file_bytes} block bytes, manifest declares {blocks_size}"
        )));
    }
    if row_count > slots_per_epoch {
        return Err(Error::InvalidIndex(format!(
            "index has {row_count} rows for {} epoch slots",
            slots_per_epoch
        )));
    }
    let expected_length = (ARCHIVE_V2_HOT_INDEX_HEADER_LEN as u64)
        .checked_add(
            row_count
                .checked_mul(ARCHIVE_V2_HOT_INDEX_ROW_LEN as u64)
                .ok_or(Error::Overflow("block index rows"))?,
        )
        .ok_or(Error::Overflow("block index length"))?;
    if bytes.len() as u64 != expected_length {
        return Err(Error::InvalidIndex(format!(
            "index is {} bytes, expected {expected_length}",
            bytes.len()
        )));
    }

    let epoch_first_slot = options.epoch_first_slot.unwrap_or(default_epoch_first_slot);
    let epoch_last_slot = epoch_first_slot
        .checked_add(slots_per_epoch - 1)
        .ok_or(Error::Overflow("explicit epoch slot range"))?;
    let mut rows = Vec::with_capacity(row_count as usize);
    let mut expected_offset = 0u64;
    let mut expected_tx_ordinal = 0u64;
    let mut expected_signature_ordinal = 0u64;
    let mut previous_slot = None;
    for (number, row_bytes) in bytes[ARCHIVE_V2_HOT_INDEX_HEADER_LEN..]
        .chunks_exact(ARCHIVE_V2_HOT_INDEX_ROW_LEN)
        .enumerate()
    {
        let row = ArchiveV2HotBlockIndexRow {
            block_id: u32::from_le_bytes(row_bytes[0..4].try_into().unwrap()),
            slot: u64::from_le_bytes(row_bytes[4..12].try_into().unwrap()),
            compressed_offset: u64::from_le_bytes(row_bytes[12..20].try_into().unwrap()),
            compressed_len: u32::from_le_bytes(row_bytes[20..24].try_into().unwrap()),
            uncompressed_len: u32::from_le_bytes(row_bytes[24..28].try_into().unwrap()),
            tx_count: u32::from_le_bytes(row_bytes[28..32].try_into().unwrap()),
            first_tx_ordinal: u64::from_le_bytes(row_bytes[32..40].try_into().unwrap()),
            first_signature_ordinal: u64::from_le_bytes(row_bytes[40..48].try_into().unwrap()),
            signature_count: u32::from_le_bytes(row_bytes[48..52].try_into().unwrap()),
        };
        let expected_block_id = u32::try_from(number)
            .map_err(|_| Error::InvalidIndex("block id exceeds u32".into()))?;
        if row.block_id != expected_block_id {
            return Err(Error::InvalidIndex(format!(
                "row {number} has block_id {}, expected {expected_block_id}",
                row.block_id
            )));
        }
        if row.slot < epoch_first_slot || row.slot > epoch_last_slot {
            return Err(Error::InvalidIndex(format!(
                "slot {} is outside epoch {} range {}..={}",
                row.slot, epoch, epoch_first_slot, epoch_last_slot
            )));
        }
        if previous_slot.is_some_and(|slot| row.slot <= slot) {
            return Err(Error::InvalidIndex(format!(
                "slots are not strictly increasing at {}",
                row.slot
            )));
        }
        if row.compressed_len == 0 || row.uncompressed_len == 0 {
            return Err(Error::InvalidIndex(format!(
                "slot {} has an empty block frame",
                row.slot
            )));
        }
        if row.uncompressed_len as usize > options.max_block_bytes {
            return Err(Error::InvalidIndex(format!(
                "slot {} declares {} uncompressed bytes above the {} byte limit",
                row.slot, row.uncompressed_len, options.max_block_bytes
            )));
        }
        if row.compressed_len as usize > options.max_compressed_frame_bytes {
            return Err(Error::InvalidIndex(format!(
                "slot {} declares {} compressed bytes above the {} byte limit",
                row.slot, row.compressed_len, options.max_compressed_frame_bytes
            )));
        }
        if row.compressed_offset != expected_offset {
            return Err(Error::InvalidIndex(format!(
                "slot {} starts at {}, expected contiguous offset {}",
                row.slot, row.compressed_offset, expected_offset
            )));
        }
        expected_offset = expected_offset
            .checked_add(u64::from(row.compressed_len))
            .ok_or(Error::Overflow("compressed block range"))?;
        if expected_offset > blocks_size {
            return Err(Error::InvalidIndex(format!(
                "slot {} block range exceeds blocks file",
                row.slot
            )));
        }
        if row.first_tx_ordinal != expected_tx_ordinal {
            return Err(Error::InvalidIndex(format!(
                "slot {} first_tx_ordinal is {}, expected {}",
                row.slot, row.first_tx_ordinal, expected_tx_ordinal
            )));
        }
        expected_tx_ordinal = expected_tx_ordinal
            .checked_add(u64::from(row.tx_count))
            .ok_or(Error::Overflow("transaction ordinal"))?;
        if row.first_signature_ordinal != expected_signature_ordinal {
            return Err(Error::InvalidIndex(format!(
                "slot {} first_signature_ordinal is {}, expected {}",
                row.slot, row.first_signature_ordinal, expected_signature_ordinal
            )));
        }
        expected_signature_ordinal = expected_signature_ordinal
            .checked_add(u64::from(row.signature_count))
            .ok_or(Error::Overflow("signature ordinal"))?;
        previous_slot = Some(row.slot);
        rows.push(row);
    }
    if expected_offset != blocks_size {
        return Err(Error::InvalidIndex(format!(
            "indexed frames cover {expected_offset} bytes, blocks file has {blocks_size}"
        )));
    }
    Ok((
        ArchiveV2HotBlockIndex {
            blob_file_bytes,
            level,
            flags,
            rows,
        },
        expected_signature_ordinal,
        format_version,
    ))
}

fn validate_metadata<S: RangeSource>(
    source: &S,
    metadata_size: u64,
    epoch: u64,
    index: &ArchiveV2HotBlockIndex,
    expected_format: ArchiveFormatVersion,
    options: &OpenOptions,
) -> Result<(WincodeArchiveV2Footer, Option<WincodeArchiveV2Genesis>, u32)> {
    let mut reader =
        RangeSourceReader::new(source, META_FILE, metadata_size, options.io_chunk_size);
    let mut position = 0usize;
    let mut saw_genesis = false;
    let mut genesis = None;
    let mut footer = None;
    let mut header_flags = None;
    while let Some(mut frame) = read_frame(&mut reader, options.max_meta_frame_bytes)? {
        let record = decode_hot_metadata_record(&mut frame, epoch, position, expected_format)?;
        if footer.is_some() {
            return Err(Error::InvalidMetadata(
                "metadata contains records after its footer".into(),
            ));
        }
        match (position, record) {
            (0, ArchiveV2HotMetaRecord::Header(header)) => {
                match expected_format {
                    ArchiveFormatVersion::CanonicalV3 => {
                        if header.version != WINCODE_ARCHIVE_V3_HOT_BLOCK_VERSION {
                            return Err(Error::InvalidMetadata(format!(
                                "Canonical V3 metadata version must be {}, got {}",
                                WINCODE_ARCHIVE_V3_HOT_BLOCK_VERSION, header.version
                            )));
                        }
                        if header.flags & WINCODE_ARCHIVE_V2_FLAG_LEB128 == 0 {
                            return Err(Error::InvalidMetadata(
                                "Canonical V3 metadata header does not declare LEB128 encoding"
                                    .into(),
                            ));
                        }
                        if header.flags & WINCODE_ARCHIVE_V2_FLAG_NO_REGISTRY != 0 {
                            return Err(Error::InvalidMetadata(
                                "Canonical V3 metadata describes a no-registry archive".into(),
                            ));
                        }
                        if header.flags & !WINCODE_ARCHIVE_V3_KNOWN_META_FLAGS != 0 {
                            return Err(Error::InvalidMetadata(format!(
                                "Canonical V3 metadata header has forbidden/unknown flags {:#x}",
                                header.flags & !WINCODE_ARCHIVE_V3_KNOWN_META_FLAGS
                            )));
                        }
                        let index_compact =
                            (index.flags & ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD) != 0;
                        let meta_compact =
                            (header.flags & WINCODE_ARCHIVE_V3_FLAG_COMPACT_HOT_PAYLOAD) != 0;
                        if index_compact != meta_compact {
                            return Err(Error::InvalidMetadata(format!(
                                "Canonical V3 index COMPACT_HOT_PAYLOAD ({index_compact}) disagrees with meta.wincode flag ({meta_compact})"
                            )));
                        }
                    }
                    ArchiveFormatVersion::V2 => {
                        if header.version != WINCODE_ARCHIVE_V2_HOT_BLOCK_VERSION {
                            return Err(Error::InvalidMetadata(format!(
                                "unsupported hot-block metadata version {}",
                                header.version
                            )));
                        }
                        if header.flags & WINCODE_ARCHIVE_V2_FLAG_LEB128 == 0 {
                            return Err(Error::InvalidMetadata(
                                "metadata header does not declare LEB128 encoding".into(),
                            ));
                        }
                        if header.flags & WINCODE_ARCHIVE_V2_FLAG_NO_REGISTRY != 0 {
                            return Err(Error::InvalidMetadata(
                                "metadata describes a no-registry archive".into(),
                            ));
                        }
                        let known_flags = WINCODE_ARCHIVE_V2_FLAG_LEB128
                            | WINCODE_ARCHIVE_V2_FLAG_NO_REGISTRY
                            | WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY
                            | WINCODE_ARCHIVE_V2_FLAG_ALL_PUBKEY_REF_COUNTS;
                        if header.flags & !known_flags != 0 {
                            return Err(Error::InvalidMetadata(format!(
                                "metadata header has unknown flags {:#x}",
                                header.flags & !known_flags
                            )));
                        }
                    }
                }
                header_flags = Some(header.flags);
            }
            (0, _) => {
                return Err(Error::InvalidMetadata(
                    "metadata does not begin with a header".into(),
                ));
            }
            (_, ArchiveV2HotMetaRecord::Header(_)) => {
                return Err(Error::InvalidMetadata("duplicate metadata header".into()));
            }
            (_, ArchiveV2HotMetaRecord::Genesis(value)) => {
                if saw_genesis || epoch != 0 {
                    return Err(Error::InvalidMetadata(
                        "unexpected or duplicate genesis metadata".into(),
                    ));
                }
                saw_genesis = true;
                genesis = Some(value);
            }
            (_, ArchiveV2HotMetaRecord::Footer(value)) => footer = Some(value),
        }
        position += 1;
    }
    if expected_format == ArchiveFormatVersion::CanonicalV3 && epoch == 0 && genesis.is_none() {
        return Err(Error::InvalidMetadata(
            "Canonical V3 epoch 0 metadata must contain inline Genesis record".into(),
        ));
    }
    let meta_flags = header_flags
        .ok_or_else(|| Error::InvalidMetadata("metadata does not begin with a header".into()))?;
    let footer =
        footer.ok_or_else(|| Error::InvalidMetadata("metadata does not end in a footer".into()))?;
    let transactions = index.rows.iter().try_fold(0u64, |total, row| {
        total
            .checked_add(u64::from(row.tx_count))
            .ok_or(Error::Overflow("metadata transaction total"))
    })?;
    if footer.blocks != index.rows.len() as u64 || footer.transactions != transactions {
        return Err(Error::InvalidMetadata(format!(
            "footer reports {} blocks/{} transactions; index reports {}/{}",
            footer.blocks,
            footer.transactions,
            index.rows.len(),
            transactions
        )));
    }
    Ok((footer, genesis, meta_flags))
}

fn decode_hot_metadata_record(
    frame: &mut [u8],
    epoch: u64,
    position: usize,
    expected_format: ArchiveFormatVersion,
) -> Result<ArchiveV2HotMetaRecord> {
    // One historical epoch-0 Archive V2 generation encoded its Genesis record
    // with discriminant 4. Interpret that byte only in V2 at the one position where
    // Genesis is valid; Canonical V3 requires canonical discriminant 1.
    if expected_format == ArchiveFormatVersion::V2
        && epoch == 0
        && position == 1
        && frame.first() == Some(&HISTORICAL_EPOCH0_HOT_META_GENESIS_TAG)
    {
        frame[0] = ARCHIVE_V2_HOT_META_GENESIS_TAG;
    }

    wincode::config::deserialize(frame, wincode_leb128_config())
        .map_err(|error| Error::InvalidMetadata(format!("decode record {position}: {error}")))
}

fn read_frame(reader: &mut impl Read, max_length: usize) -> Result<Option<Vec<u8>>> {
    let Some(first) = read_byte(reader)? else {
        return Ok(None);
    };
    let mut length = u32::from(first & 0x7f);
    let mut byte = first;
    let mut shift = 7u32;
    while byte & 0x80 != 0 {
        if shift > 28 {
            return Err(Error::InvalidMetadata(
                "metadata frame length varint overflows u32".into(),
            ));
        }
        byte = read_byte(reader)?
            .ok_or_else(|| Error::InvalidMetadata("truncated metadata frame length".into()))?;
        if shift == 28 && byte & 0xf0 != 0 {
            return Err(Error::InvalidMetadata(
                "metadata frame length varint overflows u32".into(),
            ));
        }
        length |= u32::from(byte & 0x7f) << shift;
        shift += 7;
    }
    let length = length as usize;
    if length > max_length {
        return Err(Error::InvalidMetadata(format!(
            "metadata frame is {length} bytes, above the {max_length} byte limit"
        )));
    }
    let mut bytes = vec![0u8; length];
    reader
        .read_exact(&mut bytes)
        .map_err(|error| Error::InvalidMetadata(format!("truncated metadata frame: {error}")))?;
    Ok(Some(bytes))
}

fn read_byte(reader: &mut impl Read) -> Result<Option<u8>> {
    let mut byte = [0u8; 1];
    match reader.read(&mut byte) {
        Ok(0) => Ok(None),
        Ok(1) => Ok(Some(byte[0])),
        Ok(_) => unreachable!("one-byte buffer"),
        Err(error) => Err(Error::InvalidMetadata(format!("read metadata: {error}"))),
    }
}

fn validate_decoded_block(
    index: &ArchiveV2HotBlockIndexRow,
    block: &ArchiveV2HotBlockBlob,
    format_version: ArchiveFormatVersion,
    meta_flags: u32,
) -> Result<()> {
    validate_decoded_block_parts(
        index,
        &block.header,
        block.tx_count,
        block.tx_rows.len(),
        block.tx_rows.iter().copied(),
        &block.message_bytes,
        &block.metadata_bytes,
        format_version,
        meta_flags,
    )
}

fn validate_borrowed_decoded_block(
    index: &ArchiveV2HotBlockIndexRow,
    block: &BorrowedDecodedBlockPayload<'_>,
    format_version: ArchiveFormatVersion,
    meta_flags: u32,
) -> Result<()> {
    match block {
        BorrowedDecodedBlockPayload::Current(block) => validate_decoded_block_parts(
            index,
            &block.header,
            block.tx_count,
            block.tx_rows_len(),
            block.tx_rows(),
            block.message_bytes,
            block.metadata_bytes,
            format_version,
            meta_flags,
        ),
        BorrowedDecodedBlockPayload::CurrentWithoutRewards(block) => validate_decoded_block_parts(
            index,
            &block.header,
            block.tx_count,
            block.tx_rows_len(),
            block.tx_rows(),
            block.message_bytes,
            block.metadata_bytes,
            format_version,
            meta_flags,
        ),
        BorrowedDecodedBlockPayload::CompactV3(block)
        | BorrowedDecodedBlockPayload::OwnedFallback(block) => {
            validate_decoded_block(index, block, format_version, meta_flags)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_decoded_block_parts(
    index: &ArchiveV2HotBlockIndexRow,
    header: &ArchiveV2HotBlockHeader,
    tx_count: u32,
    tx_rows_len: usize,
    tx_rows: impl ExactSizeIterator<Item = ArchiveV2HotTxRow>,
    message_bytes: &[u8],
    metadata_bytes: &[u8],
    format_version: ArchiveFormatVersion,
    meta_flags: u32,
) -> Result<()> {
    let fail = |message: String| Error::InvalidBlock {
        slot: index.slot,
        message,
    };
    if header.slot != index.slot {
        return Err(fail(format!(
            "payload slot {} does not match index",
            header.slot
        )));
    }
    if tx_count != index.tx_count || tx_rows_len != index.tx_count as usize {
        return Err(fail(format!(
            "payload has tx_count {}/{} rows, index declares {}",
            tx_count, tx_rows_len, index.tx_count
        )));
    }
    let mut signatures = 0u32;
    let mut expected_message_offset = 0u32;
    let mut expected_metadata_offset = 0u32;
    for (number, row) in tx_rows.enumerate() {
        if row.tx_index != number as u32 {
            return Err(fail(format!(
                "transaction row {number} has tx_index {}",
                row.tx_index
            )));
        }
        if row.reserved != [0; 3] {
            return Err(fail(format!(
                "transaction {} has non-zero reserved bytes",
                row.tx_index
            )));
        }
        let known_flags = match format_version {
            ArchiveFormatVersion::V2 => KNOWN_HOT_TX_FLAGS,
            ArchiveFormatVersion::CanonicalV3 => ARCHIVE_V3_KNOWN_TX_FLAGS,
        };
        if row.flags & !known_flags != 0 {
            return Err(fail(format!(
                "transaction {} has unknown flags {:#x}",
                row.tx_index,
                row.flags & !known_flags
            )));
        }
        if format_version == ArchiveFormatVersion::CanonicalV3 {
            if row.flags
                & (ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK | ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK)
                != 0
            {
                return Err(fail(format!(
                    "transaction {} in Canonical V3 uses forbidden raw fallback flags {:#x}",
                    row.tx_index, row.flags
                )));
            }
            if row.flags & ARCHIVE_V3_REPLAY_PROVENANCE_TX_FLAGS != 0 {
                if row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA == 0 {
                    return Err(fail(format!(
                        "transaction {} sets replay provenance bits without HAS_METADATA",
                        row.tx_index
                    )));
                }
                if meta_flags & WINCODE_ARCHIVE_V3_FLAG_HAS_REPLAY_BACKFILLED_METADATA == 0 {
                    return Err(fail(format!(
                        "transaction {} sets replay provenance bits without meta replay header flag",
                        row.tx_index
                    )));
                }
            }
        }
        if row.message_len == 0 || row.message_offset != expected_message_offset {
            return Err(fail(format!(
                "transaction {} has an empty or non-contiguous message range",
                row.tx_index
            )));
        }
        checked_region(
            message_bytes,
            row.message_offset,
            row.message_len,
            "message",
            row.tx_index,
            index.slot,
        )?;
        expected_message_offset = row
            .message_offset
            .checked_add(row.message_len)
            .ok_or_else(|| fail("message offset overflow".into()))?;

        if row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA == 0 {
            if row.metadata_len != 0 {
                return Err(fail(format!(
                    "transaction {} has metadata bytes without HAS_METADATA",
                    row.tx_index
                )));
            }
        } else {
            if row.metadata_len == 0 || row.metadata_offset != expected_metadata_offset {
                return Err(fail(format!(
                    "transaction {} has an empty or non-contiguous metadata range",
                    row.tx_index
                )));
            }
            checked_region(
                metadata_bytes,
                row.metadata_offset,
                row.metadata_len,
                "metadata",
                row.tx_index,
                index.slot,
            )?;
            expected_metadata_offset = row
                .metadata_offset
                .checked_add(row.metadata_len)
                .ok_or_else(|| fail("metadata offset overflow".into()))?;
        }
        signatures = signatures
            .checked_add(u32::from(row.signature_count))
            .ok_or_else(|| fail("signature count overflow".into()))?;
    }
    if expected_message_offset as usize != message_bytes.len() {
        return Err(fail("message region has unindexed trailing bytes".into()));
    }
    if expected_metadata_offset as usize != metadata_bytes.len() {
        return Err(fail("metadata region has unindexed trailing bytes".into()));
    }
    if signatures != index.signature_count {
        return Err(fail(format!(
            "transaction rows report {signatures} signatures, index reports {}",
            index.signature_count
        )));
    }
    Ok(())
}

/// The message and metadata byte lanes of one decoded block, owned or borrowed.
#[derive(Clone, Copy)]
struct BlockLanes<'a> {
    message_bytes: &'a [u8],
    metadata_bytes: &'a [u8],
}

impl<'a> BlockLanes<'a> {
    fn of(block: &'a ArchiveV2HotBlockBlob) -> Self {
        Self {
            message_bytes: &block.message_bytes,
            metadata_bytes: &block.metadata_bytes,
        }
    }
}

fn compact_keys_prove_no_match(
    slot: u64,
    row: &ArchiveV2HotTxRow,
    block: BlockLanes<'_>,
    filter: &CompiledPubkeyFilter,
    message: crate::CompactV2MessageProjector,
    metadata: crate::CompactV2MetadataProjector,
) -> Result<bool> {
    if row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK != 0 {
        return Ok(false);
    }
    let matches = |key| match key {
        CompactPubkey::Id(id) => filter.registry_ids.contains(&id),
        CompactPubkey::Raw(key) => filter.raw_pubkeys.contains(&key),
    };
    let message_bytes = checked_region(
        block.message_bytes,
        row.message_offset,
        row.message_len,
        "message",
        row.tx_index,
        slot,
    )?;
    // A static match leaves full validation to the existing owned decoder.
    // A miss needs a complete geometry and registry check before it can be skipped.
    let Ok(Some((is_v0, limits))) = message.nonmatching_message_limits(message_bytes, matches)
    else {
        return Ok(false);
    };
    if is_v0 != (row.flags & ARCHIVE_V2_TX_FLAG_MESSAGE_V0 != 0) {
        return Ok(false);
    }
    if !is_v0 || row.flags & ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES == 0 {
        return Ok(true);
    }
    if row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA == 0
        || row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK != 0
        || row.metadata_len == 0
    {
        return Ok(false);
    }
    let metadata_bytes = checked_region(
        block.metadata_bytes,
        row.metadata_offset,
        row.metadata_len,
        "metadata",
        row.tx_index,
        slot,
    )?;
    Ok(matches!(
        metadata.match_wallet_accounts(metadata_bytes, limits, false, matches),
        Ok(false)
    ))
}

fn scan_transaction(
    slot: u64,
    row: ArchiveV2HotTxRow,
    block: BlockLanes<'_>,
    filter: &CompiledPubkeyFilter,
    registry_entries: u32,
    schemas: SelectedCompactV2Schemas,
    signatures: SignatureReference,
) -> Result<ScannedTransaction> {
    if row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK != 0 {
        return Ok(ScannedTransaction {
            slot,
            tx_index: row.tx_index,
            row,
            outcome: TransactionMatch::Indeterminate(IndeterminateReason::RawTransactionFallback),
            message: None,
            metadata: metadata_state(block, &row, slot, false, schemas.metadata)?,
            signatures,
        });
    }
    let message_bytes = checked_region(
        block.message_bytes,
        row.message_offset,
        row.message_len,
        "message",
        row.tx_index,
        slot,
    )?;
    let message: ArchiveV2HotMessagePayload =
        decode_compact_v2_message(schemas.message, message_bytes).map_err(|error| {
            Error::InvalidBlock {
                slot,
                message: format!("decode message for tx {}: {error}", row.tx_index),
            }
        })?;
    let is_v0 = matches!(message, ArchiveV2HotMessagePayload::V0(_));
    if is_v0 != (row.flags & ARCHIVE_V2_TX_FLAG_MESSAGE_V0 != 0) {
        return Err(Error::InvalidBlock {
            slot,
            message: format!(
                "message version does not agree with flags for tx {}",
                row.tx_index
            ),
        });
    }
    let static_keys = match &message {
        ArchiveV2HotMessagePayload::Legacy(message) => message.account_keys.as_slice(),
        ArchiveV2HotMessagePayload::V0(message) => message.account_keys.as_slice(),
        ArchiveV2HotMessagePayload::V1(message) => message.account_keys.as_slice(),
    };
    let static_result = evaluate_keys(static_keys, filter, registry_entries);
    let needs_loaded = is_v0 && row.flags & ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES != 0;
    let read_metadata = static_result.matched || needs_loaded;
    let metadata = metadata_state(block, &row, slot, read_metadata, schemas.metadata)?;

    let mut loaded_result = KeyEvaluation::default();
    let loaded_unavailable = if needs_loaded {
        match &metadata {
            MetadataState::Decoded(metadata) => {
                loaded_result = evaluate_keys(
                    metadata
                        .loaded_writable_addresses
                        .iter()
                        .chain(&metadata.loaded_readonly_addresses),
                    filter,
                    registry_entries,
                );
                false
            }
            MetadataState::RawFallback | MetadataState::Absent | MetadataState::NotRead => true,
        }
    } else {
        false
    };

    let outcome = if static_result.matched || loaded_result.matched {
        TransactionMatch::Match {
            static_account: static_result.matched,
            loaded_address: loaded_result.matched,
        }
    } else if loaded_unavailable {
        TransactionMatch::Indeterminate(IndeterminateReason::V0LoadedAddressesUnavailable)
    } else if static_result.invalid || loaded_result.invalid {
        TransactionMatch::Indeterminate(IndeterminateReason::InvalidRegistryReference)
    } else {
        TransactionMatch::NoMatch
    };

    Ok(ScannedTransaction {
        slot,
        tx_index: row.tx_index,
        row,
        outcome,
        message: Some(message),
        metadata,
        signatures,
    })
}

fn select_program_invocations(
    filter: &CompiledPubkeyFilter,
    registry_entries: u32,
    row: &ArchiveV2HotTxRow,
    message: Option<&ArchiveV2HotMessagePayload>,
    metadata: Option<&CompactMetaV1>,
) -> SelectorOutcome<ProgramInvocationMatch> {
    if row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK != 0 {
        return SelectorOutcome::Indeterminate(SelectorIndeterminateReason::RawTransactionFallback);
    }
    if row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK != 0 {
        return SelectorOutcome::Indeterminate(SelectorIndeterminateReason::RawMetadataFallback);
    }
    let Some(message) = message else {
        return SelectorOutcome::Indeterminate(SelectorIndeterminateReason::MessageUnavailable);
    };
    let (static_keys, instructions, is_v0) = match message {
        ArchiveV2HotMessagePayload::Legacy(message) => (
            message.account_keys.as_slice(),
            message.instructions.as_slice(),
            false,
        ),
        ArchiveV2HotMessagePayload::V0(message) => (
            message.account_keys.as_slice(),
            message.instructions.as_slice(),
            true,
        ),
        ArchiveV2HotMessagePayload::V1(message) => (
            message.account_keys.as_slice(),
            message.instructions.as_slice(),
            false,
        ),
    };

    let mut direct_count = 0u32;
    for instruction in instructions {
        let reference = match message_account_reference(
            static_keys,
            is_v0,
            usize::from(instruction.program_id_index),
            row,
            metadata,
        ) {
            Ok(reference) => reference,
            Err(reason) => return SelectorOutcome::Indeterminate(reason),
        };
        match filter.classify_reference(reference, registry_entries) {
            PubkeyReferenceMatch::Match => {
                let Some(next) = direct_count.checked_add(1) else {
                    return SelectorOutcome::Indeterminate(
                        SelectorIndeterminateReason::InvalidAccountReference,
                    );
                };
                direct_count = next;
            }
            PubkeyReferenceMatch::NoMatch => {}
            PubkeyReferenceMatch::InvalidRegistryReference => {
                return SelectorOutcome::Indeterminate(
                    SelectorIndeterminateReason::InvalidRegistryReference,
                );
            }
        }
    }

    // A decoded metadata record is required even when the semantic inner-IX
    // flag is clear. Without it, this selector cannot prove CPI coverage and
    // cannot report complete direct/CPI counts.
    let Some(metadata) = metadata else {
        return SelectorOutcome::Indeterminate(SelectorIndeterminateReason::MetadataUnavailable);
    };

    let mut cpi_count = 0u32;
    if row.flags & ARCHIVE_V2_TX_FLAG_HAS_INNER_IX != 0 {
        let Some(groups) = metadata.inner_instructions.as_deref() else {
            return SelectorOutcome::Indeterminate(
                SelectorIndeterminateReason::MetadataUnavailable,
            );
        };
        for group in groups {
            let Ok(outer_index) = usize::try_from(group.index) else {
                return SelectorOutcome::Indeterminate(
                    SelectorIndeterminateReason::InvalidAccountReference,
                );
            };
            if outer_index >= instructions.len() {
                return SelectorOutcome::Indeterminate(
                    SelectorIndeterminateReason::InvalidAccountReference,
                );
            }
            for instruction in &group.instructions {
                let Ok(program_index) = usize::try_from(instruction.program_id_index) else {
                    return SelectorOutcome::Indeterminate(
                        SelectorIndeterminateReason::InvalidAccountReference,
                    );
                };
                let reference = match message_account_reference(
                    static_keys,
                    is_v0,
                    program_index,
                    row,
                    Some(metadata),
                ) {
                    Ok(reference) => reference,
                    Err(reason) => return SelectorOutcome::Indeterminate(reason),
                };
                match filter.classify_reference(reference, registry_entries) {
                    PubkeyReferenceMatch::Match => {
                        let Some(next) = cpi_count.checked_add(1) else {
                            return SelectorOutcome::Indeterminate(
                                SelectorIndeterminateReason::InvalidAccountReference,
                            );
                        };
                        cpi_count = next;
                    }
                    PubkeyReferenceMatch::NoMatch => {}
                    PubkeyReferenceMatch::InvalidRegistryReference => {
                        return SelectorOutcome::Indeterminate(
                            SelectorIndeterminateReason::InvalidRegistryReference,
                        );
                    }
                }
            }
        }
    }

    if direct_count != 0 || cpi_count != 0 {
        SelectorOutcome::Match(ProgramInvocationMatch {
            direct_count,
            cpi_count,
        })
    } else {
        SelectorOutcome::NoMatch
    }
}

fn message_account_reference<'a>(
    static_keys: &'a [CompactPubkey],
    is_v0: bool,
    index: usize,
    row: &ArchiveV2HotTxRow,
    metadata: Option<&'a CompactMetaV1>,
) -> std::result::Result<&'a CompactPubkey, SelectorIndeterminateReason> {
    if let Some(reference) = static_keys.get(index) {
        return Ok(reference);
    }
    if !is_v0 {
        return Err(SelectorIndeterminateReason::InvalidAccountReference);
    }
    let metadata = required_metadata(row, metadata)?;
    let loaded_index = index - static_keys.len();
    metadata
        .loaded_writable_addresses
        .get(loaded_index)
        .or_else(|| {
            loaded_index
                .checked_sub(metadata.loaded_writable_addresses.len())
                .and_then(|index| metadata.loaded_readonly_addresses.get(index))
        })
        .ok_or(SelectorIndeterminateReason::InvalidAccountReference)
}

fn required_metadata<'a>(
    row: &ArchiveV2HotTxRow,
    metadata: Option<&'a CompactMetaV1>,
) -> std::result::Result<&'a CompactMetaV1, SelectorIndeterminateReason> {
    if row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK != 0 {
        return Err(SelectorIndeterminateReason::RawMetadataFallback);
    }
    metadata.ok_or(SelectorIndeterminateReason::MetadataUnavailable)
}

fn select_token_balances(
    filter: &CompiledPubkeyFilter,
    registry_entries: u32,
    row: &ArchiveV2HotTxRow,
    metadata: Option<&CompactMetaV1>,
) -> SelectorOutcome<TokenBalanceMatch> {
    if row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK != 0 {
        return SelectorOutcome::Indeterminate(SelectorIndeterminateReason::RawTransactionFallback);
    }
    if row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK != 0 {
        return SelectorOutcome::Indeterminate(SelectorIndeterminateReason::RawMetadataFallback);
    }
    if row.flags & ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES == 0 {
        return SelectorOutcome::NoMatch;
    }
    let metadata = match required_metadata(row, metadata) {
        Ok(metadata) => metadata,
        Err(reason) => return SelectorOutcome::Indeterminate(reason),
    };
    let mut pre_count = 0u32;
    let mut post_count = 0u32;
    for (balances, count) in [
        (metadata.pre_token_balances.as_slice(), &mut pre_count),
        (metadata.post_token_balances.as_slice(), &mut post_count),
    ] {
        for balance in balances {
            let Some(mint) = balance.mint.as_ref() else {
                return SelectorOutcome::Indeterminate(
                    SelectorIndeterminateReason::TokenMintUnavailable,
                );
            };
            match filter.classify_reference(mint, registry_entries) {
                PubkeyReferenceMatch::Match => {
                    let Some(next) = count.checked_add(1) else {
                        return SelectorOutcome::Indeterminate(
                            SelectorIndeterminateReason::InvalidAccountReference,
                        );
                    };
                    *count = next;
                }
                PubkeyReferenceMatch::NoMatch => {}
                PubkeyReferenceMatch::InvalidRegistryReference => {
                    return SelectorOutcome::Indeterminate(
                        SelectorIndeterminateReason::InvalidRegistryReference,
                    );
                }
            }
        }
    }
    if pre_count != 0 || post_count != 0 {
        SelectorOutcome::Match(TokenBalanceMatch {
            pre_count,
            post_count,
        })
    } else {
        SelectorOutcome::NoMatch
    }
}

fn metadata_state(
    block: BlockLanes<'_>,
    row: &ArchiveV2HotTxRow,
    slot: u64,
    read: bool,
    metadata_schema: CompactV2MetadataSchema,
) -> Result<MetadataState> {
    if row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA == 0 || row.metadata_len == 0 {
        return Ok(MetadataState::Absent);
    }
    if row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK != 0 {
        return Ok(MetadataState::RawFallback);
    }
    if !read {
        return Ok(MetadataState::NotRead);
    }
    let bytes = checked_region(
        block.metadata_bytes,
        row.metadata_offset,
        row.metadata_len,
        "metadata",
        row.tx_index,
        slot,
    )?;
    let metadata = decode_compact_v2_metadata(metadata_schema, bytes).map_err(|error| {
        Error::InvalidBlock {
            slot,
            message: format!("decode metadata for tx {}: {error}", row.tx_index),
        }
    })?;
    Ok(MetadataState::Decoded(Box::new(metadata)))
}

#[derive(Default)]
struct KeyEvaluation {
    matched: bool,
    invalid: bool,
}

fn evaluate_keys<'a>(
    keys: impl IntoIterator<Item = &'a CompactPubkey>,
    filter: &CompiledPubkeyFilter,
    registry_entries: u32,
) -> KeyEvaluation {
    let mut result = KeyEvaluation::default();
    for key in keys {
        match key {
            CompactPubkey::Id(id) => {
                if *id == 0 || *id > registry_entries {
                    result.invalid = true;
                } else if filter.registry_ids.contains(id) {
                    result.matched = true;
                }
            }
            CompactPubkey::Raw(pubkey) => {
                if filter.raw_pubkeys.contains(pubkey) {
                    result.matched = true;
                }
            }
        }
    }
    result
}

fn checked_region<'a>(
    bytes: &'a [u8],
    offset: u32,
    length: u32,
    kind: &str,
    tx_index: u32,
    slot: u64,
) -> Result<&'a [u8]> {
    let start = offset as usize;
    let end = start
        .checked_add(length as usize)
        .ok_or_else(|| Error::InvalidBlock {
            slot,
            message: format!("{kind} range overflow for tx {tx_index}"),
        })?;
    bytes.get(start..end).ok_or_else(|| Error::InvalidBlock {
        slot,
        message: format!(
            "{kind} range {start}..{end} is outside {} bytes for tx {tx_index}",
            bytes.len()
        ),
    })
}

#[cfg(test)]
mod tests {
    include!("reader/pipeline_tests.rs");

    use std::{
        fs,
        path::Path,
        sync::{Arc, Barrier, Mutex},
    };

    use blockzilla_archive_v2::{
        ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES, ARCHIVE_V2_TX_FLAG_HAS_METADATA,
        ARCHIVE_V2_TX_FLAG_MESSAGE_V0, ArchiveV2HotBlockHeader, ArchiveV2HotInstruction,
        ArchiveV2HotInstructionData, ArchiveV2HotLegacyMessage, ArchiveV2HotRewards,
        ArchiveV2HotV0Message, WincodeArchiveV2Header, write_archive_v2_hot_block_index,
    };
    use blockzilla_compact::{
        CompactInnerInstruction, CompactInnerInstructions, CompactMessageHeader, CompactReward,
        CompactShredding, CompactTokenBalance, OwnedCompactRecentBlockhash,
    };
    use tempfile::TempDir;

    use super::*;
    use crate::{
        LocalRangeSource, PinnedLocalRangeSource, RegistryFilterCacheStats, SourceError,
        SourceResult,
        manifest::{GenerationFile, compute_generation_digest},
    };

    const EPOCH: u64 = 1;
    const SLOTS_PER_EPOCH: u64 = 100;
    const RAW_KEY: [u8; 32] = [3; 32];
    const REGISTRY_KEY_ONE: [u8; 32] = [1; 32];
    const REGISTRY_KEY_TWO: [u8; 32] = [2; 32];

    struct Fixture {
        directory: TempDir,
    }

    impl Fixture {
        fn build() -> Self {
            let directory = tempfile::tempdir().unwrap();
            let root = directory.path();
            fs::write(
                root.join(REGISTRY_FILE),
                [REGISTRY_KEY_ONE.as_slice(), REGISTRY_KEY_TWO.as_slice()].concat(),
            )
            .unwrap();

            let first_message = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
                header: message_header(),
                account_keys: vec![CompactPubkey::Id(1), CompactPubkey::Raw(RAW_KEY)],
                recent_blockhash: OwnedCompactRecentBlockhash::Id(0),
                instructions: Vec::new(),
            });
            let first_message =
                wincode::config::serialize(&first_message, wincode_leb128_config()).unwrap();
            let first_messages = [first_message.as_slice(), first_message.as_slice()].concat();
            let first_block = ArchiveV2HotBlockBlob {
                header: ArchiveV2HotBlockHeader {
                    slot: 101,
                    parent_slot: 100,
                    blockhash_id: 1,
                    previous_blockhash_id: 0,
                    block_time: Some(1_700_000_001),
                    block_height: Some(1000),
                    rewards: Some(ArchiveV2HotRewards {
                        num_partitions: Some(2),
                        decoded: vec![CompactReward {
                            pubkey: CompactPubkey::Raw([91; 32]),
                            lamports: -17,
                            post_balance: 90_000,
                            reward_type: 3,
                            commission: Some(7),
                            commission_bps: None,
                        }],
                    }),
                },
                tx_count: 2,
                tx_rows: vec![
                    ArchiveV2HotTxRow {
                        tx_index: 0,
                        flags: 0,
                        message_offset: 0,
                        message_len: first_message.len() as u32,
                        metadata_offset: 0,
                        metadata_len: 0,
                        signature_count: 2,
                        reserved: [0; 3],
                    },
                    ArchiveV2HotTxRow {
                        tx_index: 1,
                        flags: 0,
                        message_offset: first_message.len() as u32,
                        message_len: first_message.len() as u32,
                        metadata_offset: 0,
                        metadata_len: 0,
                        signature_count: 1,
                        reserved: [0; 3],
                    },
                ],
                message_bytes: first_messages,
                metadata_bytes: Vec::new(),
                consensus_block_id: Some([0x21; 32]),
                block_markers: vec![vec![1, 2, 3]],
            };

            let second_message = ArchiveV2HotMessagePayload::V0(ArchiveV2HotV0Message {
                header: message_header(),
                account_keys: vec![CompactPubkey::Id(1)],
                recent_blockhash: OwnedCompactRecentBlockhash::Id(1),
                instructions: Vec::new(),
                address_table_lookups: Vec::new(),
            });
            let second_message =
                wincode::config::serialize(&second_message, wincode_leb128_config()).unwrap();
            let second_metadata = CompactMetaV1 {
                err: None,
                fee: 5000,
                pre_balances: Vec::new(),
                post_balances: Vec::new(),
                inner_instructions: None,
                logs: None,
                pre_token_balances: Vec::new(),
                post_token_balances: Vec::new(),
                rewards: Vec::new(),
                loaded_writable_addresses: vec![CompactPubkey::Id(2)],
                loaded_readonly_addresses: Vec::new(),
                return_data: None,
                compute_units_consumed: Some(42),
                cost_units: None,
            };
            let second_metadata =
                wincode::config::serialize(&second_metadata, wincode_leb128_config()).unwrap();
            let second_block = ArchiveV2HotBlockBlob {
                header: ArchiveV2HotBlockHeader {
                    slot: 102,
                    parent_slot: 101,
                    blockhash_id: 2,
                    previous_blockhash_id: 1,
                    block_time: Some(1_700_000_002),
                    block_height: Some(1001),
                    rewards: None,
                },
                tx_count: 1,
                tx_rows: vec![ArchiveV2HotTxRow {
                    tx_index: 0,
                    flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA
                        | ARCHIVE_V2_TX_FLAG_MESSAGE_V0
                        | ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES,
                    message_offset: 0,
                    message_len: second_message.len() as u32,
                    metadata_offset: 0,
                    metadata_len: second_metadata.len() as u32,
                    signature_count: 1,
                    reserved: [0; 3],
                }],
                message_bytes: second_message,
                metadata_bytes: second_metadata,

                consensus_block_id: None,
                block_markers: Vec::new(),
            };

            let first_uncompressed =
                wincode::config::serialize(&first_block, wincode_leb128_config()).unwrap();
            let second_uncompressed =
                wincode::config::serialize(&second_block, wincode_leb128_config()).unwrap();
            let first_compressed = zstd::bulk::compress(&first_uncompressed, 3).unwrap();
            let second_compressed = zstd::bulk::compress(&second_uncompressed, 3).unwrap();
            let blocks = [first_compressed.as_slice(), second_compressed.as_slice()].concat();
            fs::write(root.join(BLOCKS_FILE), &blocks).unwrap();

            let rows = vec![
                ArchiveV2HotBlockIndexRow {
                    block_id: 0,
                    slot: 101,
                    compressed_offset: 0,
                    compressed_len: first_compressed.len() as u32,
                    uncompressed_len: first_uncompressed.len() as u32,
                    tx_count: 2,
                    first_tx_ordinal: 0,
                    first_signature_ordinal: 0,
                    signature_count: 3,
                },
                ArchiveV2HotBlockIndexRow {
                    block_id: 1,
                    slot: 102,
                    compressed_offset: first_compressed.len() as u64,
                    compressed_len: second_compressed.len() as u32,
                    uncompressed_len: second_uncompressed.len() as u32,
                    tx_count: 1,
                    first_tx_ordinal: 2,
                    first_signature_ordinal: 3,
                    signature_count: 1,
                },
            ];
            write_archive_v2_hot_block_index(
                &root.join(BLOCK_INDEX_FILE),
                blocks.len() as u64,
                3,
                0,
                &rows,
            )
            .unwrap();
            fs::write(
                root.join(SIGNATURES_FILE),
                [
                    [7u8; 64].as_slice(),
                    [70u8; 64].as_slice(),
                    [9u8; 64].as_slice(),
                    [8u8; 64].as_slice(),
                ]
                .concat(),
            )
            .unwrap();

            let metadata_records = [
                ArchiveV2HotMetaRecord::Header(WincodeArchiveV2Header {
                    version: WINCODE_ARCHIVE_V2_HOT_BLOCK_VERSION,
                    flags: WINCODE_ARCHIVE_V2_FLAG_LEB128,
                }),
                ArchiveV2HotMetaRecord::Footer(WincodeArchiveV2Footer {
                    blocks: 2,
                    transactions: 3,
                    ..WincodeArchiveV2Footer::default()
                }),
            ];
            let mut metadata = Vec::new();
            for record in metadata_records {
                let bytes = wincode::config::serialize(&record, wincode_leb128_config()).unwrap();
                write_u32_varint(&mut metadata, bytes.len() as u32);
                metadata.extend_from_slice(&bytes);
            }
            fs::write(root.join(META_FILE), metadata).unwrap();

            write_manifest(root, true, None);
            Self { directory }
        }

        fn parallel_blocks(block_count: usize) -> Self {
            let directory = tempfile::tempdir().unwrap();
            let root = directory.path();
            fs::write(root.join(REGISTRY_FILE), []).unwrap();

            let mut blocks = Vec::new();
            let mut rows = Vec::with_capacity(block_count);
            for block_id in 0..block_count {
                let slot = 101 + block_id as u64;
                let block = ArchiveV2HotBlockBlob {
                    header: ArchiveV2HotBlockHeader {
                        slot,
                        parent_slot: slot - 1,
                        blockhash_id: block_id as u32 + 1,
                        previous_blockhash_id: block_id as u32,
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
                let uncompressed =
                    wincode::config::serialize(&block, wincode_leb128_config()).unwrap();
                let compressed = zstd::bulk::compress(&uncompressed, 1).unwrap();
                rows.push(ArchiveV2HotBlockIndexRow {
                    block_id: block_id as u32,
                    slot,
                    compressed_offset: blocks.len() as u64,
                    compressed_len: compressed.len() as u32,
                    uncompressed_len: uncompressed.len() as u32,
                    tx_count: 0,
                    first_tx_ordinal: 0,
                    first_signature_ordinal: 0,
                    signature_count: 0,
                });
                blocks.extend_from_slice(&compressed);
            }
            fs::write(root.join(BLOCKS_FILE), &blocks).unwrap();
            write_archive_v2_hot_block_index(
                &root.join(BLOCK_INDEX_FILE),
                blocks.len() as u64,
                1,
                0,
                &rows,
            )
            .unwrap();
            let records = [
                ArchiveV2HotMetaRecord::Header(WincodeArchiveV2Header {
                    version: WINCODE_ARCHIVE_V2_HOT_BLOCK_VERSION,
                    flags: WINCODE_ARCHIVE_V2_FLAG_LEB128,
                }),
                ArchiveV2HotMetaRecord::Footer(WincodeArchiveV2Footer {
                    blocks: block_count as u64,
                    transactions: 0,
                    ..WincodeArchiveV2Footer::default()
                }),
            ];
            let mut metadata = Vec::new();
            for record in records {
                let bytes = wincode::config::serialize(&record, wincode_leb128_config()).unwrap();
                write_u32_varint(&mut metadata, bytes.len() as u32);
                metadata.extend_from_slice(&bytes);
            }
            fs::write(root.join(META_FILE), metadata).unwrap();
            fs::write(root.join(SIGNATURES_FILE), []).unwrap();
            write_manifest(root, true, None);
            Self { directory }
        }

        fn source(&self) -> LocalRangeSource {
            LocalRangeSource::new(self.directory.path())
        }
    }

    fn selector_row(flags: u32) -> ArchiveV2HotTxRow {
        ArchiveV2HotTxRow {
            tx_index: 0,
            flags,
            message_offset: 0,
            message_len: 0,
            metadata_offset: 0,
            metadata_len: 0,
            signature_count: 1,
            reserved: [0; 3],
        }
    }

    fn selector_instruction(program_id_index: u8) -> ArchiveV2HotInstruction {
        ArchiveV2HotInstruction {
            program_id_index,
            accounts: Vec::new(),
            data: ArchiveV2HotInstructionData::Raw(Vec::new()),
        }
    }

    fn selector_message(
        account_keys: Vec<CompactPubkey>,
        instructions: Vec<ArchiveV2HotInstruction>,
    ) -> ArchiveV2HotMessagePayload {
        ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: message_header(),
            account_keys,
            recent_blockhash: OwnedCompactRecentBlockhash::Id(0),
            instructions,
        })
    }

    fn selector_metadata() -> CompactMetaV1 {
        CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: Vec::new(),
            post_balances: Vec::new(),
            inner_instructions: None,
            logs: None,
            pre_token_balances: Vec::new(),
            post_token_balances: Vec::new(),
            rewards: Vec::new(),
            loaded_writable_addresses: Vec::new(),
            loaded_readonly_addresses: Vec::new(),
            return_data: None,
            compute_units_consumed: None,
            cost_units: None,
        }
    }

    fn decoded_single_transaction(
        message_bytes: Vec<u8>,
        metadata_bytes: Vec<u8>,
        flags: u32,
    ) -> DecodedBlock {
        DecodedBlock {
            index_row: ArchiveV2HotBlockIndexRow {
                block_id: 0,
                slot: 101,
                compressed_offset: 0,
                compressed_len: 0,
                uncompressed_len: 0,
                tx_count: 1,
                first_tx_ordinal: 0,
                first_signature_ordinal: 0,
                signature_count: 1,
            },
            block: ArchiveV2HotBlockBlob {
                header: ArchiveV2HotBlockHeader {
                    slot: 101,
                    parent_slot: 100,
                    blockhash_id: 1,
                    previous_blockhash_id: 0,
                    block_time: None,
                    block_height: None,
                    rewards: None,
                },
                tx_count: 1,
                tx_rows: vec![ArchiveV2HotTxRow {
                    tx_index: 0,
                    flags,
                    message_offset: 0,
                    message_len: message_bytes.len() as u32,
                    metadata_offset: 0,
                    metadata_len: metadata_bytes.len() as u32,
                    signature_count: 1,
                    reserved: [0; 3],
                }],
                message_bytes,
                metadata_bytes,

                consensus_block_id: None,
                block_markers: Vec::new(),
            },
        }
    }

    #[test]
    fn compact_key_scan_filters_misses_and_keeps_original_signature_ordinals() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let replacement = wincode::config::serialize(
            &selector_message(
                vec![CompactPubkey::Id(2), CompactPubkey::Raw([9; 32])],
                vec![],
            ),
            wincode_leb128_config(),
        )
        .unwrap();
        for key in [REGISTRY_KEY_ONE, RAW_KEY] {
            let filter = archive.compile_pubkey_filter([key]).unwrap();
            let mut decoded = archive.blocks_range(0..1).unwrap().next().unwrap().unwrap();
            let len = decoded.block.tx_rows[0].message_len as usize;
            assert_eq!(replacement.len(), len);
            decoded.block.message_bytes[..len].copy_from_slice(&replacement);

            let scanned = archive
                .scan_matching_decoded_block(&filter, &decoded)
                .unwrap();
            let [transaction] = scanned.transactions.as_slice() else {
                panic!("expected one matched transaction");
            };
            assert_eq!(transaction.tx_index, 1);
            assert_eq!(transaction.signatures.first_ordinal, 2);
            assert_eq!(transaction.signatures.count, 1);
            assert_eq!(
                transaction.outcome,
                TransactionMatch::Match {
                    static_account: true,
                    loaded_address: false
                }
            );
        }
    }

    #[test]
    fn compact_key_scan_checks_v0_loaded_keys_and_fails_on_malformed_metadata() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let message = ArchiveV2HotMessagePayload::V0(ArchiveV2HotV0Message {
            header: message_header(),
            account_keys: vec![CompactPubkey::Id(1)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(1),
            instructions: Vec::new(),
            address_table_lookups: vec![blockzilla_compact::OwnedCompactAddressTableLookup {
                account_key: CompactPubkey::Raw(RAW_KEY),
                writable_indexes: vec![0],
                readonly_indexes: Vec::new(),
            }],
        });
        let message = wincode::config::serialize(&message, wincode_leb128_config()).unwrap();
        let mut metadata = selector_metadata();
        metadata.loaded_writable_addresses = vec![CompactPubkey::Id(2)];
        let metadata = wincode::config::serialize(&metadata, wincode_leb128_config()).unwrap();
        let flags = ARCHIVE_V2_TX_FLAG_MESSAGE_V0 | ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES;
        let loaded_filter = archive.compile_pubkey_filter([REGISTRY_KEY_TWO]).unwrap();
        let scanned = archive
            .scan_matching_decoded_block(
                &loaded_filter,
                &decoded_single_transaction(
                    message.clone(),
                    metadata.clone(),
                    flags | ARCHIVE_V2_TX_FLAG_HAS_METADATA,
                ),
            )
            .unwrap();
        assert_eq!(
            scanned.transactions[0].outcome,
            TransactionMatch::Match {
                static_account: false,
                loaded_address: true
            }
        );

        // A key used only to identify the lookup table does not match.
        let miss_filter = archive.compile_pubkey_filter([RAW_KEY]).unwrap();
        let scanned = archive
            .scan_matching_decoded_block(
                &miss_filter,
                &decoded_single_transaction(
                    message.clone(),
                    metadata,
                    flags | ARCHIVE_V2_TX_FLAG_HAS_METADATA,
                ),
            )
            .unwrap();
        assert!(scanned.transactions.is_empty());
        let scanned = archive
            .scan_matching_decoded_block(
                &miss_filter,
                &decoded_single_transaction(message.clone(), Vec::new(), flags),
            )
            .unwrap();
        assert_eq!(
            scanned.transactions[0].outcome,
            TransactionMatch::Indeterminate(IndeterminateReason::V0LoadedAddressesUnavailable)
        );
        assert!(matches!(
            archive.scan_matching_decoded_block(
                &miss_filter,
                &decoded_single_transaction(
                    message,
                    vec![0xff],
                    flags | ARCHIVE_V2_TX_FLAG_HAS_METADATA
                ),
            ),
            Err(Error::InvalidBlock { .. })
        ));
    }

    #[test]
    fn compact_key_scan_keeps_invalid_references_and_checks_nonmatching_message_tail() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let filter = archive.compile_pubkey_filter([RAW_KEY]).unwrap();
        let encode = |id| {
            wincode::config::serialize(
                &selector_message(vec![CompactPubkey::Id(id)], Vec::new()),
                wincode_leb128_config(),
            )
            .unwrap()
        };
        let invalid = archive
            .scan_matching_decoded_block(
                &filter,
                &decoded_single_transaction(encode(3), Vec::new(), 0),
            )
            .unwrap();
        assert_eq!(
            invalid.transactions[0].outcome,
            TransactionMatch::Indeterminate(IndeterminateReason::InvalidRegistryReference)
        );

        let mut malformed = encode(1);
        malformed.push(0);
        assert!(matches!(
            archive.scan_matching_decoded_block(
                &filter,
                &decoded_single_transaction(malformed, Vec::new(), 0),
            ),
            Err(Error::InvalidBlock { .. })
        ));
    }

    #[test]
    fn registry_id_set_membership_equals_a_hash_set() {
        let mut state = 0x853c_49e6_748f_ea9b_u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for size in [0_usize, 1, 2, 5, 16, 17, 100, 1000] {
            let ids: Vec<u32> = (0..size).map(|_| (next() % 5000) as u32 + 1).collect();
            let set = RegistryIdSet::new(ids.iter().copied());
            let reference: HashSet<u32> = ids.iter().copied().collect();
            assert_eq!(set.len(), reference.len());
            for probe in (0..=5002).chain([u32::MAX - 1, u32::MAX]) {
                assert_eq!(
                    set.contains(&probe),
                    reference.contains(&probe),
                    "{size} {probe}"
                );
            }
        }
        // The extreme IDs and duplicate IDs.
        let ids = [u32::MAX, 0, 7, 7, u32::MAX];
        let set = RegistryIdSet::new(ids);
        let reference: HashSet<u32> = ids.into_iter().collect();
        assert_eq!(set.len(), reference.len());
        for probe in [0, 1, 6, 7, 8, u32::MAX - 1, u32::MAX] {
            assert_eq!(set.contains(&probe), reference.contains(&probe), "{probe}");
        }

        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let filter = archive
            .compile_pubkey_filter([REGISTRY_KEY_TWO, RAW_KEY, REGISTRY_KEY_TWO])
            .unwrap();
        assert_eq!(filter.registry_id_count(), 1);
        assert_eq!(filter.pubkey_count(), 2);
        for (id, expected) in [
            (0, PubkeyReferenceMatch::InvalidRegistryReference),
            (1, PubkeyReferenceMatch::NoMatch),
            (2, PubkeyReferenceMatch::Match),
            (3, PubkeyReferenceMatch::InvalidRegistryReference),
        ] {
            assert_eq!(
                filter.classify_reference(&CompactPubkey::Id(id), archive.registry_entries),
                expected
            );
        }
    }

    /// Scan one block in its owned form and in its borrowed current-schema
    /// form, and return the shared `Debug` text of the two results.
    fn owned_and_borrowed_matching_scan(
        archive: &ArchiveReader<LocalRangeSource>,
        filter: &CompiledPubkeyFilter,
        mut decoded: DecodedBlock,
    ) -> String {
        let bytes = wincode::config::serialize(&decoded.block, wincode_leb128_config()).unwrap();
        decoded.index_row.uncompressed_len = bytes.len() as u32;
        let borrowed = archive
            .decode_uncompressed_block_borrowed(decoded.index_row, &bytes, false)
            .unwrap();
        assert!(!borrowed.uses_owned_fallback());
        let owned = format!(
            "{:?}",
            archive.scan_matching_decoded_block(filter, &decoded)
        );
        let lent = format!(
            "{:?}",
            archive.scan_matching_borrowed_block(filter, &borrowed)
        );
        assert_eq!(owned, lent);
        owned
    }

    #[test]
    fn borrowed_matching_scan_equals_the_owned_matching_scan() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let rows = archive.index().rows.len();
        assert!(rows > 0);
        let filters: Vec<Vec<[u8; 32]>> = vec![
            vec![],
            vec![REGISTRY_KEY_ONE],
            vec![REGISTRY_KEY_TWO],
            vec![RAW_KEY],
            vec![REGISTRY_KEY_ONE, REGISTRY_KEY_TWO, RAW_KEY],
        ];
        let mut matched_transactions = Vec::new();
        for keys in filters {
            let filter = archive.compile_pubkey_filter(keys).unwrap();
            let mut transactions = 0;
            let owned: Vec<String> = archive
                .blocks_range(0..rows)
                .unwrap()
                .map(|block| {
                    let scanned = archive.scan_matching_decoded_block(&filter, &block.unwrap());
                    transactions += scanned.as_ref().map_or(0, |block| block.transactions.len());
                    format!("{scanned:?}")
                })
                .collect();
            matched_transactions.push(transactions);
            for discard_rewards in [false, true] {
                let mut stream = if discard_rewards {
                    archive.borrowed_blocks_without_rewards_range(0..rows)
                } else {
                    archive.borrowed_blocks_range(0..rows)
                }
                .unwrap();
                let mut borrowed = Vec::new();
                while let Some(block) = stream.next_block() {
                    let block = block.unwrap();
                    borrowed.push(format!(
                        "{:?}",
                        archive.scan_matching_borrowed_block(&filter, &block)
                    ));
                }
                assert_eq!(owned, borrowed, "discard_rewards {discard_rewards}");
            }
            let mut scratch = RecycledBlockScratch::new();
            for (row, expected) in owned.iter().enumerate() {
                let block = archive
                    .read_borrowed_block_reusing(row, &mut scratch, false)
                    .unwrap();
                assert_eq!(
                    *expected,
                    format!(
                        "{:?}",
                        archive.scan_matching_borrowed_block(&filter, &block)
                    )
                );
            }
            // The parallel workers scan the lent blocks, and the sink gets
            // the owned results in row order.
            let mut parallel = Vec::new();
            archive
                .process_borrowed_blocks_parallel_ordered(
                    0..rows,
                    OrderedParallelBlockConfig {
                        decode_workers: 2,
                        max_blocks_per_batch: 1,
                        discard_rewards: true,
                        ..OrderedParallelBlockConfig::default()
                    },
                    |_| Ok(()),
                    |_, _, block| -> Result<String> {
                        Ok(format!(
                            "{:?}",
                            archive.scan_matching_borrowed_block(&filter, &block)
                        ))
                    },
                    |row, scanned| {
                        parallel.push((row, scanned));
                        Ok(())
                    },
                )
                .unwrap();
            assert_eq!(
                parallel,
                owned.iter().cloned().enumerate().collect::<Vec<_>>()
            );
        }
        // The filters find matches, so the test does not compare only empty blocks.
        assert_eq!(matched_transactions, vec![0, 3, 1, 2, 3]);

        // A filter of a different reader gives the same error.
        let other = ArchiveReader::open(fixture.source()).unwrap();
        let foreign = other.compile_pubkey_filter([REGISTRY_KEY_ONE]).unwrap();
        let owned = archive.read_block(0).unwrap();
        let mut stream = archive.borrowed_blocks_range(0..1).unwrap();
        let block = stream.next_block().unwrap().unwrap();
        assert!(matches!(
            archive.scan_matching_borrowed_block(&foreign, &block),
            Err(Error::FilterBindingMismatch)
        ));
        assert_eq!(
            format!(
                "{:?}",
                archive.scan_matching_decoded_block(&foreign, &owned)
            ),
            format!(
                "{:?}",
                archive.scan_matching_borrowed_block(&foreign, &block)
            )
        );
    }

    #[test]
    fn borrowed_matching_scan_keeps_owned_outcomes_and_errors() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let v0 = wincode::config::serialize(
            &ArchiveV2HotMessagePayload::V0(ArchiveV2HotV0Message {
                header: message_header(),
                account_keys: vec![CompactPubkey::Id(1)],
                recent_blockhash: OwnedCompactRecentBlockhash::Id(1),
                instructions: Vec::new(),
                address_table_lookups: vec![blockzilla_compact::OwnedCompactAddressTableLookup {
                    account_key: CompactPubkey::Raw(RAW_KEY),
                    writable_indexes: vec![0],
                    readonly_indexes: Vec::new(),
                }],
            }),
            wincode_leb128_config(),
        )
        .unwrap();
        let mut loaded = selector_metadata();
        loaded.loaded_writable_addresses = vec![CompactPubkey::Id(2)];
        let loaded = wincode::config::serialize(&loaded, wincode_leb128_config()).unwrap();
        let legacy = |id| {
            wincode::config::serialize(
                &selector_message(vec![CompactPubkey::Id(id)], Vec::new()),
                wincode_leb128_config(),
            )
            .unwrap()
        };
        let mut trailing = legacy(1);
        trailing.push(0);
        let v0_flags = ARCHIVE_V2_TX_FLAG_MESSAGE_V0 | ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES;
        let with_metadata = v0_flags | ARCHIVE_V2_TX_FLAG_HAS_METADATA;
        // Each case: name, filter key, message bytes, metadata bytes, row flags.
        let cases = vec![
            (
                "loaded match",
                REGISTRY_KEY_TWO,
                v0.clone(),
                loaded.clone(),
                with_metadata,
            ),
            (
                "loaded miss",
                RAW_KEY,
                v0.clone(),
                loaded.clone(),
                with_metadata,
            ),
            (
                "loaded unavailable",
                RAW_KEY,
                v0.clone(),
                Vec::new(),
                v0_flags,
            ),
            (
                "malformed metadata",
                RAW_KEY,
                v0.clone(),
                vec![0xff],
                with_metadata,
            ),
            (
                "raw metadata",
                RAW_KEY,
                v0.clone(),
                vec![1, 2, 3],
                with_metadata | ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK,
            ),
            ("static match", REGISTRY_KEY_ONE, legacy(1), Vec::new(), 0),
            ("invalid registry", RAW_KEY, legacy(3), Vec::new(), 0),
            ("trailing message", RAW_KEY, trailing, Vec::new(), 0),
            (
                "raw transaction",
                RAW_KEY,
                vec![1, 2, 3],
                Vec::new(),
                ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK,
            ),
        ];
        let mut results = Vec::new();
        for (name, key, message, metadata, flags) in cases {
            let filter = archive.compile_pubkey_filter([key]).unwrap();
            let result = owned_and_borrowed_matching_scan(
                &archive,
                &filter,
                decoded_single_transaction(message, metadata, flags),
            );
            results.push((name, result));
        }
        // The cases cover a match, a skipped miss, an indeterminate row and an error.
        let text = |name| &results.iter().find(|(case, _)| *case == name).unwrap().1;
        assert!(text("loaded match").contains("loaded_address: true"));
        assert!(text("loaded miss").contains("transactions: []"));
        assert!(text("loaded unavailable").contains("V0LoadedAddressesUnavailable"));
        assert!(text("malformed metadata").starts_with("Err(InvalidBlock"));
        assert!(text("raw metadata").contains("V0LoadedAddressesUnavailable"));
        assert!(text("static match").contains("static_account: true"));
        assert!(text("invalid registry").contains("InvalidRegistryReference"));
        assert!(text("trailing message").starts_with("Err(InvalidBlock"));
        assert!(text("raw transaction").contains("RawTransactionFallback"));
    }

    fn decode_hex(value: &str) -> Vec<u8> {
        value
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let digit = |byte: u8| match byte {
                    b'0'..=b'9' => byte - b'0',
                    b'a'..=b'f' => byte - b'a' + 10,
                    _ => panic!("invalid lowercase hex fixture"),
                };
                (digit(pair[0]) << 4) | digit(pair[1])
            })
            .collect()
    }

    #[test]
    fn strict_program_selector_matches_direct_and_cpi_invocations() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let filter = archive.compile_pubkey_filter([REGISTRY_KEY_TWO]).unwrap();

        let direct = selector_message(vec![CompactPubkey::Id(2)], vec![selector_instruction(0)]);
        assert_eq!(
            archive
                .select_program_invocations(
                    &filter,
                    &selector_row(ARCHIVE_V2_TX_FLAG_HAS_METADATA),
                    Some(&direct),
                    Some(&selector_metadata()),
                )
                .unwrap(),
            SelectorOutcome::Match(ProgramInvocationMatch {
                direct_count: 1,
                cpi_count: 0,
            })
        );

        let cpi = selector_message(
            vec![CompactPubkey::Id(1), CompactPubkey::Id(2)],
            vec![selector_instruction(0)],
        );
        let mut metadata = selector_metadata();
        metadata.inner_instructions = Some(vec![CompactInnerInstructions {
            index: 0,
            instructions: vec![CompactInnerInstruction {
                program_id_index: 1,
                accounts: Vec::new(),
                data: Vec::new(),
                stack_height: Some(2),
            }],
        }]);
        assert_eq!(
            archive
                .select_program_invocations(
                    &filter,
                    &selector_row(
                        ARCHIVE_V2_TX_FLAG_HAS_METADATA | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX,
                    ),
                    Some(&cpi),
                    Some(&metadata),
                )
                .unwrap(),
            SelectorOutcome::Match(ProgramInvocationMatch {
                direct_count: 0,
                cpi_count: 1,
            })
        );
    }

    #[test]
    fn explicit_epoch_first_slot_controls_index_bounds() {
        let fixture = Fixture::build();
        let accepted = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            epoch_first_slot: Some(100),
            ..OpenOptions::default()
        };
        ArchiveReader::open_with_options(fixture.source(), accepted).unwrap();

        let rejected = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            epoch_first_slot: Some(0),
            ..OpenOptions::default()
        };
        let error = ArchiveReader::open_with_options(fixture.source(), rejected).unwrap_err();
        assert!(error.to_string().contains("outside epoch 1 range 0..=99"));
    }

    #[test]
    fn strict_token_selector_matches_pre_post_and_raw_mint_references() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let filter = archive.compile_pubkey_filter([REGISTRY_KEY_TWO]).unwrap();
        assert_eq!(filter.registry_id_for(&REGISTRY_KEY_TWO), Some(2));
        assert!(
            filter.matches_reference(&CompactPubkey::Raw(REGISTRY_KEY_TWO), &REGISTRY_KEY_TWO,)
        );

        let balance = |mint| CompactTokenBalance {
            account_index: 0,
            mint: Some(mint),
            owner: None,
            program_id: None,
            amount: 1,
            decimals: 6,
        };
        let mut metadata = selector_metadata();
        metadata.pre_token_balances = vec![balance(CompactPubkey::Id(2))];
        metadata.post_token_balances = vec![balance(CompactPubkey::Raw(REGISTRY_KEY_TWO))];
        assert_eq!(
            archive
                .select_token_balances(
                    &filter,
                    &selector_row(
                        ARCHIVE_V2_TX_FLAG_HAS_METADATA | ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES,
                    ),
                    Some(&metadata),
                )
                .unwrap(),
            SelectorOutcome::Match(TokenBalanceMatch {
                pre_count: 1,
                post_count: 1,
            })
        );
    }

    #[test]
    fn strict_selectors_report_raw_invalid_and_missing_coverage() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let filter = archive.compile_pubkey_filter([REGISTRY_KEY_TWO]).unwrap();
        let message = selector_message(vec![CompactPubkey::Id(2)], vec![selector_instruction(0)]);

        for flags in [
            ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK,
            ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX,
        ] {
            assert_eq!(
                archive
                    .select_program_invocations(
                        &filter,
                        &selector_row(flags),
                        Some(&message),
                        None,
                    )
                    .unwrap(),
                SelectorOutcome::Indeterminate(
                    SelectorIndeterminateReason::RawMetadataFallback,
                )
            );
            assert_eq!(
                archive
                    .select_token_balances(&filter, &selector_row(flags), None)
                    .unwrap(),
                SelectorOutcome::Indeterminate(SelectorIndeterminateReason::RawMetadataFallback,)
            );
        }

        assert_eq!(
            archive
                .select_program_invocations(&filter, &selector_row(0), Some(&message), None,)
                .unwrap(),
            SelectorOutcome::Indeterminate(SelectorIndeterminateReason::MetadataUnavailable)
        );
        assert_eq!(
            archive
                .select_program_invocations(
                    &filter,
                    &selector_row(ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK),
                    None,
                    None,
                )
                .unwrap(),
            SelectorOutcome::Indeterminate(SelectorIndeterminateReason::RawTransactionFallback,)
        );

        let invalid = selector_message(vec![CompactPubkey::Id(99)], vec![selector_instruction(0)]);
        assert_eq!(
            archive
                .select_program_invocations(
                    &filter,
                    &selector_row(ARCHIVE_V2_TX_FLAG_HAS_METADATA),
                    Some(&invalid),
                    Some(&selector_metadata()),
                )
                .unwrap(),
            SelectorOutcome::Indeterminate(SelectorIndeterminateReason::InvalidRegistryReference,)
        );

        let mut invalid_token = selector_metadata();
        invalid_token.pre_token_balances = vec![CompactTokenBalance {
            account_index: 0,
            mint: Some(CompactPubkey::Id(99)),
            owner: None,
            program_id: None,
            amount: 1,
            decimals: 6,
        }];
        assert_eq!(
            archive
                .select_token_balances(
                    &filter,
                    &selector_row(
                        ARCHIVE_V2_TX_FLAG_HAS_METADATA | ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES,
                    ),
                    Some(&invalid_token),
                )
                .unwrap(),
            SelectorOutcome::Indeterminate(SelectorIndeterminateReason::InvalidRegistryReference,)
        );
    }

    #[derive(Clone)]
    struct CountingSource {
        inner: LocalRangeSource,
        reads: Arc<Mutex<Vec<(String, u64, usize)>>>,
    }

    impl CountingSource {
        fn new(inner: LocalRangeSource) -> Self {
            Self {
                inner,
                reads: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn clear(&self) {
            self.reads.lock().unwrap().clear();
        }

        fn reads_for(&self, object: &str) -> Vec<(u64, usize)> {
            self.reads
                .lock()
                .unwrap()
                .iter()
                .filter(|(name, _, _)| name == object)
                .map(|(_, offset, length)| (*offset, *length))
                .collect()
        }
    }

    impl RangeSource for CountingSource {
        fn size(&self, object: &str) -> SourceResult<Option<u64>> {
            self.inner.size(object)
        }

        fn read_range(&self, object: &str, offset: u64, length: usize) -> SourceResult<Vec<u8>> {
            self.reads
                .lock()
                .unwrap()
                .push((object.to_owned(), offset, length));
            self.inner.read_range(object, offset, length)
        }
    }

    #[test]
    fn cursor_seeks_and_skips_rejected_payloads() {
        let fixture = Fixture::build();
        let source = CountingSource::new(fixture.source());
        let observed = source.clone();
        let archive = ArchiveReader::open(source).unwrap();
        let rows = &archive.index().rows;
        observed.clear();

        assert!(archive.block_cursor(0..3).is_err());
        let mut cursor = archive.block_cursor(1..2).unwrap();
        assert!(cursor.seek_row(0).is_err());
        assert_eq!(cursor.seek_slot(rows[0].slot), 1);
        assert_eq!(cursor.seek_slot(rows[1].slot + 1), 2);
        assert!(cursor.next_block().unwrap().is_none());
        assert_eq!(cursor.next_row(), 2);
        assert!(observed.reads_for(BLOCKS_FILE).is_empty());

        let mut cursor = archive.block_cursor(0..2).unwrap();
        assert!(cursor.next_matching_block(|_| false).unwrap().is_none());
        assert!(observed.reads_for(BLOCKS_FILE).is_empty());
        cursor.seek_row(0).unwrap();
        let entry = cursor
            .next_matching_block(|row| row.slot == rows[1].slot)
            .unwrap()
            .unwrap();
        assert_eq!(entry.row, 1);
        assert_eq!(entry.block.index_row.slot, rows[1].slot);
        let transaction = entry.block.transactions().next().unwrap().unwrap();
        assert_eq!(transaction.message_bytes, entry.block.message_bytes());
        assert_eq!(transaction.metadata_bytes, entry.block.metadata_bytes());
        assert_eq!(
            transaction.first_signature_ordinal,
            rows[1].first_signature_ordinal
        );
        assert!(cursor.next_block().unwrap().is_none());
        assert_eq!(
            observed.reads_for(BLOCKS_FILE),
            [(rows[1].compressed_offset, rows[1].compressed_len as usize)]
        );
    }

    #[test]
    fn cursor_reuses_a_prefetch_across_seeks_and_lends_transaction_slices() {
        let fixture = Fixture::build();
        let source = CountingSource::new(fixture.source());
        let observed = source.clone();
        let archive = ArchiveReader::open(source).unwrap();
        observed.clear();
        let mut cursor = archive.block_cursor(0..2).unwrap();
        let entry = cursor.next_block().unwrap().unwrap();
        assert_eq!(entry.row, 0);
        assert_eq!(entry.block.transactions().len(), 2);
        for (transaction, signature_ordinal) in entry.block.transactions().zip([0, 2]) {
            let transaction = transaction.unwrap();
            assert_eq!(transaction.first_signature_ordinal, signature_ordinal);
            assert!(transaction.metadata_bytes.is_empty());
            let start = transaction.row.message_offset as usize;
            let end = start + transaction.row.message_len as usize;
            assert_eq!(
                transaction.message_bytes,
                &entry.block.message_bytes()[start..end]
            );
        }
        cursor.seek_row(1).unwrap();
        assert_eq!(cursor.next_block().unwrap().unwrap().row, 1);
        cursor.seek_row(0).unwrap();
        assert_eq!(cursor.next_block().unwrap().unwrap().row, 0);
        assert_eq!(observed.reads_for(BLOCKS_FILE).len(), 1);
    }

    #[test]
    fn cursor_leaves_a_read_error_available_for_retry() {
        let fixture = Fixture::build();
        let source = FailingBlocksSource {
            inner: fixture.source(),
        };
        let archive = ArchiveReader::open_with_options(
            source,
            OpenOptions {
                hash_verification: HashVerification::SizesOnly,
                ..OpenOptions::default()
            },
        )
        .unwrap();
        let mut cursor = archive.block_cursor(0..2).unwrap();
        assert!(cursor.next_block().is_err());
        assert_eq!(cursor.next_row(), 0);
        assert!(cursor.next_matching_block(|row| row.slot == 102).is_err());
        assert_eq!(cursor.next_row(), 0);
        assert!(cursor.next_block().is_err());
    }

    #[test]
    fn cursor_discovers_before_processing_the_same_decode() {
        let fixture = Fixture::build();
        let source = CountingSource::new(fixture.source());
        let observed = source.clone();
        let archive = ArchiveReader::open(source).unwrap();
        observed.clear();
        let mut cursor = archive.block_cursor(0..1).unwrap();

        let count = cursor
            .next_block_with_discovery(
                |entry| {
                    let last = entry.block.transactions().last().unwrap()?;
                    Ok((last.message_bytes.as_ptr(), last.first_signature_ordinal))
                },
                |entry, (message, ordinal)| {
                    let last = entry.block.transactions().last().unwrap()?;
                    assert_eq!(message, last.message_bytes.as_ptr());
                    assert_eq!(ordinal, 2);
                    Ok::<_, Error>(entry.block.tx_count())
                },
            )
            .unwrap();
        assert_eq!(count, Some(2));
        assert_eq!(cursor.next_row(), 1);
        assert_eq!(
            cursor.io_stats().sequential.decoded_bytes,
            u64::from(archive.index().rows[0].uncompressed_len)
        );
        assert_eq!(observed.reads_for(BLOCKS_FILE).len(), 1);
        assert!(
            cursor
                .next_block_with_discovery::<(), (), Error>(
                    |_| unreachable!("discovery at EOF"),
                    |_, ()| unreachable!("processing at EOF"),
                )
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn cursor_leaves_failed_discovery_or_processing_available_for_retry() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let mut cursor = archive.block_cursor(0..2).unwrap();

        assert!(
            cursor
                .next_block_with_discovery::<(), (), Error>(
                    |_| Err(Error::InvalidIndex("discovery failed".into())),
                    |_, ()| unreachable!("processing after failed discovery"),
                )
                .is_err()
        );
        assert_eq!(cursor.next_row(), 0);
        assert!(
            cursor
                .next_block_with_discovery::<(), (), Error>(
                    |_| Ok(()),
                    |_, ()| Err(Error::InvalidIndex("processing failed".into())),
                )
                .is_err()
        );
        assert_eq!(cursor.next_row(), 0);
        assert_eq!(cursor.next_block().unwrap().unwrap().row, 0);
    }

    #[test]
    fn compact_pubkey_resolution_uses_one_exact_bounded_registry_read() {
        let fixture = Fixture::build();
        let source = CountingSource::new(fixture.source());
        let observed = source.clone();
        let archive = ArchiveReader::open(source).unwrap();
        observed.clear();

        assert_eq!(
            archive
                .resolve_pubkey(&CompactPubkey::Raw(RAW_KEY))
                .unwrap(),
            RAW_KEY
        );
        assert!(observed.reads_for(REGISTRY_FILE).is_empty());

        assert_eq!(
            archive.resolve_pubkey(&CompactPubkey::Id(2)).unwrap(),
            REGISTRY_KEY_TWO
        );
        assert_eq!(observed.reads_for(REGISTRY_FILE), [(32, 32)]);

        observed.clear();
        assert!(matches!(
            archive.resolve_pubkey(&CompactPubkey::Id(0)).unwrap_err(),
            Error::InvalidRegistry(_)
        ));
        assert!(observed.reads_for(REGISTRY_FILE).is_empty());
    }

    fn private_registry_filter_cache() -> TempDir {
        use std::os::unix::fs::PermissionsExt;
        tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    #[test]
    fn cached_pubkey_filter_rebinds_exact_positives_and_keeps_raw_and_negative_keys() {
        let fixture = Fixture::build();
        let root = fixture.directory.path();
        let digest = Sha256::digest(fs::read(root.join(REGISTRY_FILE)).unwrap()).into();
        let cache = private_registry_filter_cache();
        let options = OpenOptions {
            io_chunk_size: 32,
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        };
        let archive =
            ArchiveReader::open_with_options(PinnedLocalRangeSource::new(root), options).unwrap();
        let (cold, cold_stats) = archive
            .compile_pubkey_filter_cached(
                [RAW_KEY, REGISTRY_KEY_TWO, RAW_KEY],
                cache.path(),
                digest,
            )
            .unwrap();
        assert_eq!(
            cold_stats,
            RegistryFilterCacheStats {
                cache_hit: false,
                registry_read_calls: 2,
                registry_read_bytes: 64,
            }
        );
        let reopened = ArchiveReader::open(PinnedLocalRangeSource::new(root)).unwrap();
        let (warm, warm_stats) = reopened
            .compile_pubkey_filter_cached([REGISTRY_KEY_TWO, RAW_KEY], cache.path(), digest)
            .unwrap();
        assert_eq!(
            warm_stats,
            RegistryFilterCacheStats {
                cache_hit: true,
                registry_read_calls: 1,
                registry_read_bytes: 32,
            }
        );
        assert!(reopened.ensure_filter_binding(&warm).is_ok());
        assert!(matches!(
            reopened.ensure_filter_binding(&cold),
            Err(Error::FilterBindingMismatch)
        ));
        for filter in [cold, warm] {
            assert_eq!(filter.pubkey_count(), 2);
            assert_eq!(filter.registry_id_count(), 1);
            assert_eq!(filter.registry_id_for(&REGISTRY_KEY_TWO), Some(2));
            assert_eq!(filter.registry_id_for(&RAW_KEY), None);
            assert!(filter.matches_reference(&CompactPubkey::Raw(RAW_KEY), &RAW_KEY));
            assert!(filter.matches_reference(&CompactPubkey::Id(2), &REGISTRY_KEY_TWO));
            assert!(!filter.matches_reference(&CompactPubkey::Id(1), &RAW_KEY));
        }

        let (_, different_key_set) = reopened
            .compile_pubkey_filter_cached([RAW_KEY], cache.path(), digest)
            .unwrap();
        assert!(!different_key_set.cache_hit);
        assert_eq!(different_key_set.registry_read_bytes, 64);
        let (_, negative_only) = reopened
            .compile_pubkey_filter_cached([RAW_KEY], cache.path(), digest)
            .unwrap();
        assert!(negative_only.cache_hit);
        assert_eq!(negative_only.registry_read_bytes, 0);
    }

    #[test]
    fn cached_pubkey_filter_rebuilds_corruption_and_rejects_source_drift() {
        let fixture = Fixture::build();
        let root = fixture.directory.path();
        let registry = root.join(REGISTRY_FILE);
        let registry_bytes = fs::read(&registry).unwrap();
        let digest = Sha256::digest(&registry_bytes).into();
        let cache = private_registry_filter_cache();
        let archive = ArchiveReader::open(PinnedLocalRangeSource::new(root)).unwrap();
        let compile =
            || archive.compile_pubkey_filter_cached([REGISTRY_KEY_TWO], cache.path(), digest);
        assert!(!compile().unwrap().1.cache_hit);
        assert!(matches!(
            archive.compile_pubkey_filter_cached([REGISTRY_KEY_TWO], cache.path(), [0; 32]),
            Err(Error::FileHash { .. })
        ));
        let mut entries = fs::read_dir(cache.path()).unwrap();
        let entry = entries.next().unwrap().unwrap().path();
        assert!(entries.next().is_none());
        let mut corrupted = fs::read(&entry).unwrap();
        *corrupted.last_mut().unwrap() ^= 1;
        fs::write(&entry, corrupted).unwrap();
        let (filter, rebuilt) = compile().unwrap();
        assert!(!rebuilt.cache_hit);
        assert_eq!(rebuilt.registry_read_bytes, 64);
        assert_eq!(filter.registry_id_for(&REGISTRY_KEY_TWO), Some(2));

        let mut wrong_positive = fs::read(&entry).unwrap();
        // The scope hash can end with the same byte as this repeated-byte key.
        // Use the encoded field offset, not a byte-pattern search across fields.
        let key_offset = b"BZPKF001".len() + 32;
        assert_eq!(
            &wrong_positive[key_offset..key_offset + 32],
            &REGISTRY_KEY_TWO
        );
        let id_offset = key_offset + 32;
        wrong_positive[id_offset..id_offset + 4].copy_from_slice(&1u32.to_le_bytes());
        let checksum_offset = wrong_positive.len() - 32;
        let checksum = Sha256::digest(&wrong_positive[..checksum_offset]);
        wrong_positive[checksum_offset..].copy_from_slice(&checksum);
        fs::write(&entry, wrong_positive).unwrap();
        let (filter, rebuilt) = compile().unwrap();
        assert!(!rebuilt.cache_hit);
        assert_eq!(rebuilt.registry_read_bytes, 32 + 64);
        assert_eq!(filter.registry_id_for(&REGISTRY_KEY_TWO), Some(2));

        let replacement = root.join("replacement-registry.bin");
        fs::write(&replacement, registry_bytes).unwrap();
        fs::rename(replacement, &registry).unwrap();
        let reopened = ArchiveReader::open(PinnedLocalRangeSource::new(root)).unwrap();
        let (_, replaced) = reopened
            .compile_pubkey_filter_cached([REGISTRY_KEY_TWO], cache.path(), digest)
            .unwrap();
        assert!(!replaced.cache_hit);
        assert_eq!(replaced.registry_read_bytes, 64);
        fs::write(&registry, [0u8; 64]).unwrap();
        assert!(matches!(
            reopened.compile_pubkey_filter_cached([REGISTRY_KEY_TWO], cache.path(), digest),
            Err(Error::Source(_))
        ));
    }

    #[test]
    fn cached_pubkey_filter_keeps_exact_semantics_above_the_cache_size_limit() {
        let fixture = Fixture::build();
        let root = fixture.directory.path();
        let digest = Sha256::digest(fs::read(root.join(REGISTRY_FILE)).unwrap()).into();
        let cache = private_registry_filter_cache();
        let archive = ArchiveReader::open(PinnedLocalRangeSource::new(root)).unwrap();
        let pubkeys = (0..65_536u32)
            .map(|id| {
                let mut key = [0; 32];
                key[..4].copy_from_slice(&id.to_le_bytes());
                key
            })
            .chain([REGISTRY_KEY_TWO]);
        let (filter, stats) = archive
            .compile_pubkey_filter_cached(pubkeys, cache.path(), digest)
            .unwrap();
        assert_eq!(filter.pubkey_count(), 65_537);
        assert_eq!(filter.registry_id_for(&REGISTRY_KEY_TWO), Some(2));
        assert!(!stats.cache_hit);
        assert_eq!(stats.registry_read_bytes, 64);
        assert!(fs::read_dir(cache.path()).unwrap().next().is_none());
    }

    #[test]
    fn published_reader_binds_message_schema_and_uses_it_in_transaction_scan() {
        let fixture = Fixture::build();
        bind_schema_marker(
            fixture.directory.path(),
            crate::COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_FILE,
            crate::COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_BYTES,
        );
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        assert_eq!(
            archive.message_schema(),
            CompactV2MessageSchema::May24PreUnknownFallbacks
        );
        assert_eq!(
            archive.metadata_schema(),
            CompactV2MetadataSchema::CurrentTypedError
        );

        let historical_message = decode_hex(
            "0002010206121813150e0d00c0e60c02040202000209ccf1736d29ad6e301871d2d5a34e01709272ebdc60b9b855a31b7c3036fae9360131c80106a1d8179137542a983437bdfe2a7ab2557f535c8a78722b68a49dc0000000000503030201000c030000000080c6a47e8d0300",
        );
        let filter = archive
            .compile_pubkey_filter(std::iter::empty::<[u8; 32]>())
            .unwrap();
        let scanned = archive
            .scan_decoded_block(
                &filter,
                decoded_single_transaction(historical_message, Vec::new(), 0),
            )
            .unwrap();
        assert!(matches!(
            scanned.transactions[0].message,
            Some(ArchiveV2HotMessagePayload::Legacy(_))
        ));
    }

    #[test]
    fn published_reader_accepts_explicit_current_message_schema_marker() {
        let fixture = Fixture::build();
        bind_schema_marker(
            fixture.directory.path(),
            crate::COMPACT_V2_CURRENT_MESSAGE_SCHEMA_MARKER_FILE,
            crate::COMPACT_V2_CURRENT_MESSAGE_SCHEMA_MARKER_BYTES,
        );
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        assert_eq!(archive.message_schema(), CompactV2MessageSchema::Current);
    }

    #[test]
    fn published_reader_binds_legacy_metadata_schema_and_uses_it_in_scan() {
        let fixture = Fixture::build();
        bind_schema_marker(
            fixture.directory.path(),
            crate::COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE,
            crate::COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_BYTES,
        );
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        assert_eq!(
            archive.metadata_schema(),
            CompactV2MetadataSchema::LegacyRawError
        );

        let message = selector_message(vec![CompactPubkey::Raw(RAW_KEY)], Vec::new());
        let message = wincode::config::serialize(&message, wincode_leb128_config()).unwrap();
        let epoch_900_metadata = vec![
            0x01, 0x0d, 0x08, 0x00, 0x00, 0x00, 0x00, 0x19, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x90, 0x4e, 0x03, 0xcc, 0xef, 0xf0, 0xf2, 0x32, 0x80, 0xf6, 0xed, 0xdf, 0x09,
            0x01, 0x03, 0xbc, 0xa1, 0xf0, 0xf2, 0x32, 0x80, 0xf6, 0xed, 0xdf, 0x09, 0x01, 0x01,
            0x00, 0x01, 0x02, 0x0e, 0x03, 0x01, 0x16, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xb4, 0x10, 0x01, 0xe4, 0x1a,
        ];
        let filter = archive.compile_pubkey_filter([RAW_KEY]).unwrap();
        let scanned = archive
            .scan_decoded_block(
                &filter,
                decoded_single_transaction(
                    message,
                    epoch_900_metadata,
                    ARCHIVE_V2_TX_FLAG_HAS_METADATA,
                ),
            )
            .unwrap();
        assert!(matches!(
            scanned.transactions[0].metadata,
            MetadataState::Decoded(ref metadata) if metadata.fee == 10_000
        ));
    }

    #[derive(Clone)]
    struct FailingBlocksSource {
        inner: LocalRangeSource,
    }

    impl RangeSource for FailingBlocksSource {
        fn size(&self, object: &str) -> SourceResult<Option<u64>> {
            self.inner.size(object)
        }

        fn read_range(&self, object: &str, offset: u64, length: usize) -> SourceResult<Vec<u8>> {
            if object == BLOCKS_FILE {
                return Err(SourceError::Protocol(
                    "injected ordered block read failure".into(),
                ));
            }
            self.inner.read_range(object, offset, length)
        }
    }

    #[test]
    fn open_trusted_opens_without_a_published_manifest() {
        let fixture = Fixture::build();
        fs::remove_file(fixture.directory.path().join(GENERATION_MANIFEST_FILE)).unwrap();

        let identity = crate::manifest::TrustedGenerationIdentity {
            cluster_id: "testnet".into(),
            epoch: EPOCH,
            generation_id: "trusted-fixture".into(),
            slots_per_epoch: SLOTS_PER_EPOCH,
        };
        let options = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        };
        let archive = ArchiveReader::open_trusted(fixture.source(), identity, options).unwrap();
        assert_eq!(archive.index().rows.len(), 2);
        assert!(archive.published_manifest().is_none());
        assert_eq!(
            archive
                .local_descriptor()
                .expect("local descriptor")
                .identity
                .epoch,
            EPOCH
        );
        assert_eq!(archive.epoch(), EPOCH);

        let raw_filter = archive.compile_pubkey_filter([RAW_KEY]).unwrap();
        let first = archive.scan(&raw_filter).unwrap().next().unwrap().unwrap();
        assert_eq!(
            first.transactions[0].outcome,
            TransactionMatch::Match {
                static_account: true,
                loaded_address: false,
            }
        );
    }

    #[test]
    fn open_trusted_rejects_non_sizes_only_verification() {
        let fixture = Fixture::build();
        fs::remove_file(fixture.directory.path().join(GENERATION_MANIFEST_FILE)).unwrap();

        let identity = crate::manifest::TrustedGenerationIdentity {
            cluster_id: "testnet".into(),
            epoch: EPOCH,
            generation_id: "trusted-fixture".into(),
            slots_per_epoch: SLOTS_PER_EPOCH,
        };
        let error = ArchiveReader::open_trusted(fixture.source(), identity, OpenOptions::default())
            .unwrap_err();
        assert!(matches!(error, Error::InvalidLocalDescriptor(_)));
    }

    #[test]
    fn strict_reader_matches_registry_raw_and_v0_loaded_pubkeys_and_reads_signatures() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        assert_eq!(archive.index().rows.len(), 2);
        assert_eq!(archive.metadata_footer().transactions, 3);

        let raw_filter = archive.compile_pubkey_filter([RAW_KEY]).unwrap();
        let first = archive.scan(&raw_filter).unwrap().next().unwrap().unwrap();
        assert_eq!(
            first.transactions[0].outcome,
            TransactionMatch::Match {
                static_account: true,
                loaded_address: false
            }
        );
        assert_eq!(
            archive
                .read_transaction_signatures(first.transactions[0].signatures)
                .unwrap(),
            vec![[7u8; 64], [70u8; 64]]
        );
        assert_eq!(first.transactions[1].signatures.first_ordinal, 2);
        assert_eq!(
            archive
                .read_transaction_signatures(first.transactions[1].signatures)
                .unwrap(),
            vec![[9u8; 64]]
        );

        let loaded_filter = archive.compile_pubkey_filter([REGISTRY_KEY_TWO]).unwrap();
        let blocks: Vec<_> = archive
            .scan(&loaded_filter)
            .unwrap()
            .map(|block| block.unwrap())
            .collect();
        assert_eq!(blocks[0].transactions[0].outcome, TransactionMatch::NoMatch);
        assert_eq!(
            blocks[1].transactions[0].outcome,
            TransactionMatch::Match {
                static_account: false,
                loaded_address: true
            }
        );
        assert!(matches!(
            blocks[1].transactions[0].metadata,
            MetadataState::Decoded(_)
        ));
        assert_eq!(archive.read_signature_ordinal(3).unwrap(), [8u8; 64]);
    }

    #[test]
    fn first_transaction_signature_reads_one_signature_and_validates_the_full_reference() {
        let fixture = Fixture::build();
        let source = CountingSource::new(fixture.source());
        let archive = ArchiveReader::open(source.clone()).unwrap();
        let filter = archive.compile_pubkey_filter([RAW_KEY]).unwrap();
        let first = archive.scan(&filter).unwrap().next().unwrap().unwrap();
        let reference = first.transactions[0].signatures;
        assert_eq!(reference.count, 2);
        source.clear();

        assert_eq!(
            archive.read_first_transaction_signature(reference).unwrap(),
            Some([7; 64]),
        );
        let empty = SignatureReference {
            first_ordinal: archive.total_signatures,
            count: 0,
            ..reference
        };
        assert_eq!(
            archive.read_first_transaction_signature(empty).unwrap(),
            None
        );
        let past_end = SignatureReference {
            first_ordinal: archive.total_signatures - 1,
            ..reference
        };
        assert!(matches!(
            archive.read_first_transaction_signature(past_end),
            Err(Error::InvalidIndex(_))
        ));
        let other_reader = ArchiveReader::open(fixture.source()).unwrap();
        assert!(matches!(
            other_reader.read_first_transaction_signature(reference),
            Err(Error::FilterBindingMismatch)
        ));
        assert_eq!(source.reads_for(SIGNATURES_FILE), vec![(0, 64)]);
    }

    #[test]
    fn contiguous_signature_range_reads_exact_window_and_validates_bounds() {
        let fixture = Fixture::build();
        let source = CountingSource::new(fixture.source());
        let archive = ArchiveReader::open(source.clone()).unwrap();
        source.clear();
        let mut buf = vec![0xAA; 128];

        archive.read_signature_range_into(0, 0, &mut buf).unwrap();
        assert!(buf.is_empty());
        assert!(source.reads_for(SIGNATURES_FILE).is_empty());

        let total = usize::try_from(archive.total_signatures()).unwrap();
        assert!(total >= 2);
        archive
            .read_signature_range_into(0, total, &mut buf)
            .unwrap();
        assert_eq!(source.reads_for(SIGNATURES_FILE), vec![(0, total * 64)]);
        assert_eq!(buf.len(), total * 64);
        for ord in 0..total {
            assert_eq!(
                &buf[ord * 64..(ord + 1) * 64],
                &archive.read_signature_ordinal(ord as u64).unwrap()
            );
        }

        assert!(matches!(
            archive.read_signature_range_into(archive.total_signatures(), 1, &mut buf),
            Err(Error::InvalidIndex(_))
        ));
    }

    #[test]
    fn sequential_iterator_coalesces_adjacent_frames_into_one_range_read() {
        let fixture = Fixture::build();
        let source = CountingSource::new(fixture.source());
        let options = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        };
        let archive = ArchiveReader::open_with_options(source.clone(), options).unwrap();
        source.clear();
        let blocks: Vec<_> = archive.blocks().collect::<Result<Vec<_>>>().unwrap();
        assert_eq!(blocks.len(), 2);
        let reads = source.reads_for(BLOCKS_FILE);
        assert_eq!(reads.len(), 1, "reads were {reads:?}");
        assert_eq!(reads[0].0, 0);
        assert_eq!(reads[0].1 as u64, archive.index().blob_file_bytes);
    }

    #[test]
    fn concurrent_input_preserves_order_errors_and_buffer_limit() {
        #[derive(Clone)]
        struct RemoteFixture {
            inner: LocalRangeSource,
            state: Arc<(Mutex<(usize, usize)>, Condvar)>,
            enabled: Arc<AtomicBool>,
            fail_later: bool,
        }
        impl RangeSource for RemoteFixture {
            fn recommended_read_concurrency(&self) -> usize {
                8
            }
            fn size(&self, object: &str) -> SourceResult<Option<u64>> {
                self.inner.size(object)
            }
            fn read_range(
                &self,
                object: &str,
                offset: u64,
                length: usize,
            ) -> SourceResult<Vec<u8>> {
                self.inner.read_range(object, offset, length)
            }
            fn read_range_into(
                &self,
                object: &str,
                offset: u64,
                length: usize,
                bytes: &mut Vec<u8>,
            ) -> SourceResult<()> {
                if object != BLOCKS_FILE || !self.enabled.load(Ordering::Acquire) {
                    return self.inner.read_range_into(object, offset, length, bytes);
                }
                let (lock, changed) = &*self.state;
                let mut state = lock.lock().unwrap();
                state.0 += 1;
                state.1 = state.1.max(state.0);
                changed.notify_all();
                while state.1 < 2 {
                    let (next, timeout) =
                        changed.wait_timeout(state, Duration::from_secs(2)).unwrap();
                    state = next;
                    assert!(
                        !timeout.timed_out(),
                        "independent input reads did not overlap"
                    );
                }
                drop(state);
                if offset == 0 {
                    thread::sleep(Duration::from_millis(20));
                }
                let result = if self.fail_later && offset != 0 {
                    Err(SourceError::Protocol("later input failed".into()))
                } else {
                    self.inner.read_range_into(object, offset, length, bytes)
                };
                lock.lock().unwrap().0 -= 1;
                result
            }
        }
        for (fail_later, stop_sink) in [(false, false), (true, false), (false, true)] {
            let fixture = Fixture::build();
            let source = RemoteFixture {
                inner: fixture.source(),
                state: Arc::new((Mutex::new((0, 0)), Condvar::new())),
                enabled: Arc::new(AtomicBool::new(false)),
                fail_later,
            };
            let archive = ArchiveReader::open_with_options(
                source.clone(),
                OpenOptions {
                    hash_verification: HashVerification::SizesOnly,
                    ..OpenOptions::default()
                },
            )
            .unwrap();
            source.enabled.store(true, Ordering::Release);
            let mut rows = Vec::new();
            let result = archive.process_borrowed_blocks_parallel_ordered(
                0..2,
                OrderedParallelBlockConfig {
                    compressed_buffer_count: 2,
                    max_blocks_per_batch: 1,
                    decode_workers: 2,
                    ..OrderedParallelBlockConfig::default()
                },
                |_| Ok(()),
                |_, row, _| -> Result<usize> { Ok(row) },
                |row, value| {
                    assert_eq!(row, value);
                    rows.push(row);
                    if stop_sink {
                        Err(Error::InvalidMetadata("sink stopped".into()))
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(*source.state.0.lock().unwrap(), (0, 2));
            if fail_later {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("later input failed")
                );
                assert_eq!(rows, vec![0]);
            } else if stop_sink {
                assert!(result.unwrap_err().to_string().contains("sink stopped"));
                assert_eq!(rows, vec![0]);
            } else {
                assert_eq!(result.unwrap().block_count, 2);
                assert_eq!(rows, vec![0, 1]);
            }
        }
    }

    #[test]
    fn ordered_parallel_pipeline_reads_once_and_publishes_row_order() {
        let fixture = Fixture::build();
        let source = CountingSource::new(fixture.source());
        let options = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        };
        let archive = ArchiveReader::open_with_options(source.clone(), options).unwrap();
        source.clear();

        let completion_barrier = Arc::new(Barrier::new(2));
        let completed = Arc::new(Mutex::new(Vec::new()));
        let consumed = Arc::new(Mutex::new(Vec::new()));
        let project_barrier = Arc::clone(&completion_barrier);
        let project_completed = Arc::clone(&completed);
        let ordered_consumed = Arc::clone(&consumed);
        let stats = archive
            .process_borrowed_blocks_parallel_ordered(
                0..2,
                OrderedParallelBlockConfig {
                    decode_workers: 2,
                    discard_rewards: true,
                    ..OrderedParallelBlockConfig::default()
                },
                |_| Ok(()),
                move |_, row_number, block| -> Result<u64> {
                    project_barrier.wait();
                    if row_number == 0 {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    project_completed.lock().unwrap().push(row_number);
                    assert!(!block.uses_owned_fallback());
                    Ok(block.header().slot)
                },
                move |row_number, slot| {
                    ordered_consumed.lock().unwrap().push((row_number, slot));
                    Ok(())
                },
            )
            .unwrap();

        assert_eq!(*completed.lock().unwrap(), vec![1, 0]);
        assert_eq!(*consumed.lock().unwrap(), vec![(0, 101), (1, 102)]);
        assert_eq!(stats.block_count, 2);
        assert_eq!(stats.batch_count, 1);
        assert_eq!(stats.effective_workers, 2);
        assert_eq!(stats.max_active_workers, 2);
        assert_eq!(stats.max_blocks_per_batch, 2);
        assert_eq!(stats.read_call_count, 1);
        assert_eq!(stats.compressed_bytes, archive.index().blob_file_bytes);
        assert_eq!(
            stats.max_compressed_batch_bytes as u64,
            archive.index().blob_file_bytes
        );
        assert_eq!(
            stats.max_declared_uncompressed_batch_bytes,
            archive
                .index()
                .rows
                .iter()
                .map(|row| u64::from(row.uncompressed_len))
                .sum::<u64>()
        );
        assert!(
            stats.max_retained_decompressed_buffer_bytes
                >= archive
                    .index()
                    .rows
                    .iter()
                    .map(|row| row.uncompressed_len as usize)
                    .max()
                    .unwrap()
        );
        assert_eq!(
            source.reads_for(BLOCKS_FILE),
            vec![(0, archive.index().blob_file_bytes as usize)]
        );
    }

    #[test]
    fn ordered_parallel_uses_twelve_workers_across_twenty_four_delayed_tasks() {
        const WORKERS: usize = 12;
        const BLOCKS: usize = WORKERS * 2;

        let fixture = Fixture::parallel_blocks(BLOCKS);
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let completion_barrier = Arc::new(Barrier::new(WORKERS));
        let project_barrier = Arc::clone(&completion_barrier);
        let consumed = Arc::new(Mutex::new(Vec::new()));
        let ordered_consumed = Arc::clone(&consumed);

        let stats = archive
            .process_borrowed_blocks_parallel_ordered(
                0..BLOCKS,
                OrderedParallelBlockConfig {
                    decode_workers: WORKERS,
                    max_blocks_per_batch: BLOCKS,
                    discard_rewards: true,
                    ..OrderedParallelBlockConfig::default()
                },
                |_| Ok(()),
                move |_, row_number, block| -> Result<usize> {
                    project_barrier.wait();
                    std::thread::sleep(Duration::from_millis(2));
                    assert!(!block.uses_owned_fallback());
                    Ok(row_number)
                },
                move |row_number, projected_row| {
                    assert_eq!(projected_row, row_number);
                    ordered_consumed.lock().unwrap().push(row_number);
                    Ok(())
                },
            )
            .unwrap();

        assert_eq!(*consumed.lock().unwrap(), (0..BLOCKS).collect::<Vec<_>>());
        assert_eq!(stats.block_count, BLOCKS as u64);
        assert_eq!(stats.effective_workers, WORKERS);
        assert_eq!(stats.max_active_workers, WORKERS);
    }

    #[test]
    fn ordered_parallel_drains_final_wave_after_recycle_receiver_closes() {
        const BLOCKS: usize = 5;
        let fixture = Fixture::parallel_blocks(BLOCKS);
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let mut consumed = Vec::new();

        archive
            .process_borrowed_blocks_parallel_ordered(
                0..BLOCKS,
                OrderedParallelBlockConfig {
                    decode_workers: 1,
                    max_blocks_per_batch: BLOCKS,
                    ..OrderedParallelBlockConfig::default()
                },
                |_| Ok(()),
                |_, row_number, _| -> Result<usize> { Ok(row_number) },
                |row_number, projected_row| {
                    if row_number == 0 {
                        // Let the decoder queue its short final wave and close
                        // the optional projection-buffer recycle receiver.
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    assert_eq!(projected_row, row_number);
                    consumed.push(row_number);
                    Ok(())
                },
            )
            .unwrap();

        assert_eq!(consumed, (0..BLOCKS).collect::<Vec<_>>());
    }

    #[test]
    fn ordered_parallel_empty_range_does_not_start_workers_or_read_blocks() {
        let fixture = Fixture::build();
        let source = CountingSource::new(fixture.source());
        let options = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        };
        let archive = ArchiveReader::open_with_options(source.clone(), options).unwrap();
        source.clear();
        let mut worker_states_created = 0usize;

        let stats = archive
            .process_borrowed_blocks_parallel_ordered(
                1..1,
                OrderedParallelBlockConfig::default(),
                |_| {
                    worker_states_created += 1;
                    Ok(())
                },
                |_, _, _| -> Result<()> { panic!("empty range ran a projection") },
                |_, ()| -> Result<()> { panic!("empty range published a result") },
            )
            .unwrap();

        assert_eq!(worker_states_created, 0);
        assert_eq!(stats, OrderedParallelBlockStats::default());
        assert!(source.reads_for(BLOCKS_FILE).is_empty());
    }

    #[test]
    fn ordered_parallel_fallible_worker_setup_stops_before_block_reads() {
        let fixture = Fixture::build();
        let source = CountingSource::new(fixture.source());
        let options = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        };
        let archive = ArchiveReader::open_with_options(source.clone(), options).unwrap();
        source.clear();

        let error = archive
            .process_borrowed_blocks_parallel_ordered(
                0..2,
                OrderedParallelBlockConfig {
                    decode_workers: 2,
                    ..OrderedParallelBlockConfig::default()
                },
                |worker| -> Result<()> {
                    Err(Error::InvalidRegistry(format!(
                        "worker {worker} setup failed"
                    )))
                },
                |_, _, _| -> Result<()> { panic!("failed setup ran a projection") },
                |_, ()| -> Result<()> { panic!("failed setup published a result") },
            )
            .unwrap_err();

        assert!(matches!(error, Error::InvalidRegistry(_)));
        assert!(error.to_string().contains("worker 0 setup failed"));
        assert!(source.reads_for(BLOCKS_FILE).is_empty());
    }

    #[test]
    fn ordered_parallel_pipeline_splits_only_on_frame_boundaries() {
        let fixture = Fixture::build();
        let source = CountingSource::new(fixture.source());
        let options = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        };
        let archive = ArchiveReader::open_with_options(source.clone(), options).unwrap();
        source.clear();
        let first = archive.index().rows[0];
        let second = archive.index().rows[1];
        let mut slots = Vec::new();
        let stats = archive
            .process_borrowed_blocks_parallel_ordered(
                0..2,
                OrderedParallelBlockConfig {
                    compressed_batch_target_bytes: first.compressed_len as usize,
                    uncompressed_batch_budget_bytes: MAX_ORDERED_PARALLEL_UNCOMPRESSED_BATCH_BYTES,
                    compressed_buffer_count: 2,
                    decode_workers: 1,
                    ..OrderedParallelBlockConfig::default()
                },
                |_| Ok(()),
                |_, _, block| -> Result<u64> { Ok(block.header().slot) },
                |_, slot| {
                    slots.push(slot);
                    Ok(())
                },
            )
            .unwrap();

        assert_eq!(slots, vec![101, 102]);
        assert_eq!(stats.batch_count, 2);
        assert_eq!(stats.read_call_count, 2);
        assert_eq!(
            source.reads_for(BLOCKS_FILE),
            vec![
                (first.compressed_offset, first.compressed_len as usize),
                (second.compressed_offset, second.compressed_len as usize),
            ]
        );
    }

    #[test]
    fn ordered_parallel_uncompressed_budget_splits_and_admits_one_oversized_frame() {
        let fixture = Fixture::build();
        let source = CountingSource::new(fixture.source());
        let options = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        };
        let archive = ArchiveReader::open_with_options(source.clone(), options).unwrap();
        source.clear();
        let rows = &archive.index().rows;
        let mut slots = Vec::new();

        let stats = archive
            .process_borrowed_blocks_parallel_ordered(
                0..rows.len(),
                OrderedParallelBlockConfig {
                    compressed_batch_target_bytes: archive.index().blob_file_bytes as usize,
                    uncompressed_batch_budget_bytes: 1,
                    compressed_buffer_count: 2,
                    decode_workers: 2,
                    ..OrderedParallelBlockConfig::default()
                },
                |_| Ok(()),
                |_, _, block| -> Result<u64> { Ok(block.header().slot) },
                |_, slot| {
                    slots.push(slot);
                    Ok(())
                },
            )
            .unwrap();

        assert_eq!(slots, vec![101, 102]);
        assert_eq!(stats.batch_count, 2);
        assert_eq!(stats.read_call_count, 2);
        assert!(stats.max_declared_uncompressed_batch_bytes > 1);
        assert_eq!(
            source.reads_for(BLOCKS_FILE),
            rows.iter()
                .map(|row| (row.compressed_offset, row.compressed_len as usize))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn ordered_parallel_block_bound_splits_before_projection_results_can_accumulate() {
        let fixture = Fixture::build();
        let source = CountingSource::new(fixture.source());
        let options = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        };
        let archive = ArchiveReader::open_with_options(source.clone(), options).unwrap();
        source.clear();
        let mut slots = Vec::new();

        let stats = archive
            .process_borrowed_blocks_parallel_ordered(
                0..archive.index().rows.len(),
                OrderedParallelBlockConfig {
                    compressed_batch_target_bytes: usize::MAX,
                    uncompressed_batch_budget_bytes: MAX_ORDERED_PARALLEL_UNCOMPRESSED_BATCH_BYTES,
                    max_blocks_per_batch: 1,
                    compressed_buffer_count: 2,
                    decode_workers: 2,
                    retained_decompressed_bytes_per_worker: 0,
                    ..OrderedParallelBlockConfig::default()
                },
                |_| Ok(()),
                |_, _, block| -> Result<u64> { Ok(block.header().slot) },
                |_, slot| {
                    slots.push(slot);
                    Ok(())
                },
            )
            .unwrap();

        assert_eq!(slots, vec![101, 102]);
        assert_eq!(stats.batch_count, 2);
        assert_eq!(stats.read_call_count, 2);
        assert_eq!(stats.max_blocks_per_batch, 1);
        assert_eq!(stats.max_retained_decompressed_buffer_bytes, 0);
    }

    #[test]
    fn ordered_parallel_pipeline_selects_the_first_row_error() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let completion_barrier = Arc::new(Barrier::new(2));
        let project_barrier = Arc::clone(&completion_barrier);
        let consumed = Arc::new(Mutex::new(Vec::new()));
        let ordered_consumed = Arc::clone(&consumed);
        let error = archive
            .process_borrowed_blocks_parallel_ordered(
                0..2,
                OrderedParallelBlockConfig {
                    decode_workers: 2,
                    ..OrderedParallelBlockConfig::default()
                },
                |_| Ok(()),
                move |_, row_number, _| -> Result<()> {
                    project_barrier.wait();
                    if row_number == 0 {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(Error::InvalidBlock {
                        slot: 101 + row_number as u64,
                        message: format!("row {row_number} failed"),
                    })
                },
                move |row_number, ()| {
                    ordered_consumed.lock().unwrap().push(row_number);
                    Ok(())
                },
            )
            .unwrap_err();

        assert!(matches!(error, Error::InvalidBlock { slot: 101, .. }));
        assert!(error.to_string().contains("row 0 failed"));
        assert!(consumed.lock().unwrap().is_empty());
    }

    #[test]
    fn ordered_parallel_transaction_budget_splits_and_rejects_one_oversized_row() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let mut rows = archive.index().rows.clone();
        rows[0].tx_count = 70_000;
        rows[1].tx_count = 70_000;

        let plans = ordered_parallel_batch_plans(
            &rows,
            None,
            0..rows.len(),
            usize::MAX,
            MAX_ORDERED_PARALLEL_UNCOMPRESSED_BATCH_BYTES,
            MAX_ORDERED_PARALLEL_BLOCKS_PER_BATCH,
        )
        .unwrap();
        assert_eq!(plans.len(), 2);
        assert_eq!(plans[0].transaction_count, 70_000);
        assert_eq!(plans[1].transaction_count, 70_000);

        rows[0].tx_count = u32::try_from(MAX_ORDERED_PARALLEL_TRANSACTIONS_PER_BATCH + 1).unwrap();
        let error = ordered_parallel_batch_plans(
            &rows,
            None,
            0..1,
            usize::MAX,
            MAX_ORDERED_PARALLEL_UNCOMPRESSED_BATCH_BYTES,
            MAX_ORDERED_PARALLEL_BLOCKS_PER_BATCH,
        )
        .unwrap_err();
        assert!(matches!(error, Error::InvalidIndex(_)));
    }

    #[test]
    fn ordered_parallel_preserves_typed_project_and_consume_errors() {
        #[derive(Debug)]
        struct TypedError(&'static str);

        impl From<Error> for TypedError {
            fn from(_: Error) -> Self {
                Self("reader")
            }
        }

        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let project_error = archive
            .process_borrowed_blocks_parallel_ordered(
                0..1,
                OrderedParallelBlockConfig {
                    decode_workers: 1,
                    ..OrderedParallelBlockConfig::default()
                },
                |_| Ok::<_, TypedError>(()),
                |_, _, _| Err::<(), _>(TypedError("project")),
                |_, ()| -> std::result::Result<(), TypedError> {
                    panic!("failed projection published a result")
                },
            )
            .unwrap_err();
        assert_eq!(project_error.0, "project");

        let consume_error = archive
            .process_borrowed_blocks_parallel_ordered(
                0..1,
                OrderedParallelBlockConfig {
                    decode_workers: 1,
                    ..OrderedParallelBlockConfig::default()
                },
                |_| Ok::<_, TypedError>(()),
                |_, _, _| Ok::<_, TypedError>(()),
                |_, ()| Err(TypedError("consume")),
            )
            .unwrap_err();
        assert_eq!(consume_error.0, "consume");
    }

    #[test]
    fn ordered_parallel_early_error_releases_the_producer() {
        let fixture = Fixture::build();
        let source = CountingSource::new(fixture.source());
        let options = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        };
        let archive = ArchiveReader::open_with_options(source, options).unwrap();
        let first_frame_bytes = archive.index().rows[0].compressed_len as usize;
        let error = archive
            .process_borrowed_blocks_parallel_ordered(
                0..2,
                OrderedParallelBlockConfig {
                    compressed_batch_target_bytes: first_frame_bytes,
                    compressed_buffer_count: 1,
                    decode_workers: 1,
                    ..OrderedParallelBlockConfig::default()
                },
                |_| Ok(()),
                |_, row_number, _| -> Result<()> {
                    Err(Error::InvalidBlock {
                        slot: 101 + row_number as u64,
                        message: "stop after the first ordered block".into(),
                    })
                },
                |_, ()| Ok(()),
            )
            .unwrap_err();
        assert!(matches!(error, Error::InvalidBlock { slot: 101, .. }));
    }

    #[test]
    fn ordered_parallel_consume_error_releases_the_producer() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let first_frame_bytes = archive.index().rows[0].compressed_len as usize;

        let error = archive
            .process_borrowed_blocks_parallel_ordered(
                0..2,
                OrderedParallelBlockConfig {
                    compressed_batch_target_bytes: first_frame_bytes,
                    compressed_buffer_count: 1,
                    decode_workers: 1,
                    ..OrderedParallelBlockConfig::default()
                },
                |_| Ok(()),
                |_, _, block| Ok(block.header().slot),
                |row_number, _| {
                    Err(Error::InvalidMetadata(format!(
                        "stop while consuming row {row_number}"
                    )))
                },
            )
            .unwrap_err();

        assert!(matches!(error, Error::InvalidMetadata(_)));
        assert!(error.to_string().contains("consuming row 0"));
    }

    #[test]
    fn ordered_parallel_source_error_releases_the_coordinator() {
        let fixture = Fixture::build();
        let source = FailingBlocksSource {
            inner: fixture.source(),
        };
        let options = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        };
        let archive = ArchiveReader::open_with_options(source, options).unwrap();

        let error = archive
            .process_borrowed_blocks_parallel_ordered(
                0..2,
                OrderedParallelBlockConfig {
                    compressed_buffer_count: 1,
                    decode_workers: 1,
                    ..OrderedParallelBlockConfig::default()
                },
                |_| Ok(()),
                |_, _, _| -> Result<()> { panic!("failed source ran a projection") },
                |_, ()| -> Result<()> { panic!("failed source published a result") },
            )
            .unwrap_err();

        assert!(matches!(error, Error::Source(SourceError::Protocol(_))));
        assert!(
            error
                .to_string()
                .contains("injected ordered block read failure")
        );
    }

    #[test]
    fn ordered_parallel_config_rejects_excessive_resources() {
        let invalid = [
            OrderedParallelBlockConfig {
                decode_workers: MAX_ORDERED_PARALLEL_DECODE_WORKERS + 1,
                ..OrderedParallelBlockConfig::default()
            },
            OrderedParallelBlockConfig {
                compressed_buffer_count: MAX_ORDERED_PARALLEL_COMPRESSED_BUFFERS + 1,
                ..OrderedParallelBlockConfig::default()
            },
            OrderedParallelBlockConfig {
                uncompressed_batch_budget_bytes: MAX_ORDERED_PARALLEL_UNCOMPRESSED_BATCH_BYTES + 1,
                ..OrderedParallelBlockConfig::default()
            },
            OrderedParallelBlockConfig {
                max_blocks_per_batch: MAX_ORDERED_PARALLEL_BLOCKS_PER_BATCH + 1,
                ..OrderedParallelBlockConfig::default()
            },
            OrderedParallelBlockConfig {
                decode_workers: MAX_ORDERED_PARALLEL_DECODE_WORKERS,
                retained_decompressed_bytes_per_worker:
                    MAX_ORDERED_PARALLEL_RETAINED_DECOMPRESSED_BYTES
                        / MAX_ORDERED_PARALLEL_DECODE_WORKERS
                        + 1,
                ..OrderedParallelBlockConfig::default()
            },
        ];
        for config in invalid {
            assert!(matches!(
                validate_ordered_parallel_config(config),
                Err(Error::InvalidManifest(_))
            ));
        }

        assert!(
            validate_ordered_parallel_config(OrderedParallelBlockConfig {
                decode_workers: MAX_ORDERED_PARALLEL_DECODE_WORKERS,
                compressed_buffer_count: MAX_ORDERED_PARALLEL_COMPRESSED_BUFFERS,
                uncompressed_batch_budget_bytes: MAX_ORDERED_PARALLEL_UNCOMPRESSED_BATCH_BYTES,
                max_blocks_per_batch: MAX_ORDERED_PARALLEL_BLOCKS_PER_BATCH,
                retained_decompressed_bytes_per_worker:
                    MAX_ORDERED_PARALLEL_RETAINED_DECOMPRESSED_BYTES
                        / MAX_ORDERED_PARALLEL_DECODE_WORKERS,
                ..OrderedParallelBlockConfig::default()
            })
            .is_ok()
        );
    }

    #[test]
    fn network_input_accepts_sixty_four_workers_and_keeps_the_byte_budget() {
        let config = |network| OrderedParallelBlockConfig {
            network_input: Some(network),
            ..OrderedParallelBlockConfig::default()
        };
        let workers = |workers| {
            config(NetworkInputConfig {
                workers,
                ..NetworkInputConfig::default()
            })
        };
        assert_eq!(MAX_NETWORK_INPUT_WORKERS, 256);
        for count in [1, 8, 16, 17, 63, 64, 128, MAX_NETWORK_INPUT_WORKERS] {
            assert!(
                validate_ordered_parallel_config(workers(count)).is_ok(),
                "{count}"
            );
        }
        let message = "invalid generation manifest: invalid network input workers, range, or byte budget (range must fit the budget)";
        let budget = |max_buffer_bytes| {
            config(NetworkInputConfig {
                workers: MAX_NETWORK_INPUT_WORKERS,
                range_bytes: 16 * 1024 * 1024,
                max_buffer_bytes,
            })
        };
        assert_eq!(MAX_NETWORK_INPUT_BUFFER_BYTES, 16 * 1024 * 1024 * 1024);
        assert!(validate_ordered_parallel_config(budget(MAX_NETWORK_INPUT_BUFFER_BYTES)).is_ok());
        for invalid in [
            workers(0),
            workers(MAX_NETWORK_INPUT_WORKERS + 1),
            workers(usize::MAX),
            budget(MAX_NETWORK_INPUT_BUFFER_BYTES + 1),
            budget(8 * 1024 * 1024),
        ] {
            let error = validate_ordered_parallel_config(invalid).unwrap_err();
            assert!(matches!(error, Error::InvalidManifest(_)));
            assert_eq!(error.to_string(), message);
        }
    }

    #[test]
    fn network_window_keeps_sixty_four_requests_in_flight_in_row_order() {
        const WORKERS: usize = 64;
        // The fixture epoch has 100 slots. More blocks than workers make a
        // second wave of requests.
        const BLOCKS: usize = 96;
        const OVERLAP_GUARD: Duration = Duration::from_secs(10);

        // A remote source with a high time to first byte. When `hold` is set,
        // the first requests wait until `WORKERS` requests are in flight.
        #[derive(Clone)]
        struct Remote {
            inner: LocalRangeSource,
            in_flight: Arc<(Mutex<(usize, usize)>, Condvar)>,
            hold: Arc<AtomicBool>,
            reads: Arc<Mutex<Vec<(u64, usize)>>>,
        }
        impl RangeSource for Remote {
            fn recommended_read_concurrency(&self) -> usize {
                WORKERS
            }
            fn size(&self, object: &str) -> SourceResult<Option<u64>> {
                self.inner.size(object)
            }
            fn read_range(
                &self,
                object: &str,
                offset: u64,
                length: usize,
            ) -> SourceResult<Vec<u8>> {
                self.inner.read_range(object, offset, length)
            }
            fn read_range_into(
                &self,
                object: &str,
                offset: u64,
                length: usize,
                bytes: &mut Vec<u8>,
            ) -> SourceResult<()> {
                if object != BLOCKS_FILE {
                    return self.inner.read_range_into(object, offset, length, bytes);
                }
                self.reads.lock().unwrap().push((offset, length));
                let (lock, changed) = &*self.in_flight;
                let mut state = lock.lock().unwrap();
                state.0 += 1;
                state.1 = state.1.max(state.0);
                changed.notify_all();
                while self.hold.load(Ordering::Acquire) && state.1 < WORKERS {
                    let (next, timeout) = changed.wait_timeout(state, OVERLAP_GUARD).unwrap();
                    state = next;
                    if timeout.timed_out() && state.1 < WORKERS {
                        state.0 -= 1;
                        return Err(SourceError::Protocol(format!(
                            "only {} of {WORKERS} requests were in flight",
                            state.1
                        )));
                    }
                }
                drop(state);
                let result = self.inner.read_range_into(object, offset, length, bytes);
                lock.lock().unwrap().0 -= 1;
                result
            }
        }

        let fixture = Fixture::parallel_blocks(BLOCKS);
        let local = ArchiveReader::open(fixture.source()).unwrap();
        let expected: Vec<(usize, (u32, u64, u64))> = local
            .blocks()
            .enumerate()
            .map(|(row, block)| {
                let block = block.unwrap();
                (
                    row,
                    (
                        block.index_row.block_id,
                        block.block.header.slot,
                        block.block.header.parent_slot,
                    ),
                )
            })
            .collect();
        assert_eq!(expected.len(), BLOCKS);
        let frame = local
            .index()
            .rows
            .iter()
            .map(|row| row.compressed_len as usize)
            .max()
            .unwrap();
        let minimum_frame = local
            .index()
            .rows
            .iter()
            .map(|row| row.compressed_len as usize)
            .min()
            .unwrap();
        // Two frames do not fit one range, so each request reads one frame.
        assert!(2 * minimum_frame > frame);

        let run = |range: Range<usize>, max_buffer_bytes: usize, hold: bool| {
            let source = Remote {
                inner: fixture.source(),
                in_flight: Arc::new((Mutex::new((0, 0)), Condvar::new())),
                hold: Arc::new(AtomicBool::new(false)),
                reads: Arc::new(Mutex::new(Vec::new())),
            };
            let archive = ArchiveReader::open_with_options(
                source.clone(),
                OpenOptions {
                    hash_verification: HashVerification::SizesOnly,
                    ..OpenOptions::default()
                },
            )
            .unwrap();
            // Count only the reads of the scan.
            source.reads.lock().unwrap().clear();
            *source.in_flight.0.lock().unwrap() = (0, 0);
            source.hold.store(hold, Ordering::Release);
            let mut consumed = Vec::new();
            let stats = archive
                .process_borrowed_blocks_parallel_ordered(
                    range,
                    OrderedParallelBlockConfig {
                        network_input: Some(NetworkInputConfig {
                            workers: WORKERS,
                            range_bytes: frame,
                            max_buffer_bytes,
                        }),
                        decode_workers: 4,
                        max_blocks_per_batch: 1,
                        discard_rewards: true,
                        ..OrderedParallelBlockConfig::default()
                    },
                    |_| Ok(()),
                    |_, _, block| -> Result<(u32, u64, u64)> {
                        assert!(!block.uses_owned_fallback());
                        Ok((
                            block.index_row.block_id,
                            block.header().slot,
                            block.header().parent_slot,
                        ))
                    },
                    |row, output| {
                        consumed.push((row, output));
                        Ok(())
                    },
                )
                .unwrap();
            let (active, peak) = *source.in_flight.0.lock().unwrap();
            assert_eq!(active, 0, "a request was still in flight after the scan");
            let mut reads = source.reads.lock().unwrap().clone();
            reads.sort_unstable();
            (stats, consumed, peak, reads)
        };

        // 64 requests are in flight at the same time, and the sink still
        // receives every block once in row order.
        let (stats, consumed, peak, reads) = run(0..BLOCKS, WORKERS * frame, true);
        assert_eq!(consumed, expected);
        assert_eq!(peak, WORKERS);
        assert_eq!(stats.input_workers, WORKERS);
        assert_eq!(stats.input_buffer_count, WORKERS);
        assert!(stats.input_buffer_capacity_bytes <= WORKERS * frame);
        assert_eq!(stats.block_count, BLOCKS as u64);
        assert_eq!(stats.read_call_count, BLOCKS as u64);
        assert_eq!(stats.compressed_bytes, local.index().blob_file_bytes);
        // Each frame is read once, with no gap and no overlap.
        assert_eq!(reads.len(), BLOCKS);
        let mut next = 0u64;
        for ((offset, length), row) in reads.iter().zip(&local.index().rows) {
            assert_eq!((*offset, *length), (next, row.compressed_len as usize));
            next += *length as u64;
        }
        assert_eq!(next, local.index().blob_file_bytes);

        // The byte budget still limits the requests in flight.
        let (stats, consumed, peak, _) = run(0..BLOCKS, 10 * frame, false);
        assert_eq!(consumed, expected);
        assert_eq!(stats.input_workers, 10);
        assert_eq!(stats.input_buffer_count, 10);
        assert!(stats.input_buffer_capacity_bytes <= 10 * frame);
        assert!(peak <= 10, "{peak} requests exceeded the byte budget");

        // A short range does not start workers or buffers without a request.
        let (stats, consumed, peak, reads) = run(5..10, WORKERS * frame, false);
        assert_eq!(consumed, expected[5..10]);
        assert_eq!(stats.input_workers, 5);
        assert_eq!(stats.input_buffer_count, 5);
        assert!(peak <= 5);
        assert_eq!(reads.len(), 5);
    }

    #[test]
    fn lending_stream_matches_owned_blocks_and_coalesces_the_same_range() {
        let fixture = Fixture::build();
        let source = CountingSource::new(fixture.source());
        let options = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        };
        let archive = ArchiveReader::open_with_options(source.clone(), options).unwrap();
        let owned = archive.blocks().collect::<Result<Vec<_>>>().unwrap();

        source.clear();
        let mut stream = archive.borrowed_blocks();
        assert_eq!(stream.len(), owned.len());
        let mut number = 0usize;
        while let Some(block) = stream.next_block() {
            let block = block.unwrap();
            let expected = &owned[number];
            assert!(!block.uses_owned_fallback());
            assert_eq!(block.index_row.block_id, expected.index_row.block_id);
            assert_eq!(block.index_row.slot, expected.index_row.slot);
            assert_eq!(block.header().slot, expected.block.header.slot);
            assert_eq!(
                block.header().parent_slot,
                expected.block.header.parent_slot
            );
            assert_eq!(block.tx_count(), expected.block.tx_count);
            assert_eq!(block.tx_rows_len(), expected.block.tx_rows.len());
            assert_eq!(block.tx_rows().collect::<Vec<_>>(), expected.block.tx_rows);
            assert_eq!(block.message_bytes(), expected.block.message_bytes);
            assert_eq!(block.metadata_bytes(), expected.block.metadata_bytes);
            assert_eq!(
                block
                    .header()
                    .rewards
                    .as_ref()
                    .map(|rewards| rewards.decoded.len()),
                expected
                    .block
                    .header
                    .rewards
                    .as_ref()
                    .map(|rewards| rewards.decoded.len())
            );
            number += 1;
        }
        assert_eq!(number, owned.len());
        assert!(stream.is_empty());
        assert_eq!(source.reads_for(BLOCKS_FILE).len(), 1);
    }

    #[test]
    fn recycled_borrowed_read_matches_owned_and_reuses_both_buffers() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let expected = archive.read_block(0).unwrap();
        let mut scratch = RecycledBlockScratch::new();

        for pass in 0..2 {
            let block = archive
                .read_borrowed_block_reusing(0, &mut scratch, false)
                .unwrap();
            assert!(!block.uses_owned_fallback());
            assert_eq!(block.index_row.block_id, expected.index_row.block_id);
            assert_eq!(block.index_row.slot, expected.index_row.slot);
            assert_eq!(
                block.index_row.compressed_offset,
                expected.index_row.compressed_offset
            );
            assert_eq!(
                block.index_row.first_tx_ordinal,
                expected.index_row.first_tx_ordinal
            );
            assert_eq!(
                block.index_row.first_signature_ordinal,
                expected.index_row.first_signature_ordinal
            );
            assert_eq!(block.header().slot, expected.block.header.slot);
            assert_eq!(
                block.header().parent_slot,
                expected.block.header.parent_slot
            );
            assert_eq!(block.tx_count(), expected.block.tx_count);
            assert_eq!(block.tx_rows().collect::<Vec<_>>(), expected.block.tx_rows);
            assert_eq!(block.message_bytes(), expected.block.message_bytes);
            assert_eq!(block.metadata_bytes(), expected.block.metadata_bytes);
            drop(block);

            let stats = scratch.stats();
            assert_eq!(stats.block_count, pass + 1);
            assert_eq!(stats.compressed_buffer_growths, 1);
            assert_eq!(stats.decompressed_buffer_growths, 1);
            assert!(stats.compressed_buffer_capacity >= expected.index_row.compressed_len as usize);
            assert!(
                stats.decompressed_buffer_capacity >= expected.index_row.uncompressed_len as usize
            );
        }

        let stats = scratch.stats();
        assert_eq!(
            stats.compressed_bytes,
            u64::from(expected.index_row.compressed_len) * 2
        );
        assert_eq!(
            stats.uncompressed_bytes,
            u64::from(expected.index_row.uncompressed_len) * 2
        );
    }

    #[test]
    fn borrowed_into_owned_matches_owned_decode_and_rejects_discarded_rewards() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let expected = archive.read_block(0).unwrap();
        let expected_bytes =
            wincode::config::serialize(&expected.block, wincode_leb128_config()).unwrap();
        let expected_rewards_field =
            wincode::config::serialize(&expected.block.header.rewards, wincode_leb128_config())
                .unwrap();
        let mut scratch = RecycledBlockScratch::new();

        let decoded = archive
            .read_borrowed_block_reusing(0, &mut scratch, false)
            .unwrap();
        assert!(
            decoded
                .rewards_field_bytes()
                .unwrap_err()
                .to_string()
                .contains("after decoding rewards")
        );
        let converted = decoded.into_owned().unwrap();
        assert_eq!(converted.index_row.block_id, expected.index_row.block_id);
        assert_eq!(converted.index_row.slot, expected.index_row.slot);
        assert_eq!(converted.block.consensus_block_id, Some([0x21; 32]));
        assert_eq!(converted.block.block_markers, vec![vec![1, 2, 3]]);
        assert_eq!(
            wincode::config::serialize(&converted.block, wincode_leb128_config()).unwrap(),
            expected_bytes
        );

        let discarded = archive
            .read_borrowed_block_reusing(0, &mut scratch, true)
            .unwrap();
        assert_eq!(
            discarded.rewards_field_bytes().unwrap(),
            expected_rewards_field
        );
        let error = discarded.into_owned().unwrap_err();
        assert!(error.to_string().contains("rewards were discarded"));
    }

    #[test]
    fn borrowed_recycled_read_requires_one_exact_zstd_frame() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let mut row = archive.index().rows[0];
        let source = fixture.source();
        let mut compressed = source
            .read_range(
                BLOCKS_FILE,
                row.compressed_offset,
                row.compressed_len as usize,
            )
            .unwrap();
        let second_frame = compressed.clone();
        compressed.extend_from_slice(&second_frame);
        row.compressed_len = compressed.len() as u32;

        let error = archive
            .decode_compressed_block(row, &compressed)
            .unwrap_err();
        assert!(error.to_string().contains("first zstd frame"));
    }

    #[test]
    fn ordered_parallel_pipeline_rejects_a_concatenated_frame() {
        let fixture = Fixture::build();
        let mut archive = ArchiveReader::open(fixture.source()).unwrap();
        let mut blocks = fs::read(fixture.directory.path().join(BLOCKS_FILE)).unwrap();
        let first_frame_end = archive.index.rows[0].compressed_len as usize;
        let extra = zstd::bulk::compress(b"second-frame", 3).unwrap();
        blocks.splice(first_frame_end..first_frame_end, extra.iter().copied());
        fs::write(fixture.directory.path().join(BLOCKS_FILE), blocks).unwrap();

        archive.index.rows[0].compressed_len = archive.index.rows[0]
            .compressed_len
            .checked_add(extra.len() as u32)
            .unwrap();
        archive.index.rows[1].compressed_offset = archive.index.rows[1]
            .compressed_offset
            .checked_add(extra.len() as u64)
            .unwrap();
        archive.index.blob_file_bytes = archive
            .index
            .blob_file_bytes
            .checked_add(extra.len() as u64)
            .unwrap();

        let error = archive
            .process_borrowed_blocks_parallel_ordered(
                0..2,
                OrderedParallelBlockConfig {
                    decode_workers: 2,
                    ..OrderedParallelBlockConfig::default()
                },
                |_| Ok(()),
                |_, _, _| -> Result<()> { Ok(()) },
                |_, ()| -> Result<()> { Ok(()) },
            )
            .unwrap_err();
        assert!(error.to_string().contains("first zstd frame"));
    }

    #[test]
    fn reward_discarding_lending_stream_preserves_block_projection_and_borrows_regions() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let owned = archive.blocks().collect::<Result<Vec<_>>>().unwrap();
        assert!(owned[0].block.header.rewards.is_some());

        let mut stream = archive
            .borrowed_blocks_without_rewards_range(0..owned.len())
            .unwrap();
        let mut number = 0usize;
        while let Some(block) = stream.next_block() {
            let block = block.unwrap();
            let expected = &owned[number];
            assert!(!block.uses_owned_fallback());
            assert!(block.header().rewards.is_none());
            assert_eq!(block.header().slot, expected.block.header.slot);
            assert_eq!(
                block.header().parent_slot,
                expected.block.header.parent_slot
            );
            assert_eq!(
                block.header().blockhash_id,
                expected.block.header.blockhash_id
            );
            assert_eq!(
                block.header().previous_blockhash_id,
                expected.block.header.previous_blockhash_id
            );
            assert_eq!(block.header().block_time, expected.block.header.block_time);
            assert_eq!(
                block.header().block_height,
                expected.block.header.block_height
            );
            assert_eq!(block.tx_count(), expected.block.tx_count);
            assert_eq!(block.tx_rows().collect::<Vec<_>>(), expected.block.tx_rows);
            assert_eq!(block.message_bytes(), expected.block.message_bytes);
            assert_eq!(block.metadata_bytes(), expected.block.metadata_bytes);
            number += 1;
        }
        assert_eq!(number, owned.len());
    }

    #[test]
    fn lending_and_owned_paths_apply_identical_structural_validation() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let mut decoded = archive.read_block(0).unwrap();
        decoded.block.tx_rows[0].reserved[0] = 1;
        let bytes = wincode::config::serialize(&decoded.block, wincode_leb128_config()).unwrap();
        let mut row = decoded.index_row;
        row.uncompressed_len = bytes.len() as u32;

        let owned_error = archive.decode_uncompressed_block(row, &bytes).unwrap_err();
        let borrowed_error = archive
            .decode_uncompressed_block_borrowed(row, &bytes, false)
            .unwrap_err();
        assert_eq!(owned_error.to_string(), borrowed_error.to_string());
        assert!(owned_error.to_string().contains("non-zero reserved bytes"));
    }

    #[test]
    fn lending_stream_decoder_preserves_legacy_owned_fallback() {
        #[derive(wincode::SchemaWrite)]
        struct LegacyBlock {
            header: LegacyHeader,
            tx_count: u32,
            tx_rows: Vec<ArchiveV2HotTxRow>,
            message_bytes: Vec<u8>,
            metadata_bytes: Vec<u8>,
        }

        #[derive(wincode::SchemaWrite)]
        struct LegacyHeader {
            slot: u64,
            parent_slot: u64,
            blockhash_id: u32,
            previous_blockhash_id: u32,
            block_time: Option<i64>,
            block_height: Option<u64>,
            shredding: Vec<CompactShredding>,
            rewards: Option<ArchiveV2HotRewards>,
        }

        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let block = LegacyBlock {
            header: LegacyHeader {
                slot: 777,
                parent_slot: 776,
                blockhash_id: 3,
                previous_blockhash_id: 2,
                block_time: None,
                block_height: Some(700),
                shredding: vec![
                    CompactShredding {
                        entry_end_idx: 1,
                        shred_end_idx: 2,
                    },
                    CompactShredding {
                        entry_end_idx: 3,
                        shred_end_idx: 4,
                    },
                ],
                rewards: None,
            },
            tx_count: 0,
            tx_rows: Vec::new(),
            message_bytes: Vec::new(),
            metadata_bytes: Vec::new(),
        };
        let bytes = wincode::config::serialize(&block, wincode_leb128_config()).unwrap();
        let row = ArchiveV2HotBlockIndexRow {
            block_id: 9,
            slot: 777,
            compressed_offset: 0,
            compressed_len: 0,
            uncompressed_len: bytes.len() as u32,
            tx_count: 0,
            first_tx_ordinal: 0,
            first_signature_ordinal: 0,
            signature_count: 0,
        };

        for discard_rewards in [false, true] {
            let decoded = archive
                .decode_uncompressed_block_borrowed(row, &bytes, discard_rewards)
                .unwrap();
            assert!(decoded.uses_owned_fallback());
            assert!(
                decoded
                    .rewards_field_bytes()
                    .unwrap_err()
                    .to_string()
                    .contains("owned fallback")
            );
            assert_eq!(decoded.header().slot, 777);
            assert_eq!(decoded.tx_rows_len(), 0);
        }
    }

    #[test]
    fn bounded_sequential_iterator_fetches_only_the_requested_rows() {
        let fixture = Fixture::build();
        let source = CountingSource::new(fixture.source());
        let options = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        };
        let archive = ArchiveReader::open_with_options(source.clone(), options).unwrap();
        let second_row = archive.index().rows[1];

        source.clear();
        let mut blocks = archive.blocks_range(1..2).unwrap();
        assert_eq!(blocks.len(), 1);
        let decoded = blocks.next().unwrap().unwrap();
        assert_eq!(decoded.index_row.block_id, second_row.block_id);
        assert_eq!(decoded.index_row.slot, second_row.slot);
        assert!(blocks.next().is_none());
        assert_eq!(
            source.reads_for(BLOCKS_FILE),
            vec![(
                second_row.compressed_offset,
                second_row.compressed_len as usize,
            )]
        );

        source.clear();
        let mut empty = archive.blocks_range(1..1).unwrap();
        assert_eq!(empty.len(), 0);
        assert!(empty.next().is_none());
        assert!(source.reads_for(BLOCKS_FILE).is_empty());

        let reversed_start = archive.index().rows.len();
        let reversed_end = reversed_start - 1;
        assert!(matches!(
            archive.blocks_range(reversed_start..reversed_end),
            Err(Error::InvalidIndex(_))
        ));
        assert!(matches!(
            archive.blocks_range(0..3),
            Err(Error::InvalidIndex(_))
        ));
    }

    #[test]
    fn finalized_lookup_reads_one_exact_block_and_leaves_absence_unresolved() {
        use crate::{BlockhashResolver, PreviousBlockhashTail, PreviousBlockhashTailSchema};

        let fixture = Fixture::build();
        let source = CountingSource::new(fixture.source());
        let archive = ArchiveReader::open(source.clone()).unwrap();
        let blockhashes = BlockhashResolver::from_bytes(
            &[[0; 32], [1; 32], [2; 32]].concat(),
            PreviousBlockhashTail {
                schema: PreviousBlockhashTailSchema::CurrentHashAndSlot,
                entries: Vec::new(),
            },
        )
        .unwrap();

        source.clear();
        let result = archive
            .read_finalized_block(102, [2; 32], &blockhashes)
            .unwrap()
            .unwrap();
        assert_eq!(result.decoded.block.header.slot, 102);
        assert_eq!(result.decoded.block.header.parent_slot, 101);
        assert_eq!(result.blockhash, [2; 32]);
        assert_eq!(result.parent_blockhash, Some([1; 32]));
        assert_eq!(result.block_height, 1001);
        let row = result.decoded.index_row;
        assert_eq!(
            source.reads_for(BLOCKS_FILE),
            vec![(row.compressed_offset, row.compressed_len as usize)]
        );

        source.clear();
        assert!(
            archive
                .read_finalized_block(100, [2; 32], &blockhashes)
                .unwrap()
                .is_none()
        );
        assert!(source.reads_for(BLOCKS_FILE).is_empty());
        assert!(matches!(
            archive.read_finalized_block(102, [1; 32], &blockhashes),
            Err(Error::InvalidBlock { slot: 102, .. })
        ));
    }

    #[test]
    fn control_file_policy_does_not_download_blocks_or_signatures_during_open() {
        let fixture = Fixture::build();
        let source = CountingSource::new(fixture.source());
        let options = OpenOptions {
            hash_verification: HashVerification::ControlFiles,
            ..OpenOptions::default()
        };
        let _archive = ArchiveReader::open_with_options(source.clone(), options).unwrap();
        assert!(source.reads_for(BLOCKS_FILE).is_empty());
        assert!(source.reads_for(SIGNATURES_FILE).is_empty());
        assert!(!source.reads_for(REGISTRY_FILE).is_empty());
        assert!(!source.reads_for(BLOCK_INDEX_FILE).is_empty());
        assert!(!source.reads_for(META_FILE).is_empty());
    }

    #[test]
    fn compressed_frame_limit_is_checked_before_reading_blocks() {
        let fixture = Fixture::build();
        let options = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            max_compressed_frame_bytes: 1,
            ..OpenOptions::default()
        };
        let error = ArchiveReader::open_with_options(fixture.source(), options).unwrap_err();
        assert!(matches!(error, Error::InvalidIndex(_)));
        assert!(error.to_string().contains("compressed bytes"));
    }

    #[test]
    fn raw_transaction_and_unavailable_v0_loaded_addresses_are_indeterminate() {
        let fixture = Fixture::build();
        let options = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        };
        let archive = ArchiveReader::open_with_options(fixture.source(), options).unwrap();
        let filter = archive.compile_pubkey_filter([REGISTRY_KEY_TWO]).unwrap();

        let v0_message = ArchiveV2HotMessagePayload::V0(ArchiveV2HotV0Message {
            header: message_header(),
            account_keys: vec![CompactPubkey::Id(1)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(0),
            instructions: Vec::new(),
            address_table_lookups: Vec::new(),
        });
        let v0_message = wincode::config::serialize(&v0_message, wincode_leb128_config()).unwrap();
        let raw_fallback = vec![0xff];
        let message_bytes = [raw_fallback.as_slice(), v0_message.as_slice()].concat();
        let rows = vec![
            ArchiveV2HotTxRow {
                tx_index: 0,
                flags: ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK,
                message_offset: 0,
                message_len: raw_fallback.len() as u32,
                metadata_offset: 0,
                metadata_len: 0,
                signature_count: 1,
                reserved: [0; 3],
            },
            ArchiveV2HotTxRow {
                tx_index: 1,
                flags: ARCHIVE_V2_TX_FLAG_MESSAGE_V0
                    | ARCHIVE_V2_TX_FLAG_HAS_METADATA
                    | ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES
                    | ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK,
                message_offset: raw_fallback.len() as u32,
                message_len: v0_message.len() as u32,
                metadata_offset: 0,
                metadata_len: 1,
                signature_count: 1,
                reserved: [0; 3],
            },
        ];
        let decoded = DecodedBlock {
            index_row: ArchiveV2HotBlockIndexRow {
                block_id: 0,
                slot: 101,
                compressed_offset: 0,
                compressed_len: 1,
                uncompressed_len: 1,
                tx_count: 2,
                first_tx_ordinal: 0,
                first_signature_ordinal: 0,
                signature_count: 2,
            },
            block: ArchiveV2HotBlockBlob {
                header: ArchiveV2HotBlockHeader {
                    slot: 101,
                    parent_slot: 100,
                    blockhash_id: 1,
                    previous_blockhash_id: 0,
                    block_time: None,
                    block_height: None,
                    rewards: None,
                },
                tx_count: 2,
                tx_rows: rows,
                message_bytes,
                metadata_bytes: vec![0xaa],

                consensus_block_id: None,
                block_markers: Vec::new(),
            },
        };
        let scanned = archive.scan_decoded_block(&filter, decoded).unwrap();
        assert_eq!(
            scanned.transactions[0].outcome,
            TransactionMatch::Indeterminate(IndeterminateReason::RawTransactionFallback)
        );
        assert_eq!(
            scanned.transactions[1].outcome,
            TransactionMatch::Indeterminate(IndeterminateReason::V0LoadedAddressesUnavailable)
        );
        assert!(matches!(
            scanned.transactions[1].metadata,
            MetadataState::RawFallback
        ));
    }

    #[test]
    fn open_rejects_incomplete_and_missing_required_generation() {
        let fixture = Fixture::build();
        write_manifest(fixture.directory.path(), false, None);
        assert!(matches!(
            ArchiveReader::open(fixture.source()).unwrap_err(),
            Error::IncompleteGeneration
        ));

        write_manifest(fixture.directory.path(), true, Some(META_FILE));
        assert!(matches!(
            ArchiveReader::open(fixture.source()).unwrap_err(),
            Error::MissingFile(name) if name == META_FILE
        ));
    }

    #[test]
    fn historical_epoch0_genesis_tag_is_accepted_only_at_record_one() {
        let record = ArchiveV2HotMetaRecord::Genesis(compatibility_test_genesis());
        let canonical = wincode::config::serialize(&record, wincode_leb128_config()).unwrap();
        assert_eq!(canonical[0], ARCHIVE_V2_HOT_META_GENESIS_TAG);

        let mut historical = canonical.clone();
        historical[0] = HISTORICAL_EPOCH0_HOT_META_GENESIS_TAG;
        assert!(
            decode_hot_metadata_record(
                &mut historical.clone(),
                0,
                1,
                ArchiveFormatVersion::CanonicalV3
            )
            .is_err()
        );
        let decoded =
            decode_hot_metadata_record(&mut historical, 0, 1, ArchiveFormatVersion::V2).unwrap();
        let ArchiveV2HotMetaRecord::Genesis(genesis) = decoded else {
            panic!("historical tag did not decode as Genesis");
        };
        assert_eq!(genesis.genesis_bin_len, 17);
        assert_eq!(historical[0], ARCHIVE_V2_HOT_META_GENESIS_TAG);

        for (epoch, position) in [(0, 0), (0, 2), (1, 1)] {
            let mut out_of_scope = canonical.clone();
            out_of_scope[0] = HISTORICAL_EPOCH0_HOT_META_GENESIS_TAG;
            assert!(matches!(
                decode_hot_metadata_record(
                    &mut out_of_scope,
                    epoch,
                    position,
                    ArchiveFormatVersion::V2
                ),
                Err(Error::InvalidMetadata(message))
                    if message.contains(&format!("decode record {position}"))
            ));
            assert_eq!(out_of_scope[0], HISTORICAL_EPOCH0_HOT_META_GENESIS_TAG);
        }
    }

    #[test]
    fn historical_epoch0_genesis_tag_does_not_accept_a_malformed_payload() {
        let mut malformed = vec![HISTORICAL_EPOCH0_HOT_META_GENESIS_TAG];
        assert!(matches!(
            decode_hot_metadata_record(&mut malformed, 0, 1, ArchiveFormatVersion::V2),
            Err(Error::InvalidMetadata(message)) if message.contains("decode record 1")
        ));
        assert_eq!(malformed[0], ARCHIVE_V2_HOT_META_GENESIS_TAG);
    }

    #[test]
    fn exact_genesis_sidecar_is_bound_to_inline_identity() {
        let directory = tempfile::tempdir().unwrap();
        let bytes = b"launch-genesis-bytes";
        fs::write(directory.path().join(GENESIS_BIN_FILE), bytes).unwrap();
        let hash: [u8; 32] = Sha256::digest(bytes).into();
        let inline = WincodeArchiveV2Genesis {
            genesis_hash: hash,
            genesis_bin_len: bytes.len() as u64,
            creation_time_unix: 0,
            cluster_id: 0,
            ticks_per_slot: 64,
            poh_params: blockzilla_archive_v2::WincodeArchiveV2GenesisPohParams {
                tick_duration_secs: 0,
                tick_duration_nanos: 400_000_000,
                tick_count: None,
                hashes_per_tick: Some(12_500),
            },
            fees: blockzilla_archive_v2::WincodeArchiveV2GenesisFeeParams {
                target_lamports_per_sig: 10_000,
                target_sigs_per_slot: 20_000,
                min_lamports_per_sig: 5_000,
                max_lamports_per_sig: 100_000,
                burn_percent: 100,
            },
            rent: blockzilla_archive_v2::WincodeArchiveV2GenesisRentParams {
                lamports_per_byte_year: 3_480,
                exemption_threshold: 2.0,
                burn_percent: 100,
            },
            inflation: blockzilla_archive_v2::WincodeArchiveV2GenesisInflationParams {
                initial: 0.0,
                terminal: 0.0,
                taper: 0.0,
                foundation: 0.0,
                foundation_term: 0.0,
                padding: 0.0f64.to_le_bytes(),
            },
            epoch_schedule: blockzilla_archive_v2::WincodeArchiveV2GenesisEpochSchedule {
                slots_per_epoch: 432_000,
                leader_schedule_slot_offset: 432_000,
                warmup: false,
                first_normal_epoch: 0,
                first_normal_slot: 0,
            },
            accounts: Vec::new(),
            builtins: Vec::new(),
            reward_pools: Vec::new(),
        };
        let file = GenerationFile {
            name: GENESIS_BIN_FILE.into(),
            size: bytes.len() as u64,
            sha256: hex_lower(&hash),
        };
        let manifest = GenerationManifest {
            schema_version: 1,
            format_version: None,
            cluster_id: "mainnet-beta".into(),
            epoch: 0,
            generation_id: "genesis-test".into(),
            generation_digest: "0".repeat(64),
            slots_per_epoch: 432_000,
            complete: true,
            zstd_level: None,
            registry_order: None,
            tower_sync_canonical: None,
            replay_metadata_provenance: None,
            source_v2_digest: None,
            seed: None,
            converter_version: None,
            encoder_rules: None,
            verify_stride: None,
            files: vec![file],
        };
        let loaded = validate_genesis_bin(
            &LocalRangeSource::new(directory.path()),
            manifest.file(GENESIS_BIN_FILE).map(|file| file.size),
            manifest.epoch,
            Some(&inline),
        )
        .unwrap();
        assert_eq!(loaded.as_deref(), Some(bytes.as_slice()));

        fs::write(
            directory.path().join(GENESIS_BIN_FILE),
            b"xaunch-genesis-bytes",
        )
        .unwrap();
        let error = validate_genesis_bin(
            &LocalRangeSource::new(directory.path()),
            manifest.file(GENESIS_BIN_FILE).map(|file| file.size),
            manifest.epoch,
            Some(&inline),
        )
        .unwrap_err();
        assert!(error.to_string().contains("hash does not match"));
    }

    fn compatibility_test_genesis() -> WincodeArchiveV2Genesis {
        WincodeArchiveV2Genesis {
            genesis_hash: [9; 32],
            genesis_bin_len: 17,
            creation_time_unix: 1,
            cluster_id: 2,
            ticks_per_slot: 64,
            poh_params: blockzilla_archive_v2::WincodeArchiveV2GenesisPohParams {
                tick_duration_secs: 0,
                tick_duration_nanos: 400_000_000,
                tick_count: None,
                hashes_per_tick: Some(12_500),
            },
            fees: blockzilla_archive_v2::WincodeArchiveV2GenesisFeeParams {
                target_lamports_per_sig: 10_000,
                target_sigs_per_slot: 20_000,
                min_lamports_per_sig: 5_000,
                max_lamports_per_sig: 100_000,
                burn_percent: 100,
            },
            rent: blockzilla_archive_v2::WincodeArchiveV2GenesisRentParams {
                lamports_per_byte_year: 3_480,
                exemption_threshold: 2.0,
                burn_percent: 100,
            },
            inflation: blockzilla_archive_v2::WincodeArchiveV2GenesisInflationParams {
                initial: 0.0,
                terminal: 0.0,
                taper: 0.0,
                foundation: 0.0,
                foundation_term: 0.0,
                padding: [0; 8],
            },
            epoch_schedule: blockzilla_archive_v2::WincodeArchiveV2GenesisEpochSchedule {
                slots_per_epoch: 432_000,
                leader_schedule_slot_offset: 432_000,
                warmup: false,
                first_normal_epoch: 0,
                first_normal_slot: 0,
            },
            accounts: Vec::new(),
            builtins: Vec::new(),
            reward_pools: Vec::new(),
        }
    }

    fn message_header() -> CompactMessageHeader {
        CompactMessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 0,
        }
    }

    fn write_manifest(root: &Path, complete: bool, omit: Option<&str>) {
        let mut files = Vec::new();
        for name in [
            BLOCKS_FILE,
            BLOCK_INDEX_FILE,
            META_FILE,
            REGISTRY_FILE,
            SIGNATURES_FILE,
        ] {
            if omit == Some(name) {
                continue;
            }
            let bytes = fs::read(root.join(name)).unwrap();
            files.push(GenerationFile {
                name: name.into(),
                size: bytes.len() as u64,
                sha256: hex_lower(&Sha256::digest(&bytes)),
            });
        }
        let mut manifest = GenerationManifest {
            schema_version: 1,
            format_version: None,
            cluster_id: "testnet".into(),
            epoch: EPOCH,
            generation_id: "fixture-generation".into(),
            generation_digest: "0".repeat(64),
            slots_per_epoch: SLOTS_PER_EPOCH,
            complete,
            zstd_level: None,
            registry_order: None,
            tower_sync_canonical: None,
            replay_metadata_provenance: None,
            source_v2_digest: None,
            seed: None,
            converter_version: None,
            encoder_rules: None,
            verify_stride: None,
            files,
        };
        manifest.generation_digest = compute_generation_digest(&manifest).unwrap();
        fs::write(
            root.join(GENERATION_MANIFEST_FILE),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
    }

    fn bind_schema_marker(root: &Path, name: &str, bytes: &[u8]) {
        fs::write(root.join(name), bytes).unwrap();
        let manifest_bytes = fs::read(root.join(GENERATION_MANIFEST_FILE)).unwrap();
        let mut manifest = GenerationManifest::parse(&manifest_bytes).unwrap();
        manifest.files.push(GenerationFile {
            name: name.to_owned(),
            size: bytes.len() as u64,
            sha256: hex_lower(&Sha256::digest(bytes)),
        });
        manifest.generation_digest = compute_generation_digest(&manifest).unwrap();
        fs::write(
            root.join(GENERATION_MANIFEST_FILE),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
    }

    fn write_u32_varint(output: &mut Vec<u8>, mut value: u32) {
        while value >= 0x80 {
            output.push((value as u8) | 0x80);
            value >>= 7;
        }
        output.push(value as u8);
    }
}
