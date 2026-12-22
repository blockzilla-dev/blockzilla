use std::{
    collections::{HashMap, HashSet},
    io::Read,
    ops::Range,
    sync::{
        Arc, Condvar, Mutex,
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
    ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK, ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE, ArchiveV2HotBlockBlob,
    ArchiveV2HotBlockHeader, ArchiveV2HotBlockIndex, ArchiveV2HotBlockIndexRow,
    ArchiveV2HotMessagePayload, ArchiveV2HotMetaRecord, ArchiveV2HotTxRow, ArchiveV2HotTxRowIter,
    BorrowedArchiveV2HotBlockBlob, BorrowedArchiveV2HotBlockBlobWithoutRewards,
    WINCODE_ARCHIVE_V2_FLAG_ALL_PUBKEY_REF_COUNTS, WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY,
    WINCODE_ARCHIVE_V2_FLAG_LEB128, WINCODE_ARCHIVE_V2_FLAG_NO_REGISTRY,
    WINCODE_ARCHIVE_V2_HOT_BLOCK_VERSION, WincodeArchiveV2Footer, WincodeArchiveV2Genesis,
    deserialize_archive_v2_hot_block_blob, deserialize_archive_v2_hot_block_blob_borrowed_current,
    deserialize_archive_v2_hot_block_blob_borrowed_current_without_rewards,
};
use blockzilla_compact::CompactMetaV1;
use blockzilla_primitives::{CompactPubkey, wincode_leb128_config};
use sha2::{Digest, Sha256};

use crate::{
    BlockhashResolver, Error, MAX_BLOCKHASH_REGISTRY_BYTES, MmapPubkeyRegistry,
    PREVIOUS_BLOCKHASH_CURRENT_RECORD_LEN, PREVIOUS_BLOCKHASH_TAIL_CAPACITY,
    PinnedLocalRangeSource, PreviousBlockhashTail, PreviousBlockhashTailSchema, Result,
    VoteHashRegistry,
    descriptor::{
        ArchiveDescriptor, ArchiveIdentity, ArchiveSourceBinding, COMPACT_V2_OPTIONAL_OBJECTS,
        COMPACT_V2_REQUIRED_OBJECTS,
    },
    detect_previous_blockhash_tail,
    manifest::{
        BLOCK_INDEX_FILE, BLOCKS_FILE, GENERATION_MANIFEST_FILE, GENESIS_BIN_FILE,
        GenerationManifest, META_FILE, OperatorTrustedLocalDescriptor, REGISTRY_FILE,
        REQUIRED_GENERATION_FILES, SIGNATURES_FILE, decode_sha256, hex_lower,
    },
    message_schema::{
        CompactV2MessageSchema, CompactV2MessageSchemaError, decode_compact_v2_message,
        select_compact_v2_message_schema,
    },
    metadata_schema::{
        CompactV2MetadataSchema, CompactV2MetadataSchemaError, decode_compact_v2_metadata,
        select_compact_v2_metadata_schema,
    },
    source::{RangeSource, RangeSourceReader},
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
    OwnedFallback(ArchiveV2HotBlockBlob),
}

impl BorrowedDecodedBlock<'_> {
    #[inline]
    pub fn header(&self) -> &ArchiveV2HotBlockHeader {
        match &self.block {
            BorrowedDecodedBlockPayload::Current(block) => &block.header,
            BorrowedDecodedBlockPayload::CurrentWithoutRewards(block) => &block.header,
            BorrowedDecodedBlockPayload::OwnedFallback(block) => &block.header,
        }
    }

    #[inline]
    pub fn tx_count(&self) -> u32 {
        match &self.block {
            BorrowedDecodedBlockPayload::Current(block) => block.tx_count,
            BorrowedDecodedBlockPayload::CurrentWithoutRewards(block) => block.tx_count,
            BorrowedDecodedBlockPayload::OwnedFallback(block) => block.tx_count,
        }
    }

    #[inline]
    pub fn tx_rows_len(&self) -> usize {
        match &self.block {
            BorrowedDecodedBlockPayload::Current(block) => block.tx_rows_len(),
            BorrowedDecodedBlockPayload::CurrentWithoutRewards(block) => block.tx_rows_len(),
            BorrowedDecodedBlockPayload::OwnedFallback(block) => block.tx_rows.len(),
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
            BorrowedDecodedBlockPayload::OwnedFallback(block) => {
                BorrowedDecodedTxRowIter::OwnedFallback(block.tx_rows.iter().copied())
            }
        }
    }

    #[inline]
    pub fn message_bytes(&self) -> &[u8] {
        match &self.block {
            BorrowedDecodedBlockPayload::Current(block) => block.message_bytes,
            BorrowedDecodedBlockPayload::CurrentWithoutRewards(block) => block.message_bytes,
            BorrowedDecodedBlockPayload::OwnedFallback(block) => &block.message_bytes,
        }
    }

    #[inline]
    pub fn metadata_bytes(&self) -> &[u8] {
        match &self.block {
            BorrowedDecodedBlockPayload::Current(block) => block.metadata_bytes,
            BorrowedDecodedBlockPayload::CurrentWithoutRewards(block) => block.metadata_bytes,
            BorrowedDecodedBlockPayload::OwnedFallback(block) => &block.metadata_bytes,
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
            BorrowedDecodedBlockPayload::OwnedFallback(block) => block,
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
#[derive(Debug)]
pub struct ValidatedGeneration {
    pub index: ArchiveV2HotBlockIndex,
    pub genesis: Option<WincodeArchiveV2Genesis>,
    pub genesis_bin: Option<Vec<u8>>,
    pub metadata_footer: WincodeArchiveV2Footer,
    pub binding: GenerationBinding,
    pub registry_entries: u32,
    pub total_signatures: u64,
    pub signatures_available: bool,
}

/// Read the first Compact V2 block slot without opening the full archive.
///
/// This small structural probe is useful when an application selects a known
/// epoch schedule from the first indexed slot. The full reader still validates
/// the complete index before it exposes blocks.
pub fn compact_v2_first_slot<S: RangeSource>(source: &S) -> Result<Option<u64>> {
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
    if u16::from_le_bytes(header[8..10].try_into().expect("two bytes"))
        != ARCHIVE_V2_HOT_INDEX_VERSION
    {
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
    index: ArchiveV2HotBlockIndex,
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
        let descriptor =
            discover_archive_descriptor(&source, identity, ArchiveSourceBinding::PinnedLocal)?;
        let validated = validate_archive_descriptor_structure(&source, &descriptor, &options)?;
        let reader_id = NEXT_READER_ID.fetch_add(1, Ordering::SeqCst);
        Ok(Self {
            source,
            reader_id,
            generation: ArchiveGenerationDescriptor::ObjectSet(descriptor),
            index: validated.index,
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
        })
    }

    pub fn open(source: S) -> Result<Self> {
        Self::open_with_options(source, OpenOptions::default())
    }

    pub fn open_with_options(source: S, options: OpenOptions) -> Result<Self> {
        let manifest_bytes =
            source.read_all_bounded(GENERATION_MANIFEST_FILE, MAX_MANIFEST_BYTES)?;
        let manifest = GenerationManifest::parse(&manifest_bytes)?;
        let message_schema = select_compact_v2_message_schema(&source, &manifest)?;
        let metadata_schema = select_compact_v2_metadata_schema(&source, &manifest)?;
        let validated = validate_generation_structure(&source, &manifest, &options)?;

        let reader_id = NEXT_READER_ID.fetch_add(1, Ordering::SeqCst);
        Ok(Self {
            source,
            reader_id,
            generation: ArchiveGenerationDescriptor::PublishedManifest(manifest),
            index: validated.index,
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

        let mut files = Vec::with_capacity(REQUIRED_GENERATION_FILES.len() + 5);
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
        if identity.epoch == 0
            && let Some(size) = source.size(GENESIS_BIN_FILE)?
        {
            files.push((GENESIS_BIN_FILE.to_owned(), size));
        }

        let descriptor = OperatorTrustedLocalDescriptor::new(identity, files)?;
        let validated = validate_operator_trusted_local_structure(&source, &descriptor, &options)?;

        let reader_id = NEXT_READER_ID.fetch_add(1, Ordering::SeqCst);
        Ok(Self {
            source,
            reader_id,
            generation: ArchiveGenerationDescriptor::OperatorTrustedLocal(descriptor),
            index: validated.index,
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
        let descriptor = discover_archive_descriptor(
            &source,
            identity,
            ArchiveSourceBinding::StrongEtags {
                object_set_id: object_set_id.into(),
            },
        )?;
        let validated = validate_archive_descriptor_structure(&source, &descriptor, &options)?;

        let reader_id = NEXT_READER_ID.fetch_add(1, Ordering::SeqCst);
        Ok(Self {
            source,
            reader_id,
            generation: ArchiveGenerationDescriptor::ObjectSet(descriptor),
            index: validated.index,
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

    pub const fn tower_sync_canonical(&self) -> bool {
        false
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
            let max_tail = PREVIOUS_BLOCKHASH_TAIL_CAPACITY * PREVIOUS_BLOCKHASH_CURRENT_RECORD_LEN;
            let bytes = self
                .source
                .read_all_bounded(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE, max_tail)?;
            detect_previous_blockhash_tail(&bytes, self.epoch(), self.slots_per_epoch())
                .map_err(|err| Error::InvalidManifest(format!("invalid blockhash tail: {err}")))?
        };
        BlockhashResolver::from_bytes(&current, previous)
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

    /// Compile an include-any pubkey filter by scanning `registry.bin` once.
    /// Memory is O(number of requested pubkeys), not O(registry size). Queried
    /// bytes are retained as well as resolved IDs so inline raw pubkeys match.
    pub fn compile_pubkey_filter(
        &self,
        pubkeys: impl IntoIterator<Item = [u8; 32]>,
    ) -> Result<CompiledPubkeyFilter> {
        let raw_pubkeys: HashSet<[u8; 32]> = pubkeys.into_iter().collect();
        if raw_pubkeys.is_empty() || self.registry_entries == 0 {
            return Ok(self.bind_pubkey_filter(raw_pubkeys, HashMap::new()));
        }
        self.scan_pubkey_filter(raw_pubkeys, usize::MAX, |_| {})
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
            stats,
        } = scratch;

        let old_compressed_capacity = compressed.capacity();
        let read_started = Instant::now();
        self.source.read_range_into(
            BLOCKS_FILE,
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
            .checked_add(u64::from(row.uncompressed_len))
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
    /// worker to project up to `group_blocks` consecutive blocks and run `flush_group` before
    /// publishing all grouped outputs in ascending order.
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
                                                    E::from(Error::Overflow(
                                                        "parallel frame offset",
                                                    ))
                                                })?;
                                            let end = start
                                                .checked_add(job.row.compressed_len as usize)
                                                .ok_or_else(|| {
                                                    E::from(Error::Overflow("parallel frame end"))
                                                })?;
                                            let compressed =
                                                job.batch.bytes.get(start..end).ok_or_else(
                                                    || {
                                                        E::from(Error::InvalidIndex(format!(
                                                            "ordered block row {} is outside its compressed batch",
                                                            job.row_number,
                                                        )))
                                                    },
                                                )?;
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
                                        let res =
                                            flush_group(&mut worker.caller, &mut group_outputs);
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

    pub fn read_block(&self, row_number: usize) -> Result<DecodedBlock> {
        let row = *self.index.rows.get(row_number).ok_or_else(|| {
            Error::InvalidIndex(format!("block row {row_number} is out of bounds"))
        })?;
        let compressed = self.source.read_range(
            BLOCKS_FILE,
            row.compressed_offset,
            row.compressed_len as usize,
        )?;
        self.decode_compressed_block(row, &compressed)
    }

    fn decode_compressed_block(
        &self,
        row: ArchiveV2HotBlockIndexRow,
        compressed: &[u8],
    ) -> Result<DecodedBlock> {
        validate_exact_zstd_frame(&row, compressed)?;
        let expected_length = row.uncompressed_len as usize;
        let bytes = zstd::bulk::decompress(compressed, expected_length).map_err(|error| {
            Error::DecodeBlock {
                slot: row.slot,
                message: format!("zstd frame: {error}"),
            }
        })?;
        self.decode_uncompressed_block(row, &bytes)
    }

    fn decode_compressed_block_reusing(
        &self,
        row: ArchiveV2HotBlockIndexRow,
        compressed: &[u8],
        decompressor: &mut zstd::bulk::Decompressor<'static>,
        decompressed: &mut Vec<u8>,
    ) -> Result<DecodedBlock> {
        validate_exact_zstd_frame(&row, compressed)?;
        let expected_length = row.uncompressed_len as usize;
        decompressed.clear();
        if decompressed.capacity() < expected_length {
            // `reserve_exact` is relative to the current length, which is zero
            // after `clear`, not relative to the retained capacity.
            decompressed.reserve_exact(expected_length);
        }
        let written = decompressor
            .decompress_to_buffer(compressed, decompressed)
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
        self.decode_uncompressed_block(row, decompressed)
    }

    fn decode_compressed_block_borrowed_reusing<'a>(
        &self,
        row: ArchiveV2HotBlockIndexRow,
        compressed: &[u8],
        decompressor: &mut zstd::bulk::Decompressor<'static>,
        decompressed: &'a mut Vec<u8>,
        discard_rewards: bool,
    ) -> Result<BorrowedDecodedBlock<'a>> {
        validate_exact_zstd_frame(&row, compressed)?;
        let expected_length = row.uncompressed_len as usize;
        decompressed.clear();
        if decompressed.capacity() < expected_length {
            decompressed.reserve_exact(expected_length);
        }
        let written = decompressor
            .decompress_to_buffer(compressed, &mut *decompressed)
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
        self.decode_uncompressed_block_borrowed(row, decompressed, discard_rewards)
    }

    fn decode_uncompressed_block(
        &self,
        row: ArchiveV2HotBlockIndexRow,
        bytes: &[u8],
    ) -> Result<DecodedBlock> {
        let expected_length = row.uncompressed_len as usize;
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
        let block =
            deserialize_archive_v2_hot_block_blob(bytes).map_err(|error| Error::DecodeBlock {
                slot: row.slot,
                message: error.to_string(),
            })?;
        validate_decoded_block(&row, &block)?;
        Ok(DecodedBlock {
            index_row: row,
            block,
        })
    }

    fn decode_uncompressed_block_borrowed<'a>(
        &self,
        row: ArchiveV2HotBlockIndexRow,
        bytes: &'a [u8],
        discard_rewards: bool,
    ) -> Result<BorrowedDecodedBlock<'a>> {
        let expected_length = row.uncompressed_len as usize;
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
        let current = if discard_rewards {
            deserialize_archive_v2_hot_block_blob_borrowed_current_without_rewards(bytes)
                .map(BorrowedDecodedBlockPayload::CurrentWithoutRewards)
        } else {
            deserialize_archive_v2_hot_block_blob_borrowed_current(bytes)
                .map(BorrowedDecodedBlockPayload::Current)
        };
        let block = match current {
            Ok(block) => block,
            Err(_) => BorrowedDecodedBlockPayload::OwnedFallback(
                deserialize_archive_v2_hot_block_blob(bytes).map_err(|error| {
                    Error::DecodeBlock {
                        slot: row.slot,
                        message: error.to_string(),
                    }
                })?,
            ),
        };
        validate_borrowed_decoded_block(&row, &block)?;
        Ok(BorrowedDecodedBlock {
            index_row: row,
            block,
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
        let mut first_signature_ordinal = index_row.first_signature_ordinal;
        let mut transactions = if matching_only {
            Vec::new()
        } else {
            Vec::with_capacity(rows.len())
        };
        for row in rows {
            let signatures = SignatureReference {
                reader_id: self.reader_id,
                first_ordinal: first_signature_ordinal,
                count: row.signature_count,
            };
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

    pub fn read_signature_ordinal(&self, ordinal: u64) -> Result<[u8; 64]> {
        if !self.signatures_available {
            return Err(Error::SignaturesUnavailable);
        }
        if ordinal >= self.total_signatures {
            return Err(Error::InvalidIndex(format!(
                "signature ordinal {ordinal} is outside {} signatures",
                self.total_signatures
            )));
        }
        let offset = ordinal
            .checked_mul(64)
            .ok_or(Error::Overflow("signature byte offset"))?;
        let bytes = self.source.read_range(SIGNATURES_FILE, offset, 64)?;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes);
        Ok(signature)
    }

    pub fn read_transaction_signatures(
        &self,
        reference: SignatureReference,
    ) -> Result<Vec<[u8; 64]>> {
        let offset = self.transaction_signature_offset(reference)?;
        let length = usize::from(reference.count) * 64;
        let bytes = self.source.read_range(SIGNATURES_FILE, offset, length)?;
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

fn validate_exact_zstd_frame(row: &ArchiveV2HotBlockIndexRow, compressed: &[u8]) -> Result<()> {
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
    Ok(())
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
    compressed_offset: u64,
    compressed_len: usize,
    declared_uncompressed_bytes: u64,
    transaction_count: u64,
}

fn ordered_parallel_batch_plans(
    rows: &[ArchiveV2HotBlockIndexRow],
    range: Range<usize>,
    compressed_target: usize,
    uncompressed_budget: usize,
    max_blocks_per_batch: usize,
) -> Result<Vec<OrderedParallelBatchPlan>> {
    let mut plans = Vec::new();
    let mut start = range.start;
    let uncompressed_budget = u64::try_from(uncompressed_budget)
        .map_err(|_| Error::Overflow("parallel uncompressed batch budget"))?;
    while start < range.end {
        let first = rows[start];
        let mut end = start;
        let mut compressed_len = 0usize;
        let mut declared_uncompressed_bytes = 0u64;
        let mut transaction_count = 0u64;
        while end < range.end {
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
            let next_uncompressed = declared_uncompressed_bytes
                .checked_add(u64::from(row.uncompressed_len))
                .ok_or(Error::Overflow("parallel uncompressed batch length"))?;
            let next_transactions = transaction_count
                .checked_add(u64::from(row.tx_count))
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
                                    archive
                                        .source
                                        .read_range_into(
                                            BLOCKS_FILE,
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
        let read_result = archive.source.read_range_into(
            BLOCKS_FILE,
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
        let mut end = self.next + 1;
        let mut length = first.compressed_len as usize;
        while end < self.end {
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
        self.archive.source.read_range_into(
            BLOCKS_FILE,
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
            self.discard_rewards,
        );
        if decoded.is_ok() {
            self.io_stats.decoded_bytes = match self
                .io_stats
                .decoded_bytes
                .checked_add(u64::from(row.uncompressed_len))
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
        let mut end = self.next + 1;
        let mut length = first.compressed_len as usize;
        while end < self.end {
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
        self.archive.source.read_range_into(
            BLOCKS_FILE,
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
    for required in REQUIRED_GENERATION_FILES {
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
    let (index, total_signatures) = parse_and_validate_index(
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
    let (metadata_footer, genesis) =
        validate_metadata(source, metadata_footer, generation.epoch(), &index, options)?;
    let genesis_bin = validate_genesis_bin(
        source,
        generation.file_size(GENESIS_BIN_FILE),
        generation.epoch(),
        genesis.as_ref(),
    )?;
    let binding = generation.binding()?;
    Ok(ValidatedGeneration {
        index,
        genesis,
        genesis_bin,
        metadata_footer,
        binding,
        registry_entries,
        total_signatures,
        signatures_available,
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
                    BLOCK_INDEX_FILE | META_FILE | REGISTRY_FILE | GENESIS_BIN_FILE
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
) -> Result<(ArchiveV2HotBlockIndex, u64)> {
    if bytes.len() < ARCHIVE_V2_HOT_INDEX_HEADER_LEN {
        return Err(Error::InvalidIndex("index header is truncated".into()));
    }
    if &bytes[..8] != ARCHIVE_V2_HOT_INDEX_MAGIC {
        return Err(Error::InvalidIndex("bad index magic".into()));
    }
    let version = u16::from_le_bytes(bytes[8..10].try_into().unwrap());
    if version != ARCHIVE_V2_HOT_INDEX_VERSION {
        return Err(Error::InvalidIndex(format!(
            "unsupported index version {version}"
        )));
    }
    if bytes[10..12] != [0, 0] {
        return Err(Error::InvalidIndex(
            "index header reserved bytes are non-zero".into(),
        ));
    }
    let row_count = u64::from_le_bytes(bytes[12..20].try_into().unwrap());
    let blob_file_bytes = u64::from_le_bytes(bytes[20..28].try_into().unwrap());
    let level = i32::from_le_bytes(bytes[28..32].try_into().unwrap());
    let flags = u32::from_le_bytes(bytes[32..36].try_into().unwrap());
    let unsupported_flags =
        flags & (ARCHIVE_V2_HOT_INDEX_FLAG_DICTIONARY | ARCHIVE_V2_HOT_INDEX_FLAG_RAW_BLOCKS);
    if unsupported_flags != 0 {
        return Err(Error::InvalidIndex(format!(
            "reader requires independent dictionary-free zstd frames; flags={flags:#x}"
        )));
    }
    if flags != 0 {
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
    ))
}

fn validate_metadata<S: RangeSource>(
    source: &S,
    metadata_size: u64,
    epoch: u64,
    index: &ArchiveV2HotBlockIndex,
    options: &OpenOptions,
) -> Result<(WincodeArchiveV2Footer, Option<WincodeArchiveV2Genesis>)> {
    let mut reader =
        RangeSourceReader::new(source, META_FILE, metadata_size, options.io_chunk_size);
    let mut position = 0usize;
    let mut saw_genesis = false;
    let mut genesis = None;
    let mut footer = None;
    while let Some(mut frame) = read_frame(&mut reader, options.max_meta_frame_bytes)? {
        let record = decode_hot_metadata_record(&mut frame, epoch, position)?;
        if footer.is_some() {
            return Err(Error::InvalidMetadata(
                "metadata contains records after its footer".into(),
            ));
        }
        match (position, record) {
            (0, ArchiveV2HotMetaRecord::Header(header)) => {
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
    Ok((footer, genesis))
}

fn decode_hot_metadata_record(
    frame: &mut [u8],
    epoch: u64,
    position: usize,
) -> Result<ArchiveV2HotMetaRecord> {
    // One historical epoch-0 Archive V2 generation encoded its Genesis record
    // with discriminant 4. Interpret that byte only in the one position where
    // Genesis is valid; unknown tags in every other context remain errors.
    if epoch == 0 && position == 1 && frame.first() == Some(&HISTORICAL_EPOCH0_HOT_META_GENESIS_TAG)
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
) -> Result<()> {
    validate_decoded_block_parts(
        index,
        &block.header,
        block.tx_count,
        block.tx_rows.len(),
        block.tx_rows.iter().copied(),
        &block.message_bytes,
        &block.metadata_bytes,
    )
}

fn validate_borrowed_decoded_block(
    index: &ArchiveV2HotBlockIndexRow,
    block: &BorrowedDecodedBlockPayload<'_>,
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
        ),
        BorrowedDecodedBlockPayload::CurrentWithoutRewards(block) => validate_decoded_block_parts(
            index,
            &block.header,
            block.tx_count,
            block.tx_rows_len(),
            block.tx_rows(),
            block.message_bytes,
            block.metadata_bytes,
        ),
        BorrowedDecodedBlockPayload::OwnedFallback(block) => validate_decoded_block(index, block),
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
        if row.flags & !KNOWN_HOT_TX_FLAGS != 0 {
            return Err(fail(format!(
                "transaction {} has unknown flags {:#x}",
                row.tx_index,
                row.flags & !KNOWN_HOT_TX_FLAGS
            )));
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
