use std::{
    collections::{BTreeSet, HashMap, HashSet},
    io::Read,
    ops::Range,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread,
    time::{Duration, Instant},
};

use blockzilla_archive_v2::{
    ARCHIVE_V2_DECODE_PREALLOCATION_LIMIT_BYTES, ARCHIVE_V2_HOT_INDEX_FLAG_DICTIONARY,
    ARCHIVE_V2_HOT_INDEX_FLAG_RAW_BLOCKS, ARCHIVE_V2_HOT_INDEX_HEADER_LEN,
    ARCHIVE_V2_HOT_INDEX_MAGIC, ARCHIVE_V2_HOT_INDEX_ROW_LEN, ARCHIVE_V2_HOT_INDEX_VERSION,
    ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES, ARCHIVE_V2_TX_FLAG_HAS_METADATA,
    ARCHIVE_V2_TX_FLAG_MESSAGE_V0, ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK,
    ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK, ArchiveV2HotBlockBlob, ArchiveV2HotBlockHeader,
    ArchiveV2HotBlockIndex, ArchiveV2HotBlockIndexRow, ArchiveV2HotMessagePayload,
    ArchiveV2HotMetaRecord, ArchiveV2HotTxRow, ArchiveV2HotTxRowIter,
    BorrowedArchiveV2HotBlockBlob, BorrowedArchiveV2HotBlockBlobWithoutRewards,
    WINCODE_ARCHIVE_V2_FLAG_ALL_PUBKEY_REF_COUNTS, WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY,
    WINCODE_ARCHIVE_V2_FLAG_LEB128, WINCODE_ARCHIVE_V2_FLAG_NO_REGISTRY,
    WINCODE_ARCHIVE_V2_HOT_BLOCK_VERSION, WincodeArchiveV2Footer, WincodeArchiveV2Genesis,
    decode_archive_v2_historical_source_metadata_owned, deserialize_archive_v2_hot_block_blob,
    deserialize_archive_v2_hot_block_blob_borrowed_current,
    deserialize_archive_v2_hot_block_blob_borrowed_current_without_rewards,
};
use blockzilla_compact::CompactMetaV1;
use blockzilla_primitives::{CompactPubkey, bounded_historical_source_wincode_leb128_config};
use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::{
    ArchiveV2MessageProjector, ArchiveV2MetadataProfileAdmission,
    ArchiveV2MetadataProjectionLimits, ArchiveV2MetadataWireProfile, ArchiveV2WireProfile,
    CURRENT_TYPED_ERRORS_MARKER_FILE, Error, POST_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_FILE,
    PRE_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_FILE, ProjectedArchiveV2MetadataPrefix, Result,
    manifest::{
        BLOCK_INDEX_FILE, BLOCKS_FILE, GENERATION_MANIFEST_FILE, GENESIS_BIN_FILE,
        GenerationManifest, META_FILE, REGISTRY_FILE, REGISTRY_INDEX_FILE,
        REQUIRED_GENERATION_FILES, SIGNATURES_FILE, decode_sha256, hex_lower,
    },
    source::{RangeSource, RangeSourceReader},
    validate_archive_v2_current_metadata_exact, validate_archive_v2_metadata_exact,
};

const DEFAULT_IO_CHUNK_SIZE: usize = 8 * 1024 * 1024;
const DEFAULT_MAX_BLOCK_BYTES: usize = 256 * 1024 * 1024;
const DEFAULT_MAX_COMPRESSED_FRAME_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_PREFETCH_BYTES: usize = 64 * 1024 * 1024;
const MAX_GATEWAY_RANGE_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_MAX_META_FRAME_BYTES: usize = 64 * 1024 * 1024;
const MAX_IO_CHUNK_SIZE: usize = 64 * 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_GENESIS_BIN_BYTES: usize = 10_000_000;
const KNOWN_HOT_TX_FLAGS: u32 = (1 << 11) - 1;
const ARCHIVE_V2_HOT_META_GENESIS_TAG: u8 = 1;
const HISTORICAL_EPOCH0_HOT_META_GENESIS_TAG: u8 = 4;

pub const MAX_ORDERED_PARALLEL_DECODE_WORKERS: usize = 64;
pub const MAX_ORDERED_PARALLEL_COMPRESSED_BUFFERS: usize = 16;
pub const MAX_ORDERED_PARALLEL_BLOCKS_PER_BATCH: usize = 65_536;
pub const MAX_ORDERED_PARALLEL_UNCOMPRESSED_BATCH_BYTES: usize = 1024 * 1024 * 1024;
pub const MAX_ORDERED_PARALLEL_RETAINED_DECOMPRESSED_BYTES: usize = 1024 * 1024 * 1024;

static NEXT_READER_ID: AtomicU64 = AtomicU64::new(1);

/// Bounded resources for ordered block I/O with parallel borrowed decoding.
///
/// The reader performs one increasing range read at a time. It overlaps those
/// reads with a fixed local decode pool, but it publishes callback results in
/// exact block-index order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrderedParallelBlockConfig {
    /// Target compressed bytes in one frame-aligned read. The effective target
    /// is capped by the reader's admitted `prefetch_bytes` option. One frame is
    /// always admitted even when it is larger than this target.
    pub compressed_batch_target_bytes: usize,
    /// Maximum declared uncompressed bytes in one parallel batch. One admitted
    /// block is always allowed when it alone is larger than this budget. The
    /// public hard maximum is 1 GiB.
    pub uncompressed_batch_budget_bytes: usize,
    /// Maximum blocks in one parallel batch. This also bounds the number of
    /// caller-owned projection results retained before ordered consumption.
    pub max_blocks_per_batch: usize,
    /// Exact number of compressed `Vec` tokens shared by the producer and the
    /// coordinator. Three permits one fill, one decode, and one queued batch.
    /// The public hard maximum is 16.
    pub compressed_buffer_count: usize,
    /// Number of threads in the private decode pool. The public hard maximum
    /// is 64.
    pub decode_workers: usize,
    /// Maximum decompression-buffer capacity retained by each worker between
    /// blocks. A larger buffer is dropped after its block callback completes.
    /// The configured per-worker total has a public hard maximum of 1 GiB.
    pub retained_decompressed_bytes_per_worker: usize,
    /// Decode and validate current-schema rewards without retaining them.
    /// Historical schemas keep the existing owned compatibility fallback.
    pub discard_rewards: bool,
}

impl Default for OrderedParallelBlockConfig {
    fn default() -> Self {
        Self {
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
/// Durations are accumulated once per batch or range read. The reader does not
/// add timing or synchronization to per-message loops.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OrderedParallelBlockStats {
    pub block_count: u64,
    /// Blocks decoded through the current-schema borrowed byte view.
    pub borrowed_storage_blocks: u64,
    /// Blocks that required the documented owned legacy-schema decoder.
    pub owned_schema_fallback_blocks: u64,
    pub batch_count: u64,
    pub read_call_count: u64,
    pub compressed_bytes: u64,
    pub producer_read_wall_time: Duration,
    pub coordinator_decode_project_wall_time: Duration,
    pub producer_wait_for_free_buffer_time: Duration,
    pub coordinator_wait_for_ready_batch_time: Duration,
    pub max_compressed_batch_bytes: usize,
    pub max_declared_uncompressed_batch_bytes: u64,
}

/// Measurements for one ordered parallel pass with an in-memory batch barrier.
///
/// Every source block is read and decompressed once. The reader first lends the
/// retained decompressed bytes to stage A, merges all stage-A outputs for the
/// batch in row order, and then lends the same bytes to stage B. The explicit
/// counters make that one-read, one-decompression contract observable.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BatchBarrierBlockStats {
    pub block_count: u64,
    /// Blocks decoded through the current-schema borrowed byte view.
    pub borrowed_storage_blocks: u64,
    /// Blocks that required the documented owned legacy-schema decoder.
    pub owned_schema_fallback_blocks: u64,
    pub batch_count: u64,
    /// Calls to the range source for `blocks.bin`. This is one call per batch.
    pub read_call_count: u64,
    /// Compressed source bytes read. Each requested byte is counted once.
    pub compressed_bytes: u64,
    /// Zstd frame decompressions. This equals `block_count` on success.
    pub decompression_count: u64,
    /// Decompressed frame bytes produced. Each frame is counted once.
    pub decompressed_bytes: u64,
    /// Successful stage-A borrowed block visits.
    pub stage_a_block_count: u64,
    /// Successful stage-B borrowed block visits.
    pub stage_b_block_count: u64,
    pub producer_read_wall_time: Duration,
    pub coordinator_stage_a_wall_time: Duration,
    pub coordinator_merge_wall_time: Duration,
    pub coordinator_stage_b_wall_time: Duration,
    pub producer_wait_for_free_buffer_time: Duration,
    pub coordinator_wait_for_ready_batch_time: Duration,
    pub max_compressed_batch_bytes: usize,
    pub max_declared_uncompressed_batch_bytes: u64,
    /// Maximum sum of live decompressed byte lengths for one batch.
    pub max_live_decompressed_batch_bytes: usize,
    /// Maximum retained decompressed capacity after a batch is recycled.
    pub max_retained_decompressed_capacity_bytes: usize,
    /// Frames whose assigned retained `Vec` already had enough capacity.
    pub decompressed_buffer_reuse_count: u64,
    /// Frames that needed a new or larger decompressed allocation.
    pub decompressed_buffer_growth_count: u64,
    /// Block state buffers whose active entries fit in retained capacity.
    pub transaction_state_buffer_reuse_count: u64,
    /// Block state buffers that increased their retained capacity.
    pub transaction_state_buffer_growth_count: u64,
    /// Maximum active transaction-state bytes in one batch.
    pub max_live_transaction_state_bytes: usize,
    /// Maximum aggregate retained transaction-state capacity in bytes.
    pub max_retained_transaction_state_capacity_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashVerification {
    /// Check object presence and exact lengths, then hash every manifest file.
    AllFiles,
    /// Hash the downloaded/cacheable control plane (`registry.bin`, the block
    /// index, publication metadata, genesis, and both selected wire-profile
    /// markers), while size-checking remote blocks and signatures. This is the
    /// intended HTTP streaming policy. The gateway must serve an immutable
    /// generation over authenticated TLS.
    ControlFiles,
    /// Check object presence and exact lengths only. This is useful when the
    /// transport already verified downloaded immutable files; block decoding
    /// and all structural checks remain enabled.
    SizesOnly,
}

#[derive(Debug, Clone)]
pub struct OpenOptions {
    pub hash_verification: HashVerification,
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
    /// The message grammar is part of reader identity. This prevents a
    /// generation-bound filter or projection artifact from being reused
    /// under a different trusted-local profile assertion.
    pub wire_profile: ArchiveV2WireProfile,
}

/// Generation identity plus the metadata grammar selected at admission.
///
/// This additive binding keeps [`GenerationBinding`] source compatible while
/// allowing metadata-sensitive artifacts to bind their decoder authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProfiledGenerationBinding {
    pub generation: GenerationBinding,
    pub metadata_wire_profile: ArchiveV2MetadataWireProfile,
}

#[derive(Debug, Clone)]
pub struct CompiledPubkeyFilter {
    binding: GenerationBinding,
    registry_ids: HashSet<u32>,
    raw_pubkeys: HashSet<[u8; 32]>,
    resolved_ids: HashMap<[u8; 32], u32>,
    reader_id: u64,
}

impl CompiledPubkeyFilter {
    pub fn binding(&self) -> GenerationBinding {
        self.binding
    }

    pub fn reader_id(&self) -> u64 {
        self.reader_id
    }

    pub fn pubkey_count(&self) -> usize {
        self.raw_pubkeys.len()
    }

    pub fn registry_id_count(&self) -> usize {
        self.registry_ids.len()
    }

    /// Return the resolved one-based registry ID for a pubkey that was part
    /// of this compiled filter. Call this once when a hot loop must compare
    /// many compact references with the same pubkey.
    pub fn registry_id_for(&self, pubkey: &[u8; 32]) -> Option<u32> {
        self.resolved_ids.get(pubkey).copied()
    }

    /// Test whether one compact reference resolves to this exact pubkey.
    pub fn matches_reference(&self, reference: CompactPubkey, pubkey: &[u8; 32]) -> bool {
        match reference {
            CompactPubkey::Raw(raw) => &raw == pubkey,
            CompactPubkey::Id(id) => self.resolved_ids.get(pubkey) == Some(&id),
        }
    }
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
    pub generation_digest: [u8; 32],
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
    /// Transactions in canonical source order (`tx_index` order).
    ///
    /// Signature references remain bound to the transaction row's storage
    /// position even when that position differs from `tx_index`.
    pub transactions: Vec<ScannedTransaction>,
}

#[derive(Debug)]
pub struct DecodedBlock {
    pub index_row: ArchiveV2HotBlockIndexRow,
    pub block: ArchiveV2HotBlockBlob,
}

impl DecodedBlock {
    /// Describe both transaction orders without changing the stored rows.
    ///
    /// Archive byte ranges and signature ordinals follow storage order. The
    /// source's canonical transaction order follows `tx_index` and can differ.
    /// This validates the public, mutable owned block again before exposing a
    /// trusted mapping. Borrowed blocks cannot be constructed or changed by a
    /// caller, so their matching method does not need a second validation.
    pub fn transaction_row_order(&self) -> Result<TransactionRowOrder> {
        validate_decoded_block(&self.index_row, &self.block)?;
        Ok(TransactionRowOrder::from_validated_rows(
            self.block.tx_rows.iter().copied(),
        ))
    }
}

/// One validated transaction row located in both block-local orders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocatedTransactionRow {
    /// Position of this row in the hot block's row, message and metadata
    /// regions. Transaction signatures also follow this order.
    pub storage_position: u32,
    /// Signature offset from the block index row's
    /// `first_signature_ordinal`, calculated in storage order.
    pub first_signature_offset: u32,
    pub row: ArchiveV2HotTxRow,
}

/// Mapping from canonical transaction index to its storage-bound row.
///
/// A valid hot block contains every `tx_index` in `0..tx_count` exactly once.
/// The mapping keeps storage position and signature offset attached while it
/// exposes rows in canonical `tx_index` order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionRowOrder {
    canonical_rows: Vec<LocatedTransactionRow>,
    storage_order_is_canonical: bool,
}

impl TransactionRowOrder {
    fn from_validated_rows(rows: impl ExactSizeIterator<Item = ArchiveV2HotTxRow>) -> Self {
        let mut signature_offset = 0u32;
        let mut canonical_rows = Vec::with_capacity(rows.len());
        let mut storage_order_is_canonical = true;
        for (storage_position, row) in rows.enumerate() {
            let storage_position =
                u32::try_from(storage_position).expect("validated transaction row count fits u32");
            storage_order_is_canonical &= row.tx_index == storage_position;
            canonical_rows.push(LocatedTransactionRow {
                storage_position,
                first_signature_offset: signature_offset,
                row,
            });
            signature_offset = signature_offset
                .checked_add(u32::from(row.signature_count))
                .expect("validated block signature count fits u32");
        }
        canonical_rows.sort_unstable_by_key(|location| location.row.tx_index);
        Self {
            canonical_rows,
            storage_order_is_canonical,
        }
    }

    pub fn len(&self) -> usize {
        self.canonical_rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.canonical_rows.is_empty()
    }

    pub fn storage_order_is_canonical(&self) -> bool {
        self.storage_order_is_canonical
    }

    /// Rows in canonical transaction order. Each item retains its storage
    /// position and its storage-bound signature offset.
    pub fn canonical_rows(&self) -> &[LocatedTransactionRow] {
        &self.canonical_rows
    }

    pub fn row_for_tx_index(&self, tx_index: u32) -> Option<&LocatedTransactionRow> {
        self.canonical_rows.get(tx_index as usize)
    }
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
    uncompressed_bytes: &'a [u8],
}

#[derive(Debug)]
enum BorrowedDecodedBlockPayload<'a> {
    Current(BorrowedArchiveV2HotBlockBlob<'a>),
    CurrentWithoutRewards(BorrowedArchiveV2HotBlockBlobWithoutRewards<'a>),
    OwnedFallback(ArchiveV2HotBlockBlob),
}

impl BorrowedDecodedBlock<'_> {
    /// Exact decompressed frame bytes that back this borrowed block.
    ///
    /// This lets a length-preserving migration copy the current-schema outer
    /// encoding verbatim and replace only a validated borrowed byte range.
    #[inline]
    pub fn uncompressed_bytes(&self) -> &[u8] {
        self.uncompressed_bytes
    }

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

    /// Whether this block required the allocation-preserving historical-schema decoder.
    #[inline]
    pub fn uses_owned_fallback(&self) -> bool {
        matches!(&self.block, BorrowedDecodedBlockPayload::OwnedFallback(_))
    }

    /// Describe both transaction orders without changing the stored rows.
    ///
    /// Archive byte ranges and signature ordinals follow storage order. The
    /// source's canonical transaction order follows `tx_index` and can differ.
    pub fn transaction_row_order(&self) -> TransactionRowOrder {
        TransactionRowOrder::from_validated_rows(self.tx_rows())
    }

    /// Stream transaction rows in their exact source storage order.
    ///
    /// This path does not allocate or sort. Each item keeps the source row's
    /// storage position and cumulative signature offset. The block decoder has
    /// already validated every row, the exact `tx_index` permutation, all byte
    /// regions, and the total signature count before this iterator is exposed.
    #[inline]
    pub fn storage_transaction_rows(&self) -> LocatedStorageTransactionRowIter<'_> {
        LocatedStorageTransactionRowIter {
            rows: self.tx_rows(),
            storage_position: 0,
            first_signature_offset: 0,
        }
    }
}

/// Zero-allocation iterator over located transaction rows in source storage order.
#[derive(Debug, Clone)]
pub struct LocatedStorageTransactionRowIter<'a> {
    rows: BorrowedDecodedTxRowIter<'a>,
    storage_position: u32,
    first_signature_offset: u32,
}

impl Iterator for LocatedStorageTransactionRowIter<'_> {
    type Item = LocatedTransactionRow;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let row = self.rows.next()?;
        let located = LocatedTransactionRow {
            storage_position: self.storage_position,
            first_signature_offset: self.first_signature_offset,
            row,
        };
        self.storage_position = self
            .storage_position
            .checked_add(1)
            .expect("validated transaction row count fits u32");
        self.first_signature_offset = self
            .first_signature_offset
            .checked_add(u32::from(row.signature_count))
            .expect("validated block signature count fits u32");
        Some(located)
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.rows.size_hint()
    }
}

impl ExactSizeIterator for LocatedStorageTransactionRowIter<'_> {}

impl std::iter::FusedIterator for LocatedStorageTransactionRowIter<'_> {}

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
/// Metadata-marker admission here verifies authority bindings and selects a
/// decoder. A producer must run the complete exact metadata audit before it
/// publishes that marker.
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
    pub wire_profile: ArchiveV2WireProfile,
}

#[derive(Debug)]
pub struct ArchiveReader<S> {
    source: S,
    manifest: GenerationManifest,
    index: ArchiveV2HotBlockIndex,
    genesis: Option<WincodeArchiveV2Genesis>,
    genesis_bin: Option<Vec<u8>>,
    metadata_footer: WincodeArchiveV2Footer,
    binding: GenerationBinding,
    registry_entries: u32,
    total_signatures: u64,
    signatures_available: bool,
    wire_profile: ArchiveV2WireProfile,
    metadata_wire_profile: ArchiveV2MetadataWireProfile,
    options: OpenOptions,
    reader_id: u64,
}

impl<S: RangeSource> ArchiveReader<S> {
    /// Open a published generation with strict current metadata admission.
    /// An unmarked historical generation needs an explicit additive
    /// compatibility API.
    pub fn open(source: S) -> Result<Self> {
        Self::open_with_options(source, OpenOptions::default())
    }

    pub fn open_with_options(source: S, options: OpenOptions) -> Result<Self> {
        Self::open_with_options_and_metadata_admission(
            source,
            options,
            ArchiveV2MetadataProfileAdmission::RequireCurrentTypedErrors,
        )
    }

    /// Open an archive with an explicit metadata authority policy and default
    /// reader limits. Use this only for an intentional historical cutover.
    pub fn open_with_metadata_admission(
        source: S,
        metadata_admission: ArchiveV2MetadataProfileAdmission,
    ) -> Result<Self> {
        Self::open_with_options_and_metadata_admission(
            source,
            OpenOptions::default(),
            metadata_admission,
        )
    }

    /// Open an archive with explicit reader limits and metadata authority.
    pub fn open_with_options_and_metadata_admission(
        source: S,
        options: OpenOptions,
        metadata_admission: ArchiveV2MetadataProfileAdmission,
    ) -> Result<Self> {
        let manifest_bytes =
            source.read_all_bounded(GENERATION_MANIFEST_FILE, MAX_MANIFEST_BYTES)?;
        let manifest = GenerationManifest::parse(&manifest_bytes)?;
        Self::open_candidate_with_metadata_admission(source, manifest, options, metadata_admission)
    }

    /// Structurally validate an unpublished current-profile candidate.
    ///
    /// This authenticates the fixed marker binding and selects the strict
    /// current-only decoder. A producer must also call the complete semantic
    /// metadata audit before it publishes the marker or manifest.
    pub fn open_candidate(
        source: S,
        manifest: GenerationManifest,
        options: OpenOptions,
    ) -> Result<Self> {
        Self::open_candidate_with_metadata_admission(
            source,
            manifest,
            options,
            ArchiveV2MetadataProfileAdmission::RequireCurrentTypedErrors,
        )
    }

    /// Structurally validate a candidate with an explicit metadata authority
    /// policy. This is the compatibility path for old unmarked generations.
    pub fn open_candidate_with_metadata_admission(
        source: S,
        manifest: GenerationManifest,
        options: OpenOptions,
        metadata_admission: ArchiveV2MetadataProfileAdmission,
    ) -> Result<Self> {
        let reader_id = NEXT_READER_ID.fetch_add(1, Ordering::SeqCst);
        let wire_profile = ArchiveV2WireProfile::for_published_manifest(&manifest)?;
        let metadata_wire_profile =
            ArchiveV2MetadataWireProfile::for_manifest(&manifest, metadata_admission)?;
        let validated = validate_generation_structure_with_profiles(
            &source,
            &manifest,
            &options,
            wire_profile,
            metadata_wire_profile,
        )?;

        Ok(Self {
            source,
            manifest,
            index: validated.index,
            genesis: validated.genesis,
            genesis_bin: validated.genesis_bin,
            metadata_footer: validated.metadata_footer,
            binding: validated.binding,
            registry_entries: validated.registry_entries,
            total_signatures: validated.total_signatures,
            signatures_available: validated.signatures_available,
            wire_profile,
            metadata_wire_profile,
            options,
            reader_id,
        })
    }

    /// Open a generation without a published `archive-v2-generation.json` and
    /// without hashing any file content, for a source the caller already
    /// trusts (e.g. a local NAS directory).
    ///
    /// This skips the manifest's cross-service integrity contract entirely:
    /// `identity` is taken as given, not verified against the archive's own
    /// content. Every declared file gets a synthetic name/size/profile hash,
    /// not a content hash. Structural validation (index/metadata bounds,
    /// registry shape, footer totals) still
    /// runs in full via [`validate_generation_structure`] — only the
    /// published-manifest and content-hash steps are skipped. Requires
    /// `options.hash_verification == HashVerification::SizesOnly`, since a
    /// synthetic hash would otherwise fail any real comparison.
    pub fn open_trusted(
        source: S,
        identity: crate::manifest::TrustedGenerationIdentity,
        options: OpenOptions,
    ) -> Result<Self> {
        Self::open_trusted_with_metadata_profile(
            source,
            identity,
            ArchiveV2MetadataWireProfile::UnmarkedHistoricalCompatibility,
            options,
        )
    }

    /// Open trusted local data with an explicit metadata decoder authority.
    pub fn open_trusted_with_metadata_profile(
        source: S,
        identity: crate::manifest::TrustedGenerationIdentity,
        metadata_wire_profile: ArchiveV2MetadataWireProfile,
        options: OpenOptions,
    ) -> Result<Self> {
        Self::open_trusted_with_additional_files_and_metadata_profile(
            source,
            identity,
            &[],
            &[],
            metadata_wire_profile,
            options,
        )
    }

    /// Open a trusted-local generation and add size bindings for sidecars used
    /// by a higher-level reader.
    ///
    /// The four core generation objects are always required. Signatures and
    /// epoch-0 genesis are admitted when present, as in [`Self::open_trusted`].
    /// Names in `required_additional_files` must exist. Names in
    /// `optional_additional_files` are admitted only when present. Every
    /// admitted name and size, plus both asserted wire profiles, contributes
    /// to the synthetic generation digest. File contents are not authenticated.
    /// This method requires `HashVerification::SizesOnly` and does not change
    /// the published-manifest admission path.
    pub fn open_trusted_with_additional_files(
        source: S,
        identity: crate::manifest::TrustedGenerationIdentity,
        required_additional_files: &[&str],
        optional_additional_files: &[&str],
        options: OpenOptions,
    ) -> Result<Self> {
        Self::open_trusted_with_additional_files_and_metadata_profile(
            source,
            identity,
            required_additional_files,
            optional_additional_files,
            ArchiveV2MetadataWireProfile::UnmarkedHistoricalCompatibility,
            options,
        )
    }

    /// Open trusted local data with extra files and an explicit metadata
    /// decoder authority. The profile is bound into the synthetic identity;
    /// it is never represented by a synthetic fixed-marker hash.
    pub fn open_trusted_with_additional_files_and_metadata_profile(
        source: S,
        identity: crate::manifest::TrustedGenerationIdentity,
        required_additional_files: &[&str],
        optional_additional_files: &[&str],
        metadata_wire_profile: ArchiveV2MetadataWireProfile,
        options: OpenOptions,
    ) -> Result<Self> {
        let reader_id = NEXT_READER_ID.fetch_add(1, Ordering::SeqCst);
        if options.hash_verification != HashVerification::SizesOnly {
            return Err(Error::InvalidManifest(
                "trusted-local open requires HashVerification::SizesOnly".into(),
            ));
        }

        let mut required = REQUIRED_GENERATION_FILES
            .into_iter()
            .collect::<BTreeSet<_>>();
        let mut optional = BTreeSet::from([SIGNATURES_FILE]);
        if identity.epoch == 0 {
            optional.insert(GENESIS_BIN_FILE);
        }
        for &name in required_additional_files {
            crate::manifest::validate_object_name(name)
                .map_err(|message| Error::InvalidManifest(message.to_owned()))?;
            required.insert(name);
        }
        for &name in optional_additional_files {
            crate::manifest::validate_object_name(name)
                .map_err(|message| Error::InvalidManifest(message.to_owned()))?;
            optional.insert(name);
        }
        if required.iter().chain(&optional).any(|name| {
            crate::metadata_wire_profile::is_metadata_schema_marker_name(name)
                || *name == PRE_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_FILE
                || *name == POST_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_FILE
        }) {
            return Err(Error::InvalidManifest(format!(
                "trusted-local profile authority is explicit; profile marker files such as {CURRENT_TYPED_ERRORS_MARKER_FILE} cannot be admitted through a synthetic file binding"
            )));
        }
        for name in &required {
            optional.remove(name);
        }

        let mut files = Vec::with_capacity(required.len() + optional.len());
        for name in required {
            let size = source
                .size(name)?
                .ok_or_else(|| Error::MissingFile(name.to_owned()))?;
            files.push((name.to_owned(), size));
        }
        for name in optional {
            if let Some(size) = source.size(name)? {
                files.push((name.to_owned(), size));
            }
        }

        let wire_profile = identity.wire_profile;
        let manifest =
            crate::manifest::synthesize_trusted_manifest(identity, metadata_wire_profile, files)?;
        let validated = validate_generation_structure_with_profiles(
            &source,
            &manifest,
            &options,
            wire_profile,
            metadata_wire_profile,
        )?;

        Ok(Self {
            source,
            manifest,
            index: validated.index,
            genesis: validated.genesis,
            genesis_bin: validated.genesis_bin,
            metadata_footer: validated.metadata_footer,
            binding: validated.binding,
            registry_entries: validated.registry_entries,
            total_signatures: validated.total_signatures,
            signatures_available: validated.signatures_available,
            wire_profile,
            metadata_wire_profile,
            options,
            reader_id,
        })
    }

    pub fn source(&self) -> &S {
        &self.source
    }

    pub fn manifest(&self) -> &GenerationManifest {
        &self.manifest
    }

    pub fn reader_id(&self) -> u64 {
        self.reader_id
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

    /// Return generation identity with the admitted metadata decoder profile.
    pub fn profiled_binding(&self) -> ProfiledGenerationBinding {
        ProfiledGenerationBinding {
            generation: self.binding,
            metadata_wire_profile: self.metadata_wire_profile,
        }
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

    /// The immutable hot-message grammar selected when this generation was
    /// admitted. Published readers derive it from manifest bindings;
    /// trusted-local readers require an explicit caller assertion.
    pub fn wire_profile(&self) -> ArchiveV2WireProfile {
        self.wire_profile
    }

    /// The immutable metadata error grammar selected for this generation.
    pub fn metadata_wire_profile(&self) -> ArchiveV2MetadataWireProfile {
        self.metadata_wire_profile
    }

    /// Validate metadata with the grammar fixed at generation admission.
    /// Current marked generations never run the historical decoder.
    pub fn validate_metadata_exact(
        &self,
        bytes: &[u8],
        limits: ArchiveV2MetadataProjectionLimits,
    ) -> wincode::ReadResult<ProjectedArchiveV2MetadataPrefix> {
        match self.metadata_wire_profile {
            ArchiveV2MetadataWireProfile::CurrentTypedErrorsV1 => {
                validate_archive_v2_current_metadata_exact(bytes, limits, self.registry_entries)
            }
            ArchiveV2MetadataWireProfile::UnmarkedHistoricalCompatibility => {
                validate_archive_v2_metadata_exact(bytes, limits, self.registry_entries)
            }
        }
    }

    /// Return a cheap copyable projector bound to this generation's selected
    /// wire profile.
    pub fn message_projector(&self) -> ArchiveV2MessageProjector {
        ArchiveV2MessageProjector::new(self.wire_profile)
    }

    /// Compile an include-any pubkey filter by scanning `registry.bin` once.
    /// Memory is O(number of requested pubkeys), not O(registry size). Queried
    /// bytes are retained as well as resolved IDs so inline raw pubkeys match.
    pub fn compile_pubkey_filter(
        &self,
        pubkeys: impl IntoIterator<Item = [u8; 32]>,
    ) -> Result<CompiledPubkeyFilter> {
        let raw_pubkeys: HashSet<[u8; 32]> = pubkeys.into_iter().collect();
        let mut registry_ids = HashSet::with_capacity(raw_pubkeys.len());
        let mut resolved_pubkeys = HashSet::with_capacity(raw_pubkeys.len());
        let mut resolved_ids = HashMap::with_capacity(raw_pubkeys.len());
        if !raw_pubkeys.is_empty() && self.registry_entries != 0 {
            let mut offset = 0u64;
            let mut bytes = Vec::new();
            let registry_size = self.manifest.required_file(REGISTRY_FILE)?.size;
            let chunk_size = (self.options.io_chunk_size / 32).max(1) * 32;
            while offset < registry_size {
                let length = usize::try_from((registry_size - offset).min(chunk_size as u64))
                    .expect("registry chunk is bounded by usize");
                self.source
                    .read_range_into(REGISTRY_FILE, offset, length, &mut bytes)?;
                if bytes.len() % 32 != 0 {
                    return Err(Error::InvalidRegistry(
                        "range source split registry on a partial pubkey".into(),
                    ));
                }
                for (position, key_bytes) in bytes.chunks_exact(32).enumerate() {
                    let mut key = [0u8; 32];
                    key.copy_from_slice(key_bytes);
                    if raw_pubkeys.contains(&key) {
                        if !resolved_pubkeys.insert(key) {
                            return Err(Error::InvalidRegistry(
                                "a requested pubkey occurs more than once in registry.bin".into(),
                            ));
                        }
                        let zero_based = offset / 32 + position as u64;
                        let id = u32::try_from(zero_based + 1)
                            .map_err(|_| Error::InvalidRegistry("registry id overflow".into()))?;
                        registry_ids.insert(id);
                        resolved_ids.insert(key, id);
                    }
                }
                offset += length as u64;
            }
        }
        Ok(CompiledPubkeyFilter {
            binding: self.binding,
            registry_ids,
            raw_pubkeys,
            resolved_ids,
            reader_id: self.reader_id,
        })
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
        })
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
        })
    }

    /// Read blocks in one monotonic I/O stream, project them in a private
    /// parallel decode pool, and publish the projection results in exact index
    /// order.
    ///
    /// `make_worker_state` creates one caller state for each decode worker.
    /// `project` runs in parallel and can use only its worker state plus the
    /// block that borrows from that worker's reusable decompression buffer.
    /// The block cannot escape the callback. `Output` should be a small owned
    /// summary because all outputs for one batch remain live until that batch
    /// is ordered. `consume_ordered` runs on the coordinator thread, once per
    /// successful projection and in increasing block-row order.
    ///
    /// A projection error is selected by row order, not worker completion
    /// order. The method stops before it publishes a later result. The current
    /// lending APIs remain independent and unchanged.
    pub fn process_borrowed_blocks_parallel_ordered<
        WorkerState,
        Output,
        MakeWorkerState,
        Project,
        Consume,
    >(
        &self,
        range: Range<usize>,
        config: OrderedParallelBlockConfig,
        mut make_worker_state: MakeWorkerState,
        project: Project,
        mut consume_ordered: Consume,
    ) -> Result<OrderedParallelBlockStats>
    where
        WorkerState: Send,
        Output: Send,
        MakeWorkerState: FnMut(usize) -> WorkerState,
        Project: for<'block> Fn(&mut WorkerState, usize, BorrowedDecodedBlock<'block>) -> Result<Output>
            + Send
            + Sync,
        Consume: FnMut(usize, Output) -> Result<()>,
    {
        let row_count = self.index.rows.len();
        if range.start > range.end || range.end > row_count {
            return Err(Error::InvalidIndex(format!(
                "block row range {}..{} is outside 0..{row_count}",
                range.start, range.end,
            )));
        }
        validate_ordered_parallel_config(config)?;
        if range.is_empty() {
            return Ok(OrderedParallelBlockStats::default());
        }

        let compressed_target = config
            .compressed_batch_target_bytes
            .min(self.options.prefetch_bytes);
        let plans = ordered_parallel_batch_plans(
            &self.index.rows,
            range,
            compressed_target,
            config.uncompressed_batch_budget_bytes,
            config.max_blocks_per_batch,
        )?;
        let decode_pool = rayon::ThreadPoolBuilder::new()
            .num_threads(config.decode_workers)
            .thread_name(|index| format!("blockzilla-block-decode-{index}"))
            .build()
            .map_err(|error| {
                Error::InvalidManifest(format!(
                    "cannot create ordered parallel block decode pool: {error}"
                ))
            })?;
        let workers: Vec<_> = (0..config.decode_workers)
            .map(|worker| {
                Mutex::new(Some(OrderedParallelWorker {
                    decompressor: None,
                    decompressed: Vec::new(),
                    caller: make_worker_state(worker),
                }))
            })
            .collect();

        let (free_sender, free_receiver) = sync_channel(config.compressed_buffer_count);
        for _ in 0..config.compressed_buffer_count {
            free_sender
                .send(Vec::new())
                .expect("the new recycled-buffer channel has a receiver");
        }
        let (ready_sender, ready_receiver) = sync_channel(config.compressed_buffer_count);

        thread::scope(|scope| {
            let producer = scope.spawn(|| {
                produce_ordered_compressed_batches(
                    self,
                    &plans,
                    compressed_target,
                    free_receiver,
                    ready_sender,
                )
            });
            let mut coordinator = OrderedParallelCoordinator::default();
            let mut projected = Vec::new();

            'batches: for expected in &plans {
                let wait_started = Instant::now();
                let ready = match ready_receiver.recv() {
                    Ok(ready) => ready,
                    Err(_) => {
                        coordinator.producer_disconnected = true;
                        break;
                    }
                };
                coordinator.stats.coordinator_wait_for_ready_batch_time = coordinator
                    .stats
                    .coordinator_wait_for_ready_batch_time
                    .saturating_add(wait_started.elapsed());
                if ready.plan != *expected {
                    coordinator.error = Some(Error::InvalidIndex(format!(
                        "ordered block producer returned rows {}..{}, expected {}..{}",
                        ready.plan.row_start,
                        ready.plan.row_end,
                        expected.row_start,
                        expected.row_end,
                    )));
                    break;
                }

                let decode_started = Instant::now();
                decode_pool.install(|| {
                    self.index.rows[ready.plan.row_start..ready.plan.row_end]
                        .par_iter()
                        .enumerate()
                        .map(|(batch_row, row)| {
                            let row_number = ready.plan.row_start + batch_row;
                            let relative_offset = row
                                .compressed_offset
                                .checked_sub(ready.plan.compressed_offset)
                                .ok_or_else(|| {
                                    Error::InvalidIndex(
                                        "parallel block frame offset underflow".into(),
                                    )
                                })?;
                            let relative_offset = usize::try_from(relative_offset)
                                .map_err(|_| Error::Overflow("parallel block frame offset"))?;
                            let frame_end = relative_offset
                                .checked_add(row.compressed_len as usize)
                                .ok_or(Error::Overflow("parallel block frame range"))?;
                            let compressed =
                                ready.bytes.get(relative_offset..frame_end).ok_or_else(|| {
                                    Error::InvalidIndex(
                                        "parallel block frame is outside its read batch".into(),
                                    )
                                })?;
                            let worker_number = rayon::current_thread_index().ok_or_else(|| {
                                Error::InvalidIndex(
                                    "parallel block task ran outside its decode pool".into(),
                                )
                            })?;
                            let mut worker_guard = workers[worker_number].lock().map_err(|_| {
                                Error::InvalidIndex(
                                    "parallel block worker state is poisoned".into(),
                                )
                            })?;
                            let mut worker = worker_guard.take().ok_or_else(|| {
                                Error::InvalidIndex(
                                    "parallel block worker was re-entered by nested work".into(),
                                )
                            })?;
                            drop(worker_guard);
                            let result = worker.decode_and_project(
                                self,
                                *row,
                                compressed,
                                row_number,
                                config.discard_rewards,
                                config.retained_decompressed_bytes_per_worker,
                                &project,
                            );
                            let mut worker_guard = workers[worker_number].lock().map_err(|_| {
                                Error::InvalidIndex(
                                    "parallel block worker state is poisoned".into(),
                                )
                            })?;
                            *worker_guard = Some(worker);
                            result
                        })
                        .collect_into_vec(&mut projected)
                });
                coordinator.stats.coordinator_decode_project_wall_time = coordinator
                    .stats
                    .coordinator_decode_project_wall_time
                    .saturating_add(decode_started.elapsed());

                // No decoded value borrows from the compressed batch. Clear
                // and return the normal bounded allocation before ordered
                // result handling. An oversized one-frame batch used a
                // temporary Vec and kept this normal allocation aside.
                let _ = free_sender.send(recycle_ordered_compressed_buffer(ready));

                coordinator.stats.batch_count = match coordinator.stats.batch_count.checked_add(1) {
                    Some(value) => value,
                    None => {
                        coordinator.error = Some(Error::Overflow("parallel batch count"));
                        break;
                    }
                };
                let batch_blocks = match u64::try_from(expected.row_end - expected.row_start) {
                    Ok(value) => value,
                    Err(_) => {
                        coordinator.error = Some(Error::Overflow("parallel block count"));
                        break;
                    }
                };
                coordinator.stats.block_count =
                    match coordinator.stats.block_count.checked_add(batch_blocks) {
                        Some(value) => value,
                        None => {
                            coordinator.error = Some(Error::Overflow("parallel block count"));
                            break;
                        }
                    };

                for (batch_row, result) in projected.drain(..).enumerate() {
                    let row_number = expected.row_start + batch_row;
                    let projected = match result {
                        Ok(output) => output,
                        Err(error) => {
                            coordinator.error = Some(error);
                            break 'batches;
                        }
                    };
                    let mode_count = if projected.used_owned_schema_fallback {
                        &mut coordinator.stats.owned_schema_fallback_blocks
                    } else {
                        &mut coordinator.stats.borrowed_storage_blocks
                    };
                    *mode_count = match mode_count.checked_add(1) {
                        Some(value) => value,
                        None => {
                            coordinator.error =
                                Some(Error::Overflow("parallel decoded block mode count"));
                            break 'batches;
                        }
                    };
                    if let Err(error) = consume_ordered(row_number, projected.output) {
                        coordinator.error = Some(error);
                        break 'batches;
                    }
                }
            }

            // Closing both directions wakes a producer that is blocked either
            // on publishing a ready batch or on waiting for a recycled Vec.
            drop(ready_receiver);
            drop(free_sender);
            let producer_result = producer
                .join()
                .map_err(|_| Error::InvalidIndex("ordered block producer thread panicked".into()));

            if let Some(error) = coordinator.error {
                return Err(error);
            }
            let producer_stats = match producer_result {
                Ok(result) => result?,
                Err(error) => return Err(error),
            };
            if coordinator.producer_disconnected {
                return Err(Error::InvalidIndex(
                    "ordered block producer stopped before the requested range was complete".into(),
                ));
            }
            coordinator.stats.read_call_count = producer_stats.read_call_count;
            coordinator.stats.compressed_bytes = producer_stats.compressed_bytes;
            coordinator.stats.producer_read_wall_time = producer_stats.read_wall_time;
            coordinator.stats.producer_wait_for_free_buffer_time =
                producer_stats.wait_for_free_buffer_time;
            coordinator.stats.max_compressed_batch_bytes =
                producer_stats.max_compressed_batch_bytes;
            coordinator.stats.max_declared_uncompressed_batch_bytes =
                producer_stats.max_declared_uncompressed_batch_bytes;
            Ok(coordinator.stats)
        })
    }

    /// Process each compressed batch through two parallel borrowed stages with
    /// one ordered barrier between them.
    ///
    /// This compatibility entry point keeps the original callback signatures.
    /// Use
    /// [`Self::process_borrowed_blocks_parallel_batch_barrier_with_transaction_state`]
    /// when both stages need one reusable state item per storage transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn process_borrowed_blocks_parallel_batch_barrier<
        WorkerState,
        CoordinatorState,
        StageAOutput,
        StageBOutput,
        MakeWorkerState,
        StageA,
        MergeStageA,
        FinishStageA,
        StageB,
        ConsumeStageB,
    >(
        &self,
        range: Range<usize>,
        config: OrderedParallelBlockConfig,
        coordinator_state: &mut CoordinatorState,
        make_worker_state: MakeWorkerState,
        stage_a: StageA,
        merge_stage_a_ordered: MergeStageA,
        finish_stage_a_batch: FinishStageA,
        stage_b: StageB,
        consume_stage_b_ordered: ConsumeStageB,
    ) -> Result<BatchBarrierBlockStats>
    where
        WorkerState: Send,
        CoordinatorState: Sync,
        StageAOutput: Send,
        StageBOutput: Send,
        MakeWorkerState: FnMut(usize) -> WorkerState,
        StageA: for<'block> Fn(
                &mut WorkerState,
                usize,
                BorrowedDecodedBlock<'block>,
            ) -> Result<StageAOutput>
            + Send
            + Sync,
        MergeStageA: FnMut(&mut CoordinatorState, usize, StageAOutput) -> Result<()>,
        FinishStageA: FnMut(&mut CoordinatorState, Range<usize>) -> Result<()>,
        StageB: for<'block> Fn(
                &mut WorkerState,
                &CoordinatorState,
                usize,
                BorrowedDecodedBlock<'block>,
            ) -> Result<StageBOutput>
            + Send
            + Sync,
        ConsumeStageB: FnMut(&mut CoordinatorState, usize, StageBOutput) -> Result<()>,
    {
        self.process_borrowed_blocks_parallel_batch_barrier_with_transaction_state(
            range,
            config,
            0,
            coordinator_state,
            make_worker_state,
            |worker, _, row_number, block, _: &mut [()]| stage_a(worker, row_number, block),
            merge_stage_a_ordered,
            finish_stage_a_batch,
            |worker, state, row_number, block, _: &[()]| stage_b(worker, state, row_number, block),
            consume_stage_b_ordered,
        )
    }

    /// Process each compressed batch through two parallel borrowed stages with
    /// one ordered barrier and reusable per-transaction state between them.
    ///
    /// Each block frame is read and decompressed exactly once. Stage A runs in
    /// parallel against batch-owned decompressed buffers. After every stage-A
    /// projection in the batch succeeds, `merge_stage_a_ordered` receives the
    /// owned outputs in increasing block-row order. Stage A receives an
    /// immutable view of the coordinator state before that merge. After
    /// `finish_stage_a_batch`, stage B receives its post-merge view.
    ///
    /// Each stage-A block also receives a mutable transaction-state slice in
    /// exact storage transaction-row order. Stage B receives the same slice as
    /// immutable state. Its length equals the block's validated `tx_count`.
    /// Active entries are reset to `TransactionState::default()` before stage
    /// A. The per-block state buffers and their checked block-prefix table keep
    /// capacity across batches. `transaction_state_budget_bytes` bounds total
    /// active state bytes before either stage runs.
    ///
    /// The reader reparses the borrowed block view for stage B, but it does not
    /// read or decompress the frame again. Both callbacks can use
    /// [`BorrowedDecodedBlock::uncompressed_bytes`] to observe the same byte
    /// address. Stage-A callbacks should not make external side effects: if any
    /// stage-A row fails, no stage-A output is merged and stage B does not run
    /// for that batch. Stage-B callbacks can make completion-order side effects
    /// when the caller accepts partial output on error; ordered stage-B
    /// consumers do not run unless every stage-B row in the batch succeeds.
    #[allow(clippy::too_many_arguments)]
    pub fn process_borrowed_blocks_parallel_batch_barrier_with_transaction_state<
        WorkerState,
        CoordinatorState,
        TransactionState,
        StageAOutput,
        StageBOutput,
        MakeWorkerState,
        StageA,
        MergeStageA,
        FinishStageA,
        StageB,
        ConsumeStageB,
    >(
        &self,
        range: Range<usize>,
        config: OrderedParallelBlockConfig,
        transaction_state_budget_bytes: usize,
        coordinator_state: &mut CoordinatorState,
        mut make_worker_state: MakeWorkerState,
        stage_a: StageA,
        mut merge_stage_a_ordered: MergeStageA,
        mut finish_stage_a_batch: FinishStageA,
        stage_b: StageB,
        mut consume_stage_b_ordered: ConsumeStageB,
    ) -> Result<BatchBarrierBlockStats>
    where
        WorkerState: Send,
        CoordinatorState: Sync,
        TransactionState: Copy + Default + Send + Sync,
        StageAOutput: Send,
        StageBOutput: Send,
        MakeWorkerState: FnMut(usize) -> WorkerState,
        StageA: for<'block> Fn(
                &mut WorkerState,
                &CoordinatorState,
                usize,
                BorrowedDecodedBlock<'block>,
                &mut [TransactionState],
            ) -> Result<StageAOutput>
            + Send
            + Sync,
        MergeStageA: FnMut(&mut CoordinatorState, usize, StageAOutput) -> Result<()>,
        FinishStageA: FnMut(&mut CoordinatorState, Range<usize>) -> Result<()>,
        StageB: for<'block> Fn(
                &mut WorkerState,
                &CoordinatorState,
                usize,
                BorrowedDecodedBlock<'block>,
                &[TransactionState],
            ) -> Result<StageBOutput>
            + Send
            + Sync,
        ConsumeStageB: FnMut(&mut CoordinatorState, usize, StageBOutput) -> Result<()>,
    {
        let row_count = self.index.rows.len();
        if range.start > range.end || range.end > row_count {
            return Err(Error::InvalidIndex(format!(
                "block row range {}..{} is outside 0..{row_count}",
                range.start, range.end,
            )));
        }
        validate_ordered_parallel_config(config)?;
        if range.is_empty() {
            return Ok(BatchBarrierBlockStats::default());
        }

        let compressed_target = config
            .compressed_batch_target_bytes
            .min(self.options.prefetch_bytes);
        let plans = ordered_parallel_batch_plans(
            &self.index.rows,
            range,
            compressed_target,
            config.uncompressed_batch_budget_bytes,
            config.max_blocks_per_batch,
        )?;
        let decode_pool = rayon::ThreadPoolBuilder::new()
            .num_threads(config.decode_workers)
            .thread_name(|index| format!("blockzilla-block-batch-barrier-{index}"))
            .build()
            .map_err(|error| {
                Error::InvalidManifest(format!(
                    "cannot create batch-barrier block decode pool: {error}"
                ))
            })?;
        let workers: Vec<_> = (0..config.decode_workers)
            .map(|worker| {
                Mutex::new(Some(BatchBarrierWorker {
                    decompressor: None,
                    caller: make_worker_state(worker),
                }))
            })
            .collect();

        let (free_sender, free_receiver) = sync_channel(config.compressed_buffer_count);
        for _ in 0..config.compressed_buffer_count {
            free_sender
                .send(Vec::new())
                .expect("the new recycled-buffer channel has a receiver");
        }
        let (ready_sender, ready_receiver) = sync_channel(config.compressed_buffer_count);

        thread::scope(|scope| {
            let producer = scope.spawn(|| {
                produce_ordered_compressed_batches(
                    self,
                    &plans,
                    compressed_target,
                    free_receiver,
                    ready_sender,
                )
            });
            let mut stats = BatchBarrierBlockStats::default();
            let mut first_error = None;
            let mut producer_disconnected = false;
            let mut decompressed = Vec::<BatchBarrierDecodedBuffer>::new();
            let mut stage_a_results = Vec::new();
            let mut stage_b_results = Vec::new();
            let mut stage_a_owned_fallbacks = Vec::new();
            let mut transaction_state_offsets = Vec::new();
            let mut transaction_state_buffers =
                Vec::<BatchBarrierTransactionStateBuffer<TransactionState>>::new();

            'batches: for expected in &plans {
                let wait_started = Instant::now();
                let ready = match ready_receiver.recv() {
                    Ok(ready) => ready,
                    Err(_) => {
                        producer_disconnected = true;
                        break;
                    }
                };
                stats.coordinator_wait_for_ready_batch_time = stats
                    .coordinator_wait_for_ready_batch_time
                    .saturating_add(wait_started.elapsed());
                if ready.plan != *expected {
                    let observed = ready.plan;
                    let _ = free_sender.send(recycle_ordered_compressed_buffer(ready));
                    first_error = Some(Error::InvalidIndex(format!(
                        "batch-barrier producer returned rows {}..{}, expected {}..{}",
                        observed.row_start, observed.row_end, expected.row_start, expected.row_end,
                    )));
                    break;
                }

                let batch_block_count = expected.row_end - expected.row_start;
                let (transaction_state_count, transaction_state_bytes) =
                    match prepare_batch_transaction_state_offsets(
                        &self.index.rows[expected.row_start..expected.row_end],
                        &mut transaction_state_offsets,
                        std::mem::size_of::<TransactionState>(),
                        transaction_state_budget_bytes,
                    ) {
                        Ok(prepared) => prepared,
                        Err(error) => {
                            let _ = free_sender.send(recycle_ordered_compressed_buffer(ready));
                            first_error = Some(error);
                            break;
                        }
                    };
                if transaction_state_offsets.last().copied() != Some(transaction_state_count) {
                    let _ = free_sender.send(recycle_ordered_compressed_buffer(ready));
                    first_error = Some(Error::InvalidIndex(
                        "batch-barrier transaction-state prefix has the wrong total".into(),
                    ));
                    break;
                }
                stats.max_live_transaction_state_bytes = stats
                    .max_live_transaction_state_bytes
                    .max(transaction_state_bytes);
                if transaction_state_buffers.len() < batch_block_count {
                    transaction_state_buffers.resize_with(batch_block_count, Default::default);
                }
                for (batch_row, buffer) in transaction_state_buffers[..batch_block_count]
                    .iter_mut()
                    .enumerate()
                {
                    let transaction_count = transaction_state_offsets[batch_row + 1]
                        - transaction_state_offsets[batch_row];
                    let reused = match buffer.prepare(transaction_count) {
                        Ok(reused) => reused,
                        Err(error) => {
                            first_error = Some(error);
                            break;
                        }
                    };
                    if transaction_count == 0 || std::mem::size_of::<TransactionState>() == 0 {
                        continue;
                    }
                    let counter = if reused {
                        &mut stats.transaction_state_buffer_reuse_count
                    } else {
                        &mut stats.transaction_state_buffer_growth_count
                    };
                    *counter = match counter.checked_add(1) {
                        Some(value) => value,
                        None => {
                            first_error = Some(Error::Overflow(
                                "batch-barrier transaction-state buffer count",
                            ));
                            break;
                        }
                    };
                }
                if first_error.is_some() {
                    let _ = free_sender.send(recycle_ordered_compressed_buffer(ready));
                    break;
                }
                if decompressed.len() < batch_block_count {
                    decompressed.resize_with(batch_block_count, Default::default);
                }
                let retention_limit = config.uncompressed_batch_budget_bytes;
                for (row, buffer) in self.index.rows[expected.row_start..expected.row_end]
                    .iter()
                    .zip(&mut decompressed[..batch_block_count])
                {
                    if buffer.prepare(row.uncompressed_len as usize, retention_limit) {
                        stats.decompressed_buffer_reuse_count =
                            match stats.decompressed_buffer_reuse_count.checked_add(1) {
                                Some(value) => value,
                                None => {
                                    first_error =
                                        Some(Error::Overflow("decompressed buffer reuse count"));
                                    break;
                                }
                            };
                    } else {
                        stats.decompressed_buffer_growth_count =
                            match stats.decompressed_buffer_growth_count.checked_add(1) {
                                Some(value) => value,
                                None => {
                                    first_error =
                                        Some(Error::Overflow("decompressed buffer growth count"));
                                    break;
                                }
                            };
                    }
                }
                if first_error.is_some() {
                    let _ = free_sender.send(recycle_ordered_compressed_buffer(ready));
                    recycle_batch_barrier_buffers(&mut decompressed, retention_limit);
                    break;
                }

                let stage_a_started = Instant::now();
                let pre_merge_coordinator: &CoordinatorState = &*coordinator_state;
                decode_pool.install(|| {
                    self.index.rows[expected.row_start..expected.row_end]
                        .par_iter()
                        .zip(decompressed[..batch_block_count].par_iter_mut())
                        .zip(transaction_state_buffers[..batch_block_count].par_iter_mut())
                        .enumerate()
                        .map(|(batch_row, ((row, buffer), transaction_state_buffer))| {
                            let row_number = expected.row_start + batch_row;
                            let compressed = ordered_batch_frame(&ready, *row)?;
                            let worker_number = rayon::current_thread_index().ok_or_else(|| {
                                Error::InvalidIndex(
                                    "batch-barrier task ran outside its decode pool".into(),
                                )
                            })?;
                            let mut worker_guard = workers[worker_number].lock().map_err(|_| {
                                Error::InvalidIndex("batch-barrier worker state is poisoned".into())
                            })?;
                            let mut worker = worker_guard.take().ok_or_else(|| {
                                Error::InvalidIndex(
                                    "batch-barrier worker was re-entered by nested work".into(),
                                )
                            })?;
                            drop(worker_guard);
                            let result = worker.decompress_and_project(
                                self,
                                *row,
                                compressed,
                                &mut buffer.bytes,
                                row_number,
                                config.discard_rewards,
                                pre_merge_coordinator,
                                &mut transaction_state_buffer.states,
                                &stage_a,
                            );
                            let mut worker_guard = workers[worker_number].lock().map_err(|_| {
                                Error::InvalidIndex("batch-barrier worker state is poisoned".into())
                            })?;
                            *worker_guard = Some(worker);
                            result
                        })
                        .collect_into_vec(&mut stage_a_results)
                });
                stats.coordinator_stage_a_wall_time = stats
                    .coordinator_stage_a_wall_time
                    .saturating_add(stage_a_started.elapsed());

                // Stage A has finished using the compressed bytes. Returning
                // this buffer lets the producer overlap the next range read
                // while the coordinator merges and stage B uses decompressed
                // bytes only.
                let _ = free_sender.send(recycle_ordered_compressed_buffer(ready));

                if stage_a_results.iter().any(Result::is_err) {
                    first_error = std::mem::take(&mut stage_a_results)
                        .into_iter()
                        .find_map(Result::err);
                    recycle_batch_barrier_buffers(&mut decompressed, retention_limit);
                    break;
                }

                let live_bytes = match live_batch_barrier_bytes(&decompressed[..batch_block_count])
                {
                    Ok(value) => value,
                    Err(error) => {
                        first_error = Some(error);
                        recycle_batch_barrier_buffers(&mut decompressed, retention_limit);
                        break;
                    }
                };
                let declared_live_bytes =
                    match usize::try_from(expected.declared_uncompressed_bytes) {
                        Ok(value) => value,
                        Err(_) => {
                            first_error = Some(Error::Overflow(
                                "batch-barrier declared uncompressed byte count",
                            ));
                            recycle_batch_barrier_buffers(&mut decompressed, retention_limit);
                            break;
                        }
                    };
                if live_bytes != declared_live_bytes {
                    first_error = Some(Error::InvalidIndex(format!(
                        "batch-barrier retained {live_bytes} decompressed bytes, expected {declared_live_bytes}",
                    )));
                    recycle_batch_barrier_buffers(&mut decompressed, retention_limit);
                    break;
                }
                stats.max_live_decompressed_batch_bytes =
                    stats.max_live_decompressed_batch_bytes.max(live_bytes);

                let merge_started = Instant::now();
                stage_a_owned_fallbacks.clear();
                for (batch_row, result) in stage_a_results.drain(..).enumerate() {
                    let row_number = expected.row_start + batch_row;
                    let projected = result.expect("stage-A errors were handled above");
                    stage_a_owned_fallbacks.push(projected.used_owned_schema_fallback);
                    if let Err(error) =
                        merge_stage_a_ordered(coordinator_state, row_number, projected.output)
                    {
                        first_error = Some(error);
                        break;
                    }
                }
                if first_error.is_none()
                    && let Err(error) = finish_stage_a_batch(
                        coordinator_state,
                        expected.row_start..expected.row_end,
                    )
                {
                    first_error = Some(error);
                }
                stats.coordinator_merge_wall_time = stats
                    .coordinator_merge_wall_time
                    .saturating_add(merge_started.elapsed());
                if first_error.is_some() {
                    recycle_batch_barrier_buffers(&mut decompressed, retention_limit);
                    break;
                }

                let stage_b_started = Instant::now();
                let shared_coordinator: &CoordinatorState = &*coordinator_state;
                decode_pool.install(|| {
                    self.index.rows[expected.row_start..expected.row_end]
                        .par_iter()
                        .zip(decompressed[..batch_block_count].par_iter())
                        .zip(transaction_state_buffers[..batch_block_count].par_iter())
                        .enumerate()
                        .map(|(batch_row, ((row, buffer), transaction_state_buffer))| {
                            let row_number = expected.row_start + batch_row;
                            let worker_number = rayon::current_thread_index().ok_or_else(|| {
                                Error::InvalidIndex(
                                    "batch-barrier task ran outside its decode pool".into(),
                                )
                            })?;
                            let mut worker_guard = workers[worker_number].lock().map_err(|_| {
                                Error::InvalidIndex("batch-barrier worker state is poisoned".into())
                            })?;
                            let mut worker = worker_guard.take().ok_or_else(|| {
                                Error::InvalidIndex(
                                    "batch-barrier worker was re-entered by nested work".into(),
                                )
                            })?;
                            drop(worker_guard);
                            let result = worker.project_decompressed(
                                self,
                                *row,
                                &buffer.bytes,
                                row_number,
                                config.discard_rewards,
                                shared_coordinator,
                                &transaction_state_buffer.states,
                                &stage_b,
                            );
                            let mut worker_guard = workers[worker_number].lock().map_err(|_| {
                                Error::InvalidIndex("batch-barrier worker state is poisoned".into())
                            })?;
                            *worker_guard = Some(worker);
                            result
                        })
                        .collect_into_vec(&mut stage_b_results)
                });
                stats.coordinator_stage_b_wall_time = stats
                    .coordinator_stage_b_wall_time
                    .saturating_add(stage_b_started.elapsed());

                if stage_b_results.iter().any(Result::is_err) {
                    first_error = std::mem::take(&mut stage_b_results)
                        .into_iter()
                        .find_map(Result::err);
                    recycle_batch_barrier_buffers(&mut decompressed, retention_limit);
                    break;
                }

                let mut borrowed_blocks = 0u64;
                let mut owned_fallback_blocks = 0u64;
                for (batch_row, result) in stage_b_results.drain(..).enumerate() {
                    let row_number = expected.row_start + batch_row;
                    let projected = result.expect("stage-B errors were handled above");
                    if stage_a_owned_fallbacks.get(batch_row).copied()
                        != Some(projected.used_owned_schema_fallback)
                    {
                        first_error = Some(Error::InvalidIndex(format!(
                            "batch-barrier block row {row_number} changed decode mode between stages",
                        )));
                        break;
                    }
                    if projected.used_owned_schema_fallback {
                        owned_fallback_blocks = match owned_fallback_blocks.checked_add(1) {
                            Some(value) => value,
                            None => {
                                first_error = Some(Error::Overflow(
                                    "batch-barrier owned fallback block count",
                                ));
                                break;
                            }
                        };
                    } else {
                        borrowed_blocks = match borrowed_blocks.checked_add(1) {
                            Some(value) => value,
                            None => {
                                first_error =
                                    Some(Error::Overflow("batch-barrier borrowed block count"));
                                break;
                            }
                        };
                    }
                    if let Err(error) =
                        consume_stage_b_ordered(coordinator_state, row_number, projected.output)
                    {
                        first_error = Some(error);
                        break;
                    }
                }
                if first_error.is_some() {
                    recycle_batch_barrier_buffers(&mut decompressed, retention_limit);
                    break 'batches;
                }

                let batch_blocks = match u64::try_from(batch_block_count) {
                    Ok(value) => value,
                    Err(_) => {
                        first_error = Some(Error::Overflow("batch-barrier block count"));
                        recycle_batch_barrier_buffers(&mut decompressed, retention_limit);
                        break;
                    }
                };
                let add_counter = |current: u64, increment: u64, label| {
                    current.checked_add(increment).ok_or(Error::Overflow(label))
                };
                stats.batch_count =
                    match add_counter(stats.batch_count, 1, "batch-barrier batch count") {
                        Ok(value) => value,
                        Err(error) => {
                            first_error = Some(error);
                            recycle_batch_barrier_buffers(&mut decompressed, retention_limit);
                            break;
                        }
                    };
                for (field, increment, label) in [
                    (
                        &mut stats.block_count,
                        batch_blocks,
                        "batch-barrier block count",
                    ),
                    (
                        &mut stats.decompression_count,
                        batch_blocks,
                        "batch-barrier decompression count",
                    ),
                    (
                        &mut stats.stage_a_block_count,
                        batch_blocks,
                        "batch-barrier stage-A block count",
                    ),
                    (
                        &mut stats.stage_b_block_count,
                        batch_blocks,
                        "batch-barrier stage-B block count",
                    ),
                    (
                        &mut stats.borrowed_storage_blocks,
                        borrowed_blocks,
                        "batch-barrier borrowed block count",
                    ),
                    (
                        &mut stats.owned_schema_fallback_blocks,
                        owned_fallback_blocks,
                        "batch-barrier owned fallback block count",
                    ),
                ] {
                    match add_counter(*field, increment, label) {
                        Ok(value) => *field = value,
                        Err(error) => {
                            first_error = Some(error);
                            break;
                        }
                    }
                }
                if first_error.is_some() {
                    recycle_batch_barrier_buffers(&mut decompressed, retention_limit);
                    break;
                }
                stats.decompressed_bytes = match stats
                    .decompressed_bytes
                    .checked_add(expected.declared_uncompressed_bytes)
                {
                    Some(value) => value,
                    None => {
                        first_error =
                            Some(Error::Overflow("batch-barrier decompressed byte count"));
                        recycle_batch_barrier_buffers(&mut decompressed, retention_limit);
                        break;
                    }
                };

                let retained_transaction_state_bytes =
                    match recycle_batch_barrier_transaction_state_buffers(
                        &mut transaction_state_buffers,
                        transaction_state_budget_bytes,
                    ) {
                        Ok(value) => value,
                        Err(error) => {
                            first_error = Some(error);
                            recycle_batch_barrier_buffers(&mut decompressed, retention_limit);
                            break;
                        }
                    };
                stats.max_retained_transaction_state_capacity_bytes = stats
                    .max_retained_transaction_state_capacity_bytes
                    .max(retained_transaction_state_bytes);

                let retained = recycle_batch_barrier_buffers(&mut decompressed, retention_limit);
                stats.max_retained_decompressed_capacity_bytes =
                    stats.max_retained_decompressed_capacity_bytes.max(retained);
            }

            // Closing both directions wakes a producer that is blocked either
            // on publishing a ready batch or on waiting for a recycled Vec.
            drop(ready_receiver);
            drop(free_sender);
            let producer_result = producer.join().map_err(|_| {
                Error::InvalidIndex("batch-barrier block producer thread panicked".into())
            });

            if let Some(error) = first_error {
                return Err(error);
            }
            let producer_stats = match producer_result {
                Ok(result) => result?,
                Err(error) => return Err(error),
            };
            if producer_disconnected {
                return Err(Error::InvalidIndex(
                    "batch-barrier block producer stopped before the requested range was complete"
                        .into(),
                ));
            }
            stats.read_call_count = producer_stats.read_call_count;
            stats.compressed_bytes = producer_stats.compressed_bytes;
            stats.producer_read_wall_time = producer_stats.read_wall_time;
            stats.producer_wait_for_free_buffer_time = producer_stats.wait_for_free_buffer_time;
            stats.max_compressed_batch_bytes = producer_stats.max_compressed_batch_bytes;
            stats.max_declared_uncompressed_batch_bytes =
                producer_stats.max_declared_uncompressed_batch_bytes;
            if stats.read_call_count != stats.batch_count {
                return Err(Error::InvalidIndex(format!(
                    "batch-barrier made {} block range reads for {} batches",
                    stats.read_call_count, stats.batch_count,
                )));
            }
            if stats.decompression_count != stats.block_count
                || stats.stage_a_block_count != stats.block_count
                || stats.stage_b_block_count != stats.block_count
            {
                return Err(Error::InvalidIndex(
                    "batch-barrier block, decompression, and stage counts differ".into(),
                ));
            }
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
            uncompressed_bytes: bytes,
        })
    }

    pub fn scan_decoded_block(
        &self,
        filter: &CompiledPubkeyFilter,
        decoded: DecodedBlock,
    ) -> Result<ScannedBlock> {
        self.ensure_filter_binding(filter)?;
        let DecodedBlock { index_row, block } = decoded;
        let mut first_signature_ordinal = index_row.first_signature_ordinal;
        let mut transactions = Vec::with_capacity(block.tx_rows.len());
        let scan_context = TransactionScanContext {
            filter,
            registry_entries: self.registry_entries,
            message_projector: self.message_projector(),
            metadata_wire_profile: self.metadata_wire_profile,
        };
        for row in block.tx_rows.iter().copied() {
            let signatures = SignatureReference {
                generation_digest: self.binding.generation_digest,
                reader_id: self.reader_id,
                first_ordinal: first_signature_ordinal,
                count: row.signature_count,
            };
            first_signature_ordinal = first_signature_ordinal
                .checked_add(u64::from(row.signature_count))
                .ok_or(Error::Overflow("transaction signature ordinal"))?;
            transactions.push(scan_transaction(
                index_row.slot,
                row,
                &block,
                signatures,
                &scan_context,
            )?);
        }
        transactions.sort_unstable_by_key(|transaction| transaction.tx_index);
        Ok(ScannedBlock {
            block_id: index_row.block_id,
            slot: block.header.slot,
            parent_slot: block.header.parent_slot,
            block_time: block.header.block_time,
            block_height: block.header.block_height,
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
        if reference.generation_digest != self.binding.generation_digest {
            return Err(Error::FilterBindingMismatch);
        }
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
        let offset = reference
            .first_ordinal
            .checked_mul(64)
            .ok_or(Error::Overflow("signature byte offset"))?;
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

    fn ensure_filter_binding(&self, filter: &CompiledPubkeyFilter) -> Result<()> {
        if filter.reader_id != self.reader_id {
            return Err(Error::FilterBindingMismatch);
        }
        if filter.binding != self.binding {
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
        while end < range.end {
            let row = rows[end];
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
            if end > start
                && (end - start >= max_blocks_per_batch
                    || next_compressed > compressed_target
                    || next_uncompressed > uncompressed_budget)
            {
                break;
            }
            compressed_len = next_compressed;
            declared_uncompressed_bytes = next_uncompressed;
            end += 1;
        }
        plans.push(OrderedParallelBatchPlan {
            row_start: start,
            row_end: end,
            compressed_offset: first.compressed_offset,
            compressed_len,
            declared_uncompressed_bytes,
        });
        start = end;
    }
    Ok(plans)
}

struct OrderedReadyBatch {
    plan: OrderedParallelBatchPlan,
    bytes: Vec<u8>,
    retained_buffer: Option<Vec<u8>>,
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

fn produce_ordered_compressed_batches<S: RangeSource>(
    archive: &ArchiveReader<S>,
    plans: &[OrderedParallelBatchPlan],
    retained_buffer_bytes: usize,
    free_receiver: Receiver<Vec<u8>>,
    ready_sender: SyncSender<OrderedReadyBatch>,
) -> Result<OrderedProducerStats> {
    let mut stats = OrderedProducerStats::default();
    for plan in plans {
        let wait_started = Instant::now();
        let Ok(recycled) = free_receiver.recv() else {
            // The coordinator stopped after an earlier ordered error.
            return Ok(stats);
        };
        stats.wait_for_free_buffer_time = stats
            .wait_for_free_buffer_time
            .saturating_add(wait_started.elapsed());

        let (mut bytes, retained_buffer) =
            ordered_compressed_read_buffer(recycled, plan.compressed_len, retained_buffer_bytes);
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
            .send(OrderedReadyBatch {
                plan: *plan,
                bytes,
                retained_buffer,
            })
            .is_err()
        {
            // The coordinator selected an earlier row-order error.
            return Ok(stats);
        }
    }
    Ok(stats)
}

fn ordered_compressed_read_buffer(
    mut recycled: Vec<u8>,
    requested_bytes: usize,
    retained_buffer_bytes: usize,
) -> (Vec<u8>, Option<Vec<u8>>) {
    recycled.clear();
    if requested_bytes > retained_buffer_bytes {
        (Vec::new(), Some(recycled))
    } else {
        (recycled, None)
    }
}

fn recycle_ordered_compressed_buffer(mut ready: OrderedReadyBatch) -> Vec<u8> {
    if let Some(mut retained) = ready.retained_buffer.take() {
        retained.clear();
        retained
    } else {
        ready.bytes.clear();
        ready.bytes
    }
}

fn ordered_batch_frame(ready: &OrderedReadyBatch, row: ArchiveV2HotBlockIndexRow) -> Result<&[u8]> {
    let relative_offset = row
        .compressed_offset
        .checked_sub(ready.plan.compressed_offset)
        .ok_or_else(|| Error::InvalidIndex("parallel block frame offset underflow".into()))?;
    let relative_offset = usize::try_from(relative_offset)
        .map_err(|_| Error::Overflow("parallel block frame offset"))?;
    let frame_end = relative_offset
        .checked_add(row.compressed_len as usize)
        .ok_or(Error::Overflow("parallel block frame range"))?;
    ready
        .bytes
        .get(relative_offset..frame_end)
        .ok_or_else(|| Error::InvalidIndex("parallel block frame is outside its read batch".into()))
}

/// One retained row slot in the decompressed batch pool.
///
/// A frame larger than the total retention bound gets a temporary `Vec`; the
/// normal allocation for this row slot stays in `retained_buffer` and returns
/// after stage B. Normal frames keep their allocation across batches.
#[derive(Debug, Default)]
struct BatchBarrierDecodedBuffer {
    bytes: Vec<u8>,
    retained_buffer: Option<Vec<u8>>,
}

impl BatchBarrierDecodedBuffer {
    /// Prepare this row slot and report whether its retained allocation can
    /// hold the requested frame without growth.
    fn prepare(&mut self, requested_bytes: usize, retention_limit: usize) -> bool {
        debug_assert!(self.retained_buffer.is_none());
        debug_assert!(self.bytes.is_empty());
        if requested_bytes > retention_limit {
            self.retained_buffer = Some(std::mem::take(&mut self.bytes));
        }
        self.bytes.capacity() >= requested_bytes
    }

    fn recycle(&mut self) {
        self.bytes.clear();
        if let Some(mut retained) = self.retained_buffer.take() {
            retained.clear();
            self.bytes = retained;
        }
    }
}

fn live_batch_barrier_bytes(buffers: &[BatchBarrierDecodedBuffer]) -> Result<usize> {
    buffers.iter().try_fold(0usize, |total, buffer| {
        total.checked_add(buffer.bytes.len()).ok_or(Error::Overflow(
            "batch-barrier live decompressed byte count",
        ))
    })
}

fn prepare_batch_transaction_state_offsets(
    rows: &[ArchiveV2HotBlockIndexRow],
    offsets: &mut Vec<usize>,
    transaction_state_size: usize,
    transaction_state_budget_bytes: usize,
) -> Result<(usize, usize)> {
    let transaction_count = rows.iter().try_fold(0usize, |count, row| {
        let row_transactions = usize::try_from(row.tx_count)
            .map_err(|_| Error::Overflow("batch-barrier transaction count"))?;
        count
            .checked_add(row_transactions)
            .ok_or(Error::Overflow("batch-barrier transaction count"))
    })?;
    let transaction_state_bytes = transaction_count
        .checked_mul(transaction_state_size)
        .ok_or(Error::Overflow(
            "batch-barrier transaction-state byte count",
        ))?;
    if transaction_state_bytes > transaction_state_budget_bytes {
        return Err(Error::InvalidManifest(format!(
            "batch-barrier transaction state needs {transaction_state_bytes} bytes, exceeding its {transaction_state_budget_bytes}-byte budget",
        )));
    }

    let offset_count = rows.len().checked_add(1).ok_or(Error::Overflow(
        "batch-barrier transaction-state offset count",
    ))?;
    offsets.clear();
    offsets.try_reserve_exact(offset_count).map_err(|error| {
        Error::InvalidManifest(format!(
            "cannot reserve {offset_count} batch-barrier transaction-state offsets: {error}",
        ))
    })?;
    offsets.push(0);
    let mut prefix = 0usize;
    for row in rows {
        prefix = prefix
            .checked_add(row.tx_count as usize)
            .ok_or(Error::Overflow("batch-barrier transaction count"))?;
        offsets.push(prefix);
    }
    if prefix != transaction_count {
        return Err(Error::InvalidIndex(
            "batch-barrier transaction-state prefix total changed".into(),
        ));
    }
    Ok((transaction_count, transaction_state_bytes))
}

fn ensure_transaction_state_len(
    row: ArchiveV2HotBlockIndexRow,
    block: &BorrowedDecodedBlock<'_>,
    transaction_state_len: usize,
) -> Result<()> {
    let block_transaction_count = usize::try_from(block.tx_count())
        .map_err(|_| Error::Overflow("batch-barrier block transaction count"))?;
    if transaction_state_len != block_transaction_count {
        return Err(Error::InvalidBlock {
            slot: row.slot,
            message: format!(
                "transaction-state slice has {transaction_state_len} entries for {block_transaction_count} storage transactions",
            ),
        });
    }
    Ok(())
}

#[derive(Debug, Default)]
struct BatchBarrierTransactionStateBuffer<T> {
    states: Vec<T>,
}

impl<T: Copy + Default> BatchBarrierTransactionStateBuffer<T> {
    /// Reset this block-row slot and report whether its retained allocation
    /// can hold the requested storage transaction count without growth.
    fn prepare(&mut self, transaction_count: usize) -> Result<bool> {
        self.states.clear();
        let reused = self.states.capacity() >= transaction_count;
        if !reused {
            self.states
                .try_reserve_exact(transaction_count)
                .map_err(|error| {
                    Error::InvalidManifest(format!(
                        "cannot reserve {transaction_count} batch-barrier transaction states: {error}",
                    ))
                })?;
        }
        self.states.resize(transaction_count, T::default());
        Ok(reused)
    }
}

fn recycle_batch_barrier_transaction_state_buffers<T>(
    buffers: &mut [BatchBarrierTransactionStateBuffer<T>],
    retention_limit_bytes: usize,
) -> Result<usize> {
    let state_size = std::mem::size_of::<T>();
    let mut retained = 0usize;
    for buffer in buffers {
        buffer.states.clear();
        let capacity_bytes =
            buffer
                .states
                .capacity()
                .checked_mul(state_size)
                .ok_or(Error::Overflow(
                    "batch-barrier retained transaction-state bytes",
                ))?;
        match retained.checked_add(capacity_bytes) {
            Some(next) if next <= retention_limit_bytes => retained = next,
            _ => buffer.states = Vec::new(),
        }
    }
    Ok(retained)
}

/// Clear active buffers and keep at most `retention_limit` bytes of aggregate
/// capacity. Iteration order is stable, and no temporary sorting allocation is
/// needed on the recycling path.
fn recycle_batch_barrier_buffers(
    buffers: &mut [BatchBarrierDecodedBuffer],
    retention_limit: usize,
) -> usize {
    for buffer in &mut *buffers {
        buffer.recycle();
    }
    let mut retained = 0usize;
    for buffer in buffers {
        let capacity = buffer.bytes.capacity();
        match retained.checked_add(capacity) {
            Some(next) if next <= retention_limit => retained = next,
            _ => buffer.bytes = Vec::new(),
        }
    }
    retained
}

struct BatchBarrierWorker<T> {
    decompressor: Option<zstd::bulk::Decompressor<'static>>,
    caller: T,
}

impl<T> BatchBarrierWorker<T> {
    #[allow(clippy::too_many_arguments)]
    fn decompress_and_project<S, CoordinatorState, TransactionState, Output, Project>(
        &mut self,
        archive: &ArchiveReader<S>,
        row: ArchiveV2HotBlockIndexRow,
        compressed: &[u8],
        decompressed: &mut Vec<u8>,
        row_number: usize,
        discard_rewards: bool,
        coordinator_state: &CoordinatorState,
        transaction_state: &mut [TransactionState],
        project: &Project,
    ) -> Result<OrderedParallelProjection<Output>>
    where
        S: RangeSource,
        Project: for<'block> Fn(
            &mut T,
            &CoordinatorState,
            usize,
            BorrowedDecodedBlock<'block>,
            &mut [TransactionState],
        ) -> Result<Output>,
    {
        if self.decompressor.is_none() {
            self.decompressor =
                Some(
                    zstd::bulk::Decompressor::new().map_err(|error| Error::DecodeBlock {
                        slot: row.slot,
                        message: format!("create zstd decompressor: {error}"),
                    })?,
                );
        }
        let block = archive.decode_compressed_block_borrowed_reusing(
            row,
            compressed,
            self.decompressor
                .as_mut()
                .expect("decompressor was initialized above"),
            decompressed,
            discard_rewards,
        )?;
        ensure_transaction_state_len(row, &block, transaction_state.len())?;
        let used_owned_schema_fallback = block.uses_owned_fallback();
        let output = project(
            &mut self.caller,
            coordinator_state,
            row_number,
            block,
            transaction_state,
        )?;
        Ok(OrderedParallelProjection {
            output,
            used_owned_schema_fallback,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn project_decompressed<S, CoordinatorState, TransactionState, Output, Project>(
        &mut self,
        archive: &ArchiveReader<S>,
        row: ArchiveV2HotBlockIndexRow,
        decompressed: &[u8],
        row_number: usize,
        discard_rewards: bool,
        coordinator_state: &CoordinatorState,
        transaction_state: &[TransactionState],
        project: &Project,
    ) -> Result<OrderedParallelProjection<Output>>
    where
        S: RangeSource,
        Project: for<'block> Fn(
            &mut T,
            &CoordinatorState,
            usize,
            BorrowedDecodedBlock<'block>,
            &[TransactionState],
        ) -> Result<Output>,
    {
        let block =
            archive.decode_uncompressed_block_borrowed(row, decompressed, discard_rewards)?;
        ensure_transaction_state_len(row, &block, transaction_state.len())?;
        let used_owned_schema_fallback = block.uses_owned_fallback();
        let output = project(
            &mut self.caller,
            coordinator_state,
            row_number,
            block,
            transaction_state,
        )?;
        Ok(OrderedParallelProjection {
            output,
            used_owned_schema_fallback,
        })
    }
}

struct OrderedParallelWorker<T> {
    decompressor: Option<zstd::bulk::Decompressor<'static>>,
    decompressed: Vec<u8>,
    caller: T,
}

struct OrderedParallelProjection<T> {
    output: T,
    used_owned_schema_fallback: bool,
}

impl<T> OrderedParallelWorker<T> {
    #[allow(clippy::too_many_arguments)]
    fn decode_and_project<S, Output, Project>(
        &mut self,
        archive: &ArchiveReader<S>,
        row: ArchiveV2HotBlockIndexRow,
        compressed: &[u8],
        row_number: usize,
        discard_rewards: bool,
        retained_decompressed_bytes: usize,
        project: &Project,
    ) -> Result<OrderedParallelProjection<Output>>
    where
        S: RangeSource,
        Project: for<'block> Fn(&mut T, usize, BorrowedDecodedBlock<'block>) -> Result<Output>,
    {
        if self.decompressor.is_none() {
            self.decompressor =
                Some(
                    zstd::bulk::Decompressor::new().map_err(|error| Error::DecodeBlock {
                        slot: row.slot,
                        message: format!("create zstd decompressor: {error}"),
                    })?,
                );
        }
        if row.uncompressed_len as usize > retained_decompressed_bytes {
            // Keep the normal worker allocation intact when one admitted frame
            // is larger than its bounded retention limit.
            let mut oversized = Vec::new();
            Self::decode_and_project_in_buffer(
                archive,
                row,
                compressed,
                self.decompressor
                    .as_mut()
                    .expect("decompressor was initialized above"),
                &mut oversized,
                discard_rewards,
                &mut self.caller,
                row_number,
                project,
            )
        } else {
            let result = Self::decode_and_project_in_buffer(
                archive,
                row,
                compressed,
                self.decompressor
                    .as_mut()
                    .expect("decompressor was initialized above"),
                &mut self.decompressed,
                discard_rewards,
                &mut self.caller,
                row_number,
                project,
            );
            self.decompressed.clear();
            if self.decompressed.capacity() > retained_decompressed_bytes {
                self.decompressed.shrink_to(retained_decompressed_bytes);
            }
            result
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn decode_and_project_in_buffer<S, Output, Project>(
        archive: &ArchiveReader<S>,
        row: ArchiveV2HotBlockIndexRow,
        compressed: &[u8],
        decompressor: &mut zstd::bulk::Decompressor<'static>,
        decompressed: &mut Vec<u8>,
        discard_rewards: bool,
        caller: &mut T,
        row_number: usize,
        project: &Project,
    ) -> Result<OrderedParallelProjection<Output>>
    where
        S: RangeSource,
        Project: for<'block> Fn(&mut T, usize, BorrowedDecodedBlock<'block>) -> Result<Output>,
    {
        let block = archive.decode_compressed_block_borrowed_reusing(
            row,
            compressed,
            decompressor,
            decompressed,
            discard_rewards,
        )?;
        let used_owned_schema_fallback = block.uses_owned_fallback();
        let output = project(caller, row_number, block)?;
        Ok(OrderedParallelProjection {
            output,
            used_owned_schema_fallback,
        })
    }
}

#[derive(Default)]
struct OrderedParallelCoordinator {
    stats: OrderedParallelBlockStats,
    error: Option<Error>,
    producer_disconnected: bool,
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
}

impl<S: RangeSource> BorrowedBlockStream<'_, S> {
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
        Some(
            self.archive.decode_compressed_block_borrowed_reusing(
                row,
                compressed,
                self.decompressor
                    .as_mut()
                    .expect("decompressor was initialized above"),
                &mut self.decompressed,
                self.discard_rewards,
            ),
        )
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
    validate_generation_structure_with_metadata_admission(
        source,
        manifest,
        options,
        ArchiveV2MetadataProfileAdmission::RequireCurrentTypedErrors,
    )
}

/// Validate structural bindings with an explicit metadata authority policy.
/// This does not perform the complete semantic scan required for publication.
pub fn validate_generation_structure_with_metadata_admission<S: RangeSource>(
    source: &S,
    manifest: &GenerationManifest,
    options: &OpenOptions,
    metadata_admission: ArchiveV2MetadataProfileAdmission,
) -> Result<ValidatedGeneration> {
    let wire_profile = ArchiveV2WireProfile::for_published_manifest(manifest)?;
    let metadata_wire_profile =
        ArchiveV2MetadataWireProfile::for_manifest(manifest, metadata_admission)?;
    validate_generation_structure_with_profiles(
        source,
        manifest,
        options,
        wire_profile,
        metadata_wire_profile,
    )
}

fn validate_generation_structure_with_profiles<S: RangeSource>(
    source: &S,
    manifest: &GenerationManifest,
    options: &OpenOptions,
    wire_profile: ArchiveV2WireProfile,
    _metadata_wire_profile: ArchiveV2MetadataWireProfile,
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

    let registry_file = manifest.required_file(REGISTRY_FILE)?;
    if registry_file.size % 32 != 0 {
        return Err(Error::InvalidRegistry(format!(
            "registry.bin is {} bytes, not a multiple of 32",
            registry_file.size
        )));
    }
    let registry_entries_u64 = registry_file.size / 32;
    let registry_entries = u32::try_from(registry_entries_u64).map_err(|_| {
        Error::InvalidRegistry(format!(
            "registry has {registry_entries_u64} entries, exceeding the u32 id space"
        ))
    })?;

    let index_file = manifest.required_file(BLOCK_INDEX_FILE)?;
    let max_index_size = (ARCHIVE_V2_HOT_INDEX_HEADER_LEN as u64)
        .checked_add(
            manifest
                .slots_per_epoch
                .checked_mul(ARCHIVE_V2_HOT_INDEX_ROW_LEN as u64)
                .ok_or(Error::Overflow("maximum block index size"))?,
        )
        .ok_or(Error::Overflow("maximum block index size"))?;
    if index_file.size > max_index_size {
        return Err(Error::InvalidIndex(format!(
            "index is {} bytes, above the epoch maximum {}",
            index_file.size, max_index_size
        )));
    }
    let index_length = usize::try_from(index_file.size)
        .map_err(|_| Error::InvalidIndex("index size exceeds usize".into()))?;
    let index_bytes = source.read_range(BLOCK_INDEX_FILE, 0, index_length)?;
    let blocks_size = manifest.required_file(BLOCKS_FILE)?.size;
    let (index, total_signatures) =
        parse_and_validate_index(&index_bytes, blocks_size, manifest, options)?;

    let signatures_available = if let Some(signatures) = manifest.file(SIGNATURES_FILE) {
        let expected = total_signatures
            .checked_mul(64)
            .ok_or(Error::Overflow("signature sidecar size"))?;
        if signatures.size != expected {
            return Err(Error::InvalidIndex(format!(
                "signatures.bin is {} bytes, expected {} for {} signatures",
                signatures.size, expected, total_signatures
            )));
        }
        true
    } else {
        false
    };

    let (metadata_footer, genesis) = validate_metadata(source, manifest, &index, options)?;
    let genesis_bin = validate_genesis_bin(source, manifest, genesis.as_ref())?;
    let binding = GenerationBinding {
        generation_digest: decode_sha256(&manifest.generation_digest)
            .map_err(Error::InvalidManifest)?,
        registry_sha256: decode_sha256(&registry_file.sha256).map_err(Error::InvalidManifest)?,
        wire_profile,
    };
    Ok(ValidatedGeneration {
        index,
        genesis,
        genesis_bin,
        metadata_footer,
        binding,
        registry_entries,
        total_signatures,
        signatures_available,
        wire_profile,
    })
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
    if options.io_chunk_size > MAX_IO_CHUNK_SIZE
        || options.max_block_bytes > DEFAULT_MAX_BLOCK_BYTES
        || options.max_compressed_frame_bytes > DEFAULT_MAX_COMPRESSED_FRAME_BYTES
        || options.max_meta_frame_bytes > DEFAULT_MAX_META_FRAME_BYTES
    {
        return Err(Error::InvalidManifest(
            "reader size limits exceed the library hard maximum".into(),
        ));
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
                        | REGISTRY_INDEX_FILE
                        | GENESIS_BIN_FILE
                        | PRE_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_FILE
                        | POST_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_FILE
                        | CURRENT_TYPED_ERRORS_MARKER_FILE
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
    manifest: &GenerationManifest,
    inline: Option<&WincodeArchiveV2Genesis>,
) -> Result<Option<Vec<u8>>> {
    let Some(file) = manifest.file(GENESIS_BIN_FILE) else {
        return Ok(None);
    };
    if manifest.epoch != 0 {
        return Err(Error::InvalidMetadata(format!(
            "{GENESIS_BIN_FILE} is only valid for epoch 0"
        )));
    }
    let inline = inline.ok_or_else(|| {
        Error::InvalidMetadata(format!(
            "{GENESIS_BIN_FILE} is published without inline genesis metadata"
        ))
    })?;
    let length = usize::try_from(file.size)
        .map_err(|_| Error::InvalidMetadata("genesis.bin size exceeds usize".into()))?;
    if length > MAX_GENESIS_BIN_BYTES {
        return Err(Error::InvalidMetadata(format!(
            "{GENESIS_BIN_FILE} is {length} bytes, above the {MAX_GENESIS_BIN_BYTES} byte limit"
        )));
    }
    if file.size != inline.genesis_bin_len {
        return Err(Error::InvalidMetadata(format!(
            "{GENESIS_BIN_FILE} is {} bytes, inline genesis reports {}",
            file.size, inline.genesis_bin_len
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

fn parse_and_validate_index(
    bytes: &[u8],
    blocks_size: u64,
    manifest: &GenerationManifest,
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
    if row_count > manifest.slots_per_epoch {
        return Err(Error::InvalidIndex(format!(
            "index has {row_count} rows for {} epoch slots",
            manifest.slots_per_epoch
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
        if row.slot < manifest.epoch_start_slot() || row.slot > manifest.epoch_end_slot() {
            return Err(Error::InvalidIndex(format!(
                "slot {} is outside epoch {} range {}..={}",
                row.slot,
                manifest.epoch,
                manifest.epoch_start_slot(),
                manifest.epoch_end_slot()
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
    manifest: &GenerationManifest,
    index: &ArchiveV2HotBlockIndex,
    options: &OpenOptions,
) -> Result<(WincodeArchiveV2Footer, Option<WincodeArchiveV2Genesis>)> {
    let meta = manifest.required_file(META_FILE)?;
    let mut reader = RangeSourceReader::new(source, META_FILE, meta.size, options.io_chunk_size);
    let mut position = 0usize;
    let mut saw_genesis = false;
    let mut genesis = None;
    let mut footer = None;
    while let Some(mut frame) = read_frame(&mut reader, options.max_meta_frame_bytes)? {
        let record = decode_hot_metadata_record(&mut frame, manifest.epoch, position)?;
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
                if saw_genesis || manifest.epoch != 0 {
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

    wincode::config::deserialize_exact(
        frame,
        bounded_historical_source_wincode_leb128_config::<
            ARCHIVE_V2_DECODE_PREALLOCATION_LIMIT_BYTES,
        >(),
    )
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
    if shift > 7 && byte & 0x7f == 0 {
        return Err(Error::InvalidMetadata(
            "metadata frame length uses a non-minimal varint".into(),
        ));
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
fn validate_decoded_block_parts<I>(
    index: &ArchiveV2HotBlockIndexRow,
    header: &ArchiveV2HotBlockHeader,
    tx_count: u32,
    tx_rows_len: usize,
    tx_rows: I,
    message_bytes: &[u8],
    metadata_bytes: &[u8],
) -> Result<()>
where
    I: ExactSizeIterator<Item = ArchiveV2HotTxRow> + Clone,
{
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
    // Current producers normally write canonical rows directly. Keep that hot
    // path identical to the original one-comparison-per-row validator. A rare
    // non-canonical block gets a separate exact-permutation pass below.
    let permutation_rows = tx_rows.clone();
    let mut tx_indexes_are_canonical = true;
    for (number, row) in tx_rows.enumerate() {
        if row.tx_index != number as u32 {
            tx_indexes_are_canonical = false;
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
    if !tx_indexes_are_canonical {
        let mut seen = vec![0u64; tx_rows_len.div_ceil(u64::BITS as usize)];
        for (number, row) in permutation_rows.enumerate() {
            let tx_index = row.tx_index as usize;
            if tx_index >= tx_rows_len {
                return Err(fail(format!(
                    "transaction row {number} has tx_index {}, outside 0..{tx_rows_len}",
                    row.tx_index,
                )));
            }
            if !mark_transaction_index_seen(&mut seen, tx_index) {
                return Err(fail(format!(
                    "transaction row {number} repeats tx_index {}",
                    row.tx_index,
                )));
            }
        }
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

#[inline]
fn mark_transaction_index_seen(seen: &mut [u64], tx_index: usize) -> bool {
    let word = tx_index / u64::BITS as usize;
    let bit = 1u64 << (tx_index % u64::BITS as usize);
    let was_new = seen[word] & bit == 0;
    seen[word] |= bit;
    was_new
}

struct TransactionScanContext<'a> {
    filter: &'a CompiledPubkeyFilter,
    registry_entries: u32,
    message_projector: ArchiveV2MessageProjector,
    metadata_wire_profile: ArchiveV2MetadataWireProfile,
}

fn scan_transaction(
    slot: u64,
    row: ArchiveV2HotTxRow,
    block: &ArchiveV2HotBlockBlob,
    signatures: SignatureReference,
    context: &TransactionScanContext<'_>,
) -> Result<ScannedTransaction> {
    if row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK != 0 {
        return Ok(ScannedTransaction {
            slot,
            tx_index: row.tx_index,
            row,
            outcome: TransactionMatch::Indeterminate(IndeterminateReason::RawTransactionFallback),
            message: None,
            metadata: metadata_state(block, &row, slot, false, context.metadata_wire_profile)?,
            signatures,
        });
    }
    let message_bytes = checked_region(
        &block.message_bytes,
        row.message_offset,
        row.message_len,
        "message",
        row.tx_index,
        slot,
    )?;
    let message = context
        .message_projector
        .decode_owned_message(message_bytes)
        .map_err(|error| Error::InvalidBlock {
            slot,
            message: format!("decode message for tx {}: {error}", row.tx_index),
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
        // V1 appends a transaction config field; account_keys carries the same
        // meaning, and this path only reads the static key prefix.
        ArchiveV2HotMessagePayload::V1(message) => message.account_keys.as_slice(),
    };
    let static_result = evaluate_keys(static_keys, context.filter, context.registry_entries);
    let needs_loaded = is_v0 && row.flags & ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES != 0;
    let read_metadata = static_result.matched || needs_loaded;
    let metadata = metadata_state(
        block,
        &row,
        slot,
        read_metadata,
        context.metadata_wire_profile,
    )?;

    let mut loaded_result = KeyEvaluation::default();
    let loaded_unavailable = if needs_loaded {
        match &metadata {
            MetadataState::Decoded(metadata) => {
                loaded_result = evaluate_keys(
                    metadata
                        .loaded_writable_addresses
                        .iter()
                        .chain(&metadata.loaded_readonly_addresses),
                    context.filter,
                    context.registry_entries,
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

fn metadata_state(
    block: &ArchiveV2HotBlockBlob,
    row: &ArchiveV2HotTxRow,
    slot: u64,
    read: bool,
    metadata_wire_profile: ArchiveV2MetadataWireProfile,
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
        &block.metadata_bytes,
        row.metadata_offset,
        row.metadata_len,
        "metadata",
        row.tx_index,
        slot,
    )?;
    let metadata = match metadata_wire_profile {
        ArchiveV2MetadataWireProfile::UnmarkedHistoricalCompatibility
            if bytes.first() != Some(&0) =>
        {
            decode_archive_v2_historical_source_metadata_owned(bytes)
                .map_err(|error| Error::InvalidBlock {
                    slot,
                    message: format!("select metadata schema for tx {}: {error}", row.tx_index),
                })?
                .0
        }
        _ => wincode::config::deserialize_exact(
            bytes,
            bounded_historical_source_wincode_leb128_config::<
                ARCHIVE_V2_DECODE_PREALLOCATION_LIMIT_BYTES,
            >(),
        )
        .map_err(|error| Error::InvalidBlock {
            slot,
            message: format!("decode metadata for tx {}: {error}", row.tx_index),
        })?,
    };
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
