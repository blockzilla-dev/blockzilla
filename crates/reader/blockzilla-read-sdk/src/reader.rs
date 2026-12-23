use std::{
    collections::{BTreeSet, HashMap, HashSet},
    io::Read,
    ops::Range,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread,
    time::{Duration, Instant},
};

use blockzilla_archive_v2::{
    ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE, ARCHIVE_V2_DECODE_PREALLOCATION_LIMIT_BYTES,
    ARCHIVE_V2_HOT_INDEX_FLAG_DICTIONARY, ARCHIVE_V2_HOT_INDEX_FLAG_RAW_BLOCKS,
    ARCHIVE_V2_HOT_INDEX_HEADER_LEN, ARCHIVE_V2_HOT_INDEX_MAGIC, ARCHIVE_V2_HOT_INDEX_ROW_LEN,
    ARCHIVE_V2_HOT_INDEX_VERSION, ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES,
    ARCHIVE_V2_TX_FLAG_HAS_METADATA, ARCHIVE_V2_TX_FLAG_MESSAGE_V0,
    ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK, ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK,
    ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE, ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN,
    ARCHIVE_V3_DEFINITIVE_SERVING_NON_BLOCK_REQUIRED_FILES, ARCHIVE_V3_FRAME0_VERSION_V5,
    ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD, ARCHIVE_V3_HOT_INDEX_KNOWN_FLAGS,
    ARCHIVE_V3_HOT_INDEX_VERSION, ARCHIVE_V3_KNOWN_TX_FLAGS, ARCHIVE_V3_REGISTRY_ORDER_FIRST_SEEN,
    ARCHIVE_V3_REPLAY_PROVENANCE_TX_FLAGS, ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN,
    ARCHIVE_V3_SLOT_OFFSETS_MAX_SHARDS, ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN_V4, ArchiveV2HotBlockBlob,
    ArchiveV2HotBlockHeader, ArchiveV2HotBlockIndex, ArchiveV2HotBlockIndexRow,
    ArchiveV2HotMessagePayload, ArchiveV2HotMetaRecord, ArchiveV2HotTxRow, ArchiveV2HotTxRowIter,
    ArchiveV3Frame0Header, ArchiveV3Frame0V6, ArchiveV3SlotOffsetsEntry,
    ArchiveV3SlotOffsetsHeader, BorrowedArchiveV2HotBlockBlob,
    BorrowedArchiveV2HotBlockBlobWithoutRewards, FRAME0_SIDECAR_DATA, FRAME0_SIDECAR_V3_HEADER_LEN,
    V3DecodeScratch, V3Frame0BlockFilter, V3KeySource, V6BlockContext, V6ConsensusMeta,
    V6DecodeScratch, V6F1aScanScratch, WINCODE_ARCHIVE_V2_FLAG_ALL_PUBKEY_REF_COUNTS,
    WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY, WINCODE_ARCHIVE_V2_FLAG_LEB128,
    WINCODE_ARCHIVE_V2_FLAG_NO_REGISTRY, WINCODE_ARCHIVE_V2_HOT_BLOCK_VERSION,
    WINCODE_ARCHIVE_V3_FLAG_COMPACT_HOT_PAYLOAD,
    WINCODE_ARCHIVE_V3_FLAG_HAS_REPLAY_BACKFILLED_METADATA, WINCODE_ARCHIVE_V3_HOT_BLOCK_VERSION,
    WINCODE_ARCHIVE_V3_KNOWN_META_FLAGS, WincodeArchiveV2Footer, WincodeArchiveV2Genesis,
    archive_v3_blocks_file_name, archive_v3_blocks_shard_file_name,
    decode_archive_v2_historical_source_metadata_owned, decode_frame0_v3_header,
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
    frame0_v3_expected_file_len, interleave_sigs_by_vote_bitmap, is_frame0_v3, is_v3_frame0_v5,
    is_valid_archive_v3_zstd_level, parse_slot_offsets_v3_file, slot_offsets_v3_shard_lengths,
    split_v6_frame_c_compressed, v3_frame0_matches_filter_raw_for_slot_with_scratch,
    v6_frame0_matches_filter_raw,
};
use blockzilla_compact::CompactMetaV1;
use blockzilla_primitives::{
    CompactPubkey, VOTE_PROGRAM_ID, bounded_historical_source_wincode_leb128_config,
};
use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::{
    ArchiveV2MessageProjector, ArchiveV2MetadataProfileAdmission,
    ArchiveV2MetadataProjectionLimits, ArchiveV2MetadataWireProfile, ArchiveV2WireProfile,
    CURRENT_TYPED_ERRORS_MARKER_FILE, Error, POST_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_FILE,
    PRE_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_FILE, ProjectedArchiveV2MetadataPrefix, Result,
    manifest::{
        BLOCK_INDEX_FILE, BLOCKS_FILE, DEFINITIVE_V3_GENERATION_MANIFEST_FILE,
        GENERATION_MANIFEST_FILE, GENESIS_BIN_FILE, GenerationManifest, META_FILE, REGISTRY_FILE,
        REGISTRY_INDEX_FILE, REQUIRED_GENERATION_FILES, SIGNATURES_FILE, V3_BLOCKS_FILE,
        V3_SLOT_OFFSETS_FILE, decode_sha256, hex_lower,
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
const V6_PACKED_SIG_ORDINAL_BIT: u64 = 1u64 << 63;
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

/// Selective V3 frame-decoding mode for [`ArchiveReader::read_block_frames`].
///
/// On Definitive V3 (`BZSLOF3!`), `slot_offsets.bin` stores exact `f0_len..f3_len` per block so
/// callers only download and decompress the frames they actually need (and never download trailing
/// uncompressed `raw_sigs`). Legacy V2 blocks fall back transparently to full block decoding.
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
    static TLS_DECODE_STATE: std::cell::RefCell<TlsDecodeState> =
        std::cell::RefCell::new(TlsDecodeState::new());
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

    /// Build a zero-false-negative V3 Frame 0 block-level prefilter from this compiled pubkey set.
    /// When `is_definitive_v3` is `true` (registry-only Frame 0 v4) and zero requested keys exist in
    /// the epoch registry, sets `impossible = true` so callers skip 100% of blocks in 0 I/O.
    pub fn to_v3_frame0_filter(&self, is_definitive_v3: bool) -> V3Frame0BlockFilter {
        if is_definitive_v3 && self.registry_ids.is_empty() && !self.raw_pubkeys.is_empty() {
            return V3Frame0BlockFilter {
                impossible: true,
                ..V3Frame0BlockFilter::default()
            };
        }
        V3Frame0BlockFilter::for_pubkeys(
            self.registry_ids.iter().copied(),
            if is_definitive_v3 {
                Vec::new()
            } else {
                self.raw_pubkeys.iter().copied().collect()
            },
        )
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
        validate_decoded_block(&self.index_row, &self.block, false, 0)?;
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
    CompactV3(ArchiveV2HotBlockBlob),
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
    pub canonical_v3: bool,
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
    pub wire_profile: ArchiveV2WireProfile,
}

#[derive(Debug)]
pub struct ArchiveReader<S> {
    source: S,
    manifest: GenerationManifest,
    canonical_v3: bool,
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
    wire_profile: ArchiveV2WireProfile,
    metadata_wire_profile: ArchiveV2MetadataWireProfile,
    options: OpenOptions,
    reader_id: u64,
    #[cfg(not(target_arch = "wasm32"))]
    cached_mphf_index: OnceLock<blockzilla_registry::CompactMphfIndex>,
    cached_registry_prefix: OnceLock<Arc<[u8]>>,
    #[cfg(not(target_arch = "wasm32"))]
    cached_registry_mmap: OnceLock<memmap2::Mmap>,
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
            canonical_v3: validated.canonical_v3,
            meta_flags: validated.meta_flags,
            index: validated.index,
            slot_offsets_v3: validated.slot_offsets_v3,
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
            #[cfg(not(target_arch = "wasm32"))]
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
        let metadata_profile = if source.size(V3_SLOT_OFFSETS_FILE)?.is_some() {
            ArchiveV2MetadataWireProfile::CurrentTypedErrorsV1
        } else {
            ArchiveV2MetadataWireProfile::UnmarkedHistoricalCompatibility
        };
        Self::open_trusted_with_metadata_profile(source, identity, metadata_profile, options)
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
        let metadata_profile = if source.size(V3_SLOT_OFFSETS_FILE)?.is_some() {
            ArchiveV2MetadataWireProfile::CurrentTypedErrorsV1
        } else {
            ArchiveV2MetadataWireProfile::UnmarkedHistoricalCompatibility
        };
        Self::open_trusted_with_additional_files_and_metadata_profile(
            source,
            identity,
            required_additional_files,
            optional_additional_files,
            metadata_profile,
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

        let is_definitive_v3 = source.size(V3_SLOT_OFFSETS_FILE)?.is_some();
        let mut required: BTreeSet<String> = if is_definitive_v3 {
            ARCHIVE_V3_DEFINITIVE_SERVING_NON_BLOCK_REQUIRED_FILES
                .into_iter()
                .map(str::to_owned)
                .collect()
        } else {
            REQUIRED_GENERATION_FILES
                .into_iter()
                .map(str::to_owned)
                .collect()
        };
        let mut optional: BTreeSet<String> = if is_definitive_v3 {
            BTreeSet::from([ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE.to_owned()])
        } else {
            BTreeSet::from([SIGNATURES_FILE.to_owned()])
        };
        let mut definitive_v3_header = None;
        if is_definitive_v3 {
            let mut hdr_buf = Vec::with_capacity(ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN);
            source.read_range_into(
                V3_SLOT_OFFSETS_FILE,
                0,
                ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN,
                &mut hdr_buf,
            )?;
            let so_hdr = blockzilla_archive_v2::decode_slot_offsets_v3_header(&hdr_buf)
                .map_err(Error::InvalidIndex)?;
            if so_hdr.sharded_blocks() {
                for sid in 0..so_hdr.shard_count {
                    required.insert(archive_v3_blocks_shard_file_name(sid));
                }
            } else {
                required.insert(V3_BLOCKS_FILE.to_owned());
            }
            definitive_v3_header = Some(so_hdr);
        }
        if identity.epoch == 0 {
            optional.insert(GENESIS_BIN_FILE.to_owned());
        }
        for &name in required_additional_files {
            crate::manifest::validate_object_name(name)
                .map_err(|message| Error::InvalidManifest(message.to_owned()))?;
            required.insert(name.to_owned());
        }
        for &name in optional_additional_files {
            crate::manifest::validate_object_name(name)
                .map_err(|message| Error::InvalidManifest(message.to_owned()))?;
            optional.insert(name.to_owned());
        }
        if required.iter().chain(&optional).any(|name| {
            crate::metadata_wire_profile::is_metadata_schema_marker_name(name)
                || name == PRE_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_FILE
                || name == POST_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_FILE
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
                .size(&name)?
                .ok_or_else(|| Error::MissingFile(name.clone()))?;
            files.push((name, size));
        }
        for name in optional {
            if let Some(size) = source.size(&name)? {
                files.push((name, size));
            }
        }

        let wire_profile = identity.wire_profile;
        let manifest = crate::manifest::synthesize_trusted_manifest(
            identity,
            metadata_wire_profile,
            definitive_v3_header.as_ref(),
            files,
        )?;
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
            canonical_v3: validated.canonical_v3,
            meta_flags: validated.meta_flags,
            index: validated.index,
            slot_offsets_v3: validated.slot_offsets_v3,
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
            #[cfg(not(target_arch = "wasm32"))]
            cached_mphf_index: OnceLock::new(),
            cached_registry_prefix: OnceLock::new(),
            #[cfg(not(target_arch = "wasm32"))]
            cached_registry_mmap: OnceLock::new(),
        })
    }

    pub fn source(&self) -> &S {
        &self.source
    }

    pub fn manifest(&self) -> &GenerationManifest {
        &self.manifest
    }

    pub const fn is_canonical_v3(&self) -> bool {
        self.canonical_v3
    }

    pub const fn is_definitive_v3(&self) -> bool {
        self.slot_offsets_v3.is_some()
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

    pub const fn is_compact_hot_payload(&self) -> bool {
        (self.index.flags & ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD) != 0
    }

    pub const fn is_first_seen_registry(&self) -> bool {
        (self.meta_flags & WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY) != 0
    }

    pub fn is_v6_definitive(&self) -> bool {
        self.slot_offsets_v3
            .as_ref()
            .is_some_and(|idx| idx.header.is_v4())
    }

    /// Read and decode ONLY Frame 0 (`BZV3 v6`) of a `BZSLOF3! v4` block (~2–3 KB).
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
        let f0 = TLS_DECODE_STATE.with(|cell| {
            let mut state = cell.borrow_mut();
            let TlsDecodeState {
                decompressor,
                compressed_buf,
                f0_buf,
                ..
            } = &mut *state;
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

    /// Read and decode ONLY Frame 0 of a 4-frame Canonical V3 (`COMPACT_HOT_PAYLOAD`) block
    /// without decompressing Frames 1, 2, or 3 (~3 KB, ~0.04 ms).
    /// Returns `Ok(None)` for V2, legacy single-frame V3, or `BZV3 v6` archives.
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
            let f0 = TLS_DECODE_STATE.with(|cell| {
                let mut state = cell.borrow_mut();
                let TlsDecodeState {
                    decompressor,
                    compressed_buf,
                    f0_buf,
                    ..
                } = &mut *state;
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
        let f0 = TLS_DECODE_STATE.with(|cell| {
            let mut state = cell.borrow_mut();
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

    pub const fn has_replay_backfilled_metadata(&self) -> bool {
        (self.meta_flags & WINCODE_ARCHIVE_V3_FLAG_HAS_REPLAY_BACKFILLED_METADATA) != 0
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

    /// Compile an include-any pubkey filter, using O(1) `registry.mphf` when present and verified
    /// against `registry.bin`, falling back cleanly to a single linear scan of `registry.bin`.
    pub fn compile_pubkey_filter(
        &self,
        pubkeys: impl IntoIterator<Item = [u8; 32]>,
    ) -> Result<CompiledPubkeyFilter> {
        let raw_pubkeys: HashSet<[u8; 32]> = pubkeys.into_iter().collect();
        let mut registry_ids = HashSet::with_capacity(raw_pubkeys.len());
        let mut resolved_pubkeys = HashSet::with_capacity(raw_pubkeys.len());
        let mut resolved_ids = HashMap::with_capacity(raw_pubkeys.len());
        #[cfg(not(target_arch = "wasm32"))]
        if !raw_pubkeys.is_empty()
            && self.registry_entries != 0
            && raw_pubkeys.len() <= 4096
            && let Some(mphf_resolved) = self.try_resolve_pubkeys_via_mphf(&raw_pubkeys)?
        {
            for (&key, &id) in &mphf_resolved {
                registry_ids.insert(id);
                resolved_ids.insert(key, id);
            }
            return Ok(CompiledPubkeyFilter {
                binding: self.binding,
                registry_ids,
                raw_pubkeys,
                resolved_ids,
                reader_id: self.reader_id,
            });
        }
        if !raw_pubkeys.is_empty() && self.registry_entries != 0 {
            let mut offset = 0u64;
            let mut bytes = Vec::new();
            let registry_size = self.manifest.required_file(REGISTRY_FILE)?.size;
            let chunk_size = (self.options.io_chunk_size / 32).max(1) * 32;
            let single_target: Option<[u8; 32]> = (raw_pubkeys.len() == 1)
                .then(|| *raw_pubkeys.iter().next().expect("checked len == 1"));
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
                for (position, key) in bytes.as_chunks::<32>().0.iter().enumerate() {
                    let hit = match single_target {
                        Some(target) => *key == target,
                        None => raw_pubkeys.contains(key),
                    };
                    if hit {
                        if !resolved_pubkeys.insert(*key) {
                            return Err(Error::InvalidRegistry(
                                "a requested pubkey occurs more than once in registry.bin".into(),
                            ));
                        }
                        let zero_based = offset / 32 + position as u64;
                        let id = u32::try_from(zero_based + 1)
                            .map_err(|_| Error::InvalidRegistry("registry id overflow".into()))?;
                        registry_ids.insert(id);
                        resolved_ids.insert(*key, id);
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

    #[cfg(not(target_arch = "wasm32"))]
    fn try_resolve_pubkeys_via_mphf(
        &self,
        raw_pubkeys: &HashSet<[u8; 32]>,
    ) -> Result<Option<HashMap<[u8; 32], u32>>> {
        struct MphfSourceAdapter<'a, S> {
            source: &'a S,
            len: u64,
        }
        impl<S: RangeSource> blockzilla_registry::KeyIndexRangeSource for MphfSourceAdapter<'_, S> {
            fn object_len(&self) -> blockzilla_registry::KeyIndexResult<u64> {
                Ok(self.len)
            }
            fn read_exact_range(
                &self,
                offset: u64,
                length: usize,
            ) -> blockzilla_registry::KeyIndexResult<Vec<u8>> {
                self.source
                    .read_range(REGISTRY_INDEX_FILE, offset, length)
                    .map_err(|e| std::io::Error::other(e.to_string()).into())
            }
            fn read_exact_range_into(
                &self,
                offset: u64,
                dst: &mut [u8],
            ) -> blockzilla_registry::KeyIndexResult<()> {
                let bytes = self
                    .source
                    .read_range(REGISTRY_INDEX_FILE, offset, dst.len())
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
                if bytes.len() != dst.len() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "short MPHF read",
                    )
                    .into());
                }
                dst.copy_from_slice(&bytes);
                Ok(())
            }
        }
        let Some(mphf_len) = self.source.size(REGISTRY_INDEX_FILE).ok().flatten() else {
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
        let mut verify_buf = Vec::with_capacity(32);
        for &key in raw_pubkeys {
            let Ok(maybe_id) = mphf.lookup(&adapter, &key) else {
                return Ok(None);
            };
            if let Some(id) = maybe_id {
                let offset = u64::from(id - 1)
                    .checked_mul(32)
                    .ok_or(Error::Overflow("registry pubkey offset"))?;
                self.source
                    .read_range_into(REGISTRY_FILE, offset, 32, &mut verify_buf)?;
                if verify_buf.as_slice() != key {
                    if mphf.is_compact_v3() {
                        continue;
                    }
                    return Ok(None);
                }
                resolved_ids.insert(key, id);
            }
        }
        Ok(Some(resolved_ids))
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
        let mut out = Vec::with_capacity(ids.len());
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

    #[cfg(not(target_arch = "wasm32"))]
    fn get_or_init_registry_mmap(&self) -> Option<&memmap2::Mmap> {
        // `N15`: never cache transient I/O/mmap errors for the lifetime of the reader, and only
        // map pinned immutable local descriptors (`pinned_file_clone`). Lock-free `OnceLock`
        // avoids 64-thread mutex contention on every block decode.
        if let Some(existing) = self.cached_registry_mmap.get() {
            return Some(existing);
        }
        let expected_bytes = (self.registry_entries as usize).checked_mul(32)?;
        if expected_bytes == 0 {
            return None;
        }
        let file = self.source.pinned_file_clone(REGISTRY_FILE).ok()??;
        let meta_len = file.metadata().ok()?.len();
        if meta_len < expected_bytes as u64 {
            return None;
        }
        // SAFETY: `REGISTRY_FILE` is an immutable pinned generation file validated to be
        // at least `expected_bytes` long; read-only mapping is safe for the reader lifetime.
        let mmap = unsafe {
            memmap2::MmapOptions::new()
                .len(expected_bytes)
                .map(&file)
                .ok()?
        };
        #[cfg(unix)]
        let _ = mmap.advise(memmap2::Advice::Random);
        let _ = self.cached_registry_mmap.set(mmap);
        self.cached_registry_mmap.get()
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
            if let Some(mmap) = self.get_or_init_registry_mmap() {
                return decode_v3_frames_to_hot_block_with_keys_and_scratch(
                    f0_header,
                    f1_buf,
                    f2_slice,
                    f3_slice,
                    Some(V3KeySource::PostRemapRegistry(&mmap[..])),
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
            if let Some(mmap) = self.get_or_init_registry_mmap() {
                return decode_v3_concat_uncompressed_with_keys_and_scratch(
                    bytes,
                    ctx,
                    include_state,
                    include_trace,
                    Some(V3KeySource::PostRemapRegistry(&mmap[..])),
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
            v3_scratch: V3DecodeScratch::default(),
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
            self.slot_offsets_v3.as_ref(),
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
                    v3_scratch: V3DecodeScratch::default(),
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
            self.slot_offsets_v3.as_ref(),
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
                    v3_scratch: V3DecodeScratch::default(),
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
                let v3_batch_rows_storage: Vec<ArchiveV2HotBlockIndexRow>;
                let batch_rows_for_state: &[ArchiveV2HotBlockIndexRow] = if let Some(slot_index) =
                    &self.slot_offsets_v3
                {
                    // `I9`: Definitive V3 rows carry `tx_count == 0`; read exact `tx_count`
                    // directly from Frame 0 inside `ready.bytes` (zero extra I/O!).
                    let mut decomp_f0 = zstd::bulk::Decompressor::new().map_err(|e| {
                        Error::InvalidIndex(format!("init zstd decompressor for V3 batch: {e}"))
                    })?;
                    let mut f0_raw_buf = Vec::with_capacity(64 * 1024);
                    let mut resolved_rows = Vec::with_capacity(batch_block_count);
                    let mut f0_err = None;
                    for (rel_idx, &row_orig) in self.index.rows
                        [expected.row_start..expected.row_end]
                        .iter()
                        .enumerate()
                    {
                        let row_num = expected.row_start + rel_idx;
                        let mut row_with_tx = row_orig;
                        match (|| -> Result<u32> {
                            let frame = ordered_batch_frame(&ready, row_orig)?;
                            let entry = &slot_index.entries[row_num];
                            let f0_len = entry.row.f0_len as usize;
                            let f0_z = frame.get(..f0_len).ok_or_else(|| Error::InvalidBlock {
                                slot: row_orig.slot,
                                message: "truncated V3 Frame 0 in batch".into(),
                            })?;
                            let f0_cap = zstd::zstd_safe::get_frame_content_size(f0_z)
                                .ok()
                                .flatten()
                                .map(|n| n as usize)
                                .unwrap_or(16 << 20);
                            f0_raw_buf.clear();
                            if f0_raw_buf.capacity() < f0_cap {
                                f0_raw_buf.reserve(f0_cap - f0_raw_buf.capacity());
                            }
                            decomp_f0
                                .decompress_to_buffer(f0_z, &mut f0_raw_buf)
                                .map_err(|e| Error::DecodeBlock {
                                    slot: row_orig.slot,
                                    message: format!("decompress V3 Frame 0: {e}"),
                                })?;
                            let (tx_count, _) =
                                blockzilla_archive_v2::decode_v3_frame0_v4_sig_counts_for_slot(
                                    &f0_raw_buf,
                                    Some(row_orig.slot),
                                )
                                .map_err(|message| {
                                    Error::DecodeBlock {
                                        slot: row_orig.slot,
                                        message,
                                    }
                                })?;
                            Ok(tx_count)
                        })() {
                            Ok(tx_count) => {
                                row_with_tx.tx_count = tx_count;
                                resolved_rows.push(row_with_tx);
                            }
                            Err(err) => {
                                f0_err = Some(err);
                                break;
                            }
                        }
                    }
                    if let Some(err) = f0_err {
                        let _ = free_sender.send(recycle_ordered_compressed_buffer(ready));
                        first_error = Some(err);
                        break;
                    }
                    v3_batch_rows_storage = resolved_rows;
                    &v3_batch_rows_storage
                } else {
                    &self.index.rows[expected.row_start..expected.row_end]
                };
                let (transaction_state_count, transaction_state_bytes) =
                    match prepare_batch_transaction_state_offsets(
                        batch_rows_for_state,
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
                if !self.is_definitive_v3() && live_bytes != declared_live_bytes {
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

    fn resolve_v6_frame0_tx_pubkeys(
        &self,
        f0: &ArchiveV3Frame0V6,
        include_votes: bool,
    ) -> Result<Vec<[u8; 32]>> {
        const HOT_PREFIX_KEYS: usize = 65_536;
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

    fn resolve_v6_vote_program_epoch_id(&self, program_ids: &[u32]) -> Result<Option<u32>> {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(mmap) = self.get_or_init_registry_mmap() {
            for &pid in program_ids {
                if pid > 0 && pid <= self.registry_entries {
                    let off = ((pid - 1) as usize) * 32;
                    if mmap.get(off..off + 32) == Some(VOTE_PROGRAM_ID.as_slice()) {
                        return Ok(Some(pid));
                    }
                }
            }
            return Ok(None);
        }
        for &pid in program_ids {
            if pid > 0 && pid <= self.registry_entries {
                let off = u64::from(pid - 1)
                    .checked_mul(32)
                    .ok_or(Error::Overflow("v6 vote program lookup offset"))?;
                let bytes = self.source.read_range(REGISTRY_FILE, off, 32)?;
                if bytes.as_slice() == VOTE_PROGRAM_ID {
                    return Ok(Some(pid));
                }
            }
        }
        Ok(None)
    }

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

        TLS_DECODE_STATE.with(|cell| -> Result<(ArchiveV2HotBlockBlob, u32, usize)> {
            let mut state = cell.borrow_mut();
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
                let (c_zstd, vsigs) =
                    split_v6_frame_c_compressed(c_raw, f0_v6.vote_sig_total()).map_err(
                        |message| Error::DecodeBlock {
                            slot: entry.slot,
                            message,
                        },
                    )?;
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
                let mmap_reg = self.get_or_init_registry_mmap();
                #[cfg(target_arch = "wasm32")]
                let mmap_reg: Option<&[u8]> = None;

                if let Some(mmap) = mmap_reg {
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
                        Some(V3KeySource::PostRemapRegistry(&mmap[..])),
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
                validate_decoded_block(&row, &block, self.canonical_v3, self.meta_flags)?;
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
            let (block, total_unc) =
                TLS_DECODE_STATE.with(|cell| -> Result<(ArchiveV2HotBlockBlob, usize)> {
                    let mut state = cell.borrow_mut();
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
                        f0_header.is_v5().then_some(f0_header.frame1a_compressed_len),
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
                })?;
            row.tx_count = block.tx_count;
            row.uncompressed_len = u32::try_from(total_unc)
                .map_err(|_| Error::Overflow("Definitive V3 uncompressed_len"))?;
            validate_decoded_block(&row, &block, self.canonical_v3, self.meta_flags)?;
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

    /// Read a block WITHOUT consensus vote transactions (`votes=false`), downloading **0 bytes**
    /// of Frame `C` on `BZSLOF3! v4` blocks with a Vote Lane.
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
        validate_decoded_block(&row, &block, self.canonical_v3, self.meta_flags)?;
        Ok(DecodedBlock {
            index_row: row,
            block,
        })
    }

    /// Standalone `mode=consensus` reader on `BZSLOF3! v4` (`BZV3 v6`).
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
                    message: "missing BZV3 v6 Frame 0".into(),
                })?;
            (f0.vote_sig_total() as usize) * 64
        } else {
            0
        };
        let c_zstd_len = (c_len as usize)
            .checked_sub(vote_sig_bytes)
            .ok_or_else(|| Error::InvalidBlock {
                slot: entry.slot,
                message: "BZV3 v6 c_len < vote_sig_bytes".into(),
            })?;
        let meta = TLS_DECODE_STATE.with(|cell| -> Result<V6ConsensusMeta> {
            let mut state = cell.borrow_mut();
            let TlsDecodeState {
                decompressor,
                compressed_buf,
                fc_buf,
                ..
            } = &mut *state;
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

    /// Two-stage `BZV3 v6` account filter (`F0` -> `F1a` SoA + optional `C_zstd`).
    pub fn find_v6_block_matching_txs(
        &self,
        row_number: usize,
        account_ids: &[u32],
        include_votes: bool,
        exclude_failed: bool,
    ) -> Result<Vec<u32>> {
        let Some(slot_index) = &self.slot_offsets_v3 else {
            return Err(Error::InvalidIndex(
                "find_v6_block_matching_txs requires BZSLOF3! v4".into(),
            ));
        };
        if !slot_index.header.is_v4() {
            return Err(Error::InvalidIndex(
                "find_v6_block_matching_txs requires BZSLOF3! v4".into(),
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

        TLS_DECODE_STATE.with(|cell| -> Result<Vec<u32>> {
            let mut state = cell.borrow_mut();
            let TlsDecodeState {
                decompressor,
                compressed_buf,
                f0_buf,
                f1_buf,
                fc_buf,
                f0_v6,
                v6_f1a_scan_scratch,
                ..
            } = &mut *state;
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

    /// Read one block and its raw Ed25519 signatures in **1 single range read** on Definitive V3
    /// (zero second RTT by splitting trailing inline signatures at `frames_len`, and interleaving
    /// Frame `C` vote signatures on `BZV3 v6`), falling back to `read_block` + `signatures.bin`
    /// on legacy V2/early V3 archives.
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
                validate_decoded_block(&row, &block, self.canonical_v3, self.meta_flags)?;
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

    /// Read all raw Ed25519 signatures for block `row_number` in block transaction order
    /// (automatically interleaving `[main_sigs]` and Frame `C` `[vote_sigs]` on `BZV3 v6`).
    pub fn read_block_signatures(&self, row_number: usize) -> Result<Vec<[u8; 64]>> {
        if !self.signatures_available {
            return Err(Error::SignaturesUnavailable);
        }
        if let Some(slot_index) = &self.slot_offsets_v3
            && slot_index.header.is_v4()
            && let Some(entry) = slot_index.entries.get(row_number)
            && entry.row.has_vote_lane_v4()
        {
            let f0 = self
                .read_v3_frame0_v6(row_number)?
                .ok_or_else(|| Error::InvalidBlock {
                    slot: entry.slot,
                    message: "missing BZV3 v6 Frame 0".into(),
                })?;
            let obj = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
            let base_off = entry.row.byte_offset(&slot_index.header);
            let frames_len = entry.row.frames_len().map_err(Error::InvalidIndex)? as usize;
            let main_sig_bytes = entry.row.main_sigs_bytes_for(&slot_index.header) as usize;
            let c_len = entry.row.c_len as usize;
            let tail = self.source.read_range(
                &obj,
                base_off + frames_len as u64,
                main_sig_bytes + c_len,
            )?;
            let (_c_zstd, vote_sigs) =
                split_v6_frame_c_compressed(&tail[main_sig_bytes..], f0.vote_sig_total()).map_err(
                    |message| Error::DecodeBlock {
                        slot: entry.slot,
                        message,
                    },
                )?;
            let mut interleaved = Vec::new();
            interleave_sigs_by_vote_bitmap(
                &tail[..main_sig_bytes],
                vote_sigs,
                &f0,
                &mut interleaved,
            )
            .map_err(|message| Error::DecodeBlock {
                slot: entry.slot,
                message,
            })?;
            let mut out = Vec::with_capacity(interleaved.len() / 64);
            for chunk in interleaved.chunks_exact(64) {
                let mut sig = [0u8; 64];
                sig.copy_from_slice(chunk);
                out.push(sig);
            }
            return Ok(out);
        }
        let row = *self.index.rows.get(row_number).ok_or_else(|| {
            Error::InvalidIndex(format!("block row {row_number} is out of bounds"))
        })?;
        let count = row.signature_count as usize;
        if count == 0 {
            return Ok(Vec::new());
        }
        let (object, offset) = if let Some(slot_index) = &self.slot_offsets_v3 {
            let entry = &slot_index.entries[row_number];
            let frames_len = entry.row.frames_len().map_err(Error::InvalidIndex)?;
            let off = entry
                .row
                .byte_offset(&slot_index.header)
                .checked_add(u64::from(frames_len))
                .ok_or(Error::Overflow("inline block signature offset"))?;
            (
                archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header)),
                off,
            )
        } else {
            let off = row
                .first_signature_ordinal
                .checked_mul(64)
                .ok_or(Error::Overflow("block signature byte offset"))?;
            (std::borrow::Cow::Borrowed(SIGNATURES_FILE), off)
        };
        let bytes = self.source.read_range(&object, offset, count * 64)?;
        let mut out = Vec::with_capacity(count);
        for chunk in bytes.chunks_exact(64) {
            let mut sig = [0u8; 64];
            sig.copy_from_slice(chunk);
            out.push(sig);
        }
        Ok(out)
    }

    /// Surgical O(1) single-transaction signature read using Frame 0 v3/v4 RLE `signature_counts`:
    /// fetches ONLY `sig_count * 64 B` (`64 B` for single-sig transactions) without decoding Frame 1–3.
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
            let (is_vote, _lane_idx, local_sig_start, sig_count) = f0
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
                base_off
                    .checked_add(u64::from(c_rel_off))
                    .and_then(|v| v.checked_add(u64::from(c_len)))
                    .and_then(|v| v.checked_sub(vote_sig_bytes))
                    .and_then(|v| v.checked_add(local_sig_start_u64.checked_mul(64)?))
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
        // Fallback for V2 or legacy Frame 0 v2 without RLE signature counts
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
            generation_digest: self.binding.generation_digest,
            reader_id: self.reader_id,
            first_ordinal: decoded.index_row.first_signature_ordinal + local_start,
            count: tx_row.signature_count,
        };
        self.read_transaction_signatures(reference)
    }

    /// Selectively download and decode only the requested V3 frames (`LedgerOnly` = F0+F1,
    /// `StateWithoutTrace` = F0+F1+F2, `Full` = F0..F3) on Definitive V3 (`BZSLOF3!`), cutting
    /// bytes and Zstd CPU by `40–65%` when execution traces or state are not needed.
    /// Falls back transparently to [`Self::read_block`] on legacy V2/non-BZSLOF3 epochs.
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
            TLS_DECODE_STATE.with(|cell| -> Result<(ArchiveV2HotBlockBlob, usize)> {
                let mut state = cell.borrow_mut();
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

    /// Filter block row numbers in `range` using V3 Frame 0's 0%-false-negative block-level
    /// account/program/mint index without decompressing Frames 1, 2, or 3.
    ///
    /// - When `frame0.zstd` (`BZF003`) is present in `self.source`, scans `frame0.zstd` sequentially
    ///   in coalesced `4 MiB` chunks with **zero `blocks-*.zstd` reads**.
    /// - Otherwise on 4-frame V3 (`BZSLOF3!` / `COMPACT_HOT_PAYLOAD`), reads ONLY Frame 0 per block.
    /// - On legacy V2 archives (no Frame 0), conservatively returns all rows in `range`.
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
        // Fast path: sequential `BZF003` `frame0.zstd` sidecar (zero `blocks-*.zstd` I/O!)
        if let Some(slot_index) = &self.slot_offsets_v3
            && let Some(f0_file_len) = self.source.size(FRAME0_SIDECAR_DATA)?
        {
            if f0_file_len < FRAME0_SIDECAR_V3_HEADER_LEN as u64 {
                return Err(Error::InvalidIndex(format!(
                    "frame0.zstd is truncated ({f0_file_len} bytes < {FRAME0_SIDECAR_V3_HEADER_LEN})"
                )));
            }
            let hdr_raw =
                self.source
                    .read_range(FRAME0_SIDECAR_DATA, 0, FRAME0_SIDECAR_V3_HEADER_LEN)?;
            if !is_frame0_v3(&hdr_raw) {
                return Err(Error::InvalidIndex(
                    "frame0.zstd does not have BZF003 magic".into(),
                ));
            }
            let hdr = decode_frame0_v3_header(&hdr_raw)
                .map_err(|m| Error::InvalidIndex(format!("frame0.zstd: {m}")))?;
            // `X5` + `I4`: fail closed on epoch, row count, build_id, size, and per-row f0_len mismatch.
            if u64::from(hdr.epoch) != self.manifest.epoch {
                return Err(Error::InvalidIndex(format!(
                    "frame0.zstd epoch {} != archive epoch {}",
                    hdr.epoch, self.manifest.epoch
                )));
            }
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
                    "frame0.zstd build_id disagrees with slot_offsets.bin (X5/I4)".into(),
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
            const BATCH_TARGET: usize = 4 * 1024 * 1024;
            let is_v4 = slot_index.header.is_v4();
            let norm_filter = is_v4.then(|| filter.clone().normalized());
            let vote_prog_eid = match &norm_filter {
                Some(nf) if !nf.any_program_ids.is_empty() => {
                    self.resolve_v6_vote_program_epoch_id(&nf.any_program_ids)?
                }
                _ => None,
            };
            let mut matched = Vec::new();
            let mut batch_buf = Vec::new();
            let mut idx = 0usize;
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
                TLS_DECODE_STATE.with(|cell| -> Result<()> {
                    let mut state = cell.borrow_mut();
                    let TlsDecodeState {
                        decompressor,
                        f0_buf,
                        f0_header,
                        f0_pubkey_scratch,
                        ..
                    } = &mut *state;
                    for local in idx..end_idx {
                        let row_number = range.start + local;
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
                    Ok(())
                })?;
                idx = end_idx;
            }
            return Ok(matched);
        }
        // Standard V3 path: read ONLY Frame 0 per block (`f0_len` bytes, 0 Frame 1–3 I/O).
        // `N8` + `I6`: blocks with `INCOMPLETE_METADATA` must NEVER be skipped by Frame 0 filters!
        let mut matched = Vec::new();
        if let Some(slot_index) = &self.slot_offsets_v3
            && slot_index.header.is_v4()
        {
            let nf = filter.clone().normalized();
            let vote_prog_eid = if !nf.any_program_ids.is_empty() {
                self.resolve_v6_vote_program_epoch_id(&nf.any_program_ids)?
            } else {
                None
            };
            TLS_DECODE_STATE.with(|cell| -> Result<()> {
                let mut state = cell.borrow_mut();
                let TlsDecodeState {
                    decompressor,
                    compressed_buf,
                    f0_buf,
                    ..
                } = &mut *state;
                for row_number in range {
                    let entry = &slot_index.entries[row_number];
                    if entry.row.has_incomplete_metadata_for(&slot_index.header) {
                        matched.push(row_number);
                        continue;
                    }
                    let obj = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
                    self.source.read_range_into(
                        &obj,
                        entry.row.byte_offset(&slot_index.header),
                        entry.row.f0_len as usize,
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
                    let hit = v6_frame0_matches_filter_raw(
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
                    .matched;
                    if hit {
                        matched.push(row_number);
                    }
                }
                Ok(())
            })?;
            return Ok(matched);
        }
        for row_number in range {
            if let Some(slot_index) = &self.slot_offsets_v3
                && slot_index.entries[row_number]
                    .row
                    .has_incomplete_metadata_for(&slot_index.header)
            {
                matched.push(row_number);
                continue;
            }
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

    /// Frame-0-accelerated pubkey scan over `range`: skips every non-matching V3 block BEFORE
    /// downloading or decompressing Frames 1, 2, or 3, and returns scanned blocks that matched.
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
            validate_decoded_block(&row, &block, self.canonical_v3, self.meta_flags)?;
            return Ok(DecodedBlock {
                index_row: row,
                block,
            });
        }
        let (frames_compressed, expected_length, expected_slot_lens, expected_f1a_zlen) =
            self.prepare_compressed_frames(&row, compressed)?;
        TLS_DECODE_STATE.with(|cell| {
            let mut state = cell.borrow_mut();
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
            } = &mut *state;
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
            validate_decoded_block(&row, &block, self.canonical_v3, self.meta_flags)?;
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
        compressed: &[u8],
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
            let (block, effective_sigs, total_unc) = self.decode_v6_span_slice_with_tls(
                slot_index,
                entry,
                compressed,
                true,
                true,
                true,
                discard_rewards,
                None,
            )?;
            row.tx_count = block.tx_count;
            row.signature_count = effective_sigs;
            row.uncompressed_len = u32::try_from(total_unc)
                .map_err(|_| Error::Overflow("BZV3 v6 uncompressed_len"))?;
            decompressed.clear();
            let payload = BorrowedDecodedBlockPayload::CompactV3(block);
            validate_borrowed_decoded_block(&row, &payload, self.canonical_v3, self.meta_flags)?;
            return Ok(BorrowedDecodedBlock {
                index_row: row,
                block: payload,
                uncompressed_bytes: decompressed.as_slice(),
            });
        }
        let (frames_compressed, expected_length, expected_slot_lens, expected_f1a_zlen) =
            self.prepare_compressed_frames(&row, compressed)?;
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
        self.decode_uncompressed_block_borrowed_with_v3_scratch(
            row,
            decompressed,
            expected_length,
            expected_slot_lens,
            expected_f1a_zlen,
            v3_scratch,
            discard_rewards,
        )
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
        } else if self.canonical_v3 {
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
        validate_decoded_block(&row, &block, self.canonical_v3, self.meta_flags)?;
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
        } else if self.canonical_v3 {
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
        validate_borrowed_decoded_block(&row, &block, self.canonical_v3, self.meta_flags)?;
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
        let is_v6 = self.is_v6_definitive();
        let mut first_signature_ordinal = index_row.first_signature_ordinal;
        let mut local_sig_idx = 0u64;
        let mut transactions = Vec::with_capacity(block.tx_rows.len());
        let scan_context = TransactionScanContext {
            filter,
            registry_entries: self.registry_entries,
            message_projector: self.message_projector(),
            metadata_wire_profile: self.metadata_wire_profile,
        };
        for row in block.tx_rows.iter().copied() {
            let sig_ord = if is_v6 {
                V6_PACKED_SIG_ORDINAL_BIT | (u64::from(index_row.block_id) << 24) | local_sig_idx
            } else {
                first_signature_ordinal
            };
            let signatures = SignatureReference {
                generation_digest: self.binding.generation_digest,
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
            let local = (ordinal & 0xFF_FFFF) as usize;
            let sigs = self.read_block_signatures(block_id)?;
            return sigs.get(local).copied().ok_or_else(|| {
                Error::InvalidIndex(format!(
                    "v6 signature index {local} out of bounds for block {block_id} ({} sigs)",
                    sigs.len()
                ))
            });
        }
        if ordinal >= self.total_signatures {
            return Err(Error::InvalidIndex(format!(
                "signature ordinal {ordinal} is outside {} signatures",
                self.total_signatures
            )));
        }
        let (object, offset) = if let Some(slot_index) = &self.slot_offsets_v3 {
            let (block_id, local) = self.resolve_inline_signature_block(ordinal)?;
            let entry = &slot_index.entries[block_id];
            let frames_len = entry.row.frames_len().map_err(Error::InvalidIndex)?;
            let off = entry
                .row
                .byte_offset(&slot_index.header)
                .checked_add(u64::from(frames_len))
                .and_then(|base| base.checked_add(local.checked_mul(64)?))
                .ok_or(Error::Overflow("inline signature byte offset"))?;
            let obj = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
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
        if self.is_v6_definitive() && (reference.first_ordinal & V6_PACKED_SIG_ORDINAL_BIT) != 0 {
            if reference.count == 0 {
                return Ok(Vec::new());
            }
            let block_id = ((reference.first_ordinal >> 24) & 0x7FFF_FFFF) as usize;
            let local = (reference.first_ordinal & 0xFF_FFFF) as usize;
            let sigs = self.read_block_signatures(block_id)?;
            let end = local + usize::from(reference.count);
            return sigs
                .get(local..end)
                .map(|s| s.to_vec())
                .ok_or_else(|| {
                    Error::InvalidIndex(format!(
                        "v6 signature range {local}..{end} out of bounds for block {block_id} ({} sigs)",
                        sigs.len()
                    ))
                });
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
        if reference.count == 0 {
            return Ok(Vec::new());
        }
        if let Some(slot_index) = &self.slot_offsets_v3 {
            let mut out = Vec::with_capacity(usize::from(reference.count));
            let mut cur = reference.first_ordinal;
            let mut remaining = u64::from(reference.count);
            while remaining > 0 {
                let (block_id, local) = self.resolve_inline_signature_block(cur)?;
                let entry = &slot_index.entries[block_id];
                let avail = u64::from(entry.row.signature_count) - local;
                let take = remaining.min(avail);
                let frames_len = entry.row.frames_len().map_err(Error::InvalidIndex)?;
                let off = entry
                    .row
                    .byte_offset(&slot_index.header)
                    .checked_add(u64::from(frames_len))
                    .and_then(|base| base.checked_add(local.checked_mul(64)?))
                    .ok_or(Error::Overflow("inline signature byte offset"))?;
                let obj = archive_v3_blocks_file_name(entry.row.shard_id(&slot_index.header));
                let bytes = self.source.read_range(&obj, off, (take as usize) * 64)?;
                for chunk in bytes.chunks_exact(64) {
                    let mut sig = [0u8; 64];
                    sig.copy_from_slice(chunk);
                    out.push(sig);
                }
                cur += take;
                remaining -= take;
            }
            return Ok(out);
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
        while end < range.end {
            if end > start && shard_of(end) != batch_shard {
                break;
            }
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
            let est_uncompressed = if row.uncompressed_len == 0
                && let Some(so) = slot_offsets_v3
                && let Some(ent) = so.entries.get(end)
            {
                u64::from(ent.row.frames_len().unwrap_or(row.compressed_len)).saturating_mul(4)
            } else {
                u64::from(row.uncompressed_len)
            };
            let next_uncompressed = declared_uncompressed_bytes
                .checked_add(est_uncompressed)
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
    v3_scratch: V3DecodeScratch,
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
            &mut self.v3_scratch,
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
        let expected_length = if archive.is_definitive_v3() {
            decompressed.len()
        } else {
            row.uncompressed_len as usize
        };
        let block = archive.decode_uncompressed_block_borrowed_with_v3_scratch(
            row,
            decompressed,
            expected_length,
            None,
            None,
            &mut self.v3_scratch,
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
}

struct OrderedParallelWorker<T> {
    decompressor: Option<zstd::bulk::Decompressor<'static>>,
    decompressed: Vec<u8>,
    v3_scratch: V3DecodeScratch,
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
                &mut self.v3_scratch,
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
                &mut self.v3_scratch,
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
        v3_scratch: &mut V3DecodeScratch,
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
            v3_scratch,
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
                &mut self.v3_scratch,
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
    let required: &[&str] = if manifest.is_definitive_v3() {
        &ARCHIVE_V3_DEFINITIVE_SERVING_NON_BLOCK_REQUIRED_FILES
    } else {
        &REQUIRED_GENERATION_FILES
    };
    for required in required {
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

    if manifest.is_definitive_v3() {
        return validate_definitive_v3_structure(
            source,
            manifest,
            registry_file,
            registry_entries,
            wire_profile,
            _metadata_wire_profile,
        );
    }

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
    let (index, total_signatures, canonical_v3) =
        parse_and_validate_index(&index_bytes, blocks_size, manifest, options)?;

    if manifest.is_canonical_v3() != canonical_v3 {
        return Err(Error::InvalidManifest(format!(
            "generation manifest schema_version ({}) disagrees with binary index canonical_v3 ({canonical_v3})",
            manifest.schema_version
        )));
    }
    if canonical_v3
        && (wire_profile != ArchiveV2WireProfile::PostUnknownInstructionFallbacksV1
            || _metadata_wire_profile != ArchiveV2MetadataWireProfile::CurrentTypedErrorsV1)
    {
        return Err(Error::InvalidManifest(
            "Canonical V3 archive forbids historical message or metadata wire profiles".into(),
        ));
    }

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
        if canonical_v3 {
            return Err(Error::InvalidManifest(
                "Canonical V3 archive requires signatures.bin".into(),
            ));
        }
        false
    };

    let (metadata_footer, genesis, meta_flags) =
        validate_metadata(source, manifest, &index, canonical_v3, options)?;
    if canonical_v3 {
        let manifest_replay = manifest.has_replay_metadata_provenance();
        let meta_replay =
            (meta_flags & WINCODE_ARCHIVE_V3_FLAG_HAS_REPLAY_BACKFILLED_METADATA) != 0;
        if manifest_replay != meta_replay {
            return Err(Error::InvalidManifest(format!(
                "Canonical V3 manifest replay_metadata_provenance ({manifest_replay}) disagrees with meta.wincode replay flag ({meta_replay})"
            )));
        }
        if manifest.zstd_level != Some(index.level) {
            return Err(Error::InvalidManifest(format!(
                "Canonical V3 manifest zstd_level ({:?}) disagrees with index level ({})",
                manifest.zstd_level, index.level
            )));
        }
        let manifest_first_seen =
            manifest.registry_order.as_deref() == Some(ARCHIVE_V3_REGISTRY_ORDER_FIRST_SEEN);
        let meta_first_seen = (meta_flags & WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY) != 0;
        if manifest_first_seen != meta_first_seen {
            return Err(Error::InvalidManifest(format!(
                "Canonical V3 manifest registry_order ({:?}) disagrees with meta.wincode first-seen flag ({meta_first_seen})",
                manifest.registry_order
            )));
        }
    }
    let genesis_bin = validate_genesis_bin(source, manifest, genesis.as_ref())?;
    if canonical_v3 && manifest.epoch == 0 && genesis_bin.is_none() {
        return Err(Error::InvalidMetadata(
            "Canonical V3 epoch 0 requires genesis.bin".into(),
        ));
    }
    let binding = GenerationBinding {
        generation_digest: decode_sha256(&manifest.generation_digest)
            .map_err(Error::InvalidManifest)?,
        registry_sha256: decode_sha256(&registry_file.sha256).map_err(Error::InvalidManifest)?,
        wire_profile,
    };
    Ok(ValidatedGeneration {
        canonical_v3,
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
        wire_profile,
    })
}

fn validate_definitive_v3_structure<S: RangeSource>(
    source: &S,
    manifest: &GenerationManifest,
    registry_file: &crate::manifest::GenerationFile,
    registry_entries: u32,
    wire_profile: ArchiveV2WireProfile,
    metadata_wire_profile: ArchiveV2MetadataWireProfile,
) -> Result<ValidatedGeneration> {
    if wire_profile != ArchiveV2WireProfile::PostUnknownInstructionFallbacksV1
        || metadata_wire_profile != ArchiveV2MetadataWireProfile::CurrentTypedErrorsV1
    {
        return Err(Error::InvalidManifest(
            "Definitive V3 archive forbids historical message or metadata wire profiles".into(),
        ));
    }
    let slot_offsets_file = manifest.required_file(V3_SLOT_OFFSETS_FILE)?;
    let max_slot_offsets_size = (ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN as u64)
        .checked_add(
            manifest
                .slots_per_epoch
                .checked_mul(ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN_V4 as u64)
                .ok_or(Error::Overflow("maximum slot_offsets size"))?,
        )
        .ok_or(Error::Overflow("maximum slot_offsets size"))?;
    if slot_offsets_file.size > max_slot_offsets_size {
        return Err(Error::InvalidIndex(format!(
            "slot_offsets.bin is {} bytes, above epoch maximum {max_slot_offsets_size}",
            slot_offsets_file.size
        )));
    }
    let slot_offsets_len = usize::try_from(slot_offsets_file.size)
        .map_err(|_| Error::InvalidIndex("slot_offsets.bin size exceeds usize".into()))?;
    let slot_offsets_bytes = source.read_range(V3_SLOT_OFFSETS_FILE, 0, slot_offsets_len)?;
    let (header, entries) =
        parse_slot_offsets_v3_file(&slot_offsets_bytes).map_err(Error::InvalidIndex)?;

    if u64::from(header.epoch) != manifest.epoch {
        return Err(Error::InvalidIndex(format!(
            "slot_offsets.bin epoch {} != manifest epoch {}",
            header.epoch, manifest.epoch
        )));
    }
    if u64::from(header.slot_count) != manifest.slots_per_epoch {
        return Err(Error::InvalidIndex(format!(
            "slot_offsets.bin slot_count {} != manifest slots_per_epoch {}",
            header.slot_count, manifest.slots_per_epoch
        )));
    }
    if header.first_slot != manifest.epoch_start_slot() {
        return Err(Error::InvalidIndex(format!(
            "slot_offsets.bin first_slot {} != expected {}",
            header.first_slot,
            manifest.epoch_start_slot()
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
        if manifest.file(V3_BLOCKS_FILE).is_some() {
            return Err(Error::InvalidIndex(
                "sharded Definitive V3 manifest cannot also list monolithic blocks.zstd".into(),
            ));
        }
        let mut total = 0u64;
        for (sid, &expected_len) in shard_lengths.iter().enumerate() {
            let shard_name = archive_v3_blocks_shard_file_name(sid as u16);
            let actual_len = manifest.required_file(&shard_name)?.size;
            if actual_len != expected_len {
                return Err(Error::InvalidIndex(format!(
                    "slot_offsets.bin expects {shard_name} to be {expected_len} bytes, actual {actual_len}"
                )));
            }
            total = total
                .checked_add(actual_len)
                .ok_or(Error::Overflow("sharded blocks total bytes"))?;
        }
        if header.shard_count < ARCHIVE_V3_SLOT_OFFSETS_MAX_SHARDS {
            let extra = archive_v3_blocks_shard_file_name(header.shard_count);
            if manifest.file(&extra).is_some() {
                return Err(Error::InvalidIndex(format!(
                    "unexpected extra shard {extra} beyond slot_offsets shard_count {}",
                    header.shard_count
                )));
            }
        }
        total
    } else {
        if manifest
            .file(&archive_v3_blocks_shard_file_name(0))
            .is_some()
        {
            return Err(Error::InvalidIndex(
                "monolithic Definitive V3 manifest cannot list sharded blocks-000.zstd".into(),
            ));
        }
        manifest.required_file(V3_BLOCKS_FILE)?.size
    };
    if header.blocks_bytes != blocks_size {
        return Err(Error::InvalidIndex(format!(
            "slot_offsets.bin blocks_bytes {} != blocks size {blocks_size}",
            header.blocks_bytes
        )));
    }
    let bhr_size = manifest
        .required_file(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE)?
        .size;
    if header.blockhash_registry_bytes() != bhr_size {
        return Err(Error::InvalidIndex(format!(
            "slot_offsets.bin expects blockhash_registry.bin {} bytes, actual {bhr_size}",
            header.blockhash_registry_bytes()
        )));
    }
    let vhr_file = manifest.file(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE);
    if header.vote_hash_row_len == 0 {
        if vhr_file.is_some() {
            return Err(Error::InvalidIndex(
                "slot_offsets.bin declares vote_hash_row_len == 0, but vote_hash_registry.bin is listed"
                    .into(),
            ));
        }
    } else {
        let Some(vhr) = vhr_file else {
            return Err(Error::MissingFile(
                ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE.to_owned(),
            ));
        };
        if header.vote_hash_registry_bytes() != vhr.size {
            return Err(Error::InvalidIndex(format!(
                "slot_offsets.bin expects vote_hash_registry.bin {} bytes, actual {}",
                header.vote_hash_registry_bytes(),
                vhr.size
            )));
        }
    }
    if manifest.zstd_level != Some(i32::from(header.zstd_level)) {
        return Err(Error::InvalidManifest(format!(
            "Definitive V3 manifest zstd_level ({:?}) disagrees with slot_offsets zstd_level ({})",
            manifest.zstd_level, header.zstd_level
        )));
    }
    let manifest_first_seen =
        manifest.registry_order.as_deref() == Some(ARCHIVE_V3_REGISTRY_ORDER_FIRST_SEEN);
    if manifest_first_seen != header.first_seen_registry() {
        return Err(Error::InvalidManifest(format!(
            "Definitive V3 manifest registry_order ({:?}) disagrees with slot_offsets first-seen flag ({})",
            manifest.registry_order,
            header.first_seen_registry()
        )));
    }
    if manifest.has_replay_metadata_provenance() != header.has_replay_backfilled_metadata() {
        return Err(Error::InvalidManifest(
            "Definitive V3 manifest replay_metadata_provenance disagrees with slot_offsets flag"
                .into(),
        ));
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

    let genesis_bin = if let Some(file) = manifest.file(GENESIS_BIN_FILE) {
        if manifest.epoch != 0 {
            return Err(Error::InvalidMetadata(format!(
                "{GENESIS_BIN_FILE} is only valid for epoch 0"
            )));
        }
        let length = usize::try_from(file.size)
            .map_err(|_| Error::InvalidMetadata("genesis.bin size exceeds usize".into()))?;
        if length == 0 || length > MAX_GENESIS_BIN_BYTES {
            return Err(Error::InvalidMetadata(format!(
                "{GENESIS_BIN_FILE} size {length} is invalid"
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
    if manifest.epoch == 0 && genesis_bin.is_none() {
        return Err(Error::InvalidMetadata(
            "Definitive V3 epoch 0 requires genesis.bin".into(),
        ));
    }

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
    let binding = GenerationBinding {
        generation_digest: decode_sha256(&manifest.generation_digest)
            .map_err(Error::InvalidManifest)?,
        registry_sha256: decode_sha256(&registry_file.sha256).map_err(Error::InvalidManifest)?,
        wire_profile,
    };
    Ok(ValidatedGeneration {
        canonical_v3: true,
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
                        | V3_SLOT_OFFSETS_FILE
                        | ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE
                        | ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE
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
) -> Result<(ArchiveV2HotBlockIndex, u64, bool)> {
    if bytes.len() < ARCHIVE_V2_HOT_INDEX_HEADER_LEN {
        return Err(Error::InvalidIndex("index header is truncated".into()));
    }
    if &bytes[..8] != ARCHIVE_V2_HOT_INDEX_MAGIC {
        return Err(Error::InvalidIndex("bad index magic".into()));
    }
    let version = u16::from_le_bytes(bytes[8..10].try_into().unwrap());
    let canonical_v3 = match version {
        ARCHIVE_V2_HOT_INDEX_VERSION => false,
        ARCHIVE_V3_HOT_INDEX_VERSION => true,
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
    if canonical_v3 && !is_valid_archive_v3_zstd_level(level) {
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
    let allowed_flags = if canonical_v3 {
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
        canonical_v3,
    ))
}

fn validate_metadata<S: RangeSource>(
    source: &S,
    manifest: &GenerationManifest,
    index: &ArchiveV2HotBlockIndex,
    canonical_v3: bool,
    options: &OpenOptions,
) -> Result<(WincodeArchiveV2Footer, Option<WincodeArchiveV2Genesis>, u32)> {
    let meta = manifest.required_file(META_FILE)?;
    let mut reader = RangeSourceReader::new(source, META_FILE, meta.size, options.io_chunk_size);
    let mut position = 0usize;
    let mut saw_genesis = false;
    let mut genesis = None;
    let mut footer = None;
    let mut header_flags = None;
    while let Some(mut frame) = read_frame(&mut reader, options.max_meta_frame_bytes)? {
        let record =
            decode_hot_metadata_record(&mut frame, manifest.epoch, position, canonical_v3)?;
        if footer.is_some() {
            return Err(Error::InvalidMetadata(
                "metadata contains records after its footer".into(),
            ));
        }
        match (position, record) {
            (0, ArchiveV2HotMetaRecord::Header(header)) => {
                if canonical_v3 {
                    if header.version != WINCODE_ARCHIVE_V3_HOT_BLOCK_VERSION {
                        return Err(Error::InvalidMetadata(format!(
                            "Canonical V3 metadata version must be {}, got {}",
                            WINCODE_ARCHIVE_V3_HOT_BLOCK_VERSION, header.version
                        )));
                    }
                    if header.flags & WINCODE_ARCHIVE_V2_FLAG_LEB128 == 0 {
                        return Err(Error::InvalidMetadata(
                            "Canonical V3 metadata header does not declare LEB128 encoding".into(),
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
                } else {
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
    if canonical_v3 && manifest.epoch == 0 && genesis.is_none() {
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
    canonical_v3: bool,
) -> Result<ArchiveV2HotMetaRecord> {
    // One historical epoch-0 Archive V2 generation encoded its Genesis record
    // with discriminant 4. Interpret that byte only on V2 at the one position
    // where Genesis is valid; Canonical V3 requires canonical discriminant 1.
    if !canonical_v3
        && epoch == 0
        && position == 1
        && frame.first() == Some(&HISTORICAL_EPOCH0_HOT_META_GENESIS_TAG)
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
    canonical_v3: bool,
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
        canonical_v3,
        meta_flags,
    )
}

fn validate_borrowed_decoded_block(
    index: &ArchiveV2HotBlockIndexRow,
    block: &BorrowedDecodedBlockPayload<'_>,
    canonical_v3: bool,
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
            canonical_v3,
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
            canonical_v3,
            meta_flags,
        ),
        BorrowedDecodedBlockPayload::CompactV3(block)
        | BorrowedDecodedBlockPayload::OwnedFallback(block) => {
            validate_decoded_block(index, block, canonical_v3, meta_flags)
        }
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
    canonical_v3: bool,
    meta_flags: u32,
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
        let known_flags = if canonical_v3 {
            ARCHIVE_V3_KNOWN_TX_FLAGS
        } else {
            KNOWN_HOT_TX_FLAGS
        };
        if row.flags & !known_flags != 0 {
            return Err(fail(format!(
                "transaction {} has unknown flags {:#x}",
                row.tx_index,
                row.flags & !known_flags
            )));
        }
        if canonical_v3 {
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

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::Path,
        sync::{Arc, Barrier, Mutex},
    };

    use blockzilla_archive_v2::{
        ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES, ARCHIVE_V2_TX_FLAG_HAS_METADATA,
        ARCHIVE_V2_TX_FLAG_MESSAGE_V0, ArchiveV2ComputeBudgetInstructionData,
        ArchiveV2HotBlockHeader, ArchiveV2HotInstructionData, ArchiveV2HotLegacyMessage,
        ArchiveV2HotRewards, ArchiveV2HotV0Message, ArchiveV2SystemInstructionData,
        WincodeArchiveV2Header, write_archive_v2_hot_block_index,
    };
    use blockzilla_compact::{
        CompactMessageHeader, CompactReward, CompactShredding, CompactTransactionError,
        OwnedCompactRecentBlockhash,
    };
    use blockzilla_primitives::wincode_leb128_config;
    use tempfile::TempDir;

    use super::*;
    use crate::{
        LocalRangeSource, SourceError, SourceResult,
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
            Self::build_with_first_storage_tx_indexes([0, 1])
        }

        fn build_with_first_storage_tx_indexes(first_storage_tx_indexes: [u32; 2]) -> Self {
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
                        tx_index: first_storage_tx_indexes[0],
                        flags: 0,
                        message_offset: 0,
                        message_len: first_message.len() as u32,
                        metadata_offset: 0,
                        metadata_len: 0,
                        signature_count: 2,
                        reserved: [0; 3],
                    },
                    ArchiveV2HotTxRow {
                        tx_index: first_storage_tx_indexes[1],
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

                consensus_block_id: None,
                block_markers: Vec::new(),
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

        fn source(&self) -> LocalRangeSource {
            LocalRangeSource::new(self.directory.path())
        }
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
            wire_profile: ArchiveV2WireProfile::PostUnknownInstructionFallbacksV1,
        };
        let options = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        };
        let archive = ArchiveReader::open_trusted(fixture.source(), identity, options).unwrap();
        assert_eq!(archive.index().rows.len(), 2);
        assert_eq!(archive.manifest().epoch, EPOCH);
        assert_eq!(
            archive.metadata_wire_profile(),
            ArchiveV2MetadataWireProfile::UnmarkedHistoricalCompatibility
        );
        assert_eq!(
            archive.profiled_binding().metadata_wire_profile,
            ArchiveV2MetadataWireProfile::UnmarkedHistoricalCompatibility
        );
        assert_eq!(
            archive.binding().wire_profile,
            ArchiveV2WireProfile::PostUnknownInstructionFallbacksV1
        );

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
    fn reader_bound_metadata_profile_controls_legacy_error_decoding() {
        let fixture = Fixture::build();
        let strict = ArchiveReader::open(fixture.source()).unwrap();
        let compatible = ArchiveReader::open_trusted(
            fixture.source(),
            crate::manifest::TrustedGenerationIdentity {
                cluster_id: "testnet".into(),
                epoch: EPOCH,
                generation_id: "trusted-metadata-compatibility".into(),
                slots_per_epoch: SLOTS_PER_EPOCH,
                wire_profile: ArchiveV2WireProfile::PostUnknownInstructionFallbacksV1,
            },
            OpenOptions {
                hash_verification: HashVerification::SizesOnly,
                ..OpenOptions::default()
            },
        )
        .unwrap();

        let current = CompactMetaV1 {
            err: Some(CompactTransactionError::AccountInUse),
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
        };
        let current = wincode::config::serialize(&current, wincode_leb128_config()).unwrap();
        assert_eq!(&current[..2], &[1, 0]);
        let mut legacy = Vec::with_capacity(current.len() + 4);
        legacy.extend_from_slice(&[1, 4, 0, 0, 0, 0]);
        legacy.extend_from_slice(&current[2..]);
        assert_eq!(
            crate::classify_archive_v2_metadata_schema_exact(&legacy),
            crate::ArchiveV2MetadataSchemaClassification::LegacyOnly
        );
        let limits = ArchiveV2MetadataProjectionLimits {
            total_message_accounts: 0,
            top_level_instruction_count: 0,
        };

        assert!(strict.validate_metadata_exact(&legacy, limits).is_err());
        assert!(compatible.validate_metadata_exact(&legacy, limits).is_ok());
    }

    #[test]
    fn published_unmarked_metadata_requires_explicit_compatibility() {
        let fixture = Fixture::build();
        let manifest_path = fixture.directory.path().join(GENERATION_MANIFEST_FILE);
        let mut manifest = GenerationManifest::parse(&fs::read(&manifest_path).unwrap()).unwrap();
        manifest
            .files
            .retain(|file| file.name != CURRENT_TYPED_ERRORS_MARKER_FILE);
        manifest.generation_digest = compute_generation_digest(&manifest).unwrap();
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        fs::remove_file(
            fixture
                .directory
                .path()
                .join(CURRENT_TYPED_ERRORS_MARKER_FILE),
        )
        .unwrap();

        assert!(ArchiveReader::open(fixture.source()).is_err());
        let compatible = ArchiveReader::open_with_metadata_admission(
            fixture.source(),
            ArchiveV2MetadataProfileAdmission::AllowUnmarkedHistorical,
        )
        .unwrap();
        assert_eq!(
            compatible.metadata_wire_profile(),
            ArchiveV2MetadataWireProfile::UnmarkedHistoricalCompatibility
        );
    }

    #[test]
    fn open_trusted_binds_the_explicit_historical_wire_profile() {
        let fixture = Fixture::build();
        fs::remove_file(fixture.directory.path().join(GENERATION_MANIFEST_FILE)).unwrap();
        let identity = crate::manifest::TrustedGenerationIdentity {
            cluster_id: "testnet".into(),
            epoch: EPOCH,
            generation_id: "trusted-historical-fixture".into(),
            slots_per_epoch: SLOTS_PER_EPOCH,
            wire_profile: ArchiveV2WireProfile::PreUnknownInstructionFallbacksV1,
        };
        let options = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        };
        let archive = ArchiveReader::open_trusted(fixture.source(), identity, options).unwrap();
        assert_eq!(
            archive.wire_profile(),
            ArchiveV2WireProfile::PreUnknownInstructionFallbacksV1
        );
        assert_eq!(
            archive.binding().wire_profile,
            ArchiveV2WireProfile::PreUnknownInstructionFallbacksV1
        );
        assert_eq!(
            archive.message_projector().wire_profile(),
            ArchiveV2WireProfile::PreUnknownInstructionFallbacksV1
        );
    }

    #[test]
    fn open_trusted_binds_additional_file_sizes_and_wire_profile() {
        let fixture = Fixture::build();
        fs::remove_file(fixture.directory.path().join(GENERATION_MANIFEST_FILE)).unwrap();
        fs::write(
            fixture.directory.path().join("required-sidecar.bin"),
            [1, 2, 3],
        )
        .unwrap();

        let identity = |wire_profile| crate::manifest::TrustedGenerationIdentity {
            cluster_id: "testnet".into(),
            epoch: EPOCH,
            generation_id: "trusted-additional-files".into(),
            slots_per_epoch: SLOTS_PER_EPOCH,
            wire_profile,
        };
        let options = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        };
        let post = ArchiveReader::open_trusted_with_additional_files(
            fixture.source(),
            identity(ArchiveV2WireProfile::PostUnknownInstructionFallbacksV1),
            &[SIGNATURES_FILE, "required-sidecar.bin"],
            &["absent-optional.bin"],
            options.clone(),
        )
        .unwrap();
        assert_eq!(
            post.manifest()
                .required_file("required-sidecar.bin")
                .unwrap()
                .size,
            3
        );
        assert!(post.manifest().file("absent-optional.bin").is_none());
        let current_metadata =
            ArchiveReader::open_trusted_with_additional_files_and_metadata_profile(
                fixture.source(),
                identity(ArchiveV2WireProfile::PostUnknownInstructionFallbacksV1),
                &[SIGNATURES_FILE, "required-sidecar.bin"],
                &["absent-optional.bin"],
                ArchiveV2MetadataWireProfile::CurrentTypedErrorsV1,
                options.clone(),
            )
            .unwrap();
        assert_ne!(
            post.binding().generation_digest,
            current_metadata.binding().generation_digest
        );
        assert_eq!(
            current_metadata.profiled_binding().metadata_wire_profile,
            ArchiveV2MetadataWireProfile::CurrentTypedErrorsV1
        );

        let pre = ArchiveReader::open_trusted_with_additional_files(
            fixture.source(),
            identity(ArchiveV2WireProfile::PreUnknownInstructionFallbacksV1),
            &[SIGNATURES_FILE, "required-sidecar.bin"],
            &[],
            options,
        )
        .unwrap();
        assert_ne!(
            post.binding().generation_digest,
            pre.binding().generation_digest
        );

        fs::write(
            fixture.directory.path().join("required-sidecar.bin"),
            [1, 2, 3, 4],
        )
        .unwrap();
        let resized = ArchiveReader::open_trusted_with_additional_files(
            fixture.source(),
            identity(ArchiveV2WireProfile::PostUnknownInstructionFallbacksV1),
            &[SIGNATURES_FILE, "required-sidecar.bin"],
            &[],
            OpenOptions {
                hash_verification: HashVerification::SizesOnly,
                ..OpenOptions::default()
            },
        )
        .unwrap();
        assert_ne!(
            post.binding().generation_digest,
            resized.binding().generation_digest
        );
    }

    #[test]
    fn open_trusted_rejects_a_missing_required_additional_file() {
        let fixture = Fixture::build();
        fs::remove_file(fixture.directory.path().join(GENERATION_MANIFEST_FILE)).unwrap();
        let identity = crate::manifest::TrustedGenerationIdentity {
            cluster_id: "testnet".into(),
            epoch: EPOCH,
            generation_id: "trusted-missing-file".into(),
            slots_per_epoch: SLOTS_PER_EPOCH,
            wire_profile: ArchiveV2WireProfile::PostUnknownInstructionFallbacksV1,
        };
        let options = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        };
        let error = ArchiveReader::open_trusted_with_additional_files(
            fixture.source(),
            identity,
            &["missing-sidecar.bin"],
            &[],
            options,
        )
        .unwrap_err();
        assert!(matches!(error, Error::MissingFile(name) if name == "missing-sidecar.bin"));
    }

    #[test]
    fn trusted_profile_cannot_synthesize_a_fixed_metadata_marker_binding() {
        let fixture = Fixture::build();
        let error = ArchiveReader::open_trusted_with_additional_files_and_metadata_profile(
            fixture.source(),
            crate::manifest::TrustedGenerationIdentity {
                cluster_id: "testnet".into(),
                epoch: EPOCH,
                generation_id: "trusted-no-synthetic-marker".into(),
                slots_per_epoch: SLOTS_PER_EPOCH,
                wire_profile: ArchiveV2WireProfile::PostUnknownInstructionFallbacksV1,
            },
            &[CURRENT_TYPED_ERRORS_MARKER_FILE],
            &[],
            ArchiveV2MetadataWireProfile::CurrentTypedErrorsV1,
            OpenOptions {
                hash_verification: HashVerification::SizesOnly,
                ..OpenOptions::default()
            },
        )
        .unwrap_err();
        assert!(matches!(error, Error::InvalidManifest(message) if message.contains("synthetic")));
    }

    #[derive(wincode::SchemaWrite)]
    enum HistoricalMessagePayload {
        Legacy(HistoricalLegacyMessage),
    }

    #[derive(wincode::SchemaWrite)]
    struct HistoricalLegacyMessage {
        header: CompactMessageHeader,
        account_keys: Vec<CompactPubkey>,
        recent_blockhash: OwnedCompactRecentBlockhash,
        instructions: Vec<HistoricalInstruction>,
    }

    #[derive(wincode::SchemaWrite)]
    struct HistoricalInstruction {
        program_id_index: u8,
        accounts: Vec<u8>,
        data: HistoricalInstructionData,
    }

    #[derive(wincode::SchemaWrite)]
    #[allow(dead_code)]
    enum HistoricalInstructionData {
        Raw(Vec<u8>),
        ComputeBudget(ArchiveV2ComputeBudgetInstructionData),
        System(ArchiveV2SystemInstructionData),
    }

    #[test]
    fn high_level_scan_uses_the_reader_historical_message_profile() {
        let fixture = Fixture::build();
        fs::remove_file(fixture.directory.path().join(GENERATION_MANIFEST_FILE)).unwrap();
        let identity = crate::manifest::TrustedGenerationIdentity {
            cluster_id: "testnet".into(),
            epoch: EPOCH,
            generation_id: "trusted-historical-scan".into(),
            slots_per_epoch: SLOTS_PER_EPOCH,
            wire_profile: ArchiveV2WireProfile::PreUnknownInstructionFallbacksV1,
        };
        let options = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        };
        let archive = ArchiveReader::open_trusted(fixture.source(), identity, options).unwrap();
        let historical = HistoricalMessagePayload::Legacy(HistoricalLegacyMessage {
            header: message_header(),
            account_keys: vec![CompactPubkey::Id(1), CompactPubkey::Raw(RAW_KEY)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(0),
            instructions: vec![HistoricalInstruction {
                program_id_index: 1,
                accounts: vec![0],
                data: HistoricalInstructionData::System(ArchiveV2SystemInstructionData::Transfer {
                    lamports: 9,
                }),
            }],
        });
        let message = wincode::config::serialize(&historical, wincode_leb128_config()).unwrap();
        let row = ArchiveV2HotTxRow {
            tx_index: 0,
            flags: 0,
            message_offset: 0,
            message_len: message.len() as u32,
            metadata_offset: 0,
            metadata_len: 0,
            signature_count: 1,
            reserved: [0; 3],
        };
        let decoded = DecodedBlock {
            index_row: ArchiveV2HotBlockIndexRow {
                block_id: 0,
                slot: 101,
                compressed_offset: 0,
                compressed_len: 1,
                uncompressed_len: 1,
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
                tx_rows: vec![row],
                message_bytes: message,
                metadata_bytes: vec![],

                consensus_block_id: None,
                block_markers: Vec::new(),
            },
        };
        let filter = archive.compile_pubkey_filter([RAW_KEY]).unwrap();
        let scanned = archive.scan_decoded_block(&filter, decoded).unwrap();
        assert!(matches!(
            scanned.transactions[0].outcome,
            TransactionMatch::Match {
                static_account: true,
                loaded_address: false
            }
        ));
        let Some(ArchiveV2HotMessagePayload::Legacy(message)) =
            scanned.transactions[0].message.as_ref()
        else {
            panic!("expected normalized historical legacy message");
        };
        assert!(matches!(
            message.instructions[0].data,
            ArchiveV2HotInstructionData::System(ArchiveV2SystemInstructionData::Transfer {
                lamports: 9
            })
        ));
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
            wire_profile: ArchiveV2WireProfile::PostUnknownInstructionFallbacksV1,
        };
        let error = ArchiveReader::open_trusted(fixture.source(), identity, OpenOptions::default())
            .unwrap_err();
        assert!(matches!(error, Error::InvalidManifest(_)));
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
                |_| (),
                move |_, row_number, block| {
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
        assert_eq!(stats.borrowed_storage_blocks, 2);
        assert_eq!(stats.owned_schema_fallback_blocks, 0);
        assert_eq!(stats.batch_count, 1);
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
        assert_eq!(
            source.reads_for(BLOCKS_FILE),
            vec![(0, archive.index().blob_file_bytes as usize)]
        );
    }

    #[derive(Debug, Default)]
    struct BatchBarrierTestState {
        stage_a_pointers: Vec<Option<usize>>,
        merged_rows: Vec<usize>,
        finished_batches: Vec<Range<usize>>,
    }

    #[test]
    fn batch_barrier_reads_and_decompresses_once_then_reuses_the_same_bytes() {
        let fixture = Fixture::build();
        let source = CountingSource::new(fixture.source());
        let options = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        };
        let archive = ArchiveReader::open_with_options(source.clone(), options).unwrap();
        source.clear();

        let mut coordinator = BatchBarrierTestState {
            stage_a_pointers: vec![None; archive.index().rows.len()],
            ..BatchBarrierTestState::default()
        };
        let mut consumed = Vec::new();
        let stats = archive
            .process_borrowed_blocks_parallel_batch_barrier(
                0..2,
                OrderedParallelBlockConfig {
                    decode_workers: 2,
                    discard_rewards: true,
                    ..OrderedParallelBlockConfig::default()
                },
                &mut coordinator,
                |_| (),
                |_, row_number, block| {
                    Ok((
                        block.header().slot,
                        block.uncompressed_bytes().as_ptr() as usize,
                        row_number,
                    ))
                },
                |state, row_number, (slot, pointer, projected_row)| {
                    assert_eq!(projected_row, row_number);
                    assert_eq!(slot, 101 + row_number as u64);
                    state.stage_a_pointers[row_number] = Some(pointer);
                    state.merged_rows.push(row_number);
                    Ok(())
                },
                |state, rows| {
                    assert_eq!(state.merged_rows, vec![0, 1]);
                    state.finished_batches.push(rows);
                    Ok(())
                },
                |_, state, row_number, block| {
                    assert_eq!(state.merged_rows, vec![0, 1]);
                    assert_eq!(state.finished_batches, vec![0..2]);
                    assert_eq!(
                        state.stage_a_pointers[row_number],
                        Some(block.uncompressed_bytes().as_ptr() as usize),
                    );
                    Ok(block.header().slot)
                },
                |_, row_number, slot| {
                    consumed.push((row_number, slot));
                    Ok(())
                },
            )
            .unwrap();

        assert_eq!(consumed, vec![(0, 101), (1, 102)]);
        assert_eq!(coordinator.merged_rows, vec![0, 1]);
        assert_eq!(coordinator.finished_batches, vec![0..2]);
        assert_eq!(stats.block_count, 2);
        assert_eq!(stats.batch_count, 1);
        assert_eq!(stats.read_call_count, 1);
        assert_eq!(stats.decompression_count, 2);
        assert_eq!(stats.stage_a_block_count, 2);
        assert_eq!(stats.stage_b_block_count, 2);
        assert_eq!(stats.borrowed_storage_blocks, 2);
        assert_eq!(stats.owned_schema_fallback_blocks, 0);
        assert_eq!(
            stats.decompressed_bytes,
            archive
                .index()
                .rows
                .iter()
                .map(|row| u64::from(row.uncompressed_len))
                .sum::<u64>()
        );
        assert_eq!(
            stats.max_live_decompressed_batch_bytes as u64,
            stats.decompressed_bytes
        );
        assert_eq!(stats.decompressed_buffer_growth_count, 2);
        assert_eq!(stats.decompressed_buffer_reuse_count, 0);
        assert!(
            stats.max_retained_decompressed_capacity_bytes
                <= OrderedParallelBlockConfig::default().uncompressed_batch_budget_bytes
        );
        assert_eq!(
            source.reads_for(BLOCKS_FILE),
            vec![(0, archive.index().blob_file_bytes as usize)]
        );
    }

    #[derive(Debug, Default)]
    struct TransactionStateTestCoordinator {
        phase: u8,
        merged_rows: Vec<usize>,
        state_pointers: Vec<Option<usize>>,
        decompressed_pointers: Vec<Option<usize>>,
    }

    #[test]
    fn batch_barrier_transaction_state_keeps_storage_order_and_coordinator_phases() {
        let fixture = Fixture::build_with_first_storage_tx_indexes([1, 0]);
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let mut coordinator = TransactionStateTestCoordinator {
            phase: 7,
            state_pointers: vec![None; 2],
            decompressed_pointers: vec![None; 2],
            ..TransactionStateTestCoordinator::default()
        };
        let mut consumed = Vec::new();

        let stats = archive
            .process_borrowed_blocks_parallel_batch_barrier_with_transaction_state(
                0..2,
                OrderedParallelBlockConfig {
                    decode_workers: 2,
                    discard_rewards: true,
                    ..OrderedParallelBlockConfig::default()
                },
                1024,
                &mut coordinator,
                |_| (),
                |_, state, row_number, block, transaction_state: &mut [u8]| {
                    assert_eq!(state.phase, 7);
                    assert!(state.merged_rows.is_empty());
                    assert_eq!(transaction_state.len(), block.tx_count() as usize);
                    for (value, located) in transaction_state
                        .iter_mut()
                        .zip(block.storage_transaction_rows())
                    {
                        *value = u8::try_from(located.row.tx_index).unwrap() + 10;
                    }
                    if row_number == 0 {
                        assert_eq!(transaction_state, [11, 10]);
                    }
                    Ok((
                        transaction_state.as_ptr() as usize,
                        block.uncompressed_bytes().as_ptr() as usize,
                    ))
                },
                |state, row_number, (state_pointer, decompressed_pointer)| {
                    state.merged_rows.push(row_number);
                    state.state_pointers[row_number] = Some(state_pointer);
                    state.decompressed_pointers[row_number] = Some(decompressed_pointer);
                    Ok(())
                },
                |state, rows| {
                    assert_eq!(rows, 0..2);
                    assert_eq!(state.phase, 7);
                    assert_eq!(state.merged_rows, [0, 1]);
                    state.phase = 9;
                    Ok(())
                },
                |_, state, row_number, block, transaction_state: &[u8]| {
                    assert_eq!(state.phase, 9);
                    assert_eq!(state.merged_rows, [0, 1]);
                    assert_eq!(
                        state.state_pointers[row_number],
                        Some(transaction_state.as_ptr() as usize)
                    );
                    assert_eq!(
                        state.decompressed_pointers[row_number],
                        Some(block.uncompressed_bytes().as_ptr() as usize)
                    );
                    for (value, located) in transaction_state
                        .iter()
                        .zip(block.storage_transaction_rows())
                    {
                        assert_eq!(*value, u8::try_from(located.row.tx_index).unwrap() + 10);
                    }
                    Ok(transaction_state.to_vec())
                },
                |_, row_number, transaction_state| {
                    consumed.push((row_number, transaction_state));
                    Ok(())
                },
            )
            .unwrap();

        assert_eq!(consumed, [(0, vec![11, 10]), (1, vec![10])]);
        assert_eq!(stats.max_live_transaction_state_bytes, 3);
        assert_eq!(stats.transaction_state_buffer_growth_count, 2);
        assert_eq!(stats.transaction_state_buffer_reuse_count, 0);
        assert!(stats.max_retained_transaction_state_capacity_bytes >= 3);
    }

    #[test]
    fn batch_barrier_transaction_state_buffers_reset_and_reuse_across_batches() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let mut coordinator = Vec::new();

        let stats = archive
            .process_borrowed_blocks_parallel_batch_barrier_with_transaction_state(
                0..2,
                OrderedParallelBlockConfig {
                    max_blocks_per_batch: 1,
                    decode_workers: 1,
                    discard_rewards: true,
                    ..OrderedParallelBlockConfig::default()
                },
                1024,
                &mut coordinator,
                |_| (),
                |_, _, row_number, _, transaction_state: &mut [u8]| {
                    assert!(transaction_state.iter().all(|value| *value == 0));
                    transaction_state.fill(u8::try_from(row_number).unwrap() + 1);
                    Ok(transaction_state.as_ptr() as usize)
                },
                |state, _, pointer| {
                    state.push(pointer);
                    Ok(())
                },
                |_, _| Ok(()),
                |_, state, row_number, _, transaction_state: &[u8]| {
                    assert_eq!(state[row_number], transaction_state.as_ptr() as usize);
                    assert!(
                        transaction_state
                            .iter()
                            .all(|value| *value == u8::try_from(row_number).unwrap() + 1)
                    );
                    Ok(())
                },
                |_, _, ()| Ok(()),
            )
            .unwrap();

        assert_eq!(coordinator.len(), 2);
        assert_eq!(coordinator[0], coordinator[1]);
        assert_eq!(stats.batch_count, 2);
        assert_eq!(stats.transaction_state_buffer_growth_count, 1);
        assert_eq!(stats.transaction_state_buffer_reuse_count, 1);
        assert_eq!(stats.max_live_transaction_state_bytes, 2);
        assert!(stats.max_retained_transaction_state_capacity_bytes >= 2);
    }

    #[test]
    fn batch_barrier_transaction_state_prefix_is_checked_and_budgeted() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let rows = &archive.index().rows;
        let mut offsets = Vec::new();

        assert_eq!(
            prepare_batch_transaction_state_offsets(rows, &mut offsets, 1, 3).unwrap(),
            (3, 3)
        );
        assert_eq!(offsets, [0, 2, 3]);
        let valid_offsets = offsets.clone();

        let budget_error =
            prepare_batch_transaction_state_offsets(rows, &mut offsets, 1, 2).unwrap_err();
        assert!(matches!(budget_error, Error::InvalidManifest(_)));
        assert_eq!(offsets, valid_offsets);

        let overflow =
            prepare_batch_transaction_state_offsets(rows, &mut offsets, usize::MAX, usize::MAX)
                .unwrap_err();
        assert!(matches!(overflow, Error::Overflow(_)));
        assert_eq!(offsets, valid_offsets);
    }

    #[test]
    fn batch_barrier_transaction_state_budget_error_suppresses_both_stages() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let mut coordinator = Vec::<usize>::new();

        let error = archive
            .process_borrowed_blocks_parallel_batch_barrier_with_transaction_state(
                0..2,
                OrderedParallelBlockConfig {
                    decode_workers: 2,
                    ..OrderedParallelBlockConfig::default()
                },
                2,
                &mut coordinator,
                |_| (),
                |_, _, _, _, _: &mut [u8]| -> Result<()> {
                    panic!("a transaction-state budget error ran stage A")
                },
                |_, _, ()| panic!("a transaction-state budget error merged stage A"),
                |_, _| panic!("a transaction-state budget error finalized stage A"),
                |_, _, _, _, _: &[u8]| -> Result<()> {
                    panic!("a transaction-state budget error ran stage B")
                },
                |_, _, ()| panic!("a transaction-state budget error consumed stage B"),
            )
            .unwrap_err();

        assert!(matches!(error, Error::InvalidManifest(_)));
        assert!(error.to_string().contains("exceeding its 2-byte budget"));
        assert!(coordinator.is_empty());
    }

    #[test]
    fn batch_barrier_reuses_decompressed_row_slots_across_batches() {
        let fixture = Fixture::build();
        let source = CountingSource::new(fixture.source());
        let options = OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        };
        let archive = ArchiveReader::open_with_options(source.clone(), options).unwrap();
        source.clear();
        let mut coordinator = Vec::new();

        let stats = archive
            .process_borrowed_blocks_parallel_batch_barrier(
                0..2,
                OrderedParallelBlockConfig {
                    max_blocks_per_batch: 1,
                    decode_workers: 1,
                    discard_rewards: true,
                    ..OrderedParallelBlockConfig::default()
                },
                &mut coordinator,
                |_| (),
                |_, row_number, block| {
                    Ok((row_number, block.uncompressed_bytes().as_ptr() as usize))
                },
                |state, row_number, output| {
                    assert_eq!(output.0, row_number);
                    state.push(output.1);
                    Ok(())
                },
                |_, _| Ok(()),
                |_, state, row_number, block| {
                    assert_eq!(
                        state[row_number],
                        block.uncompressed_bytes().as_ptr() as usize
                    );
                    Ok(())
                },
                |_, _, ()| Ok(()),
            )
            .unwrap();

        assert_eq!(stats.batch_count, 2);
        assert_eq!(stats.read_call_count, 2);
        assert_eq!(stats.decompression_count, 2);
        assert_eq!(
            stats
                .decompressed_buffer_growth_count
                .checked_add(stats.decompressed_buffer_reuse_count),
            Some(2)
        );
        assert!(stats.decompressed_buffer_reuse_count >= 1);
        assert_eq!(source.reads_for(BLOCKS_FILE).len(), 2);
    }

    #[test]
    fn batch_barrier_stage_a_error_merges_nothing_and_skips_stage_b() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let completion_barrier = Arc::new(Barrier::new(2));
        let projected = Arc::new(AtomicUsize::new(0));
        let stage_b_visits = Arc::new(AtomicUsize::new(0));
        let project_barrier = Arc::clone(&completion_barrier);
        let projected_count = Arc::clone(&projected);
        let stage_b_count = Arc::clone(&stage_b_visits);
        let mut coordinator = Vec::new();

        let error = archive
            .process_borrowed_blocks_parallel_batch_barrier(
                0..2,
                OrderedParallelBlockConfig {
                    decode_workers: 2,
                    ..OrderedParallelBlockConfig::default()
                },
                &mut coordinator,
                |_| (),
                move |_, row_number, _| -> Result<()> {
                    project_barrier.wait();
                    projected_count.fetch_add(1, Ordering::SeqCst);
                    if row_number == 0 {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(Error::InvalidBlock {
                        slot: 101 + row_number as u64,
                        message: format!("stage A row {row_number} failed"),
                    })
                },
                |state, row_number, ()| {
                    state.push(row_number);
                    Ok(())
                },
                |_, _| panic!("a failed stage-A batch was finalized"),
                move |_, _, _, _| -> Result<()> {
                    stage_b_count.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
                |_, _, ()| panic!("a failed stage-A batch published stage B"),
            )
            .unwrap_err();

        assert!(matches!(error, Error::InvalidBlock { slot: 101, .. }));
        assert!(error.to_string().contains("stage A row 0 failed"));
        assert_eq!(projected.load(Ordering::SeqCst), 2);
        assert_eq!(stage_b_visits.load(Ordering::SeqCst), 0);
        assert!(coordinator.is_empty());
    }

    #[test]
    fn batch_barrier_stage_b_error_runs_no_ordered_stage_b_consumers() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let completion_barrier = Arc::new(Barrier::new(2));
        let stage_b_barrier = Arc::clone(&completion_barrier);
        let consumed = Arc::new(Mutex::new(Vec::new()));
        let ordered_consumed = Arc::clone(&consumed);
        let mut coordinator = Vec::new();

        let error = archive
            .process_borrowed_blocks_parallel_batch_barrier(
                0..2,
                OrderedParallelBlockConfig {
                    decode_workers: 2,
                    ..OrderedParallelBlockConfig::default()
                },
                &mut coordinator,
                |_| (),
                |_, row_number, _| Ok(row_number),
                |state, _, row_number| {
                    state.push(row_number);
                    Ok(())
                },
                |_, _| Ok(()),
                move |_, _, row_number, _| -> Result<()> {
                    stage_b_barrier.wait();
                    if row_number == 0 {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(Error::InvalidBlock {
                        slot: 101 + row_number as u64,
                        message: format!("stage B row {row_number} failed"),
                    })
                },
                move |_, row_number, ()| {
                    ordered_consumed.lock().unwrap().push(row_number);
                    Ok(())
                },
            )
            .unwrap_err();

        assert!(matches!(error, Error::InvalidBlock { slot: 101, .. }));
        assert!(error.to_string().contains("stage B row 0 failed"));
        assert!(consumed.lock().unwrap().is_empty());
    }

    #[test]
    fn batch_barrier_recycling_preserves_normal_storage_across_an_oversized_frame() {
        let normal = Vec::<u8>::with_capacity(4096);
        let normal_pointer = normal.as_ptr();
        let normal_capacity = normal.capacity();
        let oversized_bytes = normal_capacity.checked_add(1).unwrap();
        let mut buffer = BatchBarrierDecodedBuffer {
            bytes: normal,
            retained_buffer: None,
        };

        assert!(!buffer.prepare(oversized_bytes, normal_capacity));
        assert_eq!(
            buffer.retained_buffer.as_ref().map(Vec::as_ptr),
            Some(normal_pointer)
        );
        buffer.bytes.resize(oversized_bytes, 7);
        let retained =
            recycle_batch_barrier_buffers(std::slice::from_mut(&mut buffer), normal_capacity);

        assert!(buffer.retained_buffer.is_none());
        assert!(buffer.bytes.is_empty());
        assert_eq!(buffer.bytes.capacity(), normal_capacity);
        assert_eq!(buffer.bytes.as_ptr(), normal_pointer);
        assert_eq!(retained, normal_capacity);
    }

    #[test]
    fn ordered_compressed_buffers_keep_the_normal_allocation_across_an_oversized_frame() {
        let normal = Vec::<u8>::with_capacity(4096);
        let normal_pointer = normal.as_ptr();
        let normal_capacity = normal.capacity();
        let oversized_bytes = normal_capacity.checked_add(1).unwrap();
        let (mut oversized, retained) =
            ordered_compressed_read_buffer(normal, oversized_bytes, normal_capacity);
        assert_eq!(oversized.capacity(), 0);
        oversized.resize(oversized_bytes, 7);
        let recycled = recycle_ordered_compressed_buffer(OrderedReadyBatch {
            plan: OrderedParallelBatchPlan {
                row_start: 0,
                row_end: 1,
                compressed_offset: 0,
                compressed_len: oversized_bytes,
                declared_uncompressed_bytes: oversized_bytes as u64,
            },
            bytes: oversized,
            retained_buffer: retained,
        });
        assert!(recycled.is_empty());
        assert_eq!(recycled.capacity(), normal_capacity);
        assert_eq!(recycled.as_ptr(), normal_pointer);

        let (mut normal_read, retained) =
            ordered_compressed_read_buffer(recycled, 2048, normal_capacity);
        assert!(retained.is_none());
        normal_read.resize(2048, 9);
        let recycled = recycle_ordered_compressed_buffer(OrderedReadyBatch {
            plan: OrderedParallelBatchPlan {
                row_start: 0,
                row_end: 1,
                compressed_offset: 0,
                compressed_len: 2048,
                declared_uncompressed_bytes: 2048,
            },
            bytes: normal_read,
            retained_buffer: None,
        });
        assert!(recycled.is_empty());
        assert_eq!(recycled.capacity(), normal_capacity);
        assert_eq!(recycled.as_ptr(), normal_pointer);
    }

    #[test]
    fn ordered_worker_reuses_normal_decompression_storage_and_preserves_it_on_oversize() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let row = archive.index().rows[0];
        let compressed = archive
            .source
            .read_range(
                BLOCKS_FILE,
                row.compressed_offset,
                row.compressed_len as usize,
            )
            .unwrap();
        let expected = row.uncompressed_len as usize;
        let decompressed = Vec::with_capacity(expected);
        let retained = decompressed.capacity();
        let mut worker = OrderedParallelWorker {
            decompressor: None,
            decompressed,
            v3_scratch: V3DecodeScratch::default(),
            caller: (),
        };
        let retained_pointer = worker.decompressed.as_ptr();
        worker
            .decode_and_project(
                &archive,
                row,
                &compressed,
                0,
                true,
                retained,
                &|_, _, block| Ok(block.tx_count()),
            )
            .unwrap();
        assert!(worker.decompressed.is_empty());
        assert_eq!(worker.decompressed.as_ptr(), retained_pointer);
        assert_eq!(worker.decompressed.capacity(), retained);

        let mut worker = OrderedParallelWorker {
            decompressor: None,
            decompressed: Vec::with_capacity(128),
            v3_scratch: V3DecodeScratch::default(),
            caller: (),
        };
        let normal_pointer = worker.decompressed.as_ptr();
        worker
            .decode_and_project(&archive, row, &compressed, 0, true, 128, &|_, _, block| {
                Ok(block.tx_count())
            })
            .unwrap();
        assert!(worker.decompressed.is_empty());
        assert_eq!(worker.decompressed.capacity(), 128);
        assert_eq!(worker.decompressed.as_ptr(), normal_pointer);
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
                |_| (),
                |_, _, block| Ok(block.header().slot),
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
                |_| (),
                |_, _, block| Ok(block.header().slot),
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
                    ..OrderedParallelBlockConfig::default()
                },
                |_| (),
                |_, _, block| Ok(block.header().slot),
                |_, slot| {
                    slots.push(slot);
                    Ok(())
                },
            )
            .unwrap();

        assert_eq!(slots, vec![101, 102]);
        assert_eq!(stats.batch_count, 2);
        assert_eq!(stats.read_call_count, 2);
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
                |_| (),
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
                |_| (),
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
                |_| (),
                |_, _, block| Ok(block.header().slot),
                |row_number, _| {
                    Err(Error::WireProfileAudit(format!(
                        "stop while consuming row {row_number}"
                    )))
                },
            )
            .unwrap_err();

        assert!(matches!(error, Error::WireProfileAudit(_)));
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
                |_| (),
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
    fn transaction_index_permutation_preserves_storage_bindings_and_exposes_canonical_order() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let mut decoded = archive.read_block(0).unwrap();
        decoded.block.tx_rows[0].tx_index = 1;
        decoded.block.tx_rows[1].tx_index = 0;
        let bytes = wincode::config::serialize(&decoded.block, wincode_leb128_config()).unwrap();
        let mut row = decoded.index_row;
        row.uncompressed_len = bytes.len() as u32;

        let borrowed = archive
            .decode_uncompressed_block_borrowed(row, &bytes, false)
            .unwrap();
        assert_eq!(
            borrowed
                .tx_rows()
                .map(|row| row.tx_index)
                .collect::<Vec<_>>(),
            vec![1, 0],
        );
        let (storage_rows, allocations) =
            crate::test_allocations::count_current_thread_allocations(|| {
                let mut rows = borrowed.storage_transaction_rows();
                assert_eq!(rows.len(), 2);
                let first = rows.next().unwrap();
                let second = rows.next().unwrap();
                assert!(rows.next().is_none());
                [first, second]
            });
        assert_eq!(allocations, 0);
        assert_eq!(
            storage_rows.map(|location| {
                (
                    location.row.tx_index,
                    location.storage_position,
                    location.first_signature_offset,
                )
            }),
            [(1, 0, 0), (0, 1, 2)],
        );
        let borrowed_order = borrowed.transaction_row_order();
        assert!(!borrowed_order.storage_order_is_canonical());
        assert_eq!(borrowed_order.len(), 2);
        assert!(!borrowed_order.is_empty());
        assert_eq!(
            borrowed_order
                .canonical_rows()
                .iter()
                .map(|location| location.row.tx_index)
                .collect::<Vec<_>>(),
            vec![0, 1],
        );
        assert_eq!(
            borrowed_order
                .canonical_rows()
                .iter()
                .map(|location| (location.storage_position, location.first_signature_offset))
                .collect::<Vec<_>>(),
            vec![(1, 2), (0, 0)],
        );
        assert_eq!(
            borrowed_order.row_for_tx_index(0).unwrap().storage_position,
            1,
        );
        assert!(borrowed_order.row_for_tx_index(2).is_none());
        drop(borrowed);

        let decoded = archive.decode_uncompressed_block(row, &bytes).unwrap();
        assert_eq!(decoded.transaction_row_order().unwrap(), borrowed_order);
        let filter = archive.compile_pubkey_filter([RAW_KEY]).unwrap();
        let scanned = archive.scan_decoded_block(&filter, decoded).unwrap();
        assert_eq!(
            scanned
                .transactions
                .iter()
                .map(|transaction| transaction.tx_index)
                .collect::<Vec<_>>(),
            vec![0, 1],
        );
        assert_eq!(scanned.transactions[0].signatures.first_ordinal, 2);
        assert_eq!(scanned.transactions[1].signatures.first_ordinal, 0);
        assert_eq!(
            archive
                .read_transaction_signatures(scanned.transactions[0].signatures)
                .unwrap(),
            vec![[9u8; 64]],
        );
        assert_eq!(
            archive
                .read_transaction_signatures(scanned.transactions[1].signatures)
                .unwrap(),
            vec![[7u8; 64], [70u8; 64]],
        );
    }

    #[test]
    fn canonical_storage_transaction_rows_stream_without_allocating() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let mut blocks = archive.borrowed_blocks_without_rewards_range(0..1).unwrap();
        let block = blocks.next_block().unwrap().unwrap();
        assert!(!block.uses_owned_fallback());

        let (locations, allocations) =
            crate::test_allocations::count_current_thread_allocations(|| {
                let mut rows = block.storage_transaction_rows();
                assert_eq!(rows.len(), 2);
                let first = rows.next().unwrap();
                let second = rows.next().unwrap();
                assert!(rows.next().is_none());
                [first, second]
            });

        assert_eq!(allocations, 0);
        assert_eq!(
            locations.map(|location| {
                (
                    location.row.tx_index,
                    location.storage_position,
                    location.first_signature_offset,
                )
            }),
            [(0, 0, 0), (1, 1, 2)],
        );
    }

    #[test]
    fn transaction_index_validation_rejects_duplicates_and_out_of_range() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();

        for (indexes, expected) in [
            ([0, 0], "transaction row 1 repeats tx_index 0"),
            ([0, 2], "transaction row 1 has tx_index 2, outside 0..2"),
        ] {
            let mut decoded = archive.read_block(0).unwrap();
            decoded.block.tx_rows[0].tx_index = indexes[0];
            decoded.block.tx_rows[1].tx_index = indexes[1];
            let bytes =
                wincode::config::serialize(&decoded.block, wincode_leb128_config()).unwrap();
            let mut row = decoded.index_row;
            row.uncompressed_len = bytes.len() as u32;

            let owned_error = archive.decode_uncompressed_block(row, &bytes).unwrap_err();
            let borrowed_error = archive
                .decode_uncompressed_block_borrowed(row, &bytes, false)
                .unwrap_err();
            assert_eq!(owned_error.to_string(), borrowed_error.to_string());
            assert!(owned_error.to_string().contains(expected));
        }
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
            assert_eq!(decoded.header().slot, 777);
            assert_eq!(decoded.tx_rows_len(), 0);
        }

        let compressed = zstd::bulk::compress(&bytes, 3).unwrap();
        let mut compressed_row = row;
        compressed_row.compressed_len = compressed.len() as u32;
        let mut worker = OrderedParallelWorker {
            decompressor: None,
            decompressed: Vec::new(),
            v3_scratch: V3DecodeScratch::default(),
            caller: (),
        };
        let projected = worker
            .decode_and_project(
                &archive,
                compressed_row,
                &compressed,
                9,
                true,
                0,
                &|_, row_number, decoded| {
                    assert_eq!(row_number, 9);
                    assert_eq!(decoded.header().slot, 777);
                    Ok(decoded.uses_owned_fallback())
                },
            )
            .unwrap();
        assert!(projected.output);
        assert!(projected.used_owned_schema_fallback);
        assert_eq!(worker.decompressed.capacity(), 0);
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
        assert!(
            !source
                .reads_for(CURRENT_TYPED_ERRORS_MARKER_FILE)
                .is_empty()
        );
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
    fn all_block_decoders_reject_concatenated_zstd_frames() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let mut row = archive.index().rows[0];
        let blocks = fs::read(fixture.directory.path().join(BLOCKS_FILE)).unwrap();
        let mut concatenated = blocks[..row.compressed_len as usize].to_vec();
        concatenated.extend_from_slice(&zstd::bulk::compress(b"second-frame", 3).unwrap());
        row.compressed_len = concatenated.len() as u32;

        let error = archive
            .decode_compressed_block(row, &concatenated)
            .unwrap_err();
        assert!(error.to_string().contains("first zstd frame"));

        let mut decompressor = zstd::bulk::Decompressor::new().unwrap();
        let mut decompressed = Vec::new();
        let mut v3_scratch = V3DecodeScratch::default();
        let error = archive
            .decode_compressed_block_reusing(
                row,
                &concatenated,
                &mut decompressor,
                &mut decompressed,
                &mut v3_scratch,
            )
            .unwrap_err();
        assert!(error.to_string().contains("first zstd frame"));

        let error = archive
            .decode_compressed_block_borrowed_reusing(
                row,
                &concatenated,
                &mut decompressor,
                &mut decompressed,
                &mut v3_scratch,
                false,
            )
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
                |_| (),
                |_, _, _| Ok(()),
                |_, ()| Ok(()),
            )
            .unwrap_err();
        assert!(error.to_string().contains("first zstd frame"));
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
        assert!(decode_hot_metadata_record(&mut historical.clone(), 0, 1, true).is_err());
        let decoded = decode_hot_metadata_record(&mut historical, 0, 1, false).unwrap();
        let ArchiveV2HotMetaRecord::Genesis(genesis) = decoded else {
            panic!("historical tag did not decode as Genesis");
        };
        assert_eq!(genesis.genesis_bin_len, 17);
        assert_eq!(historical[0], ARCHIVE_V2_HOT_META_GENESIS_TAG);

        for (epoch, position) in [(0, 0), (0, 2), (1, 1)] {
            let mut out_of_scope = canonical.clone();
            out_of_scope[0] = HISTORICAL_EPOCH0_HOT_META_GENESIS_TAG;
            assert!(matches!(
                decode_hot_metadata_record(&mut out_of_scope, epoch, position, false),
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
            decode_hot_metadata_record(&mut malformed, 0, 1, false),
            Err(Error::InvalidMetadata(message)) if message.contains("decode record 1")
        ));
        assert_eq!(malformed[0], ARCHIVE_V2_HOT_META_GENESIS_TAG);
    }

    #[test]
    fn metadata_frame_decoder_rejects_trailing_bytes_after_tag_normalization() {
        let record = ArchiveV2HotMetaRecord::Genesis(compatibility_test_genesis());
        let canonical = wincode::config::serialize(&record, wincode_leb128_config()).unwrap();

        for first_tag in [
            ARCHIVE_V2_HOT_META_GENESIS_TAG,
            HISTORICAL_EPOCH0_HOT_META_GENESIS_TAG,
        ] {
            let mut frame = canonical.clone();
            frame[0] = first_tag;
            frame.push(0xff);
            assert!(matches!(
                decode_hot_metadata_record(&mut frame, 0, 1, false),
                Err(Error::InvalidMetadata(message)) if message.contains("decode record 1")
            ));
        }
    }

    #[test]
    fn metadata_frame_decoder_rejects_hostile_footer_preallocation() {
        let record = ArchiveV2HotMetaRecord::Footer(WincodeArchiveV2Footer::default());
        let mut frame = wincode::config::serialize(&record, wincode_leb128_config()).unwrap();
        assert_eq!(frame.last(), Some(&0));
        let hostile_count = wincode::config::serialize(&u64::MAX, wincode_leb128_config()).unwrap();
        frame.splice(frame.len() - 1..frame.len(), hostile_count);

        assert!(matches!(
            decode_hot_metadata_record(&mut frame, 1, 1, false),
            Err(Error::InvalidMetadata(message)) if message.contains("preallocation")
        ));
    }

    #[test]
    fn historical_metadata_payload_padding_keeps_frame_lengths_strict() {
        let record = ArchiveV2HotMetaRecord::Footer(WincodeArchiveV2Footer::default());
        let mut payload = wincode::config::serialize(&record, wincode_leb128_config()).unwrap();
        assert_eq!(payload[1], 0);
        payload.splice(1..2, [0x80, 0]);
        assert!(
            wincode::config::deserialize_exact::<ArchiveV2HotMetaRecord, _>(
                &payload,
                wincode_leb128_config()
            )
            .is_err()
        );
        assert!(matches!(
            decode_hot_metadata_record(&mut payload, 1, 1, false).unwrap(),
            ArchiveV2HotMetaRecord::Footer(_)
        ));
        assert!(read_frame(&mut [0x80, 0].as_slice(), 1024).is_err());
    }

    #[test]
    fn historical_owned_metadata_padding_reads_current_and_compatibility_profiles() {
        let fixture = Fixture::build();
        let archive = ArchiveReader::open(fixture.source()).unwrap();
        let mut block = archive.read_block(1).unwrap().block;
        let mut row = block.tx_rows[0];
        let MetadataState::Decoded(mut value) = metadata_state(
            &block,
            &row,
            block.header.slot,
            true,
            ArchiveV2MetadataWireProfile::CurrentTypedErrorsV1,
        )
        .unwrap() else {
            panic!("fixture metadata is decoded");
        };
        for has_error in [false, true] {
            value.err = has_error.then_some(
                blockzilla_compact::CompactTransactionError::InstructionError(
                    0,
                    blockzilla_compact::CompactInstructionError::Custom(0),
                ),
            );
            value.fee = 0;
            let canonical =
                wincode::config::serialize(value.as_ref(), wincode_leb128_config()).unwrap();
            let fee_offset = wincode::config::serialize(&value.err, wincode_leb128_config())
                .unwrap()
                .len();
            block.metadata_bytes = canonical.clone();
            block
                .metadata_bytes
                .splice(fee_offset..fee_offset + 1, [0x80, 0]);
            if has_error {
                block.metadata_bytes.splice(4..5, [0x80, 0]);
            }
            row.metadata_offset = 0;
            row.metadata_len = block.metadata_bytes.len() as u32;
            for profile in [
                ArchiveV2MetadataWireProfile::CurrentTypedErrorsV1,
                ArchiveV2MetadataWireProfile::UnmarkedHistoricalCompatibility,
            ] {
                let MetadataState::Decoded(decoded) =
                    metadata_state(&block, &row, block.header.slot, true, profile).unwrap()
                else {
                    panic!("historical source metadata remains decoded");
                };
                assert_eq!(
                    wincode::config::serialize(decoded.as_ref(), wincode_leb128_config()).unwrap(),
                    canonical
                );
            }
        }
    }

    #[test]
    fn metadata_frame_reader_rejects_a_non_minimal_length_varint() {
        assert!(matches!(
            read_frame(&mut [0x80, 0x00].as_slice(), 1024),
            Err(Error::InvalidMetadata(message)) if message.contains("non-minimal varint")
        ));
    }

    #[test]
    fn transaction_metadata_decoder_rejects_trailing_bytes() {
        let metadata = CompactMetaV1 {
            err: None,
            fee: 5000,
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
            compute_units_consumed: Some(42),
            cost_units: None,
        };
        let mut metadata_bytes =
            wincode::config::serialize(&metadata, wincode_leb128_config()).unwrap();
        metadata_bytes.push(0xff);
        let row = ArchiveV2HotTxRow {
            tx_index: 3,
            flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA,
            message_offset: 0,
            message_len: 0,
            metadata_offset: 0,
            metadata_len: metadata_bytes.len() as u32,
            signature_count: 0,
            reserved: [0; 3],
        };
        let block = ArchiveV2HotBlockBlob {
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
            tx_rows: vec![row],
            message_bytes: Vec::new(),
            metadata_bytes,

            consensus_block_id: None,
            block_markers: Vec::new(),
        };

        assert!(matches!(
            metadata_state(
                &block,
                &row,
                101,
                true,
                ArchiveV2MetadataWireProfile::CurrentTypedErrorsV1,
            ),
            Err(Error::InvalidBlock { slot: 101, message })
                if message.contains("decode metadata for tx 3")
        ));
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
            &manifest,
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
            &manifest,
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
        let profile = ArchiveV2WireProfile::PostUnknownInstructionFallbacksV1;
        let marker = crate::wire_profile_marker(profile);
        fs::write(
            root.join(&marker.name),
            crate::wire_profile_marker_bytes(profile),
        )
        .unwrap();
        files.push(marker);
        let metadata_marker = crate::metadata_wire_profile::current_typed_errors_marker();
        fs::write(
            root.join(&metadata_marker.name),
            crate::CURRENT_TYPED_ERRORS_MARKER_BYTES,
        )
        .unwrap();
        files.push(metadata_marker);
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

    fn write_u32_varint(output: &mut Vec<u8>, mut value: u32) {
        while value >= 0x80 {
            output.push((value as u8) | 0x80);
            value >>= 7;
        }
        output.push(value as u8);
    }
}
