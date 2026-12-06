//! Sequential source-neutral instruction projection for Compact V2 archives.
//!
//! This is the reference adapter. It uses the admitted `ArchiveReader`, keeps
//! bounded registry chunks or one policy-bounded complete registry across the
//! scan, reads each block signature window once, and publishes only through
//! `OrderedBlockPublisher`.

mod indexed_tokens;
mod registry_cache;

use registry_cache::{RegistryPageResolver, SharedRegistryPages};

use std::{
    cell::Cell,
    collections::{HashMap, VecDeque},
    mem::size_of,
    ops::Range,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use crate::query_keys::BoundQueryKeys;
use blockzilla_archive_v2::{
    ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE, ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
    ARCHIVE_V2_TX_FLAG_HAS_ERROR, ARCHIVE_V2_TX_FLAG_HAS_INNER_IX,
    ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES, ARCHIVE_V2_TX_FLAG_HAS_METADATA,
    ARCHIVE_V2_TX_FLAG_MESSAGE_V0, ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK,
    ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK, ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE, ArchiveV2HotTxRow,
};
use blockzilla_compact::{CompactTokenBalance, OwnedCompactRecentBlockhash};
use blockzilla_model::{
    ArchiveFormat, ArchiveInstructionSource, BlockHeader, BlockPrecheck, BlockSink, BlockView,
    CanonicalBlock, CanonicalTransaction, CoverageReason, CpiCoverage, Error as QueryError,
    ExecutionStatus, InstructionCoordinate, InstructionCoverage, InstructionDataCoverage,
    InstructionDataRequirement, OrderedBlockPublisher, RecordedTokenBalance, ResolvedInstruction,
    ScanIoReceipt, ScanReceipt, ScanRequest, SourceIdentity, SourceVerification,
    TokenBalanceCoverage, TokenBalanceRequirement, TokenBalanceSide, TransactionHeader,
};
use blockzilla_primitives::CompactPubkey;
use thiserror::Error;

use crate::blockhash::blockhash_registry_offset;
use crate::{
    ArchiveReader, ArchiveReaderSourceKind, BlockhashResolver, BlockhashResolverError,
    CompactV2ExecutionStatus, CompactV2MessageProjectionError, CompactV2MessageProjector,
    CompactV2MetadataProjectionError, CompactV2MetadataProjectionLimits,
    CompactV2MetadataProjector, MAX_BLOCKHASH_REGISTRY_BYTES, MAX_ORDERED_PARALLEL_DECODE_WORKERS,
    MAX_ORDERED_PARALLEL_RETAINED_DECOMPRESSED_BYTES, MAX_SIGNED_MESSAGE_CANDIDATE_COMBINATIONS,
    MAX_VOTE_HASH_REGISTRY_BYTES, OrderedParallelBlockConfig, OrderedParallelBlockStats,
    PreviousBlockhashTail, PreviousBlockhashTailSchema, ProjectedCompactV2Message,
    ProjectedCompactV2MessageVersion, RangeSource, SignedInstructionCandidates,
    SignedMessageCandidates, SignedMessageError, SignedMessageVersion, VoteHashRegistry,
    VoteHashResolver, parse_previous_blockhash_tail,
};

const REGISTRY_KEY_BYTES: usize = 32;
const SIGNATURE_BYTES: usize = 64;
const REGISTRY_KEYS_PER_CHUNK: usize = 2_048;
const REGISTRY_CACHE_CHUNKS: usize = 8;
const PREVIOUS_BLOCKHASH_RECORDS: usize = 300;
const MAX_SIGNATURE_BYTES_PER_BLOCK: usize = 256 * 1024 * 1024;
/// Keep one sequential signature request within the public range gateway cap.
const MAX_SIGNATURE_BATCH_BYTES: usize = 32 << 20;

/// Maximum retained public-key payload bytes in the registry chunk cache.
///
/// This value does not include `HashMap`, `Vec`, or allocator overhead.
pub const COMPACT_V2_QUERY_REGISTRY_RETAINED_KEY_BYTES: usize =
    REGISTRY_KEYS_PER_CHUNK * REGISTRY_KEY_BYTES * REGISTRY_CACHE_CHUNKS;

/// Maximum compressed allocation tokens retained by a parallel Compact V2 scan.
pub const COMPACT_V2_PARALLEL_COMPRESSED_BUFFERS: usize = 3;
/// Maximum block projections retained before the ordered consumer receives them.
pub const COMPACT_V2_PARALLEL_MAX_BLOCKS_PER_BATCH: usize = 64;
/// Maximum declared decompressed bytes retained in one parallel batch.
pub const COMPACT_V2_PARALLEL_UNCOMPRESSED_BATCH_BYTES: usize = 32 * 1024 * 1024;
/// Maximum payload retained by each of the two reusable projection buffers.
pub const COMPACT_V2_PROJECTION_SCRATCH_RETAINED_BYTES: usize = 1024 * 1024;
/// Default limit for one immutable registry used by one dense scan.
pub const DEFAULT_COMPACT_V2_FULL_REGISTRY_BYTES: u64 = 1 << 30;
/// Default threshold: small partial scans keep the sparse cache below this
/// transaction count.
pub const COMPACT_V2_PARTIAL_REGISTRY_PREFETCH_MIN_TRANSACTIONS: u64 = 1_000_000;
/// Largest source read used to prefetch the shared registry.
pub const COMPACT_V2_REGISTRY_PREFETCH_READ_BYTES: usize = 32 * 1024 * 1024;
/// A pipeline stage is saturated when its busy time is at least
/// `NUMERATOR / DENOMINATOR` (two thirds) of the scan wall time.
const LIMITING_STAGE_BUSY_NUMERATOR: u128 = 2;
const LIMITING_STAGE_BUSY_DENOMINATOR: u128 = 3;

/// Policy for automatic full-registry prefetch during a sequential scan.
///
/// A nonzero limit permits one complete immutable registry when the request is
/// a full archive scan or contains at least
/// [`Self::min_requested_transactions`] transactions (default one million).
/// The request must select fields that need public-key resolution, and the
/// exact registry payload must fit the supplied limit. A zero-byte limit keeps
/// the bounded eight-chunk LRU path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactV2RegistryReadPolicy {
    max_full_registry_bytes: u64,
    min_requested_transactions: u64,
}

impl CompactV2RegistryReadPolicy {
    /// Disable full-registry prefetch.
    pub const fn sparse_only() -> Self {
        Self {
            max_full_registry_bytes: 0,
            min_requested_transactions: COMPACT_V2_PARTIAL_REGISTRY_PREFETCH_MIN_TRANSACTIONS,
        }
    }

    /// Permit automatic prefetch up to the supplied complete-registry size.
    pub const fn with_full_registry_limit(max_full_registry_bytes: u64) -> Self {
        Self {
            max_full_registry_bytes,
            min_requested_transactions: COMPACT_V2_PARTIAL_REGISTRY_PREFETCH_MIN_TRANSACTIONS,
        }
    }

    /// Permit the complete registry for a partial scan with at least
    /// `transactions` requested transactions. Full scans ignore this value.
    /// The default is [`COMPACT_V2_PARTIAL_REGISTRY_PREFETCH_MIN_TRANSACTIONS`].
    pub const fn with_min_requested_transactions(mut self, transactions: u64) -> Self {
        self.min_requested_transactions = transactions;
        self
    }

    pub const fn max_full_registry_bytes(self) -> u64 {
        self.max_full_registry_bytes
    }

    /// Smallest requested-transaction count that permits the complete
    /// registry for a partial scan.
    pub const fn min_requested_transactions(self) -> u64 {
        self.min_requested_transactions
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactV2ParallelRegistryMode {
    /// One complete immutable registry is shared across all workers.
    SharedFull,
    /// Each worker uses a bounded cache. Sources with cheap positional reads
    /// also share smaller pages across workers.
    SparseWorkerCache,
    /// Indexed token output resolves keys through one bounded consumer cache.
    SparseConsumerCache,
}

impl std::fmt::Display for CompactV2ParallelRegistryMode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SharedFull => formatter.write_str("shared-full"),
            Self::SparseWorkerCache => formatter.write_str("sparse-worker-cache"),
            Self::SparseConsumerCache => formatter.write_str("sparse-consumer-cache"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactV2ParallelRegistryReceipt {
    pub mode: CompactV2ParallelRegistryMode,
    /// Bounded source calls used by the one-pass complete-registry prefetch.
    pub prefetch_read_calls: u64,
    /// Source bytes used by the one-pass complete-registry prefetch.
    pub prefetch_read_bytes: u64,
    /// Maximum retained registry payload across the shared and local caches.
    pub resident_bound_bytes: u64,
}

/// Worker selection for an ordered parallel Compact V2 scan.
///
/// The scan keeps one monotonic source reader and publishes results in exact
/// block-index order. Workers borrow current-schema transaction lanes from
/// recycled decompression storage while they build the owned canonical
/// projection required by the common query SDK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactV2ParallelScanConfig {
    /// Remote compressed window; None selects the legacy download batches.
    pub network_input: Option<crate::NetworkInputConfig>,
    /// Parallel zstd-decode and canonical-projection workers.
    pub workers: usize,
    /// Largest complete registry that can be shared by all workers. Zero
    /// keeps the sparse worker-local cache. A nonzero limit applies to full
    /// scans and partial scans with at least `full_registry_min_transactions`
    /// requested transactions.
    pub max_full_registry_bytes: u64,
    /// Smallest requested-transaction count for which a partial scan loads
    /// one shared complete registry. Full scans ignore this value. The
    /// default is [`COMPACT_V2_PARTIAL_REGISTRY_PREFETCH_MIN_TRANSACTIONS`].
    pub full_registry_min_transactions: u64,
}

impl CompactV2ParallelScanConfig {
    pub const fn new(workers: usize) -> Self {
        Self {
            workers,
            network_input: Some(crate::NetworkInputConfig {
                workers: 8,
                range_bytes: 32 * 1024 * 1024,
                max_buffer_bytes: 256 * 1024 * 1024,
            }),
            max_full_registry_bytes: DEFAULT_COMPACT_V2_FULL_REGISTRY_BYTES,
            full_registry_min_transactions: COMPACT_V2_PARTIAL_REGISTRY_PREFETCH_MIN_TRANSACTIONS,
        }
    }

    pub const fn with_full_registry_limit(mut self, bytes: u64) -> Self {
        self.max_full_registry_bytes = bytes;
        self
    }

    /// Load one shared complete registry for a partial scan with at least
    /// `transactions` requested transactions.
    ///
    /// A lower value lets a bounded indexer range read the registry once,
    /// instead of many sparse chunk reads in each worker. The registry must
    /// still fit [`Self::max_full_registry_bytes`] and the request must
    /// resolve public keys.
    pub const fn with_full_registry_min_transactions(mut self, transactions: u64) -> Self {
        self.full_registry_min_transactions = transactions;
        self
    }

    pub const fn with_network_input(
        mut self,
        network_input: Option<crate::NetworkInputConfig>,
    ) -> Self {
        self.network_input = network_input;
        self
    }
}

impl Default for CompactV2ParallelScanConfig {
    fn default() -> Self {
        let workers = thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .min(MAX_ORDERED_PARALLEL_DECODE_WORKERS);
        Self::new(workers)
    }
}

/// Common query receipt plus bounded parallel-pipeline measurements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactV2ParallelScanReceipt {
    pub scan: ScanReceipt,
    pub pipeline: OrderedParallelBlockStats,
    /// Worker count supplied in [`CompactV2ParallelScanConfig`].
    pub requested_workers: usize,
    /// Distinct private-pool workers that decoded at least one block.
    pub effective_workers: usize,
    /// Peak simultaneous decode-and-project callbacks.
    pub max_active_workers: usize,
    pub compressed_buffer_count: usize,
    /// Largest owned canonical payload for one projected block.
    pub max_projected_block_bytes: u64,
    /// Largest owned canonical payload waiting for ordered delivery.
    pub max_projected_batch_bytes: u64,
    pub registry: CompactV2ParallelRegistryReceipt,
    pub signature_read_wall_time: Duration,
    pub signature_assign_wall_time: Duration,
    /// Canonical validation and the application sink, excluding signature reads.
    pub publish_wall_time: Duration,
    /// Wall time of the complete scan call, from the request checks to the
    /// final receipt. It includes registry and query-key setup reads.
    pub elapsed_wall_time: Duration,
}

impl CompactV2ParallelScanReceipt {
    /// Return the pipeline stage that most likely limited this scan.
    ///
    /// A stage is saturated when its busy time is at least two thirds of
    /// [`Self::elapsed_wall_time`]. The rule checks the stages in this order:
    ///
    /// 1. [`CompactV2PipelineStage::OrderedConsumer`] when
    ///    `signature_read_wall_time + signature_assign_wall_time +
    ///    publish_wall_time` is saturated. This sum includes the application
    ///    sink. The ordered thread is checked first, because more workers
    ///    cannot make it faster.
    /// 2. [`CompactV2PipelineStage::DecodeProject`] when the worker busy sum
    ///    `pipeline.worker_decompress_decode_sum_time +
    ///    pipeline.worker_projection_sum_time`, divided by
    ///    `effective_workers`, is saturated.
    /// 3. [`CompactV2PipelineStage::Input`] in all other cases. The scan then
    ///    waited mostly for source reads or setup reads. A scan with zero
    ///    elapsed time also gives `Input`. With no used worker, rule 2 does
    ///    not apply.
    ///
    /// This is a heuristic from coarse wall-time counters. It does not
    /// measure queue waits directly.
    pub fn limiting_stage(&self) -> CompactV2PipelineStage {
        let elapsed = self.elapsed_wall_time.as_nanos();
        // busy / lanes >= elapsed * 2 / 3, without a division.
        let saturated = |busy: u128, lanes: u128| {
            elapsed != 0
                && busy.saturating_mul(LIMITING_STAGE_BUSY_DENOMINATOR)
                    >= elapsed
                        .saturating_mul(LIMITING_STAGE_BUSY_NUMERATOR)
                        .saturating_mul(lanes)
        };
        let consumer_busy = self
            .signature_read_wall_time
            .as_nanos()
            .saturating_add(self.signature_assign_wall_time.as_nanos())
            .saturating_add(self.publish_wall_time.as_nanos());
        if saturated(consumer_busy, 1) {
            return CompactV2PipelineStage::OrderedConsumer;
        }
        let worker_busy = self
            .pipeline
            .worker_decompress_decode_sum_time
            .as_nanos()
            .saturating_add(self.pipeline.worker_projection_sum_time.as_nanos());
        if self.effective_workers != 0 && saturated(worker_busy, self.effective_workers as u128) {
            return CompactV2PipelineStage::DecodeProject;
        }
        CompactV2PipelineStage::Input
    }
}

/// One stage of the ordered parallel Compact V2 pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CompactV2PipelineStage {
    /// Source reads and setup reads. This is also the result when no stage
    /// is saturated.
    Input,
    /// Parallel zstd expansion, block decode, canonical projection, and the
    /// caller's parallel map callback.
    DecodeProject,
    /// The one ordered thread: signature reads and assignment, publication
    /// checks, and the application sink or consume callback.
    OrderedConsumer,
}

impl std::fmt::Display for CompactV2PipelineStage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Input => formatter.write_str("input"),
            Self::DecodeProject => formatter.write_str("decode-project"),
            Self::OrderedConsumer => formatter.write_str("ordered-consumer"),
        }
    }
}

#[derive(Debug, Error)]
pub enum CompactV2InstructionSourceError {
    #[error("Compact V2 reader error: {0}")]
    Reader(#[from] crate::Error),

    #[error("Compact V2 range source error: {0}")]
    RangeSource(#[from] crate::SourceError),

    #[error("Compact V2 message projection error: {0}")]
    Message(#[from] CompactV2MessageProjectionError),

    #[error("Compact V2 metadata projection error: {0}")]
    Metadata(#[from] CompactV2MetadataProjectionError),

    #[error("Compact V2 signed-message error: {0}")]
    SignedMessage(#[from] SignedMessageError),

    #[error("Compact V2 blockhash error: {0}")]
    Blockhash(#[from] BlockhashResolverError),

    #[error("Compact V2 sidecar {object} is required for {purpose}")]
    MissingSidecar {
        object: &'static str,
        purpose: &'static str,
    },

    #[error("invalid Compact V2 instruction source: {0}")]
    Invalid(String),
}

#[derive(Debug, Error)]
enum CompactV2ParallelScanError {
    #[error("parallel Compact V2 reader failed")]
    Reader(#[from] crate::Error),
    #[error("parallel Compact V2 projection failed")]
    Projection(#[from] CompactV2InstructionSourceError),
    #[error(transparent)]
    Query(#[from] QueryError),
}

impl CompactV2ParallelScanError {
    fn into_query_error(self) -> QueryError {
        match self {
            Self::Query(error) => error,
            other => source_error(other),
        }
    }
}

pub type CompactV2InstructionSourceResult<T> =
    std::result::Result<T, CompactV2InstructionSourceError>;

/// A sequential `ArchiveInstructionSource` over one admitted Compact V2 reader.
///
/// `first_slot` is explicit. The Compact V2 generation manifest records
/// `epoch` and `slots_per_epoch`, but it does not record a warm-up-aware first
/// slot. The adapter never derives this value with `epoch * slots_per_epoch`.
/// When `signatures.bin` exists, the adapter reads one signature window for
/// each non-empty block when primary signatures or instruction data are
/// requested. A selected ambiguous instruction uses this read as its exact
/// signature proof.
#[derive(Debug)]
pub struct CompactV2InstructionSource<S> {
    reader: ArchiveReader<S>,
    identity: SourceIdentity,
    context: ExactContext,
    projection_scratch: TransactionProjectionScratch,
}

impl<S: RangeSource> CompactV2InstructionSource<S> {
    pub fn new(
        reader: ArchiveReader<S>,
        first_slot: u64,
    ) -> CompactV2InstructionSourceResult<Self> {
        let block_count = u32::try_from(reader.index().rows.len()).map_err(|_| {
            CompactV2InstructionSourceError::Invalid(
                "block row count exceeds the source-neutral u32 limit".into(),
            )
        })?;
        let last_slot = first_slot
            .checked_add(reader.slots_per_epoch().saturating_sub(1))
            .ok_or_else(|| {
                CompactV2InstructionSourceError::Invalid(
                    "explicit epoch slot range overflows u64".into(),
                )
            })?;
        if reader.slots_per_epoch() == 0 {
            return Err(CompactV2InstructionSourceError::Invalid(
                "slots_per_epoch is zero".into(),
            ));
        }
        if let Some(row) = reader
            .index()
            .rows
            .iter()
            .find(|row| row.slot < first_slot || row.slot > last_slot)
        {
            return Err(CompactV2InstructionSourceError::Invalid(format!(
                "block slot {} is outside explicit epoch slots {first_slot}..={last_slot}",
                row.slot
            )));
        }

        let (verification, binding) = match reader.source_kind() {
            ArchiveReaderSourceKind::PublishedManifest => {
                return Err(CompactV2InstructionSourceError::Invalid(
                    "publication-manifest readers are retired; reopen the archive as a pinned local or strong-ETag object set"
                        .into(),
                ));
            }
            ArchiveReaderSourceKind::OperatorTrusted => (
                SourceVerification::OperatorTrusted,
                Some(format!(
                    "operator-trusted-candidate-id={}",
                    reader.generation_label()
                )),
            ),
            ArchiveReaderSourceKind::ObjectSetBound => (
                SourceVerification::ObjectSetBound,
                reader
                    .archive_descriptor()
                    .and_then(|descriptor| descriptor.source_binding.object_set_id())
                    .map(str::to_owned),
            ),
        };
        let identity = SourceIdentity {
            format: ArchiveFormat::CompactV2,
            label: reader.generation_label().to_owned(),
            cluster_id: Some(reader.cluster_id().to_owned()),
            epoch: reader.epoch(),
            first_slot,
            slots_per_epoch: reader.slots_per_epoch(),
            block_count,
            verification,
            binding,
        };

        Ok(Self {
            reader,
            identity,
            context: ExactContext::default(),
            projection_scratch: TransactionProjectionScratch::default(),
        })
    }

    pub const fn reader(&self) -> &ArchiveReader<S> {
        &self.reader
    }

    pub fn into_reader(self) -> ArchiveReader<S> {
        self.reader
    }

    /// Release a complete registry image retained by an earlier dense scan.
    pub fn release_full_registry(&mut self) -> bool {
        self.context.shared_registry.take().is_some()
    }

    /// Release a complete registry image when it exceeds `max_bytes`.
    pub fn release_full_registry_above(&mut self, max_bytes: u64) -> bool {
        let must_release = self
            .context
            .shared_registry
            .as_ref()
            .is_some_and(|registry| {
                u64::try_from(registry.bytes.len()).map_or(true, |bytes| bytes > max_bytes)
            });
        must_release && self.release_full_registry()
    }

    /// Decode an ordered range with an explicit automatic registry policy.
    ///
    /// A large sequential exact-instruction scan has the same registry access
    /// risk as a parallel scan. The common trait entry point keeps the sparse
    /// policy for compatibility. Higher-level SDKs can use this method to
    /// enable the bounded dense policy.
    pub fn scan_ordered_with_registry_policy(
        &mut self,
        request: &ScanRequest,
        registry_policy: CompactV2RegistryReadPolicy,
        sink: &mut dyn BlockSink,
    ) -> blockzilla_model::Result<ScanReceipt> {
        self.scan_inner(request, registry_policy, sink)
    }

    /// Decode and project blocks in parallel, then publish them in exact
    /// source order through the common query contract.
    ///
    /// This path supports requests that do not select instruction payload
    /// bytes. Exact instruction-data reconstruction can load large blockhash
    /// and vote-hash sidecars; the sequential scan keeps one bounded copy of
    /// that state. The USDC, Pump.fun, and user-program-index reference workloads all
    /// request `InstructionDataRequirement::None` and can use this path.
    ///
    /// A complete registry that this scan loads stays in this source, as for
    /// [`Self::scan_ordered_with_registry_policy`]. Later sequential scans use
    /// it. A later parallel scan uses it when the request resolves public keys
    /// and the registry fits `config.max_full_registry_bytes`. Then the
    /// registry receipt shows `SharedFull` with zero prefetch reads. Use
    /// [`Self::release_full_registry`] or [`Self::release_full_registry_above`]
    /// to release it.
    ///
    /// The ordered thread runs the sink. When the sink is the limit (see
    /// [`CompactV2ParallelScanReceipt::limiting_stage`]), move per-block
    /// work to [`Self::scan_ordered_parallel_map`].
    pub fn scan_ordered_parallel(
        &mut self,
        request: &ScanRequest,
        sink: &mut dyn BlockSink,
        config: CompactV2ParallelScanConfig,
    ) -> blockzilla_model::Result<CompactV2ParallelScanReceipt> {
        self.scan_ordered_parallel_inner::<(), fn(BlockView<'_>) -> blockzilla_model::Result<()>>(
            request, sink, config, None,
        )
    }

    /// Run `map` on the parallel workers, then run `consume` on the ordered
    /// thread in exact source order.
    ///
    /// Use this method when the sink of [`Self::scan_ordered_parallel`] is the
    /// limit. Put the work that needs only one block (filter, parse, encode)
    /// in `map`. Keep the work that needs source order or shared state in
    /// `consume`.
    ///
    /// Each worker calls `map` with the projected block right after its
    /// projection and keeps the result with that block. The ordered thread
    /// does all steps of [`Self::scan_ordered_parallel`] in the same order,
    /// including all publication checks, gates, and receipt counts. `consume`
    /// runs at the point where the plain sink runs: only for blocks that pass
    /// all checks, in exact block order. An error from `map` is returned at
    /// that same point. Thus the output and the first error are the same as
    /// for a plain sink that calls `map` and then `consume`.
    ///
    /// `map` can run for blocks that the publisher rejects later, and for
    /// blocks after an error. The scan discards those results. Thus `map`
    /// must not have external side effects. With `panic = "unwind"`, a panic in
    /// `map` ends the scan with an error; with `panic = "abort"` it stops the
    /// process, as a panic in a plain sink does.
    ///
    /// Workers call `map` before the ordered thread assigns primary
    /// signatures. A request that includes primary signatures returns
    /// [`blockzilla_model::Error::InvalidRequest`]. Use
    /// [`ScanRequest::without_primary_signatures`], or use
    /// [`Self::scan_ordered_parallel`] when the output needs signatures.
    ///
    /// Time in `map` is in `pipeline.worker_projection_sum_time`. Time in
    /// `consume` is in `publish_wall_time`. The receipt byte bounds do not
    /// include `T`. The rolling window of projected blocks limits the number
    /// of `T` values in memory.
    pub fn scan_ordered_parallel_map<T, M, C>(
        &mut self,
        request: &ScanRequest,
        config: CompactV2ParallelScanConfig,
        map: M,
        consume: C,
    ) -> blockzilla_model::Result<CompactV2ParallelScanReceipt>
    where
        T: Send,
        M: Fn(BlockView<'_>) -> blockzilla_model::Result<T> + Sync,
        C: FnMut(T) -> blockzilla_model::Result<()>,
    {
        if request.include_primary_signatures {
            return Err(QueryError::InvalidRequest(
                "scan_ordered_parallel_map runs map before the ordered thread assigns primary signatures; use ScanRequest::without_primary_signatures() or scan_ordered_parallel".into(),
            ));
        }
        let mapped = Cell::new(None);
        let mut sink = MappedBlockSink {
            mapped: &mapped,
            consume,
        };
        self.scan_ordered_parallel_inner(request, &mut sink, config, Some((&map, &mapped)))
    }

    /// Shared body of the ordered parallel scans.
    ///
    /// With `map`, each worker runs the map callback on its projected block.
    /// The ordered thread puts the result in the cell just before
    /// publication, where [`MappedBlockSink`] takes it.
    fn scan_ordered_parallel_inner<T, M>(
        &mut self,
        request: &ScanRequest,
        sink: &mut dyn BlockSink,
        config: CompactV2ParallelScanConfig,
        map: Option<(&M, &Cell<Option<blockzilla_model::Result<T>>>)>,
    ) -> blockzilla_model::Result<CompactV2ParallelScanReceipt>
    where
        T: Send,
        M: Fn(BlockView<'_>) -> blockzilla_model::Result<T> + Sync,
    {
        let scan_started = Instant::now();
        let (map, mapped_output) = map.unzip();
        if !matches!(request.instruction_data, InstructionDataRequirement::None) {
            return Err(source_error(CompactV2InstructionSourceError::Invalid(
                "parallel Compact V2 scans require InstructionDataRequirement::None; use scan_ordered when exact instruction payload bytes are required".into(),
            )));
        }
        let parallel = compact_v2_parallel_reader_config(config).map_err(source_error)?;
        let identity = self.identity.clone();
        let mut publisher = OrderedBlockPublisher::new(&identity, request, sink)?;
        let start = request
            .range
            .map_or(0usize, |range| range.first_block as usize);
        let end = request
            .range
            .map_or(identity.block_count as usize, |range| {
                usize::try_from(
                    range
                        .first_block
                        .checked_add(range.block_count.get())
                        .expect("OrderedBlockPublisher validated the requested u32 range"),
                )
                .expect("u32 fits the supported address space")
            });
        let decoded_bytes =
            self.reader.index().rows[start..end]
                .iter()
                .try_fold(0_u64, |decoded_bytes, row| {
                    decoded_bytes
                        .checked_add(u64::from(row.uncompressed_len))
                        .ok_or_else(|| {
                            source_error(CompactV2InstructionSourceError::Invalid(
                                "parallel decoded-byte count overflow".into(),
                            ))
                        })
                })?;
        let requested_transactions =
            requested_transaction_count(&self.reader, start..end).map_err(source_error)?;
        // Reuse bound keys that cover this request, as the sequential path
        // does. The binding depends only on the registry and the requested
        // keys, so lookups are the same; a reused binding reads nothing. A
        // registry kept from an earlier scan also serves a new binding.
        let (query_keys, key_read_calls, key_read_bytes) =
            if self.context.query_keys.covers(request) {
                (Arc::clone(&self.context.query_keys), 0, 0)
            } else {
                let keys = BoundQueryKeys::bind_with_registry(
                    self.reader.source(),
                    self.reader.registry_entries(),
                    request,
                    self.context
                        .shared_registry
                        .as_ref()
                        .map(|registry| registry.bytes.as_slice()),
                )
                .map_err(|error| {
                    source_error(CompactV2InstructionSourceError::Invalid(error.to_string()))
                })?;
                let (calls, bytes) = (keys.read_calls, keys.read_bytes);
                let keys = Arc::new(keys);
                self.context.query_keys = Arc::clone(&keys);
                (keys, calls, bytes)
            };
        let (shared_registry, mut registry_receipt) = self
            .parallel_registry_for_scan(start, end, request, requested_transactions, config)
            .map_err(source_error)?;
        let registry_pages = shared_registry
            .is_none()
            .then(|| SharedRegistryPages::for_scan(&self.reader, request))
            .flatten();
        let read_signatures = request.include_primary_signatures;
        let mut signature_scan =
            ContiguousSignatureScan::new(&self.reader, start..end, read_signatures);
        let mut context_io = ContextIo {
            calls: registry_receipt.prefetch_read_calls + key_read_calls,
            bytes: registry_receipt.prefetch_read_bytes + key_read_bytes,
        };
        let reader = &self.reader;
        let projected_bytes_current = AtomicU64::new(0);
        let max_projected_block_bytes = AtomicU64::new(0);
        let max_projected_batch_bytes = AtomicU64::new(0);
        let mut signature_read_wall_time = Duration::ZERO;
        let mut signature_assign_wall_time = Duration::ZERO;
        let mut publish_wall_time = Duration::ZERO;

        let pipeline = reader
            .process_borrowed_blocks_parallel_ordered(
                start..end,
                parallel,
                |_| {
                    let mut worker = ParallelProjectionWorker::new(shared_registry.clone());
                    worker.context.query_keys = Arc::clone(&query_keys);
                    worker.context.registry_pages =
                        registry_pages.clone().map(RegistryPageResolver::new);
                    Ok::<_, CompactV2ParallelScanError>(worker)
                },
                |worker, _row_number, block| {
                    if request.counts_only {
                        let source_row = block.index_row;
                        let mut counts = blockzilla_model::BlockCounts::default();
                        for (index, row) in block.tx_rows().enumerate() {
                            if row.tx_index as usize != index {
                                return Err(CompactV2InstructionSourceError::Invalid(
                                    "transaction order differs from block".into(),
                                )
                                .into());
                            }
                            crate::count_projection::count_transaction(
                                &mut counts,
                                row.flags,
                                usize::from(row.signature_count),
                                lane_region(
                                    block.message_bytes(),
                                    row.message_offset,
                                    row.message_len,
                                )?,
                                crate::count_projection::CountMetadata::Full(lane_region(
                                    block.metadata_bytes(),
                                    row.metadata_offset,
                                    row.metadata_len,
                                )?),
                                reader.message_schema(),
                                reader.metadata_schema(),
                                reader.registry_entries(),
                            )
                            .map_err(|error| {
                                CompactV2InstructionSourceError::Invalid(error.to_string())
                            })?;
                        }
                        let mut projected = ParallelProjectedBlock {
                            canonical: CanonicalBlock {
                                counts: Some(counts),
                                header: BlockHeader {
                                    epoch: identity.epoch,
                                    block_ordinal: source_row.block_id,
                                    slot: source_row.slot,
                                },
                                transactions: Vec::new(),
                            },
                            signature_counts: None,
                            context_io: ContextIo::default(),
                            owned_payload_bytes: 0,
                            recycle: None,
                            mapped: None,
                            precheck: None,
                        };
                        map_parallel_block(map, request, &mut projected);
                        return Ok(projected);
                    }
                    let context_io_before = worker.context.io;
                    for mut block in worker
                        .recycle
                        .lock()
                        .map_err(|_| {
                            CompactV2InstructionSourceError::Invalid(
                                "projection recycle queue poisoned".into(),
                            )
                        })?
                        .drain(..)
                    {
                        worker.context.output_pool.recycle_block(&mut block);
                        if worker.transaction_buffers.len() < 8
                            && block.transactions.capacity() * size_of::<CanonicalTransaction>()
                                <= 8 << 20
                        {
                            worker.transaction_buffers.push(block.transactions);
                        }
                    }
                    let source_row = block.index_row;
                    let mut signature_counts =
                        read_signatures.then(|| Vec::with_capacity(block.tx_rows_len()));
                    let mut transactions = worker.transaction_buffers.pop().unwrap_or_default();
                    transactions.reserve(block.tx_rows_len());
                    for row in block.tx_rows() {
                        if let Some(counts) = &mut signature_counts {
                            counts.push(row.signature_count);
                        }
                        transactions.push(Self::project_transaction(
                            reader,
                            &mut worker.context,
                            &mut worker.scratch,
                            request,
                            source_row.slot,
                            row,
                            block.message_bytes(),
                            block.metadata_bytes(),
                            None,
                        )?);
                    }
                    let owned_payload_bytes = canonical_projection_owned_payload_bytes(
                        &transactions,
                        transactions.capacity(),
                        signature_counts.as_deref(),
                        signature_counts.as_ref().map_or(0, Vec::capacity),
                    )?;
                    max_projected_block_bytes.fetch_max(owned_payload_bytes, Ordering::Relaxed);
                    let current = atomic_checked_add(
                        &projected_bytes_current,
                        owned_payload_bytes,
                        "parallel projected output bytes",
                    )?;
                    max_projected_batch_bytes.fetch_max(current, Ordering::Relaxed);
                    let context_io = worker.context.io.difference(context_io_before)?;
                    let mut projected = ParallelProjectedBlock {
                        recycle: Some(Arc::clone(&worker.recycle)),
                        canonical: CanonicalBlock {
                            counts: None,
                            header: BlockHeader {
                                epoch: identity.epoch,
                                block_ordinal: source_row.block_id,
                                slot: source_row.slot,
                            },
                            transactions,
                        },
                        signature_counts,
                        context_io,
                        owned_payload_bytes,
                        mapped: None,
                        precheck: None,
                    };
                    map_parallel_block(map, request, &mut projected);
                    Ok(projected)
                },
                |row_number, mut projected| {
                    let source_row = reader.index().rows.get(row_number).ok_or_else(|| {
                        CompactV2InstructionSourceError::Invalid(
                            "parallel ordered result is outside the archive index".into(),
                        )
                    })?;
                    let needs_signatures = projected
                        .canonical
                        .transactions
                        .iter()
                        .any(|transaction| request.needs_primary_signature(transaction));
                    let started = Instant::now();
                    let signatures =
                        signature_scan.read_block_selected(source_row, needs_signatures)?;
                    signature_read_wall_time += started.elapsed();
                    let started = Instant::now();
                    assign_primary_signatures(
                        source_row.slot,
                        &mut projected.canonical.transactions,
                        projected.signature_counts.as_deref(),
                        signatures,
                    )?;
                    signature_assign_wall_time += started.elapsed();
                    context_io.checked_add(projected.context_io)?;
                    // The map sink takes this value only when publish accepts the block.
                    if let (Some(output), Some(mapped)) = (mapped_output, projected.mapped.take()) {
                        output.set(Some(mapped));
                    }
                    let started = Instant::now();
                    match projected.precheck.take() {
                        Some(precheck) => {
                            publisher.publish_prechecked(&projected.canonical, precheck)?
                        }
                        None => publisher.publish(&projected.canonical)?,
                    }
                    publish_wall_time += started.elapsed();
                    let previous = projected_bytes_current
                        .fetch_sub(projected.owned_payload_bytes, Ordering::AcqRel);
                    if previous < projected.owned_payload_bytes {
                        return Err(CompactV2InstructionSourceError::Invalid(
                            "parallel projected output byte accounting underflow".into(),
                        )
                        .into());
                    }
                    if let Some(recycle) = projected.recycle {
                        recycle
                            .lock()
                            .map_err(|_| {
                                CompactV2InstructionSourceError::Invalid(
                                    "projection recycle queue poisoned".into(),
                                )
                            })?
                            .push(projected.canonical);
                    }
                    Ok(())
                },
            )
            .map_err(CompactV2ParallelScanError::into_query_error)?;

        if matches!(
            registry_receipt.mode,
            CompactV2ParallelRegistryMode::SparseWorkerCache
        ) {
            registry_receipt.resident_bound_bytes = if let Some(pages) = registry_pages {
                pages.retained_key_bytes(pipeline.effective_workers)
            } else {
                u64::try_from(pipeline.effective_workers)
                    .ok()
                    .and_then(|workers| {
                        workers.checked_mul(COMPACT_V2_QUERY_REGISTRY_RETAINED_KEY_BYTES as u64)
                    })
                    .ok_or_else(|| {
                        source_error(CompactV2InstructionSourceError::Invalid(
                            "sparse registry resident bound overflow".into(),
                        ))
                    })?
            };
        }

        let signature_io = signature_scan.finish().map_err(source_error)?;
        let source_read_calls = pipeline
            .read_call_count
            .checked_add(signature_io.calls)
            .and_then(|calls| calls.checked_add(context_io.calls))
            .ok_or_else(|| {
                source_error(CompactV2InstructionSourceError::Invalid(
                    "parallel scan source-read count overflow".into(),
                ))
            })?;
        let source_read_bytes = pipeline
            .compressed_bytes
            .checked_add(signature_io.bytes)
            .and_then(|bytes| bytes.checked_add(context_io.bytes))
            .ok_or_else(|| {
                source_error(CompactV2InstructionSourceError::Invalid(
                    "parallel scan source-read byte count overflow".into(),
                ))
            })?;
        publisher.set_io_receipt(ScanIoReceipt {
            source_read_calls: Some(source_read_calls),
            source_read_bytes: Some(source_read_bytes),
            decoded_bytes: Some(decoded_bytes),
            cache_read_calls: None,
            cache_read_bytes: None,
        });
        let scan = publisher.finish()?;
        Ok(CompactV2ParallelScanReceipt {
            scan,
            pipeline,
            signature_read_wall_time,
            signature_assign_wall_time,
            publish_wall_time,
            requested_workers: config.workers,
            effective_workers: pipeline.effective_workers,
            max_active_workers: pipeline.max_active_workers,
            compressed_buffer_count: pipeline.input_buffer_count,
            max_projected_block_bytes: max_projected_block_bytes.load(Ordering::Relaxed),
            max_projected_batch_bytes: max_projected_batch_bytes.load(Ordering::Relaxed),
            registry: registry_receipt,
            elapsed_wall_time: scan_started.elapsed(),
        })
    }

    /// Select the complete registry for one parallel scan.
    ///
    /// A retained registry is used when the request resolves public keys and
    /// the registry fits the call limit. Otherwise the prefetch policy
    /// applies, and this source keeps a newly loaded registry for later scans.
    fn parallel_registry_for_scan(
        &mut self,
        start: usize,
        end: usize,
        request: &ScanRequest,
        requested_transactions: u64,
        config: CompactV2ParallelScanConfig,
    ) -> CompactV2InstructionSourceResult<(
        Option<Arc<SharedRegistry>>,
        CompactV2ParallelRegistryReceipt,
    )> {
        if let Some(registry) = &self.context.shared_registry {
            let registry_bytes = u64::try_from(registry.bytes.len()).map_err(|_| {
                CompactV2InstructionSourceError::Invalid(
                    "retained registry size exceeds u64".into(),
                )
            })?;
            if request_needs_registry(request)
                && config.max_full_registry_bytes != 0
                && registry_bytes <= config.max_full_registry_bytes
            {
                return Ok((
                    Some(Arc::clone(registry)),
                    CompactV2ParallelRegistryReceipt {
                        mode: CompactV2ParallelRegistryMode::SharedFull,
                        prefetch_read_calls: 0,
                        prefetch_read_bytes: 0,
                        resident_bound_bytes: registry_bytes,
                    },
                ));
            }
        }
        let (shared_registry, receipt) = prepare_parallel_registry(
            &self.reader,
            start,
            end,
            request,
            requested_transactions,
            config,
        )?;
        if let Some(registry) = &shared_registry {
            self.context.retain_shared_registry(Arc::clone(registry));
        }
        Ok((shared_registry, receipt))
    }

    fn scan_inner(
        &mut self,
        request: &ScanRequest,
        registry_policy: CompactV2RegistryReadPolicy,
        sink: &mut dyn BlockSink,
    ) -> blockzilla_model::Result<ScanReceipt> {
        if request.counts_only {
            return self
                .scan_ordered_parallel(request, sink, CompactV2ParallelScanConfig::new(1))
                .map(|receipt| receipt.scan);
        }
        let identity = self.identity.clone();
        let mut publisher = OrderedBlockPublisher::new(&identity, request, sink)?;
        let start = request
            .range
            .map_or(0usize, |range| range.first_block as usize);
        let end = request
            .range
            .map_or(self.identity.block_count as usize, |range| {
                usize::try_from(
                    range
                        .first_block
                        .checked_add(range.block_count.get())
                        .expect("OrderedBlockPublisher validated the requested u32 range"),
                )
                .expect("u32 fits the supported address space")
            });
        let reader = &self.reader;
        let context = &mut self.context;
        let projection_scratch = &mut self.projection_scratch;
        let context_io_before = context.io;
        let requested_transactions =
            requested_transaction_count(reader, start..end).map_err(source_error)?;
        context
            .prepare_registry_for_scan(
                reader,
                request,
                start == 0 && end == reader.index().rows.len(),
                requested_transactions,
                registry_policy,
            )
            .map_err(source_error)?;
        context
            .prepare_query_keys(reader, request)
            .map_err(source_error)?;
        let read_signatures = request.include_primary_signatures
            || !matches!(request.instruction_data, InstructionDataRequirement::None);
        let mut signature_scan = ContiguousSignatureScan::new(reader, start..end, read_signatures);
        let mut blocks = reader
            .borrowed_blocks_without_rewards_range(Range { start, end })
            .map_err(source_error)?;

        while let Some(block) = blocks.next_block() {
            let block = block.map_err(source_error)?;
            let source_row = block.index_row;
            let signatures = signature_scan
                .read_block(&source_row)
                .map_err(source_error)?;
            let mut signature_cursor = 0usize;
            let mut transactions = Vec::with_capacity(block.tx_rows_len());

            for row in block.tx_rows() {
                let transaction_signatures = match signatures {
                    Some(signatures) => {
                        let end = signature_cursor
                            .checked_add(usize::from(row.signature_count))
                            .filter(|end| *end <= signatures.len())
                            .ok_or_else(|| {
                                source_error(CompactV2InstructionSourceError::Invalid(format!(
                                    "slot {} transaction {} signature range exceeds its block window",
                                    source_row.slot, row.tx_index
                                )))
                            })?;
                        let selected = &signatures[signature_cursor..end];
                        signature_cursor = end;
                        Some(selected)
                    }
                    None => None,
                };
                let transaction = Self::project_transaction(
                    reader,
                    context,
                    projection_scratch,
                    request,
                    source_row.slot,
                    row,
                    block.message_bytes(),
                    block.metadata_bytes(),
                    transaction_signatures,
                )
                .map_err(source_error)?;
                transactions.push(transaction);
            }
            if let Some(signatures) = &signatures
                && signature_cursor != signatures.len()
            {
                return Err(source_error(CompactV2InstructionSourceError::Invalid(
                    format!(
                        "slot {} rows consume {signature_cursor} of {} block signatures",
                        source_row.slot,
                        signatures.len()
                    ),
                )));
            }

            let mut canonical = CanonicalBlock {
                counts: None,
                header: BlockHeader {
                    epoch: identity.epoch,
                    block_ordinal: source_row.block_id,
                    slot: source_row.slot,
                },
                transactions,
            };
            publisher.publish(&canonical)?;
            context.output_pool.recycle_block(&mut canonical);
        }

        let block_io = blocks.io_stats();
        let signature_io = signature_scan.finish().map_err(source_error)?;
        let context_io = context
            .io
            .difference(context_io_before)
            .map_err(source_error)?;
        publisher.set_io_receipt(ScanIoReceipt {
            source_read_calls: Some(
                block_io
                    .source_read_calls
                    .checked_add(signature_io.calls)
                    .and_then(|calls| calls.checked_add(context_io.calls))
                    .ok_or_else(|| {
                        source_error(CompactV2InstructionSourceError::Invalid(
                            "scan source-read count overflow".into(),
                        ))
                    })?,
            ),
            source_read_bytes: Some(
                block_io
                    .source_read_bytes
                    .checked_add(signature_io.bytes)
                    .and_then(|bytes| bytes.checked_add(context_io.bytes))
                    .ok_or_else(|| {
                        source_error(CompactV2InstructionSourceError::Invalid(
                            "scan source-read byte count overflow".into(),
                        ))
                    })?,
            ),
            decoded_bytes: Some(block_io.decoded_bytes),
            cache_read_calls: None,
            cache_read_bytes: None,
        });
        publisher.finish()
    }

    #[allow(clippy::too_many_arguments)]
    fn project_transaction(
        reader: &ArchiveReader<S>,
        context: &mut ExactContext,
        scratch: &mut TransactionProjectionScratch,
        request: &ScanRequest,
        slot: u64,
        row: ArchiveV2HotTxRow,
        message_lane: &[u8],
        metadata_lane: &[u8],
        signatures: Option<&[[u8; 64]]>,
    ) -> CompactV2InstructionSourceResult<CanonicalTransaction> {
        let result = Self::project_transaction_inner(
            reader,
            context,
            scratch,
            request,
            slot,
            row,
            message_lane,
            metadata_lane,
            signatures,
            None,
        );
        scratch.finish_transaction();
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn project_transaction_inner(
        reader: &ArchiveReader<S>,
        context: &mut ExactContext,
        scratch: &mut TransactionProjectionScratch,
        request: &ScanRequest,
        slot: u64,
        row: ArchiveV2HotTxRow,
        message_lane: &[u8],
        metadata_lane: &[u8],
        signatures: Option<&[[u8; 64]]>,
        indexed: Option<indexed_tokens::IndexedTokenOutput<'_>>,
    ) -> CompactV2InstructionSourceResult<CanonicalTransaction> {
        let primary_signature = if request.include_primary_signatures {
            signatures
                .and_then(|signatures| signatures.first())
                .copied()
        } else {
            None
        };
        if row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK != 0
            && row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA == 0
        {
            return Err(CompactV2InstructionSourceError::Invalid(format!(
                "slot {slot} transaction {} has METADATA_RAW_FALLBACK without HAS_METADATA",
                row.tx_index
            )));
        }
        if row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK != 0 {
            let token_balance_coverage = if request.token_balances.is_requested() {
                TokenBalanceCoverage::Unknown(CoverageReason::RawTransaction)
            } else {
                TokenBalanceCoverage::NotRequested
            };
            return Ok(CanonicalTransaction {
                header: TransactionHeader {
                    tx_index: row.tx_index,
                    status: ExecutionStatus::Unknown(CoverageReason::RawTransaction),
                    failed_outer_instruction_index: None,
                    instruction_coverage: InstructionCoverage::Unknown(
                        CoverageReason::RawTransaction,
                    ),
                    cpi_coverage: CpiCoverage::Unknown(CoverageReason::RawTransaction),
                },
                primary_signature,
                required_signers: Vec::new(),
                instructions: Vec::new(),
                token_balance_coverage,
                token_balances: Vec::new(),
            });
        }

        let message_bytes = lane_region(message_lane, row.message_offset, row.message_len)?;
        let projector =
            CompactV2MessageProjector::new(reader.message_schema(), reader.registry_entries());
        // The flag only selects scalar validation. Exact metadata must
        // confirm failure, and every row flag is checked before details are omitted.
        // Selected data keeps the existing instruction reconstruction checks.
        let validate_omitted_failure = request.omit_failed_transaction_details
            && matches!(request.instruction_data, InstructionDataRequirement::None)
            && row.flags & ARCHIVE_V2_TX_FLAG_HAS_ERROR != 0
            && row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA != 0
            && row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK == 0;
        let message = if validate_omitted_failure
            || (!request.include_instructions
                && !request.include_required_signers
                && request.required_signer.is_none())
        {
            projector.count_message(message_bytes)?
        } else {
            Self::project_requested_message(
                reader,
                context,
                scratch,
                projector,
                message_bytes,
                &request.instruction_data,
                !request.require_complete_instruction_data,
                request.include_instructions && request.include_instruction_accounts,
            )?
        };
        let message_is_v0 = matches!(
            message.version(),
            ProjectedCompactV2MessageVersion::V0 { .. }
        );
        if message_is_v0 != (row.flags & ARCHIVE_V2_TX_FLAG_MESSAGE_V0 != 0) {
            return Err(CompactV2InstructionSourceError::Invalid(format!(
                "slot {slot} transaction {} message version differs from its row flags",
                row.tx_index
            )));
        }
        if row.signature_count != message.header().num_required_signatures {
            return Err(CompactV2InstructionSourceError::Invalid(format!(
                "slot {slot} transaction {} has {} signature rows but requires {}",
                row.tx_index,
                row.signature_count,
                message.header().num_required_signatures
            )));
        }
        if let Some(signatures) = signatures
            && signatures.len() != usize::from(row.signature_count)
        {
            return Err(CompactV2InstructionSourceError::Invalid(format!(
                "slot {slot} transaction {} signature window has the wrong length",
                row.tx_index
            )));
        }

        let mut exact_metadata_bytes = None;
        let mut token_balances_projected = false;
        let metadata = if row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA == 0 {
            reject_set_flag(row, ARCHIVE_V2_TX_FLAG_HAS_ERROR, "HAS_ERROR")?;
            reject_set_flag(row, ARCHIVE_V2_TX_FLAG_HAS_INNER_IX, "HAS_INNER_IX")?;
            reject_set_flag(
                row,
                ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES,
                "HAS_LOADED_ADDRESSES",
            )?;
            ProjectedMetadata::Absent
        } else if row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK != 0 {
            ProjectedMetadata::Raw
        } else {
            let bytes = lane_region(metadata_lane, row.metadata_offset, row.metadata_len)?;
            exact_metadata_bytes = Some(bytes);
            if !request.include_instructions && !request.include_execution_status {
                ProjectedMetadata::ExactUnprojected
            } else if !request.include_instructions || validate_omitted_failure {
                // Traverse the complete selected source grammar without
                // retaining CPI or loaded-key vectors. Flags alone do not
                // establish a transaction's execution status.
                let projector = CompactV2MetadataProjector::new(
                    reader.metadata_schema(),
                    reader.registry_entries(),
                );
                let limits = CompactV2MetadataProjectionLimits::for_message(&message);
                let summary = if request.token_balances.is_requested() && !validate_omitted_failure
                {
                    let summary = projector.project_token_balances_and_status_reusing(
                        bytes,
                        limits,
                        &mut scratch.token_balances,
                        request.omit_failed_transaction_details,
                    )?;
                    token_balances_projected = true;
                    summary
                } else {
                    projector.count(bytes, limits)?
                };
                require_flag_state(
                    row,
                    ARCHIVE_V2_TX_FLAG_HAS_ERROR,
                    "HAS_ERROR",
                    !summary.execution_status.is_success(),
                )?;
                require_flag_state(
                    row,
                    ARCHIVE_V2_TX_FLAG_HAS_INNER_IX,
                    "HAS_INNER_IX",
                    summary.inner.is_some(),
                )?;
                require_flag_state(
                    row,
                    ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES,
                    "HAS_LOADED_ADDRESSES",
                    message.expected_loaded_addresses() != 0,
                )?;
                ProjectedMetadata::ExactStatus(summary.execution_status)
            } else {
                let limits = CompactV2MetadataProjectionLimits::for_message(&message);
                let metadata = CompactV2MetadataProjector::new(
                    reader.metadata_schema(),
                    reader.registry_entries(),
                )
                .project(bytes, limits)?;
                require_flag_state(
                    row,
                    ARCHIVE_V2_TX_FLAG_HAS_ERROR,
                    "HAS_ERROR",
                    !metadata.execution_status.is_success(),
                )?;
                require_flag_state(
                    row,
                    ARCHIVE_V2_TX_FLAG_HAS_INNER_IX,
                    "HAS_INNER_IX",
                    metadata.inner_instructions.is_some(),
                )?;
                require_flag_state(
                    row,
                    ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES,
                    "HAS_LOADED_ADDRESSES",
                    !metadata.loaded_writable_addresses.is_empty()
                        || !metadata.loaded_readonly_addresses.is_empty(),
                )?;
                ProjectedMetadata::Exact(metadata)
            }
        };

        let (recorded_status, recorded_failed_outer, recorded_cpi) = match &metadata {
            ProjectedMetadata::Absent => (
                ExecutionStatus::Unknown(CoverageReason::MetadataAbsent),
                None,
                CpiCoverage::Unknown(CoverageReason::MetadataAbsent),
            ),
            ProjectedMetadata::Raw => (
                ExecutionStatus::Unknown(CoverageReason::RawMetadata),
                None,
                CpiCoverage::Unknown(CoverageReason::RawMetadata),
            ),
            ProjectedMetadata::Exact(metadata) => {
                let (status, failed) = match metadata.execution_status {
                    CompactV2ExecutionStatus::Succeeded => (ExecutionStatus::Succeeded, None),
                    CompactV2ExecutionStatus::Failed {
                        failed_outer_instruction_index,
                    } => (
                        ExecutionStatus::Failed,
                        failed_outer_instruction_index.map(u32::from),
                    ),
                };
                let cpi = if metadata.inner_instructions.is_some() {
                    CpiCoverage::Complete
                } else {
                    CpiCoverage::NotRecorded
                };
                (status, failed, cpi)
            }
            ProjectedMetadata::ExactStatus(execution) => (
                if execution.is_success() {
                    ExecutionStatus::Succeeded
                } else {
                    ExecutionStatus::Failed
                },
                execution.failed_outer_instruction_index().map(u32::from),
                CpiCoverage::Unknown(CoverageReason::ProjectionNotRequested),
            ),
            ProjectedMetadata::ExactUnprojected => (
                ExecutionStatus::Unknown(CoverageReason::ProjectionNotRequested),
                None,
                CpiCoverage::Unknown(CoverageReason::ProjectionNotRequested),
            ),
        };

        let (status, failed_outer_instruction_index) = if request.include_execution_status {
            (recorded_status, recorded_failed_outer)
        } else {
            (
                ExecutionStatus::Unknown(CoverageReason::ProjectionNotRequested),
                None,
            )
        };
        let cpi_coverage = if request.include_instructions {
            recorded_cpi
        } else {
            CpiCoverage::Unknown(CoverageReason::ProjectionNotRequested)
        };

        // Omit details only after decoding metadata and checking its row flags.
        if request.omit_failed_transaction_details && recorded_status == ExecutionStatus::Failed {
            return Ok(CanonicalTransaction {
                header: TransactionHeader {
                    tx_index: row.tx_index,
                    status: ExecutionStatus::Failed,
                    failed_outer_instruction_index: recorded_failed_outer,
                    instruction_coverage: InstructionCoverage::Unknown(
                        CoverageReason::ProjectionNotRequested,
                    ),
                    cpi_coverage: CpiCoverage::Unknown(CoverageReason::ProjectionNotRequested),
                },
                primary_signature: None,
                required_signers: Vec::new(),
                instructions: Vec::new(),
                token_balance_coverage: TokenBalanceCoverage::NotRequested,
                token_balances: Vec::new(),
            });
        }

        let loaded_key_count = if !request.include_instructions {
            None
        } else {
            match &metadata {
                ProjectedMetadata::Exact(metadata) => Some(
                    metadata
                        .loaded_writable_addresses
                        .len()
                        .checked_add(metadata.loaded_readonly_addresses.len())
                        .ok_or_else(|| {
                            CompactV2InstructionSourceError::Invalid(
                                "loaded-address count overflow".into(),
                            )
                        })?,
                ),
                ProjectedMetadata::Absent
                | ProjectedMetadata::Raw
                | ProjectedMetadata::ExactStatus(_)
                | ProjectedMetadata::ExactUnprojected
                    if message.expected_loaded_addresses() == 0 =>
                {
                    Some(0)
                }
                ProjectedMetadata::Absent
                | ProjectedMetadata::Raw
                | ProjectedMetadata::ExactStatus(_)
                | ProjectedMetadata::ExactUnprojected => None,
            }
        };

        let signer_matches = request.required_signer.is_none_or(|key| {
            message
                .static_account_keys()
                .iter()
                .take(usize::from(message.header().num_required_signatures))
                .any(|reference| context.query_keys.matches(*reference, &key))
        });
        let include_programs = signer_matches
            && (request.required_signer.is_none()
                || matches!(recorded_status, ExecutionStatus::Succeeded));
        // A signer-targeted query does not consume instructions from unrelated
        // or failed transactions. Do not project and validate those instruction
        // rows. Full instruction scans keep the strict validation path below.
        let project_instructions =
            request.include_instructions && (request.required_signer.is_none() || include_programs);
        let (instruction_coverage, instructions) = if !project_instructions {
            (
                InstructionCoverage::Unknown(CoverageReason::ProjectionNotRequested),
                Vec::new(),
            )
        } else if let Some(loaded_key_count) = loaded_key_count {
            let account_key_count = message
                .static_account_keys()
                .len()
                .checked_add(loaded_key_count)
                .ok_or_else(|| {
                    CompactV2InstructionSourceError::Invalid(
                        "combined account-key count overflow".into(),
                    )
                })?;
            if request.include_instruction_accounts {
                scratch
                    .account_keys
                    .try_reserve(loaded_key_count)
                    .map_err(|_| {
                        CompactV2InstructionSourceError::Invalid(
                            "failed to reserve projected loaded account keys".into(),
                        )
                    })?;
                if let ProjectedMetadata::Exact(metadata) = &metadata {
                    for reference in metadata
                        .loaded_writable_addresses
                        .iter()
                        .chain(&metadata.loaded_readonly_addresses)
                    {
                        scratch
                            .account_keys
                            .push(context.resolve_pubkey(reader, *reference)?);
                    }
                }
            }
            let instructions = Self::project_instructions(
                reader,
                context,
                request,
                message_bytes,
                &message,
                &metadata,
                &scratch.account_keys,
                account_key_count,
                signatures,
                include_programs,
            )?;
            (InstructionCoverage::Complete, instructions)
        } else {
            let reason = match metadata {
                ProjectedMetadata::Absent => CoverageReason::MetadataAbsent,
                ProjectedMetadata::Raw => CoverageReason::RawMetadata,
                ProjectedMetadata::Exact(_) => unreachable!("exact metadata supplied loaded keys"),
                ProjectedMetadata::ExactStatus(_) | ProjectedMetadata::ExactUnprojected => {
                    unreachable!("instruction projection requires exact metadata")
                }
            };
            (InstructionCoverage::Unknown(reason), Vec::new())
        };

        let required_signers =
            if request.include_required_signers && request.required_signer.is_some() {
                request
                    .required_signer
                    .filter(|_| signer_matches)
                    .into_iter()
                    .collect()
            } else if request.include_required_signers {
                let required = usize::from(message.header().num_required_signatures);
                let references = static_keys_prefix(&message, required)?;
                if request.include_instruction_accounts {
                    scratch
                        .account_keys
                        .get(..required)
                        .ok_or_else(|| {
                            CompactV2InstructionSourceError::Invalid(
                                "required signer range exceeds resolved static account keys".into(),
                            )
                        })?
                        .to_vec()
                } else {
                    references
                        .iter()
                        .map(|reference| context.resolve_pubkey(reader, *reference))
                        .collect::<CompactV2InstructionSourceResult<Vec<_>>>()?
                }
            } else {
                Vec::new()
            };

        let (token_balance_coverage, token_balances) = match &request.token_balances {
            TokenBalanceRequirement::None => (TokenBalanceCoverage::NotRequested, Vec::new()),
            requirement => match (&metadata, exact_metadata_bytes) {
                (
                    ProjectedMetadata::Exact(_)
                    | ProjectedMetadata::ExactStatus(_)
                    | ProjectedMetadata::ExactUnprojected,
                    Some(bytes),
                ) => {
                    if !token_balances_projected {
                        CompactV2MetadataProjector::new(
                            reader.metadata_schema(),
                            reader.registry_entries(),
                        )
                        .project_token_balances_reusing(
                            bytes,
                            CompactV2MetadataProjectionLimits::for_message(&message),
                            &mut scratch.token_balances,
                        )?;
                    }
                    let balances = if let Some(indexed) = indexed {
                        indexed.append_validated(
                            reader,
                            &context.query_keys,
                            requirement,
                            row.tx_index,
                            message_bytes,
                            bytes,
                            CompactV2MetadataProjectionLimits::for_message(&message),
                            &scratch.token_balances,
                        )?;
                        Vec::new()
                    } else {
                        Self::resolve_token_balances(
                            reader,
                            context,
                            requirement,
                            &scratch.token_balances.pre,
                            &scratch.token_balances.post,
                        )?
                    };
                    (TokenBalanceCoverage::Complete, balances)
                }
                (ProjectedMetadata::Absent, _) => (
                    TokenBalanceCoverage::Unknown(CoverageReason::MetadataAbsent),
                    Vec::new(),
                ),
                (ProjectedMetadata::Raw, _) => (
                    TokenBalanceCoverage::Unknown(CoverageReason::RawMetadata),
                    Vec::new(),
                ),
                (
                    ProjectedMetadata::Exact(_)
                    | ProjectedMetadata::ExactStatus(_)
                    | ProjectedMetadata::ExactUnprojected,
                    None,
                ) => {
                    unreachable!("exact metadata has bytes")
                }
            },
        };

        let transaction = CanonicalTransaction {
            header: TransactionHeader {
                tx_index: row.tx_index,
                status,
                failed_outer_instruction_index,
                instruction_coverage,
                cpi_coverage,
            },
            primary_signature,
            required_signers,
            instructions,
            token_balance_coverage,
            token_balances,
        };
        Ok(transaction)
    }

    fn resolve_token_balances(
        reader: &ArchiveReader<S>,
        context: &mut ExactContext,
        requirement: &TokenBalanceRequirement,
        pre: &[CompactTokenBalance],
        post: &[CompactTokenBalance],
    ) -> CompactV2InstructionSourceResult<Vec<RecordedTokenBalance>> {
        // Keep retained storage available to later transactions when no row matches.
        let mut output = None;
        for (side, balances) in [(TokenBalanceSide::Pre, pre), (TokenBalanceSide::Post, post)] {
            for (balance_index, balance) in balances.iter().enumerate() {
                let mint = match (balance.mint, requirement) {
                    (Some(reference), TokenBalanceRequirement::Mints(keys)) => {
                        let Some(key) = context.query_keys.selected(reference, keys) else {
                            continue;
                        };
                        Some(key)
                    }
                    (reference, _) => reference
                        .map(|reference| context.resolve_pubkey(reader, reference))
                        .transpose()?,
                };
                if !requirement.selects(mint.as_ref()) {
                    continue;
                }
                let owner = balance
                    .owner
                    .map(|reference| context.resolve_pubkey(reader, reference))
                    .transpose()?;
                let token_program = balance
                    .program_id
                    .map(|reference| context.resolve_pubkey(reader, reference))
                    .transpose()?;
                let recorded = RecordedTokenBalance {
                    side,
                    balance_index: u32::try_from(balance_index).map_err(|_| {
                        CompactV2InstructionSourceError::Invalid(
                            "token-balance index exceeds u32".into(),
                        )
                    })?,
                    account_index: balance.account_index,
                    mint,
                    owner,
                    token_program,
                    amount: balance.amount,
                    decimals: balance.decimals,
                };
                let output = match &mut output {
                    Some(output) => output,
                    slot @ None => {
                        let buffer = if matches!(requirement, TokenBalanceRequirement::All) {
                            context
                                .output_pool
                                .balances_with_capacity(pre.len() + post.len())
                                .map_err(|_| {
                                    CompactV2InstructionSourceError::Invalid(
                                        "failed to reserve projected token balances".into(),
                                    )
                                })?
                        } else {
                            context.output_pool.balances()
                        };
                        slot.insert(buffer)
                    }
                };
                output.push(recorded);
            }
        }
        Ok(output.unwrap_or_default())
    }

    #[allow(clippy::too_many_arguments)]
    fn project_requested_message<'a>(
        reader: &ArchiveReader<S>,
        context: &mut ExactContext,
        scratch: &mut TransactionProjectionScratch,
        projector: CompactV2MessageProjector,
        bytes: &'a [u8],
        requirement: &InstructionDataRequirement,
        relaxed: bool,
        resolve_keys: bool,
    ) -> CompactV2InstructionSourceResult<ProjectedCompactV2Message<'a>> {
        scratch.account_keys.clear();
        scratch.selected_references.clear();
        match requirement {
            InstructionDataRequirement::All => {
                let message =
                    Self::project_all_with_vote_retry(reader, context, projector, bytes, relaxed)?;
                if resolve_keys {
                    Self::resolve_static_keys_into(
                        reader,
                        context,
                        &message,
                        &mut scratch.account_keys,
                    )?;
                }
                Ok(message)
            }
            InstructionDataRequirement::None => {
                let message =
                    projector.project_with_instruction_data_for_programs(bytes, &[], None)?;
                if resolve_keys {
                    Self::resolve_static_keys_into(
                        reader,
                        context,
                        &message,
                        &mut scratch.account_keys,
                    )?;
                }
                Ok(message)
            }
            InstructionDataRequirement::Programs(programs) => {
                let unselected =
                    projector.project_with_instruction_data_for_programs(bytes, &[], None)?;
                for instruction in unselected.instructions() {
                    let index = usize::from(instruction.program_id_index());
                    let reference =
                        *unselected.static_account_keys().get(index).ok_or_else(|| {
                            CompactV2InstructionSourceError::Invalid(
                                "projected program index is outside static keys".into(),
                            )
                        })?;
                    if context.query_keys.selected(reference, programs).is_some()
                        && !scratch.selected_references.contains(&reference)
                    {
                        scratch.selected_references.push(reference);
                    }
                }
                let message = Self::project_selected_with_vote_retry(
                    reader,
                    context,
                    projector,
                    bytes,
                    &scratch.selected_references,
                    relaxed,
                )?;
                if resolve_keys {
                    Self::resolve_static_keys_into(
                        reader,
                        context,
                        &message,
                        &mut scratch.account_keys,
                    )?;
                }
                Ok(message)
            }
        }
    }

    fn resolve_static_keys_into(
        reader: &ArchiveReader<S>,
        context: &mut ExactContext,
        message: &ProjectedCompactV2Message<'_>,
        output: &mut Vec<[u8; REGISTRY_KEY_BYTES]>,
    ) -> CompactV2InstructionSourceResult<()> {
        output.clear();
        output
            .try_reserve(message.static_account_keys().len())
            .map_err(|_| {
                CompactV2InstructionSourceError::Invalid(
                    "failed to reserve projected static account keys".into(),
                )
            })?;
        for reference in message.static_account_keys() {
            output.push(context.resolve_pubkey(reader, *reference)?);
        }
        Ok(())
    }

    fn resolve_static_keys(
        reader: &ArchiveReader<S>,
        context: &mut ExactContext,
        message: &ProjectedCompactV2Message<'_>,
    ) -> CompactV2InstructionSourceResult<Vec<[u8; 32]>> {
        message
            .static_account_keys()
            .iter()
            .map(|reference| context.resolve_pubkey(reader, *reference))
            .collect()
    }

    fn project_selected_with_vote_retry<'a>(
        reader: &ArchiveReader<S>,
        context: &mut ExactContext,
        projector: CompactV2MessageProjector,
        bytes: &'a [u8],
        programs: &[CompactPubkey],
        relaxed: bool,
    ) -> CompactV2InstructionSourceResult<ProjectedCompactV2Message<'a>> {
        let first = projector.project_with_instruction_data_for_programs(bytes, programs, None);
        match first {
            Err(error) if needs_vote_hashes(&error) => {
                context.load_vote_hashes(reader)?;
                let retried = projector.project_with_instruction_data_for_programs(
                    bytes,
                    programs,
                    context.vote_hashes(),
                );
                match retried {
                    Err(error) if relaxed && is_relaxable_projection_error(&error) => Ok(projector
                        .project_with_instruction_data_for_programs_relaxed(
                            bytes,
                            programs,
                            context.vote_hashes(),
                        )?),
                    result => Ok(result?),
                }
            }
            Err(error) if relaxed && is_relaxable_projection_error(&error) => Ok(projector
                .project_with_instruction_data_for_programs_relaxed(
                    bytes,
                    programs,
                    context.vote_hashes(),
                )?),
            result => Ok(result?),
        }
    }

    fn project_all_with_vote_retry<'a>(
        reader: &ArchiveReader<S>,
        context: &mut ExactContext,
        projector: CompactV2MessageProjector,
        bytes: &'a [u8],
        relaxed: bool,
    ) -> CompactV2InstructionSourceResult<ProjectedCompactV2Message<'a>> {
        match projector.project(bytes, context.vote_hashes()) {
            Err(error) if needs_vote_hashes(&error) => {
                context.load_vote_hashes(reader)?;
                let retried = projector.project(bytes, context.vote_hashes());
                match retried {
                    Err(error) if relaxed && is_relaxable_projection_error(&error) => {
                        Ok(projector.project_relaxed(bytes, context.vote_hashes())?)
                    }
                    result => Ok(result?),
                }
            }
            Err(error) if relaxed && is_relaxable_projection_error(&error) => {
                Ok(projector.project_relaxed(bytes, context.vote_hashes())?)
            }
            result => Ok(result?),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn project_instructions(
        reader: &ArchiveReader<S>,
        context: &mut ExactContext,
        request: &ScanRequest,
        message_bytes: &[u8],
        message: &ProjectedCompactV2Message<'_>,
        metadata: &ProjectedMetadata<'_>,
        account_keys: &[[u8; 32]],
        account_key_count: usize,
        signatures: Option<&[[u8; 64]]>,
        include_programs: bool,
    ) -> CompactV2InstructionSourceResult<Vec<ResolvedInstruction>> {
        let has_selected_ambiguity = message.instructions().iter().any(|instruction| {
            instruction
                .data_candidates()
                .is_some_and(|candidates| candidates.len() > 1)
        });
        let selected_outer_data = if has_selected_ambiguity {
            match signatures {
                None if !request.require_complete_instruction_data => Some(
                    SelectedOuterData::Unknown(CoverageReason::InstructionDataUnavailable),
                ),
                None => {
                    return Err(CompactV2InstructionSourceError::MissingSidecar {
                        object: crate::manifest::SIGNATURES_FILE,
                        purpose: "selected ambiguous instruction signature sidecar proof",
                    });
                }
                Some(signatures) => {
                    match Self::select_exact_outer_data(reader, context, message_bytes, signatures)
                    {
                        Ok(data) => Some(SelectedOuterData::Exact(data)),
                        Err(error)
                            if !request.require_complete_instruction_data
                                && is_missing_instruction_proof(&error) =>
                        {
                            Some(SelectedOuterData::Unknown(
                                CoverageReason::InstructionDataUnavailable,
                            ))
                        }
                        Err(error)
                            if !request.require_complete_instruction_data
                                && is_unresolved_instruction_ambiguity(&error) =>
                        {
                            Some(SelectedOuterData::Unknown(
                                CoverageReason::AmbiguousInstructionData,
                            ))
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
        } else {
            None
        };

        let inner_groups = match metadata {
            ProjectedMetadata::Exact(metadata) => metadata.inner_instructions.as_deref(),
            ProjectedMetadata::Absent
            | ProjectedMetadata::Raw
            | ProjectedMetadata::ExactStatus(_)
            | ProjectedMetadata::ExactUnprojected => None,
        };
        let mut next_group = inner_groups.into_iter().flatten().peekable();
        let mut output = context.output_pool.instructions();

        for (outer_index, instruction) in message.instructions().iter().enumerate() {
            if usize::from(instruction.program_id_index()) >= account_key_count {
                return Err(CompactV2InstructionSourceError::Invalid(
                    "program index exceeds account count".into(),
                ));
            }
            let program_id = if !include_programs {
                None
            } else if request.include_instruction_accounts {
                Some(resolve_index(account_keys, instruction.program_id_index())?)
            } else {
                let reference = projected_account_reference(
                    message,
                    metadata,
                    usize::from(instruction.program_id_index()),
                )?;
                context.project_program(reader, reference, &request.instruction_programs)?
            };
            let accounts = project_instruction_accounts(
                &mut context.output_pool,
                request.include_instruction_accounts,
                account_keys,
                account_key_count,
                instruction.accounts(),
            )?;
            let (data_coverage, data) = match instruction.data_candidates() {
                None => (InstructionDataCoverage::NotRequested, Vec::new()),
                Some([]) => (
                    InstructionDataCoverage::Unknown(CoverageReason::InstructionDataUnavailable),
                    Vec::new(),
                ),
                Some(candidates) if candidates.len() == 1 => (
                    InstructionDataCoverage::Exact,
                    context
                        .output_pool
                        .copy_data(&candidates[0].bytes)
                        .map_err(|_| {
                            CompactV2InstructionSourceError::Invalid(
                                "instruction allocation failed".into(),
                            )
                        })?,
                ),
                Some(_) => {
                    let selected = selected_outer_data.as_ref().ok_or_else(|| {
                        CompactV2InstructionSourceError::Invalid(
                            "ambiguous selected data was not signature-selected".into(),
                        )
                    })?;
                    match selected {
                        SelectedOuterData::Exact(selected) => {
                            let data = selected.get(outer_index).ok_or_else(|| {
                                CompactV2InstructionSourceError::Invalid(
                                    "selected signed message has the wrong instruction count"
                                        .into(),
                                )
                            })?;
                            (
                                InstructionDataCoverage::Exact,
                                context.output_pool.copy_data(data).map_err(|_| {
                                    CompactV2InstructionSourceError::Invalid(
                                        "instruction allocation failed".into(),
                                    )
                                })?,
                            )
                        }
                        SelectedOuterData::Unknown(reason) => {
                            (InstructionDataCoverage::Unknown(*reason), Vec::new())
                        }
                    }
                }
            };
            push_instruction(
                &mut output,
                outer_index,
                None,
                None,
                program_id,
                accounts,
                data_coverage,
                data,
            )?;

            if next_group
                .peek()
                .is_some_and(|group| group.outer_instruction_index as usize == outer_index)
            {
                let group = next_group.next().expect("peek proved a CPI group");
                for (inner_index, inner) in group.instructions.iter().enumerate() {
                    if u64::from(inner.program_id_index) >= account_key_count as u64 {
                        return Err(CompactV2InstructionSourceError::Invalid(
                            "CPI program index exceeds account count".into(),
                        ));
                    }
                    let program_id = if !include_programs {
                        None
                    } else if request.include_instruction_accounts {
                        Some(resolve_index_u32(account_keys, inner.program_id_index)?)
                    } else {
                        let index = usize::try_from(inner.program_id_index).map_err(|_| {
                            CompactV2InstructionSourceError::Invalid(
                                "CPI account index exceeds address space".into(),
                            )
                        })?;
                        let reference = projected_account_reference(message, metadata, index)?;
                        context.project_program(reader, reference, &request.instruction_programs)?
                    };
                    let accounts = project_instruction_accounts(
                        &mut context.output_pool,
                        request.include_instruction_accounts,
                        account_keys,
                        account_key_count,
                        inner.accounts,
                    )?;
                    let selected = program_id.as_ref().is_some_and(|key| {
                        instruction_data_required(&request.instruction_data, key)
                    });
                    let (data_coverage, data) = if selected {
                        (
                            InstructionDataCoverage::Exact,
                            context.output_pool.copy_data(inner.data).map_err(|_| {
                                CompactV2InstructionSourceError::Invalid(
                                    "instruction allocation failed".into(),
                                )
                            })?,
                        )
                    } else {
                        (InstructionDataCoverage::NotRequested, Vec::new())
                    };
                    push_instruction(
                        &mut output,
                        outer_index,
                        Some(inner_index),
                        inner.stack_height,
                        program_id,
                        accounts,
                        data_coverage,
                        data,
                    )?;
                }
            }
        }
        if next_group.next().is_some() {
            return Err(CompactV2InstructionSourceError::Invalid(
                "metadata CPI group has no matching outer instruction".into(),
            ));
        }
        Ok(output)
    }

    fn select_exact_outer_data(
        reader: &ArchiveReader<S>,
        context: &mut ExactContext,
        message_bytes: &[u8],
        signatures: &[[u8; 64]],
    ) -> CompactV2InstructionSourceResult<Vec<Vec<u8>>> {
        let projector =
            CompactV2MessageProjector::new(reader.message_schema(), reader.registry_entries());
        let message =
            Self::project_all_with_vote_retry(reader, context, projector, message_bytes, false)?;
        let static_keys = Self::resolve_static_keys(reader, context, &message)?;
        let recent_blockhash = match message.recent_blockhash() {
            OwnedCompactRecentBlockhash::Nonce(hash) => *hash,
            OwnedCompactRecentBlockhash::Id(id)
                if *id < 0
                    && reader
                        .file_size(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE)
                        .is_none() =>
            {
                return Err(CompactV2InstructionSourceError::MissingSidecar {
                    object: ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
                    purpose: "ambiguous signed-message previous blockhash",
                });
            }
            OwnedCompactRecentBlockhash::Id(id) => {
                context.load_blockhashes(reader)?.resolve(*id)?
            }
        };
        let resolved_lookups = match message.version() {
            ProjectedCompactV2MessageVersion::V0 {
                address_table_lookups,
            } => address_table_lookups
                .iter()
                .map(|lookup| {
                    context
                        .resolve_pubkey(reader, lookup.account_key())
                        .map(|account_key| crate::ResolvedAddressTableLookup {
                            account_key,
                            writable_indexes: lookup.writable_indexes(),
                            readonly_indexes: lookup.readonly_indexes(),
                        })
                })
                .collect::<CompactV2InstructionSourceResult<Vec<_>>>()?,
            ProjectedCompactV2MessageVersion::Legacy
            | ProjectedCompactV2MessageVersion::V1 { .. } => Vec::new(),
        };
        let version = match message.version() {
            ProjectedCompactV2MessageVersion::Legacy => SignedMessageVersion::Legacy,
            ProjectedCompactV2MessageVersion::V0 { .. } => SignedMessageVersion::V0 {
                address_table_lookups: &resolved_lookups,
            },
            ProjectedCompactV2MessageVersion::V1 { config } => {
                SignedMessageVersion::V1 { config: *config }
            }
        };
        let candidates = message
            .instructions()
            .iter()
            .enumerate()
            .map(|(index, instruction)| {
                let data_candidates = instruction.data_candidates().ok_or_else(|| {
                    CompactV2InstructionSourceError::Invalid(format!(
                        "full signature projection omitted instruction {index} data"
                    ))
                })?;
                Ok(SignedInstructionCandidates {
                    program_id_index: instruction.program_id_index(),
                    accounts: instruction.accounts(),
                    data_candidates,
                })
            })
            .collect::<CompactV2InstructionSourceResult<Vec<_>>>()?;
        let selected = crate::select_signed_message_candidate_ed25519(
            &SignedMessageCandidates {
                version,
                header: message.header(),
                static_account_keys: &static_keys,
                recent_blockhash,
                instructions: &candidates,
            },
            MAX_SIGNED_MESSAGE_CANDIDATE_COMBINATIONS,
            signatures,
        )?;
        Ok(selected.instruction_data)
    }
}

impl<S: RangeSource> ArchiveInstructionSource for CompactV2InstructionSource<S> {
    fn identity(&self) -> &SourceIdentity {
        &self.identity
    }

    fn scan_ordered(
        &mut self,
        request: &ScanRequest,
        sink: &mut dyn BlockSink,
    ) -> blockzilla_model::Result<ScanReceipt> {
        self.scan_inner(request, CompactV2RegistryReadPolicy::sparse_only(), sink)
    }
}

struct ParallelProjectedBlock<T> {
    recycle: Option<Arc<Mutex<Vec<CanonicalBlock>>>>,
    canonical: CanonicalBlock,
    signature_counts: Option<Vec<u8>>,
    context_io: ContextIo,
    owned_payload_bytes: u64,
    /// Worker map result for `scan_ordered_parallel_map`; `None` otherwise.
    mapped: Option<blockzilla_model::Result<T>>,
    /// Order-independent publication checks, done on the worker so the
    /// ordered thread keeps only constant work per block.
    precheck: Option<BlockPrecheck>,
}

/// Finish one projected block on its worker: run the publication prechecks,
/// then the optional map, and keep both results.
///
/// The prechecks read no primary signature, so the later signature
/// assignment on the ordered thread does not change their result.
fn map_parallel_block<T, M>(
    map: Option<&M>,
    request: &ScanRequest,
    projected: &mut ParallelProjectedBlock<T>,
) where
    M: Fn(BlockView<'_>) -> blockzilla_model::Result<T>,
{
    projected.precheck = Some(BlockPrecheck::check(request, &projected.canonical));
    if let Some(map) = map {
        projected.mapped = Some(map(projected.canonical.as_view()));
    }
}

/// Publisher sink for [`CompactV2InstructionSource::scan_ordered_parallel_map`].
///
/// The ordered thread puts the worker map result in `mapped` just before
/// publication. The publisher calls `visit_block` only after all of its
/// checks pass. Thus `consume` runs at the same point as a plain sink.
struct MappedBlockSink<'a, T, C> {
    mapped: &'a Cell<Option<blockzilla_model::Result<T>>>,
    consume: C,
}

impl<T, C> BlockSink for MappedBlockSink<'_, T, C>
where
    C: FnMut(T) -> blockzilla_model::Result<()>,
{
    fn visit_block(&mut self, block: BlockView<'_>) -> blockzilla_model::Result<()> {
        let mapped = self.mapped.take().ok_or_else(|| {
            source_error(CompactV2InstructionSourceError::Invalid(format!(
                "parallel map output is missing for block {}",
                block.header.block_ordinal
            )))
        })?;
        (self.consume)(mapped?)
    }
}

struct ParallelProjectionWorker {
    recycle: Arc<Mutex<Vec<CanonicalBlock>>>,
    transaction_buffers: Vec<Vec<CanonicalTransaction>>,
    context: ExactContext,
    scratch: TransactionProjectionScratch,
}

impl ParallelProjectionWorker {
    fn new(shared_registry: Option<Arc<SharedRegistry>>) -> Self {
        Self {
            recycle: Arc::new(Mutex::new(Vec::new())),
            transaction_buffers: Vec::new(),
            context: ExactContext::with_shared_registry(shared_registry),
            scratch: TransactionProjectionScratch::default(),
        }
    }
}

#[derive(Debug, Default)]
struct TransactionProjectionScratch {
    account_keys: Vec<[u8; REGISTRY_KEY_BYTES]>,
    selected_references: Vec<CompactPubkey>,
    // Each list is bounded by the 256-account metadata limit.
    token_balances: crate::ProjectedCompactV2TokenBalances,
}

impl TransactionProjectionScratch {
    fn finish_transaction(&mut self) {
        retain_or_release_scratch(
            &mut self.account_keys,
            COMPACT_V2_PROJECTION_SCRATCH_RETAINED_BYTES,
        );
        retain_or_release_scratch(
            &mut self.selected_references,
            COMPACT_V2_PROJECTION_SCRATCH_RETAINED_BYTES,
        );
    }
}

fn retain_or_release_scratch<T>(values: &mut Vec<T>, byte_limit: usize) {
    let retained_bytes = values.capacity().saturating_mul(size_of::<T>());
    if retained_bytes > byte_limit {
        *values = Vec::new();
    } else {
        values.clear();
    }
}

fn canonical_projection_owned_payload_bytes(
    transactions: &[CanonicalTransaction],
    transaction_capacity: usize,
    signature_counts: Option<&[u8]>,
    signature_count_capacity: usize,
) -> CompactV2InstructionSourceResult<u64> {
    let mut bytes = capacity_bytes::<CanonicalTransaction>(transaction_capacity)?;
    if signature_counts.is_some() {
        checked_add_payload(&mut bytes, capacity_bytes::<u8>(signature_count_capacity)?)?;
    }
    for transaction in transactions {
        checked_add_payload(
            &mut bytes,
            capacity_bytes::<[u8; REGISTRY_KEY_BYTES]>(transaction.required_signers.capacity())?,
        )?;
        checked_add_payload(
            &mut bytes,
            capacity_bytes::<ResolvedInstruction>(transaction.instructions.capacity())?,
        )?;
        for instruction in &transaction.instructions {
            checked_add_payload(
                &mut bytes,
                capacity_bytes::<[u8; REGISTRY_KEY_BYTES]>(instruction.accounts.capacity())?,
            )?;
            checked_add_payload(
                &mut bytes,
                capacity_bytes::<u8>(instruction.data.capacity())?,
            )?;
        }
        checked_add_payload(
            &mut bytes,
            capacity_bytes::<RecordedTokenBalance>(transaction.token_balances.capacity())?,
        )?;
    }
    Ok(bytes)
}

fn capacity_bytes<T>(capacity: usize) -> CompactV2InstructionSourceResult<u64> {
    let bytes = capacity.checked_mul(size_of::<T>()).ok_or_else(|| {
        CompactV2InstructionSourceError::Invalid("projected output capacity overflow".into())
    })?;
    u64::try_from(bytes).map_err(|_| {
        CompactV2InstructionSourceError::Invalid("projected output capacity exceeds u64".into())
    })
}

fn checked_add_payload(total: &mut u64, value: u64) -> CompactV2InstructionSourceResult<()> {
    *total = total.checked_add(value).ok_or_else(|| {
        CompactV2InstructionSourceError::Invalid("projected output byte count overflow".into())
    })?;
    Ok(())
}

fn atomic_checked_add(
    value: &AtomicU64,
    amount: u64,
    label: &'static str,
) -> CompactV2InstructionSourceResult<u64> {
    value
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            current.checked_add(amount)
        })
        .map(|previous| previous + amount)
        .map_err(|_| CompactV2InstructionSourceError::Invalid(format!("{label} overflow")))
}

#[derive(Debug)]
struct SharedRegistry {
    bytes: Vec<u8>,
}

impl SharedRegistry {
    fn resolve(&self, id: u32) -> Option<[u8; REGISTRY_KEY_BYTES]> {
        let start = usize::try_from(id.checked_sub(1)?)
            .ok()?
            .checked_mul(REGISTRY_KEY_BYTES)?;
        let end = start.checked_add(REGISTRY_KEY_BYTES)?;
        let bytes = self.bytes.get(start..end)?;
        let mut key = [0_u8; REGISTRY_KEY_BYTES];
        key.copy_from_slice(bytes);
        Some(key)
    }
}

fn requested_transaction_count<S: RangeSource>(
    reader: &ArchiveReader<S>,
    range: Range<usize>,
) -> CompactV2InstructionSourceResult<u64> {
    reader.index().rows[range]
        .iter()
        .try_fold(0_u64, |transactions, row| {
            transactions
                .checked_add(u64::from(row.tx_count))
                .ok_or_else(|| {
                    CompactV2InstructionSourceError::Invalid(
                        "requested transaction count overflow".into(),
                    )
                })
        })
}

fn prepare_parallel_registry<S: RangeSource>(
    reader: &ArchiveReader<S>,
    start: usize,
    end: usize,
    request: &ScanRequest,
    requested_transactions: u64,
    config: CompactV2ParallelScanConfig,
) -> CompactV2InstructionSourceResult<(
    Option<Arc<SharedRegistry>>,
    CompactV2ParallelRegistryReceipt,
)> {
    let sparse = || CompactV2ParallelRegistryReceipt {
        mode: CompactV2ParallelRegistryMode::SparseWorkerCache,
        prefetch_read_calls: 0,
        prefetch_read_bytes: 0,
        resident_bound_bytes: 0,
    };
    let full_scan = start == 0 && end == reader.index().rows.len();
    let registry_bytes = u64::from(reader.registry_entries())
        .checked_mul(REGISTRY_KEY_BYTES as u64)
        .ok_or_else(|| {
            CompactV2InstructionSourceError::Invalid("registry byte size overflow".into())
        })?;
    if !should_prefetch_parallel_registry(
        config,
        full_scan,
        requested_transactions,
        request_needs_registry(request),
        registry_bytes,
    ) {
        return Ok((None, sparse()));
    }
    let Some((shared, io)) = prefetch_shared_registry(reader, registry_bytes)? else {
        return Ok((None, sparse()));
    };
    Ok((
        Some(shared),
        CompactV2ParallelRegistryReceipt {
            mode: CompactV2ParallelRegistryMode::SharedFull,
            prefetch_read_calls: io.calls,
            prefetch_read_bytes: io.bytes,
            resident_bound_bytes: registry_bytes,
        },
    ))
}

fn prefetch_shared_registry<S: RangeSource>(
    reader: &ArchiveReader<S>,
    registry_bytes: u64,
) -> CompactV2InstructionSourceResult<Option<(Arc<SharedRegistry>, ContextIo)>> {
    let Ok(registry_len) = usize::try_from(registry_bytes) else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(registry_len).is_err() {
        return Ok(None);
    }
    bytes.resize(registry_len, 0);
    let mut io = ContextIo::default();
    let mut offset = 0_u64;
    for chunk in bytes.chunks_mut(COMPACT_V2_REGISTRY_PREFETCH_READ_BYTES) {
        reader
            .source()
            .read_range_into_slice(crate::manifest::REGISTRY_FILE, offset, chunk)?;
        io.record(chunk.len())?;
        offset = offset
            .checked_add(u64::try_from(chunk.len()).map_err(|_| {
                CompactV2InstructionSourceError::Invalid(
                    "registry prefetch chunk length exceeds u64".into(),
                )
            })?)
            .ok_or_else(|| {
                CompactV2InstructionSourceError::Invalid("registry prefetch offset overflow".into())
            })?;
    }
    if offset != registry_bytes {
        return Err(CompactV2InstructionSourceError::Invalid(format!(
            "registry prefetch read {offset} bytes, expected {registry_bytes}"
        )));
    }
    Ok(Some((Arc::new(SharedRegistry { bytes }), io)))
}

fn request_needs_registry(request: &ScanRequest) -> bool {
    (request.include_instructions && request.include_instruction_accounts)
        || (request.include_instructions && matches!(request.instruction_programs, InstructionDataRequirement::All) && request.required_signer.is_none())
        || (request.include_required_signers && request.required_signer.is_none())
        // Balance output includes owner/program keys. Keep the shared dense
        // read policy for these output fields; mint filtering itself uses IDs.
        || request.token_balances.is_requested()
}

fn should_prefetch_parallel_registry(
    config: CompactV2ParallelScanConfig,
    full_scan: bool,
    requested_transactions: u64,
    request_needs_registry: bool,
    registry_bytes: u64,
) -> bool {
    should_prefetch_registry(
        config.max_full_registry_bytes,
        config.full_registry_min_transactions,
        full_scan,
        requested_transactions,
        request_needs_registry,
        registry_bytes,
    )
}

fn should_prefetch_sequential_registry(
    policy: CompactV2RegistryReadPolicy,
    full_scan: bool,
    requested_transactions: u64,
    request_needs_registry: bool,
    registry_bytes: u64,
) -> bool {
    should_prefetch_registry(
        policy.max_full_registry_bytes,
        policy.min_requested_transactions,
        full_scan,
        requested_transactions,
        request_needs_registry,
        registry_bytes,
    )
}

fn should_prefetch_registry(
    max_full_registry_bytes: u64,
    min_requested_transactions: u64,
    full_scan: bool,
    requested_transactions: u64,
    request_needs_registry: bool,
    registry_bytes: u64,
) -> bool {
    request_needs_registry
        && max_full_registry_bytes != 0
        && registry_bytes <= max_full_registry_bytes
        && (full_scan || requested_transactions >= min_requested_transactions)
}

fn compact_v2_parallel_reader_config(
    config: CompactV2ParallelScanConfig,
) -> CompactV2InstructionSourceResult<OrderedParallelBlockConfig> {
    if config.workers == 0 || config.workers > MAX_ORDERED_PARALLEL_DECODE_WORKERS {
        return Err(CompactV2InstructionSourceError::Invalid(format!(
            "parallel Compact V2 workers must be in 1..={MAX_ORDERED_PARALLEL_DECODE_WORKERS}"
        )));
    }
    Ok(OrderedParallelBlockConfig {
        network_input: config.network_input,
        decode_workers: config.workers,
        compressed_buffer_count: config
            .workers
            .clamp(1, COMPACT_V2_PARALLEL_COMPRESSED_BUFFERS),
        max_blocks_per_batch: COMPACT_V2_PARALLEL_MAX_BLOCKS_PER_BATCH,
        uncompressed_batch_budget_bytes: COMPACT_V2_PARALLEL_UNCOMPRESSED_BATCH_BYTES,
        retained_decompressed_bytes_per_worker: (32 * 1024 * 1024)
            .min(MAX_ORDERED_PARALLEL_RETAINED_DECOMPRESSED_BYTES / config.workers),
        discard_rewards: true,
        ..OrderedParallelBlockConfig::default()
    })
}

fn assign_primary_signatures(
    slot: u64,
    transactions: &mut [CanonicalTransaction],
    signature_counts: Option<&[u8]>,
    signatures: Option<&[[u8; SIGNATURE_BYTES]]>,
) -> CompactV2InstructionSourceResult<()> {
    let Some(signatures) = signatures else {
        return Ok(());
    };
    let counts = signature_counts.ok_or_else(|| {
        CompactV2InstructionSourceError::Invalid(format!(
            "slot {slot} loaded signatures without projected signature counts"
        ))
    })?;
    if counts.len() != transactions.len() {
        return Err(CompactV2InstructionSourceError::Invalid(format!(
            "slot {slot} has {} projected transactions and {} signature counts",
            transactions.len(),
            counts.len()
        )));
    }
    let mut cursor = 0usize;
    for (transaction, count) in transactions.iter_mut().zip(counts) {
        let end = cursor
            .checked_add(usize::from(*count))
            .filter(|end| *end <= signatures.len())
            .ok_or_else(|| {
                CompactV2InstructionSourceError::Invalid(format!(
                    "slot {slot} transaction {} signature range exceeds its block window",
                    transaction.header.tx_index
                ))
            })?;
        transaction.primary_signature = (*count != 0)
            .then(|| signatures.get(cursor).copied())
            .flatten();
        cursor = end;
    }
    if cursor != signatures.len() {
        return Err(CompactV2InstructionSourceError::Invalid(format!(
            "slot {slot} projected rows consume {cursor} of {} block signatures",
            signatures.len()
        )));
    }
    Ok(())
}

fn source_error(error: impl std::error::Error + Send + Sync + 'static) -> QueryError {
    QueryError::source(ArchiveFormat::CompactV2, error)
}

fn lane_region(bytes: &[u8], offset: u32, length: u32) -> CompactV2InstructionSourceResult<&[u8]> {
    let start = usize::try_from(offset).map_err(|_| {
        CompactV2InstructionSourceError::Invalid("lane offset exceeds address space".into())
    })?;
    let end = start
        .checked_add(usize::try_from(length).map_err(|_| {
            CompactV2InstructionSourceError::Invalid("lane length exceeds address space".into())
        })?)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| {
            CompactV2InstructionSourceError::Invalid("lane range is outside its block lane".into())
        })?;
    Ok(&bytes[start..end])
}

fn reject_set_flag(
    row: ArchiveV2HotTxRow,
    flag: u32,
    name: &str,
) -> CompactV2InstructionSourceResult<()> {
    require_flag_state(row, flag, name, false)
}

fn require_flag_state(
    row: ArchiveV2HotTxRow,
    flag: u32,
    name: &str,
    expected: bool,
) -> CompactV2InstructionSourceResult<()> {
    let actual = row.flags & flag != 0;
    if actual != expected {
        return Err(CompactV2InstructionSourceError::Invalid(format!(
            "transaction {} {name} flag is {actual}, expected {expected}",
            row.tx_index
        )));
    }
    Ok(())
}

fn needs_vote_hashes(error: &CompactV2MessageProjectionError) -> bool {
    matches!(
        error,
        CompactV2MessageProjectionError::ExactInstructionData(
            SignedMessageError::MissingVoteHashResolver { .. }
        )
    )
}

fn is_relaxable_projection_error(error: &CompactV2MessageProjectionError) -> bool {
    matches!(
        error,
        CompactV2MessageProjectionError::CandidateCombinationLimit
            | CompactV2MessageProjectionError::ExactInstructionData(
                SignedMessageError::MissingVoteHashResolver { .. }
            )
    )
}

fn is_missing_instruction_proof(error: &CompactV2InstructionSourceError) -> bool {
    matches!(
        error,
        CompactV2InstructionSourceError::MissingSidecar { .. }
            | CompactV2InstructionSourceError::Message(
                CompactV2MessageProjectionError::ExactInstructionData(
                    SignedMessageError::MissingVoteHashResolver { .. }
                )
            )
    )
}

fn is_unresolved_instruction_ambiguity(error: &CompactV2InstructionSourceError) -> bool {
    matches!(
        error,
        CompactV2InstructionSourceError::Message(
            CompactV2MessageProjectionError::CandidateCombinationLimit
                | CompactV2MessageProjectionError::ExactInstructionData(
                    SignedMessageError::AmbiguousInstructionEncoding { .. }
                )
        ) | CompactV2InstructionSourceError::SignedMessage(
            SignedMessageError::AmbiguousInstructionEncoding { .. }
                | SignedMessageError::CandidateCombinationLimitExceeded { .. }
                | SignedMessageError::MultipleVerifiedMessageCandidates
        )
    )
}

fn static_keys_prefix<'a>(
    message: &'a ProjectedCompactV2Message<'_>,
    required: usize,
) -> CompactV2InstructionSourceResult<&'a [CompactPubkey]> {
    message
        .static_account_keys()
        .get(..required)
        .ok_or_else(|| {
            CompactV2InstructionSourceError::Invalid(
                "required signer prefix exceeds projected static keys".into(),
            )
        })
}

fn resolve_index(
    account_keys: &[[u8; 32]],
    index: u8,
) -> CompactV2InstructionSourceResult<[u8; 32]> {
    account_keys
        .get(usize::from(index))
        .copied()
        .ok_or_else(|| {
            CompactV2InstructionSourceError::Invalid(format!(
                "message account index {index} is outside resolved keys"
            ))
        })
}

fn resolve_index_u32(
    account_keys: &[[u8; 32]],
    index: u32,
) -> CompactV2InstructionSourceResult<[u8; 32]> {
    let index = usize::try_from(index).map_err(|_| {
        CompactV2InstructionSourceError::Invalid("CPI account index exceeds address space".into())
    })?;
    account_keys.get(index).copied().ok_or_else(|| {
        CompactV2InstructionSourceError::Invalid(format!(
            "CPI account index {index} is outside resolved keys"
        ))
    })
}

fn projected_account_reference(
    message: &ProjectedCompactV2Message<'_>,
    metadata: &ProjectedMetadata<'_>,
    index: usize,
) -> CompactV2InstructionSourceResult<CompactPubkey> {
    if let Some(reference) = message.static_account_keys().get(index) {
        return Ok(*reference);
    }
    let loaded_index = index
        .checked_sub(message.static_account_keys().len())
        .ok_or_else(|| {
            CompactV2InstructionSourceError::Invalid(format!(
                "message account index {index} is outside projected keys"
            ))
        })?;
    let ProjectedMetadata::Exact(metadata) = metadata else {
        return Err(CompactV2InstructionSourceError::Invalid(format!(
            "message account index {index} requires unavailable loaded keys"
        )));
    };
    metadata
        .loaded_writable_addresses
        .iter()
        .chain(&metadata.loaded_readonly_addresses)
        .nth(loaded_index)
        .copied()
        .ok_or_else(|| {
            CompactV2InstructionSourceError::Invalid(format!(
                "message account index {index} is outside projected keys"
            ))
        })
}

fn project_instruction_accounts(
    pool: &mut blockzilla_model::projection_pool::ProjectionPool,
    include_accounts: bool,
    account_keys: &[[u8; 32]],
    account_key_count: usize,
    indexes: &[u8],
) -> CompactV2InstructionSourceResult<Vec<[u8; 32]>> {
    if include_accounts {
        let mut output = pool.accounts();
        output.try_reserve(indexes.len()).map_err(|_| {
            CompactV2InstructionSourceError::Invalid("account allocation failed".into())
        })?;
        for &index in indexes {
            output.push(resolve_index(account_keys, index)?);
        }
        return Ok(output);
    }
    if let Some(index) = indexes
        .iter()
        .copied()
        .find(|index| usize::from(*index) >= account_key_count)
    {
        return Err(CompactV2InstructionSourceError::Invalid(format!(
            "message account index {index} is outside projected keys"
        )));
    }
    Ok(Vec::new())
}

#[allow(clippy::too_many_arguments)]
fn push_instruction(
    output: &mut Vec<ResolvedInstruction>,
    outer_index: usize,
    inner_index: Option<usize>,
    stack_height: Option<u32>,
    program_id: Option<[u8; 32]>,
    accounts: Vec<[u8; 32]>,
    data_coverage: InstructionDataCoverage,
    data: Vec<u8>,
) -> CompactV2InstructionSourceResult<()> {
    let order = u32::try_from(output.len()).map_err(|_| {
        CompactV2InstructionSourceError::Invalid("instruction order exceeds u32".into())
    })?;
    let outer_index = u32::try_from(outer_index).map_err(|_| {
        CompactV2InstructionSourceError::Invalid("outer instruction index exceeds u32".into())
    })?;
    let inner_index = inner_index
        .map(|index| {
            u32::try_from(index).map_err(|_| {
                CompactV2InstructionSourceError::Invalid(
                    "inner instruction index exceeds u32".into(),
                )
            })
        })
        .transpose()?;
    output.push(ResolvedInstruction {
        coordinate: InstructionCoordinate {
            order,
            outer_index,
            inner_index,
            stack_height,
        },
        program_id,
        accounts,
        data_coverage,
        data,
    });
    Ok(())
}

fn instruction_data_required(
    requirement: &InstructionDataRequirement,
    program_id: &[u8; 32],
) -> bool {
    match requirement {
        InstructionDataRequirement::All => true,
        InstructionDataRequirement::Programs(programs) => programs.contains(program_id),
        InstructionDataRequirement::None => false,
    }
}

enum ProjectedMetadata<'a> {
    Absent,
    Raw,
    Exact(crate::ProjectedCompactV2Metadata<'a>),
    ExactStatus(CompactV2ExecutionStatus),
    ExactUnprojected,
}

enum SelectedOuterData {
    Exact(Vec<Vec<u8>>),
    Unknown(CoverageReason),
}

#[derive(Debug, Default, Clone, Copy)]
struct ContextIo {
    calls: u64,
    bytes: u64,
}

impl ContextIo {
    fn record(&mut self, bytes: usize) -> CompactV2InstructionSourceResult<()> {
        self.calls = self.calls.checked_add(1).ok_or_else(|| {
            CompactV2InstructionSourceError::Invalid("context read count overflow".into())
        })?;
        self.bytes = self
            .bytes
            .checked_add(u64::try_from(bytes).map_err(|_| {
                CompactV2InstructionSourceError::Invalid(
                    "context read byte count exceeds u64".into(),
                )
            })?)
            .ok_or_else(|| {
                CompactV2InstructionSourceError::Invalid("context read bytes overflow".into())
            })?;
        Ok(())
    }

    fn difference(self, before: Self) -> CompactV2InstructionSourceResult<Self> {
        Ok(Self {
            calls: self.calls.checked_sub(before.calls).ok_or_else(|| {
                CompactV2InstructionSourceError::Invalid(
                    "context read count moved backwards".into(),
                )
            })?,
            bytes: self.bytes.checked_sub(before.bytes).ok_or_else(|| {
                CompactV2InstructionSourceError::Invalid(
                    "context read bytes moved backwards".into(),
                )
            })?,
        })
    }

    fn checked_add(&mut self, other: Self) -> CompactV2InstructionSourceResult<()> {
        self.calls = self.calls.checked_add(other.calls).ok_or_else(|| {
            CompactV2InstructionSourceError::Invalid("context read count overflow".into())
        })?;
        self.bytes = self.bytes.checked_add(other.bytes).ok_or_else(|| {
            CompactV2InstructionSourceError::Invalid("context read bytes overflow".into())
        })?;
        Ok(())
    }
}

/// One bounded, zero-gap signature window for an ordered block scan.
///
/// The public signature plane is contiguous in block order. Reading one
/// window avoids one small HTTP request for every non-empty block while the
/// returned per-block slices remain exact.
struct ContiguousSignatureScan<'a, S> {
    reader: &'a ArchiveReader<S>,
    requested_range: Range<usize>,
    next_block: usize,
    read_signatures: bool,
    batch: Option<SignatureBatch>,
    io: ContextIo,
}

struct SignatureBatch {
    block_range: Range<usize>,
    first_signature_ordinal: u64,
    signatures: Vec<[u8; SIGNATURE_BYTES]>,
}

impl<S: RangeSource> ContiguousSignatureScan<'_, S> {
    fn new(
        reader: &ArchiveReader<S>,
        requested_range: Range<usize>,
        read_signatures: bool,
    ) -> ContiguousSignatureScan<'_, S> {
        let next_block = requested_range.start;
        ContiguousSignatureScan {
            reader,
            requested_range,
            next_block,
            read_signatures,
            batch: None,
            io: ContextIo::default(),
        }
    }

    fn read_block(
        &mut self,
        row: &blockzilla_archive_v2::ArchiveV2HotBlockIndexRow,
    ) -> CompactV2InstructionSourceResult<Option<&[[u8; SIGNATURE_BYTES]]>> {
        self.read_block_selected(row, true)
    }

    fn read_block_selected(
        &mut self,
        row: &blockzilla_archive_v2::ArchiveV2HotBlockIndexRow,
        selected: bool,
    ) -> CompactV2InstructionSourceResult<Option<&[[u8; SIGNATURE_BYTES]]>> {
        if self.next_block >= self.requested_range.end {
            return Err(CompactV2InstructionSourceError::Invalid(
                "signature scan received too many blocks".into(),
            ));
        }
        let expected = self
            .reader
            .index()
            .rows
            .get(self.next_block)
            .ok_or_else(|| {
                CompactV2InstructionSourceError::Invalid(
                    "signature scan block is outside the archive index".into(),
                )
            })?;
        if expected.block_id != row.block_id
            || expected.tx_count != row.tx_count
            || expected.first_signature_ordinal != row.first_signature_ordinal
            || expected.signature_count != row.signature_count
        {
            return Err(CompactV2InstructionSourceError::Invalid(format!(
                "signature scan block {} differs from index row {}",
                row.block_id, self.next_block
            )));
        }
        if !self.read_signatures || !selected {
            self.next_block += 1;
            return Ok(None);
        }
        if !self.reader.signatures_available() {
            self.next_block += 1;
            return Ok(None);
        }

        if self
            .batch
            .as_ref()
            .is_none_or(|batch| !batch.block_range.contains(&self.next_block))
        {
            self.batch = Some(load_signature_batch(
                self.reader,
                self.next_block,
                self.requested_range.end,
                &mut self.io,
                self.batch
                    .take()
                    .map_or_else(Vec::new, |batch| batch.signatures),
            )?);
        }
        let batch = self.batch.as_ref().ok_or_else(|| {
            CompactV2InstructionSourceError::Invalid("signature batch is missing".into())
        })?;
        let row_end = row
            .first_signature_ordinal
            .checked_add(u64::from(row.signature_count))
            .ok_or_else(|| {
                CompactV2InstructionSourceError::Invalid(
                    "block signature ordinal end overflow".into(),
                )
            })?;
        let start = row
            .first_signature_ordinal
            .checked_sub(batch.first_signature_ordinal)
            .and_then(|value| usize::try_from(value).ok())
            .ok_or_else(|| {
                CompactV2InstructionSourceError::Invalid(
                    "block signature range starts before its batch".into(),
                )
            })?;
        let end = row_end
            .checked_sub(batch.first_signature_ordinal)
            .and_then(|value| usize::try_from(value).ok())
            .ok_or_else(|| {
                CompactV2InstructionSourceError::Invalid(
                    "block signature range ends before its batch".into(),
                )
            })?;
        let selected = batch.signatures.get(start..end).ok_or_else(|| {
            CompactV2InstructionSourceError::Invalid(
                "block signature range exceeds its loaded batch".into(),
            )
        })?;
        self.next_block += 1;
        Ok(Some(selected))
    }

    fn finish(self) -> CompactV2InstructionSourceResult<ContextIo> {
        if self.next_block != self.requested_range.end {
            return Err(CompactV2InstructionSourceError::Invalid(
                "signature scan ended before all requested blocks".into(),
            ));
        }
        Ok(self.io)
    }
}

fn load_signature_batch<S: RangeSource>(
    reader: &ArchiveReader<S>,
    start: usize,
    requested_end: usize,
    io: &mut ContextIo,
    mut signatures: Vec<[u8; SIGNATURE_BYTES]>,
) -> CompactV2InstructionSourceResult<SignatureBatch> {
    let rows = &reader.index().rows;
    let first = rows.get(start).ok_or_else(|| {
        CompactV2InstructionSourceError::Invalid(
            "signature batch starts outside the archive index".into(),
        )
    })?;
    let first_signature_ordinal = first.first_signature_ordinal;
    let mut expected_ordinal = first_signature_ordinal;
    let mut block_end = start;
    while block_end < requested_end {
        let row = rows.get(block_end).ok_or_else(|| {
            CompactV2InstructionSourceError::Invalid(
                "signature batch block is outside the archive index".into(),
            )
        })?;
        if row.first_signature_ordinal != expected_ordinal {
            return Err(CompactV2InstructionSourceError::Invalid(format!(
                "block {} signature ordinals are not contiguous",
                row.block_id
            )));
        }
        validate_signature_row(row)?;
        let next_ordinal = expected_ordinal
            .checked_add(u64::from(row.signature_count))
            .ok_or_else(|| {
                CompactV2InstructionSourceError::Invalid(
                    "signature batch ordinal end overflow".into(),
                )
            })?;
        let candidate_bytes = next_ordinal
            .checked_sub(first_signature_ordinal)
            .and_then(|count| count.checked_mul(SIGNATURE_BYTES as u64))
            .and_then(|bytes| usize::try_from(bytes).ok())
            .ok_or_else(|| {
                CompactV2InstructionSourceError::Invalid(
                    "signature batch byte length overflow".into(),
                )
            })?;
        if block_end > start && candidate_bytes > MAX_SIGNATURE_BATCH_BYTES {
            break;
        }
        expected_ordinal = next_ordinal;
        block_end += 1;
        if candidate_bytes > MAX_SIGNATURE_BATCH_BYTES {
            // A valid large block is one isolated, bounded batch.
            break;
        }
    }
    if block_end == start {
        return Err(CompactV2InstructionSourceError::Invalid(
            "signature batch planner made no progress".into(),
        ));
    }

    let signature_count = expected_ordinal
        .checked_sub(first_signature_ordinal)
        .and_then(|count| usize::try_from(count).ok())
        .ok_or_else(|| {
            CompactV2InstructionSourceError::Invalid("signature batch record count overflow".into())
        })?;
    signatures
        .try_reserve_exact(signature_count.saturating_sub(signatures.len()))
        .map_err(|_| {
            CompactV2InstructionSourceError::Invalid(
                "cannot reserve the bounded signature batch".into(),
            )
        })?;
    signatures.resize(signature_count, [0; SIGNATURE_BYTES]);
    let total_bytes = signature_count
        .checked_mul(SIGNATURE_BYTES)
        .ok_or_else(|| {
            CompactV2InstructionSourceError::Invalid("signature batch byte length overflow".into())
        })?;
    let mut read_bytes = 0usize;
    while read_bytes < total_bytes {
        let length = (total_bytes - read_bytes).min(MAX_SIGNATURE_BATCH_BYTES);
        let offset = first_signature_ordinal
            .checked_mul(SIGNATURE_BYTES as u64)
            .and_then(|offset| offset.checked_add(read_bytes as u64))
            .ok_or_else(|| {
                CompactV2InstructionSourceError::Invalid(
                    "signature batch read offset overflow".into(),
                )
            })?;
        reader.source().read_range_into_slice(
            crate::manifest::SIGNATURES_FILE,
            offset,
            &mut signatures.as_flattened_mut()[read_bytes..read_bytes + length],
        )?;
        io.record(length)?;
        read_bytes += length;
    }
    if signatures.len() != signature_count {
        return Err(CompactV2InstructionSourceError::Invalid(
            "signature batch record count differs from its block rows".into(),
        ));
    }
    Ok(SignatureBatch {
        block_range: start..block_end,
        first_signature_ordinal,
        signatures,
    })
}

fn validate_signature_row(
    row: &blockzilla_archive_v2::ArchiveV2HotBlockIndexRow,
) -> CompactV2InstructionSourceResult<()> {
    let length = usize::try_from(row.signature_count)
        .ok()
        .and_then(|count| count.checked_mul(SIGNATURE_BYTES))
        .ok_or_else(|| {
            CompactV2InstructionSourceError::Invalid("block signature byte length overflow".into())
        })?;
    let row_bound = usize::try_from(row.tx_count)
        .ok()
        .and_then(|count| count.checked_mul(usize::from(u8::MAX)))
        .and_then(|count| count.checked_mul(SIGNATURE_BYTES))
        .unwrap_or(usize::MAX)
        .min(MAX_SIGNATURE_BYTES_PER_BLOCK);
    if length > row_bound {
        return Err(CompactV2InstructionSourceError::Invalid(format!(
            "block {} signature window is {length} bytes, above {row_bound}",
            row.block_id
        )));
    }
    Ok(())
}

#[derive(Debug, Default)]
struct ExactContext {
    output_pool: blockzilla_model::projection_pool::ProjectionPool,
    query_keys: Arc<BoundQueryKeys>,
    shared_registry: Option<Arc<SharedRegistry>>,
    registry_pages: Option<RegistryPageResolver>,
    registry_chunks: HashMap<u32, Vec<[u8; 32]>>,
    registry_lru: VecDeque<u32>,
    vote_hashes_loaded: bool,
    vote_hashes: Option<VoteHashRegistry>,
    blockhashes: Option<BlockhashResolver>,
    io: ContextIo,
}

impl ExactContext {
    fn with_shared_registry(shared_registry: Option<Arc<SharedRegistry>>) -> Self {
        Self {
            shared_registry,
            ..Self::default()
        }
    }

    fn prepare_registry_for_scan<S: RangeSource>(
        &mut self,
        reader: &ArchiveReader<S>,
        request: &ScanRequest,
        full_scan: bool,
        requested_transactions: u64,
        policy: CompactV2RegistryReadPolicy,
    ) -> CompactV2InstructionSourceResult<()> {
        if self.shared_registry.is_some() {
            return Ok(());
        }
        let registry_bytes = u64::from(reader.registry_entries())
            .checked_mul(REGISTRY_KEY_BYTES as u64)
            .ok_or_else(|| {
                CompactV2InstructionSourceError::Invalid("registry byte size overflow".into())
            })?;
        if !should_prefetch_sequential_registry(
            policy,
            full_scan,
            requested_transactions,
            request_needs_registry(request),
            registry_bytes,
        ) {
            return Ok(());
        }
        let Some((registry, prefetch_io)) = prefetch_shared_registry(reader, registry_bytes)?
        else {
            return Ok(());
        };
        self.io.checked_add(prefetch_io)?;
        self.retain_shared_registry(registry);
        Ok(())
    }

    /// Keep one complete registry for later scans and release sparse chunks.
    fn retain_shared_registry(&mut self, registry: Arc<SharedRegistry>) {
        self.registry_chunks.clear();
        self.registry_lru.clear();
        self.registry_pages = None;
        self.shared_registry = Some(registry);
    }

    fn prepare_query_keys<S: RangeSource>(
        &mut self,
        reader: &ArchiveReader<S>,
        request: &ScanRequest,
    ) -> CompactV2InstructionSourceResult<()> {
        if !self.query_keys.covers(request) {
            let keys = BoundQueryKeys::bind_with_registry(
                reader.source(),
                reader.registry_entries(),
                request,
                self.shared_registry
                    .as_ref()
                    .map(|registry| registry.bytes.as_slice()),
            )
            .map_err(|error| CompactV2InstructionSourceError::Invalid(error.to_string()))?;
            self.io.checked_add(ContextIo {
                calls: keys.read_calls,
                bytes: keys.read_bytes,
            })?;
            self.query_keys = Arc::new(keys);
        }
        Ok(())
    }

    fn project_program<S: RangeSource>(
        &mut self,
        reader: &ArchiveReader<S>,
        reference: CompactPubkey,
        requirement: &InstructionDataRequirement,
    ) -> CompactV2InstructionSourceResult<Option<[u8; 32]>> {
        match requirement {
            InstructionDataRequirement::None => Ok(None),
            InstructionDataRequirement::Programs(keys) => {
                Ok(self.query_keys.selected(reference, keys))
            }
            InstructionDataRequirement::All => self.resolve_pubkey(reader, reference).map(Some),
        }
    }

    fn resolve_pubkey<S: RangeSource>(
        &mut self,
        reader: &ArchiveReader<S>,
        reference: CompactPubkey,
    ) -> CompactV2InstructionSourceResult<[u8; 32]> {
        let CompactPubkey::Id(id) = reference else {
            let CompactPubkey::Raw(pubkey) = reference else {
                unreachable!("CompactPubkey has only raw and ID forms")
            };
            return Ok(pubkey);
        };
        if id == 0 || id > reader.registry_entries() {
            return Err(CompactV2InstructionSourceError::Invalid(format!(
                "registry ID {id} is outside 1..={}",
                reader.registry_entries()
            )));
        }
        if let Some(registry) = &self.shared_registry {
            return registry.resolve(id).ok_or_else(|| {
                CompactV2InstructionSourceError::Invalid(format!(
                    "registry ID {id} is outside the shared complete registry"
                ))
            });
        }
        if let Some(pages) = &mut self.registry_pages {
            return pages.resolve(reader, id, &mut self.io);
        }
        let zero_based = usize::try_from(id - 1).map_err(|_| {
            CompactV2InstructionSourceError::Invalid("registry ID exceeds address space".into())
        })?;
        let chunk_id = u32::try_from(zero_based / REGISTRY_KEYS_PER_CHUNK).map_err(|_| {
            CompactV2InstructionSourceError::Invalid("registry chunk ID exceeds u32".into())
        })?;
        self.ensure_registry_chunk(reader, chunk_id)?;
        self.touch_registry_chunk(chunk_id);
        let index = zero_based % REGISTRY_KEYS_PER_CHUNK;
        self.registry_chunks
            .get(&chunk_id)
            .and_then(|chunk| chunk.get(index))
            .copied()
            .ok_or_else(|| {
                CompactV2InstructionSourceError::Invalid(format!(
                    "registry ID {id} is outside its loaded chunk"
                ))
            })
    }

    fn ensure_registry_chunk<S: RangeSource>(
        &mut self,
        reader: &ArchiveReader<S>,
        chunk_id: u32,
    ) -> CompactV2InstructionSourceResult<()> {
        if self.registry_chunks.contains_key(&chunk_id) {
            return Ok(());
        }
        let first_key = usize::try_from(chunk_id)
            .ok()
            .and_then(|chunk| chunk.checked_mul(REGISTRY_KEYS_PER_CHUNK))
            .ok_or_else(|| {
                CompactV2InstructionSourceError::Invalid("registry chunk offset overflow".into())
            })?;
        let entries = usize::try_from(reader.registry_entries()).map_err(|_| {
            CompactV2InstructionSourceError::Invalid(
                "registry entry count exceeds address space".into(),
            )
        })?;
        let key_count = entries
            .saturating_sub(first_key)
            .min(REGISTRY_KEYS_PER_CHUNK);
        if key_count == 0 {
            return Err(CompactV2InstructionSourceError::Invalid(format!(
                "registry chunk {chunk_id} is outside the registry"
            )));
        }
        let offset = u64::try_from(first_key)
            .ok()
            .and_then(|key| key.checked_mul(REGISTRY_KEY_BYTES as u64))
            .ok_or_else(|| {
                CompactV2InstructionSourceError::Invalid("registry byte offset overflow".into())
            })?;
        let length = key_count.checked_mul(REGISTRY_KEY_BYTES).ok_or_else(|| {
            CompactV2InstructionSourceError::Invalid("registry chunk length overflow".into())
        })?;
        let mut keys = if self.registry_chunks.len() == REGISTRY_CACHE_CHUNKS {
            let evicted = self.registry_lru.pop_front().ok_or_else(|| {
                CompactV2InstructionSourceError::Invalid("registry LRU is empty".into())
            })?;
            self.registry_chunks.remove(&evicted).ok_or_else(|| {
                CompactV2InstructionSourceError::Invalid("registry LRU differs from cache".into())
            })?
        } else {
            Vec::new()
        };
        keys.resize(key_count, [0; REGISTRY_KEY_BYTES]);
        reader.source().read_range_into_slice(
            crate::manifest::REGISTRY_FILE,
            offset,
            keys.as_flattened_mut(),
        )?;
        self.io.record(length)?;
        self.registry_chunks.insert(chunk_id, keys);
        self.registry_lru.push_back(chunk_id);
        Ok(())
    }

    fn touch_registry_chunk(&mut self, chunk_id: u32) {
        if let Some(position) = self.registry_lru.iter().position(|id| *id == chunk_id) {
            self.registry_lru.remove(position);
            self.registry_lru.push_back(chunk_id);
        }
    }

    fn vote_hashes(&self) -> Option<&dyn VoteHashResolver> {
        self.vote_hashes
            .as_ref()
            .map(|registry| registry as &dyn VoteHashResolver)
    }

    fn load_vote_hashes<S: RangeSource>(
        &mut self,
        reader: &ArchiveReader<S>,
    ) -> CompactV2InstructionSourceResult<()> {
        if self.vote_hashes_loaded {
            return Ok(());
        }
        let Some(binding_size) = reader.file_size(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE) else {
            self.vote_hashes_loaded = true;
            return Ok(());
        };
        let maximum = reader
            .index()
            .rows
            .len()
            .checked_mul(crate::VOTE_HASH_RECORD_LEN)
            .ok_or_else(|| {
                CompactV2InstructionSourceError::Invalid("vote-hash registry bound overflow".into())
            })?
            .min(MAX_VOTE_HASH_REGISTRY_BYTES);
        let size = usize::try_from(binding_size).map_err(|_| {
            CompactV2InstructionSourceError::Invalid(
                "vote-hash registry size exceeds address space".into(),
            )
        })?;
        if size > maximum {
            return Err(CompactV2InstructionSourceError::Invalid(format!(
                "vote-hash registry is {size} bytes, above the {maximum}-byte block bound"
            )));
        }
        let bytes = reader
            .source()
            .read_range(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE, 0, size)?;
        self.io.record(bytes.len())?;
        self.vote_hashes = Some(VoteHashRegistry::from_bytes(&bytes)?);
        self.vote_hashes_loaded = true;
        Ok(())
    }

    fn load_blockhashes<'a, S: RangeSource>(
        &'a mut self,
        reader: &ArchiveReader<S>,
    ) -> CompactV2InstructionSourceResult<&'a BlockhashResolver> {
        if self.blockhashes.is_none() {
            let current_size = reader.file_size(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE).ok_or(
                CompactV2InstructionSourceError::MissingSidecar {
                    object: ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
                    purpose: "ambiguous signed-message recent blockhash",
                },
            )?;
            let maximum = reader
                .index()
                .rows
                .len()
                .checked_add(1)
                .and_then(|count| count.checked_mul(crate::BLOCKHASH_RECORD_LEN))
                .ok_or_else(|| {
                    CompactV2InstructionSourceError::Invalid(
                        "blockhash registry bound overflow".into(),
                    )
                })?
                .min(MAX_BLOCKHASH_REGISTRY_BYTES);
            let current_size = usize::try_from(current_size).map_err(|_| {
                CompactV2InstructionSourceError::Invalid(
                    "blockhash registry size exceeds address space".into(),
                )
            })?;
            let registry_offset =
                blockhash_registry_offset(current_size, reader.index().rows.len())?;
            if current_size > maximum {
                return Err(CompactV2InstructionSourceError::Invalid(format!(
                    "blockhash registry is {current_size} bytes, above the {maximum}-byte block bound"
                )));
            }
            let current =
                reader
                    .source()
                    .read_range(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE, 0, current_size)?;
            self.io.record(current.len())?;

            let previous = if reader.epoch() == 0 || registry_offset == 1 {
                PreviousBlockhashTail {
                    schema: PreviousBlockhashTailSchema::CurrentHashAndSlot,
                    entries: Vec::new(),
                }
            } else {
                let binding_size = reader
                    .file_size(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE)
                    .ok_or(CompactV2InstructionSourceError::MissingSidecar {
                        object: ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
                        purpose: "ambiguous signed-message previous blockhash",
                    })?;
                let expected = PREVIOUS_BLOCKHASH_RECORDS
                    .checked_mul(crate::PREVIOUS_BLOCKHASH_CURRENT_RECORD_LEN)
                    .ok_or_else(|| {
                        CompactV2InstructionSourceError::Invalid(
                            "previous blockhash tail bound overflow".into(),
                        )
                    })?;
                let size = usize::try_from(binding_size).map_err(|_| {
                    CompactV2InstructionSourceError::Invalid(
                        "previous blockhash tail size exceeds address space".into(),
                    )
                })?;
                if size != expected {
                    return Err(CompactV2InstructionSourceError::Invalid(format!(
                        "previous blockhash tail is {size} bytes, expected {expected} current-schema bytes"
                    )));
                }
                let bytes =
                    reader
                        .source()
                        .read_range(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE, 0, size)?;
                self.io.record(bytes.len())?;
                parse_previous_blockhash_tail(
                    &bytes,
                    PreviousBlockhashTailSchema::CurrentHashAndSlot,
                )?
            };
            self.blockhashes = Some(BlockhashResolver::from_bytes(&current, previous)?);
        }
        self.blockhashes.as_ref().ok_or_else(|| {
            CompactV2InstructionSourceError::Invalid(
                "blockhash resolver was not initialized".into(),
            )
        })
    }
}
