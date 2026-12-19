//! High-throughput, zero-copy Compact V2 NAS indexer powered by `blockzilla-compact-v2-reader` SDK.
//!
//! Streams transaction `message_hash` (`BLAKE3("solana-tx-message-v1" || wire_message)` or
//! plain `SHA-256(wire_message)`) with recycled worker/block buffers and writes `BZID01`,
//! `BZMH01`, `BZTX01`, `BZTX02`, or verified rolling-digest outputs.

use crate::format::{HashSidecarWriter, IdMapMeta, IdMapWriter};
use anyhow::{Context, Result, bail, ensure};
use blockzilla_archive_v2::ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK;
use blockzilla_compact::OwnedCompactRecentBlockhash;
use blockzilla_compact_v2_reader::{
    ArchiveIdentity, ArchiveReader, BlockhashResolver, BorrowedDecodedBlock,
    COMPACT_V2_CURRENT_MESSAGE_SCHEMA_MARKER_FILE, COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE,
    COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_FILE, COMPACT_V2_OPTIONAL_OBJECTS,
    COMPACT_V2_REQUIRED_OBJECTS, CompactV2MessageSchema, CompactV2MetadataSchema,
    DomainBlake3Batcher, Ed25519BatchItem, Ed25519BatchScratch, Ed25519BatchZMode,
    HashVerification, MAX_ORDERED_PARALLEL_TRANSACTIONS_PER_BATCH, MmapPubkeyRegistry,
    OpenOptions as ReaderOptions, OrderedParallelBlockConfig, PinnedLocalRangeSource, RangeSource,
    RecycledBlockScratch, SignedMessageSink, SignedMessageStreamMode, SignedMessageStreamOutcome,
    SignedMessageStreamScratch, ValidatorPointCache, VoteHashRegistry, VoteHashResolver,
    advise_file_dontneed_range, advise_file_sequential, detect_compact_v2_message_schema,
    detect_compact_v2_metadata_schema,
    manifest::{BLOCKS_FILE, GENESIS_BIN_FILE, SIGNATURES_FILE},
    signed_message::{
        MAX_SIGNED_MESSAGE_CANDIDATE_COMBINATIONS, ResolvedAddressTableLookup,
        SignedInstructionCandidates, SignedMessageCandidates, SignedMessageVersion,
        SignedTransactionConfig, reconstruct_instruction_data_candidates,
        select_signed_message_candidate_ed25519,
    },
    stream_compact_v2_signed_message, verify_ed25519_batch_with_mode, verify_ed25519_single_strict,
};
use blockzilla_primitives::CompactPubkey;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{BufWriter, Write},
    ops::Range,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};
use tx_index::{
    FullMsgEntry, FullMsgEpochCommit, FullMsgEpochSpiller, FullMsgStage1Writer, IndexEntry,
    LiveSignatureEntry, MessageHash32, MessageHashAlgo, SOLANA_MESSAGE_HASH_DOMAIN, SortedTxIndex,
    TxIndexConfig, encode_tx_index_u16, sha256_message_hash,
};

const SLOTS_PER_EPOCH: u64 = 432_000;
const DONTNEED_FLUSH_BYTES: u64 = 64 * 1024 * 1024;
const PREFETCH_RANGE_BYTES: usize = 64 * 1024 * 1024;
const WORKER_GROUP_BLOCKS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NasOutputMode {
    IdMap,
    HashSidecar,
    /// Headerless flat `32 B/tx` `txids.bin` matching `signatures.bin` / `first_tx_ordinal * 32` 1:1.
    RawTxIds,
    MsgIndex,
    FullMsgIndex,
    IdMapAndIndex,
    HashSidecarAndIndex,
    Null,
}

impl NasOutputMode {
    pub fn wants_packed_96(self) -> bool {
        matches!(self, Self::IdMap | Self::IdMapAndIndex)
    }

    pub fn wants_bzmh_sidecar(self) -> bool {
        matches!(self, Self::HashSidecar | Self::HashSidecarAndIndex)
    }

    pub fn wants_raw_txids(self) -> bool {
        matches!(self, Self::RawTxIds)
    }

    pub fn wants_packed_32(self) -> bool {
        self.wants_bzmh_sidecar() || self.wants_raw_txids()
    }

    pub fn wants_index(self) -> bool {
        matches!(
            self,
            Self::MsgIndex | Self::IdMapAndIndex | Self::HashSidecarAndIndex
        )
    }

    pub fn wants_full_msg_index(self) -> bool {
        matches!(self, Self::FullMsgIndex)
    }
}

#[derive(Debug, Clone)]
pub struct NasIndexOptions {
    pub epoch_dir: PathBuf,
    pub epoch: u64,
    pub start_row: usize,
    pub max_blocks: Option<usize>,
    pub workers: usize,
    pub ed25519_batch_size: usize,
    pub verify_all_ed25519: bool,
    pub drop_cache_behind: bool,
    pub prewarm_registry: bool,
    pub compressed_batch_mb: usize,
    pub anchor_bits: u8,
    pub sync: bool,
    pub hash_algo: MessageHashAlgo,
    pub mode: NasOutputMode,
    pub id_map_out: Option<PathBuf>,
    pub hash_sidecar_out: Option<PathBuf>,
    pub msg_index_dir: Option<PathBuf>,
    pub full_msg_index_dir: Option<PathBuf>,
    pub spill_dir: Option<PathBuf>,
    pub stage1_buffer_entries: usize,
}

impl NasIndexOptions {
    pub fn default_workers() -> usize {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(4)
            .clamp(1, 10)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NasIndexReport {
    pub epoch: u64,
    #[serde(default)]
    pub hash_algo: MessageHashAlgo,
    pub start_row: usize,
    pub blocks: u64,
    pub transactions: u64,
    pub signatures_bytes: u64,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    pub elapsed_ms: f64,
    pub tx_per_sec: f64,
    pub compressed_mb_per_sec: f64,
    pub uncompressed_mb_per_sec: f64,
    pub ambiguous_tower_syncs: u64,
    #[serde(default)]
    pub historical_tower_syncs: u64,
    pub ed25519_batches_ok: u64,
    pub ed25519_batches_fallback: u64,
    pub ed25519_verified: u64,
    pub v1_transactions: u64,
    pub stage_registry_warm_ms: f64,
    pub stage_read_ms: f64,
    pub stage_zstd_decode_ms: f64,
    pub stage_parse_hash_ms: f64,
    pub stage_ed25519_ms: f64,
    pub stage_sig_io_ms: f64,
    pub stage_sink_ms: f64,
    #[serde(default)]
    pub stage_commit_ms: f64,
    pub peak_rss_mib: f64,
    pub output_bytes: u64,
    pub digest_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_map_meta: Option<IdMapMeta>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash_sidecar_meta: Option<IdMapMeta>,
}

struct PendingSigCheck {
    group_block_idx: u16,
    tx_idx: u32,
    raw_msg_start: usize,
    raw_msg_len: usize,
    group_sig_start: usize,
    sig_count: u8,
    sig_index: u8,
    group_sig_offset: usize,
    wire_start: usize,
    wire_len: usize,
    signer: [u8; 32],
    signer_reg_id: Option<u32>,
    had_tower_sync: bool,
    predicted_historical: bool,
}

const SHA256_STAGE_BUF_LEN: usize = 2048;

struct Sha256StageSink<'a> {
    buf: &'a mut [u8; SHA256_STAGE_BUF_LEN],
    len: usize,
    overflow: Option<Vec<u8>>,
}

impl Sha256StageSink<'_> {
    #[inline(always)]
    fn finish(self) -> (usize, Option<Vec<u8>>) {
        (self.len, self.overflow)
    }

    #[cold]
    #[inline(never)]
    fn write_bytes_cold(&mut self, bytes: &[u8]) {
        if let Some(ref mut ovf) = self.overflow {
            ovf.extend_from_slice(bytes);
            return;
        }
        let mut ovf = Vec::with_capacity((self.len + bytes.len()).max(4096));
        ovf.extend_from_slice(&self.buf[..self.len]);
        ovf.extend_from_slice(bytes);
        self.overflow = Some(ovf);
    }

    #[cold]
    #[inline(never)]
    fn write_byte_cold(&mut self, byte: u8) {
        if let Some(ref mut ovf) = self.overflow {
            ovf.push(byte);
            return;
        }
        let mut ovf = Vec::with_capacity((self.len + 1).max(4096));
        ovf.extend_from_slice(&self.buf[..self.len]);
        ovf.push(byte);
        self.overflow = Some(ovf);
    }
}

impl SignedMessageSink for Sha256StageSink<'_> {
    #[inline(always)]
    fn write_bytes(&mut self, bytes: &[u8]) {
        let end = self.len + bytes.len();
        if self.overflow.is_none() && end <= SHA256_STAGE_BUF_LEN {
            self.buf[self.len..end].copy_from_slice(bytes);
            self.len = end;
        } else {
            self.write_bytes_cold(bytes);
        }
    }

    #[inline(always)]
    fn write_byte(&mut self, byte: u8) {
        if self.overflow.is_none() && self.len < SHA256_STAGE_BUF_LEN {
            self.buf[self.len] = byte;
            self.len += 1;
        } else {
            self.write_byte_cold(byte);
        }
    }
}

struct Sha256MessageBatcher {
    buf: [u8; SHA256_STAGE_BUF_LEN],
}

impl Sha256MessageBatcher {
    fn new() -> Self {
        Self {
            buf: [0u8; SHA256_STAGE_BUF_LEN],
        }
    }

    #[inline(always)]
    fn begin_message(&mut self) -> Sha256StageSink<'_> {
        Sha256StageSink {
            buf: &mut self.buf,
            len: 0,
            overflow: None,
        }
    }

    #[inline(always)]
    fn finish_staged_message<F>(&self, tag: u32, len: usize, overflow: Option<Vec<u8>>, mut emit: F)
    where
        F: FnMut(u32, [u8; 32]),
    {
        let slice = match overflow.as_deref() {
            Some(ovf) => ovf,
            None => &self.buf[..len],
        };
        emit(tag, sha256_message_hash(slice));
    }

    #[inline(always)]
    fn push_message_bytes<F>(&self, tag: u32, bytes: &[u8], mut emit: F)
    where
        F: FnMut(u32, [u8; 32]),
    {
        emit(tag, sha256_message_hash(bytes));
    }
}

enum WorkerHasher {
    Blake3(DomainBlake3Batcher),
    Sha256(Sha256MessageBatcher),
}

impl WorkerHasher {
    fn new(algo: MessageHashAlgo) -> Self {
        match algo {
            MessageHashAlgo::Blake3 => Self::Blake3(DomainBlake3Batcher::with_fallback_hasher(
                SOLANA_MESSAGE_HASH_DOMAIN,
                simd_blake3_fallback,
            )),
            MessageHashAlgo::Sha256 => Self::Sha256(Sha256MessageBatcher::new()),
        }
    }

    #[inline(always)]
    fn algo(&self) -> MessageHashAlgo {
        match self {
            Self::Blake3(_) => MessageHashAlgo::Blake3,
            Self::Sha256(_) => MessageHashAlgo::Sha256,
        }
    }

    #[inline(always)]
    fn clear_pending(&mut self) {
        if let Self::Blake3(b) = self {
            b.clear_pending();
        }
    }

    #[inline(always)]
    fn push_message_bytes<F>(&mut self, tag: u32, bytes: &[u8], emit: F)
    where
        F: FnMut(u32, [u8; 32]),
    {
        match self {
            Self::Blake3(b) => b.push_message_bytes(tag, bytes, emit),
            Self::Sha256(s) => s.push_message_bytes(tag, bytes, emit),
        }
    }

    #[inline(always)]
    fn flush<F>(&mut self, emit: F)
    where
        F: FnMut(u32, [u8; 32]),
    {
        if let Self::Blake3(b) = self {
            b.flush(emit);
        }
    }

    #[inline(always)]
    fn hash_single(&self, wire: &[u8]) -> MessageHash32 {
        self.algo().hash_message(wire)
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn stream_and_hash_message<F>(
    hasher: &mut WorkerHasher,
    schema: CompactV2MessageSchema,
    msg_slice: &[u8],
    registry: &MmapPubkeyRegistry,
    blockhashes: &BlockhashResolver,
    vote_dyn: Option<&dyn VoteHashResolver>,
    stream_mode: SignedMessageStreamMode,
    stream_scratch: &mut SignedMessageStreamScratch,
    tx_index: u32,
    mut emit: F,
) -> Result<SignedMessageStreamOutcome>
where
    F: FnMut(u32, [u8; 32]),
{
    match hasher {
        WorkerHasher::Blake3(batcher) => {
            let mut sink = batcher.begin_message();
            let outcome = stream_compact_v2_signed_message(
                schema,
                msg_slice,
                registry,
                blockhashes,
                vote_dyn,
                stream_mode,
                false,
                stream_scratch,
                &mut sink,
            )?;
            let (slen, ovf) = sink.finish();
            if matches!(outcome, SignedMessageStreamOutcome::Emitted { .. }) {
                batcher.finish_staged_message(tx_index, slen, ovf, emit);
            }
            Ok(outcome)
        }
        WorkerHasher::Sha256(batcher) => {
            let mut sink = batcher.begin_message();
            let outcome = stream_compact_v2_signed_message(
                schema,
                msg_slice,
                registry,
                blockhashes,
                vote_dyn,
                stream_mode,
                false,
                stream_scratch,
                &mut sink,
            )?;
            let (slen, ovf) = sink.finish();
            if matches!(outcome, SignedMessageStreamOutcome::Emitted { .. }) {
                batcher.finish_staged_message(tx_index, slen, ovf, &mut emit);
            }
            Ok(outcome)
        }
    }
}

struct WorkerScratch {
    sig_buf: Vec<u8>,
    hasher: WorkerHasher,
    stream: SignedMessageStreamScratch,
    point_cache: ValidatorPointCache,
    batch_scratch: Ed25519BatchScratch,
    prefer_historical: bool,
    expect_tower_sync: bool,
    group_block_idx: u16,
    pending: Vec<PendingSigCheck>,
    batch_wire_buf: Vec<u8>,
    group_raw_msg_buf: Vec<u8>,
    group_sig_buf: Vec<u8>,
    fallback_wire_buf: Vec<u8>,
    sig_io_ns: u64,
}

#[inline]
fn simd_blake3_fallback(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

impl WorkerScratch {
    fn new(registry_entries: u32, ed25519_batch_size: usize, hash_algo: MessageHashAlgo) -> Self {
        Self {
            sig_buf: Vec::with_capacity(256 * 1024),
            hasher: WorkerHasher::new(hash_algo),
            stream: SignedMessageStreamScratch::default(),
            point_cache: ValidatorPointCache::new(registry_entries),
            batch_scratch: Ed25519BatchScratch::default(),
            prefer_historical: false,
            expect_tower_sync: false,
            group_block_idx: 0,
            pending: Vec::with_capacity(ed25519_batch_size.saturating_mul(2)),
            batch_wire_buf: Vec::with_capacity(ed25519_batch_size * 512),
            group_raw_msg_buf: Vec::with_capacity(ed25519_batch_size * 256),
            group_sig_buf: Vec::with_capacity(ed25519_batch_size * 128),
            fallback_wire_buf: Vec::with_capacity(2048),
            sig_io_ns: 0,
        }
    }
}

struct BlockOutput {
    slot: u64,
    slot_u32: u32,
    tx_count: u32,
    zstd_offset: u64,
    zstd_len: u64,
    sig_offset: u64,
    sig_len: u64,
    uncompressed_bytes: u64,
    packed_96: Vec<u8>,
    packed_32: Vec<u8>,
    index_entries: Vec<IndexEntry>,
    full_msg_entries: Vec<FullMsgEntry>,
    null_hashes: Vec<MessageHash32>,
    null_digest_prefix: Option<blake3::Hasher>,
    block_digest: [u8; 32],
    ambiguous_tower_syncs: u64,
    historical_tower_syncs: u64,
    ed25519_batches_ok: u64,
    ed25519_batches_fallback: u64,
    ed25519_verified: u64,
    v1_transactions: u64,
    sig_io_ns: u64,
    parse_hash_ns: u64,
    ed25519_ns: u64,
}

impl BlockOutput {
    fn new_recycled(
        wants_96: bool,
        wants_32: bool,
        wants_index: bool,
        wants_full_index: bool,
        is_null: bool,
    ) -> Self {
        Self {
            slot: 0,
            slot_u32: 0,
            tx_count: 0,
            zstd_offset: 0,
            zstd_len: 0,
            sig_offset: 0,
            sig_len: 0,
            uncompressed_bytes: 0,
            packed_96: if wants_96 {
                Vec::with_capacity(4096 * 96)
            } else {
                Vec::new()
            },
            packed_32: if wants_32 {
                Vec::with_capacity(4096 * 32)
            } else {
                Vec::new()
            },
            index_entries: if wants_index {
                Vec::with_capacity(4096)
            } else {
                Vec::new()
            },
            full_msg_entries: if wants_full_index {
                Vec::with_capacity(4096)
            } else {
                Vec::new()
            },
            null_hashes: if is_null {
                Vec::with_capacity(4096)
            } else {
                Vec::new()
            },
            null_digest_prefix: None,
            block_digest: [0u8; 32],
            ambiguous_tower_syncs: 0,
            historical_tower_syncs: 0,
            ed25519_batches_ok: 0,
            ed25519_batches_fallback: 0,
            ed25519_verified: 0,
            v1_transactions: 0,
            sig_io_ns: 0,
            parse_hash_ns: 0,
            ed25519_ns: 0,
        }
    }
}

enum Stage1Target<'a> {
    None,
    SharedWriter(&'a mut FullMsgStage1Writer),
    Spiller(&'a mut FullMsgEpochSpiller),
}

/// Execute the zero-copy NAS indexer over a Compact V2 epoch directory using SDK primitives.
pub fn run_nas_epoch_indexer(opts: &NasIndexOptions) -> Result<NasIndexReport> {
    run_nas_epoch_indexer_with_stage1(opts, None)
}

/// Same as `run_nas_epoch_indexer`, optionally reusing an already-open `FullMsgStage1Writer`
/// so multi-epoch Stage 1 runs keep their 256 partition buffers allocated across epochs.
pub fn run_nas_epoch_indexer_with_stage1(
    opts: &NasIndexOptions,
    shared_stage1: Option<&mut FullMsgStage1Writer>,
) -> Result<NasIndexReport> {
    let target = match shared_stage1 {
        Some(w) => Stage1Target::SharedWriter(w),
        None => Stage1Target::None,
    };
    let (report, _) = run_nas_epoch_indexer_inner(opts, target, false)?;
    Ok(report)
}

/// Pipelined variant that submits the current epoch's Stage 1 commit to a background thread
/// (returning the previous epoch's finished commit receipt, if any) so Epoch `N+1` starts
/// decoding and hashing immediately while Epoch `N` flushes NVMe spills to Stage 1.
pub fn run_nas_epoch_indexer_pipelined(
    opts: &NasIndexOptions,
    shared_stage1: &mut FullMsgStage1Writer,
) -> Result<(NasIndexReport, Option<FullMsgEpochCommit>)> {
    run_nas_epoch_indexer_inner(opts, Stage1Target::SharedWriter(shared_stage1), true)
}

/// Concurrent-epoch variant that decodes, hashes, and spills one epoch into an independent
/// [`FullMsgEpochSpiller`] without touching shared `stage1/part-XXX.runs` files; caller commits
/// `spiller.finish_payload()` through [`FullMsgStage1Writer::submit_prepared_epoch`].
pub fn run_nas_epoch_indexer_to_spiller(
    opts: &NasIndexOptions,
    spiller: &mut FullMsgEpochSpiller,
) -> Result<NasIndexReport> {
    ensure!(
        opts.mode.wants_full_msg_index(),
        "run_nas_epoch_indexer_to_spiller requires NasOutputMode::FullMsgIndex"
    );
    let (report, _) = run_nas_epoch_indexer_inner(opts, Stage1Target::Spiller(spiller), false)?;
    Ok(report)
}

fn run_nas_epoch_indexer_inner(
    opts: &NasIndexOptions,
    stage1_target: Stage1Target<'_>,
    async_commit: bool,
) -> Result<(NasIndexReport, Option<FullMsgEpochCommit>)> {
    let started = Instant::now();
    ensure!(opts.workers >= 1, "workers must be >= 1");
    ensure!(
        opts.ed25519_batch_size >= 1,
        "ed25519_batch_size must be >= 1"
    );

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

    let first_slot = opts
        .epoch
        .checked_mul(SLOTS_PER_EPOCH)
        .context("first_slot overflow")?;
    let mut reader_opts = ReaderOptions::default();
    reader_opts.hash_verification = HashVerification::SizesOnly;
    reader_opts.prefetch_bytes = PREFETCH_RANGE_BYTES;

    let reader = ArchiveReader::open_pinned_with_schemas(
        source,
        ArchiveIdentity {
            cluster_id: "mainnet-beta".into(),
            epoch: opts.epoch,
            generation_id: format!("epoch-{}", opts.epoch),
            first_slot,
            slots_per_epoch: SLOTS_PER_EPOCH,
        },
        reader_opts,
        message_schema,
        metadata_schema,
    )?;
    ensure!(
        reader.signatures_available(),
        "epoch archive has no signatures.bin"
    );

    let total_blocks = reader.index().rows.len();
    ensure!(
        opts.start_row <= total_blocks,
        "start_row {} exceeds archive block count {}",
        opts.start_row,
        total_blocks
    );
    let end_row = match opts.max_blocks {
        Some(n) => opts.start_row.saturating_add(n).min(total_blocks),
        None => total_blocks,
    };
    let range: Range<usize> = opts.start_row..end_row;
    let selected_blocks = range.len();

    let (registry_mmap_raw, warm_dur) = reader.open_mmap_pubkey_registry_staged(
        opts.spill_dir.as_deref(),
        1024 * 1024 * 1024,
        opts.prewarm_registry,
    )?;
    let stage_registry_warm_ms = warm_dur.as_secs_f64() * 1000.0;
    let registry_mmap = Arc::new(registry_mmap_raw);
    let blockhash_resolver = Arc::new(reader.load_blockhash_resolver()?);
    let vote_hash_registry = reader.load_vote_hash_registry()?.map(Arc::new);

    let sigs_file = Arc::new(
        reader
            .source()
            .pinned_file_clone(SIGNATURES_FILE)?
            .with_context(|| format!("open pinned {SIGNATURES_FILE}"))?,
    );
    let blocks_file = Arc::new(
        reader
            .source()
            .pinned_file_clone(BLOCKS_FILE)?
            .with_context(|| format!("open pinned {BLOCKS_FILE}"))?,
    );
    advise_file_sequential(&sigs_file);
    advise_file_sequential(&blocks_file);

    let mut id_map_writer = match (opts.mode.wants_packed_96(), &opts.id_map_out) {
        (true, Some(p)) => Some(IdMapWriter::create_with_block_count_and_algo(
            p,
            opts.epoch,
            selected_blocks,
            opts.hash_algo,
        )?),
        (true, None) => bail!("--output-dir / id_map_out is required for id-map mode"),
        _ => None,
    };

    let mut hash_sidecar_writer = match (opts.mode.wants_bzmh_sidecar(), &opts.hash_sidecar_out) {
        (true, Some(p)) => Some(HashSidecarWriter::create_with_block_count_and_algo(
            p,
            opts.epoch,
            selected_blocks,
            opts.hash_algo,
        )?),
        (true, None) => bail!("--output-dir / hash_sidecar_out is required for hash-sidecar mode"),
        _ => None,
    };

    let mut raw_txids_state: Option<(BufWriter<File>, PathBuf, PathBuf, blake3::Hasher, u64)> =
        match (opts.mode.wants_raw_txids(), &opts.hash_sidecar_out) {
            (true, Some(out_path)) => {
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                let tmp_path = out_path.with_extension("bin.tmp");
                let f = File::create(&tmp_path)
                    .with_context(|| format!("create {}", tmp_path.display()))?;
                Some((
                    BufWriter::with_capacity(4 << 20, f),
                    tmp_path,
                    out_path.clone(),
                    blake3::Hasher::new(),
                    0u64,
                ))
            }
            (true, None) => bail!("--output-dir / hash_sidecar_out is required for raw-txids mode"),
            _ => None,
        };

    let mut msg_index = match (opts.mode.wants_index(), &opts.msg_index_dir) {
        (true, Some(dir)) => {
            let mut cfg = TxIndexConfig::for_message_hashes(opts.anchor_bits);
            cfg.max_l0_entries = 1_000_000;
            cfg.sync_writes = opts.sync;
            cfg.bulk_no_wal = true;
            Some(SortedTxIndex::open_or_create(dir, cfg, false)?)
        }
        (true, None) => bail!("--output-dir / msg_index_dir is required for msg-index mode"),
        _ => None,
    };

    let mut owned_stage1 =
        if opts.mode.wants_full_msg_index() && matches!(stage1_target, Stage1Target::None) {
            let dir = opts
                .full_msg_index_dir
                .as_ref()
                .context("--output-dir / full_msg_index_dir is required for full-msg-index mode")?;
            let buf_entries = opts.stage1_buffer_entries.max(100_000);
            Some(FullMsgStage1Writer::open_or_create_with_algo(
                dir,
                opts.spill_dir.clone(),
                buf_entries,
                opts.sync,
                opts.hash_algo,
            )?)
        } else {
            None
        };
    let mut active_stage1_writer: Option<&mut FullMsgStage1Writer> = None;
    let mut active_spiller: Option<&mut FullMsgEpochSpiller> = None;
    match stage1_target {
        Stage1Target::SharedWriter(w) => {
            ensure!(
                w.hash_algo() == opts.hash_algo,
                "shared stage1 writer hash_algo '{}' does not match NasIndexOptions hash_algo '{}'",
                w.hash_algo(),
                opts.hash_algo
            );
            w.begin_epoch(opts.epoch)?;
            active_stage1_writer = Some(w);
        }
        Stage1Target::Spiller(s) => {
            ensure!(
                s.hash_algo() == opts.hash_algo,
                "epoch spiller hash_algo '{}' does not match NasIndexOptions hash_algo '{}'",
                s.hash_algo(),
                opts.hash_algo
            );
            ensure!(
                s.epoch() == opts.epoch,
                "epoch spiller epoch {} does not match NasIndexOptions epoch {}",
                s.epoch(),
                opts.epoch
            );
            active_spiller = Some(s);
        }
        Stage1Target::None => {
            if let Some(w) = owned_stage1.as_mut() {
                w.begin_epoch(opts.epoch)?;
                active_stage1_writer = Some(w);
            }
        }
    }

    let decode_workers = opts.workers.clamp(1, 128);
    let uncompressed_budget_mb = (decode_workers * 16).clamp(48, 128);
    let make_config = || OrderedParallelBlockConfig {
        decode_workers,
        compressed_batch_target_bytes: opts.compressed_batch_mb.clamp(1, 64) << 20,
        compressed_buffer_count: decode_workers.clamp(2, 4),
        max_blocks_per_batch: 128,
        uncompressed_batch_budget_bytes: uncompressed_budget_mb << 20,
        retained_decompressed_bytes_per_worker: 8 << 20,
        discard_rewards: true,
        ..Default::default()
    };

    let registry_entries = reader.registry_entries();
    let mode = opts.mode;
    let hash_algo = opts.hash_algo;
    let ed25519_batch_size = opts.ed25519_batch_size;
    let verify_all_ed25519 = opts.verify_all_ed25519;
    let group_blocks = if verify_all_ed25519 {
        1
    } else {
        WORKER_GROUP_BLOCKS
    };
    let wants_96 = mode.wants_packed_96();
    let wants_32 = mode.wants_packed_32();
    let wants_index = mode.wants_index();
    let wants_full_index = mode.wants_full_msg_index();
    let is_null = mode == NasOutputMode::Null;

    let mut agg_txs = 0u64;
    let mut agg_sig_bytes = 0u64;
    let mut agg_uncompressed_bytes = 0u64;
    let mut agg_ambiguous = 0u64;
    let mut agg_historical_ts = 0u64;
    let mut agg_batches_ok = 0u64;
    let mut agg_batches_fb = 0u64;
    let mut agg_ed_verified = 0u64;
    let mut agg_v1 = 0u64;
    let mut agg_sig_io_ns = 0u64;
    let mut agg_parse_hash_ns = 0u64;
    let mut agg_ed25519_ns = 0u64;
    let mut rolling_digest = blake3::Hasher::new();

    let mut pending_evict_zstd: Option<(u64, u64)> = None;
    let mut pending_evict_sigs: Option<(u64, u64)> = None;

    let tx_counts: Vec<u32> = reader.index().rows.iter().map(|r| r.tx_count).collect();
    let segments = partition_row_segments(
        &tx_counts,
        range,
        MAX_ORDERED_PARALLEL_TRANSACTIONS_PER_BATCH,
    );

    let mut total_blocks = 0u64;
    let mut total_compressed_bytes = 0u64;
    let mut total_read_time = std::time::Duration::ZERO;
    let mut total_zstd_time = std::time::Duration::ZERO;
    let mut total_sink_time = std::time::Duration::ZERO;
    let mut oversized_scratch: Option<(RecycledBlockScratch, WorkerScratch, BlockOutput)> = None;

    {
        let mut consume_output = |out: &BlockOutput| -> Result<()> {
            agg_txs += u64::from(out.tx_count);
            agg_sig_bytes += out.sig_len;
            agg_uncompressed_bytes += out.uncompressed_bytes;
            agg_ambiguous += out.ambiguous_tower_syncs;
            agg_historical_ts += out.historical_tower_syncs;
            agg_batches_ok += out.ed25519_batches_ok;
            agg_batches_fb += out.ed25519_batches_fallback;
            agg_ed_verified += out.ed25519_verified;
            agg_v1 += out.v1_transactions;
            agg_sig_io_ns += out.sig_io_ns;
            agg_parse_hash_ns += out.parse_hash_ns;
            agg_ed25519_ns += out.ed25519_ns;

            if mode == NasOutputMode::Null {
                rolling_digest.update(&out.block_digest);
            }
            if let Some(ref mut w) = id_map_writer {
                w.push_block_packed_96(out.slot, out.tx_count, &out.packed_96)?;
            }
            if let Some(ref mut w) = hash_sidecar_writer {
                w.push_block_packed_32(out.slot, out.tx_count, &out.packed_32)?;
            }
            if let Some((ref mut w, _, _, ref mut hasher, ref mut written)) = raw_txids_state {
                w.write_all(&out.packed_32)?;
                hasher.update(&out.packed_32);
                *written += out.packed_32.len() as u64;
            }
            if let Some(ref mut idx) = msg_index
                && !out.index_entries.is_empty()
            {
                idx.insert_batch(&out.index_entries)?;
            }
            if let Some(ref mut w) = active_stage1_writer
                && !out.full_msg_entries.is_empty()
            {
                w.push_batch(&out.full_msg_entries)?;
            }
            if let Some(ref mut s) = active_spiller
                && !out.full_msg_entries.is_empty()
            {
                s.push_batch(&out.full_msg_entries)?;
            }

            if opts.drop_cache_behind {
                accumulate_dontneed(
                    &blocks_file,
                    &mut pending_evict_zstd,
                    out.zstd_offset,
                    out.zstd_len,
                );
                accumulate_dontneed(
                    &sigs_file,
                    &mut pending_evict_sigs,
                    out.sig_offset,
                    out.sig_len,
                );
            }
            Ok(())
        };

        for segment in segments {
            match segment {
                RowSegment::Parallel(seg_range) => {
                    let parallel_stats = reader
                        .process_borrowed_blocks_parallel_ordered_grouped_reusing(
                            seg_range,
                            make_config(),
                            group_blocks,
                            |_| {
                                Ok(WorkerScratch::new(
                                    registry_entries,
                                    ed25519_batch_size,
                                    hash_algo,
                                ))
                            },
                            || {
                                Ok(BlockOutput::new_recycled(
                                    wants_96,
                                    wants_32,
                                    wants_index,
                                    wants_full_index,
                                    is_null,
                                ))
                            },
                            |worker, _row_idx, block, out| {
                                process_borrowed_block(
                                    &reader,
                                    worker,
                                    block,
                                    out,
                                    &registry_mmap,
                                    &blockhash_resolver,
                                    vote_hash_registry.as_deref(),
                                    &sigs_file,
                                    mode,
                                    verify_all_ed25519,
                                )
                            },
                            |worker, group| {
                                flush_group_blocks(
                                    &reader,
                                    worker,
                                    group,
                                    &registry_mmap,
                                    &blockhash_resolver,
                                    vote_hash_registry
                                        .as_deref()
                                        .map(|v| v as &dyn VoteHashResolver),
                                    ed25519_batch_size,
                                    verify_all_ed25519,
                                    wants_96,
                                    wants_32,
                                    wants_index,
                                    wants_full_index,
                                    is_null,
                                )
                            },
                            |_row_idx, out| consume_output(out),
                        )?;
                    total_blocks += parallel_stats.block_count;
                    total_compressed_bytes += parallel_stats.compressed_bytes;
                    total_read_time += parallel_stats.producer_read_wall_time;
                    total_zstd_time += parallel_stats.worker_decompress_decode_sum_time;
                    total_sink_time += parallel_stats.coordinator_consume_wall_time;
                }
                RowSegment::OversizedSingle(row_idx) => {
                    let row = reader.index().rows[row_idx];
                    eprintln!(
                        "OVERSIZED_BLOCK_FALLBACK epoch={} slot={} tx_count={}",
                        opts.epoch, row.slot, row.tx_count
                    );
                    let (recycled, worker, out) = oversized_scratch.get_or_insert_with(|| {
                        (
                            RecycledBlockScratch::new(),
                            WorkerScratch::new(registry_entries, ed25519_batch_size, hash_algo),
                            BlockOutput::new_recycled(
                                wants_96,
                                wants_32,
                                wants_index,
                                wants_full_index,
                                is_null,
                            ),
                        )
                    });
                    recycled.reset_stats();
                    {
                        let block = reader.read_borrowed_block_reusing(row_idx, recycled, true)?;
                        process_borrowed_block(
                            &reader,
                            worker,
                            block,
                            out,
                            &registry_mmap,
                            &blockhash_resolver,
                            vote_hash_registry.as_deref(),
                            &sigs_file,
                            mode,
                            verify_all_ed25519,
                        )?;
                    }
                    flush_group_blocks(
                        &reader,
                        worker,
                        std::slice::from_mut(out),
                        &registry_mmap,
                        &blockhash_resolver,
                        vote_hash_registry
                            .as_deref()
                            .map(|v| v as &dyn VoteHashResolver),
                        ed25519_batch_size,
                        verify_all_ed25519,
                        wants_96,
                        wants_32,
                        wants_index,
                        wants_full_index,
                        is_null,
                    )?;
                    let sink_t0 = Instant::now();
                    consume_output(out)?;
                    total_sink_time += sink_t0.elapsed();
                    let rstats = recycled.stats();
                    total_blocks += rstats.block_count;
                    total_compressed_bytes += rstats.compressed_bytes;
                    total_read_time += rstats.source_read_wall_time;
                    total_zstd_time += rstats.decompress_decode_wall_time;
                }
            }
        }
    }

    if opts.drop_cache_behind {
        if let Some((off, len)) = pending_evict_zstd.take() {
            advise_file_dontneed_range(&blocks_file, off, len);
        }
        if let Some((off, len)) = pending_evict_sigs.take() {
            advise_file_dontneed_range(&sigs_file, off, len);
        }
        registry_mmap.drop_page_cache();
    }
    drop(registry_mmap);

    let mut output_bytes = 0u64;
    let id_map_meta = if let Some(w) = id_map_writer {
        let meta = w.finish(opts.sync)?;
        output_bytes += meta.file_bytes;
        Some(meta)
    } else {
        None
    };

    let hash_sidecar_meta = if let Some(w) = hash_sidecar_writer {
        let meta = w.finish(opts.sync)?;
        output_bytes += meta.file_bytes;
        Some(meta)
    } else {
        None
    };

    let raw_txids_digest = if let Some((mut w, tmp_path, final_path, hasher, written)) =
        raw_txids_state
    {
        let expected_bytes = agg_txs * 32;
        if written != expected_bytes {
            let _ = fs::remove_file(&tmp_path);
            bail!(
                "raw txids.bin byte count mismatch: wrote {written}, expected {expected_bytes} for {agg_txs} txs"
            );
        }
        w.flush()?;
        let f = w.into_inner().map_err(|e| e.into_error())?;
        if opts.sync {
            f.sync_all()?;
        }
        drop(f);
        fs::rename(&tmp_path, &final_path).with_context(|| {
            format!("rename {} -> {}", tmp_path.display(), final_path.display())
        })?;
        output_bytes += written;
        Some((written, hasher.finalize().to_hex().to_string()))
    } else {
        None
    };

    if let Some(mut idx) = msg_index {
        idx.compact()?;
        output_bytes += idx.stats().ssd_file_bytes;
    }

    let mut full_stage1_prev_commit: Option<FullMsgEpochCommit> = None;
    let is_spiller_pending = active_spiller.is_some();
    let full_stage1_commit = if let Some(w) = active_stage1_writer {
        if async_commit {
            full_stage1_prev_commit = w.submit_epoch_commit(opts.epoch)?;
            None
        } else {
            let commit = w.finish_epoch(opts.epoch)?;
            output_bytes += commit.bytes_written;
            Some(commit)
        }
    } else {
        None
    };

    let digest_hex = if let Some(ref m) = id_map_meta {
        format!(
            "bzid01:blocks={}:txs={}:bytes={}",
            m.block_count, m.tx_count, m.file_bytes
        )
    } else if let Some(ref m) = hash_sidecar_meta {
        format!(
            "bzmh01:blocks={}:txs={}:bytes={}",
            m.block_count, m.tx_count, m.file_bytes
        )
    } else if let Some((bytes, ref b3)) = raw_txids_digest {
        format!("txids.bin:txs={agg_txs}:bytes={bytes}:blake3={b3}")
    } else if let Some(ref c) = full_stage1_commit {
        format!(
            "bztx02-stage1:epoch={}:txs={}:bytes={}:spilled={}",
            c.epoch, c.entries_written, c.bytes_written, c.spilled
        )
    } else if (async_commit || is_spiller_pending) && opts.mode.wants_full_msg_index() {
        format!("bztx02-stage1:epoch={}:pending", opts.epoch)
    } else {
        rolling_digest.finalize().to_hex().to_string()
    };

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let elapsed_sec = (elapsed_ms / 1000.0).max(1e-9);
    let stage_commit_ms = full_stage1_commit.as_ref().map_or(0.0, |c| c.commit_ms);

    let report = NasIndexReport {
        epoch: opts.epoch,
        hash_algo: opts.hash_algo,
        start_row: opts.start_row,
        blocks: total_blocks,
        transactions: agg_txs,
        signatures_bytes: agg_sig_bytes,
        compressed_bytes: total_compressed_bytes,
        uncompressed_bytes: agg_uncompressed_bytes,
        elapsed_ms,
        tx_per_sec: agg_txs as f64 / elapsed_sec,
        compressed_mb_per_sec: (total_compressed_bytes as f64 / (1024.0 * 1024.0)) / elapsed_sec,
        uncompressed_mb_per_sec: (agg_uncompressed_bytes as f64 / (1024.0 * 1024.0)) / elapsed_sec,
        ambiguous_tower_syncs: agg_ambiguous,
        historical_tower_syncs: agg_historical_ts,
        ed25519_batches_ok: agg_batches_ok,
        ed25519_batches_fallback: agg_batches_fb,
        ed25519_verified: agg_ed_verified,
        v1_transactions: agg_v1,
        stage_registry_warm_ms,
        stage_read_ms: total_read_time.as_secs_f64() * 1000.0,
        stage_zstd_decode_ms: total_zstd_time.as_secs_f64() * 1000.0,
        stage_parse_hash_ms: agg_parse_hash_ns as f64 / 1_000_000.0,
        stage_ed25519_ms: agg_ed25519_ns as f64 / 1_000_000.0,
        stage_sig_io_ms: agg_sig_io_ns as f64 / 1_000_000.0,
        stage_sink_ms: total_sink_time.as_secs_f64() * 1000.0,
        stage_commit_ms,
        peak_rss_mib: peak_rss_mib(),
        output_bytes,
        digest_hex,
        id_map_meta,
        hash_sidecar_meta,
    };
    Ok((report, full_stage1_prev_commit))
}

/// Extract `(message_hash, first_signature, slot, tx_index, chunk_sig_ordinal)` entries from a
/// sealed 128-slot `shred-compact-v2` chunk directory (`epoch-N/chunk-SSSSSSSSSSSS-EEEEEEEEEEEE`)
/// using the canonical BLAKE3 message hash.
/// Returns `(entries, max_slot_seen)`.
pub fn extract_shred_chunk_live_entries(
    chunk_dir: &Path,
    epoch: u64,
) -> Result<(Vec<LiveSignatureEntry>, u32)> {
    extract_shred_chunk_live_entries_with_algo(chunk_dir, epoch, MessageHashAlgo::Blake3)
}

/// Extract `(message_hash, first_signature, slot, tx_index, chunk_sig_ordinal)` entries from a
/// sealed 128-slot `shred-compact-v2` chunk directory using the specified [`MessageHashAlgo`].
pub fn extract_shred_chunk_live_entries_with_algo(
    chunk_dir: &Path,
    epoch: u64,
    hash_algo: MessageHashAlgo,
) -> Result<(Vec<LiveSignatureEntry>, u32)> {
    let mut allowlist = COMPACT_V2_REQUIRED_OBJECTS.to_vec();
    allowlist.extend(COMPACT_V2_OPTIONAL_OBJECTS);
    allowlist.extend([
        GENESIS_BIN_FILE,
        COMPACT_V2_CURRENT_MESSAGE_SCHEMA_MARKER_FILE,
        COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_FILE,
        COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE,
    ]);
    let source = PinnedLocalRangeSource::new_anchored(chunk_dir, &allowlist)?;
    let message_schema = if source
        .size(COMPACT_V2_CURRENT_MESSAGE_SCHEMA_MARKER_FILE)?
        .is_some()
        || source
            .size(COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_FILE)?
            .is_some()
    {
        detect_compact_v2_message_schema(&source, epoch, "mainnet-beta")?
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

    let first_slot = epoch
        .checked_mul(SLOTS_PER_EPOCH)
        .context("first_slot overflow")?;
    let mut reader_opts = ReaderOptions::default();
    reader_opts.hash_verification = HashVerification::SizesOnly;
    let reader = ArchiveReader::open_pinned_with_schemas(
        source,
        ArchiveIdentity {
            cluster_id: "mainnet-beta".into(),
            epoch,
            generation_id: format!("chunk-epoch-{epoch}"),
            first_slot,
            slots_per_epoch: SLOTS_PER_EPOCH,
        },
        reader_opts,
        message_schema,
        metadata_schema,
    )?;
    ensure!(
        reader.signatures_available(),
        "shred chunk has no signatures.bin"
    );

    let sig_bytes = std::fs::read(chunk_dir.join(SIGNATURES_FILE))
        .with_context(|| format!("read {}/{}", chunk_dir.display(), SIGNATURES_FILE))?;
    let (registry_mmap, _) =
        reader.open_mmap_pubkey_registry_staged(None, 256 * 1024 * 1024, false)?;
    let blockhash_resolver = reader.load_blockhash_resolver()?;
    let vote_hash_registry = reader.load_vote_hash_registry()?;
    let sigs_file = reader
        .source()
        .pinned_file_clone(SIGNATURES_FILE)?
        .with_context(|| format!("open pinned {SIGNATURES_FILE}"))?;

    let row_count = reader.index().rows.len();
    let total_txs: usize = reader
        .index()
        .rows
        .iter()
        .map(|r| r.tx_count as usize)
        .sum();
    let mut entries = Vec::with_capacity(total_txs);
    let mut max_slot = 0u32;

    let mut recycled = RecycledBlockScratch::new();
    let mut worker = WorkerScratch::new(reader.registry_entries(), 4096, hash_algo);
    let mut out = BlockOutput::new_recycled(false, false, false, true, false);

    for row_idx in 0..row_count {
        let row_slot = reader.index().rows[row_idx].slot;
        {
            let block = match reader.read_borrowed_block_reusing(row_idx, &mut recycled, true) {
                Ok(b) => b,
                Err(err) => {
                    eprintln!(
                        "WARN: skipping corrupt live shred slot {row_slot} in {}: {err}",
                        chunk_dir.display()
                    );
                    max_slot = max_slot.max(u32::try_from(row_slot).unwrap_or(u32::MAX));
                    continue;
                }
            };
            process_borrowed_block(
                &reader,
                &mut worker,
                block,
                &mut out,
                &registry_mmap,
                &blockhash_resolver,
                vote_hash_registry.as_ref(),
                &sigs_file,
                NasOutputMode::FullMsgIndex,
                false,
            )?;
        }
        flush_group_blocks(
            &reader,
            &mut worker,
            std::slice::from_mut(&mut out),
            &registry_mmap,
            &blockhash_resolver,
            vote_hash_registry
                .as_ref()
                .map(|v| v as &dyn VoteHashResolver),
            4096,
            false,
            false,
            false,
            false,
            true,
            false,
        )?;
        max_slot = max_slot.max(out.slot_u32);
        for e in &out.full_msg_entries {
            let off = (e.sig_ordinal as usize) * 64;
            ensure!(
                off + 64 <= sig_bytes.len(),
                "chunk sig_ordinal {} out of bounds ({} bytes)",
                e.sig_ordinal,
                sig_bytes.len()
            );
            let sig: [u8; 64] = sig_bytes[off..off + 64].try_into().unwrap();
            entries.push(LiveSignatureEntry {
                message_hash: e.message_hash,
                signature: sig,
                location: e.location(),
            });
        }
    }
    Ok((entries, max_slot))
}

#[derive(Debug, Clone, PartialEq, Eq)]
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

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn write_tx_hash(
    out: &mut BlockOutput,
    tx_usize: usize,
    hash: MessageHash32,
    wants_96: bool,
    wants_32: bool,
    wants_index: bool,
    wants_full_index: bool,
    is_null: bool,
) {
    if wants_96 {
        let off = tx_usize * 96 + 64;
        out.packed_96[off..off + 32].copy_from_slice(&hash);
    }
    if wants_32 {
        let off = tx_usize * 32;
        out.packed_32[off..off + 32].copy_from_slice(&hash);
    }
    if wants_index {
        out.index_entries[tx_usize] = IndexEntry::from_message_hash(
            &hash,
            out.slot_u32,
            encode_tx_index_u16(tx_usize as u32),
        );
    }
    if wants_full_index {
        out.full_msg_entries[tx_usize].message_hash = hash;
    }
    if is_null {
        out.null_hashes[tx_usize] = hash;
    }
}

#[inline]
fn record_group_pending_raw_and_sigs(
    group_raw_msg_buf: &mut Vec<u8>,
    group_sig_buf: &mut Vec<u8>,
    msg_slice: &[u8],
    sig_slice: &[u8],
) -> (usize, usize) {
    let raw_msg_start = group_raw_msg_buf.len();
    group_raw_msg_buf.extend_from_slice(msg_slice);
    let group_sig_start = group_sig_buf.len();
    group_sig_buf.extend_from_slice(sig_slice);
    (raw_msg_start, group_sig_start)
}

#[allow(clippy::too_many_arguments)]
fn process_borrowed_block<S: RangeSource>(
    reader: &ArchiveReader<S>,
    worker: &mut WorkerScratch,
    block: BorrowedDecodedBlock<'_>,
    out: &mut BlockOutput,
    registry: &MmapPubkeyRegistry,
    blockhashes: &BlockhashResolver,
    vote_hashes: Option<&VoteHashRegistry>,
    sigs_file: &File,
    mode: NasOutputMode,
    verify_all_ed25519: bool,
) -> Result<()> {
    worker.sig_io_ns = 0;
    worker.hasher.clear_pending();

    let slot = block.index_row.slot;
    let tx_count_u32 = block.index_row.tx_count;
    let tx_count = tx_count_u32 as usize;

    let sig_len_usize = usize::try_from(u64::from(block.index_row.signature_count) * 64)
        .context("signature byte length overflow")?;
    let sig_offset = block
        .index_row
        .first_signature_ordinal
        .checked_mul(64)
        .context("signature byte offset overflow")?;

    let wants_96 = mode.wants_packed_96();
    let wants_32 = mode.wants_packed_32();
    let wants_index = mode.wants_index();
    let wants_full_index = mode.wants_full_msg_index();
    let is_null = mode == NasOutputMode::Null;

    let mut block_sigs_loaded = false;
    if (wants_96 || verify_all_ed25519 || is_null) && sig_len_usize > 0 {
        ensure_block_sigs_loaded(
            sigs_file,
            worker,
            sig_offset,
            sig_len_usize,
            &mut block_sigs_loaded,
        )?;
    }

    let slot_u32 = if wants_index || wants_full_index {
        u32::try_from(slot).context("slot exceeds u32::MAX for TxIndex")?
    } else {
        0
    };

    out.slot = slot;
    out.slot_u32 = slot_u32;
    out.tx_count = tx_count_u32;
    out.zstd_offset = block.index_row.compressed_offset;
    out.zstd_len = u64::from(block.index_row.compressed_len);
    out.sig_offset = sig_offset;
    out.uncompressed_bytes = u64::from(block.index_row.uncompressed_len);
    out.packed_96.clear();
    out.packed_32.clear();
    out.index_entries.clear();
    out.full_msg_entries.clear();
    out.null_hashes.clear();
    out.block_digest = [0u8; 32];
    if wants_96 {
        out.packed_96.reserve(tx_count * 96);
    }
    if wants_32 {
        out.packed_32.reserve(tx_count * 32);
    }
    if wants_index {
        out.index_entries.reserve(tx_count);
    }
    if wants_full_index {
        out.full_msg_entries.reserve(tx_count);
    }
    if is_null {
        out.null_hashes.reserve(tx_count);
        let mut h = blake3::Hasher::new();
        h.update(&slot.to_le_bytes());
        h.update(&tx_count_u32.to_le_bytes());
        if sig_len_usize > 0 {
            h.update(&worker.sig_buf[..sig_len_usize]);
        }
        out.null_digest_prefix = Some(h);
    } else {
        out.null_digest_prefix = None;
    }

    let mut sig_ordinal_cursor = block.index_row.first_signature_ordinal;
    let vote_dyn: Option<&dyn VoteHashResolver> = vote_hashes.map(|v| v as &dyn VoteHashResolver);
    let schema = reader.message_schema();
    let canonical_tower_sync = reader.tower_sync_canonical();
    let group_block_idx = worker.group_block_idx;

    let mut sig_cursor = 0usize;
    let mut ambiguous_tower_syncs = 0u64;
    let mut multi_ed25519_verified = 0u64;
    let mut v1_transactions = 0u64;

    let block_t0 = Instant::now();
    for (tx_pos, tx_res) in block.transactions().enumerate() {
        let tx = tx_res?;
        let row = tx.row;
        ensure!(
            row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK == 0,
            "epoch {} slot {} tx {}: raw transaction fallback is not supported by fast recompute",
            reader.epoch(),
            slot,
            row.tx_index
        );
        let tx_usize = row.tx_index as usize;
        ensure!(
            tx_usize == tx_pos,
            "epoch {} slot {} non-contiguous tx_index {} at position {tx_pos}",
            reader.epoch(),
            slot,
            row.tx_index
        );
        let sc = usize::from(row.signature_count);
        ensure!(
            sc > 0,
            "tx {} at slot {} has 0 signatures",
            row.tx_index,
            slot
        );
        let sig_end = sig_cursor + sc * 64;
        ensure!(sig_end <= sig_len_usize, "tx signatures exceed block range");

        // Pre-reserve output slot before hashing so 8-way BLAKE3 can populate completed lanes out-of-order.
        if wants_96 {
            out.packed_96
                .extend_from_slice(&worker.sig_buf[sig_cursor..sig_cursor + 64]);
            out.packed_96.extend_from_slice(&[0u8; 32]);
        }
        if wants_32 {
            out.packed_32.extend_from_slice(&[0u8; 32]);
        }
        if wants_index || wants_full_index {
            let tx_index_u16 = encode_tx_index_u16(row.tx_index);
            if wants_index {
                out.index_entries.push(IndexEntry::from_message_hash(
                    &[0u8; 32],
                    slot_u32,
                    tx_index_u16,
                ));
            }
            if wants_full_index {
                let sig_ordinal =
                    u32::try_from(sig_ordinal_cursor).context("sig_ordinal exceeds u32::MAX")?;
                out.full_msg_entries.push(FullMsgEntry {
                    message_hash: [0u8; 32],
                    slot: slot_u32,
                    tx_index: tx_index_u16,
                    sig_ordinal,
                });
            }
        }
        sig_ordinal_cursor += sc as u64;
        if is_null {
            out.null_hashes.push([0u8; 32]);
        }

        let msg_slice = tx.message_bytes;

        if !verify_all_ed25519 {
            if canonical_tower_sync {
                let stream_outcome = stream_and_hash_message(
                    &mut worker.hasher,
                    schema,
                    msg_slice,
                    registry,
                    blockhashes,
                    vote_dyn,
                    SignedMessageStreamMode::CanonicalTowerSync,
                    &mut worker.stream,
                    row.tx_index,
                    |tag, h| {
                        write_tx_hash(
                            out,
                            tag as usize,
                            h,
                            wants_96,
                            wants_32,
                            wants_index,
                            wants_full_index,
                            is_null,
                        );
                    },
                )?;
                match stream_outcome {
                    SignedMessageStreamOutcome::Emitted {
                        num_required_signatures,
                        is_v1,
                        ..
                    } => {
                        ensure!(
                            num_required_signatures == row.signature_count,
                            "signature count mismatch at slot {slot} tx {}",
                            row.tx_index
                        );
                        if is_v1 {
                            v1_transactions += 1;
                        }
                    }
                    _ => {
                        anyhow::bail!(
                            "unexpected non-Emitted outcome in CanonicalTowerSync mode at slot {slot} tx {}",
                            row.tx_index
                        );
                    }
                }
            } else if !worker.expect_tower_sync {
                let stream_outcome = stream_and_hash_message(
                    &mut worker.hasher,
                    schema,
                    msg_slice,
                    registry,
                    blockhashes,
                    vote_dyn,
                    SignedMessageStreamMode::FastUnambiguous,
                    &mut worker.stream,
                    row.tx_index,
                    |tag, h| {
                        write_tx_hash(
                            out,
                            tag as usize,
                            h,
                            wants_96,
                            wants_32,
                            wants_index,
                            wants_full_index,
                            is_null,
                        );
                    },
                )?;
                match stream_outcome {
                    SignedMessageStreamOutcome::Emitted { is_v1, .. } => {
                        if is_v1 {
                            v1_transactions += 1;
                        }
                    }
                    SignedMessageStreamOutcome::NeedsTowerSync => {
                        worker.expect_tower_sync = true;
                        ambiguous_tower_syncs += 1;
                        ensure_block_sigs_loaded(
                            sigs_file,
                            worker,
                            sig_offset,
                            sig_len_usize,
                            &mut block_sigs_loaded,
                        )?;
                        let predicted_historical = worker.prefer_historical;
                        let wire_start = worker.batch_wire_buf.len();
                        match stream_compact_v2_signed_message(
                            schema,
                            msg_slice,
                            registry,
                            blockhashes,
                            vote_dyn,
                            SignedMessageStreamMode::SingleTowerSync {
                                historical: predicted_historical,
                            },
                            false,
                            &mut worker.stream,
                            &mut worker.batch_wire_buf,
                        )? {
                            SignedMessageStreamOutcome::Emitted {
                                first_signer,
                                first_signer_registry_id,
                                num_required_signatures,
                                is_v1,
                                ..
                            } => {
                                ensure!(
                                    num_required_signatures == row.signature_count,
                                    "signature count mismatch at slot {slot} tx {}",
                                    row.tx_index
                                );
                                if is_v1 {
                                    v1_transactions += 1;
                                }
                                let wire_len = worker.batch_wire_buf.len() - wire_start;
                                let (raw_msg_start, group_sig_start) =
                                    record_group_pending_raw_and_sigs(
                                        &mut worker.group_raw_msg_buf,
                                        &mut worker.group_sig_buf,
                                        msg_slice,
                                        &worker.sig_buf[sig_cursor..sig_end],
                                    );
                                worker.hasher.push_message_bytes(
                                    row.tx_index,
                                    &worker.batch_wire_buf[wire_start..wire_start + wire_len],
                                    |tag, h| {
                                        write_tx_hash(
                                            out,
                                            tag as usize,
                                            h,
                                            wants_96,
                                            wants_32,
                                            wants_index,
                                            wants_full_index,
                                            is_null,
                                        );
                                    },
                                );
                                worker.pending.push(PendingSigCheck {
                                    group_block_idx,
                                    tx_idx: row.tx_index,
                                    raw_msg_start,
                                    raw_msg_len: msg_slice.len(),
                                    group_sig_start,
                                    sig_count: row.signature_count,
                                    sig_index: 0,
                                    group_sig_offset: group_sig_start,
                                    wire_start,
                                    wire_len,
                                    signer: first_signer,
                                    signer_reg_id: first_signer_registry_id,
                                    had_tower_sync: true,
                                    predicted_historical,
                                });
                            }
                            SignedMessageStreamOutcome::MultiTowerSync => {
                                worker.batch_wire_buf.truncate(wire_start);
                                let sigs_slice: Vec<[u8; 64]> = worker.sig_buf[sig_cursor..sig_end]
                                    .chunks_exact(64)
                                    .map(|c| c.try_into().unwrap())
                                    .collect();
                                let wire = slow_multi_candidate_verify(
                                    reader,
                                    msg_slice,
                                    registry,
                                    blockhashes,
                                    vote_dyn,
                                    &sigs_slice,
                                )?;
                                let hash = worker.hasher.hash_single(&wire);
                                write_tx_hash(
                                    out,
                                    tx_usize,
                                    hash,
                                    wants_96,
                                    wants_32,
                                    wants_index,
                                    wants_full_index,
                                    is_null,
                                );
                                multi_ed25519_verified += 1;
                            }
                            SignedMessageStreamOutcome::NeedsTowerSync => unreachable!(),
                        }
                    }
                    SignedMessageStreamOutcome::MultiTowerSync => unreachable!(),
                }
            } else {
                let predicted_historical = worker.prefer_historical;
                let wire_start = worker.batch_wire_buf.len();
                match stream_compact_v2_signed_message(
                    schema,
                    msg_slice,
                    registry,
                    blockhashes,
                    vote_dyn,
                    SignedMessageStreamMode::SingleTowerSync {
                        historical: predicted_historical,
                    },
                    false,
                    &mut worker.stream,
                    &mut worker.batch_wire_buf,
                )? {
                    SignedMessageStreamOutcome::Emitted {
                        first_signer,
                        first_signer_registry_id,
                        num_required_signatures,
                        had_tower_sync,
                        is_v1,
                    } => {
                        let wire_len = worker.batch_wire_buf.len() - wire_start;
                        if is_v1 {
                            v1_transactions += 1;
                        }
                        if had_tower_sync {
                            ensure!(
                                num_required_signatures == row.signature_count,
                                "signature count mismatch at slot {slot} tx {}",
                                row.tx_index
                            );
                            ambiguous_tower_syncs += 1;
                            ensure_block_sigs_loaded(
                                sigs_file,
                                worker,
                                sig_offset,
                                sig_len_usize,
                                &mut block_sigs_loaded,
                            )?;
                            let (raw_msg_start, group_sig_start) =
                                record_group_pending_raw_and_sigs(
                                    &mut worker.group_raw_msg_buf,
                                    &mut worker.group_sig_buf,
                                    msg_slice,
                                    &worker.sig_buf[sig_cursor..sig_end],
                                );
                            worker.hasher.push_message_bytes(
                                row.tx_index,
                                &worker.batch_wire_buf[wire_start..wire_start + wire_len],
                                |tag, h| {
                                    write_tx_hash(
                                        out,
                                        tag as usize,
                                        h,
                                        wants_96,
                                        wants_32,
                                        wants_index,
                                        wants_full_index,
                                        is_null,
                                    );
                                },
                            );
                            worker.pending.push(PendingSigCheck {
                                group_block_idx,
                                tx_idx: row.tx_index,
                                raw_msg_start,
                                raw_msg_len: msg_slice.len(),
                                group_sig_start,
                                sig_count: row.signature_count,
                                sig_index: 0,
                                group_sig_offset: group_sig_start,
                                wire_start,
                                wire_len,
                                signer: first_signer,
                                signer_reg_id: first_signer_registry_id,
                                had_tower_sync: true,
                                predicted_historical,
                            });
                        } else {
                            worker.hasher.push_message_bytes(
                                row.tx_index,
                                &worker.batch_wire_buf[wire_start..wire_start + wire_len],
                                |tag, h| {
                                    write_tx_hash(
                                        out,
                                        tag as usize,
                                        h,
                                        wants_96,
                                        wants_32,
                                        wants_index,
                                        wants_full_index,
                                        is_null,
                                    );
                                },
                            );
                            worker.batch_wire_buf.truncate(wire_start);
                        }
                    }
                    SignedMessageStreamOutcome::MultiTowerSync => {
                        eprintln!(
                            "MULTI_TOWER_SYNC_FALLBACK epoch={} slot={} tx_index={}",
                            slot / SLOTS_PER_EPOCH,
                            slot,
                            row.tx_index
                        );
                        worker.batch_wire_buf.truncate(wire_start);
                        ambiguous_tower_syncs += 1;
                        ensure_block_sigs_loaded(
                            sigs_file,
                            worker,
                            sig_offset,
                            sig_len_usize,
                            &mut block_sigs_loaded,
                        )?;
                        let sigs_slice: Vec<[u8; 64]> = worker.sig_buf[sig_cursor..sig_end]
                            .chunks_exact(64)
                            .map(|c| c.try_into().unwrap())
                            .collect();
                        let wire = slow_multi_candidate_verify(
                            reader,
                            msg_slice,
                            registry,
                            blockhashes,
                            vote_dyn,
                            &sigs_slice,
                        )?;
                        let hash = worker.hasher.hash_single(&wire);
                        write_tx_hash(
                            out,
                            tx_usize,
                            hash,
                            wants_96,
                            wants_32,
                            wants_index,
                            wants_full_index,
                            is_null,
                        );
                        multi_ed25519_verified += 1;
                    }
                    SignedMessageStreamOutcome::NeedsTowerSync => unreachable!(),
                }
            }
        } else {
            let predicted_historical = worker.prefer_historical;
            let wire_start = worker.batch_wire_buf.len();
            match stream_compact_v2_signed_message(
                schema,
                msg_slice,
                registry,
                blockhashes,
                vote_dyn,
                SignedMessageStreamMode::SingleTowerSync {
                    historical: predicted_historical,
                },
                true,
                &mut worker.stream,
                &mut worker.batch_wire_buf,
            )? {
                SignedMessageStreamOutcome::Emitted {
                    num_required_signatures,
                    had_tower_sync,
                    is_v1,
                    ..
                } => {
                    ensure!(
                        num_required_signatures == row.signature_count,
                        "signature count mismatch at slot {slot} tx {}",
                        row.tx_index
                    );
                    if had_tower_sync {
                        ambiguous_tower_syncs += 1;
                    }
                    if is_v1 {
                        v1_transactions += 1;
                    }
                    let wire_len = worker.batch_wire_buf.len() - wire_start;
                    let (raw_msg_start, group_sig_start) = record_group_pending_raw_and_sigs(
                        &mut worker.group_raw_msg_buf,
                        &mut worker.group_sig_buf,
                        msg_slice,
                        &worker.sig_buf[sig_cursor..sig_end],
                    );
                    worker.hasher.push_message_bytes(
                        row.tx_index,
                        &worker.batch_wire_buf[wire_start..wire_start + wire_len],
                        |tag, h| {
                            write_tx_hash(
                                out,
                                tag as usize,
                                h,
                                wants_96,
                                wants_32,
                                wants_index,
                                wants_full_index,
                                is_null,
                            );
                        },
                    );
                    let signers = worker.stream.captured_signers();
                    ensure!(signers.len() == sc, "captured signers count mismatch");
                    for (s_idx, &(signer, signer_reg_id)) in signers.iter().enumerate() {
                        worker.pending.push(PendingSigCheck {
                            group_block_idx,
                            tx_idx: row.tx_index,
                            raw_msg_start,
                            raw_msg_len: msg_slice.len(),
                            group_sig_start,
                            sig_count: row.signature_count,
                            sig_index: s_idx as u8,
                            group_sig_offset: group_sig_start + s_idx * 64,
                            wire_start,
                            wire_len,
                            signer,
                            signer_reg_id,
                            had_tower_sync,
                            predicted_historical,
                        });
                    }
                }
                SignedMessageStreamOutcome::MultiTowerSync => {
                    eprintln!(
                        "MULTI_TOWER_SYNC_FALLBACK epoch={} slot={} tx_index={}",
                        slot / SLOTS_PER_EPOCH,
                        slot,
                        row.tx_index
                    );
                    worker.batch_wire_buf.truncate(wire_start);
                    ambiguous_tower_syncs += 1;
                    let sigs_slice: Vec<[u8; 64]> = worker.sig_buf[sig_cursor..sig_end]
                        .chunks_exact(64)
                        .map(|c| c.try_into().unwrap())
                        .collect();
                    let wire = slow_multi_candidate_verify(
                        reader,
                        msg_slice,
                        registry,
                        blockhashes,
                        vote_dyn,
                        &sigs_slice,
                    )?;
                    let hash = worker.hasher.hash_single(&wire);
                    write_tx_hash(
                        out,
                        tx_usize,
                        hash,
                        wants_96,
                        wants_32,
                        wants_index,
                        wants_full_index,
                        is_null,
                    );
                    multi_ed25519_verified += sc as u64;
                }
                SignedMessageStreamOutcome::NeedsTowerSync => unreachable!(),
            }
        }

        sig_cursor = sig_end;
    }

    worker.hasher.flush(|tag, h| {
        write_tx_hash(
            out,
            tag as usize,
            h,
            wants_96,
            wants_32,
            wants_index,
            wants_full_index,
            is_null,
        );
    });

    ensure!(
        sig_cursor == sig_len_usize,
        "unused signature bytes at slot {slot}"
    );
    if !verify_all_ed25519 && ambiguous_tower_syncs == 0 {
        worker.expect_tower_sync = false;
    }

    let total_loop_ns = block_t0.elapsed().as_nanos() as u64;
    let parse_hash_ns = total_loop_ns.saturating_sub(worker.sig_io_ns);

    out.sig_len = if block_sigs_loaded {
        sig_len_usize as u64
    } else {
        0
    };
    out.ambiguous_tower_syncs = ambiguous_tower_syncs;
    out.historical_tower_syncs = 0;
    out.ed25519_batches_ok = 0;
    out.ed25519_batches_fallback = 0;
    out.ed25519_verified = multi_ed25519_verified;
    out.v1_transactions = v1_transactions;
    out.sig_io_ns = worker.sig_io_ns;
    out.parse_hash_ns = parse_hash_ns;
    out.ed25519_ns = 0;
    worker.group_block_idx = worker.group_block_idx.saturating_add(1);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn flush_group_blocks<S: RangeSource>(
    reader: &ArchiveReader<S>,
    worker: &mut WorkerScratch,
    group: &mut [BlockOutput],
    registry: &MmapPubkeyRegistry,
    blockhashes: &BlockhashResolver,
    vote_dyn: Option<&dyn VoteHashResolver>,
    ed25519_batch_size: usize,
    verify_all_ed25519: bool,
    wants_96: bool,
    wants_32: bool,
    wants_index: bool,
    wants_full_index: bool,
    is_null: bool,
) -> Result<()> {
    let total = worker.pending.len();
    if total > 0 {
        let t_ed = Instant::now();
        let z_mode = if verify_all_ed25519 {
            Ed25519BatchZMode::Strict128Bit
        } else {
            Ed25519BatchZMode::Fast64Bit
        };
        let batch_limit = ed25519_batch_size.max(1);
        let tail_absorb = batch_limit.saturating_mul(3);

        let mut ok_batches = 0u64;
        let mut fb_batches = 0u64;
        let mut verified_sigs = 0u64;
        let mut hist_ts_count = 0u64;
        let mut cursor = 0usize;

        while cursor < total {
            let remaining = total - cursor;
            let end = if remaining <= tail_absorb {
                total
            } else {
                cursor + batch_limit
            };
            let chunk_len = end - cursor;
            let wire_buf = &worker.batch_wire_buf;
            let sig_buf = &worker.group_sig_buf;

            if verify_ed25519_batch_with_mode(
                worker.pending[cursor..end].iter().map(|p| {
                    let sig: &[u8; 64] = sig_buf[p.group_sig_offset..p.group_sig_offset + 64]
                        .try_into()
                        .expect("checked 64B signature");
                    Ed25519BatchItem {
                        message: &wire_buf[p.wire_start..p.wire_start + p.wire_len],
                        signature: sig,
                        pubkey: &p.signer,
                        registry_id: p.signer_reg_id,
                    }
                }),
                &mut worker.point_cache,
                &mut worker.batch_scratch,
                z_mode,
            ) {
                if worker.prefer_historical {
                    for p in &worker.pending[cursor..end] {
                        if p.had_tower_sync && p.predicted_historical && p.sig_index == 0 {
                            let slot = group[usize::from(p.group_block_idx)].slot;
                            hist_ts_count += 1;
                            eprintln!(
                                "HISTORICAL_TOWER_SYNC epoch={} slot={} tx_index={}",
                                slot / SLOTS_PER_EPOCH,
                                slot,
                                p.tx_idx
                            );
                        }
                    }
                }
                ok_batches += 1;
                verified_sigs += chunk_len as u64;
                cursor = end;
                continue;
            }

            // Batch failed: fall back to strict per-item verification & alternate TowerSync form.
            let schema = reader.message_schema();
            let mut flipped_to_hist = 0usize;
            let mut flipped_to_canon = 0usize;
            let mut last_alt_tx: Option<(u16, u32, Vec<u8>)> = None;

            for idx in cursor..end {
                let p = &worker.pending[idx];
                let slot = group[usize::from(p.group_block_idx)].slot;
                let cur_wire = &worker.batch_wire_buf[p.wire_start..p.wire_start + p.wire_len];
                let sig: &[u8; 64] = worker.group_sig_buf
                    [p.group_sig_offset..p.group_sig_offset + 64]
                    .try_into()
                    .expect("checked 64B signature");
                if let Some((alt_blk, alt_tx_idx, alt_wire)) = &last_alt_tx
                    && *alt_blk == p.group_block_idx
                    && *alt_tx_idx == p.tx_idx
                    && p.sig_index > 0
                {
                    ensure!(
                        verify_ed25519_single_strict(&p.signer, sig, alt_wire),
                        "Ed25519 signature verification failed on alternate TowerSync at slot {slot} tx {} signer {}",
                        p.tx_idx,
                        p.sig_index
                    );
                    continue;
                }
                if verify_ed25519_single_strict(&p.signer, sig, cur_wire) {
                    if p.had_tower_sync && p.predicted_historical && p.sig_index == 0 {
                        hist_ts_count += 1;
                        eprintln!(
                            "HISTORICAL_TOWER_SYNC epoch={} slot={} tx_index={}",
                            slot / SLOTS_PER_EPOCH,
                            slot,
                            p.tx_idx
                        );
                    }
                    continue;
                }
                ensure!(
                    p.had_tower_sync && p.sig_index == 0,
                    "Ed25519 signature verification failed at slot {slot} tx {} signer {}",
                    p.tx_idx,
                    p.sig_index
                );
                let alt_hist = !p.predicted_historical;
                let msg_slice =
                    &worker.group_raw_msg_buf[p.raw_msg_start..p.raw_msg_start + p.raw_msg_len];
                worker.fallback_wire_buf.clear();
                let chosen_wire = match stream_compact_v2_signed_message(
                    schema,
                    msg_slice,
                    registry,
                    blockhashes,
                    vote_dyn,
                    SignedMessageStreamMode::SingleTowerSync {
                        historical: alt_hist,
                    },
                    false,
                    &mut worker.stream,
                    &mut worker.fallback_wire_buf,
                )? {
                    SignedMessageStreamOutcome::Emitted { .. }
                        if verify_ed25519_single_strict(
                            &p.signer,
                            sig,
                            &worker.fallback_wire_buf,
                        ) =>
                    {
                        if alt_hist {
                            hist_ts_count += 1;
                            flipped_to_hist += 1;
                            eprintln!(
                                "HISTORICAL_TOWER_SYNC epoch={} slot={} tx_index={}",
                                slot / SLOTS_PER_EPOCH,
                                slot,
                                p.tx_idx
                            );
                        } else {
                            flipped_to_canon += 1;
                        }
                        worker.fallback_wire_buf.clone()
                    }
                    _ => {
                        eprintln!(
                            "MULTI_TOWER_SYNC_FALLBACK epoch={} slot={} tx_index={}",
                            slot / SLOTS_PER_EPOCH,
                            slot,
                            p.tx_idx
                        );
                        let sigs_slice: Vec<[u8; 64]> = worker.group_sig_buf
                            [p.group_sig_start..p.group_sig_start + usize::from(p.sig_count) * 64]
                            .chunks_exact(64)
                            .map(|c| c.try_into().unwrap())
                            .collect();
                        slow_multi_candidate_verify(
                            reader,
                            msg_slice,
                            registry,
                            blockhashes,
                            vote_dyn,
                            &sigs_slice,
                        )?
                    }
                };
                let alt_hash = worker.hasher.hash_single(&chosen_wire);
                write_tx_hash(
                    &mut group[usize::from(p.group_block_idx)],
                    p.tx_idx as usize,
                    alt_hash,
                    wants_96,
                    wants_32,
                    wants_index,
                    wants_full_index,
                    is_null,
                );
                last_alt_tx = Some((p.group_block_idx, p.tx_idx, chosen_wire));
            }
            if flipped_to_hist > chunk_len / 2 {
                worker.prefer_historical = true;
            } else if flipped_to_canon > chunk_len / 2 {
                worker.prefer_historical = false;
            }
            fb_batches += 1;
            verified_sigs += chunk_len as u64;
            cursor = end;
        }

        if let Some(first) = group.first_mut() {
            first.ed25519_ns += t_ed.elapsed().as_nanos() as u64;
            first.ed25519_batches_ok += ok_batches;
            first.ed25519_batches_fallback += fb_batches;
            first.ed25519_verified += verified_sigs;
            first.historical_tower_syncs += hist_ts_count;
        }
    }

    if is_null {
        for out in group.iter_mut() {
            if let Some(mut h) = out.null_digest_prefix.take() {
                h.update(out.null_hashes.as_flattened());
                out.block_digest = *h.finalize().as_bytes();
            }
        }
    }

    worker.pending.clear();
    worker.batch_wire_buf.clear();
    worker.group_raw_msg_buf.clear();
    worker.group_sig_buf.clear();
    worker.group_block_idx = 0;
    Ok(())
}

#[cold]
fn slow_multi_candidate_verify<S: RangeSource>(
    reader: &ArchiveReader<S>,
    msg_slice: &[u8],
    registry: &MmapPubkeyRegistry,
    blockhashes: &BlockhashResolver,
    vote_dyn: Option<&dyn VoteHashResolver>,
    tx_sigs: &[[u8; 64]],
) -> Result<Vec<u8>> {
    let payload = reader.decode_message(msg_slice)?;
    let (header, account_keys, recent_blockhash, instructions, lookups, config) = match &payload {
        blockzilla_archive_v2::ArchiveV2HotMessagePayload::Legacy(m) => (
            m.header,
            &m.account_keys,
            &m.recent_blockhash,
            &m.instructions,
            None,
            None,
        ),
        blockzilla_archive_v2::ArchiveV2HotMessagePayload::V0(m) => (
            m.header,
            &m.account_keys,
            &m.recent_blockhash,
            &m.instructions,
            Some(&m.address_table_lookups),
            None,
        ),
        blockzilla_archive_v2::ArchiveV2HotMessagePayload::V1(m) => (
            m.header,
            &m.account_keys,
            &m.recent_blockhash,
            &m.instructions,
            None,
            Some(m.config),
        ),
    };

    let resolve_k = |k: &CompactPubkey| -> Result<[u8; 32]> {
        match k {
            CompactPubkey::Raw(v) => Ok(*v),
            CompactPubkey::Id(id) => registry
                .resolve_id(*id)
                .copied()
                .with_context(|| format!("registry id {id} out of range")),
        }
    };

    let static_keys: Vec<[u8; 32]> = account_keys.iter().map(resolve_k).collect::<Result<_>>()?;
    let blockhash = match recent_blockhash {
        OwnedCompactRecentBlockhash::Id(id) => blockhashes.resolve(*id)?,
        OwnedCompactRecentBlockhash::Nonce(h) => *h,
    };
    let lookup_storage = lookups
        .map(|ls| {
            ls.iter()
                .map(|l| {
                    Ok(ResolvedAddressTableLookup {
                        account_key: resolve_k(&l.account_key)?,
                        writable_indexes: &l.writable_indexes,
                        readonly_indexes: &l.readonly_indexes,
                    })
                })
                .collect::<Result<Vec<_>>>()
        })
        .transpose()?;
    let version = if let Some(cfg) = config {
        SignedMessageVersion::V1 {
            config: SignedTransactionConfig {
                priority_fee: cfg.priority_fee,
                compute_unit_limit: cfg.compute_unit_limit,
                loaded_accounts_data_size_limit: cfg.loaded_accounts_data_size_limit,
                heap_size: cfg.heap_size,
            },
        }
    } else if let Some(ls) = &lookup_storage {
        SignedMessageVersion::V0 {
            address_table_lookups: ls,
        }
    } else {
        SignedMessageVersion::Legacy
    };

    let mut ix_candidates = Vec::with_capacity(instructions.len());
    for ix in instructions {
        ix_candidates.push(reconstruct_instruction_data_candidates(&ix.data, vote_dyn)?);
    }
    let cand_refs: Vec<SignedInstructionCandidates<'_>> = instructions
        .iter()
        .zip(&ix_candidates)
        .map(|(ix, cands)| SignedInstructionCandidates {
            program_id_index: ix.program_id_index,
            accounts: &ix.accounts,
            data_candidates: cands,
        })
        .collect();
    let selected = select_signed_message_candidate_ed25519(
        &SignedMessageCandidates {
            version,
            header,
            static_account_keys: &static_keys,
            recent_blockhash: blockhash,
            instructions: &cand_refs,
        },
        MAX_SIGNED_MESSAGE_CANDIDATE_COMBINATIONS,
        tx_sigs,
    )?;
    Ok(selected.signed_message)
}

#[inline]
fn ensure_block_sigs_loaded(
    sigs_file: &File,
    worker: &mut WorkerScratch,
    sig_offset: u64,
    sig_len_usize: usize,
    loaded: &mut bool,
) -> Result<()> {
    if *loaded {
        return Ok(());
    }
    let t_io = Instant::now();
    if sig_len_usize > 0 {
        if worker.sig_buf.len() < sig_len_usize {
            worker.sig_buf.resize(sig_len_usize, 0);
        }
        read_exact_at(sigs_file, &mut worker.sig_buf[..sig_len_usize], sig_offset)?;
    }
    worker.sig_io_ns += t_io.elapsed().as_nanos() as u64;
    *loaded = true;
    Ok(())
}

fn accumulate_dontneed(file: &File, pending: &mut Option<(u64, u64)>, offset: u64, len: u64) {
    if len == 0 {
        return;
    }
    match pending {
        Some((p_off, p_len)) if *p_off + *p_len == offset => {
            *p_len += len;
            if *p_len >= DONTNEED_FLUSH_BYTES {
                advise_file_dontneed_range(file, *p_off, *p_len);
                *pending = None;
            }
        }
        Some((p_off, p_len)) => {
            advise_file_dontneed_range(file, *p_off, *p_len);
            *pending = Some((offset, len));
        }
        None => {
            *pending = Some((offset, len));
        }
    }
}

#[cfg(unix)]
fn read_exact_at(file: &File, bytes: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(bytes, offset)
}

#[cfg(not(unix))]
fn read_exact_at(_file: &File, _bytes: &mut [u8], _offset: u64) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "positioned reads require Unix FileExt",
    ))
}

#[cfg(unix)]
fn peak_rss_mib() -> f64 {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
    if rc != 0 {
        return 0.0;
    }
    let usage = unsafe { usage.assume_init() };
    #[cfg(target_os = "macos")]
    {
        usage.ru_maxrss as f64 / (1024.0 * 1024.0)
    }
    #[cfg(not(target_os = "macos"))]
    {
        usage.ru_maxrss as f64 / 1024.0
    }
}

#[cfg(not(unix))]
fn peak_rss_mib() -> f64 {
    0.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use tx_index::solana_message_hash;

    #[test]
    fn sha256_batcher_matches_sha256_message_hash_all_sizes() {
        let lens = [
            0usize, 1, 15, 43, 44, 63, 64, 65, 200, 236, 256, 512, 1024, 1500, 2047, 2048, 2049,
            2600,
        ];
        let max_len = *lens.iter().max().unwrap();
        let payload: Vec<u8> = (0..max_len)
            .map(|i| (i.wrapping_mul(131) ^ (i >> 2) ^ 0xa5) as u8)
            .collect();

        let expected: Vec<[u8; 32]> = lens
            .iter()
            .map(|&len| sha256_message_hash(&payload[..len]))
            .collect();

        let mut batcher = Sha256MessageBatcher::new();
        let mut got_staged = vec![[0u8; 32]; lens.len()];
        for (idx, &len) in lens.iter().enumerate() {
            let mut sink = batcher.begin_message();
            if len > 0 {
                sink.write_byte(payload[0]);
                sink.write_bytes(&payload[1..len]);
            }
            let (slen, ovf) = sink.finish();
            batcher.finish_staged_message(idx as u32, slen, ovf, |tag, h| {
                got_staged[tag as usize] = h;
            });
        }
        assert_eq!(got_staged, expected, "Sha256MessageBatcher staged mismatch");

        let mut got_push = vec![[0u8; 32]; lens.len()];
        for (idx, &len) in lens.iter().enumerate() {
            batcher.push_message_bytes(idx as u32, &payload[..len], |tag, h| {
                got_push[tag as usize] = h;
            });
        }
        assert_eq!(got_push, expected, "Sha256MessageBatcher push mismatch");
    }

    #[test]
    fn domain_blake3_batcher_matches_solana_message_hash_all_sizes() {
        let lens = [
            0usize, 1, 15, 43, 44, 63, 64, 65, 200, 235, 236, 237, 256, 491, 492, 493, 512, 1003,
            1004, 1005, 1024, 1025, 1500,
        ];
        let max_len = *lens.iter().max().unwrap();
        let payload: Vec<u8> = (0..max_len)
            .map(|i| (i.wrapping_mul(131) ^ (i >> 2) ^ 0xa5) as u8)
            .collect();

        let mut expected = Vec::with_capacity(lens.len());
        for &len in &lens {
            expected.push(solana_message_hash(&payload[..len]));
        }

        let mut batcher = DomainBlake3Batcher::new(SOLANA_MESSAGE_HASH_DOMAIN);
        let mut got_staged = vec![[0u8; 32]; lens.len()];
        for (idx, &len) in lens.iter().enumerate() {
            let mut sink = batcher.begin_message();
            sink.write_bytes(&payload[..len]);
            let (slen, ovf) = sink.finish();
            batcher.finish_staged_message(idx as u32, slen, ovf, |tag, h| {
                got_staged[tag as usize] = h;
            });
        }
        batcher.flush(|tag, h| {
            got_staged[tag as usize] = h;
        });
        assert_eq!(
            got_staged, expected,
            "begin_message + finish_staged_message mismatch"
        );

        let mut got_push = vec![[0u8; 32]; lens.len()];
        for (idx, &len) in lens.iter().enumerate() {
            batcher.push_message_bytes(idx as u32, &payload[..len], |tag, h| {
                got_push[tag as usize] = h;
            });
        }
        batcher.flush(|tag, h| {
            got_push[tag as usize] = h;
        });
        assert_eq!(got_push, expected, "push_message_bytes mismatch");
    }

    #[test]
    fn partition_row_segments_splits_around_oversized_blocks() {
        assert_eq!(partition_row_segments(&[], 0..0, 65_536), vec![]);
        assert_eq!(
            partition_row_segments(&[100, 65_536, 200], 0..3, 65_536),
            vec![RowSegment::Parallel(0..3)]
        );
        assert_eq!(
            partition_row_segments(&[1000, 68_112, 67_690, 68_230, 1000], 0..5, 65_536),
            vec![
                RowSegment::Parallel(0..1),
                RowSegment::OversizedSingle(1),
                RowSegment::OversizedSingle(2),
                RowSegment::OversizedSingle(3),
                RowSegment::Parallel(4..5),
            ]
        );
        assert_eq!(
            partition_row_segments(&[70_000, 500, 70_000], 0..3, 65_536),
            vec![
                RowSegment::OversizedSingle(0),
                RowSegment::Parallel(1..2),
                RowSegment::OversizedSingle(2),
            ]
        );
    }
}
