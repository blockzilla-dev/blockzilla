//! Read-only Archive V2 PoH and blockhash-chain verification.
//!
//! The verifier recomputes PoH entry hashes from the exact transaction
//! signature partition in the hot block rows. It does not verify Ed25519
//! signatures and it does not compute archive seal hashes.
//! Complete-source reports cover all admitted block rows. They do not assert
//! that the source has a published manifest or change its trust level.

use std::{
    fs::File,
    io::{BufReader, Read},
    ops::Range,
    os::unix::fs::FileExt,
    time::{Duration, Instant},
};

use crate::poh::{MAX_POH_NUM_HASHES_PER_ENTRY, SignatureMixinBuilder};
use crate::retained_poh::{
    DecodedPohFrame, PohWireProfile, decode_payload as decode_retained_poh_payload,
};
use blockzilla_archive_v2::{
    ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE, ARCHIVE_V2_POH_FILE, ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
    ARCHIVE_V2_SIGNATURES_FILE, ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN, ARCHIVE_V3_BLOCKS_FILE,
    ARCHIVE_V3_POH_HEADER_LEN, ARCHIVE_V3_POH_MAGIC, ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN,
    ArchiveV2HotBlockIndexRow, ArchiveV3PohHeader, WincodeArchiveV2PohRecord,
    archive_v3_blocks_shard_file_name, decode_merged_blockhash_registry_header_v3,
    decode_poh_v3_header, decode_prev_blockhash_tail_v3, is_merged_blockhash_registry_v3,
    is_prev_blockhash_tail_v3,
};
use blockzilla_compact::CompactPohEntry;
use rayon::prelude::*;
use serde::Serialize;
use sha2::{Digest, Sha256, block_api::compress256};
use thiserror::Error;

use crate::{
    ArchiveReader, BorrowedDecodedBlock, Error as ReaderError,
    MAX_ORDERED_PARALLEL_RETAINED_DECOMPRESSED_BYTES, OrderedParallelBlockConfig,
    OrderedParallelBlockStats, PinnedLocalRangeSource, RangeSource, SourceError,
};

const SIGNATURE_BYTES: usize = 64;
const HASH_BYTES: usize = 32;
const TAIL_RECORDS: usize = 300;
const TAIL_RECORD_BYTES: usize = 40;
const MAX_POH_FRAME_BYTES: usize = 64 << 20;
const POH_READER_BUFFER_BYTES: usize = 8 << 20;
const MAX_SIGNATURE_BYTES_PER_BLOCK: usize = 256 << 20;

/// Trusted protocol bounds supplied by the verifier operator.
///
/// Nonzero epochs do not embed genesis configuration, so these values must be
/// explicit. Epoch zero cross-checks them against its embedded genesis record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PohProtocolBounds {
    pub ticks_per_slot: u64,
    pub hashes_per_tick: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum PohSidecarSchema {
    Current,
    /// Current wire grammar whose stored signature counts are all the
    /// explicit legacy-unknown value zero. Exact counts are derived from hot
    /// transaction rows; a nonzero stored count is rejected.
    CurrentAllZeroDerived,
    LegacyNoSignatureCount,
}

impl PohProtocolBounds {
    fn hashes_per_slot(self) -> IntegrityResult<u64> {
        if self.ticks_per_slot == 0 || self.hashes_per_tick == 0 {
            return Err(ArchiveIntegrityError::Invalid(
                "PoH ticks-per-slot and hashes-per-tick must be positive".to_owned(),
            ));
        }
        self.ticks_per_slot
            .checked_mul(self.hashes_per_tick)
            .ok_or_else(|| {
                ArchiveIntegrityError::Invalid("PoH hashes-per-slot overflow".to_owned())
            })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveIntegrityConfig {
    pub epoch: u64,
    pub slots_per_epoch: u64,
    pub selected_blocks: usize,
    pub workers: usize,
    pub poh: PohProtocolBounds,
    pub poh_schema: PohSidecarSchema,
    pub max_hash_rounds_per_block: u64,
    pub max_total_hash_rounds: u64,
}

/// Bounds for the read-only, full-generation Archive V2 PoH preflight.
///
/// This pass decodes and binds every source frame, but it does not recompute
/// PoH entry hashes. Observed work counts are resource requirements for this
/// exact pinned generation; they are not protocol schedule claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveV2PohPreflightConfig {
    pub epoch: u64,
    pub slots_per_epoch: u64,
    pub workers: usize,
}

/// The exact source Wincode grammar admitted by a complete PoH preflight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ArchiveV2PohWireProfile {
    CurrentWincode055,
    LegacyNoSignatureCountWincode055,
}

/// Read-only structural attestation for one complete, pinned Archive V2 PoH
/// source. A successful report is safe to use only with the generation and
/// PoH digest recorded here.
#[derive(Debug, Clone, Serialize)]
pub struct ArchiveV2PohPreflightReport {
    pub complete_source: bool,
    pub cluster_id: String,
    pub generation_id: String,
    pub generation_digest: String,
    pub epoch: u64,
    pub slots_per_epoch: u64,
    pub source_total_blocks: usize,
    pub poh_file_bytes: u64,
    pub poh_sha256: String,
    pub frames_bound: u64,
    pub entries_bound: u64,
    pub transactions_bound: u64,
    pub signatures_derived: u64,
    pub blockhash_registry_records: u64,
    pub blockhash_registry_offset: u64,
    pub wire_profile: ArchiveV2PohWireProfile,
    pub poh_schema: PohSidecarSchema,
    pub current_exact_signature_evidence_entries: u64,
    pub current_all_zero_derived_evidence_entries: u64,
    pub max_num_hashes_per_entry: u64,
    pub max_entries_per_block: u64,
    pub max_effective_hash_rounds_per_block: u64,
    pub max_effective_hash_rounds_block_id: u32,
    pub max_effective_hash_rounds_slot: u64,
    pub total_effective_hash_rounds: u128,
    pub absolute_num_hashes_per_entry_guard: u64,
    pub reader: IntegrityReaderReport,
    pub elapsed_millis: u64,
    pub hash_recomputation: &'static str,
    #[serde(skip)]
    seal: [u8; HASH_BYTES],
}

/// One source PoH block from a second pass that is structurally bound to a
/// successful preflight. Entry hashes are source data and were not replayed.
#[derive(Debug, Clone, Copy)]
pub struct StructurallyAttestedArchiveV2PohBlock<'a> {
    pub sequence: usize,
    pub row: ArchiveV2HotBlockIndexRow,
    pub source_frame: &'a [u8],
    pub source_wire_profile: PohWireProfile,
    pub source_signature_profile: PohSidecarSchema,
    pub record: &'a WincodeArchiveV2PohRecord,
    pub transaction_signature_prefixes: &'a [u32],
    pub expected_final_hash: [u8; HASH_BYTES],
    pub effective_hash_rounds: u64,
}

/// Read-only observer for one complete structural PoH stream. Every `observe`
/// call is tentative and must not publish or commit results. Only `finish`
/// means that exact EOF, digest, counts, schema and source stability matched.
/// The observer must not retain borrowed slices after `observe` returns.
pub trait ArchiveV2PohStructuralObserver: Send {
    fn observe(&mut self, block: StructurallyAttestedArchiveV2PohBlock<'_>) -> IntegrityResult<()>;

    fn finish(&mut self) -> IntegrityResult<()> {
        Ok(())
    }
}

/// Result of a second structural pass bound to one preflight report.
#[derive(Debug, Clone, Serialize)]
pub struct ArchiveV2PohStructuralStreamReport {
    pub complete_source: bool,
    pub generation_digest: String,
    pub poh_sha256: String,
    pub poh_schema: PohSidecarSchema,
    pub frames_bound: u64,
    pub entries_bound: u64,
    pub transactions_bound: u64,
    pub signatures_derived: u64,
    pub blockhash_registry_records: u64,
    pub blockhash_registry_offset: u64,
    pub max_effective_hash_rounds_per_block: u64,
    pub max_effective_hash_rounds_block_id: u32,
    pub max_effective_hash_rounds_slot: u64,
    pub total_effective_hash_rounds: u128,
    pub reader: IntegrityReaderReport,
    pub elapsed_millis: u64,
    pub cryptographic_entry_recompute: &'static str,
    pub source_entry_hash_status: &'static str,
}

/// One block after the production Archive V2 integrity verifier has checked
/// its catalog identity, signature partition, every source PoH entry hash, and
/// final blockhash. All slices are valid only for the observer call.
#[derive(Debug, Clone, Copy)]
pub struct VerifiedArchiveV2PohBlock<'a> {
    pub sequence: usize,
    pub row: ArchiveV2HotBlockIndexRow,
    pub source_frame: &'a [u8],
    pub source_wire_profile: PohWireProfile,
    pub source_signature_profile: PohSidecarSchema,
    pub record: &'a WincodeArchiveV2PohRecord,
    pub transaction_signature_prefixes: &'a [u32],
    pub signature_bytes: &'a [u8],
    pub start_hash: [u8; HASH_BYTES],
    pub expected_final_hash: [u8; HASH_BYTES],
    pub max_effective_hashes: u64,
}

/// Read-only extension point for measurement tools. The verifier calls this
/// in catalog order inside its bounded PoH Rayon pool. An observer must not
/// retain borrowed slices after `observe` returns.
pub trait ArchiveV2PohObserver: Send {
    fn observe(&mut self, block: VerifiedArchiveV2PohBlock<'_>) -> IntegrityResult<()>;

    fn finish(&mut self) -> IntegrityResult<()> {
        Ok(())
    }
}

#[derive(Debug, Default)]
struct NoopPohObserver;

impl ArchiveV2PohObserver for NoopPohObserver {
    fn observe(&mut self, _block: VerifiedArchiveV2PohBlock<'_>) -> IntegrityResult<()> {
        Ok(())
    }
}

/// Bounds for the inexpensive Archive V2 blockhash-continuity pass.
///
/// This pass does not read the PoH or signature sidecars. For a nonzero epoch,
/// callers must supply the immediately preceding admitted epoch so the full
/// 300-row boundary can be checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveContinuityConfig {
    pub epoch: u64,
    pub slots_per_epoch: u64,
    pub selected_blocks: usize,
    pub workers: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArchiveContinuityReport {
    pub complete_source: bool,
    pub selected_blocks: usize,
    pub source_total_blocks: usize,
    pub blockhash_registry_records: u64,
    pub blockhash_registry_offset: u64,
    pub chain_blocks_verified: u64,
    pub predecessor_boundary_checked: bool,
    pub predecessor_tail_records_verified: u64,
    pub reader: IntegrityReaderReport,
    pub elapsed_millis: u64,
    pub blockhash_continuity: &'static str,
    pub block_decode_worker_threads: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArchiveIntegrityReport {
    pub complete_source: bool,
    pub selected_blocks: usize,
    pub source_total_blocks: usize,
    pub blockhash_registry_records: u64,
    pub blockhash_registry_offset: u64,
    pub chain_blocks_verified: u64,
    pub predecessor_tail_records_verified: u64,
    pub poh_blocks_verified: u64,
    pub poh_entries_verified: u64,
    pub poh_transactions_partitioned: u64,
    pub signature_bytes_hashed_for_poh: u64,
    pub poh_hash_rounds_recomputed: u128,
    pub legacy_poh_records: u64,
    pub reader: IntegrityReaderReport,
    pub elapsed_millis: u64,
    pub poh_entry_hashes: &'static str,
    pub blockhash_continuity: &'static str,
    pub tick_schedule_verification: &'static str,
    pub ed25519_signature_verification: &'static str,
    pub seal_content_hashing: &'static str,
    pub protocol_bounds: PohProtocolBounds,
    pub max_hash_rounds_per_block: u64,
    pub max_total_hash_rounds: u64,
    pub poh_schema: PohSidecarSchema,
    pub block_decode_worker_threads: usize,
    pub poh_recompute_worker_threads: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct IntegrityReaderReport {
    pub blocks: u64,
    pub batches: u64,
    pub compressed_bytes: u64,
    pub producer_read_millis: u64,
    pub decode_project_wall_millis: u64,
    pub worker_decode_sum_millis: u64,
    pub worker_projection_sum_millis: u64,
    pub producer_wait_millis: u64,
    pub max_blocks_per_batch: usize,
    pub max_compressed_batch_bytes: usize,
    pub max_declared_uncompressed_batch_bytes: u64,
    pub max_retained_decompressed_buffer_bytes: usize,
}

impl From<OrderedParallelBlockStats> for IntegrityReaderReport {
    fn from(value: OrderedParallelBlockStats) -> Self {
        Self {
            blocks: value.block_count,
            batches: value.batch_count,
            compressed_bytes: value.compressed_bytes,
            producer_read_millis: duration_millis(value.producer_read_wall_time),
            decode_project_wall_millis: duration_millis(value.coordinator_decode_project_wall_time),
            worker_decode_sum_millis: duration_millis(value.worker_decompress_decode_sum_time),
            worker_projection_sum_millis: duration_millis(value.worker_projection_sum_time),
            producer_wait_millis: duration_millis(value.producer_wait_for_free_buffer_time),
            max_blocks_per_batch: value.max_blocks_per_batch,
            max_compressed_batch_bytes: value.max_compressed_batch_bytes,
            max_declared_uncompressed_batch_bytes: value.max_declared_uncompressed_batch_bytes,
            max_retained_decompressed_buffer_bytes: value.max_retained_decompressed_buffer_bytes,
        }
    }
}

#[derive(Debug, Error)]
pub enum ArchiveIntegrityError {
    #[error("Archive V2 reader error: {0}")]
    Reader(#[from] ReaderError),
    #[error("Archive V2 source error: {0}")]
    Source(#[from] SourceError),
    #[error("Archive V2 integrity error: {0}")]
    Invalid(String),
    #[error("I/O error for {object}: {source}")]
    Io {
        object: std::borrow::Cow<'static, str>,
        #[source]
        source: std::io::Error,
    },
}

pub type IntegrityResult<T> = std::result::Result<T, ArchiveIntegrityError>;

#[derive(Debug)]
struct ProjectedIntegrityBlock {
    row: ArchiveV2HotBlockIndexRow,
    parent_slot: u64,
    blockhash_id: u32,
    previous_blockhash_id: u32,
    signature_prefixes: Vec<u32>,
    /// Populated for `BZSLOF3! v4` (`BZV3 v6`) Vote-Lane blocks whose signatures are split across
    /// `[main_sigs]` and trailing Frame `C` `[vote_sigs]` and already interleaved by the decode worker.
    interleaved_signatures: Option<Vec<u8>>,
}

#[derive(Debug, Default)]
struct IntegrityWorker {
    signature_prefixes: Vec<u32>,
}

#[derive(Debug, Clone, Copy)]
struct EntryJobRange {
    start_hash: [u8; HASH_BYTES],
    expected_hash: [u8; HASH_BYTES],
    num_hashes: u64,
    transaction_count: u32,
    signature_start: usize,
    signature_end: usize,
}

#[derive(Clone, Copy)]
struct EntryJob<'a> {
    start_hash: [u8; HASH_BYTES],
    num_hashes: u64,
    transaction_count: u32,
    signatures: &'a [u8],
}

#[derive(Debug, Default)]
struct OrderedIntegrityState {
    position: usize,
    previous_slot_and_id: Option<(u64, u32)>,
    blocks_verified: u64,
    entries_verified: u64,
    transactions_partitioned: u64,
    signature_bytes_hashed: u64,
    hash_rounds_recomputed: u128,
    legacy_poh_records: u64,
    signature_bytes: Vec<u8>,
    entry_jobs: Vec<EntryJobRange>,
}

#[derive(Debug, Default)]
struct OrderedContinuityState {
    position: usize,
    previous_slot_and_id: Option<(u64, u32)>,
    blocks_verified: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct PohPreflightFrameStats {
    entries: u64,
    transactions: u64,
    signatures: u64,
    max_num_hashes_per_entry: u64,
    max_entries_per_block: u64,
    effective_hash_rounds: u64,
    current_exact_possible: bool,
    current_all_zero_possible: bool,
    current_exact_evidence_entries: u64,
    current_all_zero_evidence_entries: u64,
}

#[derive(Debug)]
struct PohPreflightCandidate {
    possible: bool,
    first_failure: Option<String>,
    frames: u64,
    entries: u64,
    transactions: u64,
    signatures: u64,
    max_num_hashes_per_entry: u64,
    max_entries_per_block: u64,
    max_effective_hash_rounds_per_block: u64,
    max_effective_hash_rounds_block_id: u32,
    max_effective_hash_rounds_slot: u64,
    total_effective_hash_rounds: u128,
    current_exact_possible: bool,
    current_all_zero_possible: bool,
    current_exact_evidence_entries: u64,
    current_all_zero_evidence_entries: u64,
}

impl Default for PohPreflightCandidate {
    fn default() -> Self {
        Self {
            possible: true,
            first_failure: None,
            frames: 0,
            entries: 0,
            transactions: 0,
            signatures: 0,
            max_num_hashes_per_entry: 0,
            max_entries_per_block: 0,
            max_effective_hash_rounds_per_block: 0,
            max_effective_hash_rounds_block_id: 0,
            max_effective_hash_rounds_slot: 0,
            total_effective_hash_rounds: 0,
            current_exact_possible: true,
            current_all_zero_possible: true,
            current_exact_evidence_entries: 0,
            current_all_zero_evidence_entries: 0,
        }
    }
}

#[derive(Debug, Default)]
struct OrderedPohPreflightState {
    position: usize,
    previous_slot_and_id: Option<(u64, u32)>,
    current: PohPreflightCandidate,
    legacy: PohPreflightCandidate,
    current_only_frames: u64,
    legacy_only_frames: u64,
    dual_profile_frames: u64,
    neither_profile_frames: u64,
    poh_file_bytes: u64,
    poh_hasher: Sha256,
}

struct StrictFramedReader<R> {
    reader: R,
    frame: Vec<u8>,
}

fn open_poh_framed_reader(
    poh_file: File,
    epoch: u64,
    total_blocks: usize,
    require_v3: bool,
) -> IntegrityResult<(
    StrictFramedReader<BufReader<PositionedFileReader>>,
    Option<(ArchiveV3PohHeader, [u8; ARCHIVE_V3_POH_HEADER_LEN])>,
)> {
    let mut magic = [0u8; 8];
    let read_magic =
        poh_file
            .read_at(&mut magic, 0)
            .map_err(|source| ArchiveIntegrityError::Io {
                object: std::borrow::Cow::Borrowed(ARCHIVE_V2_POH_FILE),
                source,
            })?;
    if read_magic == 8 && magic == ARCHIVE_V3_POH_MAGIC {
        let mut hdr_bytes = [0u8; ARCHIVE_V3_POH_HEADER_LEN];
        let mut filled = 0usize;
        while filled < ARCHIVE_V3_POH_HEADER_LEN {
            let n = poh_file
                .read_at(&mut hdr_bytes[filled..], filled as u64)
                .map_err(|source| ArchiveIntegrityError::Io {
                    object: std::borrow::Cow::Borrowed(ARCHIVE_V2_POH_FILE),
                    source,
                })?;
            if n == 0 {
                return Err(ArchiveIntegrityError::Invalid(
                    "poh.wincode BZPOH001 header is truncated".to_owned(),
                ));
            }
            filled += n;
        }
        let header = decode_poh_v3_header(&hdr_bytes)
            .map_err(|e| ArchiveIntegrityError::Invalid(format!("invalid BZPOH001 header: {e}")))?;
        if header.epoch != epoch || header.block_count != total_blocks as u64 {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "BZPOH001 header epoch/blocks ({}, {}) differ from archive ({epoch}, {total_blocks})",
                header.epoch, header.block_count
            )));
        }
        let mut positioned = PositionedFileReader::new(poh_file);
        positioned.position = ARCHIVE_V3_POH_HEADER_LEN as u64;
        return Ok((
            StrictFramedReader::new(BufReader::with_capacity(
                POH_READER_BUFFER_BYTES,
                positioned,
            )),
            Some((header, hdr_bytes)),
        ));
    }
    if require_v3 {
        return Err(ArchiveIntegrityError::Invalid(
            "Canonical V3 requires self-describing BZPOH001 poh.wincode".to_owned(),
        ));
    }
    Ok((
        StrictFramedReader::new(BufReader::with_capacity(
            POH_READER_BUFFER_BYTES,
            PositionedFileReader::new(poh_file),
        )),
        None,
    ))
}

struct PositionedFileReader {
    file: File,
    position: u64,
}

impl PositionedFileReader {
    const fn new(file: File) -> Self {
        Self { file, position: 0 }
    }
}

impl Read for PositionedFileReader {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        let read = self.file.read_at(bytes, self.position)?;
        self.position = self.position.checked_add(read as u64).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "PoH positional read offset overflow",
            )
        })?;
        Ok(read)
    }
}

#[derive(Debug, Clone, Copy)]
struct StrictPohFrame<'a> {
    exact: &'a [u8],
    payload: &'a [u8],
}

impl<R: Read> StrictFramedReader<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            frame: Vec::new(),
        }
    }

    fn read_exact_frame(&mut self, frame: usize) -> IntegrityResult<Option<StrictPohFrame<'_>>> {
        self.frame.clear();
        let mut value = 0u32;
        let mut prefix_length = 0usize;
        for shift in [0u32, 7, 14, 21, 28] {
            let mut byte = [0u8; 1];
            let read = self
                .reader
                .read(&mut byte)
                .map_err(|source| ArchiveIntegrityError::Io {
                    object: std::borrow::Cow::Borrowed(ARCHIVE_V2_POH_FILE),
                    source,
                })?;
            if read == 0 {
                if prefix_length == 0 {
                    return Ok(None);
                }
                return Err(ArchiveIntegrityError::Invalid(format!(
                    "PoH frame {frame} has a truncated length prefix"
                )));
            }
            prefix_length += 1;
            self.frame.push(byte[0]);
            let payload = u32::from(byte[0] & 0x7f);
            if shift == 28 && payload > 0x0f {
                return Err(ArchiveIntegrityError::Invalid(format!(
                    "PoH frame {frame} length overflows u32"
                )));
            }
            value |= payload << shift;
            if byte[0] & 0x80 == 0 {
                if prefix_length > 1 && payload == 0 {
                    return Err(ArchiveIntegrityError::Invalid(format!(
                        "PoH frame {frame} has a non-canonical length prefix"
                    )));
                }
                let length = value as usize;
                if length > MAX_POH_FRAME_BYTES {
                    return Err(ArchiveIntegrityError::Invalid(format!(
                        "PoH frame {frame} declares {length} bytes, above the {MAX_POH_FRAME_BYTES}-byte limit"
                    )));
                }
                self.frame.resize(prefix_length + length, 0);
                self.reader
                    .read_exact(&mut self.frame[prefix_length..])
                    .map_err(|source| ArchiveIntegrityError::Io {
                        object: std::borrow::Cow::Borrowed(ARCHIVE_V2_POH_FILE),
                        source,
                    })?;
                return Ok(Some(StrictPohFrame {
                    exact: &self.frame,
                    payload: &self.frame[prefix_length..],
                }));
            }
        }
        Err(ArchiveIntegrityError::Invalid(format!(
            "PoH frame {frame} length prefix is too long"
        )))
    }

    fn read_payload(&mut self, frame: usize) -> IntegrityResult<Option<&[u8]>> {
        Ok(self
            .read_exact_frame(frame)?
            .map(|exact_frame| exact_frame.payload))
    }
}

/// Scan and structurally attest the complete pinned Archive V2 PoH source.
///
/// The scan tries both historical Wincode grammars for every frame and admits
/// exactly one generation-wide grammar and signature-count interpretation. It
/// performs no PoH hash rounds and reads no transaction signature bytes.
pub fn preflight_archive_v2_poh(
    reader: &ArchiveReader<PinnedLocalRangeSource>,
    config: ArchiveV2PohPreflightConfig,
) -> IntegrityResult<ArchiveV2PohPreflightReport> {
    let started = Instant::now();
    let total_blocks = reader.index().rows.len();
    validate_common_config(
        reader,
        config.epoch,
        config.slots_per_epoch,
        total_blocks,
        config.workers,
    )?;

    let poh_file_bytes = reader
        .source()
        .size(ARCHIVE_V2_POH_FILE)?
        .ok_or_else(|| ArchiveIntegrityError::Invalid("poh.wincode is missing".to_owned()))?;
    if poh_file_bytes == 0 {
        return Err(ArchiveIntegrityError::Invalid(
            "poh.wincode is empty".to_owned(),
        ));
    }
    let (blockhashes, registry_records, registry_offset) =
        read_blockhash_registry(reader, config.epoch)?;
    if config.epoch == 0 {
        validate_predecessor_boundary(
            reader,
            None,
            config.epoch,
            config.slots_per_epoch,
            &blockhashes,
            registry_offset,
        )?;
    }
    let poh_file = required_pinned_file(reader.source(), ARCHIVE_V2_POH_FILE)?;
    let (mut poh_reader, poh_v3_header) = open_poh_framed_reader(
        poh_file,
        config.epoch,
        total_blocks,
        reader.is_canonical_v3(),
    )?;
    let mut state = OrderedPohPreflightState::default();
    if let Some((_, hdr_bytes)) = poh_v3_header {
        state.poh_file_bytes = hdr_bytes.len() as u64;
        state.poh_hasher.update(hdr_bytes);
        state.legacy.possible = false;
    }

    let reader_stats = reader.process_borrowed_blocks_parallel_ordered(
        Range {
            start: 0,
            end: total_blocks,
        },
        ordered_integrity_block_config(config.workers),
        |_| Ok(IntegrityWorker::default()),
        |worker, _sequence, block| project_integrity_block(worker, block),
        |sequence, block| {
            validate_chain_block(
                sequence,
                &block,
                registry_offset,
                config.epoch,
                None,
                state.position,
                state.previous_slot_and_id,
            )?;
            let source_frame = poh_reader.read_exact_frame(sequence)?.ok_or_else(|| {
                ArchiveIntegrityError::Invalid(format!(
                    "poh.wincode ended before block {sequence} slot {}",
                    block.row.slot
                ))
            })?;
            state.poh_file_bytes = state
                .poh_file_bytes
                .checked_add(source_frame.exact.len() as u64)
                .ok_or_else(|| {
                    ArchiveIntegrityError::Invalid("PoH source byte count overflow".to_owned())
                })?;
            state.poh_hasher.update(source_frame.exact);
            let expected_final_hash = blockhash_at(&blockhashes, sequence, registry_offset)?;

            let current = inspect_poh_preflight_payload(
                sequence,
                &block,
                source_frame.payload,
                expected_final_hash,
                PohSidecarSchema::Current,
            );
            if poh_v3_header.is_some() {
                match &current {
                    Ok(_) => {
                        state.current_only_frames = checked_increment(
                            state.current_only_frames,
                            "current-only PoH frame count",
                        )?;
                    }
                    Err(_) => {
                        state.neither_profile_frames = checked_increment(
                            state.neither_profile_frames,
                            "invalid PoH frame count",
                        )?;
                    }
                }
                state.current.observe(sequence, block.row, current)?;
            } else {
                let legacy = inspect_poh_preflight_payload(
                    sequence,
                    &block,
                    source_frame.payload,
                    expected_final_hash,
                    PohSidecarSchema::LegacyNoSignatureCount,
                );
                let current_ok = current.is_ok();
                let legacy_ok = legacy.is_ok();
                match (current_ok, legacy_ok) {
                    (true, false) => {
                        state.current_only_frames = checked_increment(
                            state.current_only_frames,
                            "current-only PoH frame count",
                        )?;
                    }
                    (false, true) => {
                        state.legacy_only_frames = checked_increment(
                            state.legacy_only_frames,
                            "legacy-only PoH frame count",
                        )?;
                    }
                    (true, true) => {
                        state.dual_profile_frames = checked_increment(
                            state.dual_profile_frames,
                            "dual-profile PoH frame count",
                        )?;
                    }
                    (false, false) => {
                        state.neither_profile_frames = checked_increment(
                            state.neither_profile_frames,
                            "invalid PoH frame count",
                        )?;
                    }
                }
                state.current.observe(sequence, block.row, current)?;
                state.legacy.observe(sequence, block.row, legacy)?;
            }
            state.previous_slot_and_id = Some((block.row.slot, block.blockhash_id));
            state.position += 1;
            Ok(())
        },
    )?;

    if state.position != total_blocks || reader_stats.block_count != total_blocks as u64 {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "PoH preflight completed {} ordered blocks and reader completed {}, expected {total_blocks}",
            state.position, reader_stats.block_count
        )));
    }
    if poh_reader.read_exact_frame(total_blocks)?.is_some() {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "poh.wincode has a trailing frame after {total_blocks} indexed blocks"
        )));
    }
    if state.poh_file_bytes != poh_file_bytes {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "PoH preflight consumed {} bytes, but poh.wincode has {poh_file_bytes} bytes",
            state.poh_file_bytes
        )));
    }

    let (wire_profile, poh_schema, selected) = if let Some((hdr, _)) = poh_v3_header {
        if !state.current.possible || !state.current.current_exact_possible {
            let failure = state
                .current
                .first_failure
                .as_deref()
                .unwrap_or("BZPOH001 frames do not have exact current signature counts");
            return Err(ArchiveIntegrityError::Invalid(failure.to_owned()));
        }
        if state.current.entries != hdr.entry_count {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "BZPOH001 header declares {} entries, decoded {}",
                hdr.entry_count, state.current.entries
            )));
        }
        (
            ArchiveV2PohWireProfile::CurrentWincode055,
            PohSidecarSchema::Current,
            &state.current,
        )
    } else {
        select_poh_preflight_candidate(&state)?
    };
    if selected.frames != total_blocks as u64 {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "selected PoH profile bound {} frames, expected {total_blocks}",
            selected.frames
        )));
    }
    if selected.total_effective_hash_rounds == 0 {
        return Err(ArchiveIntegrityError::Invalid(
            "PoH generation has no effective hash-round evidence".to_owned(),
        ));
    }
    let poh_digest: [u8; HASH_BYTES] = state.poh_hasher.clone().finalize().into();
    reader.source().verify_unchanged()?;
    let binding = reader.binding();
    let mut report = ArchiveV2PohPreflightReport {
        complete_source: true,
        cluster_id: reader.cluster_id().to_owned(),
        generation_id: reader.generation_label().to_owned(),
        generation_digest: hex32(&binding.generation_digest),
        epoch: config.epoch,
        slots_per_epoch: config.slots_per_epoch,
        source_total_blocks: total_blocks,
        poh_file_bytes,
        poh_sha256: hex32(&poh_digest),
        frames_bound: selected.frames,
        entries_bound: selected.entries,
        transactions_bound: selected.transactions,
        signatures_derived: selected.signatures,
        blockhash_registry_records: registry_records,
        blockhash_registry_offset: registry_offset,
        wire_profile,
        poh_schema,
        current_exact_signature_evidence_entries: selected.current_exact_evidence_entries,
        current_all_zero_derived_evidence_entries: selected.current_all_zero_evidence_entries,
        max_num_hashes_per_entry: selected.max_num_hashes_per_entry,
        max_entries_per_block: selected.max_entries_per_block,
        max_effective_hash_rounds_per_block: selected.max_effective_hash_rounds_per_block,
        max_effective_hash_rounds_block_id: selected.max_effective_hash_rounds_block_id,
        max_effective_hash_rounds_slot: selected.max_effective_hash_rounds_slot,
        total_effective_hash_rounds: selected.total_effective_hash_rounds,
        absolute_num_hashes_per_entry_guard: MAX_POH_NUM_HASHES_PER_ENTRY,
        reader: reader_stats.into(),
        elapsed_millis: duration_millis(started.elapsed()),
        hash_recomputation: "not-run",
        seal: [0; HASH_BYTES],
    };
    report.seal = compute_poh_preflight_report_seal(&report)?;
    Ok(report)
}

/// Stream the same complete PoH generation again after a successful
/// preflight, without replaying any entry hash.
///
/// The second pass rejects any source, schema, registry, identity, count, work
/// or digest difference from `preflight` before it finishes the observer.
pub fn stream_preflighted_archive_v2_poh<O: ArchiveV2PohStructuralObserver>(
    reader: &ArchiveReader<PinnedLocalRangeSource>,
    preflight: &ArchiveV2PohPreflightReport,
    workers: usize,
    observer: &mut O,
) -> IntegrityResult<ArchiveV2PohStructuralStreamReport> {
    let started = Instant::now();
    validate_preflight_stream_binding(reader, preflight, workers)?;
    reader.source().verify_unchanged()?;
    let total_blocks = reader.index().rows.len();
    let (blockhashes, registry_records, registry_offset) =
        read_blockhash_registry(reader, preflight.epoch)?;
    if registry_records != preflight.blockhash_registry_records
        || registry_offset != preflight.blockhash_registry_offset
    {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "second-pass blockhash registry shape ({registry_records}, {registry_offset}) differs from preflight ({}, {})",
            preflight.blockhash_registry_records, preflight.blockhash_registry_offset
        )));
    }
    if preflight.epoch == 0 {
        validate_predecessor_boundary(
            reader,
            None,
            preflight.epoch,
            preflight.slots_per_epoch,
            &blockhashes,
            registry_offset,
        )?;
    }

    let poh_file = required_pinned_file(reader.source(), ARCHIVE_V2_POH_FILE)?;
    let (mut poh_reader, poh_v3_header) = open_poh_framed_reader(
        poh_file,
        preflight.epoch,
        total_blocks,
        reader.is_canonical_v3(),
    )?;
    let mut position = 0usize;
    let mut previous_slot_and_id = None;
    let mut totals = PohPreflightCandidate::default();
    let mut poh_file_bytes = 0u64;
    let mut poh_hasher = Sha256::new();
    if let Some((_, hdr_bytes)) = poh_v3_header {
        poh_file_bytes = hdr_bytes.len() as u64;
        poh_hasher.update(hdr_bytes);
    }
    let wire_profile = poh_wire_profile_for_schema(preflight.poh_schema);

    let reader_stats = reader.process_borrowed_blocks_parallel_ordered(
        Range {
            start: 0,
            end: total_blocks,
        },
        ordered_integrity_block_config(workers),
        |_| Ok(IntegrityWorker::default()),
        |worker, _sequence, block| project_integrity_block(worker, block),
        |sequence, block| {
            validate_chain_block(
                sequence,
                &block,
                registry_offset,
                preflight.epoch,
                None,
                position,
                previous_slot_and_id,
            )?;
            let source_frame = poh_reader.read_exact_frame(sequence)?.ok_or_else(|| {
                ArchiveIntegrityError::Invalid(format!(
                    "second-pass poh.wincode ended before block {sequence} slot {}",
                    block.row.slot
                ))
            })?;
            poh_file_bytes = poh_file_bytes
                .checked_add(source_frame.exact.len() as u64)
                .ok_or_else(|| {
                    ArchiveIntegrityError::Invalid(
                        "second-pass PoH source byte count overflow".to_owned(),
                    )
                })?;
            poh_hasher.update(source_frame.exact);
            let expected_final_hash = blockhash_at(&blockhashes, sequence, registry_offset)?;
            let record = decode_poh_payload_exact(source_frame.payload, preflight.poh_schema)
                .map_err(|error| {
                    ArchiveIntegrityError::Invalid(format!(
                        "second-pass decode PoH block {sequence} slot {}: {error}",
                        block.row.slot
                    ))
                })?;
            let stats = inspect_poh_preflight_record(
                sequence,
                &block,
                &record,
                expected_final_hash,
                preflight.poh_schema,
            )?;
            match preflight.poh_schema {
                PohSidecarSchema::Current if !stats.current_exact_possible => {
                    return Err(ArchiveIntegrityError::Invalid(format!(
                        "second-pass PoH block {sequence} no longer has exact current signature counts"
                    )));
                }
                PohSidecarSchema::CurrentAllZeroDerived
                    if !stats.current_all_zero_possible =>
                {
                    return Err(ArchiveIntegrityError::Invalid(format!(
                        "second-pass PoH block {sequence} no longer has all-zero stored signature counts"
                    )));
                }
                _ => {}
            }
            totals.observe_stats(sequence, block.row, stats)?;
            observer.observe(StructurallyAttestedArchiveV2PohBlock {
                sequence,
                row: block.row,
                source_frame: source_frame.exact,
                source_wire_profile: wire_profile,
                source_signature_profile: preflight.poh_schema,
                record: &record,
                transaction_signature_prefixes: &block.signature_prefixes,
                expected_final_hash,
                effective_hash_rounds: stats.effective_hash_rounds,
            })?;
            previous_slot_and_id = Some((block.row.slot, block.blockhash_id));
            position += 1;
            Ok(())
        },
    )?;

    if position != total_blocks || reader_stats.block_count != total_blocks as u64 {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "second PoH pass completed {position} ordered blocks and reader completed {}, expected {total_blocks}",
            reader_stats.block_count
        )));
    }
    if poh_reader.read_exact_frame(total_blocks)?.is_some() {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "second-pass poh.wincode has a trailing frame after {total_blocks} indexed blocks"
        )));
    }
    let poh_digest: [u8; HASH_BYTES] = poh_hasher.finalize().into();
    let poh_sha256 = hex32(&poh_digest);
    validate_preflight_stream_totals(preflight, &totals, poh_file_bytes, &poh_sha256)?;
    reader.source().verify_unchanged()?;
    observer.finish()?;
    reader.source().verify_unchanged()?;

    Ok(ArchiveV2PohStructuralStreamReport {
        complete_source: true,
        generation_digest: preflight.generation_digest.clone(),
        poh_sha256,
        poh_schema: preflight.poh_schema,
        frames_bound: totals.frames,
        entries_bound: totals.entries,
        transactions_bound: totals.transactions,
        signatures_derived: totals.signatures,
        blockhash_registry_records: registry_records,
        blockhash_registry_offset: registry_offset,
        max_effective_hash_rounds_per_block: totals.max_effective_hash_rounds_per_block,
        max_effective_hash_rounds_block_id: totals.max_effective_hash_rounds_block_id,
        max_effective_hash_rounds_slot: totals.max_effective_hash_rounds_slot,
        total_effective_hash_rounds: totals.total_effective_hash_rounds,
        reader: reader_stats.into(),
        elapsed_millis: duration_millis(started.elapsed()),
        cryptographic_entry_recompute: "not-run",
        source_entry_hash_status: "structurally-bound-source-values-not-cryptographically-replayed",
    })
}

fn validate_preflight_stream_binding(
    reader: &ArchiveReader<PinnedLocalRangeSource>,
    preflight: &ArchiveV2PohPreflightReport,
    workers: usize,
) -> IntegrityResult<()> {
    if compute_poh_preflight_report_seal(preflight)? != preflight.seal {
        return Err(ArchiveIntegrityError::Invalid(
            "PoH preflight report fields differ from its private SDK seal".to_owned(),
        ));
    }
    validate_common_config(
        reader,
        preflight.epoch,
        preflight.slots_per_epoch,
        reader.index().rows.len(),
        workers,
    )?;
    let binding = reader.binding();
    let expected_wire = match preflight.poh_schema {
        PohSidecarSchema::Current | PohSidecarSchema::CurrentAllZeroDerived => {
            ArchiveV2PohWireProfile::CurrentWincode055
        }
        PohSidecarSchema::LegacyNoSignatureCount => {
            ArchiveV2PohWireProfile::LegacyNoSignatureCountWincode055
        }
    };
    let current_poh_bytes = reader
        .source()
        .size(ARCHIVE_V2_POH_FILE)?
        .ok_or_else(|| ArchiveIntegrityError::Invalid("poh.wincode is missing".to_owned()))?;
    if !preflight.complete_source
        || preflight.cluster_id != reader.cluster_id()
        || preflight.generation_id != reader.generation_label()
        || preflight.generation_digest != hex32(&binding.generation_digest)
        || preflight.source_total_blocks != reader.index().rows.len()
        || preflight.frames_bound != reader.index().rows.len() as u64
        || preflight.poh_file_bytes != current_poh_bytes
        || preflight.wire_profile != expected_wire
        || preflight.absolute_num_hashes_per_entry_guard != MAX_POH_NUM_HASHES_PER_ENTRY
        || preflight.hash_recomputation != "not-run"
        || preflight.max_effective_hash_rounds_per_block == 0
        || preflight.total_effective_hash_rounds == 0
    {
        return Err(ArchiveIntegrityError::Invalid(
            "PoH preflight report does not bind the current pinned generation and structural policy"
                .to_owned(),
        ));
    }
    Ok(())
}

fn compute_poh_preflight_report_seal(
    report: &ArchiveV2PohPreflightReport,
) -> IntegrityResult<[u8; HASH_BYTES]> {
    let encoded = serde_json::to_vec(report).map_err(|error| {
        ArchiveIntegrityError::Invalid(format!(
            "serialize PoH preflight report for private seal: {error}"
        ))
    })?;
    let mut hasher = Sha256::new();
    hasher.update(b"blockzilla/archive-v2-poh-preflight-report-seal\0");
    hasher.update((encoded.len() as u64).to_le_bytes());
    hasher.update(encoded);
    Ok(hasher.finalize().into())
}

fn validate_preflight_stream_totals(
    preflight: &ArchiveV2PohPreflightReport,
    totals: &PohPreflightCandidate,
    poh_file_bytes: u64,
    poh_sha256: &str,
) -> IntegrityResult<()> {
    if totals.frames != preflight.frames_bound
        || totals.entries != preflight.entries_bound
        || totals.transactions != preflight.transactions_bound
        || totals.signatures != preflight.signatures_derived
        || totals.max_num_hashes_per_entry != preflight.max_num_hashes_per_entry
        || totals.max_entries_per_block != preflight.max_entries_per_block
        || totals.max_effective_hash_rounds_per_block
            != preflight.max_effective_hash_rounds_per_block
        || totals.max_effective_hash_rounds_block_id != preflight.max_effective_hash_rounds_block_id
        || totals.max_effective_hash_rounds_slot != preflight.max_effective_hash_rounds_slot
        || totals.total_effective_hash_rounds != preflight.total_effective_hash_rounds
        || totals.current_exact_evidence_entries
            != preflight.current_exact_signature_evidence_entries
        || totals.current_all_zero_evidence_entries
            != preflight.current_all_zero_derived_evidence_entries
        || poh_file_bytes != preflight.poh_file_bytes
        || poh_sha256 != preflight.poh_sha256
    {
        return Err(ArchiveIntegrityError::Invalid(
            "second PoH pass identity, digest, count, schema, or work totals differ from preflight"
                .to_owned(),
        ));
    }
    Ok(())
}

const fn poh_wire_profile_for_schema(schema: PohSidecarSchema) -> PohWireProfile {
    match schema {
        PohSidecarSchema::Current | PohSidecarSchema::CurrentAllZeroDerived => {
            PohWireProfile::ArchiveV2CurrentWincode055
        }
        PohSidecarSchema::LegacyNoSignatureCount => {
            PohWireProfile::ArchiveV2LegacyNoSignatureCountWincode055
        }
    }
}

fn select_poh_preflight_candidate(
    state: &OrderedPohPreflightState,
) -> IntegrityResult<(
    ArchiveV2PohWireProfile,
    PohSidecarSchema,
    &PohPreflightCandidate,
)> {
    match (state.current.possible, state.legacy.possible) {
        (true, true) => {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "PoH full-generation wire grammar is ambiguous: current and legacy both bind every frame; dual-profile frames={}",
                state.dual_profile_frames
            )));
        }
        (false, false) => {
            let category = if state.current_only_frames > 0 && state.legacy_only_frames > 0 {
                "mixed"
            } else {
                "invalid"
            };
            let current_failure = state
                .current
                .first_failure
                .as_deref()
                .unwrap_or("current grammar does not cover the full generation");
            let legacy_failure = state
                .legacy
                .first_failure
                .as_deref()
                .unwrap_or("legacy grammar does not cover the full generation");
            return Err(ArchiveIntegrityError::Invalid(format!(
                "PoH full-generation wire grammar is {category}: current={current_failure}; legacy={legacy_failure}; current-only frames={}, legacy-only frames={}, dual frames={}, invalid frames={}",
                state.current_only_frames,
                state.legacy_only_frames,
                state.dual_profile_frames,
                state.neither_profile_frames
            )));
        }
        (false, true) => {
            return Ok((
                ArchiveV2PohWireProfile::LegacyNoSignatureCountWincode055,
                PohSidecarSchema::LegacyNoSignatureCount,
                &state.legacy,
            ));
        }
        (true, false) => {}
    }

    match (
        state.current.current_exact_possible,
        state.current.current_all_zero_possible,
    ) {
        (true, true) => Err(ArchiveIntegrityError::Invalid(
            "PoH current wire grammar has no signature-count evidence: every stored and derived entry count is zero"
                .to_owned(),
        )),
        (true, false) => Ok((
            ArchiveV2PohWireProfile::CurrentWincode055,
            PohSidecarSchema::Current,
            &state.current,
        )),
        (false, true) => Ok((
            ArchiveV2PohWireProfile::CurrentWincode055,
            PohSidecarSchema::CurrentAllZeroDerived,
            &state.current,
        )),
        (false, false) => {
            let current_failure = state
                .current
                .first_failure
                .as_deref()
                .unwrap_or("current grammar binds every frame");
            Err(ArchiveIntegrityError::Invalid(format!(
                "PoH current wire grammar has mixed or invalid signature-count semantics: {current_failure}; exact evidence entries={}, all-zero-derived evidence entries={}",
                state.current.current_exact_evidence_entries,
                state.current.current_all_zero_evidence_entries
            )))
        }
    }
}

impl PohPreflightCandidate {
    fn observe(
        &mut self,
        sequence: usize,
        row: ArchiveV2HotBlockIndexRow,
        result: IntegrityResult<PohPreflightFrameStats>,
    ) -> IntegrityResult<()> {
        let stats = match result {
            Ok(stats) => stats,
            Err(error) => {
                if self.possible {
                    self.possible = false;
                    self.first_failure = Some(error.to_string());
                }
                return Ok(());
            }
        };
        if !self.possible {
            return Ok(());
        }
        self.observe_stats(sequence, row, stats)
    }

    fn observe_stats(
        &mut self,
        sequence: usize,
        row: ArchiveV2HotBlockIndexRow,
        stats: PohPreflightFrameStats,
    ) -> IntegrityResult<()> {
        let first_frame = self.frames == 0;
        self.frames = checked_increment(self.frames, "PoH candidate frame count")?;
        self.entries =
            checked_add_preflight_u64(self.entries, stats.entries, "PoH candidate entry count")?;
        self.transactions = checked_add_preflight_u64(
            self.transactions,
            stats.transactions,
            "PoH candidate transaction count",
        )?;
        self.signatures = checked_add_preflight_u64(
            self.signatures,
            stats.signatures,
            "PoH candidate signature count",
        )?;
        self.max_num_hashes_per_entry = self
            .max_num_hashes_per_entry
            .max(stats.max_num_hashes_per_entry);
        self.max_entries_per_block = self.max_entries_per_block.max(stats.max_entries_per_block);
        if first_frame || stats.effective_hash_rounds > self.max_effective_hash_rounds_per_block {
            self.max_effective_hash_rounds_per_block = stats.effective_hash_rounds;
            self.max_effective_hash_rounds_block_id = row.block_id;
            self.max_effective_hash_rounds_slot = row.slot;
        }
        self.total_effective_hash_rounds = self
            .total_effective_hash_rounds
            .checked_add(u128::from(stats.effective_hash_rounds))
            .ok_or_else(|| {
                ArchiveIntegrityError::Invalid(format!(
                    "PoH candidate total effective hash rounds overflow at block {sequence}"
                ))
            })?;
        self.current_exact_possible &= stats.current_exact_possible;
        self.current_all_zero_possible &= stats.current_all_zero_possible;
        self.current_exact_evidence_entries = checked_add_preflight_u64(
            self.current_exact_evidence_entries,
            stats.current_exact_evidence_entries,
            "current exact signature evidence entry count",
        )?;
        self.current_all_zero_evidence_entries = checked_add_preflight_u64(
            self.current_all_zero_evidence_entries,
            stats.current_all_zero_evidence_entries,
            "current all-zero-derived signature evidence entry count",
        )?;
        Ok(())
    }
}

fn inspect_poh_preflight_payload(
    sequence: usize,
    block: &ProjectedIntegrityBlock,
    payload: &[u8],
    expected_final_hash: [u8; HASH_BYTES],
    schema: PohSidecarSchema,
) -> IntegrityResult<PohPreflightFrameStats> {
    let record = decode_poh_payload_exact(payload, schema).map_err(|error| {
        ArchiveIntegrityError::Invalid(format!(
            "PoH block {sequence} does not match {schema:?}: {error}"
        ))
    })?;
    inspect_poh_preflight_record(sequence, block, &record, expected_final_hash, schema)
}

fn inspect_poh_preflight_record(
    sequence: usize,
    block: &ProjectedIntegrityBlock,
    record: &WincodeArchiveV2PohRecord,
    expected_final_hash: [u8; HASH_BYTES],
    schema: PohSidecarSchema,
) -> IntegrityResult<PohPreflightFrameStats> {
    if record.block_id != block.row.block_id || record.slot != block.row.slot {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "PoH block {sequence} {schema:?} identity ({}, {}) differs from hot index ({}, {})",
            record.block_id, record.slot, block.row.block_id, block.row.slot
        )));
    }
    if record.entries.is_empty() {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "PoH block {sequence} slot {} {schema:?} record has no entries",
            block.row.slot
        )));
    }
    let final_hash = record.entries.last().expect("nonempty checked").hash;
    if final_hash != expected_final_hash {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "PoH block {sequence} slot {} {schema:?} final hash {} differs from blockhash registry {}",
            block.row.slot,
            hex32(&final_hash),
            hex32(&expected_final_hash)
        )));
    }

    let current_wire = schema != PohSidecarSchema::LegacyNoSignatureCount;
    let mut stats = PohPreflightFrameStats {
        entries: record.entries.len() as u64,
        transactions: u64::from(block.row.tx_count),
        signatures: u64::from(block.row.signature_count),
        max_entries_per_block: record.entries.len() as u64,
        current_exact_possible: true,
        current_all_zero_possible: true,
        ..PohPreflightFrameStats::default()
    };
    let mut tx_cursor = 0usize;
    for (entry_index, entry) in record.entries.iter().enumerate() {
        if entry.num_hashes > MAX_POH_NUM_HASHES_PER_ENTRY {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "PoH block {sequence} slot {} entry {entry_index} declares {} hashes, above absolute guard {}",
                block.row.slot, entry.num_hashes, MAX_POH_NUM_HASHES_PER_ENTRY
            )));
        }
        stats.max_num_hashes_per_entry = stats.max_num_hashes_per_entry.max(entry.num_hashes);
        let effective_hashes = entry.num_hashes.max(u64::from(entry.tx_count > 0));
        stats.effective_hash_rounds = stats
            .effective_hash_rounds
            .checked_add(effective_hashes)
            .ok_or_else(|| {
                ArchiveIntegrityError::Invalid(format!(
                    "PoH block {sequence} effective hash-round count overflow"
                ))
            })?;
        let tx_end = tx_cursor
            .checked_add(entry.tx_count as usize)
            .ok_or_else(|| {
                ArchiveIntegrityError::Invalid(format!(
                    "PoH block {sequence} entry {entry_index} transaction range overflow"
                ))
            })?;
        if tx_end >= block.signature_prefixes.len() {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "PoH block {sequence} entry {entry_index} consumes transactions through {tx_end}, block has {}",
                block.row.tx_count
            )));
        }
        let first_signature = block.signature_prefixes[tx_cursor];
        let last_signature = block.signature_prefixes[tx_end];
        let derived_signature_count =
            last_signature.checked_sub(first_signature).ok_or_else(|| {
                ArchiveIntegrityError::Invalid(format!(
                    "PoH block {sequence} entry {entry_index} signature partition decreases"
                ))
            })?;
        if (entry.tx_count == 0 && derived_signature_count != 0)
            || (entry.tx_count > 0 && derived_signature_count < entry.tx_count)
        {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "PoH block {sequence} entry {entry_index} partitions {} transactions into {derived_signature_count} signatures",
                entry.tx_count
            )));
        }
        if current_wire {
            let exact = entry.signature_count == derived_signature_count;
            let all_zero = entry.signature_count == 0;
            stats.current_exact_possible &= exact;
            stats.current_all_zero_possible &= all_zero;
            if derived_signature_count > 0 && exact {
                stats.current_exact_evidence_entries = checked_increment(
                    stats.current_exact_evidence_entries,
                    "current exact signature evidence entry count",
                )?;
            }
            if derived_signature_count > 0 && all_zero {
                stats.current_all_zero_evidence_entries = checked_increment(
                    stats.current_all_zero_evidence_entries,
                    "current all-zero-derived signature evidence entry count",
                )?;
            }
        }
        tx_cursor = tx_end;
    }
    if tx_cursor != block.row.tx_count as usize {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "PoH block {sequence} entries consume {tx_cursor} of {} transactions",
            block.row.tx_count
        )));
    }
    Ok(stats)
}

fn checked_increment(value: u64, field: &str) -> IntegrityResult<u64> {
    checked_add_preflight_u64(value, 1, field)
}

fn checked_add_preflight_u64(left: u64, right: u64, field: &str) -> IntegrityResult<u64> {
    left.checked_add(right)
        .ok_or_else(|| ArchiveIntegrityError::Invalid(format!("{field} overflow")))
}

/// Verify Archive V2 block-header continuity and the full predecessor
/// boundary without reading PoH entries or transaction signatures.
///
/// The source is generic so the same verifier can use a pinned local
/// generation, an HTTP range source, or a verified local/remote overlay.
pub fn verify_archive_v2_blockhash_continuity<S: RangeSource>(
    reader: &ArchiveReader<S>,
    predecessor: Option<&ArchiveReader<S>>,
    config: ArchiveContinuityConfig,
) -> IntegrityResult<ArchiveContinuityReport> {
    let started = Instant::now();
    let total_blocks = reader.index().rows.len();
    validate_common_config(
        reader,
        config.epoch,
        config.slots_per_epoch,
        config.selected_blocks,
        config.workers,
    )?;

    let (blockhashes, registry_records, registry_offset) =
        read_blockhash_registry(reader, config.epoch)?;
    let (_, predecessor_parent_slot, tail_records_verified) = validate_predecessor_boundary(
        reader,
        predecessor,
        config.epoch,
        config.slots_per_epoch,
        &blockhashes,
        registry_offset,
    )?;

    let mut state = OrderedContinuityState::default();
    let reader_stats = reader.process_borrowed_blocks_parallel_ordered(
        Range {
            start: 0,
            end: config.selected_blocks,
        },
        ordered_integrity_block_config(config.workers),
        |_| Ok(IntegrityWorker::default()),
        |worker, _sequence, block| project_integrity_block(worker, block),
        |sequence, block| {
            validate_chain_block(
                sequence,
                &block,
                registry_offset,
                config.epoch,
                predecessor_parent_slot,
                state.position,
                state.previous_slot_and_id,
            )?;
            state.previous_slot_and_id = Some((block.row.slot, block.blockhash_id));
            state.position += 1;
            state.blocks_verified = state.blocks_verified.saturating_add(1);
            Ok(())
        },
    )?;

    if state.position != config.selected_blocks
        || state.blocks_verified != config.selected_blocks as u64
        || reader_stats.block_count != config.selected_blocks as u64
    {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "continuity pass completed {} ordered blocks and reader completed {}, expected {}",
            state.blocks_verified, reader_stats.block_count, config.selected_blocks
        )));
    }

    let complete = config.selected_blocks == total_blocks;
    Ok(ArchiveContinuityReport {
        complete_source: complete,
        selected_blocks: config.selected_blocks,
        source_total_blocks: total_blocks,
        blockhash_registry_records: registry_records,
        blockhash_registry_offset: registry_offset,
        chain_blocks_verified: state.blocks_verified,
        predecessor_boundary_checked: config.epoch > 0,
        predecessor_tail_records_verified: tail_records_verified,
        reader: reader_stats.into(),
        elapsed_millis: duration_millis(started.elapsed()),
        blockhash_continuity: if complete {
            "complete"
        } else {
            "prefix-complete"
        },
        block_decode_worker_threads: config.workers,
    })
}

/// Verify block-header continuity, the predecessor boundary, and every PoH
/// entry in the selected source prefix.
///
/// A full verification requires `selected_blocks == reader.index().rows.len()`.
/// Prefix verification is explicit and reports `complete_source: false`.
pub fn verify_archive_v2_integrity(
    reader: &ArchiveReader<PinnedLocalRangeSource>,
    predecessor: Option<&ArchiveReader<PinnedLocalRangeSource>>,
    config: ArchiveIntegrityConfig,
) -> IntegrityResult<ArchiveIntegrityReport> {
    verify_archive_v2_integrity_with_observer(reader, predecessor, config, &mut NoopPohObserver)
}

/// Run the production integrity verifier and expose each verified PoH block to
/// one bounded, ordered, read-only observer.
pub fn verify_archive_v2_integrity_with_observer<O: ArchiveV2PohObserver>(
    reader: &ArchiveReader<PinnedLocalRangeSource>,
    predecessor: Option<&ArchiveReader<PinnedLocalRangeSource>>,
    config: ArchiveIntegrityConfig,
    observer: &mut O,
) -> IntegrityResult<ArchiveIntegrityReport> {
    let started = Instant::now();
    let total_blocks = reader.index().rows.len();
    validate_common_config(
        reader,
        config.epoch,
        config.slots_per_epoch,
        config.selected_blocks,
        config.workers,
    )?;
    if config.max_hash_rounds_per_block == 0 || config.max_total_hash_rounds == 0 {
        return Err(ArchiveIntegrityError::Invalid(
            "PoH per-block and total hash-round limits must be positive".to_owned(),
        ));
    }
    let hashes_per_slot = config.poh.hashes_per_slot()?;
    validate_genesis_poh_bounds(reader, config.poh)?;

    let (blockhashes, registry_records, registry_offset) =
        read_blockhash_registry(reader, config.epoch)?;
    let (block_start_hash, predecessor_parent_slot, tail_records_verified) =
        validate_predecessor_boundary(
            reader,
            predecessor,
            config.epoch,
            config.slots_per_epoch,
            &blockhashes,
            registry_offset,
        )?;

    let signature_files: Vec<(String, File)> = if let Some(slot_index) = reader.slot_offsets_v3() {
        if slot_index.header.sharded_blocks() {
            let mut shards = Vec::with_capacity(usize::from(slot_index.header.shard_count));
            for sid in 0..slot_index.header.shard_count {
                let name = archive_v3_blocks_shard_file_name(sid);
                let file = required_pinned_file(reader.source(), &name)?;
                shards.push((name, file));
            }
            shards
        } else {
            vec![(
                ARCHIVE_V3_BLOCKS_FILE.to_owned(),
                required_pinned_file(reader.source(), ARCHIVE_V3_BLOCKS_FILE)?,
            )]
        }
    } else {
        let signature_size = reader
            .source()
            .size(ARCHIVE_V2_SIGNATURES_FILE)?
            .ok_or_else(|| {
                ArchiveIntegrityError::Invalid("signatures.bin is required for PoH".to_owned())
            })?;
        let expected_signature_size = reader
            .total_signatures()
            .checked_mul(SIGNATURE_BYTES as u64)
            .ok_or_else(|| {
                ArchiveIntegrityError::Invalid("signature sidecar size overflow".to_owned())
            })?;
        if signature_size != expected_signature_size {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "signatures.bin has {signature_size} bytes, expected {expected_signature_size}"
            )));
        }
        vec![(
            ARCHIVE_V2_SIGNATURES_FILE.to_owned(),
            required_pinned_file(reader.source(), ARCHIVE_V2_SIGNATURES_FILE)?,
        )]
    };
    let poh_file = required_pinned_file(reader.source(), ARCHIVE_V2_POH_FILE)?;
    let (mut poh_reader, poh_v3_header) = open_poh_framed_reader(
        poh_file,
        config.epoch,
        total_blocks,
        reader.is_canonical_v3(),
    )?;
    if poh_v3_header.is_some() && config.poh_schema != PohSidecarSchema::Current {
        return Err(ArchiveIntegrityError::Invalid(
            "BZPOH001 PoH sidecar requires PohSidecarSchema::Current".to_owned(),
        ));
    }
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(config.workers)
        .thread_name(|index| format!("archive-integrity-poh-{index}"))
        .build()
        .map_err(|error| {
            ArchiveIntegrityError::Invalid(format!(
                "cannot create PoH verification thread pool: {error}"
            ))
        })?;

    let mut state = OrderedIntegrityState::default();
    let reader_stats = reader.process_borrowed_blocks_parallel_ordered(
        Range {
            start: 0,
            end: config.selected_blocks,
        },
        ordered_integrity_block_config(config.workers),
        |_| Ok(IntegrityWorker::default()),
        |worker, _sequence, block| project_integrity_block(worker, block),
        |sequence, block| {
            let (_, block_sig_offset, _) = reader.block_signature_location(sequence)?;
            let sig_idx = usize::from(reader.block_shard_id(sequence).unwrap_or(0));
            let (sig_name, sig_file) = &signature_files[sig_idx];
            consume_integrity_block(
                sequence,
                block,
                sig_name.as_str(),
                sig_file,
                block_sig_offset,
                &mut poh_reader,
                &blockhashes,
                registry_offset,
                config.epoch,
                block_start_hash,
                predecessor_parent_slot,
                hashes_per_slot,
                config.max_hash_rounds_per_block,
                config.max_total_hash_rounds,
                config.poh_schema,
                &pool,
                &mut state,
                observer,
            )
        },
    )?;
    pool.install(|| observer.finish())?;

    if config.selected_blocks == total_blocks {
        let trailing = poh_reader.read_payload(config.selected_blocks)?;
        if trailing.is_some() {
            return Err(ArchiveIntegrityError::Invalid(
                "PoH sidecar has trailing records".to_owned(),
            ));
        }
    }
    if state.position != config.selected_blocks
        || state.blocks_verified != config.selected_blocks as u64
        || reader_stats.block_count != config.selected_blocks as u64
    {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "integrity pass completed {} ordered blocks and reader completed {}, expected {}",
            state.blocks_verified, reader_stats.block_count, config.selected_blocks
        )));
    }
    reader.source().verify_unchanged()?;
    if let Some(predecessor) = predecessor {
        predecessor.source().verify_unchanged()?;
    }

    let complete = config.selected_blocks == total_blocks;
    Ok(ArchiveIntegrityReport {
        complete_source: complete,
        selected_blocks: config.selected_blocks,
        source_total_blocks: total_blocks,
        blockhash_registry_records: registry_records,
        blockhash_registry_offset: registry_offset,
        chain_blocks_verified: state.blocks_verified,
        predecessor_tail_records_verified: tail_records_verified,
        poh_blocks_verified: state.blocks_verified,
        poh_entries_verified: state.entries_verified,
        poh_transactions_partitioned: state.transactions_partitioned,
        signature_bytes_hashed_for_poh: state.signature_bytes_hashed,
        poh_hash_rounds_recomputed: state.hash_rounds_recomputed,
        legacy_poh_records: state.legacy_poh_records,
        reader: reader_stats.into(),
        elapsed_millis: duration_millis(started.elapsed()),
        poh_entry_hashes: if complete {
            "complete"
        } else {
            "prefix-complete"
        },
        blockhash_continuity: if complete {
            "complete"
        } else {
            "prefix-complete"
        },
        tick_schedule_verification: "not-run",
        ed25519_signature_verification: "off",
        seal_content_hashing: "none",
        protocol_bounds: config.poh,
        max_hash_rounds_per_block: config.max_hash_rounds_per_block,
        max_total_hash_rounds: config.max_total_hash_rounds,
        poh_schema: config.poh_schema,
        block_decode_worker_threads: config.workers,
        poh_recompute_worker_threads: config.workers,
    })
}

fn validate_common_config<S: RangeSource>(
    reader: &ArchiveReader<S>,
    epoch: u64,
    slots_per_epoch: u64,
    selected_blocks: usize,
    workers: usize,
) -> IntegrityResult<()> {
    let total_blocks = reader.index().rows.len();
    if selected_blocks == 0 || selected_blocks > total_blocks {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "selected block count {selected_blocks} is outside 1..={total_blocks}"
        )));
    }
    if workers == 0 || workers > 64 {
        return Err(ArchiveIntegrityError::Invalid(
            "integrity workers must be in 1..=64".to_owned(),
        ));
    }
    if slots_per_epoch == 0 {
        return Err(ArchiveIntegrityError::Invalid(
            "slots-per-epoch must be positive".to_owned(),
        ));
    }
    if reader.epoch() != epoch || reader.slots_per_epoch() != slots_per_epoch {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "integrity config epoch/schedule ({epoch}, {slots_per_epoch}) differs from source descriptor ({}, {})",
            reader.epoch(),
            reader.slots_per_epoch()
        )));
    }
    Ok(())
}

fn ordered_integrity_block_config(workers: usize) -> OrderedParallelBlockConfig {
    OrderedParallelBlockConfig {
        decode_workers: workers,
        compressed_buffer_count: workers.clamp(1, 3),
        uncompressed_batch_budget_bytes: 256 * 1024 * 1024,
        retained_decompressed_bytes_per_worker: (32 * 1024 * 1024)
            .min(MAX_ORDERED_PARALLEL_RETAINED_DECOMPRESSED_BYTES / workers),
        discard_rewards: true,
        max_blocks_per_batch: 1_024,
        ..OrderedParallelBlockConfig::default()
    }
}

fn project_integrity_block(
    worker: &mut IntegrityWorker,
    block: BorrowedDecodedBlock<'_>,
) -> IntegrityResult<ProjectedIntegrityBlock> {
    let row = block.index_row;
    if block.header().slot != row.slot
        || block.tx_count() != row.tx_count
        || block.tx_rows_len() != row.tx_count as usize
    {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "block {} slot {} header or transaction count differs from index",
            row.block_id, row.slot
        )));
    }
    worker.signature_prefixes.clear();
    worker
        .signature_prefixes
        .try_reserve(row.tx_count as usize + 1)
        .map_err(|error| {
            ArchiveIntegrityError::Invalid(format!(
                "reserve block {} signature prefixes: {error}",
                row.block_id
            ))
        })?;
    worker.signature_prefixes.push(0);
    let mut signature_count = 0u32;
    for tx in block.tx_rows() {
        signature_count = signature_count
            .checked_add(u32::from(tx.signature_count))
            .ok_or_else(|| {
                ArchiveIntegrityError::Invalid(format!(
                    "block {} signature count overflow",
                    row.block_id
                ))
            })?;
        worker.signature_prefixes.push(signature_count);
    }
    if signature_count != row.signature_count {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "block {} hot transaction rows have {signature_count} signatures, index has {}",
            row.block_id, row.signature_count
        )));
    }
    let header = block.header();
    let interleaved_signatures = if reader_is_v6_vote_lane(&block) {
        block.inline_signatures().map(|s| s.to_vec())
    } else {
        None
    };
    Ok(ProjectedIntegrityBlock {
        row,
        parent_slot: header.parent_slot,
        blockhash_id: header.blockhash_id,
        previous_blockhash_id: header.previous_blockhash_id,
        signature_prefixes: worker.signature_prefixes.clone(),
        interleaved_signatures,
    })
}

#[inline]
fn reader_is_v6_vote_lane(block: &BorrowedDecodedBlock<'_>) -> bool {
    block.inline_signatures().is_some()
        && usize::try_from(block.index_row.signature_count)
            .ok()
            .and_then(|c| c.checked_mul(SIGNATURE_BYTES))
            == block.inline_signatures().map(<[u8]>::len)
}

fn decode_poh_payload_exact(
    payload: &[u8],
    schema: PohSidecarSchema,
) -> IntegrityResult<WincodeArchiveV2PohRecord> {
    let profile = match schema {
        PohSidecarSchema::Current | PohSidecarSchema::CurrentAllZeroDerived => {
            PohWireProfile::ArchiveV2CurrentWincode055
        }
        PohSidecarSchema::LegacyNoSignatureCount => {
            PohWireProfile::ArchiveV2LegacyNoSignatureCountWincode055
        }
    };
    let decoded = decode_retained_poh_payload(profile, payload).map_err(|error| {
        ArchiveIntegrityError::Invalid(format!("selected PoH payload is not exact: {error}"))
    })?;
    Ok(match decoded {
        DecodedPohFrame::Current(record) => WincodeArchiveV2PohRecord {
            block_id: record.block_id,
            slot: record.slot,
            entries: record
                .entries
                .into_iter()
                .map(|entry| CompactPohEntry {
                    num_hashes: entry.num_hashes,
                    hash: entry.hash,
                    tx_count: entry.transaction_count,
                    signature_count: entry.signature_count,
                })
                .collect(),
        },
        DecodedPohFrame::LegacyNoSignatureCount(record) => WincodeArchiveV2PohRecord {
            block_id: record.block_id,
            slot: record.slot,
            entries: record
                .entries
                .into_iter()
                .map(|entry| CompactPohEntry {
                    num_hashes: entry.num_hashes,
                    hash: entry.hash,
                    tx_count: entry.transaction_count,
                    signature_count: 0,
                })
                .collect(),
        },
    })
}

#[allow(clippy::too_many_arguments)]
fn consume_integrity_block(
    sequence: usize,
    block: ProjectedIntegrityBlock,
    signature_file_name: &str,
    signature_file: &File,
    signature_start: u64,
    poh_reader: &mut StrictFramedReader<BufReader<PositionedFileReader>>,
    blockhashes: &[u8],
    registry_offset: u64,
    epoch: u64,
    first_start_hash: [u8; HASH_BYTES],
    predecessor_parent_slot: Option<u64>,
    hashes_per_slot: u64,
    max_hash_rounds_per_block: u64,
    max_total_hash_rounds: u64,
    expected_poh_schema: PohSidecarSchema,
    pool: &rayon::ThreadPool,
    state: &mut OrderedIntegrityState,
    observer: &mut impl ArchiveV2PohObserver,
) -> IntegrityResult<()> {
    validate_chain_block(
        sequence,
        &block,
        registry_offset,
        epoch,
        predecessor_parent_slot,
        state.position,
        state.previous_slot_and_id,
    )?;

    let source_frame = poh_reader.read_exact_frame(sequence)?.ok_or_else(|| {
        ArchiveIntegrityError::Invalid(format!(
            "PoH sidecar ended before block {sequence} slot {}",
            block.row.slot
        ))
    })?;
    let poh =
        decode_poh_payload_exact(source_frame.payload, expected_poh_schema).map_err(|error| {
            ArchiveIntegrityError::Invalid(format!(
                "decode PoH record for block {sequence} slot {}: {error}",
                block.row.slot
            ))
        })?;
    if poh.block_id != block.row.block_id || poh.slot != block.row.slot {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "PoH record block {} slot {} does not match block {sequence} slot {}",
            poh.block_id, poh.slot, block.row.slot
        )));
    }
    if poh.entries.is_empty() {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "block {sequence} slot {} has no PoH entries; mandatory PoH cannot use an external blockhash fallback",
            block.row.slot
        )));
    }

    let signature_len = usize::try_from(block.row.signature_count)
        .ok()
        .and_then(|count| count.checked_mul(SIGNATURE_BYTES))
        .ok_or_else(|| {
            ArchiveIntegrityError::Invalid(format!("block {sequence} signature length overflow"))
        })?;
    let maximum_from_rows = usize::try_from(block.row.tx_count)
        .ok()
        .and_then(|count| count.checked_mul(u8::MAX as usize))
        .and_then(|count| count.checked_mul(SIGNATURE_BYTES))
        .ok_or_else(|| {
            ArchiveIntegrityError::Invalid(format!(
                "block {sequence} signature safety bound overflow"
            ))
        })?;
    let admitted_maximum = maximum_from_rows.min(MAX_SIGNATURE_BYTES_PER_BLOCK);
    if signature_len > admitted_maximum {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "block {sequence} declares {signature_len} signature bytes, above admitted bound {admitted_maximum}"
        )));
    }
    if let Some(interleaved) = &block.interleaved_signatures {
        if interleaved.len() != signature_len {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "block {sequence} interleaved signatures len {} != expected {signature_len}",
                interleaved.len()
            )));
        }
        state.signature_bytes.clear();
        state.signature_bytes.extend_from_slice(interleaved);
    } else {
        read_exact_at_reusing(
            signature_file,
            signature_file_name,
            signature_start,
            signature_len,
            &mut state.signature_bytes,
        )?;
    }

    state.entry_jobs.clear();
    state
        .entry_jobs
        .try_reserve(poh.entries.len())
        .map_err(|error| {
            ArchiveIntegrityError::Invalid(format!(
                "reserve block {sequence} PoH entry jobs: {error}"
            ))
        })?;
    let block_start_hash = if sequence == 0 {
        first_start_hash
    } else {
        blockhash_at(blockhashes, sequence - 1, registry_offset)?
    };
    let mut tx_cursor = 0usize;
    let mut effective_hashes = 0u64;
    let slot_distance = poh_slot_distance(sequence, epoch, block.row.slot, block.parent_slot)?;
    let block_hash_budget = hashes_per_slot.checked_mul(slot_distance).ok_or_else(|| {
        ArchiveIntegrityError::Invalid(format!(
            "PoH block {sequence} slot-gap hash budget overflow"
        ))
    })?;
    for (entry_index, entry) in poh.entries.iter().enumerate() {
        if entry.num_hashes > MAX_POH_NUM_HASHES_PER_ENTRY {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "PoH block {sequence} slot {} entry {entry_index} declares {} hashes, above absolute replay guard {MAX_POH_NUM_HASHES_PER_ENTRY}",
                block.row.slot, entry.num_hashes
            )));
        }
        let entry_effective_hashes = entry.num_hashes.max(u64::from(entry.tx_count > 0));
        effective_hashes = effective_hashes
            .checked_add(entry_effective_hashes)
            .ok_or_else(|| {
                ArchiveIntegrityError::Invalid(format!(
                    "PoH block {sequence} effective hash count overflow"
                ))
            })?;
        if effective_hashes > block_hash_budget {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "PoH block {sequence} slot {} cumulative effective hashes {effective_hashes} exceed trusted gap bound {block_hash_budget} for distance {slot_distance}",
                block.row.slot,
            )));
        }
        let tx_end = tx_cursor
            .checked_add(entry.tx_count as usize)
            .ok_or_else(|| {
                ArchiveIntegrityError::Invalid(format!(
                    "PoH block {sequence} entry {entry_index} transaction range overflow"
                ))
            })?;
        if tx_end >= block.signature_prefixes.len() {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "PoH block {sequence} entry {entry_index} consumes transactions through {tx_end}, block has {}",
                block.row.tx_count
            )));
        }
        let first_signature = block.signature_prefixes[tx_cursor] as usize;
        let last_signature = block.signature_prefixes[tx_end] as usize;
        let derived_signature_count = last_signature - first_signature;
        if (entry.tx_count == 0 && derived_signature_count != 0)
            || (entry.tx_count > 0 && derived_signature_count < entry.tx_count as usize)
        {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "PoH block {sequence} entry {entry_index} partitions {} transactions into {derived_signature_count} signatures",
                entry.tx_count
            )));
        }
        match expected_poh_schema {
            PohSidecarSchema::Current => {
                if entry.signature_count as usize != derived_signature_count {
                    return Err(ArchiveIntegrityError::Invalid(format!(
                        "PoH block {sequence} entry {entry_index} records {} signatures, hot tx rows derive {derived_signature_count}",
                        entry.signature_count
                    )));
                }
            }
            PohSidecarSchema::CurrentAllZeroDerived => {
                if entry.signature_count != 0 {
                    return Err(ArchiveIntegrityError::Invalid(format!(
                        "PoH block {sequence} entry {entry_index} has signature_count {}, expected explicit all-zero derived profile",
                        entry.signature_count
                    )));
                }
            }
            PohSidecarSchema::LegacyNoSignatureCount => {}
        }
        let signature_start = first_signature
            .checked_mul(SIGNATURE_BYTES)
            .ok_or_else(|| {
                ArchiveIntegrityError::Invalid("entry signature offset overflow".to_owned())
            })?;
        let signature_end = last_signature.checked_mul(SIGNATURE_BYTES).ok_or_else(|| {
            ArchiveIntegrityError::Invalid("entry signature range overflow".to_owned())
        })?;
        let start_hash = if entry_index == 0 {
            block_start_hash
        } else {
            poh.entries[entry_index - 1].hash
        };
        state.entry_jobs.push(EntryJobRange {
            start_hash,
            expected_hash: entry.hash,
            num_hashes: entry.num_hashes,
            transaction_count: entry.tx_count,
            signature_start,
            signature_end,
        });
        tx_cursor = tx_end;
    }
    if tx_cursor != block.row.tx_count as usize {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "PoH block {sequence} entries consume {tx_cursor} of {} transactions",
            block.row.tx_count
        )));
    }
    let total_after_block = checked_poh_round_limits(
        sequence,
        effective_hashes,
        state.hash_rounds_recomputed,
        max_hash_rounds_per_block,
        max_total_hash_rounds,
    )?;

    let mismatch = pool.install(|| {
        state
            .entry_jobs
            .par_iter()
            .enumerate()
            .filter_map(|(entry_index, job)| {
                let actual = recompute_entry_hash_reusing_scratch(&EntryJob {
                    start_hash: job.start_hash,
                    num_hashes: job.num_hashes,
                    transaction_count: job.transaction_count,
                    signatures: &state.signature_bytes[job.signature_start..job.signature_end],
                });
                (actual != job.expected_hash).then_some((entry_index, actual))
            })
            .min_by_key(|(entry_index, _)| *entry_index)
    });
    if let Some((entry_index, actual)) = mismatch {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "PoH mismatch block {sequence} slot {} entry {entry_index}: expected {}, actual {}",
            block.row.slot,
            hex32(&state.entry_jobs[entry_index].expected_hash),
            hex32(&actual)
        )));
    }
    let expected_blockhash = blockhash_at(blockhashes, sequence, registry_offset)?;
    let final_hash = poh.entries.last().expect("nonempty checked").hash;
    if final_hash != expected_blockhash {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "block {sequence} slot {} final PoH hash {} differs from blockhash registry {}",
            block.row.slot,
            hex32(&final_hash),
            hex32(&expected_blockhash)
        )));
    }

    let source_wire_profile = match expected_poh_schema {
        PohSidecarSchema::Current | PohSidecarSchema::CurrentAllZeroDerived => {
            PohWireProfile::ArchiveV2CurrentWincode055
        }
        PohSidecarSchema::LegacyNoSignatureCount => {
            PohWireProfile::ArchiveV2LegacyNoSignatureCountWincode055
        }
    };
    pool.install(|| {
        observer.observe(VerifiedArchiveV2PohBlock {
            sequence,
            row: block.row,
            source_frame: source_frame.exact,
            source_wire_profile,
            source_signature_profile: expected_poh_schema,
            record: &poh,
            transaction_signature_prefixes: &block.signature_prefixes,
            signature_bytes: &state.signature_bytes,
            start_hash: block_start_hash,
            expected_final_hash: expected_blockhash,
            max_effective_hashes: block_hash_budget,
        })
    })?;

    if expected_poh_schema == PohSidecarSchema::LegacyNoSignatureCount {
        state.legacy_poh_records = state.legacy_poh_records.saturating_add(1);
    }
    state.blocks_verified = state.blocks_verified.saturating_add(1);
    state.entries_verified = state
        .entries_verified
        .saturating_add(poh.entries.len() as u64);
    state.transactions_partitioned = state
        .transactions_partitioned
        .saturating_add(block.row.tx_count as u64);
    state.signature_bytes_hashed = state
        .signature_bytes_hashed
        .saturating_add(signature_len as u64);
    state.hash_rounds_recomputed = total_after_block;
    state.previous_slot_and_id = Some((block.row.slot, block.blockhash_id));
    state.position += 1;
    Ok(())
}

fn validate_chain_block(
    sequence: usize,
    block: &ProjectedIntegrityBlock,
    registry_offset: u64,
    epoch: u64,
    predecessor_parent_slot: Option<u64>,
    ordered_position: usize,
    previous_slot_and_id: Option<(u64, u32)>,
) -> IntegrityResult<()> {
    if sequence != ordered_position || block.row.block_id as usize != sequence {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "block sequence {sequence} does not match ordered position {ordered_position} or block id {}",
            block.row.block_id
        )));
    }
    let expected_id = u64::try_from(sequence)
        .ok()
        .and_then(|value| value.checked_add(registry_offset))
        .ok_or_else(|| ArchiveIntegrityError::Invalid("blockhash id overflow".to_owned()))?;
    if u64::from(block.blockhash_id) != expected_id {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "block {sequence} slot {} has blockhash_id {}, expected {expected_id}",
            block.row.slot, block.blockhash_id
        )));
    }
    if let Some((previous_slot, previous_id)) = previous_slot_and_id {
        if block.previous_blockhash_id != previous_id {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "block {sequence} slot {} has previous_blockhash_id {}, previous block id is {previous_id}",
                block.row.slot, block.previous_blockhash_id
            )));
        }
        if block.parent_slot != previous_slot {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "block {sequence} slot {} has parent_slot {}, previous block slot is {previous_slot}",
                block.row.slot, block.parent_slot
            )));
        }
    } else if let Some(expected_parent_slot) = predecessor_parent_slot
        && block.parent_slot != expected_parent_slot
    {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "first block slot {} has parent_slot {}, predecessor tail ends at slot {expected_parent_slot}",
            block.row.slot, block.parent_slot
        )));
    } else if epoch == 0 && block.parent_slot != 0 {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "epoch-0 first block slot {} has parent_slot {}, expected genesis slot 0",
            block.row.slot, block.parent_slot
        )));
    }
    if sequence == 0 && block.previous_blockhash_id != 0 {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "first block slot {} has previous_blockhash_id {}, expected boundary id 0",
            block.row.slot, block.previous_blockhash_id
        )));
    }
    Ok(())
}

fn checked_poh_round_limits(
    sequence: usize,
    block_rounds: u64,
    completed_rounds: u128,
    max_hash_rounds_per_block: u64,
    max_total_hash_rounds: u64,
) -> IntegrityResult<u128> {
    if block_rounds > max_hash_rounds_per_block {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "PoH block {sequence} effective hashes {block_rounds} exceed configured per-block limit {max_hash_rounds_per_block}"
        )));
    }
    let total = completed_rounds
        .checked_add(u128::from(block_rounds))
        .ok_or_else(|| {
            ArchiveIntegrityError::Invalid("PoH total hash-round count overflow".to_owned())
        })?;
    if total > u128::from(max_total_hash_rounds) {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "PoH total effective hashes {total} exceed configured limit {max_total_hash_rounds} before block {sequence} recomputation"
        )));
    }
    Ok(total)
}

fn poh_slot_distance(
    sequence: usize,
    epoch: u64,
    slot: u64,
    parent_slot: u64,
) -> IntegrityResult<u64> {
    if sequence == 0 && epoch == 0 {
        return slot.checked_add(1).ok_or_else(|| {
            ArchiveIntegrityError::Invalid("epoch-0 first block slot-distance overflow".to_owned())
        });
    }
    slot.checked_sub(parent_slot)
        .map(|distance| distance.max(1))
        .ok_or_else(|| {
            ArchiveIntegrityError::Invalid(format!(
                "block {sequence} slot {slot} precedes parent slot {parent_slot}"
            ))
        })
}

fn validate_genesis_poh_bounds(
    reader: &ArchiveReader<PinnedLocalRangeSource>,
    bounds: PohProtocolBounds,
) -> IntegrityResult<()> {
    if let Some(genesis) = reader.genesis() {
        if genesis.epoch_schedule.warmup {
            return Err(ArchiveIntegrityError::Invalid(
                "epoch-0 genesis uses an unsupported warmup epoch schedule".to_owned(),
            ));
        }
        if genesis.epoch_schedule.slots_per_epoch != reader.slots_per_epoch() {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "epoch-0 genesis slots-per-epoch {} differs from source descriptor {}",
                genesis.epoch_schedule.slots_per_epoch,
                reader.slots_per_epoch()
            )));
        }
        if genesis.ticks_per_slot != bounds.ticks_per_slot {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "trusted ticks-per-slot {} differs from epoch-0 genesis {}",
                bounds.ticks_per_slot, genesis.ticks_per_slot
            )));
        }
        let hashes_per_tick = genesis.poh_params.hashes_per_tick.ok_or_else(|| {
            ArchiveIntegrityError::Invalid(
                "epoch-0 genesis has no fixed hashes-per-tick value".to_owned(),
            )
        })?;
        if hashes_per_tick != bounds.hashes_per_tick {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "trusted hashes-per-tick {} differs from epoch-0 genesis {hashes_per_tick}",
                bounds.hashes_per_tick
            )));
        }
    }
    Ok(())
}

fn read_blockhash_registry<S: RangeSource>(
    reader: &ArchiveReader<S>,
    epoch: u64,
) -> IntegrityResult<(Vec<u8>, u64, u64)> {
    let size = reader
        .source()
        .size(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE)?
        .ok_or_else(|| {
            ArchiveIntegrityError::Invalid("blockhash registry is missing".to_owned())
        })?;
    if size % HASH_BYTES as u64 != 0 {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "blockhash registry size {size} is not a multiple of {HASH_BYTES}"
        )));
    }
    let rows = reader.index().rows.len() as u64;
    let length = usize::try_from(size).map_err(|_| {
        ArchiveIntegrityError::Invalid("blockhash registry exceeds address space".to_owned())
    })?;
    let bytes = reader
        .source()
        .read_all_bounded(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE, length)?;
    if is_merged_blockhash_registry_v3(&bytes) {
        let hdr = decode_merged_blockhash_registry_header_v3(
            &bytes,
            Some(epoch),
            reader.slots_per_epoch(),
        )
        .map_err(|e| {
            ArchiveIntegrityError::Invalid(format!(
                "epoch {epoch} invalid BZBHR001 blockhash registry: {e}"
            ))
        })?;
        if hdr.expected_file_bytes(rows) != Some(size) {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "epoch {epoch} BZBHR001 blockhash registry size {size} mismatches {rows} blocks (tail_count={})",
                hdr.tail_count
            )));
        }
        let offset = u64::from(hdr.has_boundary_id_zero());
        let start_record = usize::from(hdr.tail_count)
            .checked_sub(offset as usize)
            .ok_or_else(|| {
                ArchiveIntegrityError::Invalid(
                    "BZBHR001 boundary-shifted header requires tail_count >= 1".to_owned(),
                )
            })?;
        let slice_start = ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN + start_record * HASH_BYTES;
        let logical = bytes[slice_start..].to_vec();
        let records = rows + offset;
        return Ok((logical, records, offset));
    }
    let records = size / HASH_BYTES as u64;
    let offset = records.checked_sub(rows).ok_or_else(|| {
        ArchiveIntegrityError::Invalid(format!(
            "blockhash registry has {records} records for {rows} blocks"
        ))
    })?;
    if offset > 1 {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "epoch {epoch} blockhash registry has {records} records for {rows} blocks (offset {offset})"
        )));
    }
    Ok((bytes, records, offset))
}

fn read_predecessor_registry_size_and_offset<S: RangeSource>(
    predecessor: &ArchiveReader<S>,
    expected_predecessor_epoch: u64,
    slots_per_epoch: u64,
) -> IntegrityResult<(u64, u64)> {
    let predecessor_size = predecessor
        .source()
        .size(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE)?
        .ok_or_else(|| {
            ArchiveIntegrityError::Invalid("predecessor blockhash registry is missing".to_owned())
        })?;
    if predecessor_size == 0 || predecessor_size % HASH_BYTES as u64 != 0 {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "predecessor blockhash registry size {predecessor_size} is not a nonzero multiple of {HASH_BYTES}"
        )));
    }
    let predecessor_rows = predecessor.index().rows.len() as u64;
    if predecessor_size >= ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN as u64 {
        let head = predecessor.source().read_range(
            ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
            0,
            ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN,
        )?;
        if is_merged_blockhash_registry_v3(&head) {
            let hdr = decode_merged_blockhash_registry_header_v3(
                &head,
                Some(expected_predecessor_epoch),
                slots_per_epoch,
            )
            .map_err(|e| {
                ArchiveIntegrityError::Invalid(format!(
                    "predecessor invalid BZBHR001 blockhash registry: {e}"
                ))
            })?;
            if hdr.expected_file_bytes(predecessor_rows) != Some(predecessor_size) {
                return Err(ArchiveIntegrityError::Invalid(format!(
                    "predecessor BZBHR001 registry size {predecessor_size} mismatches {predecessor_rows} rows"
                )));
            }
            let predecessor_offset = u64::from(hdr.has_boundary_id_zero());
            if expected_predecessor_epoch == 0 && predecessor_offset != 1 {
                return Err(ArchiveIntegrityError::Invalid(
                    "epoch-0 predecessor BZBHR001 must be boundary-shifted".to_owned(),
                ));
            }
            return Ok((predecessor_size, predecessor_offset));
        }
    }
    let predecessor_records = predecessor_size / HASH_BYTES as u64;
    let predecessor_offset = predecessor_records
        .checked_sub(predecessor_rows)
        .ok_or_else(|| {
            ArchiveIntegrityError::Invalid(format!(
                "predecessor registry has {predecessor_records} records for {predecessor_rows} rows"
            ))
        })?;
    if predecessor_offset > 1 || (expected_predecessor_epoch == 0 && predecessor_offset != 1) {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "predecessor registry has {predecessor_records} records for {predecessor_rows} rows (offset {predecessor_offset})"
        )));
    }
    Ok((predecessor_size, predecessor_offset))
}

fn validate_predecessor_boundary<S: RangeSource>(
    reader: &ArchiveReader<S>,
    predecessor: Option<&ArchiveReader<S>>,
    epoch: u64,
    slots_per_epoch: u64,
    current_registry: &[u8],
    registry_offset: u64,
) -> IntegrityResult<([u8; HASH_BYTES], Option<u64>, u64)> {
    if epoch == 0 {
        if registry_offset != 1 {
            return Err(ArchiveIntegrityError::Invalid(
                "epoch 0 needs one leading genesis blockhash registry record for the first PoH start hash"
                    .to_owned(),
            ));
        }
        let expected_genesis_hash = if let Some(genesis) = reader.genesis() {
            genesis.genesis_hash
        } else if let Some(genesis_bin) = reader.genesis_bin() {
            Sha256::digest(genesis_bin).into()
        } else {
            return Err(ArchiveIntegrityError::Invalid(
                "epoch 0 integrity requires embedded genesis metadata or genesis.bin".to_owned(),
            ));
        };
        let genesis_hash = blockhash_at(current_registry, 0, 0)?;
        if genesis_hash != expected_genesis_hash {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "epoch 0 registry genesis hash {} differs from genesis {}",
                hex32(&genesis_hash),
                hex32(&expected_genesis_hash)
            )));
        }
        return Ok((genesis_hash, None, 0));
    }
    let predecessor = predecessor.ok_or_else(|| {
        ArchiveIntegrityError::Invalid(format!(
            "epoch {epoch} requires an explicit predecessor source"
        ))
    })?;
    let expected_predecessor_epoch = epoch - 1;
    if predecessor.epoch() != expected_predecessor_epoch {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "predecessor source declares epoch {}, expected {expected_predecessor_epoch}",
            predecessor.epoch()
        )));
    }
    if predecessor.slots_per_epoch() != slots_per_epoch {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "predecessor slots-per-epoch {} differs from current verifier {slots_per_epoch}",
            predecessor.slots_per_epoch()
        )));
    }

    if registry_offset == 1 {
        let boundary_hash = blockhash_at(current_registry, 0, 0)?;
        let predecessor_rows = &predecessor.index().rows;
        let last_position = predecessor_rows.len().checked_sub(1).ok_or_else(|| {
            ArchiveIntegrityError::Invalid(
                "predecessor index has no produced block for the boundary hash".to_owned(),
            )
        })?;
        let (predecessor_size, predecessor_offset) = read_predecessor_registry_size_and_offset(
            predecessor,
            expected_predecessor_epoch,
            slots_per_epoch,
        )?;
        let predecessor_hash: [u8; HASH_BYTES] = predecessor
            .source()
            .read_range(
                ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
                predecessor_size - HASH_BYTES as u64,
                HASH_BYTES,
            )?
            .as_slice()
            .try_into()
            .map_err(|_| {
                ArchiveIntegrityError::Invalid(
                    "predecessor final blockhash range is not 32 bytes".to_owned(),
                )
            })?;
        if predecessor_hash != boundary_hash {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "boundary registry record 0 {} differs from predecessor final blockhash {}",
                hex32(&boundary_hash),
                hex32(&predecessor_hash)
            )));
        }

        let expected_row = &predecessor_rows[last_position];
        let mut predecessor_blocks =
            predecessor.borrowed_blocks_without_rewards_range(last_position..last_position + 1)?;
        let block = predecessor_blocks.next_block().ok_or_else(|| {
            ArchiveIntegrityError::Invalid("predecessor final block is missing".to_owned())
        })??;
        if block.uses_owned_fallback()
            || block.index_row.block_id != expected_row.block_id
            || block.index_row.slot != expected_row.slot
            || (!predecessor.is_definitive_v3()
                && block.index_row.tx_count != expected_row.tx_count)
            || block.header().slot != expected_row.slot
        {
            return Err(ArchiveIntegrityError::Invalid(
                "predecessor final block identity differs from its index row".to_owned(),
            ));
        }
        let expected_id = u32::try_from(
            u64::try_from(last_position)
                .ok()
                .and_then(|position| position.checked_add(predecessor_offset))
                .ok_or_else(|| {
                    ArchiveIntegrityError::Invalid(
                        "predecessor final blockhash id overflow".to_owned(),
                    )
                })?,
        )
        .map_err(|_| {
            ArchiveIntegrityError::Invalid("predecessor final blockhash id exceeds u32".to_owned())
        })?;
        if block.header().blockhash_id != expected_id {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "predecessor final block has blockhash_id {}, expected {expected_id}",
                block.header().blockhash_id
            )));
        }
        let expected_previous_id = expected_id.saturating_sub(1);
        if block.header().previous_blockhash_id != expected_previous_id {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "predecessor final block has previous_blockhash_id {}, expected {expected_previous_id}",
                block.header().previous_blockhash_id
            )));
        }
        if last_position > 0 {
            let expected_parent = predecessor_rows[last_position - 1].slot;
            if block.header().parent_slot != expected_parent {
                return Err(ArchiveIntegrityError::Invalid(format!(
                    "predecessor final block has parent_slot {}, expected {expected_parent}",
                    block.header().parent_slot
                )));
            }
        } else if expected_predecessor_epoch == 0 && block.header().parent_slot != 0 {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "epoch-0 predecessor first block has parent_slot {}, expected 0",
                block.header().parent_slot
            )));
        }
        if predecessor_blocks.next_block().is_some() {
            return Err(ArchiveIntegrityError::Invalid(
                "predecessor final-block range has extra rows".to_owned(),
            ));
        }
        return Ok((boundary_hash, Some(expected_row.slot), 0));
    }

    if predecessor.index().rows.len() < TAIL_RECORDS {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "predecessor index has {} rows, fewer than required tail {TAIL_RECORDS}",
            predecessor.index().rows.len()
        )));
    }
    let tail_raw = reader.source().read_all_bounded(
        ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
        ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN + TAIL_RECORDS * TAIL_RECORD_BYTES,
    )?;
    let tail = if is_prev_blockhash_tail_v3(&tail_raw) {
        let entries = decode_prev_blockhash_tail_v3(&tail_raw, epoch, slots_per_epoch)
            .map_err(|e| ArchiveIntegrityError::Invalid(format!("invalid BZPHT001 tail: {e}")))?;
        if entries.len() != TAIL_RECORDS {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "predecessor BZPHT001 tail has {} rows, expected {TAIL_RECORDS}",
                entries.len()
            )));
        }
        &tail_raw[ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN..]
    } else if tail_raw.len() != TAIL_RECORDS * TAIL_RECORD_BYTES {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "predecessor tail has {} bytes, expected {}",
            tail_raw.len(),
            TAIL_RECORDS * TAIL_RECORD_BYTES
        )));
    } else {
        tail_raw.as_slice()
    };
    let (predecessor_size, predecessor_offset) = read_predecessor_registry_size_and_offset(
        predecessor,
        expected_predecessor_epoch,
        slots_per_epoch,
    )?;
    let hash_span = (TAIL_RECORDS * HASH_BYTES) as u64;
    if predecessor_size < hash_span || predecessor_size % HASH_BYTES as u64 != 0 {
        return Err(ArchiveIntegrityError::Invalid(format!(
            "predecessor blockhash registry size {predecessor_size} cannot supply {TAIL_RECORDS} hashes"
        )));
    }
    let predecessor_hashes = predecessor.source().read_range(
        ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
        predecessor_size - hash_span,
        hash_span as usize,
    )?;
    let first_slot = expected_predecessor_epoch
        .checked_mul(slots_per_epoch)
        .ok_or_else(|| {
            ArchiveIntegrityError::Invalid("predecessor slot range overflow".to_owned())
        })?;
    let slot_end = epoch.checked_mul(slots_per_epoch).ok_or_else(|| {
        ArchiveIntegrityError::Invalid("predecessor slot range overflow".to_owned())
    })?;
    let predecessor_tail_start = predecessor.index().rows.len() - TAIL_RECORDS;
    let predecessor_rows = &predecessor.index().rows[predecessor_tail_start..];
    let mut predecessor_blocks = predecessor.borrowed_blocks_without_rewards_range(
        predecessor_tail_start..predecessor.index().rows.len(),
    )?;
    for (record, expected_row) in predecessor_rows.iter().enumerate() {
        let tail_offset = record * TAIL_RECORD_BYTES;
        let hash_offset = record * HASH_BYTES;
        if tail[tail_offset..tail_offset + HASH_BYTES]
            != predecessor_hashes[hash_offset..hash_offset + HASH_BYTES]
        {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "predecessor tail hash mismatch at record {record}"
            )));
        }
        let slot = u64::from_le_bytes(
            tail[tail_offset + HASH_BYTES..tail_offset + TAIL_RECORD_BYTES]
                .try_into()
                .expect("tail slot is 8 bytes"),
        );
        if slot < first_slot || slot >= slot_end {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "predecessor tail record {record} slot {slot} is outside {first_slot}..{slot_end}"
            )));
        }
        let expected_slot = expected_row.slot;
        if slot != expected_slot {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "predecessor tail record {record} has slot {slot}, predecessor index has {expected_slot}"
            )));
        }
        let block = predecessor_blocks.next_block().ok_or_else(|| {
            ArchiveIntegrityError::Invalid(format!(
                "predecessor block stream ended before tail record {record}"
            ))
        })??;
        if block.uses_owned_fallback() {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "predecessor tail record {record} used an owned outer-schema fallback"
            )));
        }
        if block.index_row.block_id != expected_row.block_id
            || block.index_row.slot != expected_row.slot
            || (!predecessor.is_definitive_v3()
                && block.index_row.tx_count != expected_row.tx_count)
            || block.header().slot != expected_slot
        {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "predecessor tail record {record} block identity differs from its index row"
            )));
        }
        let row_position = predecessor_tail_start + record;
        let expected_id = u32::try_from(
            u64::try_from(row_position)
                .ok()
                .and_then(|position| position.checked_add(predecessor_offset))
                .ok_or_else(|| {
                    ArchiveIntegrityError::Invalid(
                        "predecessor tail blockhash id overflow".to_owned(),
                    )
                })?,
        )
        .map_err(|_| {
            ArchiveIntegrityError::Invalid("predecessor tail blockhash id exceeds u32".to_owned())
        })?;
        if block.header().blockhash_id != expected_id {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "predecessor tail record {record} has blockhash_id {}, expected {expected_id}",
                block.header().blockhash_id
            )));
        }
        let expected_previous_id = expected_id.saturating_sub(1);
        if block.header().previous_blockhash_id != expected_previous_id {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "predecessor tail record {record} has previous_blockhash_id {}, expected {expected_previous_id}",
                block.header().previous_blockhash_id
            )));
        }
        if row_position > 0 {
            let expected_parent = predecessor.index().rows[row_position - 1].slot;
            if block.header().parent_slot != expected_parent {
                return Err(ArchiveIntegrityError::Invalid(format!(
                    "predecessor tail record {record} has parent_slot {}, expected {expected_parent}",
                    block.header().parent_slot
                )));
            }
        } else if expected_predecessor_epoch == 0 && block.header().parent_slot != 0 {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "epoch-0 predecessor first block has parent_slot {}, expected 0",
                block.header().parent_slot
            )));
        }
    }
    if predecessor_blocks.next_block().is_some() {
        return Err(ArchiveIntegrityError::Invalid(
            "predecessor tail block stream has extra rows".to_owned(),
        ));
    }
    let start = (TAIL_RECORDS - 1) * TAIL_RECORD_BYTES;
    Ok((
        tail[start..start + HASH_BYTES]
            .try_into()
            .expect("tail hash is 32 bytes"),
        Some(predecessor_rows.last().expect("300 rows checked").slot),
        TAIL_RECORDS as u64,
    ))
}

fn blockhash_at(
    bytes: &[u8],
    block_position: usize,
    registry_offset: u64,
) -> IntegrityResult<[u8; HASH_BYTES]> {
    let record = u64::try_from(block_position)
        .ok()
        .and_then(|position| position.checked_add(registry_offset))
        .ok_or_else(|| ArchiveIntegrityError::Invalid("blockhash position overflow".to_owned()))?;
    let start = usize::try_from(record)
        .ok()
        .and_then(|record| record.checked_mul(HASH_BYTES))
        .ok_or_else(|| ArchiveIntegrityError::Invalid("blockhash offset overflow".to_owned()))?;
    let end = start
        .checked_add(HASH_BYTES)
        .ok_or_else(|| ArchiveIntegrityError::Invalid("blockhash range overflow".to_owned()))?;
    bytes
        .get(start..end)
        .ok_or_else(|| {
            ArchiveIntegrityError::Invalid(format!("blockhash registry has no record {record}"))
        })?
        .try_into()
        .map_err(|_| ArchiveIntegrityError::Invalid("blockhash row is not 32 bytes".to_owned()))
}

fn required_pinned_file(source: &PinnedLocalRangeSource, object: &str) -> IntegrityResult<File> {
    source.pinned_file_clone(object)?.ok_or_else(|| {
        ArchiveIntegrityError::Invalid(format!("required integrity object {object} is missing"))
    })
}

fn read_exact_at_reusing(
    file: &File,
    object: &str,
    offset: u64,
    length: usize,
    bytes: &mut Vec<u8>,
) -> IntegrityResult<()> {
    if bytes.len() < length {
        bytes.resize(length, 0);
    } else {
        bytes.truncate(length);
    }
    let mut read = 0usize;
    while read < length {
        let count = file
            .read_at(&mut bytes[read..], offset + read as u64)
            .map_err(|source| ArchiveIntegrityError::Io {
                object: std::borrow::Cow::Owned(object.to_owned()),
                source,
            })?;
        if count == 0 {
            return Err(ArchiveIntegrityError::Invalid(format!(
                "short read for {object}: got {read} bytes, expected {length}"
            )));
        }
        read += count;
    }
    Ok(())
}

#[inline]
fn recompute_entry_hash_reusing_scratch(job: &EntryJob<'_>) -> [u8; HASH_BYTES] {
    recompute_entry_hash(job)
}

fn recompute_entry_hash(job: &EntryJob<'_>) -> [u8; HASH_BYTES] {
    let mut hash = job.start_hash;
    hash_chain(&mut hash, job.num_hashes.saturating_sub(1));
    if job.transaction_count == 0 {
        if job.num_hashes == 0 {
            job.start_hash
        } else {
            hash_one(&hash)
        }
    } else {
        let mut mixin = SignatureMixinBuilder::new();
        for signature in job.signatures.chunks_exact(SIGNATURE_BYTES) {
            let signature: &[u8; SIGNATURE_BYTES] = signature
                .try_into()
                .expect("signature chunks are exactly 64 bytes");
            mixin
                .push_signature(signature)
                .expect("admitted signature count fits the fixed replay frontier");
        }
        let mixin = mixin.finish();
        hash_pair(&hash, &mixin)
    }
}

#[inline]
fn hash_one(value: &[u8; HASH_BYTES]) -> [u8; HASH_BYTES] {
    Sha256::digest(value).into()
}

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

fn hash_chain(hash: &mut [u8; HASH_BYTES], count: u64) {
    if count == 0 {
        return;
    }
    let mut block = [0u8; 64];
    block[32] = 0x80;
    block[62] = 0x01;
    for _ in 0..count {
        block[..HASH_BYTES].copy_from_slice(hash);
        let mut state = SHA256_IV;
        compress256(&mut state, core::slice::from_ref(&block));
        for (output, word) in hash.chunks_exact_mut(4).zip(state) {
            output.copy_from_slice(&word.to_be_bytes());
        }
    }
}

#[inline]
fn hash_pair(left: &[u8; HASH_BYTES], right: &[u8; HASH_BYTES]) -> [u8; HASH_BYTES] {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

fn hex32(value: &[u8; HASH_BYTES]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(64);
    for byte in value {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn duration_millis(duration: Duration) -> u64 {
    duration.as_millis().min(u128::from(u64::MAX)) as u64
}
