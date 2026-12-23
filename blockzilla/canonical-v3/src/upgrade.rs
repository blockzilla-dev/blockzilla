use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
use std::fs::File;
use std::hash::{BuildHasherDefault, Hasher};
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use blockzilla_archive_v2::{
    ARCHIVE_V2_BLOCK_INDEX_FILE, ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE, ARCHIVE_V2_BLOCKS_FILE,
    ARCHIVE_V2_GENERATION_MANIFEST_FILE, ARCHIVE_V2_GENESIS_BIN_FILE, ARCHIVE_V2_META_FILE,
    ARCHIVE_V2_POH_FILE, ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE, ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE, ARCHIVE_V2_SHREDDING_FILE, ARCHIVE_V2_SIGNATURES_FILE,
    ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX, ARCHIVE_V2_TX_FLAG_HAS_ERROR,
    ARCHIVE_V2_TX_FLAG_HAS_INNER_IX, ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES,
    ARCHIVE_V2_TX_FLAG_HAS_LOGS, ARCHIVE_V2_TX_FLAG_HAS_METADATA,
    ARCHIVE_V2_TX_FLAG_HAS_RETURN_DATA, ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES,
    ARCHIVE_V2_TX_FLAG_MESSAGE_V0, ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK,
    ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK, ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
    ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO, ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN,
    ARCHIVE_V3_BLOCKS_FILE, ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE,
    ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_SCHEMA_VERSION,
    ARCHIVE_V3_ENCODER_RULES_V6_DEFINITIVE, ARCHIVE_V3_FRAME0_VERSION_V6,
    ARCHIVE_V3_GENERATION_FORMAT_VERSION, ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD,
    ARCHIVE_V3_HOT_INDEX_VERSION, ARCHIVE_V3_REGISTRY_ORDER_FIRST_SEEN,
    ARCHIVE_V3_REGISTRY_ORDER_USAGE_SORTED, ARCHIVE_V3_SLOT_OFFSETS_FILE,
    ARCHIVE_V3_SLOT_OFFSETS_MAX_SHARDS, ARCHIVE_V3_SLOT_OFFSETS_REWARDS_EMPTY,
    ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE, ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY,
    ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN_V4, ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_FLAG_HAS_CONSENSUS_META,
    ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_FLAG_HAS_VOTE_LANE,
    ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_FLAG_INCOMPLETE_METADATA,
    ARCHIVE_V3_SLOT_OFFSETS_SHARD_MAX_BYTES, ARCHIVE_V3_SLOT_OFFSETS_V4_FLAG_FIRST_SEEN_REGISTRY,
    ARCHIVE_V3_SLOT_OFFSETS_V4_FLAG_HAS_REPLAY_BACKFILLED_METADATA,
    ARCHIVE_V3_SLOT_OFFSETS_VERSION_V4, ARCHIVE_V3_STORED_FRAMES_FULL,
    ARCHIVE_V3_TX_FLAG_INNER_IX_REPLAY_BACKFILLED, ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED,
    ARCHIVE_V3_TX_FLAG_METADATA_REPLAY_BACKFILLED,
    ARCHIVE_V3_TX_FLAG_TOKEN_BALANCES_REPLAY_BACKFILLED, ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN,
    ARCHIVE_V3_VOTE_HASH_ROW_LEN_BANK_ONLY, ARCHIVE_V3_VOTE_HASH_ROW_LEN_DUAL,
    ARCHIVE_V3_ZSTD_LEVEL, ArchiveV2GenerationFile, ArchiveV2HotBlockBlob, ArchiveV2HotBlockHeader,
    ArchiveV2HotBlockIndexRow, ArchiveV2HotInstruction, ArchiveV2HotInstructionData,
    ArchiveV2HotMessagePayload, ArchiveV2HotMetaRecord, ArchiveV2HotTxRow, ArchiveV2VoteHashRef,
    ArchiveV2VoteStateUpdate, ArchiveV2WireReferenceClass, ArchiveV2WireRewriteLimits,
    ArchiveV2WireRewriteVisitor, ArchiveV3BlockhashRegistryHeader, ArchiveV3Frame0Context,
    ArchiveV3Frame0V6, ArchiveV3GenerationManifest, ArchiveV3PohWriter, ArchiveV3SeedProvenance,
    ArchiveV3SlotOffsetsEntry, ArchiveV3SlotOffsetsHeader, ArchiveV3SlotOffsetsRow,
    ArchiveV3VoteHashRegistryHeader, BorrowedArchiveV2HotBlockBlob, CAR_SLOT_META_FILE,
    CanonicalVoteHashSlot, FRAME0_SIDECAR_DATA, PohRecordSchema, ReplayMetadataOverlayReader,
    ReplayMetadataOverlayRecord, ReplayOverlayProvenance, V3BlockPrescan, V3CompactIxProgramKeys,
    V3DecodeScratch, V3EncodeOptions, V3KeyScanScratch, V3KeySource, V3PubkeyIdRemap,
    V3PubkeyRemap, V6BlockContext, V6DecodeScratch, V6EncodeScratch, V6Frame0VerifyScratch,
    WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY,
    WINCODE_ARCHIVE_V3_FLAG_HAS_REPLAY_BACKFILLED_METADATA, WINCODE_ARCHIVE_V3_VERSION,
    WincodeArchiveV2Genesis, WincodeArchiveV2Header, WincodeArchiveV2PohRecord,
    WincodeArchiveV2PohRecordLegacyNoSignatureCount, WincodeArchiveV2ShreddingRecord,
    archive_v3_blocks_shard_file_name, compact_hot_message_raw_instructions_in_place,
    compute_archive_v3_generation_digest, decode_archive_v2_historical_source_metadata_owned,
    decode_merged_blockhash_registry_header_v3, decode_poh_v3_header,
    decode_prev_blockhash_tail_v3, decode_shredding_v3_header,
    decode_v3_concat_uncompressed_with_keys_and_scratch, decode_v6_frame0, decode_v6_frame0_into,
    decode_v6_frames_to_hot_block_into, decode_vote_hash_registry_header_v2,
    decode_vote_hash_row_v2, definitive_v3_nas_required_files_for_shards,
    deserialize_archive_v2_hot_block_blob, deserialize_archive_v2_hot_block_blob_borrowed_current,
    deserialize_archive_v2_poh_record_with_schema, deserialize_archive_v3_hot_block_blob,
    empty_hot_block_blob, encode_frame0_v3_header_with_build_id,
    encode_merged_blockhash_registry_v3, encode_slot_offsets_v3_header, encode_slot_offsets_v4_row,
    encode_v6_frames_from_hot_block_into_scratch, encode_v6_frames_from_v2_blob_into_scratch,
    encode_vote_hash_registry_header_v2, encode_vote_hash_row_v2, frame0_v3_data_offset,
    frame0_v3_expected_file_len, hot_block_empty_logs_and_inner_ix_gaps,
    hot_block_has_incomplete_metadata, interleave_sigs_by_vote_bitmap,
    is_consensus_vote_instruction_data, is_consensus_vote_metadata_eligible,
    is_consensus_vote_raw_bytes, is_merged_blockhash_registry_v3, is_poh_v3_header,
    is_prev_blockhash_tail_v3, is_shredding_v3_header, is_v3_frame0,
    is_valid_archive_v3_zstd_level, is_vote_hash_registry_v2, parse_slot_offsets_v3_file,
    read_archive_hot_block_index_file_with_version, render_canonical_hot_instruction_data_into,
    rewrite_archive_v2_current_metadata_wire, rewrite_archive_v2_hot_message_wire,
    scan_v2_blob_pubkeys_ordered, scan_v2_blob_pubkeys_ordered_with_prescan,
    serialize_archive_v3_hot_block_blob, slot_offsets_v3_shard_lengths,
    split_v6_frame_c_compressed, try_compact_canonical_vote_instruction_data_raw_hashes,
    verify_v6_frame0_filters_against_block_with_scratch,
    wire_message_equal_with_remap_and_bh_shift_ex, wire_metadata_equal_with_remap,
};
use blockzilla_compact::{CompactMetaV1, OwnedCompactRecentBlockhash};
use blockzilla_compact_v2_reader::{
    COMPACT_V2_CURRENT_MESSAGE_SCHEMA_MARKER_FILE, COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE,
    COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_FILE, CompactV2MessageSchema, MmapPubkeyRegistry,
    advise_file_dontneed_range, advise_file_sequential, decode_compact_v2_message,
};
use blockzilla_primitives::{
    CompactPubkey, VOTE_PROGRAM_ID,
    framed::{read_u32_varint, write_u32_varint},
    historical_source_wincode_leb128_config, wincode_leb128_config,
};
use blockzilla_registry::{FileBackedKeyIndex, KeyIndex};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::audit::{infer_epoch_from_dir, read_leb_frame, read_leb_frame_into, sha256_hex_file};
use crate::car_repair::CarRepairOverlay;

/// Mainnet epochs whose V2 source contains empty log lists (`Some([])`) instead of `None`
/// despite missing logs (`I3`). Only these epochs treat an empty log list as absent during
/// replay overlay merging (epochs 96..=125 have genuine empty vote log lists).
const MAINNET_EMPTY_LOGS_AS_ABSENT_EPOCHS: [u64; 7] = [150, 151, 152, 154, 155, 157, 289];
/// Mainnet epoch whose V2 source contains empty CPI lists (`Some([])`) despite missing CPI
/// records (`I3`/`I6`).
const MAINNET_EMPTY_INNER_IX_AS_ABSENT_EPOCHS: [u64; 1] = [157];
/// Mainnet epochs with partial-epoch gaps where missing logs and CPI data were stored as empty
/// lists (`Some([])`) (`D2`): blocks whose transactions all have empty/absent logs and inner
/// instructions are treated as absent during replay merge and tagged with row bit 27 (`I6`).
const MAINNET_PARTIAL_GAP_EPOCHS: [u64; 3] = [148, 156, 158];

/// Hardcoded per-epoch source message grammar table (`I5.4`): avoids silent reliance on
/// marker files that are absent in historical mainnet V2 directories.
#[inline]
fn keys_as_bytes(keys: &[[u8; 32]]) -> &[u8] {
    if keys.is_empty() {
        return &[];
    }
    // SAFETY: `[u8; 32]` has alignment 1 and no padding.
    unsafe { std::slice::from_raw_parts(keys.as_ptr().cast::<u8>(), keys.len() * 32) }
}

pub fn default_message_schema_for_epoch(cluster_id: &str, epoch: u64) -> CompactV2MessageSchema {
    if cluster_id == "mainnet-beta" && epoch <= 2 {
        CompactV2MessageSchema::May24PreUnknownFallbacks
    } else {
        CompactV2MessageSchema::Current
    }
}

pub fn converter_version_string() -> String {
    format!(
        "{}+{}",
        env!("CARGO_PKG_VERSION"),
        env!("BLOCKZILLA_GIT_REV")
    )
}

/// Sync a regular file to stable storage before an atomic rename (`I11`).
pub(crate) fn fsync_file(path: &Path) -> Result<()> {
    File::open(path)
        .with_context(|| format!("open {} for fsync", path.display()))?
        .sync_all()
        .with_context(|| format!("fsync {}", path.display()))?;
    Ok(())
}

/// Sync a directory fd to stable storage on Unix (no-op on non-Unix) (`I11`).
pub(crate) fn fsync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Sync all regular files inside `dir` and then sync `dir` itself prior to atomic promote (`I11`).
pub(crate) fn fsync_dir_files_and_dir(dir: &Path) -> Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("read_dir {}", dir.display()))? {
        let entry = entry?;
        let p = entry.path();
        if entry.file_type()?.is_file() {
            fsync_file(&p)?;
        }
    }
    fsync_dir(dir)
}

/// Sync `path`'s parent directory after an atomic rename (`I11`).
pub(crate) fn fsync_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fsync_dir(parent)?;
    }
    Ok(())
}

const HISTORICAL_GENESIS_TAG: u8 = 4;
const DONTNEED_FLUSH_BYTES: u64 = 64 << 20;
const READ_CHUNK_TARGET_BYTES: usize = 16 << 20;
const READ_CHUNK_MAX_BLOCKS: usize = 256;
const WORK_SLICE_BLOCKS: usize = 16;
const READER_POOL_BUFFERS: usize = 4;
const WRITER_BUF_CAPACITY: usize = 16 << 20;
const SIDECAR_BUF_CAPACITY: usize = 4 << 20;
const COPY_STREAM_BUF_BYTES: usize = 8 << 20;
const SIG_PREFETCH_CHUNK_BYTES: usize = 16 << 20;
const SIG_PREFETCH_BUFFERS: usize = 4;
const ASYNC_WRITER_CHUNK_BYTES: usize = 16 << 20;
const ASYNC_WRITER_BUFFERS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SourceMessageSchemaOverride {
    #[default]
    Auto,
    Current,
    May24PreUnknownFallbacks,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RegistryOrderMode {
    /// Preserve source registry order (1-pass fast path) when valid; rebuild usage-sorted if unsorted.
    #[default]
    Preserve,
    /// Ensure output registry is strictly usage-sorted (preserving existing valid usage-sorted in 1-pass unless `preserve_registry_order == false`).
    UsageSorted,
    /// Build chronological `first-seen` registry via 1-pass pipelined converter, optionally seeded with top-N keys from `prev_epoch_dir`.
    FirstSeen,
}

#[derive(Debug, Clone)]
pub struct UpgradeOptions {
    pub source: PathBuf,
    pub target: PathBuf,
    pub epoch: Option<u64>,
    pub slots_per_epoch: Option<u64>,
    pub prev_epoch_dir: Option<PathBuf>,
    pub genesis_bin: Option<PathBuf>,
    pub external_poh: Option<PathBuf>,
    pub external_shredding: Option<PathBuf>,
    pub replay_metadata_overlay: Option<PathBuf>,
    /// Optional `BZCARR01` CAR repair overlay for `commission_bps` (epochs `1003..=1030`)
    /// and trailing log whitespace repairs (`I3`).
    pub car_repair_overlay: Option<PathBuf>,
    pub cluster_id: String,
    pub generation_id: Option<String>,
    pub source_message_schema: SourceMessageSchemaOverride,
    /// Canonical V3 zstd compression level (`3 | 6 | -1`; default `3`).
    pub zstd_level: i32,
    /// Emit 4-frame `V3-LocalIdx v2` (`COMPACT_HOT_PAYLOAD`, default `true`).
    pub compact_hot_payload: bool,
    /// Worker threads for parallel block conversion (`0` = auto `min(cpus, 8)`).
    pub threads: usize,
    /// Optional fast staging root (e.g. NVMe `/volume2/...`) for newly written files
    /// before moving to target volume and atomic promotion.
    pub staging_dir: Option<PathBuf>,
    /// Round-trip decode & assert byte-for-byte parity inside workers (default `true`).
    pub inline_verify: bool,
    /// Inline verification stride (`1` = every block, `N` = every Nth block plus first & last, `0` = off).
    pub verify_stride: u64,
    /// Defer SHA-256 hashing & `archive-v2-generation.json` until `seal` (skips reading `signatures.bin`).
    pub defer_manifest: bool,
    /// Hardlink unchanged files (`signatures.bin`, `vote_hash_registry.bin`, `registry.*` in 1-pass mode)
    /// when on the same filesystem, falling back to streaming copy across devices (default `true`).
    pub hardlink_unchanged: bool,
    /// Preserve existing valid `usage-sorted` or `first-seen` registry via 1-pass parallel fast path (default `true`).
    pub preserve_registry_order: bool,
    /// Target registry order mode (`Preserve`, `UsageSorted`, or `FirstSeen`).
    pub registry_order: RegistryOrderMode,
    /// Number of top-used keys from `prev_epoch_dir` to seed as IDs `1..=N` in `FirstSeen` mode (default `65_536` = `2 MiB` hot prefix, `0` = unseeded).
    pub seed_prev_epoch_top: usize,
    /// Optional separate directory to emit single-file `BZF003` `frame0.zstd` verbatim during conversion
    /// (zero extra CPU or disk reads; distinct from `target` for direct `bz-2` resolver mirror upload).
    pub emit_frame0_dir: Option<PathBuf>,
    /// Emit single-file `BZF003` `frame0.zstd` directly inside `target` (included in `generation.json`).
    pub emit_frame0: bool,
    /// Maximum byte size per Definitive V3 block shard (`blocks-NNN.zstd`).
    /// Default `ARCHIVE_V3_SLOT_OFFSETS_SHARD_MAX_BYTES` (`4,294,967,295 B` < 4 GiB);
    /// set to `0` to emit monolithic `blocks.zstd`.
    pub shard_max_bytes: u64,
}

impl Default for UpgradeOptions {
    fn default() -> Self {
        Self {
            source: PathBuf::new(),
            target: PathBuf::new(),
            epoch: None,
            slots_per_epoch: None,
            prev_epoch_dir: None,
            genesis_bin: None,
            external_poh: None,
            external_shredding: None,
            replay_metadata_overlay: None,
            car_repair_overlay: None,
            cluster_id: "mainnet-beta".to_owned(),
            generation_id: None,
            source_message_schema: SourceMessageSchemaOverride::Auto,
            zstd_level: ARCHIVE_V3_ZSTD_LEVEL,
            compact_hot_payload: true,
            threads: 0,
            staging_dir: None,
            inline_verify: true,
            verify_stride: 1,
            defer_manifest: false,
            hardlink_unchanged: true,
            preserve_registry_order: true,
            registry_order: RegistryOrderMode::Preserve,
            seed_prev_epoch_top: 65_536,
            emit_frame0_dir: None,
            emit_frame0: false,
            shard_max_bytes: ARCHIVE_V3_SLOT_OFFSETS_SHARD_MAX_BYTES,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpgradeReport {
    pub epoch: u64,
    pub source: String,
    pub target: String,
    pub definitive_v3: bool,
    pub shard_count: u16,
    pub early_v3_spliced: bool,
    pub vote_hash_row_len: u8,
    pub frame0_emitted: bool,
    pub block_count: u64,
    pub transaction_count: u64,
    pub registry_entries: usize,
    pub zstd_level: i32,
    pub compact_hot_payload: bool,
    pub registry_order: String,
    pub fast_path_one_pass: bool,
    pub inline_verified_blocks: u64,
    pub manifest_deferred: bool,
    pub replay_overlay_records_merged: u64,
    pub replay_metadata_txs: u64,
    pub replay_inner_ix_txs: u64,
    pub replay_logs_txs: u64,
    pub replay_token_balances_txs: u64,
    pub car_repair_rewards_bps_applied: u64,
    pub car_repair_log_txs_applied: u64,
    pub converter_version: String,
    pub blockhash_shift_applied: i32,
    pub generation_digest: String,
}

struct StagingCleanup {
    path: PathBuf,
    armed: bool,
}

impl Drop for StagingCleanup {
    fn drop(&mut self) {
        if self.armed && self.path.exists() {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

pub fn upgrade_epoch(options: UpgradeOptions) -> Result<UpgradeReport> {
    ensure!(options.source.is_dir(), "source directory does not exist");
    ensure!(
        !options.target.exists(),
        "refusing to overwrite existing target {}",
        options.target.display()
    );
    ensure!(
        is_valid_archive_v3_zstd_level(options.zstd_level),
        "Canonical V3 zstd_level must be 3, 6, or -1, got {}",
        options.zstd_level
    );
    ensure!(
        options.compact_hot_payload,
        "Definitive V3 requires 4-frame BZV3 v4 (COMPACT_HOT_PAYLOAD); --legacy-single-frame is unsupported"
    );
    ensure!(
        options.shard_max_bytes <= ARCHIVE_V3_SLOT_OFFSETS_SHARD_MAX_BYTES,
        "shard_max_bytes {} exceeds 4 GiB limit {}",
        options.shard_max_bytes,
        ARCHIVE_V3_SLOT_OFFSETS_SHARD_MAX_BYTES
    );
    let threads = if options.threads == 0 {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(4)
            .clamp(1, 8)
    } else {
        options.threads
    };

    if let Some(ref f0_dir) = options.emit_frame0_dir {
        ensure!(
            f0_dir != &options.target,
            "--emit-frame0-dir must be distinct from --target (pass --emit-frame0 to write frame0.zstd inside --target)"
        );
    }
    // `N11`: fail closed instead of producing an unsealable directory.
    ensure!(
        !(options.defer_manifest && options.replay_metadata_overlay.is_some()),
        "--defer-manifest cannot be combined with --replay-metadata-overlay because `seal` cannot infer replay provenance (N11)"
    );

    let slots_per_epoch = options.slots_per_epoch.unwrap_or(432_000);
    ensure!(slots_per_epoch > 0, "slots_per_epoch must be positive");

    // Detect source archive format: Definitive V3 (`slot_offsets.bin` + `blocks.zstd`),
    // Early V3 (`archive-v2-blocks.index` v3 + `archive-v2-blocks.zstd`), or V2.
    let src_slot_offsets_path = options.source.join(ARCHIVE_V3_SLOT_OFFSETS_FILE);
    let is_src_definitive_v3 = src_slot_offsets_path.exists();

    let (
        src_rows,
        _src_zstd_level,
        is_src_v3,
        is_src_compact_v3,
        src_is_first_seen,
        src_has_replay_flag,
        mut src_genesis,
        genesis_compatible_preserve,
        src_blocks,
        sig_layout,
        src_slot_offsets,
        epoch,
    ) = if is_src_definitive_v3 {
        let so_bytes = std::fs::read(&src_slot_offsets_path)
            .with_context(|| format!("read {}", src_slot_offsets_path.display()))?;
        let (so_hdr, so_entries) =
            parse_slot_offsets_v3_file(&so_bytes).map_err(anyhow::Error::msg)?;
        ensure!(!so_entries.is_empty(), "source Definitive V3 has 0 blocks");
        let epoch = options.epoch.unwrap_or(u64::from(so_hdr.epoch));
        ensure!(
            u64::from(so_hdr.epoch) == epoch,
            "source BZSLOF3! epoch {} != requested {epoch}",
            so_hdr.epoch
        );
        ensure!(
            u64::from(so_hdr.slot_count) == slots_per_epoch,
            "source BZSLOF3! slot_count {} != slots_per_epoch {slots_per_epoch}",
            so_hdr.slot_count
        );
        let expected_shard_lens =
            slot_offsets_v3_shard_lengths(&so_hdr, &so_entries).map_err(anyhow::Error::msg)?;
        let src_block_paths: Vec<PathBuf> = if so_hdr.sharded_blocks() {
            ensure!(
                !options.source.join(ARCHIVE_V3_BLOCKS_FILE).exists(),
                "source sharded Definitive V3 also contains monolithic {ARCHIVE_V3_BLOCKS_FILE}"
            );
            let mut paths = Vec::with_capacity(usize::from(so_hdr.shard_count));
            for (sid, &expected_len) in expected_shard_lens.iter().enumerate() {
                let p = options
                    .source
                    .join(archive_v3_blocks_shard_file_name(sid as u16));
                let actual_len = std::fs::metadata(&p)
                    .with_context(|| format!("stat {}", p.display()))?
                    .len();
                ensure!(
                    actual_len == expected_len,
                    "source {} bytes {actual_len} != BZSLOF3! {expected_len}",
                    p.display()
                );
                paths.push(p);
            }
            paths
        } else {
            let p = options.source.join(ARCHIVE_V3_BLOCKS_FILE);
            let actual_blocks_bytes = std::fs::metadata(&p)
                .with_context(|| format!("stat {}", p.display()))?
                .len();
            ensure!(
                actual_blocks_bytes == so_hdr.blocks_bytes,
                "source blocks.zstd bytes {actual_blocks_bytes} != BZSLOF3! header {}",
                so_hdr.blocks_bytes
            );
            vec![p]
        };

        let mut rows = Vec::with_capacity(so_entries.len());
        let mut row_shards = if so_hdr.sharded_blocks() {
            Vec::with_capacity(so_entries.len())
        } else {
            Vec::new()
        };
        let mut sig_entries = Vec::with_capacity(so_entries.len());
        let mut sig_ord = 0u64;
        for entry in &so_entries {
            let frames_len = entry.row.frames_len().map_err(anyhow::Error::msg)?;
            let sid = entry.row.shard_id(&so_hdr).unwrap_or(0);
            let byte_off = entry.row.byte_offset(&so_hdr);
            let comp_len = if so_hdr.is_v4() {
                entry
                    .row
                    .compressed_len_for(&so_hdr)
                    .map_err(anyhow::Error::msg)?
            } else {
                frames_len
            };
            rows.push(ArchiveV2HotBlockIndexRow {
                block_id: entry.row.block_id,
                slot: entry.slot,
                compressed_offset: byte_off,
                compressed_len: comp_len,
                uncompressed_len: 0,
                tx_count: 0,
                first_tx_ordinal: 0,
                first_signature_ordinal: sig_ord,
                signature_count: entry.row.signature_count,
            });
            if so_hdr.sharded_blocks() {
                row_shards.push(sid);
            }
            if so_hdr.is_v4() && entry.row.has_vote_lane_v4() {
                sig_entries.push(SigSourceEntry::SplitV4 {
                    file_idx: sid,
                    span_offset: byte_off,
                    slot: entry.slot,
                    f0_len: entry.row.f0_len,
                    main_frames_len: frames_len,
                    main_sig_count: entry.row.signature_count,
                    c_len: entry.row.c_len,
                });
            } else {
                sig_entries.push(SigSourceEntry::Contiguous {
                    file_idx: sid,
                    offset: byte_off + u64::from(frames_len),
                    sig_count: entry.row.signature_count,
                });
            }
            sig_ord += u64::from(entry.row.signature_count);
        }
        let sig_layout = SignatureSourceLayout {
            paths: src_block_paths.clone(),
            entries: sig_entries,
        };
        let src_blocks = SourceBlockFiles {
            paths: src_block_paths,
            row_shards,
        };
        let zstd_level = i32::from(so_hdr.zstd_level);
        let first_seen = so_hdr.first_seen_registry();
        let replay_flag = so_hdr.has_replay_backfilled_metadata();
        (
            rows,
            zstd_level,
            true,
            true,
            first_seen,
            replay_flag,
            None,
            true,
            src_blocks,
            sig_layout,
            Some((so_hdr, so_entries)),
            epoch,
        )
    } else {
        let idx_path = options.source.join(ARCHIVE_V2_BLOCK_INDEX_FILE);
        let (idx_ver, src_index) =
            read_archive_hot_block_index_file_with_version(File::open(&idx_path)?, &idx_path)?;
        ensure!(!src_index.rows.is_empty(), "source archive has 0 blocks");
        let is_src_v3 = idx_ver == ARCHIVE_V3_HOT_INDEX_VERSION;
        let is_src_compact_v3 =
            (src_index.flags & ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD) != 0;
        let epoch = options
            .epoch
            .or_else(|| infer_epoch_from_dir(&options.source))
            .unwrap_or_else(|| src_index.rows[0].slot / slots_per_epoch);

        let (src_header, src_genesis) =
            read_source_meta(&options.source.join(ARCHIVE_V2_META_FILE), epoch)?;
        let src_is_first_seen =
            (src_header.flags & WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY) != 0;
        let src_has_replay_flag = is_src_v3
            && (src_header.flags & WINCODE_ARCHIVE_V3_FLAG_HAS_REPLAY_BACKFILLED_METADATA) != 0;
        let genesis_compatible_preserve =
            src_genesis.is_none() || src_header.version == WINCODE_ARCHIVE_V3_VERSION;

        // Validate signatures.bin by metadata size only (never load 35 GB into RAM!).
        let src_sigs_path = options.source.join(ARCHIVE_V2_SIGNATURES_FILE);
        let sigs_file_len = std::fs::metadata(&src_sigs_path)
            .with_context(|| format!("stat {}", src_sigs_path.display()))?
            .len();
        ensure!(
            sigs_file_len.is_multiple_of(64),
            "signatures.bin not multiple of 64"
        );
        // I5.1: Validate contiguous V2 signature ordinals (zero gaps, zero overlaps, exact file size).
        let mut running_sig_ord = 0u64;
        for (row_idx, r) in src_index.rows.iter().enumerate() {
            ensure!(
                r.first_signature_ordinal == running_sig_ord,
                "source V2 index row {row_idx} (slot {}) non-contiguous first_signature_ordinal {} != expected {running_sig_ord}",
                r.slot,
                r.first_signature_ordinal
            );
            running_sig_ord = running_sig_ord
                .checked_add(u64::from(r.signature_count))
                .context("source V2 signature count overflow")?;
        }
        let expected_sigs = running_sig_ord;
        ensure!(
            sigs_file_len == expected_sigs * 64,
            "signatures.bin length mismatch ({sigs_file_len} != {})",
            expected_sigs * 64
        );
        let sig_entries: Vec<SigSourceEntry> = src_index
            .rows
            .iter()
            .map(|r| SigSourceEntry::Contiguous {
                file_idx: 0u16,
                offset: r.first_signature_ordinal * 64,
                sig_count: r.signature_count,
            })
            .collect();
        let sig_layout = SignatureSourceLayout {
            paths: vec![src_sigs_path],
            entries: sig_entries,
        };
        let src_blocks = SourceBlockFiles {
            paths: vec![options.source.join(ARCHIVE_V2_BLOCKS_FILE)],
            row_shards: Vec::new(),
        };
        let zstd_level = src_index.level;
        (
            src_index.rows,
            zstd_level,
            is_src_v3,
            is_src_compact_v3,
            src_is_first_seen,
            src_has_replay_flag,
            src_genesis,
            genesis_compatible_preserve,
            src_blocks,
            sig_layout,
            None,
            epoch,
        )
    };
    let block_count = src_rows.len() as u64;

    // Validate source registry width via stat() — only load into RAM on 2-pass slow path!
    let src_reg_path = options.source.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE);
    let src_reg_bytes_len = std::fs::metadata(&src_reg_path)
        .with_context(|| format!("stat {}", src_reg_path.display()))?
        .len();
    ensure!(
        src_reg_bytes_len.is_multiple_of(32),
        "source registry.bin width not multiple of 32"
    );
    let src_registry_entries = usize::try_from(src_reg_bytes_len / 32)
        .context("source registry entry count exceeds usize")?;

    let src_bh_path = options.source.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE);
    let src_bh_bytes = std::fs::read(&src_bh_path)?;
    ensure!(
        src_bh_bytes.len().is_multiple_of(32),
        "source blockhash_registry.bin width not multiple of 32"
    );
    let src_bh_is_bzbhr001 = is_merged_blockhash_registry_v3(&src_bh_bytes);
    let (src_bh_records, bh_shift, src_merged_tail): (
        Vec<[u8; 32]>,
        i32,
        Option<(Vec<[u8; 32]>, u64)>,
    ) = if src_bh_is_bzbhr001 {
        let hdr = decode_merged_blockhash_registry_header_v3(
            &src_bh_bytes,
            Some(epoch),
            slots_per_epoch,
        )?;
        ensure!(
            hdr.expected_file_bytes(block_count) == Some(src_bh_bytes.len() as u64),
            "source BZBHR001 blockhash_registry.bin length {} mismatches blocks {block_count} (tail_count={})",
            src_bh_bytes.len(),
            hdr.tail_count
        );
        let tail_count = usize::from(hdr.tail_count);
        let body = &src_bh_bytes[ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN..];
        let tail_hashes: Vec<[u8; 32]> = body[..tail_count * 32]
            .chunks_exact(32)
            .map(|c| c.try_into().unwrap())
            .collect();
        let start = if hdr.has_boundary_id_zero() && tail_count > 0 {
            (tail_count - 1) * 32
        } else {
            tail_count * 32
        };
        let records: Vec<[u8; 32]> = body[start..]
            .chunks_exact(32)
            .map(|c| c.try_into().unwrap())
            .collect();
        let shift = if hdr.has_boundary_id_zero() { 0 } else { 1 };
        (records, shift, Some((tail_hashes, hdr.prev_last_slot)))
    } else {
        let records: Vec<[u8; 32]> = src_bh_bytes
            .chunks_exact(32)
            .map(|c| c.try_into().unwrap())
            .collect();
        ensure!(
            records.len() as u64 == block_count || records.len() as u64 == block_count + 1,
            "source blockhash_registry count {} mismatches blocks {block_count}",
            records.len()
        );
        let shift = if records.len() as u64 == block_count {
            1
        } else {
            0
        };
        (records, shift, None)
    };

    let src_vote_hash_path = options.source.join(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE);

    // Prepare target-volume staging dir (for atomic rename + O(1) hardlinks) and optional NVMe work dir.
    let target_parent = options
        .target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(target_parent)?;
    let target_name = options
        .target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("epoch");
    let final_stage = target_parent.join(format!(
        ".{target_name}.canonical-v3-tmp.{}",
        std::process::id()
    ));
    if final_stage.exists() {
        std::fs::remove_dir_all(&final_stage)?;
    }
    std::fs::create_dir_all(&final_stage)?;
    let mut final_stage_guard = StagingCleanup {
        path: final_stage.clone(),
        armed: true,
    };

    let (work_stage, mut work_stage_guard) = if let Some(ref custom_staging) = options.staging_dir {
        std::fs::create_dir_all(custom_staging)?;
        let ws = custom_staging.join(format!(
            ".{target_name}.canonical-v3-work.{}",
            std::process::id()
        ));
        if ws.exists() {
            std::fs::remove_dir_all(&ws)?;
        }
        std::fs::create_dir_all(&ws)?;
        (
            ws.clone(),
            Some(StagingCleanup {
                path: ws,
                armed: true,
            }),
        )
    } else {
        (final_stage.clone(), None)
    };
    let use_separate_work_stage = options.staging_dir.is_some();

    // Resolve epoch boundary blockhash, tail, and genesis.bin.
    let resolved_bh = resolve_boundary_and_genesis(
        &options,
        epoch,
        slots_per_epoch,
        src_genesis.as_ref(),
        &src_bh_records,
        src_merged_tail.as_ref(),
        block_count,
    )?;
    let boundary_hash = resolved_bh.boundary_hash;
    let genesis_bytes_opt = resolved_bh.genesis_bytes;

    let source_bh_tail_slice = if bh_shift == 0 {
        ensure!(
            src_bh_records[0] == boundary_hash,
            "source boundary blockhash {} != expected {}",
            hex::encode(src_bh_records[0]),
            hex::encode(boundary_hash)
        );
        &src_bh_records[1..]
    } else {
        &src_bh_records[..]
    };

    // Emit unified self-describing 32-byte-aligned BZBHR001 `blockhash_registry.bin`
    // (eliminating separate `prev_blockhash_tail.bin` and duplicate boundary record).
    let bh_header = ArchiveV3BlockhashRegistryHeader {
        epoch,
        tail_count: u16::try_from(resolved_bh.tail_hashes.len())
            .context("BZBHR001 tail_count overflow")?,
        flags: ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO,
        prev_last_slot: resolved_bh.prev_last_slot,
    };
    let new_bh_raw = encode_merged_blockhash_registry_v3(
        &bh_header,
        &resolved_bh.tail_hashes,
        source_bh_tail_slice,
        slots_per_epoch,
    )?;
    let new_bh_sha = hex::encode(Sha256::digest(&new_bh_raw));
    let new_bh_len = new_bh_raw.len() as u64;

    // Determine source message schema using hardcoded mainnet table (`I5.4`) + optional marker.
    // Already-converted V3 sources (`is_src_v3`) always use `Current` schema.
    let src_msg_schema = match options.source_message_schema {
        SourceMessageSchemaOverride::Auto => {
            if is_src_v3
                || options
                    .source
                    .join(COMPACT_V2_CURRENT_MESSAGE_SCHEMA_MARKER_FILE)
                    .exists()
            {
                CompactV2MessageSchema::Current
            } else if options
                .source
                .join(COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_FILE)
                .exists()
            {
                CompactV2MessageSchema::May24PreUnknownFallbacks
            } else {
                default_message_schema_for_epoch(&options.cluster_id, epoch)
            }
        }
        SourceMessageSchemaOverride::Current => CompactV2MessageSchema::Current,
        SourceMessageSchemaOverride::May24PreUnknownFallbacks => {
            CompactV2MessageSchema::May24PreUnknownFallbacks
        }
    };
    let src_has_legacy_meta_marker = options
        .source
        .join(COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE)
        .exists();

    // I3: Load optional BZCARR01 CAR repair overlay (commission_bps + trailing log whitespace).
    let car_repair_overlay: Option<CarRepairOverlay> = match &options.car_repair_overlay {
        Some(path) => {
            let ov = CarRepairOverlay::load(path)?;
            ensure!(
                ov.epoch == epoch,
                "CAR repair overlay epoch {} != target epoch {epoch}",
                ov.epoch
            );
            Some(ov)
        }
        None => None,
    };

    // I10: Open optional BZRMO001 replay metadata overlay header ONLY (streamed in lockstep during
    // Pass 1 & Pass 2 to avoid loading 145–165 GiB of CompactMetaV1 records into RAM!).
    let overlay_provenance: Option<ReplayOverlayProvenance> = match &options.replay_metadata_overlay
    {
        Some(path) => {
            let file = BufReader::new(
                File::open(path).with_context(|| format!("open overlay {}", path.display()))?,
            );
            let reader = ReplayMetadataOverlayReader::open(file)?;
            let prov = reader.provenance().clone();
            ensure!(
                prov.epoch == epoch,
                "replay overlay epoch {} != target epoch {epoch}",
                prov.epoch
            );
            Some(prov)
        }
        None => None,
    };
    let has_replay_overlay = options.replay_metadata_overlay.is_some();

    // I3/I6/D2/G3/G4: Per-epoch historical gap policy for mainnet.
    let treat_empty_logs_as_absent = options.cluster_id == "mainnet-beta"
        && MAINNET_EMPTY_LOGS_AS_ABSENT_EPOCHS.contains(&epoch);
    let treat_empty_inner_ix_as_absent = options.cluster_id == "mainnet-beta"
        && MAINNET_EMPTY_INNER_IX_AS_ABSENT_EPOCHS.contains(&epoch);
    let mark_partial_gap_incomplete =
        options.cluster_id == "mainnet-beta" && MAINNET_PARTIAL_GAP_EPOCHS.contains(&epoch);
    let gap_policy = EpochGapPolicy {
        treat_empty_logs_as_absent,
        treat_empty_inner_ix_as_absent,
        mark_partial_gap_incomplete,
        mark_absent_logs_incomplete: treat_empty_logs_as_absent,
    };

    // I5.6: Compute deterministic source V2 digest for manifest provenance.
    let source_v2_digest =
        compute_source_v2_digest(&options.source, epoch, &src_bh_bytes, src_reg_bytes_len)?;

    // Open read-only mmap of source `registry.bin` (0 heap bytes!) for BZV3 v5 embedded-key patching (`O1`)
    // and CAR repair verification (`I3`).
    let src_reg_mmap = MmapPubkeyRegistry::open(
        &src_reg_path,
        u32::try_from(src_registry_entries).context("source registry entries overflow u32")?,
    )?;
    let src_reg_keys: &[[u8; 32]] = src_reg_mmap.as_keys_slice();

    // Validate PoH & shredding sidecar availability up front before spending time converting blocks.
    let src_poh = options
        .external_poh
        .clone()
        .unwrap_or_else(|| options.source.join(ARCHIVE_V2_POH_FILE));
    ensure!(
        src_poh.exists(),
        "missing PoH sidecar at {} (supply --external-poh)",
        src_poh.display()
    );
    let src_shred = options
        .external_shredding
        .clone()
        .unwrap_or_else(|| options.source.join(ARCHIVE_V2_SHREDDING_FILE));
    ensure!(
        src_shred.exists(),
        "missing shredding sidecar at {} (supply --external-shredding)",
        src_shred.display()
    );

    // Determine target registry order and pick the fastest exact pipeline.
    let effective_order = if !options.preserve_registry_order
        && options.registry_order == RegistryOrderMode::Preserve
    {
        RegistryOrderMode::UsageSorted
    } else {
        options.registry_order
    };
    let src_counts_path = options.source.join(ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE);
    let src_mphf_path = options.source.join(ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE);
    let base_fast_eligible = src_msg_schema == CompactV2MessageSchema::Current
        && overlay_provenance.is_none()
        && !has_replay_overlay
        && car_repair_overlay.is_none();
    // Note: when source MPHF is legacy v2 (8B tags), rebuild as compact v3 (1B tags, `O8`)
    // rather than hardlinking the bloated v2 MPHF.
    let src_mphf_is_compact_v3 = src_mphf_path.exists()
        && FileBackedKeyIndex::load(&src_mphf_path)
            .map(|idx| idx.is_compact_v3())
            .unwrap_or(false);
    let can_preserve_registry = options.preserve_registry_order
        && genesis_compatible_preserve
        && base_fast_eligible
        && src_counts_path.exists()
        && src_mphf_path.exists()
        && match effective_order {
            RegistryOrderMode::Preserve => {
                if src_is_first_seen {
                    validate_registry_counts_len_streaming(
                        &src_counts_path,
                        src_registry_entries as u64,
                    )
                    .unwrap_or(false)
                } else {
                    check_usage_sorted_streaming(&src_reg_path, &src_counts_path).unwrap_or(false)
                }
            }
            RegistryOrderMode::UsageSorted => {
                !src_is_first_seen
                    && check_usage_sorted_streaming(&src_reg_path, &src_counts_path)
                        .unwrap_or(false)
            }
            RegistryOrderMode::FirstSeen => {
                src_is_first_seen
                    && (epoch == 0 || options.seed_prev_epoch_top == 0 || is_src_v3)
                    && validate_registry_counts_len_streaming(
                        &src_counts_path,
                        src_registry_entries as u64,
                    )
                    .unwrap_or(false)
            }
        };

    let first_seen_fast_eligible = effective_order == RegistryOrderMode::FirstSeen
        && overlay_provenance.is_none()
        && !has_replay_overlay;
    let use_1pass_first_seen = !can_preserve_registry && first_seen_fast_eligible;
    let use_fast_2pass_sorted = !can_preserve_registry
        && !use_1pass_first_seen
        && base_fast_eligible
        && !src_has_legacy_meta_marker
        && !is_src_compact_v3;
    let used_fast_one_pass = can_preserve_registry || use_1pass_first_seen;

    let effective_verify_stride = if options.inline_verify {
        options.verify_stride
    } else {
        0
    };

    // `X15`: always hash emitted block shards inline so `build_id` is 100% content-addressed
    // and identical whether `--defer-manifest` is passed or not.
    let compute_blocks_sha = true;
    let emit_frame0_in_target = options.emit_frame0;
    let mut frame0_writer = if emit_frame0_in_target {
        Some(Frame0V3SidecarWriter::create(
            &work_stage,
            epoch,
            src_rows.len(),
        )?)
    } else if let Some(ref dir) = options.emit_frame0_dir {
        Some(Frame0V3SidecarWriter::create(dir, epoch, src_rows.len())?)
    } else {
        None
    };
    let mut slot_records = Vec::with_capacity(src_rows.len());

    let mut total_transactions = 0u64;
    let mut inline_verified_blocks = 0u64;
    let mut replay_overlay_records_merged = 0u64;
    let mut replay_metadata_txs = 0u64;
    let mut replay_inner_ix_txs = 0u64;
    let mut replay_logs_txs = 0u64;
    let mut replay_token_balances_txs = 0u64;
    let mut any_vote_refs = false;
    let mut seed_provenance: Option<ArchiveV3SeedProvenance> = None;

    let registry_entries: usize;
    let out_is_first_seen: bool;
    let emitted_blocks: EmittedBlocksFiles;
    let mut shredding_done = false;
    let early_v3_spliced = false;
    let mut precomputed_hashes: HashMap<String, (u64, String)> = HashMap::new();

    // `G1`: load source `vote_hash_registry.bin` rows (if present) and initialize the canonical
    // `(block, tx, ix)` first-hash-wins `vote_hash_registry.bin` builder used across all V3 paths.
    let src_vote_rows = load_source_vote_hash_rows(&src_vote_hash_path, epoch, block_count)?;
    let vote_src_id = lookup_source_program_id(
        &src_mphf_path,
        &src_reg_path,
        src_reg_keys,
        &VOTE_PROGRAM_ID,
    );
    let mut vote_hash_builder = CanonicalVoteHashBuilder::new(epoch, slots_per_epoch, &src_rows);

    if can_preserve_registry {
        // ===================================================================
        // PATH 1: 1-PASS PRESERVED-REGISTRY 3-STAGE PIPELINE
        // (Reader -> Persistent Zero-Alloc Workers -> Ordered Writer + Lockstep PoH)
        // Bounded < 350 MiB RSS, zero registry load, zero MPHF rebuild.
        // ===================================================================
        registry_entries = src_registry_entries;
        out_is_first_seen = src_is_first_seen;
        std::fs::write(
            work_stage.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE),
            &new_bh_raw,
        )?;
        precomputed_hashes.insert(
            ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE.to_owned(),
            (new_bh_len, new_bh_sha.clone()),
        );

        let vote_overrides_per_block = collect_epoch_vote_hash_plan(
            threads,
            &src_blocks,
            &src_rows,
            src_slot_offsets.as_ref(),
            is_src_v3,
            is_src_compact_v3,
            src_reg_keys,
            &src_vote_rows,
            vote_src_id,
            &mut vote_hash_builder,
        )?;
        let stats = run_parallel_encode_pipeline(
            epoch,
            threads,
            &src_blocks,
            &work_stage,
            options.shard_max_bytes,
            sig_layout,
            &src_poh,
            &work_stage.join(ARCHIVE_V2_POH_FILE),
            &src_rows,
            src_slot_offsets.as_ref(),
            is_src_v3,
            is_src_compact_v3,
            src_has_legacy_meta_marker,
            options.zstd_level,
            bh_shift,
            effective_verify_stride,
            compute_blocks_sha,
            gap_policy,
            &src_vote_rows,
            vote_overrides_per_block.as_deref(),
            V3PubkeyRemap::default(),
            src_reg_keys,
            Some(src_reg_keys),
            "1-pass",
            &mut slot_records,
            frame0_writer.as_mut(),
        )?;
        emitted_blocks = stats.emitted_blocks;
        total_transactions = stats.total_transactions;
        inline_verified_blocks = stats.inline_verified_blocks;
        any_vote_refs = stats.any_vote_refs;

        // Hardlink unchanged registry files directly into final_stage (same volume as target!).
        hard_link_or_copy(
            &src_reg_path,
            &final_stage.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE),
            options.hardlink_unchanged,
        )?;
        hard_link_or_copy(
            &src_counts_path,
            &final_stage.join(ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE),
            options.hardlink_unchanged,
        )?;
        if src_mphf_is_compact_v3 {
            hard_link_or_copy(
                &src_mphf_path,
                &final_stage.join(ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE),
                options.hardlink_unchanged,
            )?;
        } else {
            let new_mphf = KeyIndex::build_from_registry_file_low_memory_v3_with_threads(
                &src_reg_path,
                Some(threads),
            )?;
            new_mphf.write_v3(&work_stage.join(ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE))?;
        }
    } else if use_1pass_first_seen {
        // ===================================================================
        // PATH 2: 1-PASS PIPELINED FIRST-SEEN (+ TOP-N SEED) CONVERTER
        // Single read & single decompression of source blocks; lock-free write-once
        // old_id -> new_id remap; 16-bucket low-RAM registry scatter + mmap MPHF.
        // ===================================================================
        out_is_first_seen = true;
        std::fs::write(
            work_stage.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE),
            &new_bh_raw,
        )?;
        precomputed_hashes.insert(
            ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE.to_owned(),
            (new_bh_len, new_bh_sha.clone()),
        );

        let seed_keys = if epoch >= 1 && options.seed_prev_epoch_top > 0 {
            let prev_dir = options.prev_epoch_dir.as_ref().with_context(|| {
                format!(
                    "epoch {epoch} first-seen conversion with seed_prev_epoch_top={} requires --prev-epoch-dir (I5.3)",
                    options.seed_prev_epoch_top
                )
            })?;
            let (keys, prov) =
                load_prev_epoch_top_seed_keys(prev_dir, epoch - 1, options.seed_prev_epoch_top)?;
            seed_provenance = Some(prov);
            keys
        } else {
            Vec::new()
        };

        let out_shred_path = work_stage.join(ARCHIVE_V2_SHREDDING_FILE);
        let (fs_reg_entries, stats) = run_1pass_first_seen_pipeline(
            epoch,
            threads,
            &src_blocks,
            &work_stage,
            options.shard_max_bytes,
            sig_layout,
            &src_reg_path,
            src_reg_keys,
            &src_mphf_path,
            src_registry_entries,
            &seed_keys,
            src_genesis.as_mut(),
            &work_stage,
            &src_poh,
            &work_stage.join(ARCHIVE_V2_POH_FILE),
            Some((&src_shred, &out_shred_path)),
            &src_rows,
            src_slot_offsets.as_ref(),
            is_src_v3,
            is_src_compact_v3,
            src_msg_schema,
            src_has_legacy_meta_marker,
            car_repair_overlay.as_ref(),
            options.zstd_level,
            bh_shift,
            effective_verify_stride,
            compute_blocks_sha,
            gap_policy,
            vote_src_id,
            &src_vote_rows,
            &mut vote_hash_builder,
            &mut slot_records,
            frame0_writer.as_mut(),
        )?;
        shredding_done = true;
        registry_entries = fs_reg_entries;
        emitted_blocks = stats.emitted_blocks;
        total_transactions = stats.total_transactions;
        inline_verified_blocks = stats.inline_verified_blocks;
        any_vote_refs = stats.any_vote_refs;
        if let Some(sh) = stats.shredding_hash {
            precomputed_hashes.insert(ARCHIVE_V2_SHREDDING_FILE.to_owned(), sh);
        }
        if let Some(ch) = stats.reg_counts_hash {
            precomputed_hashes.insert(ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE.to_owned(), ch);
        }
    } else if use_fast_2pass_sorted {
        // ===================================================================
        // PATH 3: OPTIMIZED PARALLEL 2-PASS USAGE-SORTED CONVERTER
        // Pass 1: Coalesced async Reader + parallel zero-alloc scan_v2_blob_pubkeys_ordered.
        // Pass 2: Full 3-stage parallel pipeline with zero-copy V3PubkeyRemap::Slice!
        // ===================================================================
        out_is_first_seen = false;
        let src_registry_bytes = std::fs::read(&src_reg_path)?;
        let src_registry: Vec<[u8; 32]> = src_registry_bytes
            .chunks_exact(32)
            .map(|c| c.try_into().unwrap())
            .collect();
        drop(src_registry_bytes);

        let (src_id_counts, mut src_id_seen, mut extra_key_counts) = run_parallel_key_count_pass1(
            epoch,
            threads,
            &src_blocks,
            &src_rows,
            src_registry.len(),
        )?;

        if let Some(ref mut genesis) = src_genesis {
            for acc in &mut genesis.accounts {
                match acc.pubkey {
                    CompactPubkey::Id(id) => {
                        let idx = usize::try_from(id)
                            .ok()
                            .and_then(|v| v.checked_sub(1))
                            .context("genesis account pubkey ID 0 is reserved")?;
                        ensure!(
                            idx < src_registry.len(),
                            "genesis pubkey ID {id} out of range"
                        );
                        src_id_seen[idx] = 1;
                    }
                    CompactPubkey::Raw(k) => {
                        extra_key_counts.entry(k).or_insert(0);
                    }
                }
                match acc.owner {
                    CompactPubkey::Id(id) => {
                        let idx = usize::try_from(id)
                            .ok()
                            .and_then(|v| v.checked_sub(1))
                            .context("genesis owner pubkey ID 0 is reserved")?;
                        ensure!(
                            idx < src_registry.len(),
                            "genesis owner ID {id} out of range"
                        );
                        src_id_seen[idx] = 1;
                    }
                    CompactPubkey::Raw(k) => {
                        extra_key_counts.entry(k).or_insert(0);
                    }
                }
            }
            for rp in &mut genesis.reward_pools {
                match rp.pubkey {
                    CompactPubkey::Id(id) => {
                        let idx = usize::try_from(id)
                            .ok()
                            .and_then(|v| v.checked_sub(1))
                            .context("reward pool pubkey ID 0 is reserved")?;
                        ensure!(idx < src_registry.len(), "reward pool ID {id} out of range");
                        src_id_seen[idx] = 1;
                    }
                    CompactPubkey::Raw(k) => {
                        extra_key_counts.entry(k).or_insert(0);
                    }
                }
                match rp.owner {
                    CompactPubkey::Id(id) => {
                        let idx = usize::try_from(id)
                            .ok()
                            .and_then(|v| v.checked_sub(1))
                            .context("reward pool owner ID 0 is reserved")?;
                        ensure!(
                            idx < src_registry.len(),
                            "reward pool owner ID {id} out of range"
                        );
                        src_id_seen[idx] = 1;
                    }
                    CompactPubkey::Raw(k) => {
                        extra_key_counts.entry(k).or_insert(0);
                    }
                }
            }
        }

        // Preserve every Raw key seen in Pass 1 so `extra_raw_remap` maps Raw -> new_id even if also in src_registry.
        let raw_keys_seen: Vec<[u8; 32]> = extra_key_counts.keys().copied().collect();
        let mut sorted_entries: Vec<([u8; 32], u64, Option<u32>)> =
            Vec::with_capacity(src_registry.len() + extra_key_counts.len());
        for (idx, key) in src_registry.iter().enumerate() {
            let mut cnt = src_id_counts[idx];
            let mut present = src_id_seen[idx] != 0 || cnt > 0;
            if let Some(extra) = extra_key_counts.remove(key) {
                cnt = cnt.saturating_add(extra);
                present = true;
            }
            if present {
                sorted_entries.push((*key, cnt, Some(idx as u32)));
            }
        }
        for (k, c) in extra_key_counts {
            sorted_entries.push((k, c, None));
        }
        let src_reg_len = src_registry.len();
        drop(src_registry);
        drop(src_id_counts);
        drop(src_id_seen);

        sorted_entries.sort_unstable_by(|a, b| {
            let ca = u32::try_from(a.1).unwrap_or(u32::MAX);
            let cb = u32::try_from(b.1).unwrap_or(u32::MAX);
            cb.cmp(&ca).then_with(|| a.0.cmp(&b.0))
        });

        registry_entries = sorted_entries.len();
        let mut old_id_to_new_id = vec![0u32; src_reg_len];
        let raw_lookup: std::collections::HashSet<[u8; 32]> = raw_keys_seen.into_iter().collect();
        let mut extra_raw_remap: Vec<([u8; 32], u32)> = Vec::with_capacity(raw_lookup.len());

        let new_reg_path = work_stage.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE);
        {
            let mut rf = DontNeedWriter::new(File::create(&new_reg_path)?, SIDECAR_BUF_CAPACITY, 0);
            let mut cf = DontNeedWriter::new(
                File::create(work_stage.join(ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE))?,
                SIDECAR_BUF_CAPACITY,
                0,
            );
            for (new_idx, &(k, c, old_idx_opt)) in sorted_entries.iter().enumerate() {
                let new_id = (new_idx + 1) as u32;
                if let Some(oi) = old_idx_opt {
                    old_id_to_new_id[oi as usize] = new_id;
                }
                if !raw_lookup.is_empty() && raw_lookup.contains(&k) {
                    extra_raw_remap.push((k, new_id));
                }
                rf.write_all(&k)?;
                write_u32_varint(&mut cf, u32::try_from(c).unwrap_or(u32::MAX))?;
            }
            let _ = rf.finish_and_evict()?;
            let _ = cf.finish_and_evict()?;
        }
        drop(sorted_entries);
        extra_raw_remap.sort_unstable_by_key(|&(k, _)| k);

        // Build & self-verify compact V3 (O8, 1-byte tag) MPHF directly from mmap'd registry.bin (0 heap bytes for key table!).
        let new_mphf = KeyIndex::build_from_registry_file_low_memory_v3_with_threads(
            &new_reg_path,
            Some(threads),
        )?;
        new_mphf.write_v3(&work_stage.join(ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE))?;
        drop(new_mphf);
        std::fs::write(
            work_stage.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE),
            &new_bh_raw,
        )?;
        precomputed_hashes.insert(
            ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE.to_owned(),
            (new_bh_len, new_bh_sha.clone()),
        );

        let remap = V3PubkeyRemap {
            id_map: Some(V3PubkeyIdRemap::Slice(&old_id_to_new_id)),
            raw_map: if extra_raw_remap.is_empty() {
                None
            } else {
                Some(extra_raw_remap.as_slice())
            },
        };

        let new_reg_mmap = MmapPubkeyRegistry::open(
            &new_reg_path,
            u32::try_from(registry_entries).context("new registry entries overflow u32")?,
        )?;
        let vote_overrides_per_block = collect_epoch_vote_hash_plan(
            threads,
            &src_blocks,
            &src_rows,
            src_slot_offsets.as_ref(),
            is_src_v3,
            is_src_compact_v3,
            src_reg_keys,
            &src_vote_rows,
            vote_src_id,
            &mut vote_hash_builder,
        )?;
        // Pass 2: Full 3-stage parallel pipeline with zero-copy pubkey remap!
        let stats = run_parallel_encode_pipeline(
            epoch,
            threads,
            &src_blocks,
            &work_stage,
            options.shard_max_bytes,
            sig_layout,
            &src_poh,
            &work_stage.join(ARCHIVE_V2_POH_FILE),
            &src_rows,
            src_slot_offsets.as_ref(),
            is_src_v3,
            is_src_compact_v3,
            src_has_legacy_meta_marker,
            options.zstd_level,
            bh_shift,
            effective_verify_stride,
            compute_blocks_sha,
            gap_policy,
            &src_vote_rows,
            vote_overrides_per_block.as_deref(),
            remap,
            src_reg_keys,
            Some(new_reg_mmap.as_keys_slice()),
            "p2-sorted",
            &mut slot_records,
            frame0_writer.as_mut(),
        )?;
        drop(new_reg_mmap);
        emitted_blocks = stats.emitted_blocks;
        total_transactions = stats.total_transactions;
        inline_verified_blocks = stats.inline_verified_blocks;
        any_vote_refs = stats.any_vote_refs;
    } else {
        // ===================================================================
        // PATH 4: LEGACY COLD 2-PASS FALLBACK (replay overlay / CAR repair / May24 / LegacyMeta)
        // Honors BOTH `FirstSeen` (+ Top-N seed) and `UsageSorted`; outputs Definitive V3 v5!
        // ===================================================================
        let want_first_seen = effective_order == RegistryOrderMode::FirstSeen;
        out_is_first_seen = want_first_seen;
        let seed_keys = if want_first_seen && epoch >= 1 && options.seed_prev_epoch_top > 0 {
            let prev_dir = options.prev_epoch_dir.as_ref().with_context(|| {
                format!(
                    "epoch {epoch} first-seen conversion with seed_prev_epoch_top={} requires --prev-epoch-dir (I5.3)",
                    options.seed_prev_epoch_top
                )
            })?;
            let (keys, prov) =
                load_prev_epoch_top_seed_keys(prev_dir, epoch - 1, options.seed_prev_epoch_top)?;
            seed_provenance = Some(prov);
            keys
        } else {
            Vec::new()
        };
        let src_registry = src_reg_keys;
        let mut first_seen_track = if want_first_seen {
            let mut t = FirstSeenTrack::with_capacity(src_registry.len() + seed_keys.len());
            for &sk in &seed_keys {
                t.record(sk, false);
            }
            Some(t)
        } else {
            None
        };

        // Pass 1: stream all source blocks to collect exact pubkey counts / first-seen order.
        let mut p1_open_blk_shard: Option<u16> = None;
        let mut p1_blocks_file: Option<BufReader<File>> = None;
        let mut src_id_counts: Vec<u64> = vec![0u64; src_registry.len()];
        let mut src_id_seen: Vec<u8> = vec![0u8; src_registry.len()];
        let mut extra_key_counts: HashMap<[u8; 32], u64> = HashMap::new();

        if let Some(ref mut genesis) = src_genesis {
            for acc in &mut genesis.accounts {
                let k1 = resolve_src_pubkey(&src_registry, &acc.pubkey)?;
                let k2 = resolve_src_pubkey(&src_registry, &acc.owner)?;
                if let Some(ref mut t) = first_seen_track {
                    t.record(k1, false);
                    t.record(k2, false);
                } else {
                    extra_key_counts.entry(k1).or_insert(0);
                    extra_key_counts.entry(k2).or_insert(0);
                }
            }
            for rp in &mut genesis.reward_pools {
                let k1 = resolve_src_pubkey(&src_registry, &rp.pubkey)?;
                let k2 = resolve_src_pubkey(&src_registry, &rp.owner)?;
                if let Some(ref mut t) = first_seen_track {
                    t.record(k1, false);
                    t.record(k2, false);
                } else {
                    extra_key_counts.entry(k1).or_insert(0);
                    extra_key_counts.entry(k2).or_insert(0);
                }
            }
        }

        let mut p1_dec_scratch = V3DecodeScratch::default();
        let mut p1_v6_dec_scratch = V6DecodeScratch::default();
        let mut p1_decomp = zstd::bulk::Decompressor::new()?;
        let mut p1_comp_buf = Vec::with_capacity(512 << 10);
        let mut p1_raw_buf = Vec::with_capacity(2 << 20);
        let mut throwaway = Vec::with_capacity(4096);
        let mut p1_last_evict = 0u64;
        let mut p1_cur_off = 0u64;
        let mut p1_overlay_cursor = match &options.replay_metadata_overlay {
            Some(path) => Some(StreamingReplayOverlay::open(path, epoch, slots_per_epoch)?),
            None => None,
        };
        for (block_idx, row) in src_rows.iter().enumerate() {
            let blk_shard = src_blocks.shard_for(block_idx);
            if p1_open_blk_shard != Some(blk_shard) || p1_blocks_file.is_none() {
                if let Some(ref prev_bf) = p1_blocks_file
                    && p1_cur_off > p1_last_evict
                {
                    advise_file_dontneed_range(
                        prev_bf.get_ref(),
                        p1_last_evict,
                        p1_cur_off - p1_last_evict,
                    );
                }
                let f = File::open(&src_blocks.paths[blk_shard as usize])?;
                advise_file_sequential(&f);
                p1_blocks_file = Some(BufReader::with_capacity(SIDECAR_BUF_CAPACITY, f));
                p1_open_blk_shard = Some(blk_shard);
                p1_cur_off = 0;
                p1_last_evict = 0;
            }
            let blocks_file = p1_blocks_file.as_mut().expect("p1 blocks file");
            let mut blob = read_source_block_reusing(
                blocks_file,
                &mut p1_cur_off,
                row,
                is_src_v3,
                is_src_compact_v3,
                src_slot_offsets.as_ref(),
                block_idx,
                Some(V3KeySource::PostRemapRegistry(keys_as_bytes(src_registry))),
                &mut p1_decomp,
                &mut p1_comp_buf,
                &mut p1_raw_buf,
                &mut p1_dec_scratch,
                &mut p1_v6_dec_scratch,
            )?;
            if let Some(ref car_ov) = car_repair_overlay
                && car_ov.has_slot(row.slot)
            {
                let _ = car_ov.apply_to_hot_block(row.slot, &mut blob, |pk| {
                    resolve_src_pubkey(src_registry, pk)
                })?;
            }
            let row_end = row.compressed_offset + u64::from(row.compressed_len);
            if row_end.saturating_sub(p1_last_evict) >= DONTNEED_FLUSH_BYTES {
                advise_file_dontneed_range(
                    blocks_file.get_ref(),
                    p1_last_evict,
                    row_end - p1_last_evict,
                );
                p1_last_evict = row_end;
            }
            if let Some(ref rewards) = blob.header.rewards {
                for reward in &rewards.decoded {
                    if let Some(ref mut t) = first_seen_track {
                        t.record(resolve_src_pubkey(&src_registry, &reward.pubkey)?, false);
                    } else {
                        match reward.pubkey {
                            CompactPubkey::Id(id) => {
                                let idx = usize::try_from(id)
                                    .ok()
                                    .and_then(|v| v.checked_sub(1))
                                    .context("reward pubkey ID 0 is reserved")?;
                                ensure!(
                                    idx < src_registry.len(),
                                    "reward pubkey ID {id} out of range"
                                );
                                src_id_seen[idx] = 1;
                            }
                            CompactPubkey::Raw(k) => {
                                extra_key_counts.entry(k).or_insert(0);
                            }
                        }
                    }
                }
            }
            let (block_empty_logs_absent, block_empty_inner_absent) = gap_policy
                .block_empty_as_absent(&blob)
                .map_err(anyhow::Error::msg)?;

            for tx in &blob.tx_rows {
                ensure!(
                    tx.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK == 0,
                    "slot {} tx {} uses TX_RAW_FALLBACK which is forbidden in Canonical V3",
                    row.slot,
                    tx.tx_index
                );
                let msg_slice = region_slice(
                    &blob.message_bytes,
                    tx.message_offset,
                    tx.message_len,
                    "message",
                )?;
                let meta_slice = region_slice(
                    &blob.metadata_bytes,
                    tx.metadata_offset,
                    tx.metadata_len,
                    "metadata",
                )?;

                // Normalize message into Current schema + shift recent_blockhash.
                let mut msg = decode_compact_v2_message(src_msg_schema, msg_slice)?;
                shift_recent_blockhash(&mut msg, bh_shift);

                let raw_msg_bytes = wincode::config::serialize(&msg, wincode_leb128_config())?;
                let mut count_visitor = KeyCountVisitor {
                    src_registry: &src_registry,
                    src_id_counts: &mut src_id_counts,
                    src_id_seen: &mut src_id_seen,
                    extra_counts: &mut extra_key_counts,
                    first_seen: first_seen_track.as_mut(),
                };
                throwaway.clear();
                rewrite_archive_v2_hot_message_wire(
                    &raw_msg_bytes,
                    &mut throwaway,
                    &mut count_visitor,
                    ArchiveV2WireRewriteLimits::default(),
                )
                .map_err(|e| {
                    anyhow::anyhow!(
                        "count msg pubkeys slot {} tx {}: {e:?}",
                        row.slot,
                        tx.tx_index
                    )
                })?;

                // Normalize + merge metadata to collect its pubkey counts.
                let overlay_rec = match p1_overlay_cursor.as_mut() {
                    Some(cur) => cur.take_for(row.slot, tx.tx_index)?,
                    None => None,
                };
                let (merged_meta_opt, _new_flags, _ov_stats) = build_merged_metadata(
                    meta_slice,
                    tx.flags,
                    overlay_rec.as_ref(),
                    row.slot,
                    tx.tx_index,
                    block_empty_logs_absent,
                    block_empty_inner_absent,
                )?;
                if let Some(meta) = merged_meta_opt {
                    let raw_meta_bytes =
                        wincode::config::serialize(&meta, wincode_leb128_config())?;
                    let mut count_visitor = KeyCountVisitor {
                        src_registry: &src_registry,
                        src_id_counts: &mut src_id_counts,
                        src_id_seen: &mut src_id_seen,
                        extra_counts: &mut extra_key_counts,
                        first_seen: first_seen_track.as_mut(),
                    };
                    throwaway.clear();
                    rewrite_archive_v2_current_metadata_wire(
                        &raw_meta_bytes,
                        &mut throwaway,
                        &mut count_visitor,
                        ArchiveV2WireRewriteLimits::default(),
                    )
                    .map_err(|e| {
                        anyhow::anyhow!(
                            "count meta pubkeys slot {} tx {}: {e:?}",
                            row.slot,
                            tx.tx_index
                        )
                    })?;
                }
                total_transactions += 1;
            }
        }
        if let Some(mut cur) = p1_overlay_cursor {
            cur.ensure_exhausted()?;
        }
        if let Some(ref car_ov) = car_repair_overlay {
            car_ov.reset_applied_counters();
        }
        if let Some(ref bf) = p1_blocks_file
            && p1_cur_off > p1_last_evict
        {
            advise_file_dontneed_range(bf.get_ref(), p1_last_evict, p1_cur_off - p1_last_evict);
        }
        drop(p1_blocks_file);

        let sorted_keys: Vec<([u8; 32], u64)> = if let Some(track) = first_seen_track {
            track.into_entries()
        } else {
            let mut entries: Vec<([u8; 32], u64)> =
                Vec::with_capacity(src_registry.len() + extra_key_counts.len());
            for (idx, key) in src_registry.iter().enumerate() {
                let mut cnt = src_id_counts[idx];
                let mut present = src_id_seen[idx] != 0 || cnt > 0;
                if let Some(extra) = extra_key_counts.remove(key) {
                    cnt = cnt.saturating_add(extra);
                    present = true;
                }
                if present {
                    entries.push((*key, cnt));
                }
            }
            for (k, c) in extra_key_counts {
                entries.push((k, c));
            }
            entries.sort_unstable_by(|a, b| {
                let ca = u32::try_from(a.1).unwrap_or(u32::MAX);
                let cb = u32::try_from(b.1).unwrap_or(u32::MAX);
                cb.cmp(&ca).then_with(|| a.0.cmp(&b.0))
            });
            entries
        };

        registry_entries = sorted_keys.len();
        let keys_only: Vec<[u8; 32]> = sorted_keys.iter().map(|(k, _)| *k).collect();
        let new_mphf = KeyIndex::build_from_slice_low_memory(&keys_only);
        for (idx, k) in keys_only.iter().enumerate() {
            ensure!(
                new_mphf.lookup(k) == Some((idx + 1) as u32),
                "MPHF bijection self-check failed at index {idx}"
            );
        }

        {
            let mut rf = BufWriter::with_capacity(
                SIDECAR_BUF_CAPACITY,
                File::create(work_stage.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE))?,
            );
            let mut cf = BufWriter::with_capacity(
                SIDECAR_BUF_CAPACITY,
                File::create(work_stage.join(ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE))?,
            );
            for (k, c) in &sorted_keys {
                rf.write_all(k)?;
                write_u32_varint(&mut cf, u32::try_from(*c).unwrap_or(u32::MAX))?;
            }
            rf.flush()?;
            cf.flush()?;
        }
        new_mphf.write_v3(&work_stage.join(ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE))?;
        std::fs::write(
            work_stage.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE),
            &new_bh_raw,
        )?;
        precomputed_hashes.insert(
            ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE.to_owned(),
            (new_bh_len, new_bh_sha.clone()),
        );

        // Pass 2: rewrite blocks with final remapped registry IDs, compress BZV3 v4 at options.zstd_level,
        // append inline raw signatures into sharded/monolithic block files with parallel SHA-256, and stream PoH in lockstep.
        let mut poh_rewriter =
            LockstepPohRewriter::open(&src_poh, &work_stage.join(ARCHIVE_V2_POH_FILE), epoch)?;
        let mut out_blocks_writer = AsyncHashingDontNeedWriter::open(
            &work_stage,
            options.shard_max_bytes,
            compute_blocks_sha,
        )?;
        let mut sig_prefetch = AsyncSignaturePrefetcher::spawn(sig_layout);
        let mut comp = DirectZstdCompressor::new(options.zstd_level)?;
        let mut decomp = zstd::bulk::Decompressor::new()?;
        let mut enc_scratch = V6EncodeScratch::default();
        let mut dec_scratch = V3DecodeScratch::default();
        let mut v6_dec_scratch = V6DecodeScratch::default();
        let mut f0_verify_scratch = V6Frame0VerifyScratch::default();
        let mut verify_buf = Vec::with_capacity(2 << 20);
        let mut compressed_blob = Vec::with_capacity(512 << 10);
        let mut sig_counts_scratch = Vec::with_capacity(4096);
        let mut main_sigs_scratch = Vec::with_capacity(64 << 10);
        let mut vote_sigs_scratch = Vec::with_capacity(64 << 10);
        let mut p2_open_blk_shard: Option<u16> = None;
        let mut p2_blocks_file: Option<BufReader<File>> = None;
        let mut p2_last_evict = 0u64;
        let mut p2_cur_off = 0u64;
        let total_rows = src_rows.len();

        let mut p2_overlay_cursor = match &options.replay_metadata_overlay {
            Some(path) => Some(StreamingReplayOverlay::open(path, epoch, slots_per_epoch)?),
            None => None,
        };
        for (block_idx, src_row) in src_rows.iter().enumerate() {
            let blk_shard = src_blocks.shard_for(block_idx);
            if p2_open_blk_shard != Some(blk_shard) || p2_blocks_file.is_none() {
                if let Some(ref prev_bf) = p2_blocks_file
                    && p2_cur_off > p2_last_evict
                {
                    advise_file_dontneed_range(
                        prev_bf.get_ref(),
                        p2_last_evict,
                        p2_cur_off - p2_last_evict,
                    );
                }
                let f = File::open(&src_blocks.paths[blk_shard as usize])?;
                advise_file_sequential(&f);
                p2_blocks_file = Some(BufReader::with_capacity(SIDECAR_BUF_CAPACITY, f));
                p2_open_blk_shard = Some(blk_shard);
                p2_cur_off = 0;
                p2_last_evict = 0;
            }
            let blocks_file = p2_blocks_file.as_mut().expect("p2 blocks file");
            let mut blob = read_source_block_reusing(
                blocks_file,
                &mut p2_cur_off,
                src_row,
                is_src_v3,
                is_src_compact_v3,
                src_slot_offsets.as_ref(),
                block_idx,
                Some(V3KeySource::PostRemapRegistry(keys_as_bytes(src_registry))),
                &mut decomp,
                &mut p1_comp_buf,
                &mut p1_raw_buf,
                &mut dec_scratch,
                &mut v6_dec_scratch,
            )?;
            if let Some(ref car_ov) = car_repair_overlay
                && car_ov.has_slot(src_row.slot)
            {
                let _ = car_ov.apply_to_hot_block(src_row.slot, &mut blob, |pk| {
                    resolve_src_pubkey(src_registry, pk)
                })?;
            }
            let row_end = src_row.compressed_offset + u64::from(src_row.compressed_len);
            if row_end.saturating_sub(p2_last_evict) >= DONTNEED_FLUSH_BYTES {
                advise_file_dontneed_range(
                    blocks_file.get_ref(),
                    p2_last_evict,
                    row_end - p2_last_evict,
                );
                p2_last_evict = row_end;
            }
            blob.header.blockhash_id = src_row.block_id + 1;
            blob.header.previous_blockhash_id = src_row.block_id;
            let block_time = blob.header.block_time;
            let parent_slot = blob.header.parent_slot;
            let block_height = blob.header.block_height;
            if let Some(ref mut rewards) = blob.header.rewards {
                for reward in &mut rewards.decoded {
                    let raw_key = resolve_src_pubkey(&src_registry, &reward.pubkey)?;
                    let new_id = new_mphf
                        .lookup(&raw_key)
                        .context("missing reward pubkey in new registry")?;
                    reward.pubkey = CompactPubkey::Id(new_id);
                }
            }
            let rewards_kind = rewards_kind_from_opt(&blob.header.rewards);

            let mut new_tx_rows = Vec::with_capacity(blob.tx_rows.len());
            let mut new_msg_bytes = Vec::with_capacity(blob.message_bytes.len());
            let mut new_meta_bytes = Vec::with_capacity(blob.metadata_bytes.len());
            sig_counts_scratch.clear();
            let (p2_empty_logs_absent, p2_empty_inner_absent) = gap_policy
                .block_empty_as_absent(&blob)
                .map_err(anyhow::Error::msg)?;

            for tx in &blob.tx_rows {
                sig_counts_scratch.push(tx.signature_count);
                let msg_slice = region_slice(
                    &blob.message_bytes,
                    tx.message_offset,
                    tx.message_len,
                    "message",
                )?;
                let meta_slice = region_slice(
                    &blob.metadata_bytes,
                    tx.metadata_offset,
                    tx.metadata_len,
                    "metadata",
                )?;

                let overlay_rec = match p2_overlay_cursor.as_mut() {
                    Some(cur) => cur.take_for(src_row.slot, tx.tx_index)?,
                    None => None,
                };
                let (merged_meta_opt, mut new_flags, ov_stats) = build_merged_metadata(
                    meta_slice,
                    tx.flags,
                    overlay_rec.as_ref(),
                    src_row.slot,
                    tx.tx_index,
                    p2_empty_logs_absent,
                    p2_empty_inner_absent,
                )?;

                let mut msg = decode_compact_v2_message(src_msg_schema, msg_slice)?;
                shift_recent_blockhash(&mut msg, bh_shift);
                let src_msg_for_verify = msg.clone();
                let _ = compact_hot_message_raw_instructions_in_place(&mut msg, |pk| {
                    resolve_src_pubkey(&src_registry, &pk).map_err(|e| e.to_string())
                })
                .map_err(anyhow::Error::msg)?;
                let tx_is_vote_lane = is_owned_tx_consensus_vote_lane(
                    &msg,
                    tx.signature_count,
                    new_flags,
                    merged_meta_opt.as_ref(),
                    &src_registry,
                )?;
                let _ = vote_hash_builder.canonicalize_message(
                    &mut msg,
                    &src_vote_rows,
                    tx_is_vote_lane,
                )?;
                verify_canonical_message_instructions_against_source(
                    &src_msg_for_verify,
                    &msg,
                    &src_vote_rows,
                    &vote_hash_builder.rows,
                    src_row.slot,
                    tx.tx_index,
                )?;
                let current_msg = wincode::config::serialize(&msg, wincode_leb128_config())?;
                let mut remap_visitor = KeyRemapVisitor {
                    src_registry: &src_registry,
                    new_mphf: &new_mphf,
                };
                let mut remapped_msg = Vec::new();
                rewrite_archive_v2_hot_message_wire(
                    &current_msg,
                    &mut remapped_msg,
                    &mut remap_visitor,
                    ArchiveV2WireRewriteLimits::default(),
                )
                .map_err(|e| {
                    anyhow::anyhow!("remap msg slot {} tx {}: {e:?}", src_row.slot, tx.tx_index)
                })?;

                let has_compact_vote = msg_instructions(&msg).iter().any(|ix| {
                    matches!(
                        ix.data,
                        ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(_)
                            | ArchiveV2HotInstructionData::VoteCompactUpdateVoteStateSwitch { .. }
                            | ArchiveV2HotInstructionData::VoteTowerSync(_)
                            | ArchiveV2HotInstructionData::VoteTowerSyncSwitch { .. }
                    )
                });
                if has_compact_vote {
                    new_flags |= ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX;
                } else {
                    new_flags &= !ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX;
                }
                if ov_stats.merged_any {
                    replay_overlay_records_merged += 1;
                }
                if ov_stats.meta {
                    replay_metadata_txs += 1;
                }
                if ov_stats.inner_ix {
                    replay_inner_ix_txs += 1;
                }
                if ov_stats.logs {
                    replay_logs_txs += 1;
                }
                if ov_stats.token_balances {
                    replay_token_balances_txs += 1;
                }

                let mut remapped_meta = Vec::new();
                if let Some(meta) = merged_meta_opt {
                    let current_meta = wincode::config::serialize(&meta, wincode_leb128_config())?;
                    let mut remap_visitor = KeyRemapVisitor {
                        src_registry: &src_registry,
                        new_mphf: &new_mphf,
                    };
                    rewrite_archive_v2_current_metadata_wire(
                        &current_meta,
                        &mut remapped_meta,
                        &mut remap_visitor,
                        ArchiveV2WireRewriteLimits::default(),
                    )
                    .map_err(|e| {
                        anyhow::anyhow!(
                            "remap meta slot {} tx {}: {e:?}",
                            src_row.slot,
                            tx.tx_index
                        )
                    })?;
                }

                let message_offset = u32::try_from(new_msg_bytes.len())?;
                let message_len = u32::try_from(remapped_msg.len())?;
                new_msg_bytes.extend_from_slice(&remapped_msg);
                let metadata_offset = u32::try_from(new_meta_bytes.len())?;
                let metadata_len = u32::try_from(remapped_meta.len())?;
                new_meta_bytes.extend_from_slice(&remapped_meta);

                new_tx_rows.push(ArchiveV2HotTxRow {
                    tx_index: tx.tx_index,
                    flags: new_flags,
                    message_offset,
                    message_len,
                    metadata_offset,
                    metadata_len,
                    signature_count: tx.signature_count,
                    reserved: [0; 3],
                });
            }

            let new_header = ArchiveV2HotBlockHeader {
                slot: blob.header.slot,
                parent_slot,
                blockhash_id: src_row.block_id + 1,
                previous_blockhash_id: src_row.block_id,
                block_time,
                block_height,
                rewards: blob.header.rewards,
            };
            let new_blob = ArchiveV2HotBlockBlob {
                header: new_header,
                tx_count: blob.tx_count,
                tx_rows: new_tx_rows,
                message_bytes: new_msg_bytes,
                metadata_bytes: new_meta_bytes,
                consensus_block_id: blob.consensus_block_id,
                block_markers: blob.block_markers,
            };
            let should_verify = effective_verify_stride > 0
                && (u64::from(src_row.block_id).is_multiple_of(effective_verify_stride)
                    || src_row.block_id == 0
                    || src_row.block_id as usize + 1 == total_rows);
            let (cmeta, summary, has_incomplete_meta, has_vote_refs) = compress_hot_block_v6_into(
                &new_blob,
                should_verify,
                gap_policy,
                Some(V3KeySource::PostRemapRegistry(keys_as_bytes(&keys_only))),
                &mut comp,
                &mut decomp,
                &mut enc_scratch,
                &mut v6_dec_scratch,
                &mut f0_verify_scratch,
                &mut verify_buf,
                &mut compressed_blob,
            )?;
            any_vote_refs |= has_vote_refs;
            if should_verify {
                inline_verified_blocks += 1;
            }
            let total_block_sigs = summary.main_sig_count + summary.vote_sig_count;
            let raw_sigs = sig_prefetch.next_block_sigs(block_idx, total_block_sigs)?;
            let (compressed_offset, actual_c_len) = out_blocks_writer.write_block_v6(
                &compressed_blob,
                cmeta.f0_len,
                cmeta.f1a_len,
                cmeta.f2_len,
                cmeta.f1b_len,
                cmeta.f3_len,
                cmeta.c_zstd_len,
                raw_sigs,
                summary.has_vote_lane,
                &enc_scratch.frame0.main_sig_counts,
                &enc_scratch.frame0.vote_sig_counts,
                &enc_scratch.frame0.vote_bitmap,
                &mut main_sigs_scratch,
                &mut vote_sigs_scratch,
            )?;
            if let Some(ref mut f0w) = frame0_writer {
                f0w.write_block(&compressed_blob[..cmeta.f0_len as usize])?;
            }
            poh_rewriter.process_block(
                block_idx,
                src_row,
                new_blob.tx_count,
                total_block_sigs,
                &sig_counts_scratch,
            )?;

            slot_records.push(SlotOffsetsBlockRecord {
                block_id: src_row.block_id,
                slot: src_row.slot,
                parent_slot,
                compressed_offset,
                block_time,
                block_height,
                f0_len: cmeta.f0_len,
                f1a_len: cmeta.f1a_len,
                f2_len: cmeta.f2_len,
                f1b_len: cmeta.f1b_len,
                f3_len: cmeta.f3_len,
                c_len: actual_c_len,
                main_sig_count: summary.main_sig_count,
                rewards_kind,
                has_vote_lane: summary.has_vote_lane,
                has_consensus_meta: summary.has_consensus_meta,
                has_incomplete_metadata: has_incomplete_meta,
            });
        }
        if let Some(mut cur) = p2_overlay_cursor {
            cur.ensure_exhausted()?;
        }
        if let Some(ref bf) = p2_blocks_file
            && p2_cur_off > p2_last_evict
        {
            advise_file_dontneed_range(bf.get_ref(), p2_last_evict, p2_cur_off - p2_last_evict);
        }
        drop(p2_blocks_file);
        sig_prefetch.finish()?;
        emitted_blocks = out_blocks_writer.finish()?;
        let _ = poh_rewriter.finish()?;
    }

    for (name, size, sha_opt) in &emitted_blocks.files {
        if let Some(sha) = sha_opt {
            precomputed_hashes.insert(name.clone(), (*size, sha.clone()));
        }
    }

    // I3: Fail closed unless 100% of CAR repair overlay slots were matched & applied.
    let (car_repair_rewards_bps_applied, car_repair_log_txs_applied) = match &car_repair_overlay {
        Some(ov) => {
            let (r, l) = ov.ensure_all_consumed()?;
            (r as u64, l as u64)
        }
        None => (0, 0),
    };

    let t_tail_sidecars = Instant::now();
    let mut alloc_snap = crate::profile::alloc_snapshot();

    // I4: Hash target `registry.bin` once (reused by both `build_id` / `BZSLOF3!` prefix AND
    // `generation.json` manifest sealing so `registry.bin` is never hashed twice!).
    let target_reg_path = {
        let p = work_stage.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE);
        if p.exists() {
            p
        } else {
            final_stage.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE)
        }
    };
    let (target_reg_len, target_reg_sha_hex) = sha256_hex_file(&target_reg_path)?;
    precomputed_hashes.insert(
        ARCHIVE_V2_PUBKEY_REGISTRY_FILE.to_owned(),
        (target_reg_len, target_reg_sha_hex.clone()),
    );
    let target_reg_sha_bytes = hex::decode(&target_reg_sha_hex)?;
    let new_bh_sha_bytes = hex::decode(&new_bh_sha)?;

    // Deterministic 16-byte content-addressed conversion build_id (`I4`) binding `slot_offsets.bin`,
    // `frame0.zstd`, and `vote_hash_registry.bin` together across in-place or mirror updates.
    let build_id: [u8; 16] = {
        let mut h = Sha256::new();
        h.update(b"BZ-V3-BUILD-ID-V1");
        h.update(epoch.to_le_bytes());
        h.update(&target_reg_sha_bytes);
        h.update(&new_bh_sha_bytes);
        for (fname, fsize, fsha) in &emitted_blocks.files {
            h.update(fname.as_bytes());
            h.update(fsize.to_le_bytes());
            if let Some(s) = fsha {
                h.update(s.as_bytes());
            }
        }
        let d = h.finalize();
        let mut id = [0u8; 16];
        id.copy_from_slice(&d[..16]);
        if id == [0u8; 16] {
            id[0] = 1;
        }
        id
    };

    // Finish in-target `frame0.zstd` with `build_id` before promotion/sealing so it is included in `generation.json`!
    let mut deferred_external_frame0_writer = if emit_frame0_in_target {
        if let Some(f0w) = frame0_writer.take() {
            let _ = f0w.finish(build_id)?;
        }
        None
    } else {
        frame0_writer.take()
    };

    // `G1`: write canonical `BZVHR002` `vote_hash_registry.bin` constructed in deterministic
    // `(block, tx, ix)` order (or copy/compact on the legacy Early-V3 splice path).
    let (vote_hash_row_len, vote_hash_sha_opt) = if early_v3_spliced {
        compact_vote_hash_registry_v2(
            &src_vote_hash_path,
            &work_stage.join(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE),
            epoch,
            block_count,
            build_id,
        )?
    } else {
        vote_hash_builder.write_bzvhr002(
            &work_stage.join(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE),
            epoch,
            build_id,
        )?
    };
    // I5.2: Fail closed when any block in the epoch has Frame 0 vote hash references
    // but `vote_hash_registry.bin` is absent or empty!
    ensure!(
        !any_vote_refs || vote_hash_row_len > 0,
        "epoch {epoch} contains Frame 0 vote hash references, but vote_hash_registry.bin is absent or empty (I5.2)"
    );
    let mut vote_hash_sha_prefix = [0u8; 8];
    if let Some((vh_len, vh_sha)) = vote_hash_sha_opt {
        let vh_bytes = hex::decode(&vh_sha)?;
        vote_hash_sha_prefix.copy_from_slice(&vh_bytes[..8]);
        precomputed_hashes.insert(
            ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE.to_owned(),
            (vh_len, vh_sha),
        );
    }
    let mut reg_sha_prefix = [0u8; 8];
    reg_sha_prefix.copy_from_slice(&target_reg_sha_bytes[..8]);
    let mut bh_sha_prefix = [0u8; 8];
    bh_sha_prefix.copy_from_slice(&new_bh_sha_bytes[..8]);

    // Preserve replay provenance metadata if present on source V3 manifest (`X10`: fail closed
    // rather than setting header bit 6 without a manifest provenance object).
    let preserved_overlay_provenance = if src_has_replay_flag && overlay_provenance.is_none() {
        let def_manifest_path = options
            .source
            .join(ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE);
        let leg_manifest_path = options.source.join(ARCHIVE_V2_GENERATION_MANIFEST_FILE);
        let src_manifest_path = if def_manifest_path.exists() {
            def_manifest_path
        } else if leg_manifest_path.exists() {
            leg_manifest_path
        } else {
            bail!(
                "source V3 archive has HAS_REPLAY_BACKFILLED_METADATA flag set, but no readable manifest exists to preserve replay_metadata_provenance (X10)"
            );
        };
        let manifest_str = std::fs::read_to_string(&src_manifest_path).with_context(|| {
            format!(
                "read source V3 manifest {} to preserve replay_metadata_provenance (X10)",
                src_manifest_path.display()
            )
        })?;
        let parsed: ArchiveV3GenerationManifest = serde_json::from_str(&manifest_str)
            .with_context(|| {
                format!(
                    "parse source V3 manifest {} to preserve replay_metadata_provenance (X10)",
                    src_manifest_path.display()
                )
            })?;
        let prov = parsed.replay_metadata_provenance.ok_or_else(|| {
            anyhow::anyhow!(
                "source V3 archive has HAS_REPLAY_BACKFILLED_METADATA flag set, but {} is missing replay_metadata_provenance (X10)",
                src_manifest_path.display()
            )
        })?;
        Some(prov)
    } else {
        None
    };
    let effective_overlay_provenance = overlay_provenance.or(preserved_overlay_provenance);
    let replay_used = replay_overlay_records_merged > 0 || effective_overlay_provenance.is_some();

    // Write Definitive V3 `BZSLOF3!` `slot_offsets.bin` (computes SHA-256 inline!).
    let (_so_hdr, so_len, so_sha) = write_slot_offsets_v3_file(
        &work_stage.join(ARCHIVE_V3_SLOT_OFFSETS_FILE),
        epoch,
        slots_per_epoch,
        resolved_bh.prev_last_slot,
        registry_entries,
        emitted_blocks.total_bytes,
        emitted_blocks.shard_count,
        bh_header.tail_count,
        vote_hash_row_len,
        options.zstd_level,
        out_is_first_seen,
        replay_used,
        build_id,
        reg_sha_prefix,
        bh_sha_prefix,
        vote_hash_sha_prefix,
        &slot_records,
    )?;
    precomputed_hashes.insert(ARCHIVE_V3_SLOT_OFFSETS_FILE.to_owned(), (so_len, so_sha));

    // Epoch 0 `genesis.bin` (verified against BZBHR001[0]; epoch >= 1 omits genesis.bin).
    if let Some(genesis_bytes) = genesis_bytes_opt {
        let g_sha = hex::encode(Sha256::digest(&genesis_bytes));
        let g_len = genesis_bytes.len() as u64;
        std::fs::write(work_stage.join(ARCHIVE_V2_GENESIS_BIN_FILE), &genesis_bytes)?;
        precomputed_hashes.insert(ARCHIVE_V2_GENESIS_BIN_FILE.to_owned(), (g_len, g_sha));
    }

    alloc_snap = crate::profile::log_phase(
        "tail_slot_offsets_vote_hash_genesis",
        t_tail_sidecars.elapsed().as_secs_f64(),
        alloc_snap,
    );

    // Rewrite shredding (BZSHR001) using zero-alloc streaming frame buffer + fadvise
    // (skipped when Path 0 spliced/hardlinked or Path 2 overlapped it with registry scatter!).
    if !shredding_done {
        let t_shred = Instant::now();
        let sh = rewrite_shredding_v3(
            &src_shred,
            &work_stage.join(ARCHIVE_V2_SHREDDING_FILE),
            epoch,
            &src_rows,
        )?;
        precomputed_hashes.insert(ARCHIVE_V2_SHREDDING_FILE.to_owned(), sh);
        alloc_snap = crate::profile::log_phase(
            "tail_shredding_v3",
            t_shred.elapsed().as_secs_f64(),
            alloc_snap,
        );
    }

    let t_promote = Instant::now();
    // If a separate NVMe staging dir was used, promote generated files into final_stage.
    if use_separate_work_stage {
        for entry in std::fs::read_dir(&work_stage)? {
            let entry = entry?;
            let src_p = entry.path();
            let dst_p = final_stage.join(entry.file_name());
            move_or_copy_file(&src_p, &dst_p)?;
        }
        let _ = std::fs::remove_dir_all(&work_stage);
        if let Some(ref mut guard) = work_stage_guard {
            guard.armed = false;
        }
    }

    // Hardlink optional `car_slot_meta.bin` if present in source.
    let src_car_meta = options.source.join(CAR_SLOT_META_FILE);
    if src_car_meta.exists() {
        hard_link_or_copy(
            &src_car_meta,
            &final_stage.join(CAR_SLOT_META_FILE),
            options.hardlink_unchanged,
        )?;
    }

    // Check every required Definitive V3 NAS archival file exists before optional manifest sealing.
    for req in definitive_v3_nas_required_files_for_shards(
        epoch,
        vote_hash_row_len != 0,
        emitted_blocks.shard_count,
    ) {
        ensure!(
            final_stage.join(&req).exists(),
            "missing required Definitive V3 file {req} in staging"
        );
    }

    let registry_order = if out_is_first_seen {
        ARCHIVE_V3_REGISTRY_ORDER_FIRST_SEEN.to_owned()
    } else {
        ARCHIVE_V3_REGISTRY_ORDER_USAGE_SORTED.to_owned()
    };

    let t_seal = Instant::now();
    let generation_digest = if options.defer_manifest {
        String::new()
    } else {
        let mut manifest_files = Vec::new();
        let mut to_hash = Vec::new();
        for entry in std::fs::read_dir(&final_stage)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE
                || name == ARCHIVE_V2_GENERATION_MANIFEST_FILE
            {
                continue;
            }
            if let Some((size, sha256)) = precomputed_hashes.remove(&name) {
                let actual_len = entry.metadata()?.len();
                ensure!(
                    actual_len == size,
                    "precomputed size mismatch for {name}: disk {actual_len} != {size}"
                );
                manifest_files.push(ArchiveV2GenerationFile { name, size, sha256 });
            } else {
                to_hash.push(name);
            }
        }
        let hashed_rest = hash_files_parallel(&final_stage, &to_hash, threads)?;
        manifest_files.extend(hashed_rest);
        manifest_files.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));

        let generation_id = options
            .generation_id
            .unwrap_or_else(|| format!("canonical-v3-epoch-{epoch}"));
        let converter_version = converter_version_string();
        let mut manifest = ArchiveV3GenerationManifest {
            schema_version: ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_SCHEMA_VERSION,
            format_version: ARCHIVE_V3_GENERATION_FORMAT_VERSION,
            cluster_id: options.cluster_id,
            epoch,
            generation_id,
            generation_digest: String::new(),
            slots_per_epoch,
            complete: true,
            zstd_level: options.zstd_level,
            registry_order: registry_order.clone(),
            tower_sync_canonical: true,
            replay_metadata_provenance: effective_overlay_provenance,
            source_v2_digest: Some(source_v2_digest),
            seed: seed_provenance,
            converter_version: Some(converter_version),
            verify_stride: Some(effective_verify_stride),
            encoder_rules: Some(ARCHIVE_V3_ENCODER_RULES_V6_DEFINITIVE.to_owned()),
            files: manifest_files,
        };
        manifest.generation_digest = compute_archive_v3_generation_digest(&manifest)?;
        manifest.validate()?;
        let manifest_json = serde_json::to_string_pretty(&manifest)?;
        std::fs::write(
            final_stage.join(ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE),
            format!("{manifest_json}\n"),
        )?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for entry in std::fs::read_dir(&final_stage)? {
                let p = entry?.path();
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o444))?;
            }
        }
        manifest.generation_digest
    };
    let _ = crate::profile::log_phase(
        "tail_promote_and_parallel_seal",
        t_promote.elapsed().as_secs_f64(),
        alloc_snap,
    );
    if crate::profile::enabled() {
        eprintln!(
            "[bz-profile] seal_parallel_hash={:.2}s",
            t_seal.elapsed().as_secs_f64()
        );
    }

    fsync_dir_files_and_dir(&final_stage)?;
    std::fs::rename(&final_stage, &options.target).with_context(|| {
        format!(
            "atomic promote {} -> {}",
            final_stage.display(),
            options.target.display()
        )
    })?;
    fsync_parent_dir(&options.target)?;
    final_stage_guard.armed = false;

    // Emit external `frame0.zstd` if `--emit-frame0-dir` was requested.
    if let Some(f0w) = deferred_external_frame0_writer.take() {
        let _ = f0w.finish(build_id)?;
    } else if emit_frame0_in_target && let Some(ref f0_dir) = options.emit_frame0_dir {
        std::fs::create_dir_all(f0_dir)
            .with_context(|| format!("create frame0 dir {}", f0_dir.display()))?;
        let tmp_ext = f0_dir.join(format!(".{FRAME0_SIDECAR_DATA}.tmp.{}", std::process::id()));
        hard_link_or_copy(
            &options.target.join(FRAME0_SIDECAR_DATA),
            &tmp_ext,
            options.hardlink_unchanged,
        )?;
        fsync_file(&tmp_ext)?;
        std::fs::rename(&tmp_ext, f0_dir.join(FRAME0_SIDECAR_DATA))?;
        fsync_dir(f0_dir)?;
    }

    if !options.defer_manifest {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&options.target, std::fs::Permissions::from_mode(0o555))?;
        }
    }

    Ok(UpgradeReport {
        epoch,
        source: options.source.display().to_string(),
        target: options.target.display().to_string(),
        definitive_v3: true,
        shard_count: emitted_blocks.shard_count,
        early_v3_spliced,
        vote_hash_row_len,
        frame0_emitted: emit_frame0_in_target || options.emit_frame0_dir.is_some(),
        block_count,
        transaction_count: total_transactions,
        registry_entries,
        zstd_level: options.zstd_level,
        compact_hot_payload: true,
        registry_order,
        fast_path_one_pass: used_fast_one_pass,
        inline_verified_blocks,
        manifest_deferred: options.defer_manifest,
        replay_overlay_records_merged,
        replay_metadata_txs,
        replay_inner_ix_txs,
        replay_logs_txs,
        replay_token_balances_txs,
        car_repair_rewards_bps_applied,
        car_repair_log_txs_applied,
        converter_version: converter_version_string(),
        blockhash_shift_applied: bh_shift,
        generation_digest,
    })
}

struct InputChunk {
    buf: Vec<u8>,
    base_offset: u64,
    chunk_id: usize,
    recycle_tx: mpsc::SyncSender<(Vec<u8>, usize)>,
}

impl Drop for InputChunk {
    fn drop(&mut self) {
        let buf = std::mem::take(&mut self.buf);
        let _ = self.recycle_tx.send((buf, self.chunk_id));
    }
}

struct WorkSlice<'a> {
    slice_id: usize,
    chunk: Arc<InputChunk>,
    rows: &'a [ArchiveV2HotBlockIndexRow],
}

#[derive(Default)]
struct FastBlockOut {
    block_id: u32,
    slot: u64,
    parent_slot: u64,
    tx_count: u32,
    main_sig_count: u32,
    vote_sig_count: u32,
    block_time: Option<i64>,
    block_height: Option<u64>,
    rewards_kind: u8,
    has_vote_lane: bool,
    has_consensus_meta: bool,
    has_incomplete_metadata: bool,
    has_vote_refs: bool,
    reward_count: u64,
    tx_cnt: u64,
    msg_bytes_len: u64,
    meta_bytes_len: u64,
    /// Interleaved block-order signature counts (used by lockstep PoH rewriter).
    sig_counts: Vec<u8>,
    /// Lane-split signature counts & vote bitmap (non-empty only when `has_vote_lane`).
    main_sig_counts: Vec<u8>,
    vote_sig_counts: Vec<u8>,
    vote_bitmap: Vec<u8>,
    /// Concatenated compressed frames `[F0][F1a][F2][F1b][F3][C_zstd]` (empty frames elided).
    compressed_blob: Vec<u8>,
    uncompressed_len: u32,
    f0_len: u32,
    f1a_len: u32,
    f2_len: u32,
    f1b_len: u32,
    f3_len: u32,
    c_zstd_len: u32,
    verified: bool,
}

impl FastBlockOut {
    #[inline]
    fn total_sig_count(&self) -> u32 {
        self.main_sig_count + self.vote_sig_count
    }
}

#[derive(Clone, Copy, Default)]
struct CompressedV6BlockMeta {
    uncompressed_len: u32,
    f0_len: u32,
    f1a_len: u32,
    f2_len: u32,
    f1b_len: u32,
    f3_len: u32,
    c_zstd_len: u32,
}

#[derive(Clone, Copy)]
struct SlotOffsetsBlockRecord {
    block_id: u32,
    slot: u64,
    parent_slot: u64,
    compressed_offset: u64,
    block_time: Option<i64>,
    block_height: Option<u64>,
    f0_len: u32,
    f1a_len: u32,
    f2_len: u32,
    f1b_len: u32,
    f3_len: u32,
    c_len: u32,
    main_sig_count: u32,
    rewards_kind: u8,
    has_vote_lane: bool,
    has_consensus_meta: bool,
    has_incomplete_metadata: bool,
}

/// Zero-copy `zstd_safe::CCtx` compressor that appends compressed frames directly into a
/// caller-owned `Vec<u8>` via `std::io::Cursor<&mut Vec<u8>>` with RFC 8878 `Frame_Content_Size`
/// enabled — zero intermediate buffers and zero Frame-0 re-encoding on `BZV3 v6`.
struct DirectZstdCompressor {
    cctx: zstd::zstd_safe::CCtx<'static>,
}

impl DirectZstdCompressor {
    fn new(level: i32) -> Result<Self> {
        let mut cctx = zstd::zstd_safe::CCtx::create();
        cctx.set_parameter(zstd::zstd_safe::CParameter::CompressionLevel(level))
            .map_err(|code| {
                anyhow::anyhow!(
                    "zstd set level {level}: {}",
                    zstd::zstd_safe::get_error_name(code)
                )
            })?;
        cctx.set_parameter(zstd::zstd_safe::CParameter::ContentSizeFlag(true))
            .map_err(|code| {
                anyhow::anyhow!(
                    "zstd set ContentSizeFlag: {}",
                    zstd::zstd_safe::get_error_name(code)
                )
            })?;
        Ok(Self { cctx })
    }

    #[inline]
    fn compress_append(&mut self, src: &[u8], dst: &mut Vec<u8>) -> Result<usize> {
        let bound = zstd::zstd_safe::compress_bound(src.len());
        dst.reserve(bound);
        let start = dst.len();
        let mut cursor = std::io::Cursor::new(dst);
        cursor.set_position(start as u64);
        let written = self.cctx.compress2(&mut cursor, src).map_err(|code| {
            anyhow::anyhow!(
                "zstd compress2 failed: {}",
                zstd::zstd_safe::get_error_name(code)
            )
        })?;
        Ok(written)
    }
}

/// Recycled 16 MiB chunk shared between the background `blocks.zstd` DiskWriter thread and the
/// parallel SHA-NI Hasher thread. Returning the buffer on `Drop` guarantees bounded 64 MiB RAM.
struct AsyncWriteChunk {
    buf: Vec<u8>,
    recycle_tx: mpsc::SyncSender<Vec<u8>>,
}

impl Drop for AsyncWriteChunk {
    fn drop(&mut self) {
        let mut buf = std::mem::take(&mut self.buf);
        buf.clear();
        let _ = self.recycle_tx.send(buf);
    }
}

enum DiskWriteMsg {
    Chunk(Arc<AsyncWriteChunk>),
    Rotate {
        next_path: PathBuf,
        next_name: String,
    },
}

enum HashMsg {
    Chunk(Arc<AsyncWriteChunk>),
    Rotate { next_name: String },
}

#[derive(Default)]
struct EmittedBlocksFiles {
    /// `0` for monolithic `blocks.zstd`, `1..=1024` for sharded `blocks-000.zstd ..`.
    shard_count: u16,
    total_bytes: u64,
    /// `(filename, byte_len, Option<sha256_hex>)` for every emitted block file.
    files: Vec<(String, u64, Option<String>)>,
}

/// Asynchronous 16 MiB-buffered sequential block-store writer with `DONTNEED` page-cache eviction,
/// zero-stall `< 4 GiB` shard rotation (`blocks-000.zstd ..`), and optional parallel streaming
/// SHA-256 computation per shard (zero re-read of ~117 GiB block shards at seal).
struct AsyncHashingDontNeedWriter {
    out_dir: PathBuf,
    shard_max_bytes: u64,
    cur_shard_id: u16,
    cur_shard_offset: u64,
    total_bytes: u64,
    active_buf: Vec<u8>,
    recycle_tx: mpsc::SyncSender<Vec<u8>>,
    recycle_rx: mpsc::Receiver<Vec<u8>>,
    disk_tx: Option<mpsc::SyncSender<DiskWriteMsg>>,
    hash_tx: Option<mpsc::SyncSender<HashMsg>>,
    disk_handle: Option<std::thread::JoinHandle<Result<Vec<(String, u64)>>>>,
    hash_handle: Option<std::thread::JoinHandle<Vec<(String, String)>>>,
}

impl AsyncHashingDontNeedWriter {
    fn open(out_dir: &Path, shard_max_bytes: u64, compute_sha256: bool) -> Result<Self> {
        ensure!(
            shard_max_bytes <= ARCHIVE_V3_SLOT_OFFSETS_SHARD_MAX_BYTES,
            "shard_max_bytes {shard_max_bytes} exceeds 4 GiB limit {ARCHIVE_V3_SLOT_OFFSETS_SHARD_MAX_BYTES}"
        );
        let first_name = if shard_max_bytes > 0 {
            archive_v3_blocks_shard_file_name(0)
        } else {
            ARCHIVE_V3_BLOCKS_FILE.to_owned()
        };
        let first_path = out_dir.join(&first_name);
        let mut file = File::create(&first_path)
            .with_context(|| format!("create {}", first_path.display()))?;
        let (recycle_tx, recycle_rx) = mpsc::sync_channel::<Vec<u8>>(ASYNC_WRITER_BUFFERS + 2);
        for _ in 0..(ASYNC_WRITER_BUFFERS - 1) {
            let _ = recycle_tx.send(Vec::with_capacity(ASYNC_WRITER_CHUNK_BYTES));
        }
        let active_buf = Vec::with_capacity(ASYNC_WRITER_CHUNK_BYTES);

        let disk_first_name = first_name.clone();
        let (disk_tx, disk_rx) = mpsc::sync_channel::<DiskWriteMsg>(ASYNC_WRITER_BUFFERS + 2);
        let disk_handle = std::thread::Builder::new()
            .name("bz-blocks-writer".to_owned())
            .spawn(move || -> Result<Vec<(String, u64)>> {
                let mut emitted = Vec::new();
                let mut cur_name = disk_first_name;
                let mut written = 0u64;
                let mut last_evict = 0u64;
                while let Ok(msg) = disk_rx.recv() {
                    match msg {
                        DiskWriteMsg::Chunk(chunk) => {
                            if !chunk.buf.is_empty() {
                                file.write_all(&chunk.buf)?;
                                written = written.saturating_add(chunk.buf.len() as u64);
                                if written.saturating_sub(last_evict) >= DONTNEED_FLUSH_BYTES {
                                    advise_file_dontneed_range(
                                        &file,
                                        last_evict,
                                        written - last_evict,
                                    );
                                    last_evict = written;
                                }
                            }
                        }
                        DiskWriteMsg::Rotate {
                            next_path,
                            next_name,
                        } => {
                            file.flush()?;
                            let final_len = file.metadata()?.len();
                            if final_len > 0 {
                                advise_file_dontneed_range(&file, 0, final_len);
                            }
                            ensure!(
                                final_len == written,
                                "{cur_name} final length {final_len} != written {written}"
                            );
                            emitted.push((cur_name, final_len));
                            file = File::create(&next_path)
                                .with_context(|| format!("create {}", next_path.display()))?;
                            cur_name = next_name;
                            written = 0;
                            last_evict = 0;
                        }
                    }
                }
                file.flush()?;
                let final_len = file.metadata()?.len();
                if final_len > 0 {
                    advise_file_dontneed_range(&file, 0, final_len);
                }
                ensure!(
                    final_len == written,
                    "{cur_name} final length {final_len} != written {written}"
                );
                emitted.push((cur_name, final_len));
                Ok(emitted)
            })
            .context("spawn blocks writer thread")?;

        let (hash_tx, hash_handle) = if compute_sha256 {
            let (htx, hrx) = mpsc::sync_channel::<HashMsg>(ASYNC_WRITER_BUFFERS + 2);
            let hash_first_name = first_name;
            let handle = std::thread::Builder::new()
                .name("bz-blocks-sha256".to_owned())
                .spawn(move || -> Vec<(String, String)> {
                    let mut digests = Vec::new();
                    let mut cur_name = hash_first_name;
                    let mut hasher = Sha256::new();
                    while let Ok(msg) = hrx.recv() {
                        match msg {
                            HashMsg::Chunk(chunk) => {
                                if !chunk.buf.is_empty() {
                                    hasher.update(&chunk.buf);
                                }
                            }
                            HashMsg::Rotate { next_name } => {
                                let finished = std::mem::replace(&mut hasher, Sha256::new());
                                digests.push((cur_name, hex::encode(finished.finalize())));
                                cur_name = next_name;
                            }
                        }
                    }
                    digests.push((cur_name, hex::encode(hasher.finalize())));
                    digests
                })
                .context("spawn blocks sha256 thread")?;
            (Some(htx), Some(handle))
        } else {
            (None, None)
        };

        Ok(Self {
            out_dir: out_dir.to_path_buf(),
            shard_max_bytes,
            cur_shard_id: 0,
            cur_shard_offset: 0,
            total_bytes: 0,
            active_buf,
            recycle_tx,
            recycle_rx,
            disk_tx: Some(disk_tx),
            hash_tx,
            disk_handle: Some(disk_handle),
            hash_handle,
        })
    }

    fn flush_active_chunk(&mut self, allocate_replacement: bool) -> Result<()> {
        if self.active_buf.is_empty() {
            return Ok(());
        }
        let replacement = if allocate_replacement {
            match self.recycle_rx.recv() {
                Ok(mut b) => {
                    b.clear();
                    b
                }
                Err(_) => Vec::with_capacity(ASYNC_WRITER_CHUNK_BYTES),
            }
        } else {
            Vec::new()
        };
        let filled = std::mem::replace(&mut self.active_buf, replacement);
        let chunk = Arc::new(AsyncWriteChunk {
            buf: filled,
            recycle_tx: self.recycle_tx.clone(),
        });
        if let Some(ref htx) = self.hash_tx {
            htx.send(HashMsg::Chunk(Arc::clone(&chunk)))
                .map_err(|_| anyhow::anyhow!("blocks sha256 thread exited early"))?;
        }
        if let Some(ref dtx) = self.disk_tx {
            dtx.send(DiskWriteMsg::Chunk(chunk))
                .map_err(|_| anyhow::anyhow!("blocks writer thread exited early"))?;
        }
        Ok(())
    }

    #[inline]
    fn write_all(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            let space = ASYNC_WRITER_CHUNK_BYTES.saturating_sub(self.active_buf.len());
            if space == 0 {
                self.flush_active_chunk(true)?;
                continue;
            }
            let take = data.len().min(space);
            self.active_buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.active_buf.len() >= ASYNC_WRITER_CHUNK_BYTES {
                self.flush_active_chunk(true)?;
            }
        }
        Ok(())
    }

    /// Write one `BZV3 v6` block span (`[F0][F1a][F2][F1b][F3][main_raw_sigs][C_zstd][vote_raw_sigs]`),
    /// rotating to the next `< 4 GiB` shard when needed, and return `(packed_offset, actual_c_len)`.
    /// Zero-copy when `!has_vote_lane` (all Alpenglow epochs and vote-free blocks).
    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn write_block_v6(
        &mut self,
        compressed_blob: &[u8],
        f0_len: u32,
        f1a_len: u32,
        f2_len: u32,
        f1b_len: u32,
        f3_len: u32,
        c_zstd_len: u32,
        raw_sigs: &[u8],
        has_vote_lane: bool,
        main_sig_counts: &[u8],
        vote_sig_counts: &[u8],
        vote_bitmap: &[u8],
        main_sigs_scratch: &mut Vec<u8>,
        vote_sigs_scratch: &mut Vec<u8>,
    ) -> Result<(u64, u32)> {
        let main_frames_end = (f0_len as usize)
            .checked_add(f1a_len as usize)
            .and_then(|n| n.checked_add(f2_len as usize))
            .and_then(|n| n.checked_add(f1b_len as usize))
            .and_then(|n| n.checked_add(f3_len as usize))
            .context("v6 main_frames_end overflow")?;
        ensure!(
            main_frames_end + (c_zstd_len as usize) == compressed_blob.len(),
            "v6 compressed_blob len {} != main_frames ({main_frames_end}) + c_zstd ({c_zstd_len})",
            compressed_blob.len()
        );
        let span = (compressed_blob.len() as u64)
            .checked_add(raw_sigs.len() as u64)
            .context("block byte span overflow")?;
        if self.shard_max_bytes > 0 {
            ensure!(
                span <= ARCHIVE_V3_SLOT_OFFSETS_SHARD_MAX_BYTES,
                "single block span {span} exceeds 4 GiB shard ceiling"
            );
            if self.cur_shard_offset > 0
                && self.cur_shard_offset.saturating_add(span) > self.shard_max_bytes
            {
                self.flush_active_chunk(true)?;
                let next_shard = self
                    .cur_shard_id
                    .checked_add(1)
                    .context("shard_id overflow")?;
                ensure!(
                    next_shard < ARCHIVE_V3_SLOT_OFFSETS_MAX_SHARDS,
                    "block shard count exceeds maximum {ARCHIVE_V3_SLOT_OFFSETS_MAX_SHARDS}"
                );
                let next_name = archive_v3_blocks_shard_file_name(next_shard);
                let next_path = self.out_dir.join(&next_name);
                if let Some(ref htx) = self.hash_tx {
                    htx.send(HashMsg::Rotate {
                        next_name: next_name.clone(),
                    })
                    .map_err(|_| anyhow::anyhow!("blocks sha256 thread exited early"))?;
                }
                if let Some(ref dtx) = self.disk_tx {
                    dtx.send(DiskWriteMsg::Rotate {
                        next_path,
                        next_name,
                    })
                    .map_err(|_| anyhow::anyhow!("blocks writer thread exited early"))?;
                }
                self.cur_shard_id = next_shard;
                self.cur_shard_offset = 0;
            }
        }
        let packed_offset = if self.shard_max_bytes > 0 {
            let off_u32 = u32::try_from(self.cur_shard_offset)
                .context("intra-shard block offset overflows u32")?;
            ArchiveV3SlotOffsetsRow::pack_sharded_offset(self.cur_shard_id, off_u32)
                .map_err(anyhow::Error::msg)?
        } else {
            self.cur_shard_offset
        };

        let main_frames = &compressed_blob[..main_frames_end];
        let c_zstd = &compressed_blob[main_frames_end..];
        let actual_c_len = if !has_vote_lane {
            self.write_all(main_frames)?;
            if !raw_sigs.is_empty() {
                self.write_all(raw_sigs)?;
            }
            if !c_zstd.is_empty() {
                self.write_all(c_zstd)?;
            }
            c_zstd_len
        } else {
            main_sigs_scratch.clear();
            vote_sigs_scratch.clear();
            let total_tx = main_sig_counts.len() + vote_sig_counts.len();
            let mut off = 0usize;
            let mut mi = 0usize;
            let mut vi = 0usize;
            for ti in 0..total_tx {
                let is_vote = ((vote_bitmap[ti >> 3] >> (ti & 7)) & 1) != 0;
                if is_vote {
                    let n = usize::from(vote_sig_counts[vi]) * 64;
                    vi += 1;
                    vote_sigs_scratch.extend_from_slice(&raw_sigs[off..off + n]);
                    off += n;
                } else {
                    let n = usize::from(main_sig_counts[mi]) * 64;
                    mi += 1;
                    main_sigs_scratch.extend_from_slice(&raw_sigs[off..off + n]);
                    off += n;
                }
            }
            ensure!(
                off == raw_sigs.len() && mi == main_sig_counts.len() && vi == vote_sig_counts.len(),
                "v6 signature split length mismatch: off={off} raw={} mi={mi}/{} vi={vi}/{}",
                raw_sigs.len(),
                main_sig_counts.len(),
                vote_sig_counts.len()
            );
            self.write_all(main_frames)?;
            if !main_sigs_scratch.is_empty() {
                self.write_all(main_sigs_scratch)?;
            }
            if !c_zstd.is_empty() {
                self.write_all(c_zstd)?;
            }
            if !vote_sigs_scratch.is_empty() {
                self.write_all(vote_sigs_scratch)?;
            }
            c_zstd_len
                .checked_add(u32::try_from(vote_sigs_scratch.len())?)
                .context("v6 c_len overflow")?
        };
        self.cur_shard_offset += span;
        self.total_bytes += span;
        Ok((packed_offset, actual_c_len))
    }

    #[inline]
    fn total_bytes_written(&self) -> u64 {
        self.total_bytes
    }

    fn finish(mut self) -> Result<EmittedBlocksFiles> {
        self.flush_active_chunk(false)?;
        self.disk_tx.take();
        self.hash_tx.take();
        let disk_files = self
            .disk_handle
            .take()
            .expect("disk_handle present")
            .join()
            .map_err(|_| anyhow::anyhow!("blocks writer thread panicked"))??;
        let hash_files = match self.hash_handle.take() {
            Some(h) => Some(
                h.join()
                    .map_err(|_| anyhow::anyhow!("blocks sha256 thread panicked"))?,
            ),
            None => None,
        };
        let mut sum = 0u64;
        let mut files = Vec::with_capacity(disk_files.len());
        if let Some(hashes) = hash_files {
            ensure!(
                hashes.len() == disk_files.len(),
                "blocks sha256 count {} != disk shard count {}",
                hashes.len(),
                disk_files.len()
            );
            for ((dname, dlen), (hname, hsha)) in disk_files.into_iter().zip(hashes.into_iter()) {
                ensure!(
                    dname == hname,
                    "blocks shard name mismatch: {dname} != {hname}"
                );
                sum = sum.saturating_add(dlen);
                files.push((dname, dlen, Some(hsha)));
            }
        } else {
            for (dname, dlen) in disk_files {
                sum = sum.saturating_add(dlen);
                files.push((dname, dlen, None));
            }
        }
        ensure!(
            sum == self.total_bytes,
            "blocks total written bytes {sum} != tracked {}",
            self.total_bytes
        );
        let shard_count = if self.shard_max_bytes > 0 {
            u16::try_from(files.len()).context("shard_count overflow")?
        } else {
            0
        };
        Ok(EmittedBlocksFiles {
            shard_count,
            total_bytes: sum,
            files,
        })
    }
}

impl Drop for AsyncHashingDontNeedWriter {
    fn drop(&mut self) {
        self.disk_tx.take();
        self.hash_tx.take();
        if let Some(h) = self.disk_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.hash_handle.take() {
            let _ = h.join();
        }
    }
}

/// Source block-store file(s): 1 path for monolithic V2/Early-V3/Definitive-V3,
/// or `shard_count` paths (`blocks-000.zstd ..`) + per-row `shard_id` for sharded Definitive V3.
#[derive(Clone)]
struct SourceBlockFiles {
    paths: Vec<PathBuf>,
    /// Empty when monolithic (all blocks live in `paths[0]`); otherwise `shard_id` per block index.
    row_shards: Vec<u16>,
}

impl SourceBlockFiles {
    #[inline]
    fn shard_for(&self, block_idx: usize) -> u16 {
        if self.row_shards.is_empty() {
            0
        } else {
            self.row_shards[block_idx]
        }
    }
}

/// Per-block raw signature source descriptor: contiguous (`signatures.bin` / v3 inline / v4 no-vote)
/// or split across `main_raw_sigs` + Frame `C` trailing `vote_raw_sigs` on `BZSLOF3! v4` sources with votes.
#[derive(Clone, Copy)]
enum SigSourceEntry {
    Contiguous {
        file_idx: u16,
        offset: u64,
        sig_count: u32,
    },
    SplitV4 {
        file_idx: u16,
        span_offset: u64,
        slot: u64,
        f0_len: u32,
        main_frames_len: u32,
        main_sig_count: u32,
        c_len: u32,
    },
}

impl SigSourceEntry {
    #[inline]
    const fn file_idx(self) -> u16 {
        match self {
            Self::Contiguous { file_idx, .. } | Self::SplitV4 { file_idx, .. } => file_idx,
        }
    }
}

/// Exact per-block raw signature locations in the source archive (either separate `signatures.bin`
/// or inline raw signatures in monolithic/sharded Definitive V3 v3/v4 block files).
struct SignatureSourceLayout {
    paths: Vec<PathBuf>,
    entries: Vec<SigSourceEntry>,
}

struct PrefetchedSigChunk {
    buf: Vec<u8>,
    /// Start byte offset within `buf` for each block in `[first_block..first_block + block_count]`.
    block_offsets: Vec<usize>,
    first_block: usize,
}

/// Coalesced background `signatures.bin` / inline-sig reader thread (16 MiB sequential chunks,
/// 4 recycled buffers, `advise_file_sequential` + `DONTNEED`) so Stage 4 appends ~55 GiB of raw
/// signatures into `blocks.zstd` with zero blocking I/O stalls.
struct AsyncSignaturePrefetcher {
    ready_rx: mpsc::Receiver<Result<PrefetchedSigChunk>>,
    recycle_tx: Option<mpsc::SyncSender<Vec<u8>>>,
    handle: Option<std::thread::JoinHandle<Result<()>>>,
    current: Option<PrefetchedSigChunk>,
    cancel: Arc<AtomicBool>,
}

impl AsyncSignaturePrefetcher {
    fn spawn(layout: SignatureSourceLayout) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let (ready_tx, ready_rx) =
            mpsc::sync_channel::<Result<PrefetchedSigChunk>>(SIG_PREFETCH_BUFFERS);
        let (recycle_tx, recycle_rx) = mpsc::sync_channel::<Vec<u8>>(SIG_PREFETCH_BUFFERS + 2);
        for _ in 0..SIG_PREFETCH_BUFFERS {
            let _ = recycle_tx.send(Vec::with_capacity(SIG_PREFETCH_CHUNK_BYTES));
        }

        let handle = std::thread::Builder::new()
            .name("bz-sig-prefetch".to_owned())
            .spawn(move || -> Result<()> {
                let mut cur_file_idx = 0u16;
                let mut file = File::open(&layout.paths[0]).with_context(|| {
                    format!("open signature source {}", layout.paths[0].display())
                })?;
                advise_file_sequential(&file);
                let total = layout.entries.len();
                let mut pos = 0usize;
                let mut cur_file_off = 0u64;
                let mut last_evict = 0u64;
                let mut v4_decomp: Option<zstd::bulk::Decompressor<'_>> = None;
                let mut v4_f0_comp = Vec::new();
                let mut v4_f0_raw = Vec::new();
                let mut v4_main_sigs = Vec::new();
                let mut v4_c_region = Vec::new();
                let mut v4_interleaved = Vec::new();

                while pos < total && !cancel_bg.load(Ordering::Relaxed) {
                    let mut buf = match recycle_rx.recv() {
                        Ok(b) => b,
                        Err(_) => break,
                    };
                    buf.clear();
                    let first_block = pos;
                    let mut block_offsets = Vec::with_capacity(2048);

                    let first_entry = layout.entries[pos];
                    let first_file_idx = first_entry.file_idx();
                    if first_file_idx != cur_file_idx {
                        if cur_file_off > last_evict {
                            advise_file_dontneed_range(
                                &file,
                                last_evict,
                                cur_file_off - last_evict,
                            );
                        }
                        let next_path = &layout.paths[first_file_idx as usize];
                        file = File::open(next_path).with_context(|| {
                            format!("open signature source {}", next_path.display())
                        })?;
                        advise_file_sequential(&file);
                        cur_file_idx = first_file_idx;
                        cur_file_off = 0;
                        last_evict = 0;
                    }

                    // Fast contiguous batch when all entries in chunk are `Contiguous`.
                    let mut end = pos;
                    if let SigSourceEntry::Contiguous {
                        offset: first_file_off,
                        ..
                    } = first_entry
                    {
                        let mut chunk_bytes = 0usize;
                        let mut is_contiguous = true;
                        let mut expected_file_off = first_file_off;
                        while end < total {
                            let SigSourceEntry::Contiguous {
                                file_idx: fidx,
                                offset: off,
                                sig_count: sc,
                            } = layout.entries[end]
                            else {
                                break;
                            };
                            if fidx != first_file_idx {
                                break;
                            }
                            let nbytes = (sc as usize) * 64;
                            if end > pos && chunk_bytes + nbytes > SIG_PREFETCH_CHUNK_BYTES {
                                break;
                            }
                            if nbytes > 0 && off != expected_file_off {
                                is_contiguous = false;
                            }
                            block_offsets.push(chunk_bytes);
                            chunk_bytes += nbytes;
                            if nbytes > 0 {
                                expected_file_off = off + nbytes as u64;
                            }
                            end += 1;
                        }
                        block_offsets.push(chunk_bytes);
                        buf.resize(chunk_bytes, 0);

                        if chunk_bytes > 0 {
                            if is_contiguous {
                                if first_file_off != cur_file_off {
                                    file.seek(SeekFrom::Start(first_file_off))?;
                                    cur_file_off = first_file_off;
                                }
                                file.read_exact(&mut buf)?;
                                cur_file_off += chunk_bytes as u64;
                            } else {
                                for (i, entry) in layout.entries[pos..end].iter().enumerate() {
                                    let SigSourceEntry::Contiguous {
                                        offset: off,
                                        sig_count: sc,
                                        ..
                                    } = *entry
                                    else {
                                        unreachable!()
                                    };
                                    let nbytes = (sc as usize) * 64;
                                    if nbytes == 0 {
                                        continue;
                                    }
                                    if off != cur_file_off {
                                        file.seek(SeekFrom::Start(off))?;
                                        cur_file_off = off;
                                    }
                                    let dst_start = block_offsets[i];
                                    file.read_exact(&mut buf[dst_start..dst_start + nbytes])?;
                                    cur_file_off += nbytes as u64;
                                }
                            }
                        }
                    } else {
                        // `SplitV4` source block with Vote Lane: read F0 + main_sigs + C_region
                        // and re-interleave exact block-order signatures via `vote_bitmap`.
                        let decomp = match v4_decomp.as_mut() {
                            Some(d) => d,
                            None => v4_decomp.insert(zstd::bulk::Decompressor::new()?),
                        };
                        while end < total {
                            let SigSourceEntry::SplitV4 {
                                file_idx: fidx,
                                span_offset,
                                slot,
                                f0_len,
                                main_frames_len,
                                main_sig_count,
                                c_len,
                            } = layout.entries[end]
                            else {
                                break;
                            };
                            if fidx != first_file_idx {
                                break;
                            }
                            if end > pos && buf.len() >= SIG_PREFETCH_CHUNK_BYTES {
                                break;
                            }
                            block_offsets.push(buf.len());
                            v4_f0_comp.resize(f0_len as usize, 0);
                            if span_offset != cur_file_off {
                                file.seek(SeekFrom::Start(span_offset))?;
                                cur_file_off = span_offset;
                            }
                            file.read_exact(&mut v4_f0_comp)?;
                            cur_file_off += u64::from(f0_len);
                            decompress_into_auto(decomp, &v4_f0_comp, 0, &mut v4_f0_raw)?;
                            let f0 = decode_v6_frame0(&v4_f0_raw, Some(slot))
                                .map_err(anyhow::Error::msg)?;

                            let main_sig_off = span_offset + u64::from(main_frames_len);
                            let main_sig_bytes = (main_sig_count as usize) * 64;
                            v4_main_sigs.resize(main_sig_bytes, 0);
                            if main_sig_bytes > 0 {
                                if main_sig_off != cur_file_off {
                                    file.seek(SeekFrom::Start(main_sig_off))?;
                                    cur_file_off = main_sig_off;
                                }
                                file.read_exact(&mut v4_main_sigs)?;
                                cur_file_off += main_sig_bytes as u64;
                            }

                            let c_off = main_sig_off + main_sig_bytes as u64;
                            v4_c_region.resize(c_len as usize, 0);
                            if c_len > 0 {
                                if c_off != cur_file_off {
                                    file.seek(SeekFrom::Start(c_off))?;
                                    cur_file_off = c_off;
                                }
                                file.read_exact(&mut v4_c_region)?;
                                cur_file_off += u64::from(c_len);
                            }
                            let (_c_zstd, vote_sigs) =
                                split_v6_frame_c_compressed(&v4_c_region, f0.vote_sig_total())
                                    .map_err(anyhow::Error::msg)?;
                            interleave_sigs_by_vote_bitmap(
                                &v4_main_sigs,
                                vote_sigs,
                                &f0,
                                &mut v4_interleaved,
                            )
                            .map_err(anyhow::Error::msg)?;
                            buf.extend_from_slice(&v4_interleaved);
                            end += 1;
                        }
                        block_offsets.push(buf.len());
                    }

                    if cur_file_off.saturating_sub(last_evict) >= DONTNEED_FLUSH_BYTES {
                        advise_file_dontneed_range(&file, last_evict, cur_file_off - last_evict);
                        last_evict = cur_file_off;
                    }

                    let chunk = PrefetchedSigChunk {
                        buf,
                        block_offsets,
                        first_block,
                    };
                    if ready_tx.send(Ok(chunk)).is_err() {
                        break;
                    }
                    pos = end;
                }
                if cur_file_off > last_evict {
                    advise_file_dontneed_range(&file, last_evict, cur_file_off - last_evict);
                }
                Ok(())
            })
            .expect("spawn signature prefetch thread");

        Self {
            ready_rx,
            recycle_tx: Some(recycle_tx),
            handle: Some(handle),
            current: None,
            cancel,
        }
    }

    #[inline]
    fn next_block_sigs(&mut self, block_idx: usize, expected_sig_count: u32) -> Result<&[u8]> {
        loop {
            let need_next = match self.current {
                Some(ref c) => {
                    let count = c.block_offsets.len() - 1;
                    block_idx >= c.first_block + count
                }
                None => true,
            };
            if !need_next {
                break;
            }
            if let Some(old) = self.current.take()
                && let Some(ref rtx) = self.recycle_tx
            {
                let _ = rtx.send(old.buf);
            }
            let next = self.ready_rx.recv().map_err(|_| {
                anyhow::anyhow!("signature prefetch channel closed before block {block_idx}")
            })??;
            self.current = Some(next);
        }
        let c = self.current.as_ref().expect("current chunk loaded");
        ensure!(
            block_idx >= c.first_block,
            "signature prefetch out of order: block {block_idx} < chunk start {}",
            c.first_block
        );
        let local = block_idx - c.first_block;
        let start = c.block_offsets[local];
        let end = c.block_offsets[local + 1];
        let expected_bytes = (expected_sig_count as usize) * 64;
        ensure!(
            end - start == expected_bytes,
            "signature prefetch block {block_idx} byte len {} != expected {expected_bytes}",
            end - start
        );
        Ok(&c.buf[start..end])
    }

    fn finish(mut self) -> Result<()> {
        if let Some(old) = self.current.take()
            && let Some(ref rtx) = self.recycle_tx
        {
            let _ = rtx.send(old.buf);
        }
        self.recycle_tx.take();
        if let Some(h) = self.handle.take() {
            h.join()
                .map_err(|_| anyhow::anyhow!("signature prefetch thread panicked"))??;
        }
        Ok(())
    }
}

impl Drop for AsyncSignaturePrefetcher {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        self.current.take();
        self.recycle_tx.take();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Single-file cacheline-aligned Definitive V3 `BZF003` `frame0.zstd` writer.
///
/// Layout: `64 B` `BZF003\0\0` header + `(block_count + 1) × 8 B` `f0_offsets: [u64]` +
/// concatenated verbatim `BZV3 v4` Frame 0 Zstd frames (zero separate `frame0.index`).
struct Frame0V3SidecarWriter {
    out_dir: PathBuf,
    tmp_data_path: PathBuf,
    epoch: u32,
    expected_rows: u32,
    data_start: u64,
    data_writer: Option<DontNeedWriter>,
    offsets: Vec<u64>,
    cur_offset: u64,
    armed: bool,
}

impl Frame0V3SidecarWriter {
    fn create(out_dir: &Path, epoch: u64, expected_rows: usize) -> Result<Self> {
        std::fs::create_dir_all(out_dir)
            .with_context(|| format!("create frame0 dir {}", out_dir.display()))?;
        let epoch_u32 = u32::try_from(epoch).context("BZF003 epoch overflows u32")?;
        let row_count = u32::try_from(expected_rows).context("BZF003 row_count overflows u32")?;
        let data_start = frame0_v3_data_offset(row_count).map_err(anyhow::Error::msg)?;
        let pid = std::process::id();
        let tmp_data_path = out_dir.join(format!(".{FRAME0_SIDECAR_DATA}.tmp.{pid}"));
        let mut file = File::create(&tmp_data_path)
            .with_context(|| format!("create {}", tmp_data_path.display()))?;
        file.seek(SeekFrom::Start(data_start))
            .context("seek BZF003 data start")?;
        let data_writer = DontNeedWriter::new(file, SIDECAR_BUF_CAPACITY, data_start);
        let mut offsets = Vec::with_capacity(expected_rows + 1);
        offsets.push(data_start);
        Ok(Self {
            out_dir: out_dir.to_path_buf(),
            tmp_data_path,
            epoch: epoch_u32,
            expected_rows: row_count,
            data_start,
            data_writer: Some(data_writer),
            offsets,
            cur_offset: data_start,
            armed: true,
        })
    }

    #[inline]
    fn write_block(&mut self, f0_compressed: &[u8]) -> Result<()> {
        ensure!(
            !f0_compressed.is_empty(),
            "BZF003 Frame 0 compressed slice cannot be empty"
        );
        self.data_writer
            .as_mut()
            .context("BZF003 frame0 writer already finished")?
            .write_all(f0_compressed)?;
        self.cur_offset = self
            .cur_offset
            .checked_add(f0_compressed.len() as u64)
            .context("BZF003 frame0 offset overflow")?;
        self.offsets.push(self.cur_offset);
        Ok(())
    }

    fn finish(mut self, build_id: [u8; 16]) -> Result<u64> {
        let mut dw = self
            .data_writer
            .take()
            .context("BZF003 frame0 writer already finished")?;
        dw.inner.flush()?;
        let mut file = dw.inner.into_inner()?;
        let written_rows = self.offsets.len().saturating_sub(1);
        ensure!(
            written_rows == self.expected_rows as usize,
            "BZF003 wrote {written_rows} frames, expected {}",
            self.expected_rows
        );
        let data_bytes = self.cur_offset - self.data_start;
        let expected_len = frame0_v3_expected_file_len(self.expected_rows, data_bytes)
            .map_err(anyhow::Error::msg)?;
        file.seek(SeekFrom::Start(0))
            .context("seek BZF003 header start")?;
        let mut prefix_w = BufWriter::with_capacity(SIDECAR_BUF_CAPACITY, file);
        prefix_w.write_all(&encode_frame0_v3_header_with_build_id(
            self.epoch,
            self.expected_rows,
            data_bytes,
            build_id,
        ))?;
        for &off in &self.offsets {
            prefix_w.write_all(&off.to_le_bytes())?;
        }
        prefix_w.flush()?;
        let file = prefix_w.into_inner()?;
        let final_len = file.metadata()?.len();
        ensure!(
            final_len == expected_len,
            "BZF003 final file len {final_len} != expected {expected_len}"
        );
        file.sync_all()
            .with_context(|| format!("fsync {}", self.tmp_data_path.display()))?;
        advise_file_dontneed_range(&file, 0, final_len);
        drop(file);
        std::fs::rename(&self.tmp_data_path, self.out_dir.join(FRAME0_SIDECAR_DATA))?;
        fsync_dir(&self.out_dir)?;
        self.armed = false;
        Ok(final_len)
    }
}

impl Drop for Frame0V3SidecarWriter {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.tmp_data_path);
        }
    }
}

/// Write Definitive V3 `BZSLOF3!` `slot_offsets.bin` and compute its exact SHA-256 inline.
#[allow(clippy::too_many_arguments)]
fn write_slot_offsets_v3_file(
    path: &Path,
    epoch: u64,
    slots_per_epoch: u64,
    prev_last_slot: u64,
    registry_pubkey_count: usize,
    blocks_bytes: u64,
    shard_count: u16,
    blockhash_tail_count: u16,
    vote_hash_row_len: u8,
    zstd_level: i32,
    is_first_seen: bool,
    has_replay_backfilled: bool,
    build_id: [u8; 16],
    registry_sha256_prefix: [u8; 8],
    blockhash_registry_sha256_prefix: [u8; 8],
    vote_hash_registry_sha256_prefix: [u8; 8],
    records: &[SlotOffsetsBlockRecord],
) -> Result<(ArchiveV3SlotOffsetsHeader, u64, String)> {
    ensure!(
        !records.is_empty(),
        "cannot write empty BZSLOF3! slot_offsets.bin"
    );
    let first_slot = epoch
        .checked_mul(slots_per_epoch)
        .context("BZSLOF3! first_slot overflow")?;
    let slot_count = u32::try_from(slots_per_epoch).context("BZSLOF3! slot_count overflows u32")?;
    let epoch_u32 = u32::try_from(epoch).context("BZSLOF3! epoch overflows u32")?;
    let block_count = u32::try_from(records.len()).context("BZSLOF3! block_count overflows u32")?;
    let registry_pubkey_count_u32 = u32::try_from(registry_pubkey_count)
        .context("BZSLOF3! registry_pubkey_count overflows u32")?;
    let prev_last_slot_delta = if epoch == 0 {
        0u32
    } else {
        let delta = first_slot.checked_sub(prev_last_slot).with_context(|| {
            format!("BZSLOF3! prev_last_slot {prev_last_slot} > first_slot {first_slot}")
        })?;
        u32::try_from(delta).context("BZSLOF3! prev_last_slot_delta overflows u32")?
    };

    // Validate strictly ascending slots, parent_slot chain, and contiguous block_height!
    let mut first_bh_block_id = u32::MAX;
    let mut first_bh = 0u64;
    let mut first_ts: Option<i64> = None;
    let mut min_ts = i64::MAX;
    let mut max_ts = i64::MIN;

    for (idx, rec) in records.iter().enumerate() {
        ensure!(
            rec.block_id == idx as u32,
            "BZSLOF3! block_id {} != expected {idx}",
            rec.block_id
        );
        ensure!(
            rec.slot >= first_slot && rec.slot < first_slot + slots_per_epoch,
            "BZSLOF3! slot {} outside epoch {epoch} [{first_slot}..{})",
            rec.slot,
            first_slot + slots_per_epoch
        );
        let expected_parent = if idx == 0 {
            if epoch == 0 { 0 } else { prev_last_slot }
        } else {
            ensure!(
                rec.slot > records[idx - 1].slot,
                "BZSLOF3! slot {} is not strictly after {}",
                rec.slot,
                records[idx - 1].slot
            );
            records[idx - 1].slot
        };
        ensure!(
            rec.parent_slot == expected_parent,
            "BZSLOF3! block {} slot {} parent_slot {} != expected {expected_parent}",
            rec.block_id,
            rec.slot,
            rec.parent_slot
        );
        match rec.block_height {
            None => {
                ensure!(
                    first_bh_block_id == u32::MAX,
                    "BZSLOF3! non-contiguous block_height hole at block {} slot {}",
                    rec.block_id,
                    rec.slot
                );
            }
            Some(h) => {
                if first_bh_block_id == u32::MAX {
                    first_bh_block_id = rec.block_id;
                    first_bh = h;
                } else {
                    let expected_h = first_bh
                        .checked_add(u64::from(rec.block_id - first_bh_block_id))
                        .context("BZSLOF3! block_height overflow")?;
                    ensure!(
                        h == expected_h,
                        "BZSLOF3! non-contiguous block_height {h} != expected {expected_h} at block {} slot {}",
                        rec.block_id,
                        rec.slot
                    );
                }
            }
        }
        if let Some(ts) = rec.block_time {
            if first_ts.is_none() {
                first_ts = Some(ts);
            }
            min_ts = min_ts.min(ts);
            max_ts = max_ts.max(ts);
        }
    }

    let base_block_time = match first_ts {
        None => 0i64,
        Some(ft) => {
            let hi_ok = max_ts
                .checked_sub(ft)
                .is_some_and(|d| d <= i64::from(i32::MAX));
            let lo_ok = ft
                .checked_sub(min_ts)
                .is_some_and(|d| d < i64::from(i32::MAX));
            if hi_ok && lo_ok {
                ft
            } else {
                min_ts + (max_ts - min_ts) / 2
            }
        }
    };

    let mut flags = 0u16;
    if is_first_seen {
        flags |= ARCHIVE_V3_SLOT_OFFSETS_V4_FLAG_FIRST_SEEN_REGISTRY;
    }
    if has_replay_backfilled {
        flags |= ARCHIVE_V3_SLOT_OFFSETS_V4_FLAG_HAS_REPLAY_BACKFILLED_METADATA;
    }
    if shard_count > 0 {
        ensure!(
            shard_count <= ARCHIVE_V3_SLOT_OFFSETS_MAX_SHARDS,
            "BZSLOF3! shard_count {shard_count} exceeds max {ARCHIVE_V3_SLOT_OFFSETS_MAX_SHARDS}"
        );
    }

    let header = ArchiveV3SlotOffsetsHeader {
        version: ARCHIVE_V3_SLOT_OFFSETS_VERSION_V4,
        flags,
        epoch: epoch_u32,
        slot_count,
        first_slot,
        block_count,
        registry_pubkey_count: registry_pubkey_count_u32,
        blocks_bytes,
        prev_last_slot_delta,
        first_block_height_block_id: first_bh_block_id,
        first_block_height: first_bh,
        base_block_time,
        blockhash_tail_count,
        vote_hash_row_len,
        zstd_level: i8::try_from(zstd_level).context("BZSLOF3! zstd_level overflows i8")?,
        shard_count,
        build_id,
        registry_sha256_prefix,
        blockhash_registry_sha256_prefix,
        vote_hash_registry_sha256_prefix,
        block_version: ARCHIVE_V3_FRAME0_VERSION_V6,
        stored_frames_mask: ARCHIVE_V3_STORED_FRAMES_FULL,
    };
    let header_bytes = encode_slot_offsets_v3_header(&header).map_err(anyhow::Error::msg)?;

    let mut hasher = Sha256::new();
    let mut writer = BufWriter::with_capacity(
        SIDECAR_BUF_CAPACITY,
        File::create(path).with_context(|| format!("create {}", path.display()))?,
    );
    writer.write_all(&header_bytes)?;
    hasher.update(header_bytes);

    let zero_row = [0u8; ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN_V4];
    let mut next_rec_idx = 0usize;
    for slot_rel in 0..slots_per_epoch {
        let slot = first_slot + slot_rel;
        if next_rec_idx < records.len() && records[next_rec_idx].slot == slot {
            let rec = &records[next_rec_idx];
            let block_time_delta = header
                .encode_block_time_delta(rec.block_time)
                .map_err(anyhow::Error::msg)?;
            let row = ArchiveV3SlotOffsetsRow {
                block_id: rec.block_id,
                compressed_offset: rec.compressed_offset,
                block_time_delta,
                f0_len: rec.f0_len,
                f1_len: rec.f1a_len.saturating_add(rec.f1b_len),
                f1a_len: rec.f1a_len,
                f1b_len: rec.f1b_len,
                f2_len: rec.f2_len,
                f3_len: rec.f3_len,
                c_len: rec.c_len,
                signature_count: rec.main_sig_count,
                rewards_kind: rec.rewards_kind,
                row_flags: (if rec.has_vote_lane {
                    ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_FLAG_HAS_VOTE_LANE
                } else {
                    0
                }) | (if rec.has_consensus_meta {
                    ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_FLAG_HAS_CONSENSUS_META
                } else {
                    0
                }) | (if rec.has_incomplete_metadata {
                    ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_FLAG_INCOMPLETE_METADATA
                } else {
                    0
                }),
            };
            let row_bytes = encode_slot_offsets_v4_row(&row).map_err(anyhow::Error::msg)?;
            writer.write_all(&row_bytes)?;
            hasher.update(row_bytes);
            next_rec_idx += 1;
        } else {
            writer.write_all(&zero_row)?;
            hasher.update(zero_row);
        }
    }
    ensure!(
        next_rec_idx == records.len(),
        "BZSLOF3! emitted {next_rec_idx} produced rows != {}",
        records.len()
    );
    writer.flush()?;
    let file = writer.into_inner()?;
    let final_len = file.metadata()?.len();
    let expected_len = header.file_len().map_err(anyhow::Error::msg)?;
    ensure!(
        final_len == expected_len,
        "BZSLOF3! final file length {final_len} != expected {expected_len}"
    );
    Ok((header, final_len, hex::encode(hasher.finalize())))
}

/// Compact source `vote_hash_registry.bin` (legacy 65 B/row, `BZVHR002`, or absent/0 B) into
/// Definitive V3 cacheline-aligned `BZVHR002` (`32 B` bank-only or `64 B` dual) or omit completely
/// (`row_len == 0`) when no vote hashes exist in the epoch.
fn compact_vote_hash_registry_v2(
    src_path: &Path,
    dst_path: &Path,
    epoch: u64,
    block_count: u64,
    build_id: [u8; 16],
) -> Result<(u8, Option<(u64, String)>)> {
    if !src_path.exists() {
        return Ok((0, None));
    }
    let raw = std::fs::read(src_path).with_context(|| format!("read {}", src_path.display()))?;
    if raw.is_empty() {
        return Ok((0, None));
    }

    let mut rows: Vec<(Option<[u8; 32]>, Option<[u8; 32]>)> =
        Vec::with_capacity(block_count as usize);
    let mut any_bank = false;
    let mut any_block_id = false;

    let epoch_u32 = u32::try_from(epoch).context("BZVHR002 epoch overflows u32")?;
    let block_count_u32 =
        u32::try_from(block_count).context("BZVHR002 block_count overflows u32")?;

    if is_vote_hash_registry_v2(&raw) {
        let hdr = decode_vote_hash_registry_header_v2(&raw, Some(epoch_u32))?;
        ensure!(
            hdr.block_count == block_count_u32,
            "source BZVHR002 block_count {} != expected {block_count}",
            hdr.block_count
        );
        ensure!(
            hdr.expected_file_bytes() == Some(raw.len() as u64),
            "source BZVHR002 length {} mismatches header",
            raw.len()
        );
        for chunk in
            raw[ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN..].chunks_exact(usize::from(hdr.row_len))
        {
            let (bank, bid) =
                decode_vote_hash_row_v2(chunk, hdr.row_len).map_err(anyhow::Error::msg)?;
            any_bank |= bank.is_some();
            any_block_id |= bid.is_some();
            rows.push((bank, bid));
        }
    } else {
        ensure!(
            raw.len().is_multiple_of(65),
            "source legacy vote_hash_registry.bin length {} is not a multiple of 65",
            raw.len()
        );
        let n = (raw.len() / 65) as u64;
        ensure!(
            n == block_count,
            "source legacy vote_hash_registry.bin has {n} rows, expected {block_count}"
        );
        for (idx, chunk) in raw.chunks_exact(65).enumerate() {
            let flags = chunk[0];
            ensure!(
                flags & !0b11 == 0,
                "source vote_hash_registry.bin row {idx} has unknown flags {flags:#04x}"
            );
            let bank = (flags & 1 != 0).then(|| {
                let mut h = [0u8; 32];
                h.copy_from_slice(&chunk[1..33]);
                h
            });
            let bid = (flags & 2 != 0).then(|| {
                let mut h = [0u8; 32];
                h.copy_from_slice(&chunk[33..65]);
                h
            });
            any_bank |= bank.is_some();
            any_block_id |= bid.is_some();
            rows.push((bank, bid));
        }
    }

    if !any_bank && !any_block_id {
        return Ok((0, None));
    }
    let row_len = if any_block_id {
        ARCHIVE_V3_VOTE_HASH_ROW_LEN_DUAL
    } else {
        ARCHIVE_V3_VOTE_HASH_ROW_LEN_BANK_ONLY
    };
    let hdr = ArchiveV3VoteHashRegistryHeader {
        epoch: epoch_u32,
        block_count: block_count_u32,
        row_len,
        build_id,
    };
    let hdr_bytes = encode_vote_hash_registry_header_v2(&hdr)?;
    let expected_len = hdr
        .expected_file_bytes()
        .context("BZVHR002 file size overflow")?;
    let mut out = Vec::with_capacity(expected_len as usize);
    out.extend_from_slice(&hdr_bytes);
    for (bank, bid) in rows {
        encode_vote_hash_row_v2(bank, bid, row_len, &mut out).map_err(anyhow::Error::msg)?;
    }
    ensure!(
        out.len() as u64 == expected_len,
        "BZVHR002 encoded {} bytes != expected {expected_len}",
        out.len()
    );
    let sha = hex::encode(Sha256::digest(&out));
    std::fs::write(dst_path, &out).with_context(|| format!("write {}", dst_path.display()))?;
    Ok((row_len as u8, Some((expected_len, sha))))
}

/// Per-epoch historical gap policy (`G3` + `G4`).
#[derive(Clone, Copy, Default)]
struct EpochGapPolicy {
    treat_empty_logs_as_absent: bool,
    treat_empty_inner_ix_as_absent: bool,
    mark_partial_gap_incomplete: bool,
    mark_absent_logs_incomplete: bool,
}

impl EpochGapPolicy {
    #[inline]
    const fn needs_block_gap_normalization(self) -> bool {
        self.treat_empty_logs_as_absent
            || self.treat_empty_inner_ix_as_absent
            || self.mark_partial_gap_incomplete
    }

    /// Compute `(empty_logs_as_absent, empty_inner_ix_as_absent)` for one source block.
    ///
    /// For mainnet partial-gap epochs (`148, 156, 158`), decouples the two checks (`G3` refined):
    /// - If `tx_count > 0` and the block has zero log lines, empty `logs` become `None`.
    /// - Empty `inner_instructions` become `None` ONLY if the block ALSO has zero inner
    ///   instructions across all transactions (never corrupting genuine empty CPIs on a block
    ///   that recorded CPIs).
    fn block_empty_as_absent(self, blob: &ArchiveV2HotBlockBlob) -> Result<(bool, bool), String> {
        if self.mark_partial_gap_incomplete {
            let (logs_empty, inner_empty) = hot_block_empty_logs_and_inner_ix_gaps(blob)?;
            Ok((
                self.treat_empty_logs_as_absent || logs_empty,
                self.treat_empty_inner_ix_as_absent || (logs_empty && inner_empty),
            ))
        } else {
            Ok((
                self.treat_empty_logs_as_absent,
                self.treat_empty_inner_ix_as_absent,
            ))
        }
    }
}

/// One compact vote instruction extracted in `(tx, ix)` order during Stage 2 / pre-scan (`G1`).
#[derive(Clone, Copy)]
struct ScannedVoteIx {
    last_slot: Option<u64>,
    bank_hash: [u8; 32],
    src_bank_ref: ArchiveV2VoteHashRef,
    block_id_hash: Option<[u8; 32]>,
    src_block_id_ref: Option<ArchiveV2VoteHashRef>,
    from_raw: bool,
    /// `true` iff this transaction belongs to Frame `C` Vote Lane (only Vote-Lane consensus votes
    /// may populate `vote_hash_registry.bin` and emit `ArchiveV2VoteHashRef::Block`; Main-Lane
    /// votes MUST stay `Raw`/`Zero` so `votes=false` NEVER reads `vote_hash_registry.bin`).
    is_vote_lane: bool,
}

/// Canonical `G1` per-vote-instruction hash reference assignment + resolved 32-byte ground truth
/// for parallel `N2` verification in Stage 3 without locking `CanonicalVoteHashBuilder`.
#[derive(Clone, Copy)]
struct CanonicalVoteOverride {
    bank_ref: ArchiveV2VoteHashRef,
    bank_hash: [u8; 32],
    block_id_ref: Option<ArchiveV2VoteHashRef>,
    block_id_hash: Option<[u8; 32]>,
}

/// Deterministic `(block, tx, ix)` first-hash-wins `vote_hash_registry.bin` builder (`G1`),
/// matching `blockzilla/cli/src/archive_v2.rs:2297-2360` byte-for-byte across all V2 writers.
struct CanonicalVoteHashBuilder {
    first_slot: u64,
    slots_per_epoch: u64,
    slot_to_block_id: Vec<u32>,
    rows: Vec<(Option<[u8; 32]>, Option<[u8; 32]>)>,
}

impl CanonicalVoteHashBuilder {
    fn new(epoch: u64, slots_per_epoch: u64, all_rows: &[ArchiveV2HotBlockIndexRow]) -> Self {
        let first_slot = epoch.saturating_mul(slots_per_epoch);
        let mut slot_to_block_id = vec![u32::MAX; slots_per_epoch as usize];
        for row in all_rows {
            if let Some(rel) = row.slot.checked_sub(first_slot)
                && (rel as usize) < slot_to_block_id.len()
            {
                slot_to_block_id[rel as usize] = row.block_id;
            }
        }
        Self {
            first_slot,
            slots_per_epoch,
            slot_to_block_id,
            rows: vec![(None, None); all_rows.len()],
        }
    }

    #[inline]
    fn block_id_for_slot(&self, slot: Option<u64>) -> Option<u32> {
        let s = slot?;
        let rel = s.checked_sub(self.first_slot)?;
        if rel >= self.slots_per_epoch {
            return None;
        }
        let bid = self.slot_to_block_id[rel as usize];
        (bid != u32::MAX).then_some(bid)
    }

    #[inline]
    fn ref_bank_hash(&mut self, slot: Option<u64>, hash: [u8; 32]) -> ArchiveV2VoteHashRef {
        if hash == [0u8; 32] {
            return ArchiveV2VoteHashRef::Zero;
        }
        let Some(block_id) = self.block_id_for_slot(slot) else {
            return ArchiveV2VoteHashRef::Raw(hash);
        };
        let row = &mut self.rows[block_id as usize];
        if let Some(existing) = row.0 {
            if existing != hash {
                return ArchiveV2VoteHashRef::Raw(hash);
            }
        } else {
            row.0 = Some(hash);
        }
        ArchiveV2VoteHashRef::Block(block_id)
    }

    #[inline]
    fn ref_block_id_hash(&mut self, slot: Option<u64>, hash: [u8; 32]) -> ArchiveV2VoteHashRef {
        if hash == [0u8; 32] {
            return ArchiveV2VoteHashRef::Zero;
        }
        let Some(block_id) = self.block_id_for_slot(slot) else {
            return ArchiveV2VoteHashRef::Raw(hash);
        };
        let row = &mut self.rows[block_id as usize];
        if let Some(existing) = row.1 {
            if existing != hash {
                return ArchiveV2VoteHashRef::Raw(hash);
            }
        } else {
            row.1 = Some(hash);
        }
        ArchiveV2VoteHashRef::Block(block_id)
    }

    #[inline]
    fn ref_aux_hash(hash: [u8; 32]) -> ArchiveV2VoteHashRef {
        if hash == [0u8; 32] {
            ArchiveV2VoteHashRef::Zero
        } else {
            ArchiveV2VoteHashRef::Raw(hash)
        }
    }

    /// Process one block's extracted votes in strict `(tx, ix)` order. Returns `true` iff any
    /// vote instruction in the block requires rewriting (either compacted from `Raw` or its
    /// canonical `VoteHashRef` differs from the source wire representation).
    ///
    /// Enforces the `BZV3 v6` G1 lane invariant: ONLY Vote-Lane consensus votes register rows in
    /// `vote_hash_registry.bin` and emit `Block(bid)`; Main-Lane compact votes force `Raw`/`Zero`.
    fn process_block_votes(
        &mut self,
        scanned: &[ScannedVoteIx],
        overrides_out: &mut Vec<CanonicalVoteOverride>,
    ) -> bool {
        overrides_out.clear();
        if scanned.is_empty() {
            return false;
        }
        overrides_out.reserve(scanned.len());
        let mut changed = false;
        for e in scanned {
            let (bank_ref, block_id_ref) = if e.is_vote_lane {
                (
                    self.ref_bank_hash(e.last_slot, e.bank_hash),
                    e.block_id_hash
                        .map(|h| self.ref_block_id_hash(e.last_slot, h)),
                )
            } else {
                (
                    Self::ref_aux_hash(e.bank_hash),
                    e.block_id_hash.map(Self::ref_aux_hash),
                )
            };
            if e.from_raw || bank_ref != e.src_bank_ref || block_id_ref != e.src_block_id_ref {
                changed = true;
            }
            overrides_out.push(CanonicalVoteOverride {
                bank_ref,
                bank_hash: e.bank_hash,
                block_id_ref,
                block_id_hash: e.block_id_hash,
            });
        }
        if !changed {
            overrides_out.clear();
        }
        changed
    }

    fn canonicalize_message(
        &mut self,
        msg: &mut ArchiveV2HotMessagePayload,
        src_rows: &[(Option<[u8; 32]>, Option<[u8; 32]>)],
        is_vote_lane: bool,
    ) -> Result<bool> {
        let ixs = match msg {
            ArchiveV2HotMessagePayload::Legacy(m) => &mut m.instructions[..],
            ArchiveV2HotMessagePayload::V0(m) => &mut m.instructions[..],
            ArchiveV2HotMessagePayload::V1(m) => &mut m.instructions[..],
        };
        let mut changed = false;
        for ix in ixs.iter_mut() {
            match &mut ix.data {
                ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(u) => {
                    let (last_slot, bank) = resolve_vote_update_bank_hash(u, src_rows)?;
                    let new_ref = if is_vote_lane {
                        self.ref_bank_hash(last_slot, bank)
                    } else {
                        Self::ref_aux_hash(bank)
                    };
                    if u.hash != new_ref {
                        u.hash = new_ref;
                        changed = true;
                    }
                }
                ArchiveV2HotInstructionData::VoteCompactUpdateVoteStateSwitch {
                    update,
                    switch_proof_hash,
                } => {
                    let (last_slot, bank) = resolve_vote_update_bank_hash(update, src_rows)?;
                    let new_ref = if is_vote_lane {
                        self.ref_bank_hash(last_slot, bank)
                    } else {
                        Self::ref_aux_hash(bank)
                    };
                    if update.hash != new_ref {
                        update.hash = new_ref;
                        changed = true;
                    }
                    let sw = resolve_aux_vote_hash(*switch_proof_hash)?;
                    let new_sw = Self::ref_aux_hash(sw);
                    if *switch_proof_hash != new_sw {
                        *switch_proof_hash = new_sw;
                        changed = true;
                    }
                }
                ArchiveV2HotInstructionData::VoteTowerSync(t) => {
                    let (last_slot, bank) = resolve_vote_update_bank_hash(&t.update, src_rows)?;
                    let new_bank = if is_vote_lane {
                        self.ref_bank_hash(last_slot, bank)
                    } else {
                        Self::ref_aux_hash(bank)
                    };
                    if t.update.hash != new_bank {
                        t.update.hash = new_bank;
                        changed = true;
                    }
                    let bid = resolve_vote_hash_with_rows(
                        t.block_id_hash,
                        CanonicalVoteHashSlot::BlockId,
                        src_rows,
                    )?;
                    let new_bid = if is_vote_lane {
                        self.ref_block_id_hash(last_slot, bid)
                    } else {
                        Self::ref_aux_hash(bid)
                    };
                    if t.block_id_hash != new_bid {
                        t.block_id_hash = new_bid;
                        changed = true;
                    }
                }
                ArchiveV2HotInstructionData::VoteTowerSyncSwitch {
                    tower,
                    switch_proof_hash,
                } => {
                    let (last_slot, bank) = resolve_vote_update_bank_hash(&tower.update, src_rows)?;
                    let new_bank = if is_vote_lane {
                        self.ref_bank_hash(last_slot, bank)
                    } else {
                        Self::ref_aux_hash(bank)
                    };
                    if tower.update.hash != new_bank {
                        tower.update.hash = new_bank;
                        changed = true;
                    }
                    let bid = resolve_vote_hash_with_rows(
                        tower.block_id_hash,
                        CanonicalVoteHashSlot::BlockId,
                        src_rows,
                    )?;
                    let new_bid = if is_vote_lane {
                        self.ref_block_id_hash(last_slot, bid)
                    } else {
                        Self::ref_aux_hash(bid)
                    };
                    if tower.block_id_hash != new_bid {
                        tower.block_id_hash = new_bid;
                        changed = true;
                    }
                    let sw = resolve_aux_vote_hash(*switch_proof_hash)?;
                    let new_sw = Self::ref_aux_hash(sw);
                    if *switch_proof_hash != new_sw {
                        *switch_proof_hash = new_sw;
                        changed = true;
                    }
                }
                _ => {}
            }
        }
        Ok(changed)
    }

    fn write_bzvhr002(
        &self,
        dst_path: &Path,
        epoch: u64,
        build_id: [u8; 16],
    ) -> Result<(u8, Option<(u64, String)>)> {
        let any_bank = self.rows.iter().any(|r| r.0.is_some());
        let any_block_id = self.rows.iter().any(|r| r.1.is_some());
        if !any_bank && !any_block_id {
            return Ok((0, None));
        }
        let epoch_u32 = u32::try_from(epoch).context("epoch overflows u32")?;
        let block_count_u32 = u32::try_from(self.rows.len())
            .context("vote_hash_registry block_count overflows u32")?;
        let row_len = if any_block_id {
            ARCHIVE_V3_VOTE_HASH_ROW_LEN_DUAL
        } else {
            ARCHIVE_V3_VOTE_HASH_ROW_LEN_BANK_ONLY
        };
        let hdr = ArchiveV3VoteHashRegistryHeader {
            epoch: epoch_u32,
            block_count: block_count_u32,
            row_len,
            build_id,
        };
        let hdr_bytes = encode_vote_hash_registry_header_v2(&hdr)?;
        let expected_len = hdr
            .expected_file_bytes()
            .context("BZVHR002 file size overflow")?;
        let mut out = Vec::with_capacity(expected_len as usize);
        out.extend_from_slice(&hdr_bytes);
        for &(bank, bid) in &self.rows {
            encode_vote_hash_row_v2(bank, bid, row_len, &mut out).map_err(anyhow::Error::msg)?;
        }
        ensure!(
            out.len() as u64 == expected_len,
            "BZVHR002 encoded {} bytes != expected {expected_len}",
            out.len()
        );
        let sha = hex::encode(Sha256::digest(&out));
        std::fs::write(dst_path, &out).with_context(|| format!("write {}", dst_path.display()))?;
        Ok((row_len as u8, Some((expected_len, sha))))
    }
}

fn load_source_vote_hash_rows(
    src_path: &Path,
    epoch: u64,
    block_count: u64,
) -> Result<Vec<(Option<[u8; 32]>, Option<[u8; 32]>)>> {
    if !src_path.exists() {
        return Ok(Vec::new());
    }
    let raw = std::fs::read(src_path).with_context(|| format!("read {}", src_path.display()))?;
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let epoch_u32 = u32::try_from(epoch).context("epoch overflows u32")?;
    let block_count_u32 = u32::try_from(block_count).context("block_count overflows u32")?;
    let mut rows = Vec::with_capacity(block_count as usize);
    if is_vote_hash_registry_v2(&raw) {
        let hdr = decode_vote_hash_registry_header_v2(&raw, Some(epoch_u32))?;
        ensure!(
            hdr.block_count == block_count_u32,
            "source BZVHR002 block_count {} != {block_count}",
            hdr.block_count
        );
        ensure!(
            hdr.expected_file_bytes() == Some(raw.len() as u64),
            "source BZVHR002 length {} mismatches header",
            raw.len()
        );
        for chunk in
            raw[ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN..].chunks_exact(usize::from(hdr.row_len))
        {
            rows.push(decode_vote_hash_row_v2(chunk, hdr.row_len).map_err(anyhow::Error::msg)?);
        }
    } else {
        ensure!(
            raw.len().is_multiple_of(65),
            "source legacy vote_hash_registry.bin length {} is not a multiple of 65",
            raw.len()
        );
        let n = (raw.len() / 65) as u64;
        ensure!(
            n == block_count,
            "source legacy vote_hash_registry.bin has {n} rows, expected {block_count}"
        );
        for (idx, chunk) in raw.chunks_exact(65).enumerate() {
            let flags = chunk[0];
            ensure!(
                flags & !0b11 == 0,
                "source vote_hash_registry.bin row {idx} has unknown flags {flags:#04x}"
            );
            let bank = (flags & 1 != 0).then(|| {
                let mut h = [0u8; 32];
                h.copy_from_slice(&chunk[1..33]);
                h
            });
            let bid = (flags & 2 != 0).then(|| {
                let mut h = [0u8; 32];
                h.copy_from_slice(&chunk[33..65]);
                h
            });
            rows.push((bank, bid));
        }
    }
    Ok(rows)
}

fn lookup_source_program_id(
    src_mphf_path: &Path,
    src_reg_path: &Path,
    src_reg_keys: &[[u8; 32]],
    target_key: &[u8; 32],
) -> Option<u32> {
    if src_reg_keys.len() <= 2_000_000 {
        return src_reg_keys
            .iter()
            .position(|k| k == target_key)
            .map(|i| (i + 1) as u32);
    }
    if src_mphf_path.exists()
        && let Ok(mphf) = FileBackedKeyIndex::load(src_mphf_path)
        && let Ok(reg_file) = File::open(src_reg_path)
        && let Ok(Some(id)) = mphf.lookup_verified(&reg_file, target_key)
    {
        return Some(id);
    }
    src_reg_keys
        .iter()
        .position(|k| k == target_key)
        .map(|i| (i + 1) as u32)
}

#[inline]
fn resolve_vote_hash_with_rows(
    href: ArchiveV2VoteHashRef,
    slot: CanonicalVoteHashSlot,
    rows: &[(Option<[u8; 32]>, Option<[u8; 32]>)],
) -> Result<[u8; 32]> {
    match href {
        ArchiveV2VoteHashRef::Zero => Ok([0u8; 32]),
        ArchiveV2VoteHashRef::Raw(h) => Ok(h),
        ArchiveV2VoteHashRef::Block(bid) => {
            let row = rows
                .get(bid as usize)
                .with_context(|| format!("vote_hash_registry block_id {bid} out of range"))?;
            let opt = match slot {
                CanonicalVoteHashSlot::Bank => row.0,
                CanonicalVoteHashSlot::BlockId => row.1,
                CanonicalVoteHashSlot::AuxSwitch => {
                    bail!("auxiliary switch_proof_hash cannot reference block {bid}")
                }
            };
            opt.with_context(|| {
                format!("vote_hash_registry block_id {bid} missing {:?} hash", slot)
            })
        }
    }
}

#[inline]
fn resolve_aux_vote_hash(href: ArchiveV2VoteHashRef) -> Result<[u8; 32]> {
    match href {
        ArchiveV2VoteHashRef::Zero => Ok([0u8; 32]),
        ArchiveV2VoteHashRef::Raw(h) => Ok(h),
        ArchiveV2VoteHashRef::Block(bid) => {
            bail!("auxiliary switch_proof_hash cannot reference block {bid}")
        }
    }
}

#[inline]
fn vote_update_last_slot(u: &ArchiveV2VoteStateUpdate) -> Result<Option<u64>> {
    let mut slot = u.root.unwrap_or_default();
    let mut last_slot = None;
    for l in &u.lockout_offsets {
        slot = slot
            .checked_add(l.offset)
            .context("vote lockout slot overflow")?;
        last_slot = Some(slot);
    }
    Ok(last_slot)
}

#[inline]
fn resolve_vote_update_bank_hash(
    u: &ArchiveV2VoteStateUpdate,
    rows: &[(Option<[u8; 32]>, Option<[u8; 32]>)],
) -> Result<(Option<u64>, [u8; 32])> {
    let last_slot = vote_update_last_slot(u)?;
    let bank = resolve_vote_hash_with_rows(u.hash, CanonicalVoteHashSlot::Bank, rows)?;
    Ok((last_slot, bank))
}

/// Exact `BZV3 v6` Vote-Lane predicate for an owned normalized transaction (Path 4 replay/slow path).
fn is_owned_tx_consensus_vote_lane(
    msg: &ArchiveV2HotMessagePayload,
    signature_count: u8,
    tx_flags: u32,
    meta: Option<&CompactMetaV1>,
    src_reg_keys: &[[u8; 32]],
) -> Result<bool> {
    let ArchiveV2HotMessagePayload::Legacy(m) = msg else {
        return Ok(false);
    };
    if !(1..=2).contains(&m.header.num_required_signatures)
        || signature_count != m.header.num_required_signatures
        || m.instructions.len() != 1
    {
        return Ok(false);
    }
    let ix = &m.instructions[0];
    let Some(prog_pk) = m.account_keys.get(usize::from(ix.program_id_index)) else {
        return Ok(false);
    };
    if resolve_src_pubkey(src_reg_keys, prog_pk)? != VOTE_PROGRAM_ID {
        return Ok(false);
    }
    if !is_consensus_vote_instruction_data(&ix.data) {
        return Ok(false);
    }
    let (inner_non_empty, tx_rewards_non_empty) = match meta {
        Some(cm) => (
            cm.inner_instructions
                .as_ref()
                .is_some_and(|v| !v.is_empty()),
            !cm.rewards.is_empty(),
        ),
        None => (false, false),
    };
    Ok(is_consensus_vote_metadata_eligible(
        tx_flags,
        inner_non_empty,
        tx_rewards_non_empty,
    ))
}

/// Inspect a Current-schema `CompactMetaV1` wire slice ONLY for consensus-vote-shaped txs to
/// determine `(inner_instructions_non_empty, tx_rewards_non_empty)` without allocating.
fn v2_meta_consensus_vote_eligible(tx_flags: u32, dslice: &[u8]) -> Result<bool> {
    if !is_consensus_vote_metadata_eligible(tx_flags, false, false) {
        return Ok(false);
    }
    if (tx_flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) == 0 {
        return Ok(true);
    }
    if let Ok((inner_non_empty, tx_rewards_non_empty)) =
        blockzilla_archive_v2::wire_decode::scan_meta_inner_and_rewards_non_empty_current(dslice)
    {
        return Ok(is_consensus_vote_metadata_eligible(
            tx_flags,
            inner_non_empty,
            tx_rewards_non_empty,
        ));
    }
    let (meta, _) = decode_archive_v2_historical_source_metadata_owned(dslice)?;
    let inner_non_empty = meta
        .inner_instructions
        .as_ref()
        .is_some_and(|v| !v.is_empty());
    let tx_rewards_non_empty = !meta.rewards.is_empty();
    Ok(is_consensus_vote_metadata_eligible(
        tx_flags,
        inner_non_empty,
        tx_rewards_non_empty,
    ))
}

/// Extract all canonical/typed `Vote*` (`tags 5..=8` or compactable `Raw` targeting `VOTE_PROGRAM_ID`)
/// instructions from one current-schema V2 block in strict `(tx, ix)` order (`G1`), tagged with
/// exact `is_vote_lane` classification matching `v3_v6.rs` 100%.
/// Zero work on blocks where `VOTE_PROGRAM_ID` does not appear (e.g. post-Alpenglow epochs).
fn scan_v2_blob_vote_ixs(
    raw_v2_buf: &[u8],
    src_reg_keys: &[[u8; 32]],
    src_vote_rows: &[(Option<[u8; 32]>, Option<[u8; 32]>)],
    vote_src_id: Option<u32>,
    out: &mut Vec<ScannedVoteIx>,
) -> Result<()> {
    out.clear();
    fn scan_rows<'a>(
        rows: impl Iterator<Item = ArchiveV2HotTxRow>,
        message_bytes: &'a [u8],
        metadata_bytes: &'a [u8],
        src_reg_keys: &[[u8; 32]],
        src_vote_rows: &[(Option<[u8; 32]>, Option<[u8; 32]>)],
        vote_src_id: Option<u32>,
        out: &mut Vec<ScannedVoteIx>,
    ) -> Result<()> {
        let mut msg_scratch = blockzilla_archive_v2::wire_decode::MessageScratch::<'a>::default();
        for row in rows {
            if (row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0 {
                continue;
            }
            let m_start = row.message_offset as usize;
            let m_end = m_start + row.message_len as usize;
            let mslice = message_bytes
                .get(m_start..m_end)
                .context("vote scan message slice out of bounds")?;
            let d_start = row.metadata_offset as usize;
            let d_end = d_start + row.metadata_len as usize;
            let dslice = metadata_bytes
                .get(d_start..d_end)
                .context("vote scan metadata slice out of bounds")?;
            let mut r = mslice;
            if msg_scratch.decode_current_prefix(&mut r).is_err() || !r.is_empty() {
                let owned = decode_compact_v2_message(CompactV2MessageSchema::Current, mslice)?;
                let is_vote_lane = match &owned {
                    ArchiveV2HotMessagePayload::Legacy(m)
                        if (1..=2).contains(&m.header.num_required_signatures)
                            && row.signature_count == m.header.num_required_signatures
                            && m.instructions.len() == 1 =>
                    {
                        let ix = &m.instructions[0];
                        let is_vp = m
                            .account_keys
                            .get(usize::from(ix.program_id_index))
                            .is_some_and(|pk| match pk {
                                CompactPubkey::Id(id) => {
                                    vote_src_id == Some(*id)
                                        || src_reg_keys
                                            .get((*id - 1) as usize)
                                            .is_some_and(|k| *k == VOTE_PROGRAM_ID)
                                }
                                CompactPubkey::Raw(k) => *k == VOTE_PROGRAM_ID,
                            });
                        is_vp
                            && is_consensus_vote_instruction_data(&ix.data)
                            && v2_meta_consensus_vote_eligible(row.flags, dslice)?
                    }
                    _ => false,
                };
                let (acct_keys, ixs) = match &owned {
                    ArchiveV2HotMessagePayload::Legacy(m) => {
                        (&m.account_keys[..], &m.instructions[..])
                    }
                    ArchiveV2HotMessagePayload::V0(m) => (&m.account_keys[..], &m.instructions[..]),
                    ArchiveV2HotMessagePayload::V1(m) => (&m.account_keys[..], &m.instructions[..]),
                };
                for ix in ixs {
                    collect_vote_from_owned_ix(
                        ix,
                        acct_keys,
                        src_reg_keys,
                        src_vote_rows,
                        vote_src_id,
                        is_vote_lane,
                        out,
                    )?;
                }
                continue;
            }
            // Quick skip when neither HAS_COMPACT_VOTE_IX nor VOTE_PROGRAM_ID is in static account_keys!
            let has_vote_prog_key = msg_scratch.account_keys.iter().any(|&pk| match pk {
                CompactPubkey::Id(id) => vote_src_id == Some(id),
                CompactPubkey::Raw(raw) => raw == VOTE_PROGRAM_ID,
            });
            if (row.flags & ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX) == 0 && !has_vote_prog_key {
                continue;
            }
            let is_vote_lane = if msg_scratch.kind
                == blockzilla_archive_v2::wire_decode::MessageKind::Legacy
                && (1..=2).contains(&msg_scratch.header.num_required_signatures)
                && row.signature_count == msg_scratch.header.num_required_signatures
                && msg_scratch.instructions.len() == 1
            {
                let ix0 = &msg_scratch.instructions[0];
                let is_vp = msg_scratch
                    .account_keys
                    .get(usize::from(ix0.program_id_index))
                    .is_some_and(|pk| match pk {
                        CompactPubkey::Id(id) => vote_src_id == Some(*id),
                        CompactPubkey::Raw(k) => *k == VOTE_PROGRAM_ID,
                    });
                let is_cons_ix = match &ix0.data {
                    blockzilla_archive_v2::wire_decode::ScratchIxData::Raw(raw)
                    | blockzilla_archive_v2::wire_decode::ScratchIxData::UnknownVote(raw) => {
                        is_consensus_vote_raw_bytes(raw)
                    }
                    blockzilla_archive_v2::wire_decode::ScratchIxData::VoteCompactUpdateVoteState(_)
                    | blockzilla_archive_v2::wire_decode::ScratchIxData::VoteCompactUpdateVoteStateSwitch { .. }
                    | blockzilla_archive_v2::wire_decode::ScratchIxData::VoteTowerSync { .. }
                    | blockzilla_archive_v2::wire_decode::ScratchIxData::VoteTowerSyncSwitch { .. } => {
                        true
                    }
                    _ => false,
                };
                is_vp && is_cons_ix && v2_meta_consensus_vote_eligible(row.flags, dslice)?
            } else {
                false
            };
            for ix in &msg_scratch.instructions {
                match &ix.data {
                    blockzilla_archive_v2::wire_decode::ScratchIxData::Raw(raw) => {
                        if let Some(&pk) =
                            msg_scratch.account_keys.get(usize::from(ix.program_id_index))
                        {
                            let is_vote = match pk {
                                CompactPubkey::Id(id) => vote_src_id == Some(id),
                                CompactPubkey::Raw(k) => k == VOTE_PROGRAM_ID,
                            };
                            if is_vote
                                && let Some(compacted) =
                                    try_compact_canonical_vote_instruction_data_raw_hashes(raw)
                            {
                                push_scanned_vote_from_typed(
                                    &compacted,
                                    src_vote_rows,
                                    true,
                                    is_vote_lane,
                                    out,
                                )?;
                            }
                        }
                    }
                    blockzilla_archive_v2::wire_decode::ScratchIxData::VoteCompactUpdateVoteState(u)
                    | blockzilla_archive_v2::wire_decode::ScratchIxData::VoteCompactUpdateVoteStateSwitch {
                        update: u,
                        ..
                    } => {
                        let last_slot = scratch_vote_last_slot(u, &msg_scratch.lockouts)?;
                        let bank_hash = resolve_vote_hash_with_rows(
                            u.hash,
                            CanonicalVoteHashSlot::Bank,
                            src_vote_rows,
                        )?;
                        out.push(ScannedVoteIx {
                            last_slot,
                            bank_hash,
                            src_bank_ref: u.hash,
                            block_id_hash: None,
                            src_block_id_ref: None,
                            from_raw: false,
                            is_vote_lane,
                        });
                    }
                    blockzilla_archive_v2::wire_decode::ScratchIxData::VoteTowerSync {
                        update: u,
                        block_id_hash,
                    }
                    | blockzilla_archive_v2::wire_decode::ScratchIxData::VoteTowerSyncSwitch {
                        update: u,
                        block_id_hash,
                        ..
                    } => {
                        let last_slot = scratch_vote_last_slot(u, &msg_scratch.lockouts)?;
                        let bank_hash = resolve_vote_hash_with_rows(
                            u.hash,
                            CanonicalVoteHashSlot::Bank,
                            src_vote_rows,
                        )?;
                        let bid_hash = resolve_vote_hash_with_rows(
                            *block_id_hash,
                            CanonicalVoteHashSlot::BlockId,
                            src_vote_rows,
                        )?;
                        out.push(ScannedVoteIx {
                            last_slot,
                            bank_hash,
                            src_bank_ref: u.hash,
                            block_id_hash: Some(bid_hash),
                            src_block_id_ref: Some(*block_id_hash),
                            from_raw: false,
                            is_vote_lane,
                        });
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    match deserialize_archive_v2_hot_block_blob_borrowed_current(raw_v2_buf) {
        Ok(b) => scan_rows(
            b.tx_rows(),
            b.message_bytes,
            b.metadata_bytes,
            src_reg_keys,
            src_vote_rows,
            vote_src_id,
            out,
        ),
        Err(_) => {
            let owned = deserialize_archive_v2_hot_block_blob(raw_v2_buf)?;
            scan_rows(
                owned.tx_rows.iter().copied(),
                &owned.message_bytes,
                &owned.metadata_bytes,
                src_reg_keys,
                src_vote_rows,
                vote_src_id,
                out,
            )
        }
    }
}

#[inline]
fn scratch_vote_last_slot(
    u: &blockzilla_archive_v2::wire_decode::ScratchVoteUpdate,
    lockouts: &[blockzilla_archive_v2::ArchiveV2VoteLockoutOffset],
) -> Result<Option<u64>> {
    let start = u.lockout_start as usize;
    let end = start + u.lockout_len as usize;
    let slice = lockouts
        .get(start..end)
        .context("scratch vote lockouts out of bounds")?;
    let mut slot = u.root.unwrap_or_default();
    let mut last_slot = None;
    for l in slice {
        slot = slot
            .checked_add(l.offset)
            .context("vote lockout slot overflow")?;
        last_slot = Some(slot);
    }
    Ok(last_slot)
}

fn push_scanned_vote_from_typed(
    data: &ArchiveV2HotInstructionData,
    src_vote_rows: &[(Option<[u8; 32]>, Option<[u8; 32]>)],
    from_raw: bool,
    is_vote_lane: bool,
    out: &mut Vec<ScannedVoteIx>,
) -> Result<()> {
    match data {
        ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(u)
        | ArchiveV2HotInstructionData::VoteCompactUpdateVoteStateSwitch { update: u, .. } => {
            let (last_slot, bank_hash) = resolve_vote_update_bank_hash(u, src_vote_rows)?;
            out.push(ScannedVoteIx {
                last_slot,
                bank_hash,
                src_bank_ref: u.hash,
                block_id_hash: None,
                src_block_id_ref: None,
                from_raw,
                is_vote_lane,
            });
        }
        ArchiveV2HotInstructionData::VoteTowerSync(t)
        | ArchiveV2HotInstructionData::VoteTowerSyncSwitch { tower: t, .. } => {
            let (last_slot, bank_hash) = resolve_vote_update_bank_hash(&t.update, src_vote_rows)?;
            let bid_hash = resolve_vote_hash_with_rows(
                t.block_id_hash,
                CanonicalVoteHashSlot::BlockId,
                src_vote_rows,
            )?;
            out.push(ScannedVoteIx {
                last_slot,
                bank_hash,
                src_bank_ref: t.update.hash,
                block_id_hash: Some(bid_hash),
                src_block_id_ref: Some(t.block_id_hash),
                from_raw,
                is_vote_lane,
            });
        }
        _ => {}
    }
    Ok(())
}

fn collect_vote_from_owned_ix(
    ix: &ArchiveV2HotInstruction,
    acct_keys: &[CompactPubkey],
    src_reg_keys: &[[u8; 32]],
    src_vote_rows: &[(Option<[u8; 32]>, Option<[u8; 32]>)],
    vote_src_id: Option<u32>,
    is_vote_lane: bool,
    out: &mut Vec<ScannedVoteIx>,
) -> Result<()> {
    match &ix.data {
        ArchiveV2HotInstructionData::Raw(raw) => {
            if let Some(&pk) = acct_keys.get(usize::from(ix.program_id_index)) {
                let is_vote = match pk {
                    CompactPubkey::Id(id) => {
                        vote_src_id == Some(id)
                            || src_reg_keys
                                .get((id - 1) as usize)
                                .is_some_and(|k| *k == VOTE_PROGRAM_ID)
                    }
                    CompactPubkey::Raw(k) => k == VOTE_PROGRAM_ID,
                };
                if is_vote
                    && let Some(compacted) =
                        try_compact_canonical_vote_instruction_data_raw_hashes(raw)
                {
                    push_scanned_vote_from_typed(
                        &compacted,
                        src_vote_rows,
                        true,
                        is_vote_lane,
                        out,
                    )?;
                }
            }
        }
        other => push_scanned_vote_from_typed(other, src_vote_rows, false, is_vote_lane, out)?,
    }
    Ok(())
}

/// Parallel scan building the deterministic `(block, tx, ix)` `G1` `vote_hash_registry.bin` plan
/// for Paths 1 (`preserve`) and 3 (`2-pass usage-sorted`). Skips completely in O(1) when neither
/// `VOTE_PROGRAM_ID` nor any source `vote_hash_registry` row is present.
#[allow(clippy::too_many_arguments)]
fn collect_epoch_vote_hash_plan(
    threads: usize,
    src_blocks: &SourceBlockFiles,
    all_rows: &[ArchiveV2HotBlockIndexRow],
    src_slot_offsets: Option<&(ArchiveV3SlotOffsetsHeader, Vec<ArchiveV3SlotOffsetsEntry>)>,
    is_src_v3: bool,
    is_src_compact_v3: bool,
    src_reg_keys: &[[u8; 32]],
    src_vote_rows: &[(Option<[u8; 32]>, Option<[u8; 32]>)],
    vote_src_id: Option<u32>,
    vote_builder: &mut CanonicalVoteHashBuilder,
) -> Result<Option<Vec<Option<Vec<CanonicalVoteOverride>>>>> {
    if vote_src_id.is_none() && src_vote_rows.is_empty() {
        return Ok(None);
    }
    let total_rows = all_rows.len();
    let per_block_scanned: Vec<Mutex<Option<Vec<ScannedVoteIx>>>> =
        (0..total_rows).map(|_| Mutex::new(None)).collect();
    let cancel = AtomicBool::new(false);
    let cancel_ref = &cancel;
    let err_slot: Mutex<Option<anyhow::Error>> = Mutex::new(None);
    let err_ref = &err_slot;
    let per_block_ref = &per_block_scanned;

    std::thread::scope(|s| -> Result<()> {
        let (work_tx, work_rx) = mpsc::sync_channel::<WorkSlice<'_>>((threads * 4).max(8));
        let work_rx = Arc::new(Mutex::new(work_rx));
        let reader_handle =
            spawn_coalesced_block_reader(s, src_blocks.clone(), all_rows, work_tx, cancel_ref);

        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let wrx = Arc::clone(&work_rx);
            handles.push(s.spawn(move || {
                let res: Result<()> = (|| {
                    let mut decomp = zstd::bulk::Decompressor::new()?;
                    let mut dec_scratch = V3DecodeScratch::default();
                    let mut v6_dec_scratch = V6DecodeScratch::default();
                    let mut raw_buf = Vec::with_capacity(1 << 20);
                    let mut votes_scratch = Vec::with_capacity(128);
                    loop {
                        if cancel_ref.load(Ordering::Relaxed) {
                            break;
                        }
                        let ws = {
                            let guard = wrx
                                .lock()
                                .map_err(|_| anyhow::anyhow!("vote scan work_rx poisoned"))?;
                            match guard.recv() {
                                Ok(w) => w,
                                Err(_) => break,
                            }
                        };
                        let buf_ref = &ws.chunk.buf;
                        let base_off = ws.chunk.base_offset;
                        for src_row in ws.rows {
                            let rel = (src_row.compressed_offset - base_off) as usize;
                            let src_comp = &buf_ref[rel..rel + src_row.compressed_len as usize];
                            if let Some((so_hdr, so_entries)) = src_slot_offsets
                                && so_hdr.is_v4()
                            {
                                let entry = &so_entries[src_row.block_id as usize];
                                let blob = decode_v4_span_to_hot_block_blob(
                                    src_comp,
                                    so_hdr,
                                    entry,
                                    Some(V3KeySource::PostRemapRegistry(keys_as_bytes(
                                        src_reg_keys,
                                    ))),
                                    &mut decomp,
                                    &mut v6_dec_scratch,
                                )?;
                                raw_buf = serialize_archive_v3_hot_block_blob(&blob)?;
                            } else {
                                decompress_into_auto(
                                    &mut decomp,
                                    src_comp,
                                    src_row.uncompressed_len as usize,
                                    &mut raw_buf,
                                )?;
                                if is_src_compact_v3 || is_v3_frame0(&raw_buf) {
                                    let src_f0_ctx = frame0_context_for_source_block(
                                        src_slot_offsets,
                                        src_row.block_id as usize,
                                    )?;
                                    normalize_source_block_to_current_wire(
                                        &mut raw_buf,
                                        src_row.slot,
                                        is_src_v3,
                                        is_src_compact_v3,
                                        src_f0_ctx,
                                        CompactV2MessageSchema::Current,
                                        None,
                                        src_reg_keys,
                                        &mut dec_scratch,
                                    )?;
                                }
                            }
                            scan_v2_blob_vote_ixs(
                                &raw_buf,
                                src_reg_keys,
                                src_vote_rows,
                                vote_src_id,
                                &mut votes_scratch,
                            )?;
                            if !votes_scratch.is_empty() {
                                *per_block_ref[src_row.block_id as usize].lock().unwrap() =
                                    Some(std::mem::take(&mut votes_scratch));
                            }
                        }
                    }
                    Ok(())
                })();
                if let Err(e) = res {
                    cancel_ref.store(true, Ordering::Relaxed);
                    let mut g = err_ref.lock().unwrap();
                    if g.is_none() {
                        *g = Some(e);
                    }
                }
            }));
        }
        let reader_res = reader_handle.join().expect("vote scan reader panic");
        for h in handles {
            let _ = h.join();
        }
        if let Some(e) = err_ref.lock().unwrap().take() {
            return Err(e);
        }
        reader_res
    })?;

    let mut overrides_per_block: Vec<Option<Vec<CanonicalVoteOverride>>> = Vec::new();
    let mut any_overrides = false;
    let mut tmp = Vec::new();
    for (idx, cell) in per_block_scanned.into_iter().enumerate() {
        if let Some(scanned) = cell.into_inner().unwrap()
            && vote_builder.process_block_votes(&scanned, &mut tmp)
        {
            if !any_overrides {
                overrides_per_block.resize(total_rows, None);
                any_overrides = true;
            }
            overrides_per_block[idx] = Some(std::mem::take(&mut tmp));
        }
    }
    Ok(any_overrides.then_some(overrides_per_block))
}

/// `N2` + `G1` point 5 production byte-render verification: renders every instruction in `dst_msg`
/// (resolving `VoteHashRef::Block(id)` against `dst_vote_rows`) and every instruction in `src_msg`
/// (resolving against `src_vote_rows`) through the shared production renderer
/// [`render_canonical_hot_instruction_data_into`] and asserts byte-for-byte equality!
fn verify_canonical_message_instructions_against_source(
    src_msg: &ArchiveV2HotMessagePayload,
    dst_msg: &ArchiveV2HotMessagePayload,
    src_vote_rows: &[(Option<[u8; 32]>, Option<[u8; 32]>)],
    dst_vote_rows: &[(Option<[u8; 32]>, Option<[u8; 32]>)],
    slot: u64,
    tx_index: u32,
) -> Result<()> {
    let src_ixs = msg_instructions(src_msg);
    let dst_ixs = msg_instructions(dst_msg);
    ensure!(
        src_ixs.len() == dst_ixs.len(),
        "N2 slot {slot} tx {tx_index} instruction count changed"
    );
    let mut s_buf = Vec::with_capacity(128);
    let mut d_buf = Vec::with_capacity(128);
    for (ii, (six, dix)) in src_ixs.iter().zip(dst_ixs.iter()).enumerate() {
        s_buf.clear();
        d_buf.clear();
        render_canonical_hot_instruction_data_into(
            &six.data,
            |bid, role| {
                resolve_vote_hash_with_rows(ArchiveV2VoteHashRef::Block(bid), role, src_vote_rows)
            },
            &mut s_buf,
        )
        .map_err(|e| {
            anyhow::anyhow!("N2 render source slot {slot} tx {tx_index} ix {ii}: {e:?}")
        })?;
        render_canonical_hot_instruction_data_into(
            &dix.data,
            |bid, role| {
                resolve_vote_hash_with_rows(ArchiveV2VoteHashRef::Block(bid), role, dst_vote_rows)
            },
            &mut d_buf,
        )
        .map_err(|e| {
            anyhow::anyhow!("N2 render target slot {slot} tx {tx_index} ix {ii}: {e:?}")
        })?;
        ensure!(
            s_buf == d_buf,
            "N2/G1 mismatch at slot {slot} tx {tx_index} ix {ii}: production rendered bytes differ from source"
        );
    }
    Ok(())
}

/// `N3`: errors from the zero-copy direct V3 encoder that indicate real data corruption or
/// `B11` flag mismatches and MUST fail closed rather than silently falling back to the owned path.
#[inline]
fn is_fatal_direct_encode_error(msg: &str) -> bool {
    msg.contains("flag disagrees with metadata")
        || msg.contains("forbidden in Canonical V3")
        || msg.contains("unknown reserved bits")
        || msg.contains("without HAS_METADATA")
        || msg.contains("exceeds MAX_SOLANA_TX_KEYS")
        || msg.contains("signature_count differs")
        || msg.contains("num_required_signatures")
}

/// Compute SHA-256 of multiple files in parallel across threads (used at seal time for all
/// remaining non-`blocks.zstd` files!).
pub(crate) fn hash_files_parallel(
    dir: &Path,
    names: &[String],
    threads: usize,
) -> Result<Vec<ArchiveV2GenerationFile>> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let workers = threads.clamp(1, names.len().min(16));
    let next_idx = AtomicU32::new(0);
    let results: Vec<Mutex<Option<Result<ArchiveV2GenerationFile>>>> =
        (0..names.len()).map(|_| Mutex::new(None)).collect();
    std::thread::scope(|s| {
        for _ in 0..workers {
            let next_ref = &next_idx;
            let res_ref = &results;
            s.spawn(move || {
                loop {
                    let idx = next_ref.fetch_add(1, Ordering::Relaxed) as usize;
                    if idx >= names.len() {
                        break;
                    }
                    let name = &names[idx];
                    let entry = sha256_hex_file(&dir.join(name)).map(|(size, sha256)| {
                        ArchiveV2GenerationFile {
                            name: name.clone(),
                            size,
                            sha256,
                        }
                    });
                    *res_ref[idx].lock().unwrap() = Some(entry);
                }
            });
        }
    });
    let mut out = Vec::with_capacity(names.len());
    for slot in results {
        out.push(slot.into_inner().unwrap().expect("file hashed")?);
    }
    Ok(out)
}

#[inline]
fn rewards_kind_from_opt(rewards: &Option<blockzilla_archive_v2::ArchiveV2HotRewards>) -> u8 {
    match rewards {
        None => ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE,
        Some(r) if r.decoded.is_empty() => ARCHIVE_V3_SLOT_OFFSETS_REWARDS_EMPTY,
        Some(_) => ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY,
    }
}

struct SliceOut {
    slice_id: usize,
    used_len: usize,
    blocks: Vec<FastBlockOut>,
}

#[derive(Default)]
struct PipelineStats {
    emitted_blocks: EmittedBlocksFiles,
    total_poh_entries: u64,
    total_transactions: u64,
    total_rewards: u64,
    tx_source_bytes: u64,
    metadata_source_bytes: u64,
    inline_verified_blocks: u64,
    any_vote_refs: bool,
    shredding_hash: Option<(u64, String)>,
    reg_counts_hash: Option<(u64, String)>,
}

fn spawn_coalesced_block_reader<'scope, 'env>(
    s: &'scope std::thread::Scope<'scope, 'env>,
    src_blocks: SourceBlockFiles,
    all_rows: &'env [ArchiveV2HotBlockIndexRow],
    work_tx: mpsc::SyncSender<WorkSlice<'env>>,
    cancel_ref: &'env AtomicBool,
) -> std::thread::ScopedJoinHandle<'scope, Result<()>> {
    let total_rows = all_rows.len();
    s.spawn(move || -> Result<()> {
        let mut cur_file_idx = 0u16;
        let mut src_file = File::open(&src_blocks.paths[0])
            .with_context(|| format!("open {}", src_blocks.paths[0].display()))?;
        advise_file_sequential(&src_file);

        let (recycle_tx, recycle_rx) =
            mpsc::sync_channel::<(Vec<u8>, usize)>(READER_POOL_BUFFERS + 2);
        let mut free_bufs: Vec<Vec<u8>> = (0..READER_POOL_BUFFERS)
            .map(|_| Vec::with_capacity(READ_CHUNK_TARGET_BYTES))
            .collect();

        let mut chunk_spans: BTreeMap<usize, (u64, u64)> = BTreeMap::new();
        let mut done_chunks: BTreeSet<usize> = BTreeSet::new();
        let mut next_evict_chunk = 0usize;
        let mut last_evicted_off = 0u64;
        let mut cur_file_off = 0u64;
        let mut next_chunk_id = 0usize;
        let mut next_slice_id = 0usize;

        let drain_recycled = |rx: &mpsc::Receiver<(Vec<u8>, usize)>,
                              free: &mut Vec<Vec<u8>>,
                              spans: &mut BTreeMap<usize, (u64, u64)>,
                              done: &mut BTreeSet<usize>,
                              next_evict: &mut usize,
                              last_evict: &mut u64,
                              file: &File| {
            while let Ok((b, cid)) = rx.try_recv() {
                free.push(b);
                done.insert(cid);
            }
            let mut contiguous_end = *last_evict;
            while done.remove(next_evict) {
                if let Some((_, end_off)) = spans.remove(next_evict)
                    && end_off > contiguous_end
                {
                    contiguous_end = end_off;
                }
                *next_evict += 1;
            }
            if contiguous_end.saturating_sub(*last_evict) >= DONTNEED_FLUSH_BYTES {
                advise_file_dontneed_range(file, *last_evict, contiguous_end - *last_evict);
                *last_evict = contiguous_end;
            }
        };

        let mut pos = 0usize;
        let mut read_err: Option<anyhow::Error> = None;
        while pos < total_rows {
            if cancel_ref.load(Ordering::Relaxed) {
                break;
            }
            drain_recycled(
                &recycle_rx,
                &mut free_bufs,
                &mut chunk_spans,
                &mut done_chunks,
                &mut next_evict_chunk,
                &mut last_evicted_off,
                &src_file,
            );
            let mut buf = loop {
                if let Some(b) = free_bufs.pop() {
                    break b;
                }
                if cancel_ref.load(Ordering::Relaxed) {
                    break Vec::new();
                }
                match recycle_rx.recv_timeout(Duration::from_millis(50)) {
                    Ok((b, cid)) => {
                        done_chunks.insert(cid);
                        free_bufs.push(b);
                        drain_recycled(
                            &recycle_rx,
                            &mut free_bufs,
                            &mut chunk_spans,
                            &mut done_chunks,
                            &mut next_evict_chunk,
                            &mut last_evicted_off,
                            &src_file,
                        );
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break Vec::new(),
                }
            };
            if cancel_ref.load(Ordering::Relaxed) {
                break;
            }

            let first_shard = src_blocks.shard_for(pos);
            if first_shard != cur_file_idx {
                if cur_file_off > last_evicted_off {
                    advise_file_dontneed_range(
                        &src_file,
                        last_evicted_off,
                        cur_file_off - last_evicted_off,
                    );
                }
                let next_path = &src_blocks.paths[first_shard as usize];
                match File::open(next_path).with_context(|| format!("open {}", next_path.display()))
                {
                    Ok(f) => {
                        advise_file_sequential(&f);
                        src_file = f;
                        cur_file_idx = first_shard;
                        cur_file_off = 0;
                        last_evicted_off = 0;
                        chunk_spans.clear();
                    }
                    Err(e) => {
                        read_err = Some(e);
                        break;
                    }
                }
            }

            let first_off = all_rows[pos].compressed_offset;
            let mut end = pos + 1;
            let mut span_end = first_off + u64::from(all_rows[pos].compressed_len);
            while end < total_rows && (end - pos) < READ_CHUNK_MAX_BLOCKS {
                if src_blocks.shard_for(end) != first_shard {
                    break;
                }
                let r = &all_rows[end];
                let cand_end = r.compressed_offset + u64::from(r.compressed_len);
                if r.compressed_offset < first_off
                    || cand_end < span_end
                    || (cand_end - first_off) as usize > READ_CHUNK_TARGET_BYTES
                {
                    break;
                }
                span_end = cand_end;
                end += 1;
            }
            let span = usize::try_from(span_end - first_off)
                .context("read chunk compressed span exceeds usize")?;
            buf.resize(span, 0);
            if first_off != cur_file_off {
                if let Err(e) = src_file.seek(SeekFrom::Start(first_off)) {
                    read_err = Some(e.into());
                    break;
                }
                cur_file_off = first_off;
            }
            if let Err(e) = src_file.read_exact(&mut buf) {
                read_err = Some(e.into());
                break;
            }
            cur_file_off += span as u64;

            let chunk_id = next_chunk_id;
            next_chunk_id += 1;
            chunk_spans.insert(chunk_id, (first_off, span_end));

            let chunk = Arc::new(InputChunk {
                buf,
                base_offset: first_off,
                chunk_id,
                recycle_tx: recycle_tx.clone(),
            });

            let mut slice_pos = pos;
            let mut disconnected = false;
            while slice_pos < end {
                let slice_end = (slice_pos + WORK_SLICE_BLOCKS).min(end);
                let slice_id = next_slice_id;
                next_slice_id += 1;
                let ws = WorkSlice {
                    slice_id,
                    chunk: Arc::clone(&chunk),
                    rows: &all_rows[slice_pos..slice_end],
                };
                if work_tx.send(ws).is_err() {
                    disconnected = true;
                    break;
                }
                slice_pos = slice_end;
            }
            drop(chunk);
            if disconnected {
                break;
            }
            pos = end;
        }

        drop(work_tx);
        drop(recycle_tx);
        while !cancel_ref.load(Ordering::Relaxed) {
            match recycle_rx.recv_timeout(Duration::from_millis(50)) {
                Ok((b, cid)) => {
                    free_bufs.push(b);
                    done_chunks.insert(cid);
                    drain_recycled(
                        &recycle_rx,
                        &mut free_bufs,
                        &mut chunk_spans,
                        &mut done_chunks,
                        &mut next_evict_chunk,
                        &mut last_evicted_off,
                        &src_file,
                    );
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        if cur_file_off > last_evicted_off {
            advise_file_dontneed_range(
                &src_file,
                last_evicted_off,
                cur_file_off - last_evicted_off,
            );
        }
        if let Some(err) = read_err {
            cancel_ref.store(true, Ordering::Relaxed);
            return Err(err);
        }
        Ok(())
    })
}

#[inline]
fn frame0_context_for_source_block(
    src_slot_offsets: Option<&(ArchiveV3SlotOffsetsHeader, Vec<ArchiveV3SlotOffsetsEntry>)>,
    block_idx: usize,
) -> Result<Option<ArchiveV3Frame0Context>> {
    let Some((hdr, entries)) = src_slot_offsets else {
        return Ok(None);
    };
    let entry = entries
        .get(block_idx)
        .with_context(|| format!("source BZSLOF3! missing block_idx {block_idx}"))?;
    let ctx = entry
        .row
        .to_frame0_context(hdr, entry.slot, entry.parent_slot)
        .map_err(anyhow::Error::msg)?;
    Ok(Some(ctx))
}

/// Decode one compressed `BZSLOF3! v4` / `BZV3 v6` block span
/// (`[F0][F1a][F2][F1b][F3][main_raw_sigs][C_zstd][vote_raw_sigs]`) back into an owned
/// `ArchiveV2HotBlockBlob` (with epoch pubkey IDs, full Main + Vote lanes interleaved).
fn decode_v4_span_to_hot_block_blob(
    span: &[u8],
    header: &ArchiveV3SlotOffsetsHeader,
    entry: &ArchiveV3SlotOffsetsEntry,
    key_source: Option<V3KeySource<'_>>,
    decomp: &mut zstd::bulk::Decompressor<'_>,
    dec_scratch: &mut V6DecodeScratch,
) -> Result<ArchiveV2HotBlockBlob> {
    let row = &entry.row;
    let f0_end = row.f0_len as usize;
    let f1a_end = f0_end + row.f1a_len as usize;
    let f2_end = f1a_end + row.f2_len as usize;
    let f1b_end = f2_end + row.f1b_len as usize;
    let f3_end = f1b_end + row.f3_len as usize;
    let main_sigs_end = f3_end + row.main_sigs_bytes_for(header) as usize;
    let c_end = main_sigs_end + row.c_len as usize;
    ensure!(
        c_end == span.len(),
        "v4 source span len {} != expected {c_end} at slot {}",
        span.len(),
        entry.slot
    );

    let mut f0_raw = Vec::new();
    let mut f1a_raw = Vec::new();
    let mut f2_raw = Vec::new();
    let mut f1b_raw = Vec::new();
    let mut f3_raw = Vec::new();
    let mut c_raw = Vec::new();

    decompress_into_auto(decomp, &span[..f0_end], 0, &mut f0_raw)?;
    if row.f1a_len > 0 {
        decompress_into_auto(decomp, &span[f0_end..f1a_end], 0, &mut f1a_raw)?;
    }
    if row.f2_len > 0 {
        decompress_into_auto(decomp, &span[f1a_end..f2_end], 0, &mut f2_raw)?;
    }
    if row.f1b_len > 0 {
        decompress_into_auto(decomp, &span[f2_end..f1b_end], 0, &mut f1b_raw)?;
    }
    if row.f3_len > 0 {
        decompress_into_auto(decomp, &span[f1b_end..f3_end], 0, &mut f3_raw)?;
    }
    let f0 = decode_v6_frame0(&f0_raw, Some(entry.slot)).map_err(anyhow::Error::msg)?;
    if row.c_len > 0 {
        let (c_zstd, _vote_sigs) =
            split_v6_frame_c_compressed(&span[main_sigs_end..c_end], f0.vote_sig_total())
                .map_err(anyhow::Error::msg)?;
        if !c_zstd.is_empty() {
            decompress_into_auto(decomp, c_zstd, 0, &mut c_raw)?;
        }
    }

    let ctx = V6BlockContext::from_slot_offsets(header, row, entry.slot, entry.parent_slot)
        .map_err(anyhow::Error::msg)?;
    let mut out = empty_hot_block_blob();
    decode_v6_frames_to_hot_block_into(
        &f0,
        ctx,
        &f1a_raw,
        &f2_raw,
        &f1b_raw,
        &f3_raw,
        (!c_raw.is_empty()).then_some(c_raw.as_slice()),
        true,
        key_source,
        dec_scratch,
        &mut out,
    )
    .map_err(anyhow::Error::msg)?;
    Ok(out)
}

#[derive(Default)]
struct Stage3ThreadTimers {
    v3_encode_ns: u64,
    zstd_f0_ns: u64,
    zstd_f1a_ns: u64,
    zstd_f2_ns: u64,
    zstd_f1b_ns: u64,
    zstd_f3_ns: u64,
    zstd_c_ns: u64,
    verify_ns: u64,
    ver_dec_ns: u64,
    ver_f0_ns: u64,
    ver_cmp_ns: u64,
    ver_fast_ok: u64,
    ver_fb_borrow: u64,
    ver_fb_flags: u64,
    ver_fb_msg: u64,
    ver_fb_meta: u64,
    owned_norm_blocks: u64,
}

#[allow(clippy::too_many_arguments)]
fn encode_single_raw_block_into_out_slot(
    raw_v2_buf: &[u8],
    src_row: &ArchiveV2HotBlockIndexRow,
    src_frame0_ctx: Option<ArchiveV3Frame0Context>,
    total_rows: usize,
    is_src_v3: bool,
    is_src_compact_v3: bool,
    src_has_legacy_meta_marker: bool,
    bh_shift: i32,
    effective_verify_stride: u64,
    gap_policy: EpochGapPolicy,
    src_vote_rows: &[(Option<[u8; 32]>, Option<[u8; 32]>)],
    vote_overrides: Option<&[CanonicalVoteOverride]>,
    direct_fallback_counter: Option<&AtomicU64>,
    pubkey_remap: V3PubkeyRemap<'_>,
    src_reg_keys: &[[u8; 32]],
    post_remap_reg_keys: Option<&[[u8; 32]]>,
    prescan: Option<(&[(u32, u32)], &[([u8; 32], u32)], &V3BlockPrescan)>,
    comp: &mut DirectZstdCompressor,
    decomp: &mut zstd::bulk::Decompressor<'_>,
    enc_scratch: &mut V6EncodeScratch,
    dec_scratch: &mut V3DecodeScratch,
    v6_dec_scratch: &mut V6DecodeScratch,
    f0_verify_scratch: &mut V6Frame0VerifyScratch,
    verify_f0: &mut ArchiveV3Frame0V6,
    verify_buf: &mut Vec<u8>,
    verify_blob: &mut ArchiveV2HotBlockBlob,
    verify_ix_scratch: &mut Vec<u8>,
    out_slot: &mut FastBlockOut,
    mut timers: Option<&mut Stage3ThreadTimers>,
) -> Result<()> {
    let should_verify = effective_verify_stride > 0
        && (u64::from(src_row.block_id).is_multiple_of(effective_verify_stride)
            || src_row.block_id == 0
            || src_row.block_id as usize + 1 == total_rows);

    let src_is_4frame = is_src_compact_v3 || is_v3_frame0(raw_v2_buf);
    let needs_owned_norm = src_is_4frame
        || src_has_legacy_meta_marker
        || gap_policy.needs_block_gap_normalization()
        || vote_overrides.is_some();
    let use_src_reg_direct =
        pubkey_remap.is_active() && post_remap_reg_keys.is_none() && !needs_owned_norm;

    let build_per_block_rev = || -> Vec<(u32, [u8; 32])> {
        let mut rev: Vec<(u32, [u8; 32])> = Vec::new();
        if let Some((ordered_ids, _, _)) = prescan {
            rev.reserve(ordered_ids.len() + pubkey_remap.raw_map.map_or(0, |r| r.len()));
            for &(oid, _) in ordered_ids {
                if let Ok(CompactPubkey::Id(nid)) = pubkey_remap.remap(CompactPubkey::Id(oid)) {
                    rev.push((nid, src_reg_keys[(oid - 1) as usize]));
                }
            }
        }
        if let Some(rmap) = pubkey_remap.raw_map {
            for &(rk, nid) in rmap {
                rev.push((nid, rk));
            }
        }
        rev.sort_unstable_by_key(|&(nid, _)| nid);
        rev.dedup_by_key(|&mut (nid, _)| nid);
        rev
    };

    let per_block_rev: Vec<(u32, [u8; 32])> =
        if pubkey_remap.is_active() && post_remap_reg_keys.is_none() && !use_src_reg_direct {
            build_per_block_rev()
        } else {
            Vec::new()
        };
    let rev_lookup = |cpk: CompactPubkey| -> std::result::Result<[u8; 32], String> {
        match cpk {
            CompactPubkey::Raw(r) => Ok(r),
            CompactPubkey::Id(nid) => per_block_rev
                .binary_search_by_key(&nid, |&(k, _)| k)
                .map(|i| per_block_rev[i].1)
                .map_err(|_| format!("new pubkey id {nid} missing from per-block reverse map")),
        }
    };
    let v6_key_source: Option<V3KeySource<'_>> = if let Some(post_keys) = post_remap_reg_keys {
        Some(V3KeySource::PostRemapRegistry(keys_as_bytes(post_keys)))
    } else if use_src_reg_direct {
        None
    } else if pubkey_remap.is_active() {
        Some(V3KeySource::Resolver(&rev_lookup))
    } else {
        Some(V3KeySource::PostRemapRegistry(keys_as_bytes(src_reg_keys)))
    };

    let encode_opts = V3EncodeOptions {
        blockhash_id_override: Some((src_row.block_id + 1, src_row.block_id)),
        recent_blockhash_shift: bh_shift,
        canonicalize_v3_tx_flags: true,
        pubkey_remap,
        emit_v5: true,
        key_source: v6_key_source,
        src_registry_bytes: if use_src_reg_direct {
            Some(keys_as_bytes(src_reg_keys))
        } else {
            None
        },
        mark_empty_logs_and_inner_ix_gap: false,
        mark_absent_logs_incomplete: gap_policy.mark_absent_logs_incomplete,
        compact_raw_instructions: true,
    };

    let (summary, has_incomplete_metadata, has_vote_refs, cmeta) = if !needs_owned_norm {
        let t_enc = timers.as_ref().map(|_| Instant::now());
        let enc_res =
            encode_v6_frames_from_v2_blob_into_scratch(raw_v2_buf, encode_opts, enc_scratch);
        match enc_res {
            Ok(summary) => {
                if let (Some(tm), Some(t0)) = (timers.as_deref_mut(), t_enc) {
                    tm.v3_encode_ns += t0.elapsed().as_nanos() as u64;
                }
                let has_vote_refs = summary.has_vote_refs;
                let cmeta = compress_scratch_v6_into_timed(
                    enc_scratch,
                    comp,
                    &mut out_slot.compressed_blob,
                    timers.as_deref_mut(),
                )?;
                if should_verify {
                    let t_ver = timers.as_ref().map(|_| Instant::now());
                    let ctx = V6BlockContext {
                        slot: summary.slot,
                        parent_slot: summary.parent_slot,
                        blockhash_id: src_row.block_id + 1,
                        previous_blockhash_id: src_row.block_id,
                        block_time: summary.block_time,
                        block_height: summary.block_height,
                        rewards_kind: summary.rewards_kind,
                        has_vote_lane: summary.has_vote_lane,
                        has_consensus_meta: summary.has_consensus_meta,
                    };
                    let decode_keys = V3KeySource::Frame0Resolved(enc_scratch.v6_frame0_tx_keys());
                    if pubkey_remap.is_active() {
                        verify_v6_compressed_with_remap(
                            raw_v2_buf,
                            &out_slot.compressed_blob,
                            cmeta,
                            ctx,
                            src_row.block_id,
                            src_row.slot,
                            bh_shift,
                            pubkey_remap,
                            src_reg_keys,
                            decode_keys,
                            enc_scratch,
                            decomp,
                            v6_dec_scratch,
                            f0_verify_scratch,
                            verify_f0,
                            verify_buf,
                            verify_blob,
                            verify_ix_scratch,
                            timers.as_deref_mut(),
                        )?;
                    } else {
                        verify_v6_compressed_against_v2_zero_alloc(
                            raw_v2_buf,
                            &out_slot.compressed_blob,
                            cmeta,
                            ctx,
                            src_row.block_id,
                            src_row.slot,
                            bh_shift,
                            src_reg_keys,
                            decode_keys,
                            enc_scratch,
                            decomp,
                            v6_dec_scratch,
                            f0_verify_scratch,
                            verify_f0,
                            verify_buf,
                            verify_blob,
                            verify_ix_scratch,
                        )?;
                    }
                    if let (Some(tm), Some(t0)) = (timers.as_deref_mut(), t_ver) {
                        tm.verify_ns += t0.elapsed().as_nanos() as u64;
                    }
                }
                (
                    summary,
                    summary.has_incomplete_metadata,
                    has_vote_refs,
                    cmeta,
                )
            }
            Err(direct_err) => {
                // `N3`: NEVER silently swallow B11 flag mismatches or Canonical V3 corruption!
                if is_fatal_direct_encode_error(&direct_err) {
                    bail!(
                        "direct V3 v6 encoder rejected slot {} (N3/B11): {direct_err}",
                        src_row.slot
                    );
                }
                if let Some(cnt) = direct_fallback_counter {
                    let prev = cnt.fetch_add(1, Ordering::Relaxed);
                    if prev < 5 {
                        eprintln!(
                            "[canonical-v3] direct v6 encoder fallback at slot {} (#{}): {direct_err}",
                            src_row.slot,
                            prev + 1
                        );
                    }
                }
                let mut blob = if is_src_v3 {
                    deserialize_archive_v3_hot_block_blob(raw_v2_buf)?
                } else {
                    deserialize_archive_v2_hot_block_blob(raw_v2_buf)?
                };
                blob.header.blockhash_id = src_row.block_id + 1;
                blob.header.previous_blockhash_id = src_row.block_id;
                normalize_block_in_place(
                    &mut blob,
                    bh_shift,
                    src_row.slot,
                    Some(src_reg_keys),
                    gap_policy,
                    src_vote_rows,
                    vote_overrides,
                )?;
                if pubkey_remap.is_active() {
                    remap_hot_block_with_v3_remap(&mut blob, pubkey_remap)?;
                }
                let fallback_rev: Vec<(u32, [u8; 32])> = if use_src_reg_direct {
                    build_per_block_rev()
                } else {
                    Vec::new()
                };
                let fallback_rev_lookup =
                    |cpk: CompactPubkey| -> std::result::Result<[u8; 32], String> {
                        match cpk {
                            CompactPubkey::Raw(r) => Ok(r),
                            CompactPubkey::Id(nid) => fallback_rev
                                .binary_search_by_key(&nid, |&(k, _)| k)
                                .map(|i| fallback_rev[i].1)
                                .map_err(|_| {
                                    format!("new pubkey id {nid} missing from fallback reverse map")
                                }),
                        }
                    };
                let fb_key_source = if use_src_reg_direct {
                    Some(V3KeySource::Resolver(&fallback_rev_lookup))
                } else {
                    v6_key_source
                };
                let (cmeta, summary, has_inc, has_vref) = compress_hot_block_v6_into(
                    &blob,
                    should_verify,
                    gap_policy,
                    fb_key_source,
                    comp,
                    decomp,
                    enc_scratch,
                    v6_dec_scratch,
                    f0_verify_scratch,
                    verify_buf,
                    &mut out_slot.compressed_blob,
                )?;
                (summary, has_inc, has_vref, cmeta)
            }
        }
    } else {
        if let Some(tm) = timers.as_deref_mut() {
            tm.owned_norm_blocks += 1;
        }
        let mut blob = if src_is_4frame {
            decode_v3_concat_uncompressed_with_keys_and_scratch(
                raw_v2_buf,
                src_frame0_ctx,
                true,
                true,
                Some(V3KeySource::PostRemapRegistry(keys_as_bytes(src_reg_keys))),
                dec_scratch,
            )
            .map_err(anyhow::Error::msg)?
            .1
        } else if is_src_v3 {
            deserialize_archive_v3_hot_block_blob(raw_v2_buf)?
        } else {
            deserialize_archive_v2_hot_block_blob(raw_v2_buf)?
        };
        blob.header.blockhash_id = src_row.block_id + 1;
        blob.header.previous_blockhash_id = src_row.block_id;
        normalize_block_in_place(
            &mut blob,
            bh_shift,
            src_row.slot,
            Some(src_reg_keys),
            gap_policy,
            src_vote_rows,
            vote_overrides,
        )?;
        if pubkey_remap.is_active() {
            remap_hot_block_with_v3_remap(&mut blob, pubkey_remap)?;
        }
        let (cmeta, summary, has_inc, has_vref) = compress_hot_block_v6_into(
            &blob,
            should_verify,
            gap_policy,
            v6_key_source,
            comp,
            decomp,
            enc_scratch,
            v6_dec_scratch,
            f0_verify_scratch,
            verify_buf,
            &mut out_slot.compressed_blob,
        )?;
        (summary, has_inc, has_vref, cmeta)
    };

    // Populate lane-split signature counts & interleaved block-order signature counts for PoH!
    out_slot.sig_counts.clear();
    if !summary.has_vote_lane {
        out_slot
            .sig_counts
            .extend_from_slice(&enc_scratch.frame0.main_sig_counts);
        out_slot.main_sig_counts.clear();
        out_slot.vote_sig_counts.clear();
        out_slot.vote_bitmap.clear();
    } else {
        out_slot
            .sig_counts
            .extend_from_slice(&enc_scratch.frame0.all_sig_counts_interleaved());
        out_slot.main_sig_counts.clear();
        out_slot
            .main_sig_counts
            .extend_from_slice(&enc_scratch.frame0.main_sig_counts);
        out_slot.vote_sig_counts.clear();
        out_slot
            .vote_sig_counts
            .extend_from_slice(&enc_scratch.frame0.vote_sig_counts);
        out_slot.vote_bitmap.clear();
        out_slot
            .vote_bitmap
            .extend_from_slice(&enc_scratch.frame0.vote_bitmap);
    }

    let total_tx = summary.main_tx_count + summary.vote_tx_count;
    out_slot.block_id = src_row.block_id;
    out_slot.slot = src_row.slot;
    out_slot.parent_slot = summary.parent_slot;
    out_slot.tx_count = total_tx;
    out_slot.main_sig_count = summary.main_sig_count;
    out_slot.vote_sig_count = summary.vote_sig_count;
    out_slot.block_time = summary.block_time;
    out_slot.block_height = summary.block_height;
    out_slot.rewards_kind = summary.rewards_kind;
    out_slot.has_vote_lane = summary.has_vote_lane;
    out_slot.has_consensus_meta = summary.has_consensus_meta;
    out_slot.has_incomplete_metadata = has_incomplete_metadata;
    out_slot.has_vote_refs = has_vote_refs;
    out_slot.reward_count = summary.reward_count;
    out_slot.tx_cnt = u64::from(total_tx);
    out_slot.msg_bytes_len = summary.msg_source_bytes;
    out_slot.meta_bytes_len = summary.meta_source_bytes;
    out_slot.uncompressed_len = cmeta.uncompressed_len;
    out_slot.f0_len = cmeta.f0_len;
    out_slot.f1a_len = cmeta.f1a_len;
    out_slot.f2_len = cmeta.f2_len;
    out_slot.f1b_len = cmeta.f1b_len;
    out_slot.f3_len = cmeta.f3_len;
    out_slot.c_zstd_len = cmeta.c_zstd_len;
    out_slot.verified = should_verify;
    Ok(())
}

/// Populate `out_keys` aligned 1-to-1 with `frame0_pubkey_ids` (sorted target IDs) using
/// Stage 2's per-block `ordered_ids` + `pubkey_remap` + `src_reg_keys`, avoiding any
/// target-registry read during Stage 3 inline verification of 1-pass first-seen blocks.
#[allow(dead_code)]
fn populate_verify_f0_keys(
    frame0_pubkey_ids: &[u32],
    ordered_ids: &[(u32, u32)],
    pubkey_remap: V3PubkeyRemap<'_>,
    src_reg_keys: &[[u8; 32]],
    out_keys: &mut Vec<[u8; 32]>,
) -> Result<()> {
    out_keys.clear();
    out_keys.resize(frame0_pubkey_ids.len(), [0u8; 32]);
    if frame0_pubkey_ids.is_empty() {
        return Ok(());
    }
    for &(old_id, _) in ordered_ids {
        if let CompactPubkey::Id(nid) = pubkey_remap
            .remap(CompactPubkey::Id(old_id))
            .map_err(anyhow::Error::msg)?
            && let Ok(pos) = frame0_pubkey_ids.binary_search(&nid)
        {
            out_keys[pos] = src_reg_keys[(old_id - 1) as usize];
        }
    }
    if let Some(rmap) = pubkey_remap.raw_map {
        for &(raw_k, nid) in rmap {
            if let Ok(pos) = frame0_pubkey_ids.binary_search(&nid) {
                out_keys[pos] = raw_k;
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_parallel_encode_pipeline(
    epoch: u64,
    threads: usize,
    src_blocks: &SourceBlockFiles,
    out_dir: &Path,
    shard_max_bytes: u64,
    sig_layout: SignatureSourceLayout,
    src_poh: &Path,
    out_poh_path: &Path,
    all_rows: &[ArchiveV2HotBlockIndexRow],
    src_slot_offsets: Option<&(ArchiveV3SlotOffsetsHeader, Vec<ArchiveV3SlotOffsetsEntry>)>,
    is_src_v3: bool,
    is_src_compact_v3: bool,
    src_has_legacy_meta_marker: bool,
    zstd_level: i32,
    bh_shift: i32,
    effective_verify_stride: u64,
    compute_blocks_sha: bool,
    gap_policy: EpochGapPolicy,
    src_vote_rows: &[(Option<[u8; 32]>, Option<[u8; 32]>)],
    vote_overrides_per_block: Option<&[Option<Vec<CanonicalVoteOverride>>]>,
    pubkey_remap: V3PubkeyRemap<'_>,
    src_reg_keys: &[[u8; 32]],
    post_remap_reg_keys: Option<&[[u8; 32]]>,
    stage_tag: &str,
    slot_records: &mut Vec<SlotOffsetsBlockRecord>,
    mut frame0_writer: Option<&mut Frame0V3SidecarWriter>,
) -> Result<PipelineStats> {
    let mut poh_rewriter = LockstepPohRewriter::open(src_poh, out_poh_path, epoch)?;
    let mut out_blocks_writer =
        AsyncHashingDontNeedWriter::open(out_dir, shard_max_bytes, compute_blocks_sha)?;
    let mut sig_prefetch = AsyncSignaturePrefetcher::spawn(sig_layout);
    let mut stats = PipelineStats::default();
    let direct_fallbacks = AtomicU64::new(0);
    let direct_fallbacks_ref = &direct_fallbacks;

    let total_rows = all_rows.len();
    let pipe_start = Instant::now();
    let mut src_comp_bytes_done = 0u64;
    if total_rows >= 1000 {
        eprintln!(
            "[canonical-v3 e{epoch} {stage_tag}] START | blocks={total_rows} | threads={threads} | zstd_L={zstd_level} | bh_shift={bh_shift} | verify_stride={effective_verify_stride}"
        );
    }

    let cancel = AtomicBool::new(false);
    let cancel_ref = &cancel;
    std::thread::scope(|s| -> Result<()> {
        let (work_tx, work_rx) = mpsc::sync_channel::<WorkSlice<'_>>((threads * 4).max(8));
        let work_rx = Arc::new(Mutex::new(work_rx));

        let out_pool_cap = threads * 4 + 16;
        let (out_pool_tx, out_pool_rx) = mpsc::sync_channel::<Vec<FastBlockOut>>(out_pool_cap);
        for _ in 0..out_pool_cap {
            let mut slots = Vec::with_capacity(WORK_SLICE_BLOCKS);
            for _ in 0..WORK_SLICE_BLOCKS {
                slots.push(FastBlockOut::default());
            }
            let _ = out_pool_tx.send(slots);
        }
        let out_pool_rx = Arc::new(Mutex::new(out_pool_rx));
        let out_pool_tx_opt = Some(out_pool_tx);

        // Unbounded result channel (naturally bounded by `out_pool_cap`) avoids any pool deadlock.
        let (res_tx, res_rx) = mpsc::channel::<Result<SliceOut>>();
        let mut res_rx_opt = Some(res_rx);

        let reader_handle =
            spawn_coalesced_block_reader(s, src_blocks.clone(), all_rows, work_tx, cancel_ref);

        let mut worker_handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let wrx = Arc::clone(&work_rx);
            let orx = Arc::clone(&out_pool_rx);
            let rtx = res_tx.clone();
            worker_handles.push(s.spawn(move || {
                let worker_res: Result<()> = (|| {
                    let mut decomp = zstd::bulk::Decompressor::new()?;
                    let mut comp = DirectZstdCompressor::new(zstd_level)?;
                    let mut enc_scratch = V6EncodeScratch::default();
                    let mut dec_scratch = V3DecodeScratch::default();
                    let mut v6_dec_scratch = V6DecodeScratch::default();
                    let mut f0_verify_scratch = V6Frame0VerifyScratch::default();
                    let mut verify_f0 = ArchiveV3Frame0V6::default();
                    let mut raw_v2_buf = Vec::with_capacity(2 << 20);
                    let mut verify_buf = Vec::with_capacity(2 << 20);
                    let mut verify_blob = empty_hot_block_blob();
                    let mut verify_ix_scratch = Vec::with_capacity(256);

                    loop {
                        if cancel_ref.load(Ordering::Relaxed) {
                            break;
                        }
                        // Acquire output buffer BEFORE stealing work slice to guarantee deadlock freedom.
                        let mut blocks = {
                            let guard = orx
                                .lock()
                                .map_err(|_| anyhow::anyhow!("out_pool_rx lock poisoned"))?;
                            match guard.recv() {
                                Ok(b) => b,
                                Err(_) => break,
                            }
                        };
                        let ws = {
                            let guard = wrx
                                .lock()
                                .map_err(|_| anyhow::anyhow!("work_rx lock poisoned"))?;
                            match guard.recv() {
                                Ok(ws) => ws,
                                Err(_) => break,
                            }
                        };
                        if cancel_ref.load(Ordering::Relaxed) {
                            break;
                        }
                        if blocks.len() < ws.rows.len() {
                            blocks.resize_with(ws.rows.len(), FastBlockOut::default);
                        }

                        let buf_ref = &ws.chunk.buf;
                        let base_off = ws.chunk.base_offset;
                        for (slot_idx, src_row) in ws.rows.iter().enumerate() {
                            let rel = (src_row.compressed_offset - base_off) as usize;
                            let src_comp = &buf_ref[rel..rel + src_row.compressed_len as usize];
                            let (block_is_src_compact_v3, src_f0_ctx) =
                                if let Some((so_hdr, so_entries)) = src_slot_offsets
                                    && so_hdr.is_v4()
                                {
                                    let entry = &so_entries[src_row.block_id as usize];
                                    let blob = decode_v4_span_to_hot_block_blob(
                                        src_comp,
                                        so_hdr,
                                        entry,
                                        Some(V3KeySource::PostRemapRegistry(keys_as_bytes(
                                            src_reg_keys,
                                        ))),
                                        &mut decomp,
                                        &mut v6_dec_scratch,
                                    )?;
                                    raw_v2_buf = serialize_archive_v3_hot_block_blob(&blob)?;
                                    (false, None)
                                } else {
                                    decompress_into_auto(
                                        &mut decomp,
                                        src_comp,
                                        src_row.uncompressed_len as usize,
                                        &mut raw_v2_buf,
                                    )
                                    .with_context(|| {
                                        format!("decompress source slot {}", src_row.slot)
                                    })?;
                                    if src_row.uncompressed_len > 0 {
                                        ensure!(
                                            raw_v2_buf.len() == src_row.uncompressed_len as usize,
                                            "slot {} uncompressed len {} != index {}",
                                            src_row.slot,
                                            raw_v2_buf.len(),
                                            src_row.uncompressed_len
                                        );
                                    }
                                    (
                                        is_src_compact_v3,
                                        frame0_context_for_source_block(
                                            src_slot_offsets,
                                            src_row.block_id as usize,
                                        )?,
                                    )
                                };

                            let block_vote_ov = vote_overrides_per_block
                                .and_then(|v| v.get(src_row.block_id as usize))
                                .and_then(|o| o.as_deref());
                            encode_single_raw_block_into_out_slot(
                                &raw_v2_buf,
                                src_row,
                                src_f0_ctx,
                                total_rows,
                                is_src_v3,
                                block_is_src_compact_v3,
                                src_has_legacy_meta_marker,
                                bh_shift,
                                effective_verify_stride,
                                gap_policy,
                                src_vote_rows,
                                block_vote_ov,
                                Some(direct_fallbacks_ref),
                                pubkey_remap,
                                src_reg_keys,
                                post_remap_reg_keys,
                                None,
                                &mut comp,
                                &mut decomp,
                                &mut enc_scratch,
                                &mut dec_scratch,
                                &mut v6_dec_scratch,
                                &mut f0_verify_scratch,
                                &mut verify_f0,
                                &mut verify_buf,
                                &mut verify_blob,
                                &mut verify_ix_scratch,
                                &mut blocks[slot_idx],
                                None,
                            )?;
                        }

                        if rtx
                            .send(Ok(SliceOut {
                                slice_id: ws.slice_id,
                                used_len: ws.rows.len(),
                                blocks,
                            }))
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(())
                })();
                if let Err(err) = worker_res {
                    cancel_ref.store(true, Ordering::Relaxed);
                    let _ = rtx.send(Err(err));
                }
            }));
        }
        drop(res_tx);

        let mut pending: BTreeMap<usize, SliceOut> = BTreeMap::new();
        let mut next_slice_id = 0usize;
        let mut next_block_idx = 0usize;
        let mut writer_err: Option<anyhow::Error> = None;
        let mut main_sigs_scratch = Vec::with_capacity(64 << 10);
        let mut vote_sigs_scratch = Vec::with_capacity(64 << 10);

        if let Some(rx) = res_rx_opt.take() {
            'recv_loop: for item in rx {
                let slice = match item {
                    Ok(s) => s,
                    Err(e) => {
                        cancel_ref.store(true, Ordering::Relaxed);
                        writer_err = Some(e);
                        break 'recv_loop;
                    }
                };
                pending.insert(slice.slice_id, slice);
                while let Some(s_out) = pending.remove(&next_slice_id) {
                    for b in &s_out.blocks[..s_out.used_len] {
                        let res: Result<()> = (|| {
                            let total_sigs = b.total_sig_count();
                            let raw_sigs =
                                sig_prefetch.next_block_sigs(next_block_idx, total_sigs)?;
                            let (compressed_offset, actual_c_len) = out_blocks_writer
                                .write_block_v6(
                                    &b.compressed_blob,
                                    b.f0_len,
                                    b.f1a_len,
                                    b.f2_len,
                                    b.f1b_len,
                                    b.f3_len,
                                    b.c_zstd_len,
                                    raw_sigs,
                                    b.has_vote_lane,
                                    &b.main_sig_counts,
                                    &b.vote_sig_counts,
                                    &b.vote_bitmap,
                                    &mut main_sigs_scratch,
                                    &mut vote_sigs_scratch,
                                )?;
                            if let Some(ref mut f0w) = frame0_writer {
                                f0w.write_block(&b.compressed_blob[..b.f0_len as usize])?;
                            }
                            let src_row = &all_rows[next_block_idx];
                            poh_rewriter.process_block(
                                next_block_idx,
                                src_row,
                                b.tx_count,
                                total_sigs,
                                &b.sig_counts,
                            )?;
                            slot_records.push(SlotOffsetsBlockRecord {
                                block_id: b.block_id,
                                slot: b.slot,
                                parent_slot: b.parent_slot,
                                compressed_offset,
                                block_time: b.block_time,
                                block_height: b.block_height,
                                f0_len: b.f0_len,
                                f1a_len: b.f1a_len,
                                f2_len: b.f2_len,
                                f1b_len: b.f1b_len,
                                f3_len: b.f3_len,
                                c_len: actual_c_len,
                                main_sig_count: b.main_sig_count,
                                rewards_kind: b.rewards_kind,
                                has_vote_lane: b.has_vote_lane,
                                has_consensus_meta: b.has_consensus_meta,
                                has_incomplete_metadata: b.has_incomplete_metadata,
                            });
                            stats.total_transactions += b.tx_cnt;
                            stats.any_vote_refs |= b.has_vote_refs;
                            stats.total_rewards += b.reward_count;
                            stats.tx_source_bytes += b.msg_bytes_len;
                            stats.metadata_source_bytes += b.meta_bytes_len;
                            if b.verified {
                                stats.inline_verified_blocks += 1;
                            }
                            src_comp_bytes_done += u64::from(src_row.compressed_len);
                            next_block_idx += 1;
                            if total_rows >= 1000
                                && (next_block_idx % 25_000 == 0 || next_block_idx == total_rows)
                            {
                                let dt = pipe_start.elapsed().as_secs_f64().max(1e-6);
                                let blk_s = next_block_idx as f64 / dt;
                                let in_mib_s =
                                    (src_comp_bytes_done as f64 / (1024.0 * 1024.0)) / dt;
                                let pct = 100.0 * next_block_idx as f64 / total_rows as f64;
                                let v2_g = src_comp_bytes_done as f64 / (1024.0 * 1024.0 * 1024.0);
                                let v3_g = out_blocks_writer.total_bytes_written() as f64
                                    / (1024.0 * 1024.0 * 1024.0);
                                let eta = (total_rows - next_block_idx) as f64 / blk_s.max(1e-6);
                                eprintln!(
                                    "[canonical-v3 e{epoch} {stage_tag}] {next_block_idx}/{total_rows} ({pct:.1}%) | in={v2_g:.2}G -> blocks+sigs={v3_g:.2}G | {blk_s:.0} blk/s | {in_mib_s:.1} MiB/s_in | ver={} | elapsed={dt:.1}s | ETA {eta:.0}s",
                                    stats.inline_verified_blocks
                                );
                            }
                            Ok(())
                        })();
                        if let Err(e) = res {
                            cancel_ref.store(true, Ordering::Relaxed);
                            writer_err = Some(e);
                            break 'recv_loop;
                        }
                    }
                    if let Some(ref ptx) = out_pool_tx_opt {
                        let _ = ptx.send(s_out.blocks);
                    }
                    next_slice_id += 1;
                }
            }
        }

        drop(out_pool_tx_opt);
        drop(pending);

        let reader_res = reader_handle
            .join()
            .map_err(|_| anyhow::anyhow!("pipeline reader thread panicked"))?;
        for h in worker_handles {
            h.join()
                .map_err(|_| anyhow::anyhow!("pipeline worker thread panicked"))?;
        }
        if let Some(err) = writer_err {
            return Err(err);
        }
        reader_res?;
        ensure!(
            next_block_idx == total_rows,
            "pipeline wrote {next_block_idx} blocks != expected {total_rows}"
        );
        Ok(())
    })?;

    sig_prefetch.finish()?;
    stats.emitted_blocks = out_blocks_writer.finish()?;
    stats.total_poh_entries = poh_rewriter.finish()?;
    Ok(stats)
}

fn run_parallel_key_count_pass1(
    epoch: u64,
    threads: usize,
    src_blocks: &SourceBlockFiles,
    all_rows: &[ArchiveV2HotBlockIndexRow],
    src_registry_len: usize,
) -> Result<(Vec<u64>, Vec<u8>, HashMap<[u8; 32], u64>)> {
    let total_rows = all_rows.len();
    let p1_start = Instant::now();
    if total_rows >= 1000 {
        eprintln!(
            "[canonical-v3 e{epoch} p1-sorted] START | blocks={total_rows} | src_keys={src_registry_len} | threads={threads}"
        );
    }

    let use_thread_local = src_registry_len <= 2_000_000;
    let shared_counts: Vec<AtomicU64> = if use_thread_local {
        Vec::new()
    } else {
        (0..src_registry_len).map(|_| AtomicU64::new(0)).collect()
    };
    let shared_seen: Vec<AtomicU8> = if use_thread_local {
        Vec::new()
    } else {
        (0..src_registry_len).map(|_| AtomicU8::new(0)).collect()
    };
    let done_blocks = AtomicU64::new(0);
    let cancel = AtomicBool::new(false);

    let mut final_counts = if use_thread_local {
        vec![0u64; src_registry_len]
    } else {
        Vec::new()
    };
    let mut final_seen = if use_thread_local {
        vec![0u8; src_registry_len]
    } else {
        Vec::new()
    };
    let mut final_extra: HashMap<[u8; 32], u64> = HashMap::new();

    std::thread::scope(|s| -> Result<()> {
        let (work_tx, work_rx) = mpsc::sync_channel::<WorkSlice<'_>>((threads * 4).max(8));
        let work_rx = Arc::new(Mutex::new(work_rx));
        let reader_handle =
            spawn_coalesced_block_reader(s, src_blocks.clone(), all_rows, work_tx, &cancel);

        let shared_counts_ref = &shared_counts;
        let shared_seen_ref = &shared_seen;
        let done_ref = &done_blocks;
        let cancel_ref = &cancel;

        let mut worker_handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let wrx = Arc::clone(&work_rx);
            worker_handles.push(s.spawn(
                move || -> Result<(Vec<u64>, Vec<u8>, HashMap<[u8; 32], u64>)> {
                    let mut decomp = zstd::bulk::Decompressor::new()?;
                    let mut raw_v2_buf = Vec::with_capacity(2 << 20);
                    let mut scan_scratch = V3KeyScanScratch::default();
                    let mut local_counts = if use_thread_local {
                        vec![0u64; src_registry_len]
                    } else {
                        vec![0u64; src_registry_len.min(4096)]
                    };
                    let mut local_seen = if use_thread_local {
                        vec![0u8; src_registry_len]
                    } else {
                        vec![0u8; src_registry_len.min(4096)]
                    };
                    let mut local_extra: HashMap<[u8; 32], u64> = HashMap::new();

                    loop {
                        if cancel_ref.load(Ordering::Relaxed) {
                            break;
                        }
                        let ws = {
                            let guard = wrx
                                .lock()
                                .map_err(|_| anyhow::anyhow!("p1 work_rx lock poisoned"))?;
                            match guard.recv() {
                                Ok(ws) => ws,
                                Err(_) => break,
                            }
                        };
                        let buf_ref = &ws.chunk.buf;
                        let base_off = ws.chunk.base_offset;
                        for src_row in ws.rows {
                            let rel = (src_row.compressed_offset - base_off) as usize;
                            let src_comp = &buf_ref[rel..rel + src_row.compressed_len as usize];
                            decompress_into_auto(
                                &mut decomp,
                                src_comp,
                                src_row.uncompressed_len as usize,
                                &mut raw_v2_buf,
                            )
                            .with_context(|| {
                                format!("p1 decompress source slot {}", src_row.slot)
                            })?;
                            scan_v2_blob_pubkeys_ordered(
                                &raw_v2_buf,
                                &mut scan_scratch,
                                |pk, eligible| match pk {
                                    CompactPubkey::Id(id) => {
                                        let idx = id
                                            .checked_sub(1)
                                            .ok_or_else(|| "pubkey ID 0 is reserved".to_string())?
                                            as usize;
                                        if idx >= src_registry_len {
                                            return Err(format!(
                                                "source pubkey ID {id} out of range {src_registry_len}"
                                            ));
                                        }
                                        if idx < local_counts.len() {
                                            local_seen[idx] = 1;
                                            if eligible {
                                                local_counts[idx] += 1;
                                            }
                                        } else {
                                            if shared_seen_ref[idx].load(Ordering::Relaxed) == 0 {
                                                shared_seen_ref[idx].store(1, Ordering::Relaxed);
                                            }
                                            if eligible {
                                                shared_counts_ref[idx]
                                                    .fetch_add(1, Ordering::Relaxed);
                                            }
                                        }
                                        Ok(())
                                    }
                                    CompactPubkey::Raw(k) => {
                                        let e = local_extra.entry(k).or_insert(0);
                                        if eligible {
                                            *e += 1;
                                        }
                                        Ok(())
                                    }
                                },
                            )
                            .map_err(|e| anyhow::anyhow!("p1 scan slot {}: {e}", src_row.slot))?;
                        }
                        let prev_done =
                            done_ref.fetch_add(ws.rows.len() as u64, Ordering::Relaxed);
                        let new_done = prev_done + ws.rows.len() as u64;
                        if total_rows >= 1000
                            && (prev_done / 50_000 != new_done / 50_000
                                || new_done as usize == total_rows)
                        {
                            let dt = p1_start.elapsed().as_secs_f64().max(1e-6);
                            let blk_s = new_done as f64 / dt;
                            let pct = 100.0 * new_done as f64 / total_rows as f64;
                            eprintln!(
                                "[canonical-v3 e{epoch} p1-sorted] {new_done}/{total_rows} ({pct:.1}%) | {blk_s:.0} blk/s | elapsed={dt:.1}s"
                            );
                        }
                    }
                    Ok((local_counts, local_seen, local_extra))
                },
            ));
        }

        let mut first_err: Option<anyhow::Error> = None;
        for h in worker_handles {
            match h
                .join()
                .map_err(|_| anyhow::anyhow!("p1 worker thread panicked"))?
            {
                Ok((lc, ls, le)) => {
                    if use_thread_local {
                        for i in 0..src_registry_len {
                            final_counts[i] += lc[i];
                            final_seen[i] |= ls[i];
                        }
                    } else {
                        for i in 0..lc.len() {
                            if lc[i] > 0 {
                                shared_counts[i].fetch_add(lc[i], Ordering::Relaxed);
                            }
                            if ls[i] != 0 {
                                shared_seen[i].store(1, Ordering::Relaxed);
                            }
                        }
                    }
                    for (k, c) in le {
                        *final_extra.entry(k).or_insert(0) += c;
                    }
                }
                Err(e) => {
                    cancel.store(true, Ordering::Relaxed);
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        let reader_res = reader_handle
            .join()
            .map_err(|_| anyhow::anyhow!("p1 reader thread panicked"))?;
        if let Some(e) = first_err {
            return Err(e);
        }
        reader_res?;
        Ok(())
    })?;

    if !use_thread_local {
        final_counts = shared_counts
            .into_iter()
            .map(AtomicU64::into_inner)
            .collect();
        final_seen = shared_seen.into_iter().map(AtomicU8::into_inner).collect();
    }
    Ok((final_counts, final_seen, final_extra))
}

/// Deterministic top-N seed loader (`I5.3`):
/// - Fails closed if `prev_dir/registry.bin` or `prev_dir/registry_counts.bin` is missing.
/// - Streams both files in lockstep with `O(top_n)` RAM (~2.6 MiB for `top_n = 65_536`) and
///   selects the exact top-N keys by `(count DESC, key_bytes ASC)` — 100% independent of whether
///   `prev_dir` is V2 usage-sorted or V3 first-seen!
/// - Returns `(seed_keys, ArchiveV3SeedProvenance)`.
fn load_prev_epoch_top_seed_keys(
    prev_dir: &Path,
    prev_epoch: u64,
    top_n: usize,
) -> Result<(Vec<[u8; 32]>, ArchiveV3SeedProvenance)> {
    ensure!(
        top_n > 0,
        "load_prev_epoch_top_seed_keys requires top_n > 0"
    );
    let reg_path = prev_dir.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE);
    ensure!(
        reg_path.exists(),
        "prev_epoch_dir {} is missing {} (I5.3: refusing silent empty seed)",
        prev_dir.display(),
        ARCHIVE_V2_PUBKEY_REGISTRY_FILE
    );
    let counts_path = prev_dir.join(ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE);
    ensure!(
        counts_path.exists(),
        "prev_epoch_dir {} is missing {} (I5.3: refusing silent order-dependent seed)",
        prev_dir.display(),
        ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE
    );
    let reg_file = File::open(&reg_path)
        .with_context(|| format!("open prev epoch registry {}", reg_path.display()))?;
    advise_file_sequential(&reg_file);
    let reg_len = reg_file.metadata()?.len();
    ensure!(
        reg_len.is_multiple_of(32),
        "prev epoch registry.bin length not multiple of 32"
    );
    let n_keys = (reg_len / 32) as usize;
    let take = top_n.min(n_keys);

    let cf = File::open(&counts_path)
        .with_context(|| format!("open prev epoch counts {}", counts_path.display()))?;
    advise_file_sequential(&cf);
    let mut rr = BufReader::with_capacity(SIDECAR_BUF_CAPACITY, reg_file);
    let mut cr = BufReader::with_capacity(SIDECAR_BUF_CAPACITY, cf);

    let mut heap: BinaryHeap<Reverse<(u32, Reverse<[u8; 32]>)>> =
        BinaryHeap::with_capacity(take + 1);
    let mut kbuf = [0u8; 32];
    let mut reg_pos = 0u64;
    let mut reg_last_evict = 0u64;
    let mut cnt_pos = 0u64;
    let mut cnt_last_evict = 0u64;

    for idx in 0..n_keys {
        rr.read_exact(&mut kbuf)
            .with_context(|| format!("read prev registry key {idx}"))?;
        reg_pos += 32;
        let (cnt, n) = read_u32_varint_fast(&mut cr)?
            .with_context(|| format!("prev registry_counts.bin truncated at key {idx}/{n_keys}"))?;
        cnt_pos += n as u64;
        if reg_pos.saturating_sub(reg_last_evict) >= DONTNEED_FLUSH_BYTES {
            advise_file_dontneed_range(rr.get_ref(), reg_last_evict, reg_pos - reg_last_evict);
            reg_last_evict = reg_pos;
        }
        if cnt_pos.saturating_sub(cnt_last_evict) >= DONTNEED_FLUSH_BYTES {
            advise_file_dontneed_range(cr.get_ref(), cnt_last_evict, cnt_pos - cnt_last_evict);
            cnt_last_evict = cnt_pos;
        }
        let item = Reverse((cnt, Reverse(kbuf)));
        if heap.len() < take {
            heap.push(item);
        } else if let Some(&top) = heap.peek()
            && item < top
        {
            heap.pop();
            heap.push(item);
        }
    }
    if reg_pos > reg_last_evict {
        advise_file_dontneed_range(rr.get_ref(), reg_last_evict, reg_pos - reg_last_evict);
    }
    if cnt_pos > cnt_last_evict {
        advise_file_dontneed_range(cr.get_ref(), cnt_last_evict, cnt_pos - cnt_last_evict);
    }

    let mut keyed: Vec<(u32, [u8; 32])> = heap
        .into_iter()
        .map(|Reverse((c, Reverse(k)))| (c, k))
        .collect();
    keyed.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut seen = std::collections::HashSet::with_capacity(keyed.len());
    let mut out = Vec::with_capacity(keyed.len());
    let mut seed_hasher = Sha256::new();
    for (_, k) in keyed {
        if seen.insert(k) {
            seed_hasher.update(k);
            out.push(k);
        }
    }
    let prov = ArchiveV3SeedProvenance {
        prev_epoch: Some(prev_epoch),
        top_n: u32::try_from(top_n).context("seed top_n overflows u32")?,
        key_count: u32::try_from(out.len()).context("seed key_count overflows u32")?,
        sha256: hex::encode(seed_hasher.finalize()),
    };
    Ok((out, prov))
}

fn write_permuted_registry_low_memory(
    src_reg_path: &Path,
    old_id_to_new_id: Vec<AtomicU32>,
    extra_raw_keys: Vec<([u8; 32], u32)>,
    total_new: usize,
    dst_reg_path: &Path,
    work_stage: &Path,
) -> Result<()> {
    if total_new == 0 {
        std::fs::write(dst_reg_path, &[])?;
        return Ok(());
    }
    let src_len = old_id_to_new_id.len();
    let mut src_f =
        File::open(src_reg_path).with_context(|| format!("open {}", src_reg_path.display()))?;
    advise_file_sequential(&src_f);

    if total_new <= 4_000_000 {
        let mut out_keys = vec![[0u8; 32]; total_new];
        let mut filled = vec![0u8; total_new];
        let mut reader = BufReader::with_capacity(SIDECAR_BUF_CAPACITY, src_f);
        let mut kbuf = [0u8; 32];
        for slot in &old_id_to_new_id {
            reader.read_exact(&mut kbuf)?;
            let nid = slot.load(Ordering::Relaxed);
            if nid != 0 {
                let d = (nid - 1) as usize;
                ensure!(
                    d < total_new && filled[d] == 0,
                    "duplicate/oob registry slot {d}"
                );
                out_keys[d] = kbuf;
                filled[d] = 1;
            }
        }
        for (k, nid) in extra_raw_keys {
            let d = (nid - 1) as usize;
            ensure!(
                d < total_new && filled[d] == 0,
                "duplicate/oob extra slot {d}"
            );
            out_keys[d] = k;
            filled[d] = 1;
        }
        drop(old_id_to_new_id);
        ensure!(
            filled.iter().all(|&f| f == 1),
            "incomplete first-seen registry scatter"
        );
        let mut w = DontNeedWriter::new(File::create(dst_reg_path)?, WRITER_BUF_CAPACITY, 0);
        w.write_all(out_keys.as_flattened())?;
        let _ = w.finish_and_evict()?;
        return Ok(());
    }

    // 16-bucket sequential scatter: 1 sequential read of src_registry.bin, <= 140 MiB peak RAM even for 68M keys!
    const NUM_BUCKETS: usize = 16;
    const BUCKET_BUF_BYTES: usize = 256 << 10;
    let bucket_size = total_new.div_ceil(NUM_BUCKETS);
    let pid = std::process::id();
    let bucket_paths: Vec<PathBuf> = (0..NUM_BUCKETS)
        .map(|b| work_stage.join(format!(".reg-scatter-{pid}-{b}.tmp")))
        .collect();
    {
        let mut b_files: Vec<File> = Vec::with_capacity(NUM_BUCKETS);
        let mut b_bufs: Vec<Vec<u8>> = Vec::with_capacity(NUM_BUCKETS);
        for p in &bucket_paths {
            b_files.push(File::create(p)?);
            b_bufs.push(Vec::with_capacity(BUCKET_BUF_BYTES));
        }

        const CHUNK_KEYS: usize = 262_144; // 8 MiB
        let mut chunk_buf = vec![0u8; CHUNK_KEYS * 32];
        let mut read_off = 0u64;
        let mut last_evict = 0u64;
        let mut old_idx = 0usize;
        while old_idx < src_len {
            let take = CHUNK_KEYS.min(src_len - old_idx);
            let bytes = take * 32;
            src_f.read_exact(&mut chunk_buf[..bytes])?;
            read_off += bytes as u64;
            for i in 0..take {
                let nid = old_id_to_new_id[old_idx + i].load(Ordering::Relaxed);
                if nid != 0 {
                    let dest = (nid - 1) as usize;
                    ensure!(
                        dest < total_new,
                        "registry scatter dest {dest} >= {total_new}"
                    );
                    let b = dest / bucket_size;
                    let buf = &mut b_bufs[b];
                    if buf.len() + 36 > BUCKET_BUF_BYTES {
                        b_files[b].write_all(buf)?;
                        buf.clear();
                    }
                    buf.extend_from_slice(&(dest as u32).to_le_bytes());
                    buf.extend_from_slice(&chunk_buf[i * 32..(i + 1) * 32]);
                }
            }
            old_idx += take;
            if read_off.saturating_sub(last_evict) >= DONTNEED_FLUSH_BYTES {
                advise_file_dontneed_range(&src_f, last_evict, read_off - last_evict);
                last_evict = read_off;
            }
        }
        if read_off > last_evict {
            advise_file_dontneed_range(&src_f, last_evict, read_off - last_evict);
        }
        for (k, nid) in extra_raw_keys {
            let dest = (nid - 1) as usize;
            ensure!(dest < total_new, "extra scatter dest {dest} >= {total_new}");
            let b = dest / bucket_size;
            let buf = &mut b_bufs[b];
            if buf.len() + 36 > BUCKET_BUF_BYTES {
                b_files[b].write_all(buf)?;
                buf.clear();
            }
            buf.extend_from_slice(&(dest as u32).to_le_bytes());
            buf.extend_from_slice(&k);
        }
        for (f, buf) in b_files.iter_mut().zip(b_bufs.iter_mut()) {
            if !buf.is_empty() {
                f.write_all(buf)?;
                buf.clear();
            }
        }
    }
    // Free the 4 B/key remap array BEFORE allocating the bucket scatter buffer!
    drop(old_id_to_new_id);

    let mut dst_w = DontNeedWriter::new(File::create(dst_reg_path)?, WRITER_BUF_CAPACITY, 0);
    let mut bucket_keys = vec![[0u8; 32]; bucket_size];
    let mut bucket_filled = vec![0u8; bucket_size];
    const GATHER_CHUNK_RECS: usize = 229_376; // ~8.26 MiB (multiple of 36)
    let mut gather_buf = vec![0u8; GATHER_CHUNK_RECS * 36];

    for (b, bp) in bucket_paths.iter().enumerate() {
        let b_start = b * bucket_size;
        let b_end = ((b + 1) * bucket_size).min(total_new);
        let b_len = b_end.saturating_sub(b_start);
        if b_len == 0 {
            let _ = std::fs::remove_file(bp);
            continue;
        }
        bucket_filled[..b_len].fill(0);
        {
            let mut bf = File::open(bp)?;
            advise_file_sequential(&bf);
            let blen_bytes = bf.metadata()?.len();
            ensure!(
                blen_bytes == (b_len as u64) * 36,
                "scatter bucket {b} bytes {blen_bytes} != expected {}",
                (b_len as u64) * 36
            );
            let mut remaining = b_len;
            while remaining > 0 {
                let take = remaining.min(GATHER_CHUNK_RECS);
                let byte_len = take * 36;
                bf.read_exact(&mut gather_buf[..byte_len])?;
                for rec in gather_buf[..byte_len].chunks_exact(36) {
                    let dest = u32::from_le_bytes(rec[0..4].try_into().unwrap()) as usize;
                    let local = dest
                        .checked_sub(b_start)
                        .filter(|&l| l < b_len)
                        .with_context(|| format!("bucket {b} dest {dest} out of range"))?;
                    ensure!(
                        bucket_filled[local] == 0,
                        "duplicate key mapped to first-seen slot {dest}"
                    );
                    bucket_keys[local].copy_from_slice(&rec[4..36]);
                    bucket_filled[local] = 1;
                }
                remaining -= take;
            }
        }
        let _ = std::fs::remove_file(bp);
        ensure!(
            bucket_filled[..b_len].iter().all(|&f| f == 1),
            "hole in first-seen scatter bucket {b}"
        );
        dst_w.write_all(bucket_keys[..b_len].as_flattened())?;
    }
    let _ = dst_w.finish_and_evict()?;
    Ok(())
}

#[derive(Default)]
struct FastIntHasher(u64);

impl Hasher for FastIntHasher {
    #[inline(always)]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        for &b in bytes {
            h = h
                .wrapping_mul(0x517cc1b727220a95)
                .wrapping_add(u64::from(b));
        }
        self.0 = h;
    }

    #[inline(always)]
    fn write_u32(&mut self, i: u32) {
        let h = (self.0 ^ u64::from(i)).wrapping_mul(0x9e3779b97f4a7c15);
        self.0 = h ^ (h >> 32);
    }
}

type FastU32Map<V> = HashMap<u32, V, BuildHasherDefault<FastIntHasher>>;

const STAGE2_FAST_ID_LIMIT: usize = 4_096;

/// Generation-stamped `O(1)` direct-indexed map for Stage 2 pubkey deduplication:
/// 32 KiB fits inside L1D cache with `O(1)` per-block reset.
struct Stage2SeenIdMap {
    entries: Box<[(u32, u32)]>,
    cur_gen: u32,
    overflow: FastU32Map<u32>,
}

impl Stage2SeenIdMap {
    fn new() -> Self {
        Self {
            entries: vec![(0u32, 0u32); STAGE2_FAST_ID_LIMIT].into_boxed_slice(),
            cur_gen: 1,
            overflow: FastU32Map::with_capacity_and_hasher(2048, Default::default()),
        }
    }

    #[inline(always)]
    fn clear(&mut self) {
        self.cur_gen = self.cur_gen.wrapping_add(1);
        if self.cur_gen == 0 {
            self.entries.fill((0, 0));
            self.cur_gen = 1;
        }
        if !self.overflow.is_empty() {
            self.overflow.clear();
        }
    }

    #[inline(always)]
    fn contains(&self, id: u32) -> bool {
        let idx = id as usize;
        if idx < STAGE2_FAST_ID_LIMIT {
            self.entries[idx].0 == self.cur_gen
        } else {
            self.overflow.contains_key(&id)
        }
    }

    #[inline(always)]
    fn get_or_insert(&mut self, id: u32, next_pos: u32) -> Option<u32> {
        let idx = id as usize;
        if idx < STAGE2_FAST_ID_LIMIT {
            // SAFETY: `self.entries.len() == STAGE2_FAST_ID_LIMIT` and `idx < STAGE2_FAST_ID_LIMIT`.
            let slot = unsafe { self.entries.get_unchecked_mut(idx) };
            if slot.0 == self.cur_gen {
                Some(slot.1)
            } else {
                *slot = (self.cur_gen, next_pos);
                None
            }
        } else {
            match self.overflow.entry(id) {
                std::collections::hash_map::Entry::Occupied(e) => Some(*e.get()),
                std::collections::hash_map::Entry::Vacant(e) => {
                    e.insert(next_pos);
                    None
                }
            }
        }
    }
}

#[derive(Default)]
struct ScannedBlock {
    raw_v2_buf: Vec<u8>,
    ordered_ids: Vec<(u32, u32)>,
    ordered_raws: Vec<([u8; 32], u32)>,
    /// Index into `ordered_ids` before which each entry in `ordered_raws` was first encountered,
    /// preserving exact interleaved `Id`/`Raw` first-seen order across converter paths (`X15`).
    ordered_raw_pos: Vec<u32>,
    raw_remap: Vec<([u8; 32], u32)>,
    prescan: V3BlockPrescan,
    /// `G1`: vote instructions extracted in Stage 2 (parallel) and assigned canonical
    /// `vote_hash_registry` refs serially in Stage 2.5.
    vote_ixs: Vec<ScannedVoteIx>,
    vote_overrides: Vec<CanonicalVoteOverride>,
}

struct ScannedSlice<'a> {
    slice_id: usize,
    used_len: usize,
    rows: &'a [ArchiveV2HotBlockIndexRow],
    blocks: Vec<ScannedBlock>,
}

#[allow(clippy::too_many_arguments)]
fn run_1pass_first_seen_pipeline(
    epoch: u64,
    threads: usize,
    src_blocks: &SourceBlockFiles,
    out_dir: &Path,
    shard_max_bytes: u64,
    sig_layout: SignatureSourceLayout,
    src_reg_path: &Path,
    src_reg_keys: &[[u8; 32]],
    src_mphf_path: &Path,
    src_registry_entries: usize,
    seed_keys: &[[u8; 32]],
    src_genesis: Option<&mut WincodeArchiveV2Genesis>,
    work_stage: &Path,
    src_poh: &Path,
    out_poh_path: &Path,
    shred_paths: Option<(&Path, &Path)>,
    all_rows: &[ArchiveV2HotBlockIndexRow],
    src_slot_offsets: Option<&(ArchiveV3SlotOffsetsHeader, Vec<ArchiveV3SlotOffsetsEntry>)>,
    is_src_v3: bool,
    is_src_compact_v3: bool,
    src_msg_schema: CompactV2MessageSchema,
    src_has_legacy_meta_marker: bool,
    car_repair_overlay: Option<&CarRepairOverlay>,
    zstd_level: i32,
    bh_shift: i32,
    effective_verify_stride: u64,
    compute_blocks_sha: bool,
    gap_policy: EpochGapPolicy,
    vote_src_id: Option<u32>,
    src_vote_rows: &[(Option<[u8; 32]>, Option<[u8; 32]>)],
    vote_hash_builder: &mut CanonicalVoteHashBuilder,
    slot_records: &mut Vec<SlotOffsetsBlockRecord>,
    mut frame0_writer: Option<&mut Frame0V3SidecarWriter>,
) -> Result<(usize, PipelineStats)> {
    let direct_fallbacks = AtomicU64::new(0);
    let direct_fallbacks_ref = &direct_fallbacks;
    let total_rows = all_rows.len();
    let pipe_start = Instant::now();
    if total_rows >= 1000 {
        eprintln!(
            "[canonical-v3 e{epoch} 1p-first-seen] START | blocks={total_rows} | src_keys={src_registry_entries} | seed={} | threads={threads} | zstd_L={zstd_level} | bh_shift={bh_shift} | verify_stride={effective_verify_stride}",
            seed_keys.len()
        );
    }

    // Write-once atomic map: old_id (1-based) -> new_id (1-based), 0 = unassigned.
    let old_id_to_new_id: Vec<AtomicU32> = (0..src_registry_entries)
        .map(|_| AtomicU32::new(0))
        .collect();

    // Small registry (<= 2M keys, e.g. epoch 0/100): keep tiny in-RAM lookup map.
    // Large registry (> 2M keys): use FileBackedKeyIndex (~20 MiB RAM, pread on rare Raw/seed keys only).
    let small_src_map: Option<HashMap<[u8; 32], u32>> = if src_registry_entries <= 2_000_000 {
        let bytes = std::fs::read(src_reg_path)?;
        let mut m = HashMap::with_capacity(src_registry_entries);
        for (idx, chunk) in bytes.chunks_exact(32).enumerate() {
            let k: [u8; 32] = chunk.try_into().unwrap();
            m.entry(k).or_insert((idx + 1) as u32);
        }
        Some(m)
    } else {
        None
    };
    let src_mphf_opt: Option<(FileBackedKeyIndex, File)> =
        if small_src_map.is_none() && src_mphf_path.exists() {
            let idx = FileBackedKeyIndex::load(src_mphf_path)?;
            let reg_file = File::open(src_reg_path)
                .with_context(|| format!("open source registry {}", src_reg_path.display()))?;
            Some((idx, reg_file))
        } else {
            None
        };

    // Stage 2.5 owns a private non-atomic `local_old_state` packing `(nid: u32, count: u32)`
    // into ONE 64-bit word per `old_id`, eliminating cross-core atomic loads and halving random
    // DRAM cache misses (from 2 dependent misses to 1 prefetched miss!).
    // `raw_to_slot` maps raw keys -> `(nid, slot)` where `slot < src_registry_entries` indexes
    // `local_old_state[slot]` and `slot >= src_registry_entries` indexes
    // `extra_raw_counts[slot - src_registry_entries]`.
    let mut local_old_state: Vec<u64> = vec![0u64; src_registry_entries];
    let mut next_new_id: u32 = 0;
    let mut extra_raw_keys: Vec<([u8; 32], u32)> = Vec::new();
    let mut extra_raw_counts: Vec<u32> = Vec::new();
    let mut raw_to_slot: HashMap<[u8; 32], (u32, usize)> =
        HashMap::with_capacity(seed_keys.len() + 256);

    let assign_raw_key = |raw_k: [u8; 32],
                          elig: u32,
                          local_old_state: &mut [u64],
                          next_new_id: &mut u32,
                          extra_raw_keys: &mut Vec<([u8; 32], u32)>,
                          extra_raw_counts: &mut Vec<u32>,
                          raw_to_slot: &mut HashMap<[u8; 32], (u32, usize)>|
     -> Result<u32> {
        if let Some(&(nid, slot)) = raw_to_slot.get(&raw_k) {
            if slot < src_registry_entries {
                let val = local_old_state[slot];
                let cnt = (val >> 32) as u32;
                local_old_state[slot] =
                    u64::from(nid) | (u64::from(cnt.saturating_add(elig)) << 32);
            } else {
                let c = &mut extra_raw_counts[slot - src_registry_entries];
                *c = c.saturating_add(elig);
            }
            return Ok(nid);
        }
        let src_old_id = if let Some(ref m) = small_src_map {
            m.get(&raw_k).copied()
        } else if let Some((ref mphf, ref reg_file)) = src_mphf_opt {
            mphf.lookup_verified(reg_file, &raw_k)?
        } else {
            None
        };
        if let Some(old_id) = src_old_id {
            let idx = (old_id - 1) as usize;
            let val = local_old_state[idx];
            let cur = val as u32;
            let nid = if cur != 0 {
                let cnt = (val >> 32) as u32;
                local_old_state[idx] = u64::from(cur) | (u64::from(cnt.saturating_add(elig)) << 32);
                cur
            } else {
                *next_new_id += 1;
                let nid = *next_new_id;
                old_id_to_new_id[idx].store(nid, Ordering::Release);
                local_old_state[idx] = u64::from(nid) | (u64::from(elig) << 32);
                nid
            };
            raw_to_slot.insert(raw_k, (nid, idx));
            return Ok(nid);
        }
        *next_new_id += 1;
        let nid = *next_new_id;
        let eidx = extra_raw_keys.len();
        extra_raw_keys.push((raw_k, nid));
        extra_raw_counts.push(elig);
        raw_to_slot.insert(raw_k, (nid, src_registry_entries + eidx));
        Ok(nid)
    };

    // 1. Seed Top-N hot pubkeys from prev_epoch_dir as IDs 1..=N (count starts at 0).
    for &sk in seed_keys {
        let _ = assign_raw_key(
            sk,
            0,
            &mut local_old_state,
            &mut next_new_id,
            &mut extra_raw_keys,
            &mut extra_raw_counts,
            &mut raw_to_slot,
        )?;
    }

    // 2. Seed and remap Epoch-0 genesis pubkeys before block 0 (count = 0).
    if let Some(genesis) = src_genesis {
        let mut assign_genesis_pk = |pk: CompactPubkey| -> Result<CompactPubkey> {
            match pk {
                CompactPubkey::Id(old_id) => {
                    let idx = old_id
                        .checked_sub(1)
                        .context("genesis pubkey ID 0 is reserved")?
                        as usize;
                    ensure!(
                        idx < src_registry_entries,
                        "genesis pubkey ID {old_id} out of range"
                    );
                    let cur = local_old_state[idx] as u32;
                    let nid = if cur != 0 {
                        cur
                    } else {
                        next_new_id += 1;
                        let nid = next_new_id;
                        old_id_to_new_id[idx].store(nid, Ordering::Release);
                        local_old_state[idx] = u64::from(nid);
                        nid
                    };
                    Ok(CompactPubkey::Id(nid))
                }
                CompactPubkey::Raw(raw_k) => Ok(CompactPubkey::Id(assign_raw_key(
                    raw_k,
                    0,
                    &mut local_old_state,
                    &mut next_new_id,
                    &mut extra_raw_keys,
                    &mut extra_raw_counts,
                    &mut raw_to_slot,
                )?)),
            }
        };
        for acc in &mut genesis.accounts {
            acc.pubkey = assign_genesis_pk(acc.pubkey)?;
            acc.owner = assign_genesis_pk(acc.owner)?;
        }
        for rp in &mut genesis.reward_pools {
            rp.pubkey = assign_genesis_pk(rp.pubkey)?;
            rp.owner = assign_genesis_pk(rp.owner)?;
        }
    }

    let mut poh_rewriter = LockstepPohRewriter::open(src_poh, out_poh_path, epoch)?;
    let mut out_blocks_writer =
        AsyncHashingDontNeedWriter::open(out_dir, shard_max_bytes, compute_blocks_sha)?;
    let mut sig_prefetch = AsyncSignaturePrefetcher::spawn(sig_layout);
    let mut stats = PipelineStats::default();
    let mut src_comp_bytes_done = 0u64;

    let prof = crate::profile::enabled();
    let prof_snap_start = crate::profile::alloc_snapshot();
    #[derive(Default)]
    struct FirstSeenProf {
        s2_wait_ns: AtomicU64,
        s2_decomp_ns: AtomicU64,
        s2_norm_ns: AtomicU64,
        s2_scan_ns: AtomicU64,
        s2_send_ns: AtomicU64,
        s25_wait_ns: AtomicU64,
        s25_assign_ns: AtomicU64,
        s25_send_ns: AtomicU64,
        s3_wait_ns: AtomicU64,
        s3_v3_encode_ns: AtomicU64,
        s3_zstd_f0_ns: AtomicU64,
        s3_zstd_f1a_ns: AtomicU64,
        s3_zstd_f2_ns: AtomicU64,
        s3_zstd_f1b_ns: AtomicU64,
        s3_zstd_f3_ns: AtomicU64,
        s3_zstd_c_ns: AtomicU64,
        s3_verify_ns: AtomicU64,
        s3_ver_dec_ns: AtomicU64,
        s3_ver_f0_ns: AtomicU64,
        s3_ver_cmp_ns: AtomicU64,
        s3_ver_fast_ok: AtomicU64,
        s3_ver_fb_borrow: AtomicU64,
        s3_ver_fb_flags: AtomicU64,
        s3_ver_fb_msg: AtomicU64,
        s3_ver_fb_meta: AtomicU64,
        s3_owned_norm_blocks: AtomicU64,
        s3_send_ns: AtomicU64,
        s4_wait_ns: AtomicU64,
        s4_sig_ns: AtomicU64,
        s4_write_blocks_ns: AtomicU64,
        s4_write_f0_ns: AtomicU64,
        s4_poh_ns: AtomicU64,
        s4_misc_ns: AtomicU64,
    }
    let fs_prof = FirstSeenProf::default();
    let fs_prof_ref = &fs_prof;

    let cancel = AtomicBool::new(false);
    let cancel_ref = &cancel;
    let old_to_new_ref = &old_id_to_new_id;
    let decomp_threads = (threads / 2).clamp(1, 32);
    let scan_pool_cap = (decomp_threads + threads + 16).max(24);
    let out_pool_cap = (threads * 2 + 16).max(24);

    let mut assign_state = (
        local_old_state,
        next_new_id,
        extra_raw_keys,
        extra_raw_counts,
        raw_to_slot,
        Vec::<u32>::new(),
    );

    std::thread::scope(|s| -> Result<()> {
        let (work_tx, work_rx) = mpsc::sync_channel::<WorkSlice<'_>>((decomp_threads * 4).max(8));
        let work_rx = Arc::new(Mutex::new(work_rx));

        let (scan_pool_tx, scan_pool_rx) = mpsc::sync_channel::<ScannedSlice<'_>>(scan_pool_cap);
        for _ in 0..scan_pool_cap {
            let mut blocks = Vec::with_capacity(WORK_SLICE_BLOCKS);
            for _ in 0..WORK_SLICE_BLOCKS {
                blocks.push(ScannedBlock::default());
            }
            let _ = scan_pool_tx.send(ScannedSlice {
                slice_id: 0,
                used_len: 0,
                rows: &[],
                blocks,
            });
        }
        let scan_pool_rx = Arc::new(Mutex::new(scan_pool_rx));

        // Unbounded channels naturally bounded by `scan_pool_cap` / `out_pool_cap` -> zero deadlock!
        let (assign_tx, assign_rx) = mpsc::channel::<Result<ScannedSlice<'_>>>();
        let (enc_tx, enc_rx) = mpsc::channel::<ScannedSlice<'_>>();
        let enc_rx = Arc::new(Mutex::new(enc_rx));

        let (out_pool_tx, out_pool_rx) = mpsc::sync_channel::<Vec<FastBlockOut>>(out_pool_cap);
        for _ in 0..out_pool_cap {
            let mut slots = Vec::with_capacity(WORK_SLICE_BLOCKS);
            for _ in 0..WORK_SLICE_BLOCKS {
                slots.push(FastBlockOut::default());
            }
            let _ = out_pool_tx.send(slots);
        }
        let out_pool_rx = Arc::new(Mutex::new(out_pool_rx));
        let out_pool_tx_opt = Some(out_pool_tx);

        let (res_tx, res_rx) = mpsc::channel::<Result<SliceOut>>();
        let mut res_rx_opt = Some(res_rx);

        // Stage 1: Coalesced sequential Reader
        let reader_handle =
            spawn_coalesced_block_reader(s, src_blocks.clone(), all_rows, work_tx, cancel_ref);

        // Stage 2: Parallel Decompress + Per-Block Ordered Key Deduplication
        let mut decomp_handles = Vec::with_capacity(decomp_threads);
        for _ in 0..decomp_threads {
            let wrx = Arc::clone(&work_rx);
            let srx = Arc::clone(&scan_pool_rx);
            let atx = assign_tx.clone();
            decomp_handles.push(s.spawn(move || {
                let res: Result<()> = (|| {
                    let mut decomp = zstd::bulk::Decompressor::new()?;
                    let mut dec_scratch = V3DecodeScratch::default();
                    let mut v6_dec_scratch = V6DecodeScratch::default();
                    let mut scan_scratch = V3KeyScanScratch::default();
                    let mut seen_id_pos = Stage2SeenIdMap::new();
                    let mut seen_raw_pos: HashMap<[u8; 32], u32> = HashMap::new();
                    let (mut t_wait, mut t_dec, mut t_norm, mut t_scan, mut t_send) =
                        (0u64, 0u64, 0u64, 0u64, 0u64);

                    'stage2: loop {
                        if cancel_ref.load(Ordering::Relaxed) {
                            break 'stage2;
                        }
                        let tw = prof.then(Instant::now);
                        // Acquire ScannedSlice BEFORE WorkSlice to guarantee deadlock freedom;
                        // poll cancel_ref via recv_timeout (`N14`) so Stage 2 never hangs on error!
                        let mut scanned = loop {
                            if cancel_ref.load(Ordering::Relaxed) {
                                break 'stage2;
                            }
                            let guard = srx
                                .lock()
                                .map_err(|_| anyhow::anyhow!("scan_pool_rx lock poisoned"))?;
                            match guard.recv_timeout(Duration::from_millis(50)) {
                                Ok(ss) => break ss,
                                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                                Err(mpsc::RecvTimeoutError::Disconnected) => break 'stage2,
                            }
                        };
                        let ws = loop {
                            if cancel_ref.load(Ordering::Relaxed) {
                                break 'stage2;
                            }
                            let guard = wrx
                                .lock()
                                .map_err(|_| anyhow::anyhow!("work_rx lock poisoned"))?;
                            match guard.recv_timeout(Duration::from_millis(50)) {
                                Ok(ws) => break ws,
                                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                                Err(mpsc::RecvTimeoutError::Disconnected) => break 'stage2,
                            }
                        };
                        if let Some(t) = tw {
                            t_wait += t.elapsed().as_nanos() as u64;
                        }
                        if cancel_ref.load(Ordering::Relaxed) {
                            break;
                        }
                        if scanned.blocks.len() < ws.rows.len() {
                            scanned
                                .blocks
                                .resize_with(ws.rows.len(), ScannedBlock::default);
                        }
                        scanned.slice_id = ws.slice_id;
                        scanned.used_len = ws.rows.len();
                        scanned.rows = ws.rows;

                        let buf_ref = &ws.chunk.buf;
                        let base_off = ws.chunk.base_offset;
                        for (slot_idx, src_row) in ws.rows.iter().enumerate() {
                            let sb = &mut scanned.blocks[slot_idx];
                            sb.ordered_ids.clear();
                            sb.ordered_raws.clear();
                            sb.raw_remap.clear();
                            seen_id_pos.clear();
                            if !seen_raw_pos.is_empty() {
                                seen_raw_pos.clear();
                            }

                            let td = prof.then(Instant::now);
                            let rel = (src_row.compressed_offset - base_off) as usize;
                            let src_comp = &buf_ref[rel..rel + src_row.compressed_len as usize];
                            let src_was_v4_decoded = if let Some((so_hdr, so_entries)) =
                                src_slot_offsets
                                && so_hdr.is_v4()
                            {
                                let entry = &so_entries[src_row.block_id as usize];
                                let blob = decode_v4_span_to_hot_block_blob(
                                    src_comp,
                                    so_hdr,
                                    entry,
                                    Some(V3KeySource::PostRemapRegistry(keys_as_bytes(
                                        src_reg_keys,
                                    ))),
                                    &mut decomp,
                                    &mut v6_dec_scratch,
                                )?;
                                sb.raw_v2_buf = serialize_archive_v3_hot_block_blob(&blob)?;
                                true
                            } else {
                                decompress_into_auto(
                                    &mut decomp,
                                    src_comp,
                                    src_row.uncompressed_len as usize,
                                    &mut sb.raw_v2_buf,
                                )
                                .with_context(|| {
                                    format!("decompress source slot {}", src_row.slot)
                                })?;
                                if src_row.uncompressed_len > 0 {
                                    ensure!(
                                        sb.raw_v2_buf.len() == src_row.uncompressed_len as usize,
                                        "slot {} uncompressed len {} != index {}",
                                        src_row.slot,
                                        sb.raw_v2_buf.len(),
                                        src_row.uncompressed_len
                                    );
                                }
                                false
                            };
                            if let Some(t) = td {
                                t_dec += t.elapsed().as_nanos() as u64;
                            }

                            // Normalize 4-frame V3, May24 message schema, LegacyRawError metadata, or CAR repair
                            // into canonical Current-schema V2 bytes once so Stage 2.5 and Stage 3 run on
                            // the exact zero-copy parallel path!
                            let tn = prof.then(Instant::now);
                            let has_car_repair =
                                car_repair_overlay.is_some_and(|ov| ov.has_slot(src_row.slot));
                            let need_stage2_norm = (!src_was_v4_decoded
                                && (is_src_compact_v3 || is_v3_frame0(&sb.raw_v2_buf)))
                                || src_msg_schema != CompactV2MessageSchema::Current
                                || src_has_legacy_meta_marker
                                || has_car_repair;
                            if need_stage2_norm {
                                let src_f0_ctx = if src_was_v4_decoded {
                                    None
                                } else {
                                    frame0_context_for_source_block(
                                        src_slot_offsets,
                                        src_row.block_id as usize,
                                    )?
                                };
                                normalize_source_block_to_current_wire(
                                    &mut sb.raw_v2_buf,
                                    src_row.slot,
                                    is_src_v3 || src_was_v4_decoded,
                                    !src_was_v4_decoded && is_src_compact_v3,
                                    src_f0_ctx,
                                    src_msg_schema,
                                    car_repair_overlay,
                                    src_reg_keys,
                                    &mut dec_scratch,
                                )?;
                            }
                            if let Some(t) = tn {
                                t_norm += t.elapsed().as_nanos() as u64;
                            }

                            let ts = prof.then(Instant::now);
                            let ordered_ids = &mut sb.ordered_ids;
                            let ordered_raws = &mut sb.ordered_raws;
                            let ordered_raw_pos = &mut sb.ordered_raw_pos;
                            ordered_raw_pos.clear();
                            scan_v2_blob_pubkeys_ordered_with_prescan(
                                &sb.raw_v2_buf,
                                &mut scan_scratch,
                                Some(&mut sb.prescan),
                                |pk, eligible| {
                                    let add = u32::from(eligible);
                                    match pk {
                                        CompactPubkey::Id(id) => {
                                            let next_p = ordered_ids.len() as u32;
                                            if let Some(p) = seen_id_pos.get_or_insert(id, next_p) {
                                                let slot = &mut ordered_ids[p as usize].1;
                                                *slot = slot.saturating_add(add);
                                            } else {
                                                ordered_ids.push((id, add));
                                            }
                                        }
                                        CompactPubkey::Raw(k) => {
                                            if let Some(&p) = seen_raw_pos.get(&k) {
                                                let slot = &mut ordered_raws[p as usize].1;
                                                *slot = slot.saturating_add(add);
                                            } else {
                                                let p = ordered_raws.len() as u32;
                                                seen_raw_pos.insert(k, p);
                                                ordered_raws.push((k, add));
                                                ordered_raw_pos.push(ordered_ids.len() as u32);
                                            }
                                        }
                                    }
                                    Ok(())
                                },
                            )
                            .map_err(|e| anyhow::anyhow!("scan slot {}: {e}", src_row.slot))?;
                            // `G1`: extract compact/compactable Vote instructions in parallel when
                            // the block touches `VOTE_PROGRAM_ID` or source has vote hash rows.
                            let block_has_vote_key = (vote_src_id.is_some()
                                && seen_id_pos.contains(vote_src_id.unwrap()))
                                || seen_raw_pos.contains_key(&VOTE_PROGRAM_ID)
                                || !src_vote_rows.is_empty();
                            if block_has_vote_key {
                                scan_v2_blob_vote_ixs(
                                    &sb.raw_v2_buf,
                                    src_reg_keys,
                                    src_vote_rows,
                                    vote_src_id,
                                    &mut sb.vote_ixs,
                                )
                                .with_context(|| format!("vote scan slot {}", src_row.slot))?;
                            } else {
                                sb.vote_ixs.clear();
                            }
                            sb.vote_overrides.clear();
                            if let Some(t) = ts {
                                t_scan += t.elapsed().as_nanos() as u64;
                            }
                        }

                        let tse = prof.then(Instant::now);
                        let sent = atx.send(Ok(scanned));
                        if let Some(t) = tse {
                            t_send += t.elapsed().as_nanos() as u64;
                        }
                        if sent.is_err() {
                            break;
                        }
                    }
                    if prof {
                        fs_prof_ref.s2_wait_ns.fetch_add(t_wait, Ordering::Relaxed);
                        fs_prof_ref.s2_decomp_ns.fetch_add(t_dec, Ordering::Relaxed);
                        fs_prof_ref.s2_norm_ns.fetch_add(t_norm, Ordering::Relaxed);
                        fs_prof_ref.s2_scan_ns.fetch_add(t_scan, Ordering::Relaxed);
                        fs_prof_ref.s2_send_ns.fetch_add(t_send, Ordering::Relaxed);
                    }
                    Ok(())
                })();
                if let Err(err) = res {
                    // `N14`: notify Stage 2.5 directly so Stage 2.5 never blocks waiting for a
                    // missing slice while propagating the error cleanly to Stage 4!
                    cancel_ref.store(true, Ordering::Relaxed);
                    let _ = atx.send(Err(err));
                }
            }));
        }
        drop(assign_tx);

        // Stage 2.5: Ordered Chronological First-Seen ID Assigner (1 thread, 1 prefetched lookup/key!)
        let small_src_map_ref = &small_src_map;
        let src_mphf_ref = &src_mphf_opt;
        let assign_res_tx = res_tx.clone();
        let assign_state_ref = &mut assign_state;
        let assign_handle = s.spawn(move || -> Result<()> {
            let (
                local_old_state,
                next_new_id,
                extra_raw_keys,
                extra_raw_counts,
                raw_to_slot,
                final_new_counts,
            ) = assign_state_ref;
            let mut pending: BTreeMap<usize, ScannedSlice<'_>> = BTreeMap::new();
            let mut next_slice_id = 0usize;
            let (mut t_wait, mut t_assign, mut t_send) = (0u64, 0u64, 0u64);

            loop {
                let tw = prof.then(Instant::now);
                let item = match assign_rx.recv() {
                    Ok(it) => it,
                    Err(_) => break,
                };
                if let Some(t) = tw {
                    t_wait += t.elapsed().as_nanos() as u64;
                }
                let slice = match item {
                    Ok(sl) => sl,
                    Err(e) => {
                        cancel_ref.store(true, Ordering::Relaxed);
                        let _ = assign_res_tx.send(Err(e));
                        return Ok(());
                    }
                };
                if cancel_ref.load(Ordering::Relaxed) {
                    break;
                }
                pending.insert(slice.slice_id, slice);
                while let Some(mut sl) = pending.remove(&next_slice_id) {
                    let ta = prof.then(Instant::now);
                    for sb in &mut sl.blocks[..sl.used_len] {
                        let ids = sb.ordered_ids.as_slice();
                        let len = ids.len();
                        let has_raws = !sb.ordered_raws.is_empty();
                        if has_raws {
                            sb.raw_remap.clear();
                            sb.raw_remap.reserve(sb.ordered_raws.len());
                        }
                        let mut raw_cursor = 0usize;
                        for i in 0..=len {
                            // `X15`: flush any inline Raw keys first encountered before `ids[i]`
                            // so `FirstSeen` order matches the streaming/slow path identically.
                            while has_raws
                                && raw_cursor < sb.ordered_raws.len()
                                && sb.ordered_raw_pos[raw_cursor] as usize == i
                            {
                                let (raw_k, elig) = sb.ordered_raws[raw_cursor];
                                raw_cursor += 1;
                                let nid = if let Some(&(nid, slot)) = raw_to_slot.get(&raw_k) {
                                    if slot < src_registry_entries {
                                        let val = local_old_state[slot];
                                        let cnt = (val >> 32) as u32;
                                        local_old_state[slot] = u64::from(nid)
                                            | (u64::from(cnt.saturating_add(elig)) << 32);
                                    } else {
                                        let c = &mut extra_raw_counts[slot - src_registry_entries];
                                        *c = c.saturating_add(elig);
                                    }
                                    nid
                                } else {
                                    let src_old_id = if let Some(m) = small_src_map_ref {
                                        m.get(&raw_k).copied()
                                    } else if let Some((mphf, reg_file)) = src_mphf_ref {
                                        match mphf.lookup_verified(reg_file, &raw_k) {
                                            Ok(v) => v,
                                            Err(e) => {
                                                cancel_ref.store(true, Ordering::Relaxed);
                                                let _ = assign_res_tx.send(Err(e));
                                                return Ok(());
                                            }
                                        }
                                    } else {
                                        None
                                    };
                                    if let Some(old_id) = src_old_id {
                                        let idx = (old_id - 1) as usize;
                                        let val = local_old_state[idx];
                                        let cur = val as u32;
                                        let nid = if cur != 0 {
                                            let cnt = (val >> 32) as u32;
                                            local_old_state[idx] = u64::from(cur)
                                                | (u64::from(cnt.saturating_add(elig)) << 32);
                                            cur
                                        } else {
                                            *next_new_id += 1;
                                            let nid = *next_new_id;
                                            old_to_new_ref[idx].store(nid, Ordering::Release);
                                            local_old_state[idx] =
                                                u64::from(nid) | (u64::from(elig) << 32);
                                            nid
                                        };
                                        raw_to_slot.insert(raw_k, (nid, idx));
                                        nid
                                    } else {
                                        *next_new_id += 1;
                                        let nid = *next_new_id;
                                        let eidx = extra_raw_keys.len();
                                        extra_raw_keys.push((raw_k, nid));
                                        extra_raw_counts.push(elig);
                                        raw_to_slot.insert(raw_k, (nid, src_registry_entries + eidx));
                                        nid
                                    }
                                };
                                sb.raw_remap.push((raw_k, nid));
                            }
                            if i == len {
                                break;
                            }
                            #[cfg(target_arch = "x86_64")]
                            if i + 16 < len {
                                let pf_oid = ids[i + 16].0;
                                if let Some(pf_idx) = pf_oid.checked_sub(1) {
                                    let pf_idx = pf_idx as usize;
                                    if pf_idx < src_registry_entries {
                                        // SAFETY: `pf_idx < local_old_state.len()` and prefetch is a pure cache hint.
                                        unsafe {
                                            std::arch::x86_64::_mm_prefetch(
                                                local_old_state.as_ptr().add(pf_idx) as *const i8,
                                                std::arch::x86_64::_MM_HINT_T0,
                                            );
                                        }
                                    }
                                }
                            }
                            let (old_id, elig) = ids[i];
                            let idx = match old_id.checked_sub(1) {
                                Some(v) if (v as usize) < src_registry_entries => v as usize,
                                _ => {
                                    let err = anyhow::anyhow!(
                                        "first-seen assigner: source pubkey ID {old_id} out of range {src_registry_entries}"
                                    );
                                    cancel_ref.store(true, Ordering::Relaxed);
                                    let _ = assign_res_tx.send(Err(err));
                                    return Ok(());
                                }
                            };
                            let entry = &mut local_old_state[idx];
                            let val = *entry;
                            let cur = val as u32;
                            if cur == 0 {
                                *next_new_id += 1;
                                let nid = *next_new_id;
                                old_to_new_ref[idx].store(nid, Ordering::Release);
                                *entry = u64::from(nid) | (u64::from(elig) << 32);
                            } else {
                                let cnt = (val >> 32) as u32;
                                *entry = u64::from(cur)
                                    | (u64::from(cnt.saturating_add(elig)) << 32);
                            }
                        }
                        if has_raws {
                            sb.raw_remap.sort_unstable_by_key(|&(k, _)| k);
                        }
                        // `G1`: assign canonical `(block, tx, ix)` vote hash refs serially in Stage 2.5!
                        let _ = vote_hash_builder
                            .process_block_votes(&sb.vote_ixs, &mut sb.vote_overrides);
                    }
                    if let Some(t) = ta {
                        t_assign += t.elapsed().as_nanos() as u64;
                    }
                    let tse = prof.then(Instant::now);
                    let sent = enc_tx.send(sl);
                    if let Some(t) = tse {
                        t_send += t.elapsed().as_nanos() as u64;
                    }
                    if sent.is_err() {
                        break;
                    }
                    next_slice_id += 1;
                }
            }
            // Linear scatter of packed `(nid, count)` into dense `final_new_counts` (~40ms for 24M keys),
            // and free `local_old_state` immediately before Stage 3/4 finish!
            final_new_counts.resize(*next_new_id as usize, 0);
            for &val in local_old_state.iter() {
                let nid = val as u32;
                if nid != 0 {
                    final_new_counts[(nid - 1) as usize] = (val >> 32) as u32;
                }
            }
            for (&(_, nid), &cnt) in extra_raw_keys.iter().zip(extra_raw_counts.iter()) {
                final_new_counts[(nid - 1) as usize] = cnt;
            }
            *local_old_state = Vec::new();
            *extra_raw_counts = Vec::new();
            if prof {
                fs_prof_ref.s25_wait_ns.fetch_add(t_wait, Ordering::Relaxed);
                fs_prof_ref.s25_assign_ns.fetch_add(t_assign, Ordering::Relaxed);
                fs_prof_ref.s25_send_ns.fetch_add(t_send, Ordering::Relaxed);
            }
            drop(enc_tx);
            Ok(())
        });

        // Stage 3: Parallel Zero-Copy V3 Encode + Zstd Compress using write-once AtomicSlice!
        let mut enc_handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let erx = Arc::clone(&enc_rx);
            let orx = Arc::clone(&out_pool_rx);
            let sptx = scan_pool_tx.clone();
            let rtx = res_tx.clone();
            enc_handles.push(s.spawn(move || {
                let worker_res: Result<()> = (|| {
                    let mut decomp = zstd::bulk::Decompressor::new()?;
                    let mut comp = DirectZstdCompressor::new(zstd_level)?;
                    let mut enc_scratch = V6EncodeScratch::default();
                    let mut dec_scratch = V3DecodeScratch::default();
                    let mut v6_dec_scratch = V6DecodeScratch::default();
                    let mut f0_verify_scratch = V6Frame0VerifyScratch::default();
                    let mut verify_f0 = ArchiveV3Frame0V6::default();
                    let mut verify_buf = Vec::with_capacity(2 << 20);
                    let mut verify_blob = empty_hot_block_blob();
                    let mut verify_ix_scratch = Vec::with_capacity(256);
                    let mut s3_timers = Stage3ThreadTimers::default();
                    let (mut t_wait, mut t_send) = (0u64, 0u64);

                    'stage3: loop {
                        if cancel_ref.load(Ordering::Relaxed) {
                            break 'stage3;
                        }
                        let tw = prof.then(Instant::now);
                        // Acquire output buffer BEFORE pulling scanned slice; poll cancel_ref via
                        // recv_timeout (`N14`) so Stage 3 never blocks on error cancellation!
                        let mut blocks = loop {
                            if cancel_ref.load(Ordering::Relaxed) {
                                break 'stage3;
                            }
                            let guard = orx
                                .lock()
                                .map_err(|_| anyhow::anyhow!("out_pool_rx lock poisoned"))?;
                            match guard.recv_timeout(Duration::from_millis(50)) {
                                Ok(b) => break b,
                                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                                Err(mpsc::RecvTimeoutError::Disconnected) => break 'stage3,
                            }
                        };
                        let scanned = loop {
                            if cancel_ref.load(Ordering::Relaxed) {
                                break 'stage3;
                            }
                            let guard = erx
                                .lock()
                                .map_err(|_| anyhow::anyhow!("enc_rx lock poisoned"))?;
                            match guard.recv_timeout(Duration::from_millis(50)) {
                                Ok(sl) => break sl,
                                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                                Err(mpsc::RecvTimeoutError::Disconnected) => break 'stage3,
                            }
                        };
                        if let Some(t) = tw {
                            t_wait += t.elapsed().as_nanos() as u64;
                        }
                        if cancel_ref.load(Ordering::Relaxed) {
                            break;
                        }
                        if blocks.len() < scanned.used_len {
                            blocks.resize_with(scanned.used_len, FastBlockOut::default);
                        }

                        for slot_idx in 0..scanned.used_len {
                            let sb = &scanned.blocks[slot_idx];
                            let src_row = &scanned.rows[slot_idx];
                            let remap = V3PubkeyRemap {
                                id_map: Some(V3PubkeyIdRemap::AtomicSlice(old_to_new_ref)),
                                raw_map: if sb.raw_remap.is_empty() {
                                    None
                                } else {
                                    Some(sb.raw_remap.as_slice())
                                },
                            };
                            let block_vote_ov = (!sb.vote_overrides.is_empty())
                                .then_some(sb.vote_overrides.as_slice());
                            encode_single_raw_block_into_out_slot(
                                &sb.raw_v2_buf,
                                src_row,
                                None,
                                total_rows,
                                is_src_v3,
                                false, // Stage 2 already normalized any 4-frame V3 source to V2 blob
                                false,
                                bh_shift,
                                effective_verify_stride,
                                gap_policy,
                                src_vote_rows,
                                block_vote_ov,
                                Some(direct_fallbacks_ref),
                                remap,
                                src_reg_keys,
                                None,
                                Some((&sb.ordered_ids, &sb.ordered_raws, &sb.prescan)),
                                &mut comp,
                                &mut decomp,
                                &mut enc_scratch,
                                &mut dec_scratch,
                                &mut v6_dec_scratch,
                                &mut f0_verify_scratch,
                                &mut verify_f0,
                                &mut verify_buf,
                                &mut verify_blob,
                                &mut verify_ix_scratch,
                                &mut blocks[slot_idx],
                                if prof { Some(&mut s3_timers) } else { None },
                            )?;
                        }
                        let tse = prof.then(Instant::now);
                        let slice_id = scanned.slice_id;
                        let used_len = scanned.used_len;
                        let _ = sptx.send(scanned);

                        let sent = rtx.send(Ok(SliceOut {
                            slice_id,
                            used_len,
                            blocks,
                        }));
                        if let Some(t) = tse {
                            t_send += t.elapsed().as_nanos() as u64;
                        }
                        if sent.is_err() {
                            break;
                        }
                    }
                    if prof {
                        fs_prof_ref.s3_wait_ns.fetch_add(t_wait, Ordering::Relaxed);
                        fs_prof_ref
                            .s3_v3_encode_ns
                            .fetch_add(s3_timers.v3_encode_ns, Ordering::Relaxed);
                        fs_prof_ref
                            .s3_zstd_f0_ns
                            .fetch_add(s3_timers.zstd_f0_ns, Ordering::Relaxed);
                        fs_prof_ref
                            .s3_zstd_f1a_ns
                            .fetch_add(s3_timers.zstd_f1a_ns, Ordering::Relaxed);
                        fs_prof_ref
                            .s3_zstd_f2_ns
                            .fetch_add(s3_timers.zstd_f2_ns, Ordering::Relaxed);
                        fs_prof_ref
                            .s3_zstd_f1b_ns
                            .fetch_add(s3_timers.zstd_f1b_ns, Ordering::Relaxed);
                        fs_prof_ref
                            .s3_zstd_f3_ns
                            .fetch_add(s3_timers.zstd_f3_ns, Ordering::Relaxed);
                        fs_prof_ref
                            .s3_zstd_c_ns
                            .fetch_add(s3_timers.zstd_c_ns, Ordering::Relaxed);
                        fs_prof_ref
                            .s3_verify_ns
                            .fetch_add(s3_timers.verify_ns, Ordering::Relaxed);
                        fs_prof_ref
                            .s3_ver_dec_ns
                            .fetch_add(s3_timers.ver_dec_ns, Ordering::Relaxed);
                        fs_prof_ref
                            .s3_ver_f0_ns
                            .fetch_add(s3_timers.ver_f0_ns, Ordering::Relaxed);
                        fs_prof_ref
                            .s3_ver_cmp_ns
                            .fetch_add(s3_timers.ver_cmp_ns, Ordering::Relaxed);
                        fs_prof_ref
                            .s3_ver_fast_ok
                            .fetch_add(s3_timers.ver_fast_ok, Ordering::Relaxed);
                        fs_prof_ref
                            .s3_ver_fb_borrow
                            .fetch_add(s3_timers.ver_fb_borrow, Ordering::Relaxed);
                        fs_prof_ref
                            .s3_ver_fb_flags
                            .fetch_add(s3_timers.ver_fb_flags, Ordering::Relaxed);
                        fs_prof_ref
                            .s3_ver_fb_msg
                            .fetch_add(s3_timers.ver_fb_msg, Ordering::Relaxed);
                        fs_prof_ref
                            .s3_ver_fb_meta
                            .fetch_add(s3_timers.ver_fb_meta, Ordering::Relaxed);
                        fs_prof_ref
                            .s3_owned_norm_blocks
                            .fetch_add(s3_timers.owned_norm_blocks, Ordering::Relaxed);
                        fs_prof_ref.s3_send_ns.fetch_add(t_send, Ordering::Relaxed);
                    }
                    Ok(())
                })();
                if let Err(err) = worker_res {
                    cancel_ref.store(true, Ordering::Relaxed);
                    let _ = rtx.send(Err(err));
                }
            }));
        }
        drop(scan_pool_tx);
        drop(res_tx);

        // Stage 4: Ordered Writer + Lockstep PoH
        let mut pending: BTreeMap<usize, SliceOut> = BTreeMap::new();
        let mut next_slice_id = 0usize;
        let mut next_block_idx = 0usize;
        let mut writer_err: Option<anyhow::Error> = None;
        let mut main_sigs_scratch = Vec::with_capacity(64 << 10);
        let mut vote_sigs_scratch = Vec::with_capacity(64 << 10);

        if let Some(rx) = res_rx_opt.take() {
            let (mut tw_wait, mut tw_sig, mut tw_blk, mut tw_f0, mut tw_poh, mut tw_misc) =
                (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
            'recv_loop: loop {
                let tw = prof.then(Instant::now);
                let item = match rx.recv() {
                    Ok(it) => it,
                    Err(_) => break 'recv_loop,
                };
                if let Some(t) = tw {
                    tw_wait += t.elapsed().as_nanos() as u64;
                }
                let slice = match item {
                    Ok(s) => s,
                    Err(e) => {
                        cancel_ref.store(true, Ordering::Relaxed);
                        writer_err = Some(e);
                        break 'recv_loop;
                    }
                };
                pending.insert(slice.slice_id, slice);
                while let Some(s_out) = pending.remove(&next_slice_id) {
                    for b in &s_out.blocks[..s_out.used_len] {
                        let res: Result<()> = (|| {
                            let total_sigs = b.total_sig_count();
                            let ts = prof.then(Instant::now);
                            let raw_sigs =
                                sig_prefetch.next_block_sigs(next_block_idx, total_sigs)?;
                            if let Some(t) = ts {
                                tw_sig += t.elapsed().as_nanos() as u64;
                            }
                            let tb = prof.then(Instant::now);
                            let (compressed_offset, actual_c_len) = out_blocks_writer
                                .write_block_v6(
                                    &b.compressed_blob,
                                    b.f0_len,
                                    b.f1a_len,
                                    b.f2_len,
                                    b.f1b_len,
                                    b.f3_len,
                                    b.c_zstd_len,
                                    raw_sigs,
                                    b.has_vote_lane,
                                    &b.main_sig_counts,
                                    &b.vote_sig_counts,
                                    &b.vote_bitmap,
                                    &mut main_sigs_scratch,
                                    &mut vote_sigs_scratch,
                                )?;
                            if let Some(t) = tb {
                                tw_blk += t.elapsed().as_nanos() as u64;
                            }
                            if let Some(ref mut f0w) = frame0_writer {
                                let tf0 = prof.then(Instant::now);
                                f0w.write_block(&b.compressed_blob[..b.f0_len as usize])?;
                                if let Some(t) = tf0 {
                                    tw_f0 += t.elapsed().as_nanos() as u64;
                                }
                            }
                            let src_row = &all_rows[next_block_idx];
                            let tp = prof.then(Instant::now);
                            poh_rewriter.process_block(
                                next_block_idx,
                                src_row,
                                b.tx_count,
                                total_sigs,
                                &b.sig_counts,
                            )?;
                            if let Some(t) = tp {
                                tw_poh += t.elapsed().as_nanos() as u64;
                            }
                            let tm = prof.then(Instant::now);
                            slot_records.push(SlotOffsetsBlockRecord {
                                block_id: b.block_id,
                                slot: b.slot,
                                parent_slot: b.parent_slot,
                                compressed_offset,
                                block_time: b.block_time,
                                block_height: b.block_height,
                                f0_len: b.f0_len,
                                f1a_len: b.f1a_len,
                                f2_len: b.f2_len,
                                f1b_len: b.f1b_len,
                                f3_len: b.f3_len,
                                c_len: actual_c_len,
                                main_sig_count: b.main_sig_count,
                                rewards_kind: b.rewards_kind,
                                has_vote_lane: b.has_vote_lane,
                                has_consensus_meta: b.has_consensus_meta,
                                has_incomplete_metadata: b.has_incomplete_metadata,
                            });
                            stats.total_transactions += b.tx_cnt;
                            stats.any_vote_refs |= b.has_vote_refs;
                            stats.total_rewards += b.reward_count;
                            stats.tx_source_bytes += b.msg_bytes_len;
                            stats.metadata_source_bytes += b.meta_bytes_len;
                            if b.verified {
                                stats.inline_verified_blocks += 1;
                            }
                            src_comp_bytes_done += u64::from(src_row.compressed_len);
                            next_block_idx += 1;
                            if let Some(t) = tm {
                                tw_misc += t.elapsed().as_nanos() as u64;
                            }
                            if total_rows >= 1000
                                && (next_block_idx % 25_000 == 0 || next_block_idx == total_rows)
                            {
                                let dt = pipe_start.elapsed().as_secs_f64().max(1e-6);
                                let blk_s = next_block_idx as f64 / dt;
                                let in_mib_s =
                                    (src_comp_bytes_done as f64 / (1024.0 * 1024.0)) / dt;
                                let pct = 100.0 * next_block_idx as f64 / total_rows as f64;
                                let v2_g = src_comp_bytes_done as f64 / (1024.0 * 1024.0 * 1024.0);
                                let v3_g = out_blocks_writer.total_bytes_written() as f64
                                    / (1024.0 * 1024.0 * 1024.0);
                                let eta = (total_rows - next_block_idx) as f64 / blk_s.max(1e-6);
                                eprintln!(
                                    "[canonical-v3 e{epoch} 1p-first-seen] {next_block_idx}/{total_rows} ({pct:.1}%) | in={v2_g:.2}G -> blocks+sigs={v3_g:.2}G | {blk_s:.0} blk/s | {in_mib_s:.1} MiB/s_in | ver={} | elapsed={dt:.1}s | ETA {eta:.0}s",
                                    stats.inline_verified_blocks
                                );
                            }
                            Ok(())
                        })();
                        if let Err(e) = res {
                            cancel_ref.store(true, Ordering::Relaxed);
                            writer_err = Some(e);
                            break 'recv_loop;
                        }
                    }
                    if let Some(ref ptx) = out_pool_tx_opt {
                        let _ = ptx.send(s_out.blocks);
                    }
                    next_slice_id += 1;
                }
            }
            if prof {
                fs_prof_ref.s4_wait_ns.fetch_add(tw_wait, Ordering::Relaxed);
                fs_prof_ref.s4_sig_ns.fetch_add(tw_sig, Ordering::Relaxed);
                fs_prof_ref
                    .s4_write_blocks_ns
                    .fetch_add(tw_blk, Ordering::Relaxed);
                fs_prof_ref
                    .s4_write_f0_ns
                    .fetch_add(tw_f0, Ordering::Relaxed);
                fs_prof_ref.s4_poh_ns.fetch_add(tw_poh, Ordering::Relaxed);
                fs_prof_ref.s4_misc_ns.fetch_add(tw_misc, Ordering::Relaxed);
            }
        }

        drop(out_pool_tx_opt);
        drop(pending);

        let reader_res = reader_handle
            .join()
            .map_err(|_| anyhow::anyhow!("first-seen reader thread panicked"))?;
        for h in decomp_handles {
            h.join()
                .map_err(|_| anyhow::anyhow!("first-seen decomp thread panicked"))?;
        }
        assign_handle
            .join()
            .map_err(|_| anyhow::anyhow!("first-seen assigner thread panicked"))??;
        for h in enc_handles {
            h.join()
                .map_err(|_| anyhow::anyhow!("first-seen encoder thread panicked"))?;
        }
        if let Some(err) = writer_err {
            return Err(err);
        }
        reader_res?;
        ensure!(
            next_block_idx == total_rows,
            "first-seen pipeline wrote {next_block_idx} blocks != expected {total_rows}"
        );
        Ok(())
    })?;

    sig_prefetch.finish()?;
    stats.emitted_blocks = out_blocks_writer.finish()?;
    stats.total_poh_entries = poh_rewriter.finish()?;
    let pipe_wall_s = pipe_start.elapsed().as_secs_f64();
    let mut snap = crate::profile::log_phase("pipeline_blocks_total", pipe_wall_s, prof_snap_start);
    if prof {
        let s = |a: &AtomicU64| a.load(Ordering::Relaxed) as f64 / 1e9;
        eprintln!(
            "[bz-profile] Stage2(n={decomp_threads}) sum_cpu: wait={:.2}s decomp={:.2}s norm={:.2}s scan={:.2}s send={:.2}s (avg/thr: wait={:.1}% busy={:.1}%)",
            s(&fs_prof.s2_wait_ns),
            s(&fs_prof.s2_decomp_ns),
            s(&fs_prof.s2_norm_ns),
            s(&fs_prof.s2_scan_ns),
            s(&fs_prof.s2_send_ns),
            100.0 * s(&fs_prof.s2_wait_ns) / (pipe_wall_s * decomp_threads as f64).max(1e-6),
            100.0 * (s(&fs_prof.s2_decomp_ns) + s(&fs_prof.s2_norm_ns) + s(&fs_prof.s2_scan_ns))
                / (pipe_wall_s * decomp_threads as f64).max(1e-6),
        );
        eprintln!(
            "[bz-profile] Stage2.5(n=1) cpu: wait={:.2}s assign={:.2}s send={:.2}s (busy={:.1}%)",
            s(&fs_prof.s25_wait_ns),
            s(&fs_prof.s25_assign_ns),
            s(&fs_prof.s25_send_ns),
            100.0 * s(&fs_prof.s25_assign_ns) / pipe_wall_s.max(1e-6),
        );
        let s3_busy = s(&fs_prof.s3_v3_encode_ns)
            + s(&fs_prof.s3_zstd_f0_ns)
            + s(&fs_prof.s3_zstd_f1a_ns)
            + s(&fs_prof.s3_zstd_f2_ns)
            + s(&fs_prof.s3_zstd_f1b_ns)
            + s(&fs_prof.s3_zstd_f3_ns)
            + s(&fs_prof.s3_zstd_c_ns)
            + s(&fs_prof.s3_verify_ns);
        eprintln!(
            "[bz-profile] Stage3(n={threads}) sum_cpu: wait={:.2}s v6_enc={:.2}s zstd_f0={:.2}s zstd_f1a={:.2}s zstd_f2={:.2}s zstd_f1b={:.2}s zstd_f3={:.2}s zstd_c={:.2}s ver={:.2}s send={:.2}s (avg/thr: wait={:.1}% busy={:.1}%)",
            s(&fs_prof.s3_wait_ns),
            s(&fs_prof.s3_v3_encode_ns),
            s(&fs_prof.s3_zstd_f0_ns),
            s(&fs_prof.s3_zstd_f1a_ns),
            s(&fs_prof.s3_zstd_f2_ns),
            s(&fs_prof.s3_zstd_f1b_ns),
            s(&fs_prof.s3_zstd_f3_ns),
            s(&fs_prof.s3_zstd_c_ns),
            s(&fs_prof.s3_verify_ns),
            s(&fs_prof.s3_send_ns),
            100.0 * s(&fs_prof.s3_wait_ns) / (pipe_wall_s * threads as f64).max(1e-6),
            100.0 * s3_busy / (pipe_wall_s * threads as f64).max(1e-6),
        );
        eprintln!(
            "[bz-profile] Stage3 ver_detail: dec={:.2}s f0_chk={:.2}s cmp_fb={:.2}s | fast_ok={} fb_borrow={} fb_flags={} fb_msg={} fb_meta={} owned_norm={}",
            s(&fs_prof.s3_ver_dec_ns),
            s(&fs_prof.s3_ver_f0_ns),
            s(&fs_prof.s3_ver_cmp_ns),
            fs_prof.s3_ver_fast_ok.load(Ordering::Relaxed),
            fs_prof.s3_ver_fb_borrow.load(Ordering::Relaxed),
            fs_prof.s3_ver_fb_flags.load(Ordering::Relaxed),
            fs_prof.s3_ver_fb_msg.load(Ordering::Relaxed),
            fs_prof.s3_ver_fb_meta.load(Ordering::Relaxed),
            fs_prof.s3_owned_norm_blocks.load(Ordering::Relaxed),
        );
        eprintln!(
            "[bz-profile] Stage4(n=1) cpu: wait={:.2}s sig={:.2}s write_blk={:.2}s write_f0={:.2}s poh={:.2}s misc={:.2}s (busy={:.1}%)",
            s(&fs_prof.s4_wait_ns),
            s(&fs_prof.s4_sig_ns),
            s(&fs_prof.s4_write_blocks_ns),
            s(&fs_prof.s4_write_f0_ns),
            s(&fs_prof.s4_poh_ns),
            s(&fs_prof.s4_misc_ns),
            100.0
                * (s(&fs_prof.s4_sig_ns)
                    + s(&fs_prof.s4_write_blocks_ns)
                    + s(&fs_prof.s4_write_f0_ns)
                    + s(&fs_prof.s4_poh_ns)
                    + s(&fs_prof.s4_misc_ns))
                / pipe_wall_s.max(1e-6),
        );
    }

    // Low-RAM registry finalization: drop each large structure BEFORE allocating the next!
    let (local_old_state, _next_new_id, extra_raw_keys, extra_raw_counts, raw_to_slot, new_counts) =
        assign_state;
    drop(local_old_state);
    drop(extra_raw_counts);
    drop(raw_to_slot);
    drop(small_src_map);
    drop(src_mphf_opt);

    let total_new = new_counts.len();
    let new_reg_path = work_stage.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE);
    let counts_path = work_stage.join(ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE);

    // Overlap `registry_counts.bin` + `shredding.wincode` (BZSHR001) on a background thread
    // alongside the 16-bucket `registry.bin` scatter, joining before MPHF so MPHF gets all
    // `threads` cores uncontested with zero extra peak RSS.
    let t_reg = Instant::now();
    std::thread::scope(|s| -> Result<()> {
        let sidecar_handle = s.spawn(
            move || -> Result<(f64, f64, (u64, String), Option<(u64, String)>)> {
                let t_cnt = Instant::now();
                let counts_hash = {
                    let mut cf =
                        DontNeedWriter::new(File::create(&counts_path)?, SIDECAR_BUF_CAPACITY, 0);
                    let mut cnt_hasher = Sha256::new();
                    let mut cnt_bytes = 0u64;
                    let mut vbuf = Vec::with_capacity(64 << 10);
                    for &c in &new_counts {
                        if c < 0x80 {
                            vbuf.push(c as u8);
                        } else {
                            let mut v = c;
                            while v >= 0x80 {
                                vbuf.push(((v as u8) & 0x7f) | 0x80);
                                v >>= 7;
                            }
                            vbuf.push(v as u8);
                        }
                        if vbuf.len() >= (64 << 10) - 8 {
                            cnt_hasher.update(&vbuf);
                            cnt_bytes += vbuf.len() as u64;
                            cf.write_all(&vbuf)?;
                            vbuf.clear();
                        }
                    }
                    if !vbuf.is_empty() {
                        cnt_hasher.update(&vbuf);
                        cnt_bytes += vbuf.len() as u64;
                        cf.write_all(&vbuf)?;
                    }
                    let _ = cf.finish_and_evict()?;
                    (cnt_bytes, hex::encode(cnt_hasher.finalize()))
                };
                drop(new_counts);
                let cnt_s = t_cnt.elapsed().as_secs_f64();

                let (shred_s, shred_hash) = if let Some((src_shred, dst_shred)) = shred_paths {
                    let t_sh = Instant::now();
                    let h = rewrite_shredding_v3(src_shred, dst_shred, epoch, all_rows)?;
                    (t_sh.elapsed().as_secs_f64(), Some(h))
                } else {
                    (0.0, None)
                };
                Ok((cnt_s, shred_s, counts_hash, shred_hash))
            },
        );

        let reg_res = write_permuted_registry_low_memory(
            src_reg_path,
            old_id_to_new_id,
            extra_raw_keys,
            total_new,
            &new_reg_path,
            work_stage,
        );
        let sidecar_res = sidecar_handle
            .join()
            .map_err(|_| anyhow::anyhow!("first-seen sidecar writer thread panicked"))?;
        reg_res?;
        let (cnt_s, shred_s, counts_hash, shred_hash) = sidecar_res?;
        stats.reg_counts_hash = Some(counts_hash);
        stats.shredding_hash = shred_hash;
        if prof {
            eprintln!(
                "[bz-profile] overlapped_sidecars: reg_counts_write={cnt_s:.2}s | shredding_v3={shred_s:.2}s"
            );
        }
        Ok(())
    })?;
    snap = crate::profile::log_phase(
        "reg_scatter_and_overlapped_sidecars",
        t_reg.elapsed().as_secs_f64(),
        snap,
    );
    if total_rows >= 1000 {
        eprintln!(
            "[canonical-v3 e{epoch} 1p-first-seen] registry.bin ({total_new} keys) + counts + shredding written in {:.1}s; building mmap MPHF...",
            t_reg.elapsed().as_secs_f64()
        );
    }

    let t_mphf = Instant::now();
    let new_mphf = KeyIndex::build_from_registry_file_low_memory_v3_with_threads(
        &new_reg_path,
        Some(threads),
    )?;
    let t_mphf_w = Instant::now();
    new_mphf.write_v3(&work_stage.join(ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE))?;
    drop(new_mphf);
    let _ = crate::profile::log_phase(
        "mphf_build_verify_write",
        t_mphf.elapsed().as_secs_f64(),
        snap,
    );
    if prof {
        eprintln!(
            "[bz-profile] mphf_write={:.2}s",
            t_mphf_w.elapsed().as_secs_f64()
        );
    }
    if total_rows >= 1000 {
        eprintln!(
            "[canonical-v3 e{epoch} 1p-first-seen] registry.mphf built & verified in {:.1}s (total {:.1}s)",
            t_mphf.elapsed().as_secs_f64(),
            pipe_start.elapsed().as_secs_f64()
        );
    }

    Ok((total_new, stats))
}

struct V3PubkeyRemapVisitor<'a> {
    remap: V3PubkeyRemap<'a>,
}

impl ArchiveV2WireRewriteVisitor for V3PubkeyRemapVisitor<'_> {
    type Checkpoint = ();

    fn checkpoint(&mut self) -> Self::Checkpoint {}

    fn rewrite_pubkey(
        &mut self,
        pubkey: CompactPubkey,
        _class: ArchiveV2WireReferenceClass,
    ) -> Result<CompactPubkey> {
        self.remap.remap(pubkey).map_err(anyhow::Error::msg)
    }

    fn rollback(&mut self, _checkpoint: Self::Checkpoint) {}
}

fn remap_hot_block_with_v3_remap(
    blob: &mut ArchiveV2HotBlockBlob,
    remap: V3PubkeyRemap<'_>,
) -> Result<()> {
    if let Some(ref mut rewards) = blob.header.rewards {
        for r in &mut rewards.decoded {
            r.pubkey = remap.remap(r.pubkey).map_err(anyhow::Error::msg)?;
        }
    }
    let mut new_rows = Vec::with_capacity(blob.tx_rows.len());
    let mut new_msg_bytes = Vec::with_capacity(blob.message_bytes.len());
    let mut new_meta_bytes = Vec::with_capacity(blob.metadata_bytes.len());
    let mut tmp_msg = Vec::with_capacity(1024);
    let mut tmp_meta = Vec::with_capacity(2048);
    let mut visitor = V3PubkeyRemapVisitor { remap };

    for tx in &blob.tx_rows {
        let msg_slice = region_slice(
            &blob.message_bytes,
            tx.message_offset,
            tx.message_len,
            "remap msg",
        )?;
        tmp_msg.clear();
        rewrite_archive_v2_hot_message_wire(
            msg_slice,
            &mut tmp_msg,
            &mut visitor,
            ArchiveV2WireRewriteLimits::default(),
        )
        .map_err(|e| anyhow::anyhow!("remap msg tx {}: {e:?}", tx.tx_index))?;

        let meta_offset = u32::try_from(new_meta_bytes.len())?;
        let meta_len = if (tx.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0 {
            let meta_slice = region_slice(
                &blob.metadata_bytes,
                tx.metadata_offset,
                tx.metadata_len,
                "remap meta",
            )?;
            tmp_meta.clear();
            rewrite_archive_v2_current_metadata_wire(
                meta_slice,
                &mut tmp_meta,
                &mut visitor,
                ArchiveV2WireRewriteLimits::default(),
            )
            .map_err(|e| anyhow::anyhow!("remap meta tx {}: {e:?}", tx.tx_index))?;
            new_meta_bytes.extend_from_slice(&tmp_meta);
            u32::try_from(tmp_meta.len())?
        } else {
            0
        };

        let msg_offset = u32::try_from(new_msg_bytes.len())?;
        new_msg_bytes.extend_from_slice(&tmp_msg);
        new_rows.push(ArchiveV2HotTxRow {
            tx_index: tx.tx_index,
            flags: tx.flags,
            message_offset: msg_offset,
            message_len: u32::try_from(tmp_msg.len())?,
            metadata_offset: meta_offset,
            metadata_len: meta_len,
            signature_count: tx.signature_count,
            reserved: [0; 3],
        });
    }
    blob.tx_rows = new_rows;
    blob.message_bytes = new_msg_bytes;
    blob.metadata_bytes = new_meta_bytes;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_v6_compressed_with_remap(
    raw_v2_buf: &[u8],
    compressed_blob: &[u8],
    cmeta: CompressedV6BlockMeta,
    ctx: V6BlockContext,
    block_id: u32,
    slot: u64,
    bh_shift: i32,
    remap: V3PubkeyRemap<'_>,
    src_reg_keys: &[[u8; 32]],
    decode_keys: V3KeySource<'_>,
    enc_scratch: &V6EncodeScratch,
    decomp: &mut zstd::bulk::Decompressor<'_>,
    dec_scratch: &mut V6DecodeScratch,
    f0_verify_scratch: &mut V6Frame0VerifyScratch,
    verify_f0: &mut ArchiveV3Frame0V6,
    verify_buf: &mut Vec<u8>,
    verify_blob: &mut ArchiveV2HotBlockBlob,
    ix_scratch: &mut Vec<u8>,
    mut timers: Option<&mut Stage3ThreadTimers>,
) -> Result<()> {
    let t0 = timers.as_ref().map(|_| Instant::now());
    decompress_and_decode_v6_for_verify(
        compressed_blob,
        cmeta,
        ctx,
        decode_keys,
        enc_scratch,
        decomp,
        dec_scratch,
        verify_f0,
        verify_buf,
        verify_blob,
    )?;
    let dec_blob = &*verify_blob;
    let t1 = timers.as_ref().map(|_| Instant::now());
    if let (Some(tm), Some(s), Some(e)) = (timers.as_deref_mut(), t0, t1) {
        tm.ver_dec_ns += e.duration_since(s).as_nanos() as u64;
    }
    verify_v6_frame0_filters_against_block_with_scratch(
        verify_f0,
        dec_blob,
        decode_keys,
        f0_verify_scratch,
    )
    .map_err(|e| anyhow::anyhow!("inline verify Frame 0 v6 filters slot {slot}: {e}"))?;
    let t2 = timers.as_ref().map(|_| Instant::now());
    if let (Some(tm), Some(s), Some(e)) = (timers.as_deref_mut(), t1, t2) {
        tm.ver_f0_ns += e.duration_since(s).as_nanos() as u64;
    }

    let compact_ix_pks = enc_scratch.builtin_program_pks();
    match deserialize_archive_v2_hot_block_blob_borrowed_current(raw_v2_buf) {
        Ok(borrowed) => {
            if verify_borrowed_v2_vs_decoded_v3_with_remap(
                &borrowed,
                dec_blob,
                bh_shift,
                block_id,
                remap,
                compact_ix_pks,
                ix_scratch,
                timers.as_deref_mut(),
            )? {
                if let (Some(tm), Some(s)) = (timers.as_deref_mut(), t2) {
                    tm.ver_cmp_ns += s.elapsed().as_nanos() as u64;
                    tm.ver_fast_ok += 1;
                }
                return Ok(());
            }
        }
        Err(_) => {
            if let Some(tm) = timers.as_deref_mut() {
                tm.ver_fb_borrow += 1;
            }
        }
    }

    // Rare fallback (non-minimal source LEB128, V1 message, or uncanonicalized vote flag):
    // verify against full owned normalized + remapped V2 blob so zero discrepancies can ever pass.
    let mut expected = deserialize_archive_v2_hot_block_blob(raw_v2_buf)?;
    expected.header.blockhash_id = block_id + 1;
    expected.header.previous_blockhash_id = block_id;
    normalize_block_in_place(
        &mut expected,
        bh_shift,
        slot,
        Some(src_reg_keys),
        EpochGapPolicy::default(),
        &[],
        None,
    )?;
    remap_hot_block_with_v3_remap(&mut expected, remap)?;
    let res = assert_hot_blobs_equal(&expected, dec_blob);
    if let (Some(tm), Some(s)) = (timers.as_deref_mut(), t2) {
        tm.ver_cmp_ns += s.elapsed().as_nanos() as u64;
    }
    res
}

/// Zero-alloc fast byte-for-byte verifier comparing a borrowed V2 source block (remapped on the
/// fly via `remap` + `bh_shift`) against a round-trip decoded V3 block.
/// Returns `Ok(true)` when proven byte-identical, `Ok(false)` to request owned normalized fallback.
fn verify_borrowed_v2_vs_decoded_v3_with_remap(
    src: &BorrowedArchiveV2HotBlockBlob<'_>,
    dec: &ArchiveV2HotBlockBlob,
    bh_shift: i32,
    block_id: u32,
    remap: V3PubkeyRemap<'_>,
    compact_ix_pks: V3CompactIxProgramKeys,
    ix_scratch: &mut Vec<u8>,
    mut timers: Option<&mut Stage3ThreadTimers>,
) -> Result<bool> {
    ensure!(src.header.slot == dec.header.slot, "slot mismatch");
    ensure!(
        src.header.parent_slot == dec.header.parent_slot,
        "parent_slot mismatch"
    );
    ensure!(
        dec.header.blockhash_id == block_id + 1,
        "blockhash_id mismatch"
    );
    ensure!(
        dec.header.previous_blockhash_id == block_id,
        "previous_blockhash_id mismatch"
    );
    ensure!(
        src.header.block_time == dec.header.block_time,
        "block_time mismatch"
    );
    ensure!(
        src.header.block_height == dec.header.block_height,
        "block_height mismatch"
    );
    match (&src.header.rewards, &dec.header.rewards) {
        (None, None) => {}
        (Some(sr), Some(dr)) => {
            ensure!(
                sr.num_partitions == dr.num_partitions && sr.decoded.len() == dr.decoded.len(),
                "slot {} rewards mismatch",
                src.header.slot
            );
            for (a, b) in sr.decoded.iter().zip(dr.decoded.iter()) {
                let exp_pk = remap.remap(a.pubkey).map_err(anyhow::Error::msg)?;
                ensure!(
                    exp_pk == b.pubkey
                        && a.lamports == b.lamports
                        && a.post_balance == b.post_balance
                        && a.reward_type == b.reward_type
                        && a.commission == b.commission
                        && a.commission_bps == b.commission_bps,
                    "slot {} reward entry mismatch",
                    src.header.slot
                );
            }
        }
        _ => bail!("slot {} rewards presence mismatch", src.header.slot),
    }
    ensure!(
        src.tx_count == dec.tx_count,
        "slot {} tx_count mismatch",
        src.header.slot
    );
    ensure!(
        src.tx_rows().len() == dec.tx_rows.len(),
        "slot {} tx_rows len mismatch",
        src.header.slot
    );
    ensure!(
        src.consensus_block_id == dec.consensus_block_id,
        "slot {} consensus_block_id mismatch",
        src.header.slot
    );
    ensure!(
        src.block_markers.len() == dec.block_markers.len()
            && src
                .block_markers
                .iter()
                .zip(dec.block_markers.iter())
                .all(|(a, b)| a == b.as_slice()),
        "slot {} block_markers mismatch",
        src.header.slot
    );

    ix_scratch.clear();
    for (sr, dr) in src.tx_rows().zip(dec.tx_rows.iter()) {
        if sr.tx_index != dr.tx_index
            || (sr.flags & !ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX)
                != (dr.flags & !ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX)
            || sr.signature_count != dr.signature_count
            || dr.reserved != [0; 3]
            || (sr.flags
                & (ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK | ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK))
                != 0
        {
            if let Some(tm) = timers.as_deref_mut() {
                tm.ver_fb_flags += 1;
            }
            return Ok(false);
        }
        let smsg = region_slice(
            src.message_bytes,
            sr.message_offset,
            sr.message_len,
            "src msg",
        )?;
        let dmsg = region_slice(
            &dec.message_bytes,
            dr.message_offset,
            dr.message_len,
            "dec msg",
        )?;
        let Some(has_compact_vote) = wire_message_equal_with_remap_and_bh_shift_ex(
            smsg,
            dmsg,
            bh_shift,
            remap,
            Some(compact_ix_pks),
            ix_scratch,
        ) else {
            if let Some(tm) = timers.as_deref_mut() {
                tm.ver_fb_msg += 1;
            }
            return Ok(false);
        };
        let expected_flags = if has_compact_vote {
            sr.flags | ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX
        } else {
            sr.flags & !ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX
        };
        if expected_flags != dr.flags {
            if let Some(tm) = timers.as_deref_mut() {
                tm.ver_fb_flags += 1;
            }
            return Ok(false);
        }
        if (sr.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0 {
            let smeta = region_slice(
                src.metadata_bytes,
                sr.metadata_offset,
                sr.metadata_len,
                "src meta",
            )?;
            let dmeta = region_slice(
                &dec.metadata_bytes,
                dr.metadata_offset,
                dr.metadata_len,
                "dec meta",
            )?;
            if !wire_metadata_equal_with_remap(smeta, dmeta, remap) {
                if let Some(tm) = timers.as_deref_mut() {
                    tm.ver_fb_meta += 1;
                }
                return Ok(false);
            }
        } else if dr.metadata_len != 0 {
            if let Some(tm) = timers.as_deref_mut() {
                tm.ver_fb_meta += 1;
            }
            return Ok(false);
        }
    }
    Ok(true)
}

struct DontNeedWriter {
    inner: BufWriter<File>,
    written: u64,
    last_evict: u64,
    protect_prefix_bytes: u64,
}

impl DontNeedWriter {
    fn new(file: File, buf_cap: usize, protect_prefix_bytes: u64) -> Self {
        Self {
            inner: BufWriter::with_capacity(buf_cap, file),
            written: 0,
            last_evict: protect_prefix_bytes,
            protect_prefix_bytes,
        }
    }

    fn maybe_evict(&mut self) -> std::io::Result<()> {
        if self.written >= self.protect_prefix_bytes
            && self.written.saturating_sub(self.last_evict) >= DONTNEED_FLUSH_BYTES
        {
            self.inner.flush()?;
            advise_file_dontneed_range(
                self.inner.get_ref(),
                self.last_evict,
                self.written - self.last_evict,
            );
            self.last_evict = self.written;
        }
        Ok(())
    }

    fn finish_and_evict(mut self) -> Result<u64> {
        self.inner.flush()?;
        let file = self.inner.into_inner()?;
        let len = file.metadata()?.len();
        if len > 0 {
            advise_file_dontneed_range(&file, 0, len);
        }
        Ok(len)
    }
}

impl Write for DontNeedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written = self.written.saturating_add(n as u64);
        self.maybe_evict()?;
        Ok(n)
    }

    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        self.inner.write_all(buf)?;
        self.written = self.written.saturating_add(buf.len() as u64);
        self.maybe_evict()?;
        Ok(())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl Seek for DontNeedWriter {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

fn copy_file_streaming_fadvise(src: &Path, dst: &Path) -> Result<()> {
    let mut src_f = File::open(src).with_context(|| format!("open {}", src.display()))?;
    advise_file_sequential(&src_f);
    let mut dst_w = DontNeedWriter::new(
        File::create(dst).with_context(|| format!("create {}", dst.display()))?,
        COPY_STREAM_BUF_BYTES,
        0,
    );
    let mut buf = vec![0u8; COPY_STREAM_BUF_BYTES];
    let mut read_pos = 0u64;
    let mut src_last_evict = 0u64;
    loop {
        let n = src_f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        dst_w.write_all(&buf[..n])?;
        read_pos += n as u64;
        if read_pos.saturating_sub(src_last_evict) >= DONTNEED_FLUSH_BYTES {
            advise_file_dontneed_range(&src_f, src_last_evict, read_pos - src_last_evict);
            src_last_evict = read_pos;
        }
    }
    if read_pos > src_last_evict {
        advise_file_dontneed_range(&src_f, src_last_evict, read_pos - src_last_evict);
    }
    dst_w.finish_and_evict()?;
    Ok(())
}

fn hard_link_or_copy(src: &Path, dst: &Path, allow_hardlink: bool) -> Result<()> {
    if allow_hardlink && std::fs::hard_link(src, dst).is_ok() {
        return Ok(());
    }
    copy_file_streaming_fadvise(src, dst)
        .with_context(|| format!("copy {} -> {}", src.display(), dst.display()))
}

fn move_or_copy_file(src: &Path, dst: &Path) -> Result<()> {
    if std::fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    copy_file_streaming_fadvise(src, dst)
        .with_context(|| format!("promote {} -> {}", src.display(), dst.display()))?;
    std::fs::remove_file(src).with_context(|| format!("cleanup staged {}", src.display()))?;
    Ok(())
}

#[inline(always)]
fn read_u32_varint_fast(r: &mut impl BufRead) -> Result<Option<(u32, usize)>> {
    let buf = r.fill_buf()?;
    if buf.is_empty() {
        return Ok(None);
    }
    let b0 = buf[0];
    if b0 < 0x80 {
        r.consume(1);
        return Ok(Some((u32::from(b0), 1)));
    }
    // Multi-byte canonical LEB128 u32 fallback via single-byte reads (matches `read_u32_varint` strictly).
    let mut val = u32::from(b0 & 0x7f);
    r.consume(1);
    let mut shift = 7u32;
    let mut bytes_read = 1usize;
    loop {
        let mut next = [0u8; 1];
        r.read_exact(&mut next)?;
        bytes_read += 1;
        let b = next[0];
        if shift == 28 && b > 0x0f {
            bail!("u32 varint overflow");
        }
        val |= u32::from(b & 0x7f) << shift;
        if b < 0x80 {
            if b == 0 {
                bail!("non-minimal u32 varint");
            }
            return Ok(Some((val, bytes_read)));
        }
        shift += 7;
    }
}

pub(crate) fn validate_registry_counts_len_streaming(
    counts_path: &Path,
    expected_entries: u64,
) -> Result<bool> {
    let counts_file = File::open(counts_path)?;
    advise_file_sequential(&counts_file);
    let mut cr = BufReader::with_capacity(SIDECAR_BUF_CAPACITY, counts_file);
    let mut read_bytes = 0u64;
    let mut last_evict = 0u64;
    for _ in 0..expected_entries {
        match read_u32_varint_fast(&mut cr) {
            Ok(Some((_, n))) => {
                read_bytes += n as u64;
                if read_bytes.saturating_sub(last_evict) >= DONTNEED_FLUSH_BYTES {
                    advise_file_dontneed_range(cr.get_ref(), last_evict, read_bytes - last_evict);
                    last_evict = read_bytes;
                }
            }
            Ok(None) | Err(_) => {
                if read_bytes > last_evict {
                    advise_file_dontneed_range(cr.get_ref(), last_evict, read_bytes - last_evict);
                }
                return Ok(false);
            }
        }
    }
    let at_eof = matches!(read_u32_varint(&mut cr), Ok(None));
    if read_bytes > last_evict {
        advise_file_dontneed_range(cr.get_ref(), last_evict, read_bytes - last_evict);
    }
    Ok(at_eof)
}

pub(crate) fn check_usage_sorted_streaming(reg_path: &Path, counts_path: &Path) -> Result<bool> {
    let reg_file = File::open(reg_path)?;
    let counts_file = File::open(counts_path)?;
    advise_file_sequential(&reg_file);
    advise_file_sequential(&counts_file);
    let reg_len = reg_file.metadata()?.len();
    if reg_len % 32 != 0 {
        return Ok(false);
    }
    let total = (reg_len / 32) as usize;
    let mut rr = BufReader::with_capacity(SIDECAR_BUF_CAPACITY, reg_file);
    let mut cr = BufReader::with_capacity(SIDECAR_BUF_CAPACITY, counts_file);
    let mut prev: Option<([u8; 32], u32)> = None;
    let mut kbuf = [0u8; 32];
    let mut reg_pos = 0u64;
    let mut reg_last_evict = 0u64;
    let mut cnt_pos = 0u64;
    let mut cnt_last_evict = 0u64;
    let mut sorted = true;
    for _ in 0..total {
        rr.read_exact(&mut kbuf)?;
        reg_pos += 32;
        let cnt = match read_u32_varint_fast(&mut cr) {
            Ok(Some((c, n))) => {
                cnt_pos += n as u64;
                c
            }
            Ok(None) | Err(_) => {
                sorted = false;
                break;
            }
        };
        if let Some((pk, pc)) = prev {
            // Strictly ordered by (count DESC, key ASC) — equal keys are also rejected.
            if pc < cnt || (pc == cnt && pk >= kbuf) {
                sorted = false;
                break;
            }
        }
        prev = Some((kbuf, cnt));
        if reg_pos.saturating_sub(reg_last_evict) >= DONTNEED_FLUSH_BYTES {
            advise_file_dontneed_range(rr.get_ref(), reg_last_evict, reg_pos - reg_last_evict);
            reg_last_evict = reg_pos;
        }
        if cnt_pos.saturating_sub(cnt_last_evict) >= DONTNEED_FLUSH_BYTES {
            advise_file_dontneed_range(cr.get_ref(), cnt_last_evict, cnt_pos - cnt_last_evict);
            cnt_last_evict = cnt_pos;
        }
    }
    if sorted && !matches!(read_u32_varint(&mut cr), Ok(None)) {
        sorted = false;
    }
    if reg_pos > reg_last_evict {
        advise_file_dontneed_range(rr.get_ref(), reg_last_evict, reg_pos - reg_last_evict);
    }
    if cnt_pos > cnt_last_evict {
        advise_file_dontneed_range(cr.get_ref(), cnt_last_evict, cnt_pos - cnt_last_evict);
    }
    Ok(sorted)
}

fn normalize_block_in_place(
    blob: &mut ArchiveV2HotBlockBlob,
    bh_shift: i32,
    slot: u64,
    src_reg_keys: Option<&[[u8; 32]]>,
    gap_policy: EpochGapPolicy,
    src_vote_rows: &[(Option<[u8; 32]>, Option<[u8; 32]>)],
    vote_overrides: Option<&[CanonicalVoteOverride]>,
) -> Result<()> {
    let (empty_logs_as_absent, empty_inner_as_absent) = gap_policy
        .block_empty_as_absent(blob)
        .map_err(anyhow::Error::msg)?;
    let mut ov_idx = 0usize;
    let mut new_rows = Vec::with_capacity(blob.tx_rows.len());
    let mut new_msg = Vec::with_capacity(blob.message_bytes.len());
    let mut new_meta = Vec::with_capacity(blob.metadata_bytes.len());
    for tx in &blob.tx_rows {
        ensure!(
            tx.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK == 0,
            "slot {slot} tx {} uses TX_RAW_FALLBACK which is forbidden in Canonical V3",
            tx.tx_index
        );
        ensure!(
            tx.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK == 0,
            "slot {slot} tx {} uses METADATA_RAW_FALLBACK which is forbidden in Canonical V3",
            tx.tx_index
        );
        let msg_slice = region_slice(
            &blob.message_bytes,
            tx.message_offset,
            tx.message_len,
            "message",
        )?;
        let meta_slice = region_slice(
            &blob.metadata_bytes,
            tx.metadata_offset,
            tx.metadata_len,
            "metadata",
        )?;
        let mut msg = decode_compact_v2_message(CompactV2MessageSchema::Current, msg_slice)?;
        shift_recent_blockhash(&mut msg, bh_shift);
        let need_n2_check = src_reg_keys.is_some() || vote_overrides.is_some();
        let src_msg_for_verify = need_n2_check.then(|| msg.clone());
        if let Some(reg) = src_reg_keys {
            let _ = compact_hot_message_raw_instructions_in_place(&mut msg, |pk| {
                resolve_src_pubkey(reg, &pk).map_err(|e| e.to_string())
            })
            .map_err(anyhow::Error::msg)?;
        }
        // `G1`: apply canonical `(block, tx, ix)` vote hash refs for this block when overrides exist.
        let mut tx_ov_start = ov_idx;
        if let Some(ovs) = vote_overrides {
            tx_ov_start = ov_idx;
            let ixs = match &mut msg {
                ArchiveV2HotMessagePayload::Legacy(m) => &mut m.instructions[..],
                ArchiveV2HotMessagePayload::V0(m) => &mut m.instructions[..],
                ArchiveV2HotMessagePayload::V1(m) => &mut m.instructions[..],
            };
            for ix in ixs.iter_mut() {
                match &mut ix.data {
                    ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(u) => {
                        let ov = ovs.get(ov_idx).with_context(|| {
                            format!(
                                "G1 vote override underflow at slot {slot} tx {}",
                                tx.tx_index
                            )
                        })?;
                        ov_idx += 1;
                        u.hash = ov.bank_ref;
                    }
                    ArchiveV2HotInstructionData::VoteCompactUpdateVoteStateSwitch {
                        update,
                        switch_proof_hash,
                    } => {
                        let ov = ovs.get(ov_idx).with_context(|| {
                            format!(
                                "G1 vote override underflow at slot {slot} tx {}",
                                tx.tx_index
                            )
                        })?;
                        ov_idx += 1;
                        update.hash = ov.bank_ref;
                        let sw = resolve_aux_vote_hash(*switch_proof_hash)?;
                        *switch_proof_hash = CanonicalVoteHashBuilder::ref_aux_hash(sw);
                    }
                    ArchiveV2HotInstructionData::VoteTowerSync(t) => {
                        let ov = ovs.get(ov_idx).with_context(|| {
                            format!(
                                "G1 vote override underflow at slot {slot} tx {}",
                                tx.tx_index
                            )
                        })?;
                        ov_idx += 1;
                        t.update.hash = ov.bank_ref;
                        t.block_id_hash = ov.block_id_ref.context("G1 missing block_id_ref")?;
                    }
                    ArchiveV2HotInstructionData::VoteTowerSyncSwitch {
                        tower,
                        switch_proof_hash,
                    } => {
                        let ov = ovs.get(ov_idx).with_context(|| {
                            format!(
                                "G1 vote override underflow at slot {slot} tx {}",
                                tx.tx_index
                            )
                        })?;
                        ov_idx += 1;
                        tower.update.hash = ov.bank_ref;
                        tower.block_id_hash = ov.block_id_ref.context("G1 missing block_id_ref")?;
                        let sw = resolve_aux_vote_hash(*switch_proof_hash)?;
                        *switch_proof_hash = CanonicalVoteHashBuilder::ref_aux_hash(sw);
                    }
                    _ => {}
                }
            }
        }
        // `N2` + `G1` point 5: render every instruction back through the production renderer and
        // prove byte-for-byte equality against source bytes!
        if let Some(ref src_msg) = src_msg_for_verify {
            let src_ixs = msg_instructions(src_msg);
            let dst_ixs = msg_instructions(&msg);
            ensure!(src_ixs.len() == dst_ixs.len());
            let mut s_buf = Vec::new();
            let mut d_buf = Vec::new();
            let mut tx_ov_pos = tx_ov_start;
            for (ii, (six, dix)) in src_ixs.iter().zip(dst_ixs.iter()).enumerate() {
                let is_vote_dst = matches!(
                    dix.data,
                    ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(_)
                        | ArchiveV2HotInstructionData::VoteCompactUpdateVoteStateSwitch { .. }
                        | ArchiveV2HotInstructionData::VoteTowerSync(_)
                        | ArchiveV2HotInstructionData::VoteTowerSyncSwitch { .. }
                );
                let ov_for_ix = if is_vote_dst {
                    vote_overrides.and_then(|ovs| {
                        let r = ovs.get(tx_ov_pos);
                        tx_ov_pos += 1;
                        r
                    })
                } else {
                    None
                };
                if six.data == dix.data {
                    continue;
                }
                s_buf.clear();
                d_buf.clear();
                render_canonical_hot_instruction_data_into(
                    &six.data,
                    |bid, role| {
                        resolve_vote_hash_with_rows(
                            ArchiveV2VoteHashRef::Block(bid),
                            role,
                            src_vote_rows,
                        )
                    },
                    &mut s_buf,
                )
                .map_err(|e| {
                    anyhow::anyhow!(
                        "N2 render src slot {slot} tx {} ix {ii}: {e:?}",
                        tx.tx_index
                    )
                })?;
                render_canonical_hot_instruction_data_into(
                    &dix.data,
                    |bid, role| {
                        if let Some(ov) = ov_for_ix {
                            match role {
                                CanonicalVoteHashSlot::Bank
                                    if ov.bank_ref == ArchiveV2VoteHashRef::Block(bid) =>
                                {
                                    return Ok(ov.bank_hash);
                                }
                                CanonicalVoteHashSlot::BlockId
                                    if ov.block_id_ref
                                        == Some(ArchiveV2VoteHashRef::Block(bid)) =>
                                {
                                    return ov
                                        .block_id_hash
                                        .context("G1 override missing block_id_hash");
                                }
                                _ => {}
                            }
                        }
                        resolve_vote_hash_with_rows(
                            ArchiveV2VoteHashRef::Block(bid),
                            role,
                            src_vote_rows,
                        )
                    },
                    &mut d_buf,
                )
                .map_err(|e| {
                    anyhow::anyhow!(
                        "N2 render dst slot {slot} tx {} ix {ii}: {e:?}",
                        tx.tx_index
                    )
                })?;
                ensure!(
                    s_buf == d_buf,
                    "N2/G1 byte mismatch at slot {slot} tx {} ix {ii}",
                    tx.tx_index
                );
            }
        }
        let enc_msg = wincode::config::serialize(&msg, wincode_leb128_config())?;
        let has_compact_vote = msg_instructions(&msg).iter().any(|ix| {
            matches!(
                ix.data,
                ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(_)
                    | ArchiveV2HotInstructionData::VoteCompactUpdateVoteStateSwitch { .. }
                    | ArchiveV2HotInstructionData::VoteTowerSync(_)
                    | ArchiveV2HotInstructionData::VoteTowerSyncSwitch { .. }
            )
        });
        let (merged_meta_opt, mut new_flags, _) = build_merged_metadata(
            meta_slice,
            tx.flags,
            None,
            slot,
            tx.tx_index,
            empty_logs_as_absent,
            empty_inner_as_absent,
        )?;
        if has_compact_vote {
            new_flags |= ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX;
        } else {
            new_flags &= !ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX;
        }
        let enc_meta = if let Some(meta) = merged_meta_opt {
            wincode::config::serialize(&meta, wincode_leb128_config())?
        } else {
            Vec::new()
        };
        let message_offset = u32::try_from(new_msg.len())?;
        let message_len = u32::try_from(enc_msg.len())?;
        new_msg.extend_from_slice(&enc_msg);
        let metadata_offset = u32::try_from(new_meta.len())?;
        let metadata_len = u32::try_from(enc_meta.len())?;
        new_meta.extend_from_slice(&enc_meta);
        new_rows.push(ArchiveV2HotTxRow {
            tx_index: tx.tx_index,
            flags: new_flags,
            message_offset,
            message_len,
            metadata_offset,
            metadata_len,
            signature_count: tx.signature_count,
            reserved: [0; 3],
        });
    }
    if let Some(ovs) = vote_overrides {
        ensure!(
            ov_idx == ovs.len(),
            "G1 vote override count mismatch at slot {slot}: used {ov_idx} != {}",
            ovs.len()
        );
    }
    blob.tx_rows = new_rows;
    blob.message_bytes = new_msg;
    blob.metadata_bytes = new_meta;
    Ok(())
}

#[inline]
fn zstd_concat_content_size(src: &[u8]) -> Result<usize> {
    let mut pos = 0usize;
    let mut total = 0usize;
    while pos < src.len() {
        let f_len = zstd::zstd_safe::find_frame_compressed_size(&src[pos..]).map_err(|code| {
            anyhow::anyhow!(
                "zstd find_frame_compressed_size failed: {}",
                zstd::zstd_safe::get_error_name(code)
            )
        })?;
        let c_sz = zstd::zstd_safe::get_frame_content_size(&src[pos..pos + f_len])
            .map_err(|_| anyhow::anyhow!("zstd get_frame_content_size failed"))?
            .ok_or_else(|| anyhow::anyhow!("zstd frame missing RFC 8878 Frame_Content_Size"))?;
        total = total
            .checked_add(usize::try_from(c_sz).context("zstd content size overflows usize")?)
            .context("zstd concat content size overflow")?;
        pos += f_len;
    }
    Ok(total)
}

#[inline]
fn decompress_into_auto(
    decomp: &mut zstd::bulk::Decompressor<'_>,
    src: &[u8],
    expected_len: usize,
    dst: &mut Vec<u8>,
) -> Result<()> {
    let target_len = if expected_len > 0 {
        expected_len
    } else {
        zstd_concat_content_size(src)?
    };
    dst.clear();
    let need = target_len.saturating_add(1024);
    if dst.capacity() < need {
        dst.reserve(need);
    }
    let written = decomp.decompress_to_buffer(src, dst)?;
    ensure!(
        written == dst.len(),
        "zstd decompress reported {written} bytes but Vec len is {}",
        dst.len()
    );
    Ok(())
}

/// Zero-copy `BZV3 v6` 6-frame encoder: compresses non-empty frames directly in physical span
/// order `[F0][F1a][F2][F1b][F3][C_zstd]` with canonical empty-frame elision (`0 B` whenever
/// uncompressed frame is empty) and ZERO Frame-0 re-encoding!
fn compress_scratch_v6_into_timed(
    enc_scratch: &V6EncodeScratch,
    comp: &mut DirectZstdCompressor,
    out_buf: &mut Vec<u8>,
    mut timers: Option<&mut Stage3ThreadTimers>,
) -> Result<CompressedV6BlockMeta> {
    out_buf.clear();

    let t0 = timers.as_ref().map(|_| Instant::now());
    let f0_zlen = comp.compress_append(&enc_scratch.frame0_bytes, out_buf)?;
    if let (Some(tm), Some(ts)) = (timers.as_deref_mut(), t0) {
        tm.zstd_f0_ns += ts.elapsed().as_nanos() as u64;
    }

    let t1a = timers.as_ref().map(|_| Instant::now());
    let f1a_zlen = if enc_scratch.frame1a_bytes.is_empty() {
        0
    } else {
        comp.compress_append(&enc_scratch.frame1a_bytes, out_buf)?
    };
    if let (Some(tm), Some(ts)) = (timers.as_deref_mut(), t1a) {
        tm.zstd_f1a_ns += ts.elapsed().as_nanos() as u64;
    }

    let t2 = timers.as_ref().map(|_| Instant::now());
    let f2_zlen = if enc_scratch.frame2_bytes.is_empty() {
        0
    } else {
        comp.compress_append(&enc_scratch.frame2_bytes, out_buf)?
    };
    if let (Some(tm), Some(ts)) = (timers.as_deref_mut(), t2) {
        tm.zstd_f2_ns += ts.elapsed().as_nanos() as u64;
    }

    let t1b = timers.as_ref().map(|_| Instant::now());
    let f1b_zlen = if enc_scratch.frame1b_bytes.is_empty() {
        0
    } else {
        comp.compress_append(&enc_scratch.frame1b_bytes, out_buf)?
    };
    if let (Some(tm), Some(ts)) = (timers.as_deref_mut(), t1b) {
        tm.zstd_f1b_ns += ts.elapsed().as_nanos() as u64;
    }

    let t3 = timers.as_ref().map(|_| Instant::now());
    let f3_zlen = if enc_scratch.frame3_bytes.is_empty() {
        0
    } else {
        comp.compress_append(&enc_scratch.frame3_bytes, out_buf)?
    };
    if let (Some(tm), Some(ts)) = (timers.as_deref_mut(), t3) {
        tm.zstd_f3_ns += ts.elapsed().as_nanos() as u64;
    }

    let tc = timers.as_ref().map(|_| Instant::now());
    let c_zstd_len = if enc_scratch.frame_c_bytes.is_empty() {
        0
    } else {
        comp.compress_append(&enc_scratch.frame_c_bytes, out_buf)?
    };
    if let (Some(tm), Some(ts)) = (timers.as_deref_mut(), tc) {
        tm.zstd_c_ns += ts.elapsed().as_nanos() as u64;
    }

    let raw_total = enc_scratch
        .frame0_bytes
        .len()
        .checked_add(enc_scratch.frame1a_bytes.len())
        .and_then(|n| n.checked_add(enc_scratch.frame2_bytes.len()))
        .and_then(|n| n.checked_add(enc_scratch.frame1b_bytes.len()))
        .and_then(|n| n.checked_add(enc_scratch.frame3_bytes.len()))
        .and_then(|n| n.checked_add(enc_scratch.frame_c_bytes.len()))
        .context("BZV3 v6 uncompressed length overflow")?;
    let uncompressed_len = u32::try_from(raw_total)?;
    Ok(CompressedV6BlockMeta {
        uncompressed_len,
        f0_len: u32::try_from(f0_zlen)?,
        f1a_len: u32::try_from(f1a_zlen)?,
        f2_len: u32::try_from(f2_zlen)?,
        f1b_len: u32::try_from(f1b_zlen)?,
        f3_len: u32::try_from(f3_zlen)?,
        c_zstd_len: u32::try_from(c_zstd_len)?,
    })
}

/// Decompress every present `BZV3 v6` frame in `compressed_blob` into one flat reusable `verify_buf`,
/// assert exact byte-for-byte zstd roundtrip equality against `enc_scratch`, and decode full block
/// (`include_votes = true`) into `verify_blob`.
#[allow(clippy::too_many_arguments)]
fn decompress_and_decode_v6_for_verify(
    compressed_blob: &[u8],
    cmeta: CompressedV6BlockMeta,
    ctx: V6BlockContext,
    decode_keys: V3KeySource<'_>,
    enc_scratch: &V6EncodeScratch,
    decomp: &mut zstd::bulk::Decompressor<'_>,
    dec_scratch: &mut V6DecodeScratch,
    dec_f0: &mut ArchiveV3Frame0V6,
    verify_buf: &mut Vec<u8>,
    verify_blob: &mut ArchiveV2HotBlockBlob,
) -> Result<()> {
    let slot = ctx.slot;
    let f0_end = cmeta.f0_len as usize;
    let f1a_end = f0_end + cmeta.f1a_len as usize;
    let f2_end = f1a_end + cmeta.f2_len as usize;
    let f1b_end = f2_end + cmeta.f1b_len as usize;
    let f3_end = f1b_end + cmeta.f3_len as usize;
    let c_end = f3_end + cmeta.c_zstd_len as usize;
    ensure!(
        c_end == compressed_blob.len(),
        "inline verify v6 slot {slot} compressed_blob len {} != {c_end}",
        compressed_blob.len()
    );

    // Decompress all present frames consecutively into `verify_buf` (1 single zstd concat pass!)
    let raw_total = enc_scratch.frame0_bytes.len()
        + enc_scratch.frame1a_bytes.len()
        + enc_scratch.frame2_bytes.len()
        + enc_scratch.frame1b_bytes.len()
        + enc_scratch.frame3_bytes.len()
        + enc_scratch.frame_c_bytes.len();
    decompress_into_auto(decomp, compressed_blob, raw_total, verify_buf)?;
    ensure!(
        verify_buf.len() == raw_total,
        "inline verify v6 slot {slot} decompressed len {} != {raw_total}",
        verify_buf.len()
    );

    // Also verify each non-empty frame is an exact single RFC-8878 zstd frame with content size!
    for (label, slice) in [
        ("F0", &compressed_blob[..f0_end]),
        ("F1a", &compressed_blob[f0_end..f1a_end]),
        ("F2", &compressed_blob[f1a_end..f2_end]),
        ("F1b", &compressed_blob[f2_end..f1b_end]),
        ("F3", &compressed_blob[f1b_end..f3_end]),
        ("C", &compressed_blob[f3_end..c_end]),
    ] {
        if !slice.is_empty() {
            let fl = zstd::zstd_safe::find_frame_compressed_size(slice).map_err(|code| {
                anyhow::anyhow!(
                    "inline verify v6 slot {slot} {label} zstd frame invalid: {}",
                    zstd::zstd_safe::get_error_name(code)
                )
            })?;
            ensure!(
                fl == slice.len(),
                "inline verify v6 slot {slot} {label} zstd frame boundary {fl} != {}",
                slice.len()
            );
            ensure!(
                matches!(zstd::zstd_safe::get_frame_content_size(slice), Ok(Some(_))),
                "inline verify v6 slot {slot} {label} missing RFC 8878 content size"
            );
        }
    }

    let l0 = enc_scratch.frame0_bytes.len();
    let l1a = enc_scratch.frame1a_bytes.len();
    let l2 = enc_scratch.frame2_bytes.len();
    let l1b = enc_scratch.frame1b_bytes.len();
    let l3 = enc_scratch.frame3_bytes.len();
    let o1a = l0;
    let o2 = o1a + l1a;
    let o1b = o2 + l2;
    let o3 = o1b + l1b;
    let oc = o3 + l3;

    let raw_f0 = &verify_buf[..o1a];
    let raw_f1a = &verify_buf[o1a..o2];
    let raw_f2 = &verify_buf[o2..o1b];
    let raw_f1b = &verify_buf[o1b..o3];
    let raw_f3 = &verify_buf[o3..oc];
    let raw_c = &verify_buf[oc..];

    ensure!(
        raw_f0 == enc_scratch.frame0_bytes.as_slice()
            && raw_f1a == enc_scratch.frame1a_bytes.as_slice()
            && raw_f2 == enc_scratch.frame2_bytes.as_slice()
            && raw_f1b == enc_scratch.frame1b_bytes.as_slice()
            && raw_f3 == enc_scratch.frame3_bytes.as_slice()
            && raw_c == enc_scratch.frame_c_bytes.as_slice(),
        "inline verify v6 slot {slot} zstd round-trip byte mismatch"
    );
    ensure!(
        raw_f0.get(4) == Some(&ARCHIVE_V3_FRAME0_VERSION_V6),
        "inline verify v6 slot {slot} Frame 0 version {:?} != 6",
        raw_f0.get(4)
    );

    decode_v6_frame0_into(raw_f0, Some(slot), dec_f0)
        .map_err(|e| anyhow::anyhow!("inline verify v6 Frame 0 decode slot {slot}: {e}"))?;
    ensure!(
        *dec_f0 == enc_scratch.frame0,
        "inline verify v6 slot {slot} decoded Frame 0 differs from encoded Frame 0"
    );

    decode_v6_frames_to_hot_block_into(
        dec_f0,
        ctx,
        raw_f1a,
        raw_f2,
        raw_f1b,
        raw_f3,
        (!raw_c.is_empty()).then_some(raw_c),
        true,
        Some(decode_keys),
        dec_scratch,
        verify_blob,
    )
    .map_err(|e| anyhow::anyhow!("inline verify v6 full decode slot {slot}: {e}"))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn compress_hot_block_v6_into(
    blob: &ArchiveV2HotBlockBlob,
    inline_verify: bool,
    gap_policy: EpochGapPolicy,
    key_source: Option<V3KeySource<'_>>,
    comp: &mut DirectZstdCompressor,
    decomp: &mut zstd::bulk::Decompressor<'_>,
    enc_scratch: &mut V6EncodeScratch,
    dec_scratch: &mut V6DecodeScratch,
    f0_verify_scratch: &mut V6Frame0VerifyScratch,
    verify_buf: &mut Vec<u8>,
    out_buf: &mut Vec<u8>,
) -> Result<(
    CompressedV6BlockMeta,
    blockzilla_archive_v2::V6EncodedBlockSummary,
    bool,
    bool,
)> {
    let encode_opts = V3EncodeOptions {
        canonicalize_v3_tx_flags: true,
        emit_v5: true,
        key_source,
        mark_empty_logs_and_inner_ix_gap: false,
        mark_absent_logs_incomplete: gap_policy.mark_absent_logs_incomplete,
        compact_raw_instructions: true,
        ..Default::default()
    };
    let summary = encode_v6_frames_from_hot_block_into_scratch(blob, encode_opts, enc_scratch)
        .map_err(|e| anyhow::anyhow!("encode BZV3 v6 slot {}: {e}", blob.header.slot))?;
    let has_vote_refs = summary.has_vote_refs;
    // `G3` + `G4`: row bit 28 flows directly from the `None` fields encoded into the block!
    let has_incomplete_meta = summary.has_incomplete_metadata
        || hot_block_has_incomplete_metadata(blob).map_err(anyhow::Error::msg)?;
    let cmeta = compress_scratch_v6_into_timed(enc_scratch, comp, out_buf, None)?;

    if inline_verify {
        let ctx = V6BlockContext {
            slot: blob.header.slot,
            parent_slot: blob.header.parent_slot,
            blockhash_id: blob.header.blockhash_id,
            previous_blockhash_id: blob.header.previous_blockhash_id,
            block_time: blob.header.block_time,
            block_height: blob.header.block_height,
            rewards_kind: summary.rewards_kind,
            has_vote_lane: summary.has_vote_lane,
            has_consensus_meta: summary.has_consensus_meta,
        };
        let decode_keys = V3KeySource::Frame0Resolved(enc_scratch.v6_frame0_tx_keys());
        let mut dec_blob = empty_hot_block_blob();
        let mut dec_f0 = ArchiveV3Frame0V6::default();
        decompress_and_decode_v6_for_verify(
            out_buf,
            cmeta,
            ctx,
            decode_keys,
            enc_scratch,
            decomp,
            dec_scratch,
            &mut dec_f0,
            verify_buf,
            &mut dec_blob,
        )?;
        verify_v6_frame0_filters_against_block_with_scratch(
            &dec_f0,
            &dec_blob,
            decode_keys,
            f0_verify_scratch,
        )
        .map_err(|e| {
            anyhow::anyhow!(
                "inline verify Frame 0 v6 filters slot {}: {e}",
                blob.header.slot
            )
        })?;
        assert_hot_blobs_equal(blob, &dec_blob)?;
    }

    Ok((cmeta, summary, has_incomplete_meta, has_vote_refs))
}

#[allow(clippy::too_many_arguments)]
fn verify_v6_compressed_against_v2_zero_alloc(
    raw_v2_buf: &[u8],
    compressed_blob: &[u8],
    cmeta: CompressedV6BlockMeta,
    ctx: V6BlockContext,
    block_id: u32,
    slot: u64,
    bh_shift: i32,
    src_reg_keys: &[[u8; 32]],
    decode_keys: V3KeySource<'_>,
    enc_scratch: &V6EncodeScratch,
    decomp: &mut zstd::bulk::Decompressor<'_>,
    dec_scratch: &mut V6DecodeScratch,
    f0_verify_scratch: &mut V6Frame0VerifyScratch,
    verify_f0: &mut ArchiveV3Frame0V6,
    verify_buf: &mut Vec<u8>,
    verify_blob: &mut ArchiveV2HotBlockBlob,
    ix_scratch: &mut Vec<u8>,
) -> Result<()> {
    decompress_and_decode_v6_for_verify(
        compressed_blob,
        cmeta,
        ctx,
        decode_keys,
        enc_scratch,
        decomp,
        dec_scratch,
        verify_f0,
        verify_buf,
        verify_blob,
    )?;
    let dec_blob = &*verify_blob;
    verify_v6_frame0_filters_against_block_with_scratch(
        verify_f0,
        dec_blob,
        decode_keys,
        f0_verify_scratch,
    )
    .map_err(|e| anyhow::anyhow!("inline verify Frame 0 v6 filters slot {slot}: {e}"))?;

    let compact_ix_pks = enc_scratch.builtin_program_pks();
    if let Ok(borrowed) = deserialize_archive_v2_hot_block_blob_borrowed_current(raw_v2_buf)
        && verify_borrowed_v2_vs_decoded_v3(
            &borrowed,
            dec_blob,
            bh_shift,
            block_id,
            compact_ix_pks,
            ix_scratch,
        )?
    {
        return Ok(());
    }

    // Rare fallback (non-minimal source LEB128, V1 message, or uncanonicalized vote flag):
    // verify against normalized owned V2 blob so zero discrepancies can ever pass silently.
    let mut expected = deserialize_archive_v2_hot_block_blob(raw_v2_buf)?;
    expected.header.blockhash_id = block_id + 1;
    expected.header.previous_blockhash_id = block_id;
    normalize_block_in_place(
        &mut expected,
        bh_shift,
        slot,
        Some(src_reg_keys),
        EpochGapPolicy::default(),
        &[],
        None,
    )?;
    assert_hot_blobs_equal(&expected, dec_blob)
}

/// Zero-alloc fast byte-for-byte verifier comparing a borrowed V2 source block against a
/// round-trip decoded V3 block (supporting `bh_shift != 0` and `F2` raw-to-typed compaction inline!).
/// Returns `Ok(true)` when proven byte-identical, `Ok(false)` to request owned normalized fallback.
fn verify_borrowed_v2_vs_decoded_v3(
    src: &BorrowedArchiveV2HotBlockBlob<'_>,
    dec: &ArchiveV2HotBlockBlob,
    bh_shift: i32,
    block_id: u32,
    compact_ix_pks: V3CompactIxProgramKeys,
    ix_scratch: &mut Vec<u8>,
) -> Result<bool> {
    ensure!(src.header.slot == dec.header.slot, "slot mismatch");
    ensure!(
        src.header.parent_slot == dec.header.parent_slot,
        "parent_slot mismatch"
    );
    ensure!(
        dec.header.blockhash_id == block_id + 1,
        "blockhash_id mismatch"
    );
    ensure!(
        dec.header.previous_blockhash_id == block_id,
        "previous_blockhash_id mismatch"
    );
    ensure!(
        src.header.block_time == dec.header.block_time,
        "block_time mismatch"
    );
    ensure!(
        src.header.block_height == dec.header.block_height,
        "block_height mismatch"
    );
    match (&src.header.rewards, &dec.header.rewards) {
        (None, None) => {}
        (Some(sr), Some(dr)) => {
            ensure!(
                sr.num_partitions == dr.num_partitions && sr.decoded.len() == dr.decoded.len(),
                "slot {} rewards mismatch",
                src.header.slot
            );
            for (a, b) in sr.decoded.iter().zip(dr.decoded.iter()) {
                ensure!(
                    a.pubkey == b.pubkey
                        && a.lamports == b.lamports
                        && a.post_balance == b.post_balance
                        && a.reward_type == b.reward_type
                        && a.commission == b.commission
                        && a.commission_bps == b.commission_bps,
                    "slot {} reward entry mismatch",
                    src.header.slot
                );
            }
        }
        _ => bail!("slot {} rewards presence mismatch", src.header.slot),
    }
    ensure!(
        src.tx_count == dec.tx_count,
        "slot {} tx_count mismatch",
        src.header.slot
    );
    ensure!(
        src.tx_rows().len() == dec.tx_rows.len(),
        "slot {} tx_rows len mismatch",
        src.header.slot
    );
    ensure!(
        src.consensus_block_id == dec.consensus_block_id,
        "slot {} consensus_block_id mismatch",
        src.header.slot
    );
    ensure!(
        src.block_markers.len() == dec.block_markers.len()
            && src
                .block_markers
                .iter()
                .zip(dec.block_markers.iter())
                .all(|(a, b)| a == b.as_slice()),
        "slot {} block_markers mismatch",
        src.header.slot
    );

    if src.metadata_bytes != dec.metadata_bytes.as_slice() {
        return Ok(false);
    }

    if bh_shift == 0 && src.message_bytes == dec.message_bytes.as_slice() {
        let mut exact = true;
        for (sr, dr) in src.tx_rows().zip(dec.tx_rows.iter()) {
            if sr.tx_index != dr.tx_index
                || sr.flags != dr.flags
                || sr.message_offset != dr.message_offset
                || sr.message_len != dr.message_len
                || sr.metadata_offset != dr.metadata_offset
                || sr.metadata_len != dr.metadata_len
                || sr.signature_count != dr.signature_count
                || dr.reserved != [0; 3]
            {
                exact = false;
                break;
            }
        }
        if exact {
            return Ok(true);
        }
    }

    ix_scratch.clear();
    for (sr, dr) in src.tx_rows().zip(dec.tx_rows.iter()) {
        if sr.tx_index != dr.tx_index
            || (sr.flags & !ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX)
                != (dr.flags & !ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX)
            || sr.metadata_offset != dr.metadata_offset
            || sr.metadata_len != dr.metadata_len
            || sr.signature_count != dr.signature_count
            || dr.reserved != [0; 3]
            || (sr.flags
                & (ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK | ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK))
                != 0
        {
            return Ok(false);
        }
        let smsg = region_slice(
            src.message_bytes,
            sr.message_offset,
            sr.message_len,
            "src msg",
        )?;
        let dmsg = region_slice(
            &dec.message_bytes,
            dr.message_offset,
            dr.message_len,
            "dec msg",
        )?;
        let Some(has_compact_vote) = wire_message_equal_with_remap_and_bh_shift_ex(
            smsg,
            dmsg,
            bh_shift,
            V3PubkeyRemap::default(),
            Some(compact_ix_pks),
            ix_scratch,
        ) else {
            return Ok(false);
        };
        let expected_flags = if has_compact_vote {
            sr.flags | ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX
        } else {
            sr.flags & !ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX
        };
        if expected_flags != dr.flags {
            return Ok(false);
        }
    }
    Ok(true)
}

fn assert_hot_blobs_equal(a: &ArchiveV2HotBlockBlob, b: &ArchiveV2HotBlockBlob) -> Result<()> {
    ensure!(a.header.slot == b.header.slot, "slot mismatch");
    ensure!(
        a.header.parent_slot == b.header.parent_slot,
        "parent_slot mismatch"
    );
    ensure!(
        a.header.blockhash_id == b.header.blockhash_id,
        "blockhash_id mismatch"
    );
    ensure!(
        a.header.previous_blockhash_id == b.header.previous_blockhash_id,
        "previous_blockhash_id mismatch"
    );
    ensure!(
        a.header.block_time == b.header.block_time,
        "block_time mismatch"
    );
    ensure!(
        a.header.block_height == b.header.block_height,
        "block_height mismatch"
    );
    let ra = wincode::config::serialize(&a.header.rewards, wincode_leb128_config())?;
    let rb = wincode::config::serialize(&b.header.rewards, wincode_leb128_config())?;
    ensure!(ra == rb, "slot {} rewards mismatch", a.header.slot);
    ensure!(
        a.tx_count == b.tx_count,
        "slot {} tx_count mismatch",
        a.header.slot
    );
    ensure!(
        a.tx_rows == b.tx_rows,
        "slot {} tx_rows mismatch",
        a.header.slot
    );
    ensure!(
        a.message_bytes == b.message_bytes,
        "slot {} message_bytes mismatch",
        a.header.slot
    );
    ensure!(
        a.metadata_bytes == b.metadata_bytes,
        "slot {} metadata_bytes mismatch",
        a.header.slot
    );
    ensure!(
        a.consensus_block_id == b.consensus_block_id,
        "slot {} consensus_block_id mismatch",
        a.header.slot
    );
    ensure!(
        a.block_markers == b.block_markers,
        "slot {} block_markers mismatch",
        a.header.slot
    );
    Ok(())
}

fn read_source_meta(
    path: &Path,
    epoch: u64,
) -> Result<(WincodeArchiveV2Header, Option<WincodeArchiveV2Genesis>)> {
    let mut reader = BufReader::new(File::open(path)?);
    let mut header = None;
    let mut genesis = None;
    let mut pos = 0usize;
    while let Some(mut frame) = read_leb_frame(&mut reader)? {
        if epoch == 0 && pos == 1 && frame.first() == Some(&HISTORICAL_GENESIS_TAG) {
            frame[0] = 1;
        }
        let rec = wincode::config::deserialize::<ArchiveV2HotMetaRecord, _>(
            &frame,
            wincode_leb128_config(),
        )
        .or_else(|_| {
            wincode::config::deserialize::<ArchiveV2HotMetaRecord, _>(
                &frame,
                historical_source_wincode_leb128_config(),
            )
        })
        .with_context(|| format!("decode source meta frame {pos}"))?;
        match rec {
            ArchiveV2HotMetaRecord::Header(h) => header = Some(h),
            ArchiveV2HotMetaRecord::Genesis(g) => genesis = Some(g),
            ArchiveV2HotMetaRecord::Footer(_) => {}
        }
        pos += 1;
    }
    let header = header.context("source meta.wincode missing header")?;
    Ok((header, genesis))
}

#[allow(clippy::too_many_arguments)]
fn read_source_block_reusing(
    blocks_file: &mut (impl Read + Seek),
    cur_file_off: &mut u64,
    row: &ArchiveV2HotBlockIndexRow,
    is_v3: bool,
    is_compact_v3: bool,
    src_slot_offsets: Option<&(ArchiveV3SlotOffsetsHeader, Vec<ArchiveV3SlotOffsetsEntry>)>,
    block_idx: usize,
    src_key_source: Option<V3KeySource<'_>>,
    decomp: &mut zstd::bulk::Decompressor<'_>,
    comp_buf: &mut Vec<u8>,
    raw_buf: &mut Vec<u8>,
    v3_scratch: &mut V3DecodeScratch,
    v6_scratch: &mut V6DecodeScratch,
) -> Result<ArchiveV2HotBlockBlob> {
    comp_buf.resize(row.compressed_len as usize, 0);
    if row.compressed_offset != *cur_file_off {
        blocks_file.seek(SeekFrom::Start(row.compressed_offset))?;
        *cur_file_off = row.compressed_offset;
    }
    blocks_file.read_exact(comp_buf)?;
    *cur_file_off += u64::from(row.compressed_len);
    if let Some((so_hdr, so_entries)) = src_slot_offsets
        && so_hdr.is_v4()
    {
        let entry = so_entries
            .get(block_idx)
            .with_context(|| format!("source BZSLOF3! v4 missing block_idx {block_idx}"))?;
        return decode_v4_span_to_hot_block_blob(
            comp_buf,
            so_hdr,
            entry,
            src_key_source,
            decomp,
            v6_scratch,
        );
    }
    decompress_into_auto(decomp, comp_buf, row.uncompressed_len as usize, raw_buf)?;
    if row.uncompressed_len > 0 {
        ensure!(
            raw_buf.len() == row.uncompressed_len as usize,
            "slot {} uncompressed len {} != index {}",
            row.slot,
            raw_buf.len(),
            row.uncompressed_len
        );
    }
    if is_compact_v3 || is_v3_frame0(raw_buf) {
        let src_frame0_ctx = frame0_context_for_source_block(src_slot_offsets, block_idx)?;
        let (_f0, blob) = decode_v3_concat_uncompressed_with_keys_and_scratch(
            raw_buf,
            src_frame0_ctx,
            true,
            true,
            src_key_source,
            v3_scratch,
        )
        .map_err(anyhow::Error::msg)?;
        Ok(blob)
    } else if is_v3 {
        Ok(deserialize_archive_v3_hot_block_blob(raw_buf)?)
    } else {
        Ok(deserialize_archive_v2_hot_block_blob(raw_buf)?)
    }
}

struct ResolvedBlockhashBoundary {
    boundary_hash: [u8; 32],
    tail_hashes: Vec<[u8; 32]>,
    prev_last_slot: u64,
    genesis_bytes: Option<Vec<u8>>,
}

fn resolve_boundary_and_genesis(
    options: &UpgradeOptions,
    epoch: u64,
    slots_per_epoch: u64,
    src_genesis: Option<&WincodeArchiveV2Genesis>,
    src_bh_records: &[[u8; 32]],
    src_merged_tail: Option<&(Vec<[u8; 32]>, u64)>,
    block_count: u64,
) -> Result<ResolvedBlockhashBoundary> {
    if epoch == 0 {
        let gpath = options
            .genesis_bin
            .clone()
            .unwrap_or_else(|| options.source.join(ARCHIVE_V2_GENESIS_BIN_FILE));
        ensure!(
            gpath.exists(),
            "epoch 0 upgrade requires genesis.bin at {} (or --genesis-bin)",
            gpath.display()
        );
        let genesis_bytes = std::fs::read(&gpath)?;
        let mut ghash = [0u8; 32];
        ghash.copy_from_slice(&Sha256::digest(&genesis_bytes));
        if let Some(g) = src_genesis {
            ensure!(
                g.genesis_hash == ghash,
                "genesis.bin SHA256 {} != meta genesis_hash {}",
                hex::encode(ghash),
                hex::encode(g.genesis_hash)
            );
        }
        return Ok(ResolvedBlockhashBoundary {
            boundary_hash: ghash,
            tail_hashes: vec![ghash],
            prev_last_slot: 0,
            genesis_bytes: Some(genesis_bytes),
        });
    }

    let (tail_hashes, prev_last_slot) = if let Some(ref prev_dir) = options.prev_epoch_dir {
        let prev_so_path = prev_dir.join(ARCHIVE_V3_SLOT_OFFSETS_FILE);
        let (prev_rows, last_slot) = if prev_so_path.exists() {
            let so_bytes = std::fs::read(&prev_so_path)?;
            let (_hdr, entries) =
                parse_slot_offsets_v3_file(&so_bytes).map_err(anyhow::Error::msg)?;
            ensure!(
                !entries.is_empty(),
                "predecessor Definitive V3 epoch has 0 blocks"
            );
            (entries.len(), entries[entries.len() - 1].slot)
        } else {
            let prev_idx_path = prev_dir.join(ARCHIVE_V2_BLOCK_INDEX_FILE);
            let (_, prev_index) = read_archive_hot_block_index_file_with_version(
                File::open(&prev_idx_path)?,
                &prev_idx_path,
            )?;
            let prev_rows = prev_index.rows.len();
            ensure!(prev_rows > 0, "predecessor epoch index is empty");
            (prev_rows, prev_index.rows[prev_rows - 1].slot)
        };
        let prev_bh_raw = std::fs::read(prev_dir.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE))?;
        ensure!(prev_bh_raw.len().is_multiple_of(32));
        let prev_epoch_hashes: Vec<[u8; 32]> = if is_merged_blockhash_registry_v3(&prev_bh_raw) {
            let prev_hdr = decode_merged_blockhash_registry_header_v3(
                &prev_bh_raw,
                Some(epoch - 1),
                slots_per_epoch,
            )?;
            ensure!(
                prev_hdr.expected_file_bytes(prev_rows as u64) == Some(prev_bh_raw.len() as u64),
                "predecessor BZBHR001 blockhash_registry.bin size mismatch"
            );
            let start_off =
                ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN + usize::from(prev_hdr.tail_count) * 32;
            prev_bh_raw[start_off..]
                .chunks_exact(32)
                .map(|c| c.try_into().unwrap())
                .collect()
        } else {
            let prev_bh: Vec<[u8; 32]> = prev_bh_raw
                .chunks_exact(32)
                .map(|c| c.try_into().unwrap())
                .collect();
            let offset = prev_bh
                .len()
                .checked_sub(prev_rows)
                .context("predecessor blockhash count < block count")?;
            ensure!(
                offset <= 1,
                "predecessor raw blockhash_registry has unexpected offset {offset}"
            );
            prev_bh[offset..].to_vec()
        };
        let start = prev_rows.saturating_sub(300);
        let hashes = prev_epoch_hashes[start..].to_vec();
        (hashes, last_slot)
    } else if let Some((merged_tail, merged_last_slot)) = src_merged_tail {
        ensure!(
            !merged_tail.is_empty(),
            "source BZBHR001 epoch {epoch} has empty predecessor tail"
        );
        (merged_tail.clone(), *merged_last_slot)
    } else {
        let src_tail = options.source.join(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE);
        ensure!(
            src_tail.exists(),
            "epoch {epoch} missing prev_blockhash_tail.bin and no --prev-epoch-dir supplied"
        );
        let bytes = std::fs::read(&src_tail)?;
        if is_prev_blockhash_tail_v3(&bytes) {
            let entries = decode_prev_blockhash_tail_v3(&bytes, epoch, slots_per_epoch)?;
            let last_slot = entries.last().context("empty BZPHT001")?.slot;
            let hashes = entries.into_iter().map(|e| e.hash).collect();
            (hashes, last_slot)
        } else if bytes.len().is_multiple_of(40) && !bytes.is_empty() && bytes.len() / 40 <= 300 {
            let prev_start = (epoch - 1) * slots_per_epoch;
            let epoch_start = epoch * slots_per_epoch;
            let mut hashes = Vec::with_capacity(bytes.len() / 40);
            let mut prev_slot = None;
            let mut last_slot = 0u64;
            for c in bytes.chunks_exact(40) {
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&c[..32]);
                let slot = u64::from_le_bytes(c[32..40].try_into().unwrap());
                ensure!(
                    (prev_start..epoch_start).contains(&slot),
                    "headerless tail without slots requires --prev-epoch-dir"
                );
                if let Some(p) = prev_slot {
                    ensure!(
                        slot > p,
                        "source prev_blockhash_tail.bin slots not ascending"
                    );
                }
                prev_slot = Some(slot);
                last_slot = slot;
                hashes.push(hash);
            }
            (hashes, last_slot)
        } else {
            bail!(
                "source prev_blockhash_tail.bin lacks slot metadata; supply --prev-epoch-dir for epoch {epoch}"
            );
        }
    };

    let boundary = *tail_hashes.last().context("empty predecessor tail")?;
    if src_bh_records.len() as u64 == block_count + 1 {
        ensure!(
            src_bh_records[0] == boundary,
            "source boundary hash differs from predecessor tail"
        );
    }
    Ok(ResolvedBlockhashBoundary {
        boundary_hash: boundary,
        tail_hashes,
        prev_last_slot,
        genesis_bytes: None,
    })
}

#[derive(Default)]
struct OverlayMergeStats {
    merged_any: bool,
    meta: bool,
    inner_ix: bool,
    logs: bool,
    token_balances: bool,
}

/// O(1)-RAM lockstep streaming reader over a strictly sorted `BZRMO001` replay metadata overlay (`I10`).
struct StreamingReplayOverlay {
    reader: ReplayMetadataOverlayReader<BufReader<File>>,
    slots_per_epoch: u64,
    expected_epoch: u64,
    peeked: Option<ReplayMetadataOverlayRecord>,
}

impl StreamingReplayOverlay {
    fn open(path: &Path, expected_epoch: u64, slots_per_epoch: u64) -> Result<Self> {
        let file =
            File::open(path).with_context(|| format!("open replay overlay {}", path.display()))?;
        advise_file_sequential(&file);
        let reader = ReplayMetadataOverlayReader::open(BufReader::with_capacity(
            SIDECAR_BUF_CAPACITY,
            file,
        ))?;
        ensure!(
            reader.provenance().epoch == expected_epoch,
            "replay overlay epoch {} != expected {expected_epoch}",
            reader.provenance().epoch
        );
        let mut cursor = Self {
            reader,
            slots_per_epoch,
            expected_epoch,
            peeked: None,
        };
        cursor.refill()?;
        Ok(cursor)
    }

    fn refill(&mut self) -> Result<()> {
        if self.peeked.is_none()
            && let Some(rec) = self.reader.read_record()?
        {
            ensure!(
                rec.slot / self.slots_per_epoch == self.expected_epoch,
                "replay overlay slot {} does not belong to epoch {} (slots_per_epoch={})",
                rec.slot,
                self.expected_epoch,
                self.slots_per_epoch
            );
            self.peeked = Some(rec);
        }
        Ok(())
    }

    fn take_for(
        &mut self,
        slot: u64,
        tx_index: u32,
    ) -> Result<Option<ReplayMetadataOverlayRecord>> {
        self.refill()?;
        if let Some(ref rec) = self.peeked {
            if (rec.slot, rec.tx_index) < (slot, tx_index) {
                bail!(
                    "replay overlay record ({}, {}) does not match any transaction before ({slot}, {tx_index})",
                    rec.slot,
                    rec.tx_index
                );
            }
            if (rec.slot, rec.tx_index) == (slot, tx_index) {
                let matched = self.peeked.take();
                self.refill()?;
                return Ok(matched);
            }
        }
        Ok(None)
    }

    fn ensure_exhausted(&mut self) -> Result<()> {
        self.refill()?;
        if let Some(ref rec) = self.peeked {
            bail!(
                "replay overlay has unconsumed trailing record ({}, {})",
                rec.slot,
                rec.tx_index
            );
        }
        Ok(())
    }
}

/// Deterministic `source_v2_digest` for `generation.json` provenance (`I5.6`): uses the source
/// manifest's `generation_digest` when present, or hashes the source index, blockhash registry,
/// and core file sizes when converting an unmanifested V2 directory.
fn compute_source_v2_digest(
    source_dir: &Path,
    epoch: u64,
    src_bh_bytes: &[u8],
    src_reg_bytes_len: u64,
) -> Result<String> {
    for name in [
        ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE,
        ARCHIVE_V2_GENERATION_MANIFEST_FILE,
    ] {
        let p = source_dir.join(name);
        if p.exists()
            && let Ok(text) = std::fs::read_to_string(&p)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&text)
            && let Some(d) = val.get("generation_digest").and_then(|v| v.as_str())
            && d.len() == 64
            && d.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Ok(d.to_owned());
        }
    }
    let mut h = Sha256::new();
    h.update(b"BZ-SOURCE-V2-DIGEST-V1");
    h.update(epoch.to_le_bytes());
    h.update(src_reg_bytes_len.to_le_bytes());
    h.update((src_bh_bytes.len() as u64).to_le_bytes());
    h.update(src_bh_bytes);
    for idx_name in [ARCHIVE_V3_SLOT_OFFSETS_FILE, ARCHIVE_V2_BLOCK_INDEX_FILE] {
        let p = source_dir.join(idx_name);
        if p.exists() {
            let bytes = std::fs::read(&p)?;
            h.update(idx_name.as_bytes());
            h.update((bytes.len() as u64).to_le_bytes());
            h.update(&bytes);
        }
    }
    for name in [
        ARCHIVE_V2_BLOCKS_FILE,
        ARCHIVE_V3_BLOCKS_FILE,
        ARCHIVE_V2_SIGNATURES_FILE,
        ARCHIVE_V2_META_FILE,
        ARCHIVE_V2_POH_FILE,
        ARCHIVE_V2_SHREDDING_FILE,
        ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
    ] {
        let p = source_dir.join(name);
        if let Ok(md) = std::fs::metadata(&p) {
            h.update(name.as_bytes());
            h.update(md.len().to_le_bytes());
        }
    }
    Ok(hex::encode(h.finalize()))
}

fn build_merged_metadata(
    src_meta_slice: &[u8],
    src_flags: u32,
    overlay: Option<&ReplayMetadataOverlayRecord>,
    slot: u64,
    tx_index: u32,
    treat_empty_logs_as_absent: bool,
    treat_empty_inner_ix_as_absent: bool,
) -> Result<(Option<CompactMetaV1>, u32, OverlayMergeStats)> {
    ensure!(
        src_flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK == 0,
        "slot {slot} tx {tx_index} uses METADATA_RAW_FALLBACK which is forbidden in Canonical V3"
    );
    let mut stats = OverlayMergeStats::default();
    let has_src_meta = (src_flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0;

    if !has_src_meta {
        let Some(ov) = overlay else {
            return Ok((
                None,
                src_flags
                    & (ARCHIVE_V2_TX_FLAG_MESSAGE_V0 | ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX),
                stats,
            ));
        };
        stats.merged_any = true;
        stats.meta = true;
        let meta = clone_compact_meta(&ov.meta)?;
        let mut flags = (src_flags
            & (ARCHIVE_V2_TX_FLAG_MESSAGE_V0 | ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX))
            | ARCHIVE_V2_TX_FLAG_HAS_METADATA
            | ARCHIVE_V3_TX_FLAG_METADATA_REPLAY_BACKFILLED;
        if meta.return_data.is_some() {
            flags |= ARCHIVE_V2_TX_FLAG_HAS_RETURN_DATA;
        }
        if meta.logs.is_some() {
            flags |= ARCHIVE_V2_TX_FLAG_HAS_LOGS;
            if ov.field_mask & ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED != 0 {
                flags |= ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED;
                stats.logs = true;
            }
        }
        if meta.inner_instructions.is_some() {
            flags |= ARCHIVE_V2_TX_FLAG_HAS_INNER_IX;
            if ov.field_mask & ARCHIVE_V3_TX_FLAG_INNER_IX_REPLAY_BACKFILLED != 0 {
                flags |= ARCHIVE_V3_TX_FLAG_INNER_IX_REPLAY_BACKFILLED;
                stats.inner_ix = true;
            }
        }
        if !meta.pre_token_balances.is_empty() || !meta.post_token_balances.is_empty() {
            flags |= ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES;
            if ov.field_mask & ARCHIVE_V3_TX_FLAG_TOKEN_BALANCES_REPLAY_BACKFILLED != 0 {
                flags |= ARCHIVE_V3_TX_FLAG_TOKEN_BALANCES_REPLAY_BACKFILLED;
                stats.token_balances = true;
            }
        }
        if !meta.loaded_writable_addresses.is_empty() || !meta.loaded_readonly_addresses.is_empty()
        {
            flags |= ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES;
        }
        if meta.err.is_some() {
            flags |= ARCHIVE_V2_TX_FLAG_HAS_ERROR;
        }
        return Ok((Some(meta), flags, stats));
    }

    let (mut meta, _) = decode_archive_v2_historical_source_metadata_owned(src_meta_slice)
        .with_context(|| format!("decode source metadata slot {slot} tx {tx_index}"))?;
    let mut flags = src_flags
        & (ARCHIVE_V2_TX_FLAG_HAS_METADATA
            | ARCHIVE_V2_TX_FLAG_MESSAGE_V0
            | ARCHIVE_V2_TX_FLAG_HAS_RETURN_DATA
            | ARCHIVE_V2_TX_FLAG_HAS_LOGS
            | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX
            | ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES
            | ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES
            | ARCHIVE_V2_TX_FLAG_HAS_ERROR
            | ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX
            | ARCHIVE_V3_TX_FLAG_METADATA_REPLAY_BACKFILLED
            | ARCHIVE_V3_TX_FLAG_INNER_IX_REPLAY_BACKFILLED
            | ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED
            | ARCHIVE_V3_TX_FLAG_TOKEN_BALANCES_REPLAY_BACKFILLED);

    // `G3` + `G4`: convert gap-block / full-gap-epoch empty `logs` / `inner_instructions` into
    // `None` (absent) and clear flag bits 5 (`HAS_LOGS`) and 6 (`HAS_INNER_IX`) BEFORE replay
    // overlay merge so unbackfilled gap blocks store `None` rather than misleading `[]`!
    if treat_empty_logs_as_absent && meta.logs.as_ref().is_some_and(|l| l.events.is_empty()) {
        meta.logs = None;
        flags &= !ARCHIVE_V2_TX_FLAG_HAS_LOGS;
    }
    if treat_empty_inner_ix_as_absent && meta.inner_instructions.as_ref().is_some_and(Vec::is_empty)
    {
        meta.inner_instructions = None;
        flags &= !ARCHIVE_V2_TX_FLAG_HAS_INNER_IX;
    }

    if let Some(ov) = overlay {
        if meta.inner_instructions.is_none()
            && ov.meta.inner_instructions.is_some()
            && ov.field_mask & ARCHIVE_V3_TX_FLAG_INNER_IX_REPLAY_BACKFILLED != 0
        {
            let cloned = clone_compact_meta(&ov.meta)?;
            meta.inner_instructions = cloned.inner_instructions;
            flags |=
                ARCHIVE_V2_TX_FLAG_HAS_INNER_IX | ARCHIVE_V3_TX_FLAG_INNER_IX_REPLAY_BACKFILLED;
            stats.merged_any = true;
            stats.inner_ix = true;
        }
        if meta.logs.is_none()
            && ov.meta.logs.is_some()
            && ov.field_mask & ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED != 0
        {
            let cloned = clone_compact_meta(&ov.meta)?;
            meta.logs = cloned.logs;
            flags |= ARCHIVE_V2_TX_FLAG_HAS_LOGS | ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED;
            stats.merged_any = true;
            stats.logs = true;
        }
        if meta.pre_token_balances.is_empty()
            && meta.post_token_balances.is_empty()
            && (!ov.meta.pre_token_balances.is_empty() || !ov.meta.post_token_balances.is_empty())
            && ov.field_mask & ARCHIVE_V3_TX_FLAG_TOKEN_BALANCES_REPLAY_BACKFILLED != 0
        {
            let cloned = clone_compact_meta(&ov.meta)?;
            meta.pre_token_balances = cloned.pre_token_balances;
            meta.post_token_balances = cloned.post_token_balances;
            flags |= ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES
                | ARCHIVE_V3_TX_FLAG_TOKEN_BALANCES_REPLAY_BACKFILLED;
            stats.merged_any = true;
            stats.token_balances = true;
        }
    }

    Ok((Some(meta), flags, stats))
}

fn clone_compact_meta(meta: &CompactMetaV1) -> Result<CompactMetaV1> {
    let bytes = wincode::config::serialize(meta, wincode_leb128_config())?;
    Ok(wincode::config::deserialize(
        &bytes,
        wincode_leb128_config(),
    )?)
}

fn shift_recent_blockhash(msg: &mut ArchiveV2HotMessagePayload, shift: i32) {
    if shift == 0 {
        return;
    }
    let bh = match msg {
        ArchiveV2HotMessagePayload::Legacy(m) => &mut m.recent_blockhash,
        ArchiveV2HotMessagePayload::V0(m) => &mut m.recent_blockhash,
        ArchiveV2HotMessagePayload::V1(m) => &mut m.recent_blockhash,
    };
    if let OwnedCompactRecentBlockhash::Id(id) = bh
        && *id >= 0
    {
        *id += shift;
    }
}

fn msg_instructions(msg: &ArchiveV2HotMessagePayload) -> &[ArchiveV2HotInstruction] {
    match msg {
        ArchiveV2HotMessagePayload::Legacy(m) => &m.instructions,
        ArchiveV2HotMessagePayload::V0(m) => &m.instructions,
        ArchiveV2HotMessagePayload::V1(m) => &m.instructions,
    }
}

fn resolve_src_pubkey(src_registry: &[[u8; 32]], pk: &CompactPubkey) -> Result<[u8; 32]> {
    match pk {
        CompactPubkey::Id(id) => {
            let idx = usize::try_from(*id)
                .ok()
                .and_then(|v| v.checked_sub(1))
                .context("pubkey ID zero is reserved")?;
            src_registry
                .get(idx)
                .copied()
                .with_context(|| format!("source pubkey ID {id} out of range"))
        }
        CompactPubkey::Raw(bytes) => Ok(*bytes),
    }
}

fn region_slice<'a>(buf: &'a [u8], offset: u32, len: u32, label: &str) -> Result<&'a [u8]> {
    let start = usize::try_from(offset)?;
    let end = start
        .checked_add(usize::try_from(len)?)
        .context("region overflow")?;
    buf.get(start..end)
        .with_context(|| format!("{label} region {start}..{end} out of bounds {}", buf.len()))
}

#[allow(clippy::too_many_arguments)]
fn normalize_source_block_to_current_wire(
    raw_buf: &mut Vec<u8>,
    slot: u64,
    is_src_v3: bool,
    is_src_compact_v3: bool,
    src_frame0_ctx: Option<ArchiveV3Frame0Context>,
    src_msg_schema: CompactV2MessageSchema,
    car_repair_overlay: Option<&CarRepairOverlay>,
    src_reg_keys: &[[u8; 32]],
    dec_scratch: &mut V3DecodeScratch,
) -> Result<()> {
    let mut blob = if is_src_compact_v3 || is_v3_frame0(raw_buf) {
        decode_v3_concat_uncompressed_with_keys_and_scratch(
            raw_buf,
            src_frame0_ctx,
            true,
            true,
            Some(V3KeySource::PostRemapRegistry(keys_as_bytes(src_reg_keys))),
            dec_scratch,
        )
        .map_err(anyhow::Error::msg)?
        .1
    } else if is_src_v3 {
        deserialize_archive_v3_hot_block_blob(raw_buf)?
    } else {
        deserialize_archive_v2_hot_block_blob(raw_buf)?
    };
    if let Some(car_ov) = car_repair_overlay
        && car_ov.has_slot(slot)
    {
        let _ = car_ov
            .apply_to_hot_block(slot, &mut blob, |pk| resolve_src_pubkey(src_reg_keys, pk))?;
    }
    let mut new_rows = Vec::with_capacity(blob.tx_rows.len());
    let mut new_msg = Vec::with_capacity(blob.message_bytes.len());
    let mut new_meta = Vec::with_capacity(blob.metadata_bytes.len());

    for tx in &blob.tx_rows {
        ensure!(
            tx.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK == 0,
            "slot {slot} tx {} uses TX_RAW_FALLBACK which is forbidden in Canonical V3",
            tx.tx_index
        );
        ensure!(
            tx.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK == 0,
            "slot {slot} tx {} uses METADATA_RAW_FALLBACK which is forbidden in Canonical V3",
            tx.tx_index
        );
        let msg_slice = region_slice(
            &blob.message_bytes,
            tx.message_offset,
            tx.message_len,
            "message",
        )?;
        let meta_slice = region_slice(
            &blob.metadata_bytes,
            tx.metadata_offset,
            tx.metadata_len,
            "metadata",
        )?;
        let msg = decode_compact_v2_message(src_msg_schema, msg_slice)?;
        let enc_msg = wincode::config::serialize(&msg, wincode_leb128_config())?;
        let has_compact_vote = msg_instructions(&msg).iter().any(|ix| {
            matches!(
                ix.data,
                ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(_)
                    | ArchiveV2HotInstructionData::VoteCompactUpdateVoteStateSwitch { .. }
                    | ArchiveV2HotInstructionData::VoteTowerSync(_)
                    | ArchiveV2HotInstructionData::VoteTowerSyncSwitch { .. }
            )
        });
        let (merged_meta_opt, mut new_flags, _) =
            build_merged_metadata(meta_slice, tx.flags, None, slot, tx.tx_index, false, false)?;
        if has_compact_vote {
            new_flags |= ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX;
        } else {
            new_flags &= !ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX;
        }
        let enc_meta = if let Some(meta) = merged_meta_opt {
            wincode::config::serialize(&meta, wincode_leb128_config())?
        } else {
            Vec::new()
        };
        let message_offset = u32::try_from(new_msg.len())?;
        let message_len = u32::try_from(enc_msg.len())?;
        new_msg.extend_from_slice(&enc_msg);
        let metadata_offset = u32::try_from(new_meta.len())?;
        let metadata_len = u32::try_from(enc_meta.len())?;
        new_meta.extend_from_slice(&enc_meta);
        new_rows.push(ArchiveV2HotTxRow {
            tx_index: tx.tx_index,
            flags: new_flags,
            message_offset,
            message_len,
            metadata_offset,
            metadata_len,
            signature_count: tx.signature_count,
            reserved: [0; 3],
        });
    }
    blob.tx_rows = new_rows;
    blob.message_bytes = new_msg;
    blob.metadata_bytes = new_meta;
    *raw_buf = serialize_archive_v3_hot_block_blob(&blob)?;
    Ok(())
}

struct FirstSeenTrack {
    entries: Vec<([u8; 32], u64)>,
    index: HashMap<[u8; 32], usize>,
}

impl FirstSeenTrack {
    fn with_capacity(cap: usize) -> Self {
        Self {
            entries: Vec::with_capacity(cap),
            index: HashMap::with_capacity(cap),
        }
    }

    #[inline]
    fn record(&mut self, key: [u8; 32], eligible: bool) {
        if let Some(&idx) = self.index.get(&key) {
            if eligible {
                self.entries[idx].1 = self.entries[idx].1.saturating_add(1);
            }
        } else {
            let idx = self.entries.len();
            self.index.insert(key, idx);
            self.entries.push((key, u64::from(eligible)));
        }
    }

    fn into_entries(self) -> Vec<([u8; 32], u64)> {
        self.entries
    }
}

struct KeyCountVisitor<'a> {
    src_registry: &'a [[u8; 32]],
    src_id_counts: &'a mut [u64],
    src_id_seen: &'a mut [u8],
    extra_counts: &'a mut HashMap<[u8; 32], u64>,
    first_seen: Option<&'a mut FirstSeenTrack>,
}

impl ArchiveV2WireRewriteVisitor for KeyCountVisitor<'_> {
    type Checkpoint = ();

    fn checkpoint(&mut self) -> Self::Checkpoint {}

    fn rewrite_pubkey(
        &mut self,
        pubkey: CompactPubkey,
        class: ArchiveV2WireReferenceClass,
    ) -> Result<CompactPubkey> {
        let eligible = class == ArchiveV2WireReferenceClass::Eligible;
        if let Some(ref mut track) = self.first_seen {
            let key = resolve_src_pubkey(self.src_registry, &pubkey)?;
            track.record(key, eligible);
            return Ok(pubkey);
        }
        match pubkey {
            CompactPubkey::Id(id) => {
                let idx = usize::try_from(id)
                    .ok()
                    .and_then(|v| v.checked_sub(1))
                    .context("pubkey ID zero is reserved")?;
                ensure!(
                    idx < self.src_id_counts.len(),
                    "source pubkey ID {id} out of range"
                );
                self.src_id_seen[idx] = 1;
                if eligible {
                    self.src_id_counts[idx] += 1;
                }
            }
            CompactPubkey::Raw(bytes) => {
                let entry = self.extra_counts.entry(bytes).or_insert(0);
                if eligible {
                    *entry += 1;
                }
            }
        }
        Ok(pubkey)
    }

    fn rollback(&mut self, _checkpoint: Self::Checkpoint) {}
}

struct KeyRemapVisitor<'a> {
    src_registry: &'a [[u8; 32]],
    new_mphf: &'a KeyIndex,
}

impl ArchiveV2WireRewriteVisitor for KeyRemapVisitor<'_> {
    type Checkpoint = ();

    fn checkpoint(&mut self) -> Self::Checkpoint {}

    fn rewrite_pubkey(
        &mut self,
        pubkey: CompactPubkey,
        _class: ArchiveV2WireReferenceClass,
    ) -> Result<CompactPubkey> {
        let resolved = resolve_src_pubkey(self.src_registry, &pubkey)?;
        let new_id = self
            .new_mphf
            .lookup(&resolved)
            .context("resolved key missing from sorted MPHF registry")?;
        Ok(CompactPubkey::Id(new_id))
    }

    fn rollback(&mut self, _checkpoint: Self::Checkpoint) {}
}

struct LockstepPohRewriter {
    reader: BufReader<File>,
    src_pos: u64,
    src_last_evict: u64,
    writer: ArchiveV3PohWriter<DontNeedWriter>,
    poh_schema: PohRecordSchema,
    frame_buf: Vec<u8>,
    total_entries: u64,
}

impl LockstepPohRewriter {
    fn open(src_path: &Path, dst_path: &Path, epoch: u64) -> Result<Self> {
        let src_f =
            File::open(src_path).with_context(|| format!("open PoH {}", src_path.display()))?;
        advise_file_sequential(&src_f);
        let mut reader = BufReader::with_capacity(SIDECAR_BUF_CAPACITY, src_f);
        let mut head = [0u8; 40];
        let head_read = reader.read(&mut head)?;
        let src_pos = if head_read == 40 && is_poh_v3_header(&head) {
            let hdr = decode_poh_v3_header(&head)?;
            ensure!(hdr.epoch == epoch, "source BZPOH001 epoch mismatch");
            40u64
        } else {
            reader.seek(SeekFrom::Start(0))?;
            0u64
        };
        let dst_writer = DontNeedWriter::new(
            File::create(dst_path).with_context(|| format!("create PoH {}", dst_path.display()))?,
            SIDECAR_BUF_CAPACITY,
            4096,
        );
        let writer = ArchiveV3PohWriter::create(dst_writer, epoch)?;
        Ok(Self {
            reader,
            src_pos,
            src_last_evict: 0,
            writer,
            poh_schema: PohRecordSchema::Current,
            frame_buf: Vec::with_capacity(64 << 10),
            total_entries: 0,
        })
    }

    fn process_block(
        &mut self,
        idx: usize,
        row: &ArchiveV2HotBlockIndexRow,
        tx_count: u32,
        expected_total_sigs: u32,
        sig_counts: &[u8],
    ) -> Result<()> {
        ensure!(
            read_leb_frame_into(&mut self.reader, &mut self.frame_buf)?,
            "poh.wincode truncated before block {idx}"
        );
        self.src_pos += self.frame_buf.len() as u64 + 4;
        if self.src_pos.saturating_sub(self.src_last_evict) >= DONTNEED_FLUSH_BYTES {
            advise_file_dontneed_range(
                self.reader.get_ref(),
                self.src_last_evict,
                self.src_pos - self.src_last_evict,
            );
            self.src_last_evict = self.src_pos;
        }
        let prev_schema = self.poh_schema;
        let mut rec =
            deserialize_archive_v2_poh_record_with_schema(&self.frame_buf, &mut self.poh_schema)
                .or_else(|_| decode_poh_historical_config(&self.frame_buf, &mut self.poh_schema))
                .with_context(|| format!("decode PoH record {idx} slot {}", row.slot))?;
        ensure!(
            rec.block_id == row.block_id && rec.slot == row.slot,
            "PoH record ({}, {}) != index ({}, {})",
            rec.block_id,
            rec.slot,
            row.block_id,
            row.slot
        );
        let sum_tx_counts: u64 = rec.entries.iter().map(|e| u64::from(e.tx_count)).sum();
        ensure!(
            sum_tx_counts == u64::from(tx_count),
            "PoH tx_count sum {sum_tx_counts} != block tx_count {tx_count}"
        );
        let sum_sig_counts: u64 = rec
            .entries
            .iter()
            .map(|e| u64::from(e.signature_count))
            .sum();
        let needs_derive = prev_schema == PohRecordSchema::LegacyNoSignatureCount
            || self.poh_schema == PohRecordSchema::LegacyNoSignatureCount
            || (expected_total_sigs > 0 && sum_sig_counts == 0);
        if needs_derive {
            let mut tx_pos = 0usize;
            for entry in &mut rec.entries {
                let n = entry.tx_count as usize;
                let entry_sigs: u64 = sig_counts[tx_pos..tx_pos + n]
                    .iter()
                    .map(|&s| u64::from(s))
                    .sum();
                entry.signature_count = u32::try_from(entry_sigs)?;
                tx_pos += n;
            }
        } else {
            ensure!(
                sum_sig_counts == u64::from(expected_total_sigs),
                "PoH signature_count sum {sum_sig_counts} != block signature_count {expected_total_sigs}"
            );
        }
        self.total_entries += rec.entries.len() as u64;
        self.writer.write_record(&rec)?;
        Ok(())
    }

    fn finish(mut self) -> Result<u64> {
        ensure!(
            !read_leb_frame_into(&mut self.reader, &mut self.frame_buf)?,
            "extra trailing records in source poh.wincode"
        );
        if self.src_pos > self.src_last_evict {
            advise_file_dontneed_range(
                self.reader.get_ref(),
                self.src_last_evict,
                self.src_pos - self.src_last_evict,
            );
        }
        let (inner, _hdr) = self.writer.finish()?;
        let _ = inner.finish_and_evict()?;
        Ok(self.total_entries)
    }
}

fn decode_poh_historical_config(
    frame: &[u8],
    schema: &mut PohRecordSchema,
) -> Result<WincodeArchiveV2PohRecord> {
    if let Ok(rec) = wincode::config::deserialize::<WincodeArchiveV2PohRecord, _>(
        frame,
        historical_source_wincode_leb128_config(),
    ) {
        *schema = PohRecordSchema::Current;
        return Ok(rec);
    }
    let legacy = wincode::config::deserialize::<WincodeArchiveV2PohRecordLegacyNoSignatureCount, _>(
        frame,
        historical_source_wincode_leb128_config(),
    )?;
    *schema = PohRecordSchema::LegacyNoSignatureCount;
    Ok(legacy.into())
}

/// Zero-alloc canonical LEB128 validator for a serialized `WincodeArchiveV2ShreddingRecord`
/// (`block_id: u32`, `slot: u64`, `shredding: Vec<(entry_end_idx: i64, shred_end_idx: i64)>`).
/// Returns `true` iff `buf` is strictly canonical wincode LEB128 and matches `(exp_block_id, exp_slot)`.
#[inline]
fn fast_validate_canonical_shredding_frame(buf: &[u8], exp_block_id: u32, exp_slot: u64) -> bool {
    #[inline(always)]
    fn read_u32_canon(r: &mut &[u8]) -> Option<u32> {
        let s = *r;
        let &b0 = s.first()?;
        if b0 < 0x80 {
            *r = &s[1..];
            return Some(u32::from(b0));
        }
        let mut val = u32::from(b0 & 0x7f);
        let max_i = s.len().min(5);
        for i in 1..max_i {
            let b = s[i];
            if i == 4 && b > 0x0f {
                return None;
            }
            val |= u32::from(b & 0x7f) << (i * 7);
            if b < 0x80 {
                if b == 0 {
                    return None;
                }
                *r = &s[i + 1..];
                return Some(val);
            }
        }
        None
    }
    #[inline(always)]
    fn read_u64_canon(r: &mut &[u8]) -> Option<u64> {
        let s = *r;
        let &b0 = s.first()?;
        if b0 < 0x80 {
            *r = &s[1..];
            return Some(u64::from(b0));
        }
        let mut val = u64::from(b0 & 0x7f);
        let max_i = s.len().min(10);
        for i in 1..max_i {
            let b = s[i];
            if i == 9 && b > 1 {
                return None;
            }
            val |= u64::from(b & 0x7f) << (i * 7);
            if b < 0x80 {
                if b == 0 {
                    return None;
                }
                *r = &s[i + 1..];
                return Some(val);
            }
        }
        None
    }

    let mut r = buf;
    let Some(block_id) = read_u32_canon(&mut r) else {
        return false;
    };
    if block_id != exp_block_id {
        return false;
    }
    let Some(slot) = read_u64_canon(&mut r) else {
        return false;
    };
    if slot != exp_slot {
        return false;
    }
    let Some(count) = read_u64_canon(&mut r) else {
        return false;
    };
    let Some(total_varints) = usize::try_from(count).ok().and_then(|c| c.checked_mul(2)) else {
        return false;
    };
    if total_varints > r.len() {
        return false;
    }
    for _ in 0..total_varints {
        if read_u64_canon(&mut r).is_none() {
            return false;
        }
    }
    r.is_empty()
}

fn rewrite_shredding_v3(
    src_path: &Path,
    dst_path: &Path,
    epoch: u64,
    index_rows: &[ArchiveV2HotBlockIndexRow],
) -> Result<(u64, String)> {
    let src_f = File::open(src_path)?;
    advise_file_sequential(&src_f);
    let mut reader = BufReader::with_capacity(SIDECAR_BUF_CAPACITY, src_f);
    let mut head = [0u8; 32];
    let head_read = reader.read(&mut head)?;
    let mut src_pos = if head_read == 32 && is_shredding_v3_header(&head) {
        let hdr = decode_shredding_v3_header(&head)?;
        ensure!(hdr.epoch == epoch, "source BZSHR001 epoch mismatch");
        32u64
    } else {
        reader.seek(SeekFrom::Start(0))?;
        0u64
    };
    let mut src_last_evict = 0u64;

    let mut dst_writer = DontNeedWriter::new(File::create(dst_path)?, SIDECAR_BUF_CAPACITY, 0);
    let mut hasher = Sha256::new();
    let mut bytes_written = 0u64;
    let final_hdr = blockzilla_archive_v2::encode_shredding_v3_header(
        &blockzilla_archive_v2::ArchiveV3ShreddingHeader {
            version: blockzilla_archive_v2::ARCHIVE_V3_SHREDDING_VERSION,
            header_len: blockzilla_archive_v2::ARCHIVE_V3_SHREDDING_HEADER_LEN as u16,
            flags: 0,
            epoch,
            block_count: index_rows.len() as u64,
        },
    );
    hasher.update(&final_hdr);
    bytes_written += final_hdr.len() as u64;
    dst_writer.write_all(&final_hdr)?;

    let mut frame_buf = Vec::with_capacity(16 << 10);
    let mut fallback_buf = Vec::with_capacity(16 << 10);
    let mut len_buf = [0u8; 5];
    let mut prev_slot: Option<u64> = None;
    for (idx, row) in index_rows.iter().enumerate() {
        ensure!(
            u64::from(row.block_id) == idx as u64,
            "shredding V3 block_id {} != expected {idx}",
            row.block_id
        );
        if let Some(prev) = prev_slot {
            ensure!(
                row.slot > prev,
                "shredding V3 slot {} is not strictly after {prev}",
                row.slot
            );
        }
        prev_slot = Some(row.slot);
        ensure!(
            read_leb_frame_into(&mut reader, &mut frame_buf)?,
            "shredding.wincode truncated before block {idx}"
        );
        src_pos += frame_buf.len() as u64 + 4;
        if src_pos.saturating_sub(src_last_evict) >= DONTNEED_FLUSH_BYTES {
            advise_file_dontneed_range(reader.get_ref(), src_last_evict, src_pos - src_last_evict);
            src_last_evict = src_pos;
        }
        let payload: &[u8] =
            if fast_validate_canonical_shredding_frame(&frame_buf, row.block_id, row.slot) {
                &frame_buf
            } else {
                let rec: WincodeArchiveV2ShreddingRecord =
                    wincode::config::deserialize(&frame_buf, wincode_leb128_config())
                        .or_else(|_| {
                            wincode::config::deserialize(
                                &frame_buf,
                                historical_source_wincode_leb128_config(),
                            )
                        })
                        .with_context(|| format!("decode shredding record {idx}"))?;
                ensure!(
                    rec.block_id == row.block_id && rec.slot == row.slot,
                    "shredding record ({}, {}) != index ({}, {})",
                    rec.block_id,
                    rec.slot,
                    row.block_id,
                    row.slot
                );
                fallback_buf.clear();
                wincode::config::serialize_into(&mut fallback_buf, &rec, wincode_leb128_config())
                    .with_context(|| format!("re-encode shredding record {idx}"))?;
                &fallback_buf
            };
        let mut v = u32::try_from(payload.len()).context("shredding frame exceeds u32::MAX")?;
        let mut n = 0usize;
        while v >= 0x80 {
            len_buf[n] = ((v as u8) & 0x7f) | 0x80;
            v >>= 7;
            n += 1;
        }
        len_buf[n] = v as u8;
        n += 1;
        hasher.update(&len_buf[..n]);
        hasher.update(payload);
        bytes_written += (n + payload.len()) as u64;
        dst_writer.write_all(&len_buf[..n])?;
        dst_writer.write_all(payload)?;
    }
    ensure!(
        !read_leb_frame_into(&mut reader, &mut frame_buf)?,
        "extra trailing records in source shredding.wincode"
    );
    if src_pos > src_last_evict {
        advise_file_dontneed_range(reader.get_ref(), src_last_evict, src_pos - src_last_evict);
    }
    let _ = dst_writer.finish_and_evict()?;
    Ok((bytes_written, hex::encode(hasher.finalize())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_u32_varint(out: &mut Vec<u8>, mut v: u32) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    #[test]
    fn i5_default_message_schema_table_selects_may24_only_for_mainnet_epochs_0_to_2() {
        for ep in 0..=2 {
            assert_eq!(
                default_message_schema_for_epoch("mainnet-beta", ep),
                CompactV2MessageSchema::May24PreUnknownFallbacks
            );
        }
        for ep in [3, 100, 500, 1100] {
            assert_eq!(
                default_message_schema_for_epoch("mainnet-beta", ep),
                CompactV2MessageSchema::Current
            );
        }
        assert_eq!(
            default_message_schema_for_epoch("devnet", 0),
            CompactV2MessageSchema::Current
        );
    }

    #[test]
    fn i3_missing_log_epoch_table_matches_exact_seven_mainnet_epochs() {
        assert_eq!(
            MAINNET_EMPTY_LOGS_AS_ABSENT_EPOCHS,
            [150, 151, 152, 154, 155, 157, 289]
        );
        assert_eq!(MAINNET_EMPTY_INNER_IX_AS_ABSENT_EPOCHS, [157]);
        // Epochs 96..=125 have genuine empty vote log lists and must NOT be listed.
        for ep in 96..=125 {
            assert!(!MAINNET_EMPTY_LOGS_AS_ABSENT_EPOCHS.contains(&ep));
        }
    }

    #[test]
    fn d2_partial_gap_epochs_and_empty_logs_inner_ix_detection() {
        assert_eq!(MAINNET_PARTIAL_GAP_EPOCHS, [148, 156, 158]);
        let empty_meta = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![10_000, 0],
            post_balances: vec![5_000, 0],
            inner_instructions: Some(vec![]),
            logs: Some(blockzilla_compact::CompactLogStream {
                events: vec![],
                strings: blockzilla_primitives::StringTable::default(),
                data: blockzilla_compact::DataTable::default(),
            }),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: None,
            cost_units: None,
        };
        let empty_meta_bytes =
            wincode::config::serialize(&empty_meta, wincode_leb128_config()).unwrap();
        let make_blob = |meta_bytes: Vec<u8>, flags: u32| ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: 148 * 432_000,
                parent_slot: 148 * 432_000 - 1,
                blockhash_id: 1,
                previous_blockhash_id: 0,
                block_time: Some(1_600_000_000),
                block_height: Some(1),
                rewards: None,
            },
            tx_count: 1,
            tx_rows: vec![ArchiveV2HotTxRow {
                tx_index: 0,
                flags,
                message_offset: 0,
                message_len: 0,
                metadata_offset: 0,
                metadata_len: meta_bytes.len() as u32,
                signature_count: 1,
                reserved: [0; 3],
            }],
            message_bytes: vec![],
            metadata_bytes: meta_bytes,
            consensus_block_id: None,
            block_markers: vec![],
        };

        // Block with `Some([])` logs + `Some([])` inner_instructions is detected as a partial gap.
        let gap_blob = make_blob(empty_meta_bytes, ARCHIVE_V2_TX_FLAG_HAS_METADATA);
        assert_eq!(
            hot_block_empty_logs_and_inner_ix_gaps(&gap_blob).unwrap(),
            (true, true)
        );

        // Block with a real log line is NOT a log gap (though its empty inner_ix list is still empty).
        let mut with_log = empty_meta;
        with_log.logs = Some(blockzilla_compact::CompactLogStream {
            events: vec![blockzilla_compact::LogEvent::LogTruncated],
            strings: blockzilla_primitives::StringTable::default(),
            data: blockzilla_compact::DataTable::default(),
        });
        let non_gap_bytes = wincode::config::serialize(&with_log, wincode_leb128_config()).unwrap();
        let non_gap_blob = make_blob(
            non_gap_bytes,
            ARCHIVE_V2_TX_FLAG_HAS_METADATA | ARCHIVE_V2_TX_FLAG_HAS_LOGS,
        );
        assert_eq!(
            hot_block_empty_logs_and_inner_ix_gaps(&non_gap_blob).unwrap(),
            (false, true)
        );
    }

    #[test]
    fn i5_seed_selection_tie_breaks_deterministically_by_count_desc_then_key_bytes_asc() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let entries = [
            ([0x30u8; 32], 10u32),
            ([0x10u8; 32], 10u32),
            ([0x20u8; 32], 10u32),
            ([0xffu8; 32], 50u32),
            ([0x05u8; 32], 5u32),
        ];
        // Write in one order into dir_a and reverse order into dir_b (simulating V2 vs V3 order).
        for (dir, rev) in [(dir_a.path(), false), (dir_b.path(), true)] {
            let mut reg = Vec::new();
            let mut cnt = Vec::new();
            let iter: Vec<_> = if rev {
                entries.iter().rev().copied().collect()
            } else {
                entries.to_vec()
            };
            for (k, c) in iter {
                reg.extend_from_slice(&k);
                write_u32_varint(&mut cnt, c);
            }
            std::fs::write(dir.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE), &reg).unwrap();
            std::fs::write(dir.join(ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE), &cnt).unwrap();
        }
        let (keys_a, prov_a) = load_prev_epoch_top_seed_keys(dir_a.path(), 799, 3).unwrap();
        let (keys_b, prov_b) = load_prev_epoch_top_seed_keys(dir_b.path(), 799, 3).unwrap();
        assert_eq!(keys_a, keys_b);
        assert_eq!(prov_a, prov_b);
        assert_eq!(keys_a, vec![[0xffu8; 32], [0x10u8; 32], [0x20u8; 32]]);
    }

    #[test]
    fn i5_seed_loader_fails_closed_when_registry_or_counts_missing() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_prev_epoch_top_seed_keys(dir.path(), 799, 16).is_err());
        std::fs::write(dir.path().join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE), [1u8; 32]).unwrap();
        assert!(load_prev_epoch_top_seed_keys(dir.path(), 799, 16).is_err());
    }

    #[test]
    fn i11_fsync_dir_files_and_dir_succeeds_before_atomic_rename() {
        let root = tempfile::tempdir().unwrap();
        let stage = root.path().join(".stage");
        let target = root.path().join("epoch-1");
        std::fs::create_dir_all(&stage).unwrap();
        std::fs::write(stage.join("a.bin"), b"hello").unwrap();
        fsync_dir_files_and_dir(&stage).unwrap();
        std::fs::rename(&stage, &target).unwrap();
        fsync_parent_dir(&target).unwrap();
        assert_eq!(std::fs::read(target.join("a.bin")).unwrap(), b"hello");
    }
}
