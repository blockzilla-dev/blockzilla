use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use blockzilla_archive_v2::{
    ARCHIVE_V2_BLOCK_INDEX_FILE, ARCHIVE_V2_BLOCKHASH_INDEX_V3_FILE,
    ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE, ARCHIVE_V2_BLOCKS_FILE,
    ARCHIVE_V2_GENERATION_MANIFEST_FILE, ARCHIVE_V2_GENESIS_BIN_FILE, ARCHIVE_V2_POH_FILE,
    ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE, ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_FILE, ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE,
    ARCHIVE_V2_SHREDDING_FILE, ARCHIVE_V2_SIGNATURES_FILE, ARCHIVE_V2_SKIPPED_SLOTS_FILE,
    ARCHIVE_V2_TX_FLAG_HAS_INNER_IX, ARCHIVE_V2_TX_FLAG_HAS_LOGS, ARCHIVE_V2_TX_FLAG_HAS_METADATA,
    ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES, ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
    ARCHIVE_V3_BLOCKS_FILE, ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE,
    ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_SCHEMA_VERSION,
    ARCHIVE_V3_ENCODER_RULES_V5_DEFINITIVE, ARCHIVE_V3_ENCODER_RULES_V6_DEFINITIVE,
    ARCHIVE_V3_FRAME0_VERSION_V4, ARCHIVE_V3_FRAME0_VERSION_V5, ARCHIVE_V3_FRAME0_VERSION_V6,
    ARCHIVE_V3_GENERATION_FORMAT_VERSION, ARCHIVE_V3_GENERATION_MANIFEST_SCHEMA_VERSION,
    ARCHIVE_V3_HOT_INDEX_VERSION, ARCHIVE_V3_REGISTRY_ORDER_FIRST_SEEN,
    ARCHIVE_V3_REGISTRY_ORDER_USAGE_SORTED, ARCHIVE_V3_SLOT_OFFSETS_FILE,
    ARCHIVE_V3_TX_FLAG_INNER_IX_REPLAY_BACKFILLED, ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED,
    ARCHIVE_V3_TX_FLAG_METADATA_REPLAY_BACKFILLED,
    ARCHIVE_V3_TX_FLAG_TOKEN_BALANCES_REPLAY_BACKFILLED, ArchiveV3GenerationManifest,
    ArchiveV3PohReader, ArchiveV3ShreddingReader, ArchiveV3SlotOffsetsEntry,
    ArchiveV3SlotOffsetsHeader, BLOCK_TIME_GAP_FILE, FRAME0_SIDECAR_DATA,
    FRAME0_SIDECAR_V3_HEADER_LEN, V3DecodeScratch, V3Frame0VerifyScratch, V3KeySource,
    V6BlockContext, V6DecodeScratch, V6Frame0VerifyScratch, archive_v3_blocks_file_name,
    archive_v3_blocks_shard_file_name, canonical_v3_required_files,
    compute_archive_v3_generation_digest, decode_archive_v2_historical_source_metadata_owned,
    decode_frame0_v3_header, decode_merged_blockhash_registry_header_v3,
    decode_v3_concat_uncompressed_with_keys_and_scratch,
    decode_v3_concat_uncompressed_with_scratch, decode_v6_frame_c_consensus_only, decode_v6_frame0,
    decode_v6_frames_to_hot_block_into, decode_vote_hash_registry_header_v2,
    definitive_v3_nas_required_files_for_shards, deserialize_archive_v2_hot_block_blob,
    deserialize_archive_v3_hot_block_blob, empty_hot_block_blob, frame0_v3_data_offset,
    frame0_v3_expected_file_len, hot_block_empty_logs_and_inner_ix_gaps,
    hot_block_has_incomplete_metadata, hot_block_is_empty_logs_and_inner_ix_gap,
    interleave_sigs_by_vote_bitmap, is_canonical_v3_allowed_file, is_definitive_v3_allowed_file,
    is_merged_blockhash_registry_v3, is_v3_frame0, is_valid_archive_v3_zstd_level,
    is_vote_hash_registry_v2, parse_archive_v3_blocks_shard_file_name, parse_slot_offsets_v3_file,
    read_archive_hot_block_index_file_with_version, read_block_time_gap_sidecar,
    read_skipped_slot_map, slot_offsets_v3_shard_lengths, split_v6_frame_c_compressed,
    verify_v3_frame0_filters_against_block_with_scratch,
    verify_v6_frame0_filters_against_block_with_scratch,
};
use blockzilla_compact::{CompactMetaV1, CompactReward, CompactTokenBalance, render_logs};
use blockzilla_compact_v2_reader::{
    ArchiveReader as CompactArchiveReader, ArchiveSignatureConfig, BlockhashResolver,
    COMPACT_V2_CURRENT_MESSAGE_SCHEMA_MARKER_FILE, COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_FILE,
    CompactV2MessageSchema, HashVerification, MAX_ORDERED_PARALLEL_DECODE_WORKERS,
    MmapPubkeyRegistry, OpenOptions, PinnedLocalRangeSource as CompactPinnedSource,
    PreviousBlockhashTail, PreviousBlockhashTailSchema, PubkeySliceResolver,
    SignedMessageStreamMode, SignedMessageStreamOutcome, SignedMessageStreamScratch,
    TrustedGenerationIdentity, VoteHashRegistry, VoteHashResolver, advise_file_dontneed_range,
    advise_file_sequential,
    archive_integrity::{
        ArchiveIntegrityConfig, PohProtocolBounds, PohSidecarSchema, verify_archive_v2_integrity,
    },
    detect_previous_blockhash_tail, stream_compact_v2_signed_message, verify_archive_v2_signatures,
    verify_ed25519_signatures,
};
use blockzilla_primitives::{CompactPubkey, PubkeyResolver, wincode_leb128_config};
use blockzilla_read_sdk::{
    ArchiveReader as ReadSdkArchiveReader, HashVerification as SdkHashVerification,
    OpenOptions as SdkOpenOptions, PinnedLocalRangeSource as SdkPinnedSource,
};
use blockzilla_registry::FileBackedKeyIndex;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::audit::{infer_epoch_from_dir, sha256_hex_file};
use crate::upgrade::{
    SourceMessageSchemaOverride, check_usage_sorted_streaming, default_message_schema_for_epoch,
    hash_files_parallel, validate_registry_counts_len_streaming,
};

#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub target: PathBuf,
    pub epoch: Option<u64>,
    pub slots_per_epoch: Option<u64>,
    pub prev_epoch_dir: Option<PathBuf>,
    pub compare_v2_source: Option<PathBuf>,
    pub verify_ed25519: bool,
    /// Optional uniform parallel Ed25519 sample count (always includes first and last block).
    pub ed25519_sample: Option<usize>,
    /// Worker threads for parallel hashing, PoH, and Ed25519 verification (`0` = auto).
    pub threads: usize,
    pub verify_poh_hashes: bool,
    pub poh_ticks_per_slot: Option<u64>,
    pub poh_hashes_per_tick: Option<u64>,
    pub skip_perm_check: bool,
    pub allow_unsealed: bool,
    pub v2_source_message_schema: SourceMessageSchemaOverride,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            target: PathBuf::new(),
            epoch: None,
            slots_per_epoch: None,
            prev_epoch_dir: None,
            compare_v2_source: None,
            verify_ed25519: false,
            ed25519_sample: None,
            threads: 0,
            verify_poh_hashes: false,
            poh_ticks_per_slot: None,
            poh_hashes_per_tick: None,
            skip_perm_check: false,
            allow_unsealed: false,
            v2_source_message_schema: SourceMessageSchemaOverride::Auto,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    pub epoch: u64,
    pub target: String,
    pub definitive_v3: bool,
    pub shard_count: u16,
    pub block_count: u64,
    pub transaction_count: u64,
    pub zstd_level: i32,
    pub compact_hot_payload: bool,
    pub registry_order: String,
    pub sealed: bool,
    pub generation_digest: String,
    pub compact_reader_canonical_v3: bool,
    pub read_sdk_canonical_v3: bool,
    pub tower_sync_canonical: bool,
    pub has_replay_backfilled_metadata: bool,
    pub ed25519_verified: bool,
    #[serde(default)]
    pub ed25519_blocks_verified: u64,
    pub poh_hashes_verified: bool,
    pub source_parity_verified: bool,
}

#[derive(Debug, Clone)]
pub struct SealOptions {
    pub target: PathBuf,
    pub epoch: Option<u64>,
    pub slots_per_epoch: Option<u64>,
    pub cluster_id: String,
    pub generation_id: Option<String>,
    pub prev_epoch_dir: Option<PathBuf>,
    pub verify_poh_hashes: bool,
    pub poh_ticks_per_slot: Option<u64>,
    pub poh_hashes_per_tick: Option<u64>,
    pub force: bool,
}

impl Default for SealOptions {
    fn default() -> Self {
        Self {
            target: PathBuf::new(),
            epoch: None,
            slots_per_epoch: None,
            cluster_id: "mainnet-beta".to_owned(),
            generation_id: None,
            prev_epoch_dir: None,
            verify_poh_hashes: false,
            poh_ticks_per_slot: None,
            poh_hashes_per_tick: None,
            force: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealReport {
    pub epoch: u64,
    pub target: String,
    pub definitive_v3: bool,
    pub shard_count: u16,
    pub block_count: u64,
    pub zstd_level: i32,
    pub compact_hot_payload: bool,
    pub registry_order: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub poh_hashes_verified: bool,
    pub generation_digest: String,
}

pub fn seal_epoch(options: SealOptions) -> Result<SealReport> {
    ensure!(
        options.target.is_dir(),
        "target directory {} does not exist",
        options.target.display()
    );
    let is_definitive = options.target.join(ARCHIVE_V3_SLOT_OFFSETS_FILE).exists();
    let manifest_filename = if is_definitive {
        ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE
    } else {
        ARCHIVE_V2_GENERATION_MANIFEST_FILE
    };
    let manifest_path = options.target.join(manifest_filename);
    if manifest_path.exists() && !options.force {
        anyhow::bail!(
            "{} already exists (pass --force to re-seal)",
            manifest_path.display()
        );
    }

    let slots_per_epoch = options.slots_per_epoch.unwrap_or(432_000);
    ensure!(slots_per_epoch > 0, "slots_per_epoch must be positive");

    let (
        epoch,
        has_vote_hashes,
        shard_count,
        expected_blocks_bytes,
        expected_shard_lengths,
        is_definitive_v4,
    ): (u64, bool, u16, u64, Option<Vec<u64>>, bool) = if is_definitive {
        let so_bytes = std::fs::read(options.target.join(ARCHIVE_V3_SLOT_OFFSETS_FILE))?;
        let (so_hdr, so_entries) =
            parse_slot_offsets_v3_file(&so_bytes).map_err(anyhow::Error::msg)?;
        ensure!(
            !so_entries.is_empty(),
            "cannot seal empty Definitive V3 archive"
        );
        let ep = options.epoch.unwrap_or(u64::from(so_hdr.epoch));
        ensure!(
            u64::from(so_hdr.epoch) == ep,
            "BZSLOF3! epoch {} != requested {ep}",
            so_hdr.epoch
        );
        ensure!(
            u64::from(so_hdr.slot_count) == slots_per_epoch,
            "BZSLOF3! slot_count {} != slots_per_epoch {slots_per_epoch}",
            so_hdr.slot_count
        );
        let shard_lens =
            slot_offsets_v3_shard_lengths(&so_hdr, &so_entries).map_err(anyhow::Error::msg)?;
        (
            ep,
            so_hdr.vote_hash_row_len != 0,
            so_hdr.shard_count,
            so_hdr.blocks_bytes,
            Some(shard_lens),
            so_hdr.is_v4(),
        )
    } else {
        let idx_path = options.target.join(ARCHIVE_V2_BLOCK_INDEX_FILE);
        let (idx_ver, index) =
            read_archive_hot_block_index_file_with_version(File::open(&idx_path)?, &idx_path)?;
        ensure!(
            idx_ver == ARCHIVE_V3_HOT_INDEX_VERSION,
            "cannot seal non-V3 index version {idx_ver}"
        );
        ensure!(!index.rows.is_empty(), "cannot seal empty archive");
        ensure!(
            is_valid_archive_v3_zstd_level(index.level),
            "invalid Canonical V3 zstd_level {}",
            index.level
        );
        let ep = options
            .epoch
            .or_else(|| infer_epoch_from_dir(&options.target))
            .unwrap_or_else(|| index.rows[0].slot / slots_per_epoch);
        (ep, true, 0, 0, None, false)
    };
    let generation_id = options
        .generation_id
        .unwrap_or_else(|| format!("canonical-v3-epoch-{epoch}"));

    // Validate directory file set before hashing.
    let mut disk_entries = BTreeSet::new();
    for entry in std::fs::read_dir(&options.target)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == manifest_filename {
            continue;
        }
        ensure!(
            !name.ends_with(".marker"),
            "disallowed marker file present in V3 dir: {name}"
        );
        let allowed = if is_definitive {
            is_definitive_v3_allowed_file(epoch, &name)
        } else {
            is_canonical_v3_allowed_file(epoch, &name)
        };
        ensure!(allowed, "disallowed stray file present in V3 dir: {name}");
        disk_entries.insert(name);
    }
    if is_definitive {
        if shard_count > 0 {
            ensure!(
                !disk_entries.contains(ARCHIVE_V3_BLOCKS_FILE),
                "cannot mix monolithic {ARCHIVE_V3_BLOCKS_FILE} with sharded Definitive V3"
            );
            for name in &disk_entries {
                if let Some(sid) = parse_archive_v3_blocks_shard_file_name(name) {
                    ensure!(
                        sid < shard_count,
                        "stray block shard {name} exceeds BZSLOF3! shard_count {shard_count}"
                    );
                }
            }
        } else {
            for name in &disk_entries {
                ensure!(
                    parse_archive_v3_blocks_shard_file_name(name).is_none(),
                    "unexpected block shard {name} in monolithic Definitive V3 dir"
                );
            }
        }
        for req in definitive_v3_nas_required_files_for_shards(epoch, has_vote_hashes, shard_count)
        {
            ensure!(
                disk_entries.contains(&req),
                "missing required V3 file {req} before sealing"
            );
        }
        if let Some(ref expected_lens) = expected_shard_lengths {
            if shard_count > 0 {
                for (sid, &expected_len) in expected_lens.iter().enumerate() {
                    let shard_name = archive_v3_blocks_shard_file_name(sid as u16);
                    let actual_len = std::fs::metadata(options.target.join(&shard_name))?.len();
                    ensure!(
                        actual_len == expected_len,
                        "{shard_name} length {actual_len} != BZSLOF3! {expected_len}"
                    );
                }
            } else {
                let actual_len =
                    std::fs::metadata(options.target.join(ARCHIVE_V3_BLOCKS_FILE))?.len();
                let expected_len = expected_lens
                    .first()
                    .copied()
                    .unwrap_or(expected_blocks_bytes);
                ensure!(
                    actual_len == expected_len,
                    "{ARCHIVE_V3_BLOCKS_FILE} length {actual_len} != BZSLOF3! {expected_len}"
                );
            }
        }
    } else {
        for req in canonical_v3_required_files(epoch) {
            ensure!(
                disk_entries.contains(req),
                "missing required V3 file {req} before sealing"
            );
        }
    }

    // Structural open without manifest to verify V3 header/index lockstep.
    let compact_reader = open_trusted_v3_reader(
        &options.target,
        &options.cluster_id,
        epoch,
        &generation_id,
        slots_per_epoch,
    )?;
    ensure!(
        compact_reader.is_canonical_v3(),
        "target is not structurally Canonical V3"
    );
    ensure!(
        compact_reader.is_definitive_v3() == is_definitive,
        "reader definitive_v3 detection disagrees with slot_offsets.bin"
    );
    ensure!(
        compact_reader.tower_sync_canonical(),
        "target tower_sync_canonical flag is false"
    );
    ensure!(
        !compact_reader.has_replay_backfilled_metadata(),
        "cannot seal replay-backfilled epoch without provenance; seal during upgrade"
    );

    let block_count = compact_reader.index().rows.len() as u64;
    let is_first_seen = compact_reader.is_first_seen_registry();
    let registry_order = if is_first_seen {
        ARCHIVE_V3_REGISTRY_ORDER_FIRST_SEEN.to_owned()
    } else {
        ensure!(
            check_usage_sorted_streaming(
                &options.target.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE),
                &options.target.join(ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE),
            )?,
            "usage-sorted V3 registry is not strictly sorted"
        );
        ARCHIVE_V3_REGISTRY_ORDER_USAGE_SORTED.to_owned()
    };

    let mut poh_hashes_verified = false;
    if options.verify_poh_hashes {
        verify_poh_chain(
            &compact_reader,
            options.prev_epoch_dir.as_deref(),
            epoch,
            slots_per_epoch,
            block_count,
            options.poh_ticks_per_slot,
            options.poh_hashes_per_tick,
            0,
        )?;
        poh_hashes_verified = true;
    }

    // Compute SHA-256 of every file in parallel in canonical sorted order.
    let names_vec: Vec<String> = disk_entries.iter().cloned().collect();
    let hash_threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .clamp(1, 16);
    let mut manifest_files = hash_files_parallel(&options.target, &names_vec, hash_threads)?;
    let total_bytes: u64 = manifest_files.iter().map(|f| f.size).sum();
    manifest_files.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));

    let schema_version = if is_definitive {
        ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_SCHEMA_VERSION
    } else {
        ARCHIVE_V3_GENERATION_MANIFEST_SCHEMA_VERSION
    };
    let mut manifest = ArchiveV3GenerationManifest {
        schema_version,
        format_version: ARCHIVE_V3_GENERATION_FORMAT_VERSION,
        cluster_id: options.cluster_id,
        epoch,
        generation_id,
        generation_digest: String::new(),
        slots_per_epoch,
        complete: true,
        zstd_level: compact_reader.index().level,
        registry_order: registry_order.clone(),
        tower_sync_canonical: true,
        replay_metadata_provenance: None,
        source_v2_digest: None,
        seed: None,
        converter_version: Some(crate::upgrade::converter_version_string()),
        verify_stride: None,
        encoder_rules: if is_definitive_v4 {
            Some(ARCHIVE_V3_ENCODER_RULES_V6_DEFINITIVE.to_owned())
        } else if is_definitive {
            Some(ARCHIVE_V3_ENCODER_RULES_V5_DEFINITIVE.to_owned())
        } else {
            None
        },
        files: manifest_files,
    };
    manifest.generation_digest = compute_archive_v3_generation_digest(&manifest)?;
    manifest.validate()?;

    let tmp_manifest = options
        .target
        .join(format!(".{manifest_filename}.tmp.{}", std::process::id()));
    let manifest_json = serde_json::to_string_pretty(&manifest)?;
    {
        let mut f = File::create(&tmp_manifest)?;
        std::io::Write::write_all(&mut f, format!("{manifest_json}\n").as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp_manifest, &manifest_path)?;
    crate::upgrade::fsync_dir(&options.target)?;

    // Freeze canonical read-only POSIX permissions (0444 on files, 0555 on directory).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in &disk_entries {
            std::fs::set_permissions(
                options.target.join(name),
                std::fs::Permissions::from_mode(0o444),
            )?;
        }
        std::fs::set_permissions(&manifest_path, std::fs::Permissions::from_mode(0o444))?;
        std::fs::set_permissions(&options.target, std::fs::Permissions::from_mode(0o555))?;
    }

    Ok(SealReport {
        epoch,
        target: options.target.display().to_string(),
        definitive_v3: is_definitive,
        shard_count,
        block_count,
        zstd_level: compact_reader.index().level,
        compact_hot_payload: compact_reader.is_compact_hot_payload(),
        registry_order,
        file_count: manifest.files.len(),
        total_bytes,
        poh_hashes_verified,
        generation_digest: manifest.generation_digest,
    })
}

pub fn verify_epoch(options: VerifyOptions) -> Result<VerifyReport> {
    ensure!(
        options.target.is_dir(),
        "target directory {} does not exist",
        options.target.display()
    );

    let is_definitive = options.target.join(ARCHIVE_V3_SLOT_OFFSETS_FILE).exists();
    let manifest_filename = if is_definitive {
        ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE
    } else {
        ARCHIVE_V2_GENERATION_MANIFEST_FILE
    };
    let manifest_path = options.target.join(manifest_filename);
    let manifest_opt: Option<ArchiveV3GenerationManifest> = if manifest_path.exists() {
        let manifest_raw = std::fs::read_to_string(&manifest_path)
            .with_context(|| format!("read {manifest_filename}"))?;
        let manifest: ArchiveV3GenerationManifest =
            serde_json::from_str(&manifest_raw).context("parse ArchiveV3GenerationManifest")?;
        manifest.validate()?;
        if is_definitive {
            ensure!(
                manifest.schema_version == ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_SCHEMA_VERSION,
                "Definitive V3 generation.json must have schema_version=3, got {}",
                manifest.schema_version
            );
        }
        let expected_digest = compute_archive_v3_generation_digest(&manifest)?;
        ensure!(
            manifest.generation_digest == expected_digest,
            "generation_digest mismatch: {} != {expected_digest}",
            manifest.generation_digest
        );
        Some(manifest)
    } else if options.allow_unsealed {
        None
    } else {
        anyhow::bail!(
            "{manifest_filename} missing in {} (pass --allow-unsealed for unsealed V3 verification)",
            options.target.display()
        );
    };
    let sealed = manifest_opt.is_some();

    let parsed_definitive_so: Option<(ArchiveV3SlotOffsetsHeader, Vec<ArchiveV3SlotOffsetsEntry>)> =
        if is_definitive {
            let so_bytes = std::fs::read(options.target.join(ARCHIVE_V3_SLOT_OFFSETS_FILE))?;
            Some(parse_slot_offsets_v3_file(&so_bytes).map_err(anyhow::Error::msg)?)
        } else {
            None
        };

    let (epoch, slots_per_epoch) = if let Some(ref manifest) = manifest_opt {
        let epoch = options.epoch.unwrap_or(manifest.epoch);
        let slots_per_epoch = options.slots_per_epoch.unwrap_or(manifest.slots_per_epoch);
        ensure!(epoch == manifest.epoch, "epoch mismatch vs manifest");
        ensure!(
            slots_per_epoch == manifest.slots_per_epoch,
            "slots_per_epoch mismatch vs manifest"
        );
        (epoch, slots_per_epoch)
    } else if let Some((ref so_hdr, _)) = parsed_definitive_so {
        let epoch = options.epoch.unwrap_or(u64::from(so_hdr.epoch));
        let slots_per_epoch = options
            .slots_per_epoch
            .unwrap_or(u64::from(so_hdr.slot_count));
        ensure!(
            u64::from(so_hdr.epoch) == epoch,
            "epoch mismatch vs BZSLOF3!"
        );
        ensure!(
            u64::from(so_hdr.slot_count) == slots_per_epoch,
            "slots_per_epoch mismatch vs BZSLOF3!"
        );
        (epoch, slots_per_epoch)
    } else {
        let slots_per_epoch = options.slots_per_epoch.unwrap_or(432_000);
        let idx_path = options.target.join(ARCHIVE_V2_BLOCK_INDEX_FILE);
        let (_, idx) =
            read_archive_hot_block_index_file_with_version(File::open(&idx_path)?, &idx_path)?;
        ensure!(!idx.rows.is_empty(), "empty V3 index");
        let epoch = options
            .epoch
            .or_else(|| infer_epoch_from_dir(&options.target))
            .unwrap_or_else(|| idx.rows[0].slot / slots_per_epoch);
        (epoch, slots_per_epoch)
    };

    // 2. Enforce exact directory file set + 0444 / 0555 permissions (when sealed) + SHA256 on manifest files.
    let mut disk_entries = BTreeSet::new();
    for entry in std::fs::read_dir(&options.target)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        ensure!(
            !name.ends_with(".marker"),
            "disallowed marker file present in V3 dir: {name}"
        );
        let allowed = if is_definitive {
            name == ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE
                || is_definitive_v3_allowed_file(epoch, &name)
        } else {
            name == ARCHIVE_V2_GENERATION_MANIFEST_FILE
                || is_canonical_v3_allowed_file(epoch, &name)
        };
        ensure!(allowed, "disallowed file present in V3 dir: {name}");
        if sealed && !options.skip_perm_check {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = entry.metadata()?.permissions().mode() & 0o777;
                ensure!(mode == 0o444, "file {name} mode {mode:04o} != 0444");
            }
        }
        disk_entries.insert(name);
    }
    if sealed && !options.skip_perm_check {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&options.target)?.permissions().mode() & 0o777;
            ensure!(mode == 0o555, "epoch dir mode {mode:04o} != 0555");
        }
    }
    let shard_count = parsed_definitive_so
        .as_ref()
        .map_or(0, |(so_hdr, _)| so_hdr.shard_count);
    if let Some((ref so_hdr, _)) = parsed_definitive_so {
        if so_hdr.sharded_blocks() {
            ensure!(
                !disk_entries.contains(ARCHIVE_V3_BLOCKS_FILE),
                "cannot mix monolithic {ARCHIVE_V3_BLOCKS_FILE} with sharded Definitive V3"
            );
            for name in &disk_entries {
                if let Some(sid) = parse_archive_v3_blocks_shard_file_name(name) {
                    ensure!(
                        sid < so_hdr.shard_count,
                        "stray block shard {name} exceeds BZSLOF3! shard_count {}",
                        so_hdr.shard_count
                    );
                }
            }
        } else {
            for name in &disk_entries {
                ensure!(
                    parse_archive_v3_blocks_shard_file_name(name).is_none(),
                    "unexpected block shard {name} in monolithic Definitive V3 dir"
                );
            }
        }
        for req in definitive_v3_nas_required_files_for_shards(
            epoch,
            so_hdr.vote_hash_row_len != 0,
            so_hdr.shard_count,
        ) {
            ensure!(
                disk_entries.contains(&req),
                "missing required V3 file {req}"
            );
        }
        if let Some(ref manifest) = manifest_opt {
            ensure!(
                manifest.definitive_v3_shard_count() == so_hdr.shard_count,
                "manifest shard count {} != BZSLOF3! {}",
                manifest.definitive_v3_shard_count(),
                so_hdr.shard_count
            );
        }
    } else {
        for req in canonical_v3_required_files(epoch) {
            ensure!(disk_entries.contains(req), "missing required V3 file {req}");
        }
    }
    let eff_threads = if options.threads == 0 {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(4)
            .clamp(1, 16)
    } else {
        options.threads.max(1)
    };
    let mut reg_sha256_hex_opt: Option<String> = None;
    if let Some(ref manifest) = manifest_opt {
        let names: Vec<String> = manifest.files.iter().map(|f| f.name.clone()).collect();
        let computed =
            hash_files_parallel(&options.target, &names, eff_threads.min(names.len().max(1)))?;
        for (f, got) in manifest.files.iter().zip(computed.iter()) {
            ensure!(
                got.size == f.size,
                "file {} size {} != manifest {}",
                f.name,
                got.size,
                f.size
            );
            ensure!(
                got.sha256 == f.sha256,
                "file {} sha256 {} != manifest {}",
                f.name,
                got.sha256,
                f.sha256
            );
            if f.name == ARCHIVE_V2_PUBKEY_REGISTRY_FILE {
                reg_sha256_hex_opt = Some(got.sha256.clone());
            }
        }
    }

    // 3. Open with blockzilla-compact-v2-reader (and blockzilla-read-sdk when sealed).
    // Step 2 above already verified every manifest file's exact size and SHA-256 in parallel via
    // `hash_files_parallel`, so pass `HashVerification::SizesOnly` here to avoid re-hashing all
    // 40+ GiB of shards two additional times single-threaded inside `open()`.
    let compact_reader = if sealed {
        let mut open_opts = OpenOptions::default();
        open_opts.hash_verification = HashVerification::SizesOnly;
        CompactArchiveReader::open_with_options(
            CompactPinnedSource::new(&options.target),
            open_opts,
        )
        .context("open with blockzilla-compact-v2-reader")?
    } else {
        open_trusted_v3_reader(
            &options.target,
            "local-unsealed",
            epoch,
            &format!("unsealed-epoch-{epoch}"),
            slots_per_epoch,
        )?
    };
    compact_reader.prime_mmap_registry();
    ensure!(
        compact_reader.is_canonical_v3(),
        "compact_reader did not detect Canonical V3"
    );
    ensure!(
        compact_reader.is_definitive_v3() == is_definitive,
        "compact_reader definitive_v3 disagrees with slot_offsets.bin"
    );
    ensure!(
        compact_reader.tower_sync_canonical(),
        "compact_reader tower_sync_canonical is false"
    );
    ensure!(
        is_valid_archive_v3_zstd_level(compact_reader.index().level),
        "compact_reader invalid V3 zstd_level {}",
        compact_reader.index().level
    );

    let sdk_reader_opt = if sealed {
        let canonical_target = std::fs::canonicalize(&options.target)
            .with_context(|| format!("canonicalize {}", options.target.display()))?;
        let sdk_source =
            SdkPinnedSource::open_directory(&canonical_target).context("open SdkPinnedSource")?;
        let mut sdk_opts = SdkOpenOptions::default();
        sdk_opts.hash_verification = SdkHashVerification::SizesOnly;
        let sdk_reader = ReadSdkArchiveReader::open_with_options(sdk_source, sdk_opts)
            .context("open with blockzilla-read-sdk")?;
        ensure!(
            sdk_reader.is_canonical_v3(),
            "read-sdk did not detect Canonical V3"
        );
        ensure!(
            sdk_reader.is_definitive_v3() == is_definitive,
            "read-sdk definitive_v3 disagrees with slot_offsets.bin"
        );
        ensure!(
            sdk_reader.is_compact_hot_payload() == compact_reader.is_compact_hot_payload(),
            "SDK vs compact reader compact_hot_payload mismatch"
        );
        ensure!(
            sdk_reader.is_first_seen_registry() == compact_reader.is_first_seen_registry(),
            "SDK vs compact reader first_seen_registry mismatch"
        );
        ensure!(
            sdk_reader.has_replay_backfilled_metadata()
                == compact_reader.has_replay_backfilled_metadata(),
            "SDK vs compact reader replay flag mismatch"
        );
        Some(sdk_reader)
    } else {
        None
    };

    // 4. Streaming registry order check + MPHF 1-to-1 bijection (bounded RAM even on 67M keys!).
    let reg_path = options.target.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE);
    let counts_path = options.target.join(ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE);
    let reg_len = std::fs::metadata(&reg_path)?.len();
    ensure!(
        reg_len.is_multiple_of(32),
        "registry.bin width not multiple of 32"
    );
    let n_keys = reg_len / 32;
    let is_first_seen = compact_reader.is_first_seen_registry();
    let registry_order = if is_first_seen {
        ensure!(
            validate_registry_counts_len_streaming(&counts_path, n_keys)?,
            "registry_counts.bin LEB128 entry count != {n_keys}"
        );
        ARCHIVE_V3_REGISTRY_ORDER_FIRST_SEEN.to_owned()
    } else {
        ensure!(
            check_usage_sorted_streaming(&reg_path, &counts_path)?,
            "registry.bin is not strictly usage-sorted"
        );
        ARCHIVE_V3_REGISTRY_ORDER_USAGE_SORTED.to_owned()
    };
    if let Some(ref manifest) = manifest_opt {
        ensure!(
            manifest.registry_order == registry_order,
            "manifest registry_order {} != {registry_order}",
            manifest.registry_order
        );
        ensure!(
            manifest.zstd_level == compact_reader.index().level,
            "manifest zstd_level {} != {}",
            manifest.zstd_level,
            compact_reader.index().level
        );
    }

    let mphf_path = options.target.join(ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE);

    // 5. Verify BZBHR001 / genesis.bin first (so PoH check can verify every block's last entry hash == blockhash!),
    //    then run MPHF 1-to-1 bijection (mmap zero-syscall), BZPOH001 (4 MiB buffered), and BZSHR001 concurrently!
    let block_count = compact_reader.index().rows.len() as u64;

    // Verify unified BZBHR001 blockhash_registry.bin (and genesis.bin on epoch 0; no prev_blockhash_tail.bin).
    ensure!(
        !options
            .target
            .join(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE)
            .exists(),
        "disallowed separate prev_blockhash_tail.bin in Canonical V3 BZBHR001 epoch {epoch}"
    );
    let bh_bytes = std::fs::read(options.target.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE))?;
    ensure!(
        is_merged_blockhash_registry_v3(&bh_bytes),
        "Canonical V3 blockhash_registry.bin must use merged BZBHR001 format"
    );
    let bh_hdr =
        decode_merged_blockhash_registry_header_v3(&bh_bytes, Some(epoch), slots_per_epoch)?;
    ensure!(
        bh_hdr.has_boundary_id_zero(),
        "Canonical V3 BZBHR001 blockhash_registry.bin must set FLAG_BOUNDARY_ID_ZERO"
    );
    ensure!(
        bh_hdr.expected_file_bytes(block_count) == Some(bh_bytes.len() as u64),
        "Canonical V3 BZBHR001 blockhash_registry.bin size {} mismatches {block_count} blocks (tail_count={})",
        bh_bytes.len(),
        bh_hdr.tail_count
    );
    if epoch == 0 {
        let gbytes = std::fs::read(options.target.join(ARCHIVE_V2_GENESIS_BIN_FILE))?;
        let mut ghash = [0u8; 32];
        ghash.copy_from_slice(&Sha256::digest(&gbytes));
        if !is_definitive {
            let meta_g = compact_reader
                .genesis()
                .context("Early V3 epoch 0 missing embedded genesis")?;
            ensure!(
                meta_g.genesis_hash == ghash,
                "genesis.bin digest differs from meta.genesis"
            );
        }
        ensure!(
            bh_hdr.tail_count == 1 && bh_hdr.prev_last_slot == 0,
            "epoch 0 BZBHR001 must have tail_count=1 and prev_last_slot=0"
        );
        ensure!(
            &bh_bytes[32..64] == &ghash,
            "epoch 0 BZBHR001 boundary record 0 != genesis_hash"
        );
    } else {
        ensure!(
            bh_hdr.tail_count >= 1,
            "epoch {epoch} BZBHR001 must have tail_count >= 1"
        );
    }
    let bh_resolver = BlockhashResolver::from_bytes_for_epoch(
        &bh_bytes,
        PreviousBlockhashTail {
            schema: PreviousBlockhashTailSchema::CurrentHashAndSlot,
            entries: Vec::new(),
        },
        Some(epoch),
        slots_per_epoch,
    )?;

    let poh_path = options.target.join(ARCHIVE_V2_POH_FILE);
    let shred_path = options.target.join(ARCHIVE_V2_SHREDDING_FILE);
    let index_rows = &compact_reader.index().rows;
    let parsed_so_ref = parsed_definitive_so.as_ref();
    let poh_sig_totals: Vec<u32> = std::thread::scope(|s| -> Result<Vec<u32>> {
        let h_mphf = s.spawn(|| -> Result<()> {
            let mphf = FileBackedKeyIndex::load(&mphf_path)?;
            let reg_f = File::open(&reg_path)?;
            advise_file_sequential(&reg_f);
            let validation = mphf.validate_registry_file_order(&reg_f, &reg_path)?;
            ensure!(
                u64::from(validation.entries) == n_keys,
                "registry.mphf entry count {} != registry.bin {n_keys}",
                validation.entries
            );
            Ok(())
        });
        let h_poh = s.spawn(|| -> Result<Vec<u32>> {
            let poh_f = File::open(&poh_path)?;
            advise_file_sequential(&poh_f);
            let poh_reader_file = BufReader::with_capacity(4 << 20, poh_f);
            let mut poh_reader = ArchiveV3PohReader::open(poh_reader_file)?;
            ensure!(
                poh_reader.header().epoch == epoch
                    && poh_reader.header().block_count == block_count
            );
            let mut totals = Vec::with_capacity(index_rows.len());
            for (idx, row) in index_rows.iter().enumerate() {
                let rec = poh_reader
                    .read_record()?
                    .with_context(|| format!("BZPOH001 truncated at {idx}"))?;
                ensure!(rec.block_id == row.block_id && rec.slot == row.slot);
                let sig_sum: u64 = rec
                    .entries
                    .iter()
                    .map(|e| u64::from(e.signature_count))
                    .sum();
                let is_v4_with_votes = parsed_so_ref.is_some_and(|(so_hdr, so_ents)| {
                    so_hdr.is_v4() && so_ents[idx].row.has_vote_lane_v4()
                });
                if is_v4_with_votes {
                    ensure!(
                        sig_sum > u64::from(row.signature_count),
                        "BZPOH001 signature_count {sig_sum} <= main_sig_count {} on vote-lane block {}",
                        row.signature_count,
                        row.slot
                    );
                } else {
                    ensure!(
                        sig_sum == u64::from(row.signature_count),
                        "BZPOH001 signature_count mismatch"
                    );
                }
                totals.push(u32::try_from(sig_sum)?);
                // `I10`: cheap O(1) PoH integrity check — last PoH entry hash MUST equal the block's blockhash!
                if let Some(last_entry) = rec.entries.last() {
                    let expected_bh = bh_resolver.resolve((row.block_id + 1) as i32)?;
                    ensure!(
                        last_entry.hash == expected_bh,
                        "BZPOH001 last entry hash != blockhash at slot {} (block_id={})",
                        row.slot,
                        row.block_id
                    );
                }
            }
            ensure!(
                poh_reader.read_record()?.is_none(),
                "BZPOH001 trailing records"
            );
            Ok(totals)
        });
        let h_shred = s.spawn(|| -> Result<()> {
            let shred_f = File::open(&shred_path)?;
            advise_file_sequential(&shred_f);
            let shred_file = BufReader::with_capacity(4 << 20, shred_f);
            let mut shred_reader = ArchiveV3ShreddingReader::open(shred_file)?;
            ensure!(
                shred_reader.header().epoch == epoch
                    && shred_reader.header().block_count == block_count
            );
            for (idx, row) in index_rows.iter().enumerate() {
                let rec = shred_reader
                    .read_record()?
                    .with_context(|| format!("BZSHR001 truncated at {idx}"))?;
                ensure!(rec.block_id == row.block_id && rec.slot == row.slot);
            }
            ensure!(
                shred_reader.read_record()?.is_none(),
                "BZSHR001 trailing records"
            );
            Ok(())
        });
        h_mphf
            .join()
            .map_err(|_| anyhow::anyhow!("MPHF validation thread panicked"))??;
        let totals = h_poh
            .join()
            .map_err(|_| anyhow::anyhow!("BZPOH001 validation thread panicked"))??;
        h_shred
            .join()
            .map_err(|_| anyhow::anyhow!("BZSHR001 validation thread panicked"))??;
        Ok(totals)
    })?;

    if let Some((ref so_hdr, ref so_entries)) = parsed_definitive_so {
        ensure!(
            u64::from(so_hdr.block_count) == block_count,
            "BZSLOF3! block_count mismatch"
        );
        ensure!(
            u64::from(so_hdr.registry_pubkey_count) == n_keys,
            "BZSLOF3! registry_pubkey_count {} != registry.bin {n_keys}",
            so_hdr.registry_pubkey_count
        );
        ensure!(
            so_hdr.blockhash_tail_count == bh_hdr.tail_count
                && so_hdr.prev_last_slot() == bh_hdr.prev_last_slot,
            "BZSLOF3! header mismatches BZBHR001 tail_count/prev_last_slot"
        );
        // `I4`: verify 8-byte SHA-256 prefixes of `registry.bin` and `blockhash_registry.bin` when stamped.
        if so_hdr.registry_sha256_prefix != [0u8; 8] {
            let reg_hex = match reg_sha256_hex_opt {
                Some(ref h) => h.clone(),
                None => sha256_hex_file(&reg_path)?.1,
            };
            let reg_digest = hex::decode(&reg_hex).context("decode registry.bin sha256 hex")?;
            ensure!(
                reg_digest.len() >= 8 && reg_digest[..8] == so_hdr.registry_sha256_prefix,
                "I4 mismatch: BZSLOF3! registry_sha256_prefix disagrees with registry.bin"
            );
        }
        if so_hdr.blockhash_registry_sha256_prefix != [0u8; 8] {
            let bh_digest = Sha256::digest(&bh_bytes);
            ensure!(
                bh_digest[..8] == so_hdr.blockhash_registry_sha256_prefix,
                "I4 mismatch: BZSLOF3! blockhash_registry_sha256_prefix disagrees with blockhash_registry.bin"
            );
        }
        let expected_shard_lens =
            slot_offsets_v3_shard_lengths(so_hdr, so_entries).map_err(anyhow::Error::msg)?;
        if so_hdr.sharded_blocks() {
            let mut sum_disk = 0u64;
            for (sid, &expected_len) in expected_shard_lens.iter().enumerate() {
                let shard_name = archive_v3_blocks_shard_file_name(sid as u16);
                let disk_len = std::fs::metadata(options.target.join(&shard_name))?.len();
                ensure!(
                    disk_len == expected_len,
                    "{shard_name} length {disk_len} != BZSLOF3! {expected_len}"
                );
                sum_disk += disk_len;
            }
            ensure!(
                sum_disk == so_hdr.blocks_bytes,
                "sum of block shard lengths {sum_disk} != BZSLOF3! {}",
                so_hdr.blocks_bytes
            );
        } else {
            let blocks_disk_len =
                std::fs::metadata(options.target.join(ARCHIVE_V3_BLOCKS_FILE))?.len();
            ensure!(
                blocks_disk_len == so_hdr.blocks_bytes,
                "blocks.zstd length {blocks_disk_len} != BZSLOF3! {}",
                so_hdr.blocks_bytes
            );
        }

        // Validate optional `BZF003` `frame0.zstd` if present inside target directory.
        let f0_sidecar_path = options.target.join(FRAME0_SIDECAR_DATA);
        if f0_sidecar_path.exists() {
            verify_bzf003_sidecar_against_blocks(
                &f0_sidecar_path,
                &options.target,
                epoch,
                so_hdr,
                so_entries,
            )?;
        }
    } else {
        let bhi_path = options.target.join(ARCHIVE_V2_BLOCKHASH_INDEX_V3_FILE);
        let (bhi_len, bhi_sha_hex) = sha256_hex_file(&bhi_path)?;
        let gaps = read_block_time_gap_sidecar(BufReader::new(File::open(
            options.target.join(BLOCK_TIME_GAP_FILE),
        )?))?;
        ensure!(gaps.header.source_bytes == bhi_len);
        ensure!(hex::encode(gaps.header.source_sha256) == bhi_sha_hex);
        let skipped = read_skipped_slot_map(&options.target.join(ARCHIVE_V2_SKIPPED_SLOTS_FILE))?;
        ensure!(u64::from(skipped.present_slots()) == block_count);

        let sigs_path = options.target.join(ARCHIVE_V2_SIGNATURES_FILE);
        let sigs_len = std::fs::metadata(&sigs_path)?.len();
        let expected_sigs: u64 = compact_reader
            .index()
            .rows
            .iter()
            .map(|r| u64::from(r.signature_count))
            .sum();
        ensure!(
            sigs_len == expected_sigs * 64,
            "signatures.bin length mismatch ({sigs_len} != {})",
            expected_sigs * 64
        );
    }

    let target_is_v6 = parsed_definitive_so
        .as_ref()
        .is_some_and(|(so_hdr, _)| so_hdr.is_v4());

    // Verify Frame 0 (`BZV3 v6` on `BZSLOF3! v4`, `v4/v5` on `v3`, `v3` on Early V3) across EVERY block!
    if compact_reader.is_compact_hot_payload() {
        if target_is_v6 {
            let f0 = compact_reader
                .read_v3_frame0_v6(0)
                .context("compact_reader read_v3_frame0_v6(0)")?
                .context("compact_reader read_v3_frame0_v6(0) returned None on v6 archive")?;
            ensure!(
                f0.slot == compact_reader.index().rows[0].slot,
                "compact_reader Frame 0 v6 slot mismatch"
            );
            if let Some((ref so_hdr, ref so_entries)) = parsed_definitive_so {
                let b0 = &so_entries[0];
                let b0_file_name = archive_v3_blocks_file_name(b0.row.shard_id(so_hdr));
                let mut bf = File::open(options.target.join(b0_file_name.as_ref()))?;
                let span_len = b0
                    .row
                    .compressed_len_for(so_hdr)
                    .map_err(anyhow::Error::msg)? as usize;
                let mut span = vec![0u8; span_len];
                bf.seek(SeekFrom::Start(b0.row.byte_offset(so_hdr)))?;
                bf.read_exact(&mut span)?;
                let f0_end = b0.row.f0_len as usize;
                let f1a_end = f0_end + b0.row.f1a_len as usize;
                let f2_end = f1a_end + b0.row.f2_len as usize;
                let f1b_end = f2_end + b0.row.f1b_len as usize;
                let f3_end = f1b_end + b0.row.f3_len as usize;
                let main_sigs_end = f3_end + b0.row.main_sigs_bytes_for(so_hdr) as usize;
                for (label, slice) in [
                    ("F0", &span[..f0_end]),
                    ("F1a", &span[f0_end..f1a_end]),
                    ("F2", &span[f1a_end..f2_end]),
                    ("F1b", &span[f2_end..f1b_end]),
                    ("F3", &span[f1b_end..f3_end]),
                ] {
                    if !slice.is_empty() {
                        let fl =
                            zstd::zstd_safe::find_frame_compressed_size(slice).map_err(|c| {
                                anyhow::anyhow!(
                                    "Definitive V3 v6 block 0 bad {label} zstd frame: {}",
                                    zstd::zstd_safe::get_error_name(c)
                                )
                            })?;
                        ensure!(
                            fl == slice.len()
                                && matches!(
                                    zstd::zstd_safe::get_frame_content_size(slice),
                                    Ok(Some(_))
                                ),
                            "Definitive V3 v6 block 0 {label} zstd frame invalid"
                        );
                    }
                }
                let f0_cap = zstd::zstd_safe::get_frame_content_size(&span[..f0_end])
                    .ok()
                    .flatten()
                    .context("Definitive V3 v6 block 0 Frame 0 missing content size")?
                    as usize;
                let f0_raw = zstd::bulk::decompress(&span[..f0_end], f0_cap)?;
                ensure!(
                    f0_raw.get(4) == Some(&ARCHIVE_V3_FRAME0_VERSION_V6),
                    "Definitive V3 v6 Frame 0 version {:?} != 6",
                    f0_raw.get(4)
                );
                if b0.row.c_len > 0 {
                    let (c_zstd, vote_sigs) =
                        split_v6_frame_c_compressed(&span[main_sigs_end..], f0.vote_sig_total())
                            .map_err(anyhow::Error::msg)?;
                    let c_cap = zstd::zstd_safe::get_frame_content_size(c_zstd)
                        .ok()
                        .flatten()
                        .context("Definitive V3 v6 block 0 Frame C missing content size")?
                        as usize;
                    let c_raw = zstd::bulk::decompress(c_zstd, c_cap)?;
                    let c_meta =
                        decode_v6_frame_c_consensus_only(&c_raw).map_err(anyhow::Error::msg)?;
                    ensure!(
                        c_meta.has_vote_lane == b0.row.has_vote_lane_v4()
                            && (c_meta.consensus_block_id.is_some()
                                || !c_meta.block_markers.is_empty())
                                == b0.row.has_consensus_meta_v4()
                            && vote_sigs.len() == (f0.vote_sig_total() as usize) * 64,
                        "Definitive V3 v6 block 0 Frame C header/vote_sigs disagrees with row"
                    );
                }
            }
            if let Some(ref sdk_reader) = sdk_reader_opt {
                let sdk_f0 = sdk_reader
                    .read_v3_frame0_v6(0)
                    .context("sdk_reader read_v3_frame0_v6(0)")?
                    .context("sdk_reader read_v3_frame0_v6(0) returned None on v6 archive")?;
                ensure!(
                    sdk_f0 == f0,
                    "sdk_reader vs compact_reader Frame 0 v6 mismatch"
                );
            }
        } else {
            let f0 = compact_reader
                .read_v3_frame0(0)
                .context("compact_reader read_v3_frame0(0)")?
                .context(
                    "compact_reader read_v3_frame0(0) returned None on COMPACT_HOT_PAYLOAD V3",
                )?;
            ensure!(
                f0.slot == compact_reader.index().rows[0].slot,
                "compact_reader Frame 0 slot mismatch"
            );
            ensure!(
                f0.has_signature_counts(),
                "compact_reader Frame 0 block 0 missing inline signature_counts"
            );
            if let Some((ref so_hdr, ref so_entries)) = parsed_definitive_so {
                let b0_file_name = archive_v3_blocks_file_name(so_entries[0].row.shard_id(so_hdr));
                let mut bf = File::open(options.target.join(b0_file_name.as_ref()))?;
                let mut f0_z = vec![0u8; so_entries[0].row.f0_len as usize];
                bf.seek(SeekFrom::Start(so_entries[0].row.byte_offset(so_hdr)))?;
                bf.read_exact(&mut f0_z)?;
                let f0_cap = zstd::zstd_safe::get_frame_content_size(&f0_z)
                    .ok()
                    .flatten()
                    .context("Definitive V3 block 0 Frame 0 missing RFC 8878 content size")?
                    as usize;
                let f0_raw = zstd::bulk::decompress(&f0_z, f0_cap)?;
                let expected_f0_ver = if so_hdr.frame0_v5() {
                    ARCHIVE_V3_FRAME0_VERSION_V5
                } else {
                    ARCHIVE_V3_FRAME0_VERSION_V4
                };
                ensure!(
                    f0_raw.get(4) == Some(&expected_f0_ver),
                    "Definitive V3 Frame 0 version {:?} != expected {expected_f0_ver}",
                    f0_raw.get(4)
                );
                if so_hdr.frame0_v5() {
                    let f1_len = so_entries[0].row.f1_len as usize;
                    let mut f1_z = vec![0u8; f1_len];
                    bf.read_exact(&mut f1_z)?;
                    let f1a_zlen =
                        zstd::zstd_safe::find_frame_compressed_size(&f1_z).map_err(|c| {
                            anyhow::anyhow!(
                                "Definitive V3 block 0 bad F1a zstd frame: {}",
                                zstd::zstd_safe::get_error_name(c)
                            )
                        })?;
                    let f1b_zlen = zstd::zstd_safe::find_frame_compressed_size(&f1_z[f1a_zlen..])
                        .map_err(|c| {
                        anyhow::anyhow!(
                            "Definitive V3 block 0 bad F1b zstd frame: {}",
                            zstd::zstd_safe::get_error_name(c)
                        )
                    })?;
                    ensure!(
                        f1a_zlen == f0.frame1a_compressed_len as usize
                            && f1a_zlen + f1b_zlen == f1_len,
                        "Definitive V3 block 0 split F1 boundary mismatch: ({f1a_zlen} + {f1b_zlen}) != ({} / {f1_len})",
                        f0.frame1a_compressed_len
                    );
                }
            }
            if let Some(ref sdk_reader) = sdk_reader_opt {
                let sdk_f0 = sdk_reader
                    .read_v3_frame0(0)
                    .context("sdk_reader read_v3_frame0(0)")?
                    .context(
                        "sdk_reader read_v3_frame0(0) returned None on COMPACT_HOT_PAYLOAD V3",
                    )?;
                ensure!(
                    sdk_f0.slot == f0.slot
                        && sdk_f0.slot_stored_lens == f0.slot_stored_lens
                        && sdk_f0.frame1a_compressed_len == f0.frame1a_compressed_len
                        && sdk_f0.block_pubkey_ids == f0.block_pubkey_ids
                        && sdk_f0.signature_counts == f0.signature_counts,
                    "sdk_reader vs compact_reader Frame 0 mismatch"
                );
            }
        }
    }

    // Validate vote_hash_registry.bin (BZVHR002 or omitted on Definitive V3).
    let vh_path = options.target.join(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE);
    let vote_hashes = if let Some((ref so_hdr, _)) = parsed_definitive_so {
        if so_hdr.vote_hash_row_len == 0 {
            ensure!(
                !vh_path.exists(),
                "Definitive V3 with vote_hash_row_len=0 must omit vote_hash_registry.bin"
            );
            ensure!(
                so_hdr.vote_hash_registry_sha256_prefix == [0u8; 8],
                "BZSLOF3! vote_hash_registry_sha256_prefix must be zero when vote_hash_row_len=0"
            );
            None
        } else {
            let vote_bytes = std::fs::read(&vh_path)?;
            ensure!(
                is_vote_hash_registry_v2(&vote_bytes),
                "Definitive V3 vote_hash_registry.bin must use BZVHR002"
            );
            let vh_hdr = decode_vote_hash_registry_header_v2(&vote_bytes, Some(epoch as u32))?;
            ensure!(
                vh_hdr.row_len == u16::from(so_hdr.vote_hash_row_len)
                    && u64::from(vh_hdr.block_count) == block_count
                    && vh_hdr.expected_file_bytes() == Some(vote_bytes.len() as u64),
                "BZVHR002 header mismatches BZSLOF3!"
            );
            if so_hdr.has_build_id() && vh_hdr.build_id != [0u8; 16] {
                ensure!(
                    vh_hdr.build_id == so_hdr.build_id,
                    "I4 mismatch: BZVHR002 build_id disagrees with BZSLOF3!"
                );
            }
            if so_hdr.vote_hash_registry_sha256_prefix != [0u8; 8] {
                let vh_digest = Sha256::digest(&vote_bytes);
                ensure!(
                    vh_digest[..8] == so_hdr.vote_hash_registry_sha256_prefix,
                    "I4 mismatch: BZSLOF3! vote_hash_registry_sha256_prefix disagrees with vote_hash_registry.bin"
                );
            }
            Some(VoteHashRegistry::from_bytes(&vote_bytes)?)
        }
    } else {
        let vote_bytes = std::fs::read(&vh_path)?;
        if vote_bytes.is_empty() {
            None
        } else {
            Some(VoteHashRegistry::from_bytes(&vote_bytes)?)
        }
    };

    let need_reg_mmap = target_is_v6
        || options.ed25519_sample.is_some_and(|n| n > 0)
        || options.compare_v2_source.is_some();
    let tgt_reg_resolver = if need_reg_mmap {
        let entries = u32::try_from(n_keys).context("registry entries overflow u32")?;
        Some(MmapPubkeyRegistry::open(&reg_path, entries)?)
    } else {
        None
    };

    let is_mainnet_partial_gap_epoch =
        matches!(epoch, 148 | 156 | 158) && compact_reader.cluster_id() == "mainnet-beta";
    let is_mainnet_full_empty_logs_epoch = matches!(epoch, 150 | 151 | 152 | 154 | 155 | 157 | 289)
        && compact_reader.cluster_id() == "mainnet-beta";
    let is_mainnet_full_empty_inner_epoch =
        epoch == 157 && compact_reader.cluster_id() == "mainnet-beta";
    let total_txs_atomic = std::sync::atomic::AtomicU64::new(0);
    let check_frame0_v3 = compact_reader.is_compact_hot_payload();
    let verify_one_decoded_block = |b: &blockzilla_compact_v2_reader::DecodedBlock,
                                    f0_scratch: &mut V3Frame0VerifyScratch,
                                    v6_f0_scratch: &mut V6Frame0VerifyScratch|
     -> Result<u64> {
        let bid = b.index_row.block_id as usize;
        if let Some((ref so_hdr, ref so_entries)) = parsed_definitive_so {
            let so_entry = &so_entries[bid];
            if so_hdr.is_v4() {
                let has_cons =
                    b.block.consensus_block_id.is_some() || !b.block.block_markers.is_empty();
                ensure!(
                    so_entry.slot == b.index_row.slot
                        && so_entry.row.has_consensus_meta_v4() == has_cons,
                    "BZSLOF3! v4 has_consensus_meta ({}) disagrees with decoded consensus metadata (block_id={}, markers={}) at slot {}",
                    so_entry.row.has_consensus_meta_v4(),
                    b.block.consensus_block_id.is_some(),
                    b.block.block_markers.len(),
                    b.index_row.slot
                );
            } else {
                ensure!(
                    so_entry.slot == b.index_row.slot
                        && so_entry.row.has_alpenglow_markers()
                            == !b.block.block_markers.is_empty(),
                    "BZSLOF3! has_alpenglow_markers ({}) disagrees with decoded block_markers (len={}) at slot {}",
                    so_entry.row.has_alpenglow_markers(),
                    b.block.block_markers.len(),
                    b.index_row.slot
                );
            }
            // `G3` + `G4`: gap blocks (148, 156, 158) and full-gap epochs (150..=152, 154, 155,
            // 157, 289) MUST convert empty lists into `None` (never leaving `Some([])` unless
            // replay-backfilled).
            let (check_empty_logs, check_empty_inner) = if is_mainnet_partial_gap_epoch {
                let (logs_empty, inner_empty) =
                    hot_block_empty_logs_and_inner_ix_gaps(&b.block).map_err(anyhow::Error::msg)?;
                (logs_empty, logs_empty && inner_empty)
            } else {
                (
                    is_mainnet_full_empty_logs_epoch,
                    is_mainnet_full_empty_inner_epoch,
                )
            };
            let mut has_absent_logs_in_full_gap = false;
            if check_empty_logs || check_empty_inner {
                for tx in &b.block.tx_rows {
                    if (tx.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) == 0 {
                        continue;
                    }
                    let mslice = &b.block.metadata_bytes[tx.metadata_offset as usize
                        ..tx.metadata_offset as usize + tx.metadata_len as usize];
                    let meta: CompactMetaV1 =
                        wincode::config::deserialize(mslice, wincode_leb128_config())?;
                    if check_empty_logs
                        && (tx.flags & ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED) == 0
                    {
                        ensure!(
                            !meta.logs.as_ref().is_some_and(|l| l.events.is_empty()),
                            "G3/G4 mismatch: gap block slot {} tx {} still stores empty logs Some([]) instead of None",
                            b.index_row.slot,
                            tx.tx_index
                        );
                    }
                    let is_fees_only_failed = meta.err.is_some()
                        && meta.inner_instructions.is_none()
                        && meta.logs.is_none();
                    if is_mainnet_full_empty_logs_epoch
                        && meta.logs.is_none()
                        && !is_fees_only_failed
                    {
                        has_absent_logs_in_full_gap = true;
                    }
                    if check_empty_inner
                        && (tx.flags & ARCHIVE_V3_TX_FLAG_INNER_IX_REPLAY_BACKFILLED) == 0
                    {
                        ensure!(
                            !meta.inner_instructions.as_ref().is_some_and(Vec::is_empty),
                            "G3/G4 mismatch: gap block slot {} tx {} still stores empty inner_instructions Some([]) instead of None",
                            b.index_row.slot,
                            tx.tx_index
                        );
                    }
                }
            }
            // `I6` + `D2` + `G3`/`G4`: blocks with missing metadata, missing CPI recording, or
            // absent logs on the 7 full-gap epochs MUST set the incomplete-metadata row bit.
            let incomplete_expected = hot_block_has_incomplete_metadata(&b.block)
                .map_err(anyhow::Error::msg)?
                || has_absent_logs_in_full_gap
                || (is_mainnet_partial_gap_epoch
                    && hot_block_is_empty_logs_and_inner_ix_gap(&b.block)
                        .map_err(anyhow::Error::msg)?);
            if incomplete_expected {
                ensure!(
                    so_entry.row.has_incomplete_metadata_for(so_hdr),
                    "I6/D2 mismatch: BZSLOF3! missing INCOMPLETE_METADATA row bit at slot {}",
                    b.index_row.slot
                );
            }
        }
        if check_frame0_v3 {
            if target_is_v6 {
                let f0 = compact_reader
                    .read_v3_frame0_v6(bid)
                    .with_context(|| format!("read_v3_frame0_v6 slot {}", b.index_row.slot))?
                    .with_context(|| format!("missing Frame 0 v6 slot {}", b.index_row.slot))?;
                if let Some((_, ref so_entries)) = parsed_definitive_so {
                    let so_entry = &so_entries[bid];
                    ensure!(
                        f0.has_vote_lane() == so_entry.row.has_vote_lane_v4()
                            && f0.main_sig_total() == so_entry.row.signature_count
                            && f0.total_sig_count() == poh_sig_totals[bid],
                        "Frame 0 v6 lane/signature totals disagree with row/PoH at slot {}",
                        b.index_row.slot
                    );
                }
                if !f0.block_vote_refs.is_empty() {
                    ensure!(
                        vote_hashes.is_some(),
                        "I5.2 mismatch: Frame 0 v6 has {} vote hash refs at slot {} but vote_hash_registry.bin is absent",
                        f0.block_vote_refs.len(),
                        b.index_row.slot
                    );
                }
                let reg_bytes = tgt_reg_resolver
                    .as_ref()
                    .expect("tgt_reg_resolver loaded for v6")
                    .as_bytes();
                verify_v6_frame0_filters_against_block_with_scratch(
                    &f0,
                    &b.block,
                    V3KeySource::PostRemapRegistry(reg_bytes),
                    v6_f0_scratch,
                )
                .map_err(|e| {
                    anyhow::anyhow!(
                        "I6 Frame 0 v6 filter check failed at slot {}: {e}",
                        b.index_row.slot
                    )
                })?;
                // Spot-check `votes=false` 1-GET decode + standalone `consensus_only` decode!
                if bid == 0 || bid + 1 == block_count as usize || bid % 4096 == 0 {
                    let no_votes = compact_reader.read_block_without_votes(bid)?;
                    ensure!(
                        no_votes.block.tx_rows.len() == f0.main_tx_count as usize,
                        "votes=false tx_count mismatch at slot {}",
                        b.index_row.slot
                    );
                    let cons_opt = compact_reader.read_block_consensus_only(bid)?;
                    match cons_opt {
                        Some(cm) => ensure!(
                            cm.consensus_block_id == b.block.consensus_block_id
                                && cm.block_markers == b.block.block_markers
                                && cm.has_vote_lane == f0.has_vote_lane(),
                            "consensus_only mismatch at slot {}",
                            b.index_row.slot
                        ),
                        None => ensure!(
                            !f0.has_vote_lane()
                                && b.block.consensus_block_id.is_none()
                                && b.block.block_markers.is_empty(),
                            "consensus_only unexpectedly None at slot {}",
                            b.index_row.slot
                        ),
                    }
                }
            } else {
                let f0 = compact_reader
                    .read_v3_frame0(bid)
                    .with_context(|| format!("read_v3_frame0 slot {}", b.index_row.slot))?
                    .with_context(|| format!("missing Frame 0 slot {}", b.index_row.slot))?;
                ensure!(
                    f0.has_signature_counts()
                        && f0.signature_counts.len() == b.block.tx_rows.len()
                        && f0
                            .signature_counts
                            .iter()
                            .zip(b.block.tx_rows.iter())
                            .all(|(&sc, tx)| sc == tx.signature_count),
                    "Frame 0 signature_counts mismatch at slot {}",
                    b.index_row.slot
                );
                // `I5.2`: fail closed if Frame 0 has vote hash references without `vote_hash_registry.bin`.
                if !f0.block_vote_refs.is_empty() {
                    ensure!(
                        vote_hashes.is_some(),
                        "I5.2 mismatch: Frame 0 has {} vote hash refs at slot {} but vote_hash_registry.bin is absent",
                        f0.block_vote_refs.len(),
                        b.index_row.slot
                    );
                }
                // `I6`: rebuild program/account/mint sets from decoded block and assert 100% Frame 0 completeness.
                verify_v3_frame0_filters_against_block_with_scratch(&f0, &b.block, f0_scratch)
                    .map_err(|e| {
                        anyhow::anyhow!(
                            "I6 Frame 0 filter check failed at slot {}: {e}",
                            b.index_row.slot
                        )
                    })?;
            }
        }
        Ok(b.block.tx_rows.len() as u64)
    };

    const VERIFY_CHUNK_BLOCKS: usize = 256;
    let total_blocks_usize = block_count as usize;
    let num_chunks = total_blocks_usize.div_ceil(VERIFY_CHUNK_BLOCKS);
    let verify_pool = rayon::ThreadPoolBuilder::new()
        .num_threads(eff_threads)
        .build()
        .context("build rayon pool for full-epoch block verification")?;
    verify_pool.install(|| -> Result<()> {
        (0..num_chunks).into_par_iter().try_for_each_init(
            || {
                (
                    V3Frame0VerifyScratch::default(),
                    V6Frame0VerifyScratch::default(),
                )
            },
            |(f0_scratch, v6_f0_scratch), chunk_idx| -> Result<()> {
                let start = chunk_idx * VERIFY_CHUNK_BLOCKS;
                let end = (start + VERIFY_CHUNK_BLOCKS).min(total_blocks_usize);
                let mut chunk_txs = 0u64;
                if let Some(ref sdk_reader) = sdk_reader_opt {
                    for block_idx in start..end {
                        let b = compact_reader.read_block(block_idx)?;
                        let sb = sdk_reader.read_block(block_idx)?;
                        ensure!(
                            b.index_row.slot == sb.index_row.slot
                                && b.block.tx_rows.len() == sb.block.tx_rows.len()
                                && b.block.message_bytes == sb.block.message_bytes
                                && b.block.metadata_bytes == sb.block.metadata_bytes
                                && b.block.consensus_block_id == sb.block.consensus_block_id
                                && b.block.block_markers == sb.block.block_markers,
                            "compact_reader vs sdk_reader decoded block mismatch at slot {}",
                            b.index_row.slot
                        );
                        chunk_txs += verify_one_decoded_block(&b, f0_scratch, v6_f0_scratch)?;
                    }
                } else {
                    for block_idx in start..end {
                        let b = compact_reader.read_block(block_idx)?;
                        chunk_txs += verify_one_decoded_block(&b, f0_scratch, v6_f0_scratch)?;
                    }
                }
                total_txs_atomic.fetch_add(chunk_txs, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            },
        )
    })?;
    let total_txs = total_txs_atomic.into_inner();

    // 5b. `I2` / `I10`: Parallel Ed25519 signature verification (full epoch or uniform parallel sample).
    let mut ed25519_blocks_verified = 0u64;
    if options.verify_ed25519 {
        let sig_workers = eff_threads.clamp(1, MAX_ORDERED_PARALLEL_DECODE_WORKERS);
        let sig_report = verify_archive_v2_signatures(
            &compact_reader,
            ArchiveSignatureConfig {
                workers: sig_workers,
            },
        )
        .context("parallel Ed25519 signature verification failed")?;
        ed25519_blocks_verified = sig_report.blocks_verified;
    } else if let Some(sample_n) = options.ed25519_sample
        && sample_n > 0
        && block_count > 0
    {
        let total = block_count as usize;
        let selected: Vec<usize> = if sample_n >= total {
            (0..total).collect()
        } else if sample_n == 1 {
            vec![0]
        } else {
            let mut idxs = Vec::with_capacity(sample_n);
            for k in 0..sample_n {
                let idx = (k * (total - 1)) / (sample_n - 1);
                if idxs.last().copied() != Some(idx) {
                    idxs.push(idx);
                }
            }
            idxs
        };
        let reg = tgt_reg_resolver
            .as_ref()
            .expect("tgt_reg_resolver loaded for ed25519_sample");
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(eff_threads)
            .build()
            .context("build rayon pool for ed25519 sample")?;
        pool.install(|| -> Result<()> {
            selected
                .par_iter()
                .try_for_each(|&block_idx| -> Result<()> {
                    let b = compact_reader.read_block(block_idx)?;
                    let raw_block_sigs =
                        compact_reader.read_block_signatures_interleaved(block_idx)?;
                    let mut scratch = SignedMessageStreamScratch::new();
                    let mut wire_buf = Vec::with_capacity(4096);
                    verify_block_txs_with_sigs(
                        &b.index_row,
                        &raw_block_sigs,
                        &b.block,
                        reg,
                        &bh_resolver,
                        vote_hashes.as_ref(),
                        &mut scratch,
                        &mut wire_buf,
                    )?;
                    Ok(())
                })
        })?;
        ed25519_blocks_verified = selected.len() as u64;
    }

    // 6. Optional PoH hash chain verification via blockzilla-compact-v2-reader::archive_integrity.
    let mut poh_hashes_verified = false;
    if options.verify_poh_hashes {
        verify_poh_chain(
            &compact_reader,
            options.prev_epoch_dir.as_deref(),
            epoch,
            slots_per_epoch,
            block_count,
            options.poh_ticks_per_slot,
            options.poh_hashes_per_tick,
            eff_threads,
        )?;
        poh_hashes_verified = true;
    }

    // 7. Optional full tx-by-tx parity check against source V2/V3 directory.
    let mut source_parity_verified = false;
    if let Some(ref src_dir) = options.compare_v2_source {
        let cluster_id = manifest_opt
            .as_ref()
            .map_or("mainnet-beta", |m| m.cluster_id.as_str());
        verify_source_parity(
            src_dir,
            &options.target,
            options.prev_epoch_dir.as_deref(),
            &compact_reader,
            tgt_reg_resolver
                .as_ref()
                .expect("tgt_reg_resolver loaded for source parity"),
            &bh_resolver,
            vote_hashes.as_ref(),
            cluster_id,
            epoch,
            slots_per_epoch,
            options.v2_source_message_schema,
        )?;
        source_parity_verified = true;
    }

    Ok(VerifyReport {
        epoch,
        target: options.target.display().to_string(),
        definitive_v3: is_definitive,
        shard_count,
        block_count,
        transaction_count: total_txs,
        zstd_level: compact_reader.index().level,
        compact_hot_payload: compact_reader.is_compact_hot_payload(),
        registry_order,
        sealed,
        generation_digest: manifest_opt
            .map(|m| m.generation_digest)
            .unwrap_or_default(),
        compact_reader_canonical_v3: compact_reader.is_canonical_v3(),
        read_sdk_canonical_v3: sdk_reader_opt
            .as_ref()
            .is_some_and(ReadSdkArchiveReader::is_canonical_v3),
        tower_sync_canonical: compact_reader.tower_sync_canonical(),
        has_replay_backfilled_metadata: compact_reader.has_replay_backfilled_metadata(),
        ed25519_verified: options.verify_ed25519,
        ed25519_blocks_verified,
        poh_hashes_verified,
        source_parity_verified,
    })
}

fn verify_bzf003_sidecar_against_blocks(
    frame0_path: &Path,
    epoch_dir: &Path,
    epoch: u64,
    so_hdr: &ArchiveV3SlotOffsetsHeader,
    so_entries: &[ArchiveV3SlotOffsetsEntry],
) -> Result<()> {
    let f0_len = std::fs::metadata(frame0_path)?.len();
    let mut f0_file = File::open(frame0_path)?;
    let mut hdr_bytes = [0u8; FRAME0_SIDECAR_V3_HEADER_LEN];
    f0_file.read_exact(&mut hdr_bytes)?;
    let hdr = decode_frame0_v3_header(&hdr_bytes).map_err(anyhow::Error::msg)?;
    ensure!(
        u64::from(hdr.epoch) == epoch,
        "BZF003 frame0.zstd epoch {} != {epoch}",
        hdr.epoch
    );
    ensure!(
        hdr.row_count as usize == so_entries.len(),
        "BZF003 frame0.zstd row_count {} != {}",
        hdr.row_count,
        so_entries.len()
    );
    if so_hdr.has_build_id() && hdr.build_id != [0u8; 16] {
        ensure!(
            hdr.build_id == so_hdr.build_id,
            "I4 mismatch: BZF003 frame0.zstd build_id disagrees with BZSLOF3!"
        );
    }
    let expected_len =
        frame0_v3_expected_file_len(hdr.row_count, hdr.data_bytes).map_err(anyhow::Error::msg)?;
    ensure!(
        f0_len == expected_len,
        "BZF003 frame0.zstd size {f0_len} != expected {expected_len}"
    );
    let data_start = frame0_v3_data_offset(hdr.row_count).map_err(anyhow::Error::msg)?;
    let mut off_bytes = vec![0u8; (so_entries.len() + 1) * 8];
    f0_file.read_exact(&mut off_bytes)?;
    let mut offsets = Vec::with_capacity(so_entries.len() + 1);
    for chunk in off_bytes.chunks_exact(8) {
        offsets.push(u64::from_le_bytes(chunk.try_into().unwrap()));
    }
    ensure!(
        offsets[0] == data_start,
        "BZF003 f0_offsets[0] != data_start"
    );
    ensure!(
        offsets[so_entries.len()] == expected_len,
        "BZF003 final f0_offset != file length"
    );

    let mut open_shard: Option<u16> = None;
    let mut blocks_file: Option<File> = None;
    let mut f0_buf = Vec::new();
    let mut blk_buf = Vec::new();
    for (i, entry) in so_entries.iter().enumerate() {
        let len = offsets[i + 1]
            .checked_sub(offsets[i])
            .context("BZF003 offsets not monotonic")?;
        ensure!(
            len == u64::from(entry.row.f0_len),
            "BZF003 frame {i} len {len} != BZSLOF3! f0_len {}",
            entry.row.f0_len
        );
        // Spot-check verbatim byte equality against block store on first, last, and every 4096th block!
        if i == 0 || i + 1 == so_entries.len() || i % 4096 == 0 {
            let sid = entry.row.shard_id(so_hdr);
            if open_shard != sid || blocks_file.is_none() {
                let name = archive_v3_blocks_file_name(sid);
                blocks_file = Some(File::open(epoch_dir.join(name.as_ref()))?);
                open_shard = sid;
            }
            let bf = blocks_file.as_mut().expect("opened block shard");
            let n = len as usize;
            f0_buf.resize(n, 0);
            blk_buf.resize(n, 0);
            f0_file.seek(SeekFrom::Start(offsets[i]))?;
            f0_file.read_exact(&mut f0_buf)?;
            bf.seek(SeekFrom::Start(entry.row.byte_offset(so_hdr)))?;
            bf.read_exact(&mut blk_buf)?;
            ensure!(
                f0_buf == blk_buf,
                "BZF003 frame0.zstd payload differs from block store Frame 0 at block {i}"
            );
        }
    }
    Ok(())
}

fn open_trusted_v3_reader(
    dir: &Path,
    cluster_id: &str,
    epoch: u64,
    generation_id: &str,
    slots_per_epoch: u64,
) -> Result<CompactArchiveReader<CompactPinnedSource>> {
    let source = CompactPinnedSource::new(dir);
    let identity = TrustedGenerationIdentity {
        cluster_id: cluster_id.to_owned(),
        epoch,
        generation_id: generation_id.to_owned(),
        slots_per_epoch,
    };
    let mut opts = OpenOptions::default();
    opts.hash_verification = HashVerification::SizesOnly;
    CompactArchiveReader::open_trusted(source, identity, opts)
        .context("open unsealed V3 with blockzilla-compact-v2-reader::open_trusted")
}

#[allow(clippy::too_many_arguments)]
fn verify_block_txs_with_sigs(
    index_row: &blockzilla_archive_v2::ArchiveV2HotBlockIndexRow,
    block_sigs: &[u8],
    block: &blockzilla_archive_v2::ArchiveV2HotBlockBlob,
    reg: &MmapPubkeyRegistry,
    bh_resolver: &BlockhashResolver,
    vote_hashes: Option<&VoteHashRegistry>,
    scratch: &mut SignedMessageStreamScratch,
    wire_buf: &mut Vec<u8>,
) -> Result<u64> {
    let mut count = 0u64;
    let mut sig_pos = 0usize;
    for tx in &block.tx_rows {
        count += 1;
        let sig_len = usize::from(tx.signature_count) * 64;
        let msg_slice = &block.message_bytes
            [tx.message_offset as usize..tx.message_offset as usize + tx.message_len as usize];
        wire_buf.clear();
        let outcome = stream_compact_v2_signed_message(
            CompactV2MessageSchema::Current,
            msg_slice,
            reg,
            bh_resolver,
            vote_hashes.map(|v| v as &dyn VoteHashResolver),
            SignedMessageStreamMode::CanonicalTowerSync,
            true,
            scratch,
            wire_buf,
        )?;
        ensure!(
            matches!(outcome, SignedMessageStreamOutcome::Emitted { .. }),
            "CanonicalTowerSync failed to emit slot {} tx {}",
            index_row.slot,
            tx.tx_index
        );
        let signers: Vec<[u8; 32]> = scratch.captured_signers().iter().map(|s| s.0).collect();
        let raw_tx_sigs = block_sigs
            .get(sig_pos..sig_pos + sig_len)
            .with_context(|| {
                format!(
                    "block sigs truncated at slot {} tx {}",
                    index_row.slot, tx.tx_index
                )
            })?;
        let mut sigs = Vec::with_capacity(usize::from(tx.signature_count));
        for ch in raw_tx_sigs.chunks_exact(64) {
            let mut s = [0u8; 64];
            s.copy_from_slice(ch);
            sigs.push(s);
        }
        verify_ed25519_signatures(wire_buf, &signers, &sigs)?;
        sig_pos += sig_len;
    }
    ensure!(
        sig_pos == block_sigs.len(),
        "trailing signature bytes at slot {}: used {sig_pos} != {}",
        index_row.slot,
        block_sigs.len()
    );
    Ok(count)
}

#[allow(clippy::too_many_arguments)]
fn verify_poh_chain(
    compact_reader: &CompactArchiveReader<CompactPinnedSource>,
    prev_epoch_dir: Option<&Path>,
    epoch: u64,
    slots_per_epoch: u64,
    block_count: u64,
    poh_ticks_per_slot: Option<u64>,
    poh_hashes_per_tick: Option<u64>,
    threads: usize,
) -> Result<()> {
    let prev_reader = match prev_epoch_dir {
        Some(p) => {
            if p.join(ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE)
                .exists()
                || p.join(ARCHIVE_V2_GENERATION_MANIFEST_FILE).exists()
            {
                Some(CompactArchiveReader::open(CompactPinnedSource::new(p))?)
            } else {
                Some(open_trusted_v3_reader(
                    p,
                    "local-unsealed",
                    epoch.saturating_sub(1),
                    &format!("unsealed-prev-epoch-{}", epoch.saturating_sub(1)),
                    slots_per_epoch,
                )?)
            }
        }
        None => None,
    };
    let (default_tps, default_hpt) = compact_reader
        .genesis()
        .map(|g| {
            (
                g.ticks_per_slot,
                g.poh_params.hashes_per_tick.unwrap_or(12_500),
            )
        })
        .or_else(|| {
            prev_reader.as_ref().and_then(|r| {
                r.genesis().map(|g| {
                    (
                        g.ticks_per_slot,
                        g.poh_params.hashes_per_tick.unwrap_or(12_500),
                    )
                })
            })
        })
        .unwrap_or((64, 12_500));
    let eff_workers = if threads == 0 {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(2)
            .clamp(1, MAX_ORDERED_PARALLEL_DECODE_WORKERS)
    } else {
        threads.clamp(1, MAX_ORDERED_PARALLEL_DECODE_WORKERS)
    };
    // `I10`: Scale PoH total hash budget dynamically from `block_count` so a full 432k-slot epoch
    // never trips the old 1,000,000,000 (~1,250 slot) ceiling!
    let tps = poh_ticks_per_slot.unwrap_or(default_tps);
    let hpt = poh_hashes_per_tick.unwrap_or(default_hpt);
    let per_block_budget = tps.saturating_mul(hpt).saturating_mul(5).max(4_000_000);
    let total_budget = block_count
        .saturating_mul(per_block_budget)
        .max(1_000_000_000);
    let config = ArchiveIntegrityConfig {
        epoch,
        slots_per_epoch,
        selected_blocks: block_count as usize,
        workers: eff_workers,
        poh: PohProtocolBounds {
            ticks_per_slot: tps,
            hashes_per_tick: hpt,
        },
        poh_schema: PohSidecarSchema::Current,
        max_hash_rounds_per_block: 100_000_000,
        max_total_hash_rounds: total_budget,
    };
    let _report = verify_archive_v2_integrity(compact_reader, prev_reader.as_ref(), config)
        .context("PoH hash chain verification failed")?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_source_parity(
    src_dir: &Path,
    tgt_dir: &Path,
    prev_epoch_dir: Option<&Path>,
    tgt_reader: &CompactArchiveReader<CompactPinnedSource>,
    tgt_reg: &MmapPubkeyRegistry,
    tgt_bh: &BlockhashResolver,
    vote_hashes: Option<&VoteHashRegistry>,
    cluster_id: &str,
    epoch: u64,
    slots_per_epoch: u64,
    schema_override: SourceMessageSchemaOverride,
) -> Result<()> {
    let src_so_path = src_dir.join(ARCHIVE_V3_SLOT_OFFSETS_FILE);
    let src_is_definitive = src_so_path.exists();
    let (
        src_rows,
        src_idx_ver,
        src_so_opt,
        src_block_paths,
        src_row_shards,
        src_sig_paths,
        src_sig_locs,
    ): (
        Vec<blockzilla_archive_v2::ArchiveV2HotBlockIndexRow>,
        u16,
        Option<(ArchiveV3SlotOffsetsHeader, Vec<ArchiveV3SlotOffsetsEntry>)>,
        Vec<PathBuf>,
        Vec<u16>,
        Vec<PathBuf>,
        Vec<(u16, u64)>,
    ) = if src_is_definitive {
        let so_bytes = std::fs::read(&src_so_path)?;
        let (so_hdr, so_entries) =
            parse_slot_offsets_v3_file(&so_bytes).map_err(anyhow::Error::msg)?;
        let mut rows = Vec::with_capacity(so_entries.len());
        let mut row_shards = Vec::with_capacity(so_entries.len());
        let mut sig_locs = Vec::with_capacity(so_entries.len());
        let mut sig_ord = 0u64;
        for entry in &so_entries {
            let fl = entry.row.frames_len().map_err(anyhow::Error::msg)?;
            let sid = entry.row.shard_id(&so_hdr).unwrap_or(0);
            let byte_off = entry.row.byte_offset(&so_hdr);
            rows.push(blockzilla_archive_v2::ArchiveV2HotBlockIndexRow {
                block_id: entry.row.block_id,
                slot: entry.slot,
                compressed_offset: byte_off,
                compressed_len: fl,
                uncompressed_len: 0,
                tx_count: 0,
                first_tx_ordinal: 0,
                first_signature_ordinal: sig_ord,
                signature_count: entry.row.signature_count,
            });
            row_shards.push(sid);
            sig_locs.push((sid, byte_off + u64::from(fl)));
            sig_ord += u64::from(entry.row.signature_count);
        }
        let block_paths: Vec<PathBuf> = if so_hdr.sharded_blocks() {
            (0..so_hdr.shard_count)
                .map(|sid| src_dir.join(archive_v3_blocks_shard_file_name(sid)))
                .collect()
        } else {
            vec![src_dir.join(ARCHIVE_V3_BLOCKS_FILE)]
        };
        (
            rows,
            ARCHIVE_V3_HOT_INDEX_VERSION,
            Some((so_hdr, so_entries)),
            block_paths.clone(),
            row_shards,
            block_paths,
            sig_locs,
        )
    } else {
        let src_idx_path = src_dir.join(ARCHIVE_V2_BLOCK_INDEX_FILE);
        let (ver, idx) = read_archive_hot_block_index_file_with_version(
            File::open(&src_idx_path)?,
            &src_idx_path,
        )?;
        let n = idx.rows.len();
        let sig_locs: Vec<(u16, u64)> = idx
            .rows
            .iter()
            .map(|r| (0u16, r.first_signature_ordinal * 64))
            .collect();
        (
            idx.rows,
            ver,
            None,
            vec![src_dir.join(ARCHIVE_V2_BLOCKS_FILE)],
            vec![0u16; n],
            vec![src_dir.join(ARCHIVE_V2_SIGNATURES_FILE)],
            sig_locs,
        )
    };

    let tgt_index = tgt_reader.index();
    ensure!(
        src_rows.len() == tgt_index.rows.len(),
        "parity: block count differs"
    );

    let src_reg_path = src_dir.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE);
    let src_reg_len = std::fs::metadata(&src_reg_path)?.len();
    ensure!(
        src_reg_len.is_multiple_of(32),
        "source registry.bin width not multiple of 32"
    );
    let src_reg_entries =
        u32::try_from(src_reg_len / 32).context("source registry entries overflow u32")?;
    let src_reg = MmapPubkeyRegistry::open(&src_reg_path, src_reg_entries)?;
    let src_bh_raw = std::fs::read(src_dir.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE))?;

    if !src_is_definitive && !tgt_reader.is_definitive_v3() {
        ensure!(
            files_identical_streaming(
                &src_sig_paths[0],
                &tgt_dir.join(ARCHIVE_V2_SIGNATURES_FILE)
            )?,
            "parity: signatures.bin differs"
        );
    }
    let mut open_src_sig_shard: Option<u16> = None;
    let mut src_sigs_file: Option<File> = None;

    let src_msg_schema = match schema_override {
        SourceMessageSchemaOverride::Auto => {
            if src_is_definitive
                || src_idx_ver == ARCHIVE_V3_HOT_INDEX_VERSION
                || src_dir
                    .join(COMPACT_V2_CURRENT_MESSAGE_SCHEMA_MARKER_FILE)
                    .exists()
            {
                CompactV2MessageSchema::Current
            } else if src_dir
                .join(COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_FILE)
                .exists()
            {
                CompactV2MessageSchema::May24PreUnknownFallbacks
            } else {
                default_message_schema_for_epoch(cluster_id, epoch)
            }
        }
        SourceMessageSchemaOverride::Current => CompactV2MessageSchema::Current,
        SourceMessageSchemaOverride::May24PreUnknownFallbacks => {
            CompactV2MessageSchema::May24PreUnknownFallbacks
        }
    };

    // `I2`: read source's OWN `prev_blockhash_tail.bin` instead of borrowing target V3's tail!
    let src_prev_tail = if is_merged_blockhash_registry_v3(&src_bh_raw) {
        PreviousBlockhashTail {
            schema: PreviousBlockhashTailSchema::CurrentHashAndSlot,
            entries: Vec::new(),
        }
    } else {
        let src_tail_path = src_dir.join(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE);
        if src_tail_path.exists() {
            let raw_tail = std::fs::read(&src_tail_path)?;
            if raw_tail.is_empty() {
                PreviousBlockhashTail {
                    schema: PreviousBlockhashTailSchema::CurrentHashAndSlot,
                    entries: Vec::new(),
                }
            } else {
                detect_previous_blockhash_tail(&raw_tail, epoch, slots_per_epoch)?
            }
        } else if let Some(prev_dir) = prev_epoch_dir
            && epoch > 0
        {
            // Source V2 omitted `prev_blockhash_tail.bin` -> derive tail independently from `prev_epoch_dir`
            // (never borrowing target V3's tail!).
            let prev_bh_raw = std::fs::read(prev_dir.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE))
                .with_context(|| {
                    format!(
                        "read prev epoch blockhash_registry in {}",
                        prev_dir.display()
                    )
                })?;
            let prev_hashes: Vec<[u8; 32]> = if is_merged_blockhash_registry_v3(&prev_bh_raw) {
                let hdr = decode_merged_blockhash_registry_header_v3(
                    &prev_bh_raw,
                    Some(epoch - 1),
                    slots_per_epoch,
                )?;
                let body =
                    &prev_bh_raw[blockzilla_archive_v2::ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN..];
                let start = usize::from(hdr.tail_count) * 32;
                body[start..]
                    .chunks_exact(32)
                    .map(|c| c.try_into().unwrap())
                    .collect()
            } else {
                prev_bh_raw
                    .chunks_exact(32)
                    .map(|c| c.try_into().unwrap())
                    .collect()
            };
            let take = prev_hashes.len().min(300);
            let entries = prev_hashes[prev_hashes.len() - take..]
                .iter()
                .map(|&hash| blockzilla_compact_v2_reader::PreviousBlockhash { hash, slot: None })
                .collect();
            PreviousBlockhashTail {
                schema: PreviousBlockhashTailSchema::CurrentHashAndSlot,
                entries,
            }
        } else {
            PreviousBlockhashTail {
                schema: PreviousBlockhashTailSchema::CurrentHashAndSlot,
                entries: Vec::new(),
            }
        }
    };
    let src_bh = BlockhashResolver::from_bytes_for_epoch(
        &src_bh_raw,
        src_prev_tail,
        Some(epoch),
        slots_per_epoch,
    )?;

    // `G1`: load source's OWN `vote_hash_registry.bin` (if present and non-empty) so source wire
    // reconstruction never relies on target's rebuilt canonical `BZVHR002`!
    let src_vote_hashes: Option<VoteHashRegistry> = {
        let p = src_dir.join(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE);
        if p.exists() {
            let raw = std::fs::read(&p)?;
            if raw.is_empty() {
                None
            } else {
                Some(VoteHashRegistry::from_bytes(&raw)?)
            }
        } else {
            None
        }
    };
    let parity_treat_empty_logs_as_absent =
        cluster_id == "mainnet-beta" && matches!(epoch, 150 | 151 | 152 | 154 | 155 | 157 | 289);
    let parity_treat_empty_inner_as_absent = cluster_id == "mainnet-beta" && epoch == 157;
    let parity_partial_gap_epoch = cluster_id == "mainnet-beta" && matches!(epoch, 148 | 156 | 158);

    let mut open_src_block_shard: Option<u16> = None;
    let mut src_blocks_file: Option<BufReader<File>> = None;
    let mut tgt_stream = tgt_reader.blocks();
    let mut scratch = SignedMessageStreamScratch::new();
    let mut v3_dec_scratch = V3DecodeScratch::default();
    let mut v6_dec_scratch = V6DecodeScratch::default();
    let mut src_wire = Vec::new();
    let mut tgt_wire = Vec::new();
    let mut src_decomp = zstd::bulk::Decompressor::new()?;
    let mut src_sig_buf = Vec::new();

    for (block_idx, src_row) in src_rows.iter().enumerate() {
        let tgt_block = tgt_stream.next().context("missing target block")??;

        let src_blk_shard = src_row_shards[block_idx];
        if open_src_block_shard != Some(src_blk_shard) || src_blocks_file.is_none() {
            src_blocks_file = Some(BufReader::new(File::open(
                &src_block_paths[src_blk_shard as usize],
            )?));
            open_src_block_shard = Some(src_blk_shard);
        }
        let src_blk_r = src_blocks_file.as_mut().expect("opened src block file");
        let (src_blob, src_v4_sigs_opt) = if let Some((ref so_hdr, ref so_entries)) = src_so_opt
            && so_hdr.is_v4()
        {
            let entry = &so_entries[block_idx];
            let span_len = entry
                .row
                .compressed_len_for(so_hdr)
                .map_err(anyhow::Error::msg)? as usize;
            let mut span = vec![0u8; span_len];
            src_blk_r.seek(SeekFrom::Start(entry.row.byte_offset(so_hdr)))?;
            src_blk_r.read_exact(&mut span)?;
            let f0_end = entry.row.f0_len as usize;
            let f1a_end = f0_end + entry.row.f1a_len as usize;
            let f2_end = f1a_end + entry.row.f2_len as usize;
            let f1b_end = f2_end + entry.row.f1b_len as usize;
            let f3_end = f1b_end + entry.row.f3_len as usize;
            let main_sigs_end = f3_end + entry.row.main_sigs_bytes_for(so_hdr) as usize;
            let decomp_one = |sl: &[u8],
                              dc: &mut zstd::bulk::Decompressor<'_>|
             -> Result<Vec<u8>> {
                if sl.is_empty() {
                    return Ok(Vec::new());
                }
                let cap = zstd::zstd_safe::get_frame_content_size(sl)
                    .ok()
                    .flatten()
                    .context("missing v4 source content size")? as usize;
                Ok(dc.decompress(sl, cap)?)
            };
            let f0_raw = decomp_one(&span[..f0_end], &mut src_decomp)?;
            let f1a_raw = decomp_one(&span[f0_end..f1a_end], &mut src_decomp)?;
            let f2_raw = decomp_one(&span[f1a_end..f2_end], &mut src_decomp)?;
            let f1b_raw = decomp_one(&span[f2_end..f1b_end], &mut src_decomp)?;
            let f3_raw = decomp_one(&span[f1b_end..f3_end], &mut src_decomp)?;
            let f0 = decode_v6_frame0(&f0_raw, Some(entry.slot)).map_err(anyhow::Error::msg)?;
            let (c_raw, vote_sigs) = if entry.row.c_len > 0 {
                let (c_zstd, vs) =
                    split_v6_frame_c_compressed(&span[main_sigs_end..], f0.vote_sig_total())
                        .map_err(anyhow::Error::msg)?;
                (decomp_one(c_zstd, &mut src_decomp)?, vs)
            } else {
                (Vec::new(), &[][..])
            };
            let mut inter_sigs = Vec::new();
            interleave_sigs_by_vote_bitmap(
                &span[f3_end..main_sigs_end],
                vote_sigs,
                &f0,
                &mut inter_sigs,
            )
            .map_err(anyhow::Error::msg)?;
            let ctx = V6BlockContext::from_slot_offsets(
                so_hdr,
                &entry.row,
                entry.slot,
                entry.parent_slot,
            )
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
                Some(V3KeySource::PostRemapRegistry(src_reg.as_bytes())),
                &mut v6_dec_scratch,
                &mut out,
            )
            .map_err(anyhow::Error::msg)?;
            (out, Some(inter_sigs))
        } else {
            let mut comp = vec![0u8; src_row.compressed_len as usize];
            src_blk_r.seek(SeekFrom::Start(src_row.compressed_offset))?;
            src_blk_r.read_exact(&mut comp)?;
            let raw_cap = if src_row.uncompressed_len > 0 {
                src_row.uncompressed_len as usize + 1024
            } else {
                let mut pos = 0usize;
                let mut total = 0usize;
                while pos < comp.len() {
                    let fl = zstd::zstd_safe::find_frame_compressed_size(&comp[pos..])
                        .map_err(|_| anyhow::anyhow!("bad source zstd frame"))?;
                    let cs = zstd::zstd_safe::get_frame_content_size(&comp[pos..pos + fl])
                        .ok()
                        .flatten()
                        .context("missing source zstd content size")?;
                    total += usize::try_from(cs)?;
                    pos += fl;
                }
                total + 1024
            };
            let raw = src_decomp.decompress(&comp, raw_cap)?;
            let blob = if is_v3_frame0(&raw) {
                let src_key_src = Some(V3KeySource::PostRemapRegistry(src_reg.as_bytes()));
                if let Some((ref so_hdr, ref so_entries)) = src_so_opt {
                    let entry = &so_entries[block_idx];
                    let ctx = entry
                        .row
                        .to_frame0_context(so_hdr, entry.slot, entry.parent_slot)
                        .map_err(anyhow::Error::msg)?;
                    decode_v3_concat_uncompressed_with_keys_and_scratch(
                        &raw,
                        Some(ctx),
                        true,
                        true,
                        src_key_src,
                        &mut v3_dec_scratch,
                    )
                    .map_err(anyhow::Error::msg)?
                    .1
                } else {
                    decode_v3_concat_uncompressed_with_scratch(
                        &raw,
                        true,
                        true,
                        &mut v3_dec_scratch,
                    )
                    .map_err(anyhow::Error::msg)?
                    .1
                }
            } else if src_idx_ver == ARCHIVE_V3_HOT_INDEX_VERSION {
                deserialize_archive_v3_hot_block_blob(&raw)?
            } else {
                deserialize_archive_v2_hot_block_blob(&raw)?
            };
            (blob, None)
        };

        // Verify per-block raw signature bytes match 100% between source and target (inline, split, or separate)!
        if src_is_definitive || tgt_reader.is_definitive_v3() {
            let src_sigs_slice: &[u8] = if let Some(ref v4_sigs) = src_v4_sigs_opt {
                v4_sigs.as_slice()
            } else {
                let (src_sig_shard, src_sig_off) = src_sig_locs[block_idx];
                if open_src_sig_shard != Some(src_sig_shard) || src_sigs_file.is_none() {
                    src_sigs_file = Some(File::open(&src_sig_paths[src_sig_shard as usize])?);
                    open_src_sig_shard = Some(src_sig_shard);
                }
                let src_sig_f = src_sigs_file.as_mut().expect("opened src sig file");
                let sig_bytes_len = (src_row.signature_count as usize) * 64;
                src_sig_buf.resize(sig_bytes_len, 0);
                if sig_bytes_len > 0 {
                    src_sig_f.seek(SeekFrom::Start(src_sig_off))?;
                    src_sig_f.read_exact(&mut src_sig_buf)?;
                }
                src_sig_buf.as_slice()
            };
            let tgt_sigs = tgt_reader.read_block_signatures_interleaved(block_idx)?;
            ensure!(
                src_sigs_slice == tgt_sigs.as_slice(),
                "parity: raw signature bytes differ at slot {} (src={}B, tgt={}B)",
                src_row.slot,
                src_sigs_slice.len(),
                tgt_sigs.len()
            );
        }

        ensure!(src_blob.header.slot == tgt_block.block.header.slot);
        ensure!(src_blob.header.parent_slot == tgt_block.block.header.parent_slot);
        ensure!(src_blob.header.block_time == tgt_block.block.header.block_time);
        ensure!(src_blob.header.block_height == tgt_block.block.header.block_height);
        ensure!(src_blob.tx_rows.len() == tgt_block.block.tx_rows.len());
        // `I2`: compare full resolved block rewards (pubkey, lamports, post_balance, type, commission, commission_bps).
        let src_rewards = src_blob
            .header
            .rewards
            .as_ref()
            .map(|r| r.decoded.as_slice())
            .unwrap_or(&[]);
        let tgt_rewards = tgt_block
            .block
            .header
            .rewards
            .as_ref()
            .map(|r| r.decoded.as_slice())
            .unwrap_or(&[]);
        assert_rewards_equal(src_rewards, tgt_rewards, &src_reg, tgt_reg)
            .with_context(|| format!("parity: block rewards mismatch at slot {}", src_row.slot))?;

        let (block_empty_logs_absent, block_empty_inner_absent) = if parity_partial_gap_epoch {
            let (logs_empty, inner_empty) =
                hot_block_empty_logs_and_inner_ix_gaps(&src_blob).map_err(anyhow::Error::msg)?;
            (logs_empty, logs_empty && inner_empty)
        } else {
            (
                parity_treat_empty_logs_as_absent,
                parity_treat_empty_inner_as_absent,
            )
        };

        for (stx, ttx) in src_blob.tx_rows.iter().zip(tgt_block.block.tx_rows.iter()) {
            ensure!(stx.tx_index == ttx.tx_index && stx.signature_count == ttx.signature_count);
            let smsg_slice = &src_blob.message_bytes[stx.message_offset as usize
                ..stx.message_offset as usize + stx.message_len as usize];
            let tmsg_slice = &tgt_block.block.message_bytes[ttx.message_offset as usize
                ..ttx.message_offset as usize + ttx.message_len as usize];

            // Both source and target stream canonically with zero Ed25519 disambiguation, each
            // resolving vote hashes from its own `vote_hash_registry.bin` (`G1`).
            tgt_wire.clear();
            stream_compact_v2_signed_message(
                CompactV2MessageSchema::Current,
                tmsg_slice,
                tgt_reg,
                tgt_bh,
                vote_hashes.map(|v| v as &dyn VoteHashResolver),
                SignedMessageStreamMode::CanonicalTowerSync,
                false,
                &mut scratch,
                &mut tgt_wire,
            )?;

            src_wire.clear();
            stream_compact_v2_signed_message(
                src_msg_schema,
                smsg_slice,
                &src_reg,
                &src_bh,
                src_vote_hashes.as_ref().map(|v| v as &dyn VoteHashResolver),
                SignedMessageStreamMode::CanonicalTowerSync,
                false,
                &mut scratch,
                &mut src_wire,
            )?;
            ensure!(
                src_wire == tgt_wire,
                "parity: wire message mismatch at slot {} tx {}",
                src_row.slot,
                stx.tx_index
            );

            // Metadata parity: non-backfilled source fields must remain identical in Canonical V3
            // (after applying the `G3`/`G4` empty-list-to-`None` normalization to the source side).
            let had_src_meta = stx.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA != 0;
            let tmeta_slice = &tgt_block.block.metadata_bytes[ttx.metadata_offset as usize
                ..ttx.metadata_offset as usize + ttx.metadata_len as usize];
            let smeta_slice = &src_blob.metadata_bytes[stx.metadata_offset as usize
                ..stx.metadata_offset as usize + stx.metadata_len as usize];
            if !had_src_meta {
                if ttx.flags & ARCHIVE_V3_TX_FLAG_METADATA_REPLAY_BACKFILLED != 0 {
                    ensure!(ttx.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA != 0);
                } else {
                    ensure!(
                        ttx.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA == 0 && tmeta_slice.is_empty()
                    );
                }
            } else {
                ensure!(ttx.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA != 0);
                ensure!(ttx.flags & ARCHIVE_V3_TX_FLAG_METADATA_REPLAY_BACKFILLED == 0);
                let (mut smeta, _) =
                    decode_archive_v2_historical_source_metadata_owned(smeta_slice)?;
                if block_empty_logs_absent
                    && smeta.logs.as_ref().is_some_and(|l| l.events.is_empty())
                {
                    smeta.logs = None;
                }
                if block_empty_inner_absent
                    && smeta.inner_instructions.as_ref().is_some_and(Vec::is_empty)
                {
                    smeta.inner_instructions = None;
                }
                let tmeta: CompactMetaV1 =
                    wincode::config::deserialize(tmeta_slice, wincode_leb128_config())?;
                if block_empty_logs_absent
                    && (ttx.flags & ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED) == 0
                {
                    ensure!(
                        !tmeta.logs.as_ref().is_some_and(|l| l.events.is_empty()),
                        "parity G3/G4: gap block slot {} tx {} target still has empty logs Some([])",
                        src_row.slot,
                        stx.tx_index
                    );
                }
                if block_empty_inner_absent
                    && (ttx.flags & ARCHIVE_V3_TX_FLAG_INNER_IX_REPLAY_BACKFILLED) == 0
                {
                    ensure!(
                        !tmeta.inner_instructions.as_ref().is_some_and(Vec::is_empty),
                        "parity G3/G4: gap block slot {} tx {} target still has empty inner_instructions Some([])",
                        src_row.slot,
                        stx.tx_index
                    );
                }
                assert_meta_non_backfilled_equal(
                    &smeta, &tmeta, stx.flags, ttx.flags, &src_reg, tgt_reg,
                )?;
            }
        }
    }
    Ok(())
}

fn resolve_compact_pubkey(k: &CompactPubkey, reg: &MmapPubkeyRegistry) -> Result<[u8; 32]> {
    match k {
        CompactPubkey::Id(id) => reg
            .resolve_pubkey_ref(*id)
            .copied()
            .with_context(|| format!("unresolved pubkey Id({id})")),
        CompactPubkey::Raw(raw) => Ok(*raw),
    }
}

struct MmapLogResolver<'a>(&'a MmapPubkeyRegistry);

impl PubkeyResolver for MmapLogResolver<'_> {
    fn resolve_pubkey(&self, id: u32) -> Option<[u8; 32]> {
        self.0.resolve_pubkey_ref(id).copied()
    }
}

fn resolve_opt_pubkey(
    k: Option<&CompactPubkey>,
    reg: &MmapPubkeyRegistry,
) -> Result<Option<[u8; 32]>> {
    match k {
        Some(pk) => Ok(Some(resolve_compact_pubkey(pk, reg)?)),
        None => Ok(None),
    }
}

fn assert_rewards_equal(
    src: &[CompactReward],
    tgt: &[CompactReward],
    src_reg: &MmapPubkeyRegistry,
    tgt_reg: &MmapPubkeyRegistry,
) -> Result<()> {
    ensure!(
        src.len() == tgt.len(),
        "reward count mismatch: {} != {}",
        src.len(),
        tgt.len()
    );
    for (i, (sr, tr)) in src.iter().zip(tgt.iter()).enumerate() {
        ensure!(
            resolve_compact_pubkey(&sr.pubkey, src_reg)?
                == resolve_compact_pubkey(&tr.pubkey, tgt_reg)?
                && sr.lamports == tr.lamports
                && sr.post_balance == tr.post_balance
                && sr.reward_type == tr.reward_type
                && sr.commission == tr.commission
                && sr.commission_bps == tr.commission_bps,
            "reward[{i}] differs"
        );
    }
    Ok(())
}

fn assert_token_balances_equal(
    src: &[CompactTokenBalance],
    tgt: &[CompactTokenBalance],
    src_reg: &MmapPubkeyRegistry,
    tgt_reg: &MmapPubkeyRegistry,
) -> Result<()> {
    ensure!(
        src.len() == tgt.len(),
        "token balance count mismatch: {} != {}",
        src.len(),
        tgt.len()
    );
    for (i, (sb, tb)) in src.iter().zip(tgt.iter()).enumerate() {
        ensure!(
            sb.account_index == tb.account_index
                && resolve_opt_pubkey(sb.mint.as_ref(), src_reg)?
                    == resolve_opt_pubkey(tb.mint.as_ref(), tgt_reg)?
                && resolve_opt_pubkey(sb.owner.as_ref(), src_reg)?
                    == resolve_opt_pubkey(tb.owner.as_ref(), tgt_reg)?
                && resolve_opt_pubkey(sb.program_id.as_ref(), src_reg)?
                    == resolve_opt_pubkey(tb.program_id.as_ref(), tgt_reg)?
                && sb.amount == tb.amount
                && sb.decimals == tb.decimals,
            "token balance[{i}] differs"
        );
    }
    Ok(())
}

fn assert_meta_non_backfilled_equal(
    s: &CompactMetaV1,
    t: &CompactMetaV1,
    _sflags: u32,
    tflags: u32,
    src_reg: &MmapPubkeyRegistry,
    tgt_reg: &MmapPubkeyRegistry,
) -> Result<()> {
    ensure!(
        s.fee == t.fee && s.pre_balances == t.pre_balances && s.post_balances == t.post_balances
    );
    ensure!(format!("{:?}", s.err) == format!("{:?}", t.err));
    ensure!(s.compute_units_consumed == t.compute_units_consumed && s.cost_units == t.cost_units);
    if tflags & ARCHIVE_V3_TX_FLAG_INNER_IX_REPLAY_BACKFILLED == 0 {
        ensure!(
            wincode::config::serialize(&s.inner_instructions, wincode_leb128_config())?
                == wincode::config::serialize(&t.inner_instructions, wincode_leb128_config())?
        );
    } else {
        ensure!(s.inner_instructions.is_none() && (tflags & ARCHIVE_V2_TX_FLAG_HAS_INNER_IX) != 0);
    }
    if tflags & ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED == 0 {
        // `I2`: compare full resolved log strings, not just event counts!
        match (&s.logs, &t.logs) {
            (None, None) => {}
            (Some(sl), Some(tl)) => {
                ensure!(
                    render_logs(sl, &MmapLogResolver(src_reg))
                        == render_logs(tl, &MmapLogResolver(tgt_reg)),
                    "parity: rendered logs differ"
                );
            }
            _ => anyhow::bail!("parity: log presence mismatch"),
        }
    } else {
        ensure!(s.logs.is_none() && (tflags & ARCHIVE_V2_TX_FLAG_HAS_LOGS) != 0);
    }
    if tflags & ARCHIVE_V3_TX_FLAG_TOKEN_BALANCES_REPLAY_BACKFILLED == 0 {
        // `I2`: compare full resolved token balances (account, mint, owner, program_id, amount, decimals).
        assert_token_balances_equal(
            &s.pre_token_balances,
            &t.pre_token_balances,
            src_reg,
            tgt_reg,
        )?;
        assert_token_balances_equal(
            &s.post_token_balances,
            &t.post_token_balances,
            src_reg,
            tgt_reg,
        )?;
    } else {
        ensure!(
            s.pre_token_balances.is_empty()
                && s.post_token_balances.is_empty()
                && (tflags & ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES) != 0
        );
    }
    // `I2`: compare full resolved return_data and tx-level rewards!
    match (&s.return_data, &t.return_data) {
        (None, None) => {}
        (Some(sr), Some(tr)) => {
            ensure!(
                resolve_compact_pubkey(&sr.program_id, src_reg)?
                    == resolve_compact_pubkey(&tr.program_id, tgt_reg)?
                    && sr.data == tr.data,
                "parity: return_data differs"
            );
        }
        _ => anyhow::bail!("parity: return_data presence mismatch"),
    }
    assert_rewards_equal(&s.rewards, &t.rewards, src_reg, tgt_reg)?;
    let resolve_list = |xs: &[CompactPubkey], reg: &MmapPubkeyRegistry| -> Result<Vec<[u8; 32]>> {
        xs.iter().map(|k| resolve_compact_pubkey(k, reg)).collect()
    };
    ensure!(
        resolve_list(&s.loaded_writable_addresses, src_reg)?
            == resolve_list(&t.loaded_writable_addresses, tgt_reg)?
    );
    ensure!(
        resolve_list(&s.loaded_readonly_addresses, src_reg)?
            == resolve_list(&t.loaded_readonly_addresses, tgt_reg)?
    );
    Ok(())
}

fn files_identical_streaming(a: &Path, b: &Path) -> Result<bool> {
    let ma = std::fs::metadata(a)?;
    let mb = std::fs::metadata(b)?;
    if ma.len() != mb.len() {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if ma.dev() == mb.dev() && ma.ino() == mb.ino() {
            return Ok(true);
        }
    }
    let fa_raw = File::open(a)?;
    let fb_raw = File::open(b)?;
    advise_file_sequential(&fa_raw);
    advise_file_sequential(&fb_raw);
    let mut fa = BufReader::with_capacity(4 << 20, fa_raw);
    let mut fb = BufReader::with_capacity(4 << 20, fb_raw);
    let mut ba = vec![0u8; 1 << 20];
    let mut bb = vec![0u8; 1 << 20];
    let mut pos = 0u64;
    let mut last_evict = 0u64;
    const DONTNEED_CHUNK: u64 = 64 << 20;
    loop {
        let na = fa.read(&mut ba)?;
        if na == 0 {
            let eq = fb.read(&mut bb[..1])? == 0;
            if pos > last_evict {
                advise_file_dontneed_range(fa.get_ref(), last_evict, pos - last_evict);
                advise_file_dontneed_range(fb.get_ref(), last_evict, pos - last_evict);
            }
            return Ok(eq);
        }
        fb.read_exact(&mut bb[..na])?;
        if ba[..na] != bb[..na] {
            return Ok(false);
        }
        pos += na as u64;
        if pos - last_evict >= DONTNEED_CHUNK {
            advise_file_dontneed_range(fa.get_ref(), last_evict, pos - last_evict);
            advise_file_dontneed_range(fb.get_ref(), last_evict, pos - last_evict);
            last_evict = pos;
        }
    }
}
