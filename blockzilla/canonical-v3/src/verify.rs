use std::collections::{BTreeSet, HashMap};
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
    ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_SCHEMA_VERSION, ARCHIVE_V3_FRAME0_VERSION_V4,
    ARCHIVE_V3_GENERATION_FORMAT_VERSION, ARCHIVE_V3_GENERATION_MANIFEST_SCHEMA_VERSION,
    ARCHIVE_V3_HOT_INDEX_VERSION, ARCHIVE_V3_REGISTRY_ORDER_FIRST_SEEN,
    ARCHIVE_V3_REGISTRY_ORDER_USAGE_SORTED, ARCHIVE_V3_SLOT_OFFSETS_FILE,
    ARCHIVE_V3_TX_FLAG_INNER_IX_REPLAY_BACKFILLED, ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED,
    ARCHIVE_V3_TX_FLAG_METADATA_REPLAY_BACKFILLED,
    ARCHIVE_V3_TX_FLAG_TOKEN_BALANCES_REPLAY_BACKFILLED, ArchiveV2HotMessagePayload,
    ArchiveV3GenerationManifest, ArchiveV3PohReader, ArchiveV3ShreddingReader,
    ArchiveV3SlotOffsetsEntry, ArchiveV3SlotOffsetsHeader, BLOCK_TIME_GAP_FILE,
    FRAME0_SIDECAR_DATA, FRAME0_SIDECAR_V3_HEADER_LEN, V3DecodeScratch,
    archive_v3_blocks_file_name, archive_v3_blocks_shard_file_name, canonical_v3_required_files,
    compute_archive_v3_generation_digest, decode_archive_v2_historical_source_metadata_owned,
    decode_frame0_v3_header, decode_merged_blockhash_registry_header_v3,
    decode_v3_concat_uncompressed_with_context_and_scratch,
    decode_v3_concat_uncompressed_with_scratch, decode_vote_hash_registry_header_v2,
    definitive_v3_nas_required_files_for_shards, deserialize_archive_v2_hot_block_blob,
    deserialize_archive_v3_hot_block_blob, frame0_v3_data_offset, frame0_v3_expected_file_len,
    is_canonical_v3_allowed_file, is_definitive_v3_allowed_file, is_merged_blockhash_registry_v3,
    is_v3_frame0, is_valid_archive_v3_zstd_level, is_vote_hash_registry_v2,
    parse_archive_v3_blocks_shard_file_name, parse_slot_offsets_v3_file,
    read_archive_hot_block_index_file_with_version, read_block_time_gap_sidecar,
    read_skipped_slot_map, slot_offsets_v3_shard_lengths,
};
use blockzilla_compact::{CompactMetaV1, OwnedCompactRecentBlockhash};
use blockzilla_compact_v2_reader::{
    ArchiveReader as CompactArchiveReader, BlockhashResolver,
    COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_FILE, CompactV2MessageSchema, HashVerification,
    MAX_SIGNED_MESSAGE_CANDIDATE_COMBINATIONS, MmapPubkeyRegistry, OpenOptions,
    PinnedLocalRangeSource as CompactPinnedSource, PreviousBlockhashTail,
    PreviousBlockhashTailSchema, PubkeySliceResolver, ResolvedAddressTableLookup,
    SignedInstructionCandidates, SignedMessageCandidates, SignedMessageStreamMode,
    SignedMessageStreamOutcome, SignedMessageStreamScratch, SignedMessageVersion,
    SignedTransactionConfig, TrustedGenerationIdentity, VoteHashRegistry, VoteHashResolver,
    archive_integrity::{
        ArchiveIntegrityConfig, PohProtocolBounds, PohSidecarSchema, verify_archive_v2_integrity,
    },
    advise_file_dontneed_range, advise_file_sequential, decode_compact_v2_message,
    reconstruct_instruction_data_candidates, select_signed_message_candidate_ed25519,
    stream_compact_v2_signed_message, verify_ed25519_signatures,
};
use blockzilla_primitives::{CompactPubkey, wincode_leb128_config};
use blockzilla_read_sdk::{
    ArchiveReader as ReadSdkArchiveReader, PinnedLocalRangeSource as SdkPinnedSource,
};
use blockzilla_registry::FileBackedKeyIndex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::audit::{infer_epoch_from_dir, sha256_hex_file};
use crate::upgrade::{
    SourceMessageSchemaOverride, check_usage_sorted_streaming, hash_files_parallel,
    validate_registry_counts_len_streaming,
};

#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub target: PathBuf,
    pub epoch: Option<u64>,
    pub slots_per_epoch: Option<u64>,
    pub prev_epoch_dir: Option<PathBuf>,
    pub compare_v2_source: Option<PathBuf>,
    pub verify_ed25519: bool,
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

    let (epoch, has_vote_hashes, shard_count, expected_shard_lengths): (
        u64,
        bool,
        u16,
        Option<Vec<u64>>,
    ) = if is_definitive {
        let so_bytes = std::fs::read(options.target.join(ARCHIVE_V3_SLOT_OFFSETS_FILE))?;
        let (so_hdr, so_entries) =
            parse_slot_offsets_v3_file(&so_bytes).map_err(anyhow::Error::msg)?;
        ensure!(!so_entries.is_empty(), "cannot seal empty Definitive V3 archive");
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
        (ep, so_hdr.vote_hash_row_len != 0, so_hdr.shard_count, Some(shard_lens))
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
        (ep, true, 0, None)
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
                ensure!(
                    actual_len == expected_lens[0],
                    "{ARCHIVE_V3_BLOCKS_FILE} length {actual_len} != BZSLOF3! {}",
                    expected_lens[0]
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
        files: manifest_files,
    };
    manifest.generation_digest = compute_archive_v3_generation_digest(&manifest)?;
    manifest.validate()?;

    let tmp_manifest = options.target.join(format!(
        ".{manifest_filename}.tmp.{}",
        std::process::id()
    ));
    let manifest_json = serde_json::to_string_pretty(&manifest)?;
    std::fs::write(&tmp_manifest, format!("{manifest_json}\n"))?;
    std::fs::rename(&tmp_manifest, &manifest_path)?;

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
        let manifest: ArchiveV3GenerationManifest = serde_json::from_str(&manifest_raw)
            .context("parse ArchiveV3GenerationManifest")?;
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
        ensure!(u64::from(so_hdr.epoch) == epoch, "epoch mismatch vs BZSLOF3!");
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
            name == ARCHIVE_V2_GENERATION_MANIFEST_FILE || is_canonical_v3_allowed_file(epoch, &name)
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
            ensure!(disk_entries.contains(&req), "missing required V3 file {req}");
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
    if let Some(ref manifest) = manifest_opt {
        let names: Vec<String> = manifest.files.iter().map(|f| f.name.clone()).collect();
        let hash_threads = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(4)
            .clamp(1, 16);
        let computed = hash_files_parallel(&options.target, &names, hash_threads)?;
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
        }
    }

    // 3. Open with blockzilla-compact-v2-reader (and blockzilla-read-sdk when sealed).
    let compact_reader = if sealed {
        CompactArchiveReader::open(CompactPinnedSource::new(&options.target))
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
        let sdk_reader =
            ReadSdkArchiveReader::open(sdk_source).context("open with blockzilla-read-sdk")?;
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
    ensure!(reg_len.is_multiple_of(32), "registry.bin width not multiple of 32");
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

    let mphf =
        FileBackedKeyIndex::load(&options.target.join(ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE))?;
    {
        const DONTNEED_CHUNK: u64 = 64 << 20;
        let reg_f = File::open(&reg_path)?;
        advise_file_sequential(&reg_f);
        let mut rr = BufReader::with_capacity(4 << 20, reg_f);
        let mut key_buf = [0u8; 32];
        let mut read_bytes = 0u64;
        let mut last_evict = 0u64;
        for idx in 0..n_keys {
            rr.read_exact(&mut key_buf)?;
            ensure!(
                mphf.lookup(&key_buf)? == Some((idx + 1) as u32),
                "registry.mphf lookup mismatch for key {idx}"
            );
            read_bytes += 32;
            if read_bytes - last_evict >= DONTNEED_CHUNK {
                advise_file_dontneed_range(rr.get_ref(), last_evict, read_bytes - last_evict);
                last_evict = read_bytes;
            }
        }
        if read_bytes > last_evict {
            advise_file_dontneed_range(rr.get_ref(), last_evict, read_bytes - last_evict);
        }
    }

    // 5. Verify BZPOH001, BZSHR001, BZBHR001 / genesis.bin, and format-specific sidecars.
    let block_count = compact_reader.index().rows.len() as u64;
    let poh_reader_file = BufReader::new(File::open(options.target.join(ARCHIVE_V2_POH_FILE))?);
    let mut poh_reader = ArchiveV3PohReader::open(poh_reader_file)?;
    ensure!(poh_reader.header().epoch == epoch && poh_reader.header().block_count == block_count);
    for (idx, row) in compact_reader.index().rows.iter().enumerate() {
        let rec = poh_reader
            .read_record()?
            .with_context(|| format!("BZPOH001 truncated at {idx}"))?;
        ensure!(rec.block_id == row.block_id && rec.slot == row.slot);
        let sig_sum: u64 = rec.entries.iter().map(|e| u64::from(e.signature_count)).sum();
        ensure!(
            sig_sum == u64::from(row.signature_count),
            "BZPOH001 signature_count mismatch"
        );
    }
    ensure!(poh_reader.read_record()?.is_none(), "BZPOH001 trailing records");

    let shred_file = BufReader::new(File::open(options.target.join(ARCHIVE_V2_SHREDDING_FILE))?);
    let mut shred_reader = ArchiveV3ShreddingReader::open(shred_file)?;
    ensure!(
        shred_reader.header().epoch == epoch && shred_reader.header().block_count == block_count
    );
    for (idx, row) in compact_reader.index().rows.iter().enumerate() {
        let rec = shred_reader
            .read_record()?
            .with_context(|| format!("BZSHR001 truncated at {idx}"))?;
        ensure!(rec.block_id == row.block_id && rec.slot == row.slot);
    }
    ensure!(
        shred_reader.read_record()?.is_none(),
        "BZSHR001 trailing records"
    );

    // Verify unified BZBHR001 blockhash_registry.bin (and genesis.bin on epoch 0; no prev_blockhash_tail.bin).
    ensure!(
        !options.target.join(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE).exists(),
        "disallowed separate prev_blockhash_tail.bin in Canonical V3 BZBHR001 epoch {epoch}"
    );
    let bh_bytes = std::fs::read(options.target.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE))?;
    ensure!(
        is_merged_blockhash_registry_v3(&bh_bytes),
        "Canonical V3 blockhash_registry.bin must use merged BZBHR001 format"
    );
    let bh_hdr = decode_merged_blockhash_registry_header_v3(&bh_bytes, Some(epoch), slots_per_epoch)?;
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

    // Verify Frame 0 (`BZV3 v4` on Definitive V3, `BZV3 v3` on Early V3) across EVERY block!
    if compact_reader.is_compact_hot_payload() {
        let f0 = compact_reader
            .read_v3_frame0(0)
            .context("compact_reader read_v3_frame0(0)")?
            .context("compact_reader read_v3_frame0(0) returned None on COMPACT_HOT_PAYLOAD V3")?;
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
            ensure!(
                f0_raw.get(4) == Some(&ARCHIVE_V3_FRAME0_VERSION_V4),
                "Definitive V3 Frame 0 version {:?} != 4",
                f0_raw.get(4)
            );
        }
        if let Some(ref sdk_reader) = sdk_reader_opt {
            let sdk_f0 = sdk_reader
                .read_v3_frame0(0)
                .context("sdk_reader read_v3_frame0(0)")?
                .context("sdk_reader read_v3_frame0(0) returned None on COMPACT_HOT_PAYLOAD V3")?;
            ensure!(
                sdk_f0.slot == f0.slot
                    && sdk_f0.slot_stored_lens == f0.slot_stored_lens
                    && sdk_f0.block_pubkey_ids == f0.block_pubkey_ids
                    && sdk_f0.signature_counts == f0.signature_counts,
                "sdk_reader vs compact_reader Frame 0 mismatch"
            );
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
    let bh_resolver = BlockhashResolver::from_bytes_for_epoch(
        &bh_bytes,
        PreviousBlockhashTail {
            schema: PreviousBlockhashTailSchema::CurrentHashAndSlot,
            entries: Vec::new(),
        },
        Some(epoch),
        slots_per_epoch,
    )?;

    let tgt_reg_resolver = if options.verify_ed25519 || options.compare_v2_source.is_some() {
        let entries = u32::try_from(n_keys).context("registry entries overflow u32")?;
        Some(MmapPubkeyRegistry::open(&reg_path, entries)?)
    } else {
        None
    };
    let mut sig_files_cache: HashMap<String, File> = HashMap::new();

    let mut total_txs = 0u64;
    let mut scratch = SignedMessageStreamScratch::new();
    let mut wire_buf = Vec::with_capacity(4096);
    let check_frame0_v3 = compact_reader.is_compact_hot_payload();
    if let Some(ref sdk_reader) = sdk_reader_opt {
        for (block_res, sdk_res) in compact_reader.blocks().zip(sdk_reader.blocks()) {
            let b = block_res?;
            let sb = sdk_res?;
            ensure!(
                b.index_row.slot == sb.index_row.slot
                    && b.block.tx_rows.len() == sb.block.tx_rows.len()
                    && b.block.message_bytes == sb.block.message_bytes
                    && b.block.metadata_bytes == sb.block.metadata_bytes
                    && b.block.block_markers == sb.block.block_markers,
                "compact_reader vs sdk_reader decoded block mismatch at slot {}",
                b.index_row.slot
            );
            if let Some((_, ref so_entries)) = parsed_definitive_so {
                let so_entry = &so_entries[b.index_row.block_id as usize];
                ensure!(
                    so_entry.slot == b.index_row.slot
                        && so_entry.row.has_alpenglow_markers() == !b.block.block_markers.is_empty(),
                    "BZSLOF3! has_alpenglow_markers ({}) disagrees with decoded block_markers (len={}) at slot {}",
                    so_entry.row.has_alpenglow_markers(),
                    b.block.block_markers.len(),
                    b.index_row.slot
                );
            }
            if check_frame0_v3 {
                let f0 = compact_reader
                    .read_v3_frame0(b.index_row.block_id as usize)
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
            }
            let (sig_obj, block_sig_off, _) =
                compact_reader.block_signature_location(b.index_row.block_id as usize)?;
            let sig_file_opt = if options.verify_ed25519 {
                if !sig_files_cache.contains_key(sig_obj.as_ref()) {
                    let f = File::open(options.target.join(sig_obj.as_ref()))
                        .with_context(|| format!("open signature file {sig_obj}"))?;
                    sig_files_cache.insert(sig_obj.as_ref().to_owned(), f);
                }
                sig_files_cache.get_mut(sig_obj.as_ref())
            } else {
                None
            };
            total_txs += verify_block_txs(
                &b.index_row,
                block_sig_off,
                &b.block,
                options.verify_ed25519,
                tgt_reg_resolver.as_ref(),
                &bh_resolver,
                vote_hashes.as_ref(),
                sig_file_opt,
                &mut scratch,
                &mut wire_buf,
            )?;
        }
    } else {
        for block_res in compact_reader.blocks() {
            let b = block_res?;
            if let Some((_, ref so_entries)) = parsed_definitive_so {
                let so_entry = &so_entries[b.index_row.block_id as usize];
                ensure!(
                    so_entry.slot == b.index_row.slot
                        && so_entry.row.has_alpenglow_markers() == !b.block.block_markers.is_empty(),
                    "BZSLOF3! has_alpenglow_markers ({}) disagrees with decoded block_markers (len={}) at slot {}",
                    so_entry.row.has_alpenglow_markers(),
                    b.block.block_markers.len(),
                    b.index_row.slot
                );
            }
            if check_frame0_v3 {
                let f0 = compact_reader
                    .read_v3_frame0(b.index_row.block_id as usize)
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
            }
            let (sig_obj, block_sig_off, _) =
                compact_reader.block_signature_location(b.index_row.block_id as usize)?;
            let sig_file_opt = if options.verify_ed25519 {
                if !sig_files_cache.contains_key(sig_obj.as_ref()) {
                    let f = File::open(options.target.join(sig_obj.as_ref()))
                        .with_context(|| format!("open signature file {sig_obj}"))?;
                    sig_files_cache.insert(sig_obj.as_ref().to_owned(), f);
                }
                sig_files_cache.get_mut(sig_obj.as_ref())
            } else {
                None
            };
            total_txs += verify_block_txs(
                &b.index_row,
                block_sig_off,
                &b.block,
                options.verify_ed25519,
                tgt_reg_resolver.as_ref(),
                &bh_resolver,
                vote_hashes.as_ref(),
                sig_file_opt,
                &mut scratch,
                &mut wire_buf,
            )?;
        }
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
        )?;
        poh_hashes_verified = true;
    }

    // 7. Optional full tx-by-tx parity check against source V2/V3 directory.
    let mut source_parity_verified = false;
    if let Some(ref src_dir) = options.compare_v2_source {
        verify_source_parity(
            src_dir,
            &options.target,
            &compact_reader,
            tgt_reg_resolver
                .as_ref()
                .expect("tgt_reg_resolver loaded for source parity"),
            &bh_resolver,
            vote_hashes.as_ref(),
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
    ensure!(offsets[0] == data_start, "BZF003 f0_offsets[0] != data_start");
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
fn verify_block_txs(
    index_row: &blockzilla_archive_v2::ArchiveV2HotBlockIndexRow,
    block_sig_offset_bytes: u64,
    block: &blockzilla_archive_v2::ArchiveV2HotBlockBlob,
    verify_ed25519: bool,
    reg_resolver: Option<&MmapPubkeyRegistry>,
    bh_resolver: &BlockhashResolver,
    vote_hashes: Option<&VoteHashRegistry>,
    mut sigs_file: Option<&mut File>,
    scratch: &mut SignedMessageStreamScratch,
    wire_buf: &mut Vec<u8>,
) -> Result<u64> {
    let mut count = 0u64;
    let mut sig_offset_bytes = block_sig_offset_bytes;
    for tx in &block.tx_rows {
        count += 1;
        let sig_len = u64::from(tx.signature_count) * 64;
        if verify_ed25519 {
            let reg = reg_resolver.expect("registry resolver for ed25519");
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
            let sigs = read_sigs_at(
                sigs_file.as_deref_mut().expect("sigs_file for ed25519"),
                sig_offset_bytes,
                tx.signature_count,
            )?;
            verify_ed25519_signatures(wire_buf, &signers, &sigs)?;
        }
        sig_offset_bytes += sig_len;
    }
    Ok(count)
}

fn verify_poh_chain(
    compact_reader: &CompactArchiveReader<CompactPinnedSource>,
    prev_epoch_dir: Option<&Path>,
    epoch: u64,
    slots_per_epoch: u64,
    block_count: u64,
    poh_ticks_per_slot: Option<u64>,
    poh_hashes_per_tick: Option<u64>,
) -> Result<()> {
    let prev_reader = match prev_epoch_dir {
        Some(p) => {
            if p.join(ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE).exists()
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
        .map(|g| (g.ticks_per_slot, g.poh_params.hashes_per_tick.unwrap_or(12_500)))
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
    let config = ArchiveIntegrityConfig {
        epoch,
        slots_per_epoch,
        selected_blocks: block_count as usize,
        workers: 2,
        poh: PohProtocolBounds {
            ticks_per_slot: poh_ticks_per_slot.unwrap_or(default_tps),
            hashes_per_tick: poh_hashes_per_tick.unwrap_or(default_hpt),
        },
        poh_schema: PohSidecarSchema::Current,
        max_hash_rounds_per_block: 100_000_000,
        max_total_hash_rounds: 1_000_000_000,
    };
    let _report = verify_archive_v2_integrity(compact_reader, prev_reader.as_ref(), config)
        .context("PoH hash chain verification failed")?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_source_parity(
    src_dir: &Path,
    tgt_dir: &Path,
    tgt_reader: &CompactArchiveReader<CompactPinnedSource>,
    tgt_reg: &MmapPubkeyRegistry,
    tgt_bh: &BlockhashResolver,
    vote_hashes: Option<&VoteHashRegistry>,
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
        let (ver, idx) =
            read_archive_hot_block_index_file_with_version(File::open(&src_idx_path)?, &src_idx_path)?;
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
    ensure!(src_reg_len.is_multiple_of(32), "source registry.bin width not multiple of 32");
    let src_reg_entries = u32::try_from(src_reg_len / 32).context("source registry entries overflow u32")?;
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
    let mut tgt_sig_files: HashMap<String, File> = HashMap::new();

    let src_msg_schema = match schema_override {
        SourceMessageSchemaOverride::Auto => {
            if src_dir
                .join(COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_FILE)
                .exists()
            {
                CompactV2MessageSchema::May24PreUnknownFallbacks
            } else {
                CompactV2MessageSchema::Current
            }
        }
        SourceMessageSchemaOverride::Current => CompactV2MessageSchema::Current,
        SourceMessageSchemaOverride::May24PreUnknownFallbacks => {
            CompactV2MessageSchema::May24PreUnknownFallbacks
        }
    };

    let tgt_bh_raw = std::fs::read(tgt_dir.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE))?;
    let tgt_bh_for_tail = BlockhashResolver::from_bytes_for_epoch(
        &tgt_bh_raw,
        PreviousBlockhashTail {
            schema: PreviousBlockhashTailSchema::CurrentHashAndSlot,
            entries: Vec::new(),
        },
        Some(epoch),
        slots_per_epoch,
    )?;
    let src_bh = BlockhashResolver::from_bytes_for_epoch(
        &src_bh_raw,
        tgt_bh_for_tail.previous().clone(),
        Some(epoch),
        slots_per_epoch,
    )?;

    let mut open_src_block_shard: Option<u16> = None;
    let mut src_blocks_file: Option<BufReader<File>> = None;
    let mut tgt_stream = tgt_reader.blocks();
    let mut scratch = SignedMessageStreamScratch::new();
    let mut v3_dec_scratch = V3DecodeScratch::default();
    let mut tgt_wire = Vec::new();
    let mut src_decomp = zstd::bulk::Decompressor::new()?;
    let mut src_sig_buf = Vec::new();
    let mut tgt_sig_buf = Vec::new();

    for (block_idx, src_row) in src_rows.iter().enumerate() {
        let tgt_block = tgt_stream.next().context("missing target block")??;

        let (src_sig_shard, src_sig_off) = src_sig_locs[block_idx];
        if open_src_sig_shard != Some(src_sig_shard) || src_sigs_file.is_none() {
            src_sigs_file = Some(File::open(&src_sig_paths[src_sig_shard as usize])?);
            open_src_sig_shard = Some(src_sig_shard);
        }
        let src_sig_f = src_sigs_file.as_mut().expect("opened src sig file");

        // Verify per-block raw signature bytes match 100% between source and target (inline or separate)!
        let sig_bytes_len = (src_row.signature_count as usize) * 64;
        ensure!(
            src_row.signature_count == tgt_block.index_row.signature_count,
            "parity: signature_count mismatch at slot {}",
            src_row.slot
        );
        if sig_bytes_len > 0 && (src_is_definitive || tgt_reader.is_definitive_v3()) {
            let (tgt_sig_obj, tgt_sig_off, tgt_sig_len) =
                tgt_reader.block_signature_location(block_idx)?;
            ensure!(
                tgt_sig_len == sig_bytes_len,
                "parity: target signature byte len mismatch at slot {}",
                src_row.slot
            );
            if !tgt_sig_files.contains_key(tgt_sig_obj.as_ref()) {
                let f = File::open(tgt_dir.join(tgt_sig_obj.as_ref()))
                    .with_context(|| format!("open target sig file {tgt_sig_obj}"))?;
                tgt_sig_files.insert(tgt_sig_obj.as_ref().to_owned(), f);
            }
            let tgt_sig_f = tgt_sig_files
                .get_mut(tgt_sig_obj.as_ref())
                .expect("opened tgt sig file");
            src_sig_buf.resize(sig_bytes_len, 0);
            tgt_sig_buf.resize(sig_bytes_len, 0);
            src_sig_f.seek(SeekFrom::Start(src_sig_off))?;
            src_sig_f.read_exact(&mut src_sig_buf)?;
            tgt_sig_f.seek(SeekFrom::Start(tgt_sig_off))?;
            tgt_sig_f.read_exact(&mut tgt_sig_buf)?;
            ensure!(
                src_sig_buf == tgt_sig_buf,
                "parity: raw signature bytes differ at slot {}",
                src_row.slot
            );
        }

        let src_blk_shard = src_row_shards[block_idx];
        if open_src_block_shard != Some(src_blk_shard) || src_blocks_file.is_none() {
            src_blocks_file = Some(BufReader::new(File::open(
                &src_block_paths[src_blk_shard as usize],
            )?));
            open_src_block_shard = Some(src_blk_shard);
        }
        let src_blk_r = src_blocks_file.as_mut().expect("opened src block file");
        let src_blob = {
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
            if is_v3_frame0(&raw) {
                if let Some((ref so_hdr, ref so_entries)) = src_so_opt {
                    let entry = &so_entries[block_idx];
                    let ctx = entry
                        .row
                        .to_frame0_context(so_hdr, entry.slot, entry.parent_slot)
                        .map_err(anyhow::Error::msg)?;
                    decode_v3_concat_uncompressed_with_context_and_scratch(
                        &raw,
                        Some(ctx),
                        true,
                        true,
                        &mut v3_dec_scratch,
                    )
                    .map_err(anyhow::Error::msg)?
                    .1
                } else {
                    decode_v3_concat_uncompressed_with_scratch(&raw, true, true, &mut v3_dec_scratch)
                        .map_err(anyhow::Error::msg)?
                        .1
                }
            } else if src_idx_ver == ARCHIVE_V3_HOT_INDEX_VERSION {
                deserialize_archive_v3_hot_block_blob(&raw)?
            } else {
                deserialize_archive_v2_hot_block_blob(&raw)?
            }
        };

        ensure!(src_blob.header.slot == tgt_block.block.header.slot);
        ensure!(src_blob.header.parent_slot == tgt_block.block.header.parent_slot);
        ensure!(src_blob.header.block_time == tgt_block.block.header.block_time);
        ensure!(src_blob.header.block_height == tgt_block.block.header.block_height);
        ensure!(src_blob.tx_rows.len() == tgt_block.block.tx_rows.len());

        let mut sig_offset_bytes = src_sig_off;
        for (stx, ttx) in src_blob.tx_rows.iter().zip(tgt_block.block.tx_rows.iter()) {
            ensure!(stx.tx_index == ttx.tx_index && stx.signature_count == ttx.signature_count);
            let smsg_slice = &src_blob.message_bytes[stx.message_offset as usize
                ..stx.message_offset as usize + stx.message_len as usize];
            let tmsg_slice = &tgt_block.block.message_bytes[ttx.message_offset as usize
                ..ttx.message_offset as usize + ttx.message_len as usize];

            // Target V3 streams unambiguously with CanonicalTowerSync.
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

            // Compare exact wire bytes against source (only seeks signature file if TowerSync oracle is needed!).
            let src_wire = build_source_wire(
                src_msg_schema,
                smsg_slice,
                &src_reg,
                &src_bh,
                vote_hashes.map(|v| v as &dyn VoteHashResolver),
                src_sig_f,
                sig_offset_bytes,
                stx.signature_count,
            )?;
            sig_offset_bytes += u64::from(stx.signature_count) * 64;
            ensure!(
                src_wire == tgt_wire,
                "parity: wire message mismatch at slot {} tx {}",
                src_row.slot,
                stx.tx_index
            );

            // Metadata parity: non-backfilled source fields must remain identical in Canonical V3.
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
                let (smeta, _) = decode_archive_v2_historical_source_metadata_owned(smeta_slice)?;
                let tmeta: CompactMetaV1 =
                    wincode::config::deserialize(tmeta_slice, wincode_leb128_config())?;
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

fn assert_meta_non_backfilled_equal(
    s: &CompactMetaV1,
    t: &CompactMetaV1,
    _sflags: u32,
    tflags: u32,
    src_reg: &MmapPubkeyRegistry,
    tgt_reg: &MmapPubkeyRegistry,
) -> Result<()> {
    ensure!(s.fee == t.fee && s.pre_balances == t.pre_balances && s.post_balances == t.post_balances);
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
        ensure!(
            s.logs.as_ref().map(|l| l.events.len()) == t.logs.as_ref().map(|l| l.events.len())
        );
    } else {
        ensure!(s.logs.is_none() && (tflags & ARCHIVE_V2_TX_FLAG_HAS_LOGS) != 0);
    }
    if tflags & ARCHIVE_V3_TX_FLAG_TOKEN_BALANCES_REPLAY_BACKFILLED == 0 {
        ensure!(s.pre_token_balances.len() == t.pre_token_balances.len());
        ensure!(s.post_token_balances.len() == t.post_token_balances.len());
    } else {
        ensure!(
            s.pre_token_balances.is_empty()
                && s.post_token_balances.is_empty()
                && (tflags & ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES) != 0
        );
    }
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

#[allow(clippy::too_many_arguments)]
fn build_source_wire(
    schema: CompactV2MessageSchema,
    msg_slice: &[u8],
    src_reg: &MmapPubkeyRegistry,
    src_bh: &BlockhashResolver,
    vote_hashes: Option<&dyn VoteHashResolver>,
    src_sigs_file: &mut File,
    sig_offset_bytes: u64,
    sig_count: u8,
) -> Result<Vec<u8>> {
    let mut scratch = SignedMessageStreamScratch::new();
    let mut wire = Vec::new();
    match stream_compact_v2_signed_message(
        schema,
        msg_slice,
        src_reg,
        src_bh,
        vote_hashes,
        SignedMessageStreamMode::FastUnambiguous,
        false,
        &mut scratch,
        &mut wire,
    )? {
        SignedMessageStreamOutcome::Emitted { .. } => Ok(wire),
        SignedMessageStreamOutcome::NeedsTowerSync | SignedMessageStreamOutcome::MultiTowerSync => {
            let sigs = read_sigs_at(src_sigs_file, sig_offset_bytes, sig_count)?;
            let msg = decode_compact_v2_message(schema, msg_slice)?;
            let (header, static_keys, recent_bh, lookups, v1_cfg, instructions) = match &msg {
                ArchiveV2HotMessagePayload::Legacy(m) => (
                    m.header,
                    &m.account_keys,
                    &m.recent_blockhash,
                    &[][..],
                    None,
                    &m.instructions,
                ),
                ArchiveV2HotMessagePayload::V0(m) => (
                    m.header,
                    &m.account_keys,
                    &m.recent_blockhash,
                    m.address_table_lookups.as_slice(),
                    None,
                    &m.instructions,
                ),
                ArchiveV2HotMessagePayload::V1(m) => (
                    m.header,
                    &m.account_keys,
                    &m.recent_blockhash,
                    &[][..],
                    Some(&m.config),
                    &m.instructions,
                ),
            };
            let resolved_static: Vec<[u8; 32]> = static_keys
                .iter()
                .map(|k| resolve_compact_pubkey(k, src_reg))
                .collect::<Result<_>>()?;
            let recent_blockhash = match recent_bh {
                OwnedCompactRecentBlockhash::Id(id) => src_bh.resolve(*id)?,
                OwnedCompactRecentBlockhash::Nonce(b) => *b,
            };
            let resolved_lookups: Vec<ResolvedAddressTableLookup<'_>> = lookups
                .iter()
                .map(|l| {
                    Ok(ResolvedAddressTableLookup {
                        account_key: resolve_compact_pubkey(&l.account_key, src_reg)?,
                        writable_indexes: &l.writable_indexes,
                        readonly_indexes: &l.readonly_indexes,
                    })
                })
                .collect::<Result<_>>()?;
            let version = if let Some(cfg) = v1_cfg {
                SignedMessageVersion::V1 {
                    config: SignedTransactionConfig {
                        priority_fee: cfg.priority_fee,
                        compute_unit_limit: cfg.compute_unit_limit,
                        loaded_accounts_data_size_limit: cfg.loaded_accounts_data_size_limit,
                        heap_size: cfg.heap_size,
                    },
                }
            } else if !resolved_lookups.is_empty()
                || matches!(msg, ArchiveV2HotMessagePayload::V0(_))
            {
                SignedMessageVersion::V0 {
                    address_table_lookups: &resolved_lookups,
                }
            } else {
                SignedMessageVersion::Legacy
            };
            let per_ix_cands: Vec<_> = instructions
                .iter()
                .map(|ix| reconstruct_instruction_data_candidates(&ix.data, vote_hashes))
                .collect::<Result<_, _>>()?;
            let signed_ixs: Vec<SignedInstructionCandidates<'_>> = instructions
                .iter()
                .zip(per_ix_cands.iter())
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
                    static_account_keys: &resolved_static,
                    recent_blockhash,
                    instructions: &signed_ixs,
                },
                MAX_SIGNED_MESSAGE_CANDIDATE_COMBINATIONS,
                &sigs,
            )?;
            Ok(selected.signed_message)
        }
    }
}

fn read_sigs_at(file: &mut File, offset_bytes: u64, count: u8) -> Result<Vec<[u8; 64]>> {
    let n = usize::from(count);
    let mut raw = vec![0u8; n * 64];
    file.seek(SeekFrom::Start(offset_bytes))?;
    file.read_exact(&mut raw)?;
    Ok(raw
        .chunks_exact(64)
        .map(|c| c.try_into().unwrap())
        .collect())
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
