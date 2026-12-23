use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use blockzilla_archive_v2::{
    ARCHIVE_V2_BLOCK_INDEX_FILE, ARCHIVE_V2_BLOCKHASH_INDEX_V3_FILE,
    ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE, ARCHIVE_V2_BLOCKS_FILE,
    ARCHIVE_V2_GENERATION_MANIFEST_FILE, ARCHIVE_V2_GENESIS_BIN_FILE,
    ARCHIVE_V2_HOT_INDEX_HEADER_LEN, ARCHIVE_V2_HOT_INDEX_MAGIC, ARCHIVE_V2_HOT_INDEX_VERSION,
    ARCHIVE_V2_META_FILE, ARCHIVE_V2_POH_FILE, ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE, ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE, ARCHIVE_V2_SHREDDING_FILE,
    ARCHIVE_V2_SKIPPED_SLOTS_FILE, ARCHIVE_V2_TX_FLAG_HAS_INNER_IX, ARCHIVE_V2_TX_FLAG_HAS_LOGS,
    ARCHIVE_V2_TX_FLAG_HAS_METADATA, ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES,
    ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE, ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN,
    ARCHIVE_V3_BLOCKS_FILE, ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE,
    ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_SCHEMA_VERSION,
    ARCHIVE_V3_GENERATION_MANIFEST_SCHEMA_VERSION, ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD,
    ARCHIVE_V3_HOT_INDEX_KNOWN_FLAGS, ARCHIVE_V3_HOT_INDEX_VERSION,
    ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN, ARCHIVE_V3_SLOT_OFFSETS_FILE,
    ARCHIVE_V3_SLOT_OFFSETS_VERSION, ArchiveV2HotMetaRecord, ArchiveV3GenerationManifest,
    ArchiveV3SlotOffsetsEntry, ArchiveV3SlotOffsetsHeader, BLOCK_TIME_GAP_FILE,
    CURRENT_TYPED_ERRORS_MARKER_FILE, FRAME0_SIDECAR_DATA, V3DecodeScratch,
    WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY, WINCODE_ARCHIVE_V2_VERSION,
    WINCODE_ARCHIVE_V3_FLAG_COMPACT_HOT_PAYLOAD, WINCODE_ARCHIVE_V3_KNOWN_META_FLAGS,
    WINCODE_ARCHIVE_V3_VERSION, archive_v3_blocks_file_name, archive_v3_blocks_shard_file_name,
    canonical_v3_required_files, decode_frame0_v3_header,
    decode_merged_blockhash_registry_header_v3, decode_poh_v3_header,
    decode_prev_blockhash_tail_v3, decode_shredding_v3_header,
    decode_v3_concat_uncompressed_with_context_and_scratch,
    decode_v3_concat_uncompressed_with_scratch, decode_v6_frame_c_consensus_only, decode_v6_frame0,
    decode_vote_hash_registry_header_v2, definitive_v3_nas_required_files_for_shards,
    deserialize_archive_v2_hot_block_blob, deserialize_archive_v3_hot_block_blob,
    frame0_v3_expected_file_len, is_canonical_v3_allowed_file, is_definitive_v3_allowed_file,
    is_merged_blockhash_registry_v3, is_poh_v3_header, is_prev_blockhash_tail_v3,
    is_shredding_v3_header, is_v3_frame0, is_valid_archive_v3_zstd_level, is_vote_hash_registry_v2,
    parse_archive_v3_blocks_shard_file_name, parse_slot_offsets_v3_file,
    read_archive_v2_hot_block_index_file, slot_offsets_v3_shard_lengths,
    split_v6_frame_c_compressed, split_v6_frame1a_sections,
};
use blockzilla_compact_v2_reader::{
    COMPACT_V2_CURRENT_MESSAGE_SCHEMA_MARKER_FILE, COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE,
    COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_FILE, advise_file_dontneed_range,
    advise_file_sequential,
};
use blockzilla_primitives::historical_source_wincode_leb128_config;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const ARCHIVE_V2_POST_UNKNOWN_FALLBACKS_MARKER: &str =
    "archive-v2-message-schema-post-unknown-fallbacks-v1.marker";
const HISTORICAL_GENESIS_TAG: u8 = 4;

#[derive(Debug, Clone, Default)]
pub struct AuditOptions {
    pub epoch: Option<u64>,
    pub slots_per_epoch: u64,
    pub scan_missing_metadata: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingMetadataCounts {
    pub total_blocks: u64,
    pub total_transactions: u64,
    pub missing_metadata_txs: u64,
    pub missing_inner_ix_txs: u64,
    pub missing_logs_txs: u64,
    pub missing_token_balances_txs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServingLimitBlock {
    pub slot: u64,
    pub compressed_total_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_count: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpochAuditReport {
    pub epoch: u64,
    pub dir: String,
    pub is_canonical_v3: bool,
    pub definitive_v3: bool,
    pub shard_count: u16,
    pub block_count: Option<u64>,
    pub index_version: Option<u16>,
    pub zstd_level: Option<i32>,
    pub index_flags: Option<u32>,
    pub compact_hot_payload: bool,
    pub meta_version: Option<u16>,
    pub meta_flags: Option<u32>,
    pub epoch0_legacy_genesis_tag_4: bool,
    pub registry_order: String,
    pub has_registry_counts: bool,
    pub has_registry_mphf: bool,
    pub blockhash_registry_layout: String,
    pub prev_blockhash_tail_format: String,
    pub vote_hash_format: String,
    pub frame0_sidecar_format: String,
    pub poh_format: String,
    pub shredding_format: String,
    pub message_schema: String,
    pub metadata_schema: String,
    pub has_genesis_bin: bool,
    pub has_blockhash_index_v3: bool,
    pub has_block_time_gaps: bool,
    pub has_skipped_slots: bool,
    pub manifest_schema_version: Option<u32>,
    pub marker_files: Vec<String>,
    pub stray_files: Vec<String>,
    pub missing_v3_files: Vec<String>,
    pub dir_mode_octal: Option<String>,
    pub non_0444_files: Vec<String>,
    pub missing_metadata_counts: Option<MissingMetadataCounts>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocks_above_serving_limits: Vec<ServingLimitBlock>,
    pub drifts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveAuditReport {
    pub archive_root: String,
    pub start_epoch: u64,
    pub end_epoch: u64,
    pub audited_epochs: usize,
    pub canonical_v3_epochs: usize,
    pub missing_epoch_dirs: Vec<u64>,
    pub epochs: Vec<EpochAuditReport>,
}

pub fn audit_archive_root(
    archive_root: &Path,
    start_epoch: u64,
    end_epoch: u64,
    slots_per_epoch: u64,
    scan_missing_metadata: bool,
) -> Result<ArchiveAuditReport> {
    ensure!(start_epoch <= end_epoch, "start_epoch > end_epoch");
    let mut epochs = Vec::new();
    let mut missing_epoch_dirs = Vec::new();
    let mut canonical_v3_epochs = 0usize;

    for epoch in start_epoch..=end_epoch {
        let dir = archive_root.join(format!("epoch-{epoch}"));
        if !dir.exists() {
            missing_epoch_dirs.push(epoch);
            continue;
        }
        let report = audit_epoch_dir(
            &dir,
            AuditOptions {
                epoch: Some(epoch),
                slots_per_epoch,
                scan_missing_metadata,
            },
        )?;
        if report.is_canonical_v3 {
            canonical_v3_epochs += 1;
        }
        epochs.push(report);
    }

    Ok(ArchiveAuditReport {
        archive_root: archive_root.display().to_string(),
        start_epoch,
        end_epoch,
        audited_epochs: epochs.len(),
        canonical_v3_epochs,
        missing_epoch_dirs,
        epochs,
    })
}

pub fn audit_epoch_dir(dir: &Path, options: AuditOptions) -> Result<EpochAuditReport> {
    let is_definitive = dir.join(ARCHIVE_V3_SLOT_OFFSETS_FILE).exists();
    let epoch = options
        .epoch
        .or_else(|| infer_epoch_from_dir(dir))
        .or_else(|| {
            if is_definitive {
                let mut f = File::open(dir.join(ARCHIVE_V3_SLOT_OFFSETS_FILE)).ok()?;
                let mut hdr = [0u8; blockzilla_archive_v2::ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN];
                f.read_exact(&mut hdr).ok()?;
                blockzilla_archive_v2::decode_slot_offsets_v3_header(&hdr)
                    .ok()
                    .map(|h| u64::from(h.epoch))
            } else {
                None
            }
        })
        .unwrap_or(0);
    let slots_per_epoch = if options.slots_per_epoch == 0 {
        432_000
    } else {
        options.slots_per_epoch
    };

    let mut entries = BTreeSet::new();
    let mut marker_files = Vec::new();
    let mut stray_files = Vec::new();
    let mut non_0444_files = Vec::new();

    for entry in std::fs::read_dir(dir).with_context(|| format!("read_dir {}", dir.display()))? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta = entry.metadata()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if mode != 0o444 {
                non_0444_files.push(format!("{name}:{mode:04o}"));
            }
        }
        if name.ends_with(".marker") {
            marker_files.push(name.clone());
        }
        let allowed = if is_definitive {
            name == ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE
                || is_definitive_v3_allowed_file(epoch, &name)
        } else {
            name == ARCHIVE_V2_GENERATION_MANIFEST_FILE
                || is_canonical_v3_allowed_file(epoch, &name)
        };
        if !allowed {
            stray_files.push(name.clone());
        }
        entries.insert(name);
    }

    #[cfg(unix)]
    let dir_mode_octal = {
        use std::os::unix::fs::PermissionsExt;
        Some(format!(
            "{:04o}",
            std::fs::metadata(dir)?.permissions().mode() & 0o777
        ))
    };
    #[cfg(not(unix))]
    let dir_mode_octal = None;

    if is_definitive {
        return audit_definitive_v3_epoch_dir(
            dir,
            epoch,
            slots_per_epoch,
            entries,
            marker_files,
            stray_files,
            dir_mode_octal,
            non_0444_files,
            options.scan_missing_metadata,
        );
    }

    let missing_v3_files = canonical_v3_required_files(epoch)
        .into_iter()
        .filter(|name| !entries.contains(*name))
        .map(str::to_owned)
        .collect::<Vec<_>>();

    let mut drifts = Vec::new();

    // Index header inspection.
    let mut block_count = None;
    let mut index_version = None;
    let mut zstd_level = None;
    let mut index_flags = None;
    let index_path = dir.join(ARCHIVE_V2_BLOCK_INDEX_FILE);
    if index_path.exists() {
        let mut f = File::open(&index_path)?;
        let mut hdr = [0u8; ARCHIVE_V2_HOT_INDEX_HEADER_LEN];
        if f.read_exact(&mut hdr).is_ok() && &hdr[..8] == ARCHIVE_V2_HOT_INDEX_MAGIC {
            let ver = u16::from_le_bytes(hdr[8..10].try_into().unwrap());
            let rows = u64::from_le_bytes(hdr[12..20].try_into().unwrap());
            let lvl = i32::from_le_bytes(hdr[28..32].try_into().unwrap());
            let flg = u32::from_le_bytes(hdr[32..36].try_into().unwrap());
            index_version = Some(ver);
            block_count = Some(rows);
            zstd_level = Some(lvl);
            index_flags = Some(flg);
            if ver == ARCHIVE_V2_HOT_INDEX_VERSION {
                drifts.push("index-v1-legacy".to_owned());
                if !is_valid_archive_v3_zstd_level(lvl) {
                    drifts.push(format!("zstd-level-{lvl}"));
                }
                if flg != 0 {
                    drifts.push(format!("index-nonzero-flags-{flg:#x}"));
                }
            } else if ver == ARCHIVE_V3_HOT_INDEX_VERSION {
                if !is_valid_archive_v3_zstd_level(lvl) {
                    drifts.push(format!("zstd-level-{lvl}"));
                }
                if flg & !ARCHIVE_V3_HOT_INDEX_KNOWN_FLAGS != 0 {
                    drifts.push(format!("index-unknown-flags-{flg:#x}"));
                }
            } else {
                drifts.push(format!("index-unknown-version-{ver}"));
                if !is_valid_archive_v3_zstd_level(lvl) {
                    drifts.push(format!("zstd-level-{lvl}"));
                }
            }
        } else {
            drifts.push("index-corrupt-header".to_owned());
        }
    } else {
        drifts.push("missing-blocks-index".to_owned());
    }

    // Meta inspection.
    let mut meta_version = None;
    let mut meta_flags = None;
    let mut epoch0_legacy_genesis_tag_4 = false;
    let meta_path = dir.join(ARCHIVE_V2_META_FILE);
    if meta_path.exists() {
        let mut reader = BufReader::new(File::open(&meta_path)?);
        let mut pos = 0usize;
        while let Some(mut frame) = read_leb_frame(&mut reader)? {
            if epoch == 0 && pos == 1 && frame.first() == Some(&HISTORICAL_GENESIS_TAG) {
                epoch0_legacy_genesis_tag_4 = true;
                frame[0] = 1;
            }
            if let Ok(rec) = decode_meta_frame(&frame) {
                if let ArchiveV2HotMetaRecord::Header(h) = rec {
                    meta_version = Some(h.version);
                    meta_flags = Some(h.flags);
                    if h.version == WINCODE_ARCHIVE_V2_VERSION {
                        drifts.push("meta-v2-legacy".to_owned());
                        if h.flags & WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY != 0 {
                            drifts.push("registry-first-seen-flag".to_owned());
                        }
                    } else if h.version == WINCODE_ARCHIVE_V3_VERSION {
                        if h.flags & !WINCODE_ARCHIVE_V3_KNOWN_META_FLAGS != 0 {
                            drifts.push("meta-v3-disallowed-flags".to_owned());
                        }
                    } else {
                        drifts.push(format!("meta-unknown-version-{}", h.version));
                    }
                }
            }
            pos += 1;
        }
        if epoch0_legacy_genesis_tag_4 {
            drifts.push("epoch0-genesis-tag-4".to_owned());
        }
    } else {
        drifts.push("missing-meta-wincode".to_owned());
    }

    // Lockstep check between index and meta COMPACT_HOT_PAYLOAD flags on V3.
    let idx_compact = index_version == Some(ARCHIVE_V3_HOT_INDEX_VERSION)
        && index_flags.is_some_and(|f| f & ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD != 0);
    let meta_compact = meta_version == Some(WINCODE_ARCHIVE_V3_VERSION)
        && meta_flags.is_some_and(|f| f & WINCODE_ARCHIVE_V3_FLAG_COMPACT_HOT_PAYLOAD != 0);
    if index_version == Some(ARCHIVE_V3_HOT_INDEX_VERSION)
        && meta_version == Some(WINCODE_ARCHIVE_V3_VERSION)
        && idx_compact != meta_compact
    {
        drifts.push("compact-hot-payload-flag-mismatch".to_owned());
    }
    let compact_hot_payload = idx_compact && meta_compact;

    // Registry checks (streaming — never loads full registry.bin into RAM!).
    let has_registry_counts = entries.contains(ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE);
    let has_registry_mphf = entries.contains(ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE);
    let reg_path = dir.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE);
    let counts_path = dir.join(ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE);
    let reg_entries = std::fs::metadata(&reg_path)
        .ok()
        .filter(|m| m.len().is_multiple_of(32))
        .map(|m| m.len() / 32);
    let registry_order = if meta_flags
        .is_some_and(|f| f & WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY != 0)
    {
        if !has_registry_counts {
            drifts.push("missing-registry-counts".to_owned());
        } else if let Some(n_keys) = reg_entries
            && !crate::upgrade::validate_registry_counts_len_streaming(&counts_path, n_keys)
                .unwrap_or(false)
        {
            drifts.push("registry-counts-length-mismatch".to_owned());
        }
        "first-seen".to_owned()
    } else if has_registry_counts
        && crate::upgrade::check_usage_sorted_streaming(&reg_path, &counts_path).unwrap_or(false)
    {
        "usage-sorted".to_owned()
    } else if has_registry_counts {
        drifts.push("registry-not-strictly-usage-sorted".to_owned());
        "unsorted".to_owned()
    } else {
        drifts.push("missing-registry-counts".to_owned());
        "unknown-no-counts".to_owned()
    };
    if !has_registry_mphf {
        drifts.push("missing-registry-mphf".to_owned());
    }

    // Blockhash registry layout.
    let bh_path = dir.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE);
    let blockhash_registry_layout = if bh_path.exists() {
        let len = std::fs::metadata(&bh_path)?.len();
        if len % 32 != 0 {
            drifts.push("blockhash-registry-invalid-width".to_owned());
            "invalid-width".to_owned()
        } else {
            let mut head = [0u8; ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN];
            let read_n = if len >= ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN as u64 {
                let mut f = File::open(&bh_path)?;
                f.read(&mut head)?
            } else {
                0
            };
            if read_n == ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN
                && is_merged_blockhash_registry_v3(&head)
            {
                match decode_merged_blockhash_registry_header_v3(
                    &head,
                    Some(epoch),
                    slots_per_epoch,
                ) {
                    Ok(hdr)
                        if hdr.has_boundary_id_zero()
                            && block_count
                                .is_none_or(|b| hdr.expected_file_bytes(b) == Some(len)) =>
                    {
                        "bzbhr001".to_owned()
                    }
                    _ => {
                        drifts.push("corrupt-bzbhr001".to_owned());
                        "bzbhr001-invalid".to_owned()
                    }
                }
            } else {
                drifts.push("blockhash-registry-not-bzbhr001".to_owned());
                let recs = len / 32;
                match block_count {
                    Some(b) if recs == b + 1 => "boundary-prefixed".to_owned(),
                    Some(b) if recs == b => {
                        drifts.push("blockhash-registry-no-boundary-prefix".to_owned());
                        "block-count-only".to_owned()
                    }
                    _ => {
                        drifts.push("blockhash-registry-count-mismatch".to_owned());
                        "mismatch".to_owned()
                    }
                }
            }
        }
    } else {
        drifts.push("missing-blockhash-registry".to_owned());
        "absent".to_owned()
    };

    // prev_blockhash_tail.bin inspection (eliminated in Canonical V3 BZBHR001).
    let tail_path = dir.join(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE);
    let prev_blockhash_tail_format = if tail_path.exists() {
        let bytes = std::fs::read(&tail_path)?;
        if epoch == 0 {
            drifts.push("epoch0-unexpected-prev-blockhash-tail".to_owned());
        } else if blockhash_registry_layout == "bzbhr001" {
            drifts.push("stale-prev-blockhash-tail-with-bzbhr001".to_owned());
        }
        if is_prev_blockhash_tail_v3(&bytes) {
            if epoch >= 1 && decode_prev_blockhash_tail_v3(&bytes, epoch, slots_per_epoch).is_err()
            {
                drifts.push("corrupt-bzpht001".to_owned());
                "bzpht001-invalid".to_owned()
            } else {
                if blockhash_registry_layout != "bzbhr001" {
                    drifts.push("prev-blockhash-tail-legacy-separate".to_owned());
                }
                "bzpht001".to_owned()
            }
        } else {
            let max_300 = ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN + 300 * 40;
            if bytes.len() > max_300 || bytes.is_empty() {
                drifts.push("prev-blockhash-tail-invalid-size".to_owned());
                "invalid".to_owned()
            } else if bytes.len() % 40 == 0 && bytes.len() % 32 == 0 {
                drifts.push("prev-blockhash-tail-ambiguous-headerless".to_owned());
                "ambiguous".to_owned()
            } else if bytes.len() % 40 == 0 {
                drifts.push("prev-blockhash-tail-headerless-40b".to_owned());
                "headerless-40b".to_owned()
            } else if bytes.len() % 32 == 0 {
                drifts.push("prev-blockhash-tail-headerless-32b".to_owned());
                "headerless-32b".to_owned()
            } else {
                drifts.push("prev-blockhash-tail-corrupt".to_owned());
                "invalid".to_owned()
            }
        }
    } else if blockhash_registry_layout == "bzbhr001" {
        "merged-in-bzbhr001".to_owned()
    } else if epoch >= 1 {
        drifts.push("missing-prev-blockhash-tail".to_owned());
        "absent".to_owned()
    } else {
        "absent".to_owned()
    };

    // PoH & shredding format.
    let poh_path = dir.join(ARCHIVE_V2_POH_FILE);
    let poh_format = if poh_path.exists() {
        let mut f = File::open(&poh_path)?;
        let mut head = [0u8; 40];
        let n = f.read(&mut head)?;
        if n == 40 && is_poh_v3_header(&head) {
            if decode_poh_v3_header(&head).is_ok() {
                "bzpoh001".to_owned()
            } else {
                drifts.push("corrupt-bzpoh001".to_owned());
                "bzpoh001-invalid".to_owned()
            }
        } else {
            drifts.push("poh-headerless".to_owned());
            "headerless".to_owned()
        }
    } else {
        drifts.push("missing-poh-wincode".to_owned());
        "absent".to_owned()
    };

    let shred_path = dir.join(ARCHIVE_V2_SHREDDING_FILE);
    let shredding_format = if shred_path.exists() {
        let mut f = File::open(&shred_path)?;
        let mut head = [0u8; 32];
        let n = f.read(&mut head)?;
        if n == 32 && is_shredding_v3_header(&head) {
            if decode_shredding_v3_header(&head).is_ok() {
                "bzshr001".to_owned()
            } else {
                drifts.push("corrupt-bzshr001".to_owned());
                "bzshr001-invalid".to_owned()
            }
        } else {
            drifts.push("shredding-headerless".to_owned());
            "headerless".to_owned()
        }
    } else {
        drifts.push("missing-shredding-wincode".to_owned());
        "absent".to_owned()
    };

    let message_schema = if entries.contains(COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_FILE) {
        drifts.push("message-schema-may24".to_owned());
        "may24-pre-unknown-fallbacks".to_owned()
    } else if entries.contains(COMPACT_V2_CURRENT_MESSAGE_SCHEMA_MARKER_FILE)
        || entries.contains(ARCHIVE_V2_POST_UNKNOWN_FALLBACKS_MARKER)
        || index_version == Some(ARCHIVE_V3_HOT_INDEX_VERSION)
    {
        "current".to_owned()
    } else {
        "current-implicit".to_owned()
    };

    let metadata_schema = if entries.contains(COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE) {
        drifts.push("metadata-schema-legacy-raw-error".to_owned());
        "legacy-raw-error".to_owned()
    } else if entries.contains(CURRENT_TYPED_ERRORS_MARKER_FILE)
        || index_version == Some(ARCHIVE_V3_HOT_INDEX_VERSION)
    {
        "current-typed-error".to_owned()
    } else {
        "current-implicit".to_owned()
    };

    let has_genesis_bin = entries.contains(ARCHIVE_V2_GENESIS_BIN_FILE);
    if epoch == 0 && !has_genesis_bin {
        drifts.push("missing-epoch0-genesis-bin".to_owned());
    } else if epoch >= 1 && has_genesis_bin {
        drifts.push("unexpected-genesis-bin-nonzero-epoch".to_owned());
    }

    let has_blockhash_index_v3 = entries.contains(ARCHIVE_V2_BLOCKHASH_INDEX_V3_FILE);
    if !has_blockhash_index_v3 {
        drifts.push("missing-blockhash-index-v3".to_owned());
    }
    let has_block_time_gaps = entries.contains(BLOCK_TIME_GAP_FILE);
    if !has_block_time_gaps {
        drifts.push("missing-block-time-gaps".to_owned());
    }
    let has_skipped_slots = entries.contains(ARCHIVE_V2_SKIPPED_SLOTS_FILE);
    if !has_skipped_slots {
        drifts.push("missing-skipped-slots".to_owned());
    }

    let manifest_path = dir.join(ARCHIVE_V2_GENERATION_MANIFEST_FILE);
    let manifest_schema_version = if manifest_path.exists() {
        let text = std::fs::read_to_string(&manifest_path)?;
        if let Ok(v3) = serde_json::from_str::<ArchiveV3GenerationManifest>(&text) {
            if let Err(err) = v3.validate() {
                drifts.push(format!("invalid-v3-manifest:{err}"));
            } else if v3.epoch != epoch {
                drifts.push(format!("invalid-v3-manifest:epoch {} != {epoch}", v3.epoch));
            } else {
                if let Some(lvl) = zstd_level {
                    if v3.zstd_level != lvl {
                        drifts.push(format!(
                            "manifest-zstd-level-mismatch:{}!={lvl}",
                            v3.zstd_level
                        ));
                    }
                }
                if (registry_order == "first-seen" || registry_order == "usage-sorted")
                    && v3.registry_order != registry_order
                {
                    drifts.push(format!(
                        "manifest-registry-order-mismatch:{}!={registry_order}",
                        v3.registry_order
                    ));
                }
            }
            Some(v3.schema_version)
        } else if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
            let sv = v
                .get("schema_version")
                .and_then(|x| x.as_u64())
                .map(|x| x as u32);
            if sv != Some(ARCHIVE_V3_GENERATION_MANIFEST_SCHEMA_VERSION) {
                drifts.push(format!("manifest-legacy-schema-{}", sv.unwrap_or(0)));
            }
            sv
        } else {
            drifts.push("corrupt-generation-manifest".to_owned());
            None
        }
    } else {
        drifts.push("missing-generation-manifest".to_owned());
        None
    };

    if !marker_files.is_empty() {
        drifts.push("stray-marker-files".to_owned());
    }
    if !stray_files.is_empty() {
        drifts.push("stray-non-v3-files".to_owned());
    }
    if !missing_v3_files.is_empty() {
        drifts.push("missing-required-v3-files".to_owned());
    }
    if dir_mode_octal.as_deref() != Some("0555") || !non_0444_files.is_empty() {
        drifts.push("non-canonical-permissions".to_owned());
    }

    let missing_metadata_counts = if options.scan_missing_metadata
        && index_path.exists()
        && dir.join(ARCHIVE_V2_BLOCKS_FILE).exists()
    {
        Some(scan_missing_metadata_counts(
            dir,
            index_version == Some(ARCHIVE_V3_HOT_INDEX_VERSION),
        )?)
    } else {
        None
    };

    let is_canonical_v3 = drifts.is_empty();

    Ok(EpochAuditReport {
        epoch,
        dir: dir.display().to_string(),
        is_canonical_v3,
        definitive_v3: false,
        shard_count: 0,
        block_count,
        index_version,
        zstd_level,
        index_flags,
        compact_hot_payload,
        meta_version,
        meta_flags,
        epoch0_legacy_genesis_tag_4,
        registry_order,
        has_registry_counts,
        has_registry_mphf,
        blockhash_registry_layout,
        prev_blockhash_tail_format,
        vote_hash_format: if entries.contains(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE) {
            "legacy-65b".to_owned()
        } else {
            "absent".to_owned()
        },
        frame0_sidecar_format: "absent".to_owned(),
        poh_format,
        shredding_format,
        message_schema,
        metadata_schema,
        has_genesis_bin,
        has_blockhash_index_v3,
        has_block_time_gaps,
        has_skipped_slots,
        manifest_schema_version,
        marker_files,
        stray_files,
        missing_v3_files,
        dir_mode_octal,
        non_0444_files,
        missing_metadata_counts,
        blocks_above_serving_limits: Vec::new(),
        drifts,
    })
}

#[allow(clippy::too_many_arguments)]
fn audit_definitive_v3_epoch_dir(
    dir: &Path,
    epoch: u64,
    slots_per_epoch: u64,
    entries: BTreeSet<String>,
    marker_files: Vec<String>,
    stray_files: Vec<String>,
    dir_mode_octal: Option<String>,
    non_0444_files: Vec<String>,
    scan_missing_metadata: bool,
) -> Result<EpochAuditReport> {
    let mut drifts = Vec::new();
    let so_path = dir.join(ARCHIVE_V3_SLOT_OFFSETS_FILE);
    let so_bytes = std::fs::read(&so_path)?;
    let parsed_so = parse_slot_offsets_v3_file(&so_bytes);
    let (so_hdr_opt, so_entries_opt): (
        Option<ArchiveV3SlotOffsetsHeader>,
        Option<Vec<ArchiveV3SlotOffsetsEntry>>,
    ) = match parsed_so {
        Ok((hdr, ents)) => {
            if u64::from(hdr.epoch) != epoch {
                drifts.push(format!(
                    "slot-offsets-epoch-mismatch:{}!={epoch}",
                    hdr.epoch
                ));
            }
            if u64::from(hdr.slot_count) != slots_per_epoch {
                drifts.push(format!(
                    "slot-offsets-slot-count-mismatch:{}!={slots_per_epoch}",
                    hdr.slot_count
                ));
            }
            if !hdr.canonical_v3()
                || !hdr.compact_hot_payload()
                || !hdr.inline_signatures()
                || !(hdr.frame0_v4() || hdr.frame0_v5() || hdr.frame0_v6())
            {
                drifts.push("slot-offsets-missing-definitive-flags".to_owned());
            }
            if hdr.sharded_blocks() {
                if entries.contains(ARCHIVE_V3_BLOCKS_FILE) {
                    drifts.push("mixed-monolithic-and-sharded-blocks".to_owned());
                }
                for name in &entries {
                    if let Some(sid) = parse_archive_v3_blocks_shard_file_name(name)
                        && sid >= hdr.shard_count
                    {
                        drifts.push(format!("extra-block-shard-{name}"));
                    }
                }
                match slot_offsets_v3_shard_lengths(&hdr, &ents) {
                    Ok(expected_lens) => {
                        for (sid, &expected_len) in expected_lens.iter().enumerate() {
                            let shard_name = archive_v3_blocks_shard_file_name(sid as u16);
                            if let Ok(bm) = std::fs::metadata(dir.join(&shard_name)) {
                                if bm.len() != expected_len {
                                    drifts.push(format!("block-shard-size-mismatch-{shard_name}"));
                                }
                            } else {
                                drifts.push(format!("missing-block-shard-{shard_name}"));
                            }
                        }
                    }
                    Err(_) => drifts.push("invalid-sharded-slot-offsets-layout".to_owned()),
                }
            } else {
                for name in &entries {
                    if parse_archive_v3_blocks_shard_file_name(name).is_some() {
                        drifts.push(format!("unexpected-block-shard-{name}"));
                    }
                }
                if let Ok(bm) = std::fs::metadata(dir.join(ARCHIVE_V3_BLOCKS_FILE)) {
                    if bm.len() != hdr.blocks_bytes {
                        drifts.push("blocks-zstd-size-mismatch".to_owned());
                    }
                } else {
                    drifts.push("missing-blocks-zstd".to_owned());
                }
            }
            (Some(hdr), Some(ents))
        }
        Err(_) => {
            drifts.push("corrupt-slot-offsets-bin".to_owned());
            (None, None)
        }
    };

    let shard_count = so_hdr_opt.as_ref().map_or(0, |h| h.shard_count);
    let block_count = so_hdr_opt.as_ref().map(|h| u64::from(h.block_count));
    let zstd_level = so_hdr_opt.as_ref().map(|h| i32::from(h.zstd_level));
    let index_flags = so_hdr_opt.as_ref().map(|h| u32::from(h.flags));
    let compact_hot_payload = so_hdr_opt
        .as_ref()
        .is_some_and(ArchiveV3SlotOffsetsHeader::compact_hot_payload);
    let has_vote_hashes = so_hdr_opt
        .as_ref()
        .is_some_and(|h| h.vote_hash_row_len != 0);

    let missing_v3_files =
        definitive_v3_nas_required_files_for_shards(epoch, has_vote_hashes, shard_count)
            .into_iter()
            .filter(|name| !entries.contains(name))
            .collect::<Vec<_>>();

    // Registry checks.
    let has_registry_counts = entries.contains(ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE);
    let has_registry_mphf = entries.contains(ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE);
    let reg_path = dir.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE);
    let counts_path = dir.join(ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE);
    let reg_entries = std::fs::metadata(&reg_path)
        .ok()
        .filter(|m| m.len().is_multiple_of(32))
        .map(|m| m.len() / 32);
    if let (Some(hdr), Some(n_keys)) = (&so_hdr_opt, reg_entries)
        && n_keys != u64::from(hdr.registry_pubkey_count)
    {
        drifts.push("registry-pubkey-count-mismatch".to_owned());
    }
    let registry_order = if so_hdr_opt
        .as_ref()
        .is_some_and(ArchiveV3SlotOffsetsHeader::first_seen_registry)
    {
        if !has_registry_counts {
            drifts.push("missing-registry-counts".to_owned());
        } else if let Some(n_keys) = reg_entries
            && !crate::upgrade::validate_registry_counts_len_streaming(&counts_path, n_keys)
                .unwrap_or(false)
        {
            drifts.push("registry-counts-length-mismatch".to_owned());
        }
        "first-seen".to_owned()
    } else if has_registry_counts
        && crate::upgrade::check_usage_sorted_streaming(&reg_path, &counts_path).unwrap_or(false)
    {
        "usage-sorted".to_owned()
    } else if has_registry_counts {
        drifts.push("registry-not-strictly-usage-sorted".to_owned());
        "unsorted".to_owned()
    } else {
        drifts.push("missing-registry-counts".to_owned());
        "unknown-no-counts".to_owned()
    };
    if !has_registry_mphf {
        drifts.push("missing-registry-mphf".to_owned());
    }

    // BZBHR001 blockhash_registry.bin.
    let bh_path = dir.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE);
    let blockhash_registry_layout = if bh_path.exists() {
        let len = std::fs::metadata(&bh_path)?.len();
        let mut head = [0u8; ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN];
        let read_n = if len >= ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN as u64 {
            File::open(&bh_path)?.read(&mut head)?
        } else {
            0
        };
        if read_n == ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN
            && is_merged_blockhash_registry_v3(&head)
        {
            match decode_merged_blockhash_registry_header_v3(&head, Some(epoch), slots_per_epoch) {
                Ok(hdr)
                    if hdr.has_boundary_id_zero()
                        && block_count.is_none_or(|b| hdr.expected_file_bytes(b) == Some(len))
                        && so_hdr_opt.as_ref().is_none_or(|so| {
                            hdr.tail_count == so.blockhash_tail_count
                                && hdr.prev_last_slot == so.prev_last_slot()
                        }) =>
                {
                    "bzbhr001".to_owned()
                }
                _ => {
                    drifts.push("corrupt-bzbhr001".to_owned());
                    "bzbhr001-invalid".to_owned()
                }
            }
        } else {
            drifts.push("blockhash-registry-not-bzbhr001".to_owned());
            "non-bzbhr001".to_owned()
        }
    } else {
        drifts.push("missing-blockhash-registry".to_owned());
        "absent".to_owned()
    };

    // BZVHR002 vote_hash_registry.bin (or omitted when vote_hash_row_len == 0).
    let vh_path = dir.join(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE);
    let vote_hash_format = match so_hdr_opt.as_ref().map(|h| h.vote_hash_row_len) {
        Some(0) => {
            if vh_path.exists() {
                drifts.push("unexpected-vote-hash-registry-when-row-len-zero".to_owned());
                "unexpected".to_owned()
            } else {
                "omitted".to_owned()
            }
        }
        Some(expected_rl) => {
            if vh_path.exists() {
                let raw = std::fs::read(&vh_path)?;
                if is_vote_hash_registry_v2(&raw) {
                    match decode_vote_hash_registry_header_v2(&raw, Some(epoch as u32)) {
                        Ok(vh)
                            if vh.row_len == u16::from(expected_rl)
                                && block_count.is_none_or(|b| u64::from(vh.block_count) == b)
                                && vh.expected_file_bytes() == Some(raw.len() as u64)
                                && so_hdr_opt.as_ref().is_none_or(|so| {
                                    !so.has_build_id()
                                        || vh.build_id == [0u8; 16]
                                        || vh.build_id == so.build_id
                                }) =>
                        {
                            format!("bzvhr002-{}b", vh.row_len)
                        }
                        _ => {
                            drifts.push("corrupt-bzvhr002".to_owned());
                            "bzvhr002-invalid".to_owned()
                        }
                    }
                } else {
                    drifts.push("vote-hash-not-bzvhr002".to_owned());
                    "legacy".to_owned()
                }
            } else {
                drifts.push("missing-vote-hash-registry".to_owned());
                "absent".to_owned()
            }
        }
        None => "unknown".to_owned(),
    };

    // Optional BZF003 frame0.zstd check.
    let f0_path = dir.join(FRAME0_SIDECAR_DATA);
    let frame0_sidecar_format = if f0_path.exists() {
        let f0_len = std::fs::metadata(&f0_path)?.len();
        let mut head = [0u8; 64];
        let n = File::open(&f0_path)?.read(&mut head)?;
        if n == 64 {
            match decode_frame0_v3_header(&head) {
                Ok(h)
                    if u64::from(h.epoch) == epoch
                        && block_count.is_none_or(|b| u64::from(h.row_count) == b)
                        && frame0_v3_expected_file_len(h.row_count, h.data_bytes).ok()
                            == Some(f0_len)
                        && so_hdr_opt.as_ref().is_none_or(|so| {
                            !so.has_build_id()
                                || h.build_id == [0u8; 16]
                                || h.build_id == so.build_id
                        }) =>
                {
                    "bzf003".to_owned()
                }
                _ => {
                    drifts.push("corrupt-bzf003-frame0".to_owned());
                    "bzf003-invalid".to_owned()
                }
            }
        } else {
            drifts.push("corrupt-bzf003-frame0".to_owned());
            "truncated".to_owned()
        }
    } else {
        "absent".to_owned()
    };

    // BZPOH001 & BZSHR001.
    let poh_path = dir.join(ARCHIVE_V2_POH_FILE);
    let poh_format = if poh_path.exists() {
        let mut f = File::open(&poh_path)?;
        let mut head = [0u8; 40];
        let n = f.read(&mut head)?;
        if n == 40 && is_poh_v3_header(&head) {
            if decode_poh_v3_header(&head).is_ok() {
                "bzpoh001".to_owned()
            } else {
                drifts.push("corrupt-bzpoh001".to_owned());
                "bzpoh001-invalid".to_owned()
            }
        } else {
            drifts.push("poh-headerless".to_owned());
            "headerless".to_owned()
        }
    } else {
        drifts.push("missing-poh-wincode".to_owned());
        "absent".to_owned()
    };

    let shred_path = dir.join(ARCHIVE_V2_SHREDDING_FILE);
    let shredding_format = if shred_path.exists() {
        let mut f = File::open(&shred_path)?;
        let mut head = [0u8; 32];
        let n = f.read(&mut head)?;
        if n == 32 && is_shredding_v3_header(&head) {
            if decode_shredding_v3_header(&head).is_ok() {
                "bzshr001".to_owned()
            } else {
                drifts.push("corrupt-bzshr001".to_owned());
                "bzshr001-invalid".to_owned()
            }
        } else {
            drifts.push("shredding-headerless".to_owned());
            "headerless".to_owned()
        }
    } else {
        drifts.push("missing-shredding-wincode".to_owned());
        "absent".to_owned()
    };

    let has_genesis_bin = entries.contains(ARCHIVE_V2_GENESIS_BIN_FILE);
    if epoch == 0 && !has_genesis_bin {
        drifts.push("missing-epoch0-genesis-bin".to_owned());
    } else if epoch >= 1 && has_genesis_bin {
        drifts.push("unexpected-genesis-bin-nonzero-epoch".to_owned());
    } else if epoch == 0 && has_genesis_bin && bh_path.exists() {
        let gbytes = std::fs::read(dir.join(ARCHIVE_V2_GENESIS_BIN_FILE))?;
        let ghash = Sha256::digest(&gbytes);
        let bh_bytes = std::fs::read(&bh_path)?;
        if bh_bytes.len() < 64 || &bh_bytes[32..64] != ghash.as_slice() {
            drifts.push("epoch0-genesis-hash-mismatch".to_owned());
        }
    }

    let manifest_path = dir.join(ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE);
    let manifest_schema_version = if manifest_path.exists() {
        let text = std::fs::read_to_string(&manifest_path)?;
        if let Ok(v3) = serde_json::from_str::<ArchiveV3GenerationManifest>(&text) {
            if let Err(err) = v3.validate() {
                drifts.push(format!("invalid-v3-manifest:{err}"));
            } else if v3.schema_version != ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_SCHEMA_VERSION
            {
                drifts.push(format!(
                    "manifest-schema-version-not-3:{}",
                    v3.schema_version
                ));
            } else if v3.epoch != epoch {
                drifts.push(format!("invalid-v3-manifest:epoch {} != {epoch}", v3.epoch));
            } else {
                if let Some(lvl) = zstd_level
                    && v3.zstd_level != lvl
                {
                    drifts.push(format!(
                        "manifest-zstd-level-mismatch:{}!={lvl}",
                        v3.zstd_level
                    ));
                }
                if (registry_order == "first-seen" || registry_order == "usage-sorted")
                    && v3.registry_order != registry_order
                {
                    drifts.push(format!(
                        "manifest-registry-order-mismatch:{}!={registry_order}",
                        v3.registry_order
                    ));
                }
                if let Some(ref so) = so_hdr_opt {
                    if v3.replay_metadata_provenance.is_some()
                        != so.has_replay_backfilled_metadata()
                    {
                        drifts.push("manifest-replay-provenance-mismatch".to_owned());
                    }
                    if v3.definitive_v3_shard_count() != so.shard_count {
                        drifts.push("manifest-shard-count-mismatch".to_owned());
                    }
                }
            }
            Some(v3.schema_version)
        } else {
            drifts.push("corrupt-generation-manifest".to_owned());
            None
        }
    } else {
        drifts.push("missing-generation-manifest".to_owned());
        None
    };

    if !marker_files.is_empty() {
        drifts.push("stray-marker-files".to_owned());
    }
    if !stray_files.is_empty() {
        drifts.push("stray-non-v3-files".to_owned());
    }
    if !missing_v3_files.is_empty() {
        drifts.push("missing-required-v3-files".to_owned());
    }
    if dir_mode_octal.as_deref() != Some("0555") || !non_0444_files.is_empty() {
        drifts.push("non-canonical-permissions".to_owned());
    }

    let all_block_files_present = so_hdr_opt.as_ref().is_some_and(|hdr| {
        if hdr.sharded_blocks() {
            (0..hdr.shard_count)
                .all(|sid| dir.join(archive_v3_blocks_shard_file_name(sid)).exists())
        } else {
            dir.join(ARCHIVE_V3_BLOCKS_FILE).exists()
        }
    });
    // `I8`: Flag any block exceeding resolver/Worker serving limits (48 MiB compressed payload + sigs,
    // or >1,048,576 accounts when `scan_missing_metadata` decodes Frame 0).
    const SERVING_COMPRESSED_BYTES_WARN: u64 = 48 << 20;
    let mut blocks_above_serving_limits = Vec::new();
    if let (Some(so_hdr), Some(so_entries)) = (&so_hdr_opt, &so_entries_opt) {
        for entry in so_entries {
            let total_comp = entry.row.compressed_len_for(so_hdr).unwrap_or(0) as u64;
            if total_comp > SERVING_COMPRESSED_BYTES_WARN {
                blocks_above_serving_limits.push(ServingLimitBlock {
                    slot: entry.slot,
                    compressed_total_bytes: total_comp,
                    account_count: None,
                });
            }
        }
    }

    let missing_metadata_counts = if scan_missing_metadata
        && let (Some(so_hdr), Some(so_entries)) = (&so_hdr_opt, &so_entries_opt)
        && all_block_files_present
    {
        let (counts, large_acct_blocks) =
            scan_missing_metadata_counts_definitive_v3(dir, so_hdr, so_entries)?;
        for hit in large_acct_blocks {
            if let Some(existing) = blocks_above_serving_limits
                .iter_mut()
                .find(|b| b.slot == hit.slot)
            {
                existing.account_count = hit.account_count;
            } else {
                blocks_above_serving_limits.push(hit);
            }
        }
        Some(counts)
    } else {
        None
    };

    let is_canonical_v3 = drifts.is_empty();

    Ok(EpochAuditReport {
        epoch,
        dir: dir.display().to_string(),
        is_canonical_v3,
        definitive_v3: true,
        shard_count,
        block_count,
        index_version: Some(
            so_hdr_opt
                .as_ref()
                .map_or(ARCHIVE_V3_SLOT_OFFSETS_VERSION, |h| h.version),
        ),
        zstd_level,
        index_flags,
        compact_hot_payload,
        meta_version: None,
        meta_flags: None,
        epoch0_legacy_genesis_tag_4: false,
        registry_order,
        has_registry_counts,
        has_registry_mphf,
        blockhash_registry_layout,
        prev_blockhash_tail_format: "merged-in-bzbhr001".to_owned(),
        vote_hash_format,
        frame0_sidecar_format,
        poh_format,
        shredding_format,
        message_schema: "current".to_owned(),
        metadata_schema: "current-typed-error".to_owned(),
        has_genesis_bin,
        has_blockhash_index_v3: false,
        has_block_time_gaps: false,
        has_skipped_slots: false,
        manifest_schema_version,
        marker_files,
        stray_files,
        missing_v3_files,
        dir_mode_octal,
        non_0444_files,
        missing_metadata_counts,
        blocks_above_serving_limits,
        drifts,
    })
}

fn scan_missing_metadata_counts_definitive_v3(
    dir: &Path,
    header: &ArchiveV3SlotOffsetsHeader,
    entries: &[ArchiveV3SlotOffsetsEntry],
) -> Result<(MissingMetadataCounts, Vec<ServingLimitBlock>)> {
    use std::io::{Seek, SeekFrom};
    const SERVING_ACCOUNT_LIMIT_WARN: usize = 1_048_576;
    let mut open_shard_id: Option<u16> = None;
    let mut blocks_file: Option<File> = None;
    let mut counts = MissingMetadataCounts {
        total_blocks: entries.len() as u64,
        total_transactions: 0,
        missing_metadata_txs: 0,
        missing_inner_ix_txs: 0,
        missing_logs_txs: 0,
        missing_token_balances_txs: 0,
    };
    let mut large_acct_blocks = Vec::new();
    let mut decomp = zstd::bulk::Decompressor::new()?;
    let mut v3_scratch = V3DecodeScratch::default();
    let mut comp = Vec::new();
    let mut raw = Vec::new();
    for entry in entries {
        let shard_id = entry.row.shard_id(header);
        if open_shard_id != shard_id || blocks_file.is_none() {
            let name = archive_v3_blocks_file_name(shard_id);
            blocks_file = Some(File::open(dir.join(name.as_ref()))?);
            open_shard_id = shard_id;
        }
        let bf = blocks_file.as_mut().expect("opened block shard");
        if header.is_v4() {
            // `BZV3 v6`: `tx_flags: [u16 LE; M]` live at byte 0 of `F1a` and `vote_tx_flags`
            // live inside `C_zstd`, so we skip decompressing `F1b`, `F2`, and `F3` completely!
            let f0_len = entry.row.f0_len as usize;
            let f1a_len = entry.row.f1a_len as usize;
            comp.resize(f0_len + f1a_len, 0);
            bf.seek(SeekFrom::Start(entry.row.byte_offset(header)))?;
            bf.read_exact(&mut comp)?;
            let f0_cap = zstd::zstd_safe::get_frame_content_size(&comp[..f0_len])
                .ok()
                .flatten()
                .unwrap_or(1 << 20) as usize;
            raw.clear();
            raw.reserve(f0_cap + 64);
            decomp.decompress_to_buffer(&comp[..f0_len], &mut raw)?;
            let f0 = decode_v6_frame0(&raw, Some(entry.slot)).map_err(anyhow::Error::msg)?;
            let acct_count = f0.all_pubkey_count();
            if acct_count > SERVING_ACCOUNT_LIMIT_WARN {
                large_acct_blocks.push(ServingLimitBlock {
                    slot: entry.slot,
                    compressed_total_bytes: entry.row.compressed_len_for(header).unwrap_or(0)
                        as u64,
                    account_count: Some(acct_count),
                });
            }
            let mut tally_flags = |flags_bytes: &[u8]| {
                for ch in flags_bytes.chunks_exact(2) {
                    let flags = u32::from(u16::from_le_bytes([ch[0], ch[1]]));
                    counts.total_transactions += 1;
                    if flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA == 0 {
                        counts.missing_metadata_txs += 1;
                    } else {
                        if flags & ARCHIVE_V2_TX_FLAG_HAS_INNER_IX == 0 {
                            counts.missing_inner_ix_txs += 1;
                        }
                        if flags & ARCHIVE_V2_TX_FLAG_HAS_LOGS == 0 {
                            counts.missing_logs_txs += 1;
                        }
                        if flags & ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES == 0 {
                            counts.missing_token_balances_txs += 1;
                        }
                    }
                }
            };
            if f1a_len > 0 {
                let f1a_cap = zstd::zstd_safe::get_frame_content_size(&comp[f0_len..])
                    .ok()
                    .flatten()
                    .unwrap_or(4 << 20) as usize;
                raw.clear();
                raw.reserve(f1a_cap + 64);
                decomp.decompress_to_buffer(&comp[f0_len..], &mut raw)?;
                let (flags_bytes, _, _) = split_v6_frame1a_sections(&raw, f0.main_tx_count)
                    .map_err(anyhow::Error::msg)?;
                tally_flags(flags_bytes);
            }
            if entry.row.has_vote_lane_v4() && entry.row.c_len > 0 {
                let (c_rel, c_len) = entry
                    .row
                    .consensus_c_range_for(header)
                    .map_err(anyhow::Error::msg)?;
                comp.resize(c_len as usize, 0);
                bf.seek(SeekFrom::Start(
                    entry.row.byte_offset(header) + u64::from(c_rel),
                ))?;
                bf.read_exact(&mut comp)?;
                let (c_zstd, _) = split_v6_frame_c_compressed(&comp, f0.vote_sig_total())
                    .map_err(anyhow::Error::msg)?;
                let c_cap = zstd::zstd_safe::get_frame_content_size(c_zstd)
                    .ok()
                    .flatten()
                    .unwrap_or(4 << 20) as usize;
                raw.clear();
                raw.reserve(c_cap + 64);
                decomp.decompress_to_buffer(c_zstd, &mut raw)?;
                // `decode_v6_frame_c_consensus_only` validates prefix; locate vote_tx_flags
                // directly right after consensus header (c_flags + optional block_id + markers).
                let _ = decode_v6_frame_c_consensus_only(&raw).map_err(anyhow::Error::msg)?;
                let mut pos = 1usize;
                let c_flags = raw[0];
                if (c_flags & blockzilla_archive_v2::C_FLAG_HAS_CONSENSUS_BLOCK_ID) != 0 {
                    pos += 32;
                }
                if (c_flags & blockzilla_archive_v2::C_FLAG_HAS_BLOCK_MARKERS) != 0 {
                    let mut r = &raw[pos..];
                    let cnt = blockzilla_primitives::framed::read_u32_varint(&mut r)?
                        .context("truncated markers")? as usize;
                    for _ in 0..cnt {
                        let mlen = blockzilla_primitives::framed::read_u32_varint(&mut r)?
                            .context("truncated marker len")?
                            as usize;
                        r = &r[mlen..];
                    }
                    pos = raw.len() - r.len();
                }
                let vbytes = (f0.vote_tx_count as usize) * 2;
                ensure!(
                    pos + vbytes <= raw.len(),
                    "audit v6 Frame C vote_tx_flags truncated at slot {}",
                    entry.slot
                );
                tally_flags(&raw[pos..pos + vbytes]);
            }
            continue;
        }
        // `I11`: Frame 2 holds real `tx.flags` (`HAS_METADATA` / `HAS_INNER_IX` / `HAS_LOGS` /
        // `HAS_TOKEN_BALANCES`); read `f0 + f1 + f2` and pass `include_state = true, include_trace = false`
        // (needs no Frame 3 decode and no `V3KeySource`!).
        let f0_len = entry.row.f0_len as usize;
        let f1_len = entry.row.f1_len as usize;
        let f2_len = entry.row.f2_len as usize;
        let f012_len = f0_len + f1_len + f2_len;
        comp.resize(f012_len, 0);
        bf.seek(SeekFrom::Start(entry.row.byte_offset(header)))?;
        bf.read_exact(&mut comp)?;
        let mut expected_raw = 0usize;
        let mut pos = 0usize;
        while pos < comp.len() {
            let fl = zstd::zstd_safe::find_frame_compressed_size(&comp[pos..]).map_err(|c| {
                anyhow::anyhow!(
                    "audit slot {} bad zstd frame header: {}",
                    entry.slot,
                    zstd::zstd_safe::get_error_name(c)
                )
            })?;
            let cs = zstd::zstd_safe::get_frame_content_size(&comp[pos..pos + fl])
                .ok()
                .flatten()
                .unwrap_or(4 << 20) as usize;
            expected_raw = expected_raw.saturating_add(cs);
            pos += fl;
        }
        raw.clear();
        raw.reserve(expected_raw + 1024);
        decomp.decompress_to_buffer(&comp, &mut raw)?;
        let ctx = entry
            .row
            .to_frame0_context(header, entry.slot, entry.parent_slot)
            .map_err(anyhow::Error::msg)?;
        let (f0, blob) = decode_v3_concat_uncompressed_with_context_and_scratch(
            &raw,
            Some(ctx),
            true,
            false,
            &mut v3_scratch,
        )
        .map_err(anyhow::Error::msg)?;
        let acct_count = f0.block_pubkey_ids.len() + f0.reward_only_pubkey_ids.len();
        if acct_count > SERVING_ACCOUNT_LIMIT_WARN {
            let fl = entry.row.frames_len().unwrap_or(0) as u64;
            large_acct_blocks.push(ServingLimitBlock {
                slot: entry.slot,
                compressed_total_bytes: fl
                    .saturating_add(u64::from(entry.row.signature_count) * 64),
                account_count: Some(acct_count),
            });
        }
        for tx in blob.tx_rows {
            counts.total_transactions += 1;
            if tx.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA == 0 {
                counts.missing_metadata_txs += 1;
            } else {
                if tx.flags & ARCHIVE_V2_TX_FLAG_HAS_INNER_IX == 0 {
                    counts.missing_inner_ix_txs += 1;
                }
                if tx.flags & ARCHIVE_V2_TX_FLAG_HAS_LOGS == 0 {
                    counts.missing_logs_txs += 1;
                }
                if tx.flags & ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES == 0 {
                    counts.missing_token_balances_txs += 1;
                }
            }
        }
    }
    Ok((counts, large_acct_blocks))
}

fn scan_missing_metadata_counts(dir: &Path, is_v3: bool) -> Result<MissingMetadataCounts> {
    let idx_path = dir.join(ARCHIVE_V2_BLOCK_INDEX_FILE);
    let index = read_archive_v2_hot_block_index_file(File::open(&idx_path)?, &idx_path)?;
    let mut blocks_file = File::open(dir.join(ARCHIVE_V2_BLOCKS_FILE))?;
    let mut counts = MissingMetadataCounts {
        total_blocks: index.rows.len() as u64,
        total_transactions: 0,
        missing_metadata_txs: 0,
        missing_inner_ix_txs: 0,
        missing_logs_txs: 0,
        missing_token_balances_txs: 0,
    };
    use std::io::{Seek, SeekFrom};
    let mut v3_scratch = V3DecodeScratch::default();
    for row in &index.rows {
        let mut comp = vec![0u8; row.compressed_len as usize];
        blocks_file.seek(SeekFrom::Start(row.compressed_offset))?;
        blocks_file.read_exact(&mut comp)?;
        let raw = zstd::bulk::decompress(&comp, row.uncompressed_len as usize + 1024)?;
        let rows = if is_v3 && is_v3_frame0(&raw) {
            decode_v3_concat_uncompressed_with_scratch(&raw, true, false, &mut v3_scratch)
                .map_err(anyhow::Error::msg)?
                .1
                .tx_rows
        } else if is_v3 {
            deserialize_archive_v3_hot_block_blob(&raw)?.tx_rows
        } else {
            deserialize_archive_v2_hot_block_blob(&raw)?.tx_rows
        };
        for tx in rows {
            counts.total_transactions += 1;
            if tx.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA == 0 {
                counts.missing_metadata_txs += 1;
            } else {
                if tx.flags & ARCHIVE_V2_TX_FLAG_HAS_INNER_IX == 0 {
                    counts.missing_inner_ix_txs += 1;
                }
                if tx.flags & ARCHIVE_V2_TX_FLAG_HAS_LOGS == 0 {
                    counts.missing_logs_txs += 1;
                }
                if tx.flags & ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES == 0 {
                    counts.missing_token_balances_txs += 1;
                }
            }
        }
    }
    Ok(counts)
}

pub(crate) fn infer_epoch_from_dir(dir: &Path) -> Option<u64> {
    let name = dir.file_name()?.to_str()?;
    name.strip_prefix("epoch-")?.parse::<u64>().ok()
}

pub(crate) fn read_leb_frame_into(reader: &mut impl Read, out: &mut Vec<u8>) -> Result<bool> {
    let mut first = [0u8; 1];
    match reader.read_exact(&mut first) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
        Err(e) => return Err(e.into()),
    }
    let mut len = u64::from(first[0] & 0x7f);
    let mut byte = first[0];
    let mut shift = 7u32;
    while byte & 0x80 != 0 {
        ensure!(shift <= 28, "frame length varint overflows");
        let mut next = [0u8; 1];
        reader.read_exact(&mut next)?;
        byte = next[0];
        len |= u64::from(byte & 0x7f) << shift;
        shift += 7;
    }
    let len_usize = usize::try_from(len).context("frame len overflows usize")?;
    out.resize(len_usize, 0);
    reader.read_exact(out)?;
    Ok(true)
}

pub(crate) fn read_leb_frame(reader: &mut impl Read) -> Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    if read_leb_frame_into(reader, &mut buf)? {
        Ok(Some(buf))
    } else {
        Ok(None)
    }
}

fn decode_meta_frame(frame: &[u8]) -> Result<ArchiveV2HotMetaRecord> {
    if let Ok(rec) = wincode::config::deserialize::<ArchiveV2HotMetaRecord, _>(
        frame,
        blockzilla_primitives::wincode_leb128_config(),
    ) {
        return Ok(rec);
    }
    wincode::config::deserialize::<ArchiveV2HotMetaRecord, _>(
        frame,
        historical_source_wincode_leb128_config(),
    )
    .map_err(|e| anyhow::anyhow!("decode meta frame: {e}"))
}

pub(crate) fn sha256_hex_file(path: &Path) -> Result<(u64, String)> {
    const DONTNEED_CHUNK: u64 = 64 << 20;
    let mut f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    advise_file_sequential(&f);
    let len = f.metadata()?.len();
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut pos = 0u64;
    let mut last_evict = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        pos += n as u64;
        if pos - last_evict >= DONTNEED_CHUNK {
            advise_file_dontneed_range(&f, last_evict, pos - last_evict);
            last_evict = pos;
        }
    }
    if pos > last_evict {
        advise_file_dontneed_range(&f, last_evict, pos - last_evict);
    }
    Ok((len, hex::encode(hasher.finalize())))
}
