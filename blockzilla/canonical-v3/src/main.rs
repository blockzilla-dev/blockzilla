use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};

use blockzilla_canonical_v3::{
    AuditOptions, CarRepairMode, ExtractCarPohShreddingOptions, ExtractCarRepairsOptions,
    HistoricalTowerSyncCoord, RegistryOrderMode, SealOptions, SourceMessageSchemaOverride,
    UpgradeOptions, VerifyOptions, audit_archive_root, audit_epoch_dir, extract_car_poh_shredding,
    extract_car_repairs, profile, seal_epoch, upgrade_epoch, verify_epoch,
};

#[global_allocator]
static GLOBAL: profile::CountingSystemAlloc = profile::CountingSystemAlloc;

#[derive(Parser)]
#[command(name = "blockzilla-canonical-v3")]
#[command(about = "Audit, upgrade V2->V3, seal, and verify Canonical Compact V3 archives")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum MessageSchemaArg {
    Auto,
    Current,
    May24,
}

#[derive(Clone, Copy, ValueEnum)]
enum RegistryOrderArg {
    Preserve,
    UsageSorted,
    FirstSeen,
}

#[derive(Clone, Copy, ValueEnum)]
enum CarRepairModeArg {
    All,
    RewardsBps,
    Logs,
}

#[derive(Subcommand)]
enum Command {
    /// Read-only 9-drift audit for a single epoch directory or an archive root.
    Audit {
        #[arg(long)]
        epoch_dir: Option<PathBuf>,
        #[arg(long)]
        archive_root: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        start_epoch: u64,
        #[arg(long, default_value_t = 0)]
        end_epoch: u64,
        #[arg(long, default_value_t = 432_000)]
        slots_per_epoch: u64,
        #[arg(long)]
        scan_missing_metadata: bool,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Zero-clobber upgrade of one V2 (or dirty) epoch directory to Canonical Compact V3.
    Upgrade {
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        target: PathBuf,
        #[arg(long)]
        epoch: Option<u64>,
        #[arg(long)]
        slots_per_epoch: Option<u64>,
        #[arg(long)]
        prev_epoch_dir: Option<PathBuf>,
        #[arg(long)]
        genesis_bin: Option<PathBuf>,
        #[arg(long)]
        historical_tower_sync_coords: Option<PathBuf>,
        #[arg(long)]
        auto_detect_historical_tower_sync: bool,
        #[arg(long)]
        external_poh: Option<PathBuf>,
        #[arg(long)]
        external_shredding: Option<PathBuf>,
        #[arg(long)]
        replay_metadata_overlay: Option<PathBuf>,
        /// Optional `BZCARR01` CAR repair overlay for `commission_bps` (epochs 1003..=1030)
        /// and trailing log whitespace repairs (`I3`).
        #[arg(long, alias = "rewards-bps-overlay")]
        car_repair_overlay: Option<PathBuf>,
        #[arg(long, default_value = "mainnet-beta")]
        cluster_id: String,
        #[arg(long)]
        generation_id: Option<String>,
        #[arg(long, value_enum, default_value = "auto")]
        source_message_schema: MessageSchemaArg,
        /// Canonical V3 zstd compression level (6 default archival, or 3 / -1).
        #[arg(long, default_value_t = 6, allow_negative_numbers = true)]
        zstd_level: i32,
        /// Emit legacy single-frame V3 instead of 4-frame V3-LocalIdx v2 (COMPACT_HOT_PAYLOAD).
        #[arg(long)]
        legacy_single_frame: bool,
        /// Parallel worker threads (0 = auto min(cpus, 8)).
        #[arg(long, default_value_t = 0)]
        threads: usize,
        /// Optional fast staging root (e.g. NVMe volume) for generated files prior to promotion.
        #[arg(long)]
        staging_dir: Option<PathBuf>,
        /// Disable per-block inline round-trip decode verification inside workers.
        #[arg(long)]
        no_inline_verify: bool,
        /// Inline verification stride (1 = every block, N = every Nth block plus first & last, 0 = off).
        #[arg(long, default_value_t = 1)]
        verify_stride: u64,
        /// Defer SHA-256 hashing & archive-v2-generation.json until a later `seal` run.
        #[arg(long)]
        defer_manifest: bool,
        /// Copy unchanged sidecars instead of hardlinking on the same filesystem.
        #[arg(long)]
        copy_unchanged: bool,
        /// Target registry order (`first-seen` canonical default, `preserve`, or `usage-sorted`).
        #[arg(long, value_enum, default_value = "first-seen")]
        registry_order: RegistryOrderArg,
        /// When `--registry-order first-seen` is used on `epoch >= 1` with `--prev-epoch-dir`,
        /// seed the top-N most-used pubkeys from the previous epoch as IDs `1..=N`
        /// (default `65536` = `2 MiB` hot prefix for resolver/edge caching, `0` = no seed).
        #[arg(long, default_value_t = 65_536)]
        seed_prev_epoch_top: usize,
        /// Optional separate directory to emit single-file `BZF003` `frame0.zstd` verbatim during conversion
        /// (zero extra CPU/disk reads; must be distinct from `--target`).
        #[arg(long)]
        emit_frame0_dir: Option<PathBuf>,
        /// Emit single-file `BZF003` `frame0.zstd` directly inside `--target` (included in `generation.json`).
        #[arg(long)]
        emit_frame0: bool,
        /// Force 2-pass usage-sorted registry rebuild even when source registry is already valid.
        #[arg(long)]
        force_usage_sorted: bool,
        /// Maximum byte size per Definitive V3 block shard (`blocks-NNN.zstd`).
        /// Default `4294967295` (`2^32 - 1` < 4 GiB) keeps every object under Cloudflare R2's
        /// 5 GiB single-part PUT limit. Pass `0` to emit monolithic `blocks.zstd`.
        #[arg(
            long,
            default_value_t = blockzilla_archive_v2::ARCHIVE_V3_SLOT_OFFSETS_SHARD_MAX_BYTES
        )]
        shard_max_bytes: u64,
    },
    /// Compute SHA-256 digests, write archive-v2-generation.json, and freeze 0444/0555 permissions.
    Seal {
        #[arg(long)]
        target: PathBuf,
        #[arg(long)]
        epoch: Option<u64>,
        #[arg(long)]
        slots_per_epoch: Option<u64>,
        #[arg(long, default_value = "mainnet-beta")]
        cluster_id: String,
        #[arg(long)]
        generation_id: Option<String>,
        #[arg(long)]
        prev_epoch_dir: Option<PathBuf>,
        #[arg(long)]
        verify_poh_hashes: bool,
        #[arg(long)]
        poh_ticks_per_slot: Option<u64>,
        #[arg(long)]
        poh_hashes_per_tick: Option<u64>,
        /// Allow overwriting an existing archive-v2-generation.json (directory must be writable).
        #[arg(long)]
        force: bool,
    },
    /// Strict Canonical Compact V3 verification and optional V2/V3 parity check.
    Verify {
        #[arg(long)]
        target: PathBuf,
        #[arg(long)]
        epoch: Option<u64>,
        #[arg(long)]
        slots_per_epoch: Option<u64>,
        #[arg(long)]
        prev_epoch_dir: Option<PathBuf>,
        #[arg(long)]
        compare_v2_source: Option<PathBuf>,
        #[arg(long)]
        verify_ed25519: bool,
        /// Verify Ed25519 signatures on a uniform parallel sample of N blocks (always includes first & last).
        #[arg(long)]
        ed25519_sample: Option<usize>,
        /// Worker threads for parallel hashing, PoH, and Ed25519 checks (0 = auto).
        #[arg(long, default_value_t = 0)]
        threads: usize,
        #[arg(long)]
        verify_poh_hashes: bool,
        #[arg(long)]
        poh_ticks_per_slot: Option<u64>,
        #[arg(long)]
        poh_hashes_per_tick: Option<u64>,
        #[arg(long)]
        skip_perm_check: bool,
        /// Allow verifying an unsealed V3 directory produced with `--defer-manifest`.
        #[arg(long)]
        allow_unsealed: bool,
        #[arg(long, value_enum, default_value = "auto")]
        v2_source_message_schema: MessageSchemaArg,
    },
    /// Extract `poh.wincode` and `shredding.wincode` from an Old Faithful CARv1, skipping 99.5% of payload bytes.
    ExtractCarPohShredding {
        #[arg(long)]
        car: PathBuf,
        #[arg(long)]
        output_dir: PathBuf,
        /// Optional existing `archive-v2-blocks.index` to assert 100% block count, slot, and tx_count alignment.
        #[arg(long)]
        blocks_index: Option<PathBuf>,
    },
    /// Stream an Old Faithful CARv1 to extract a compact `BZCARR01` overlay for `commission_bps`
    /// (epochs 1003..=1030) and/or trailing log whitespace repairs (`I3`).
    ExtractCarRepairs {
        #[arg(long)]
        car: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        epoch: u64,
        #[arg(long, value_enum, default_value = "all")]
        mode: CarRepairModeArg,
    },
}

fn map_schema_arg(arg: MessageSchemaArg) -> SourceMessageSchemaOverride {
    match arg {
        MessageSchemaArg::Auto => SourceMessageSchemaOverride::Auto,
        MessageSchemaArg::Current => SourceMessageSchemaOverride::Current,
        MessageSchemaArg::May24 => SourceMessageSchemaOverride::May24PreUnknownFallbacks,
    }
}

fn map_registry_order_arg(arg: RegistryOrderArg) -> RegistryOrderMode {
    match arg {
        RegistryOrderArg::Preserve => RegistryOrderMode::Preserve,
        RegistryOrderArg::UsageSorted => RegistryOrderMode::UsageSorted,
        RegistryOrderArg::FirstSeen => RegistryOrderMode::FirstSeen,
    }
}

fn parse_coords_file(path: &PathBuf) -> Result<Vec<HistoricalTowerSyncCoord>> {
    let text = std::fs::read_to_string(path)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        return Ok(serde_json::from_str(trimmed)?);
    }
    let mut coords = Vec::new();
    for line in trimmed.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split(':').collect();
        anyhow::ensure!(
            parts.len() == 2 || parts.len() == 3,
            "invalid historical TowerSync coord line: {line}"
        );
        coords.push(HistoricalTowerSyncCoord {
            slot: parts[0].parse()?,
            tx_index: parts[1].parse()?,
            instruction_index: if parts.len() == 3 {
                Some(parts[2].parse()?)
            } else {
                None
            },
        });
    }
    Ok(coords)
}

fn main() -> Result<()> {
    profile::init_from_env();
    let cli = Cli::parse();
    match cli.cmd {
        Command::Audit {
            epoch_dir,
            archive_root,
            start_epoch,
            end_epoch,
            slots_per_epoch,
            scan_missing_metadata,
            output,
        } => {
            let json = if let Some(dir) = epoch_dir {
                let report = audit_epoch_dir(
                    &dir,
                    AuditOptions {
                        epoch: None,
                        slots_per_epoch,
                        scan_missing_metadata,
                    },
                )?;
                serde_json::to_string_pretty(&report)?
            } else if let Some(root) = archive_root {
                let report = audit_archive_root(
                    &root,
                    start_epoch,
                    end_epoch,
                    slots_per_epoch,
                    scan_missing_metadata,
                )?;
                serde_json::to_string_pretty(&report)?
            } else {
                anyhow::bail!("specify --epoch-dir or --archive-root");
            };
            if let Some(path) = output {
                std::fs::write(path, format!("{json}\n"))?;
            } else {
                println!("{json}");
            }
        }
        Command::Upgrade {
            source,
            target,
            epoch,
            slots_per_epoch,
            prev_epoch_dir,
            genesis_bin,
            historical_tower_sync_coords,
            auto_detect_historical_tower_sync,
            external_poh,
            external_shredding,
            replay_metadata_overlay,
            car_repair_overlay,
            cluster_id,
            generation_id,
            source_message_schema,
            zstd_level,
            legacy_single_frame,
            threads,
            staging_dir,
            no_inline_verify,
            verify_stride,
            defer_manifest,
            copy_unchanged,
            registry_order,
            seed_prev_epoch_top,
            emit_frame0_dir,
            emit_frame0,
            force_usage_sorted,
            shard_max_bytes,
        } => {
            let historical_tower_sync_coords_checked = historical_tower_sync_coords.is_some();
            let coords = match historical_tower_sync_coords {
                Some(path) => parse_coords_file(&path)?,
                None => Vec::new(),
            };
            let mapped_order = if force_usage_sorted {
                RegistryOrderMode::UsageSorted
            } else {
                map_registry_order_arg(registry_order)
            };
            let report = upgrade_epoch(UpgradeOptions {
                source,
                target,
                epoch,
                slots_per_epoch,
                prev_epoch_dir,
                genesis_bin,
                historical_tower_sync_coords: coords,
                historical_tower_sync_coords_checked,
                auto_detect_historical_tower_sync,
                external_poh,
                external_shredding,
                replay_metadata_overlay,
                car_repair_overlay,
                cluster_id,
                generation_id,
                source_message_schema: map_schema_arg(source_message_schema),
                zstd_level,
                compact_hot_payload: !legacy_single_frame,
                threads,
                staging_dir,
                inline_verify: !no_inline_verify && verify_stride > 0,
                verify_stride: if no_inline_verify { 0 } else { verify_stride },
                defer_manifest,
                hardlink_unchanged: !copy_unchanged,
                preserve_registry_order: !force_usage_sorted,
                registry_order: mapped_order,
                seed_prev_epoch_top,
                emit_frame0_dir,
                emit_frame0,
                shard_max_bytes,
            })?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Seal {
            target,
            epoch,
            slots_per_epoch,
            cluster_id,
            generation_id,
            prev_epoch_dir,
            verify_poh_hashes,
            poh_ticks_per_slot,
            poh_hashes_per_tick,
            force,
        } => {
            let report = seal_epoch(SealOptions {
                target,
                epoch,
                slots_per_epoch,
                cluster_id,
                generation_id,
                prev_epoch_dir,
                verify_poh_hashes,
                poh_ticks_per_slot,
                poh_hashes_per_tick,
                force,
            })?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Verify {
            target,
            epoch,
            slots_per_epoch,
            prev_epoch_dir,
            compare_v2_source,
            verify_ed25519,
            ed25519_sample,
            threads,
            verify_poh_hashes,
            poh_ticks_per_slot,
            poh_hashes_per_tick,
            skip_perm_check,
            allow_unsealed,
            v2_source_message_schema,
        } => {
            let report = verify_epoch(VerifyOptions {
                target,
                epoch,
                slots_per_epoch,
                prev_epoch_dir,
                compare_v2_source,
                verify_ed25519,
                ed25519_sample,
                threads,
                verify_poh_hashes,
                poh_ticks_per_slot,
                poh_hashes_per_tick,
                skip_perm_check,
                allow_unsealed,
                v2_source_message_schema: map_schema_arg(v2_source_message_schema),
            })?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::ExtractCarPohShredding {
            car,
            output_dir,
            blocks_index,
        } => {
            let report = extract_car_poh_shredding(ExtractCarPohShreddingOptions {
                car_path: car,
                output_dir,
                blocks_index_path: blocks_index,
            })?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::ExtractCarRepairs {
            car,
            output,
            epoch,
            mode,
        } => {
            let mapped_mode = match mode {
                CarRepairModeArg::All => CarRepairMode::All,
                CarRepairModeArg::RewardsBps => CarRepairMode::RewardsBps,
                CarRepairModeArg::Logs => CarRepairMode::Logs,
            };
            let report = extract_car_repairs(ExtractCarRepairsOptions {
                car_path: car,
                output_path: output,
                epoch,
                mode: mapped_mode,
            })?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
    }
    Ok(())
}
