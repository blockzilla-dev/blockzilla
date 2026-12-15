//! Finalized chunk drainer: reads finalized blocks from Agave's live native
//! bridge Unix socket, seals immutable chunks, optionally uploads to R2,
//! registers them in `chunk_catalog.sqlite`, optionally evicts local bulk
//! payloads, and optionally triggers Agave's `admin.rpc` `blockstorePurge`
//! strictly behind a safety tail.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use blockzilla_account_bridge_protocol::{
    ArchiveBlockEnvelope, ArchiveBlockPayloadV1, BridgeErrorCode,
    MAX_ARCHIVE_PAYLOAD_UNCOMPRESSED_BYTES, MAX_SLOT_STATES_RANGE, SlotInspection, SlotStateCode,
};
use blockzilla_account_client::{AccountClient, ClientOptions, Error as BridgeClientError, SourceIdentity};
use blockzilla_finalized_chunks::{
    CHUNK_BUNDLES_FILE, CHUNK_COUNTS_FILE, CHUNK_EXTRAS_FILE, CHUNK_INDEX_FILE,
    CHUNK_MANIFEST_FILE, ChunkBuilder, ChunkCatalogBinding, ChunkCatalogWriter, ChunkIndexV1,
    ChunkManifestV1, ChunkSlotKind, ChunkStorageMode, EpochHandoffSuccessor, REWARD_SLOT_DISTANCE,
    SealedChunk, TailBlockhash, check, chunk_window_end, encode_archive_payload, epoch_for_slot,
    epoch_slot_range,
};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::admin_rpc;
use crate::disk;
use crate::graduate::{self, GraduateEpochConfig, GraduationReport};
use crate::notify::{self, TelegramConfig};
use crate::r2::{R2Client, R2Settings};
use crate::recovery::{GapRecoveryConfig, GapRecoveryOutcome, recover_restart_gap};

pub const MIN_PURGE_SAFETY_TAIL: u64 = 300;
pub const DEFAULT_PURGE_SAFETY_TAIL: u64 = 512;
pub const DEFAULT_STALL_ALERT_SECS: u64 = 600;
pub const DEFAULT_STALL_REPEAT_SECS: u64 = 1_800;
pub const DEFAULT_GRADUATE_RETRY_SECS: u64 = 60;
pub const SUCCESSOR_FILE: &str = "successor.json";
pub const GRADUATED_MARKER_FILE: &str = "graduated.json";

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct GraduatedEpochMarker {
    epoch: u64,
    ready_key: String,
    blocks: u64,
    uploaded_files: usize,
    catalog_verified: bool,
    catalog_rows_removed: usize,
    r2_chunk_objects_deleted: usize,
}

#[derive(Clone, Debug)]
pub struct CatalogOptions {
    pub path: PathBuf,
    pub generation: String,
    pub prefix: String,
}

#[derive(Clone, Debug)]
pub struct PurgeOptions {
    pub ledger_dir: PathBuf,
    pub safety_tail: u64,
    pub rpc_timeout: Duration,
}

#[derive(Clone, Debug)]
pub struct AutoGraduateOptions {
    pub publish_r2: R2Settings,
    pub staging_dir: PathBuf,
    pub zstd_level: i32,
    pub handoff_command: Option<String>,
    pub verify_catalog_json: Option<PathBuf>,
    pub cleanup_r2_chunks: bool,
    pub cleanup_local_chunks: bool,
    /// Minimum backoff before retrying a failed background graduation attempt.
    pub retry_interval: Duration,
}

#[derive(Clone, Debug)]
pub struct DrainConfig {
    pub native_socket: PathBuf,
    pub source: SourceIdentity,
    /// Optional path to Agave's `.source.json` so continuous mode can reload a
    /// refreshed `instance_id` after an in-place validator restart (while
    /// strictly enforcing matching `genesis_hash` and `node_identity`).
    pub source_json_path: Option<PathBuf>,
    pub client_timeout: Duration,
    pub output_dir: PathBuf,
    pub chunk_slots: u64,
    pub zstd_level: i32,
    pub start_slot: Option<u64>,
    pub once: bool,
    pub poll_interval: Duration,
    pub r2: Option<R2Settings>,
    pub catalog: Option<CatalogOptions>,
    pub evict_local_payloads: bool,
    pub purge: Option<PurgeOptions>,
    pub gap_recovery: GapRecoveryConfig,
    /// Alert Telegram if catchup / draining makes no progress for this long.
    pub stall_alert_after: Option<Duration>,
    /// Repeat interval for ongoing stall alerts.
    pub stall_repeat_interval: Duration,
    /// Minimum free disk space (GiB) required on `output_dir` before sealing
    /// each chunk (`0` disables the check).
    pub min_free_disk_gib: u64,
    /// Optional per-block pacing delay during bridge reads to limit NVMe/CPU
    /// contention with co-located services during backlog catchup.
    pub slot_pace: Duration,
    /// Minimum slots skipped past a non-genesis snapshot boundary `lowest_slot`
    /// before snapping up to a canonical chunk start (default 512 in CLI) so
    /// `get_archive_block(S)` never hits `ParentUnavailable` across skip runs
    /// and `start_slot == epoch_start` has >= 300 ancestor blocks in Blockstore.
    pub snapshot_safety_margin: u64,
    /// Optional opt-in automatic epoch graduation triggered when chunk 0 of
    /// `epoch + 1` seals a produced block. Disabled by default so canary nodes
    /// never publish to production Compact V2 prefixes unless explicitly armed.
    pub auto_graduate: Option<AutoGraduateOptions>,
    /// Optional cooperative shutdown flag (in addition to Ctrl-C).
    pub shutdown: Option<Arc<AtomicBool>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DrainSummary {
    pub chunks_sealed: u64,
    pub blocks_sealed: u64,
    pub skips_sealed: u64,
    pub forks_sealed: u64,
    pub highest_sealed_slot: Option<u64>,
    pub highest_purged_slot: Option<u64>,
    pub gap_recovery_triggered: bool,
    pub gap_failure_receipts: Vec<PathBuf>,
    pub stall_alerts_sent: u64,
    pub stall_recoveries_sent: u64,
    pub stale_temps_swept: usize,
    pub unpublished_chunks_repaired: u64,
    pub low_disk_alerts_sent: u64,
    pub epochs_graduated: Vec<u64>,
}

impl DrainConfig {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=MAX_SLOT_STATES_RANGE).contains(&self.chunk_slots),
            "chunk_slots {} must be in 1..={MAX_SLOT_STATES_RANGE}",
            self.chunk_slots
        );
        ensure!(
            zstd::compression_level_range().contains(&self.zstd_level),
            "zstd_level {} out of range",
            self.zstd_level
        );
        if self.evict_local_payloads {
            ensure!(
                self.r2.is_some() && self.catalog.is_some(),
                "--evict-local-payloads requires both R2 upload and --catalog-db so getBlock can serve from R2"
            );
        }
        if let Some(purge) = &self.purge {
            ensure!(
                purge.safety_tail >= MIN_PURGE_SAFETY_TAIL,
                "purge safety_tail {} must be >= {MIN_PURGE_SAFETY_TAIL} slots (rolling blockhash tail)",
                purge.safety_tail
            );
            ensure!(
                self.r2.is_some() || !self.evict_local_payloads,
                "cannot purge ledger if chunks are neither uploaded to R2 nor retained locally"
            );
        }
        if let Some(catalog) = &self.catalog {
            ChunkCatalogBinding {
                version: 1,
                generation: catalog.generation.clone(),
                prefix: catalog.prefix.clone(),
            }
            .validate()?;
            if let Some(r2) = &self.r2 {
                ensure!(
                    r2.prefix == catalog.prefix,
                    "R2 prefix '{}' must match catalog prefix '{}'",
                    r2.prefix,
                    catalog.prefix
                );
            }
        }
        self.gap_recovery.validate()?;
        Ok(())
    }
}

struct StallTracker {
    alert_after: Option<Duration>,
    repeat_interval: Duration,
    last_progress_at: Instant,
    last_seen_max_root: Option<u64>,
    stalled_since: Option<Instant>,
    last_alert_at: Option<Instant>,
    stall_alerts_sent: u64,
    stall_recoveries_sent: u64,
}

impl StallTracker {
    fn new(alert_after: Option<Duration>, repeat_interval: Duration) -> Self {
        Self {
            alert_after: alert_after.filter(|d| !d.is_zero()),
            repeat_interval: repeat_interval.max(Duration::from_secs(1)),
            last_progress_at: Instant::now(),
            last_seen_max_root: None,
            stalled_since: None,
            last_alert_at: None,
            stall_alerts_sent: 0,
            stall_recoveries_sent: 0,
        }
    }

    async fn record_progress(&mut self, max_root: u64, next_slot: Option<u64>, tg: &TelegramConfig) {
        self.last_seen_max_root = Some(self.last_seen_max_root.map_or(max_root, |p| p.max(max_root)));
        self.last_progress_at = Instant::now();
        if let Some(since) = self.stalled_since.take() {
            self.last_alert_at = None;
            let downtime_secs = since.elapsed().as_secs();
            eprintln!(
                "catchup/drain RECOVERED after {downtime_secs}s (max_root={max_root}, next_slot={next_slot:?})"
            );
            if notify::send_alert(
                tg,
                format!(
                    "✅ Blockzilla catchup/drain RECOVERED after {downtime_secs}s (max_root={max_root}, next_slot={next_slot:?})"
                ),
            )
            .await
            {
                self.stall_recoveries_sent += 1;
            }
        }
    }

    async fn check_stall(&mut self, reason: &str, next_slot: Option<u64>, tg: &TelegramConfig) {
        let Some(threshold) = self.alert_after else {
            return;
        };
        let elapsed = self.last_progress_at.elapsed();
        if elapsed < threshold {
            return;
        }
        let should_send = self
            .last_alert_at
            .is_none_or(|prev| prev.elapsed() >= self.repeat_interval);
        if !should_send {
            return;
        }
        let now = Instant::now();
        self.stalled_since.get_or_insert(now);
        self.last_alert_at = Some(now);
        let secs = elapsed.as_secs();
        eprintln!(
            "ERROR: catchup/drain STALLED for {secs}s: {reason} (next_slot={next_slot:?}, last_max_root={:?})",
            self.last_seen_max_root
        );
        if notify::send_alert(
            tg,
            format!(
                "🚨 Blockzilla catchup/drain STALLED for {secs}s: {reason} (next_slot={next_slot:?}, last_max_root={:?})",
                self.last_seen_max_root
            ),
        )
        .await
        {
            self.stall_alerts_sent += 1;
        }
    }
}

pub async fn run_drain(config: DrainConfig) -> Result<DrainSummary> {
    let telegram = config.gap_recovery.telegram.clone();
    match run_drain_inner(config).await {
        Ok(summary) => Ok(summary),
        Err(err) => {
            eprintln!("ERROR: blockzilla-finalized-ledger drain-chunks FATAL error: {err:#}");
            let _ = notify::send_alert(
                &telegram,
                format!("🚨 Blockzilla drain-chunks FATAL error: {err:#}"),
            )
            .await;
            Err(err)
        }
    }
}

async fn run_drain_inner(config: DrainConfig) -> Result<DrainSummary> {
    config.validate()?;
    fs::create_dir_all(&config.output_dir)
        .with_context(|| format!("create finalized output dir {}", config.output_dir.display()))?;

    let mut summary = DrainSummary::default();
    summary.stale_temps_swept = disk::sweep_stale_chunk_temps(&config.output_dir)?;
    if summary.stale_temps_swept > 0 {
        eprintln!(
            "startup cleanup: removed {} stale temp directories under {}",
            summary.stale_temps_swept,
            config.output_dir.display()
        );
    }

    let pinned_genesis_hash = config.source.genesis_hash.clone();
    let pinned_node_identity = config.source.node_identity.clone();
    let mut current_source = config.source.clone();
    let mut client = build_account_client(&config, &current_source)?;

    let r2_settings = config.r2.clone();
    if let Some(settings) = &r2_settings {
        // Validate endpoint/config eagerly before starting the drain loop.
        let s = settings.clone();
        tokio::task::spawn_blocking(move || R2Client::new(s).map(|_| ()))
            .await
            .context("join R2 client validation task")??;
    }

    let catalog_writer = config
        .catalog
        .as_ref()
        .map(|cat| {
            ChunkCatalogWriter::open_or_create(
                &cat.path,
                ChunkCatalogBinding {
                    version: 1,
                    generation: cat.generation.clone(),
                    prefix: cat.prefix.clone(),
                },
            )
            .map(|writer| Arc::new(Mutex::new(writer)))
        })
        .transpose()
        .context("open chunk catalog")?;

    // Crash-consistency repair: finish publishing (R2 upload + catalog register
    // + optional eviction) any locally sealed chunk written before a crash that
    // had not yet committed to `chunk_catalog.sqlite`, BEFORE advancing next_slot!
    summary.unpublished_chunks_repaired = repair_unpublished_local_chunks(
        &config.output_dir,
        r2_settings.as_ref(),
        catalog_writer.as_ref(),
        config.evict_local_payloads,
    )
    .await?;

    let mut next_slot = determine_saved_next_slot(&config, catalog_writer.as_ref()).await?;
    let mut recovery_tasks: Vec<JoinHandle<GapRecoveryOutcome>> = Vec::new();
    let mut graduate_tasks: Vec<(u64, JoinHandle<Result<GraduationReport>>)> = Vec::new();
    let mut in_flight_graduations: BTreeSet<u64> = BTreeSet::new();
    let mut graduate_retry_after: BTreeMap<u64, Instant> = BTreeMap::new();
    let mut stall_tracker =
        StallTracker::new(config.stall_alert_after, config.stall_repeat_interval);
    let mut low_disk_active = false;
    let mut last_low_disk_alert_at: Option<Instant> = None;
    let mut last_purged: Option<u64> = None;

    loop {
        reap_finished_recovery_tasks(&mut recovery_tasks, &mut summary).await;
        reap_finished_graduate_tasks(
            &mut graduate_tasks,
            &mut in_flight_graduations,
            &mut graduate_retry_after,
            &config,
            &mut summary,
        )
        .await;
        schedule_pending_graduations(
            &config,
            r2_settings.as_ref(),
            &mut in_flight_graduations,
            &graduate_retry_after,
            &mut graduate_tasks,
        );
        if shutdown_requested(&config) {
            break;
        }

        let status = match query_status_with_reload(
            &config,
            &pinned_genesis_hash,
            &pinned_node_identity,
            &mut current_source,
            &mut client,
        )
        .await
        {
            Ok(status) => status,
            Err(err) => {
                if config.once {
                    return Err(err).context("query Agave ledger status");
                }
                let reason = format!("validator native bridge error: {err:#}");
                stall_tracker
                    .check_stall(&reason, next_slot, &config.gap_recovery.telegram)
                    .await;
                if wait_poll_or_shutdown(&config).await {
                    break;
                }
                continue;
            }
        };

        let slot_cursor = match next_slot {
            Some(slot) => slot,
            None => {
                let snapped = initial_canonical_start_slot(
                    status.lowest_slot,
                    config.chunk_slots,
                    config.snapshot_safety_margin,
                )?;
                if snapped != status.lowest_slot {
                    eprintln!(
                        "fresh drain init: snapping lowest_slot={} up to next canonical chunk boundary {snapped} (safety_margin={} avoids missing snapshot parent/ancestor blockhashes)",
                        status.lowest_slot, config.snapshot_safety_margin,
                    );
                }
                next_slot = Some(snapped);
                snapped
            }
        };

        if stall_tracker
            .last_seen_max_root
            .is_none_or(|prev| status.max_root > prev)
        {
            stall_tracker
                .record_progress(
                    status.max_root,
                    Some(slot_cursor),
                    &config.gap_recovery.telegram,
                )
                .await;
        }

        // Detect restart/prune gaps BOTH on startup AND mid-run if Agave restarts
        // from a newer snapshot while `drain-chunks` is already running!
        let snapshot_boundary_hit = config.snapshot_safety_margin > 0
            && status.lowest_slot > 0
            && slot_cursor == status.lowest_slot;
        let current_slot = if slot_cursor < status.lowest_slot || snapshot_boundary_hit {
            let resume_slot = initial_canonical_start_slot(
                status.lowest_slot,
                config.chunk_slots,
                config.snapshot_safety_margin,
            )?;
            let gap_start = slot_cursor;
            let gap_end = resume_slot - 1;
            spawn_restart_gap_recovery(
                gap_start,
                gap_end,
                &config,
                &r2_settings,
                &catalog_writer,
                &mut recovery_tasks,
            );
            summary.gap_recovery_triggered = true;
            next_slot = Some(resume_slot);
            resume_slot
        } else {
            slot_cursor
        };

        let end_slot = chunk_window_end(current_slot, config.chunk_slots)?;
        let required_root = end_slot
            .checked_add(REWARD_SLOT_DISTANCE)
            .context("required root overflows u64")?;

        if status.max_root < required_root {
            if config.once {
                break;
            }
            let reason = format!(
                "max_root ({}) has not advanced past required_root ({required_root})",
                status.max_root
            );
            stall_tracker
                .check_stall(&reason, Some(current_slot), &config.gap_recovery.telegram)
                .await;
            if wait_poll_or_shutdown(&config).await {
                break;
            }
            continue;
        }

        // Disk-space guard BEFORE writing any chunk so we never trigger ENOSPC
        // on hosts shared with agave-validator and FireWatch.
        if config.min_free_disk_gib > 0 {
            let space = disk::check_free_space(&config.output_dir, config.min_free_disk_gib)?;
            if !space.is_sufficient() {
                let msg = format!(
                    "🚨 Blockzilla LOW DISK SPACE on {}: {:.1} GiB free < {:.1} GiB floor — pausing chunk sealing (next_slot={current_slot})",
                    config.output_dir.display(),
                    space.available_gib(),
                    space.required_gib(),
                );
                if config.once {
                    bail!("{msg}");
                }
                let should_alert = last_low_disk_alert_at
                    .is_none_or(|prev| prev.elapsed() >= config.stall_repeat_interval);
                if should_alert {
                    eprintln!("ERROR: {msg}");
                    if notify::send_alert(&config.gap_recovery.telegram, msg).await {
                        summary.low_disk_alerts_sent += 1;
                    }
                    last_low_disk_alert_at = Some(Instant::now());
                }
                low_disk_active = true;
                if wait_poll_or_shutdown(&config).await {
                    break;
                }
                continue;
            } else if low_disk_active {
                low_disk_active = false;
                last_low_disk_alert_at = None;
                let msg = format!(
                    "✅ Blockzilla disk space RECOVERED on {}: {:.1} GiB free >= {:.1} GiB floor — resuming chunk sealing",
                    config.output_dir.display(),
                    space.available_gib(),
                    space.required_gib(),
                );
                eprintln!("{msg}");
                let _ = notify::send_alert(&config.gap_recovery.telegram, msg).await;
            }
        }

        let sealed = match seal_chunk_from_bridge(
            &client,
            &config.output_dir,
            current_slot,
            end_slot,
            config.zstd_level,
            config.slot_pace,
        )
        .await
        {
            Ok(sealed) => sealed,
            Err(err) => {
                // In continuous mode, check whether Agave restarted mid-chunk (new
                // instance_id or jumped lowest_slot) or hit an internal Blockstore
                // hole before treating the error as fatal.
                if !config.once
                    && let Ok(rechecked) = query_status_with_reload(
                        &config,
                        &pinned_genesis_hash,
                        &pinned_node_identity,
                        &mut current_source,
                        &mut client,
                    )
                    .await
                {
                    if rechecked.lowest_slot > current_slot
                        || (config.snapshot_safety_margin > 0
                            && rechecked.lowest_slot > 0
                            && rechecked.lowest_slot == current_slot)
                    {
                        eprintln!(
                            "WARN: validator jumped to lowest_slot={} mid-chunk ({current_slot}..={end_slot}): {err:#}; handing off to parallel gap recovery",
                            rechecked.lowest_slot
                        );
                        continue;
                    }
                    if is_blockstore_gap_error(&err) && rechecked.max_root > end_slot {
                        if let Some(next_rooted) = find_next_rooted_slot_after_hole(
                            &client,
                            end_slot + 1,
                            rechecked.max_root,
                            config.chunk_slots,
                        )
                        .await?
                        {
                            let resume_slot = initial_canonical_start_slot(
                                next_rooted,
                                config.chunk_slots,
                                config.snapshot_safety_margin,
                            )?;
                            if resume_slot > end_slot && resume_slot <= rechecked.max_root {
                                let gap_end = resume_slot - 1;
                                eprintln!(
                                    "WARN: internal Blockstore gap detected in chunk {current_slot}..={end_slot} (next rooted slot={next_rooted}, resuming at {resume_slot}): {err:#}; handing off {current_slot}..={gap_end} to parallel gap recovery"
                                );
                                spawn_restart_gap_recovery(
                                    current_slot,
                                    gap_end,
                                    &config,
                                    &r2_settings,
                                    &catalog_writer,
                                    &mut recovery_tasks,
                                );
                                summary.gap_recovery_triggered = true;
                                next_slot = Some(resume_slot);
                                continue;
                            }
                        }
                    }
                }
                return Err(err)
                    .with_context(|| format!("seal finalized chunk {current_slot}..={end_slot}"));
            }
        };

        let (storage_mode, bundles_location, bundles_etag) = if let Some(settings) = &r2_settings {
            let mut backoff = config.poll_interval.max(Duration::from_millis(250));
            let uploaded = loop {
                let settings_clone = settings.clone();
                let sealed_dir = sealed.dir.clone();
                let manifest = sealed.manifest.clone();
                let upload_res = tokio::task::spawn_blocking(move || {
                    let r2 = R2Client::new(settings_clone)?;
                    upload_sealed_chunk(&r2, &sealed_dir, &manifest)
                })
                .await
                .context("join R2 chunk upload task")?;
                match upload_res {
                    Ok(obj) => break obj,
                    Err(err) => {
                        if config.once {
                            return Err(err).with_context(|| {
                                format!("upload sealed chunk {current_slot}..={end_slot} to R2")
                            });
                        }
                        let reason = format!(
                            "transient R2 upload error for {current_slot}..={end_slot}: {err:#}"
                        );
                        eprintln!("WARN: {reason}; retrying in {:?}", backoff);
                        stall_tracker
                            .check_stall(&reason, Some(current_slot), &config.gap_recovery.telegram)
                            .await;
                        if sleep_or_shutdown(&config, backoff).await {
                            return Err(err).with_context(|| {
                                format!("interrupted while retrying R2 upload for {current_slot}..={end_slot}")
                            });
                        }
                        backoff = (backoff.saturating_mul(2)).min(Duration::from_secs(30));
                    }
                }
            };
            (ChunkStorageMode::R2, uploaded.key, Some(uploaded.etag))
        } else {
            let local_bundles = sealed
                .dir
                .join(CHUNK_BUNDLES_FILE)
                .canonicalize()
                .context("canonicalize local chunk.bundles.bin")?;
            (
                ChunkStorageMode::Local,
                local_bundles
                    .to_str()
                    .context("local bundles path is not UTF-8")?
                    .to_owned(),
                None,
            )
        };

        // Commit catalog BEFORE any local eviction or validator purge!
        if let Some(writer_arc) = &catalog_writer {
            let mut writer = writer_arc.lock().await;
            writer
                .register_chunk(
                    &sealed.manifest,
                    &sealed.index_bytes,
                    storage_mode,
                    &bundles_location,
                    bundles_etag.as_deref(),
                )
                .with_context(|| format!("register chunk {current_slot}..={end_slot} in catalog"))?;
        }

        if config.evict_local_payloads {
            evict_bulk_payloads(&sealed.dir)?;
        }

        if let Some(purge) = &config.purge {
            let safe_by_sealed = end_slot.saturating_sub(purge.safety_tail);
            let safe_by_root = status.max_root.saturating_sub(purge.safety_tail);
            let target = safe_by_sealed.min(safe_by_root);
            if target > 0 && last_purged.is_none_or(|prev| target > prev) {
                admin_rpc::blockstore_purge(&purge.ledger_dir, target, purge.rpc_timeout)
                    .await
                    .with_context(|| format!("trigger Agave blockstorePurge({target})"))?;
                last_purged = Some(target);
                summary.highest_purged_slot = Some(target);
            }
        }

        summary.chunks_sealed += 1;
        summary.blocks_sealed += sealed.manifest.block_count;
        summary.skips_sealed += sealed.manifest.skip_count;
        summary.forks_sealed += sealed.manifest.fork_count;
        summary.highest_sealed_slot = Some(end_slot);

        eprintln!(
            "sealed epoch-{} chunk {}..={} (blocks={}, skips={}, forks={}, mode={:?}, purged={:?})",
            sealed.manifest.epoch,
            current_slot,
            end_slot,
            sealed.manifest.block_count,
            sealed.manifest.skip_count,
            sealed.manifest.fork_count,
            storage_mode,
            last_purged
        );

        let advanced_slot = end_slot.checked_add(1).context("next_slot overflow")?;
        next_slot = Some(advanced_slot);

        // When the first produced block of a new epoch seals, persist
        // `epoch-<prev>/successor.json` automatically and then trigger
        // `schedule_pending_graduations` (decoupled from `!successor_path.exists()`
        // so failed or restarted graduations retry cleanly until `graduated.json`
        // is written or the local epoch directory is cleaned up).
        if sealed.manifest.epoch > 0 && sealed.manifest.block_count > 0 {
            let prev_epoch = sealed.manifest.epoch - 1;
            let successor_path = config
                .output_dir
                .join(format!("epoch-{prev_epoch}"))
                .join(SUCCESSOR_FILE);
            if !successor_path.exists()
                && let Ok(Some(successor)) =
                    extract_first_produced_successor(&sealed.index_bytes, prev_epoch)
            {
                if let Err(err) = write_successor_atomic(&successor_path, &successor) {
                    eprintln!(
                        "WARN: failed to persist {}: {err:#}",
                        successor_path.display()
                    );
                } else {
                    eprintln!(
                        "saved epoch-{prev_epoch} successor anchor (slot={}) -> {}",
                        successor.slot,
                        successor_path.display()
                    );
                }
            }
            schedule_pending_graduations(
                &config,
                r2_settings.as_ref(),
                &mut in_flight_graduations,
                &graduate_retry_after,
                &mut graduate_tasks,
            );
        }

        stall_tracker
            .record_progress(
                status.max_root,
                next_slot,
                &config.gap_recovery.telegram,
            )
            .await;
    }

    for handle in recovery_tasks {
        record_recovery_outcome(handle.await, &mut summary);
    }
    for (epoch, handle) in graduate_tasks {
        record_graduate_outcome(
            epoch,
            handle.await,
            &mut in_flight_graduations,
            &mut graduate_retry_after,
            &config,
            &mut summary,
        );
    }
    summary.stall_alerts_sent = stall_tracker.stall_alerts_sent;
    summary.stall_recoveries_sent = stall_tracker.stall_recoveries_sent;

    Ok(summary)
}

/// Snap a snapshot-boundary `lowest_slot` UP to a canonical epoch-aligned chunk
/// start that sits at least `safety_margin` slots past `lowest_slot` (except
/// genesis `lowest_slot == 0`), so fresh initialization and post-restart resume
/// never hit `ParentUnavailable` across skip runs and `start_slot == epoch_start`
/// always has >= 300 ancestor blocks in Blockstore for
/// `get_ancestor_blockhashes(first_rooted, 300)`.
pub(crate) fn initial_canonical_start_slot(
    lowest_slot: u64,
    chunk_slots: u64,
    safety_margin: u64,
) -> Result<u64> {
    if lowest_slot == 0 {
        return Ok(0);
    }
    let min_safe = lowest_slot
        .checked_add(safety_margin)
        .context("initial canonical start safety margin overflow")?;
    let epoch = epoch_for_slot(min_safe);
    let (epoch_start, _) = epoch_slot_range(epoch)?;
    if (min_safe - epoch_start) % chunk_slots == 0 {
        return Ok(min_safe);
    }
    let window_end = chunk_window_end(min_safe, chunk_slots)?;
    window_end
        .checked_add(1)
        .context("initial canonical start slot overflow")
}

/// Discover closed epochs under `output_dir` that have a persisted
/// `successor.json` anchor and have NOT yet written a `graduated.json` marker.
pub(crate) fn pending_graduation_epochs(output_dir: &Path) -> Result<Vec<(u64, PathBuf)>> {
    if !output_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut pending = Vec::new();
    for entry in fs::read_dir(output_dir)? {
        let path = entry?.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(epoch_str) = name.strip_prefix("epoch-") else {
            continue;
        };
        let Ok(epoch) = epoch_str.parse::<u64>() else {
            continue;
        };
        let successor_path = path.join(SUCCESSOR_FILE);
        let graduated_path = path.join(GRADUATED_MARKER_FILE);
        if successor_path.is_file()
            && !graduated_path.is_file()
            && !epoch_has_gap_failure_receipt(&path)
        {
            pending.push((epoch, successor_path));
        }
    }
    pending.sort_by_key(|(epoch, _)| *epoch);
    Ok(pending)
}

pub(crate) fn epoch_has_gap_failure_receipt(epoch_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(epoch_dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return false;
        };
        name.starts_with("gap-") && name.ends_with(".failed.json") && entry.path().is_file()
    })
}

fn schedule_pending_graduations(
    config: &DrainConfig,
    r2_settings: Option<&R2Settings>,
    in_flight: &mut BTreeSet<u64>,
    retry_after: &BTreeMap<u64, Instant>,
    graduate_tasks: &mut Vec<(u64, JoinHandle<Result<GraduationReport>>)>,
) {
    let Some(grad_opts) = &config.auto_graduate else {
        return;
    };
    let pending = match pending_graduation_epochs(&config.output_dir) {
        Ok(list) => list,
        Err(err) => {
            eprintln!("WARN: failed to scan pending epoch graduations: {err:#}");
            return;
        }
    };
    let now = Instant::now();
    for (epoch, successor_path) in pending {
        if in_flight.contains(&epoch) {
            continue;
        }
        if retry_after.get(&epoch).is_some_and(|when| now < *when) {
            continue;
        }
        let raw = match fs::read(&successor_path) {
            Ok(bytes) => bytes,
            Err(err) => {
                eprintln!(
                    "WARN: failed to read {} for epoch {epoch}: {err:#}",
                    successor_path.display()
                );
                continue;
            }
        };
        let successor: EpochHandoffSuccessor = match serde_json::from_slice(&raw) {
            Ok(parsed) => parsed,
            Err(err) => {
                eprintln!(
                    "WARN: failed to parse {} for epoch {epoch}: {err:#}",
                    successor_path.display()
                );
                continue;
            }
        };
        // Only prune `chunk_catalog.sqlite` when graduation is backed by a
        // verified production admission check (`--graduate-verify-catalog-json`)
        // or explicit chunk cleanup flags. Canary-prefix graduations must leave
        // the live chunk catalog intact so `getBlock` keeps serving the epoch.
        let should_prune_catalog = grad_opts.verify_catalog_json.is_some()
            || grad_opts.cleanup_r2_chunks
            || grad_opts.cleanup_local_chunks;
        let grad_cfg = GraduateEpochConfig {
            epoch,
            source_dir: if r2_settings.is_some() {
                None
            } else {
                Some(config.output_dir.clone())
            },
            chunk_r2: r2_settings.cloned(),
            publish_r2: grad_opts.publish_r2.clone(),
            staging_dir: grad_opts.staging_dir.clone(),
            zstd_level: grad_opts.zstd_level,
            successor: Some(successor),
            handoff_command: grad_opts.handoff_command.clone(),
            verify_catalog_json: grad_opts.verify_catalog_json.clone(),
            catalog: should_prune_catalog
                .then(|| config.catalog.clone())
                .flatten(),
            cleanup_r2_chunks: grad_opts.cleanup_r2_chunks,
            cleanup_local_chunks_dir: grad_opts
                .cleanup_local_chunks
                .then(|| config.output_dir.clone()),
            min_free_disk_gib: config.min_free_disk_gib,
            telegram: config.gap_recovery.telegram.clone(),
        };
        in_flight.insert(epoch);
        eprintln!(
            "auto-graduate: spawning background Compact V2 graduation for epoch {epoch}"
        );
        graduate_tasks.push((
            epoch,
            tokio::task::spawn_blocking(move || graduate::graduate_epoch(&grad_cfg)),
        ));
    }
}

fn write_graduated_marker_atomic(output_dir: &Path, report: &GraduationReport) -> Result<()> {
    let epoch_dir = output_dir.join(format!("epoch-{}", report.epoch));
    if !epoch_dir.is_dir() {
        // Already cleaned up by `--graduate-cleanup-local-chunks`; nothing to mark.
        return Ok(());
    }
    let marker = GraduatedEpochMarker {
        epoch: report.epoch,
        ready_key: report.ready_key.clone(),
        blocks: report.compaction.blocks,
        uploaded_files: report.uploaded_files,
        catalog_verified: report.catalog_verified,
        catalog_rows_removed: report.catalog_rows_removed,
        r2_chunk_objects_deleted: report.r2_chunk_objects_deleted,
    };
    let path = epoch_dir.join(GRADUATED_MARKER_FILE);
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(&marker)?;
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

fn build_account_client(config: &DrainConfig, source: &SourceIdentity) -> Result<AccountClient> {
    AccountClient::new(
        &config.native_socket,
        source.clone(),
        ClientOptions {
            timeout: config.client_timeout,
            ..ClientOptions::default()
        },
    )
    .context("create native bridge client")
}

async fn query_status_with_reload(
    config: &DrainConfig,
    pinned_genesis_hash: &str,
    pinned_node_identity: &str,
    current_source: &mut SourceIdentity,
    client: &mut AccountClient,
) -> Result<blockzilla_account_bridge_protocol::LedgerStatus> {
    match client.get_ledger_status().await {
        Ok(status) => Ok(status),
        Err(first_err) => {
            if let Some(source_path) = &config.source_json_path
                && let Ok(raw) = fs::read(source_path)
                && let Ok(reloaded) = serde_json::from_slice::<SourceIdentity>(&raw)
                && reloaded != *current_source
            {
                ensure!(
                    reloaded.genesis_hash == pinned_genesis_hash
                        && reloaded.node_identity == pinned_node_identity,
                    "refusing to follow source.json identity change (genesis/node_identity mismatch)"
                );
                eprintln!(
                    "bridge source reloaded after validator restart: instance_id {} -> {}",
                    current_source.instance_id, reloaded.instance_id
                );
                *client = build_account_client(config, &reloaded)?;
                *current_source = reloaded;
                return client
                    .get_ledger_status()
                    .await
                    .map_err(|err| anyhow::anyhow!("{err}"));
            }
            Err(anyhow::anyhow!("{first_err}"))
        }
    }
}

fn shutdown_requested(config: &DrainConfig) -> bool {
    config
        .shutdown
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::Relaxed))
}

async fn wait_poll_or_shutdown(config: &DrainConfig) -> bool {
    sleep_or_shutdown(config, config.poll_interval).await
}

async fn sleep_or_shutdown(config: &DrainConfig, duration: Duration) -> bool {
    if shutdown_requested(config) {
        return true;
    }
    tokio::select! {
        _ = tokio::time::sleep(duration) => shutdown_requested(config),
        _ = tokio::signal::ctrl_c() => true,
    }
}

async fn reap_finished_graduate_tasks(
    tasks: &mut Vec<(u64, JoinHandle<Result<GraduationReport>>)>,
    in_flight: &mut BTreeSet<u64>,
    retry_after: &mut BTreeMap<u64, Instant>,
    config: &DrainConfig,
    summary: &mut DrainSummary,
) {
    let mut i = 0;
    while i < tasks.len() {
        if tasks[i].1.is_finished() {
            let (epoch, handle) = tasks.swap_remove(i);
            record_graduate_outcome(
                epoch,
                handle.await,
                in_flight,
                retry_after,
                config,
                summary,
            );
        } else {
            i += 1;
        }
    }
}

fn record_graduate_outcome(
    epoch: u64,
    result: std::result::Result<Result<GraduationReport>, tokio::task::JoinError>,
    in_flight: &mut BTreeSet<u64>,
    retry_after: &mut BTreeMap<u64, Instant>,
    config: &DrainConfig,
    summary: &mut DrainSummary,
) {
    in_flight.remove(&epoch);
    let backoff = config
        .auto_graduate
        .as_ref()
        .map(|g| g.retry_interval)
        .unwrap_or_else(|| Duration::from_secs(DEFAULT_GRADUATE_RETRY_SECS));
    match result {
        Ok(Ok(report)) => {
            retry_after.remove(&epoch);
            if let Err(err) = write_graduated_marker_atomic(&config.output_dir, &report) {
                eprintln!(
                    "WARN: failed to persist graduated.json for epoch {}: {err:#}",
                    report.epoch
                );
            }
            summary.epochs_graduated.push(report.epoch);
        }
        Ok(Err(err)) => {
            retry_after.insert(epoch, Instant::now() + backoff);
            eprintln!(
                "ERROR: background auto-graduation failed for epoch {epoch} (will retry in {:?}): {err:#}",
                backoff
            );
        }
        Err(join_err) => {
            retry_after.insert(epoch, Instant::now() + backoff);
            eprintln!(
                "ERROR: background auto-graduation task panicked for epoch {epoch} (will retry in {:?}): {join_err}",
                backoff
            );
        }
    }
}

async fn reap_finished_recovery_tasks(
    tasks: &mut Vec<JoinHandle<GapRecoveryOutcome>>,
    summary: &mut DrainSummary,
) {
    let mut i = 0;
    while i < tasks.len() {
        if tasks[i].is_finished() {
            let handle = tasks.swap_remove(i);
            record_recovery_outcome(handle.await, summary);
        } else {
            i += 1;
        }
    }
}

fn record_recovery_outcome(
    result: std::result::Result<GapRecoveryOutcome, tokio::task::JoinError>,
    summary: &mut DrainSummary,
) {
    match result {
        Ok(GapRecoveryOutcome::FailedWithFallback { receipt_paths, .. }) => {
            summary.gap_failure_receipts.extend(receipt_paths);
        }
        Ok(GapRecoveryOutcome::LocallyRebuilt { .. }) => {}
        Err(join_err) => {
            eprintln!("ERROR: parallel gap recovery task panicked: {join_err}");
        }
    }
}

/// Finish publishing (R2 upload + catalog commit + optional local payload
/// eviction) any locally sealed chunk that is not yet registered in
/// `chunk_catalog.sqlite` (for example after a crash mid-upload).
async fn repair_unpublished_local_chunks(
    output_dir: &Path,
    r2_settings: Option<&R2Settings>,
    catalog_writer: Option<&Arc<Mutex<ChunkCatalogWriter>>>,
    evict_local_payloads: bool,
) -> Result<u64> {
    let Some(writer_arc) = catalog_writer else {
        return Ok(0);
    };
    if !output_dir.is_dir() {
        return Ok(0);
    }

    let mut local_chunks: Vec<(ChunkManifestV1, PathBuf)> = Vec::new();
    for epoch_entry in fs::read_dir(output_dir)? {
        let epoch_path = epoch_entry?.path();
        if !epoch_path.is_dir() {
            continue;
        }
        for chunk_entry in fs::read_dir(&epoch_path)? {
            let chunk_path = chunk_entry?.path();
            if !chunk_path.is_dir() {
                continue;
            }
            let manifest_path = chunk_path.join(CHUNK_MANIFEST_FILE);
            if !manifest_path.is_file() {
                continue;
            }
            let raw = fs::read(&manifest_path)
                .with_context(|| format!("read {}", manifest_path.display()))?;
            let manifest: ChunkManifestV1 = serde_json::from_slice(&raw)
                .with_context(|| format!("parse {}", manifest_path.display()))?;
            manifest.validate()?;
            local_chunks.push((manifest, chunk_path));
        }
    }
    local_chunks.sort_by_key(|(m, _)| m.start_slot);

    let mut repaired = 0u64;
    for (manifest, chunk_dir) in local_chunks {
        let already_in_catalog = {
            let writer = writer_arc.lock().await;
            writer.contains_chunk(manifest.start_slot, manifest.end_slot)?
        };
        if already_in_catalog {
            continue;
        }
        let index_path = chunk_dir.join(CHUNK_INDEX_FILE);
        let bundles_path = chunk_dir.join(CHUNK_BUNDLES_FILE);
        if !index_path.is_file() || !bundles_path.is_file() {
            bail!(
                "unpublished local chunk {}..={} in {} is missing {} or {}; manual inspection required",
                manifest.start_slot,
                manifest.end_slot,
                chunk_dir.display(),
                CHUNK_INDEX_FILE,
                CHUNK_BUNDLES_FILE
            );
        }
        eprintln!(
            "crash-recovery: finishing publish for locally sealed chunk {}..={}",
            manifest.start_slot, manifest.end_slot
        );
        let index_bytes = fs::read(&index_path)?;
        let (storage_mode, bundles_location, bundles_etag) = if let Some(settings) = r2_settings {
            let settings_clone = settings.clone();
            let dir_clone = chunk_dir.clone();
            let manifest_clone = manifest.clone();
            let uploaded = tokio::task::spawn_blocking(move || {
                let r2 = R2Client::new(settings_clone)?;
                upload_sealed_chunk(&r2, &dir_clone, &manifest_clone)
            })
            .await
            .context("join startup R2 repair upload task")??;
            (ChunkStorageMode::R2, uploaded.key, Some(uploaded.etag))
        } else {
            let canonical = bundles_path.canonicalize()?;
            (
                ChunkStorageMode::Local,
                canonical
                    .to_str()
                    .context("local bundles path not UTF-8")?
                    .to_owned(),
                None,
            )
        };
        {
            let mut writer = writer_arc.lock().await;
            writer.register_chunk(
                &manifest,
                &index_bytes,
                storage_mode,
                &bundles_location,
                bundles_etag.as_deref(),
            )?;
        }
        if evict_local_payloads {
            evict_bulk_payloads(&chunk_dir)?;
        }
        repaired += 1;
    }
    Ok(repaired)
}

fn extract_first_produced_successor(
    index_bytes: &[u8],
    prev_epoch: u64,
) -> Result<Option<EpochHandoffSuccessor>> {
    let (_, prev_epoch_end) = epoch_slot_range(prev_epoch)?;
    let index = ChunkIndexV1::decode(index_bytes)?;
    for (offset, row) in index.entries.iter().enumerate() {
        if row.kind == ChunkSlotKind::ProducedBlock {
            let slot = index.start_slot + offset as u64;
            if slot > prev_epoch_end && row.parent_slot <= prev_epoch_end {
                return Ok(Some(EpochHandoffSuccessor {
                    slot,
                    parent_slot: row.parent_slot,
                    blockhash: bs58::encode(row.blockhash).into_string(),
                    previous_blockhash: bs58::encode(row.previous_blockhash).into_string(),
                }));
            }
            return Ok(None);
        }
    }
    Ok(None)
}

fn write_successor_atomic(path: &Path, successor: &EpochHandoffSuccessor) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(successor)?;
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

async fn determine_saved_next_slot(
    config: &DrainConfig,
    catalog: Option<&Arc<Mutex<ChunkCatalogWriter>>>,
) -> Result<Option<u64>> {
    let mut highest: Option<u64> = None;
    if let Some(cat_arc) = catalog {
        let cat = cat_arc.lock().await;
        if let Some(slot) = cat.highest_sealed_slot()? {
            highest = Some(highest.map_or(slot, |h| h.max(slot)));
        }
    }
    if let Some(disk_slot) = highest_local_chunk_end(&config.output_dir)? {
        highest = Some(highest.map_or(disk_slot, |h| h.max(disk_slot)));
    }
    if let Some(h) = highest {
        return Ok(Some(h.checked_add(1).context("resume slot overflow")?));
    }
    Ok(config.start_slot)
}

fn highest_local_chunk_end(root: &Path) -> Result<Option<u64>> {
    if !root.is_dir() {
        return Ok(None);
    }
    let mut highest: Option<u64> = None;
    for epoch_entry in fs::read_dir(root)? {
        let epoch_path = epoch_entry?.path();
        if !epoch_path.is_dir() {
            continue;
        }
        for chunk_entry in fs::read_dir(&epoch_path)? {
            let chunk_path = chunk_entry?.path();
            let manifest_path = chunk_path.join(CHUNK_MANIFEST_FILE);
            if !manifest_path.is_file() {
                continue;
            }
            let raw = fs::read(&manifest_path)?;
            let manifest: ChunkManifestV1 = serde_json::from_slice(&raw)?;
            manifest.validate()?;
            highest = Some(highest.map_or(manifest.end_slot, |h| h.max(manifest.end_slot)));
        }
    }
    Ok(highest)
}

fn spawn_restart_gap_recovery(
    gap_start: u64,
    gap_end: u64,
    config: &DrainConfig,
    r2_settings: &Option<R2Settings>,
    catalog_writer: &Option<Arc<Mutex<ChunkCatalogWriter>>>,
    recovery_tasks: &mut Vec<JoinHandle<GapRecoveryOutcome>>,
) {
    let mut recovery_cfg = config.gap_recovery.clone();
    if recovery_cfg.admin_ledger_dir.is_none() {
        recovery_cfg.admin_ledger_dir = config.purge.as_ref().map(|p| p.ledger_dir.clone());
    }
    let handle = tokio::spawn(recover_restart_gap(
        gap_start,
        gap_end,
        config.output_dir.clone(),
        config.chunk_slots,
        config.zstd_level,
        r2_settings.clone(),
        catalog_writer.clone(),
        config.evict_local_payloads,
        recovery_cfg,
    ));
    recovery_tasks.push(handle);
}

pub(crate) fn is_blockstore_gap_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        if let Some(BridgeClientError::Remote(remote)) = cause.downcast_ref::<BridgeClientError>() {
            if remote.code == BridgeErrorCode::BlockUnavailable {
                return true;
            }
        }
        let text = cause.to_string();
        text.contains("was already pruned from validator Blockstore")
            || text.contains("is rooted but incomplete in validator Blockstore")
    })
}

async fn find_next_rooted_slot_after_hole(
    client: &AccountClient,
    search_start: u64,
    max_root: u64,
    chunk_slots: u64,
) -> Result<Option<u64>> {
    let step = chunk_slots.clamp(1, MAX_SLOT_STATES_RANGE);
    let mut cursor = search_start;
    while cursor <= max_root {
        let window_end = cursor.saturating_add(step - 1).min(max_root);
        let slot_states = retry_bridge_read(
            &format!("scan_slot_states({cursor}..={window_end})"),
            || client.get_slot_states(cursor, window_end),
        )
        .await?;
        if let Some(offset) = slot_states
            .states
            .iter()
            .position(|state| *state == SlotStateCode::RootedFull)
        {
            return Ok(Some(cursor + offset as u64));
        }
        if window_end == u64::MAX {
            break;
        }
        cursor = window_end + 1;
    }
    Ok(None)
}

const BRIDGE_READ_MAX_RETRIES: usize = 5;
const BRIDGE_READ_INITIAL_BACKOFF: Duration = Duration::from_millis(200);

fn is_transient_bridge_error(err: &BridgeClientError) -> bool {
    match err {
        BridgeClientError::Timeout => true,
        BridgeClientError::Remote(remote) => remote.code == BridgeErrorCode::BudgetExceeded,
        BridgeClientError::Io(io_err) => matches!(
            io_err.kind(),
            std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::Interrupted
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof
        ),
        _ => false,
    }
}

async fn retry_bridge_read<T, F, Fut>(op_label: &str, mut f: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<T, BridgeClientError>>,
{
    let mut backoff = BRIDGE_READ_INITIAL_BACKOFF;
    for attempt in 0..=BRIDGE_READ_MAX_RETRIES {
        match f().await {
            Ok(val) => return Ok(val),
            Err(err) if attempt < BRIDGE_READ_MAX_RETRIES && is_transient_bridge_error(&err) => {
                eprintln!(
                    "WARN: transient bridge error during {op_label} (attempt {}/{}): {err}; retrying in {:?}",
                    attempt + 1,
                    BRIDGE_READ_MAX_RETRIES + 1,
                    backoff
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff.saturating_mul(2)).min(Duration::from_secs(4));
            }
            Err(err) => return Err(err).with_context(|| op_label.to_owned()),
        }
    }
    unreachable!("retry loop always returns")
}

async fn inspect_carrier_markers(
    client: &AccountClient,
    carrier: u64,
) -> Result<Option<Vec<Vec<u8>>>> {
    let op_label = format!("inspect carrier slot {carrier}");
    let mut backoff = BRIDGE_READ_INITIAL_BACKOFF;
    for attempt in 0..=BRIDGE_READ_MAX_RETRIES {
        match client.inspect_slot(carrier, true).await {
            Ok(carrier_info) => return carrier_markers_for_inspection(&carrier_info),
            Err(BridgeClientError::Remote(remote))
                if remote.code == BridgeErrorCode::BudgetExceeded =>
            {
                // Large rooted blocks (>16 MiB raw shreds) can exceed InspectSlot's
                // single-response byte/time budget when scanning shreds for markers.
                // Check the slot state cheaply first (`include_markers = false`), and
                // if the carrier is RootedFull, read its identical block markers from
                // `GetArchiveBlock` (which uses the 4x archive input budget and 5s timeout).
                let state_info = retry_bridge_read(
                    &format!("inspect carrier slot state {carrier}"),
                    || client.inspect_slot(carrier, false),
                )
                .await?;
                return match state_info.state {
                    SlotStateCode::RootedFull => {
                        eprintln!(
                            "WARN: inspect_slot({carrier}, include_markers=true) hit BudgetExceeded ({}); falling back to get_archive_block({carrier}) for carrier markers",
                            remote.message
                        );
                        let envelope = retry_bridge_read(
                            &format!("get_archive_block({carrier}) for carrier markers"),
                            || client.get_archive_block(carrier, None),
                        )
                        .await?;
                        let payload = decode_archive_envelope(carrier, &envelope)?;
                        Ok(Some(payload.markers))
                    }
                    SlotStateCode::RootedIncomplete
                    | SlotStateCode::Absent
                    | SlotStateCode::NonRoot
                    | SlotStateCode::Pruned => carrier_markers_for_inspection(&state_info),
                };
            }
            Err(err) if attempt < BRIDGE_READ_MAX_RETRIES && is_transient_bridge_error(&err) => {
                eprintln!(
                    "WARN: transient bridge error during {op_label} (attempt {}/{}): {err}; retrying in {:?}",
                    attempt + 1,
                    BRIDGE_READ_MAX_RETRIES + 1,
                    backoff
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff.saturating_mul(2)).min(Duration::from_secs(4));
            }
            Err(err) => return Err(err).with_context(|| op_label),
        }
    }
    unreachable!("retry loop always returns")
}

async fn seal_chunk_from_bridge(
    client: &AccountClient,
    output_dir: &Path,
    start_slot: u64,
    end_slot: u64,
    zstd_level: i32,
    slot_pace: Duration,
) -> Result<SealedChunk> {
    let slot_states = retry_bridge_read(&format!("get_slot_states({start_slot}..={end_slot})"), || {
        client.get_slot_states(start_slot, end_slot)
    })
    .await?;
    let expected_len = usize::try_from(end_slot - start_slot + 1)?;
    ensure!(
        slot_states.states.len() == expected_len,
        "bridge returned {} slot states, expected {expected_len}",
        slot_states.states.len()
    );

    let mut builder = ChunkBuilder::create(output_dir, start_slot, end_slot, zstd_level)?;

    let epoch = epoch_for_slot(start_slot);
    let (epoch_start, _) = epoch_slot_range(epoch)?;
    if start_slot == epoch_start && epoch > 0 {
        if let Some(first_offset) = slot_states
            .states
            .iter()
            .position(|state| *state == SlotStateCode::RootedFull)
        {
            let first_rooted = start_slot + first_offset as u64;
            let ancestors = retry_bridge_read(&format!("get_ancestor_blockhashes({first_rooted})"), || {
                client.get_ancestor_blockhashes(first_rooted, 300)
            })
            .await?;
            let tail = ancestors
                .into_iter()
                .map(|a| TailBlockhash {
                    slot: a.slot,
                    blockhash: a.blockhash,
                })
                .collect();
            builder.set_previous_tail(tail);
        }
    }

    for (offset, state) in slot_states.states.iter().copied().enumerate() {
        let slot = start_slot + offset as u64;
        match state {
            SlotStateCode::RootedFull => {
                if !slot_pace.is_zero() {
                    tokio::time::sleep(slot_pace).await;
                }
                let envelope = retry_bridge_read(&format!("get_archive_block({slot})"), || {
                    client.get_archive_block(slot, None)
                })
                .await?;
                let payload = decode_archive_envelope(slot, &envelope)?;
                let encoded = encode_archive_payload(&payload, zstd_level)?;
                builder.add_block(&encoded)?;
            }
            SlotStateCode::Absent => {
                let carrier = slot
                    .checked_add(REWARD_SLOT_DISTANCE)
                    .context("carrier slot overflow")?;
                let carrier_markers = inspect_carrier_markers(client, carrier).await?;
                let chain = if check::hole_uses_parent_chain(slot, carrier_markers.as_deref())? {
                    retry_bridge_read(&format!("inspect hole slot {slot}"), || {
                        client.inspect_slot(slot, false)
                    })
                    .await?
                    .chain_relation
                } else {
                    None
                };
                check::classify_hole(slot, carrier_markers.as_deref(), chain)?;
                builder.add_skip(slot)?;
            }
            SlotStateCode::NonRoot => {
                let slot_info = retry_bridge_read(&format!("inspect non-root slot {slot}"), || {
                    client.inspect_slot(slot, false)
                })
                .await?;
                let chain = slot_info
                    .chain_relation
                    .with_context(|| format!("non-root slot {slot} missing chain_relation"))?;
                let carrier = slot
                    .checked_add(REWARD_SLOT_DISTANCE)
                    .context("carrier slot overflow")?;
                let carrier_markers = inspect_carrier_markers(client, carrier).await?;
                check::classify_abandoned_fork(slot, chain, carrier_markers.as_deref())?;
                builder.add_abandoned_fork(slot)?;
            }
            SlotStateCode::RootedIncomplete => {
                bail!("slot {slot} is rooted but incomplete in validator Blockstore");
            }
            SlotStateCode::Pruned => {
                bail!("slot {slot} was already pruned from validator Blockstore before sealing");
            }
        }
    }

    builder.finish()
}

fn decode_archive_envelope(
    expected_slot: u64,
    envelope: &ArchiveBlockEnvelope,
) -> Result<ArchiveBlockPayloadV1> {
    ensure!(
        envelope.slot == expected_slot,
        "archive envelope slot {} != expected {expected_slot}",
        envelope.slot
    );
    let uncompressed_len = usize::try_from(envelope.payload_uncompressed_len)
        .context("payload_uncompressed_len overflows usize")?;
    ensure!(
        uncompressed_len <= MAX_ARCHIVE_PAYLOAD_UNCOMPRESSED_BYTES,
        "slot {expected_slot} payload uncompressed len {uncompressed_len} exceeds limit"
    );
    let zstd_bytes = STANDARD
        .decode(&envelope.payload_zstd_base64)
        .with_context(|| format!("decode base64 archive payload for slot {expected_slot}"))?;
    let uncompressed = zstd::bulk::decompress(&zstd_bytes, uncompressed_len)
        .with_context(|| format!("decompress zstd archive payload for slot {expected_slot}"))?;
    ensure!(
        uncompressed.len() == uncompressed_len,
        "slot {expected_slot} uncompressed payload len {} != declared {uncompressed_len}",
        uncompressed.len()
    );
    let actual_sha = hex::encode(Sha256::digest(&uncompressed));
    ensure!(
        actual_sha == envelope.payload_sha256,
        "slot {expected_slot} payload SHA-256 mismatch"
    );
    let payload = ArchiveBlockPayloadV1::decode(&uncompressed)
        .with_context(|| format!("decode ArchiveBlockPayloadV1 for slot {expected_slot}"))?;
    ensure!(
        payload.slot == expected_slot && payload.parent_slot == envelope.parent_slot,
        "decoded payload slot/parent disagrees with envelope for slot {expected_slot}"
    );
    Ok(payload)
}

fn carrier_markers_for_inspection(info: &SlotInspection) -> Result<Option<Vec<Vec<u8>>>> {
    match info.state {
        SlotStateCode::RootedFull => decode_optional_markers(&info.markers_base64),
        // Match ledger-archive/src/ledger.rs:680-684: a rooted-but-incomplete
        // carrier has no readable footer proof, whereas absent/non-root/pruned
        // carriers return None so parent-chain jumps decide skip vs fork.
        SlotStateCode::RootedIncomplete => Ok(Some(Vec::new())),
        SlotStateCode::Absent | SlotStateCode::NonRoot | SlotStateCode::Pruned => Ok(None),
    }
}

fn decode_optional_markers(encoded: &Option<Vec<String>>) -> Result<Option<Vec<Vec<u8>>>> {
    let Some(items) = encoded else {
        return Ok(None);
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(STANDARD.decode(item).context("decode block marker base64")?);
    }
    Ok(Some(out))
}

pub(crate) fn upload_sealed_chunk(
    r2: &R2Client,
    chunk_dir: &Path,
    manifest: &ChunkManifestV1,
) -> Result<crate::r2::UploadedObject> {
    let settings = r2.settings();
    let bundles_key = settings.chunk_object_key(
        manifest.epoch,
        manifest.start_slot,
        manifest.end_slot,
        CHUNK_BUNDLES_FILE,
    );
    let bundles = r2.upload_file_verified(
        &chunk_dir.join(CHUNK_BUNDLES_FILE),
        &bundles_key,
        manifest.objects.bundles.length,
        &manifest.objects.bundles.sha256,
    )?;

    for (file_name, meta) in [
        (CHUNK_INDEX_FILE, &manifest.objects.index),
        (CHUNK_EXTRAS_FILE, &manifest.objects.extras),
        (CHUNK_COUNTS_FILE, &manifest.objects.counts),
    ] {
        let key = settings.chunk_object_key(
            manifest.epoch,
            manifest.start_slot,
            manifest.end_slot,
            file_name,
        );
        r2.upload_file_verified(&chunk_dir.join(file_name), &key, meta.length, &meta.sha256)?;
    }

    // Upload chunk.manifest.json LAST so remote listing never observes a half-uploaded chunk.
    let manifest_path = chunk_dir.join(CHUNK_MANIFEST_FILE);
    let manifest_bytes = fs::read(&manifest_path)?;
    let manifest_sha = hex::encode(Sha256::digest(&manifest_bytes));
    let manifest_key = settings.chunk_object_key(
        manifest.epoch,
        manifest.start_slot,
        manifest.end_slot,
        CHUNK_MANIFEST_FILE,
    );
    r2.upload_file_verified(
        &manifest_path,
        &manifest_key,
        manifest_bytes.len() as u64,
        &manifest_sha,
    )?;
    Ok(bundles)
}

pub(crate) fn evict_bulk_payloads(chunk_dir: &Path) -> Result<()> {
    for file_name in [CHUNK_BUNDLES_FILE, CHUNK_EXTRAS_FILE, CHUNK_COUNTS_FILE] {
        let path = chunk_dir.join(file_name);
        if path.exists() {
            fs::remove_file(&path)
                .with_context(|| format!("evict local chunk payload {}", path.display()))?;
        }
    }
    Ok(())
}
