//! Parallel restart-gap recovery, fallback handling, durable failure receipts,
//! and Telegram failure alerting.
//!
//! Policy:
//! - Live draining starts immediately at Agave's post-restart `lowest_slot`.
//! - Simultaneously, any skipped gap `[gap_start..=gap_end]` is attempted via
//!   Agave's isolated `HistoricalRecoveryService` + optional local replay.
//! - Any inability to locally rebuild canonical chunks is treated as a FAILURE:
//!   logged as an error, recorded durably in `gap-<start>-<end>.failed.json`,
//!   and reported to Telegram.
//! - Fallback is either `wait_for_car` (default) or `rpc_get_block` (degraded
//!   RPC backfill tagged `rpc_only_no_alpenglow`, which serves temporary
//!   `getBlock` while epoch compaction still refuses it until CAR arrives).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use blockzilla_finalized_chunks::{
    CHUNK_BUNDLES_FILE, CHUNK_INDEX_FILE, CHUNK_MANIFEST_FILE, ChunkCatalogWriter, ChunkManifestV1,
    ChunkStorageMode, DEGRADED_SOURCE_RPC_ONLY, SLOTS_PER_EPOCH, SealedChunk, chunk_dir_name,
    epoch_for_slot, epoch_slot_range,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::process::Command;
use tokio::sync::Mutex;

use crate::admin_rpc::{self, HistoricalRecoveryPhase, HistoricalRecoveryStatus};
use crate::drain::{evict_bulk_payloads, upload_sealed_chunk};
use crate::notify::{self, TelegramConfig};
use crate::r2::{R2Client, R2Settings};
use crate::rpc_fallback;

pub const DEFAULT_GAP_RECOVERY_POLL_INTERVAL: Duration = Duration::from_secs(2);
pub const DEFAULT_GAP_RECOVERY_TIMEOUT: Duration = Duration::from_secs(30 * 60);
pub const DEFAULT_FALLBACK_RPC_TIMEOUT: Duration = Duration::from_secs(30);
/// Default cap on peer shred recovery span (1 epoch = 432,000 slots).
/// Multi-day/multi-week outages above this cap fail fast to CAR backfill.
pub const DEFAULT_MAX_LOCAL_RECOVERY_SLOTS: u64 = SLOTS_PER_EPOCH;
/// Default cap on degraded RPC `getBlock` fallback span (16,384 slots ≈ ~1.8h).
/// Prevents issuing millions of sequential RPC calls during multi-day outages.
pub const DEFAULT_MAX_RPC_FALLBACK_SLOTS: u64 = 16_384;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapFallbackPolicy {
    #[default]
    WaitForCar,
    RpcGetBlock,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapFallbackStatus {
    WaitingForCar,
    RpcBackfilledDegradedWaitingForCar,
    RpcFallbackFailed,
}

#[derive(Clone, Debug)]
pub struct GapRecoveryConfig {
    pub admin_ledger_dir: Option<PathBuf>,
    pub admin_rpc_timeout: Duration,
    pub poll_interval: Duration,
    pub recovery_timeout: Duration,
    pub replay_command: Option<String>,
    pub shred_archive_dir: Option<PathBuf>,
    pub fallback_policy: GapFallbackPolicy,
    pub fallback_rpc_url: Option<String>,
    pub fallback_rpc_timeout: Duration,
    /// Maximum slot span attempted via Agave shred recovery (`0` disables cap).
    pub max_local_recovery_slots: u64,
    /// Maximum slot span attempted via degraded RPC fallback (`0` disables cap).
    pub max_rpc_fallback_slots: u64,
    pub telegram: TelegramConfig,
}

impl Default for GapRecoveryConfig {
    fn default() -> Self {
        Self {
            admin_ledger_dir: None,
            admin_rpc_timeout: Duration::from_secs(30),
            poll_interval: DEFAULT_GAP_RECOVERY_POLL_INTERVAL,
            recovery_timeout: DEFAULT_GAP_RECOVERY_TIMEOUT,
            replay_command: None,
            shred_archive_dir: None,
            fallback_policy: GapFallbackPolicy::WaitForCar,
            fallback_rpc_url: None,
            fallback_rpc_timeout: DEFAULT_FALLBACK_RPC_TIMEOUT,
            max_local_recovery_slots: DEFAULT_MAX_LOCAL_RECOVERY_SLOTS,
            max_rpc_fallback_slots: DEFAULT_MAX_RPC_FALLBACK_SLOTS,
            telegram: TelegramConfig::from_env(),
        }
    }
}

impl GapRecoveryConfig {
    pub fn validate(&self) -> Result<()> {
        if self.fallback_policy == GapFallbackPolicy::RpcGetBlock {
            ensure!(
                self.fallback_rpc_url
                    .as_deref()
                    .is_some_and(|u| !u.trim().is_empty()),
                "--fallback-rpc-url is required when --gap-fallback-policy=rpc-get-block"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GapFailureReceipt {
    pub version: u16,
    pub epoch: u64,
    pub gap_start_slot: u64,
    pub gap_end_slot: u64,
    pub gap_slots: u64,
    pub reason: String,
    pub historical_recovery_status: Option<HistoricalRecoveryStatus>,
    pub fallback_policy: GapFallbackPolicy,
    pub fallback_status: GapFallbackStatus,
    pub rpc_chunks_sealed: Vec<String>,
    pub telegram_notified: bool,
    pub detected_at_utc: String,
    pub updated_at_utc: String,
}

#[derive(Clone, Debug)]
pub enum GapRecoveryOutcome {
    LocallyRebuilt {
        chunks_published: usize,
        recovery_status: HistoricalRecoveryStatus,
    },
    FailedWithFallback {
        receipt_path: PathBuf,
        receipt_paths: Vec<PathBuf>,
        receipt: GapFailureReceipt,
    },
}

/// Split an inclusive slot gap `[gap_start..=gap_end]` into per-epoch slices
/// `(epoch, ep_start, ep_end)` so multi-day or multi-week outages write a
/// durable failure receipt into every affected `epoch-N/` directory.
pub fn split_gap_by_epoch(gap_start: u64, gap_end: u64) -> Vec<(u64, u64, u64)> {
    if gap_start > gap_end {
        return Vec::new();
    }
    let mut slices = Vec::new();
    let mut cursor = gap_start;
    while cursor <= gap_end {
        let epoch = epoch_for_slot(cursor);
        let (_, epoch_end) = epoch_slot_range(epoch).unwrap_or((cursor, gap_end));
        let slice_end = gap_end.min(epoch_end);
        slices.push((epoch, cursor, slice_end));
        if slice_end == u64::MAX {
            break;
        }
        cursor = slice_end + 1;
    }
    slices
}

pub fn gap_receipt_path(output_dir: &Path, gap_start: u64, gap_end: u64) -> PathBuf {
    let epoch = epoch_for_slot(gap_start);
    output_dir
        .join(format!("epoch-{epoch}"))
        .join(format!("gap-{gap_start:012}-{gap_end:012}.failed.json"))
}

pub fn write_receipt_atomic(path: &Path, receipt: &GapFailureReceipt) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("create receipt dir {}", parent.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(receipt).context("serialize gap failure receipt")?;
    fs::write(&tmp, bytes).with_context(|| format!("write {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("install receipt {}", path.display()))?;
    Ok(())
}

/// Run parallel restart-gap recovery for `[gap_start..=gap_end]` without
/// blocking live snapshot catchup or live chunk draining.
#[allow(clippy::too_many_arguments)]
pub async fn recover_restart_gap(
    gap_start: u64,
    gap_end: u64,
    output_dir: PathBuf,
    chunk_slots: u64,
    zstd_level: i32,
    r2_settings: Option<R2Settings>,
    catalog_writer: Option<Arc<Mutex<ChunkCatalogWriter>>>,
    evict_local_payloads: bool,
    config: GapRecoveryConfig,
) -> GapRecoveryOutcome {
    let epoch_slices = split_gap_by_epoch(gap_start, gap_end);
    let first_epoch = epoch_for_slot(gap_start);
    let last_epoch = epoch_for_slot(gap_end);
    let epoch_label = if first_epoch == last_epoch {
        format!("epoch {first_epoch}")
    } else {
        format!("epochs {first_epoch}..={last_epoch} ({} epochs)", epoch_slices.len())
    };
    let gap_slots = gap_end.saturating_sub(gap_start).saturating_add(1);
    let detected_at_utc = Utc::now().to_rfc3339();

    eprintln!(
        "gap-recovery: detected restart gap {epoch_label} slots {gap_start}..={gap_end} ({gap_slots} slots); live draining continues immediately while parallel recovery runs"
    );

    // Step 1: Attempt local historical shred recovery via Agave admin.rpc + optional replay command
    // unless the gap exceeds `max_local_recovery_slots` (e.g. multi-day/week outage).
    let (failure_reason, last_status) = if config.max_local_recovery_slots > 0
        && gap_slots > config.max_local_recovery_slots
    {
        (
            format!(
                "gap spans {gap_slots} slots across {epoch_label}, exceeding max_local_recovery_slots ({}); skipping peer shred recovery (CAR backfill required)",
                config.max_local_recovery_slots
            ),
            None,
        )
    } else {
        match try_local_recovery(
            gap_start,
            gap_end,
            &output_dir,
            chunk_slots,
            &r2_settings,
            &catalog_writer,
            evict_local_payloads,
            &config,
        )
        .await
        {
            Ok((chunks_published, recovery_status)) => {
                eprintln!(
                    "gap-recovery: SUCCEEDED locally for {epoch_label} slots {gap_start}..={gap_end} (published {chunks_published} canonical chunks)"
                );
                let _ = notify::send_alert(
                    &config.telegram,
                    format!(
                        "✅ Blockzilla gap recovery succeeded locally: {epoch_label} slots {gap_start}..={gap_end} ({chunks_published} canonical chunks)"
                    ),
                )
                .await;
                return GapRecoveryOutcome::LocallyRebuilt {
                    chunks_published,
                    recovery_status,
                };
            }
            Err((reason, status)) => (reason, status),
        }
    };

    // Step 2: FAILURE PATH — log error, write durable per-epoch receipts across
    // EVERY missed epoch, and send ONE concise summary alert to Telegram!
    eprintln!(
        "ERROR: gap-recovery FAILED for {epoch_label} slots {gap_start}..={gap_end} ({gap_slots} slots): {failure_reason}; fallback={:?}",
        config.fallback_policy
    );

    let rpc_capped = config.fallback_policy == GapFallbackPolicy::RpcGetBlock
        && config.max_rpc_fallback_slots > 0
        && gap_slots > config.max_rpc_fallback_slots;

    let effective_reason = if rpc_capped {
        format!(
            "{failure_reason}; skipping RPC fallback because gap ({gap_slots} slots) exceeds max_rpc_fallback_slots ({}) — CAR backfill required",
            config.max_rpc_fallback_slots
        )
    } else {
        failure_reason.clone()
    };

    let mut per_epoch_receipts: Vec<(PathBuf, GapFailureReceipt)> = epoch_slices
        .iter()
        .map(|&(ep, ep_start, ep_end)| {
            let path = gap_receipt_path(&output_dir, ep_start, ep_end);
            let ep_slots = ep_end.saturating_sub(ep_start).saturating_add(1);
            let receipt = GapFailureReceipt {
                version: 1,
                epoch: ep,
                gap_start_slot: ep_start,
                gap_end_slot: ep_end,
                gap_slots: ep_slots,
                reason: effective_reason.clone(),
                historical_recovery_status: last_status.clone(),
                fallback_policy: config.fallback_policy,
                fallback_status: GapFallbackStatus::WaitingForCar,
                rpc_chunks_sealed: Vec::new(),
                telegram_notified: false,
                detected_at_utc: detected_at_utc.clone(),
                updated_at_utc: detected_at_utc.clone(),
            };
            (path, receipt)
        })
        .collect();

    for (path, receipt) in &per_epoch_receipts {
        if let Err(err) = write_receipt_atomic(path, receipt) {
            eprintln!(
                "ERROR: failed to write gap failure receipt {}: {err:#}",
                path.display()
            );
        }
    }

    let fallback_label = match config.fallback_policy {
        GapFallbackPolicy::WaitForCar => "wait_for_car (CAR required before epoch compaction)",
        GapFallbackPolicy::RpcGetBlock if rpc_capped => {
            "rpc_get_block SKIPPED (exceeds --max-rpc-fallback-slots cap); waiting for CAR"
        }
        GapFallbackPolicy::RpcGetBlock => {
            "rpc_get_block (attempting degraded RPC backfill; CAR still required before epoch compaction)"
        }
    };
    let alert_text = format!(
        "🚨 Blockzilla gap recovery FAILED: {epoch_label} slots {gap_start}..={gap_end} ({gap_slots} slots) — {effective_reason} | fallback: {fallback_label}"
    );
    let notified = notify::send_alert(&config.telegram, alert_text).await;
    let updated = Utc::now().to_rfc3339();
    for (path, receipt) in &mut per_epoch_receipts {
        receipt.telegram_notified = notified;
        receipt.updated_at_utc = updated.clone();
        let _ = write_receipt_atomic(path, receipt);
    }

    // Step 3: Execute configured RPC fallback policy if within slot cap.
    if config.fallback_policy == GapFallbackPolicy::RpcGetBlock && !rpc_capped {
        let rpc_url = config.fallback_rpc_url.clone().unwrap_or_default();
        let out_clone = output_dir.clone();
        let rpc_timeout = config.fallback_rpc_timeout;
        let backfill_res = tokio::task::spawn_blocking(move || {
            rpc_fallback::seal_rpc_fallback_gap(
                &rpc_url,
                rpc_timeout,
                &out_clone,
                gap_start,
                gap_end,
                chunk_slots,
                zstd_level,
            )
        })
        .await
        .map_err(|err| anyhow::anyhow!("join RPC backfill task: {err}"))
        .and_then(|inner| inner);

        match backfill_res {
            Ok(sealed_chunks) => {
                let mut publish_err = None;
                let mut sealed_by_epoch: std::collections::BTreeMap<u64, Vec<String>> =
                    std::collections::BTreeMap::new();
                for sealed in &sealed_chunks {
                    sealed_by_epoch
                        .entry(sealed.manifest.epoch)
                        .or_default()
                        .push(chunk_dir_name(
                            sealed.manifest.start_slot,
                            sealed.manifest.end_slot,
                        ));
                    if let Err(err) = publish_chunk(
                        sealed,
                        r2_settings.as_ref(),
                        catalog_writer.as_ref(),
                        evict_local_payloads,
                    )
                    .await
                    {
                        publish_err = Some(err);
                        break;
                    }
                }
                if let Some(err) = publish_err {
                    let err_msg = format!("RPC fallback publish failed: {err:#}");
                    for (_, receipt) in &mut per_epoch_receipts {
                        receipt.fallback_status = GapFallbackStatus::RpcFallbackFailed;
                        receipt.reason = format!("{}; {err_msg}", receipt.reason);
                    }
                    eprintln!(
                        "ERROR: gap-recovery RPC fallback publish failed for {gap_start}..={gap_end}: {err:#}"
                    );
                    let _ = notify::send_alert(
                        &config.telegram,
                        format!(
                            "🚨 Blockzilla RPC fallback FAILED for {epoch_label} slots {gap_start}..={gap_end}: {err:#} — waiting for CAR"
                        ),
                    )
                    .await;
                } else {
                    let total_chunks = sealed_chunks.len();
                    for (_, receipt) in &mut per_epoch_receipts {
                        receipt.fallback_status =
                            GapFallbackStatus::RpcBackfilledDegradedWaitingForCar;
                        receipt.rpc_chunks_sealed = sealed_by_epoch
                            .remove(&receipt.epoch)
                            .unwrap_or_default();
                    }
                    eprintln!(
                        "WARN: gap-recovery sealed {total_chunks} degraded RPC chunks ({DEGRADED_SOURCE_RPC_ONLY}) for {gap_start}..={gap_end}; getBlock can serve them temporarily, but epoch compaction will refuse until CAR replaces them"
                    );
                    let _ = notify::send_alert(
                        &config.telegram,
                        format!(
                            "⚠️ Blockzilla RPC degraded backfill complete for {epoch_label} slots {gap_start}..={gap_end} ({total_chunks} chunks, source={DEGRADED_SOURCE_RPC_ONLY}); CAR still required before epoch compaction"
                        ),
                    )
                    .await;
                }
            }
            Err(err) => {
                for (_, receipt) in &mut per_epoch_receipts {
                    receipt.fallback_status = GapFallbackStatus::RpcFallbackFailed;
                    receipt.reason = format!("{}; RPC fallback failed: {err:#}", receipt.reason);
                }
                eprintln!(
                    "ERROR: gap-recovery RPC fallback failed for {gap_start}..={gap_end}: {err:#}"
                );
                let _ = notify::send_alert(
                    &config.telegram,
                    format!(
                        "🚨 Blockzilla RPC fallback FAILED for {epoch_label} slots {gap_start}..={gap_end}: {err:#} — waiting for CAR"
                    ),
                )
                .await;
            }
        }
        let updated = Utc::now().to_rfc3339();
        for (path, receipt) in &mut per_epoch_receipts {
            receipt.updated_at_utc = updated.clone();
            let _ = write_receipt_atomic(path, receipt);
        }
    }

    let receipt_paths: Vec<PathBuf> = per_epoch_receipts.iter().map(|(p, _)| p.clone()).collect();
    let (primary_path, primary_receipt) = per_epoch_receipts.into_iter().next().unwrap_or_else(|| {
        let path = gap_receipt_path(&output_dir, gap_start, gap_end);
        let receipt = GapFailureReceipt {
            version: 1,
            epoch: first_epoch,
            gap_start_slot: gap_start,
            gap_end_slot: gap_end,
            gap_slots,
            reason: effective_reason,
            historical_recovery_status: last_status,
            fallback_policy: config.fallback_policy,
            fallback_status: GapFallbackStatus::WaitingForCar,
            rpc_chunks_sealed: Vec::new(),
            telegram_notified: notified,
            detected_at_utc: detected_at_utc.clone(),
            updated_at_utc: detected_at_utc,
        };
        (path, receipt)
    });

    GapRecoveryOutcome::FailedWithFallback {
        receipt_path: primary_path,
        receipt_paths,
        receipt: primary_receipt,
    }
}

pub(crate) fn status_matches_requested_range(
    status: &HistoricalRecoveryStatus,
    gap_start: u64,
    gap_end: u64,
) -> bool {
    status.requested_start_slot == Some(gap_start) && status.requested_end_slot == Some(gap_end)
}

async fn run_replay_command(
    replay_cmd: &str,
    gap_start: u64,
    gap_end: u64,
    output_dir: &Path,
    chunk_slots: u64,
    shred_archive_dir: Option<&Path>,
    recovery_status: Option<&HistoricalRecoveryStatus>,
) -> std::result::Result<(), String> {
    let mut command = Command::new("/bin/sh");
    command
        .arg("-c")
        .arg(replay_cmd)
        .env("BLOCKZILLA_GAP_START_SLOT", gap_start.to_string())
        .env("BLOCKZILLA_GAP_END_SLOT", gap_end.to_string())
        .env(
            "BLOCKZILLA_RECOVERY_LEDGER_DIR",
            recovery_status
                .map(|s| s.recovery_ledger_path.as_str())
                .unwrap_or(""),
        )
        .env(
            "BLOCKZILLA_PRESERVED_SNAPSHOT_SLOT",
            recovery_status
                .and_then(|s| s.preserved_snapshot_slot)
                .map(|s| s.to_string())
                .unwrap_or_default(),
        )
        .env("BLOCKZILLA_OUTPUT_DIR", output_dir)
        .env("BLOCKZILLA_CHUNK_SLOTS", chunk_slots.to_string());
    if let Some(dir) = shred_archive_dir {
        command.env("BLOCKZILLA_SHRED_ARCHIVE_DIR", dir);
    }

    let output = command
        .output()
        .await
        .map_err(|err| format!("failed to execute --replay-command: {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "--replay-command exited with {}: {}",
            output.status,
            stderr.trim()
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn try_local_recovery(
    gap_start: u64,
    gap_end: u64,
    output_dir: &Path,
    chunk_slots: u64,
    r2_settings: &Option<R2Settings>,
    catalog_writer: &Option<Arc<Mutex<ChunkCatalogWriter>>>,
    evict_local_payloads: bool,
    config: &GapRecoveryConfig,
) -> std::result::Result<(usize, HistoricalRecoveryStatus), (String, Option<HistoricalRecoveryStatus>)>
{
    let configured_replay_cmd = config
        .replay_command
        .as_deref()
        .filter(|cmd| !cmd.trim().is_empty());

    // Fast path: when a local gossip raw-shred ring (`--shred-archive-dir`) and
    // `--replay-command` are configured, replay directly from the local shreds first
    // before touching cluster UDP repair.
    if let (Some(shred_dir), Some(replay_cmd)) =
        (config.shred_archive_dir.as_deref(), configured_replay_cmd)
    {
        let probed_status = match config.admin_ledger_dir.as_deref() {
            Some(admin_ledger) => {
                admin_rpc::historical_recovery_status(admin_ledger, config.admin_rpc_timeout)
                    .await
                    .ok()
            }
            None => None,
        };
        match run_replay_command(
            replay_cmd,
            gap_start,
            gap_end,
            output_dir,
            chunk_slots,
            Some(shred_dir),
            probed_status.as_ref(),
        )
        .await
        {
            Ok(()) => match load_canonical_gap_chunks(output_dir, gap_start, gap_end) {
                Ok(canonical_chunks) => {
                    let mut final_status = probed_status.unwrap_or_default();
                    final_status.phase = HistoricalRecoveryPhase::Completed;
                    final_status.requested_start_slot = Some(gap_start);
                    final_status.requested_end_slot = Some(gap_end);
                    final_status.chain_reached_start = true;
                    for sealed in &canonical_chunks {
                        if let Err(err) = publish_chunk(
                            sealed,
                            r2_settings.as_ref(),
                            catalog_writer.as_ref(),
                            evict_local_payloads,
                        )
                        .await
                        {
                            return Err((
                                format!(
                                    "failed to publish shredded-replay chunk {}..={}: {err:#}",
                                    sealed.manifest.start_slot, sealed.manifest.end_slot
                                ),
                                Some(final_status),
                            ));
                        }
                    }
                    return Ok((canonical_chunks.len(), final_status));
                }
                Err(err) => {
                    let reason = format!(
                        "direct shred-archive replay did not produce verified canonical chunks for {gap_start}..={gap_end}: {err:#}"
                    );
                    if config.admin_ledger_dir.is_none() {
                        return Err((reason, probed_status));
                    }
                    eprintln!("WARN: {reason}; falling back to Agave historical UDP repair");
                }
            },
            Err(err) => {
                if config.admin_ledger_dir.is_none() {
                    return Err((err, probed_status));
                }
                eprintln!(
                    "WARN: direct shred-archive replay failed for {gap_start}..={gap_end}: {err}; falling back to Agave historical UDP repair"
                );
            }
        }
    }

    let Some(admin_ledger) = config.admin_ledger_dir.as_deref() else {
        return Err((
            "no --admin-ledger / --purge-ledger configured to invoke Agave historical shred recovery"
                .to_owned(),
            None,
        ));
    };

    if let Err(err) =
        admin_rpc::start_historical_recovery(admin_ledger, gap_start, gap_end, config.admin_rpc_timeout)
            .await
    {
        let msg = format!("{err:#}");
        if !msg.contains("already running") {
            return Err((format!("startHistoricalRecovery RPC failed: {msg}"), None));
        }
    }

    let deadline = Instant::now() + config.recovery_timeout;
    let ack_deadline = Instant::now() + Duration::from_secs(15);
    let final_status = loop {
        let status = match admin_rpc::historical_recovery_status(
            admin_ledger,
            config.admin_rpc_timeout,
        )
        .await
        {
            Ok(s) => s,
            Err(err) => {
                return Err((format!("historicalRecoveryStatus RPC failed: {err:#}"), None));
            }
        };

        if !status_matches_requested_range(&status, gap_start, gap_end) {
            if Instant::now() >= ack_deadline || Instant::now() >= deadline {
                return Err((
                    format!(
                        "Agave historical recovery did not acknowledge requested range {gap_start}..={gap_end} (last status range={:?}..={:?})",
                        status.requested_start_slot, status.requested_end_slot
                    ),
                    Some(status),
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        }

        if status.phase.is_terminal() {
            break status;
        }
        if Instant::now() >= deadline {
            return Err((
                format!(
                    "Agave historical shred recovery timed out after {:?} (recovered_slots={}, skipped_slots={})",
                    config.recovery_timeout, status.recovered_slots, status.skipped_slots
                ),
                Some(status),
            ));
        }
        tokio::time::sleep(config.poll_interval).await;
    };

    if final_status.phase != HistoricalRecoveryPhase::Completed {
        return Err((
            format!(
                "Agave historical shred recovery ended in phase {:?} (recovered_slots={}, skipped_slots={}, unrecoverable_slot_count={}, chain_reached_start={}, last_error={:?})",
                final_status.phase,
                final_status.recovered_slots,
                final_status.skipped_slots,
                final_status.unrecoverable_slot_count,
                final_status.chain_reached_start,
                final_status.last_error
            ),
            Some(final_status),
        ));
    }

    let Some(replay_cmd) = configured_replay_cmd else {
        return Err((
            format!(
                "Agave recovered all shreds into {} (preserved_snapshot_slot={:?}), but no --replay-command is configured to rebuild canonical chunks",
                final_status.recovery_ledger_path, final_status.preserved_snapshot_slot
            ),
            Some(final_status),
        ));
    };

    run_replay_command(
        replay_cmd,
        gap_start,
        gap_end,
        output_dir,
        chunk_slots,
        config.shred_archive_dir.as_deref(),
        Some(&final_status),
    )
    .await
    .map_err(|err| (err, Some(final_status.clone())))?;

    // Verify canonical (non-degraded) chunks cover [gap_start..=gap_end] and publish them.
    let canonical_chunks = match load_canonical_gap_chunks(output_dir, gap_start, gap_end) {
        Ok(chunks) => chunks,
        Err(err) => {
            return Err((
                format!("--replay-command did not produce verified canonical chunks for {gap_start}..={gap_end}: {err:#}"),
                Some(final_status),
            ));
        }
    };

    for sealed in &canonical_chunks {
        if let Err(err) = publish_chunk(
            sealed,
            r2_settings.as_ref(),
            catalog_writer.as_ref(),
            evict_local_payloads,
        )
        .await
        {
            return Err((
                format!(
                    "failed to publish locally rebuilt chunk {}..={}: {err:#}",
                    sealed.manifest.start_slot, sealed.manifest.end_slot
                ),
                Some(final_status),
            ));
        }
    }

    Ok((canonical_chunks.len(), final_status))
}

fn load_canonical_gap_chunks(
    output_dir: &Path,
    gap_start: u64,
    gap_end: u64,
) -> Result<Vec<SealedChunk>> {
    let mut found = Vec::new();
    let first_epoch = epoch_for_slot(gap_start);
    let last_epoch = epoch_for_slot(gap_end);
    for epoch in first_epoch..=last_epoch {
        let epoch_dir = output_dir.join(format!("epoch-{epoch}"));
        if !epoch_dir.is_dir() {
            continue;
        }
        for entry in fs::read_dir(&epoch_dir)? {
            let dir = entry?.path();
            let manifest_path = dir.join(CHUNK_MANIFEST_FILE);
            if !manifest_path.is_file() {
                continue;
            }
            let manifest: ChunkManifestV1 = serde_json::from_slice(&fs::read(&manifest_path)?)?;
            manifest.validate()?;
            if manifest.start_slot >= gap_start && manifest.end_slot <= gap_end {
                ensure!(
                    manifest.degraded_source.is_none(),
                    "chunk {}..={} is marked degraded ({:?}), not canonical",
                    manifest.start_slot,
                    manifest.end_slot,
                    manifest.degraded_source
                );
                let index_bytes = fs::read(dir.join(CHUNK_INDEX_FILE))?;
                found.push(SealedChunk {
                    dir,
                    manifest,
                    index_bytes,
                });
            }
        }
    }
    found.sort_by_key(|c| c.manifest.start_slot);
    let mut expected = gap_start;
    for chunk in &found {
        ensure!(
            chunk.manifest.start_slot == expected,
            "rebuilt chunk gap or overlap: expected {expected}, found {}",
            chunk.manifest.start_slot
        );
        expected = chunk
            .manifest
            .end_slot
            .checked_add(1)
            .context("chunk end overflow")?;
    }
    if expected != gap_end.saturating_add(1) {
        bail!(
            "rebuilt canonical chunks cover only up to {} instead of {gap_end}",
            expected.saturating_sub(1)
        );
    }
    Ok(found)
}

async fn publish_chunk(
    sealed: &SealedChunk,
    r2_settings: Option<&R2Settings>,
    catalog_writer: Option<&Arc<Mutex<ChunkCatalogWriter>>>,
    evict_local: bool,
) -> Result<()> {
    let (storage_mode, bundles_location, bundles_etag) = if let Some(settings) = r2_settings {
        let settings_clone = settings.clone();
        let sealed_dir = sealed.dir.clone();
        let manifest = sealed.manifest.clone();
        let uploaded = tokio::task::spawn_blocking(move || {
            let r2 = R2Client::new(settings_clone)?;
            upload_sealed_chunk(&r2, &sealed_dir, &manifest)
        })
        .await
        .context("join R2 chunk upload task")??;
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

    if let Some(writer_arc) = catalog_writer {
        let mut writer = writer_arc.lock().await;
        writer.register_chunk(
            &sealed.manifest,
            &sealed.index_bytes,
            storage_mode,
            &bundles_location,
            bundles_etag.as_deref(),
        )?;
    }

    if evict_local {
        evict_bulk_payloads(&sealed.dir)?;
    }
    Ok(())
}
