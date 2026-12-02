//! CLI & sidecar daemon for Blockzilla's finalized-ledger chunk architecture.
//!
//! Subcommands:
//! - `drain-chunks`: polls Agave's live native bridge Unix socket, seals
//!   immutable finalized chunks, optionally uploads to R2, updates the shared
//!   `getBlock` SQLite chunk catalog, optionally evicts local bulk payloads,
//!   and optionally triggers Agave's `admin.rpc` `blockstorePurge`.
//! - `compact-epoch`: compacts an epoch (or slot range) from local finalized
//!   chunks or streaming directly over HTTPS from R2 into the 13 Compact V2
//!   epoch files (+ optional `GETBLOCK-EPOCH-COVERAGE.json`).

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use blockzilla_account_client::SourceIdentity;
use blockzilla_finalized_chunks::{
    DEFAULT_CHUNK_SLOTS, EpochHandoffSuccessor, LocalChunkSource, compact,
    compact_epoch_from_chunks,
};
use blockzilla_finalized_ledger::drain::{
    CatalogOptions, DEFAULT_PURGE_SAFETY_TAIL, DEFAULT_STALL_ALERT_SECS, DEFAULT_STALL_REPEAT_SECS,
    DrainConfig, PurgeOptions, run_drain,
};
use blockzilla_finalized_ledger::notify::{self, TelegramConfig};
use blockzilla_finalized_ledger::r2::{R2ChunkSource, R2Client, R2Settings};
use blockzilla_finalized_ledger::recovery::{
    DEFAULT_FALLBACK_RPC_TIMEOUT, DEFAULT_GAP_RECOVERY_POLL_INTERVAL, DEFAULT_GAP_RECOVERY_TIMEOUT,
    GapFallbackPolicy, GapRecoveryConfig,
};
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliGapFallbackPolicy {
    WaitForCar,
    RpcGetBlock,
}

impl From<CliGapFallbackPolicy> for GapFallbackPolicy {
    fn from(value: CliGapFallbackPolicy) -> Self {
        match value {
            CliGapFallbackPolicy::WaitForCar => Self::WaitForCar,
            CliGapFallbackPolicy::RpcGetBlock => Self::RpcGetBlock,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "blockzilla-finalized-ledger",
    about = "Seal finalized ledger chunks from Agave and compact Compact V2 epochs without raw-ledger spikes"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Drain finalized blocks from Agave's live native bridge into immutable chunks.
    DrainChunks {
        /// Path to Agave's private native-account-bridge Unix socket.
        #[arg(long)]
        native_socket: PathBuf,
        /// Path to JSON file containing pinned SourceIdentity (`genesis_hash`, `node_identity`, `instance_id`, `agave_revision`).
        #[arg(long)]
        source_json: PathBuf,
        /// Local directory where `epoch-N/chunk-<start>-<end>/` folders are written.
        #[arg(long)]
        output_dir: PathBuf,
        /// Number of slots per sealed chunk (default 4096, never crosses epoch boundary).
        #[arg(long, default_value_t = DEFAULT_CHUNK_SLOTS)]
        chunk_slots: u64,
        /// Zstd compression level for chunk bundles, extras, and pubkey counts.
        #[arg(long, default_value_t = 1)]
        zstd_level: i32,
        /// Optional starting slot when initializing a fresh finalized-ledger directory.
        #[arg(long)]
        start_slot: Option<u64>,
        /// Seal all currently finalized chunks and exit instead of polling continuously.
        #[arg(long)]
        once: bool,
        /// Poll interval in milliseconds while waiting for new rooted chunks.
        #[arg(long, default_value_t = 2_000)]
        poll_ms: u64,
        /// Native bridge RPC timeout in milliseconds.
        #[arg(long, default_value_t = 30_000)]
        bridge_timeout_ms: u64,
        /// Upload each verified chunk to Cloudflare R2 (reads R2_* env vars).
        #[arg(long)]
        upload_r2: bool,
        /// Optional override for `R2_PREFIX` when uploading chunks.
        #[arg(long)]
        r2_prefix: Option<String>,
        /// Path to shared SQLite chunk catalog queried by `get-block/resolver`.
        #[arg(long)]
        catalog_db: Option<PathBuf>,
        /// Generation identifier bound into the chunk catalog.
        #[arg(long)]
        catalog_generation: Option<String>,
        /// Storage prefix bound into the chunk catalog (defaults to R2 prefix).
        #[arg(long)]
        catalog_prefix: Option<String>,
        /// After R2 upload + catalog commit, delete local bulk payloads (`bundles.bin`, `extras.zst`, `counts.zst`), keeping `index.bin` and `manifest.json`.
        #[arg(long)]
        evict_local_payloads: bool,
        /// Validator ledger directory containing `admin.rpc` to trigger `blockstorePurge` after sealing & publishing.
        #[arg(long)]
        purge_ledger: Option<PathBuf>,
        /// Minimum safety tail of slots retained in Agave Blockstore behind the highest sealed chunk (minimum 300).
        #[arg(long, default_value_t = DEFAULT_PURGE_SAFETY_TAIL)]
        purge_safety_tail: u64,
        /// Validator ledger directory containing `admin.rpc` for background historical recovery (defaults to `--purge-ledger`).
        #[arg(long)]
        admin_ledger: Option<PathBuf>,
        /// Fallback policy when local gap rebuild fails (always logged as an error, written to `gap-*.failed.json`, and alerted to Telegram).
        #[arg(long, value_enum, default_value_t = CliGapFallbackPolicy::WaitForCar)]
        gap_fallback_policy: CliGapFallbackPolicy,
        /// Solana JSON-RPC endpoint used when `--gap-fallback-policy=rpc-get-block`.
        #[arg(long)]
        fallback_rpc_url: Option<String>,
        /// Per-request timeout in milliseconds for fallback RPC `getBlock` calls.
        #[arg(long, default_value_t = DEFAULT_FALLBACK_RPC_TIMEOUT.as_millis() as u64)]
        fallback_rpc_timeout_ms: u64,
        /// Maximum seconds to wait for Agave background historical shred recovery before declaring failure and falling back.
        #[arg(long, default_value_t = DEFAULT_GAP_RECOVERY_TIMEOUT.as_secs())]
        gap_recovery_timeout_secs: u64,
        /// Optional shell command invoked after Agave recovers gap shreds to replay from preserved snapshots and seal canonical chunks.
        #[arg(long)]
        replay_command: Option<String>,
        /// Send a Telegram catchup/drain STALLED alert if no progress occurs for this many seconds (`0` disables).
        #[arg(long, default_value_t = DEFAULT_STALL_ALERT_SECS)]
        stall_alert_secs: u64,
        /// Repeat interval in seconds for persistent stall alerts.
        #[arg(long, default_value_t = DEFAULT_STALL_REPEAT_SECS)]
        stall_repeat_secs: u64,
    },
    /// Compact an epoch (or slot range) into the 13 Compact V2 archive files from sealed chunks.
    CompactEpoch {
        /// Epoch number to compact.
        #[arg(long)]
        epoch: u64,
        /// Output directory for the 13 Compact V2 archive files.
        #[arg(long)]
        output_dir: PathBuf,
        /// Read chunks from a local finalized-ledger directory (mutually exclusive with --from-r2).
        #[arg(long, conflicts_with = "from_r2")]
        source_dir: Option<PathBuf>,
        /// Stream chunks directly over HTTPS from Cloudflare R2 (reads R2_* env vars; zero raw-ledger disk staging).
        #[arg(long, conflicts_with = "source_dir")]
        from_r2: bool,
        /// Optional override for `R2_PREFIX` when streaming from R2.
        #[arg(long)]
        r2_prefix: Option<String>,
        /// Zstd compression level for `blocks.bin`.
        #[arg(long, default_value_t = 3)]
        zstd_level: i32,
        /// Optional start slot for compacting a sub-epoch range (testing).
        #[arg(long)]
        start_slot: Option<u64>,
        /// Optional inclusive end slot for compacting a sub-epoch range (testing).
        #[arg(long)]
        end_slot: Option<u64>,
        /// Optional JSON file describing the first rooted successor block in `epoch + 1` (emits `GETBLOCK-EPOCH-COVERAGE.json`).
        #[arg(long)]
        successor_json: Option<PathBuf>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::DrainChunks {
            native_socket,
            source_json,
            output_dir,
            chunk_slots,
            zstd_level,
            start_slot,
            once,
            poll_ms,
            bridge_timeout_ms,
            upload_r2,
            r2_prefix,
            catalog_db,
            catalog_generation,
            catalog_prefix,
            evict_local_payloads,
            purge_ledger,
            purge_safety_tail,
            admin_ledger,
            gap_fallback_policy,
            fallback_rpc_url,
            fallback_rpc_timeout_ms,
            gap_recovery_timeout_secs,
            replay_command,
            stall_alert_secs,
            stall_repeat_secs,
        } => {
            let source_raw = fs::read(&source_json)
                .with_context(|| format!("read source identity {}", source_json.display()))?;
            let source: SourceIdentity = serde_json::from_slice(&source_raw)
                .with_context(|| format!("parse source identity {}", source_json.display()))?;

            let r2 = if upload_r2 {
                Some(R2Settings::from_env(r2_prefix)?)
            } else {
                None
            };

            let catalog = match catalog_db {
                Some(path) => {
                    let generation = catalog_generation
                        .context("--catalog-generation is required with --catalog-db")?;
                    let prefix = catalog_prefix
                        .or_else(|| r2.as_ref().map(|r| r.prefix.clone()))
                        .context("--catalog-prefix (or --upload-r2 with R2_PREFIX) is required with --catalog-db")?;
                    Some(CatalogOptions {
                        path,
                        generation,
                        prefix,
                    })
                }
                None => None,
            };

            let purge = purge_ledger.clone().map(|ledger_dir| PurgeOptions {
                ledger_dir,
                safety_tail: purge_safety_tail,
                rpc_timeout: Duration::from_secs(30),
            });

            let gap_recovery = GapRecoveryConfig {
                admin_ledger_dir: admin_ledger.or(purge_ledger),
                admin_rpc_timeout: Duration::from_secs(30),
                poll_interval: DEFAULT_GAP_RECOVERY_POLL_INTERVAL,
                recovery_timeout: Duration::from_secs(gap_recovery_timeout_secs.max(1)),
                replay_command,
                fallback_policy: gap_fallback_policy.into(),
                fallback_rpc_url,
                fallback_rpc_timeout: Duration::from_millis(fallback_rpc_timeout_ms.max(100)),
                telegram: TelegramConfig::from_env(),
            };

            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("build tokio runtime")?;
            let summary = runtime.block_on(run_drain(DrainConfig {
                native_socket,
                source,
                source_json_path: Some(source_json),
                client_timeout: Duration::from_millis(bridge_timeout_ms),
                output_dir,
                chunk_slots,
                zstd_level,
                start_slot,
                once,
                poll_interval: Duration::from_millis(poll_ms),
                r2,
                catalog,
                evict_local_payloads,
                purge,
                gap_recovery,
                stall_alert_after: (stall_alert_secs > 0)
                    .then(|| Duration::from_secs(stall_alert_secs)),
                stall_repeat_interval: Duration::from_secs(stall_repeat_secs.max(1)),
                shutdown: None,
            }))?;

            eprintln!(
                "drain complete: chunks={}, blocks={}, skips={}, forks={}, highest_sealed={:?}, highest_purged={:?}, gap_recovery_triggered={}, gap_failure_receipts={}, stall_alerts={}, stall_recoveries={}",
                summary.chunks_sealed,
                summary.blocks_sealed,
                summary.skips_sealed,
                summary.forks_sealed,
                summary.highest_sealed_slot,
                summary.highest_purged_slot,
                summary.gap_recovery_triggered,
                summary.gap_failure_receipts.len(),
                summary.stall_alerts_sent,
                summary.stall_recoveries_sent,
            );
            Ok(())
        }
        Command::CompactEpoch {
            epoch,
            output_dir,
            source_dir,
            from_r2,
            r2_prefix,
            zstd_level,
            start_slot,
            end_slot,
            successor_json,
        } => {
            ensure!(
                source_dir.is_some() || from_r2,
                "specify either --source-dir <DIR> or --from-r2"
            );
            let successor = match successor_json {
                Some(path) => {
                    let raw = fs::read(&path)
                        .with_context(|| format!("read successor {}", path.display()))?;
                    Some(
                        serde_json::from_slice::<EpochHandoffSuccessor>(&raw)
                            .with_context(|| format!("parse successor {}", path.display()))?,
                    )
                }
                None => None,
            };
            let range = match (start_slot, end_slot) {
                (None, None) => None,
                (Some(s), Some(e)) => Some((s, e)),
                _ => bail!("--start-slot and --end-slot must be provided together"),
            };

            let compact_result = if let Some(dir) = source_dir {
                let source = LocalChunkSource::new(dir);
                match range {
                    Some((s, e)) => compact::compact_range_from_chunks(
                        &source,
                        epoch,
                        s,
                        e,
                        &output_dir,
                        zstd_level,
                        successor,
                    ),
                    None => compact_epoch_from_chunks(
                        &source,
                        epoch,
                        &output_dir,
                        zstd_level,
                        successor,
                    ),
                }
            } else {
                let settings = R2Settings::from_env(r2_prefix)?;
                let client = R2Client::new(settings)?;
                let source = R2ChunkSource::new(client);
                match range {
                    Some((s, e)) => compact::compact_range_from_chunks(
                        &source,
                        epoch,
                        s,
                        e,
                        &output_dir,
                        zstd_level,
                        successor,
                    ),
                    None => compact_epoch_from_chunks(
                        &source,
                        epoch,
                        &output_dir,
                        zstd_level,
                        successor,
                    ),
                }
            };
            let report = match compact_result {
                Ok(report) => report,
                Err(err) => {
                    let tg = TelegramConfig::from_env();
                    let _ = notify::send_alert_sync(
                        &tg,
                        &format!("🚨 Blockzilla compact-epoch {epoch} FAILED: {err:#}"),
                    );
                    return Err(err);
                }
            };

            eprintln!(
                "compacted epoch {}: chunks={}, blocks={}, skips={}, forks={}, txs={}, entries={}, rewards={}, nonces={}",
                report.epoch,
                report.chunks_processed,
                report.blocks,
                report.skips,
                report.forks,
                report.transactions,
                report.entries,
                report.rewards,
                report.nonce_recent_blockhashes
            );
            Ok(())
        }
    }
}
