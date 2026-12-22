use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use std::{
    io::Read,
    path::{Path, PathBuf},
};
#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Run the local rolling producer. Bounds apply to retained custody, not lifetime counters.
    BuildContinuous {
        session: PathBuf,
        output: PathBuf,
        #[arg(long)]
        blockzilla: PathBuf,
        #[arg(long)]
        retained_banks: u64,
        #[arg(long)]
        max_retained_banks: u64,
        #[arg(long)]
        retained_events: u64,
        #[arg(long)]
        max_output_bytes: u64,
        #[arg(long)]
        min_retention_ms: u64,
        #[arg(long)]
        release_checkpoint: PathBuf,
        #[arg(long)]
        required_consumer: String,
    },
    /// Export one captured native Footer as a separate immutable consensus fact.
    ExportConsensus {
        binding: PathBuf,
        event: PathBuf,
        execution_payload: PathBuf,
        output: PathBuf,
    },
    /// Export captured footers from one bank's retained source-events JSON or Zstd JSON.
    ExportConsensusSourceEvents {
        binding: PathBuf,
        source_events: PathBuf,
        execution_payload: PathBuf,
        output: PathBuf,
    },
    /// Validate an export receipt and all referenced immutable consensus facts.
    InspectConsensusExport { directory: PathBuf },
    /// Read a consensus fact with an independently supplied source/bank/payload binding.
    InspectConsensusFact { fact: PathBuf, binding: PathBuf },
    /// Build v2 controls and frames from already committed compact banks and native observations.
    BuildConfirmed {
        processed: PathBuf,
        output: PathBuf,
        #[arg(long)]
        follow: bool,
        /// Retire the local replay window from the durable feed tip, without a consumer ACK.
        #[arg(long)]
        local_beam_retention: bool,
    },
    /// Compact complete processed banks once; journal controls and archive selections separately.
    BuildProcessed {
        session: PathBuf,
        output: PathBuf,
        #[arg(long)]
        blockzilla: PathBuf,
        /// Explicit source prefix boundary. Needed when attaching after source retirement.
        #[arg(long)]
        start_sequence: Option<u64>,
        #[arg(long)]
        follow: bool,
        /// Finite live producer only: no archive custody, restore, or source retirement.
        #[arg(long, requires_all = ["live_max_banks", "live_max_events", "live_max_output_bytes", "live_max_seconds"])]
        live_only: bool,
        #[arg(long, requires = "live_only")]
        live_max_banks: Option<u64>,
        #[arg(long, requires = "live_only")]
        live_max_events: Option<u64>,
        #[arg(long, requires = "live_only")]
        live_max_output_bytes: Option<u64>,
        #[arg(long, requires = "live_only")]
        live_max_seconds: Option<u64>,
    },
    /// Build compact blocks from durable local Agave events. No gRPC connection is used.
    Build {
        session: PathBuf,
        output: PathBuf,
        #[arg(long)]
        blockzilla: PathBuf,
        #[arg(long, default_value_t = 32)]
        batch_blocks: usize,
        #[arg(long)]
        follow: bool,
    },
    /// Check capture state without relying on service process state.
    Status { session: PathBuf },
}
fn main() -> Result<()> {
    match Args::parse().command {
        Command::BuildContinuous {
            session,
            output,
            blockzilla,
            retained_banks,
            max_retained_banks,
            retained_events,
            max_output_bytes,
            min_retention_ms,
            release_checkpoint,
            required_consumer,
        } => hivezilla_direct_agave::processed::run_continuous(
            &session,
            &output,
            &blockzilla,
            hivezilla_direct_agave::processed::ContinuousLiveOptions {
                retained_banks,
                max_retained_banks,
                retained_events,
                max_output_bytes,
                min_retention_ms,
                release_checkpoint,
                required_consumer,
            },
        ),
        Command::ExportConsensus {
            binding,
            event,
            execution_payload,
            output,
        } => {
            let binding = serde_json::from_slice(&read_bounded(&binding, 4096)?)?;
            let receipt = hivezilla_direct_agave::consensus::export_event(
                &binding,
                &event,
                &execution_payload,
                &output,
            )?;
            println!("{}", serde_json::to_string(&receipt)?);
            Ok(())
        }
        Command::ExportConsensusSourceEvents {
            binding,
            source_events,
            execution_payload,
            output,
        } => {
            let binding = serde_json::from_slice(&read_bounded(&binding, 4096)?)?;
            let receipt = hivezilla_direct_agave::consensus::export_source_events(
                &binding,
                &source_events,
                &execution_payload,
                &output,
            )?;
            println!("{}", serde_json::to_string(&receipt)?);
            Ok(())
        }
        Command::InspectConsensusExport { directory } => {
            let report = hivezilla_direct_agave::consensus::inspect_export(&directory)?;
            println!("{}", serde_json::to_string(&report)?);
            Ok(())
        }
        Command::InspectConsensusFact { fact, binding } => {
            use blockzilla_bank_stream_v2::consensus as c;
            let binding =
                serde_json::from_slice(&read_bounded(&binding, c::MAX_BINDING_BYTES as u64)?)?;
            let bytes = read_bounded(&fact, c::MAX_FACT_BYTES as u64)?;
            let value = c::decode_bound(&bytes, &binding)?;
            println!(
                "{}",
                serde_json::json!({
                    "profile": c::PROFILE, "binding": value.binding,
                    "verification": c::VERIFICATION, "carrier_consensus_block_id": null,
                    "footer": value.footer()?,
                })
            );
            Ok(())
        }
        Command::BuildConfirmed {
            processed,
            output,
            follow,
            local_beam_retention,
        } => {
            if local_beam_retention {
                hivezilla_direct_agave::confirmed::run_local_beam(&processed, &output, follow)
            } else {
                hivezilla_direct_agave::confirmed::run(&processed, &output, follow)
            }
        }
        Command::BuildProcessed {
            session,
            output,
            blockzilla,
            start_sequence,
            follow,
            live_only,
            live_max_banks,
            live_max_events,
            live_max_output_bytes,
            live_max_seconds,
        } => {
            if live_only {
                let limits = hivezilla_direct_agave::processed::LiveCanaryLimits {
                    max_banks: live_max_banks
                        .context("--live-max-banks is required with --live-only")?,
                    max_events: live_max_events
                        .context("--live-max-events is required with --live-only")?,
                    max_output_bytes: live_max_output_bytes
                        .context("--live-max-output-bytes is required with --live-only")?,
                    max_seconds: live_max_seconds
                        .context("--live-max-seconds is required with --live-only")?,
                };
                hivezilla_direct_agave::processed::run_live(
                    &session,
                    &output,
                    &blockzilla,
                    start_sequence,
                    follow,
                    limits,
                )
            } else {
                hivezilla_direct_agave::processed::run(
                    &session,
                    &output,
                    &blockzilla,
                    start_sequence,
                    follow,
                )
            }
        }
        Command::Build {
            session,
            output,
            blockzilla,
            batch_blocks,
            follow,
        } => hivezilla_direct_agave::worker::run(
            &session,
            &output,
            &blockzilla,
            batch_blocks,
            follow,
        ),
        Command::Status { session } => {
            let failure: serde_json::Value =
                serde_json::from_slice(&std::fs::read(session.join("FAILURE.json"))?)?;
            anyhow::ensure!(failure.get("state").is_none(), "capture failed: {failure}");
            let db = hivezilla_direct_agave::journal::open_reader(&session.join("events.sqlite"))?;
            let (state, seq): (String, u64) =
                db.query_row("SELECT state,durable_sequence FROM status", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
            anyhow::ensure!(
                state != "CAPTURING" || hivezilla_direct_agave::journal::capture_is_live(&session)?,
                "capture ended without a clean close; possible source gap"
            );
            println!(
                "{}",
                serde_json::json!({"state":state,"durable_sequence":seq,"clean_close":session.join("CLOSED.json").exists(),"canonical":false})
            );
            anyhow::ensure!(state != "FAILED", "capture failed");
            Ok(())
        }
    }
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "input_file_too_large");
    Ok(bytes)
}
