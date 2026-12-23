//! Core Blockzilla commands. Application indexes and source migration tools
//! are maintained outside this command tree.

use anyhow::Result;
use blockzilla_compact_v2_reader::archive::ArchiveInstructionSource;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[global_allocator]
static GLOBAL_ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod archive_v2;
mod compare_sdk_rpc;
mod first_seen_finalization;
mod progress;
mod stream;
mod superbank;
mod token_dump;
mod token_sqlite;
use progress::{ProgressTracker, file_nonempty};

pub const BUFFER_SIZE: usize = 256 << 20;
pub const PROGRESS_REPORT_INTERVAL_SECS: u64 = 3;
pub const SLOTS_PER_EPOCH: u64 = 432_000;

#[derive(Parser)]
#[command(
    name = "blockzilla",
    version,
    about = "Read and build compact Solana blocks"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
    // Preserve the accepted global option for existing producer launchers.
    #[arg(long, default_value_t = true, global = true, hide = true)]
    resume: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Stream an archive epoch as ordered JSON block summaries or throughput summary.
    Stream(stream::StreamArgs),
    /// Export recorded token balances from an archive epoch.
    TokenDump(token_dump::TokenDumpArgs),
    /// Export transactions that the selected wallet signed.
    WalletDump(blockzilla::archive_dump::Args),
    /// Export recorded outer and inner calls of one program.
    ProgramDump(blockzilla::archive_dump::Args),
    /// Ingest or benchmark Superbank ClickHouse `RowBinary` tables from an archive epoch.
    #[command(visible_alias = "superbank-dump")]
    SuperbankIngest(superbank::SuperbankArgs),
    /// Show the admitted identity and range of an archive epoch.
    Inspect {
        #[command(flatten)]
        source: stream::ArchiveSourceArgs,
    },
    /// Compare an SDK capture with finalized JSON-RPC blocks.
    CompareSdkRpc(compare_sdk_rpc::CompareSdkRpcArgs),
    /// Build a compact projection from a complete native Agave callback batch.
    BuildDirectAgaveCompact {
        normalized_dir: PathBuf,
        output_dir: PathBuf,
        #[arg(long, default_value_t = 1)]
        level: i32,
    },
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(tracing::Level::INFO)
        .init();
    match Cli::parse().command {
        Commands::CompareSdkRpc(args) => compare_sdk_rpc::run(args),
        Commands::Stream(args) => stream::run(args),
        Commands::TokenDump(args) => token_dump::run(args),
        Commands::WalletDump(args) => {
            blockzilla::archive_dump::execute(blockzilla::archive_dump::Kind::Wallet, args)
        }
        Commands::ProgramDump(args) => {
            blockzilla::archive_dump::execute(blockzilla::archive_dump::Kind::Program, args)
        }
        Commands::SuperbankIngest(args) => superbank::run(args),
        Commands::Inspect { source } => {
            let archive = stream::open(&source)?;
            println!("{}", serde_json::to_string_pretty(archive.identity())?);
            archive.verify_local_unchanged()?;
            Ok(())
        }
        Commands::BuildDirectAgaveCompact {
            normalized_dir,
            output_dir,
            level,
        } => archive_v2::direct_agave::build(&normalized_dir, &output_dir, level),
    }
}
