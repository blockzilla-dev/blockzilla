mod check;
mod convert;
mod ledger;
mod markers;
mod notify;
mod publication;
mod publish;
mod seal_chunks;
mod slot_compact;
mod source;

use std::{fs, path::PathBuf};

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};

use crate::convert::build_archive;
use crate::ledger::{
    ensure_epoch_is_stored, ensure_no_published_archive_file, epoch_output_dir, epoch_slot_range,
    open_read_only, scan_range,
};

#[derive(Parser)]
#[command(name = "hivezilla-ledger-archive")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Read one rooted block and write a framed Compact V2 bundle to stdout.
    /// No archive files are created. The read and encode deadline is 10 seconds.
    ReadSlotCompact {
        #[arg(long)]
        ledger: PathBuf,
        #[arg(long)]
        slot: u64,
    },
    /// Check one inclusive slot range in a snapshot or stopped ledger.
    CheckLedgerRange {
        ledger: PathBuf,
        #[arg(long)]
        start_slot: u64,
        #[arg(long)]
        end_slot: u64,
    },
    /// Write one epoch under OUTPUT/epoch-N.
    ///
    /// The epoch uses 432000 slots. The directory is created only when the
    /// ledger still stores the first slot and a root has reached the last slot.
    /// An existing final archive file in that directory stops the command.
    /// Each rooted block is one independent zstd frame. The index is written
    /// after the frames. `--level` is the zstd effort, default 1.
    /// `--read-threads` is the number of parallel shred reads, from 1 to 32.
    /// A failure removes the temporary files and does not publish the index.
    BuildEpochArchive {
        ledger: PathBuf,
        /// Parent directory. The archive is written to epoch-N inside it.
        output: PathBuf,
        #[arg(long)]
        epoch: u64,
        /// zstd compression level for each independent block frame.
        #[arg(long, default_value_t = convert::ZSTD_LEVEL)]
        level: i32,
        /// Parallel shred reads. 1 reads one slot at a time.
        #[arg(long, default_value_t = 1)]
        read_threads: u8,
        /// Write a coverage receipt for GetBlock after checking both epoch boundaries.
        #[arg(long)]
        getblock_handoff: bool,
    },
    /// Send one archived epoch to Cloudflare R2.
    ///
    /// The files in `EPOCH_ARCHIVE_FILES` go to s3://R2_BUCKET/R2_PREFIX/epoch-N/.
    /// R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, R2_BUCKET, R2_PREFIX, and
    /// R2_ENDPOINT or R2_S3_ENDPOINT come from the environment. A missing
    /// archive file stops the command before the first upload. An object of
    /// the same size stays in place. A different size stops the command.
    /// One Telegram line is sent after every object is confirmed when
    /// TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are set. A Telegram failure
    /// still exits 0.
    #[command(name = "public-epoch-to-cf")]
    PublicEpochToCf {
        /// Parent directory. The archive is read from epoch-N inside it.
        output: PathBuf,
        #[arg(long)]
        epoch: u64,
        /// Require checked epoch coverage and a GetBlock readiness receipt.
        #[arg(long)]
        require_getblock_handoff: bool,
    },
    /// Seal one inclusive slot range from a read-only Blockstore into immutable
    /// finalized-ledger chunks under OUTPUT/epoch-N/chunk-<start>-<end>/.
    SealChunks {
        #[arg(long)]
        ledger: PathBuf,
        #[arg(long)]
        output_dir: PathBuf,
        #[arg(long)]
        start_slot: u64,
        #[arg(long)]
        end_slot: u64,
        #[arg(long, default_value_t = blockzilla_finalized_chunks::DEFAULT_CHUNK_SLOTS)]
        chunk_slots: u64,
        #[arg(long, default_value_t = convert::ZSTD_LEVEL)]
        zstd_level: i32,
        /// Optional BZCB0001 overlay file restoring authentic mainnet consensus_block_id per slot.
        #[arg(long)]
        consensus_block_ids: Option<PathBuf>,
    },
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err:#}");
        std::process::exit(slot_compact::exit_code(&err).unwrap_or(1));
    }
}

fn run() -> Result<()> {
    match Cli::parse().command {
        Command::ReadSlotCompact { ledger, slot } => {
            let response = slot_compact::read_with_deadline(ledger, slot)?;
            response.write_to(&mut std::io::stdout().lock())
        }
        Command::CheckLedgerRange {
            ledger,
            start_slot,
            end_slot,
        } => {
            let blockstore = open_read_only(&ledger)?;
            let inspected = scan_range(&blockstore, start_slot, end_slot, 1, |_| Ok(()))?;
            print_report(&inspected);
            Ok(())
        }
        Command::BuildEpochArchive {
            ledger,
            output,
            epoch,
            level,
            read_threads,
            getblock_handoff,
        } => {
            let (start_slot, end_slot) = epoch_slot_range(epoch)?;
            let blockstore = open_read_only(&ledger)?;
            ensure_epoch_is_stored(
                epoch,
                start_slot,
                end_slot,
                blockstore.lowest_slot(),
                blockstore.max_root(),
            )?;
            drop(blockstore);
            let output = epoch_output_dir(&output, epoch);
            ensure_no_published_archive_file(&output)?;
            let inspected = if getblock_handoff {
                ensure!(
                    !output.exists(),
                    "GetBlock handoff output must be a new epoch directory"
                );
                let parent = output.parent().context("archive output has no parent")?;
                fs::create_dir_all(parent)?;
                let dir = tempfile::Builder::new()
                    .prefix(".getblock-epoch-")
                    .tempdir_in(parent)?;
                let inspected = build_archive(
                    &ledger,
                    dir.path(),
                    start_slot,
                    end_slot,
                    level,
                    read_threads,
                    Some(epoch),
                )?;
                fs::rename(dir.path(), &output).context("install sealed epoch archive")?;
                fs::File::open(parent)?.sync_all()?;
                inspected
            } else {
                build_archive(
                    &ledger,
                    &output,
                    start_slot,
                    end_slot,
                    level,
                    read_threads,
                    None,
                )?
            };
            print_report(&inspected);
            println!("Output: {}", output.display());
            Ok(())
        }
        Command::PublicEpochToCf {
            output,
            epoch,
            require_getblock_handoff,
        } => {
            let settings = publish::resolve_settings(&|name| std::env::var(name).ok())?;
            let output = ledger::epoch_output_dir(&output, epoch);
            let files = publish::require_epoch_files(&output)?;
            let coverage = publication::LocalCoverage::read(&output, epoch)?;
            if require_getblock_handoff && coverage.is_none() {
                anyhow::bail!("archive has no GetBlock coverage receipt");
            }
            publish::upload_epoch(&settings, epoch, &files, coverage.as_ref())?;
            notify::notify_sent_to_cf(epoch, &output)?;
            let folder = publish::epoch_folder(&settings.prefix, epoch);
            println!("Output: s3://{}/{folder}", settings.bucket);
            Ok(())
        }
        Command::SealChunks {
            ledger,
            output_dir,
            start_slot,
            end_slot,
            chunk_slots,
            zstd_level,
            consensus_block_ids,
        } => {
            let consensus_ids = consensus_block_ids
                .as_deref()
                .map(seal_chunks::load_consensus_block_ids)
                .transpose()?;
            let sealed = seal_chunks::seal_chunks_from_ledger(
                &ledger,
                &output_dir,
                start_slot,
                end_slot,
                chunk_slots,
                zstd_level,
                consensus_ids.as_ref(),
            )?;
            println!(
                "Sealed/verified {} chunk(s) for {start_slot}..={end_slot} in {}",
                sealed.len(),
                output_dir.display()
            );
            Ok(())
        }
    }
}

fn print_report(inspected: &check::Inspected) {
    let first = inspected.block_slots.first().copied().unwrap_or(0);
    let last = inspected.block_slots.last().copied().unwrap_or(0);
    println!("Blocks: {}", inspected.block_slots.len());
    println!("Proven skips: {}", inspected.skips.len());
    println!("Abandoned forks: {}", inspected.forks.len());
    println!("First block: {first}");
    println!("Last block: {last}");
    println!(
        "Boundary hash: {}",
        bs58::encode(inspected.boundary_hash).into_string()
    );
}
#[test]
fn read_slot_compact_accepts_only_explicit_ledger_and_slot() {
    let cli = Cli::try_parse_from([
        "hivezilla-ledger-archive",
        "read-slot-compact",
        "--ledger",
        "/read-only/ledger",
        "--slot",
        "472608000",
    ])
    .unwrap();
    assert!(matches!(
        cli.command,
        Command::ReadSlotCompact {
            slot: 472608000,
            ..
        }
    ));
    assert!(
        Cli::try_parse_from([
            "hivezilla-ledger-archive",
            "read-slot-compact",
            "--slot",
            "1"
        ])
        .is_err()
    );
}

#[test]
fn public_epoch_to_cf_accepts_the_epoch_directory() {
    let cli = Cli::try_parse_from([
        "hivezilla-ledger-archive",
        "public-epoch-to-cf",
        "/home/sol/ledger-archive-out",
        "--epoch",
        "1084",
    ])
    .unwrap();
    match cli.command {
        Command::PublicEpochToCf {
            epoch,
            output,
            require_getblock_handoff,
        } => {
            assert_eq!(epoch, 1084);
            assert!(!require_getblock_handoff);
            assert_eq!(output, PathBuf::from("/home/sol/ledger-archive-out"));
        }
        _ => panic!("wrong command"),
    }
}

#[test]
fn seal_chunks_accepts_expected_arguments() {
    let cli = Cli::try_parse_from([
        "hivezilla-ledger-archive",
        "seal-chunks",
        "--ledger",
        "/tmp/replay-ledger",
        "--output-dir",
        "/tmp/chunks",
        "--start-slot",
        "477042688",
        "--end-slot",
        "477359999",
    ])
    .unwrap();
    match cli.command {
        Command::SealChunks {
            ledger,
            output_dir,
            start_slot,
            end_slot,
            chunk_slots,
            zstd_level,
            consensus_block_ids,
        } => {
            assert_eq!(ledger, PathBuf::from("/tmp/replay-ledger"));
            assert_eq!(output_dir, PathBuf::from("/tmp/chunks"));
            assert_eq!(start_slot, 477_042_688);
            assert_eq!(end_slot, 477_359_999);
            assert_eq!(chunk_slots, 4096);
            assert_eq!(zstd_level, convert::ZSTD_LEVEL);
            assert_eq!(consensus_block_ids, None);
        }
        _ => panic!("wrong command"),
    }
}
