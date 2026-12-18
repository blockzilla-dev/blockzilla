mod check;
mod convert;
mod ledger;
mod markers;
mod next;
mod publication;
mod publish;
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
    /// Publish the epoch after the newest complete epoch on R2.
    ///
    /// `--check` does not build or upload. Exit 0 means that epoch is stored.
    /// Exit 1 means its last slot is not rooted yet. Exit 255 means R2 or the
    /// ledger cannot be used, or the ledger no longer stores the epoch.
    /// `LEDGER_ARCHIVE_FIRST_EPOCH` is used only when the prefix has no
    /// complete epoch. `--level` defaults to 3 and `--read-threads` to 32.
    ArchiveNext {
        ledger: PathBuf,
        /// Parent directory. The archive is written to epoch-N inside it.
        output: PathBuf,
        #[arg(long)]
        check: bool,
        /// zstd compression level for each independent block frame.
        #[arg(long, default_value_t = 3)]
        level: i32,
        /// Parallel shred reads. 1 reads one slot at a time.
        #[arg(long, default_value_t = 32)]
        read_threads: u8,
    },
}

fn main() {
    if let Err(err) = run() {
        let code = err
            .chain()
            .find_map(|cause| cause.downcast_ref::<next::NextStop>().map(|stop| stop.code))
            .or_else(|| slot_compact::exit_code(&err))
            .unwrap_or(1);
        eprintln!("error: {err:#}");
        std::process::exit(code);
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
            let folder = publish::epoch_folder(&settings.prefix, epoch);
            println!("Output: s3://{}/{folder}", settings.bucket);
            Ok(())
        }
        Command::ArchiveNext {
            ledger,
            output,
            check,
            level,
            read_threads,
        } => next::archive_next(&ledger, &output, check, level, read_threads),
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
