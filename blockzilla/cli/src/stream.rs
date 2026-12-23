//! User-facing epoch streaming and shared archive source arguments.
//!
//! Supports both cached `CompactV2Archive` scans (local or remote) and direct
//! zero-disk-cache ordered HTTPS streaming via [`run_epoch_firehose`].

use std::{
    io::{self, BufWriter, IsTerminal, Write},
    num::NonZeroU32,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use blockzilla_compact_v2_reader::{
    HttpObjectPathLayout, NetworkInputConfig, S3Credentials, S3SigV4Signer, SourceError,
    archive::{
        ArchiveInstructionSource, BlockSink, BlockView, CompactV2Archive, CompactV2LocalDescriptor,
        CompactV2ParallelScanConfig, QueryError, QueryResult, ScanRequest,
    },
    firehose::{
        DEFAULT_FOUNDATION_ARCHIVE_BASE, FirehoseConfig, FirehoseDecodeLevel, run_epoch_firehose,
    },
};
use clap::{Args, ValueEnum};

const STDOUT_BUFFER_BYTES: usize = 256 * 1024;
const SMALL_STREAM_FLUSH_LIMIT: u64 = 64;

/// Output mode for `blockzilla stream`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum StreamOutput {
    /// Emit one ordered JSON block summary per line on stdout.
    Jsonl,
    /// Verify and decode blocks with live progress bars and print a throughput summary box.
    Summary,
}

/// Per-block decode depth when streaming directly over HTTPS (`--no-cache` or `--output summary`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum StreamDecodeLevel {
    /// Decompress zstd, parse wincode, and decode every transaction message,
    /// typed metadata, top-level instruction, and inner CPI instruction.
    Full,
    /// On 4-frame Canonical V3, decode Ledger + State (Frames 0+1+2), skipping Frame 3 CPI+Logs.
    State,
    /// On 4-frame Canonical V3, decode Ledger only (Frames 0+1), skipping Frames 2+3.
    Ledger,
    /// Decompress zstd (Frames 0+1 on V3), parse wincode, and iterate every transaction row.
    Block,
}

/// Shared archive location options used by `stream`, `token-dump`, and `inspect`.
#[derive(Args, Debug)]
pub(crate) struct ArchiveSourceArgs {
    /// Epoch to read. Defaults to the public Foundation Compact V2 archive.
    #[arg(long)]
    pub epoch: u64,
    /// Compatible HTTPS archive origin (`<origin>/compact-v2/<epoch>/<object>`).
    #[arg(long, env = "BLOCKZILLA_ORIGIN", conflicts_with = "archive_dir")]
    pub origin: Option<String>,
    /// Full HTTPS epoch directory URL, such as `https://archive.example.com/epoch-800`.
    #[arg(
        long,
        env = "BLOCKZILLA_ARCHIVE_URL",
        conflicts_with_all = ["origin", "archive_dir"]
    )]
    pub archive_url: Option<String>,
    /// Base URL holding `epoch-<N>` directories. Defaults to the public Foundation R2 archive.
    #[arg(
        long,
        env = "BLOCKZILLA_ARCHIVE_BASE",
        default_value = DEFAULT_FOUNDATION_ARCHIVE_BASE,
        conflicts_with_all = ["origin", "archive_url", "archive_dir"]
    )]
    pub archive_base: String,
    /// Sign requests to --archive-url for a private S3-compatible bucket in this
    /// region (`auto` for Cloudflare R2). Credentials come from
    /// AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and the optional
    /// AWS_SESSION_TOKEN.
    #[arg(long, requires = "archive_url")]
    pub s3_region: Option<String>,
    /// Cache directory for cached reads. Relative paths are resolved from the current directory.
    #[arg(long, default_value = ".blockzilla-cache")]
    pub cache_root: PathBuf,
    /// Read this local epoch directory instead of the HTTPS source.
    #[arg(long, requires = "source_id")]
    pub archive_dir: Option<PathBuf>,
    /// Stable ID for a local archive build. Change it when you replace that build.
    #[arg(long, requires = "archive_dir")]
    pub source_id: Option<String>,
}

/// Shared scan concurrency and range options used by `stream` and `token-dump`.
#[derive(Args, Debug)]
pub(crate) struct ScanArgs {
    /// Concurrent block reads for --archive-dir. Use several on a NAS or disk
    /// array; 1 reads one range at a time.
    #[arg(long, default_value_t = 1, requires = "archive_dir", value_parser = clap::value_parser!(u16).range(1..=64))]
    pub read_concurrency: u16,
    /// Decode worker threads (1 through 128). Defaults from host CPUs.
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..=128))]
    pub threads: Option<u16>,
    /// Concurrent HTTP stream/prefetch workers (1 through 512). Defaults from host CPUs.
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..=512))]
    pub net_workers: Option<u16>,
    /// First block row to read. Use the next row after a saved checkpoint to
    /// resume a stream.
    #[arg(long, default_value_t = 0)]
    pub first_block: u32,
    /// Read at most this many block rows. Omit to stream all admitted rows.
    #[arg(long)]
    pub max_blocks: Option<NonZeroU32>,
}

#[derive(Args, Debug)]
pub(crate) struct StreamArgs {
    #[command(flatten)]
    pub source: ArchiveSourceArgs,
    #[command(flatten)]
    pub scan: ScanArgs,
    /// Output format: `jsonl` block lines on stdout, or `summary` throughput & verification report.
    #[arg(long, value_enum, default_value_t = StreamOutput::Jsonl)]
    pub output: StreamOutput,
    /// Decode depth for direct HTTPS streaming (defaults to `full` for `summary`, `block` for `jsonl`).
    #[arg(long, value_enum)]
    pub decode: Option<StreamDecodeLevel>,
    /// Stream directly from HTTPS without writing a local disk cache (default for `--output summary` over HTTPS).
    #[arg(long, conflicts_with = "archive_dir")]
    pub no_cache: bool,
    /// Target compressed HTTP range segment size in MiB (direct HTTPS streaming).
    #[arg(long, default_value_t = 280, value_parser = clap::value_parser!(u16).range(32..=1024))]
    pub segment_mb: u16,
    /// Incremental frame-aligned sub-batch size in MiB (direct HTTPS streaming).
    #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u16).range(1..=64))]
    pub sub_batch_mb: u16,
    /// Disable ANSI live progress bars and print periodic plain log lines.
    #[arg(long)]
    pub plain: bool,
}

impl ArchiveSourceArgs {
    pub(crate) fn resolved_epoch_url(&self) -> String {
        if let Some(url) = &self.archive_url {
            url.clone()
        } else {
            format!(
                "{}/epoch-{}",
                self.archive_base.trim_end_matches('/'),
                self.epoch
            )
        }
    }
}

impl ScanArgs {
    pub(crate) fn resolved_threads(&self) -> usize {
        self.threads.map(usize::from).unwrap_or_else(|| {
            thread::available_parallelism()
                .map(usize::from)
                .unwrap_or(4)
                .clamp(4, 96)
        })
    }

    pub(crate) fn resolved_cached_net_workers(&self) -> usize {
        self.net_workers
            .map(|w| usize::from(w).min(256))
            .unwrap_or_else(|| (self.resolved_threads() * 2).clamp(16, 128))
    }
}

/// Parallel scan settings for the selected source. With `--read-concurrency`
/// above 1, a local archive keeps that many block reads in flight.
pub(crate) fn parallel_scan_config(
    source: &ArchiveSourceArgs,
    scan: &ScanArgs,
) -> CompactV2ParallelScanConfig {
    let decode_workers = scan.resolved_threads();
    if source.archive_dir.is_some() {
        let mut config = CompactV2ParallelScanConfig::new(decode_workers);
        if scan.read_concurrency > 1
            && let Some(input) = config.network_input.as_mut()
        {
            input.workers = usize::from(scan.read_concurrency);
        }
        return config;
    }
    let net_workers = scan.resolved_cached_net_workers();
    let max_buffer_bytes =
        (net_workers * 32 * 1024 * 1024).clamp(256 * 1024 * 1024, 4 * 1024 * 1024 * 1024);
    CompactV2ParallelScanConfig::new(decode_workers).with_network_input(Some(NetworkInputConfig {
        workers: net_workers,
        range_bytes: 16 * 1024 * 1024,
        max_buffer_bytes,
    }))
}

fn write_block_summary_line<W: Write>(
    output: &mut W,
    epoch: u64,
    block_ordinal: u32,
    slot: u64,
    transactions: u64,
) -> std::io::Result<()> {
    writeln!(
        output,
        "{{\"epoch\":{epoch},\"block_ordinal\":{block_ordinal},\"slot\":{slot},\"transactions\":{transactions}}}"
    )
}

pub(crate) fn fmt_u64(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

pub(crate) fn fmt_tps(tps: f64) -> String {
    if tps >= 1_000_000.0 {
        format!("{:.2}M tx/s", tps / 1_000_000.0)
    } else if tps >= 1_000.0 {
        format!("{:.1}K tx/s", tps / 1_000.0)
    } else {
        format!("{:.0} tx/s", tps)
    }
}

pub(crate) fn progress_bar(frac: f64, width: usize) -> String {
    let filled = ((frac.clamp(0.0, 1.0) * width as f64).round() as usize).min(width);
    let mut bar = String::with_capacity(width * 3);
    for _ in 0..filled {
        bar.push('█');
    }
    for _ in filled..width {
        bar.push('░');
    }
    bar
}

struct JsonSink<W> {
    output: W,
    started: Instant,
    last_report: Instant,
    expected_blocks: u64,
    flush_every_block: bool,
    emit_jsonl: bool,
    blocks: u64,
    transactions: u64,
}

impl<W: Write> BlockSink for JsonSink<W> {
    fn visit_block(&mut self, block: BlockView<'_>) -> QueryResult<()> {
        let transactions = block
            .counts
            .map_or(block.transactions.len() as u64, |counts| {
                counts.transactions
            });
        if self.emit_jsonl {
            write_block_summary_line(
                &mut self.output,
                block.header.epoch,
                block.header.block_ordinal,
                block.header.slot,
                transactions,
            )
            .map_err(QueryError::sink)?;
            if self.flush_every_block {
                self.output.flush().map_err(QueryError::sink)?;
            }
        }
        self.blocks += 1;
        self.transactions += transactions;
        if self.last_report.elapsed().as_secs() >= 3 {
            if self.emit_jsonl {
                self.output.flush().map_err(QueryError::sink)?;
            }
            eprintln!(
                "Read {}/{} blocks, {} transactions in {:.1}s",
                self.blocks,
                self.expected_blocks,
                self.transactions,
                self.started.elapsed().as_secs_f64(),
            );
            self.last_report = Instant::now();
        }
        Ok(())
    }
}

pub(crate) fn open(args: &ArchiveSourceArgs) -> Result<CompactV2Archive> {
    open_with_read_concurrency(args, 1)
}

pub(crate) fn open_with_read_concurrency(
    args: &ArchiveSourceArgs,
    read_concurrency: usize,
) -> Result<CompactV2Archive> {
    eprintln!("Opening epoch {}...", args.epoch);
    let archive = if let Some(root) = &args.archive_dir {
        let root = std::fs::canonicalize(root)
            .with_context(|| format!("Cannot open archive directory {}", root.display()))?;
        let source_id = args
            .source_id
            .as_deref()
            .context("Local reads require --source-id")?;
        let descriptor = CompactV2LocalDescriptor::mainnet(args.epoch, source_id)?;
        CompactV2Archive::open_local_with_read_concurrency(root, descriptor, read_concurrency)?
    } else {
        let cache_root = if args.cache_root.is_absolute() {
            args.cache_root.clone()
        } else {
            std::env::current_dir()?.join(&args.cache_root)
        };
        if let Some(origin) = &args.origin {
            eprintln!("Source: {origin}\nPreparing archive index and key registry...");
            CompactV2Archive::open(origin, args.epoch, cache_root)
                .with_context(|| format!("Cannot open epoch {} at {origin}", args.epoch))?
        } else {
            let epoch_url = args.resolved_epoch_url();
            eprintln!("Source: {epoch_url}\nPreparing archive index and key registry...");
            match &args.s3_region {
                Some(region) => {
                    let signer = S3SigV4Signer::new(S3Credentials::from_env()?, region.as_str())?;
                    CompactV2Archive::open_signed_epoch_url(
                        &epoch_url,
                        args.epoch,
                        cache_root,
                        Arc::new(signer),
                    )
                }
                None => CompactV2Archive::open_epoch_url(&epoch_url, args.epoch, cache_root),
            }
            .with_context(|| format!("Cannot open epoch {} at {epoch_url}", args.epoch))?
        }
    };
    Ok(archive)
}

pub(crate) fn request(archive: &CompactV2Archive, scan: &ScanArgs) -> Result<ScanRequest> {
    Ok(match (scan.first_block, scan.max_blocks) {
        (0, None) => ScanRequest::all(),
        (first_block, limit) => ScanRequest::bounded(
            archive.bounded_range(first_block, limit.unwrap_or(NonZeroU32::MAX))?,
        ),
    })
}

fn build_firehose_config(args: &StreamArgs, is_tty: bool) -> Result<FirehoseConfig> {
    let mut config = FirehoseConfig::foundation_epoch(args.source.epoch);
    if let Some(origin) = &args.source.origin {
        config.epoch_url = format!("{}/compact-v2", origin.trim_end_matches('/'));
        config.object_path_layout = HttpObjectPathLayout::FlatEpoch;
    } else {
        config.epoch_url = args.source.resolved_epoch_url();
        config.object_path_layout = HttpObjectPathLayout::FlatObjects;
    }
    if let Some(region) = &args.source.s3_region {
        let signer = S3SigV4Signer::new(S3Credentials::from_env()?, region.as_str())?;
        config.signer = Some(Arc::new(signer));
    }
    if let Some(nw) = args.scan.net_workers {
        config.net_workers = usize::from(nw);
    }
    if let Some(dw) = args.scan.threads {
        config.decode_workers = usize::from(dw);
    }
    config.segment_bytes = usize::from(args.segment_mb) * 1024 * 1024;
    config.sub_batch_bytes = usize::from(args.sub_batch_mb) * 1024 * 1024;
    let default_decode = match args.output {
        StreamOutput::Summary => StreamDecodeLevel::Full,
        StreamOutput::Jsonl => StreamDecodeLevel::Block,
    };
    config.decode_level = match args.decode.unwrap_or(default_decode) {
        StreamDecodeLevel::Full => FirehoseDecodeLevel::Full,
        StreamDecodeLevel::State => FirehoseDecodeLevel::State,
        StreamDecodeLevel::Ledger => FirehoseDecodeLevel::Ledger,
        StreamDecodeLevel::Block => FirehoseDecodeLevel::Block,
    };
    config.first_block = args.scan.first_block;
    config.max_blocks = args.scan.max_blocks.map(NonZeroU32::get);
    config.progress_interval = match args.output {
        StreamOutput::Summary if is_tty => Duration::from_millis(100),
        StreamOutput::Summary => Duration::from_secs(2),
        StreamOutput::Jsonl => Duration::from_secs(3),
    };
    Ok(config)
}

fn run_direct_https_stream(args: &StreamArgs) -> Result<()> {
    let is_summary = args.output == StreamOutput::Summary;
    let is_tty = is_summary && !args.plain && io::stdout().is_terminal();
    let config = build_firehose_config(args, is_tty)?;

    if is_summary {
        let level_label = match config.decode_level {
            FirehoseDecodeLevel::Full => "full (zstd + wincode + every tx msg/meta/ix/cpi)",
            FirehoseDecodeLevel::State => {
                "state (V3 Frames 0+1+2: ledger + balances, skip CPI+logs)"
            }
            FirehoseDecodeLevel::Ledger => {
                "ledger (V3 Frames 0+1: tx messages only, skip state+trace)"
            }
            FirehoseDecodeLevel::Block => "block (zstd + wincode + every tx row)",
        };
        if is_tty {
            println!("\x1b[1;36m⚡ BLOCKZILLA STREAM\x1b[0m — Cold-Start Ordered Epoch Stream");
        } else {
            println!("BLOCKZILLA STREAM — Cold-Start Ordered Epoch Stream");
        }
        println!("  Source : {}", config.epoch_url);
        println!(
            "  Config : epoch={} · nw={} ({} MiB segs / {} MiB chunks) · dw={} · decode={}",
            config.epoch,
            config.net_workers,
            args.segment_mb,
            args.sub_batch_mb,
            config.decode_workers,
            level_label
        );
    } else {
        eprintln!(
            "Streaming epoch {} directly from {} (no disk cache).",
            args.source.epoch, config.epoch_url
        );
    }

    let flush_every_block = args
        .scan
        .max_blocks
        .is_some_and(|limit| u64::from(limit.get()) <= SMALL_STREAM_FLUSH_LIMIT);
    let stdout = io::stdout();
    let mut json_out =
        (!is_summary).then(|| BufWriter::with_capacity(STDOUT_BUFFER_BYTES, stdout.lock()));
    let printed_lines = AtomicUsize::new(0);

    let report = run_epoch_firehose(
        &config,
        |idx| {
            if is_summary {
                if idx.is_definitive_v3 {
                    let shard_note = if idx.shard_count > 0 {
                        format!("Definitive V3, {} shards", idx.shard_count)
                    } else {
                        "Definitive V3".to_string()
                    };
                    println!(
                        "  Index  : {} blocks · {} sigs · {:.2} GiB ({}) · downloaded & verified in {:.0} ms (included in total)",
                        fmt_u64(idx.blocks),
                        fmt_u64(idx.signatures),
                        idx.compressed_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                        shard_note,
                        idx.elapsed.as_secs_f64() * 1_000.0,
                    );
                } else {
                    println!(
                        "  Index  : {} blocks · {} txs · {:.2} GiB zstd · downloaded & verified in {:.0} ms (included in total)",
                        fmt_u64(idx.blocks),
                        fmt_u64(idx.transactions),
                        idx.compressed_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                        idx.elapsed.as_secs_f64() * 1_000.0,
                    );
                }
                println!();
            } else if idx.is_definitive_v3 {
                eprintln!(
                    "Streaming {} Definitive V3 blocks ({} signatures). JSON summaries go to stdout.",
                    idx.blocks, idx.signatures
                );
            } else {
                eprintln!(
                    "Streaming {} blocks ({} transactions). JSON summaries go to stdout.",
                    idx.blocks, idx.transactions
                );
            }
        },
        |p| {
            let secs = p.elapsed.as_secs_f64().max(0.001);
            let frac_ord = (p.ordered_blocks as f64) / (p.total_blocks.max(1) as f64);
            let frac_dec = (p.decoded_blocks as f64) / (p.total_blocks.max(1) as f64);
            let ord_tps = p.ordered_transactions as f64 / secs;
            let dec_tps = p.decoded_transactions as f64 / secs;
            let gbps = (p.wire_bytes as f64) * 8.0 / 1e9 / secs;
            let mib_s = (p.wire_bytes as f64) / (1024.0 * 1024.0) / secs;
            let dec_gibs = (p.ordered_decoded_bytes as f64) / (1024.0 * 1024.0 * 1024.0) / secs;

            if !is_summary {
                if !p.is_final {
                    eprintln!(
                        "Read {}/{} blocks, {} transactions in {:.1}s ({:.2} Gbps)",
                        p.ordered_blocks, p.total_blocks, p.ordered_transactions, secs, gbps,
                    );
                }
                return;
            }
            if is_tty {
                let prev = printed_lines.swap(3, Ordering::Relaxed);
                if prev > 0 {
                    print!("\x1b[{prev}A");
                }
                print!(
                    "\x1b[2K  Ordered : [\x1b[32m{}\x1b[0m] {:5.1}%  {:>9} / {} blks  \x1b[1;32m{:>12}\x1b[0m\n",
                    progress_bar(frac_ord, 28),
                    frac_ord * 100.0,
                    fmt_u64(p.ordered_blocks),
                    fmt_u64(p.total_blocks),
                    fmt_tps(ord_tps),
                );
                print!(
                    "\x1b[2K  Decoded : [\x1b[36m{}\x1b[0m] {:5.1}%  {:>9} / {} blks  \x1b[1;36m{:>12}\x1b[0m\n",
                    progress_bar(frac_dec, 28),
                    frac_dec * 100.0,
                    fmt_u64(p.decoded_blocks),
                    fmt_u64(p.total_blocks),
                    fmt_tps(dec_tps),
                );
                print!(
                    "\x1b[2K  Wire    : \x1b[1;33m{:5.2} Gbps\x1b[0m ({:6.1} MiB/s) · dec {:4.2} GiB/s · ix {:>11} · streams {:>3} · hedges {:>3} · retries {:>2} · {:5.1}s\n",
                    gbps,
                    mib_s,
                    dec_gibs,
                    fmt_u64(p.ordered_instructions),
                    p.active_streams,
                    p.hedges,
                    p.retries,
                    secs,
                );
                let _ = io::stdout().flush();
            } else if !p.is_final {
                println!(
                    "  [{:5.1}s] ord={:5.1}% ({:>12}) dec={:5.1}% ({:>12}) | {:5.2} Gbps ({:6.1} MiB/s) | streams={} hedges={} retries={}",
                    secs,
                    frac_ord * 100.0,
                    fmt_tps(ord_tps),
                    frac_dec * 100.0,
                    fmt_tps(dec_tps),
                    gbps,
                    mib_s,
                    p.active_streams,
                    p.hedges,
                    p.retries,
                );
            }
        },
        |block| {
            if let Some(output) = json_out.as_mut() {
                write_block_summary_line(
                    output,
                    args.source.epoch,
                    block.block_ordinal,
                    block.slot,
                    block.transactions,
                )
                .map_err(|source| SourceError::Io {
                    object: "stdout".into(),
                    source,
                })?;
                if flush_every_block {
                    output.flush().map_err(|source| SourceError::Io {
                        object: "stdout".into(),
                        source,
                    })?;
                }
            }
            Ok(())
        },
    )?;

    if let Some(mut output) = json_out {
        output.flush()?;
        eprintln!(
            "Stream complete: {} blocks, {} transactions in {:.1}s",
            report.blocks,
            report.transactions,
            report.total_elapsed.as_secs_f64(),
        );
        return Ok(());
    }

    let total_secs = report.total_elapsed.as_secs_f64().max(0.001);
    let stream_secs = report.stream_elapsed.as_secs_f64().max(0.001);
    let cold_tps = report.transactions as f64 / total_secs;
    let stream_tps = report.transactions as f64 / stream_secs;
    let blk_s = report.blocks as f64 / total_secs;
    let ix_s = report.instructions as f64 / total_secs;
    let wire_mib_s = (report.wire_bytes as f64) / (1024.0 * 1024.0) / total_secs;
    let wire_gbps = (report.wire_bytes as f64) * 8.0 / 1e9 / total_secs;
    let stream_gbps = (report.stream_wire_bytes as f64) * 8.0 / 1e9 / stream_secs;
    let dec_gibs = (report.decoded_bytes as f64) / (1024.0 * 1024.0 * 1024.0) / total_secs;

    let (b_cyan, b_green, b_yellow, reset) = if is_tty {
        ("\x1b[1;36m", "\x1b[1;32m", "\x1b[1;33m", "\x1b[0m")
    } else {
        ("", "", "", "")
    };

    let row = |plain: String, colored: Option<String>| {
        let pad = 74usize.saturating_sub(plain.chars().count());
        let body = colored.unwrap_or(plain);
        println!(
            "{b_cyan}║{reset}  {body}{}  {b_cyan}║{reset}",
            " ".repeat(pad)
        );
    };

    let title = format!(
        "BLOCKZILLA COLD-START EPOCH {} — FULL STREAM & DECODE COMPLETE",
        report.epoch
    );
    let r_tps_cold = format!(
        "TPS (cold, incl. index) : {:>14} tx/s  ({} blk/s)",
        fmt_u64(cold_tps.round() as u64),
        fmt_u64(blk_s.round() as u64),
    );
    let r_tps_cold_c = format!(
        "{b_green}TPS (cold, incl. index) : {:>14} tx/s{reset}  ({} blk/s)",
        fmt_u64(cold_tps.round() as u64),
        fmt_u64(blk_s.round() as u64),
    );
    let r_tps_stream = format!(
        "TPS (stream + decode)   : {:>14} tx/s  ({} ix/s)",
        fmt_u64(stream_tps.round() as u64),
        fmt_u64(ix_s.round() as u64),
    );
    let r_net = format!(
        "Network Throughput      : {:>6.2} Gbps ({:.1} MiB/s · stream {:.2} Gbps)",
        wire_gbps, wire_mib_s, stream_gbps,
    );
    let r_net_c = format!(
        "{b_yellow}Network Throughput      : {:>6.2} Gbps{reset} ({:.1} MiB/s · stream {:.2} Gbps)",
        wire_gbps, wire_mib_s, stream_gbps,
    );
    let r_dec = format!(
        "Decoded Throughput      : {:>6.2} GiB/s ({:.2} GiB zstd -> {:.2} GiB raw)",
        dec_gibs,
        report.compressed_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
        report.decoded_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
    );
    let r_time = format!(
        "Total Time (cold)       : {:>6.2}s  (index: {:.0}ms + stream/dec: {:.2}s)",
        total_secs,
        report.index.elapsed.as_secs_f64() * 1_000.0,
        stream_secs,
    );
    let r_counts = format!(
        "Blocks / Transactions   : {} blks  ·  {} txs",
        fmt_u64(report.blocks),
        fmt_u64(report.transactions),
    );
    let r_ixs = format!(
        "Instructions (CPI)      : {} ix  ({} inner CPI)",
        fmt_u64(report.instructions),
        fmt_u64(report.inner_instructions),
    );
    let r_order = format!(
        "Block Order             : STRICT GLOBAL MONOTONIC OK ({} / {})",
        fmt_u64(report.blocks),
        fmt_u64(report.index.blocks),
    );
    let r_order_c = format!(
        "Block Order             : {b_green}STRICT GLOBAL MONOTONIC OK{reset} ({} / {})",
        fmt_u64(report.blocks),
        fmt_u64(report.index.blocks),
    );
    let r_http = format!(
        "HTTP Stats              : {} GETs · {} hedges · {} retries · chk {:04x}",
        report.get_requests,
        report.hedges,
        report.retries,
        report.checksum & 0xffff,
    );

    println!();
    println!(
        "{b_cyan}╔══════════════════════════════════════════════════════════════════════════════╗{reset}"
    );
    row(title, None);
    println!(
        "{b_cyan}╠══════════════════════════════════════════════════════════════════════════════╣{reset}"
    );
    row(r_tps_cold, Some(r_tps_cold_c));
    row(r_tps_stream, None);
    row(r_net, Some(r_net_c));
    row(r_dec, None);
    println!(
        "{b_cyan}╠══════════════════════════════════════════════════════════════════════════════╣{reset}"
    );
    row(r_time, None);
    row(r_counts, None);
    row(r_ixs, None);
    row(r_order, Some(r_order_c));
    row(r_http, None);
    println!(
        "{b_cyan}╚══════════════════════════════════════════════════════════════════════════════╝{reset}"
    );

    Ok(())
}

fn run_local_v3_summary_stream(
    args: &StreamArgs,
    archive: &CompactV2Archive,
    started: Instant,
) -> Result<()> {
    use blockzilla_archive_v2::{
        ArchiveV3Frame0Header, V3TxAccountScanScratch, archive_v3_blocks_file_name,
        archive_v3_blocks_shard_file_name, count_v3_block_rows_only, count_v3_block_with_scratch,
        decode_v3_frame0_into, decode_v3_frame0_into_with_context,
    };
    use blockzilla_compact_v2_reader::RangeSource;
    use std::sync::atomic::AtomicU64;

    let reader = archive
        .local_reader()
        .context("local summary requires a local ArchiveReader")?;
    let is_tty = !args.plain && io::stdout().is_terminal();
    let decode_level = match args.decode.unwrap_or(StreamDecodeLevel::Full) {
        StreamDecodeLevel::Full => FirehoseDecodeLevel::Full,
        StreamDecodeLevel::State => FirehoseDecodeLevel::State,
        StreamDecodeLevel::Ledger => FirehoseDecodeLevel::Ledger,
        StreamDecodeLevel::Block => FirehoseDecodeLevel::Block,
    };
    let level_label = match decode_level {
        FirehoseDecodeLevel::Full => "full (V3 direct zero-mat: F0+F1+F2+F3 + every tx/ix/cpi)",
        FirehoseDecodeLevel::State => "state (V3 direct zero-mat: F0+F1+F2, skip CPI+logs)",
        FirehoseDecodeLevel::Ledger => "ledger (V3 direct zero-mat: F0+F1, skip state+trace)",
        FirehoseDecodeLevel::Block => "block (V3 direct zero-mat: F0+F1 rows only)",
    };

    let total_rows = reader.index().rows.len();
    let start_row = args.scan.first_block as usize;
    anyhow::ensure!(
        start_row <= total_rows,
        "first_block {start_row} > total_rows {total_rows}"
    );
    let end_row = match args.scan.max_blocks {
        Some(max_b) => start_row
            .saturating_add(max_b.get() as usize)
            .min(total_rows),
        None => total_rows,
    };
    let row_count = end_row - start_row;
    let workers = args.scan.resolved_threads().min(row_count.max(1));

    if is_tty {
        println!(
            "\x1b[1;36m⚡ BLOCKZILLA STREAM\x1b[0m — Local V3 Zero-Materialization Epoch Benchmark"
        );
    } else {
        println!("BLOCKZILLA STREAM — Local V3 Zero-Materialization Epoch Benchmark");
    }
    if let Some(dir) = &args.source.archive_dir {
        println!("  Source : {}", dir.display());
    }
    println!(
        "  Config : epoch={} · blocks={} · dw={} · decode={}",
        args.source.epoch,
        fmt_u64(row_count as u64),
        workers,
        level_label,
    );

    let stream_start = Instant::now();
    // Pre-mmap local Definitive V3 / 4-frame V3 block files so worker threads read compressed
    // frames zero-copy with zero pread(2) syscalls, zero resize(0) zero-fill, and zero
    // PinnedLocalRangeSource RwLock/HashMap/Arc contention.
    let local_mmaps: Option<Vec<memmap2::Mmap>> =
        args.source.archive_dir.as_ref().and_then(|dir| {
            let map_one = |name: &str| -> Option<memmap2::Mmap> {
                let file = std::fs::File::open(dir.join(name)).ok()?;
                // SAFETY: Local archive generation is verified immutable via `verify_local_unchanged()`.
                let mmap = unsafe { memmap2::Mmap::map(&file).ok()? };
                #[cfg(target_os = "linux")]
                unsafe {
                    // Use MADV_RANDOM + MADV_HUGEPAGE so kernel readahead does not over-read skipped
                    // inline signatures (~42 GiB) or unrequested F2/F3 frames; cold batches use
                    // exact-slice MADV_WILLNEED lookahead below.
                    let ptr = mmap.as_ptr() as *mut libc::c_void;
                    let _ = libc::madvise(ptr, mmap.len(), libc::MADV_RANDOM);
                    let _ = libc::madvise(ptr, mmap.len(), libc::MADV_HUGEPAGE);
                }
                Some(mmap)
            };
            if let Some(so) = reader.slot_offsets_v3() {
                if so.header.sharded_blocks() {
                    let mut maps = Vec::with_capacity(so.header.shard_count as usize);
                    for sid in 0..so.header.shard_count {
                        maps.push(map_one(&archive_v3_blocks_shard_file_name(sid))?);
                    }
                    Some(maps)
                } else {
                    Some(vec![map_one(
                        blockzilla_archive_v2::ARCHIVE_V3_BLOCKS_FILE,
                    )?])
                }
            } else {
                Some(vec![map_one(
                    blockzilla_archive_v2::ARCHIVE_V2_BLOCKS_FILE,
                )?])
            }
        });
    let local_mmaps_ref = local_mmaps.as_deref();

    #[cfg(target_os = "linux")]
    let is_page_resident = |mmap: &memmap2::Mmap, offset: usize| -> bool {
        let page_off = offset & !4095usize;
        if page_off >= mmap.len() {
            return true;
        }
        let mut vec: u8 = 0;
        let rc = unsafe {
            libc::mincore(
                mmap.as_ptr().add(page_off) as *mut libc::c_void,
                4096,
                &mut vec as *mut u8,
            )
        };
        rc == 0 && (vec & 1) != 0
    };
    #[cfg(target_os = "linux")]
    let prefetch_slice = |mmap: &memmap2::Mmap, offset: usize, len: usize| {
        if len == 0 || offset >= mmap.len() {
            return;
        }
        let aligned_off = offset & !4095usize;
        let end = offset.saturating_add(len).min(mmap.len());
        let aligned_len = end.saturating_sub(aligned_off);
        if aligned_len > 0 {
            unsafe {
                let _ = libc::madvise(
                    mmap.as_ptr().add(aligned_off) as *mut libc::c_void,
                    aligned_len,
                    libc::MADV_WILLNEED,
                );
            }
        }
    };

    const BATCH_BLOCKS: usize = 128;
    #[cfg(target_os = "linux")]
    const COLD_PREFETCH_AHEAD: usize = 8;

    let next_row = AtomicUsize::new(start_row);
    let total_txs = AtomicU64::new(0);
    let total_ixs = AtomicU64::new(0);
    let total_inner = AtomicU64::new(0);
    let total_comp = AtomicU64::new(0);
    let total_dec = AtomicU64::new(0);
    let total_chk = AtomicU64::new(0);

    let include_state = matches!(
        decode_level,
        FirehoseDecodeLevel::Full | FirehoseDecodeLevel::State
    );
    let include_trace = matches!(decode_level, FirehoseDecodeLevel::Full);
    let block_only = matches!(decode_level, FirehoseDecodeLevel::Block);

    let decompress_exact = |dec: &mut zstd::bulk::Decompressor<'static>,
                            src: &[u8],
                            dst: &mut Vec<u8>,
                            slot: u64,
                            label: &str|
     -> Result<usize> {
        let expected = match zstd::zstd_safe::get_frame_content_size(src) {
            Ok(Some(n)) => usize::try_from(n)?,
            _ => anyhow::bail!("slot {slot} {label} missing exact zstd content size"),
        };
        dst.clear();
        if dst.capacity() < expected {
            dst.reserve_exact(expected);
        }
        let n = dec
            .decompress_to_buffer(src, dst)
            .with_context(|| format!("slot {slot} decompress {label}"))?;
        anyhow::ensure!(n == expected, "slot {slot} {label} zstd length mismatch");
        Ok(n)
    };

    let decompress_exact_v3_f1 = |dec: &mut zstd::bulk::Decompressor<'static>,
                                  f0: &ArchiveV3Frame0Header,
                                  src: &[u8],
                                  dst: &mut Vec<u8>,
                                  slot: u64,
                                  f1a_only: bool|
     -> Result<usize> {
        if !f0.is_v5() {
            return decompress_exact(dec, src, dst, slot, "F1");
        }
        let f1a_l = f0.frame1a_compressed_len as usize;
        anyhow::ensure!(
            f1a_l > 0 && f1a_l < src.len(),
            "slot {slot} V3 v5 invalid frame1a_compressed_len {f1a_l} for f1_len {}",
            src.len()
        );
        if f1a_only {
            return decompress_exact(dec, &src[..f1a_l], dst, slot, "F1a");
        }
        let e1a = match zstd::zstd_safe::get_frame_content_size(&src[..f1a_l]) {
            Ok(Some(n)) => usize::try_from(n)?,
            _ => anyhow::bail!("slot {slot} F1a missing exact zstd content size"),
        };
        let e1b = match zstd::zstd_safe::get_frame_content_size(&src[f1a_l..]) {
            Ok(Some(n)) => usize::try_from(n)?,
            _ => anyhow::bail!("slot {slot} F1b missing exact zstd content size"),
        };
        let expected = e1a
            .checked_add(e1b)
            .ok_or_else(|| anyhow::anyhow!("slot {slot} F1 uncompressed overflow"))?;
        dst.clear();
        if dst.capacity() < expected {
            dst.reserve_exact(expected);
        }
        let n = dec
            .decompress_to_buffer(src, dst)
            .with_context(|| format!("slot {slot} decompress split F1"))?;
        anyhow::ensure!(n == expected, "slot {slot} split F1 zstd length mismatch");
        Ok(n)
    };

    thread::scope(|scope| -> Result<()> {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let next_row = &next_row;
            let total_txs = &total_txs;
            let total_ixs = &total_ixs;
            let total_inner = &total_inner;
            let total_comp = &total_comp;
            let total_dec = &total_dec;
            let total_chk = &total_chk;
            handles.push(scope.spawn(move || -> Result<()> {
                let mut dec = zstd::bulk::Decompressor::new()?;
                let mut raw_comp = Vec::new();
                let mut f0_buf = Vec::with_capacity(64 * 1024);
                let mut f1_buf = Vec::with_capacity(512 * 1024);
                let mut f2_buf = Vec::with_capacity(512 * 1024);
                let mut f3_buf = Vec::with_capacity(512 * 1024);
                let mut f0 = ArchiveV3Frame0Header::default();
                let mut scan_scratch = V3TxAccountScanScratch::default();
                let mut l_txs = 0u64;
                let mut l_ixs = 0u64;
                let mut l_inner = 0u64;
                let mut l_comp = 0u64;
                let mut l_dec = 0u64;
                let mut l_chk = 0u64;

                loop {
                    let batch_start = next_row.fetch_add(BATCH_BLOCKS, Ordering::Relaxed);
                    if batch_start >= end_row {
                        break;
                    }
                    let batch_end = batch_start.saturating_add(BATCH_BLOCKS).min(end_row);

                    #[cfg(target_os = "linux")]
                    let cold_batch = if let Some(maps) = local_mmaps_ref {
                        if let Some(so) = reader.slot_offsets_v3() {
                            let e0 = &so.entries[batch_start];
                            let sid = e0.row.shard_id(&so.header).map_or(0usize, usize::from);
                            let off = e0.row.byte_offset(&so.header) as usize;
                            let fetch = e0.row.f0_len as usize
                                + e0.row.f1_len as usize
                                + if include_state {
                                    e0.row.f2_len as usize
                                } else {
                                    0
                                }
                                + if include_trace {
                                    e0.row.f3_len as usize
                                } else {
                                    0
                                };
                            let tail = off.saturating_add(fetch.saturating_sub(1));
                            !is_page_resident(&maps[sid], off)
                                || !is_page_resident(&maps[sid], tail)
                        } else {
                            let r0 = reader.index().rows[batch_start];
                            let off = r0.compressed_offset as usize;
                            let tail =
                                off.saturating_add((r0.compressed_len as usize).saturating_sub(1));
                            !is_page_resident(&maps[0], off) || !is_page_resident(&maps[0], tail)
                        }
                    } else {
                        false
                    };
                    #[cfg(target_os = "linux")]
                    if cold_batch && let Some(maps) = local_mmaps_ref {
                        let prime_end = batch_start
                            .saturating_add(COLD_PREFETCH_AHEAD)
                            .min(batch_end);
                        for p_idx in batch_start..prime_end {
                            if let Some(so) = reader.slot_offsets_v3() {
                                let pe = &so.entries[p_idx];
                                let sid = pe.row.shard_id(&so.header).map_or(0usize, usize::from);
                                let fetch = pe.row.f0_len as usize
                                    + pe.row.f1_len as usize
                                    + if include_state {
                                        pe.row.f2_len as usize
                                    } else {
                                        0
                                    }
                                    + if include_trace {
                                        pe.row.f3_len as usize
                                    } else {
                                        0
                                    };
                                prefetch_slice(
                                    &maps[sid],
                                    pe.row.byte_offset(&so.header) as usize,
                                    fetch,
                                );
                            } else {
                                let pr = reader.index().rows[p_idx];
                                prefetch_slice(
                                    &maps[0],
                                    pr.compressed_offset as usize,
                                    pr.compressed_len as usize,
                                );
                            }
                        }
                    }

                    for row_idx in batch_start..batch_end {
                        #[cfg(target_os = "linux")]
                        if cold_batch
                            && let Some(maps) = local_mmaps_ref
                            && let Some(p_idx) = row_idx.checked_add(COLD_PREFETCH_AHEAD)
                            && p_idx < batch_end
                        {
                            if let Some(so) = reader.slot_offsets_v3() {
                                let pe = &so.entries[p_idx];
                                let sid = pe.row.shard_id(&so.header).map_or(0usize, usize::from);
                                let fetch = pe.row.f0_len as usize
                                    + pe.row.f1_len as usize
                                    + if include_state {
                                        pe.row.f2_len as usize
                                    } else {
                                        0
                                    }
                                    + if include_trace {
                                        pe.row.f3_len as usize
                                    } else {
                                        0
                                    };
                                prefetch_slice(
                                    &maps[sid],
                                    pe.row.byte_offset(&so.header) as usize,
                                    fetch,
                                );
                            } else {
                                let pr = reader.index().rows[p_idx];
                                prefetch_slice(
                                    &maps[0],
                                    pr.compressed_offset as usize,
                                    pr.compressed_len as usize,
                                );
                            }
                        }

                        let row = reader.index().rows[row_idx];
                        let (n0, n1, f2_len_raw, f3_len_raw, read_bytes, sig_bytes) =
                            if let Some(so) = reader.slot_offsets_v3() {
                                let entry = &so.entries[row_idx];
                                let f0_l = entry.row.f0_len as usize;
                                let f1_l = entry.row.f1_len as usize;
                                let f2_l = entry.row.f2_len as usize;
                                let f3_l = entry.row.f3_len as usize;
                                let fetch = f0_l
                                    + f1_l
                                    + if include_state { f2_l } else { 0 }
                                    + if include_trace { f3_l } else { 0 };
                                let off = entry.row.byte_offset(&so.header);
                                let raw_slice: &[u8] = if let Some(maps) = local_mmaps_ref {
                                    let sid =
                                        entry.row.shard_id(&so.header).map_or(0usize, usize::from);
                                    let start = off as usize;
                                    &maps[sid][start..start + fetch]
                                } else {
                                    let obj =
                                        archive_v3_blocks_file_name(entry.row.shard_id(&so.header));
                                    reader.source().read_range_into(
                                        &obj,
                                        off,
                                        fetch,
                                        &mut raw_comp,
                                    )?;
                                    &raw_comp[..fetch]
                                };
                                let n0 = decompress_exact(
                                    &mut dec,
                                    &raw_slice[..f0_l],
                                    &mut f0_buf,
                                    row.slot,
                                    "F0",
                                )?;
                                let ctx = entry
                                    .row
                                    .to_frame0_context(&so.header, entry.slot, entry.parent_slot)
                                    .map_err(|e| anyhow::anyhow!(e))?;
                                decode_v3_frame0_into_with_context(
                                    &f0_buf[..n0],
                                    Some(ctx),
                                    &mut f0,
                                )
                                .map_err(|e| anyhow::anyhow!(e))?;
                                let n1 = decompress_exact_v3_f1(
                                    &mut dec,
                                    &f0,
                                    &raw_slice[f0_l..f0_l + f1_l],
                                    &mut f1_buf,
                                    row.slot,
                                    block_only,
                                )?;
                                let n2 = if include_state {
                                    decompress_exact(
                                        &mut dec,
                                        &raw_slice[f0_l + f1_l..f0_l + f1_l + f2_l],
                                        &mut f2_buf,
                                        row.slot,
                                        "F2",
                                    )?
                                } else {
                                    0
                                };
                                let n3 = if include_trace {
                                    decompress_exact(
                                        &mut dec,
                                        &raw_slice[f0_l + f1_l + f2_l..fetch],
                                        &mut f3_buf,
                                        row.slot,
                                        "F3",
                                    )?
                                } else {
                                    0
                                };
                                (
                                    n0,
                                    n1,
                                    n2,
                                    n3,
                                    fetch as u64,
                                    u64::from(entry.row.signature_count) * 64,
                                )
                            } else {
                                let raw_slice: &[u8] = if let Some(maps) = local_mmaps_ref {
                                    let start = row.compressed_offset as usize;
                                    &maps[0][start..start + row.compressed_len as usize]
                                } else {
                                    let obj = reader.blocks_file_name_for_row(row_idx);
                                    reader.source().read_range_into(
                                        &obj,
                                        row.compressed_offset,
                                        row.compressed_len as usize,
                                        &mut raw_comp,
                                    )?;
                                    &raw_comp[..row.compressed_len as usize]
                                };
                                let f0_l = zstd::zstd_safe::find_frame_compressed_size(raw_slice)
                                    .map_err(|c| anyhow::anyhow!("zstd F0 err {c}"))?;
                                let n0 = decompress_exact(
                                    &mut dec,
                                    &raw_slice[..f0_l],
                                    &mut f0_buf,
                                    row.slot,
                                    "F0",
                                )?;
                                decode_v3_frame0_into(&f0_buf[..n0], &mut f0)
                                    .map_err(|e| anyhow::anyhow!(e))?;
                                let f1_l = f0.slot_stored_lens[0] as usize;
                                let f2_l = f0.slot_stored_lens[1] as usize;
                                let f3_l = f0.slot_stored_lens[2] as usize;
                                let o1 = f0_l;
                                let o2 = o1 + f1_l;
                                let o3 = o2 + f2_l;
                                let o4 = o3 + f3_l;
                                let n1 = decompress_exact_v3_f1(
                                    &mut dec,
                                    &f0,
                                    &raw_slice[o1..o2],
                                    &mut f1_buf,
                                    row.slot,
                                    block_only,
                                )?;
                                let n2 = if include_state {
                                    decompress_exact(
                                        &mut dec,
                                        &raw_slice[o2..o3],
                                        &mut f2_buf,
                                        row.slot,
                                        "F2",
                                    )?
                                } else {
                                    0
                                };
                                let n3 = if include_trace {
                                    decompress_exact(
                                        &mut dec,
                                        &raw_slice[o3..o4],
                                        &mut f3_buf,
                                        row.slot,
                                        "F3",
                                    )?
                                } else {
                                    0
                                };
                                let used_comp = (f0_l
                                    + f1_l
                                    + if include_state { f2_l } else { 0 }
                                    + if include_trace { f3_l } else { 0 })
                                    as u64;
                                (n0, n1, n2, n3, used_comp, 0u64)
                            };

                        let counts = if block_only {
                            count_v3_block_rows_only(&f0, &f1_buf[..n1], &mut scan_scratch)
                        } else {
                            count_v3_block_with_scratch(
                                &f0,
                                &f1_buf[..n1],
                                include_state.then_some(&f2_buf[..f2_len_raw]),
                                include_trace.then_some(&f3_buf[..f3_len_raw]),
                                &mut scan_scratch,
                            )
                        }
                        .map_err(|e| anyhow::anyhow!("slot {}: {e}", row.slot))?;

                        l_txs += counts.transactions;
                        l_ixs += counts.instructions;
                        l_inner += counts.inner_instructions;
                        l_comp += read_bytes;
                        l_dec += (n0 + n1 + f2_len_raw + f3_len_raw) as u64 + sig_bytes;
                        l_chk ^= counts.checksum;
                    }
                }

                total_txs.fetch_add(l_txs, Ordering::Relaxed);
                total_ixs.fetch_add(l_ixs, Ordering::Relaxed);
                total_inner.fetch_add(l_inner, Ordering::Relaxed);
                total_comp.fetch_add(l_comp, Ordering::Relaxed);
                total_dec.fetch_add(l_dec, Ordering::Relaxed);
                total_chk.fetch_xor(l_chk, Ordering::Relaxed);
                Ok(())
            }));
        }
        for h in handles {
            h.join()
                .map_err(|_| anyhow::anyhow!("local V3 summary worker panicked"))??;
        }
        Ok(())
    })?;

    archive.verify_local_unchanged()?;
    let stream_secs = stream_start.elapsed().as_secs_f64().max(0.001);
    let total_secs = started.elapsed().as_secs_f64().max(0.001);
    let txs = total_txs.load(Ordering::Relaxed);
    let ixs = total_ixs.load(Ordering::Relaxed);
    let inner = total_inner.load(Ordering::Relaxed);
    let comp = total_comp.load(Ordering::Relaxed);
    let dec = total_dec.load(Ordering::Relaxed);
    let chk = total_chk.load(Ordering::Relaxed);

    let (b_cyan, b_green, b_yellow, reset) = if is_tty {
        ("\x1b[1;36m", "\x1b[1;32m", "\x1b[1;33m", "\x1b[0m")
    } else {
        ("", "", "", "")
    };
    let row_fn = |plain: String, colored: Option<String>| {
        let pad = 74usize.saturating_sub(plain.chars().count());
        let body = colored.unwrap_or(plain);
        println!(
            "{b_cyan}║{reset}  {body}{}  {b_cyan}║{reset}",
            " ".repeat(pad)
        );
    };

    let tps_total = txs as f64 / total_secs;
    let tps_stream = txs as f64 / stream_secs;
    let blk_s = row_count as f64 / stream_secs;
    let ix_s = ixs as f64 / stream_secs;
    let dec_gibs = (dec as f64) / (1024.0 * 1024.0 * 1024.0) / stream_secs;
    let disk_gibs = (comp as f64) / (1024.0 * 1024.0 * 1024.0) / stream_secs;

    println!();
    println!(
        "{b_cyan}╔══════════════════════════════════════════════════════════════════════════════╗{reset}"
    );
    row_fn(
        format!(
            "BLOCKZILLA LOCAL V3 EPOCH {} — ZERO-MATERIALIZATION DECODE COMPLETE",
            args.source.epoch
        ),
        None,
    );
    println!(
        "{b_cyan}╠══════════════════════════════════════════════════════════════════════════════╣{reset}"
    );
    let r1 = format!(
        "TPS (decode + verify)   : {:>14} tx/s  ({} blk/s)",
        fmt_u64(tps_stream.round() as u64),
        fmt_u64(blk_s.round() as u64),
    );
    let r1c = format!(
        "{b_green}TPS (decode + verify)   : {:>14} tx/s{reset}  ({} blk/s)",
        fmt_u64(tps_stream.round() as u64),
        fmt_u64(blk_s.round() as u64),
    );
    row_fn(r1, Some(r1c));
    row_fn(
        format!(
            "TPS (cold, incl. open)  : {:>14} tx/s  ({} ix/s)",
            fmt_u64(tps_total.round() as u64),
            fmt_u64(ix_s.round() as u64),
        ),
        None,
    );
    let r3 = format!(
        "Decoded Throughput      : {:>6.2} GiB/s ({:.2} GiB zstd @ {:.2} GiB/s -> {:.2} GiB)",
        dec_gibs,
        comp as f64 / (1024.0 * 1024.0 * 1024.0),
        disk_gibs,
        dec as f64 / (1024.0 * 1024.0 * 1024.0),
    );
    let r3c = format!(
        "{b_yellow}Decoded Throughput      : {:>6.2} GiB/s{reset} ({:.2} GiB zstd @ {:.2} GiB/s -> {:.2} GiB)",
        dec_gibs,
        comp as f64 / (1024.0 * 1024.0 * 1024.0),
        disk_gibs,
        dec as f64 / (1024.0 * 1024.0 * 1024.0),
    );
    row_fn(r3, Some(r3c));
    println!(
        "{b_cyan}╠══════════════════════════════════════════════════════════════════════════════╣{reset}"
    );
    row_fn(
        format!(
            "Total Time              : {:>6.2}s  (stream/decode: {:.2}s · chk {:04x})",
            total_secs,
            stream_secs,
            chk & 0xffff,
        ),
        None,
    );
    row_fn(
        format!(
            "Blocks / Transactions   : {} blks  ·  {} txs",
            fmt_u64(row_count as u64),
            fmt_u64(txs),
        ),
        None,
    );
    row_fn(
        format!(
            "Instructions (CPI)      : {} ix  ({} inner CPI)",
            fmt_u64(ixs),
            fmt_u64(inner),
        ),
        None,
    );
    println!(
        "{b_cyan}╚══════════════════════════════════════════════════════════════════════════════╝{reset}"
    );
    Ok(())
}

pub(crate) fn run(args: StreamArgs) -> Result<()> {
    let use_direct_https = args.source.archive_dir.is_none()
        && (args.no_cache || args.output == StreamOutput::Summary);
    if use_direct_https {
        return run_direct_https_stream(&args);
    }

    let started = Instant::now();
    let emit_jsonl = args.output == StreamOutput::Jsonl;
    let mut archive =
        open_with_read_concurrency(&args.source, usize::from(args.scan.read_concurrency))?;
    if !emit_jsonl && archive.is_compact_hot_payload() {
        return run_local_v3_summary_stream(&args, &archive, started);
    }
    let request = request(&archive, &args.scan)?
        .without_instructions()
        .without_primary_signatures()
        .without_required_signers()
        .without_execution_status();
    let expected_blocks = request
        .range
        .map_or(u64::from(archive.identity().block_count), |range| {
            u64::from(range.block_count.get())
        });
    if emit_jsonl {
        eprintln!("Streaming {expected_blocks} blocks. JSON summaries go to stdout.");
    } else {
        eprintln!("Scanning {expected_blocks} local archive blocks...");
    }
    let stdout = io::stdout();
    let mut sink = JsonSink {
        output: BufWriter::with_capacity(STDOUT_BUFFER_BYTES, stdout.lock()),
        started,
        last_report: Instant::now(),
        expected_blocks,
        flush_every_block: expected_blocks <= SMALL_STREAM_FLUSH_LIMIT,
        emit_jsonl,
        blocks: 0,
        transactions: 0,
    };
    let receipt = archive.scan_ordered_parallel(
        &request,
        &mut sink,
        parallel_scan_config(&args.source, &args.scan),
    )?;
    sink.output.flush()?;
    archive.verify_local_unchanged()?;
    anyhow::ensure!(
        receipt.scan.blocks == expected_blocks
            && receipt.scan.blocks == sink.blocks
            && receipt.scan.transactions == sink.transactions,
        "Stream counts do not match the selected archive rows",
    );
    let secs = started.elapsed().as_secs_f64().max(0.001);
    if emit_jsonl {
        eprintln!(
            "Stream complete: {} blocks, {} transactions in {:.1}s",
            receipt.scan.blocks, receipt.scan.transactions, secs,
        );
    } else {
        println!(
            "Stream complete: {} blocks, {} transactions in {:.2}s ({} tx/s)",
            fmt_u64(receipt.scan.blocks),
            fmt_u64(receipt.scan.transactions),
            secs,
            fmt_u64((receipt.scan.transactions as f64 / secs).round() as u64),
        );
    }
    Ok(())
}
