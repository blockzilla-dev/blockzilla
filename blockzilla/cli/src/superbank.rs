//! Superbank ClickHouse `RowBinary` ingestion and throughput benchmark.
//!
//! Reads Compact V2 archive blocks, sidecar signatures, blockhashes, vote
//! hashes, and optional PoH entry frames, reconstructs exact Solana
//! transaction rows, and streams ClickHouse `RowBinary` batches into the three
//! Superbank tables (`transactions`, `blocks_metadata`, and `entries`) or runs
//! an in-memory serialization benchmark.

use std::{
    collections::HashMap,
    fs::{self, File},
    io::{self, BufWriter, Read, Write},
    num::NonZeroU32,
    ops::Range,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use blockzilla_archive_v2::{
    ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE, ARCHIVE_V2_POH_FILE, ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_FILE, ARCHIVE_V2_SIGNATURES_FILE, ARCHIVE_V2_TX_FLAG_HAS_ERROR,
    ARCHIVE_V2_TX_FLAG_HAS_METADATA, ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK,
    ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK, ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
    ArchiveV2HotInstruction, ArchiveV2HotInstructionData, ArchiveV2HotMessagePayload,
    PohRecordSchema, deserialize_archive_v2_poh_record_with_schema,
};
use blockzilla_compact::{
    CompactInstructionError, CompactLogStream, CompactMessageHeader, CompactMetaV1, CompactReward,
    CompactTokenBalance, CompactTransactionError, LogEvent, OwnedCompactRecentBlockhash,
};
use blockzilla_compact_v2_reader::{
    ArchiveReader, ArchiveReaderSourceKind, BlockhashResolver, BorrowedDecodedBlock, CompactPubkey,
    HttpJsonClient, MAX_ORDERED_PARALLEL_COMPRESSED_BUFFERS, NetworkInputConfig,
    OrderedParallelBlockConfig, OrderedParallelBlockStats, PreviousBlockhashTail,
    PreviousBlockhashTailSchema, RangeSource, ResolvedAddressTableLookup, S3Credentials,
    S3SigV4Signer, SignedInstruction, SignedInstructionCandidates, SignedMessage,
    SignedMessageCandidates, SignedMessageVersion, SignedTransactionConfig, VoteHashRegistry,
    VoteHashResolver,
    archive::{CompactV2Archive, CompactV2ArchiveReaderVisitor, CompactV2LocalDescriptor},
    detect_previous_blockhash_tail, reconstruct_canonical_instruction_data_into,
    reconstruct_instruction_data_candidates, select_signed_message_candidate_ed25519,
    serialize_signed_message_into,
};
use blockzilla_primitives::{ProgramId, PubkeyResolver};
use clap::{ArgAction, Args};
use serde::Serialize;
use url::Url;

const VOTE_PROGRAM_STR: &str = "Vote111111111111111111111111111111111111111";

fn vote_program_pubkey() -> [u8; 32] {
    let mut out = [0u8; 32];
    five8::decode_32(VOTE_PROGRAM_STR, &mut out).expect("valid Vote program pubkey");
    out
}

const HASH_BYTES: usize = 32;
const SIGNATURE_BYTES: usize = 64;
const VOTE_HASH_RECORD_BYTES: usize = 65;
const PREDECESSOR_TAIL_MAX_BYTES: usize = 300 * 40;
const MAX_POH_FRAME_BYTES: usize = 64 << 20;
const POH_STREAM_CHUNK_BYTES: usize = 4 << 20;
const SIGNATURE_WINDOW_BYTES: usize = 2 << 20;
const MAX_CACHED_SIGNATURE_WINDOWS: usize = 32;
const SIGNATURE_PREFETCH_WORKERS: usize = 16;
const REGISTRY_KEYS_PER_PAGE: usize = 2_048;
const REGISTRY_RECENT_PAGES: usize = 16;
const REGISTRY_SHARED_SLOTS: usize = 1_024;
const FULL_REGISTRY_MIN_TRANSACTIONS: u64 = 500_000;
const REGISTRY_READ_CHUNK_BYTES: usize = 8 << 20;
const DEFAULT_FLUSH_MAX_ROWS: usize = 100_000;
const DEFAULT_FLUSH_MAX_BYTES: usize = 64 << 20;
const PROGRAM_B58_CACHE_SLOTS: usize = 64;
const CB_PK_STR: &str = "ComputeBudget111111111111111111111111111111";

fn default_threads() -> usize {
    thread::available_parallelism()
        .map(|count| count.get().clamp(1, 64))
        .unwrap_or(4)
}

#[derive(Args, Debug, Clone)]
pub(crate) struct SuperbankArgs {
    /// Local Compact V2 epoch directory. Omit when reading over HTTPS.
    pub archive: Option<PathBuf>,

    /// Local Compact V2 epoch directory (named alternative to positional ARCHIVE).
    #[arg(long, conflicts_with = "archive")]
    pub archive_dir: Option<PathBuf>,

    /// Epoch to read.
    #[arg(long)]
    pub epoch: u64,

    /// Stable ID for a local archive generation.
    #[arg(long)]
    pub source_id: Option<String>,

    /// Compatible HTTPS archive origin. Omit to read the public Foundation bucket.
    #[arg(long, env = "BLOCKZILLA_ORIGIN", conflicts_with_all = ["archive", "archive_dir"])]
    pub origin: Option<String>,

    /// Public or private HTTPS epoch directory URL.
    #[arg(long, env = "BLOCKZILLA_ARCHIVE_URL", conflicts_with_all = ["origin", "archive", "archive_dir"])]
    pub archive_url: Option<String>,

    /// Sign requests to `--archive-url` for a private S3-compatible bucket (`auto` for R2).
    #[arg(long, requires = "archive_url")]
    pub s3_region: Option<String>,

    /// Persistent cache directory for remote control files.
    #[arg(long, visible_alias = "cache-dir", default_value = ".blockzilla-cache", conflicts_with_all = ["archive", "archive_dir"])]
    pub cache_root: PathBuf,

    /// Concurrent block range reads for a local archive directory (1 through 64).
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u16).range(1..=64))]
    pub read_concurrency: u16,

    /// Parallel decode and `RowBinary` projection workers (1 through 64).
    #[arg(long, visible_alias = "workers", default_value_t = default_threads())]
    pub threads: usize,

    /// Concurrent HTTPS range requests for remote block reads (1 through 256).
    #[arg(long, conflicts_with_all = ["archive", "archive_dir"])]
    pub http_requests: Option<usize>,

    /// Target HTTPS range request size in MiB (1 through 64).
    #[arg(long, conflicts_with_all = ["archive", "archive_dir"])]
    pub http_range_mib: Option<usize>,

    /// First block ordinal in the epoch index to process.
    #[arg(long, default_value_t = 0)]
    pub first_block: u32,

    /// Maximum number of block rows to process.
    #[arg(long)]
    pub max_blocks: Option<NonZeroU32>,

    /// Minimum inclusive slot to process (overrides `--first-block` when higher).
    #[arg(long)]
    pub from_slot: Option<u64>,

    /// Maximum inclusive slot to process.
    #[arg(long)]
    pub to_slot: Option<u64>,

    /// Maximum `registry.bin` size in MiB to load into one lock-free dense table.
    #[arg(long, default_value_t = 2048)]
    pub full_registry_limit_mib: usize,

    /// ClickHouse HTTP endpoint (for example `http://127.0.0.1:8123`).
    #[arg(long, env = "CLICKHOUSE_URL")]
    pub clickhouse_url: Option<String>,

    /// Optional ClickHouse HTTP username.
    #[arg(long, env = "CLICKHOUSE_USER")]
    pub clickhouse_user: Option<String>,

    /// Optional ClickHouse HTTP password.
    #[arg(long, env = "CLICKHOUSE_PASSWORD")]
    pub clickhouse_password: Option<String>,

    /// Target ClickHouse database name.
    #[arg(long, env = "CLICKHOUSE_DATABASE", default_value = "default")]
    pub database: String,

    /// Target ClickHouse transactions table name.
    #[arg(long, default_value = "transactions")]
    pub transactions_table: String,

    /// Target ClickHouse blocks metadata table name.
    #[arg(long, default_value = "blocks_metadata")]
    pub blocks_metadata_table: String,

    /// Target ClickHouse PoH entries table name.
    #[arg(long, default_value = "entries")]
    pub entries_table: String,

    /// Maximum rows buffered per table before flushing an HTTP `RowBinary` batch.
    #[arg(long, default_value_t = DEFAULT_FLUSH_MAX_ROWS)]
    pub flush_max_rows: usize,

    /// Maximum uncompressed `RowBinary` bytes per table batch before flushing.
    #[arg(long, default_value_t = DEFAULT_FLUSH_MAX_BYTES)]
    pub flush_max_bytes: usize,

    /// Concurrent ClickHouse HTTP batch inserter workers (1 through 64).
    #[arg(long, default_value_t = 4)]
    pub inflight_batches: usize,

    /// Maximum retries for a failed ClickHouse HTTP batch insert.
    #[arg(long, default_value_t = 5)]
    pub retry_max: u32,

    /// Enable ClickHouse `async_insert=1` query setting on inserts.
    #[arg(long, default_value_t = true, action = ArgAction::Set)]
    pub async_insert: bool,

    /// Wait for ClickHouse async inserts to flush before HTTP 200 returns.
    #[arg(long, default_value_t = false, action = ArgAction::Set)]
    pub wait_for_async_insert: bool,

    /// Compress ClickHouse HTTP `RowBinary` request bodies with zstd (`Content-Encoding: zstd`).
    #[arg(long)]
    pub http_zstd: bool,

    /// Write raw `transactions.rowbinary`, `blocks_metadata.rowbinary`, and `entries.rowbinary` files to this directory.
    #[arg(long)]
    pub output_dir: Option<PathBuf>,

    /// Encode all Superbank `RowBinary` streams in memory and measure throughput without writing to ClickHouse or disk.
    #[arg(long)]
    pub benchmark_only: bool,

    /// Skip reading `poh.wincode` even when the sidecar exists.
    #[arg(long)]
    pub skip_entries: bool,

    /// Fail if `poh.wincode` is not available on the selected epoch.
    #[arg(long, conflicts_with = "skip_entries")]
    pub require_entries: bool,

    /// Omit formatted `meta_log_messages` strings during benchmark runs.
    #[arg(long)]
    pub skip_logs: bool,

    /// Verify Ed25519 signatures for every transaction instead of only multi-candidate instructions.
    #[arg(long)]
    pub verify_signatures: bool,

    /// Write the final JSON benchmark and ingestion report to a new file.
    #[arg(long)]
    pub report: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SuperbankReport {
    pub mode: &'static str,
    pub epoch: u64,
    pub transport: String,
    pub first_block: usize,
    pub block_count: u64,
    pub first_slot: Option<u64>,
    pub last_slot: Option<u64>,
    pub decode_workers: usize,
    pub registry_mode: &'static str,
    pub poh_entries_available: bool,
    pub verify_signatures: bool,
    pub skip_logs: bool,
    pub transactions: u64,
    pub blocks_metadata_rows: u64,
    pub entry_rows: u64,
    pub signatures_read: u64,
    pub transactions_rowbinary_bytes: u64,
    pub blocks_metadata_rowbinary_bytes: u64,
    pub entries_rowbinary_bytes: u64,
    pub total_rowbinary_bytes: u64,
    pub clickhouse_batches_sent: u64,
    pub clickhouse_wire_bytes_sent: u64,
    pub setup_millis: u64,
    pub scan_millis: u64,
    pub sink_flush_millis: u64,
    pub total_millis: u64,
    pub blocks_per_sec: f64,
    pub transactions_per_sec: f64,
    pub rowbinary_mib_per_sec: f64,
    pub http_requests: u64,
    pub http_payload_bytes: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub local_read_calls: u64,
    pub local_read_bytes: u64,
    pub compressed_block_bytes: u64,
}

#[derive(Debug)]
struct PipelineError(anyhow::Error);

impl From<blockzilla_compact_v2_reader::Error> for PipelineError {
    fn from(err: blockzilla_compact_v2_reader::Error) -> Self {
        Self(anyhow!(err))
    }
}

impl From<blockzilla_compact_v2_reader::SourceError> for PipelineError {
    fn from(err: blockzilla_compact_v2_reader::SourceError) -> Self {
        Self(anyhow!(err))
    }
}

impl From<anyhow::Error> for PipelineError {
    fn from(err: anyhow::Error) -> Self {
        Self(err)
    }
}

pub(crate) fn run(args: SuperbankArgs) -> Result<()> {
    validate_args(&args)?;
    let total_started = Instant::now();
    let setup_started = Instant::now();
    let archive = open_archive(&args)?;
    let io_before = archive.transport_snapshot();
    let transport_label = io_before.kind.to_string();

    let (stats, counters) = archive.visit_reader(SuperbankVisitor {
        args: &args,
        setup_started,
        total_started,
    })?;
    archive.verify_local_unchanged()?;
    let io_after = archive.finish_transport_io();
    let io_delta = io_after.saturating_sub(io_before);

    let total_elapsed = total_started.elapsed();
    let scan_secs = counters.scan_duration.as_secs_f64().max(1e-9);
    let total_rowbinary_bytes = counters
        .transactions_rowbinary_bytes
        .saturating_add(counters.blocks_metadata_rowbinary_bytes)
        .saturating_add(counters.entries_rowbinary_bytes);

    let mode =
        if args.benchmark_only || (args.clickhouse_url.is_none() && args.output_dir.is_none()) {
            "benchmark-only"
        } else if args.clickhouse_url.is_some() && args.output_dir.is_some() {
            "clickhouse+files"
        } else if args.clickhouse_url.is_some() {
            "clickhouse"
        } else {
            "files"
        };

    let report = SuperbankReport {
        mode,
        epoch: args.epoch,
        transport: transport_label,
        first_block: counters.first_block,
        block_count: stats.block_count,
        first_slot: counters.first_slot,
        last_slot: counters.last_slot,
        decode_workers: args.threads,
        registry_mode: counters.registry_mode,
        poh_entries_available: counters.poh_entries_available,
        verify_signatures: args.verify_signatures,
        skip_logs: args.skip_logs,
        transactions: counters.transactions,
        blocks_metadata_rows: counters.blocks_metadata_rows,
        entry_rows: counters.entry_rows,
        signatures_read: counters.signatures_read,
        transactions_rowbinary_bytes: counters.transactions_rowbinary_bytes,
        blocks_metadata_rowbinary_bytes: counters.blocks_metadata_rowbinary_bytes,
        entries_rowbinary_bytes: counters.entries_rowbinary_bytes,
        total_rowbinary_bytes,
        clickhouse_batches_sent: counters.clickhouse_batches_sent,
        clickhouse_wire_bytes_sent: counters.clickhouse_wire_bytes_sent,
        setup_millis: duration_millis(counters.setup_duration),
        scan_millis: duration_millis(counters.scan_duration),
        sink_flush_millis: duration_millis(counters.sink_flush_duration),
        total_millis: duration_millis(total_elapsed),
        blocks_per_sec: round2(stats.block_count as f64 / scan_secs),
        transactions_per_sec: round2(counters.transactions as f64 / scan_secs),
        rowbinary_mib_per_sec: round2(
            (total_rowbinary_bytes as f64 / (1024.0 * 1024.0)) / scan_secs,
        ),
        http_requests: io_delta
            .http_and_cache
            .head_requests
            .saturating_add(io_delta.http_and_cache.get_requests),
        http_payload_bytes: io_delta.http_and_cache.network_body_bytes,
        cache_hits: io_delta.http_and_cache.cache_hits,
        cache_misses: io_delta.http_and_cache.cache_downloads,
        local_read_calls: io_delta.local_read_calls,
        local_read_bytes: io_delta.local_read_bytes,
        compressed_block_bytes: stats.compressed_bytes,
    };

    let json = serde_json::to_string_pretty(&report)?;
    if let Some(report_path) = &args.report {
        if let Some(parent) = report_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("Cannot create {}", parent.display()))?;
        }
        let mut file = File::options()
            .write(true)
            .create_new(true)
            .open(report_path)
            .with_context(|| format!("Cannot create report file {}", report_path.display()))?;
        file.write_all(json.as_bytes())?;
        file.write_all(b"\n")?;
    }
    println!("{json}");
    Ok(())
}

fn validate_args(args: &SuperbankArgs) -> Result<()> {
    anyhow::ensure!(
        (1..=64).contains(&args.threads),
        "--threads must be in 1..=64"
    );
    anyhow::ensure!(
        (1..=64).contains(&args.inflight_batches),
        "--inflight-batches must be in 1..=64"
    );
    anyhow::ensure!(args.flush_max_rows > 0, "--flush-max-rows must be > 0");
    anyhow::ensure!(args.flush_max_bytes > 0, "--flush-max-bytes must be > 0");
    if let Some(requests) = args.http_requests {
        anyhow::ensure!(
            (1..=256).contains(&requests),
            "--http-requests must be in 1..=256"
        );
    }
    if let Some(range_mib) = args.http_range_mib {
        anyhow::ensure!(
            (1..=64).contains(&range_mib),
            "--http-range-mib must be in 1..=64"
        );
    }
    for (label, ident) in [
        ("--database", args.database.as_str()),
        ("--transactions-table", args.transactions_table.as_str()),
        (
            "--blocks-metadata-table",
            args.blocks_metadata_table.as_str(),
        ),
        ("--entries-table", args.entries_table.as_str()),
    ] {
        anyhow::ensure!(
            is_valid_sql_ident(ident),
            "{label} must contain only ASCII letters, digits, or underscores"
        );
    }
    if let (Some(from_slot), Some(to_slot)) = (args.from_slot, args.to_slot) {
        anyhow::ensure!(from_slot <= to_slot, "--from-slot must be <= --to-slot");
    }
    if args.benchmark_only && (args.clickhouse_url.is_some() || args.output_dir.is_some()) {
        bail!("--benchmark-only cannot be combined with --clickhouse-url or --output-dir");
    }
    Ok(())
}

fn is_valid_sql_ident(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn local_archive_path(args: &SuperbankArgs) -> Option<&Path> {
    args.archive.as_deref().or(args.archive_dir.as_deref())
}

fn open_archive(args: &SuperbankArgs) -> Result<CompactV2Archive> {
    eprintln!("Opening epoch {}...", args.epoch);
    if let Some(root) = local_archive_path(args) {
        let root = fs::canonicalize(root)
            .with_context(|| format!("Cannot open archive directory {}", root.display()))?;
        let source_id = args
            .source_id
            .as_deref()
            .context("Local archive reads require --source-id")?;
        let descriptor = CompactV2LocalDescriptor::mainnet(args.epoch, source_id)?;
        return Ok(CompactV2Archive::open_local_with_read_concurrency(
            root,
            descriptor,
            usize::from(args.read_concurrency),
        )?);
    }

    let cache_root = if args.cache_root.is_absolute() {
        args.cache_root.clone()
    } else {
        std::env::current_dir()?.join(&args.cache_root)
    };
    if let Some(epoch_url) = &args.archive_url {
        eprintln!("Source: {epoch_url}\nPreparing archive index and key registry...");
        let archive = match &args.s3_region {
            Some(region) => {
                let signer = S3SigV4Signer::new(S3Credentials::from_env()?, region.as_str())?;
                CompactV2Archive::open_signed_epoch_url(
                    epoch_url,
                    args.epoch,
                    cache_root,
                    Arc::new(signer),
                )
            }
            None => CompactV2Archive::open_epoch_url(epoch_url, args.epoch, cache_root),
        }
        .with_context(|| format!("Cannot open epoch {} at {epoch_url}", args.epoch))?;
        Ok(archive)
    } else if let Some(origin) = args.origin.as_deref() {
        eprintln!("Source: {origin}\nPreparing archive index and key registry...");
        CompactV2Archive::open(origin, args.epoch, cache_root)
            .with_context(|| format!("Cannot open epoch {} at {origin}", args.epoch))
    } else {
        let epoch_url = blockzilla::public_epoch_url(args.epoch);
        eprintln!("Source: {epoch_url}\nPreparing archive index and key registry...");
        CompactV2Archive::open_epoch_url(&epoch_url, args.epoch, cache_root)
            .with_context(|| format!("Cannot open epoch {} at {epoch_url}", args.epoch))
    }
}

struct SuperbankVisitor<'a> {
    args: &'a SuperbankArgs,
    setup_started: Instant,
    total_started: Instant,
}

struct RunCounters {
    first_block: usize,
    first_slot: Option<u64>,
    last_slot: Option<u64>,
    registry_mode: &'static str,
    poh_entries_available: bool,
    transactions: u64,
    blocks_metadata_rows: u64,
    entry_rows: u64,
    signatures_read: u64,
    transactions_rowbinary_bytes: u64,
    blocks_metadata_rowbinary_bytes: u64,
    entries_rowbinary_bytes: u64,
    clickhouse_batches_sent: u64,
    clickhouse_wire_bytes_sent: u64,
    setup_duration: Duration,
    scan_duration: Duration,
    sink_flush_duration: Duration,
}

impl CompactV2ArchiveReaderVisitor for SuperbankVisitor<'_> {
    type Output = Result<(OrderedParallelBlockStats, RunCounters)>;

    fn visit<S: RangeSource + Sync>(self, reader: &ArchiveReader<S>) -> Self::Output {
        run_with_reader(reader, self.args, self.setup_started, self.total_started)
    }
}

fn select_block_range<S: RangeSource>(
    reader: &ArchiveReader<S>,
    args: &SuperbankArgs,
) -> Result<Range<usize>> {
    let rows = &reader.index().rows;
    let total = rows.len();
    let mut start = usize::try_from(args.first_block)
        .unwrap_or(total)
        .min(total);
    if let Some(from_slot) = args.from_slot {
        let slot_start = rows.partition_point(|row| row.slot < from_slot);
        start = start.max(slot_start);
    }
    let mut end = if let Some(to_slot) = args.to_slot {
        rows.partition_point(|row| row.slot <= to_slot)
    } else {
        total
    };
    if end < start {
        end = start;
    }
    if let Some(max_blocks) = args.max_blocks {
        let capped = start.saturating_add(usize::try_from(max_blocks.get()).unwrap_or(usize::MAX));
        end = end.min(capped);
    }
    Ok(start..end)
}

fn is_network_reader<S: RangeSource>(reader: &ArchiveReader<S>) -> bool {
    !matches!(
        reader.source_kind(),
        ArchiveReaderSourceKind::OperatorTrusted
    )
}

fn read_range_fast<S: RangeSource>(
    source: &S,
    is_network: bool,
    object: &str,
    offset: u64,
    length: usize,
) -> std::result::Result<Vec<u8>, blockzilla_compact_v2_reader::SourceError> {
    let mut out = Vec::with_capacity(length);
    read_range_into_fast(source, is_network, object, offset, length, &mut out)?;
    Ok(out)
}

fn read_range_into_fast<S: RangeSource>(
    source: &S,
    is_network: bool,
    object: &str,
    offset: u64,
    length: usize,
    destination: &mut Vec<u8>,
) -> std::result::Result<(), blockzilla_compact_v2_reader::SourceError> {
    if !is_network || length == 0 {
        return source.read_range_into(object, offset, length, destination);
    }
    let hedge_delay = Duration::from_millis(if length <= (1 << 20) {
        350
    } else if length <= (3 << 20) {
        600
    } else {
        950
    });
    let cancels = [
        AtomicBool::new(false),
        AtomicBool::new(false),
        AtomicBool::new(false),
    ];
    let winner = AtomicBool::new(false);
    let cancels_ref = &cancels;
    let winner_ref = &winner;

    thread::scope(|scope| {
        let (tx, rx) = mpsc::sync_channel::<
            std::result::Result<Vec<u8>, blockzilla_compact_v2_reader::SourceError>,
        >(3);
        let spawn_attempt = |idx: usize| {
            let tx_i = tx.clone();
            scope.spawn(move || {
                let mut buf = Vec::with_capacity(length);
                let res = source
                    .read_range_into_cancellable(
                        object,
                        offset,
                        length,
                        &mut buf,
                        &cancels_ref[idx],
                    )
                    .map(|()| buf);
                if res.is_ok() && !winner_ref.swap(true, Ordering::AcqRel) {
                    for (j, flag) in cancels_ref.iter().enumerate() {
                        if j != idx {
                            flag.store(true, Ordering::Release);
                        }
                    }
                }
                let _ = tx_i.send(res);
            });
        };

        spawn_attempt(0);
        let mut spawned = 1usize;
        let mut last_err = None;
        loop {
            let recv_res = if spawned < 3 {
                rx.recv_timeout(hedge_delay)
            } else {
                rx.recv().map_err(|_| mpsc::RecvTimeoutError::Disconnected)
            };
            match recv_res {
                Ok(Ok(bytes)) => {
                    for flag in cancels_ref {
                        flag.store(true, Ordering::Release);
                    }
                    *destination = bytes;
                    return Ok(());
                }
                Ok(Err(err)) => {
                    last_err = Some(err);
                    if spawned < 3 {
                        spawn_attempt(spawned);
                        spawned += 1;
                        if spawned == 3 {
                            drop(tx);
                            break;
                        }
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    spawn_attempt(spawned);
                    spawned += 1;
                    if spawned == 3 {
                        drop(tx);
                        break;
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        while let Ok(res) = rx.recv() {
            match res {
                Ok(bytes) => {
                    for flag in cancels_ref {
                        flag.store(true, Ordering::Release);
                    }
                    *destination = bytes;
                    return Ok(());
                }
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            blockzilla_compact_v2_reader::SourceError::Protocol(format!(
                "hedged range read failed for {object}"
            ))
        }))
    })
}

fn load_blockhash_resolver<S: RangeSource>(
    reader: &ArchiveReader<S>,
    end_block: usize,
) -> Result<BlockhashResolver> {
    let is_net = is_network_reader(reader);
    let current_size = reader
        .source()
        .size(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE)?
        .ok_or_else(|| anyhow!("blockhash_registry.bin is missing from this archive"))?;
    anyhow::ensure!(
        current_size % HASH_BYTES as u64 == 0,
        "blockhash_registry.bin length {current_size} is not a multiple of {HASH_BYTES}"
    );
    let max_bytes = reader
        .index()
        .rows
        .len()
        .checked_add(1)
        .and_then(|records| records.checked_mul(HASH_BYTES))
        .ok_or_else(|| anyhow!("blockhash registry size bound overflow"))?;
    anyhow::ensure!(
        current_size <= max_bytes as u64,
        "blockhash_registry.bin size {current_size} exceeds bound {max_bytes}"
    );
    let needed_records = end_block.saturating_add(1);
    let needed_bytes =
        (needed_records.saturating_mul(HASH_BYTES) as u64).min(current_size) as usize;
    let current = if needed_bytes == 0 {
        Vec::new()
    } else {
        read_range_fast(
            reader.source(),
            is_net,
            ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
            0,
            needed_bytes,
        )?
    };

    let previous = if reader.epoch() == 0 {
        PreviousBlockhashTail {
            schema: PreviousBlockhashTailSchema::CurrentHashAndSlot,
            entries: Vec::new(),
        }
    } else if let Some(tail_size) = reader.source().size(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE)? {
        if tail_size == 0 {
            PreviousBlockhashTail {
                schema: PreviousBlockhashTailSchema::CurrentHashAndSlot,
                entries: Vec::new(),
            }
        } else {
            let tail_len = usize::try_from(tail_size)
                .ok()
                .filter(|&n| n <= PREDECESSOR_TAIL_MAX_BYTES)
                .ok_or_else(|| anyhow!("prev_blockhash_tail.bin exceeds bound"))?;
            let bytes = read_range_fast(
                reader.source(),
                is_net,
                ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
                0,
                tail_len,
            )?;
            detect_previous_blockhash_tail(&bytes, reader.epoch(), reader.slots_per_epoch())?
        }
    } else {
        PreviousBlockhashTail {
            schema: PreviousBlockhashTailSchema::CurrentHashAndSlot,
            entries: Vec::new(),
        }
    };
    Ok(BlockhashResolver::from_bytes(&current, previous)?)
}

fn load_vote_hash_registry<S: RangeSource>(
    reader: &ArchiveReader<S>,
    end_block: usize,
) -> Result<Option<VoteHashRegistry>> {
    let Some(size) = reader.file_size(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE) else {
        return Ok(None);
    };
    let max_bytes = reader
        .index()
        .rows
        .len()
        .checked_mul(VOTE_HASH_RECORD_BYTES)
        .ok_or_else(|| anyhow!("vote_hash_registry.bin size bound overflow"))?;
    let size_usize =
        usize::try_from(size).context("vote_hash_registry.bin exceeds address space")?;
    anyhow::ensure!(
        size_usize <= max_bytes,
        "vote_hash_registry.bin has {size_usize} bytes, above bound {max_bytes}"
    );
    let needed_bytes = end_block
        .saturating_mul(VOTE_HASH_RECORD_BYTES)
        .min(size_usize);
    if needed_bytes == 0 {
        return Ok(Some(VoteHashRegistry::from_bytes(&[])?));
    }
    let bytes = read_range_fast(
        reader.source(),
        is_network_reader(reader),
        ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
        0,
        needed_bytes,
    )?;
    Ok(Some(VoteHashRegistry::from_bytes(&bytes)?))
}

/// Lock-free dense pubkey table backed by the complete `registry.bin` image.
struct DensePubkeyTable {
    bytes: Vec<u8>,
    entries: u32,
}

impl DensePubkeyTable {
    fn try_load_parallel<S: RangeSource + Sync>(
        reader: &ArchiveReader<S>,
        limit_mib: usize,
        workers: usize,
    ) -> Result<Option<Arc<Self>>> {
        let size = reader.required_file_size(ARCHIVE_V2_PUBKEY_REGISTRY_FILE)?;
        let limit_bytes = (limit_mib as u64).saturating_mul(1024 * 1024);
        if size > limit_bytes {
            return Ok(None);
        }
        let size_usize = usize::try_from(size).context("registry.bin exceeds address space")?;
        anyhow::ensure!(
            size_usize % 32 == 0,
            "registry.bin size {size_usize} is not a multiple of 32"
        );
        let mut bytes = vec![0u8; size_usize];
        if size_usize > 0 {
            let total_chunks = size_usize.div_ceil(REGISTRY_READ_CHUNK_BYTES);
            let max_pool = workers.clamp(1, 8);
            let pool_size = max_pool.min(total_chunks);
            let chunks: Mutex<std::iter::Enumerate<std::slice::ChunksMut<'_, u8>>> =
                Mutex::new(bytes.chunks_mut(REGISTRY_READ_CHUNK_BYTES).enumerate());
            thread::scope(|scope| -> Result<()> {
                let mut handles = Vec::with_capacity(pool_size);
                for _ in 0..pool_size {
                    handles.push(scope.spawn(|| -> Result<()> {
                        loop {
                            let next = {
                                let mut guard = chunks.lock().expect("registry chunk mutex");
                                guard.next()
                            };
                            let Some((chunk_idx, dst)) = next else {
                                return Ok(());
                            };
                            let offset = (chunk_idx * REGISTRY_READ_CHUNK_BYTES) as u64;
                            reader.source().read_range_into_slice(
                                ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
                                offset,
                                dst,
                            )?;
                        }
                    }));
                }
                for handle in handles {
                    handle
                        .join()
                        .map_err(|_| anyhow!("registry reader worker panicked"))??;
                }
                Ok(())
            })?;
        }
        Ok(Some(Arc::new(Self {
            bytes,
            entries: reader.registry_entries(),
        })))
    }
}

impl PubkeyResolver for DensePubkeyTable {
    #[inline]
    fn resolve_pubkey(&self, id: u32) -> Option<[u8; 32]> {
        if id == 0 || id > self.entries {
            return None;
        }
        let start = ((id - 1) as usize) * 32;
        self.bytes
            .get(start..start + 32)
            .map(|slice| slice.try_into().expect("32-byte slice"))
    }
}

struct RegistryPage {
    number: usize,
    bytes: Vec<u8>,
}

/// Sharded 16 KiB page cache shared across workers for bounded range scans,
/// avoiding upfront `registry.bin` allocation when scanning fewer than 500k txs.
struct SharedRegistryPageTable {
    entries: u32,
    slots: Box<[Mutex<Option<Arc<RegistryPage>>>]>,
}

impl SharedRegistryPageTable {
    fn new(entries: u32) -> Arc<Self> {
        let total_pages = (entries as usize).div_ceil(REGISTRY_KEYS_PER_PAGE).max(1);
        let slot_count = total_pages.min(REGISTRY_SHARED_SLOTS);
        let slots = (0..slot_count).map(|_| Mutex::new(None)).collect();
        Arc::new(Self { entries, slots })
    }

    fn load_page<S: RangeSource>(
        &self,
        reader: &ArchiveReader<S>,
        number: usize,
    ) -> Option<Arc<RegistryPage>> {
        let mut slot = self.slots[number % self.slots.len()].lock().ok()?;
        if let Some(existing) = slot.as_ref().filter(|page| page.number == number) {
            return Some(Arc::clone(existing));
        }
        let first_key = number * REGISTRY_KEYS_PER_PAGE;
        let total_entries = self.entries as usize;
        if first_key >= total_entries {
            return None;
        }
        let key_count = (total_entries - first_key).min(REGISTRY_KEYS_PER_PAGE);
        let mut bytes = vec![0u8; key_count * 32];
        let offset = (first_key * 32) as u64;
        let never = AtomicBool::new(false);
        reader
            .source()
            .read_range_into_slice_cancellable(
                ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
                offset,
                &mut bytes,
                &never,
            )
            .ok()?;
        let page = Arc::new(RegistryPage { number, bytes });
        *slot = Some(Arc::clone(&page));
        Some(page)
    }
}

/// Lock-free thread-local recent-page ring backed by `SharedRegistryPageTable`.
struct SparseWorkerResolver<'a, S: RangeSource> {
    reader: &'a ArchiveReader<S>,
    shared: Arc<SharedRegistryPageTable>,
    recent: std::cell::RefCell<[Option<Arc<RegistryPage>>; REGISTRY_RECENT_PAGES]>,
}

impl<'a, S: RangeSource> SparseWorkerResolver<'a, S> {
    fn new(reader: &'a ArchiveReader<S>, shared: Arc<SharedRegistryPageTable>) -> Self {
        Self {
            reader,
            shared,
            recent: std::cell::RefCell::new(Default::default()),
        }
    }
}

impl<S: RangeSource> PubkeyResolver for SparseWorkerResolver<'_, S> {
    #[inline]
    fn resolve_pubkey(&self, id: u32) -> Option<[u8; 32]> {
        if id == 0 || id > self.shared.entries {
            return None;
        }
        let key_idx = (id - 1) as usize;
        let page_num = key_idx / REGISTRY_KEYS_PER_PAGE;
        let in_page_offset = (key_idx % REGISTRY_KEYS_PER_PAGE) * 32;
        let slot_idx = page_num % REGISTRY_RECENT_PAGES;
        {
            let recent = self.recent.borrow();
            if let Some(page) = recent[slot_idx].as_ref().filter(|p| p.number == page_num) {
                return page
                    .bytes
                    .get(in_page_offset..in_page_offset + 32)
                    .map(|s| s.try_into().expect("32-byte slice"));
            }
        }
        let page = self.shared.load_page(self.reader, page_num)?;
        let out: [u8; 32] = page
            .bytes
            .get(in_page_offset..in_page_offset + 32)?
            .try_into()
            .expect("32-byte slice");
        self.recent.borrow_mut()[slot_idx] = Some(page);
        Some(out)
    }
}

/// Coalesces per-block `signatures.bin` reads into multi-megabyte aligned windows
/// with single-flight deduplication and bounded background prefetching.
struct SignatureWindowCache<'a, S: RangeSource> {
    source: &'a S,
    is_network: bool,
    base_offset: u64,
    end_offset: u64,
    total_windows: u64,
    next_prefetch_window: AtomicU64,
    stopped: AtomicBool,
    state: Mutex<SignatureCacheState>,
    ready: Condvar,
}

#[derive(Default)]
struct SignatureCacheState {
    windows: HashMap<u64, Arc<Vec<u8>>>,
    inflight: std::collections::HashSet<u64>,
    consumed_window: u64,
}

impl<'a, S: RangeSource> SignatureWindowCache<'a, S> {
    fn new(source: &'a S, is_network: bool, base_offset: u64, end_offset: u64) -> Self {
        let span = end_offset.saturating_sub(base_offset);
        let total_windows = span.div_ceil(SIGNATURE_WINDOW_BYTES as u64);
        Self {
            source,
            is_network,
            base_offset,
            end_offset,
            total_windows,
            next_prefetch_window: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
            state: Mutex::new(SignatureCacheState::default()),
            ready: Condvar::new(),
        }
    }

    fn window_bounds(&self, window_index: u64) -> (u64, usize) {
        let start = self
            .base_offset
            .saturating_add(window_index.saturating_mul(SIGNATURE_WINDOW_BYTES as u64));
        let end = start
            .saturating_add(SIGNATURE_WINDOW_BYTES as u64)
            .min(self.end_offset);
        let len = usize::try_from(end.saturating_sub(start)).expect("bounded window");
        (start, len)
    }

    fn prefetch_loop(&self) {
        let max_ahead = (MAX_CACHED_SIGNATURE_WINDOWS as u64)
            .saturating_sub(2)
            .max(1);
        loop {
            if self.stopped.load(Ordering::Relaxed) {
                return;
            }
            let window_index = self.next_prefetch_window.fetch_add(1, Ordering::Relaxed);
            if window_index >= self.total_windows {
                return;
            }
            {
                let mut guard = self.state.lock().expect("signature cache mutex");
                while !self.stopped.load(Ordering::Relaxed)
                    && window_index >= guard.consumed_window.saturating_add(max_ahead)
                {
                    guard = self.ready.wait(guard).expect("signature cache condvar");
                }
                if self.stopped.load(Ordering::Relaxed) {
                    return;
                }
            }
            let (window_start, window_len) = self.window_bounds(window_index);
            if window_len == 0 {
                return;
            }
            if self
                .get_or_load_window(window_index, window_start, window_len)
                .is_err()
            {
                return;
            }
        }
    }

    fn release_windows_before(&self, consumed_byte_offset: u64) {
        if consumed_byte_offset <= self.base_offset {
            return;
        }
        let consumed_window =
            (consumed_byte_offset - self.base_offset) / (SIGNATURE_WINDOW_BYTES as u64);
        let mut guard = self.state.lock().expect("signature cache mutex");
        if consumed_window > guard.consumed_window {
            let prev = guard.consumed_window;
            guard.consumed_window = consumed_window;
            for idx in prev..consumed_window {
                guard.windows.remove(&idx);
            }
            self.ready.notify_all();
        }
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        let _guard = self.state.lock().expect("signature cache mutex");
        self.ready.notify_all();
    }

    fn read_exact_into(
        &self,
        offset: u64,
        length: usize,
        out: &mut Vec<u8>,
    ) -> std::result::Result<(), blockzilla_compact_v2_reader::SourceError> {
        out.clear();
        if length == 0 {
            return Ok(());
        }
        out.reserve(length);
        let mut cursor = offset;
        let target_end = offset.saturating_add(length as u64);
        while cursor < target_end {
            let window_index = (cursor - self.base_offset) / (SIGNATURE_WINDOW_BYTES as u64);
            let (window_start, window_len) = self.window_bounds(window_index);
            let window = self.get_or_load_window(window_index, window_start, window_len)?;
            let slice_start = usize::try_from(cursor - window_start).expect("within window");
            let take = (target_end - cursor).min((window.len() - slice_start) as u64) as usize;
            out.extend_from_slice(&window[slice_start..slice_start + take]);
            cursor += take as u64;
        }
        Ok(())
    }

    fn get_or_load_window(
        &self,
        window_index: u64,
        window_start: u64,
        window_len: usize,
    ) -> std::result::Result<Arc<Vec<u8>>, blockzilla_compact_v2_reader::SourceError> {
        {
            let mut guard = self.state.lock().expect("signature cache mutex");
            loop {
                if let Some(existing) = guard.windows.get(&window_index) {
                    return Ok(Arc::clone(existing));
                }
                if !guard.inflight.contains(&window_index) {
                    guard.inflight.insert(window_index);
                    break;
                }
                guard = self.ready.wait(guard).expect("signature cache condvar");
            }
        }

        struct InflightGuard<'a, 'b, S: RangeSource> {
            cache: &'a SignatureWindowCache<'b, S>,
            window_index: u64,
            armed: bool,
        }
        impl<S: RangeSource> Drop for InflightGuard<'_, '_, S> {
            fn drop(&mut self) {
                if self.armed {
                    if let Ok(mut guard) = self.cache.state.lock() {
                        guard.inflight.remove(&self.window_index);
                    }
                    self.cache.ready.notify_all();
                }
            }
        }
        let mut inflight_guard = InflightGuard {
            cache: self,
            window_index,
            armed: true,
        };

        let read_res = read_range_fast(
            self.source,
            self.is_network,
            ARCHIVE_V2_SIGNATURES_FILE,
            window_start,
            window_len,
        );
        let mut guard = self.state.lock().expect("signature cache mutex");
        guard.inflight.remove(&window_index);
        inflight_guard.armed = false;
        match read_res {
            Ok(bytes) => {
                let arc = Arc::new(bytes);
                if window_index >= guard.consumed_window {
                    if guard.windows.len() >= MAX_CACHED_SIGNATURE_WINDOWS * 2
                        && let Some(&oldest) = guard
                            .windows
                            .keys()
                            .filter(|&&k| k < guard.consumed_window)
                            .min()
                    {
                        guard.windows.remove(&oldest);
                    }
                    guard.windows.insert(window_index, Arc::clone(&arc));
                }
                self.ready.notify_all();
                Ok(arc)
            }
            Err(err) => {
                self.ready.notify_all();
                Err(err)
            }
        }
    }
}

/// Sequential buffered `Read` adapter over any `RangeSource` object.
struct SequentialObjectReader<'a, S: RangeSource> {
    source: &'a S,
    is_network: bool,
    object: &'static str,
    total_size: u64,
    chunk_bytes: usize,
    next_offset: u64,
    buffer: Vec<u8>,
    cursor: usize,
}

impl<'a, S: RangeSource> SequentialObjectReader<'a, S> {
    fn new(
        source: &'a S,
        is_network: bool,
        object: &'static str,
        total_size: u64,
        chunk_bytes: usize,
    ) -> Self {
        Self {
            source,
            is_network,
            object,
            total_size,
            chunk_bytes: chunk_bytes.clamp(256 * 1024, POH_STREAM_CHUNK_BYTES),
            next_offset: 0,
            buffer: Vec::new(),
            cursor: 0,
        }
    }
}

impl<S: RangeSource> Read for SequentialObjectReader<'_, S> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        if self.cursor >= self.buffer.len() {
            if self.next_offset >= self.total_size {
                return Ok(0);
            }
            let chunk_len =
                usize::try_from((self.total_size - self.next_offset).min(self.chunk_bytes as u64))
                    .expect("chunk fits usize");
            read_range_into_fast(
                self.source,
                self.is_network,
                self.object,
                self.next_offset,
                chunk_len,
                &mut self.buffer,
            )
            .map_err(|err| io::Error::other(err.to_string()))?;
            self.next_offset += self.buffer.len() as u64;
            self.cursor = 0;
            if self.buffer.is_empty() {
                return Ok(0);
            }
        }
        let available = &self.buffer[self.cursor..];
        let count = available.len().min(dst.len());
        dst[..count].copy_from_slice(&available[..count]);
        self.cursor += count;
        Ok(count)
    }
}

struct PrefetchedPohEntry {
    tx_count: u32,
    num_hashes: u64,
    hash: [u8; 32],
}

struct PrefetchedPohBlock {
    block_id: u32,
    slot: u64,
    total_tx_count: u32,
    entries: Vec<PrefetchedPohEntry>,
}

/// Reads length-prefixed `poh.wincode` frames in exact block order.
struct PohSidecarStream<'a, S: RangeSource> {
    reader: SequentialObjectReader<'a, S>,
    frame: Vec<u8>,
    schema: PohRecordSchema,
    next_frame_index: usize,
}

impl<'a, S: RangeSource> PohSidecarStream<'a, S> {
    fn open(reader: &'a ArchiveReader<S>, range: &Range<usize>) -> Result<Self> {
        let total_size = reader
            .file_size(ARCHIVE_V2_POH_FILE)
            .ok_or_else(|| anyhow!("poh.wincode is missing"))?;
        anyhow::ensure!(total_size > 0, "poh.wincode is empty");
        let total_blocks = (reader.index().rows.len() as u64).max(1);
        let avg_plus_headroom =
            (total_size.saturating_mul(range.end as u64) / total_blocks).saturating_mul(5) / 4
                + (512 * 1024);
        let chunk_bytes =
            usize::try_from(avg_plus_headroom.clamp(512 * 1024, POH_STREAM_CHUNK_BYTES as u64))
                .unwrap_or(POH_STREAM_CHUNK_BYTES);
        let mut stream = Self {
            reader: SequentialObjectReader::new(
                reader.source(),
                is_network_reader(reader),
                ARCHIVE_V2_POH_FILE,
                total_size,
                chunk_bytes,
            ),
            frame: Vec::new(),
            schema: PohRecordSchema::default(),
            next_frame_index: 0,
        };
        while stream.next_frame_index < range.start {
            stream.skip_one_frame()?;
        }
        Ok(stream)
    }

    fn read_frame_length(&mut self, frame_index: usize) -> Result<Option<usize>> {
        let mut value = 0u32;
        let mut prefix_len = 0usize;
        for shift in [0u32, 7, 14, 21, 28] {
            let mut byte = [0u8; 1];
            let read = self.reader.read(&mut byte)?;
            if read == 0 {
                if prefix_len == 0 {
                    return Ok(None);
                }
                bail!("PoH frame {frame_index} has a truncated length prefix");
            }
            prefix_len += 1;
            let payload = u32::from(byte[0] & 0x7f);
            if shift == 28 && payload > 0x0f {
                bail!("PoH frame {frame_index} length overflows u32");
            }
            value |= payload << shift;
            if byte[0] & 0x80 == 0 {
                if prefix_len > 1 && payload == 0 {
                    bail!("PoH frame {frame_index} has a non-canonical length prefix");
                }
                let length = value as usize;
                anyhow::ensure!(
                    length <= MAX_POH_FRAME_BYTES,
                    "PoH frame {frame_index} length {length} exceeds {MAX_POH_FRAME_BYTES}"
                );
                return Ok(Some(length));
            }
        }
        bail!("PoH frame {frame_index} length prefix is too long")
    }

    fn skip_one_frame(&mut self) -> Result<()> {
        let idx = self.next_frame_index;
        let length = self
            .read_frame_length(idx)?
            .ok_or_else(|| anyhow!("poh.wincode ended before block {idx}"))?;
        self.frame.resize(length, 0);
        self.reader.read_exact(&mut self.frame)?;
        self.next_frame_index += 1;
        Ok(())
    }

    fn next_decoded_block(&mut self) -> Result<PrefetchedPohBlock> {
        let idx = self.next_frame_index;
        let length = self
            .read_frame_length(idx)?
            .ok_or_else(|| anyhow!("poh.wincode ended early at block {idx}"))?;
        self.frame.resize(length, 0);
        self.reader.read_exact(&mut self.frame)?;
        self.next_frame_index += 1;

        let record = deserialize_archive_v2_poh_record_with_schema(&self.frame, &mut self.schema)
            .map_err(|err| anyhow!("decode poh.wincode block {idx}: {err}"))?;
        let mut total_tx_count = 0u32;
        let mut entries = Vec::with_capacity(record.entries.len());
        for entry in record.entries {
            total_tx_count = total_tx_count
                .checked_add(entry.tx_count)
                .context("PoH cumulative transaction_count overflow")?;
            entries.push(PrefetchedPohEntry {
                tx_count: entry.tx_count,
                num_hashes: entry.num_hashes,
                hash: entry.hash,
            });
        }
        Ok(PrefetchedPohBlock {
            block_id: record.block_id,
            slot: record.slot,
            total_tx_count,
            entries,
        })
    }
}

fn encode_prefetched_poh_entries(
    poh_block: &PrefetchedPohBlock,
    expected_block_id: u32,
    expected_slot: u64,
    expected_tx_count: u32,
    block_time: Option<i64>,
    entries_out: &mut Vec<u8>,
) -> Result<u64> {
    anyhow::ensure!(
        poh_block.block_id == expected_block_id && poh_block.slot == expected_slot,
        "poh.wincode frame has (block_id={}, slot={}), expected ({expected_block_id}, {expected_slot})",
        poh_block.block_id,
        poh_block.slot
    );
    anyhow::ensure!(
        poh_block.total_tx_count == expected_tx_count,
        "PoH entries at slot {expected_slot} sum to {} transactions, block has {expected_tx_count}",
        poh_block.total_tx_count
    );
    let mut cumulative_tx = 0u32;
    for (entry_idx, entry) in poh_block.entries.iter().enumerate() {
        let entry_index = u32::try_from(entry_idx).context("PoH entry_index exceeds u32")?;
        encode_entry_row(
            entries_out,
            expected_slot,
            entry_index,
            block_time,
            cumulative_tx,
            entry.tx_count,
            entry.num_hashes,
            &entry.hash,
        );
        cumulative_tx += entry.tx_count;
    }
    Ok(poh_block.entries.len() as u64)
}

#[derive(Clone, Copy, Debug)]
enum TableKind {
    Transactions,
    BlocksMetadata,
    Entries,
}

impl TableKind {
    fn table_name<'a>(self, args: &'a SuperbankArgs) -> &'a str {
        match self {
            Self::Transactions => &args.transactions_table,
            Self::BlocksMetadata => &args.blocks_metadata_table,
            Self::Entries => &args.entries_table,
        }
    }

    fn insert_columns(self) -> &'static str {
        match self {
            Self::Transactions => concat!(
                "signature,slot,slot_idx,block_time,message_hash,is_vote,tx_version,",
                "tx_config_priority_fee,tx_config_compute_unit_limit,",
                "tx_config_loaded_accounts_data_size_limit,tx_config_heap_size,",
                "tx_signatures,tx_num_required_signatures,tx_num_readonly_signed_accounts,",
                "tx_num_readonly_unsigned_accounts,tx_account_keys,tx_recent_blockhash,",
                "tx_instructions_program_id_index,tx_instructions_accounts,tx_instructions_data,",
                "tx_address_table_lookups_present,tx_address_table_lookup_account_key,",
                "tx_address_table_lookup_writable_indexes,tx_address_table_lookup_readonly_indexes,",
                "meta_status_ok,meta_err,meta_fee,meta_pre_balances,meta_post_balances,",
                "meta_inner_instructions_present,meta_inner_instructions_index,",
                "meta_inner_instructions_program_id_index,meta_inner_instructions_accounts,",
                "meta_inner_instructions_data,meta_inner_instructions_stack_height,",
                "meta_log_messages_present,meta_log_messages,",
                "meta_pre_token_balances_present,meta_pre_token_account_index,meta_pre_token_mint,",
                "meta_pre_token_owner,meta_pre_token_program_id,meta_pre_token_amount,",
                "meta_pre_token_decimals,meta_pre_token_ui_amount,meta_pre_token_ui_amount_string,",
                "meta_post_token_balances_present,meta_post_token_account_index,meta_post_token_mint,",
                "meta_post_token_owner,meta_post_token_program_id,meta_post_token_amount,",
                "meta_post_token_decimals,meta_post_token_ui_amount,meta_post_token_ui_amount_string,",
                "meta_rewards_present,meta_reward_pubkey,meta_reward_lamports,",
                "meta_reward_post_balance,meta_reward_type,meta_reward_commission,",
                "meta_reward_commission_bps,meta_loaded_addresses_writable,",
                "meta_loaded_addresses_readonly,meta_return_data_present,",
                "meta_return_data_program_id,meta_return_data_data,",
                "meta_compute_units_consumed,meta_cost_units"
            ),
            Self::BlocksMetadata => concat!(
                "slot,parent_slot,blockhash,parent_blockhash,block_time,block_height,",
                "executed_transaction_count,entry_count,rewards_present,rewards_pubkey,",
                "rewards_lamports,rewards_post_balance,rewards_type,rewards_commission,",
                "rewards_commission_bps,rewards_num_partitions"
            ),
            Self::Entries => concat!(
                "slot,entry_index,block_time,starting_transaction_index,",
                "transaction_count,num_hashes,hash"
            ),
        }
    }
}

struct OutboundBatch {
    table: TableKind,
    payload: Vec<u8>,
}

struct ClickHouseHttpPool {
    sender: Option<mpsc::SyncSender<OutboundBatch>>,
    handles: Vec<thread::JoinHandle<Result<()>>>,
    batches_sent: Arc<AtomicU64>,
    wire_bytes_sent: Arc<AtomicU64>,
}

fn encode_basic_auth(user: &str, password: Option<&str>) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let raw = format!("{user}:{}", password.unwrap_or(""));
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(6 + bytes.len().div_ceil(3) * 4);
    out.push_str("Basic ");
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8) | (bytes[i + 2] as u32);
        out.push(B64[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64[((n >> 6) & 0x3f) as usize] as char);
        out.push(B64[(n & 0x3f) as usize] as char);
        i += 3;
    }
    let rem = bytes.len() - i;
    if rem == 1 {
        let n = (bytes[i] as u32) << 16;
        out.push(B64[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64[((n >> 12) & 0x3f) as usize] as char);
        out.push_str("==");
    } else if rem == 2 {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8);
        out.push(B64[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64[((n >> 6) & 0x3f) as usize] as char);
        out.push('=');
    }
    out
}

impl ClickHouseHttpPool {
    fn spawn(args: &SuperbankArgs) -> Result<Self> {
        let base_url_str = args
            .clickhouse_url
            .as_deref()
            .expect("ClickHouse URL checked")
            .trim_end_matches('/');
        let parsed = Url::parse(base_url_str)
            .with_context(|| format!("Invalid ClickHouse URL {base_url_str}"))?;
        let base_path = {
            let p = parsed.path().trim_end_matches('/');
            if p.is_empty() { "/" } else { p }
        }
        .to_owned();
        let client =
            HttpJsonClient::new(&parsed, Duration::from_secs(15), Duration::from_secs(120))
                .map_err(|err| anyhow!("Cannot build ClickHouse HTTP client: {err}"))?;
        let auth_header = args
            .clickhouse_user
            .as_deref()
            .map(|user| encode_basic_auth(user, args.clickhouse_password.as_deref()));

        // Probe ClickHouse connectivity upfront before starting a multi-gigabyte archive scan.
        let ping_target = if base_path == "/" {
            "/?query=SELECT%201".to_owned()
        } else {
            format!("{base_path}/?query=SELECT%201")
        };
        let (status, resp_body) = client
            .send_bounded(
                "GET",
                &ping_target,
                auth_header.as_deref(),
                &[],
                None,
                64 * 1024,
            )
            .with_context(|| format!("Cannot connect to ClickHouse at {base_url_str}"))?;
        if !(200..300).contains(&status) {
            let body = String::from_utf8_lossy(&resp_body);
            bail!("ClickHouse readiness check failed with HTTP {status}: {body}");
        }

        let (tx, rx) = mpsc::sync_channel::<OutboundBatch>(args.inflight_batches * 2);
        let shared_rx = Arc::new(Mutex::new(rx));
        let batches_sent = Arc::new(AtomicU64::new(0));
        let wire_bytes_sent = Arc::new(AtomicU64::new(0));
        let mut handles = Vec::with_capacity(args.inflight_batches);

        for _ in 0..args.inflight_batches {
            let rx = Arc::clone(&shared_rx);
            let client = client.clone();
            let base_path = base_path.clone();
            let auth_header = auth_header.clone();
            let args_cloned = args.clone();
            let batches_sent = Arc::clone(&batches_sent);
            let wire_bytes_sent = Arc::clone(&wire_bytes_sent);
            handles.push(thread::spawn(move || {
                loop {
                    let batch = {
                        let guard = rx.lock().expect("ClickHouse batch queue mutex");
                        guard.recv()
                    };
                    let Ok(batch) = batch else {
                        return Ok(());
                    };
                    let table_name = batch.table.table_name(&args_cloned);
                    let columns = batch.table.insert_columns();
                    let query = format!(
                        "INSERT INTO {}.{} ({columns}) FORMAT RowBinary",
                        args_cloned.database, table_name
                    );
                    let prefix = if base_path == "/" {
                        ""
                    } else {
                        base_path.as_str()
                    };
                    let target = format!(
                        "{prefix}/?async_insert={}&wait_for_async_insert={}&query={}",
                        u8::from(args_cloned.async_insert),
                        u8::from(args_cloned.wait_for_async_insert),
                        url_encode_query(&query),
                    );
                    let body = if args_cloned.http_zstd {
                        zstd::bulk::compress(&batch.payload, 1)
                            .context("compress RowBinary batch with zstd")?
                    } else {
                        batch.payload
                    };
                    send_with_retries(
                        &client,
                        &target,
                        &body,
                        args_cloned.http_zstd,
                        auth_header.as_deref(),
                        args_cloned.retry_max,
                    )?;
                    batches_sent.fetch_add(1, Ordering::Relaxed);
                    wire_bytes_sent.fetch_add(body.len() as u64, Ordering::Relaxed);
                }
            }));
        }

        Ok(Self {
            sender: Some(tx),
            handles,
            batches_sent,
            wire_bytes_sent,
        })
    }

    fn submit(&self, batch: OutboundBatch) -> Result<()> {
        self.sender
            .as_ref()
            .expect("ClickHouse pool active")
            .send(batch)
            .map_err(|_| anyhow!("ClickHouse HTTP worker terminated early"))
    }

    fn finish(mut self) -> Result<(u64, u64)> {
        self.sender.take();
        let mut first_err = None;
        for handle in self.handles {
            match handle.join() {
                Ok(Ok(())) => {}
                Ok(Err(err)) if first_err.is_none() => first_err = Some(err),
                Ok(Err(_)) => {}
                Err(_) if first_err.is_none() => {
                    first_err = Some(anyhow!("ClickHouse HTTP worker panicked"))
                }
                Err(_) => {}
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok((
            self.batches_sent.load(Ordering::Relaxed),
            self.wire_bytes_sent.load(Ordering::Relaxed),
        ))
    }
}

fn url_encode_query(query: &str) -> String {
    let mut out = String::with_capacity(query.len() + 16);
    for byte in query.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => out.push(byte as char),
            b' ' => out.push_str("%20"),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn send_with_retries(
    client: &HttpJsonClient,
    request_target: &str,
    body: &[u8],
    http_zstd: bool,
    authorization: Option<&str>,
    retry_max: u32,
) -> Result<()> {
    let headers: &[(&str, &str)] = if http_zstd {
        &[
            ("Content-Type", "application/octet-stream"),
            ("Content-Encoding", "zstd"),
        ]
    } else {
        &[("Content-Type", "application/octet-stream")]
    };
    let mut attempt = 0u32;
    loop {
        match client.send_bounded(
            "POST",
            request_target,
            authorization,
            headers,
            Some(body),
            256 * 1024,
        ) {
            Ok((status, _)) if (200..300).contains(&status) => return Ok(()),
            Ok((status, resp_body)) => {
                let text = String::from_utf8_lossy(&resp_body);
                let retryable = status >= 500 || status == 429;
                if !retryable || attempt >= retry_max {
                    bail!("ClickHouse INSERT failed with HTTP {status}: {text}");
                }
            }
            Err(err) => {
                if attempt >= retry_max {
                    return Err(anyhow!("ClickHouse HTTP INSERT request failed: {err}"));
                }
            }
        }
        attempt += 1;
        let backoff_ms = (100u64 << attempt.min(5)).min(3_000);
        thread::sleep(Duration::from_millis(backoff_ms));
    }
}

struct TableBuffer {
    table: TableKind,
    bytes: Vec<u8>,
    rows: usize,
    max_rows: usize,
    max_bytes: usize,
    file: Option<BufWriter<File>>,
}

impl TableBuffer {
    fn new(
        table: TableKind,
        max_rows: usize,
        max_bytes: usize,
        file: Option<BufWriter<File>>,
    ) -> Self {
        Self {
            table,
            bytes: Vec::with_capacity(max_bytes.min(8 << 20)),
            rows: 0,
            max_rows,
            max_bytes,
            file,
        }
    }

    fn append(
        &mut self,
        row_bytes: &[u8],
        row_count: usize,
        ch_pool: Option<&ClickHouseHttpPool>,
    ) -> Result<()> {
        if row_count == 0 && row_bytes.is_empty() {
            return Ok(());
        }
        if let Some(writer) = &mut self.file {
            writer.write_all(row_bytes)?;
        }
        if ch_pool.is_some() {
            self.bytes.extend_from_slice(row_bytes);
            self.rows += row_count;
            if self.rows >= self.max_rows || self.bytes.len() >= self.max_bytes {
                self.flush_clickhouse(ch_pool)?;
            }
        }
        Ok(())
    }

    fn flush_clickhouse(&mut self, ch_pool: Option<&ClickHouseHttpPool>) -> Result<()> {
        if self.bytes.is_empty() {
            self.rows = 0;
            return Ok(());
        }
        if let Some(pool) = ch_pool {
            let next_cap = self.max_bytes.min(8 << 20);
            let payload = std::mem::replace(&mut self.bytes, Vec::with_capacity(next_cap));
            self.rows = 0;
            pool.submit(OutboundBatch {
                table: self.table,
                payload,
            })?;
        } else {
            self.bytes.clear();
            self.rows = 0;
        }
        Ok(())
    }

    fn finish(&mut self, ch_pool: Option<&ClickHouseHttpPool>) -> Result<()> {
        self.flush_clickhouse(ch_pool)?;
        if let Some(writer) = &mut self.file {
            writer.flush()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct ProjectedReward {
    pubkey: [u8; 32],
    lamports: i64,
    post_balance: u64,
    reward_type: i32,
    commission: Option<u8>,
}

struct ProjectedSuperbankBlock {
    block_id: u32,
    slot: u64,
    parent_slot: u64,
    blockhash: [u8; 32],
    parent_blockhash: [u8; 32],
    block_time: Option<i64>,
    block_height: Option<u64>,
    tx_count: u32,
    signature_count: u64,
    rewards_present: bool,
    rewards_num_partitions: Option<u64>,
    rewards: Vec<ProjectedReward>,
    transactions_rowbinary: Vec<u8>,
}

#[derive(Clone, Copy)]
struct ProgramB58Slot {
    id: u32,
    len: u8,
    bytes: [u8; five8::BASE58_ENCODED_32_MAX_LEN],
}

impl Default for ProgramB58Slot {
    fn default() -> Self {
        Self {
            id: 0,
            len: 0,
            bytes: [0u8; five8::BASE58_ENCODED_32_MAX_LEN],
        }
    }
}

struct ProgramB58Cache {
    slots: [ProgramB58Slot; PROGRAM_B58_CACHE_SLOTS],
}

impl Default for ProgramB58Cache {
    fn default() -> Self {
        Self {
            slots: [ProgramB58Slot::default(); PROGRAM_B58_CACHE_SLOTS],
        }
    }
}

impl ProgramB58Cache {
    #[inline]
    fn encode_program<'a>(
        &'a mut self,
        resolver: &dyn PubkeyResolver,
        pid: ProgramId,
        raw_buf: &'a mut [u8; five8::BASE58_ENCODED_32_MAX_LEN],
    ) -> &'a str {
        if let CompactPubkey::Id(id) = pid {
            let slot_idx = (id as usize).wrapping_mul(2654435761) & (PROGRAM_B58_CACHE_SLOTS - 1);
            if self.slots[slot_idx].id == id && self.slots[slot_idx].len > 0 {
                let slot = &self.slots[slot_idx];
                let len = usize::from(slot.len);
                return std::str::from_utf8(&slot.bytes[..len]).expect("five8 ASCII");
            }
            let raw = resolver
                .resolve_pubkey(id)
                .unwrap_or_else(|| panic!("ProgramId registry {id} cannot be resolved"));
            let mut bytes = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
            let len = five8::encode_32(&raw, &mut bytes);
            self.slots[slot_idx] = ProgramB58Slot { id, len, bytes };
            let slot = &self.slots[slot_idx];
            return std::str::from_utf8(&slot.bytes[..usize::from(len)]).expect("five8 ASCII");
        }
        let raw = pid
            .resolve(resolver)
            .unwrap_or_else(|| panic!("ProgramId {pid:?} cannot be resolved"));
        let len = usize::from(five8::encode_32(&raw, raw_buf));
        std::str::from_utf8(&raw_buf[..len]).expect("five8 ASCII")
    }
}

struct WorkerScratch<'a, S: RangeSource> {
    sparse_resolver: SparseWorkerResolver<'a, S>,
    signature_bytes: Vec<u8>,
    static_keys: Vec<[u8; 32]>,
    ix_data_arena: Vec<u8>,
    ix_spans: Vec<(usize, usize)>,
    signed_msg_buf: Vec<u8>,
    log_scratch: String,
    program_b58: ProgramB58Cache,
    numbers: itoa::Buffer,
}

fn run_with_reader<S: RangeSource + Sync>(
    reader: &ArchiveReader<S>,
    args: &SuperbankArgs,
    setup_started: Instant,
    _total_started: Instant,
) -> Result<(OrderedParallelBlockStats, RunCounters)> {
    anyhow::ensure!(
        reader.signatures_available(),
        "signatures.bin is required to populate Superbank transactions"
    );
    let range = select_block_range(reader, args)?;
    let first_slot = reader.index().rows.get(range.start).map(|row| row.slot);
    let last_slot = range
        .end
        .checked_sub(1)
        .and_then(|idx| reader.index().rows.get(idx))
        .map(|row| row.slot);

    let poh_available = reader.file_size(ARCHIVE_V2_POH_FILE).is_some();
    if args.require_entries && !poh_available {
        bail!(
            "poh.wincode is not available for epoch {} (--require-entries was set)",
            args.epoch
        );
    }
    let read_poh = !args.skip_entries && poh_available && !range.is_empty();
    let expected_txs: u64 = reader.index().rows[range.clone()]
        .iter()
        .map(|row| u64::from(row.tx_count))
        .sum();
    let is_full_epoch_scan =
        range.start == 0 && range.end == reader.index().rows.len() && !range.is_empty();
    let want_dense_registry = args.full_registry_limit_mib > 0
        && (is_full_epoch_scan || expected_txs >= FULL_REGISTRY_MIN_TRANSACTIONS);

    let (dense_registry, blockhashes, vote_hashes) = thread::scope(
        |scope| -> Result<(
            Option<Arc<DensePubkeyTable>>,
            BlockhashResolver,
            Option<VoteHashRegistry>,
        )> {
            let dense_handle = scope.spawn(|| -> Result<Option<Arc<DensePubkeyTable>>> {
                if want_dense_registry {
                    DensePubkeyTable::try_load_parallel(
                        reader,
                        args.full_registry_limit_mib,
                        args.threads,
                    )
                } else {
                    Ok(None)
                }
            });
            let bh_handle = scope.spawn(|| load_blockhash_resolver(reader, range.end));
            let vh_handle = scope.spawn(|| load_vote_hash_registry(reader, range.end));
            let dense = dense_handle
                .join()
                .map_err(|_| anyhow!("dense registry setup thread panicked"))??;
            let bh = bh_handle
                .join()
                .map_err(|_| anyhow!("blockhash setup thread panicked"))??;
            let vh = vh_handle
                .join()
                .map_err(|_| anyhow!("vote hash setup thread panicked"))??;
            Ok((dense, bh, vh))
        },
    )?;

    let shared_pages = SharedRegistryPageTable::new(reader.registry_entries());
    let registry_mode = if dense_registry.is_some() {
        "dense-shared"
    } else {
        "shared-pages"
    };

    let (sig_start_byte, sig_end_byte) = if range.is_empty() {
        (0u64, 0u64)
    } else {
        let first = &reader.index().rows[range.start];
        let last = &reader.index().rows[range.end - 1];
        let start_byte = first
            .first_signature_ordinal
            .checked_mul(SIGNATURE_BYTES as u64)
            .context("first signature byte offset overflow")?;
        let end_byte = last
            .first_signature_ordinal
            .checked_add(u64::from(last.signature_count))
            .and_then(|ord| ord.checked_mul(SIGNATURE_BYTES as u64))
            .context("end signature byte offset overflow")?;
        (start_byte, end_byte)
    };
    let is_net = is_network_reader(reader);
    let sig_cache =
        SignatureWindowCache::new(reader.source(), is_net, sig_start_byte, sig_end_byte);

    let ch_pool = if !args.benchmark_only && args.clickhouse_url.is_some() {
        Some(ClickHouseHttpPool::spawn(args)?)
    } else {
        None
    };

    let (tx_file, block_file, entry_file) = if let Some(dir) = &args.output_dir {
        fs::create_dir_all(dir)
            .with_context(|| format!("Cannot create output directory {}", dir.display()))?;
        let open_out = |name: &str| -> Result<BufWriter<File>> {
            let path = dir.join(name);
            let file =
                File::create(&path).with_context(|| format!("Cannot create {}", path.display()))?;
            Ok(BufWriter::with_capacity(8 << 20, file))
        };
        (
            Some(open_out("transactions.rowbinary")?),
            Some(open_out("blocks_metadata.rowbinary")?),
            if read_poh {
                Some(open_out("entries.rowbinary")?)
            } else {
                None
            },
        )
    } else {
        (None, None, None)
    };

    let mut tx_buf = TableBuffer::new(
        TableKind::Transactions,
        args.flush_max_rows,
        args.flush_max_bytes,
        tx_file,
    );
    let mut blocks_buf = TableBuffer::new(
        TableKind::BlocksMetadata,
        args.flush_max_rows,
        args.flush_max_bytes,
        block_file,
    );
    let mut entries_buf = TableBuffer::new(
        TableKind::Entries,
        args.flush_max_rows,
        args.flush_max_bytes,
        entry_file,
    );

    let mut parallel_config = OrderedParallelBlockConfig {
        decode_workers: args.threads,
        compressed_buffer_count: if local_archive_path(args).is_none() {
            MAX_ORDERED_PARALLEL_COMPRESSED_BUFFERS
        } else {
            args.threads.clamp(1, 4)
        },
        max_blocks_per_batch: 128,
        uncompressed_batch_budget_bytes: 64 * 1024 * 1024,
        retained_decompressed_bytes_per_worker: (32 * 1024 * 1024).min(
            blockzilla_compact_v2_reader::MAX_ORDERED_PARALLEL_RETAINED_DECOMPRESSED_BYTES
                / args.threads,
        ),
        discard_rewards: false,
        ..OrderedParallelBlockConfig::default()
    };
    if local_archive_path(args).is_none() {
        let mut net = NetworkInputConfig::default();
        net.workers = args.http_requests.unwrap_or(32);
        let default_range_mib = if is_full_epoch_scan { 16 } else { 4 };
        net.range_bytes = args.http_range_mib.unwrap_or(default_range_mib) * 1024 * 1024;
        net.max_buffer_bytes = (net.workers * net.range_bytes).clamp(
            net.range_bytes,
            blockzilla_compact_v2_reader::MAX_NETWORK_INPUT_BUFFER_BYTES,
        );
        parallel_config.network_input = Some(net);
    } else if args.read_concurrency > 1 {
        parallel_config.network_input = Some(NetworkInputConfig {
            workers: usize::from(args.read_concurrency),
            ..NetworkInputConfig::default()
        });
    }

    let setup_duration = setup_started.elapsed();
    eprintln!(
        "Superbank pipeline ready in {:.2}s (blocks={}..{}, workers={}, registry={}, poh_entries={})",
        setup_duration.as_secs_f64(),
        range.start,
        range.end,
        args.threads,
        registry_mode,
        read_poh,
    );

    let scan_started = Instant::now();
    let mut last_report = Instant::now();
    let expected_blocks = (range.end - range.start) as u64;
    let mut blocks_done = 0u64;
    let mut total_txs = 0u64;
    let mut total_entries = 0u64;
    let mut total_sigs = 0u64;
    let mut total_tx_bytes = 0u64;
    let mut total_block_meta_bytes = 0u64;
    let mut total_entry_bytes = 0u64;
    let mut block_meta_scratch = Vec::with_capacity(4096);
    let mut entries_scratch = Vec::with_capacity(64 * 1024);
    let vote_program_id = vote_program_pubkey();

    let stats = thread::scope(|scope| -> Result<OrderedParallelBlockStats> {
        let sig_prefetch_workers = if sig_end_byte > sig_start_byte {
            SIGNATURE_PREFETCH_WORKERS.min(sig_cache.total_windows as usize)
        } else {
            0
        };
        let mut sig_handles = Vec::with_capacity(sig_prefetch_workers);
        for _ in 0..sig_prefetch_workers {
            sig_handles.push(scope.spawn(|| sig_cache.prefetch_loop()));
        }

        let (poh_rx, poh_handle) = if read_poh {
            let (tx, rx) = mpsc::sync_channel::<Result<PrefetchedPohBlock>>(2_048);
            let range_for_poh = range.clone();
            let handle = scope.spawn(move || {
                let mut stream = match PohSidecarStream::open(reader, &range_for_poh) {
                    Ok(s) => s,
                    Err(err) => {
                        let _ = tx.send(Err(err));
                        return;
                    }
                };
                for _ in range_for_poh.start..range_for_poh.end {
                    match stream.next_decoded_block() {
                        Ok(decoded) => {
                            if tx.send(Ok(decoded)).is_err() {
                                return;
                            }
                        }
                        Err(err) => {
                            let _ = tx.send(Err(err));
                            return;
                        }
                    }
                }
            });
            (Some(rx), Some(handle))
        } else {
            (None, None)
        };

        let scan_res = reader
            .process_borrowed_blocks_parallel_ordered::<_, _, PipelineError, _, _, _>(
                range.clone(),
                parallel_config,
                |_| {
                    Ok(WorkerScratch {
                        sparse_resolver: SparseWorkerResolver::new(
                            reader,
                            Arc::clone(&shared_pages),
                        ),
                        signature_bytes: Vec::new(),
                        static_keys: Vec::with_capacity(64),
                        ix_data_arena: Vec::with_capacity(4096),
                        ix_spans: Vec::with_capacity(16),
                        signed_msg_buf: Vec::with_capacity(2048),
                        log_scratch: String::with_capacity(256),
                        program_b58: ProgramB58Cache::default(),
                        numbers: itoa::Buffer::new(),
                    })
                },
                |worker, sequence, block| {
                    project_superbank_block(
                        reader,
                        dense_registry.as_deref(),
                        &blockhashes,
                        vote_hashes.as_ref(),
                        &sig_cache,
                        &vote_program_id,
                        args,
                        worker,
                        sequence,
                        block,
                    )
                },
                |_sequence, projected| {
                    if let Some(index_row) = reader.index().rows.get(projected.block_id as usize) {
                        let end_sig_byte = index_row
                            .first_signature_ordinal
                            .saturating_add(u64::from(index_row.signature_count))
                            .saturating_mul(SIGNATURE_BYTES as u64);
                        sig_cache.release_windows_before(end_sig_byte);
                    }

                    entries_scratch.clear();
                    let entry_count = if let Some(rx) = &poh_rx {
                        let poh_block = rx
                            .recv()
                            .map_err(|_| anyhow!("PoH background stream ended unexpectedly"))??;
                        encode_prefetched_poh_entries(
                            &poh_block,
                            projected.block_id,
                            projected.slot,
                            projected.tx_count,
                            projected.block_time,
                            &mut entries_scratch,
                        )?
                    } else {
                        0
                    };

                    block_meta_scratch.clear();
                    encode_blocks_metadata_row(&mut block_meta_scratch, &projected, entry_count);

                    total_txs += u64::from(projected.tx_count);
                    total_entries += entry_count;
                    total_sigs += projected.signature_count;
                    total_tx_bytes += projected.transactions_rowbinary.len() as u64;
                    total_block_meta_bytes += block_meta_scratch.len() as u64;
                    total_entry_bytes += entries_scratch.len() as u64;
                    blocks_done += 1;

                    tx_buf.append(
                        &projected.transactions_rowbinary,
                        projected.tx_count as usize,
                        ch_pool.as_ref(),
                    )?;
                    blocks_buf.append(&block_meta_scratch, 1, ch_pool.as_ref())?;
                    if entry_count > 0 {
                        entries_buf.append(
                            &entries_scratch,
                            entry_count as usize,
                            ch_pool.as_ref(),
                        )?;
                    }

                    if last_report.elapsed().as_secs() >= 3 {
                        let elapsed = scan_started.elapsed().as_secs_f64().max(1e-9);
                        eprintln!(
                            "Processed {blocks_done}/{expected_blocks} blocks, {total_txs} txs ({:.0} tx/s), {total_entries} entries in {:.1}s",
                            total_txs as f64 / elapsed,
                            elapsed,
                        );
                        last_report = Instant::now();
                    }
                    Ok(())
                },
            )
            .map_err(|err| err.0);

        sig_cache.stop();
        drop(poh_rx);
        for handle in sig_handles {
            let _ = handle.join();
        }
        if let Some(handle) = poh_handle {
            let _ = handle.join();
        }
        scan_res
    })?;

    let scan_duration = scan_started.elapsed();
    let flush_started = Instant::now();
    tx_buf.finish(ch_pool.as_ref())?;
    blocks_buf.finish(ch_pool.as_ref())?;
    entries_buf.finish(ch_pool.as_ref())?;
    let (clickhouse_batches_sent, clickhouse_wire_bytes_sent) = match ch_pool {
        Some(pool) => pool.finish()?,
        None => (0, 0),
    };
    let sink_flush_duration = flush_started.elapsed();

    Ok((
        stats,
        RunCounters {
            first_block: range.start,
            first_slot,
            last_slot,
            registry_mode,
            poh_entries_available: read_poh,
            transactions: total_txs,
            blocks_metadata_rows: blocks_done,
            entry_rows: total_entries,
            signatures_read: total_sigs,
            transactions_rowbinary_bytes: total_tx_bytes,
            blocks_metadata_rowbinary_bytes: total_block_meta_bytes,
            entries_rowbinary_bytes: total_entry_bytes,
            clickhouse_batches_sent,
            clickhouse_wire_bytes_sent,
            setup_duration,
            scan_duration,
            sink_flush_duration,
        },
    ))
}

#[allow(clippy::too_many_arguments)]
fn project_superbank_block<S: RangeSource>(
    reader: &ArchiveReader<S>,
    dense_registry: Option<&DensePubkeyTable>,
    blockhashes: &BlockhashResolver,
    vote_hashes: Option<&VoteHashRegistry>,
    sig_cache: &SignatureWindowCache<'_, S>,
    vote_program_id: &[u8; 32],
    args: &SuperbankArgs,
    worker: &mut WorkerScratch<'_, S>,
    sequence: usize,
    block: BorrowedDecodedBlock<'_>,
) -> std::result::Result<ProjectedSuperbankBlock, PipelineError> {
    let WorkerScratch {
        sparse_resolver,
        signature_bytes,
        static_keys,
        ix_data_arena,
        ix_spans,
        signed_msg_buf,
        log_scratch,
        program_b58,
        numbers,
    } = worker;
    let resolver: &dyn PubkeyResolver = match dense_registry {
        Some(dense) => dense,
        None => sparse_resolver,
    };
    let index_row = block.index_row;
    let header = block.header();
    if index_row.block_id as usize != sequence
        || header.slot != index_row.slot
        || block.tx_count() != index_row.tx_count
        || block.tx_rows_len() != index_row.tx_count as usize
    {
        return Err(
            anyhow!("block {sequence} header or transaction count differs from index row").into(),
        );
    }

    let blockhash_id = i32::try_from(header.blockhash_id)
        .map_err(|_| anyhow!("block {sequence} blockhash_id overflows i32"))?;
    let blockhash = blockhashes
        .resolve(blockhash_id)
        .map_err(|err| anyhow!("resolve block {sequence} blockhash: {err}"))?;
    let parent_blockhash = if header.slot == 0 {
        [0u8; 32]
    } else {
        blockhashes
            .resolve_header_previous(header.blockhash_id, header.previous_blockhash_id)
            .map_err(|err| anyhow!("resolve block {sequence} parent_blockhash: {err}"))?
    };

    let (rewards_present, rewards_num_partitions, rewards) = match &header.rewards {
        None => (false, None, Vec::new()),
        Some(hot_rewards) => {
            let mut decoded = Vec::with_capacity(hot_rewards.decoded.len());
            for reward in &hot_rewards.decoded {
                let pubkey = reward.pubkey.resolve(resolver).ok_or_else(|| {
                    anyhow!("invalid reward pubkey reference in slot {}", index_row.slot)
                })?;
                decoded.push(ProjectedReward {
                    pubkey,
                    lamports: reward.lamports,
                    post_balance: reward.post_balance,
                    reward_type: reward.reward_type,
                    commission: reward.commission,
                });
            }
            (true, hot_rewards.num_partitions, decoded)
        }
    };

    let sig_byte_len = usize::try_from(index_row.signature_count)
        .ok()
        .and_then(|count| count.checked_mul(SIGNATURE_BYTES))
        .ok_or_else(|| anyhow!("block {sequence} signature byte length overflow"))?;
    let sig_byte_offset = index_row
        .first_signature_ordinal
        .checked_mul(SIGNATURE_BYTES as u64)
        .ok_or_else(|| anyhow!("block {sequence} signature offset overflow"))?;
    sig_cache.read_exact_into(sig_byte_offset, sig_byte_len, signature_bytes)?;

    let mut tx_rowbinary = Vec::with_capacity((index_row.tx_count as usize).saturating_mul(640));
    let mut sig_cursor = 0usize;
    let messages_lane = block.message_bytes();
    let metadata_lane = block.metadata_bytes();

    for row in block.tx_rows() {
        if row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK != 0 {
            return Err(anyhow!(
                "slot {} tx {} uses unsupported raw transaction fallback",
                index_row.slot,
                row.tx_index
            )
            .into());
        }
        if row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK != 0 {
            return Err(anyhow!(
                "slot {} tx {} uses unsupported raw metadata fallback",
                index_row.slot,
                row.tx_index
            )
            .into());
        }

        let msg_slice = checked_lane_slice(
            messages_lane,
            row.message_offset,
            row.message_len,
            "message",
            index_row.slot,
            row.tx_index,
        )?;
        let message = reader.decode_message(msg_slice).map_err(|err| {
            anyhow!(
                "decode message at slot {} tx {}: {err}",
                index_row.slot,
                row.tx_index
            )
        })?;

        let (msg_header, compact_keys, compact_recent_bh, instructions) = message_parts(&message);
        if row.signature_count != msg_header.num_required_signatures {
            return Err(anyhow!(
                "slot {} tx {} has {} sidecar signatures, message requires {}",
                index_row.slot,
                row.tx_index,
                row.signature_count,
                msg_header.num_required_signatures
            )
            .into());
        }
        let tx_sig_bytes = usize::from(row.signature_count) * SIGNATURE_BYTES;
        let sig_end = sig_cursor
            .checked_add(tx_sig_bytes)
            .filter(|end| *end <= signature_bytes.len())
            .ok_or_else(|| {
                anyhow!(
                    "slot {} tx {} signature slice exceeds block signature buffer",
                    index_row.slot,
                    row.tx_index
                )
            })?;
        let tx_sig_raw = &signature_bytes[sig_cursor..sig_end];
        sig_cursor = sig_end;

        static_keys.clear();
        static_keys.reserve(compact_keys.len());
        for key_ref in compact_keys {
            let key = key_ref.resolve(resolver).ok_or_else(|| {
                anyhow!(
                    "invalid account pubkey reference at slot {} tx {}",
                    index_row.slot,
                    row.tx_index
                )
            })?;
            static_keys.push(key);
        }

        let recent_blockhash = match compact_recent_bh {
            OwnedCompactRecentBlockhash::Id(id) => blockhashes.resolve(*id).map_err(|err| {
                anyhow!(
                    "resolve recent_blockhash at slot {} tx {}: {err}",
                    index_row.slot,
                    row.tx_index
                )
            })?,
            OwnedCompactRecentBlockhash::Nonce(hash) => *hash,
        };

        let resolved_lookups = match &message {
            ArchiveV2HotMessagePayload::Legacy(_) | ArchiveV2HotMessagePayload::V1(_) => Vec::new(),
            ArchiveV2HotMessagePayload::V0(v0) => {
                let mut lookups = Vec::with_capacity(v0.address_table_lookups.len());
                for lookup in &v0.address_table_lookups {
                    let account_key = lookup.account_key.resolve(resolver).ok_or_else(|| {
                        anyhow!(
                            "invalid lookup table pubkey at slot {} tx {}",
                            index_row.slot,
                            row.tx_index
                        )
                    })?;
                    lookups.push(ResolvedAddressTableLookup {
                        account_key,
                        writable_indexes: &lookup.writable_indexes,
                        readonly_indexes: &lookup.readonly_indexes,
                    });
                }
                lookups
            }
        };

        let (version, tx_version_col, tx_config) = match &message {
            ArchiveV2HotMessagePayload::Legacy(_) => (
                SignedMessageVersion::Legacy,
                None,
                SignedTransactionConfig::default(),
            ),
            ArchiveV2HotMessagePayload::V0(_) => (
                SignedMessageVersion::V0 {
                    address_table_lookups: &resolved_lookups,
                },
                Some(0u8),
                SignedTransactionConfig::default(),
            ),
            ArchiveV2HotMessagePayload::V1(v1) => {
                let cfg = SignedTransactionConfig {
                    priority_fee: v1.config.priority_fee,
                    compute_unit_limit: v1.config.compute_unit_limit,
                    loaded_accounts_data_size_limit: v1.config.loaded_accounts_data_size_limit,
                    heap_size: v1.config.heap_size,
                };
                (SignedMessageVersion::V1 { config: cfg }, Some(1u8), cfg)
            }
        };

        let vote_resolver = vote_hashes.map(|vh| vh as &dyn VoteHashResolver);
        let tx_succeeded = row.flags & ARCHIVE_V2_TX_FLAG_HAS_ERROR == 0;
        let can_use_canonical_fast_path = !args.verify_signatures
            && instructions.iter().all(|ix| match &ix.data {
                ArchiveV2HotInstructionData::VoteTowerSync(_)
                | ArchiveV2HotInstructionData::VoteTowerSyncSwitch { .. } => {
                    tx_succeeded
                        && static_keys.get(usize::from(ix.program_id_index))
                            == Some(vote_program_id)
                }
                _ => true,
            });

        let owned_disambiguated;
        let mut fast_ix_views: [SignedInstruction<'_>; 16];
        let mut heap_ix_views: Vec<SignedInstruction<'_>> = Vec::new();
        let message_hash: [u8; 32];

        if can_use_canonical_fast_path {
            ix_data_arena.clear();
            ix_spans.clear();
            for ix in instructions {
                let start = ix_data_arena.len();
                reconstruct_canonical_instruction_data_into(&ix.data, vote_resolver, ix_data_arena)
                    .map_err(|err| {
                        anyhow!(
                            "reconstruct canonical instruction data at slot {} tx {}: {err}",
                            index_row.slot,
                            row.tx_index
                        )
                    })?;
                ix_spans.push((start, ix_data_arena.len()));
            }

            let ix_views_slice: &[SignedInstruction<'_>] = if instructions.len() <= 16 {
                let empty = SignedInstruction {
                    program_id_index: 0,
                    accounts: &[],
                    data: &[],
                };
                fast_ix_views = [empty; 16];
                for (i, (ix, &(s, e))) in instructions.iter().zip(ix_spans.iter()).enumerate() {
                    fast_ix_views[i] = SignedInstruction {
                        program_id_index: ix.program_id_index,
                        accounts: &ix.accounts,
                        data: &ix_data_arena[s..e],
                    };
                }
                &fast_ix_views[..instructions.len()]
            } else {
                heap_ix_views.reserve(instructions.len());
                for (ix, &(s, e)) in instructions.iter().zip(ix_spans.iter()) {
                    heap_ix_views.push(SignedInstruction {
                        program_id_index: ix.program_id_index,
                        accounts: &ix.accounts,
                        data: &ix_data_arena[s..e],
                    });
                }
                &heap_ix_views
            };

            serialize_signed_message_into(
                &SignedMessage {
                    version,
                    header: *msg_header,
                    static_account_keys: static_keys,
                    recent_blockhash,
                    instructions: ix_views_slice,
                },
                signed_msg_buf,
            )
            .map_err(|err| {
                anyhow!(
                    "serialize signed message at slot {} tx {}: {err}",
                    index_row.slot,
                    row.tx_index
                )
            })?;
            message_hash = hash_solana_raw_message(signed_msg_buf);
            owned_disambiguated = None;
        } else {
            let ix_candidates = instructions
                .iter()
                .map(|ix| {
                    reconstruct_instruction_data_candidates(&ix.data, vote_resolver)
                        .map(|cands| (ix, cands))
                })
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|err| {
                    anyhow!(
                        "reconstruct instruction data at slot {} tx {}: {err}",
                        index_row.slot,
                        row.tx_index
                    )
                })?;
            let sig_arrays: Vec<[u8; 64]> = tx_sig_raw
                .chunks_exact(SIGNATURE_BYTES)
                .map(|chunk| chunk.try_into().expect("64-byte signature"))
                .collect();
            let candidate_views: Vec<SignedInstructionCandidates<'_>> = ix_candidates
                .iter()
                .map(|(ix, cands)| SignedInstructionCandidates {
                    program_id_index: ix.program_id_index,
                    accounts: &ix.accounts,
                    data_candidates: cands,
                })
                .collect();
            let selected = select_signed_message_candidate_ed25519(
                &SignedMessageCandidates {
                    version,
                    header: *msg_header,
                    static_account_keys: static_keys,
                    recent_blockhash,
                    instructions: &candidate_views,
                },
                blockzilla_compact_v2_reader::MAX_SIGNED_MESSAGE_CANDIDATE_COMBINATIONS,
                &sig_arrays,
            )
            .map_err(|err| {
                anyhow!(
                    "Ed25519 disambiguation failed at slot {} tx {}: {err}",
                    index_row.slot,
                    row.tx_index
                )
            })?;
            message_hash = hash_solana_raw_message(&selected.signed_message);
            owned_disambiguated = Some(selected.instruction_data);
        }

        let is_vote = is_simple_vote_transaction(
            tx_version_col,
            row.signature_count,
            instructions,
            static_keys,
            vote_program_id,
        );

        let metadata = if row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA != 0 && row.metadata_len > 0 {
            let meta_slice = checked_lane_slice(
                metadata_lane,
                row.metadata_offset,
                row.metadata_len,
                "metadata",
                index_row.slot,
                row.tx_index,
            )?;
            Some(reader.decode_metadata(meta_slice).map_err(|err| {
                anyhow!(
                    "decode metadata at slot {} tx {}: {err}",
                    index_row.slot,
                    row.tx_index
                )
            })?)
        } else {
            None
        };

        let disambiguated_slices: Vec<&[u8]>;
        let ix_data_source = match &owned_disambiguated {
            None => IxDataSource::Arena {
                arena: ix_data_arena,
                spans: ix_spans,
            },
            Some(vecs) => {
                disambiguated_slices = vecs.iter().map(Vec::as_slice).collect();
                IxDataSource::Slices(&disambiguated_slices)
            }
        };

        encode_transaction_row(
            &mut tx_rowbinary,
            numbers,
            log_scratch,
            program_b58,
            resolver,
            index_row.slot,
            row.tx_index,
            header.block_time,
            tx_sig_raw,
            row.signature_count,
            &message_hash,
            is_vote,
            tx_version_col,
            &tx_config,
            msg_header,
            static_keys,
            &recent_blockhash,
            instructions,
            ix_data_source,
            &resolved_lookups,
            metadata.as_ref(),
            args.skip_logs,
        )?;
    }

    if sig_cursor != signature_bytes.len() {
        return Err(anyhow!(
            "block {sequence} consumed {sig_cursor} of {} signature bytes",
            signature_bytes.len()
        )
        .into());
    }

    Ok(ProjectedSuperbankBlock {
        block_id: index_row.block_id,
        slot: index_row.slot,
        parent_slot: header.parent_slot,
        blockhash,
        parent_blockhash,
        block_time: header.block_time,
        block_height: header.block_height,
        tx_count: index_row.tx_count,
        signature_count: u64::from(index_row.signature_count),
        rewards_present,
        rewards_num_partitions,
        rewards,
        transactions_rowbinary: tx_rowbinary,
    })
}

fn checked_lane_slice<'a>(
    lane: &'a [u8],
    offset: u32,
    length: u32,
    name: &'static str,
    slot: u64,
    tx_index: u32,
) -> Result<&'a [u8]> {
    let start = usize::try_from(offset)?;
    let end = start
        .checked_add(usize::try_from(length)?)
        .filter(|end| *end <= lane.len())
        .ok_or_else(|| anyhow!("slot {slot} tx {tx_index} {name} slice exceeds lane"))?;
    anyhow::ensure!(start < end, "slot {slot} tx {tx_index} empty {name} slice");
    Ok(&lane[start..end])
}

fn message_parts(
    payload: &ArchiveV2HotMessagePayload,
) -> (
    &CompactMessageHeader,
    &[CompactPubkey],
    &OwnedCompactRecentBlockhash,
    &[ArchiveV2HotInstruction],
) {
    match payload {
        ArchiveV2HotMessagePayload::Legacy(m) => (
            &m.header,
            &m.account_keys,
            &m.recent_blockhash,
            &m.instructions,
        ),
        ArchiveV2HotMessagePayload::V0(m) => (
            &m.header,
            &m.account_keys,
            &m.recent_blockhash,
            &m.instructions,
        ),
        ArchiveV2HotMessagePayload::V1(m) => (
            &m.header,
            &m.account_keys,
            &m.recent_blockhash,
            &m.instructions,
        ),
    }
}

#[inline]
fn hash_solana_raw_message(message_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"solana-tx-message-v1");
    hasher.update(message_bytes);
    *hasher.finalize().as_bytes()
}

#[inline]
fn is_simple_vote_transaction(
    tx_version: Option<u8>,
    signature_count: u8,
    instructions: &[ArchiveV2HotInstruction],
    static_keys: &[[u8; 32]],
    vote_program_id: &[u8; 32],
) -> bool {
    tx_version.is_none()
        && signature_count < 3
        && instructions.len() == 1
        && static_keys.get(usize::from(instructions[0].program_id_index)) == Some(vote_program_id)
}

// ============================================================================
// ClickHouse RowBinary primitives & Superbank row encoders
// ============================================================================

#[inline]
fn write_uleb128(out: &mut Vec<u8>, mut value: usize) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

#[inline]
fn write_u8(out: &mut Vec<u8>, value: u8) {
    out.push(value);
}

#[inline]
fn write_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

#[inline]
fn write_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

#[inline]
fn write_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

#[inline]
fn write_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_le_bytes());
}

#[inline]
fn write_f64(out: &mut Vec<u8>, value: f64) {
    out.extend_from_slice(&value.to_le_bytes());
}

#[inline]
fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    write_uleb128(out, bytes.len());
    out.extend_from_slice(bytes);
}

#[inline]
fn write_str(out: &mut Vec<u8>, text: &str) {
    write_bytes(out, text.as_bytes());
}

#[inline]
fn write_nullable_u8(out: &mut Vec<u8>, value: Option<u8>) {
    match value {
        None => out.push(1),
        Some(v) => {
            out.push(0);
            write_u8(out, v);
        }
    }
}

#[inline]
fn write_nullable_u16(out: &mut Vec<u8>, value: Option<u16>) {
    match value {
        None => out.push(1),
        Some(v) => {
            out.push(0);
            write_u16(out, v);
        }
    }
}

#[inline]
fn write_nullable_u32(out: &mut Vec<u8>, value: Option<u32>) {
    match value {
        None => out.push(1),
        Some(v) => {
            out.push(0);
            write_u32(out, v);
        }
    }
}

#[inline]
fn write_nullable_u64(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        None => out.push(1),
        Some(v) => {
            out.push(0);
            write_u64(out, v);
        }
    }
}

#[inline]
fn write_nullable_i64(out: &mut Vec<u8>, value: Option<i64>) {
    match value {
        None => out.push(1),
        Some(v) => {
            out.push(0);
            write_i64(out, v);
        }
    }
}

#[inline]
fn write_nullable_f64(out: &mut Vec<u8>, value: Option<f64>) {
    match value {
        None => out.push(1),
        Some(v) => {
            out.push(0);
            write_f64(out, v);
        }
    }
}

#[inline]
fn write_nullable_fixed32(out: &mut Vec<u8>, value: Option<&[u8; 32]>) {
    match value {
        None => out.push(1),
        Some(v) => {
            out.push(0);
            out.extend_from_slice(v);
        }
    }
}

#[inline]
fn write_nullable_bytes(out: &mut Vec<u8>, value: Option<&[u8]>) {
    match value {
        None => out.push(1),
        Some(v) => {
            out.push(0);
            write_bytes(out, v);
        }
    }
}

#[inline]
fn write_nullable_str(out: &mut Vec<u8>, value: Option<&str>) {
    write_nullable_bytes(out, value.map(str::as_bytes))
}

#[inline]
fn reward_type_label(reward_type: i32) -> Option<&'static str> {
    match reward_type {
        1 => Some("fee"),
        2 => Some("rent"),
        3 => Some("staking"),
        4 => Some("voting"),
        5 => Some("deactivated-stake"),
        _ => None,
    }
}

/// Encode one row of Superbank `entries` (7 columns).
#[allow(clippy::too_many_arguments)]
fn encode_entry_row(
    out: &mut Vec<u8>,
    slot: u64,
    entry_index: u32,
    block_time: Option<i64>,
    starting_transaction_index: u32,
    transaction_count: u32,
    num_hashes: u64,
    hash: &[u8; 32],
) {
    write_u64(out, slot);
    write_u32(out, entry_index);
    write_nullable_i64(out, block_time);
    write_u32(out, starting_transaction_index);
    write_u32(out, transaction_count);
    write_u64(out, num_hashes);
    out.extend_from_slice(hash);
}

/// Encode one row of Superbank `blocks_metadata` (16 columns).
fn encode_blocks_metadata_row(
    out: &mut Vec<u8>,
    block: &ProjectedSuperbankBlock,
    entry_count: u64,
) {
    write_u64(out, block.slot);
    write_u64(out, block.parent_slot);
    out.extend_from_slice(&block.blockhash);
    out.extend_from_slice(&block.parent_blockhash);
    write_nullable_i64(out, block.block_time);
    write_nullable_u64(out, block.block_height);
    write_u64(out, u64::from(block.tx_count));
    write_u64(out, entry_count);
    write_u8(out, u8::from(block.rewards_present));

    let count = block.rewards.len();
    write_uleb128(out, count);
    for r in &block.rewards {
        out.extend_from_slice(&r.pubkey);
    }
    write_uleb128(out, count);
    for r in &block.rewards {
        write_i64(out, r.lamports);
    }
    write_uleb128(out, count);
    for r in &block.rewards {
        write_u64(out, r.post_balance);
    }
    write_uleb128(out, count);
    for r in &block.rewards {
        write_nullable_str(out, reward_type_label(r.reward_type));
    }
    write_uleb128(out, count);
    for r in &block.rewards {
        write_nullable_u8(out, r.commission);
    }
    write_uleb128(out, count);
    for _ in 0..count {
        write_nullable_u16(out, None);
    }
    write_nullable_u64(out, block.rewards_num_partitions);
}

#[derive(Clone, Copy)]
enum IxDataSource<'a> {
    Arena {
        arena: &'a [u8],
        spans: &'a [(usize, usize)],
    },
    Slices(&'a [&'a [u8]]),
}

/// Encode one row of Superbank `transactions` (69 columns).
#[allow(clippy::too_many_arguments)]
fn encode_transaction_row(
    out: &mut Vec<u8>,
    numbers: &mut itoa::Buffer,
    log_scratch: &mut String,
    program_b58: &mut ProgramB58Cache,
    resolver: &dyn PubkeyResolver,
    slot: u64,
    slot_idx: u32,
    block_time: Option<i64>,
    signatures_raw: &[u8],
    signature_count: u8,
    message_hash: &[u8; 32],
    is_vote: bool,
    tx_version: Option<u8>,
    tx_config: &SignedTransactionConfig,
    header: &CompactMessageHeader,
    static_keys: &[[u8; 32]],
    recent_blockhash: &[u8; 32],
    instructions: &[ArchiveV2HotInstruction],
    ix_data_source: IxDataSource<'_>,
    lookups: &[ResolvedAddressTableLookup<'_>],
    metadata: Option<&CompactMetaV1>,
    skip_logs: bool,
) -> Result<()> {
    // 1. signature FixedString(64)
    if signatures_raw.len() >= SIGNATURE_BYTES {
        out.extend_from_slice(&signatures_raw[..SIGNATURE_BYTES]);
    } else {
        out.extend_from_slice(&[0u8; SIGNATURE_BYTES]);
    }
    // 2. slot UInt64
    write_u64(out, slot);
    // 3. slot_idx UInt32
    write_u32(out, slot_idx);
    // 4. block_time Nullable(Int64)
    write_nullable_i64(out, block_time);
    // 5. message_hash FixedString(32)
    out.extend_from_slice(message_hash);
    // 6. is_vote UInt8
    write_u8(out, u8::from(is_vote));
    // 7. tx_version Nullable(UInt8)
    write_nullable_u8(out, tx_version);
    // 8..11. tx_config_*
    write_nullable_u64(out, tx_config.priority_fee);
    write_nullable_u32(out, tx_config.compute_unit_limit);
    write_nullable_u32(out, tx_config.loaded_accounts_data_size_limit);
    write_nullable_u32(out, tx_config.heap_size);
    // 12. tx_signatures Array(FixedString(64))
    write_uleb128(out, usize::from(signature_count));
    out.extend_from_slice(signatures_raw);
    // 13..15. message header counts
    write_u8(out, header.num_required_signatures);
    write_u8(out, header.num_readonly_signed_accounts);
    write_u8(out, header.num_readonly_unsigned_accounts);
    // 16. tx_account_keys Array(FixedString(32))
    write_uleb128(out, static_keys.len());
    for key in static_keys {
        out.extend_from_slice(key);
    }
    // 17. tx_recent_blockhash FixedString(32)
    out.extend_from_slice(recent_blockhash);
    // 18. tx_instructions_program_id_index Array(UInt8)
    write_uleb128(out, instructions.len());
    for ix in instructions {
        write_u8(out, ix.program_id_index);
    }
    // 19. tx_instructions_accounts Array(Array(UInt8))
    write_uleb128(out, instructions.len());
    for ix in instructions {
        write_bytes(out, &ix.accounts);
    }
    // 20. tx_instructions_data Array(String)
    match ix_data_source {
        IxDataSource::Arena { arena, spans } => {
            write_uleb128(out, spans.len());
            for &(s, e) in spans {
                write_bytes(out, &arena[s..e]);
            }
        }
        IxDataSource::Slices(slices) => {
            write_uleb128(out, slices.len());
            for data in slices {
                write_bytes(out, data);
            }
        }
    }
    // 21..24. address table lookups
    let lookups_present = tx_version == Some(0) && !lookups.is_empty();
    write_u8(out, u8::from(lookups_present));
    write_uleb128(out, lookups.len());
    for lookup in lookups {
        out.extend_from_slice(&lookup.account_key);
    }
    write_uleb128(out, lookups.len());
    for lookup in lookups {
        write_bytes(out, lookup.writable_indexes);
    }
    write_uleb128(out, lookups.len());
    for lookup in lookups {
        write_bytes(out, lookup.readonly_indexes);
    }

    let Some(meta) = metadata else {
        // Absent metadata: status ok = 1, err = None, fee = 0, all optional/arrays empty.
        write_u8(out, 1);
        write_nullable_str(out, None);
        write_u64(out, 0);
        write_uleb128(out, 0);
        write_uleb128(out, 0);
        // inner instructions (6 cols)
        write_u8(out, 0);
        for _ in 0..5 {
            write_uleb128(out, 0);
        }
        // logs (2 cols)
        write_u8(out, 0);
        write_uleb128(out, 0);
        // pre_token_balances (9 cols) + post_token_balances (9 cols)
        for _ in 0..2 {
            write_u8(out, 0);
            for _ in 0..8 {
                write_uleb128(out, 0);
            }
        }
        // meta_rewards (7 cols)
        write_u8(out, 0);
        for _ in 0..6 {
            write_uleb128(out, 0);
        }
        // loaded addresses (2 cols)
        write_uleb128(out, 0);
        write_uleb128(out, 0);
        // return data (3 cols)
        write_u8(out, 0);
        write_nullable_fixed32(out, None);
        write_nullable_bytes(out, None);
        // compute_units_consumed, cost_units
        write_nullable_u64(out, None);
        write_nullable_u64(out, None);
        return Ok(());
    };

    // 25..26. meta_status_ok & meta_err
    match &meta.err {
        None => {
            write_u8(out, 1);
            write_nullable_str(out, None);
        }
        Some(err) => {
            write_u8(out, 0);
            let formatted = format_transaction_error(err);
            write_nullable_str(out, Some(&formatted));
        }
    }
    // 27. meta_fee UInt64
    write_u64(out, meta.fee);
    // 28..29. meta_pre_balances, meta_post_balances
    write_uleb128(out, meta.pre_balances.len());
    for &bal in &meta.pre_balances {
        write_u64(out, bal);
    }
    write_uleb128(out, meta.post_balances.len());
    for &bal in &meta.post_balances {
        write_u64(out, bal);
    }

    // 30..35. meta_inner_instructions_*
    match &meta.inner_instructions {
        None => {
            write_u8(out, 0);
            for _ in 0..5 {
                write_uleb128(out, 0);
            }
        }
        Some(groups) => {
            write_u8(out, 1);
            write_uleb128(out, groups.len());
            for g in groups {
                let idx = u8::try_from(g.index)
                    .with_context(|| format!("inner_instructions index {} exceeds u8", g.index))?;
                write_u8(out, idx);
            }
            write_uleb128(out, groups.len());
            for g in groups {
                write_uleb128(out, g.instructions.len());
                for ix in &g.instructions {
                    let pid_idx = u8::try_from(ix.program_id_index).with_context(|| {
                        format!(
                            "inner instruction program_id_index {} exceeds u8",
                            ix.program_id_index
                        )
                    })?;
                    write_u8(out, pid_idx);
                }
            }
            write_uleb128(out, groups.len());
            for g in groups {
                write_uleb128(out, g.instructions.len());
                for ix in &g.instructions {
                    write_bytes(out, &ix.accounts);
                }
            }
            write_uleb128(out, groups.len());
            for g in groups {
                write_uleb128(out, g.instructions.len());
                for ix in &g.instructions {
                    write_bytes(out, &ix.data);
                }
            }
            write_uleb128(out, groups.len());
            for g in groups {
                write_uleb128(out, g.instructions.len());
                for ix in &g.instructions {
                    write_nullable_u32(out, ix.stack_height);
                }
            }
        }
    }

    // 36..37. meta_log_messages_present & meta_log_messages
    match (&meta.logs, skip_logs) {
        (None, _) => {
            write_u8(out, 0);
            write_uleb128(out, 0);
        }
        (Some(_), true) => {
            write_u8(out, 1);
            write_uleb128(out, 0);
        }
        (Some(cls), false) => {
            write_u8(out, 1);
            encode_logs_rowbinary(out, cls, resolver, program_b58, numbers, log_scratch);
        }
    }

    // 38..46. meta_pre_token_balances_*
    encode_token_balances_columns(
        out,
        numbers,
        resolver,
        &meta.pre_token_balances,
        slot,
        slot_idx,
    )?;
    // 47..55. meta_post_token_balances_*
    encode_token_balances_columns(
        out,
        numbers,
        resolver,
        &meta.post_token_balances,
        slot,
        slot_idx,
    )?;

    // 56..62. meta_rewards_* (note: meta_reward_pubkey is Array(String) base58!)
    encode_meta_rewards_columns(out, resolver, &meta.rewards, slot, slot_idx)?;

    // 63..64. meta_loaded_addresses_writable & meta_loaded_addresses_readonly
    write_uleb128(out, meta.loaded_writable_addresses.len());
    for key_ref in &meta.loaded_writable_addresses {
        let key = key_ref.resolve(resolver).ok_or_else(|| {
            anyhow!("invalid loaded writable pubkey at slot {slot} tx {slot_idx}")
        })?;
        out.extend_from_slice(&key);
    }
    write_uleb128(out, meta.loaded_readonly_addresses.len());
    for key_ref in &meta.loaded_readonly_addresses {
        let key = key_ref.resolve(resolver).ok_or_else(|| {
            anyhow!("invalid loaded readonly pubkey at slot {slot} tx {slot_idx}")
        })?;
        out.extend_from_slice(&key);
    }

    // 65..67. meta_return_data_present, meta_return_data_program_id, meta_return_data_data
    match &meta.return_data {
        None => {
            write_u8(out, 0);
            write_nullable_fixed32(out, None);
            write_nullable_bytes(out, None);
        }
        Some(rd) => {
            let program_id = rd.program_id.resolve(resolver).ok_or_else(|| {
                anyhow!("invalid return_data program_id at slot {slot} tx {slot_idx}")
            })?;
            write_u8(out, 1);
            write_nullable_fixed32(out, Some(&program_id));
            write_nullable_bytes(out, Some(&rd.data));
        }
    }

    // 68..69. meta_compute_units_consumed, meta_cost_units
    write_nullable_u64(out, meta.compute_units_consumed);
    write_nullable_u64(out, meta.cost_units);
    Ok(())
}

fn encode_token_balances_columns(
    out: &mut Vec<u8>,
    numbers: &mut itoa::Buffer,
    resolver: &dyn PubkeyResolver,
    balances: &[CompactTokenBalance],
    slot: u64,
    slot_idx: u32,
) -> Result<()> {
    write_u8(out, 1);
    let count = balances.len();

    write_uleb128(out, count);
    for b in balances {
        let idx = u8::try_from(b.account_index).with_context(|| {
            format!(
                "token balance account_index {} exceeds u8 at slot {slot} tx {slot_idx}",
                b.account_index
            )
        })?;
        write_u8(out, idx);
    }

    write_uleb128(out, count);
    for b in balances {
        let mint = match b.mint {
            Some(m) => m.resolve(resolver).ok_or_else(|| {
                anyhow!("invalid token mint reference at slot {slot} tx {slot_idx}")
            })?,
            None => [0u8; 32],
        };
        out.extend_from_slice(&mint);
    }

    write_uleb128(out, count);
    for b in balances {
        match b.owner {
            None => write_nullable_fixed32(out, None),
            Some(owner_ref) => {
                let owner = owner_ref.resolve(resolver).ok_or_else(|| {
                    anyhow!("invalid token owner reference at slot {slot} tx {slot_idx}")
                })?;
                write_nullable_fixed32(out, Some(&owner));
            }
        }
    }

    write_uleb128(out, count);
    for b in balances {
        match b.program_id {
            None => write_nullable_fixed32(out, None),
            Some(prog_ref) => {
                let prog = prog_ref.resolve(resolver).ok_or_else(|| {
                    anyhow!("invalid token program reference at slot {slot} tx {slot_idx}")
                })?;
                write_nullable_fixed32(out, Some(&prog));
            }
        }
    }

    write_uleb128(out, count);
    for b in balances {
        write_str(out, numbers.format(b.amount));
    }

    write_uleb128(out, count);
    for b in balances {
        write_u8(out, b.decimals);
    }

    write_uleb128(out, count);
    for b in balances {
        let ui_opt = if b.amount == 0 {
            None
        } else {
            let ui = (b.amount as f64) / 10_f64.powi(i32::from(b.decimals));
            (ui.is_finite() && ui != 0.0).then_some(ui)
        };
        write_nullable_f64(out, ui_opt);
    }

    write_uleb128(out, count);
    for b in balances {
        write_trimmed_ui_amount_string(out, numbers, b.amount, b.decimals);
    }
    Ok(())
}

fn encode_meta_rewards_columns(
    out: &mut Vec<u8>,
    resolver: &dyn PubkeyResolver,
    rewards: &[CompactReward],
    slot: u64,
    slot_idx: u32,
) -> Result<()> {
    write_u8(out, 1);
    let count = rewards.len();

    write_uleb128(out, count);
    let mut b58_buf = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
    for r in rewards {
        let key = r.pubkey.resolve(resolver).ok_or_else(|| {
            anyhow!("invalid transaction reward pubkey at slot {slot} tx {slot_idx}")
        })?;
        let len = usize::from(five8::encode_32(&key, &mut b58_buf));
        write_bytes(out, &b58_buf[..len]);
    }

    write_uleb128(out, count);
    for r in rewards {
        write_i64(out, r.lamports);
    }

    write_uleb128(out, count);
    for r in rewards {
        write_u64(out, r.post_balance);
    }

    write_uleb128(out, count);
    for r in rewards {
        write_nullable_str(out, reward_type_label(r.reward_type));
    }

    write_uleb128(out, count);
    for r in rewards {
        write_nullable_u8(out, r.commission);
    }

    write_uleb128(out, count);
    for _ in 0..count {
        write_nullable_u16(out, None);
    }
    Ok(())
}

/// Zero-allocation stack formatter matching `solana_account_decoder_client_types::token::real_number_string_trimmed`.
fn write_trimmed_ui_amount_string(
    out: &mut Vec<u8>,
    numbers: &mut itoa::Buffer,
    amount: u64,
    decimals: u8,
) {
    if decimals == 0 || amount == 0 {
        write_str(out, numbers.format(amount));
        return;
    }
    let digits = numbers.format(amount).as_bytes();
    let d = usize::from(decimals);
    if digits.len() <= d {
        let leading_zeros = d - digits.len();
        let trimmed_end = digits
            .iter()
            .rposition(|&b| b != b'0')
            .map(|pos| pos + 1)
            .unwrap_or(0);
        let trimmed = &digits[..trimmed_end];
        let total_len = 2 + leading_zeros + trimmed.len();
        write_uleb128(out, total_len);
        out.extend_from_slice(b"0.");
        let zero_pad = [b'0'; 256];
        out.extend_from_slice(&zero_pad[..leading_zeros]);
        out.extend_from_slice(trimmed);
    } else {
        let split = digits.len() - d;
        let int_part = &digits[..split];
        let frac_part = &digits[split..];
        let frac_end = frac_part
            .iter()
            .rposition(|&b| b != b'0')
            .map(|pos| pos + 1)
            .unwrap_or(0);
        if frac_end == 0 {
            write_bytes(out, int_part);
        } else {
            write_uleb128(out, int_part.len() + 1 + frac_end);
            out.extend_from_slice(int_part);
            out.push(b'.');
            out.extend_from_slice(&frac_part[..frac_end]);
        }
    }
}

/// Format `CompactTransactionError` matching `solana_transaction_error::TransactionError::Display`.
fn format_transaction_error(err: &CompactTransactionError) -> String {
    match err {
        CompactTransactionError::AccountInUse => "Account in use".to_owned(),
        CompactTransactionError::AccountLoadedTwice => "Account loaded twice".to_owned(),
        CompactTransactionError::AccountNotFound => {
            "Attempt to debit an account but found no record of a prior credit.".to_owned()
        }
        CompactTransactionError::ProgramAccountNotFound => {
            "Attempt to load a program that does not exist".to_owned()
        }
        CompactTransactionError::InsufficientFundsForFee => "Insufficient funds for fee".to_owned(),
        CompactTransactionError::InvalidAccountForFee => {
            "This account may not be used to pay transaction fees".to_owned()
        }
        CompactTransactionError::AlreadyProcessed => {
            "This transaction has already been processed".to_owned()
        }
        CompactTransactionError::BlockhashNotFound => "Blockhash not found".to_owned(),
        CompactTransactionError::InstructionError(idx, ix_err) => {
            format!(
                "Error processing Instruction {idx}: {}",
                format_instruction_error(ix_err)
            )
        }
        CompactTransactionError::CallChainTooDeep => "Loader call chain is too deep".to_owned(),
        CompactTransactionError::MissingSignatureForFee => {
            "Transaction requires a fee but has no signature present".to_owned()
        }
        CompactTransactionError::InvalidAccountIndex => {
            "Transaction contains an invalid account reference".to_owned()
        }
        CompactTransactionError::SignatureFailure => {
            "Transaction did not pass signature verification".to_owned()
        }
        CompactTransactionError::InvalidProgramForExecution => {
            "This program may not be used for executing instructions".to_owned()
        }
        CompactTransactionError::SanitizeFailure => {
            "Transaction failed to sanitize accounts offsets correctly".to_owned()
        }
        CompactTransactionError::ClusterMaintenance => {
            "Transactions are currently disabled due to cluster maintenance".to_owned()
        }
        CompactTransactionError::AccountBorrowOutstanding => {
            "Transaction processing left an account with an outstanding borrowed reference"
                .to_owned()
        }
        CompactTransactionError::WouldExceedMaxBlockCostLimit => {
            "Transaction would exceed max Block Cost Limit".to_owned()
        }
        CompactTransactionError::UnsupportedVersion => {
            "Transaction version is unsupported".to_owned()
        }
        CompactTransactionError::InvalidWritableAccount => {
            "Transaction loads a writable account that cannot be written".to_owned()
        }
        CompactTransactionError::WouldExceedMaxAccountCostLimit => {
            "Transaction would exceed max account limit within the block".to_owned()
        }
        CompactTransactionError::WouldExceedAccountDataBlockLimit => {
            "Transaction would exceed account data limit within the block".to_owned()
        }
        CompactTransactionError::TooManyAccountLocks => {
            "Transaction locked too many accounts".to_owned()
        }
        CompactTransactionError::AddressLookupTableNotFound => {
            "Transaction loads an address table account that doesn't exist".to_owned()
        }
        CompactTransactionError::InvalidAddressLookupTableOwner => {
            "Transaction loads an address table account with an invalid owner".to_owned()
        }
        CompactTransactionError::InvalidAddressLookupTableData => {
            "Transaction loads an address table account with invalid data".to_owned()
        }
        CompactTransactionError::InvalidAddressLookupTableIndex => {
            "Transaction address table lookup uses an invalid index".to_owned()
        }
        CompactTransactionError::InvalidRentPayingAccount => {
            "Transaction leaves an account with a lower balance than rent-exempt minimum".to_owned()
        }
        CompactTransactionError::WouldExceedMaxVoteCostLimit => {
            "Transaction would exceed max Vote Cost Limit".to_owned()
        }
        CompactTransactionError::WouldExceedAccountDataTotalLimit => {
            "Transaction would exceed total account data limit".to_owned()
        }
        CompactTransactionError::DuplicateInstruction(idx) => {
            format!("Transaction contains a duplicate instruction ({idx}) that is not allowed")
        }
        CompactTransactionError::InsufficientFundsForRent { account_index } => format!(
            "Transaction results in an account ({account_index}) with insufficient funds for rent"
        ),
        CompactTransactionError::MaxLoadedAccountsDataSizeExceeded => {
            "Transaction exceeded max loaded accounts data size cap".to_owned()
        }
        CompactTransactionError::InvalidLoadedAccountsDataSizeLimit => {
            "LoadedAccountsDataSizeLimit set for transaction must be greater than 0.".to_owned()
        }
        CompactTransactionError::ResanitizationNeeded => "ResanitizationNeeded".to_owned(),
        CompactTransactionError::ProgramExecutionTemporarilyRestricted { account_index } => {
            format!(
                "Execution of the program referenced by account at index {account_index} is temporarily restricted."
            )
        }
        CompactTransactionError::UnbalancedTransaction => {
            "Sum of account balances before and after transaction do not match".to_owned()
        }
        CompactTransactionError::ProgramCacheHitMaxLimit => {
            "Program cache hit max limit".to_owned()
        }
        CompactTransactionError::CommitCancelled => "CommitCancelled".to_owned(),
    }
}

fn format_instruction_error(err: &CompactInstructionError) -> String {
    match err {
        CompactInstructionError::GenericError => "generic instruction error".to_owned(),
        CompactInstructionError::InvalidArgument => "invalid program argument".to_owned(),
        CompactInstructionError::InvalidInstructionData => "invalid instruction data".to_owned(),
        CompactInstructionError::InvalidAccountData => {
            "invalid account data for instruction".to_owned()
        }
        CompactInstructionError::AccountDataTooSmall => {
            "account data too small for instruction".to_owned()
        }
        CompactInstructionError::InsufficientFunds => {
            "insufficient funds for instruction".to_owned()
        }
        CompactInstructionError::IncorrectProgramId => {
            "incorrect program id for instruction".to_owned()
        }
        CompactInstructionError::MissingRequiredSignature => {
            "missing required signature for instruction".to_owned()
        }
        CompactInstructionError::AccountAlreadyInitialized => {
            "instruction requires an uninitialized account".to_owned()
        }
        CompactInstructionError::UninitializedAccount => {
            "instruction requires an initialized account".to_owned()
        }
        CompactInstructionError::UnbalancedInstruction => {
            "sum of account balances before and after instruction do not match".to_owned()
        }
        CompactInstructionError::ModifiedProgramId => {
            "instruction modified the program id of an account".to_owned()
        }
        CompactInstructionError::ExternalAccountLamportSpend => {
            "instruction spent from the balance of an account it does not own".to_owned()
        }
        CompactInstructionError::ExternalAccountDataModified => {
            "instruction modified data of an account it does not own".to_owned()
        }
        CompactInstructionError::ReadonlyLamportChange => {
            "instruction changed the balance of a read-only account".to_owned()
        }
        CompactInstructionError::ReadonlyDataModified => {
            "instruction modified data of a read-only account".to_owned()
        }
        CompactInstructionError::DuplicateAccountIndex => {
            "instruction contains duplicate accounts".to_owned()
        }
        CompactInstructionError::ExecutableModified => {
            "instruction changed executable bit of an account".to_owned()
        }
        CompactInstructionError::RentEpochModified => {
            "instruction modified rent epoch of an account".to_owned()
        }
        CompactInstructionError::NotEnoughAccountKeys => {
            "insufficient account keys for instruction".to_owned()
        }
        CompactInstructionError::AccountDataSizeChanged => {
            "program other than the account's owner changed the size of the account data".to_owned()
        }
        CompactInstructionError::AccountNotExecutable => {
            "instruction expected an executable account".to_owned()
        }
        CompactInstructionError::AccountBorrowFailed => {
            "instruction tries to borrow reference for an account which is already borrowed"
                .to_owned()
        }
        CompactInstructionError::AccountBorrowOutstanding => {
            "instruction left account with an outstanding borrowed reference".to_owned()
        }
        CompactInstructionError::DuplicateAccountOutOfSync => {
            "instruction modifications of multiply-passed account differ".to_owned()
        }
        CompactInstructionError::Custom(code) => format!("custom program error: {code:#x}"),
        CompactInstructionError::InvalidError => "program returned invalid error code".to_owned(),
        CompactInstructionError::ExecutableDataModified => {
            "instruction changed executable accounts data".to_owned()
        }
        CompactInstructionError::ExecutableLamportChange => {
            "instruction changed the balance of an executable account".to_owned()
        }
        CompactInstructionError::ExecutableAccountNotRentExempt => {
            "executable accounts must be rent exempt".to_owned()
        }
        CompactInstructionError::UnsupportedProgramId => "Unsupported program id".to_owned(),
        CompactInstructionError::CallDepth => {
            "Cross-program invocation call depth too deep".to_owned()
        }
        CompactInstructionError::MissingAccount => {
            "An account required by the instruction is missing".to_owned()
        }
        CompactInstructionError::ReentrancyNotAllowed => {
            "Cross-program invocation reentrancy not allowed for this instruction".to_owned()
        }
        CompactInstructionError::MaxSeedLengthExceeded => {
            "Length of the seed is too long for address generation".to_owned()
        }
        CompactInstructionError::InvalidSeeds => {
            "Provided seeds do not result in a valid address".to_owned()
        }
        CompactInstructionError::InvalidRealloc => "Failed to reallocate account data".to_owned(),
        CompactInstructionError::ComputationalBudgetExceeded => {
            "Computational budget exceeded".to_owned()
        }
        CompactInstructionError::PrivilegeEscalation => {
            "Cross-program invocation with unauthorized signer or writable account".to_owned()
        }
        CompactInstructionError::ProgramEnvironmentSetupFailure => {
            "Failed to create program execution environment".to_owned()
        }
        CompactInstructionError::ProgramFailedToComplete => "Program failed to complete".to_owned(),
        CompactInstructionError::ProgramFailedToCompile => "Program failed to compile".to_owned(),
        CompactInstructionError::Immutable => "Account is immutable".to_owned(),
        CompactInstructionError::IncorrectAuthority => "Incorrect authority provided".to_owned(),
        CompactInstructionError::BorshIoError(msg) => {
            if msg.is_empty() {
                "Failed to serialize or deserialize account data".to_owned()
            } else {
                format!("Failed to serialize or deserialize account data: {msg}")
            }
        }
        CompactInstructionError::AccountNotRentExempt => {
            "An account does not have enough lamports to be rent-exempt".to_owned()
        }
        CompactInstructionError::InvalidAccountOwner => "Invalid account owner".to_owned(),
        CompactInstructionError::ArithmeticOverflow => "Program arithmetic overflowed".to_owned(),
        CompactInstructionError::UnsupportedSysvar => "Provided sysvar is not supported".to_owned(),
        CompactInstructionError::IllegalOwner => "Provided owner is not allowed".to_owned(),
        CompactInstructionError::MaxAccountsDataAllocationsExceeded => {
            "Accounts data allocations exceeded the maximum allowed per transaction".to_owned()
        }
        CompactInstructionError::MaxAccountsExceeded => "Max accounts exceeded".to_owned(),
        CompactInstructionError::MaxInstructionTraceLengthExceeded => {
            "Max instruction trace length exceeded".to_owned()
        }
        CompactInstructionError::BuiltinProgramsMustConsumeComputeUnits => {
            "Builtin programs must consume compute units".to_owned()
        }
    }
}

#[inline]
fn write_str_parts(out: &mut Vec<u8>, parts: &[&str]) {
    let total_len: usize = parts.iter().map(|s| s.len()).sum();
    write_uleb128(out, total_len);
    for s in parts {
        out.extend_from_slice(s.as_bytes());
    }
}

/// Zero-allocation ClickHouse `RowBinary` Array(String) encoder for `CompactLogStream`,
/// matching `blockzilla_compact::render_logs` byte-for-byte while avoiding `bs58` and
/// per-line `String` / `Vec<String>` heap allocations.
fn encode_logs_rowbinary(
    out: &mut Vec<u8>,
    cls: &CompactLogStream,
    resolver: &dyn PubkeyResolver,
    program_b58: &mut ProgramB58Cache,
    numbers: &mut itoa::Buffer,
    scratch: &mut String,
) {
    use std::fmt::Write as _;

    write_uleb128(out, cls.events.len());
    let st = &cls.strings;
    let dt = &cls.data;
    let mut raw_b58 = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
    let mut n2 = itoa::Buffer::new();

    for ev in &cls.events {
        match ev {
            LogEvent::Invoke { program, depth } => {
                let pk = program_b58.encode_program(resolver, *program, &mut raw_b58);
                let d_str = numbers.format(*depth);
                write_str_parts(out, &["Program ", pk, " invoke [", d_str, "]"]);
            }
            LogEvent::BpfInvoke { program } => {
                let pk = program_b58.encode_program(resolver, *program, &mut raw_b58);
                write_str_parts(out, &["Call BPF program ", pk]);
            }
            LogEvent::Consumed {
                program,
                used,
                limit,
            } => {
                let pk = program_b58.encode_program(resolver, *program, &mut raw_b58);
                let u_str = numbers.format(*used);
                let l_str = n2.format(*limit);
                write_str_parts(
                    out,
                    &[
                        "Program ",
                        pk,
                        " consumed ",
                        u_str,
                        " of ",
                        l_str,
                        " compute units",
                    ],
                );
            }
            LogEvent::BpfConsumed { used, limit } => {
                let u_str = numbers.format(*used);
                let l_str = n2.format(*limit);
                write_str_parts(
                    out,
                    &["BPF program consumed ", u_str, " of ", l_str, " units"],
                );
            }
            LogEvent::Success { program } => {
                let pk = program_b58.encode_program(resolver, *program, &mut raw_b58);
                write_str_parts(out, &["Program ", pk, " success"]);
            }
            LogEvent::BpfSuccess { program } => {
                let pk = program_b58.encode_program(resolver, *program, &mut raw_b58);
                write_str_parts(out, &["BPF program ", pk, " success"]);
            }
            LogEvent::Failure { program, reason } => {
                let pk = program_b58.encode_program(resolver, *program, &mut raw_b58);
                write_str_parts(out, &["Program ", pk, " failed: ", st.resolve(*reason)]);
            }
            LogEvent::BpfFailure { program, reason } => {
                let pk = program_b58.encode_program(resolver, *program, &mut raw_b58);
                write_str_parts(out, &["BPF program ", pk, " failed ", st.resolve(*reason)]);
            }
            LogEvent::FailureCustomProgramError { program, code } => {
                let pk = program_b58.encode_program(resolver, *program, &mut raw_b58);
                scratch.clear();
                let _ = write!(
                    scratch,
                    "Program {pk} failed: custom program error: 0x{code:x}"
                );
                write_str(out, scratch);
            }
            LogEvent::BpfFailureCustomProgramError { program, code } => {
                let pk = program_b58.encode_program(resolver, *program, &mut raw_b58);
                scratch.clear();
                let _ = write!(
                    scratch,
                    "BPF program {pk} failed custom program error: 0x{code:x}"
                );
                write_str(out, scratch);
            }
            LogEvent::FailureInvalidAccountData { program } => {
                let pk = program_b58.encode_program(resolver, *program, &mut raw_b58);
                write_str_parts(
                    out,
                    &[
                        "Program ",
                        pk,
                        " failed: invalid account data for instruction",
                    ],
                );
            }
            LogEvent::BpfFailureInvalidAccountData { program } => {
                let pk = program_b58.encode_program(resolver, *program, &mut raw_b58);
                write_str_parts(
                    out,
                    &[
                        "BPF program ",
                        pk,
                        " failed invalid account data for instruction",
                    ],
                );
            }
            LogEvent::FailureInvalidProgramArgument { program } => {
                let pk = program_b58.encode_program(resolver, *program, &mut raw_b58);
                write_str_parts(out, &["Program ", pk, " failed: invalid program argument"]);
            }
            LogEvent::BpfFailureInvalidProgramArgument { program } => {
                let pk = program_b58.encode_program(resolver, *program, &mut raw_b58);
                write_str_parts(
                    out,
                    &["BPF program ", pk, " failed invalid program argument"],
                );
            }
            LogEvent::FailedToComplete { reason } => {
                write_str_parts(out, &["Program failed to complete: ", st.resolve(*reason)]);
            }
            LogEvent::System(sys) => {
                let rendered = sys.render(st, resolver);
                write_str(out, &rendered);
            }
            LogEvent::LogTruncated => write_str(out, "Log truncated"),
            LogEvent::StakeMergingAccounts => write_str(out, "Merging stake accounts"),
            LogEvent::LoaderUpgradedProgram { program } => {
                let pk = program_b58.encode_program(resolver, *program, &mut raw_b58);
                write_str_parts(out, &["Upgraded program ", pk]);
            }
            LogEvent::LoaderFinalizedAccount { account } => {
                let pk = program_b58.encode_program(resolver, *account, &mut raw_b58);
                write_str_parts(out, &["Finalized account ", pk]);
            }
            LogEvent::ProgramLog(log) => {
                let payload = blockzilla_program_logs::render_program_log(log, resolver, st);
                if payload.is_empty() {
                    write_str(out, "Program log:");
                } else {
                    write_str_parts(out, &["Program log: ", &payload]);
                }
            }
            LogEvent::ProgramLogError { msg } => {
                write_str_parts(out, &["Program log: Error: ", st.resolve(*msg)]);
            }
            LogEvent::ProgramIdLog { program, log } => {
                let payload = blockzilla_program_logs::render_program_log(log, resolver, st);
                let pk = program_b58.encode_program(resolver, *program, &mut raw_b58);
                if payload.is_empty() {
                    write_str_parts(out, &["Program ", pk, " log:"]);
                } else {
                    write_str_parts(out, &["Program ", pk, " log: ", &payload]);
                }
            }
            LogEvent::ProgramPlainLog(log) => {
                let payload = blockzilla_program_logs::render_program_log(log, resolver, st);
                write_str(out, &payload);
            }
            LogEvent::ProgramAccountNotWritable => write_str(out, "Program account not writeable"),
            LogEvent::ProgramNotUpgradeable => write_str(out, "Program not upgradeable"),
            LogEvent::ProgramAndProgramDataAccountMismatch => {
                write_str(out, "Program and ProgramData account mismatch")
            }
            LogEvent::ProgramWasExtendedInThisBlockAlready => {
                write_str(out, "Program was extended in this block already")
            }
            LogEvent::CustomProgramError { code } => {
                scratch.clear();
                let _ = write!(scratch, "custom program error: 0x{code:x}");
                write_str(out, scratch);
            }
            LogEvent::Return { program, data } => {
                let pk = program_b58.encode_program(resolver, *program, &mut raw_b58);
                let rendered = dt.render(*data);
                write_str_parts(out, &["Program return: ", pk, " ", &rendered]);
            }
            LogEvent::Data { data } => {
                let rendered = dt.render(*data);
                write_str_parts(out, &["Program data: ", &rendered]);
            }
            LogEvent::Consumption { units } => {
                let u_str = numbers.format(*units);
                write_str_parts(out, &["Program consumption: ", u_str, " units remaining"]);
            }
            LogEvent::CbRequestUnits { units } => {
                let u_str = numbers.format(*units);
                write_str_parts(out, &["Program ", CB_PK_STR, " request units ", u_str]);
            }
            LogEvent::ProgramNotDeployed { program } => match program {
                Some(pid) => {
                    let pk = program_b58.encode_program(resolver, *pid, &mut raw_b58);
                    write_str_parts(out, &["Program ", pk, " is not deployed"]);
                }
                None => write_str(out, "Program is not deployed"),
            },
            LogEvent::ProgramNotCached { program } => match program {
                Some(pid) => {
                    let pk = program_b58.encode_program(resolver, *pid, &mut raw_b58);
                    write_str_parts(out, &["Program ", pk, " is not cached"]);
                }
                None => write_str(out, "Program is not cached"),
            },
            LogEvent::UnknownProgram { program } => {
                write_str_parts(out, &["Unknown program ", st.resolve(*program)]);
            }
            LogEvent::UnknownAccount { account } => {
                write_str_parts(
                    out,
                    &[
                        "Instruction references an unknown account ",
                        st.resolve(*account),
                    ],
                );
            }
            LogEvent::VerifyEd25519 => write_str(out, "VerifyEd25519"),
            LogEvent::VerifySecp256k1 => write_str(out, "VerifySecp256k1"),
            LogEvent::RuntimeWritablePrivilegeEscalated { account } => {
                let pk = program_b58.encode_program(resolver, *account, &mut raw_b58);
                write_str_parts(out, &[pk, "'s writable privilege escalated"]);
            }
            LogEvent::RuntimeSignerPrivilegeEscalated { account } => {
                let pk = program_b58.encode_program(resolver, *account, &mut raw_b58);
                write_str_parts(out, &[pk, "'s signer privilege escalated"]);
            }
            LogEvent::RuntimeAccountOwnerBalanceVerificationFailed { account } => {
                let pk = program_b58.encode_program(resolver, *account, &mut raw_b58);
                write_str_parts(
                    out,
                    &[
                        "failed to verify account ",
                        pk,
                        " instruction spent from the balance of an account it does not own",
                    ],
                );
            }
            LogEvent::CloseContextState => write_str(out, "CloseContextState"),
            LogEvent::Plain { text } | LogEvent::Unparsed { text } => {
                write_str(out, st.resolve(*text));
            }
            LogEvent::ProgramIdMismatch => write_str(out, "Program id mismatch"),
        }
    }
}

fn duration_millis(duration: Duration) -> u64 {
    duration.as_millis().min(u128::from(u64::MAX)) as u64
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use blockzilla_archive_v2::ArchiveV2HotInstructionData;

    fn reference_trimmed(amount: u64, decimals: u8) -> String {
        let d = usize::from(decimals);
        if d > 0 {
            let mut s = format!("{amount:0width$}", width = d + 1);
            s.insert(s.len() - d, '.');
            s.trim_end_matches('0').trim_end_matches('.').to_owned()
        } else {
            amount.to_string()
        }
    }

    #[test]
    fn trimmed_ui_amount_string_matches_agave_across_edge_cases() {
        let cases = [
            (0u64, 0u8),
            (0, 6),
            (0, 255),
            (42, 0),
            (1_000_000, 6),
            (1_500_000, 6),
            (1_234_560, 6),
            (50, 6),
            (1, 9),
            (1, 255),
            (u64::MAX, 0),
            (u64::MAX, 9),
            (u64::MAX, 20),
        ];
        let mut numbers = itoa::Buffer::new();
        for (amount, decimals) in cases {
            let expected = reference_trimmed(amount, decimals);
            let mut encoded = Vec::new();
            write_trimmed_ui_amount_string(&mut encoded, &mut numbers, amount, decimals);
            let mut expected_rowbinary = Vec::new();
            write_str(&mut expected_rowbinary, &expected);
            assert_eq!(
                encoded, expected_rowbinary,
                "mismatch for amount={amount}, decimals={decimals}"
            );
        }
    }

    #[test]
    fn transaction_error_display_matches_solana_runtime_strings() {
        assert_eq!(
            format_transaction_error(&CompactTransactionError::AccountInUse),
            "Account in use"
        );
        assert_eq!(
            format_transaction_error(&CompactTransactionError::InstructionError(
                2,
                CompactInstructionError::Custom(0x1771)
            )),
            "Error processing Instruction 2: custom program error: 0x1771"
        );
        assert_eq!(
            format_transaction_error(&CompactTransactionError::InsufficientFundsForRent {
                account_index: 4
            }),
            "Transaction results in an account (4) with insufficient funds for rent"
        );
        assert_eq!(
            format_transaction_error(&CompactTransactionError::InstructionError(
                0,
                CompactInstructionError::BorshIoError(String::new())
            )),
            "Error processing Instruction 0: Failed to serialize or deserialize account data"
        );
    }

    #[test]
    fn vote_detection_matches_simple_vote_rule() {
        let vote_id = vote_program_pubkey();
        let keys = [[1u8; 32], vote_id];
        let ix = [ArchiveV2HotInstruction {
            program_id_index: 1,
            accounts: vec![0],
            data: ArchiveV2HotInstructionData::Raw(vec![2, 0, 0, 0]),
        }];
        assert!(is_simple_vote_transaction(None, 1, &ix, &keys, &vote_id));
        assert!(is_simple_vote_transaction(None, 2, &ix, &keys, &vote_id));
        assert!(!is_simple_vote_transaction(None, 3, &ix, &keys, &vote_id));
        assert!(!is_simple_vote_transaction(
            Some(0),
            1,
            &ix,
            &keys,
            &vote_id
        ));
    }

    #[test]
    fn blocks_metadata_and_entries_rowbinary_have_exact_layouts() {
        let mut entries_bytes = Vec::new();
        encode_entry_row(&mut entries_bytes, 100, 0, None, 0, 3, 12_500, &[0xaa; 32]);
        // 8 (slot) + 4 (entry_index) + 1 (Null block_time) + 4 (start_tx) + 4 (tx_count) + 8 (num_hashes) + 32 (hash) = 61 bytes
        assert_eq!(entries_bytes.len(), 61);

        let block = ProjectedSuperbankBlock {
            block_id: 0,
            slot: 100,
            parent_slot: 99,
            blockhash: [0x11; 32],
            parent_blockhash: [0x22; 32],
            block_time: Some(1_700_000_000),
            block_height: Some(90),
            tx_count: 3,
            signature_count: 4,
            rewards_present: true,
            rewards_num_partitions: None,
            rewards: vec![ProjectedReward {
                pubkey: [0x33; 32],
                lamports: 5_000,
                post_balance: 1_005_000,
                reward_type: 1,
                commission: None,
            }],
            transactions_rowbinary: Vec::new(),
        };
        let mut meta_bytes = Vec::new();
        encode_blocks_metadata_row(&mut meta_bytes, &block, 1);
        // Header fixed fields: 8 + 8 + 32 + 32 + 9 + 9 + 8 + 8 + 1 = 115 bytes
        // Rewards arrays (1 element each):
        // pubkey: 1 + 32 = 33
        // lamports: 1 + 8 = 9
        // post_balance: 1 + 8 = 9
        // type ("Fee"): 1 + (1 + 1 + 3) = 6
        // commission (None): 1 + 1 = 2
        // commission_bps (None): 1 + 1 = 2
        // num_partitions (None): 1
        assert_eq!(meta_bytes.len(), 115 + 33 + 9 + 9 + 6 + 2 + 2 + 1);
    }

    #[test]
    fn encode_logs_rowbinary_matches_render_logs_byte_for_byte() {
        struct DummyResolver;
        impl PubkeyResolver for DummyResolver {
            fn resolve_pubkey(&self, id: u32) -> Option<[u8; 32]> {
                Some([id as u8; 32])
            }
        }

        let mut cls = CompactLogStream {
            strings: Default::default(),
            data: Default::default(),
            events: Vec::new(),
        };
        let reason_id = cls.strings.push("custom failure reason");
        let plain_id = cls.strings.push("Program log: hello world");
        let mut data_scratch = Vec::new();
        let data_id = cls
            .data
            .push_base64_chunks("AQID BAUG", &mut data_scratch)
            .expect("base64 chunks");

        cls.events = vec![
            LogEvent::Invoke {
                program: CompactPubkey::Id(1),
                depth: 1,
            },
            LogEvent::Consumed {
                program: CompactPubkey::Id(1),
                used: 4_200,
                limit: 200_000,
            },
            LogEvent::Success {
                program: CompactPubkey::Id(1),
            },
            LogEvent::Invoke {
                program: CompactPubkey::Raw([9u8; 32]),
                depth: 2,
            },
            LogEvent::Failure {
                program: CompactPubkey::Raw([9u8; 32]),
                reason: reason_id,
            },
            LogEvent::FailureCustomProgramError {
                program: CompactPubkey::Id(2),
                code: 0x1771,
            },
            LogEvent::Return {
                program: CompactPubkey::Id(2),
                data: data_id,
            },
            LogEvent::Data { data: data_id },
            LogEvent::Plain { text: plain_id },
            LogEvent::CbRequestUnits { units: 150_000 },
            LogEvent::LogTruncated,
        ];

        let mut actual = Vec::new();
        let mut cache = ProgramB58Cache::default();
        let mut numbers = itoa::Buffer::new();
        let mut scratch = String::new();
        encode_logs_rowbinary(
            &mut actual,
            &cls,
            &DummyResolver,
            &mut cache,
            &mut numbers,
            &mut scratch,
        );

        let expected_lines = blockzilla_compact::render_logs(&cls, &DummyResolver);
        let mut expected = Vec::new();
        write_uleb128(&mut expected, expected_lines.len());
        for line in &expected_lines {
            write_str(&mut expected, line);
        }
        assert_eq!(actual, expected);
    }
}
