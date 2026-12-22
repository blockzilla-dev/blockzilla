//! Zero-copy streaming token event dumper (SQLite / summary) and JSONL balance export.

use std::{
    cell::RefCell,
    io::{self, BufWriter, IsTerminal, Write},
    num::NonZeroU32,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use blockzilla_archive_v2::{FRAME0_SIDECAR_DATA, V3Frame0BlockFilter};
use blockzilla_compact_v2_reader::{
    CompactV2MessageSchema, CompactV2MetadataSchema, HttpObjectPathLayout,
    OrderedParallelBlockConfig, RangeSource, S3Credentials, S3SigV4Signer, SourceError,
    archive::{ArchiveInstructionSource, BlockSink, BlockView, QueryError, QueryResult},
    firehose::{FirehoseConfig, FirehoseProjectedBlock, stream_epoch_firehose_with_filter},
    token_events::{
        BlockTokenOps, CountingTokenEventSink, PubkeyId, SPL_TOKEN_PROGRAM_ID,
        TOKEN_2022_PROGRAM_ID, TokenEventSink, TokenEventTracker, TokenExtractorScratch,
        TokenProgramMatcher, TokenTrackerStats, TokenTrackingMode, extract_block_token_ops,
        resolve_registry_ids_batched,
    },
};
use blockzilla_model::{ExecutionStatus, TokenBalanceCoverage, TokenBalanceSide};
use clap::{Args, ValueEnum};
use sha2::{Digest, Sha256};

use crate::{
    stream::{self, ArchiveSourceArgs, ScanArgs, fmt_tps, fmt_u64, progress_bar},
    token_sqlite::{SqliteFinalizeStats, SqliteIndexMode, SqliteTokenSink},
};

/// Output mode for `blockzilla token-dump`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum TokenDumpOutput {
    /// Build a normalized SQLite database of mint creations, token account
    /// creations/closes, transfers, mints, and burns (requires `--sqlite`).
    Sqlite,
    /// Stream and track token events with zero disk I/O and print a throughput summary.
    Summary,
    /// Legacy JSON Lines export of recorded pre/post token balances to stdout.
    Jsonl,
}

#[derive(Args, Debug)]
pub(crate) struct TokenDumpArgs {
    #[command(flatten)]
    pub source: ArchiveSourceArgs,
    #[command(flatten)]
    pub scan: ScanArgs,
    /// Output mode (`sqlite` when `--sqlite` is set; otherwise `jsonl` or `summary`).
    #[arg(long, value_enum)]
    pub output: Option<TokenDumpOutput>,
    /// Output SQLite database file. Implies `--output sqlite`.
    #[arg(long)]
    pub sqlite: Option<PathBuf>,
    /// Replace an existing `--sqlite` file.
    #[arg(long, requires = "sqlite")]
    pub overwrite: bool,
    /// Secondary SQLite indexes to build after bulk insert (`full`, `minimal`, or `none`).
    #[arg(long, value_enum, default_value_t = SqliteIndexMode::Full, requires = "sqlite")]
    pub index_mode: SqliteIndexMode,
    /// Skip building secondary SQLite indexes after bulk insert (alias for `--index-mode none`).
    #[arg(long, requires = "sqlite")]
    pub no_indexes: bool,
    /// Skip deferred `registry.bin` resolution into the SQLite `pubkeys` table.
    #[arg(long)]
    pub no_resolve_pubkeys: bool,
    /// Select one or more base58 mints. When omitted in `sqlite`/`summary` mode,
    /// tracks mints and token accounts as they are created in the epoch.
    #[arg(long = "mint", value_parser = parse_mint)]
    pub mints: Vec<[u8; 32]>,
    /// Track all mints and token accounts observed, even pre-existing ones.
    #[arg(long, conflicts_with = "mints")]
    pub all_mints: bool,
    /// With `--mint`, track only accounts initialized in the scanned range
    /// (disable pre/post token-balance account seeding).
    #[arg(long, requires = "mints")]
    pub created_only: bool,
    /// Target compressed HTTP range segment size in MiB (direct HTTPS streaming).
    #[arg(long, default_value_t = 96, value_parser = clap::value_parser!(u16).range(32..=1024))]
    pub segment_mb: u16,
    /// Incremental frame-aligned sub-batch size in MiB (direct HTTPS streaming).
    #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u16).range(1..=64))]
    pub sub_batch_mb: u16,
    /// Disable ANSI live progress bars and print plain progress lines.
    #[arg(long)]
    pub plain: bool,
}

fn parse_mint(value: &str) -> Result<[u8; 32], String> {
    let mut mint = [0; 32];
    five8::decode_32(value, &mut mint).map_err(|error| match error {
        five8::DecodeError::InvalidChar(_) => format!("Invalid base58 mint: {error}"),
        _ => "A mint must decode to exactly 32 bytes".into(),
    })?;
    Ok(mint)
}

impl TokenDumpArgs {
    fn effective_output(&self) -> Result<TokenDumpOutput> {
        match (self.output, &self.sqlite) {
            (Some(TokenDumpOutput::Sqlite), None) => {
                bail!("--output sqlite requires --sqlite <PATH>")
            }
            (Some(TokenDumpOutput::Jsonl | TokenDumpOutput::Summary), Some(_)) => {
                bail!("--sqlite cannot be combined with --output jsonl or --output summary")
            }
            (Some(mode), _) => Ok(mode),
            (None, Some(_)) => Ok(TokenDumpOutput::Sqlite),
            (None, None) => Ok(TokenDumpOutput::Jsonl),
        }
    }

    fn tracking_mode(&self) -> TokenTrackingMode {
        if self.all_mints {
            TokenTrackingMode::AllMints
        } else if !self.mints.is_empty() {
            TokenTrackingMode::TargetMints
        } else {
            TokenTrackingMode::CreatedMints
        }
    }

    fn seed_from_balances(&self) -> bool {
        !self.mints.is_empty() && !self.created_only
    }

    fn effective_index_mode(&self) -> SqliteIndexMode {
        if self.no_indexes {
            SqliteIndexMode::None
        } else {
            self.index_mode
        }
    }
}

/// Output buffer for standard output. The sink flushes once per accepted
/// block, so each block appears as a whole without one write call per row.
const OUTPUT_BUFFER_BYTES: usize = 1 << 20;

struct TokenSink<W> {
    output: W,
    /// `"source_id":"<id>",` as JSON, written in front of every row.
    source_prefix: Vec<u8>,
    numbers: itoa::Buffer,
    rows: u64,
    blocks: u64,
    last_report: Instant,
}

impl<W: Write> TokenSink<W> {
    fn new(output: W, source_id: &str) -> Self {
        let mut source_prefix = b"{\"source_id\":".to_vec();
        serde_json::to_writer(&mut source_prefix, source_id).expect("a string serializes");
        source_prefix.extend_from_slice(b",\"epoch\":");
        Self {
            output,
            source_prefix,
            numbers: itoa::Buffer::new(),
            rows: 0,
            blocks: 0,
            last_report: Instant::now(),
        }
    }

    fn number(&mut self, value: impl itoa::Integer) -> io::Result<()> {
        let text = self.numbers.format(value);
        self.output.write_all(text.as_bytes())
    }

    /// A JSON string with the base58 transaction signature, or `null`.
    fn signature(&mut self, signature: Option<&[u8; 64]>) -> io::Result<()> {
        let Some(signature) = signature else {
            return self.output.write_all(b"null");
        };
        let mut text = [0u8; five8::BASE58_ENCODED_64_MAX_LEN];
        let length = usize::from(five8::encode_64(signature, &mut text));
        self.output.write_all(b"\"")?;
        self.output.write_all(&text[..length])?;
        self.output.write_all(b"\"")
    }

    /// A JSON string with the base58 key, or `null`.
    fn key(&mut self, key: Option<&[u8; 32]>) -> io::Result<()> {
        let Some(key) = key else {
            return self.output.write_all(b"null");
        };
        let mut text = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
        let length = usize::from(five8::encode_32(key, &mut text));
        self.output.write_all(b"\"")?;
        self.output.write_all(&text[..length])?;
        self.output.write_all(b"\"")
    }

    /// One row. The field order and text are those of the earlier
    /// `#[derive(Serialize)]` row struct, so the bytes are unchanged.
    #[allow(clippy::too_many_arguments)]
    fn row(
        &mut self,
        epoch: u64,
        block_ordinal: u32,
        slot: u64,
        tx_index: u32,
        signature: Option<&[u8; 64]>,
        status: &'static [u8],
        balance: &blockzilla_model::RecordedTokenBalance,
    ) -> io::Result<()> {
        self.output.write_all(&self.source_prefix)?;
        self.number(epoch)?;
        self.output.write_all(b",\"block_ordinal\":")?;
        self.number(block_ordinal)?;
        self.output.write_all(b",\"slot\":")?;
        self.number(slot)?;
        self.output.write_all(b",\"tx_index\":")?;
        self.number(tx_index)?;
        self.output.write_all(b",\"signature\":")?;
        self.signature(signature)?;
        self.output.write_all(b",\"execution_status\":\"")?;
        self.output.write_all(status)?;
        self.output.write_all(match balance.side {
            TokenBalanceSide::Pre => b"\",\"side\":\"pre\",\"balance_index\":",
            TokenBalanceSide::Post => b"\",\"side\":\"post\",\"balance_index\":",
        })?;
        self.number(balance.balance_index)?;
        self.output.write_all(b",\"account_index\":")?;
        self.number(balance.account_index)?;
        self.output.write_all(b",\"mint\":")?;
        self.key(balance.mint.as_ref())?;
        self.output.write_all(b",\"owner\":")?;
        self.key(balance.owner.as_ref())?;
        self.output.write_all(b",\"token_program\":")?;
        self.key(balance.token_program.as_ref())?;
        // A decimal string also preserves every UInt64 value in JavaScript clients.
        self.output.write_all(b",\"amount\":\"")?;
        self.number(balance.amount)?;
        self.output.write_all(b"\",\"decimals\":")?;
        self.number(balance.decimals)?;
        self.output.write_all(b"}\n")
    }
}

impl<W: Write> BlockSink for TokenSink<W> {
    fn visit_block(&mut self, block: BlockView<'_>) -> QueryResult<()> {
        // Do not publish a partly accepted block when required facts are absent.
        for tx in block.transaction_views() {
            if matches!(tx.header.status, ExecutionStatus::Unknown(_))
                || tx.token_balance_coverage != TokenBalanceCoverage::Complete
            {
                return Err(QueryError::sink(std::io::Error::other(format!(
                    "Incomplete token data at slot {}, transaction {}",
                    block.header.slot, tx.header.tx_index,
                ))));
            }
        }
        for tx in block.transaction_views() {
            let status: &'static [u8] = match tx.header.status {
                ExecutionStatus::Succeeded => b"succeeded",
                ExecutionStatus::Failed => b"failed",
                ExecutionStatus::Unknown(_) => unreachable!("checked above"),
            };
            for balance in tx.token_balances {
                self.row(
                    block.header.epoch,
                    block.header.block_ordinal,
                    block.header.slot,
                    tx.header.tx_index,
                    tx.primary_signature,
                    status,
                    balance,
                )
                .map_err(QueryError::sink)?;
                self.rows += 1;
            }
        }
        self.output.flush().map_err(QueryError::sink)?;
        self.blocks += 1;
        if self.last_report.elapsed().as_secs() >= 3 {
            eprintln!(
                "Read {} blocks, wrote {} token balance rows",
                self.blocks, self.rows
            );
            self.last_report = Instant::now();
        }
        Ok(())
    }
}

#[cfg(all(unix, feature = "profile"))]
struct FlamegraphGuard {
    guard: pprof::ProfilerGuard<'static>,
    svg_path: PathBuf,
    folded_path: Option<PathBuf>,
}

#[cfg(all(unix, feature = "profile"))]
impl FlamegraphGuard {
    fn from_env() -> Result<Option<Self>> {
        let Ok(svg) = std::env::var("BLOCKZILLA_FLAMEGRAPH") else {
            return Ok(None);
        };
        if svg.trim().is_empty() {
            return Ok(None);
        }
        let folded_path = std::env::var("BLOCKZILLA_FOLDED")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        let guard = pprof::ProfilerGuardBuilder::default()
            .frequency(499)
            .blocklist(&["libc", "libgcc", "pthread", "vdso"])
            .build()
            .context("start pprof CPU profiler")?;
        Ok(Some(Self {
            guard,
            svg_path: PathBuf::from(svg),
            folded_path,
        }))
    }

    fn finish(self) -> Result<()> {
        let report = self.guard.report().build().context("build pprof report")?;
        let mut svg_file = std::fs::File::create(&self.svg_path)
            .with_context(|| format!("create flamegraph {}", self.svg_path.display()))?;
        report
            .flamegraph(&mut svg_file)
            .context("write flamegraph SVG")?;
        eprintln!("Wrote CPU flamegraph to {}", self.svg_path.display());

        if let Some(folded_path) = self.folded_path {
            let mut f = BufWriter::new(std::fs::File::create(&folded_path)?);
            let mut entries: Vec<(String, isize)> = report
                .data
                .iter()
                .map(|(frames, count)| {
                    let stack = frames
                        .frames
                        .iter()
                        .rev()
                        .flat_map(|symbols| symbols.iter().rev())
                        .map(|sym| sym.name())
                        .collect::<Vec<_>>()
                        .join(";");
                    (format!("{};{}", frames.thread_name, stack), *count)
                })
                .collect();
            entries.sort_by(|a, b| b.1.cmp(&a.1));
            for (stack, count) in entries {
                writeln!(f, "{stack} {count}")?;
            }
            f.flush()?;
            eprintln!("Wrote folded stacks to {}", folded_path.display());
        }
        Ok(())
    }
}

pub(crate) fn run(args: TokenDumpArgs) -> Result<()> {
    #[cfg(all(unix, feature = "profile"))]
    let profiler = FlamegraphGuard::from_env()?;

    let result = match args.effective_output()? {
        TokenDumpOutput::Jsonl => run_legacy_jsonl(args),
        TokenDumpOutput::Sqlite | TokenDumpOutput::Summary => {
            if args.source.archive_dir.is_some() {
                run_local_token_events(&args)
            } else {
                run_firehose_token_events(&args)
            }
        }
    };

    #[cfg(all(unix, feature = "profile"))]
    if let Some(profiler) = profiler {
        profiler.finish()?;
    }

    result
}

fn run_legacy_jsonl(args: TokenDumpArgs) -> Result<()> {
    let started = Instant::now();
    let mut archive =
        stream::open_with_read_concurrency(&args.source, usize::from(args.scan.read_concurrency))?;
    let request = stream::request(&archive, &args.scan)?
        .without_instructions()
        .without_required_signers();
    let request = if args.mints.is_empty() {
        request.with_token_balances()
    } else {
        request.with_token_balances_for(args.mints.iter().copied())
    };
    let source_bytes = serde_json::to_vec(archive.identity())?;
    let source_id = Sha256::digest(&source_bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    eprintln!("Source ID: {source_id}\nWriting recorded token balances to stdout...");
    let mut sink = TokenSink::new(
        BufWriter::with_capacity(OUTPUT_BUFFER_BYTES, io::stdout().lock()),
        &source_id,
    );
    let receipt = archive
        .scan_ordered_parallel(
            &request,
            &mut sink,
            stream::parallel_scan_config(&args.source, &args.scan),
        )
        .context("Token dump stopped; output can contain an incomplete prefix")?;
    sink.output.flush().context("flush token dump output")?;
    archive.verify_local_unchanged()?;
    anyhow::ensure!(
        receipt.scan.blocks == sink.blocks,
        "Token dump block counts differ"
    );
    eprintln!(
        "Token dump complete: {} blocks, {} balance rows in {:.1}s",
        sink.blocks,
        sink.rows,
        started.elapsed().as_secs_f64(),
    );
    Ok(())
}

enum EventSinkDispatch {
    Sqlite(SqliteTokenSink),
    Counting(CountingTokenEventSink),
}

impl TokenEventSink for EventSinkDispatch {
    #[inline]
    fn on_mint_created(
        &mut self,
        slot: u64,
        tx_index: u32,
        program: blockzilla_compact_v2_reader::token_events::TokenProgramKind,
        mint_id: PubkeyId,
        decimals: u8,
        mint_authority_id: Option<PubkeyId>,
        freeze_authority_id: Option<PubkeyId>,
    ) -> Result<(), SourceError> {
        match self {
            Self::Sqlite(s) => s.on_mint_created(
                slot,
                tx_index,
                program,
                mint_id,
                decimals,
                mint_authority_id,
                freeze_authority_id,
            ),
            Self::Counting(s) => s.on_mint_created(
                slot,
                tx_index,
                program,
                mint_id,
                decimals,
                mint_authority_id,
                freeze_authority_id,
            ),
        }
    }

    #[inline]
    fn on_account_created(
        &mut self,
        slot: u64,
        tx_index: u32,
        program: blockzilla_compact_v2_reader::token_events::TokenProgramKind,
        account_id: PubkeyId,
        generation: u32,
        mint_id: PubkeyId,
        owner_id: Option<PubkeyId>,
    ) -> Result<(), SourceError> {
        match self {
            Self::Sqlite(s) => s.on_account_created(
                slot, tx_index, program, account_id, generation, mint_id, owner_id,
            ),
            Self::Counting(s) => s.on_account_created(
                slot, tx_index, program, account_id, generation, mint_id, owner_id,
            ),
        }
    }

    #[inline]
    fn on_account_closed(
        &mut self,
        slot: u64,
        tx_index: u32,
        account_id: PubkeyId,
        generation: u32,
    ) -> Result<(), SourceError> {
        match self {
            Self::Sqlite(s) => s.on_account_closed(slot, tx_index, account_id, generation),
            Self::Counting(s) => s.on_account_closed(slot, tx_index, account_id, generation),
        }
    }

    #[inline]
    fn on_account_owner_changed(
        &mut self,
        slot: u64,
        tx_index: u32,
        account_id: PubkeyId,
        generation: u32,
        new_owner_id: PubkeyId,
    ) -> Result<(), SourceError> {
        match self {
            Self::Sqlite(s) => {
                s.on_account_owner_changed(slot, tx_index, account_id, generation, new_owner_id)
            }
            Self::Counting(s) => {
                s.on_account_owner_changed(slot, tx_index, account_id, generation, new_owner_id)
            }
        }
    }

    #[inline]
    fn on_transfer(
        &mut self,
        slot: u64,
        tx_index: u32,
        ix_order: u16,
        program: blockzilla_compact_v2_reader::token_events::TokenProgramKind,
        mint_id: PubkeyId,
        src_id: PubkeyId,
        dst_id: PubkeyId,
        amount: u64,
    ) -> Result<(), SourceError> {
        match self {
            Self::Sqlite(s) => s.on_transfer(
                slot, tx_index, ix_order, program, mint_id, src_id, dst_id, amount,
            ),
            Self::Counting(s) => s.on_transfer(
                slot, tx_index, ix_order, program, mint_id, src_id, dst_id, amount,
            ),
        }
    }

    #[inline]
    fn on_mint_to(
        &mut self,
        slot: u64,
        tx_index: u32,
        ix_order: u16,
        program: blockzilla_compact_v2_reader::token_events::TokenProgramKind,
        mint_id: PubkeyId,
        dst_id: PubkeyId,
        amount: u64,
    ) -> Result<(), SourceError> {
        match self {
            Self::Sqlite(s) => {
                s.on_mint_to(slot, tx_index, ix_order, program, mint_id, dst_id, amount)
            }
            Self::Counting(s) => {
                s.on_mint_to(slot, tx_index, ix_order, program, mint_id, dst_id, amount)
            }
        }
    }

    #[inline]
    fn on_burn(
        &mut self,
        slot: u64,
        tx_index: u32,
        ix_order: u16,
        program: blockzilla_compact_v2_reader::token_events::TokenProgramKind,
        mint_id: PubkeyId,
        src_id: PubkeyId,
        amount: u64,
    ) -> Result<(), SourceError> {
        match self {
            Self::Sqlite(s) => {
                s.on_burn(slot, tx_index, ix_order, program, mint_id, src_id, amount)
            }
            Self::Counting(s) => {
                s.on_burn(slot, tx_index, ix_order, program, mint_id, src_id, amount)
            }
        }
    }

    #[inline]
    fn on_block_complete(&mut self, slot: u64) -> Result<(), SourceError> {
        match self {
            Self::Sqlite(s) => s.on_block_complete(slot),
            Self::Counting(s) => s.on_block_complete(slot),
        }
    }
}

fn build_firehose_config(args: &TokenDumpArgs, is_tty: bool) -> Result<FirehoseConfig> {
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
    config.first_block = args.scan.first_block;
    config.max_blocks = args.scan.max_blocks.map(NonZeroU32::get);
    config.progress_interval = if is_tty {
        Duration::from_millis(100)
    } else {
        Duration::from_secs(2)
    };
    Ok(config)
}

fn mode_label(mode: TokenTrackingMode, mint_count: usize, seed_balances: bool) -> String {
    match mode {
        TokenTrackingMode::CreatedMints => {
            "created-mints (mints & token accounts as created)".into()
        }
        TokenTrackingMode::TargetMints => format!(
            "target-mints ({mint_count} mint{}, balance-seed={})",
            if mint_count == 1 { "" } else { "s" },
            if seed_balances { "on" } else { "off" }
        ),
        TokenTrackingMode::AllMints => "all-mints".into(),
    }
}

struct FirehoseTokenSetup {
    matcher: TokenProgramMatcher,
    registry_entries: u32,
    bind_elapsed: Duration,
}

/// Build a zero-false-negative V3 Frame 0 block prefilter for SPL Token / Token-2022
/// indexing (and optional `--mint` targets).
///
/// Every committed SPL Token / Token-2022 op invokes SPL Token or Token-2022
/// (present in Frame 0 `block_program_ids`), and every op touching a target mint
/// (including unchecked `Transfer`, `CloseAccount`, `SetAuthority`, and
/// `InitializeMint`) references the mint in either `block_mints` (via runtime
/// pre/post token balances) or `block_pubkey_ids` (via instruction accounts).
fn build_token_frame0_filter(
    matcher: &TokenProgramMatcher,
    is_definitive_v3: bool,
    epoch: u64,
) -> V3Frame0BlockFilter {
    let mut program_ids = Vec::with_capacity(2);
    if let Some(id) = matcher.spl_token_id {
        program_ids.push(id);
    }
    if let Some(id) = matcher.token_2022_id {
        program_ids.push(id);
    }
    let program_raws = if is_definitive_v3 {
        Vec::new()
    } else {
        vec![SPL_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID]
    };
    let mut impossible = is_definitive_v3 && program_ids.is_empty();

    // `I9`: Epochs prior to 146 have no runtime `pre/post_token_balances`, so Frame 0
    // `block_mints` is empty and plain SPL `Transfer` instructions do not name the mint key.
    // Filter by SPL Token / Token-2022 programs only on those early epochs to avoid false negatives.
    let mut mint_ids = Vec::new();
    let mut mint_raws = Vec::new();
    if !matcher.target_mints.is_empty() && epoch >= 146 {
        mint_ids.reserve(matcher.target_mints.len());
        for &(raw, id) in &matcher.target_mints {
            if let Some(id) = id {
                mint_ids.push(id);
            }
            if !is_definitive_v3 {
                mint_raws.push(raw);
            }
        }
        if is_definitive_v3 && mint_ids.is_empty() {
            impossible = true;
        }
    }

    V3Frame0BlockFilter {
        any_pubkey_ids: Vec::new(),
        any_pubkey_raws: Vec::new(),
        any_program_ids: program_ids,
        any_program_raws: program_raws,
        any_mint_ids: mint_ids,
        any_mint_raws: mint_raws,
        impossible,
    }
    .normalized()
}

fn run_firehose_token_events(args: &TokenDumpArgs) -> Result<()> {
    let wall_t0 = Instant::now();
    let is_tty = !args.plain && io::stdout().is_terminal();
    let config = build_firehose_config(args, is_tty)?;
    let tracking_mode = args.tracking_mode();
    let seed_from_balances = args.seed_from_balances();
    let mode_text = mode_label(tracking_mode, args.mints.len(), seed_from_balances);

    let mut sink = match &args.sqlite {
        Some(path) => {
            EventSinkDispatch::Sqlite(SqliteTokenSink::create(path.clone(), args.overwrite)?)
        }
        None => EventSinkDispatch::Counting(CountingTokenEventSink),
    };

    if is_tty {
        println!("\x1b[1;36m⚡ BLOCKZILLA TOKEN-DUMP\x1b[0m — Zero-Copy Ordered Token Stream");
    } else {
        println!("BLOCKZILLA TOKEN-DUMP — Zero-Copy Ordered Token Stream");
    }
    println!("  Source : {}", config.epoch_url);
    println!(
        "  Config : epoch={} · nw={} ({} MiB segs / {} MiB chunks) · dw={} · mode={}",
        config.epoch,
        config.net_workers,
        args.segment_mb,
        args.sub_batch_mb,
        config.decode_workers,
        mode_text
    );
    if let Some(path) = &args.sqlite {
        println!("  Output : {}", path.display());
    }

    let printed_lines = AtomicUsize::new(0);
    let tracker: RefCell<Option<TokenEventTracker>> = RefCell::new(None);
    let mut resolved_pubkeys: Vec<(PubkeyId, [u8; 32])> = Vec::new();
    let mut resolve_elapsed = Duration::ZERO;
    let mut bind_elapsed = Duration::ZERO;
    let resolve_workers = config.net_workers.clamp(4, 64);

    let report = stream_epoch_firehose_with_filter(
        &config,
        |http, registry_entries, idx, is_definitive_v3| {
            let bind_t0 = Instant::now();
            let matcher = TokenProgramMatcher::bind_from_source(
                http,
                registry_entries,
                &args.mints,
                seed_from_balances,
            )?;
            let bind_dt = bind_t0.elapsed();
            bind_elapsed = bind_dt;
            let f0_filter = build_token_frame0_filter(&matcher, is_definitive_v3, config.epoch);
            *tracker.borrow_mut() = Some(TokenEventTracker::new(
                tracking_mode,
                registry_entries,
                &matcher.target_mints,
            ));
            println!(
                "  Index  : {} blocks · {} txs · {:.2} GiB zstd · index {:.0} ms + mphf bind {:.0} ms (spl={:?}, t22={:?}{})",
                fmt_u64(idx.blocks),
                fmt_u64(idx.transactions),
                idx.compressed_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                idx.elapsed.as_secs_f64() * 1_000.0,
                bind_dt.as_secs_f64() * 1_000.0,
                matcher.spl_token_id,
                matcher.token_2022_id,
                if is_definitive_v3 {
                    ", v3-f0-filter=on"
                } else {
                    ""
                },
            );
            println!();
            Ok((
                FirehoseTokenSetup {
                    matcher,
                    registry_entries,
                    bind_elapsed: bind_dt,
                },
                Some(f0_filter),
            ))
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
                    "\x1b[2K  Wire    : \x1b[1;33m{:5.2} Gbps\x1b[0m ({:6.1} MiB/s) · dec {:4.2} GiB/s · tok-ix {:>10} · streams {:>3} · {:5.1}s\n",
                    gbps,
                    mib_s,
                    dec_gibs,
                    fmt_u64(p.ordered_instructions),
                    p.active_streams,
                    secs,
                );
                let _ = io::stdout().flush();
            } else if !p.is_final {
                println!(
                    "  [{:5.1}s] ord={:5.1}% ({:>12}) dec={:5.1}% ({:>12}) | {:5.2} Gbps ({:6.1} MiB/s) | tok-ix={} streams={}",
                    secs,
                    frac_ord * 100.0,
                    fmt_tps(ord_tps),
                    frac_dec * 100.0,
                    fmt_tps(dec_tps),
                    gbps,
                    mib_s,
                    fmt_u64(p.ordered_instructions),
                    p.active_streams,
                );
            }
        },
        |_worker_id, _setup| TokenExtractorScratch::new(),
        |scratch, setup, borrowed| {
            let (tx_count, outer_tok, inner_tok, ops) =
                if let Some(f0) = borrowed.block.v3_skipped_frame0() {
                    (u64::from(f0.tx_count), 0, 0, BlockTokenOps::default())
                } else {
                    extract_block_token_ops(
                        scratch,
                        &setup.matcher,
                        CompactV2MessageSchema::Current,
                        CompactV2MetadataSchema::CurrentTypedError,
                        borrowed.registry_entries,
                        borrowed.row.slot,
                        borrowed.block.tx_rows(),
                        borrowed.block.message_bytes(),
                        borrowed.block.metadata_bytes(),
                    )?
                };
            let checksum = tx_count ^ ((ops.ops.len() as u64) << 17) ^ borrowed.row.slot;
            Ok(FirehoseProjectedBlock {
                block_ordinal: borrowed.block_ordinal,
                slot: borrowed.row.slot,
                transactions: tx_count,
                instructions: outer_tok + inner_tok,
                inner_instructions: inner_tok,
                decoded_bytes: borrowed.decoded_bytes,
                checksum,
                value: ops,
            })
        },
        |projected: FirehoseProjectedBlock<BlockTokenOps>| {
            let mut guard = tracker.borrow_mut();
            let t = guard.as_mut().expect("tracker initialized during setup");
            t.process_block(
                projected.slot,
                projected.transactions,
                &projected.value,
                &mut sink,
            )
        },
        |http, setup| {
            let _ = setup.bind_elapsed;
            if args.sqlite.is_some() && !args.no_resolve_pubkeys {
                let guard = tracker.borrow();
                let t = guard.as_ref().expect("tracker exists");
                let t_res = Instant::now();
                let mut pairs = resolve_registry_ids_batched(
                    http,
                    setup.registry_entries,
                    t.referenced_registry_ids(),
                    resolve_workers,
                )?;
                pairs.extend_from_slice(t.inline_keys());
                resolved_pubkeys = pairs;
                resolve_elapsed = t_res.elapsed();
            }
            Ok(())
        },
    )?;

    let tracker = tracker.into_inner().expect("tracker exists");
    let stats = tracker.stats;

    let sqlite_stats = match sink {
        EventSinkDispatch::Sqlite(sqlite_sink) => {
            if args.no_resolve_pubkeys {
                resolved_pubkeys.extend_from_slice(tracker.inline_keys());
            }
            let meta = vec![
                ("epoch", args.source.epoch.to_string()),
                ("source_url", config.epoch_url.clone()),
                ("mode", mode_text.clone()),
                ("blocks", stats.blocks.to_string()),
                ("transactions", stats.transactions.to_string()),
                ("mints_created", stats.mints_created.to_string()),
                ("accounts_created", stats.accounts_created.to_string()),
                ("accounts_closed", stats.accounts_closed.to_string()),
                ("transfers", stats.transfers.to_string()),
                ("mint_tos", stats.mint_tos.to_string()),
                ("burns", stats.burns.to_string()),
            ];
            Some(sqlite_sink.finish(
                &resolved_pubkeys,
                &meta,
                args.effective_index_mode(),
                config.decode_workers,
            )?)
        }
        EventSinkDispatch::Counting(_) => None,
    };

    let end_to_end = wall_t0.elapsed();
    print_token_summary_box(
        args.source.epoch,
        &mode_text,
        end_to_end,
        report.index.elapsed,
        bind_elapsed,
        report.stream_elapsed,
        report.compressed_bytes,
        report.decoded_bytes,
        report.wire_bytes,
        report.stream_wire_bytes,
        report.skipped_blocks_by_frame0,
        stats,
        tracker.referenced_registry_ids().len(),
        tracker.inline_keys().len(),
        resolve_elapsed,
        sqlite_stats,
        args.sqlite.as_deref(),
        is_tty,
    );
    Ok(())
}

fn run_local_token_events(args: &TokenDumpArgs) -> Result<()> {
    let wall_t0 = Instant::now();
    let tracking_mode = args.tracking_mode();
    let seed_from_balances = args.seed_from_balances();
    let mode_text = mode_label(tracking_mode, args.mints.len(), seed_from_balances);

    let archive =
        stream::open_with_read_concurrency(&args.source, usize::from(args.scan.read_concurrency))?;
    let reader = archive
        .local_reader()
        .context("local token event scan requires --archive-dir")?;
    let bind_t0 = Instant::now();
    let matcher = Arc::new(TokenProgramMatcher::bind_from_source(
        reader.source(),
        reader.registry_entries(),
        &args.mints,
        seed_from_balances,
    )?);
    let bind_elapsed = bind_t0.elapsed();

    let total_rows = reader.index().rows.len();
    let start_row = (args.scan.first_block as usize).min(total_rows);
    let end_row = match args.scan.max_blocks {
        Some(limit) => start_row
            .saturating_add(limit.get() as usize)
            .min(total_rows),
        None => total_rows,
    };

    let mut sink = match &args.sqlite {
        Some(path) => {
            EventSinkDispatch::Sqlite(SqliteTokenSink::create(path.clone(), args.overwrite)?)
        }
        None => EventSinkDispatch::Counting(CountingTokenEventSink),
    };
    let mut tracker = TokenEventTracker::new(
        tracking_mode,
        reader.registry_entries(),
        &matcher.target_mints,
    );
    let workers = args.scan.resolved_threads();
    let message_schema = reader.message_schema();
    let metadata_schema = reader.metadata_schema();
    let registry_entries = reader.registry_entries();

    let stream_t0 = Instant::now();
    let mut local_decoded_bytes = 0u64;
    let mut local_compressed_bytes = 0u64;
    let mut skipped_blocks_by_frame0 = 0u64;

    let use_local_v3_frame0_filter = reader.is_compact_hot_payload()
        && (!args.mints.is_empty()
            || reader
                .source()
                .size(FRAME0_SIDECAR_DATA)
                .ok()
                .flatten()
                .is_some());

    if use_local_v3_frame0_filter {
        let f0_filter = build_token_frame0_filter(
            &matcher,
            reader.is_definitive_v3(),
            archive.identity().epoch,
        );
        let total_in_range = (end_row - start_row) as u64;
        let matched_rows = reader.filter_matching_v3_rows_parallel(
            start_row..end_row,
            &f0_filter,
            workers.max(1),
        )?;
        skipped_blocks_by_frame0 = total_in_range.saturating_sub(matched_rows.len() as u64);
        tracker.stats.blocks = tracker
            .stats
            .blocks
            .saturating_add(skipped_blocks_by_frame0);

        let worker_count = workers.clamp(1, 64).min(matched_rows.len().max(1));
        let chunk_size = (worker_count * 4).clamp(16, 256);
        for chunk in matched_rows.chunks(chunk_size) {
            let next = AtomicUsize::new(0);
            let mut results: Vec<Option<Result<(u64, u64, u64, u64, BlockTokenOps)>>> =
                (0..chunk.len()).map(|_| None).collect();
            let results_mutex = std::sync::Mutex::new(&mut results);
            std::thread::scope(|scope| {
                let active = worker_count.min(chunk.len());
                let mut handles = Vec::with_capacity(active);
                for _ in 0..active {
                    let next = &next;
                    let results_mutex = &results_mutex;
                    let matcher = &matcher;
                    handles.push(scope.spawn(move || {
                        let mut scratch = TokenExtractorScratch::new();
                        loop {
                            let idx = next.fetch_add(1, Ordering::Relaxed);
                            let Some(&row_idx) = chunk.get(idx) else {
                                break;
                            };
                            let res = (|| -> Result<(u64, u64, u64, u64, BlockTokenOps)> {
                                let decoded = reader.read_block(row_idx)?;
                                let slot = decoded.block.header.slot;
                                let comp_len = u64::from(decoded.index_row.compressed_len);
                                let unc_len = u64::from(decoded.index_row.uncompressed_len);
                                let (tx_count, _outer, _inner, ops) = extract_block_token_ops(
                                    &mut scratch,
                                    matcher,
                                    message_schema,
                                    metadata_schema,
                                    registry_entries,
                                    slot,
                                    decoded.block.tx_rows.iter().copied(),
                                    &decoded.block.message_bytes,
                                    &decoded.block.metadata_bytes,
                                )?;
                                Ok((slot, tx_count, comp_len, unc_len, ops))
                            })();
                            results_mutex.lock().unwrap()[idx] = Some(res);
                        }
                    }));
                }
                for h in handles {
                    h.join().expect("local v3 token decode worker panicked");
                }
            });
            for slot_res in results {
                let (slot, tx_count, comp_len, unc_len, ops) =
                    slot_res.expect("chunk row completed")?;
                local_compressed_bytes += comp_len;
                local_decoded_bytes += unc_len;
                tracker
                    .process_block(slot, tx_count, &ops, &mut sink)
                    .map_err(anyhow::Error::from)?;
            }
        }
    } else {
        let mut parallel = OrderedParallelBlockConfig {
            decode_workers: workers,
            discard_rewards: true,
            ..OrderedParallelBlockConfig::default()
        };
        parallel.compressed_buffer_count = workers.clamp(1, 4);

        let stats_reader = reader.process_borrowed_blocks_parallel_ordered(
            start_row..end_row,
            parallel,
            |_| Ok::<_, anyhow::Error>(TokenExtractorScratch::new()),
            |scratch, _row_idx, block| {
                let slot = block.header().slot;
                let unc_len = u64::from(block.index_row.uncompressed_len);
                let (tx_count, _outer, _inner, ops) = extract_block_token_ops(
                    scratch,
                    &matcher,
                    message_schema,
                    metadata_schema,
                    registry_entries,
                    slot,
                    block.tx_rows(),
                    block.message_bytes(),
                    block.metadata_bytes(),
                )?;
                Ok((slot, tx_count, unc_len, ops))
            },
            |_row_idx, (slot, tx_count, unc_len, ops)| {
                local_decoded_bytes += unc_len;
                tracker
                    .process_block(slot, tx_count, &ops, &mut sink)
                    .map_err(anyhow::Error::from)
            },
        )?;
        local_compressed_bytes = stats_reader.compressed_bytes;
    }
    let stream_elapsed = stream_t0.elapsed();
    archive.verify_local_unchanged()?;

    let mut resolve_elapsed = Duration::ZERO;
    let mut resolved_pubkeys = Vec::new();
    if args.sqlite.is_some() && !args.no_resolve_pubkeys {
        let t_res = Instant::now();
        let mut pairs = resolve_registry_ids_batched(
            reader.source(),
            registry_entries,
            tracker.referenced_registry_ids(),
            workers,
        )?;
        pairs.extend_from_slice(tracker.inline_keys());
        resolved_pubkeys = pairs;
        resolve_elapsed = t_res.elapsed();
    }

    let stats = tracker.stats;
    let sqlite_stats = match sink {
        EventSinkDispatch::Sqlite(sqlite_sink) => {
            if args.no_resolve_pubkeys {
                resolved_pubkeys.extend_from_slice(tracker.inline_keys());
            }
            let meta = vec![
                ("epoch", args.source.epoch.to_string()),
                ("mode", mode_text.clone()),
                ("blocks", stats.blocks.to_string()),
                ("transactions", stats.transactions.to_string()),
                ("mints_created", stats.mints_created.to_string()),
                ("accounts_created", stats.accounts_created.to_string()),
                ("accounts_closed", stats.accounts_closed.to_string()),
                ("transfers", stats.transfers.to_string()),
                ("mint_tos", stats.mint_tos.to_string()),
                ("burns", stats.burns.to_string()),
            ];
            Some(sqlite_sink.finish(
                &resolved_pubkeys,
                &meta,
                args.effective_index_mode(),
                workers,
            )?)
        }
        EventSinkDispatch::Counting(_) => None,
    };

    print_token_summary_box(
        args.source.epoch,
        &mode_text,
        wall_t0.elapsed(),
        Duration::ZERO,
        bind_elapsed,
        stream_elapsed,
        local_compressed_bytes,
        local_decoded_bytes,
        local_compressed_bytes,
        local_compressed_bytes,
        skipped_blocks_by_frame0,
        stats,
        tracker.referenced_registry_ids().len(),
        tracker.inline_keys().len(),
        resolve_elapsed,
        sqlite_stats,
        args.sqlite.as_deref(),
        !args.plain && io::stdout().is_terminal(),
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn print_token_summary_box(
    epoch: u64,
    mode: &str,
    total_elapsed: Duration,
    index_elapsed: Duration,
    bind_elapsed: Duration,
    stream_elapsed: Duration,
    compressed_bytes: u64,
    decoded_bytes: u64,
    wire_bytes: u64,
    stream_wire_bytes: u64,
    skipped_blocks_by_frame0: u64,
    stats: TokenTrackerStats,
    unique_reg_ids: usize,
    unique_inline_keys: usize,
    resolve_elapsed: Duration,
    sqlite: Option<SqliteFinalizeStats>,
    sqlite_path: Option<&std::path::Path>,
    is_tty: bool,
) {
    let total_secs = total_elapsed.as_secs_f64().max(0.001);
    let stream_secs = stream_elapsed.as_secs_f64().max(0.001);
    let cold_tps = stats.transactions as f64 / total_secs;
    let stream_tps = stats.transactions as f64 / stream_secs;
    let blk_s = stats.blocks as f64 / total_secs;
    let wire_gbps = (wire_bytes as f64) * 8.0 / 1e9 / total_secs;
    let stream_gbps = (stream_wire_bytes as f64) * 8.0 / 1e9 / stream_secs;
    let dec_gibs = (decoded_bytes as f64) / (1024.0 * 1024.0 * 1024.0) / total_secs;
    let total_events = stats.transfers + stats.mint_tos + stats.burns;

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

    println!();
    println!(
        "{b_cyan}╔══════════════════════════════════════════════════════════════════════════════╗{reset}"
    );
    row(
        format!("BLOCKZILLA TOKEN-DUMP EPOCH {epoch} — COMPLETE"),
        None,
    );
    println!(
        "{b_cyan}╠══════════════════════════════════════════════════════════════════════════════╣{reset}"
    );
    let r_tps_e2e = format!(
        "TPS (end-to-end)        : {:>14} tx/s  ({} blk/s)",
        fmt_u64(cold_tps.round() as u64),
        fmt_u64(blk_s.round() as u64),
    );
    let r_tps_e2e_c = format!(
        "{b_green}TPS (end-to-end)        : {:>14} tx/s{reset}  ({} blk/s)",
        fmt_u64(cold_tps.round() as u64),
        fmt_u64(blk_s.round() as u64),
    );
    row(r_tps_e2e, Some(r_tps_e2e_c));
    row(
        format!(
            "TPS (stream + track)    : {:>14} tx/s  (stream {:.2}s)",
            fmt_u64(stream_tps.round() as u64),
            stream_secs,
        ),
        None,
    );
    let r_net = format!(
        "Network / Decode        : {:>5.2} Gbps (stream {:.2} Gbps) · dec {:.2} GiB/s",
        wire_gbps, stream_gbps, dec_gibs,
    );
    let r_net_c = format!(
        "{b_yellow}Network / Decode        : {:>5.2} Gbps{reset} (stream {:.2} Gbps) · dec {:.2} GiB/s",
        wire_gbps, stream_gbps, dec_gibs,
    );
    row(r_net, Some(r_net_c));
    row(
        format!(
            "Archive Size            : {:.2} GiB zstd -> {:.2} GiB raw ({} blks)",
            compressed_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
            decoded_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
            fmt_u64(stats.blocks),
        ),
        None,
    );
    println!(
        "{b_cyan}╠══════════════════════════════════════════════════════════════════════════════╣{reset}"
    );
    row(format!("Tracking Mode           : {mode}"), None);
    if skipped_blocks_by_frame0 > 0 {
        let skip_pct = if stats.blocks > 0 {
            (skipped_blocks_by_frame0 as f64) * 100.0 / (stats.blocks as f64)
        } else {
            0.0
        };
        row(
            format!(
                "V3 Frame-0 Prefilter    : {} / {} blks skipped ({skip_pct:.2}%)",
                fmt_u64(skipped_blocks_by_frame0),
                fmt_u64(stats.blocks),
            ),
            None,
        );
    }
    row(
        format!(
            "Transactions            : {} total · {} tok-tx · {} failed skipped",
            fmt_u64(stats.transactions),
            fmt_u64(stats.token_txs),
            fmt_u64(stats.skipped_failed_txs),
        ),
        None,
    );
    row(
        format!(
            "Lifecycle               : {} mints · {} accts created · {} closed",
            fmt_u64(stats.mints_created),
            fmt_u64(stats.accounts_created),
            fmt_u64(stats.accounts_closed),
        ),
        None,
    );
    row(
        format!(
            "Events ({:>11})   : {} xfer · {} mint · {} burn",
            fmt_u64(total_events),
            fmt_u64(stats.transfers),
            fmt_u64(stats.mint_tos),
            fmt_u64(stats.burns),
        ),
        None,
    );
    row(
        format!(
            "Unique Pubkeys          : {} registry + {} inline (raw ops: {})",
            fmt_u64(unique_reg_ids as u64),
            fmt_u64(unique_inline_keys as u64),
            fmt_u64(stats.raw_ops_seen),
        ),
        None,
    );
    row(
        format!(
            "Timings (total {:>6.2}s) : idx {:.0}ms · mphf {:.0}ms · stream {:.2}s · reg {:.2}s",
            total_secs,
            index_elapsed.as_secs_f64() * 1_000.0,
            bind_elapsed.as_secs_f64() * 1_000.0,
            stream_secs,
            resolve_elapsed.as_secs_f64(),
        ),
        None,
    );
    if let Some(sq) = sqlite {
        row(
            format!(
                "SQLite Timings          : sql {:.2}s · pubkeys {:.2}s · indexes {:.2}s",
                sq.writer_sql_elapsed.as_secs_f64(),
                sq.pubkey_insert_elapsed.as_secs_f64(),
                sq.index_build_elapsed.as_secs_f64(),
            ),
            None,
        );
        if let Some(path) = sqlite_path {
            row(
                format!(
                    "SQLite Output           : {:.2} MiB · {} pubkeys ({})",
                    sq.file_bytes as f64 / (1024.0 * 1024.0),
                    fmt_u64(sq.pubkeys_written as u64),
                    path.display(),
                ),
                None,
            );
        }
    }
    println!(
        "{b_cyan}╚══════════════════════════════════════════════════════════════════════════════╝{reset}"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use blockzilla_model::{
        BlockHeader, CanonicalTransaction, CoverageReason, CpiCoverage, InstructionCoverage,
        RecordedTokenBalance, TransactionHeader,
    };

    fn transaction() -> CanonicalTransaction {
        CanonicalTransaction {
            header: TransactionHeader {
                tx_index: 0,
                status: ExecutionStatus::Failed,
                failed_outer_instruction_index: None,
                instruction_coverage: InstructionCoverage::Unknown(
                    CoverageReason::ProjectionNotRequested,
                ),
                cpi_coverage: CpiCoverage::NotRecorded,
            },
            primary_signature: Some([5; 64]),
            required_signers: Vec::new(),
            instructions: Vec::new(),
            token_balance_coverage: TokenBalanceCoverage::Complete,
            token_balances: vec![RecordedTokenBalance {
                side: TokenBalanceSide::Post,
                balance_index: 9,
                account_index: 4,
                mint: None,
                owner: Some([1; 32]),
                token_program: None,
                amount: u64::MAX,
                decimals: 9,
            }],
        }
    }

    fn sink() -> TokenSink<Vec<u8>> {
        TokenSink::new(Vec::new(), "source-test")
    }

    /// The row struct the dump serialized before the direct writer.
    #[derive(serde::Serialize)]
    struct TokenRow<'a> {
        source_id: &'a str,
        epoch: u64,
        block_ordinal: u32,
        slot: u64,
        tx_index: u32,
        signature: Option<String>,
        execution_status: &'static str,
        side: TokenBalanceSide,
        balance_index: u32,
        account_index: u32,
        mint: Option<String>,
        owner: Option<String>,
        token_program: Option<String>,
        amount: String,
        decimals: u8,
    }

    #[test]
    fn direct_rows_equal_the_serde_rows_byte_for_byte() {
        let key = |seed: u64| {
            let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            let mut key = [0u8; 32];
            for byte in &mut key {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = state as u8;
            }
            key[..(seed % 4) as usize].fill(0);
            key
        };
        let encode_32 = |key: [u8; 32]| {
            let mut out = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
            let len = five8::encode_32(&key, &mut out) as usize;
            String::from_utf8(out[..len].to_vec()).unwrap()
        };
        let encode_64 = |sig: [u8; 64]| {
            let mut out = [0u8; five8::BASE58_ENCODED_64_MAX_LEN];
            let len = five8::encode_64(&sig, &mut out) as usize;
            String::from_utf8(out[..len].to_vec()).unwrap()
        };
        let text = |key: Option<[u8; 32]>| key.map(encode_32);
        let signature_text = |signature: Option<[u8; 64]>| signature.map(encode_64);
        for source_id in ["source-test", "a\"b\\c\u{1}"] {
            let mut sink = TokenSink::new(Vec::new(), source_id);
            let mut expected = Vec::new();
            for index in 0..300u64 {
                let balance = RecordedTokenBalance {
                    side: if index % 2 == 0 {
                        TokenBalanceSide::Pre
                    } else {
                        TokenBalanceSide::Post
                    },
                    balance_index: [0, 9, u32::MAX][index as usize % 3],
                    account_index: [0, 4, u32::MAX][index as usize % 3],
                    mint: (index % 5 != 0).then(|| key(index)),
                    owner: (index % 3 != 0).then(|| key(index + 1000)),
                    token_program: (index % 7 != 0).then(|| [0; 32]),
                    amount: [0, 1, u64::MAX, 123_456_789][index as usize % 4],
                    decimals: [0, 6, 9, u8::MAX][index as usize % 4],
                };
                let signature = (index % 4 != 0).then(|| {
                    let mut signature = [0u8; 64];
                    signature[..32].copy_from_slice(&key(index));
                    signature[32..].copy_from_slice(&key(index + 7));
                    signature
                });
                let (status, status_text) = if index % 3 == 0 {
                    (&b"failed"[..], "failed")
                } else {
                    (&b"succeeded"[..], "succeeded")
                };
                let (epoch, ordinal, slot, tx_index) = (
                    [0, 900, u64::MAX][index as usize % 3],
                    index as u32,
                    index * 7,
                    index as u32,
                );
                serde_json::to_writer(
                    &mut expected,
                    &TokenRow {
                        source_id,
                        epoch,
                        block_ordinal: ordinal,
                        slot,
                        tx_index,
                        signature: signature_text(signature),
                        execution_status: status_text,
                        side: balance.side,
                        balance_index: balance.balance_index,
                        account_index: balance.account_index,
                        mint: text(balance.mint),
                        owner: text(balance.owner),
                        token_program: text(balance.token_program),
                        amount: balance.amount.to_string(),
                        decimals: balance.decimals,
                    },
                )
                .unwrap();
                expected.push(b'\n');
                sink.row(
                    epoch,
                    ordinal,
                    slot,
                    tx_index,
                    signature.as_ref(),
                    status,
                    &balance,
                )
                .unwrap();
            }
            assert_eq!(
                String::from_utf8(sink.output).unwrap(),
                String::from_utf8(expected).unwrap()
            );
        }
    }

    fn header() -> BlockHeader {
        BlockHeader {
            epoch: 900,
            block_ordinal: 7,
            slot: 388_800_010,
        }
    }

    #[test]
    fn dump_keeps_exact_amount_source_coordinates_failed_status_and_unknown_keys() {
        let mut sink = sink();
        sink.visit_block(BlockView {
            counts: None,
            header: header(),
            transactions: &[transaction()],
        })
        .unwrap();
        let row: serde_json::Value = serde_json::from_slice(&sink.output).unwrap();
        assert_eq!(row["amount"], u64::MAX.to_string());
        assert_eq!(row["mint"], serde_json::Value::Null);
        let mut expected_sig = [0u8; five8::BASE58_ENCODED_64_MAX_LEN];
        let expected_sig_len = five8::encode_64(&[5; 64], &mut expected_sig) as usize;
        assert_eq!(
            row["signature"],
            std::str::from_utf8(&expected_sig[..expected_sig_len]).unwrap()
        );
        assert_eq!(row["execution_status"], "failed");
        assert_eq!(row["balance_index"], 9);
        assert_eq!(row["account_index"], 4);
        assert_eq!(row["source_id"], "source-test");
        assert_eq!(sink.rows, 1);
    }

    #[test]
    fn incomplete_block_is_rejected_before_its_first_output_row() {
        let first = transaction();
        let mut second = transaction();
        second.header.tx_index = 1;
        second.token_balance_coverage =
            TokenBalanceCoverage::Unknown(CoverageReason::MetadataAbsent);
        let mut sink = sink();
        assert!(
            sink.visit_block(BlockView {
                counts: None,
                header: header(),
                transactions: &[first, second]
            })
            .is_err()
        );
        assert!(sink.output.is_empty());
        assert_eq!(sink.blocks, 0);
    }

    #[test]
    fn mint_parser_requires_exact_public_key_length() {
        assert!(parse_mint("bad!").is_err());
        assert!(parse_mint("1").is_err());
        assert!(parse_mint(&"1".repeat(33)).is_err());
        let mut max_key = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
        let max_key_len = five8::encode_32(&[255; 32], &mut max_key) as usize;
        assert_eq!(
            parse_mint(std::str::from_utf8(&max_key[..max_key_len]).unwrap()).unwrap(),
            [255; 32]
        );
        assert_eq!(
            parse_mint("11111111111111111111111111111111").unwrap(),
            [0; 32]
        );
    }
}
