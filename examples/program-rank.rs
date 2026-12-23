//! Rank every program in one archive epoch by transaction count.
//!
//! A transaction counts once for a program when any outer or recorded inner
//! instruction calls that program.
//!
//! Usage:
//! `cargo run --locked -p blockzilla-dump-examples --bin program-rank -- <epoch> <top> [decode-workers] [http-requests] [range-mib]`

use std::{
    collections::{HashMap, HashSet},
    error::Error,
    time::{Duration, Instant},
};

use blockzilla_compact_v2_reader::{
    archive::{
        BlockView, CompactV2Archive, CompactV2ParallelScanConfig, QueryError, QueryResult,
        ScanRequest,
    },
    NetworkInputConfig, MAX_NETWORK_INPUT_BUFFER_BYTES, MAX_NETWORK_INPUT_WORKERS,
    MAX_ORDERED_PARALLEL_DECODE_WORKERS,
};
use blockzilla_model::CpiCoverage;

const ARCHIVE_BASE: &str =
    "https://pub-97348740d6ef467aa2f1b4b62daa98dc.r2.dev/compact-v2/blockzilla-20261004";
const USAGE: &str =
    "usage: program-rank <epoch> <top> [decode-workers] [http-requests] [range-mib]";
const DEFAULT_DECODE_WORKERS: usize = 16;
const DEFAULT_HTTP_REQUESTS: usize = 256;
const DEFAULT_RANGE_MIB: usize = 64;
const MAX_RANGE_MIB: usize = 64;

fn encode_32(bytes: &[u8; 32]) -> String {
    let mut out = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
    let len = usize::from(five8::encode_32(bytes, &mut out));
    String::from_utf8(out[..len].to_vec()).expect("five8 ASCII")
}

fn required_arg(
    args: &mut impl Iterator<Item = String>,
    name: &str,
) -> Result<String, Box<dyn Error>> {
    args.next()
        .ok_or_else(|| format!("missing {name}\n{USAGE}").into())
}

fn optional_usize(
    args: &mut impl Iterator<Item = String>,
    default: usize,
) -> Result<usize, Box<dyn Error>> {
    match args.next() {
        Some(value) => Ok(value.parse()?),
        None => Ok(default),
    }
}

/// Per-block counts produced by one parallel worker.
struct BlockRank {
    counts: HashMap<[u8; 32], u64>,
    transactions: u64,
    incomplete_cpi: u64,
}

fn rank_block(block: BlockView<'_>) -> QueryResult<BlockRank> {
    let mut counts = HashMap::new();
    let mut transactions = 0u64;
    let mut incomplete_cpi = 0u64;

    for tx in block.transaction_views() {
        transactions += 1;
        if tx.header.cpi_coverage != CpiCoverage::Complete {
            incomplete_cpi += 1;
        }
        let mut programs = HashSet::new();
        for ix in tx.instructions {
            let program = ix.program_id.ok_or_else(|| {
                QueryError::InvalidStream(format!(
                    "missing program id at slot {} tx {}",
                    block.header.slot, tx.header.tx_index
                ))
            })?;
            programs.insert(program);
        }
        for program in programs {
            *counts.entry(program).or_insert(0) += 1;
        }
    }

    Ok(BlockRank {
        counts,
        transactions,
        incomplete_cpi,
    })
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let epoch: u64 = required_arg(&mut args, "epoch")?.parse()?;
    let top: usize = required_arg(&mut args, "top")?.parse()?;
    if top == 0 {
        return Err("top must be at least 1".into());
    }
    let decode_workers = optional_usize(&mut args, DEFAULT_DECODE_WORKERS)?;
    let http_requests = optional_usize(&mut args, DEFAULT_HTTP_REQUESTS)?;
    let range_mib = optional_usize(&mut args, DEFAULT_RANGE_MIB)?;
    if args.next().is_some() {
        return Err(USAGE.into());
    }
    if decode_workers == 0 || decode_workers > MAX_ORDERED_PARALLEL_DECODE_WORKERS {
        return Err(
            format!("decode-workers must be in 1..={MAX_ORDERED_PARALLEL_DECODE_WORKERS}").into(),
        );
    }
    if http_requests == 0 || http_requests > MAX_NETWORK_INPUT_WORKERS {
        return Err(format!("http-requests must be in 1..={MAX_NETWORK_INPUT_WORKERS}").into());
    }
    if range_mib == 0 || range_mib > MAX_RANGE_MIB {
        return Err(format!("range-mib must be in 1..={MAX_RANGE_MIB}").into());
    }

    let cache = std::env::current_dir()?.join(".blockzilla-cache");
    let epoch_url = format!("{ARCHIVE_BASE}/epoch-{epoch}");
    let mut archive = CompactV2Archive::open_epoch_url(&epoch_url, epoch, &cache)?;

    let request = ScanRequest::all()
        .without_instruction_accounts()
        .without_instruction_data()
        .without_primary_signatures()
        .without_required_signers()
        .allow_incomplete_cpi();

    let range_bytes = range_mib
        .checked_mul(1024 * 1024)
        .ok_or("range-mib is too large")?;
    let max_buffer_bytes = http_requests
        .checked_mul(range_bytes)
        .ok_or("HTTP buffer size overflows")?;
    if max_buffer_bytes > MAX_NETWORK_INPUT_BUFFER_BYTES {
        return Err(format!(
            "HTTP buffer {max_buffer_bytes} exceeds {MAX_NETWORK_INPUT_BUFFER_BYTES} bytes"
        )
        .into());
    }
    let config = CompactV2ParallelScanConfig::new(decode_workers).with_network_input(Some(
        NetworkInputConfig {
            workers: http_requests,
            range_bytes,
            max_buffer_bytes,
        },
    ));
    let mut counts: HashMap<[u8; 32], u64> = HashMap::new();
    let mut blocks = 0u64;
    let mut transactions = 0u64;
    let mut incomplete_cpi = 0u64;
    let started = Instant::now();
    let mut last_progress = started;
    eprintln!(
        "Scanning epoch {epoch} with {decode_workers} decode workers, {http_requests} HTTP requests, {range_mib} MiB ranges, {} MiB HTTPS buffer",
        max_buffer_bytes / (1024 * 1024)
    );

    let receipt =
        archive.scan_ordered_parallel_map(&request, config, rank_block, |block_rank| {
            blocks += 1;
            transactions += block_rank.transactions;
            incomplete_cpi += block_rank.incomplete_cpi;
            for (program, tx_count) in block_rank.counts {
                *counts.entry(program).or_insert(0) += tx_count;
            }
            if last_progress.elapsed() >= Duration::from_secs(5) {
                eprintln!(
                    "Progress: {blocks} blocks, {transactions} transactions, {} seconds",
                    started.elapsed().as_secs()
                );
                last_progress = Instant::now();
            }
            Ok(())
        })?;

    let mut ranked: Vec<_> = counts.into_iter().collect();
    ranked.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));

    println!("rank,program,tx_count");
    for (index, (program, tx_count)) in ranked.iter().take(top).enumerate() {
        println!("{},{},{}", index + 1, encode_32(program), tx_count);
    }

    if incomplete_cpi != receipt.scan.transactions_with_incomplete_cpi {
        return Err(format!(
            "incomplete CPI counter mismatch: callback {incomplete_cpi}, receipt {}",
            receipt.scan.transactions_with_incomplete_cpi
        )
        .into());
    }

    let incomplete_pct = if transactions == 0 {
        0.0
    } else {
        (incomplete_cpi as f64) * 100.0 / (transactions as f64)
    };

    eprintln!(
        "Read epoch {epoch}: {} blocks, {} transactions, {} distinct programs, {} workers",
        receipt.scan.blocks,
        transactions,
        ranked.len(),
        receipt.effective_workers
    );
    eprintln!(
        "Transactions with incomplete CPI: {incomplete_cpi} ({incomplete_pct:.6}% of transactions)"
    );
    Ok(())
}
