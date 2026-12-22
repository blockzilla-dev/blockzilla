//! Minimal SDK example showing a custom parallel block projection over the
//! ordered HTTPS Compact V2 firehose.
//!
//! Run from the workspace root:
//!   RUSTFLAGS="-C target-cpu=native" cargo run --release -p blockzilla-compact-v2-reader \
//!     --features http --example epoch_firehose -- 800 50

use std::{error::Error, time::Duration};

use blockzilla_compact_v2_reader::firehose::{
    FirehoseConfig, FirehoseDecodeLevel, FirehoseProjectedBlock, project_block_summary,
    stream_epoch_firehose,
};

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let epoch: u64 = args.next().as_deref().unwrap_or("800").parse()?;
    let max_blocks: Option<u32> = args.next().map(|v| v.parse()).transpose()?;
    let custom_url: Option<String> = args.next();

    let mut config = FirehoseConfig::foundation_epoch(epoch);
    if let Some(url) = custom_url {
        config.epoch_url = url;
    }
    config.max_blocks = max_blocks;
    config.progress_interval = Duration::from_secs(2);

    let mut max_txs_in_block = (0u64, 0u64);
    let report = stream_epoch_firehose(
        &config,
        |idx| {
            eprintln!(
                "Index ready: {} blocks, {} txs ({:.0} ms)",
                idx.blocks,
                idx.transactions,
                idx.elapsed.as_secs_f64() * 1_000.0
            );
        },
        |p| {
            if !p.is_final {
                let secs = p.elapsed.as_secs_f64().max(0.001);
                eprintln!(
                    "[{secs:5.1}s] ordered={}/{} ({:.2}M tx/s, {:.2} Gbps)",
                    p.ordered_blocks,
                    p.total_blocks,
                    p.ordered_transactions as f64 / secs / 1e6,
                    p.wire_bytes as f64 * 8.0 / 1e9 / secs,
                );
            }
        },
        // Runs in parallel across decode workers on each borrowed Compact V2 block.
        |borrowed| {
            let summary = project_block_summary(borrowed, FirehoseDecodeLevel::Full)?;
            Ok(FirehoseProjectedBlock {
                block_ordinal: summary.block_ordinal,
                slot: summary.slot,
                transactions: summary.transactions,
                instructions: summary.instructions,
                inner_instructions: summary.inner_instructions,
                decoded_bytes: summary.decoded_bytes,
                checksum: summary.checksum,
                value: borrowed.block.header().parent_slot,
            })
        },
        // Runs in strict global ascending slot order on the consumer thread.
        |projected| {
            if projected.transactions > max_txs_in_block.1 {
                max_txs_in_block = (projected.slot, projected.transactions);
            }
            let _parent_slot: u64 = projected.value;
            Ok(())
        },
    )?;

    let secs = report.total_elapsed.as_secs_f64().max(0.001);
    println!(
        "epoch={} blocks={} txs={} ix={} cold_tps={:.0} wire_gbps={:.2} busiest_slot={} ({} txs)",
        report.epoch,
        report.blocks,
        report.transactions,
        report.instructions,
        report.transactions as f64 / secs,
        report.wire_bytes as f64 * 8.0 / 1e9 / secs,
        max_txs_in_block.0,
        max_txs_in_block.1,
    );
    Ok(())
}
