//! Build `BZF001` `frame0.{index,zstd}` sidecar from a Canonical Compact V3 epoch.
//!
//! - On `BZV3 v3` epochs (Frame 0 already embeds RLE `signature_counts`): **zero recompression** —
//!   copies the raw compressed Frame 0 bytes verbatim out of `archive-v2-blocks.zstd`.
//! - On legacy `BZV3 v2` epochs: extracts `signature_counts` from Frame 1, upgrades Frame 0 to
//!   `BZV3 v3` in-memory, compresses at `--zstd-level` (default: 6), and writes `frame0.{index,zstd}`.

use anyhow::{Context, Result, anyhow, ensure};
use blockzilla_archive_v2::{
    ARCHIVE_V3_FRAME0_VERSION, FRAME0_SIDECAR_DATA, FRAME0_SIDECAR_INDEX, Frame0IndexRow,
    decode_v3_frame0, encode_frame0_index_header, encode_frame0_index_row,
    extract_v3_frame1_sig_counts, is_v3_frame0, read_archive_v2_hot_block_index_file,
};
use clap::Parser;
use std::{
    fs::{self, File},
    io::{BufWriter, Write},
    os::unix::fs::FileExt,
    path::PathBuf,
    sync::Arc,
    time::Instant,
};

const MAX_FRAME0_UNCOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
const MAX_FRAME0_FAMILY_IDS: usize = 2_097_152;
const MAX_FRAME0_TRANSACTIONS: usize = 262_144;

#[derive(Parser)]
#[command(
    about = "Build BZF001 frame0.{index,zstd} sidecar from a Canonical Compact V3 epoch (zero-recompress on BZV3 v3)"
)]
struct Args {
    /// Epoch directory containing `archive-v2-blocks.index` and `archive-v2-blocks.zstd`.
    #[arg(long)]
    epoch_dir: PathBuf,
    /// Output directory for `frame0.index` and `frame0.zstd` (defaults to `--epoch-dir`).
    #[arg(long)]
    out_dir: Option<PathBuf>,
    /// Zstd compression level when upgrading legacy BZV3 v2 frames to v3 (default: 6).
    #[arg(long, default_value_t = 6)]
    zstd_level: i32,
    /// Number of worker threads (defaults to available parallelism).
    #[arg(long)]
    threads: Option<usize>,
    /// Batch size of blocks processed per parallel wave.
    #[arg(long, default_value_t = 2048)]
    batch_size: usize,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let started = Instant::now();
    let out_dir = args.out_dir.as_deref().unwrap_or(&args.epoch_dir);
    fs::create_dir_all(out_dir)?;

    let idx_path = args.epoch_dir.join("archive-v2-blocks.index");
    let blocks_path = args.epoch_dir.join("archive-v2-blocks.zstd");
    let index = read_archive_v2_hot_block_index_file(
        File::open(&idx_path).with_context(|| format!("open {}", idx_path.display()))?,
        &idx_path,
    )?;
    let blocks_file = Arc::new(
        File::open(&blocks_path).with_context(|| format!("open {}", blocks_path.display()))?,
    );
    let blocks_len = blocks_file.metadata()?.len();
    ensure!(
        blocks_len == index.blob_file_bytes,
        "blocks file length {blocks_len} != index blob_file_bytes {}",
        index.blob_file_bytes
    );

    let threads = args
        .threads
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        })
        .max(1);
    let total_rows = index.rows.len();
    eprintln!(
        "build-frame0: {} rows, blocks={:.2} GiB, threads={threads}, zstd_level={}",
        total_rows,
        blocks_len as f64 / (1024.0 * 1024.0 * 1024.0),
        args.zstd_level
    );

    let tmp_data_path = out_dir.join(format!("{FRAME0_SIDECAR_DATA}.tmp"));
    let tmp_idx_path = out_dir.join(format!("{FRAME0_SIDECAR_INDEX}.tmp"));
    let mut data_writer = BufWriter::with_capacity(4 * 1024 * 1024, File::create(&tmp_data_path)?);
    let mut index_rows: Vec<Frame0IndexRow> = Vec::with_capacity(total_rows);

    let mut data_offset = 0u64;
    let mut raw_total = 0u64;
    let mut zero_copy_v3 = 0u64;
    let mut upgraded_v2 = 0u64;
    let mut total_pubkeys = 0u64;
    let mut skipped_oversized = 0u64;

    let batch_size = args.batch_size.max(threads);
    let zstd_level = args.zstd_level;

    for batch_start in (0..total_rows).step_by(batch_size) {
        let batch_end = (batch_start + batch_size).min(total_rows);
        let batch = &index.rows[batch_start..batch_end];
        let chunk_size = batch.len().div_ceil(threads);

        let chunk_results: Vec<Result<Vec<(Vec<u8>, u32, usize, bool)>>> = std::thread::scope(
            |s| {
                let mut handles = Vec::with_capacity(threads);
                for chunk in batch.chunks(chunk_size) {
                    let blocks_file = Arc::clone(&blocks_file);
                    handles.push(s.spawn(move || -> Result<Vec<(Vec<u8>, u32, usize, bool)>> {
                    let mut decompressor = zstd::bulk::Decompressor::new()?;
                    let mut compressor = zstd::bulk::Compressor::new(zstd_level)?;
                    compressor.include_contentsize(true)?;
                    let mut out = Vec::with_capacity(chunk.len());
                    let mut comp_buf = Vec::new();
                    let mut f0_enc_buf = Vec::with_capacity(16 * 1024);

                    for row in chunk {
                        let clen = row.compressed_len as usize;
                        let max_uncomp = row.uncompressed_len as usize;
                        comp_buf.resize(clen, 0);
                        blocks_file
                            .read_exact_at(&mut comp_buf, row.compressed_offset)
                            .with_context(|| format!("read slot {}", row.slot))?;

                        let f0_zlen = zstd::zstd_safe::find_frame_compressed_size(&comp_buf)
                            .map_err(|code| {
                                anyhow!(
                                    "invalid zstd frame header slot {} (code {code})",
                                    row.slot
                                )
                            })?;
                        let f0_slice = &comp_buf[..f0_zlen];
                        let first_raw = decompressor
                            .decompress(f0_slice, max_uncomp)
                            .with_context(|| format!("decompress Frame 0 slot {}", row.slot))?;
                        ensure!(
                            is_v3_frame0(&first_raw),
                            "slot {} is not a Canonical V3 4-frame block",
                            row.slot
                        );
                        let is_already_v3 = first_raw[4] == ARCHIVE_V3_FRAME0_VERSION;
                        let mut f0 = decode_v3_frame0(&first_raw)
                            .map_err(|e| anyhow!("decode V3 Frame 0 slot {}: {e}", row.slot))?;
                        let pk_count = f0.block_pubkey_ids.len();

                        if is_already_v3 {
                            if first_raw.len() > MAX_FRAME0_UNCOMPRESSED_BYTES
                                || pk_count > MAX_FRAME0_FAMILY_IDS
                                || f0.tx_count as usize > MAX_FRAME0_TRANSACTIONS
                            {
                                eprintln!(
                                    "  skipping oversized v3 slot {} (raw={} B, pks={pk_count}, txs={})",
                                    row.slot,
                                    first_raw.len(),
                                    f0.tx_count
                                );
                                out.push((Vec::new(), 0, 0, false));
                                continue;
                            }
                            // Zero-recompression path: copy exact compressed Frame 0 bytes verbatim!
                            let uncomp_len = u32::try_from(first_raw.len())?;
                            out.push((f0_slice.to_vec(), uncomp_len, pk_count, true));
                        } else {
                            // Upgrade legacy BZV3 v2 Frame 0 -> BZV3 v3 by extracting Frame 1 sig counts.
                            let f1_len = f0.slot_stored_lens[0] as usize;
                            ensure!(
                                f0_zlen + f1_len <= clen,
                                "V3 Frame 1 slice out of bounds slot {}",
                                row.slot
                            );
                            let f1_slice = &comp_buf[f0_zlen..f0_zlen + f1_len];
                            let f1_raw = decompressor
                                .decompress(f1_slice, max_uncomp)
                                .with_context(|| {
                                    format!("decompress V3 Frame 1 slot {}", row.slot)
                                })?;
                            let sig_counts =
                                extract_v3_frame1_sig_counts(&f0, &f1_raw).map_err(|e| {
                                    anyhow!("extract Frame 1 sig counts slot {}: {e}", row.slot)
                                })?;
                            if sig_counts.len() > MAX_FRAME0_TRANSACTIONS
                                || pk_count > MAX_FRAME0_FAMILY_IDS
                            {
                                eprintln!(
                                    "  skipping oversized v2 slot {} (txs={}, pks={pk_count})",
                                    row.slot,
                                    sig_counts.len()
                                );
                                out.push((Vec::new(), 0, 0, false));
                                continue;
                            }
                            f0.signature_counts = sig_counts;
                            f0.encode_into(&mut f0_enc_buf).map_err(|e| {
                                anyhow!("encode BZV3 v3 Frame 0 slot {}: {e}", row.slot)
                            })?;
                            if f0_enc_buf.len() > MAX_FRAME0_UNCOMPRESSED_BYTES {
                                eprintln!(
                                    "  skipping oversized upgraded slot {} (raw={} B)",
                                    row.slot,
                                    f0_enc_buf.len()
                                );
                                out.push((Vec::new(), 0, 0, false));
                                continue;
                            }
                            let compressed = compressor.compress(&f0_enc_buf)?;
                            let uncomp_len = u32::try_from(f0_enc_buf.len())?;
                            out.push((compressed, uncomp_len, pk_count, false));
                        }
                    }
                    Ok(out)
                }));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().expect("worker panicked"))
                    .collect()
            },
        );

        for chunk_res in chunk_results {
            for (compressed, uncomp_len, pk_count, was_zero_copy) in chunk_res? {
                let comp_len = u32::try_from(compressed.len())?;
                if comp_len == 0 && uncomp_len == 0 {
                    skipped_oversized += 1;
                    index_rows.push(Frame0IndexRow {
                        offset: data_offset,
                        compressed_len: 0,
                        uncompressed_len: 0,
                    });
                    continue;
                }
                data_writer.write_all(&compressed)?;
                index_rows.push(Frame0IndexRow {
                    offset: data_offset,
                    compressed_len: comp_len,
                    uncompressed_len: uncomp_len,
                });
                data_offset += u64::from(comp_len);
                raw_total += u64::from(uncomp_len);
                total_pubkeys += pk_count as u64;
                if was_zero_copy {
                    zero_copy_v3 += 1;
                } else {
                    upgraded_v2 += 1;
                }
            }
        }

        if batch_end % (batch_size * 20) == 0 || batch_end == total_rows {
            let elapsed = started.elapsed().as_secs_f64();
            let bps = batch_end as f64 / elapsed.max(1e-6);
            eprintln!(
                "  progress: {batch_end}/{total_rows} ({:.1}%), {:.0} blocks/s, data={:.1} MiB ({:.0} B/block), v3_copy={zero_copy_v3}, v2_up={upgraded_v2}",
                100.0 * batch_end as f64 / total_rows as f64,
                bps,
                data_offset as f64 / (1024.0 * 1024.0),
                data_offset as f64 / batch_end.max(1) as f64,
            );
        }
    }

    data_writer.flush()?;
    drop(data_writer);

    let row_count = u32::try_from(index_rows.len())?;
    let mut idx_writer = BufWriter::with_capacity(4 * 1024 * 1024, File::create(&tmp_idx_path)?);
    idx_writer.write_all(&encode_frame0_index_header(row_count, data_offset))?;
    for row in &index_rows {
        idx_writer.write_all(&encode_frame0_index_row(*row))?;
    }
    idx_writer.flush()?;
    drop(idx_writer);

    let final_data = out_dir.join(FRAME0_SIDECAR_DATA);
    let final_idx = out_dir.join(FRAME0_SIDECAR_INDEX);
    fs::rename(&tmp_data_path, &final_data)?;
    fs::rename(&tmp_idx_path, &final_idx)?;

    let elapsed = started.elapsed().as_secs_f64();
    eprintln!(
        "DONE in {:.2}s: {} rows (v3_copy={zero_copy_v3}, v2_upgraded={upgraded_v2}, skipped={skipped_oversized}), frame0.zstd={:.2} MiB ({:.0} B/block, raw={:.2} MiB, ratio={:.2}x), frame0.index={:.2} MiB, avg_pubkeys={:.1}",
        elapsed,
        total_rows,
        data_offset as f64 / (1024.0 * 1024.0),
        data_offset as f64 / total_rows.max(1) as f64,
        raw_total as f64 / (1024.0 * 1024.0),
        raw_total as f64 / data_offset.max(1) as f64,
        (24 + index_rows.len() * 16) as f64 / (1024.0 * 1024.0),
        total_pubkeys as f64 / total_rows.max(1) as f64,
    );
    Ok(())
}
