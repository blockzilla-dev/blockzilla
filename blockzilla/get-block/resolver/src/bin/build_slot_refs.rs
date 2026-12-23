//! Build compact `BZSR01` `slot-refs.{index,zstd}` sidecar from a Compact V2 or Canonical Compact V3 epoch.
//!
//! On 4-frame Canonical Compact V3 epochs, decompresses ONLY Frame 0 (sorted block pubkeys,
//! blockhashes, vote refs) and Frame 1 (per-tx signature counts) — completely skipping Frames 2 & 3!

use anyhow::{Context, Result, anyhow, ensure};
use blockzilla_archive_v2::{decode_v3_frame0, is_v3_frame0, read_archive_v2_hot_block_index_file};
use blockzilla_get_block::slot_references;
use blockzilla_resolution_service::slot_refs::{
    SLOT_REFS_DATA, SLOT_REFS_INDEX, SlotRefsIndexRow, encode_frame, encode_index_header,
    encode_index_row,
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

#[derive(Parser)]
#[command(
    about = "Build compact BZSR01 slot-refs.{index,zstd} sidecar from a Compact V2 or Canonical V3 epoch"
)]
struct Args {
    /// Epoch directory containing `archive-v2-blocks.index` and `archive-v2-blocks.zstd`.
    #[arg(long)]
    epoch_dir: PathBuf,
    /// Output directory for `slot-refs.index` and `slot-refs.zstd` (defaults to `--epoch-dir`).
    #[arg(long)]
    out_dir: Option<PathBuf>,
    /// Override message schema (auto-detected from epoch/marker files when omitted).
    #[arg(long)]
    message_schema: Option<u8>,
    /// Override metadata schema (auto-detected from marker files when omitted).
    #[arg(long)]
    metadata_schema: Option<u8>,
    /// Zstd compression level for each per-block `slot-refs` frame (default: 3).
    #[arg(long, default_value_t = 3)]
    zstd_level: i32,
    /// Number of worker threads (defaults to available parallelism).
    #[arg(long)]
    threads: Option<usize>,
    /// Batch size of blocks processed per parallel wave.
    #[arg(long, default_value_t = 2048)]
    batch_size: usize,
}

fn detect_schemas(epoch_dir: &std::path::Path) -> (u8, u8) {
    let msg = if epoch_dir
        .join("archive-v2-message-schema-may24-pre-unknown-fallbacks-v1.marker")
        .is_file()
    {
        1u8
    } else if epoch_dir
        .join("archive-v2-message-schema-current-v1.marker")
        .is_file()
    {
        0u8
    } else {
        let ep_num = epoch_dir
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.strip_prefix("epoch-"))
            .and_then(|s| s.parse::<u64>().ok());
        if ep_num.is_some_and(|e| e <= 2) { 1 } else { 0 }
    };
    let meta = if epoch_dir
        .join("archive-v2-metadata-schema-legacy-raw-error-v1.marker")
        .is_file()
    {
        1u8
    } else {
        0u8
    };
    (msg, meta)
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

    let (auto_msg, auto_meta) = detect_schemas(&args.epoch_dir);
    let msg_schema = args.message_schema.unwrap_or(auto_msg);
    let meta_schema = args.metadata_schema.unwrap_or(auto_meta);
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
        "build-slot-refs: {} rows, blocks={:.2} GiB, schemas=({msg_schema},{meta_schema}), threads={threads}, zstd_level={}",
        total_rows,
        blocks_len as f64 / (1024.0 * 1024.0 * 1024.0),
        args.zstd_level
    );

    let data_tmp = out_dir.join(format!("{SLOT_REFS_DATA}.tmp"));
    let idx_tmp = out_dir.join(format!("{SLOT_REFS_INDEX}.tmp"));
    let mut data_writer = BufWriter::with_capacity(8 * 1024 * 1024, File::create(&data_tmp)?);
    let mut index_rows: Vec<SlotRefsIndexRow> = Vec::with_capacity(total_rows);

    let mut data_offset = 0u64;
    let mut total_uncompressed = 0u64;
    let mut total_pubkeys = 0u64;
    let mut v3_blocks = 0u64;
    let batch_size = args.batch_size.max(threads);

    for batch_start in (0..total_rows).step_by(batch_size) {
        let batch_end = (batch_start + batch_size).min(total_rows);
        let slice = &index.rows[batch_start..batch_end];
        let chunk_len = slice.len().div_ceil(threads);

        let wave_results: Vec<Result<Vec<(Vec<u8>, u32, usize, bool)>>> = std::thread::scope(
            |scope| {
                let mut handles = Vec::new();
                for sub in slice.chunks(chunk_len) {
                    let bf = Arc::clone(&blocks_file);
                    let zstd_level = args.zstd_level;
                    handles.push(scope.spawn(
                        move || -> Result<Vec<(Vec<u8>, u32, usize, bool)>> {
                            let mut decompressor = zstd::bulk::Decompressor::new()?;
                            let mut compressor = zstd::bulk::Compressor::new(zstd_level)?;
                            let mut raw_comp = Vec::with_capacity(256 * 1024);
                            let mut frame_buf = Vec::with_capacity(16 * 1024);
                            let mut out = Vec::with_capacity(sub.len());
                            for row in sub {
                                let clen = row.compressed_len as usize;
                                raw_comp.resize(clen, 0);
                                bf.read_exact_at(&mut raw_comp, row.compressed_offset)?;

                                let f0_zlen =
                                    zstd::zstd_safe::find_frame_compressed_size(&raw_comp)
                                        .map_err(|code| {
                                            anyhow!(
                                                "invalid zstd frame header slot {} (code {code})",
                                                row.slot
                                            )
                                        })?;
                                ensure!(
                                    f0_zlen > 0 && f0_zlen <= clen,
                                    "first zstd frame exceeds block length for slot {}",
                                    row.slot
                                );
                                let max_uncomp = row.uncompressed_len as usize;
                                let first_raw =
                                    decompressor.decompress(&raw_comp[..f0_zlen], max_uncomp)?;
                                let (refs, is_v3) = if is_v3_frame0(&first_raw) {
                                    let f0 = decode_v3_frame0(&first_raw).map_err(|e| {
                                        anyhow!("decode V3 Frame 0 slot {}: {e}", row.slot)
                                    })?;
                                    ensure!(
                                        f0.slot == row.slot && f0.tx_count == row.tx_count,
                                        "V3 Frame 0 identity differs for slot {}",
                                        row.slot
                                    );
                                    let f1_len = f0.slot_stored_lens[0] as usize;
                                    let f2_len = f0.slot_stored_lens[1] as usize;
                                    let f3_len = f0.slot_stored_lens[2] as usize;
                                    let total_zlen = f0_zlen
                                        .checked_add(f1_len)
                                        .and_then(|n| n.checked_add(f2_len))
                                        .and_then(|n| n.checked_add(f3_len))
                                        .context("V3 4-frame compressed length overflows")?;
                                    ensure!(
                                        total_zlen == clen,
                                        "V3 4-frame compressed length mismatch slot {}",
                                        row.slot
                                    );
                                    // Legacy early-V3 (v2/v3) path (`B7`): decompress ONLY Frame 1
                                    // for signature counts — skip Frames 2 & 3! Definitive V3 (v4/v5)
                                    // uses `BZSLOF3!` + `frame0.zstd`.
                                    let f1_slice = &raw_comp[f0_zlen..f0_zlen + f1_len];
                                    let f1_zlen =
                                        zstd::zstd_safe::find_frame_compressed_size(f1_slice)
                                            .map_err(|code| {
                                                anyhow!(
                                                    "invalid V3 Frame 1 header slot {} (code {code})",
                                                    row.slot
                                                )
                                            })?;
                                    ensure!(
                                        f1_zlen == f1_len,
                                        "V3 Frame 1 trailing bytes slot {}",
                                        row.slot
                                    );
                                    let f1_raw = decompressor.decompress(f1_slice, max_uncomp)?;
                                    let refs = match slot_references::collect_v3_frame0_and_frame1(
                                        &f0, &f1_raw, row, None,
                                    ) {
                                        Ok(r) => r,
                                        Err(e) if e.contains("exceeds its bound") => {
                                            eprintln!(
                                                "  skipping oversized V3 slot {} (will use fallback path): {e}",
                                                row.slot
                                            );
                                            out.push((Vec::new(), 0, 0, true));
                                            continue;
                                        }
                                        Err(e) => {
                                            return Err(anyhow!(
                                                "collect_v3_frame0_and_frame1 slot {}: {e}",
                                                row.slot
                                            ));
                                        }
                                    };
                                    (refs, true)
                                } else {
                                    ensure!(
                                        f0_zlen == clen && first_raw.len() == max_uncomp,
                                        "decompressed length mismatch for slot {}",
                                        row.slot
                                    );
                                    let refs = match slot_references::collect_hot_bytes(
                                        &first_raw,
                                        row,
                                        msg_schema,
                                        meta_schema,
                                    )
                                    .or_else(|e1| {
                                        if meta_schema == 0 {
                                            slot_references::collect_hot_bytes(
                                                &first_raw, row, msg_schema, 1,
                                            )
                                            .map_err(|_| e1)
                                        } else {
                                            Err(e1)
                                        }
                                    }) {
                                        Ok(r) => r,
                                        Err(e) => {
                                            eprintln!(
                                                "  skipping V2 slot {} (will use fallback path): {e}",
                                                row.slot
                                            );
                                            out.push((Vec::new(), 0, 0, false));
                                            continue;
                                        }
                                    };
                                    (refs, false)
                                };
                                encode_frame(&refs, &mut frame_buf)?;
                                let uncomp_len = u32::try_from(frame_buf.len())?;
                                let comp = compressor.compress(&frame_buf)?;
                                out.push((comp, uncomp_len, refs.pubkeys.len(), is_v3));
                            }
                            Ok(out)
                        },
                    ));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().expect("worker thread panicked"))
                    .collect()
            },
        );

        for part in wave_results {
            for (comp, uncomp_len, pk_count, is_v3) in part? {
                let comp_len = u32::try_from(comp.len())?;
                data_writer.write_all(&comp)?;
                index_rows.push(SlotRefsIndexRow {
                    offset: data_offset,
                    compressed_len: comp_len,
                    uncompressed_len: uncomp_len,
                });
                data_offset += u64::from(comp_len);
                total_uncompressed += u64::from(uncomp_len);
                total_pubkeys += pk_count as u64;
                if is_v3 {
                    v3_blocks += 1;
                }
            }
        }

        if batch_end == total_rows || batch_end % (batch_size * 20) == 0 {
            let elapsed = started.elapsed().as_secs_f64().max(0.001);
            eprintln!(
                "  progress: {batch_end}/{total_rows} ({:.1}%), {:.0} blocks/s, data={:.1} MiB ({:.0} B/block), v3={v3_blocks}",
                100.0 * batch_end as f64 / total_rows as f64,
                batch_end as f64 / elapsed,
                data_offset as f64 / (1024.0 * 1024.0),
                data_offset as f64 / batch_end as f64
            );
        }
    }

    data_writer.flush()?;
    data_writer.get_ref().sync_all()?;
    drop(data_writer);

    let mut idx_writer = BufWriter::with_capacity(4 * 1024 * 1024, File::create(&idx_tmp)?);
    idx_writer.write_all(&encode_index_header(
        u32::try_from(total_rows)?,
        data_offset,
    ))?;
    for row in &index_rows {
        idx_writer.write_all(&encode_index_row(*row))?;
    }
    idx_writer.flush()?;
    idx_writer.get_ref().sync_all()?;
    drop(idx_writer);

    let data_final = out_dir.join(SLOT_REFS_DATA);
    let idx_final = out_dir.join(SLOT_REFS_INDEX);
    fs::rename(&data_tmp, &data_final)?;
    fs::rename(&idx_tmp, &idx_final)?;

    let elapsed = started.elapsed().as_secs_f64();
    eprintln!(
        "DONE in {:.2}s: {} rows (v3={v3_blocks}), slot-refs.zstd={:.2} MiB ({:.0} B/block, raw={:.2} MiB, ratio={:.2}x), slot-refs.index={:.2} MiB, avg_pubkeys={:.1}",
        elapsed,
        total_rows,
        data_offset as f64 / (1024.0 * 1024.0),
        data_offset as f64 / total_rows.max(1) as f64,
        total_uncompressed as f64 / (1024.0 * 1024.0),
        total_uncompressed as f64 / data_offset.max(1) as f64,
        (24 + total_rows * 16) as f64 / (1024.0 * 1024.0),
        total_pubkeys as f64 / total_rows.max(1) as f64,
    );
    Ok(())
}
