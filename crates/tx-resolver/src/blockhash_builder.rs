//! Fast Compact V2 epoch blockhash-stream reader and `BZBH01` global index builder.
//!
//! Reads ONLY tiny metadata files (`blockhash_index_v3.bin`, or `archive-v2-blocks.index` +
//! `blockhash_registry.bin` for earlier epochs) — zero `.zstd` decompression required!

use anyhow::{Context, Result, ensure};
use blockzilla_archive_v2::{
    ARCHIVE_V2_BLOCK_INDEX_FILE, ARCHIVE_V2_BLOCKHASH_INDEX_V3_FILE,
    ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE, read_archive_v2_blockhash_index_v3,
    read_archive_v2_hot_block_index,
};
use blockzilla_compact_v2_reader::parse_blockhash_registry;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    time::Instant,
};
use tx_index::{BlockhashIndexMeta, Bzbh01Builder};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockhashBuildReport {
    pub epochs_indexed: usize,
    pub first_epoch: Option<u64>,
    pub last_epoch: Option<u64>,
    pub blocks_indexed: u64,
    pub v3_epochs: usize,
    pub registry_epochs: usize,
    pub elapsed_ms: f64,
    pub blocks_per_sec: f64,
    pub meta: BlockhashIndexMeta,
}

/// Extract chronological `(slot, blockhash)` rows from one Compact V2 epoch directory.
///
/// Uses `blockhash_index_v3.bin` when present, or falls back to pairing
/// `archive-v2-blocks.index` with `blockhash_registry.bin` (handling both 0-offset legacy
/// and 1-offset boundary-prefixed registries).
pub fn read_epoch_blockhashes(epoch_dir: &Path) -> Result<(Vec<(u64, [u8; 32])>, bool)> {
    let v3_path = epoch_dir.join(ARCHIVE_V2_BLOCKHASH_INDEX_V3_FILE);
    if v3_path.exists() {
        let rows = read_archive_v2_blockhash_index_v3(&v3_path)
            .with_context(|| format!("read {}", v3_path.display()))?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push((r.slot, r.blockhash));
        }
        return Ok((out, true));
    }

    let idx_path = epoch_dir.join(ARCHIVE_V2_BLOCK_INDEX_FILE);
    let reg_path = epoch_dir.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE);
    let hot_idx = read_archive_v2_hot_block_index(&idx_path)
        .with_context(|| format!("read {}", idx_path.display()))?;
    let reg_bytes =
        fs::read(&reg_path).with_context(|| format!("read {}", reg_path.display()))?;
    let hashes = parse_blockhash_registry(&reg_bytes)
        .map_err(|e| anyhow::anyhow!("parse {}: {e}", reg_path.display()))?;
    let block_count = hot_idx.rows.len();
    let offset = hashes
        .len()
        .checked_sub(block_count)
        .filter(|&d| d <= 1)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "{}: blockhash_registry records ({}) vs archive-v2-blocks.index rows ({block_count}) mismatch",
                epoch_dir.display(),
                hashes.len()
            )
        })?;

    let mut out = Vec::with_capacity(block_count);
    for (row, &bh) in hot_idx.rows.iter().zip(hashes[offset..].iter()) {
        out.push((row.slot, bh));
    }
    Ok((out, false))
}

/// Discover all `epoch-N` subdirectories under `archive_root`, sorted ascending by epoch number.
pub fn discover_archive_epochs(archive_root: &Path) -> Result<Vec<(u64, PathBuf)>> {
    let mut epochs = Vec::new();
    for entry in
        fs::read_dir(archive_root).with_context(|| format!("read {}", archive_root.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if let Some(num_str) = name.strip_prefix("epoch-")
            && let Ok(ep) = num_str.parse::<u64>()
        {
            let has_v3 = path.join(ARCHIVE_V2_BLOCKHASH_INDEX_V3_FILE).exists();
            let has_reg = path.join(ARCHIVE_V2_BLOCK_INDEX_FILE).exists()
                && path.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE).exists();
            if has_v3 || has_reg {
                epochs.push((ep, path));
            }
        }
    }
    epochs.sort_unstable_by_key(|(ep, _)| *ep);
    Ok(epochs)
}

/// Build a single global `BZBH01` blockhash index from Compact V2 epoch directories in ascending order.
pub fn build_blockhash_index_from_archive(
    archive_root: &Path,
    epoch_filter: Option<&[u64]>,
    out_path: &Path,
    spill_dir: &Path,
    anchor_bits: u8,
    sync: bool,
) -> Result<BlockhashBuildReport> {
    let started = Instant::now();
    let mut epochs = discover_archive_epochs(archive_root)?;
    if let Some(filter) = epoch_filter {
        let wanted: std::collections::HashSet<u64> = filter.iter().copied().collect();
        epochs.retain(|(ep, _)| wanted.contains(ep));
    }
    ensure!(
        !epochs.is_empty(),
        "no archive epochs with blockhash metadata found in {}",
        archive_root.display()
    );

    let first_epoch = epochs.first().map(|(e, _)| *e);
    let last_epoch = epochs.last().map(|(e, _)| *e);

    let mut builder = Bzbh01Builder::create(out_path, spill_dir, anchor_bits)
        .with_context(|| format!("create BZBH01 builder for {}", out_path.display()))?;
    let mut blocks_indexed = 0u64;
    let mut v3_epochs = 0usize;
    let mut registry_epochs = 0usize;

    for (idx, (ep, dir)) in epochs.iter().enumerate() {
        let (rows, used_v3) = read_epoch_blockhashes(dir)
            .with_context(|| format!("read epoch-{ep} blockhashes"))?;
        if used_v3 {
            v3_epochs += 1;
        } else {
            registry_epochs += 1;
        }
        for (slot, bh) in rows {
            builder.push_block(slot, bh)?;
            blocks_indexed += 1;
        }
        if (idx + 1) % 100 == 0 || idx + 1 == epochs.len() {
            eprintln!(
                "[index-blockhashes] {}/{} epochs (latest=epoch-{ep}, blocks={blocks_indexed}, elapsed={:.1}s)",
                idx + 1,
                epochs.len(),
                started.elapsed().as_secs_f64()
            );
        }
    }

    let meta = builder.finish(sync)?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    Ok(BlockhashBuildReport {
        epochs_indexed: epochs.len(),
        first_epoch,
        last_epoch,
        blocks_indexed,
        v3_epochs,
        registry_epochs,
        elapsed_ms,
        blocks_per_sec: (blocks_indexed as f64) / (elapsed_ms / 1000.0).max(1e-9),
        meta,
    })
}

/// Read the latest `max_entries` (default 300) chronological `(slot, blockhash)` pairs from
/// live `shred-compact-v2` chunks (newest epoch/chunks first) and backfill from sealed
/// `archive_root/epoch-*` directories if fewer than `max_entries` live blocks exist.
///
/// Reads ONLY tiny `blockhash_index_v3.bin` files (~6 KiB per 128-slot chunk, `< 2 ms` total).
pub fn read_latest_recent_blockhashes(
    shred_root: Option<&Path>,
    archive_root: Option<&Path>,
    max_entries: usize,
) -> Result<Vec<(u64, [u8; 32])>> {
    if max_entries == 0 {
        return Ok(Vec::new());
    }
    let mut collected: Vec<(u64, [u8; 32])> = Vec::with_capacity(max_entries + 128);

    // 1. Live shred-compact-v2 chunks (newest epoch -> newest chunk).
    if let Some(sr) = shred_root
        && sr.is_dir()
    {
        let mut shred_epochs: Vec<(u64, PathBuf)> = Vec::new();
        if let Ok(rd) = fs::read_dir(sr) {
            for entry in rd.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                if let Some(ep) = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .and_then(|s| s.strip_prefix("epoch-"))
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    shred_epochs.push((ep, path));
                }
            }
        }
        shred_epochs.sort_unstable_by(|a, b| b.0.cmp(&a.0));

        'shred_outer: for (_ep, ep_dir) in shred_epochs {
            let mut chunks: Vec<(String, PathBuf)> = Vec::new();
            let Ok(rd) = fs::read_dir(&ep_dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                if let Some(name) = path.file_name().and_then(|s| s.to_str())
                    && name.starts_with("chunk-")
                {
                    chunks.push((name.to_owned(), path));
                }
            }
            chunks.sort_unstable_by(|a, b| b.0.cmp(&a.0));
            for (_cname, cpath) in chunks {
                let v3_path = cpath.join(ARCHIVE_V2_BLOCKHASH_INDEX_V3_FILE);
                if !v3_path.is_file() {
                    continue;
                }
                if let Ok(rows) = read_archive_v2_blockhash_index_v3(&v3_path) {
                    for r in rows {
                        collected.push((r.slot, r.blockhash));
                    }
                    if collected.len() >= max_entries + 128 {
                        break 'shred_outer;
                    }
                }
            }
        }
    }

    // Deduplicate & check if we already have enough entries.
    collected.sort_unstable_by_key(|&(slot, _)| slot);
    collected.dedup_by_key(|(slot, _)| *slot);

    // 2. Backfill from sealed archive epochs if shred chunks didn't cover `max_entries`.
    if collected.len() < max_entries
        && let Some(ar) = archive_root
        && ar.is_dir()
        && let Ok(mut epochs) = discover_archive_epochs(ar)
    {
        epochs.sort_unstable_by(|a, b| b.0.cmp(&a.0));
        let earliest_live = collected.first().map(|&(s, _)| s);
        for (_ep, ep_dir) in epochs {
            if let Ok((rows, _)) = read_epoch_blockhashes(&ep_dir) {
                let needed = max_entries.saturating_sub(collected.len());
                if needed == 0 {
                    break;
                }
                let take_slice = if let Some(min_s) = earliest_live {
                    let cut = rows.partition_point(|&(s, _)| s < min_s);
                    &rows[..cut]
                } else {
                    &rows[..]
                };
                if take_slice.is_empty() {
                    continue;
                }
                let start = take_slice.len().saturating_sub(needed);
                collected.extend_from_slice(&take_slice[start..]);
                if collected.len() >= max_entries {
                    break;
                }
            }
        }
        collected.sort_unstable_by_key(|&(slot, _)| slot);
        collected.dedup_by_key(|(slot, _)| *slot);
    }

    if collected.len() > max_entries {
        let drop_n = collected.len() - max_entries;
        collected.drain(..drop_n);
    }
    Ok(collected)
}
