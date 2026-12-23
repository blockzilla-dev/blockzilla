//! Upgrade V3 epoch directories by merging `prev_blockhash_tail.bin` (`BZPHT001` or legacy 32/40 B)
//! and `blockhash_registry.bin` into a single self-describing 32-byte-aligned `BZBHR001`
//! `blockhash_registry.bin` (`32 B` header + `tail_count` previous-epoch hashes + `block_count`
//! current-epoch hashes, eliminating the duplicate `bh[0] == tail[-1]` record and removing
//! `prev_blockhash_tail.bin`).
//!
//! Verifies every single signed ID `-tail_count..=block_count` bit-for-bit against the legacy
//! two-file pair before atomically swapping `blockhash_registry.bin` (and optionally updating
//! `catalog.json` and removing `prev_blockhash_tail.bin`).

use anyhow::{Context, Result, anyhow, bail, ensure};
use blockzilla_archive_v2::{
    ARCHIVE_V2_BLOCK_INDEX_FILE, ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
    ARCHIVE_V2_HOT_INDEX_HEADER_LEN, ARCHIVE_V2_HOT_INDEX_MAGIC, ARCHIVE_V2_HOT_INDEX_ROW_LEN,
    ARCHIVE_V2_HOT_INDEX_VERSION, ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
    ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO, ARCHIVE_V3_HOT_INDEX_VERSION,
    ArchiveV3BlockhashRegistryHeader, decode_merged_blockhash_registry_header_v3,
    decode_prev_blockhash_tail_v3, encode_merged_blockhash_registry_v3,
    is_merged_blockhash_registry_v3, is_prev_blockhash_tail_v3,
};
use clap::Parser;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};

const SLOTS_PER_EPOCH: u64 = 432_000;

#[derive(Parser)]
#[command(about = "Merge V3 prev_blockhash_tail.bin + blockhash_registry.bin into BZBHR001")]
struct Args {
    /// Mirror root containing `epoch-{N}/` directories.
    #[arg(long)]
    mirror_root: PathBuf,
    /// Comma-separated epochs to upgrade (e.g. "100,500,800,1100").
    #[arg(long)]
    epochs: String,
    /// Optional catalog.json to update (updates blockhash_registry.bin length/sha256, removes prev_blockhash_tail.bin).
    #[arg(long)]
    catalog: Option<PathBuf>,
    /// Remove prev_blockhash_tail.bin from epoch directory after bit-for-bit verification.
    #[arg(long, default_value_t = false)]
    remove_tail: bool,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn upgrade_epoch(ep_dir: &Path, epoch: u64, remove_tail: bool) -> Result<(u64, String)> {
    let idx_bytes = fs::read(ep_dir.join(ARCHIVE_V2_BLOCK_INDEX_FILE))
        .with_context(|| format!("read hot index in {}", ep_dir.display()))?;
    ensure!(
        idx_bytes.len() >= ARCHIVE_V2_HOT_INDEX_HEADER_LEN
            && &idx_bytes[..8] == ARCHIVE_V2_HOT_INDEX_MAGIC,
        "invalid hot index header"
    );
    let ver = u16::from_le_bytes(idx_bytes[8..10].try_into().unwrap());
    ensure!(
        ver == ARCHIVE_V2_HOT_INDEX_VERSION || ver == ARCHIVE_V3_HOT_INDEX_VERSION,
        "unsupported hot index version {ver}"
    );
    let block_count = u64::from_le_bytes(idx_bytes[12..20].try_into().unwrap());
    ensure!(
        idx_bytes.len() as u64
            == ARCHIVE_V2_HOT_INDEX_HEADER_LEN as u64
                + block_count * ARCHIVE_V2_HOT_INDEX_ROW_LEN as u64,
        "hot index size mismatch"
    );

    let bh_path = ep_dir.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE);
    let tail_path = ep_dir.join(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE);
    let old_bh = fs::read(&bh_path)?;
    if is_merged_blockhash_registry_v3(&old_bh) {
        let hdr =
            decode_merged_blockhash_registry_header_v3(&old_bh, Some(epoch), SLOTS_PER_EPOCH)?;
        ensure!(
            hdr.expected_file_bytes(block_count) == Some(old_bh.len() as u64),
            "existing BZBHR001 size mismatch"
        );
        if remove_tail && tail_path.exists() {
            fs::remove_file(&tail_path)?;
        }
        let hex = sha256_hex(&old_bh);
        println!(
            "epoch-{epoch}: already BZBHR001 (len={}, tail_count={}, sha256={hex})",
            old_bh.len(),
            hdr.tail_count
        );
        return Ok((old_bh.len() as u64, hex));
    }

    ensure!(
        old_bh.len() % 32 == 0,
        "legacy blockhash_registry.bin not 32B aligned"
    );
    let old_records = (old_bh.len() / 32) as u64;
    let boundary_shifted = if old_records == block_count + 1 {
        true
    } else if old_records == block_count {
        false
    } else {
        bail!(
            "epoch-{epoch}: unexpected blockhash_registry.bin records {old_records} for {block_count} blocks"
        );
    };

    let (tail_hashes, prev_last_slot): (Vec<[u8; 32]>, u64) = if epoch == 0 {
        if boundary_shifted {
            // Canonical V3 epoch 0 stores genesis_hash as single tail record (id == 0).
            (vec![old_bh[..32].try_into().unwrap()], 0)
        } else {
            (Vec::new(), 0)
        }
    } else {
        let raw_tail = fs::read(&tail_path)
            .with_context(|| format!("read {} for epoch-{epoch}", tail_path.display()))?;
        if is_prev_blockhash_tail_v3(&raw_tail) {
            let entries = decode_prev_blockhash_tail_v3(&raw_tail, epoch, SLOTS_PER_EPOCH)?;
            let last_slot = entries.last().context("empty BZPHT001")?.slot;
            let hashes = entries.into_iter().map(|e| e.hash).collect();
            (hashes, last_slot)
        } else if raw_tail.len() % 40 == 0 && !raw_tail.is_empty() && raw_tail.len() <= 300 * 40 {
            let mut hashes = Vec::with_capacity(raw_tail.len() / 40);
            let mut last_slot = 0u64;
            for chunk in raw_tail.chunks_exact(40) {
                hashes.push(chunk[..32].try_into().unwrap());
                last_slot = u64::from_le_bytes(chunk[32..40].try_into().unwrap());
            }
            (hashes, last_slot)
        } else {
            bail!(
                "epoch-{epoch}: unsupported prev_blockhash_tail.bin format (len={})",
                raw_tail.len()
            );
        }
    };

    if boundary_shifted {
        let tail_last = tail_hashes
            .last()
            .context("boundary shifted requires tail")?;
        ensure!(
            &old_bh[..32] == tail_last,
            "epoch-{epoch}: old blockhash_registry[0] differs from prev_blockhash_tail[-1]!"
        );
    }

    let epoch_hashes_start = if boundary_shifted { 32usize } else { 0usize };
    let epoch_hashes: Vec<[u8; 32]> = old_bh[epoch_hashes_start..]
        .chunks_exact(32)
        .map(|c| c.try_into().unwrap())
        .collect();
    ensure!(
        epoch_hashes.len() as u64 == block_count,
        "epoch hash count mismatch"
    );

    let header = ArchiveV3BlockhashRegistryHeader {
        epoch,
        tail_count: u16::try_from(tail_hashes.len())?,
        flags: if boundary_shifted {
            ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO
        } else {
            0
        },
        prev_last_slot,
    };
    let merged =
        encode_merged_blockhash_registry_v3(&header, &tail_hashes, &epoch_hashes, SLOTS_PER_EPOCH)?;

    // Exhaustive bit-for-bit verification of EVERY signed ID (-tail_count ..= block_count)!
    let decoded =
        decode_merged_blockhash_registry_header_v3(&merged, Some(epoch), SLOTS_PER_EPOCH)?;
    ensure!(decoded == header, "header roundtrip mismatch");
    if epoch >= 1 {
        for neg in 1..=tail_hashes.len() {
            let id = -(neg as i32);
            let off = decoded
                .byte_offset_for_id(id, block_count)
                .map_err(|e| anyhow!(e))? as usize;
            let expected = tail_hashes[tail_hashes.len() - neg];
            ensure!(&merged[off..off + 32] == &expected, "mismatch at id {id}");
        }
    }
    for pos in 0..old_records {
        let id = i32::try_from(pos)?;
        let off = decoded
            .byte_offset_for_id(id, block_count)
            .map_err(|e| anyhow!(e))? as usize;
        let old_off = (pos as usize) * 32;
        ensure!(
            &merged[off..off + 32] == &old_bh[old_off..old_off + 32],
            "mismatch at id {id}"
        );
    }

    let tmp_path = ep_dir.join("blockhash_registry.bin.bzbhr001.tmp");
    fs::write(&tmp_path, &merged)?;
    fs::rename(&tmp_path, &bh_path)?;
    if remove_tail && tail_path.exists() {
        fs::remove_file(&tail_path)?;
    }

    let hex = sha256_hex(&merged);
    println!(
        "epoch-{epoch}: MERGED OK! {}B -> {}B (tail={}, blocks={}, verified {} IDs, sha256={hex}, removed_tail={remove_tail})",
        old_bh.len(),
        merged.len(),
        tail_hashes.len(),
        block_count,
        tail_hashes.len() as u64 + old_records,
    );
    Ok((merged.len() as u64, hex))
}

fn main() -> Result<()> {
    let args = Args::parse();
    let epochs: Vec<u64> = args
        .epochs
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().parse::<u64>())
        .collect::<std::result::Result<Vec<_>, _>>()?;
    ensure!(!epochs.is_empty(), "no epochs specified");

    let mut upgraded = std::collections::BTreeMap::new();
    for epoch in epochs {
        let ep_dir = args.mirror_root.join(format!("epoch-{epoch}"));
        let (len, hex) = upgrade_epoch(&ep_dir, epoch, args.remove_tail)?;
        upgraded.insert(epoch, (len, hex));
    }

    if let Some(cat_path) = &args.catalog {
        let raw = fs::read_to_string(cat_path)?;
        let mut doc: serde_json::Value = serde_json::from_str(&raw)?;
        if let Some(arr) = doc.get_mut("epochs").and_then(|v| v.as_array_mut()) {
            for ep_obj in arr {
                let Some(ep_num) = ep_obj.get("epoch").and_then(|v| v.as_u64()) else {
                    continue;
                };
                let Some((new_len, new_sha)) = upgraded.get(&ep_num) else {
                    continue;
                };
                if let Some(objs) = ep_obj.get_mut("objects").and_then(|v| v.as_array_mut()) {
                    if args.remove_tail {
                        objs.retain(|o| {
                            o.get("name").and_then(|n| n.as_str())
                                != Some(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE)
                        });
                    }
                    for o in objs.iter_mut() {
                        if o.get("name").and_then(|n| n.as_str())
                            == Some(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE)
                        {
                            if let Some(ident) =
                                o.get_mut("identity").and_then(|v| v.as_object_mut())
                            {
                                ident.insert("length".to_string(), serde_json::json!(new_len));
                                ident.insert(
                                    "etag".to_string(),
                                    serde_json::json!(format!("\"{}\"", &new_sha[..32])),
                                );
                            }
                            if let Some(map) = o.as_object_mut() {
                                map.insert("sha256".to_string(), serde_json::json!(new_sha));
                            }
                        }
                    }
                }
            }
        }
        let tmp_cat = cat_path.with_extension("json.tmp");
        fs::write(&tmp_cat, serde_json::to_string_pretty(&doc)? + "\n")?;
        fs::rename(&tmp_cat, cat_path)?;
        println!("Updated catalog: {}", cat_path.display());
    }
    Ok(())
}
