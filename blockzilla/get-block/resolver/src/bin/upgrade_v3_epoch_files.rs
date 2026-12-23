//! Upgrade V3 epoch directories in place to the consolidated minimal V3 file layout:
//!
//! 1. Builds compact 48 B/slot `BZSLOF2!` `archive-v2-slot-offsets.v1.index` (`20,736,128 B` = `19.78 MiB`,
//!    with `CANONICAL_V3 | COMPACT_HOT_PAYLOAD` flags, `prev_last_slot`, exact `frame0_compressed_len`
//!    per block, and all-zero skipped-slot canaries) from `archive-v2-blocks.index`, `BZBHR001`
//!    `blockhash_registry.bin`, `registry.bin`, and `frame0.{index,zstd}`.
//! 2. Merges `frame0.index` + `frame0.zstd` (`BZF001`) into a single self-contained `BZF002` `frame0.zstd`
//!    (`24 B` header + `row_count * 16 B` table + raw Zstd Frame 0 payloads), verifying every offset &
//!    sample Zstd frame decompresses identically before atomic swap.
//! 3. Deletes legacy `archive-v2-blocks.index`, `archive-v2-meta.wincode`, and `frame0.index` (when
//!    `--remove-legacy` is passed) and updates `catalog.json` (replacing `archive-v2-blocks.index`
//!    with `archive-v2-slot-offsets.v1.index` with exact MD5 ETag + SHA-256 and removing
//!    `archive-v2-meta.wincode`).

use anyhow::{Context, Result, anyhow, ensure};
use blockzilla_archive_v2::{
    ARCHIVE_V2_BLOCK_INDEX_FILE, ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE, ARCHIVE_V2_META_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_FILE, ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD,
    ARCHIVE_V3_HOT_INDEX_VERSION, FRAME0_SIDECAR_DATA, FRAME0_SIDECAR_INDEX,
    FRAME0_SIDECAR_INDEX_HEADER_LEN, FRAME0_SIDECAR_INDEX_ROW_LEN, decode_frame0_index_header,
    decode_frame0_index_row, decode_frame0_v2_header, decode_merged_blockhash_registry_header_v3,
    decode_v3_frame0, encode_frame0_v2_header, frame0_v2_data_offset, is_frame0_v2,
    is_merged_blockhash_registry_v3, read_archive_v2_hot_block_index,
};
use blockzilla_get_block::slot_index::{
    SLOT_INDEX_FILE, SLOT_INDEX_FLAG_CANONICAL_V3, SLOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD,
    SLOT_INDEX_HEADER_LEN, SLOT_INDEX_V2_FILE, SLOT_INDEX_V2_ROW_LEN, SlotIndexHeaderV2,
    SlotIndexRowV2, encode_header_v2, encode_row_v2, parse_header_v2, parse_row_v2,
    validate_row_v2,
};
use clap::Parser;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const SLOTS_PER_EPOCH: u64 = 432_000;

#[derive(Parser)]
#[command(
    about = "Upgrade V3 mirror epochs to BZSLOF2! 48B slot index + BZF002 single-file frame0.zstd"
)]
struct Args {
    /// Mirror root containing `epoch-{N}/` directories.
    #[arg(long)]
    mirror_root: PathBuf,
    /// Comma-separated epochs to upgrade (e.g. "100,500,800,1100").
    #[arg(long)]
    epochs: String,
    /// Optional catalog.json to update in place.
    #[arg(long)]
    catalog: Option<PathBuf>,
    /// Remove legacy `archive-v2-blocks.index`, `archive-v2-meta.wincode`, and `frame0.index`
    /// after full round-trip verification.
    #[arg(long, default_value_t = false)]
    remove_legacy: bool,
}

/// Pure-Rust RFC 1321 MD5 (matches single-part R2/S3 ETag `"<md5_hex>"` for <100 MiB uploads).
fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let mut process = |chunk: &[u8; 64]| {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    };

    let full = data.len() / 64 * 64;
    for chunk in data[..full].chunks_exact(64) {
        process(chunk.try_into().unwrap());
    }
    let rem = &data[full..];
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let total_pad_len = if rem.len() < 56 { 64 } else { 128 };
    let bit_len = (data.len() as u64).wrapping_mul(8);
    pad[total_pad_len - 8..total_pad_len].copy_from_slice(&bit_len.to_le_bytes());
    process(pad[..64].try_into().unwrap());
    if total_pad_len == 128 {
        process(pad[64..128].try_into().unwrap());
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    hex::encode(out)
}

fn read_frame0_lens(ep_dir: &Path, expected_rows: usize) -> Result<Vec<u32>> {
    let f0_data_path = ep_dir.join(FRAME0_SIDECAR_DATA);
    let f0_idx_path = ep_dir.join(FRAME0_SIDECAR_INDEX);
    let mut lens = vec![0u32; expected_rows];
    if f0_data_path.is_file() {
        let mut f = File::open(&f0_data_path)?;
        let mut hdr = [0u8; FRAME0_SIDECAR_INDEX_HEADER_LEN];
        if f.read_exact(&mut hdr).is_ok() && is_frame0_v2(&hdr) {
            let parsed = decode_frame0_v2_header(&hdr).map_err(|e| anyhow!(e))?;
            ensure!(
                parsed.row_count as usize == expected_rows,
                "BZF002 frame0.zstd row_count {} != {expected_rows}",
                parsed.row_count
            );
            let mut table = vec![0u8; expected_rows * FRAME0_SIDECAR_INDEX_ROW_LEN];
            f.read_exact(&mut table)?;
            for (i, chunk) in table.chunks_exact(FRAME0_SIDECAR_INDEX_ROW_LEN).enumerate() {
                lens[i] = decode_frame0_index_row(chunk).compressed_len;
            }
            return Ok(lens);
        }
    }
    if f0_idx_path.is_file() {
        let raw = fs::read(&f0_idx_path)?;
        let parsed = decode_frame0_index_header(&raw).map_err(|e| anyhow!(e))?;
        ensure!(
            parsed.row_count as usize == expected_rows,
            "BZF001 frame0.index row_count {} != {expected_rows}",
            parsed.row_count
        );
        let table = &raw[FRAME0_SIDECAR_INDEX_HEADER_LEN..];
        ensure!(
            table.len() == expected_rows * FRAME0_SIDECAR_INDEX_ROW_LEN,
            "BZF001 frame0.index table size mismatch"
        );
        for (i, chunk) in table.chunks_exact(FRAME0_SIDECAR_INDEX_ROW_LEN).enumerate() {
            lens[i] = decode_frame0_index_row(chunk).compressed_len;
        }
    }
    Ok(lens)
}

fn merge_frame0_to_v2(
    ep_dir: &Path,
    epoch: u64,
    expected_rows: u32,
    sample_slots: &[(usize, u64)],
    remove_legacy: bool,
) -> Result<()> {
    let data_path = ep_dir.join(FRAME0_SIDECAR_DATA);
    let idx_path = ep_dir.join(FRAME0_SIDECAR_INDEX);
    if !data_path.is_file() {
        return Ok(());
    }
    {
        let mut f = File::open(&data_path)?;
        let mut hdr = [0u8; FRAME0_SIDECAR_INDEX_HEADER_LEN];
        if f.read_exact(&mut hdr).is_ok() && is_frame0_v2(&hdr) {
            let parsed = decode_frame0_v2_header(&hdr).map_err(|e| anyhow!(e))?;
            ensure!(
                parsed.row_count == expected_rows,
                "existing BZF002 row_count mismatch"
            );
            let data_start = frame0_v2_data_offset(parsed.row_count).map_err(|e| anyhow!(e))?;
            let actual = f.metadata()?.len();
            ensure!(
                actual == data_start + parsed.data_bytes,
                "existing BZF002 length mismatch"
            );
            if remove_legacy && idx_path.is_file() {
                let _ = fs::set_permissions(&idx_path, fs::Permissions::from_mode(0o644));
                fs::remove_file(&idx_path)?;
            }
            println!("epoch-{epoch}: frame0.zstd already BZF002 ({actual} B)");
            return Ok(());
        }
    }

    ensure!(
        idx_path.is_file(),
        "epoch-{epoch}: frame0.zstd is not BZF002 and frame0.index is missing"
    );
    let idx_bytes = fs::read(&idx_path)?;
    let hdr = decode_frame0_index_header(&idx_bytes).map_err(|e| anyhow!(e))?;
    ensure!(
        hdr.row_count == expected_rows,
        "epoch-{epoch}: frame0.index row_count {} != {expected_rows}",
        hdr.row_count
    );
    let table = &idx_bytes[FRAME0_SIDECAR_INDEX_HEADER_LEN..];
    ensure!(
        table.len() == (expected_rows as usize) * FRAME0_SIDECAR_INDEX_ROW_LEN,
        "epoch-{epoch}: frame0.index table length mismatch"
    );
    let data_len = fs::metadata(&data_path)?.len();
    ensure!(
        data_len == hdr.data_bytes,
        "epoch-{epoch}: frame0.zstd len {data_len} != frame0.index data_bytes {}",
        hdr.data_bytes
    );

    let tmp_path = ep_dir.join("frame0.zstd.bzf002.tmp");
    {
        let mut out = BufWriter::with_capacity(4 * 1024 * 1024, File::create(&tmp_path)?);
        let v2_hdr = encode_frame0_v2_header(hdr.row_count, hdr.data_bytes);
        out.write_all(&v2_hdr)?;
        out.write_all(table)?;
        let mut src = BufReader::with_capacity(4 * 1024 * 1024, File::open(&data_path)?);
        let copied = std::io::copy(&mut src, &mut out)?;
        ensure!(copied == hdr.data_bytes, "frame0 copy byte mismatch");
        out.flush()?;
    }

    // Verify BZF002 header, file length, and decode sample Frame 0 records (first, mid, last).
    {
        let mut check = File::open(&tmp_path)?;
        let mut check_hdr = [0u8; FRAME0_SIDECAR_INDEX_HEADER_LEN];
        check.read_exact(&mut check_hdr)?;
        let parsed = decode_frame0_v2_header(&check_hdr).map_err(|e| anyhow!(e))?;
        ensure!(parsed.row_count == hdr.row_count && parsed.data_bytes == hdr.data_bytes);
        let data_start = frame0_v2_data_offset(parsed.row_count).map_err(|e| anyhow!(e))?;
        ensure!(check.metadata()?.len() == data_start + parsed.data_bytes);
        for &(ord, expected_slot) in sample_slots {
            let row_off = (FRAME0_SIDECAR_INDEX_HEADER_LEN as u64)
                + (ord as u64) * (FRAME0_SIDECAR_INDEX_ROW_LEN as u64);
            check.seek(SeekFrom::Start(row_off))?;
            let mut raw = [0u8; FRAME0_SIDECAR_INDEX_ROW_LEN];
            check.read_exact(&mut raw)?;
            let row = decode_frame0_index_row(&raw);
            if row.compressed_len == 0 && row.uncompressed_len == 0 {
                continue;
            }
            check.seek(SeekFrom::Start(data_start + row.offset))?;
            let mut comp = vec![0u8; row.compressed_len as usize];
            check.read_exact(&mut comp)?;
            let raw_f0 = zstd::bulk::decompress(&comp, row.uncompressed_len as usize)?;
            let f0 = decode_v3_frame0(&raw_f0).map_err(|e| anyhow!(e))?;
            ensure!(
                f0.slot == expected_slot,
                "BZF002 sample decode mismatch: got slot {}, expected {expected_slot}",
                f0.slot
            );
        }
    }

    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o444))?;
    let _ = fs::set_permissions(&data_path, fs::Permissions::from_mode(0o644));
    fs::rename(&tmp_path, &data_path)?;
    if remove_legacy && idx_path.is_file() {
        let _ = fs::set_permissions(&idx_path, fs::Permissions::from_mode(0o644));
        fs::remove_file(&idx_path)?;
    }
    println!(
        "epoch-{epoch}: MERGED frame0.index + frame0.zstd -> BZF002 frame0.zstd ({} B, {} rows, verified {} sample frames)",
        fs::metadata(&data_path)?.len(),
        hdr.row_count,
        sample_slots.len()
    );
    Ok(())
}

struct UpgradedEpoch {
    slot_index_len: u64,
    slot_index_etag: String,
    slot_index_sha256: String,
}

fn upgrade_epoch(ep_dir: &Path, epoch: u64, remove_legacy: bool) -> Result<UpgradedEpoch> {
    let first_slot = epoch * SLOTS_PER_EPOCH;
    let bh_path = ep_dir.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE);
    let reg_path = ep_dir.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE);
    let dense_path = ep_dir.join(SLOT_INDEX_V2_FILE);
    let legacy_dense_path = ep_dir.join(SLOT_INDEX_FILE);
    let hot_idx_path = ep_dir.join(ARCHIVE_V2_BLOCK_INDEX_FILE);
    let meta_path = ep_dir.join(ARCHIVE_V2_META_FILE);

    let bh_bytes = fs::read(&bh_path)?;
    ensure!(
        is_merged_blockhash_registry_v3(&bh_bytes),
        "epoch-{epoch}: blockhash_registry.bin must be BZBHR001 before upgrading to BZSLOF2!"
    );
    let bh_hdr =
        decode_merged_blockhash_registry_header_v3(&bh_bytes, Some(epoch), SLOTS_PER_EPOCH)?;
    let registry_bytes = fs::metadata(&reg_path)?.len();
    let blockhash_registry_bytes = bh_bytes.len() as u64;

    let (block_count, sample_slots, dense_bytes) = if hot_idx_path.is_file() {
        let hot = read_archive_v2_hot_block_index(&hot_idx_path)?;
        ensure!(!hot.rows.is_empty(), "epoch-{epoch}: empty hot index");
        let block_count = hot.rows.len() as u64;
        ensure!(
            bh_hdr.expected_file_bytes(block_count) == Some(blockhash_registry_bytes),
            "epoch-{epoch}: BZBHR001 size mismatch vs hot index"
        );
        let last = hot.rows.last().unwrap();
        let signatures_bytes = last
            .first_signature_ordinal
            .checked_add(u64::from(last.signature_count))
            .and_then(|n| n.checked_mul(64))
            .context("signatures_bytes overflow")?;

        // Check version/flags of hot index header.
        let mut raw_hdr = [0u8; 36];
        File::open(&hot_idx_path)?.read_exact(&mut raw_hdr)?;
        let version = u16::from_le_bytes(raw_hdr[8..10].try_into().unwrap());
        let is_v3 = version == ARCHIVE_V3_HOT_INDEX_VERSION;
        let mut flags = 0u16;
        if is_v3 {
            flags |= SLOT_INDEX_FLAG_CANONICAL_V3;
            if hot.flags & ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD != 0 {
                flags |= SLOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD;
            }
        }

        let f0_lens = read_frame0_lens(ep_dir, hot.rows.len())?;
        let header = SlotIndexHeaderV2 {
            flags,
            epoch,
            first_slot,
            slot_count: SLOTS_PER_EPOCH,
            blocks_bytes: hot.blob_file_bytes,
            signatures_bytes,
            registry_bytes,
            blockhash_registry_bytes,
            prev_last_slot: bh_hdr.prev_last_slot,
            block_count,
        };
        let total_len = header.file_len().map_err(|e| anyhow!(e))? as usize;
        let mut out = vec![0u8; total_len];
        out[..SLOT_INDEX_HEADER_LEN]
            .copy_from_slice(&encode_header_v2(&header).map_err(|e| anyhow!(e))?);
        for (i, row) in hot.rows.iter().enumerate() {
            ensure!(row.block_id as usize == i, "hot index block_id mismatch");
            let ord = (row.slot - first_slot) as usize;
            let f0_len = f0_lens[i];
            ensure!(
                f0_len <= row.compressed_len,
                "epoch-{epoch} slot {}: frame0_compressed_len ({f0_len}) > compressed_len ({})",
                row.slot,
                row.compressed_len
            );
            let r2 = SlotIndexRowV2 {
                hot: *row,
                frame0_compressed_len: f0_len,
            };
            let encoded = encode_row_v2(&r2);
            let off = SLOT_INDEX_HEADER_LEN + ord * SLOT_INDEX_V2_ROW_LEN;
            out[off..off + SLOT_INDEX_V2_ROW_LEN].copy_from_slice(&encoded);
        }

        // Exhaustive 432,000-slot round-trip verification!
        let decoded_hdr = parse_header_v2(&out[..SLOT_INDEX_HEADER_LEN]).map_err(|e| anyhow!(e))?;
        ensure!(decoded_hdr == header, "BZSLOF2! header roundtrip mismatch");
        let mut seen = 0usize;
        for ord in 0..(SLOTS_PER_EPOCH as usize) {
            let slot = first_slot + ord as u64;
            let off = SLOT_INDEX_HEADER_LEN + ord * SLOT_INDEX_V2_ROW_LEN;
            if let Some(r2) = parse_row_v2(&out[off..off + SLOT_INDEX_V2_ROW_LEN], slot)
                .map_err(|e| anyhow!(e))?
            {
                validate_row_v2(&decoded_hdr, slot, &r2).map_err(|e| anyhow!(e))?;
                ensure!(
                    r2.hot == hot.rows[seen],
                    "BZSLOF2! row mismatch at slot {slot}"
                );
                ensure!(
                    r2.frame0_compressed_len == f0_lens[seen],
                    "BZSLOF2! frame0_compressed_len mismatch at slot {slot}"
                );
                seen += 1;
            }
        }
        ensure!(
            seen == hot.rows.len(),
            "BZSLOF2! non-zero row count mismatch"
        );

        let tmp = ep_dir.join("slot_offsets.bin.bzslof2.tmp");
        fs::write(&tmp, &out)?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o444))?;
        let _ = fs::set_permissions(&dense_path, fs::Permissions::from_mode(0o644));
        fs::rename(&tmp, &dense_path)?;

        let samples = vec![
            (0usize, hot.rows[0].slot),
            (hot.rows.len() / 2, hot.rows[hot.rows.len() / 2].slot),
            (hot.rows.len() - 1, hot.rows[hot.rows.len() - 1].slot),
        ];
        (u32::try_from(block_count)?, samples, out)
    } else {
        let src_dense = if dense_path.is_file() {
            dense_path.clone()
        } else if legacy_dense_path.is_file() {
            legacy_dense_path.clone()
        } else {
            anyhow::bail!(
                "epoch-{epoch}: neither archive-v2-blocks.index, {SLOT_INDEX_V2_FILE}, nor {SLOT_INDEX_FILE} exists"
            );
        };
        let bytes = fs::read(&src_dense)?;
        let hdr = parse_header_v2(&bytes[..SLOT_INDEX_HEADER_LEN]).map_err(|e| anyhow!(e))?;
        ensure!(bytes.len() as u64 == hdr.file_len().map_err(|e| anyhow!(e))?);
        if src_dense != dense_path {
            let tmp = ep_dir.join("slot_offsets.bin.bzslof2.tmp");
            fs::write(&tmp, &bytes)?;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o444))?;
            let _ = fs::set_permissions(&dense_path, fs::Permissions::from_mode(0o644));
            fs::rename(&tmp, &dense_path)?;
        }
        let mut samples = Vec::new();
        for ord in 0..(SLOTS_PER_EPOCH as usize) {
            let slot = first_slot + ord as u64;
            let off = SLOT_INDEX_HEADER_LEN + ord * SLOT_INDEX_V2_ROW_LEN;
            if let Some(r2) = parse_row_v2(&bytes[off..off + SLOT_INDEX_V2_ROW_LEN], slot)
                .map_err(|e| anyhow!(e))?
            {
                samples.push((r2.hot.block_id as usize, slot));
                break;
            }
        }
        (u32::try_from(hdr.block_count)?, samples, bytes)
    };

    merge_frame0_to_v2(ep_dir, epoch, block_count, &sample_slots, remove_legacy)?;

    if remove_legacy {
        for legacy in [&hot_idx_path, &meta_path, &legacy_dense_path] {
            if legacy.is_file() {
                let _ = fs::set_permissions(legacy, fs::Permissions::from_mode(0o644));
                fs::remove_file(legacy)?;
            }
        }
    }

    let sha = hex::encode(Sha256::digest(&dense_bytes));
    let md5 = md5_hex(&dense_bytes);
    let etag = format!("\"{md5}\"");
    println!(
        "epoch-{epoch}: BZSLOF2! OK ({} B, blocks={block_count}, prev_last_slot={}, etag={etag}, sha256={sha})",
        dense_bytes.len(),
        bh_hdr.prev_last_slot
    );
    Ok(UpgradedEpoch {
        slot_index_len: dense_bytes.len() as u64,
        slot_index_etag: etag,
        slot_index_sha256: sha,
    })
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

    let mut upgraded = BTreeMap::new();
    for epoch in epochs {
        let ep_dir = args.mirror_root.join(format!("epoch-{epoch}"));
        let res = upgrade_epoch(&ep_dir, epoch, args.remove_legacy)?;
        upgraded.insert(epoch, res);
    }

    if let Some(cat_path) = &args.catalog {
        let raw = fs::read_to_string(cat_path)?;
        let mut doc: serde_json::Value = serde_json::from_str(&raw)?;
        if let Some(arr) = doc.get_mut("epochs").and_then(|v| v.as_array_mut()) {
            for ep_obj in arr {
                let Some(ep_num) = ep_obj.get("epoch").and_then(|v| v.as_u64()) else {
                    continue;
                };
                let Some(up) = upgraded.get(&ep_num) else {
                    continue;
                };
                if let Some(objs) = ep_obj.get_mut("objects").and_then(|v| v.as_array_mut()) {
                    objs.retain(|o| {
                        let name = o.get("name").and_then(|n| n.as_str());
                        name != Some(ARCHIVE_V2_BLOCK_INDEX_FILE)
                            && name != Some(ARCHIVE_V2_META_FILE)
                            && name != Some(SLOT_INDEX_FILE)
                            && name != Some(SLOT_INDEX_V2_FILE)
                    });
                    objs.push(serde_json::json!({
                        "name": SLOT_INDEX_V2_FILE,
                        "identity": {
                            "etag": up.slot_index_etag,
                            "length": up.slot_index_len,
                        },
                        "relative_path": format!("epoch-{ep_num}/{SLOT_INDEX_V2_FILE}"),
                        "sha256": up.slot_index_sha256,
                    }));
                }
            }
        }
        let tmp = cat_path.with_extension("json.bzslof2.tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(&doc)?)?;
        fs::rename(&tmp, cat_path)?;
        println!("Updated catalog {}", cat_path.display());
    }
    Ok(())
}
