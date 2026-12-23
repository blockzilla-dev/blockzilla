//! Build dense O(1) `archive-v2-slot-offsets.v1.index` (`BZSLOF1!`) files directly from a local
//! `bz-2` mirror (`archive-v2-blocks.index` + `blockhash_registry.bin` + `prev_blockhash_tail.bin`
//! + `registry.bin` + `frame0.{index,zstd}` or `slot-refs.{index,zstd}`), without downloading
//! multi-GB `archive-v2-blocks.zstd` payloads.
//!
//! Produces byte-for-byte identical output to `build_slot_index` and validates every header,
//! hash chain link, and encoded `SlotIndexRow`.

use anyhow::{Context, Result, anyhow, bail, ensure};
use blockzilla_archive_v2::{
    ARCHIVE_V2_BLOCK_INDEX_FILE, ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE, ARCHIVE_V2_BLOCKS_FILE,
    ARCHIVE_V2_HOT_INDEX_HEADER_LEN, ARCHIVE_V2_HOT_INDEX_MAGIC, ARCHIVE_V2_HOT_INDEX_ROW_LEN,
    ARCHIVE_V2_HOT_INDEX_VERSION, ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_FILE, ARCHIVE_V2_SIGNATURES_FILE, ARCHIVE_V3_HOT_INDEX_VERSION,
    ArchiveV2HotBlockIndexRow, FRAME0_SIDECAR_DATA, FRAME0_SIDECAR_INDEX,
    FRAME0_SIDECAR_INDEX_HEADER_LEN, FRAME0_SIDECAR_INDEX_ROW_LEN, decode_frame0_index_header,
    decode_frame0_index_row, decode_merged_blockhash_registry_header_v3,
    decode_prev_blockhash_tail_v3, decode_v3_frame0, is_merged_blockhash_registry_v3,
    is_prev_blockhash_tail_v3,
};
use blockzilla_get_block::slot_index::{
    MAX_BLOCK_BYTES, MAX_COMPRESSED_BLOCK_BYTES, MAX_SLOT_COUNT, SLOT_INDEX_FILE,
    SLOT_INDEX_HEADER_LEN, SLOT_INDEX_ROW_LEN, SlotIndexHeader, SlotIndexRow, encode_header,
    encode_row, parse_header, parse_row, validate_row,
};
use blockzilla_resolution_service::slot_refs::{
    SLOT_REFS_DATA, SLOT_REFS_INDEX, SLOT_REFS_INDEX_HEADER_LEN, SLOT_REFS_INDEX_ROW_LEN,
    decode_frame, decode_index_header, decode_index_row,
};
use clap::Parser;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    time::Instant,
};

#[derive(Parser)]
#[command(
    about = "Build dense O(1) archive-v2-slot-offsets.v1.index files from a local V2/V3 mirror"
)]
struct Args {
    /// Mirror root containing `epoch-{N}/` directories.
    #[arg(long)]
    mirror_root: PathBuf,
    /// Optional catalog.json (provides exact remote blocks/signatures byte lengths).
    #[arg(long)]
    catalog: Option<PathBuf>,
    /// Output root directory (writes `<out_dir>/epoch-{N}/archive-v2-slot-offsets.v1.index`).
    /// Defaults to `--mirror-root`.
    #[arg(long)]
    out_dir: Option<PathBuf>,
    /// Optional comma-separated epoch filter (defaults to all epochs in catalog/mirror).
    #[arg(long)]
    epochs: Option<String>,
    /// Overwrite existing output files.
    #[arg(long, default_value_t = false)]
    overwrite: bool,
    /// Parallel worker threads (default 8).
    #[arg(long, default_value_t = 8)]
    threads: usize,
}

#[derive(Deserialize)]
struct CatalogManifest {
    epochs: Vec<EpochManifest>,
}

#[derive(Deserialize)]
struct EpochManifest {
    epoch: u64,
    #[serde(default)]
    tail_schema: Option<String>,
    objects: Vec<ObjectManifest>,
}

#[derive(Deserialize)]
struct ObjectManifest {
    name: String,
    identity: IdentityManifest,
}

#[derive(Deserialize)]
struct IdentityManifest {
    length: u64,
}

fn u16_at(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(bytes[off..off + 2].try_into().unwrap())
}

fn u32_at(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap())
}

fn decode_hot_row(bytes: &[u8]) -> ArchiveV2HotBlockIndexRow {
    ArchiveV2HotBlockIndexRow {
        block_id: u32_at(bytes, 0),
        slot: u64_at(bytes, 4),
        compressed_offset: u64_at(bytes, 12),
        compressed_len: u32_at(bytes, 20),
        uncompressed_len: u32_at(bytes, 24),
        tx_count: u32_at(bytes, 28),
        first_tx_ordinal: u64_at(bytes, 32),
        first_signature_ordinal: u64_at(bytes, 40),
        signature_count: u32_at(bytes, 48),
    }
}

fn read_tail_last(
    bytes: &[u8],
    tail_schema_hint: Option<&str>,
    epoch: u64,
    first_slot: u64,
    slot_count: u64,
) -> Result<([u8; 32], Option<u64>)> {
    ensure!(!bytes.is_empty(), "empty prev_blockhash_tail.bin");
    if is_prev_blockhash_tail_v3(bytes) {
        let entries = decode_prev_blockhash_tail_v3(bytes, epoch, slot_count)
            .map_err(|e| anyhow!("decode BZPHT001 tail epoch {epoch}: {e}"))?;
        let last = entries
            .last()
            .ok_or_else(|| anyhow!("empty BZPHT001 tail epoch {epoch}"))?;
        return Ok((last.hash, Some(last.slot)));
    }
    let width = match tail_schema_hint {
        Some("hash_only32") => 32usize,
        Some("hash_and_slot40") => 40usize,
        _ => {
            if bytes.len() % 40 == 0 {
                40
            } else if bytes.len() % 32 == 0 {
                32
            } else {
                bail!(
                    "prev_blockhash_tail.bin length {} is neither 32B nor 40B records",
                    bytes.len()
                );
            }
        }
    };
    ensure!(
        bytes.len() % width == 0 && bytes.len() <= 300 * width,
        "invalid prev_blockhash_tail.bin length {} for width {width}",
        bytes.len()
    );
    let last = &bytes[bytes.len() - width..];
    let hash: [u8; 32] = last[..32].try_into().unwrap();
    let slot = if width == 40 {
        let s = u64_at(last, 32);
        ensure!(s < first_slot, "tail slot {s} >= first_slot {first_slot}");
        Some(s)
    } else {
        None
    };
    Ok((hash, slot))
}

enum SidecarSource {
    Frame0 { index: Vec<u8>, data: Vec<u8> },
    SlotRefs { index: Vec<u8>, data: Vec<u8> },
}

impl SidecarSource {
    fn open(ep_dir: &Path, expected_rows: u64) -> Result<Self> {
        let f0_idx = ep_dir.join(FRAME0_SIDECAR_INDEX);
        let f0_dat = ep_dir.join(FRAME0_SIDECAR_DATA);
        if f0_idx.is_file() && f0_dat.is_file() {
            let index = fs::read(&f0_idx)?;
            let data = fs::read(&f0_dat)?;
            let hdr = decode_frame0_index_header(&index[..FRAME0_SIDECAR_INDEX_HEADER_LEN])
                .map_err(|e| anyhow!(e))?;
            ensure!(
                u64::from(hdr.row_count) == expected_rows,
                "frame0.index row_count {} != {expected_rows}",
                hdr.row_count
            );
            ensure!(
                hdr.data_bytes == data.len() as u64,
                "frame0.zstd length mismatch"
            );
            return Ok(Self::Frame0 { index, data });
        }
        let sr_idx = ep_dir.join(SLOT_REFS_INDEX);
        let sr_dat = ep_dir.join(SLOT_REFS_DATA);
        if sr_idx.is_file() && sr_dat.is_file() {
            let index = fs::read(&sr_idx)?;
            let data = fs::read(&sr_dat)?;
            let hdr = decode_index_header(&index[..SLOT_REFS_INDEX_HEADER_LEN])?;
            ensure!(
                u64::from(hdr.row_count) == expected_rows,
                "slot-refs.index row_count {} != {expected_rows}",
                hdr.row_count
            );
            ensure!(
                hdr.data_bytes == data.len() as u64,
                "slot-refs.zstd length mismatch"
            );
            return Ok(Self::SlotRefs { index, data });
        }
        bail!(
            "neither frame0.{{index,zstd}} nor slot-refs.{{index,zstd}} found in {}",
            ep_dir.display()
        );
    }

    /// Return `(slot, parent_slot, blockhash_id, previous_blockhash_id)` for block `ordinal`.
    fn header_fields(
        &self,
        ordinal: usize,
        expected_slot: u64,
        decomp: &mut zstd::bulk::Decompressor<'_>,
        scratch: &mut Vec<u8>,
    ) -> Result<(u64, u64, u32, u32)> {
        match self {
            Self::Frame0 { index, data } => {
                let row_off =
                    FRAME0_SIDECAR_INDEX_HEADER_LEN + ordinal * FRAME0_SIDECAR_INDEX_ROW_LEN;
                let row = decode_frame0_index_row(
                    &index[row_off..row_off + FRAME0_SIDECAR_INDEX_ROW_LEN],
                );
                let comp =
                    &data[row.offset as usize..row.offset as usize + row.compressed_len as usize];
                scratch.clear();
                scratch.resize(row.uncompressed_len as usize, 0);
                let n = decomp
                    .decompress_to_buffer(comp, scratch)
                    .with_context(|| {
                        format!("decompress frame0 ord={ordinal} slot={expected_slot}")
                    })?;
                ensure!(n == row.uncompressed_len as usize, "frame0 len mismatch");
                let f0 = decode_v3_frame0(&scratch[..n]).map_err(|e| anyhow!(e))?;
                Ok((
                    f0.slot,
                    f0.parent_slot,
                    f0.blockhash_id,
                    f0.previous_blockhash_id,
                ))
            }
            Self::SlotRefs { index, data } => {
                let row_off = SLOT_REFS_INDEX_HEADER_LEN + ordinal * SLOT_REFS_INDEX_ROW_LEN;
                let row = decode_index_row(&index[row_off..row_off + SLOT_REFS_INDEX_ROW_LEN]);
                let comp =
                    &data[row.offset as usize..row.offset as usize + row.compressed_len as usize];
                scratch.clear();
                scratch.resize(row.uncompressed_len as usize, 0);
                let n = decomp
                    .decompress_to_buffer(comp, scratch)
                    .with_context(|| {
                        format!("decompress slot-refs ord={ordinal} slot={expected_slot}")
                    })?;
                ensure!(n == row.uncompressed_len as usize, "slot-refs len mismatch");
                let refs = decode_frame(expected_slot, &scratch[..n])?;
                Ok((
                    refs.slot,
                    refs.parent_slot,
                    refs.blockhash_id,
                    refs.previous_blockhash_id,
                ))
            }
        }
    }
}

struct EpochJob {
    epoch: u64,
    expected_blocks_bytes: Option<u64>,
    expected_sigs_bytes: Option<u64>,
    tail_schema: Option<String>,
}

fn build_epoch(
    mirror_root: &Path,
    out_root: &Path,
    job: &EpochJob,
    overwrite: bool,
) -> Result<(u64, u64, usize, u128)> {
    let started = Instant::now();
    let ep_dir = mirror_root.join(format!("epoch-{}", job.epoch));
    let out_dir = out_root.join(format!("epoch-{}", job.epoch));
    fs::create_dir_all(&out_dir)?;
    let out_path = out_dir.join(SLOT_INDEX_FILE);
    if out_path.exists() && !overwrite {
        bail!("output already exists: {}", out_path.display());
    }

    let first_slot = job
        .epoch
        .checked_mul(MAX_SLOT_COUNT)
        .ok_or_else(|| anyhow!("epoch overflow"))?;
    let slot_count = MAX_SLOT_COUNT;

    let idx_bytes = fs::read(ep_dir.join(ARCHIVE_V2_BLOCK_INDEX_FILE)).with_context(|| {
        format!(
            "read {} in {}",
            ARCHIVE_V2_BLOCK_INDEX_FILE,
            ep_dir.display()
        )
    })?;
    ensure!(
        idx_bytes.len() >= ARCHIVE_V2_HOT_INDEX_HEADER_LEN,
        "truncated hot index"
    );
    let version = u16_at(&idx_bytes, 8);
    ensure!(
        &idx_bytes[..8] == ARCHIVE_V2_HOT_INDEX_MAGIC
            && (version == ARCHIVE_V2_HOT_INDEX_VERSION || version == ARCHIVE_V3_HOT_INDEX_VERSION)
            && idx_bytes[10..12] == [0, 0],
        "unsupported hot index header epoch {}",
        job.epoch
    );
    let block_count = u64_at(&idx_bytes, 12);
    let blocks_bytes = u64_at(&idx_bytes, 20);
    if let Some(exp) = job.expected_blocks_bytes {
        ensure!(
            blocks_bytes == exp,
            "epoch {}: blocks_bytes {} != catalog {}",
            job.epoch,
            blocks_bytes,
            exp
        );
    }
    let expected_idx_len =
        ARCHIVE_V2_HOT_INDEX_HEADER_LEN as u64 + block_count * ARCHIVE_V2_HOT_INDEX_ROW_LEN as u64;
    ensure!(
        idx_bytes.len() as u64 == expected_idx_len,
        "epoch {}: index len {} != expected {expected_idx_len}",
        job.epoch,
        idx_bytes.len()
    );
    let source_index_sha256: [u8; 32] = Sha256::digest(&idx_bytes).into();

    // Derive signatures_bytes from last row and cross-check catalog if provided.
    let last_off =
        ARCHIVE_V2_HOT_INDEX_HEADER_LEN + (block_count as usize - 1) * ARCHIVE_V2_HOT_INDEX_ROW_LEN;
    let last_hot = decode_hot_row(&idx_bytes[last_off..last_off + ARCHIVE_V2_HOT_INDEX_ROW_LEN]);
    let signatures_bytes = last_hot
        .first_signature_ordinal
        .checked_add(u64::from(last_hot.signature_count))
        .and_then(|s| s.checked_mul(64))
        .context("signatures_bytes overflow")?;
    if let Some(exp) = job.expected_sigs_bytes {
        ensure!(
            signatures_bytes == exp,
            "epoch {}: signatures_bytes {} != catalog {}",
            job.epoch,
            signatures_bytes,
            exp
        );
    }

    let registry_bytes = fs::metadata(ep_dir.join(ARCHIVE_V2_PUBKEY_REGISTRY_FILE))?.len();
    let hashes_bytes = fs::read(ep_dir.join(ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE))?;
    let blockhash_registry_bytes = hashes_bytes.len() as u64;
    ensure!(
        blockhash_registry_bytes % 32 == 0,
        "invalid blockhash_registry.bin"
    );
    let merged_bh = if is_merged_blockhash_registry_v3(&hashes_bytes) {
        let hdr =
            decode_merged_blockhash_registry_header_v3(&hashes_bytes, Some(job.epoch), slot_count)?;
        let expected = hdr
            .expected_file_bytes(block_count)
            .context("BZBHR001 expected file bytes overflow")?;
        ensure!(
            blockhash_registry_bytes == expected,
            "epoch {}: BZBHR001 blockhash_registry.bin len {} != expected {expected}",
            job.epoch,
            blockhash_registry_bytes
        );
        Some(hdr)
    } else {
        let hash_count = blockhash_registry_bytes / 32;
        ensure!(
            hash_count == block_count || hash_count == block_count + 1,
            "epoch {}: hash_count {hash_count} vs block_count {block_count}",
            job.epoch
        );
        None
    };
    let hash_offset = match merged_bh {
        Some(hdr) => u64::from(hdr.has_boundary_id_zero()),
        None => u64::from(blockhash_registry_bytes / 32 == block_count + 1),
    };

    let tail_path = ep_dir.join(ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE);
    let previous_tail = if let Some(hdr) = merged_bh {
        if let Some(off) = hdr.prev_last_hash_byte_offset() {
            let off = off as usize;
            let hash: [u8; 32] = hashes_bytes[off..off + 32].try_into().unwrap();
            Some((
                hash,
                (hdr.prev_last_slot != 0).then_some(hdr.prev_last_slot),
            ))
        } else {
            None
        }
    } else if tail_path.is_file() {
        let raw = fs::read(&tail_path)?;
        Some(read_tail_last(
            &raw,
            job.tail_schema.as_deref(),
            job.epoch,
            first_slot,
            slot_count,
        )?)
    } else {
        None
    };

    let header = SlotIndexHeader {
        epoch: job.epoch,
        first_slot,
        slot_count,
        blocks_bytes,
        signatures_bytes,
        registry_bytes,
        blockhash_registry_bytes,
        source_index_bytes: idx_bytes.len() as u64,
        source_index_sha256,
        block_count,
    };
    let encoded_header = encode_header(&header).map_err(|e| anyhow!(e))?;
    let file_len = header.file_len().map_err(|e| anyhow!(e))? as usize;

    let sidecar = SidecarSource::open(&ep_dir, block_count)?;
    let mut decomp = zstd::bulk::Decompressor::new()?;
    let mut scratch = Vec::with_capacity(64 * 1024);

    let mut buf = vec![0u8; file_len];
    buf[..SLOT_INDEX_HEADER_LEN].copy_from_slice(&encoded_header);

    let read_hash = |id: u32| -> Result<[u8; 32]> {
        let off = if let Some(hdr) = merged_bh {
            hdr.byte_offset_for_id(i32::try_from(id)?, block_count)
                .map_err(|e| anyhow!(e))? as usize
        } else {
            (id as usize) * 32
        };
        let slice = hashes_bytes
            .get(off..off + 32)
            .ok_or_else(|| anyhow!("blockhash id {id} out of range"))?;
        Ok(slice.try_into().unwrap())
    };

    let mut previous: Option<(u64, [u8; 32])> = None;
    let mut next_comp_off = 0u64;
    let mut next_sig = 0u64;
    let mut next_tx = 0u64;

    for ordinal in 0..block_count {
        let off =
            ARCHIVE_V2_HOT_INDEX_HEADER_LEN + (ordinal as usize) * ARCHIVE_V2_HOT_INDEX_ROW_LEN;
        let hot = decode_hot_row(&idx_bytes[off..off + ARCHIVE_V2_HOT_INDEX_ROW_LEN]);
        ensure!(u64::from(hot.block_id) == ordinal, "wrong block_id");
        ensure!(
            previous.as_ref().is_none_or(|(s, _)| hot.slot > *s),
            "non-ascending slot {}",
            hot.slot
        );
        ensure!(
            hot.compressed_offset == next_comp_off
                && hot.first_signature_ordinal == next_sig
                && hot.first_tx_ordinal == next_tx,
            "non-contiguous offsets at slot {}",
            hot.slot
        );
        ensure!(
            u64::from(hot.compressed_len) <= MAX_COMPRESSED_BLOCK_BYTES
                && u64::from(hot.uncompressed_len) <= MAX_BLOCK_BYTES,
            "oversized block at slot {}",
            hot.slot
        );

        let (hdr_slot, parent_slot, blockhash_id, previous_blockhash_id) =
            sidecar.header_fields(ordinal as usize, hot.slot, &mut decomp, &mut scratch)?;
        ensure!(
            hdr_slot == hot.slot && u64::from(blockhash_id) == ordinal + hash_offset,
            "epoch {} slot {}: sidecar header identity differs (hdr_slot={hdr_slot}, bh_id={blockhash_id}, expected={})",
            job.epoch,
            hot.slot,
            ordinal + hash_offset
        );
        let blockhash = read_hash(blockhash_id)?;
        let previous_blockhash = if hot.slot == 0 {
            ensure!(
                parent_slot == 0 && previous_blockhash_id == 0,
                "slot 0 invalid parent"
            );
            [0u8; 32]
        } else if blockhash_id == 0 && previous_blockhash_id == 0 {
            let (hash, tail_slot) = previous_tail.ok_or_else(|| {
                anyhow!(
                    "epoch {}: missing prev_blockhash_tail for first block",
                    job.epoch
                )
            })?;
            ensure!(
                tail_slot.is_none_or(|s| s == parent_slot),
                "epoch {}: tail slot {:?} != parent_slot {parent_slot}",
                job.epoch,
                tail_slot
            );
            hash
        } else {
            ensure!(
                previous_blockhash_id < blockhash_id,
                "parent hash id >= blockhash id"
            );
            read_hash(previous_blockhash_id)?
        };
        if let Some((prev_slot, prev_hash)) = previous {
            ensure!(
                parent_slot == prev_slot && previous_blockhash == prev_hash,
                "epoch {} slot {}: parent chain mismatch",
                job.epoch,
                hot.slot
            );
        }

        let row = SlotIndexRow {
            hot,
            parent_slot,
            blockhash,
            previous_blockhash,
        };
        validate_row(&header, hot.slot, &row).map_err(|e| anyhow!(e))?;
        let dst = SLOT_INDEX_HEADER_LEN + ((hot.slot - first_slot) as usize) * SLOT_INDEX_ROW_LEN;
        let encoded = encode_row(&row);
        // Spot-verify roundtrip parse on boundary rows + every 1000th row.
        if ordinal == 0 || ordinal + 1 == block_count || ordinal % 1000 == 0 {
            let parsed = parse_row(&encoded)
                .map_err(|e| anyhow!(e))?
                .ok_or_else(|| anyhow!("roundtrip parse_row returned None"))?;
            validate_row(&header, hot.slot, &parsed).map_err(|e| anyhow!(e))?;
        }
        buf[dst..dst + SLOT_INDEX_ROW_LEN].copy_from_slice(&encoded);

        previous = Some((hot.slot, blockhash));
        next_comp_off += u64::from(hot.compressed_len);
        next_sig += u64::from(hot.signature_count);
        next_tx += u64::from(hot.tx_count);
    }

    ensure!(
        next_comp_off == header.blocks_bytes && next_sig * 64 == header.signatures_bytes,
        "epoch {}: final byte coverage mismatch",
        job.epoch
    );
    let parsed_hdr = parse_header(&buf[..SLOT_INDEX_HEADER_LEN]).map_err(|e| anyhow!(e))?;
    ensure!(parsed_hdr == header, "header roundtrip mismatch");

    let tmp_path = out_dir.join(format!(".{SLOT_INDEX_FILE}.tmp-{}", std::process::id()));
    let mut f = File::create(&tmp_path)?;
    f.write_all(&buf)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp_path, &out_path)?;

    Ok((
        job.epoch,
        block_count,
        buf.len(),
        started.elapsed().as_millis(),
    ))
}

fn main() -> Result<()> {
    let args = Args::parse();
    let out_root = args.out_dir.unwrap_or_else(|| args.mirror_root.clone());
    let filter: Option<Vec<u64>> = match &args.epochs {
        Some(list) => Some(
            list.split(',')
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().parse::<u64>())
                .collect::<std::result::Result<Vec<_>, _>>()?,
        ),
        None => None,
    };

    let mut jobs: Vec<EpochJob> = if let Some(cat_path) = &args.catalog {
        let cat: CatalogManifest = serde_json::from_slice(&fs::read(cat_path)?)?;
        cat.epochs
            .into_iter()
            .map(|e| {
                let blocks_bytes = e
                    .objects
                    .iter()
                    .find(|o| o.name == ARCHIVE_V2_BLOCKS_FILE)
                    .map(|o| o.identity.length);
                let sigs_bytes = e
                    .objects
                    .iter()
                    .find(|o| o.name == ARCHIVE_V2_SIGNATURES_FILE)
                    .map(|o| o.identity.length);
                EpochJob {
                    epoch: e.epoch,
                    expected_blocks_bytes: blocks_bytes,
                    expected_sigs_bytes: sigs_bytes,
                    tail_schema: e.tail_schema,
                }
            })
            .collect()
    } else {
        let mut eps = Vec::new();
        for entry in fs::read_dir(&args.mirror_root)? {
            let name = entry?.file_name();
            if let Some(rest) = name.to_string_lossy().strip_prefix("epoch-")
                && let Ok(ep) = rest.parse::<u64>()
            {
                eps.push(EpochJob {
                    epoch: ep,
                    expected_blocks_bytes: None,
                    expected_sigs_bytes: None,
                    tail_schema: None,
                });
            }
        }
        eps
    };

    if let Some(f) = &filter {
        jobs.retain(|j| f.contains(&j.epoch));
    }
    jobs.sort_by_key(|j| j.epoch);
    ensure!(!jobs.is_empty(), "no epochs selected");

    let started = Instant::now();
    let threads = args.threads.clamp(1, jobs.len());
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let results = std::sync::Mutex::new(Vec::new());
    let first_err = std::sync::Mutex::new(None::<anyhow::Error>);

    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let i = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= jobs.len() {
                        break;
                    }
                    if first_err.lock().unwrap().is_some() {
                        break;
                    }
                    match build_epoch(&args.mirror_root, &out_root, &jobs[i], args.overwrite) {
                        Ok(res) => {
                            println!(
                                "epoch-{:<4}: OK ({} blocks, {} B, {} ms)",
                                res.0, res.1, res.2, res.3
                            );
                            results.lock().unwrap().push(res);
                        }
                        Err(e) => {
                            eprintln!("epoch-{}: FAILED: {e:#}", jobs[i].epoch);
                            let mut guard = first_err.lock().unwrap();
                            if guard.is_none() {
                                *guard = Some(e);
                            }
                            break;
                        }
                    }
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap() {
        return Err(err);
    }
    let done = results.into_inner().unwrap();
    println!(
        "Built {} dense slot-offsets indexes in {:.2}s",
        done.len(),
        started.elapsed().as_secs_f64()
    );
    Ok(())
}
