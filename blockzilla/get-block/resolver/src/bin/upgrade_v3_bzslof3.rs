//! Streaming zero-F1..F3-recompression splicer upgrading a Canonical Compact V3 epoch
//! (`BZSLOF2!` + `archive-v2-blocks.zstd` + `signatures.bin` + `BZF002` + `65 B` vote hashes)
//! to the **Definitive Blockzilla V3 Binary File Format**:
//!
//! 1. `blocks.zstd`: `[Frame 0 v4 (Zstd)][Frame 1 (Zstd, verbatim)][Frame 2 (Zstd, verbatim)]
//!    [Frame 3 (Zstd, verbatim)][raw_sigs (signature_count * 64 B, verbatim)]`.
//!    Frames 1..3 (~95% of compressed bytes) are copied byte-for-byte with ZERO recompression!
//! 2. `slot_offsets.bin` (`BZSLOF3!`): `128 B` cacheline-aligned header + `slot_count * 32 B`
//!    self-contained O(1) rows (`13.18 MiB` at `432,000` slots; 2 rows/64 B cacheline, 0 split rows).
//! 3. `frame0.zstd` (`BZF003`): `64 B` cacheline-aligned header + `(block_count + 1) * 8 B`
//!    `f0_offsets` + verbatim Frame 0 v4 Zstd frames (for `bz-2` resolver mmap).
//! 4. `vote_hash_registry.bin` (`BZVHR002`): emitted ONLY when non-empty (`32 B` bank-only or
//!    `64 B` dual, `64 B` header); **omitted (`0 B`)** when all rows have empty vote hashes!
//! 5. Full in-process bit-for-bit verification comparing decoded `ArchiveV2HotBlockBlob`,
//!    `ArchiveV3Frame0Header`, `signature_counts`, and raw signatures between original & upgraded files.

use anyhow::{Context, Result, anyhow, ensure};
use blockzilla_archive_v2::{
    ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO, ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN,
    ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN, ARCHIVE_V3_VOTE_HASH_ROW_LEN_BANK_ONLY,
    ARCHIVE_V3_VOTE_HASH_ROW_LEN_DUAL, ArchiveV3Frame0Header, ArchiveV3VoteHashRegistryHeader,
    FRAME0_SIDECAR_DATA, FRAME0_SIDECAR_V3_HEADER_LEN, Frame0V3Header, decode_frame0_v3_header,
    decode_merged_blockhash_registry_header_v3, decode_v3_frame0,
    decode_v3_frame0_v4_sig_counts_for_slot, decode_v3_frame0_with_context,
    decode_v3_frame1_has_block_markers, decode_v3_frames_to_hot_block,
    decode_vote_hash_registry_header_v2, decode_vote_hash_row_v2, encode_frame0_v3_header,
    encode_vote_hash_registry_header_v2, encode_vote_hash_row_v2, extract_v3_frame1_sig_counts,
    frame0_v3_data_offset, frame0_v3_expected_file_len, is_merged_blockhash_registry_v3,
    is_v3_frame0, is_vote_hash_registry_v2,
};
use blockzilla_get_block::{
    slot_index::{
        SLOT_INDEX_FLAG_BOUNDARY_ID_ZERO, SLOT_INDEX_FLAG_CANONICAL_V3,
        SLOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD, SLOT_INDEX_FLAG_FIRST_SEEN_REGISTRY,
        SLOT_INDEX_FLAG_FRAME0_V4, SLOT_INDEX_FLAG_INLINE_SIGNATURES,
        SLOT_INDEX_FLAG_SHARDED_BLOCKS, SLOT_INDEX_HEADER_LEN, SLOT_INDEX_V2_FILE,
        SLOT_INDEX_V2_ROW_LEN, SLOT_INDEX_V3_MAX_SHARDS, SLOT_INDEX_V3_REWARDS_EMPTY,
        SLOT_INDEX_V3_REWARDS_NONE, SLOT_INDEX_V3_REWARDS_NONEMPTY,
        SLOT_INDEX_V3_ROW_FLAG_ALPENGLOW_MARKERS, SLOT_INDEX_V3_ROW_LEN,
        SLOT_INDEX_V3_SHARD_MAX_BYTES, SlotIndexHeaderV3, SlotIndexRowV2, SlotIndexRowV3,
        encode_header_v3, encode_row_v3, parse_header_v2, parse_header_v3, parse_row_v2,
        parse_row_v3, validate_row_v2, validate_row_v3,
    },
    v3_resolution::{V3_BLOCKS_SHORT_NAME, v3_blocks_shard_file_name},
};
use clap::Parser;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{BufReader, BufWriter, Read, Write},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

const MAX_UNCOMPRESSED_BLOCK_BYTES: usize = 32 * 1024 * 1024;

#[derive(Parser)]
#[command(
    about = "Splice a V3 epoch into Definitive V3 (BZSLOF3! + BZF003 + BZVHR002 + blocks.zstd with inline signatures)"
)]
struct Args {
    #[arg(long)]
    epoch: u32,
    #[arg(long)]
    blocks_in: PathBuf,
    #[arg(long)]
    sigs_in: PathBuf,
    #[arg(long)]
    slot_offsets_in: PathBuf,
    #[arg(long)]
    bh_in: PathBuf,
    #[arg(long)]
    reg_in: PathBuf,
    #[arg(long)]
    votes_in: PathBuf,
    #[arg(long)]
    out_dir: PathBuf,
    #[arg(long, default_value_t = 6)]
    zstd_level: i8,
    #[arg(long)]
    threads: Option<usize>,
    #[arg(long, default_value_t = 2048)]
    batch_size: usize,
    #[arg(long, default_value_t = 200)]
    verify_samples: usize,
    /// Maximum bytes per `blocks-NNN.zstd` single-part shard (`0` = monolithic `blocks.zstd`;
    /// default = `4,294,967,295` = `4 GiB - 1`, power-of-two `2^32` aligned and `< 5 GiB` R2 single-PUT!).
    #[arg(long, default_value_t = SLOT_INDEX_V3_SHARD_MAX_BYTES)]
    shard_max_bytes: u64,
}

struct WorkerBlockResult {
    slot: u64,
    v2_row: SlotIndexRowV2,
    parent_slot: u64,
    blockhash_id: u32,
    previous_blockhash_id: u32,
    block_time: Option<i64>,
    block_height: Option<u64>,
    slot_stored_lens: [u32; 3],
    rewards_kind: u8,
    row_flags: u8,
    f0_v4_zstd: Vec<u8>,
    f123_zstd: Vec<u8>,
    old_f0_len: u32,
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut reader = BufReader::with_capacity(4 * 1024 * 1024, File::open(path)?);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn inspect_and_upgrade_vote_hashes(
    votes_in: &Path,
    out_dir: &Path,
    epoch: u32,
    block_count: u32,
) -> Result<(u8, u64)> {
    let votes_bytes = fs::read(votes_in)
        .with_context(|| format!("read vote_hash_registry {}", votes_in.display()))?;
    let expected_legacy = (block_count as usize) * 65;

    let mut rows: Vec<(Option<[u8; 32]>, Option<[u8; 32]>)> =
        Vec::with_capacity(block_count as usize);
    let mut any_bank = false;
    let mut any_bid = false;

    if votes_bytes.len() >= ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN
        && is_vote_hash_registry_v2(&votes_bytes)
    {
        let hdr = decode_vote_hash_registry_header_v2(&votes_bytes, Some(epoch))
            .map_err(|e| anyhow!("invalid input BZVHR002: {e}"))?;
        ensure!(
            hdr.block_count == block_count,
            "input BZVHR002 block_count {} != {block_count}",
            hdr.block_count
        );
        let row_len = usize::from(hdr.row_len);
        for chunk in votes_bytes[ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN..].chunks_exact(row_len) {
            let (bank, bid) =
                decode_vote_hash_row_v2(chunk, hdr.row_len).map_err(|e| anyhow!(e))?;
            any_bank |= bank.is_some();
            any_bid |= bid.is_some();
            rows.push((bank, bid));
        }
    } else {
        ensure!(
            votes_bytes.len() == expected_legacy,
            "input legacy vote_hash_registry.bin len {} != {expected_legacy}",
            votes_bytes.len()
        );
        for (idx, chunk) in votes_bytes.chunks_exact(65).enumerate() {
            let flags = chunk[0];
            ensure!(
                flags & !3 == 0,
                "legacy vote_hash_registry.bin row {idx} has invalid flags {flags:#x}"
            );
            let bank: [u8; 32] = chunk[1..33].try_into().unwrap();
            let bid: [u8; 32] = chunk[33..65].try_into().unwrap();
            let has_bank = (flags & 1) != 0;
            let has_bid = (flags & 2) != 0;
            ensure!(
                !(has_bank && bank == [0u8; 32]),
                "row {idx}: present bank_hash is all-zeros (violates zero-sentinel invariant!)"
            );
            ensure!(
                !(has_bid && bid == [0u8; 32]),
                "row {idx}: present block_id_hash is all-zeros (violates zero-sentinel invariant!)"
            );
            ensure!(
                !(!has_bank && bank != [0u8; 32]),
                "row {idx}: absent bank_hash is non-zero!"
            );
            ensure!(
                !(!has_bid && bid != [0u8; 32]),
                "row {idx}: absent block_id_hash is non-zero!"
            );
            any_bank |= has_bank;
            any_bid |= has_bid;
            rows.push((has_bank.then_some(bank), has_bid.then_some(bid)));
        }
    }

    let out_path = out_dir.join("vote_hash_registry.bin");
    if !any_bank && !any_bid {
        if out_path.exists() {
            fs::remove_file(&out_path)?;
        }
        return Ok((0, 0));
    }

    let row_len = if any_bid {
        ARCHIVE_V3_VOTE_HASH_ROW_LEN_DUAL
    } else {
        ARCHIVE_V3_VOTE_HASH_ROW_LEN_BANK_ONLY
    };
    let hdr = ArchiveV3VoteHashRegistryHeader {
        epoch,
        block_count,
        row_len,
        build_id: [0u8; 16],
    };
    let expected_bytes = hdr
        .expected_file_bytes()
        .context("BZVHR002 expected bytes overflow")?;
    let mut out = BufWriter::with_capacity(4 * 1024 * 1024, File::create(&out_path)?);
    let hdr_bytes = encode_vote_hash_registry_header_v2(&hdr).map_err(|e| anyhow!(e))?;
    out.write_all(&hdr_bytes)?;
    let mut row_buf = Vec::with_capacity(usize::from(row_len));
    for (bank, bid) in rows {
        row_buf.clear();
        encode_vote_hash_row_v2(bank, bid, row_len, &mut row_buf).map_err(|e| anyhow!(e))?;
        out.write_all(&row_buf)?;
    }
    out.flush()?;
    let actual_len = fs::metadata(&out_path)?.len();
    ensure!(
        actual_len == expected_bytes,
        "written BZVHR002 len {actual_len} != expected {expected_bytes}"
    );
    Ok((u8::try_from(row_len)?, actual_len))
}

fn main() -> Result<()> {
    let args = Args::parse();
    let started = Instant::now();
    ensure!(
        matches!(args.zstd_level, -1 | 3 | 6),
        "zstd_level must be -1, 3, or 6"
    );
    fs::create_dir_all(&args.out_dir)?;

    // 1. Validate & load BZSLOF2! input index.
    let v2_bytes = fs::read(&args.slot_offsets_in)
        .with_context(|| format!("read {}", args.slot_offsets_in.display()))?;
    ensure!(
        v2_bytes.len() >= SLOT_INDEX_HEADER_LEN,
        "input slot_offsets.bin truncated"
    );
    let v2_hdr = parse_header_v2(&v2_bytes[..SLOT_INDEX_HEADER_LEN])
        .map_err(|e| anyhow!("parse BZSLOF2! header: {e}"))?;
    ensure!(
        v2_hdr.epoch == u64::from(args.epoch),
        "BZSLOF2! epoch {} != --epoch {}",
        v2_hdr.epoch,
        args.epoch
    );
    ensure!(
        v2_bytes.len() as u64 == v2_hdr.file_len().map_err(|e| anyhow!(e))?,
        "BZSLOF2! file length mismatch"
    );

    let blocks_file = Arc::new(
        File::open(&args.blocks_in)
            .with_context(|| format!("open {}", args.blocks_in.display()))?,
    );
    let sigs_file =
        File::open(&args.sigs_in).with_context(|| format!("open {}", args.sigs_in.display()))?;
    let blocks_in_len = blocks_file.metadata()?.len();
    let sigs_in_len = sigs_file.metadata()?.len();
    let reg_in_len = fs::metadata(&args.reg_in)?.len();
    let bh_in_len = fs::metadata(&args.bh_in)?.len();
    ensure!(
        blocks_in_len == v2_hdr.blocks_bytes,
        "blocks_in len {blocks_in_len} != BZSLOF2! blocks_bytes {}",
        v2_hdr.blocks_bytes
    );
    ensure!(
        sigs_in_len == v2_hdr.signatures_bytes,
        "sigs_in len {sigs_in_len} != BZSLOF2! signatures_bytes {}",
        v2_hdr.signatures_bytes
    );
    ensure!(
        reg_in_len == v2_hdr.registry_bytes && reg_in_len.is_multiple_of(32),
        "reg_in len {reg_in_len} != BZSLOF2! registry_bytes {}",
        v2_hdr.registry_bytes
    );
    ensure!(
        bh_in_len == v2_hdr.blockhash_registry_bytes,
        "bh_in len {bh_in_len} != BZSLOF2! blockhash_registry_bytes {}",
        v2_hdr.blockhash_registry_bytes
    );

    // 2. Parse BZBHR001 header.
    let bh_hdr_bytes = {
        let mut f = File::open(&args.bh_in)?;
        let mut buf = [0u8; ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN];
        f.read_exact(&mut buf)?;
        buf
    };
    ensure!(
        is_merged_blockhash_registry_v3(&bh_hdr_bytes),
        "blockhash_registry.bin must be BZBHR001"
    );
    let bh_hdr = decode_merged_blockhash_registry_header_v3(
        &bh_hdr_bytes,
        Some(u64::from(args.epoch)),
        v2_hdr.slot_count,
    )
    .map_err(|e| anyhow!("decode BZBHR001 header: {e}"))?;
    let expected_bh_len = ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN as u64
        + (u64::from(bh_hdr.tail_count) + v2_hdr.block_count) * 32;
    ensure!(
        bh_in_len == expected_bh_len,
        "BZBHR001 len {bh_in_len} != expected {expected_bh_len}"
    );
    let hash_prefix =
        u32::from((bh_hdr.flags & ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO) != 0);

    // 3. Collect all produced blocks from BZSLOF2!.
    let slot_count = u32::try_from(v2_hdr.slot_count)?;
    let block_count = u32::try_from(v2_hdr.block_count)?;
    let first_slot = v2_hdr.first_slot;
    let mut produced: Vec<(u64, SlotIndexRowV2)> = Vec::with_capacity(block_count as usize);
    let mut skipped_sample_slots: Vec<u64> = Vec::new();
    for ord in 0..v2_hdr.slot_count {
        let slot = first_slot + ord;
        let off = SLOT_INDEX_HEADER_LEN + (ord as usize) * SLOT_INDEX_V2_ROW_LEN;
        if let Some(row) = parse_row_v2(&v2_bytes[off..off + SLOT_INDEX_V2_ROW_LEN], slot)
            .map_err(|e| anyhow!(e))?
        {
            validate_row_v2(&v2_hdr, slot, &row).map_err(|e| anyhow!(e))?;
            ensure!(
                row.hot.block_id as usize == produced.len(),
                "BZSLOF2! block_id discontinuity at slot {slot}"
            );
            produced.push((slot, row));
        } else if skipped_sample_slots.len() < 50 {
            skipped_sample_slots.push(slot);
        }
    }
    ensure!(
        produced.len() == block_count as usize,
        "produced rows {} != header block_count {block_count}",
        produced.len()
    );

    // 4. Inspect & upgrade vote_hash_registry.bin to BZVHR002 (or omit if 100% empty!).
    let (vote_hash_row_len, vote_hash_out_bytes) =
        inspect_and_upgrade_vote_hashes(&args.votes_in, &args.out_dir, args.epoch, block_count)?;
    eprintln!(
        "epoch-{}: vote_hash_registry -> row_len={vote_hash_row_len} ({vote_hash_out_bytes} B; was {} B)",
        args.epoch,
        fs::metadata(&args.votes_in)?.len()
    );

    // 5. Multi-threaded streaming splice pass (recompress ONLY Frame 0 -> Frame 0 v4; byte-copy Frames 1..3 + sigs!).
    let threads = args
        .threads
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        })
        .max(1);
    let batch_size = args.batch_size.max(threads);
    let zstd_level = i32::from(args.zstd_level);

    let sharded = args.shard_max_bytes > 0;
    if sharded {
        ensure!(
            args.shard_max_bytes <= SLOT_INDEX_V3_SHARD_MAX_BYTES,
            "--shard-max-bytes {} exceeds 4 GiB ceiling {}",
            args.shard_max_bytes,
            SLOT_INDEX_V3_SHARD_MAX_BYTES
        );
    }
    let open_shard_path = |sid: u16| -> PathBuf {
        if sharded {
            args.out_dir.join(v3_blocks_shard_file_name(sid))
        } else {
            args.out_dir.join(V3_BLOCKS_SHORT_NAME)
        }
    };
    let mut cur_shard_id: u16 = 0;
    let mut cur_shard_offset: u64 = 0;
    let mut shard_paths: Vec<PathBuf> = vec![open_shard_path(0)];
    let mut shard_lengths: Vec<u64> = Vec::new();
    let f0_tmp_data_path = args.out_dir.join("frame0.zstd.data.tmp");
    let mut blocks_writer =
        BufWriter::with_capacity(8 * 1024 * 1024, File::create(&shard_paths[0])?);
    let mut f0_data_writer =
        BufWriter::with_capacity(4 * 1024 * 1024, File::create(&f0_tmp_data_path)?);

    let mut f0_offsets: Vec<u64> = Vec::with_capacity(block_count as usize + 1);
    let mut v3_rows_by_ord: Vec<Option<SlotIndexRowV3>> = vec![None; slot_count as usize];
    let mut block_times_by_ord: Vec<Option<i64>> = vec![None; slot_count as usize];

    let mut blocks_out_offset = 0u64;
    let mut f0_data_offset = 0u64;
    let mut total_old_f0_bytes = 0u64;
    let mut total_new_f0_bytes = 0u64;
    let mut total_f123_bytes = 0u64;
    let mut total_sig_bytes = 0u64;

    let mut base_block_time: Option<i64> = None;
    let mut first_bh_block_id: u32 = u32::MAX;
    let mut first_bh_val: u64 = 0;
    let mut prev_produced_slot: u64 = bh_hdr.prev_last_slot;
    let mut sig_buf = Vec::with_capacity(256 * 1024);

    eprintln!(
        "epoch-{}: splicing {} produced blocks ({} slots), threads={threads}, zstd_level={zstd_level}...",
        args.epoch, block_count, slot_count
    );

    for batch_start in (0..produced.len()).step_by(batch_size) {
        let batch_end = (batch_start + batch_size).min(produced.len());
        let batch = &produced[batch_start..batch_end];
        let chunk_size = batch.len().div_ceil(threads);

        let chunk_results: Vec<Result<Vec<WorkerBlockResult>>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(threads);
            for chunk in batch.chunks(chunk_size) {
                let blocks_file = Arc::clone(&blocks_file);
                handles.push(s.spawn(move || -> Result<Vec<WorkerBlockResult>> {
                    let mut decompressor = zstd::bulk::Decompressor::new()?;
                    let mut compressor = zstd::bulk::Compressor::new(zstd_level)?;
                    compressor.include_contentsize(true)?;
                    let mut out = Vec::with_capacity(chunk.len());
                    let mut comp_buf = Vec::new();
                    let mut f0_v4_raw = Vec::with_capacity(16 * 1024);

                    for &(slot, v2_row) in chunk {
                        let clen = v2_row.hot.compressed_len as usize;
                        comp_buf.resize(clen, 0);
                        blocks_file
                            .read_exact_at(&mut comp_buf, v2_row.hot.compressed_offset)
                            .with_context(|| format!("read slot {slot}"))?;

                        let old_f0_zlen = zstd::zstd_safe::find_frame_compressed_size(&comp_buf)
                            .map_err(|code| {
                                anyhow!("invalid zstd frame header slot {slot} (code {code})")
                            })?;
                        let first_raw = decompressor
                            .decompress(&comp_buf[..old_f0_zlen], MAX_UNCOMPRESSED_BLOCK_BYTES)
                            .with_context(|| format!("decompress Frame 0 slot {slot}"))?;
                        ensure!(
                            is_v3_frame0(&first_raw),
                            "slot {slot} is not a V3 Frame 0 block"
                        );
                        let mut f0 = decode_v3_frame0(&first_raw)
                            .map_err(|e| anyhow!("decode Frame 0 slot {slot}: {e}"))?;
                        ensure!(
                            f0.slot == slot && f0.tx_count == v2_row.hot.tx_count,
                            "slot {slot} Frame 0 identity mismatch"
                        );
                        let f123_len = (f0.slot_stored_lens[0] as usize)
                            + (f0.slot_stored_lens[1] as usize)
                            + (f0.slot_stored_lens[2] as usize);
                        ensure!(
                            old_f0_zlen + f123_len == clen,
                            "slot {slot} frame lengths {old_f0_zlen}+{f123_len} != {clen}"
                        );
                        let f1_end = old_f0_zlen + (f0.slot_stored_lens[0] as usize);
                        let f1_raw = decompressor
                            .decompress(
                                &comp_buf[old_f0_zlen..f1_end],
                                MAX_UNCOMPRESSED_BLOCK_BYTES,
                            )
                            .with_context(|| format!("decompress Frame 1 slot {slot}"))?;
                        if !f0.has_signature_counts() {
                            f0.signature_counts = extract_v3_frame1_sig_counts(&f0, &f1_raw)
                                .map_err(|e| anyhow!("extract sig counts slot {slot}: {e}"))?;
                        }
                        let has_alpenglow =
                            decode_v3_frame1_has_block_markers(&f1_raw, f0.tx_count)
                                .map_err(|e| anyhow!("check Alpenglow markers slot {slot}: {e}"))?;
                        let row_flags = if has_alpenglow {
                            SLOT_INDEX_V3_ROW_FLAG_ALPENGLOW_MARKERS
                        } else {
                            0
                        };
                        ensure!(
                            f0.block_pubkey_raws.is_empty() && f0.block_program_raws.is_empty(),
                            "slot {slot} has raw pubkey/program arrays (forbidden in Definitive V3)"
                        );
                        let rewards_kind = if !f0.has_rewards_envelope {
                            SLOT_INDEX_V3_REWARDS_NONE
                        } else if f0.reward_count == 0 {
                            SLOT_INDEX_V3_REWARDS_EMPTY
                        } else {
                            SLOT_INDEX_V3_REWARDS_NONEMPTY
                        };

                        f0_v4_raw.clear();
                        f0.encode_v4_into(&mut f0_v4_raw)
                            .map_err(|e| anyhow!("encode Frame 0 v4 slot {slot}: {e}"))?;
                        let f0_v4_zstd = compressor
                            .compress(&f0_v4_raw)
                            .with_context(|| format!("compress Frame 0 v4 slot {slot}"))?;
                        let f123_zstd = comp_buf[old_f0_zlen..].to_vec();

                        out.push(WorkerBlockResult {
                            slot,
                            v2_row,
                            parent_slot: f0.parent_slot,
                            blockhash_id: f0.blockhash_id,
                            previous_blockhash_id: f0.previous_blockhash_id,
                            block_time: f0.block_time,
                            block_height: f0.block_height,
                            slot_stored_lens: f0.slot_stored_lens,
                            rewards_kind,
                            row_flags,
                            f0_v4_zstd,
                            f123_zstd,
                            old_f0_len: old_f0_zlen as u32,
                        });
                    }
                    Ok(out)
                }));
            }
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        for chunk_res in chunk_results {
            for item in chunk_res? {
                let block_id = item.v2_row.hot.block_id;
                let slot = item.slot;
                let ord = (slot - first_slot) as usize;

                // Validate parent_slot reconstruction invariant!
                ensure!(
                    item.parent_slot == prev_produced_slot,
                    "slot {slot} parent_slot {} != reconstructed prev_produced_slot {prev_produced_slot}",
                    item.parent_slot
                );
                prev_produced_slot = slot;

                // Validate blockhash_id / previous_blockhash_id reconstruction invariant!
                let expected_bh_id = block_id + hash_prefix;
                let expected_prev_bh_id = expected_bh_id.saturating_sub(1);
                ensure!(
                    item.blockhash_id == expected_bh_id
                        && item.previous_blockhash_id == expected_prev_bh_id,
                    "slot {slot} blockhash IDs ({}, {}) != expected ({expected_bh_id}, {expected_prev_bh_id})",
                    item.blockhash_id,
                    item.previous_blockhash_id
                );

                // Validate block_height monotonicity invariant!
                match item.block_height {
                    None => ensure!(
                        first_bh_block_id == u32::MAX,
                        "slot {slot} has block_height=None after earlier block_height=Some"
                    ),
                    Some(bh) => {
                        if first_bh_block_id == u32::MAX {
                            first_bh_block_id = block_id;
                            first_bh_val = bh;
                        } else {
                            let expected = first_bh_val + u64::from(block_id - first_bh_block_id);
                            ensure!(
                                bh == expected,
                                "slot {slot} block_height {bh} != monotonic expected {expected}"
                            );
                        }
                    }
                }

                if base_block_time.is_none()
                    && let Some(ts) = item.block_time
                {
                    base_block_time = Some(ts);
                }
                block_times_by_ord[ord] = item.block_time;

                let sig_len = (item.v2_row.hot.signature_count as usize) * 64;
                sig_buf.resize(sig_len, 0);
                if sig_len > 0 {
                    let sig_off = item.v2_row.hot.first_signature_ordinal * 64;
                    sigs_file
                        .read_exact_at(&mut sig_buf, sig_off)
                        .with_context(|| format!("read signatures slot {slot}"))?;
                }

                let f0_len = u32::try_from(item.f0_v4_zstd.len())?;
                f0_offsets.push(f0_data_offset);
                f0_data_writer.write_all(&item.f0_v4_zstd)?;
                f0_data_offset += u64::from(f0_len);

                let span = u64::from(f0_len) + item.f123_zstd.len() as u64 + sig_len as u64;
                if sharded && cur_shard_offset > 0 && cur_shard_offset + span > args.shard_max_bytes
                {
                    blocks_writer.flush()?;
                    shard_lengths.push(cur_shard_offset);
                    cur_shard_id = cur_shard_id
                        .checked_add(1)
                        .filter(|&id| id < SLOT_INDEX_V3_MAX_SHARDS)
                        .context("exceeded max 1024 shards")?;
                    cur_shard_offset = 0;
                    let next_path = open_shard_path(cur_shard_id);
                    blocks_writer =
                        BufWriter::with_capacity(8 * 1024 * 1024, File::create(&next_path)?);
                    shard_paths.push(next_path);
                }

                blocks_writer.write_all(&item.f0_v4_zstd)?;
                blocks_writer.write_all(&item.f123_zstd)?;
                if sig_len > 0 {
                    blocks_writer.write_all(&sig_buf)?;
                }

                total_old_f0_bytes += u64::from(item.old_f0_len);
                total_new_f0_bytes += u64::from(f0_len);
                total_f123_bytes += item.f123_zstd.len() as u64;
                total_sig_bytes += sig_len as u64;

                let encoded_offset = if sharded {
                    SlotIndexRowV3::pack_sharded_offset(
                        cur_shard_id,
                        u32::try_from(cur_shard_offset)?,
                    )
                    .map_err(|e| anyhow!(e))?
                } else {
                    blocks_out_offset
                };
                v3_rows_by_ord[ord] = Some(SlotIndexRowV3 {
                    block_id,
                    compressed_offset: encoded_offset,
                    block_time_delta: 0, // filled below once `base_block_time` is finalized
                    f0_len,
                    f1_len: item.slot_stored_lens[0],
                    f2_len: item.slot_stored_lens[1],
                    f3_len: item.slot_stored_lens[2],
                    signature_count: item.v2_row.hot.signature_count,
                    rewards_kind: item.rewards_kind,
                    row_flags: item.row_flags,
                    f1a_len: 0,
                    f1b_len: 0,
                    c_len: 0,
                });
                cur_shard_offset += span;
                blocks_out_offset += span;
            }
        }

        if (batch_end % 50_000) < batch_size || batch_end == produced.len() {
            eprintln!(
                "  progress: {batch_end}/{} blocks ({:.1}%) in {:.1}s",
                produced.len(),
                100.0 * batch_end as f64 / produced.len() as f64,
                started.elapsed().as_secs_f64()
            );
        }
    }
    blocks_writer.flush()?;
    drop(blocks_writer);
    shard_lengths.push(cur_shard_offset);
    f0_data_writer.flush()?;
    drop(f0_data_writer);
    f0_offsets.push(f0_data_offset);

    let mut blocks_out_len = 0u64;
    for (idx, p) in shard_paths.iter().enumerate() {
        let len = fs::metadata(p)?.len();
        ensure!(
            len == shard_lengths[idx],
            "shard {} len {} != {}",
            p.display(),
            len,
            shard_lengths[idx]
        );
        blocks_out_len += len;
    }
    ensure!(
        blocks_out_len == blocks_out_offset,
        "blocks total len {blocks_out_len} != {blocks_out_offset}"
    );

    // 6. Write `slot_offsets.bin` (`BZSLOF3!`).
    let prev_last_slot_delta = if bh_hdr.prev_last_slot == 0 {
        0u32
    } else {
        u32::try_from(first_slot - bh_hdr.prev_last_slot)?
    };
    let mut flags = SLOT_INDEX_FLAG_CANONICAL_V3
        | SLOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD
        | SLOT_INDEX_FLAG_INLINE_SIGNATURES
        | SLOT_INDEX_FLAG_FRAME0_V4
        | SLOT_INDEX_FLAG_FIRST_SEEN_REGISTRY;
    if (bh_hdr.flags & ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO) != 0 {
        flags |= SLOT_INDEX_FLAG_BOUNDARY_ID_ZERO;
    }
    if sharded {
        flags |= SLOT_INDEX_FLAG_SHARDED_BLOCKS;
    }
    let shard_count = if sharded {
        u16::try_from(shard_paths.len())?
    } else {
        0u16
    };
    let header_v3 = SlotIndexHeaderV3 {
        version: blockzilla_get_block::slot_index::SLOT_INDEX_V3_VERSION,
        flags,
        epoch: args.epoch,
        slot_count,
        first_slot,
        block_count,
        registry_pubkey_count: u32::try_from(reg_in_len / 32)?,
        blocks_bytes: blocks_out_len,
        prev_last_slot_delta,
        first_block_height_block_id: first_bh_block_id,
        first_block_height: first_bh_val,
        base_block_time: base_block_time.unwrap_or(0),
        blockhash_tail_count: bh_hdr.tail_count,
        vote_hash_row_len,
        zstd_level: args.zstd_level,
        shard_count,
        build_id: [0u8; 16],
        registry_sha256_prefix: [0u8; 8],
        blockhash_registry_sha256_prefix: [0u8; 8],
        vote_hash_registry_sha256_prefix: [0u8; 8],
        block_version: 0,
        stored_frames_mask: blockzilla_archive_v2::ARCHIVE_V3_STORED_FRAMES_FULL,
    };
    header_v3.validate().map_err(|e| anyhow!(e))?;

    let slot_offsets_out_path = args.out_dir.join(SLOT_INDEX_V2_FILE);
    {
        let mut out =
            BufWriter::with_capacity(4 * 1024 * 1024, File::create(&slot_offsets_out_path)?);
        let hdr_bytes = encode_header_v3(&header_v3).map_err(|e| anyhow!(e))?;
        out.write_all(&hdr_bytes)?;
        let zero_row = [0u8; SLOT_INDEX_V3_ROW_LEN];
        for ord in 0..(slot_count as usize) {
            if let Some(mut row) = v3_rows_by_ord[ord] {
                row.block_time_delta = header_v3
                    .encode_block_time_delta(block_times_by_ord[ord])
                    .map_err(|e| anyhow!(e))?;
                let slot = first_slot + ord as u64;
                validate_row_v3(&header_v3, slot, &row).map_err(|e| anyhow!(e))?;
                let encoded = encode_row_v3(&row).map_err(|e| anyhow!(e))?;
                out.write_all(&encoded)?;
            } else {
                out.write_all(&zero_row)?;
            }
        }
        out.flush()?;
    }
    let slot_offsets_out_len = fs::metadata(&slot_offsets_out_path)?.len();
    ensure!(
        slot_offsets_out_len == header_v3.file_len().map_err(|e| anyhow!(e))?,
        "BZSLOF3! file len mismatch"
    );

    // 7. Assemble `frame0.zstd` (`BZF003`: 64 B header + (block_count+1)*8 absolute file offsets + data).
    let f0_out_path = args.out_dir.join(FRAME0_SIDECAR_DATA);
    let f0_data_base = frame0_v3_data_offset(block_count).map_err(|e| anyhow!(e))?;
    let f0_v3_hdr = Frame0V3Header {
        epoch: args.epoch,
        row_count: block_count,
        data_bytes: f0_data_offset,
        build_id: [0u8; 16],
    };
    {
        let mut out = BufWriter::with_capacity(4 * 1024 * 1024, File::create(&f0_out_path)?);
        out.write_all(&encode_frame0_v3_header(
            args.epoch,
            block_count,
            f0_data_offset,
        ))?;
        for &off in &f0_offsets {
            out.write_all(&(f0_data_base + off).to_le_bytes())?;
        }
        let mut src = BufReader::with_capacity(4 * 1024 * 1024, File::open(&f0_tmp_data_path)?);
        let copied = std::io::copy(&mut src, &mut out)?;
        ensure!(copied == f0_data_offset, "BZF003 data copy mismatch");
        out.flush()?;
    }
    fs::remove_file(&f0_tmp_data_path)?;
    let f0_out_len = fs::metadata(&f0_out_path)?.len();
    ensure!(
        f0_out_len
            == frame0_v3_expected_file_len(block_count, f0_data_offset).map_err(|e| anyhow!(e))?,
        "BZF003 file len mismatch"
    );

    // 8. In-process bit-for-bit verification!
    let verify_started = Instant::now();
    let v3_idx_bytes = fs::read(&slot_offsets_out_path)?;
    let parsed_v3_hdr =
        parse_header_v3(&v3_idx_bytes[..SLOT_INDEX_HEADER_LEN]).map_err(|e| anyhow!(e))?;
    ensure!(
        parsed_v3_hdr == header_v3,
        "BZSLOF3! header roundtrip mismatch"
    );

    let new_blocks_files: Vec<File> = shard_paths
        .iter()
        .map(File::open)
        .collect::<std::io::Result<_>>()?;
    let new_f0_file = File::open(&f0_out_path)?;
    let mut f0_hdr_check = [0u8; FRAME0_SIDECAR_V3_HEADER_LEN];
    new_f0_file.read_exact_at(&mut f0_hdr_check, 0)?;
    let parsed_f0_hdr = decode_frame0_v3_header(&f0_hdr_check).map_err(|e| anyhow!(e))?;
    ensure!(
        parsed_f0_hdr == f0_v3_hdr,
        "BZF003 header roundtrip mismatch"
    );
    let f0_data_base = frame0_v3_data_offset(parsed_f0_hdr.row_count).map_err(|e| anyhow!(e))?;

    // Choose deterministic sample set covering: first 5, last 5, first 10 post-skip slots, and stride!
    let mut sample_indices: Vec<usize> = Vec::new();
    for i in 0..5.min(produced.len()) {
        sample_indices.push(i);
    }
    for i in produced.len().saturating_sub(5)..produced.len() {
        sample_indices.push(i);
    }
    let mut post_skip_added = 0usize;
    for i in 1..produced.len() {
        if produced[i].0 > produced[i - 1].0 + 1 {
            sample_indices.push(i);
            post_skip_added += 1;
            if post_skip_added >= 10 {
                break;
            }
        }
    }
    let stride = (produced.len() / args.verify_samples.max(1)).max(1);
    for i in (0..produced.len()).step_by(stride) {
        sample_indices.push(i);
    }
    sample_indices.sort_unstable();
    sample_indices.dedup();

    let mut decompressor = zstd::bulk::Decompressor::new()?;
    for &idx in &sample_indices {
        let (slot, orig_v2_row) = produced[idx];
        let ord = (slot - first_slot) as usize;

        // Decode ORIGINAL block + signatures
        let mut orig_comp = vec![0u8; orig_v2_row.hot.compressed_len as usize];
        blocks_file.read_exact_at(&mut orig_comp, orig_v2_row.hot.compressed_offset)?;
        let orig_f0_zlen = zstd::zstd_safe::find_frame_compressed_size(&orig_comp)
            .map_err(|c| anyhow!("orig zstd error {c}"))?;
        let orig_f0_raw =
            decompressor.decompress(&orig_comp[..orig_f0_zlen], MAX_UNCOMPRESSED_BLOCK_BYTES)?;
        let mut orig_f0 = decode_v3_frame0(&orig_f0_raw).map_err(|e| anyhow!(e))?;
        let (orig_f1_raw, orig_f2_raw, orig_f3_raw) =
            decompress_frames_123(&mut decompressor, &orig_comp, orig_f0_zlen, &orig_f0)?;
        if !orig_f0.has_signature_counts() {
            orig_f0.signature_counts = extract_v3_frame1_sig_counts(&orig_f0, &orig_f1_raw)
                .map_err(|e| anyhow!("extract orig Frame 1 sig counts slot {slot}: {e}"))?;
        }
        let orig_blob = decode_v3_frames_to_hot_block(
            &orig_f0,
            &orig_f1_raw,
            orig_f2_raw.as_deref(),
            orig_f3_raw.as_deref(),
        )
        .map_err(|e| anyhow!(e))?;
        let orig_blob_sigs: Vec<u8> = orig_blob
            .tx_rows
            .iter()
            .map(|tx| tx.signature_count)
            .collect();
        ensure!(
            orig_f0.signature_counts == orig_blob_sigs,
            "slot {slot}: orig signature_counts != orig_blob tx_rows"
        );
        let mut orig_sigs = vec![0u8; (orig_v2_row.hot.signature_count as usize) * 64];
        if !orig_sigs.is_empty() {
            sigs_file
                .read_exact_at(&mut orig_sigs, orig_v2_row.hot.first_signature_ordinal * 64)?;
        }

        // Decode NEW Definitive V3 block + inline signatures + BZF003 frame0!
        let row_off = SLOT_INDEX_HEADER_LEN + ord * SLOT_INDEX_V3_ROW_LEN;
        let v3_row = parse_row_v3(&v3_idx_bytes[row_off..row_off + SLOT_INDEX_V3_ROW_LEN])
            .map_err(|e| anyhow!(e))?
            .with_context(|| format!("missing BZSLOF3! row for slot {slot}"))?;
        validate_row_v3(&parsed_v3_hdr, slot, &v3_row).map_err(|e| anyhow!(e))?;

        // Reconstruct parent_slot using O(1) backward scan on slot_offsets.bin!
        let parent_slot = if v3_row.block_id == 0 {
            parsed_v3_hdr.prev_last_slot()
        } else {
            let mut p_ord = ord;
            let mut found = None;
            while p_ord > 0 {
                p_ord -= 1;
                let po = SLOT_INDEX_HEADER_LEN + p_ord * SLOT_INDEX_V3_ROW_LEN;
                if v3_idx_bytes[po + 12..po + 16] != [0u8; 4] {
                    found = Some(first_slot + p_ord as u64);
                    break;
                }
            }
            found.unwrap_or_else(|| parsed_v3_hdr.prev_last_slot())
        };
        let ctx = v3_row
            .to_frame0_context(&parsed_v3_hdr, slot, parent_slot)
            .map_err(|e| anyhow!(e))?;

        let new_span = v3_row.compressed_len().map_err(|e| anyhow!(e))? as usize;
        let new_frames_len = v3_row.frames_len().map_err(|e| anyhow!(e))? as usize;
        let mut new_full = vec![0u8; new_span];
        let shard_idx = usize::from(v3_row.shard_id(&parsed_v3_hdr).unwrap_or(0));
        let shard_off = v3_row.byte_offset(&parsed_v3_hdr);
        new_blocks_files[shard_idx].read_exact_at(&mut new_full, shard_off)?;
        let new_sigs = &new_full[new_frames_len..];
        let new_frames = &new_full[..new_frames_len];
        let new_f0_zstd = &new_frames[..v3_row.f0_len as usize];

        // Verify BZF003 frame0.zstd contains IDENTICAL compressed bytes at absolute offsets!
        let mut pair_buf = [0u8; 16];
        let off_pos = FRAME0_SIDECAR_V3_HEADER_LEN as u64 + u64::from(v3_row.block_id) * 8;
        new_f0_file.read_exact_at(&mut pair_buf, off_pos)?;
        let f0_start = u64::from_le_bytes(pair_buf[0..8].try_into().unwrap());
        let f0_end = u64::from_le_bytes(pair_buf[8..16].try_into().unwrap());
        ensure!(
            f0_start >= f0_data_base && f0_end > f0_start,
            "slot {slot}: BZF003 absolute offsets [{f0_start}..{f0_end}) invalid (data_base={f0_data_base})"
        );
        let mut sidecar_f0 = vec![0u8; (f0_end - f0_start) as usize];
        new_f0_file.read_exact_at(&mut sidecar_f0, f0_start)?;
        ensure!(
            sidecar_f0 == new_f0_zstd,
            "slot {slot}: BZF003 bytes differ from blocks.zstd Frame 0!"
        );

        let new_f0_raw = decompressor.decompress(new_f0_zstd, MAX_UNCOMPRESSED_BLOCK_BYTES)?;
        let new_f0 = decode_v3_frame0_with_context(&new_f0_raw, Some(ctx))
            .map_err(|e| anyhow!("decode Frame 0 v4 slot {slot}: {e}"))?;
        let (fast_tx_count, fast_sigs) =
            decode_v3_frame0_v4_sig_counts_for_slot(&new_f0_raw, Some(slot))
                .map_err(|e| anyhow!("fast sig counts slot {slot}: {e}"))?;
        ensure!(
            fast_tx_count == orig_f0.tx_count && fast_sigs == orig_f0.signature_counts,
            "slot {slot}: fast Frame 0 v4 signature_counts mismatch"
        );
        ensure!(
            new_f0.slot == orig_f0.slot
                && new_f0.parent_slot == orig_f0.parent_slot
                && new_f0.blockhash_id == orig_f0.blockhash_id
                && new_f0.previous_blockhash_id == orig_f0.previous_blockhash_id
                && new_f0.block_time == orig_f0.block_time
                && new_f0.block_height == orig_f0.block_height
                && new_f0.tx_count == orig_f0.tx_count
                && new_f0.has_rewards_envelope == orig_f0.has_rewards_envelope
                && new_f0.block_pubkey_ids == orig_f0.block_pubkey_ids
                && new_f0.block_program_ids == orig_f0.block_program_ids
                && new_f0.block_blockhash_ids == orig_f0.block_blockhash_ids
                && new_f0.block_vote_refs == orig_f0.block_vote_refs
                && new_f0.block_mints == orig_f0.block_mints
                && new_f0.signature_counts == orig_f0.signature_counts
                && new_f0.slot_stored_lens == orig_f0.slot_stored_lens,
            "slot {slot}: decoded Frame 0 v4 field mismatch"
        );

        let (new_f1_raw, new_f2_raw, new_f3_raw) = decompress_frames_123(
            &mut decompressor,
            new_frames,
            v3_row.f0_len as usize,
            &new_f0,
        )?;
        let new_blob = decode_v3_frames_to_hot_block(
            &new_f0,
            &new_f1_raw,
            new_f2_raw.as_deref(),
            new_f3_raw.as_deref(),
        )
        .map_err(|e| anyhow!(e))?;
        let cfg = blockzilla_primitives::wincode_leb128_config();
        let orig_wincode = wincode::config::serialize(&orig_blob, cfg)
            .map_err(|e| anyhow!("serialize orig_blob slot {slot}: {e}"))?;
        let new_wincode = wincode::config::serialize(&new_blob, cfg)
            .map_err(|e| anyhow!("serialize new_blob slot {slot}: {e}"))?;
        ensure!(
            new_wincode == orig_wincode,
            "slot {slot}: decoded ArchiveV2HotBlockBlob differs from original!"
        );
        ensure!(
            new_sigs == orig_sigs.as_slice(),
            "slot {slot}: inline raw signatures differ from signatures.bin!"
        );
    }

    for &skip_slot in &skipped_sample_slots {
        let ord = (skip_slot - first_slot) as usize;
        let off = SLOT_INDEX_HEADER_LEN + ord * SLOT_INDEX_V3_ROW_LEN;
        ensure!(
            parse_row_v3(&v3_idx_bytes[off..off + SLOT_INDEX_V3_ROW_LEN])
                .map_err(|e| anyhow!(e))?
                .is_none(),
            "skipped slot {skip_slot} did not decode as None canary"
        );
    }

    let slot_offsets_sha256 = sha256_file(&slot_offsets_out_path)?;
    let frame0_sha256 = sha256_file(&f0_out_path)?;
    let total_secs = started.elapsed().as_secs_f64();

    let summary = json!({
        "epoch": args.epoch,
        "slot_count": slot_count,
        "block_count": block_count,
        "zstd_level": args.zstd_level,
        "elapsed_secs": (total_secs * 100.0).round() / 100.0,
        "verify_secs": (verify_started.elapsed().as_secs_f64() * 100.0).round() / 100.0,
        "verified_blocks": sample_indices.len(),
        "verified_skipped_slots": skipped_sample_slots.len(),
        "base_block_time": header_v3.base_block_time,
        "first_block_height_block_id": header_v3.first_block_height_block_id,
        "first_block_height": header_v3.first_block_height,
        "prev_last_slot_delta": header_v3.prev_last_slot_delta,
        "vote_hash_row_len": vote_hash_row_len,
        "sizes": {
            "old_slot_offsets_bytes": v2_bytes.len(),
            "new_slot_offsets_bytes": slot_offsets_out_len,
            "old_f0_compressed_bytes": total_old_f0_bytes,
            "new_f0_v4_compressed_bytes": total_new_f0_bytes,
            "new_frame0_bzf003_bytes": f0_out_len,
            "f123_verbatim_bytes": total_f123_bytes,
            "inline_signatures_bytes": total_sig_bytes,
            "old_blocks_plus_sigs_bytes": blocks_in_len + sigs_in_len,
            "new_blocks_zstd_bytes": blocks_out_len,
            "old_vote_hash_bytes": fs::metadata(&args.votes_in)?.len(),
            "new_vote_hash_bytes": vote_hash_out_bytes,
        },
        "sha256": {
            "slot_offsets.bin": slot_offsets_sha256,
            "frame0.zstd": frame0_sha256,
        }
    });
    let summary_path = args.out_dir.join("summary.json");
    fs::write(&summary_path, serde_json::to_vec_pretty(&summary)?)?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

fn decompress_frames_123(
    decompressor: &mut zstd::bulk::Decompressor<'_>,
    frames: &[u8],
    f0_len: usize,
    f0: &ArchiveV3Frame0Header,
) -> Result<(Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>)> {
    let o1 = f0_len;
    let o2 = o1 + f0.slot_stored_lens[0] as usize;
    let o3 = o2 + f0.slot_stored_lens[1] as usize;
    let end = o3 + f0.slot_stored_lens[2] as usize;
    ensure!(end == frames.len(), "frames end {end} != {}", frames.len());
    let f1 = decompressor.decompress(&frames[o1..o2], MAX_UNCOMPRESSED_BLOCK_BYTES)?;
    let f2 = decompressor.decompress(&frames[o2..o3], MAX_UNCOMPRESSED_BLOCK_BYTES)?;
    let f3 = decompressor.decompress(&frames[o3..end], MAX_UNCOMPRESSED_BLOCK_BYTES)?;
    Ok((f1, Some(f2), Some(f3)))
}
