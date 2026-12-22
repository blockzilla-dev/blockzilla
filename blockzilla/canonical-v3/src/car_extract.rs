//! Fast, streaming Old Faithful CARv1 extractor for `poh.wincode` and `shredding.wincode`.
//!
//! Seeks directly past Transaction (`kind = 0`), Subset (`3`), Epoch (`4`), Rewards (`5`),
//! and DataFrame (`6`) payloads (~99.5% of CAR bytes), decoding only `Entry` (`kind = 1`)
//! and `Block` (`kind = 2`) CBOR nodes, resolving every block's PoH entry list by exact
//! 36-byte CID, and optionally verifying 100% alignment (`block_count`, every `slot`, and
//! every `sum(entry.tx_count) == row.tx_count`) against an existing `archive-v2-blocks.index`.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use blockzilla_archive_v2::{
    ARCHIVE_V2_POH_FILE, ARCHIVE_V2_SHREDDING_FILE, WincodeArchiveV2PohRecord,
    WincodeArchiveV2ShreddingRecord, read_archive_hot_block_index_file_with_version,
};
use blockzilla_compact::{CompactPohEntry, CompactShredding};
use blockzilla_primitives::WincodeLeb128FramedWriter;
use minicbor::Decoder;
use minicbor::data::Type;
use serde::Serialize;

const CAR_CID_LEN: usize = 36;
const CAR_IO_BUF_BYTES: usize = 256 << 10;
const SIDECAR_OUT_BUF_BYTES: usize = 4 << 20;
const MAX_UVARINT_BYTES: usize = 10;

#[derive(Debug, Clone)]
pub struct ExtractCarPohShreddingOptions {
    pub car_path: PathBuf,
    pub output_dir: PathBuf,
    pub blocks_index_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExtractCarPohShreddingReport {
    pub car_path: String,
    pub output_dir: String,
    pub block_count: usize,
    pub total_entries: u64,
    pub total_txs: u64,
    pub total_shredding_spans: u64,
    pub skipped_nodes: u64,
    pub orphan_entries: usize,
    pub verified_against_index: bool,
    pub poh_bytes: u64,
    pub shredding_bytes: u64,
    pub elapsed_secs: f64,
}

struct ExtractedBlock {
    slot: u64,
    entries: Vec<CompactPohEntry>,
    shredding: Vec<CompactShredding>,
}

/// Read an unsigned LEB128 varint. Returns `Ok(None)` on clean EOF at byte 0.
#[inline]
fn read_uvarint64<R: Read>(reader: &mut R) -> Result<Option<u64>> {
    let mut val = 0u64;
    let mut shift = 0u32;
    let mut byte = [0u8; 1];
    for i in 0..MAX_UVARINT_BYTES {
        match reader.read(&mut byte) {
            Ok(0) => {
                if i == 0 {
                    return Ok(None);
                }
                bail!("unexpected EOF inside CAR uvarint at byte {i}");
            }
            Ok(1) => {
                let b = byte[0];
                if i == 9 && b > 1 {
                    bail!("CAR uvarint overflows u64");
                }
                val |= u64::from(b & 0x7f) << shift;
                if b & 0x80 == 0 {
                    return Ok(Some(val));
                }
                shift += 7;
            }
            Ok(_) => unreachable!(),
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        }
    }
    bail!("CAR uvarint exceeded {MAX_UVARINT_BYTES} bytes")
}

#[inline]
fn peek_cbor_node_kind(prefix: &[u8]) -> Result<u64> {
    let mut dec = Decoder::new(prefix);
    let _ = dec
        .array()
        .map_err(|e| anyhow::anyhow!("CBOR array header peek failed: {e}"))?;
    dec.u64()
        .map_err(|e| anyhow::anyhow!("CBOR node kind peek failed: {e}"))
}

#[inline]
fn decode_cbor_car_cid(dec: &mut Decoder<'_>) -> Result<[u8; CAR_CID_LEN]> {
    if dec
        .datatype()
        .map_err(|e| anyhow::anyhow!("CBOR CID datatype error: {e}"))?
        == Type::Tag
    {
        let _ = dec
            .tag()
            .map_err(|e| anyhow::anyhow!("CBOR CID tag error: {e}"))?;
    }
    let raw = dec
        .bytes()
        .map_err(|e| anyhow::anyhow!("CBOR CID bytes error: {e}"))?;
    let normalized = match raw {
        [0, rest @ ..] => rest,
        other => other,
    };
    ensure!(
        normalized.len() == CAR_CID_LEN,
        "expected 36-byte CAR CID reference, got {} bytes",
        normalized.len()
    );
    let mut cid = [0u8; CAR_CID_LEN];
    cid.copy_from_slice(normalized);
    Ok(cid)
}

#[inline]
fn decode_entry_node(payload: &[u8]) -> Result<CompactPohEntry> {
    let mut dec = Decoder::new(payload);
    let arr_len = dec
        .array()
        .map_err(|e| anyhow::anyhow!("entry CBOR array error: {e}"))?
        .context("indefinite CBOR array in entry node")?;
    ensure!(arr_len >= 4, "entry CBOR array too short ({arr_len})");
    let kind = dec
        .u64()
        .map_err(|e| anyhow::anyhow!("entry kind error: {e}"))?;
    ensure!(kind == 1, "expected entry kind 1, got {kind}");
    let num_hashes = dec
        .u64()
        .map_err(|e| anyhow::anyhow!("entry num_hashes error: {e}"))?;
    let hash_slice = dec
        .bytes()
        .map_err(|e| anyhow::anyhow!("entry hash error: {e}"))?;
    ensure!(
        hash_slice.len() == 32,
        "entry PoH hash length {} != 32",
        hash_slice.len()
    );
    let mut hash = [0u8; 32];
    hash.copy_from_slice(hash_slice);
    let tx_count_u64 = dec
        .array()
        .map_err(|e| anyhow::anyhow!("entry transactions array error: {e}"))?
        .context("indefinite transactions array in entry node")?;
    let tx_count = u32::try_from(tx_count_u64).context("entry tx_count exceeds u32")?;
    Ok(CompactPohEntry {
        num_hashes,
        hash,
        tx_count,
        // Exact per-entry signature counts are derived by `canonical-v3 upgrade`
        // directly from `archive-v2-blocks.zstd`.
        signature_count: 0,
    })
}

#[inline]
fn decode_block_node(
    payload: &[u8],
    pending_entries: &mut HashMap<[u8; CAR_CID_LEN], CompactPohEntry>,
) -> Result<ExtractedBlock> {
    let mut dec = Decoder::new(payload);
    let arr_len = dec
        .array()
        .map_err(|e| anyhow::anyhow!("block CBOR array error: {e}"))?
        .context("indefinite CBOR array in block node")?;
    ensure!(arr_len >= 5, "block CBOR array too short ({arr_len})");
    let kind = dec
        .u64()
        .map_err(|e| anyhow::anyhow!("block kind error: {e}"))?;
    ensure!(kind == 2, "expected block kind 2, got {kind}");
    let slot = dec
        .u64()
        .map_err(|e| anyhow::anyhow!("block slot error: {e}"))?;

    let shred_len = dec
        .array()
        .map_err(|e| anyhow::anyhow!("block shredding array error: {e}"))?
        .context("indefinite shredding array in block node")?;
    let shred_len = usize::try_from(shred_len).context("shredding len exceeds usize")?;
    let mut shredding = Vec::with_capacity(shred_len);
    for _ in 0..shred_len {
        let tup = dec
            .array()
            .map_err(|e| anyhow::anyhow!("shredding item array error: {e}"))?
            .context("indefinite shredding item array")?;
        ensure!(tup >= 2, "shredding tuple too short ({tup})");
        let entry_end_idx = dec
            .i64()
            .map_err(|e| anyhow::anyhow!("shredding entry_end_idx error: {e}"))?;
        let shred_end_idx = dec
            .i64()
            .map_err(|e| anyhow::anyhow!("shredding shred_end_idx error: {e}"))?;
        for _ in 2..tup {
            dec.skip()
                .map_err(|e| anyhow::anyhow!("shredding trailing field skip error: {e}"))?;
        }
        shredding.push(CompactShredding {
            entry_end_idx,
            shred_end_idx,
        });
    }

    let entry_len = dec
        .array()
        .map_err(|e| anyhow::anyhow!("block entries array error: {e}"))?
        .context("indefinite entries array in block node")?;
    let entry_len = usize::try_from(entry_len).context("entries len exceeds usize")?;
    let mut entries = Vec::with_capacity(entry_len);
    for idx in 0..entry_len {
        let entry_cid = decode_cbor_car_cid(&mut dec)
            .with_context(|| format!("decode entry CID #{idx} for slot {slot}"))?;
        let entry = pending_entries.remove(&entry_cid).with_context(|| {
            format!(
                "missing Entry node {} referenced by block slot {slot} at entry index {idx}",
                hex::encode(entry_cid)
            )
        })?;
        entries.push(entry);
    }

    Ok(ExtractedBlock {
        slot,
        entries,
        shredding,
    })
}

fn write_poh_and_shredding(out_dir: &Path, blocks: &[ExtractedBlock]) -> Result<(u64, u64)> {
    std::fs::create_dir_all(out_dir)?;
    let poh_tmp = out_dir.join(format!(".{ARCHIVE_V2_POH_FILE}.tmp.{}", std::process::id()));
    let shred_tmp = out_dir.join(format!(
        ".{ARCHIVE_V2_SHREDDING_FILE}.tmp.{}",
        std::process::id()
    ));

    {
        let poh_file = File::create(&poh_tmp)?;
        let mut poh_writer = WincodeLeb128FramedWriter::new(BufWriter::with_capacity(
            SIDECAR_OUT_BUF_BYTES,
            poh_file,
        ));
        let shred_file = File::create(&shred_tmp)?;
        let mut shred_writer = WincodeLeb128FramedWriter::new(BufWriter::with_capacity(
            SIDECAR_OUT_BUF_BYTES,
            shred_file,
        ));

        for (i, blk) in blocks.iter().enumerate() {
            let block_id = u32::try_from(i).context("block_id exceeds u32")?;
            let poh_rec = WincodeArchiveV2PohRecord {
                block_id,
                slot: blk.slot,
                entries: blk.entries.clone(),
            };
            poh_writer.write(&poh_rec)?;

            let shred_rec = WincodeArchiveV2ShreddingRecord {
                block_id,
                slot: blk.slot,
                shredding: blk.shredding.clone(),
            };
            shred_writer.write(&shred_rec)?;
        }

        let mut poh_inner = poh_writer.into_inner();
        poh_inner.flush()?;
        poh_inner.into_inner()?.sync_all()?;
        let mut shred_inner = shred_writer.into_inner();
        shred_inner.flush()?;
        shred_inner.into_inner()?.sync_all()?;
    }

    let poh_final = out_dir.join(ARCHIVE_V2_POH_FILE);
    let shred_final = out_dir.join(ARCHIVE_V2_SHREDDING_FILE);
    std::fs::rename(&poh_tmp, &poh_final)?;
    std::fs::rename(&shred_tmp, &shred_final)?;
    crate::upgrade::fsync_dir(out_dir)?;
    let poh_bytes = std::fs::metadata(&poh_final)?.len();
    let shredding_bytes = std::fs::metadata(&shred_final)?.len();
    Ok((poh_bytes, shredding_bytes))
}

enum CarStreamInput {
    File(BufReader<File>),
    Stdin(BufReader<io::Stdin>),
}

impl CarStreamInput {
    #[inline]
    fn read_uvarint64(&mut self) -> Result<Option<u64>> {
        match self {
            Self::File(r) => read_uvarint64(r),
            Self::Stdin(r) => read_uvarint64(r),
        }
    }

    #[inline]
    fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        match self {
            Self::File(r) => r.read_exact(buf),
            Self::Stdin(r) => r.read_exact(buf),
        }
    }

    #[inline]
    fn skip_exact(&mut self, mut n: u64, discard_buf: &mut [u8]) -> Result<()> {
        match self {
            Self::File(r) => {
                r.seek_relative(i64::try_from(n).context("CAR skip exceeds i64")?)
                    .context("seek past CAR bytes")?;
                Ok(())
            }
            Self::Stdin(r) => {
                while n > 0 {
                    let want = usize::try_from(n.min(discard_buf.len() as u64)).unwrap();
                    let got = r.read(&mut discard_buf[..want])?;
                    ensure!(got > 0, "unexpected EOF while skipping {n} CAR stdin bytes");
                    n -= got as u64;
                }
                Ok(())
            }
        }
    }
}

pub fn extract_car_poh_shredding(
    options: ExtractCarPohShreddingOptions,
) -> Result<ExtractCarPohShreddingReport> {
    let t0 = Instant::now();
    let mut reader = if options.car_path == Path::new("-") {
        CarStreamInput::Stdin(BufReader::with_capacity(CAR_IO_BUF_BYTES, io::stdin()))
    } else {
        let file = File::open(&options.car_path)
            .with_context(|| format!("open CAR {}", options.car_path.display()))?;
        CarStreamInput::File(BufReader::with_capacity(CAR_IO_BUF_BYTES, file))
    };
    let mut discard_buf = vec![0u8; 64 << 10];

    // Skip CARv1 header.
    let header_len = reader
        .read_uvarint64()?
        .context("CAR file is empty (missing header length)")?;
    reader
        .skip_exact(header_len, &mut discard_buf)
        .context("skip CAR header")?;

    let mut pending_entries: HashMap<[u8; CAR_CID_LEN], CompactPohEntry> =
        HashMap::with_capacity(4096);
    let mut blocks: Vec<ExtractedBlock> = Vec::with_capacity(432_000);
    let mut payload_buf: Vec<u8> = Vec::with_capacity(64 << 10);
    let mut cid = [0u8; CAR_CID_LEN];
    let mut prefix = [0u8; 16];
    let mut skipped_nodes = 0u64;
    let mut total_entries = 0u64;
    let mut total_txs = 0u64;
    let mut total_shredding_spans = 0u64;

    while let Some(entry_len_u64) = reader.read_uvarint64()? {
        let entry_len = usize::try_from(entry_len_u64).context("CAR entry length exceeds usize")?;
        ensure!(
            entry_len >= CAR_CID_LEN,
            "CAR section length {entry_len} < {CAR_CID_LEN}"
        );
        reader
            .read_exact(&mut cid)
            .context("read CAR section CID")?;
        let payload_len = entry_len - CAR_CID_LEN;
        let prefix_len = payload_len.min(prefix.len());
        reader
            .read_exact(&mut prefix[..prefix_len])
            .context("read CAR section CBOR prefix")?;
        let rem = payload_len - prefix_len;

        let kind = peek_cbor_node_kind(&prefix[..prefix_len])?;
        if kind != 1 && kind != 2 {
            if rem > 0 {
                reader
                    .skip_exact(rem as u64, &mut discard_buf)
                    .context("skip non-Entry/non-Block CAR payload")?;
            }
            skipped_nodes += 1;
            continue;
        }

        payload_buf.clear();
        payload_buf.resize(payload_len, 0);
        payload_buf[..prefix_len].copy_from_slice(&prefix[..prefix_len]);
        if rem > 0 {
            reader
                .read_exact(&mut payload_buf[prefix_len..])
                .context("read Entry/Block CAR payload")?;
        }

        if kind == 1 {
            let entry = decode_entry_node(&payload_buf)?;
            pending_entries.insert(cid, entry);
        } else {
            let blk = decode_block_node(&payload_buf, &mut pending_entries)?;
            total_entries += blk.entries.len() as u64;
            total_txs += blk
                .entries
                .iter()
                .map(|e| u64::from(e.tx_count))
                .sum::<u64>();
            total_shredding_spans += blk.shredding.len() as u64;
            blocks.push(blk);
            if blocks.len().is_multiple_of(50_000) {
                eprintln!(
                    "[extract-car-poh] {} blocks extracted ({} entries, {} skipped nodes) in {:.1}s",
                    blocks.len(),
                    total_entries,
                    skipped_nodes,
                    t0.elapsed().as_secs_f64()
                );
            }
        }
    }

    blocks.sort_by_key(|b| b.slot);
    for w in blocks.windows(2) {
        ensure!(
            w[0].slot < w[1].slot,
            "duplicate block slot {} in CAR {}",
            w[0].slot,
            options.car_path.display()
        );
    }

    let mut verified_against_index = false;
    if let Some(ref index_path) = options.blocks_index_path {
        let index_file = File::open(index_path)
            .with_context(|| format!("open blocks index {}", index_path.display()))?;
        let (_ver, index) = read_archive_hot_block_index_file_with_version(index_file, index_path)
            .with_context(|| format!("read blocks index {}", index_path.display()))?;
        ensure!(
            blocks.len() == index.rows.len(),
            "CAR block count {} != blocks.index row count {}",
            blocks.len(),
            index.rows.len()
        );
        for (i, (blk, row)) in blocks.iter().zip(index.rows.iter()).enumerate() {
            ensure!(
                blk.slot == row.slot,
                "CAR block[{i}] slot {} != index slot {}",
                blk.slot,
                row.slot
            );
            let blk_txs: u64 = blk.entries.iter().map(|e| u64::from(e.tx_count)).sum();
            ensure!(
                blk_txs == u64::from(row.tx_count),
                "CAR slot {} PoH tx_count sum {} != index tx_count {}",
                blk.slot,
                blk_txs,
                row.tx_count
            );
        }
        verified_against_index = true;
    }

    let (poh_bytes, shredding_bytes) = write_poh_and_shredding(&options.output_dir, &blocks)?;
    let elapsed_secs = t0.elapsed().as_secs_f64();
    eprintln!(
        "[extract-car-poh] DONE: {} blocks, {} entries, {} txs, {} shredding spans, verified_index={} in {:.2}s (poh={}B, shred={}B)",
        blocks.len(),
        total_entries,
        total_txs,
        total_shredding_spans,
        verified_against_index,
        elapsed_secs,
        poh_bytes,
        shredding_bytes
    );

    Ok(ExtractCarPohShreddingReport {
        car_path: options.car_path.display().to_string(),
        output_dir: options.output_dir.display().to_string(),
        block_count: blocks.len(),
        total_entries,
        total_txs,
        total_shredding_spans,
        skipped_nodes,
        orphan_entries: pending_entries.len(),
        verified_against_index,
        poh_bytes,
        shredding_bytes,
        elapsed_secs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use blockzilla_archive_v2::{
        ArchiveV2HotBlockIndexRow, PohRecordSchema, deserialize_archive_v2_poh_record_with_schema,
        write_archive_v2_hot_block_index,
    };
    use blockzilla_primitives::{WincodeLeb128FramedReader, wincode_leb128_config};
    use minicbor::Encoder;

    fn write_uvarint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn append_car_section(out: &mut Vec<u8>, cid: &[u8; 36], payload: &[u8]) {
        write_uvarint(out, (36 + payload.len()) as u64);
        out.extend_from_slice(cid);
        out.extend_from_slice(payload);
    }

    fn encode_cbor_cid(enc: &mut Encoder<&mut Vec<u8>>, cid: &[u8; 36]) {
        let mut with_prefix = Vec::with_capacity(37);
        with_prefix.push(0);
        with_prefix.extend_from_slice(cid);
        enc.tag(minicbor::data::Tag::new(42)).unwrap();
        enc.bytes(&with_prefix).unwrap();
    }

    #[test]
    fn extracts_poh_and_shredding_skipping_transactions_and_verifies_index() {
        let tmp = tempfile::tempdir().unwrap();
        let car_path = tmp.path().join("test.car");
        let out_dir = tmp.path().join("out");
        let idx_path = tmp.path().join("archive-v2-blocks.index");

        let mut car = Vec::new();
        // Minimal CAR header
        let hdr = b"car-hdr";
        write_uvarint(&mut car, hdr.len() as u64);
        car.extend_from_slice(hdr);

        // Interleaved Transaction node (kind = 0) with big dummy payload that must be skipped.
        let mut tx_payload = Vec::new();
        {
            let mut enc = Encoder::new(&mut tx_payload);
            enc.array(5).unwrap().u64(0).unwrap();
            enc.bytes(&vec![0xaa; 500_000]).unwrap();
            enc.bytes(&[0xbb; 8]).unwrap();
            enc.u64(100).unwrap();
            enc.u64(0).unwrap();
        }
        append_car_section(&mut car, &[0x10; 36], &tx_payload);

        // Two Entry nodes (kind = 1) for slot 100 (tx counts 2 and 1 -> total 3)
        let e1_cid = [0x21; 36];
        let e2_cid = [0x22; 36];
        let h1 = [0x31; 32];
        let h2 = [0x32; 32];
        for (cid, num_hashes, hash, tx_cnt) in
            [(&e1_cid, 12u64, &h1, 2usize), (&e2_cid, 64, &h2, 1)]
        {
            let mut p = Vec::new();
            let mut enc = Encoder::new(&mut p);
            enc.array(4)
                .unwrap()
                .u64(1)
                .unwrap()
                .u64(num_hashes)
                .unwrap()
                .bytes(hash)
                .unwrap();
            enc.array(tx_cnt as u64).unwrap();
            for _ in 0..tx_cnt {
                encode_cbor_cid(&mut enc, &[0x10; 36]);
            }
            append_car_section(&mut car, cid, &p);
        }

        // Block node (kind = 2) for slot 100 referencing [e1_cid, e2_cid]
        let mut blk_payload = Vec::new();
        {
            let mut enc = Encoder::new(&mut blk_payload);
            enc.array(5).unwrap().u64(2).unwrap().u64(100).unwrap();
            enc.array(2).unwrap();
            enc.array(2).unwrap().i64(1).unwrap().i64(3).unwrap();
            enc.array(2).unwrap().i64(2).unwrap().i64(7).unwrap();
            enc.array(2).unwrap();
            encode_cbor_cid(&mut enc, &e1_cid);
            encode_cbor_cid(&mut enc, &e2_cid);
            enc.array(1).unwrap().u64(99).unwrap(); // dummy meta
        }
        append_car_section(&mut car, &[0x30; 36], &blk_payload);

        // Trailing Subset node (kind = 3) skipped
        let mut sub_payload = Vec::new();
        {
            let mut enc = Encoder::new(&mut sub_payload);
            enc.array(4)
                .unwrap()
                .u64(3)
                .unwrap()
                .u64(100)
                .unwrap()
                .u64(100)
                .unwrap()
                .array(0)
                .unwrap();
        }
        append_car_section(&mut car, &[0x40; 36], &sub_payload);

        std::fs::write(&car_path, &car).unwrap();

        // Matching blocks.index
        write_archive_v2_hot_block_index(
            &idx_path,
            1,
            100,
            0,
            &[ArchiveV2HotBlockIndexRow {
                block_id: 0,
                slot: 100,
                compressed_offset: 0,
                compressed_len: 10,
                uncompressed_len: 20,
                tx_count: 3,
                first_tx_ordinal: 0,
                first_signature_ordinal: 0,
                signature_count: 3,
            }],
        )
        .unwrap();

        let rep = extract_car_poh_shredding(ExtractCarPohShreddingOptions {
            car_path: car_path.clone(),
            output_dir: out_dir.clone(),
            blocks_index_path: Some(idx_path.clone()),
        })
        .unwrap();
        assert_eq!(rep.block_count, 1);
        assert_eq!(rep.total_entries, 2);
        assert_eq!(rep.total_txs, 3);
        assert_eq!(rep.total_shredding_spans, 2);
        assert_eq!(rep.skipped_nodes, 2);
        assert_eq!(rep.orphan_entries, 0);
        assert!(rep.verified_against_index);

        // Read back poh.wincode & shredding.wincode via standard archive-v2 decoders
        let mut poh_r =
            WincodeLeb128FramedReader::new(File::open(out_dir.join(ARCHIVE_V2_POH_FILE)).unwrap());
        let (_n, frame) = poh_r.read_bytes().unwrap().unwrap();
        let mut schema = PohRecordSchema::default();
        let poh_rec = deserialize_archive_v2_poh_record_with_schema(&frame, &mut schema).unwrap();
        assert_eq!(poh_rec.block_id, 0);
        assert_eq!(poh_rec.slot, 100);
        assert_eq!(poh_rec.entries.len(), 2);
        assert_eq!(poh_rec.entries[0].num_hashes, 12);
        assert_eq!(poh_rec.entries[0].hash, h1);
        assert_eq!(poh_rec.entries[0].tx_count, 2);
        assert_eq!(poh_rec.entries[1].num_hashes, 64);
        assert_eq!(poh_rec.entries[1].hash, h2);
        assert_eq!(poh_rec.entries[1].tx_count, 1);

        let mut shred_r = WincodeLeb128FramedReader::new(
            File::open(out_dir.join(ARCHIVE_V2_SHREDDING_FILE)).unwrap(),
        );
        let (_sn, sframe) = shred_r.read_bytes().unwrap().unwrap();
        let shred_rec: WincodeArchiveV2ShreddingRecord =
            wincode::config::deserialize(&sframe, wincode_leb128_config()).unwrap();
        assert_eq!(shred_rec.block_id, 0);
        assert_eq!(shred_rec.slot, 100);
        assert_eq!(shred_rec.shredding.len(), 2);
        assert_eq!(shred_rec.shredding[0].entry_end_idx, 1);
        assert_eq!(shred_rec.shredding[1].shred_end_idx, 7);
    }
}
