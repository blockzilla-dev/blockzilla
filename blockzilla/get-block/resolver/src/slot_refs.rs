//! Compact `BZSR01` per-slot reference sidecar ("frame 0") for single-RTT block resolution.
//!
//! Stores ONLY the deduplicated, delta-varint + zstd-compressed `SlotReferences` per block
//! (`parent_slot`, `blockhash_id`, `previous_blockhash_id`, RLE `signature_counts`, sorted
//! `pubkeys`, `blockhashes`, `votes`) without transaction bodies, metadata, or signatures.
//!
//! Files per epoch directory:
//! - `slot-refs.index`: 24-byte header + `row_count * 16` byte fixed entries
//!   `[offset: u64, compressed_len: u32, uncompressed_len: u32]` (O(1) by `block_id`).
//! - `slot-refs.zstd`: concatenated independent zstd frames referenced by `slot-refs.index`.

use anyhow::{Context, Result, anyhow, ensure};
use blockzilla_get_block::slot_references::{
    MAX_FAMILY_IDS, MAX_TRANSACTIONS, SlotReferences, VoteReference,
};

pub const SLOT_REFS_INDEX: &str = "slot-refs.index";
pub const SLOT_REFS_DATA: &str = "slot-refs.zstd";

pub const SLOT_REFS_INDEX_MAGIC: &[u8; 8] = b"BZSR01\0\0";
pub const SLOT_REFS_INDEX_VERSION: u16 = 1;
pub const SLOT_REFS_INDEX_HEADER_LEN: usize = 24;
pub const SLOT_REFS_INDEX_ROW_LEN: usize = 16;
pub const MAX_SLOT_REFS_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotRefsIndexHeader {
    pub row_count: u32,
    pub data_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotRefsIndexRow {
    pub offset: u64,
    pub compressed_len: u32,
    pub uncompressed_len: u32,
}

pub fn encode_index_header(row_count: u32, data_bytes: u64) -> [u8; SLOT_REFS_INDEX_HEADER_LEN] {
    let mut out = [0u8; SLOT_REFS_INDEX_HEADER_LEN];
    out[0..8].copy_from_slice(SLOT_REFS_INDEX_MAGIC);
    out[8..10].copy_from_slice(&SLOT_REFS_INDEX_VERSION.to_le_bytes());
    out[10..12].copy_from_slice(&0u16.to_le_bytes());
    out[12..16].copy_from_slice(&row_count.to_le_bytes());
    out[16..24].copy_from_slice(&data_bytes.to_le_bytes());
    out
}

pub fn decode_index_header(raw: &[u8]) -> Result<SlotRefsIndexHeader> {
    ensure!(
        raw.len() >= SLOT_REFS_INDEX_HEADER_LEN,
        "slot-refs.index header is truncated"
    );
    ensure!(
        &raw[0..8] == SLOT_REFS_INDEX_MAGIC
            && u16::from_le_bytes(raw[8..10].try_into().unwrap()) == SLOT_REFS_INDEX_VERSION
            && raw[10..12] == [0, 0],
        "invalid slot-refs.index magic/version/flags"
    );
    Ok(SlotRefsIndexHeader {
        row_count: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
        data_bytes: u64::from_le_bytes(raw[16..24].try_into().unwrap()),
    })
}

pub fn encode_index_row(row: SlotRefsIndexRow) -> [u8; SLOT_REFS_INDEX_ROW_LEN] {
    let mut out = [0u8; SLOT_REFS_INDEX_ROW_LEN];
    out[0..8].copy_from_slice(&row.offset.to_le_bytes());
    out[8..12].copy_from_slice(&row.compressed_len.to_le_bytes());
    out[12..16].copy_from_slice(&row.uncompressed_len.to_le_bytes());
    out
}

#[inline]
pub fn decode_index_row(raw: &[u8]) -> SlotRefsIndexRow {
    SlotRefsIndexRow {
        offset: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
        compressed_len: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
        uncompressed_len: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
    }
}

#[inline]
pub fn index_row_offset(ordinal: usize) -> Result<u64> {
    (ordinal as u64)
        .checked_mul(SLOT_REFS_INDEX_ROW_LEN as u64)
        .and_then(|off| off.checked_add(SLOT_REFS_INDEX_HEADER_LEN as u64))
        .context("slot-refs.index offset overflows")
}

#[inline]
fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

#[inline]
fn get_varint(input: &[u8], cursor: &mut usize) -> Result<u64> {
    let mut shift = 0u32;
    let mut acc = 0u64;
    loop {
        let byte = *input
            .get(*cursor)
            .ok_or_else(|| anyhow!("truncated varint in slot-refs frame"))?;
        *cursor += 1;
        let low = u64::from(byte & 0x7f);
        if shift >= 64 || (shift == 63 && low > 1) {
            return Err(anyhow!("varint overflow in slot-refs frame"));
        }
        acc |= low << shift;
        if byte & 0x80 == 0 {
            return Ok(acc);
        }
        shift += 7;
    }
}

#[inline]
fn zigzag_encode_i32(v: i32) -> u64 {
    u64::from(((v << 1) ^ (v >> 31)) as u32)
}

#[inline]
fn zigzag_decode_i32(v: u64) -> Result<i32> {
    let raw = u32::try_from(v).context("zigzag i32 exceeds u32")?;
    Ok(((raw >> 1) as i32) ^ (-((raw & 1) as i32)))
}

/// Encode `SlotReferences` into a compact delta-varint payload (before zstd compression).
pub fn encode_frame(refs: &SlotReferences, out: &mut Vec<u8>) -> Result<()> {
    out.clear();
    put_varint(out, refs.parent_slot);
    put_varint(out, u64::from(refs.blockhash_id));
    put_varint(out, u64::from(refs.previous_blockhash_id));

    // RLE-encode `signature_counts` (typically 95%+ ones).
    put_varint(out, refs.signature_counts.len() as u64);
    let mut i = 0usize;
    while i < refs.signature_counts.len() {
        let val = refs.signature_counts[i];
        let mut run = 1usize;
        while i + run < refs.signature_counts.len() && refs.signature_counts[i + run] == val {
            run += 1;
        }
        put_varint(out, run as u64);
        out.push(val);
        i += run;
    }

    // Strictly ascending non-zero `u32` pubkey IDs -> delta-varint.
    put_varint(out, refs.pubkeys.len() as u64);
    let mut prev_pk = 0u32;
    for &id in &refs.pubkeys {
        ensure!(
            id > prev_pk,
            "slot-refs pubkey IDs must be strictly ascending"
        );
        put_varint(out, u64::from(id - prev_pk));
        prev_pk = id;
    }

    // Strictly ascending `i32` blockhash IDs -> first zigzag, rest unsigned delta.
    put_varint(out, refs.blockhashes.len() as u64);
    if let Some((&first, rest)) = refs.blockhashes.split_first() {
        put_varint(out, zigzag_encode_i32(first));
        let mut prev_bh = i64::from(first);
        for &id in rest {
            let cur = i64::from(id);
            ensure!(
                cur > prev_bh,
                "slot-refs blockhash IDs must be strictly ascending"
            );
            put_varint(out, (cur - prev_bh) as u64);
            prev_bh = cur;
        }
    }

    // Strictly ascending vote `block_id`s -> first raw varint, rest positive delta + 1-byte flags.
    put_varint(out, refs.votes.len() as u64);
    let mut prev_vote: Option<u32> = None;
    for vote in &refs.votes {
        let flags = u8::from(vote.bank_hash) | (u8::from(vote.block_id_hash) << 1);
        ensure!(flags != 0, "slot-refs vote reference has empty flags");
        match prev_vote {
            None => put_varint(out, u64::from(vote.block_id)),
            Some(prev) => {
                ensure!(
                    vote.block_id > prev,
                    "slot-refs vote block_ids must be strictly ascending"
                );
                put_varint(out, u64::from(vote.block_id - prev));
            }
        }
        out.push(flags);
        prev_vote = Some(vote.block_id);
    }
    Ok(())
}

/// Decode a compact `BZSR01` uncompressed frame back into `SlotReferences` for `slot`.
pub fn decode_frame(slot: u64, input: &[u8]) -> Result<SlotReferences> {
    let mut cursor = 0usize;
    let parent_slot = get_varint(input, &mut cursor)?;
    let blockhash_id = u32::try_from(get_varint(input, &mut cursor)?)
        .context("slot-refs blockhash_id overflows u32")?;
    let previous_blockhash_id = u32::try_from(get_varint(input, &mut cursor)?)
        .context("slot-refs previous_blockhash_id overflows u32")?;

    let tx_count =
        usize::try_from(get_varint(input, &mut cursor)?).context("slot-refs tx_count overflows")?;
    ensure!(
        tx_count <= MAX_TRANSACTIONS,
        "slot-refs tx_count exceeds bound"
    );
    let mut signature_counts = Vec::with_capacity(tx_count);
    while signature_counts.len() < tx_count {
        let run = usize::try_from(get_varint(input, &mut cursor)?)
            .context("slot-refs RLE run overflows")?;
        ensure!(
            run > 0
                && signature_counts
                    .len()
                    .checked_add(run)
                    .is_some_and(|n| n <= tx_count),
            "slot-refs RLE run exceeds tx_count"
        );
        let val = *input
            .get(cursor)
            .ok_or_else(|| anyhow!("truncated RLE value in slot-refs frame"))?;
        cursor += 1;
        signature_counts.resize(signature_counts.len() + run, val);
    }

    let pk_len = usize::try_from(get_varint(input, &mut cursor)?)
        .context("slot-refs pubkeys len overflows")?;
    ensure!(
        pk_len <= MAX_FAMILY_IDS,
        "slot-refs pubkeys len exceeds bound"
    );
    let mut pubkeys = Vec::with_capacity(pk_len);
    let mut prev_pk = 0u32;
    for _ in 0..pk_len {
        let delta = u32::try_from(get_varint(input, &mut cursor)?)
            .context("slot-refs pubkey delta overflows u32")?;
        ensure!(delta > 0, "slot-refs pubkey delta must be positive");
        prev_pk = prev_pk
            .checked_add(delta)
            .context("slot-refs pubkey ID overflows u32")?;
        pubkeys.push(prev_pk);
    }

    let bh_len = usize::try_from(get_varint(input, &mut cursor)?)
        .context("slot-refs blockhashes len overflows")?;
    ensure!(
        bh_len <= MAX_FAMILY_IDS,
        "slot-refs blockhashes len exceeds bound"
    );
    let mut blockhashes = Vec::with_capacity(bh_len);
    if bh_len > 0 {
        let first = zigzag_decode_i32(get_varint(input, &mut cursor)?)?;
        blockhashes.push(first);
        let mut prev_bh = i64::from(first);
        for _ in 1..bh_len {
            let delta = get_varint(input, &mut cursor)?;
            ensure!(delta > 0, "slot-refs blockhash delta must be positive");
            let cur = prev_bh
                .checked_add(i64::try_from(delta).context("blockhash delta overflows i64")?)
                .context("slot-refs blockhash ID overflows i64")?;
            let id = i32::try_from(cur).context("slot-refs blockhash ID overflows i32")?;
            blockhashes.push(id);
            prev_bh = cur;
        }
    }

    let vote_len = usize::try_from(get_varint(input, &mut cursor)?)
        .context("slot-refs votes len overflows")?;
    ensure!(
        vote_len <= MAX_FAMILY_IDS,
        "slot-refs votes len exceeds bound"
    );
    let mut votes = Vec::with_capacity(vote_len);
    let mut prev_vote: Option<u32> = None;
    for _ in 0..vote_len {
        let raw_id = u32::try_from(get_varint(input, &mut cursor)?)
            .context("slot-refs vote block_id overflows u32")?;
        let block_id = match prev_vote {
            None => raw_id,
            Some(prev) => {
                ensure!(raw_id > 0, "slot-refs vote delta must be positive");
                prev.checked_add(raw_id)
                    .context("slot-refs vote block_id overflows u32")?
            }
        };
        let flags = *input
            .get(cursor)
            .ok_or_else(|| anyhow!("truncated vote flags in slot-refs frame"))?;
        cursor += 1;
        ensure!(
            flags != 0 && (flags & !3) == 0,
            "invalid slot-refs vote flags"
        );
        votes.push(VoteReference {
            block_id,
            bank_hash: (flags & 1) != 0,
            block_id_hash: (flags & 2) != 0,
        });
        prev_vote = Some(block_id);
    }

    ensure!(
        cursor == input.len(),
        "trailing bytes in slot-refs frame ({} unread)",
        input.len() - cursor
    );

    Ok(SlotReferences {
        slot,
        parent_slot,
        blockhash_id,
        previous_blockhash_id,
        signature_counts,
        pubkeys,
        blockhashes,
        votes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_refs_roundtrip_and_compactness() {
        let refs = SlotReferences {
            slot: 475_416_098,
            parent_slot: 475_416_097,
            blockhash_id: 216_098,
            previous_blockhash_id: 216_097,
            signature_counts: vec![1, 1, 1, 2, 1, 1, 3, 1],
            pubkeys: vec![1, 2, 10, 42, 1000, 23_804_800],
            blockhashes: vec![-5, -1, 0, 216_097, 216_098],
            votes: vec![
                VoteReference {
                    block_id: 0,
                    bank_hash: true,
                    block_id_hash: false,
                },
                VoteReference {
                    block_id: 500,
                    bank_hash: true,
                    block_id_hash: true,
                },
            ],
        };
        let mut buf = Vec::new();
        encode_frame(&refs, &mut buf).unwrap();
        let decoded = decode_frame(refs.slot, &buf).unwrap();
        assert_eq!(decoded, refs);
        assert!(
            buf.len() < 64,
            "expected compact encoding, got {}B",
            buf.len()
        );
    }
}
