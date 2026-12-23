//! V3 flat resolve-info wire formats (`BZV3RSV1` for blocks, `BZV3TX01` for single transactions).
//!
//! Archive epochs store compressed V3 frames (`[F0..F3]`) against epoch-wide `registry.bin`,
//! `blockhash_registry.bin`, and `vote_hash_registry.bin` files. By contrast, `getBlock` Worker
//! `.bin` responses and real-time block/transaction streams need self-contained, registry-free
//! payloads without paying for redundant `(id, value)` mapping pairs.
//!
//! Because V3 Frame 0 already carries the strictly ascending ID tables (`block_pubkey_ids`,
//! optional v5 `reward_only_pubkey_ids`, `block_blockhash_ids`, `block_vote_refs`), and each
//! transaction's compact message/metadata can reference a dense 1-based tx-local key array
//! starting with `static_account_keys` (`1..=S`), both formats carry **pure flat `[u8; 32]`
//! arrays with zero `u32`/`i32` IDs on the wire**:
//!
//! - **`V3BlockResolveInfo` (`BZV3RSV1`)**: 92-byte fixed little-endian header + contiguous flat
//!   `pubkeys`, `blockhashes`, `vote_hashes`, `signatures`, and (only for legacy `BZV3 v2`
//!   without Frame 0 `signature_counts`) optional trailing `signature_counts`.
//! - **`V3TxBundle` (`BZV3TX01`) + `V3TxResolveInfo`**: 40-byte fixed little-endian header +
//!   raw `signatures`, compact `message_bytes`, compact `metadata_bytes`, and optional inline
//!   `V3TxResolveInfo` (flat `pubkeys` starting with `static_account_keys` in tx order, optional
//!   single `recent_blockhash`, and flat `vote_hashes` for vote transactions).

use std::collections::HashMap;

use blockzilla_primitives::CompactPubkey;

use crate::{
    ArchiveV2BlockAccessBlob, ArchiveV2BlockAccessBlockhash, ArchiveV2BlockAccessPubkey,
    ArchiveV2BlockAccessVoteHash, ArchiveV2VoteHashRef, ArchiveV2WireReferenceClass,
    ArchiveV2WireRewriteLimits, ArchiveV2WireRewriteVisitor, ArchiveV3Frame0Header,
    WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION, rewrite_archive_v2_current_metadata_wire,
    rewrite_archive_v2_hot_message_wire,
};

// ---------------------------------------------------------------------------
// 1. V3 Block Resolve Info (`BZV3RSV1`)
// ---------------------------------------------------------------------------

/// Magic prefix for flat V3 block resolve info (`BlockzillaGetBlockBlobEncoding::V3ResolveInfo`).
pub const V3_BLOCK_RESOLVE_INFO_MAGIC: [u8; 8] = *b"BZV3RSV1";
/// Fixed little-endian header size of a `BZV3RSV1` payload.
pub const V3_BLOCK_RESOLVE_INFO_HEADER_LEN: usize = 92;

/// When set, `pubkeys` aligns 1:1 with `f0.all_pubkey_ids_sorted()` (v5 tx + reward-only pubkeys).
/// When clear, `pubkeys` aligns 1:1 with `f0.block_pubkey_ids` (tx pubkeys only).
pub const V3_BLOCK_RESOLVE_FLAG_HAS_REWARD_PUBKEYS: u32 = 1 << 0;
/// When set, `tx_count: u32` + `signature_counts: [u8; tx_count]` is appended after `signatures`
/// (required only for legacy `BZV3 v2` Frame 0 headers that omit `signature_counts`).
pub const V3_BLOCK_RESOLVE_FLAG_HAS_SIGNATURE_COUNTS: u32 = 1 << 1;

const V3_BLOCK_RESOLVE_KNOWN_FLAGS: u32 =
    V3_BLOCK_RESOLVE_FLAG_HAS_REWARD_PUBKEYS | V3_BLOCK_RESOLVE_FLAG_HAS_SIGNATURE_COUNTS;

/// Maximum flat pubkey/blockhash/vote counts accepted in a single `BZV3RSV1` payload.
pub const MAX_V3_BLOCK_RESOLVE_ENTRIES: usize = 4 * 1024 * 1024;
/// Maximum raw signature bytes accepted in a single `BZV3RSV1` payload (32 MiB = 524,288 sigs).
pub const MAX_V3_BLOCK_RESOLVE_SIGNATURE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum `tx_count` accepted when `V3_BLOCK_RESOLVE_FLAG_HAS_SIGNATURE_COUNTS` is set.
pub const MAX_V3_BLOCK_RESOLVE_TXS: usize = 512 * 1024;

/// Owned flat resolve info for a single V3 block (shared by `getBlock` `.bin` and live streams).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V3BlockResolveInfo {
    pub flags: u32,
    pub blockhash: [u8; 32],
    pub previous_blockhash: [u8; 32],
    /// Flat `[u8; 32]` pubkeys aligned 1:1 with `f0.all_pubkey_ids_sorted()` (if
    /// `V3_BLOCK_RESOLVE_FLAG_HAS_REWARD_PUBKEYS`) or `f0.block_pubkey_ids` (otherwise).
    pub pubkeys: Vec<[u8; 32]>,
    /// Flat `[u8; 32]` blockhashes aligned 1:1 with `f0.block_blockhash_ids`.
    pub blockhashes: Vec<[u8; 32]>,
    /// Flat `[u8; 32]` vote hashes aligned 1:1 with the present `bank_hash` (bit 0) then
    /// `block_id_hash` (bit 1) bits across `f0.block_vote_refs`.
    pub vote_hashes: Vec<[u8; 32]>,
    /// Raw concatenated 64-byte transaction signatures (`total_sigs * 64`).
    pub signatures: Vec<u8>,
    /// Optional per-tx signature counts (present only when
    /// `V3_BLOCK_RESOLVE_FLAG_HAS_SIGNATURE_COUNTS` is set).
    pub signature_counts: Vec<u8>,
}

/// Zero-copy borrowed view over a validated `BZV3RSV1` byte buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BorrowedV3BlockResolveInfo<'a> {
    pub flags: u32,
    pub blockhash: [u8; 32],
    pub previous_blockhash: [u8; 32],
    pub pubkey_count: usize,
    pub pubkeys_raw: &'a [u8],
    pub blockhash_count: usize,
    pub blockhashes_raw: &'a [u8],
    pub vote_hash_count: usize,
    pub vote_hashes_raw: &'a [u8],
    pub signatures: &'a [u8],
    pub signature_counts: Option<&'a [u8]>,
}

#[inline]
pub fn is_v3_block_resolve_info(bytes: &[u8]) -> bool {
    bytes.len() >= V3_BLOCK_RESOLVE_INFO_HEADER_LEN && bytes[..8] == V3_BLOCK_RESOLVE_INFO_MAGIC
}

/// Exact number of flat `[u8; 32]` vote hashes implied by Frame 0's `block_vote_refs` presence masks.
#[inline]
pub fn count_frame0_vote_hashes(f0: &ArchiveV3Frame0Header) -> usize {
    f0.block_vote_refs
        .iter()
        .map(|v| usize::from((v.presence_mask & 1) != 0) + usize::from((v.presence_mask & 2) != 0))
        .sum()
}

/// Flatten `ArchiveV2BlockAccessBlockhash` entries into exact `f0.block_blockhash_ids` order.
pub fn flatten_blockhashes_for_frame0(
    f0: &ArchiveV3Frame0Header,
    blockhashes: &[ArchiveV2BlockAccessBlockhash],
) -> Result<Vec<[u8; 32]>, String> {
    let mut out = Vec::with_capacity(f0.block_blockhash_ids.len());
    for &id in &f0.block_blockhash_ids {
        let idx = blockhashes
            .binary_search_by_key(&id, |e| e.id)
            .map_err(|_| format!("BZV3RSV1 missing blockhash id {id} referenced by Frame 0"))?;
        out.push(blockhashes[idx].blockhash);
    }
    Ok(out)
}

/// Flatten `ArchiveV2BlockAccessVoteHash` entries into exact `f0.block_vote_refs` presence-mask order.
pub fn flatten_vote_hashes_for_frame0(
    f0: &ArchiveV3Frame0Header,
    vote_hashes: &[ArchiveV2BlockAccessVoteHash],
) -> Result<Vec<[u8; 32]>, String> {
    let mut out = Vec::with_capacity(count_frame0_vote_hashes(f0));
    for vr in &f0.block_vote_refs {
        let idx = vote_hashes
            .binary_search_by_key(&vr.block_id, |e| e.block_id)
            .map_err(|_| {
                format!(
                    "BZV3RSV1 missing vote_hash block_id {} referenced by Frame 0",
                    vr.block_id
                )
            })?;
        let entry = &vote_hashes[idx];
        if (vr.presence_mask & 1) != 0 {
            let bh = entry.bank_hash.ok_or_else(|| {
                format!(
                    "BZV3RSV1 missing bank_hash for vote block_id {}",
                    vr.block_id
                )
            })?;
            out.push(bh);
        }
        if (vr.presence_mask & 2) != 0 {
            let bid = entry.block_id_hash.ok_or_else(|| {
                format!(
                    "BZV3RSV1 missing block_id_hash for vote block_id {}",
                    vr.block_id
                )
            })?;
            out.push(bid);
        }
    }
    Ok(out)
}

/// Encode `V3BlockResolveInfo` directly from borrowed slices into `BZV3RSV1` wire bytes
/// (zero intermediate `ArchiveV2BlockAccessPubkey` allocation).
#[allow(clippy::too_many_arguments)]
pub fn encode_v3_block_resolve_info_from_slices(
    flags: u32,
    blockhash: [u8; 32],
    previous_blockhash: [u8; 32],
    pubkeys: &[[u8; 32]],
    blockhashes: &[[u8; 32]],
    vote_hashes: &[[u8; 32]],
    signatures: &[u8],
    signature_counts: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    if (flags & !V3_BLOCK_RESOLVE_KNOWN_FLAGS) != 0 {
        return Err(format!("BZV3RSV1 unknown flags {flags:#x}"));
    }
    if pubkeys.len() > MAX_V3_BLOCK_RESOLVE_ENTRIES
        || blockhashes.len() > MAX_V3_BLOCK_RESOLVE_ENTRIES
        || vote_hashes.len() > MAX_V3_BLOCK_RESOLVE_ENTRIES
    {
        return Err("BZV3RSV1 entry count exceeds bound".into());
    }
    if signatures.len() > MAX_V3_BLOCK_RESOLVE_SIGNATURE_BYTES || (signatures.len() % 64) != 0 {
        return Err("BZV3RSV1 signature byte length invalid or exceeds bound".into());
    }
    let has_sig_counts = (flags & V3_BLOCK_RESOLVE_FLAG_HAS_SIGNATURE_COUNTS) != 0;
    let sig_counts_slice = match (has_sig_counts, signature_counts) {
        (true, Some(sc)) => {
            if sc.len() > MAX_V3_BLOCK_RESOLVE_TXS {
                return Err("BZV3RSV1 signature_counts exceeds bound".into());
            }
            Some(sc)
        }
        (false, None) => None,
        (true, None) => {
            return Err(
                "BZV3RSV1 HAS_SIGNATURE_COUNTS flag set without signature_counts slice".into(),
            );
        }
        (false, Some(_)) => {
            return Err(
                "BZV3RSV1 signature_counts provided without HAS_SIGNATURE_COUNTS flag".into(),
            );
        }
    };

    let pk_bytes = pubkeys
        .len()
        .checked_mul(32)
        .ok_or("BZV3RSV1 pubkey bytes overflow")?;
    let bh_bytes = blockhashes
        .len()
        .checked_mul(32)
        .ok_or("BZV3RSV1 blockhash bytes overflow")?;
    let vh_bytes = vote_hashes
        .len()
        .checked_mul(32)
        .ok_or("BZV3RSV1 vote_hash bytes overflow")?;
    let sc_bytes = sig_counts_slice.map_or(0, |s| 4 + s.len());
    let total = V3_BLOCK_RESOLVE_INFO_HEADER_LEN
        .checked_add(pk_bytes)
        .and_then(|n| n.checked_add(bh_bytes))
        .and_then(|n| n.checked_add(vh_bytes))
        .and_then(|n| n.checked_add(signatures.len()))
        .and_then(|n| n.checked_add(sc_bytes))
        .ok_or("BZV3RSV1 total length overflow")?;

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&V3_BLOCK_RESOLVE_INFO_MAGIC);
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&blockhash);
    out.extend_from_slice(&previous_blockhash);
    out.extend_from_slice(&(pubkeys.len() as u32).to_le_bytes());
    out.extend_from_slice(&(blockhashes.len() as u32).to_le_bytes());
    out.extend_from_slice(&(vote_hashes.len() as u32).to_le_bytes());
    out.extend_from_slice(&(signatures.len() as u32).to_le_bytes());

    for k in pubkeys {
        out.extend_from_slice(k);
    }
    for h in blockhashes {
        out.extend_from_slice(h);
    }
    for v in vote_hashes {
        out.extend_from_slice(v);
    }
    out.extend_from_slice(signatures);
    if let Some(sc) = sig_counts_slice {
        out.extend_from_slice(&(sc.len() as u32).to_le_bytes());
        out.extend_from_slice(sc);
    }
    debug_assert_eq!(out.len(), total);
    Ok(out)
}

/// Encode an owned `V3BlockResolveInfo` into `BZV3RSV1` wire bytes.
pub fn encode_v3_block_resolve_info(info: &V3BlockResolveInfo) -> Result<Vec<u8>, String> {
    let sc = if (info.flags & V3_BLOCK_RESOLVE_FLAG_HAS_SIGNATURE_COUNTS) != 0 {
        Some(info.signature_counts.as_slice())
    } else {
        None
    };
    encode_v3_block_resolve_info_from_slices(
        info.flags,
        info.blockhash,
        info.previous_blockhash,
        &info.pubkeys,
        &info.blockhashes,
        &info.vote_hashes,
        &info.signatures,
        sc,
    )
}

/// Zero-copy decode & strict length validation of a `BZV3RSV1` wire payload.
pub fn decode_v3_block_resolve_info_borrowed(
    bytes: &[u8],
) -> Result<BorrowedV3BlockResolveInfo<'_>, String> {
    if bytes.len() < V3_BLOCK_RESOLVE_INFO_HEADER_LEN || bytes[..8] != V3_BLOCK_RESOLVE_INFO_MAGIC {
        return Err("invalid BZV3RSV1 resolve info header".into());
    }
    let flags = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if (flags & !V3_BLOCK_RESOLVE_KNOWN_FLAGS) != 0 {
        return Err(format!("BZV3RSV1 unknown flags {flags:#x}"));
    }
    let mut blockhash = [0u8; 32];
    blockhash.copy_from_slice(&bytes[12..44]);
    let mut previous_blockhash = [0u8; 32];
    previous_blockhash.copy_from_slice(&bytes[44..76]);
    let pubkey_count = u32::from_le_bytes(bytes[76..80].try_into().unwrap()) as usize;
    let blockhash_count = u32::from_le_bytes(bytes[80..84].try_into().unwrap()) as usize;
    let vote_hash_count = u32::from_le_bytes(bytes[84..88].try_into().unwrap()) as usize;
    let sig_bytes_len = u32::from_le_bytes(bytes[88..92].try_into().unwrap()) as usize;

    if pubkey_count > MAX_V3_BLOCK_RESOLVE_ENTRIES
        || blockhash_count > MAX_V3_BLOCK_RESOLVE_ENTRIES
        || vote_hash_count > MAX_V3_BLOCK_RESOLVE_ENTRIES
    {
        return Err("BZV3RSV1 entry count exceeds bound".into());
    }
    if sig_bytes_len > MAX_V3_BLOCK_RESOLVE_SIGNATURE_BYTES || (sig_bytes_len % 64) != 0 {
        return Err("BZV3RSV1 signature byte length invalid or exceeds bound".into());
    }

    let pk_bytes = pubkey_count
        .checked_mul(32)
        .ok_or("BZV3RSV1 pubkey length overflow")?;
    let bh_bytes = blockhash_count
        .checked_mul(32)
        .ok_or("BZV3RSV1 blockhash length overflow")?;
    let vh_bytes = vote_hash_count
        .checked_mul(32)
        .ok_or("BZV3RSV1 vote_hash length overflow")?;

    let pk_start = V3_BLOCK_RESOLVE_INFO_HEADER_LEN;
    let pk_end = pk_start
        .checked_add(pk_bytes)
        .ok_or("BZV3RSV1 offset overflow")?;
    let bh_end = pk_end
        .checked_add(bh_bytes)
        .ok_or("BZV3RSV1 offset overflow")?;
    let vh_end = bh_end
        .checked_add(vh_bytes)
        .ok_or("BZV3RSV1 offset overflow")?;
    let sig_end = vh_end
        .checked_add(sig_bytes_len)
        .ok_or("BZV3RSV1 offset overflow")?;

    if sig_end > bytes.len() {
        return Err(format!(
            "BZV3RSV1 payload truncated ({} < {sig_end})",
            bytes.len()
        ));
    }

    let signature_counts = if (flags & V3_BLOCK_RESOLVE_FLAG_HAS_SIGNATURE_COUNTS) != 0 {
        let sc_hdr_end = sig_end.checked_add(4).ok_or("BZV3RSV1 offset overflow")?;
        if sc_hdr_end > bytes.len() {
            return Err("BZV3RSV1 truncated signature_counts length".into());
        }
        let tx_count = u32::from_le_bytes(bytes[sig_end..sc_hdr_end].try_into().unwrap()) as usize;
        if tx_count > MAX_V3_BLOCK_RESOLVE_TXS {
            return Err("BZV3RSV1 tx_count exceeds bound".into());
        }
        let sc_end = sc_hdr_end
            .checked_add(tx_count)
            .ok_or("BZV3RSV1 offset overflow")?;
        if sc_end != bytes.len() {
            return Err(format!(
                "BZV3RSV1 length {} differs from expected {sc_end}",
                bytes.len()
            ));
        }
        Some(&bytes[sc_hdr_end..sc_end])
    } else {
        if sig_end != bytes.len() {
            return Err(format!(
                "BZV3RSV1 has {} trailing bytes",
                bytes.len() - sig_end
            ));
        }
        None
    };

    Ok(BorrowedV3BlockResolveInfo {
        flags,
        blockhash,
        previous_blockhash,
        pubkey_count,
        pubkeys_raw: &bytes[pk_start..pk_end],
        blockhash_count,
        blockhashes_raw: &bytes[pk_end..bh_end],
        vote_hash_count,
        vote_hashes_raw: &bytes[bh_end..vh_end],
        signatures: &bytes[vh_end..sig_end],
        signature_counts,
    })
}

/// Decode an owned `V3BlockResolveInfo` from `BZV3RSV1` wire bytes.
pub fn decode_v3_block_resolve_info(bytes: &[u8]) -> Result<V3BlockResolveInfo, String> {
    let b = decode_v3_block_resolve_info_borrowed(bytes)?;
    let mut pubkeys = Vec::with_capacity(b.pubkey_count);
    for chunk in b.pubkeys_raw.chunks_exact(32) {
        pubkeys.push(chunk.try_into().unwrap());
    }
    let mut blockhashes = Vec::with_capacity(b.blockhash_count);
    for chunk in b.blockhashes_raw.chunks_exact(32) {
        blockhashes.push(chunk.try_into().unwrap());
    }
    let mut vote_hashes = Vec::with_capacity(b.vote_hash_count);
    for chunk in b.vote_hashes_raw.chunks_exact(32) {
        vote_hashes.push(chunk.try_into().unwrap());
    }
    Ok(V3BlockResolveInfo {
        flags: b.flags,
        blockhash: b.blockhash,
        previous_blockhash: b.previous_blockhash,
        pubkeys,
        blockhashes,
        vote_hashes,
        signatures: b.signatures.to_vec(),
        signature_counts: b.signature_counts.map_or_else(Vec::new, |s| s.to_vec()),
    })
}

impl<'a> BorrowedV3BlockResolveInfo<'a> {
    #[inline]
    pub fn has_reward_pubkeys(&self) -> bool {
        (self.flags & V3_BLOCK_RESOLVE_FLAG_HAS_REWARD_PUBKEYS) != 0
    }

    #[inline]
    pub fn pubkey(&self, idx: usize) -> Option<[u8; 32]> {
        let start = idx.checked_mul(32)?;
        let slice = self.pubkeys_raw.get(start..start + 32)?;
        Some(slice.try_into().unwrap())
    }

    #[inline]
    pub fn blockhash_at(&self, idx: usize) -> Option<[u8; 32]> {
        let start = idx.checked_mul(32)?;
        let slice = self.blockhashes_raw.get(start..start + 32)?;
        Some(slice.try_into().unwrap())
    }

    #[inline]
    pub fn vote_hash_at(&self, idx: usize) -> Option<[u8; 32]> {
        let start = idx.checked_mul(32)?;
        let slice = self.vote_hashes_raw.get(start..start + 32)?;
        Some(slice.try_into().unwrap())
    }

    /// Extract flat `[u8; 32]` transaction pubkeys aligned 1:1 with `f0.block_pubkey_ids`
    /// for O(1) `V3KeySource::Frame0Resolved` lookup (zero binary search!).
    pub fn resolve_tx_pubkeys(&self, f0: &ArchiveV3Frame0Header) -> Result<Vec<[u8; 32]>, String> {
        if !self.has_reward_pubkeys() || f0.reward_only_pubkey_ids.is_empty() {
            if self.pubkey_count != f0.block_pubkey_ids.len() {
                return Err(format!(
                    "BZV3RSV1 pubkey count {} differs from Frame 0 tx pubkey count {}",
                    self.pubkey_count,
                    f0.block_pubkey_ids.len()
                ));
            }
            let mut out = Vec::with_capacity(self.pubkey_count);
            for chunk in self.pubkeys_raw.chunks_exact(32) {
                out.push(chunk.try_into().unwrap());
            }
            return Ok(out);
        }

        let expected_total = f0.block_pubkey_ids.len() + f0.reward_only_pubkey_ids.len();
        if self.pubkey_count != expected_total {
            return Err(format!(
                "BZV3RSV1 pubkey count {} differs from Frame 0 total pubkey count {expected_total}",
                self.pubkey_count
            ));
        }
        // Linear two-pointer extraction over disjoint sorted `block_pubkey_ids` and
        // `reward_only_pubkey_ids` (O(N), zero binary search).
        let a = &f0.block_pubkey_ids;
        let b = &f0.reward_only_pubkey_ids;
        let mut out = Vec::with_capacity(a.len());
        let (mut i, mut j, mut pos) = (0usize, 0usize, 0usize);
        while i < a.len() && j < b.len() {
            if a[i] < b[j] {
                out.push(self.pubkey(pos).unwrap());
                i += 1;
                pos += 1;
            } else if b[j] < a[i] {
                j += 1;
                pos += 1;
            } else {
                out.push(self.pubkey(pos).unwrap());
                i += 1;
                j += 1;
                pos += 1;
            }
        }
        while i < a.len() {
            out.push(self.pubkey(pos).unwrap());
            i += 1;
            pos += 1;
        }
        Ok(out)
    }

    /// Materialize a sorted `ArchiveV2BlockAccessBlob` by zipping Frame 0's already-sorted ID
    /// tables with the flat `[u8; 32]` arrays (single linear pass, zero sorting).
    pub fn to_block_access_blob(
        &self,
        f0: &ArchiveV3Frame0Header,
    ) -> Result<ArchiveV2BlockAccessBlob, String> {
        let expected_ids = if self.has_reward_pubkeys() {
            f0.all_pubkey_ids_sorted()
        } else {
            std::borrow::Cow::Borrowed(f0.block_pubkey_ids.as_slice())
        };
        if self.pubkey_count != expected_ids.len() {
            return Err(format!(
                "BZV3RSV1 pubkey count {} differs from Frame 0 expected {}",
                self.pubkey_count,
                expected_ids.len()
            ));
        }
        if self.blockhash_count != f0.block_blockhash_ids.len() {
            return Err(format!(
                "BZV3RSV1 blockhash count {} differs from Frame 0 {}",
                self.blockhash_count,
                f0.block_blockhash_ids.len()
            ));
        }
        let expected_vh = count_frame0_vote_hashes(f0);
        if self.vote_hash_count != expected_vh {
            return Err(format!(
                "BZV3RSV1 vote_hash count {} differs from Frame 0 {expected_vh}",
                self.vote_hash_count
            ));
        }

        let signature_counts = if let Some(sc) = self.signature_counts {
            if sc.len() != f0.tx_count as usize {
                return Err(format!(
                    "BZV3RSV1 signature_counts len {} differs from Frame 0 tx_count {}",
                    sc.len(),
                    f0.tx_count
                ));
            }
            sc.to_vec()
        } else if f0.has_signature_counts() {
            f0.signature_counts.clone()
        } else {
            return Err("BZV3RSV1 missing signature_counts for legacy v2 Frame 0".into());
        };

        let mut pubkeys = Vec::with_capacity(self.pubkey_count);
        for (&id, chunk) in expected_ids.iter().zip(self.pubkeys_raw.chunks_exact(32)) {
            pubkeys.push(ArchiveV2BlockAccessPubkey {
                id,
                pubkey: chunk.try_into().unwrap(),
            });
        }

        let mut blockhashes = Vec::with_capacity(self.blockhash_count);
        for (&id, chunk) in f0
            .block_blockhash_ids
            .iter()
            .zip(self.blockhashes_raw.chunks_exact(32))
        {
            blockhashes.push(ArchiveV2BlockAccessBlockhash {
                id,
                blockhash: chunk.try_into().unwrap(),
            });
        }

        let mut vote_hashes = Vec::with_capacity(f0.block_vote_refs.len());
        let mut vh_cursor = 0usize;
        for vr in &f0.block_vote_refs {
            let bank_hash = if (vr.presence_mask & 1) != 0 {
                let h = self
                    .vote_hash_at(vh_cursor)
                    .ok_or("BZV3RSV1 vote hash underflow")?;
                vh_cursor += 1;
                Some(h)
            } else {
                None
            };
            let block_id_hash = if (vr.presence_mask & 2) != 0 {
                let h = self
                    .vote_hash_at(vh_cursor)
                    .ok_or("BZV3RSV1 vote hash underflow")?;
                vh_cursor += 1;
                Some(h)
            } else {
                None
            };
            vote_hashes.push(ArchiveV2BlockAccessVoteHash {
                block_id: vr.block_id,
                bank_hash,
                block_id_hash,
            });
        }

        Ok(ArchiveV2BlockAccessBlob {
            version: WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
            flags: 0,
            blockhash: self.blockhash,
            previous_blockhash: self.previous_blockhash,
            signature_counts,
            signatures: self.signatures.to_vec(),
            pubkeys,
            blockhashes,
            vote_hashes,
        })
    }
}

// ---------------------------------------------------------------------------
// 2. V3 Single-Tx Bundle + Flat Resolve Info (`BZV3TX01`)
// ---------------------------------------------------------------------------

/// Magic prefix for V3 unresolved single-transaction bundles (`GET /v1/block/:slot/:txIndex.bin`
/// and live transaction streams).
pub const V3_TX_BUNDLE_MAGIC: [u8; 8] = *b"BZV3TX01";
/// Fixed 40-byte (8-byte-aligned) little-endian header of a `BZV3TX01` bundle.
pub const V3_TX_BUNDLE_HEADER_LEN: usize = 40;

pub const V3_TX_FLAG_MESSAGE_V0: u8 = 1 << 0;
pub const V3_TX_FLAG_MESSAGE_V1: u8 = 1 << 1;
pub const V3_TX_FLAG_HAS_METADATA: u8 = 1 << 2;
pub const V3_TX_FLAG_HAS_ERROR: u8 = 1 << 3;
pub const V3_TX_FLAG_HAS_RESOLVE_INFO: u8 = 1 << 4;
pub const V3_TX_FLAG_HAS_BLOCK_TIME: u8 = 1 << 5;
pub const V3_TX_FLAG_HAS_RECENT_BLOCKHASH: u8 = 1 << 6;
const V3_TX_KNOWN_FLAGS: u8 = 0x7f;

pub const MAX_V3_TX_MESSAGE_BYTES: usize = 256 * 1024;
pub const MAX_V3_TX_METADATA_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_V3_TX_PUBKEYS: usize = 65_536;
pub const MAX_V3_TX_VOTE_HASHES: usize = 1024;

/// Single vote hash entry in `V3TxResolveInfo`, indexed directly by 1-based tx-local vote id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct V3TxVoteHash {
    pub bank_hash: Option<[u8; 32]>,
    pub block_id_hash: Option<[u8; 32]>,
}

/// Flat, ID-free resolve info for a single V3 transaction.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct V3TxResolveInfo {
    /// Flat `[u8; 32]` pubkeys indexed in O(1) by 1-based tx-local ID (`pubkeys[id - 1]`):
    /// - `[0..static_account_count]` = `static_account_keys` in exact tx order
    /// - `[static_account_count..]` = any extra unique keys from V0 ALTs, loaded addresses,
    ///   token balances, logs, return data, or tx rewards (first-seen order, zero duplicates).
    pub pubkeys: Vec<[u8; 32]>,
    /// Resolved `recent_blockhash` (referenced as `OwnedCompactRecentBlockhash::Id(1)` inside
    /// `message_bytes`), or `None` when the message embeds a raw/nonce blockhash inline.
    pub recent_blockhash: Option<[u8; 32]>,
    /// Empty for all non-vote transactions; indexed 1-based (`vote_hashes[block_id - 1]`) for
    /// `ArchiveV2VoteHashRef::Block(id)` inside vote instructions.
    pub vote_hashes: Vec<V3TxVoteHash>,
}

/// Owned V3 unresolved single-transaction bundle (`BZV3TX01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V3TxBundle {
    pub flags: u8,
    pub signature_count: u8,
    /// Number of leading entries in `resolve_info.pubkeys` that are `static_account_keys` in
    /// exact transaction order (enables instant static-account inspection without parsing).
    pub static_account_count: u16,
    pub slot: u64,
    pub block_time: Option<i64>,
    pub tx_index: u32,
    /// Raw concatenated 64-byte Ed25519 signatures (`signature_count * 64`).
    pub signatures: Vec<u8>,
    /// Raw compact `ArchiveV2HotMessagePayload` bytes. Uses dense 1-based tx-local IDs when
    /// `resolve_info.is_some()`, or global epoch registry IDs when `resolve_info.is_none()`.
    pub message_bytes: Vec<u8>,
    /// Raw compact `CompactMetaV1` bytes (empty when `flags & V3_TX_FLAG_HAS_METADATA == 0`).
    /// Uses the same ID space as `message_bytes`.
    pub metadata_bytes: Vec<u8>,
    /// Flat resolve info (`None` when caller passed `?resolve=skip` / `?access=skip`).
    pub resolve_info: Option<V3TxResolveInfo>,
}

/// Zero-copy borrowed view over a validated `BZV3TX01` wire buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BorrowedV3TxBundle<'a> {
    pub flags: u8,
    pub signature_count: u8,
    pub static_account_count: u16,
    pub slot: u64,
    pub block_time: Option<i64>,
    pub tx_index: u32,
    pub signatures: &'a [u8],
    pub message_bytes: &'a [u8],
    pub metadata_bytes: &'a [u8],
    pub resolve_info: Option<BorrowedV3TxResolveInfo<'a>>,
}

/// Zero-copy borrowed view over inline `V3TxResolveInfo` inside a `BZV3TX01` buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BorrowedV3TxResolveInfo<'a> {
    pub pubkey_count: usize,
    pub pubkeys_raw: &'a [u8],
    pub recent_blockhash: Option<[u8; 32]>,
    pub vote_hashes: Vec<V3TxVoteHash>,
}

impl<'a> BorrowedV3TxResolveInfo<'a> {
    #[inline]
    pub fn pubkey(&self, local_id_1based: u32) -> Option<[u8; 32]> {
        let idx = local_id_1based.checked_sub(1)? as usize;
        let start = idx.checked_mul(32)?;
        let slice = self.pubkeys_raw.get(start..start + 32)?;
        Some(slice.try_into().unwrap())
    }
}

#[inline]
pub fn is_v3_tx_bundle(bytes: &[u8]) -> bool {
    bytes.len() >= V3_TX_BUNDLE_HEADER_LEN && bytes[..8] == V3_TX_BUNDLE_MAGIC
}

/// Encode a `V3TxBundle` directly from borrowed slices into `BZV3TX01` wire bytes.
#[allow(clippy::too_many_arguments)]
pub fn encode_v3_tx_bundle_from_slices(
    mut flags: u8,
    signature_count: u8,
    static_account_count: u16,
    slot: u64,
    block_time: Option<i64>,
    tx_index: u32,
    signatures: &[u8],
    message_bytes: &[u8],
    metadata_bytes: &[u8],
    resolve_info: Option<(&[[u8; 32]], Option<[u8; 32]>, &[V3TxVoteHash])>,
) -> Result<Vec<u8>, String> {
    if (flags & !V3_TX_KNOWN_FLAGS) != 0 {
        return Err(format!("BZV3TX01 unknown flags {flags:#x}"));
    }
    if signatures.len() != usize::from(signature_count) * 64 {
        return Err(format!(
            "BZV3TX01 signatures len {} != signature_count ({signature_count}) * 64",
            signatures.len()
        ));
    }
    if message_bytes.is_empty() || message_bytes.len() > MAX_V3_TX_MESSAGE_BYTES {
        return Err("BZV3TX01 message_bytes empty or exceeds bound".into());
    }
    if metadata_bytes.len() > MAX_V3_TX_METADATA_BYTES {
        return Err("BZV3TX01 metadata_bytes exceeds bound".into());
    }
    if !metadata_bytes.is_empty() {
        flags |= V3_TX_FLAG_HAS_METADATA;
    } else {
        flags &= !V3_TX_FLAG_HAS_METADATA;
    }
    if block_time.is_some() {
        flags |= V3_TX_FLAG_HAS_BLOCK_TIME;
    } else {
        flags &= !V3_TX_FLAG_HAS_BLOCK_TIME;
    }

    let mut resolve_len = 0usize;
    if let Some((pubkeys, recent_bh, vote_hashes)) = resolve_info {
        if pubkeys.len() > MAX_V3_TX_PUBKEYS {
            return Err("BZV3TX01 pubkey count exceeds bound".into());
        }
        if vote_hashes.len() > MAX_V3_TX_VOTE_HASHES {
            return Err("BZV3TX01 vote_hash count exceeds bound".into());
        }
        flags |= V3_TX_FLAG_HAS_RESOLVE_INFO;
        resolve_len += 6 + pubkeys.len() * 32;
        if recent_bh.is_some() {
            flags |= V3_TX_FLAG_HAS_RECENT_BLOCKHASH;
            resolve_len += 32;
        } else {
            flags &= !V3_TX_FLAG_HAS_RECENT_BLOCKHASH;
        }
        for vh in vote_hashes {
            resolve_len += 1
                + if vh.bank_hash.is_some() { 32 } else { 0 }
                + if vh.block_id_hash.is_some() { 32 } else { 0 };
        }
    } else {
        flags &= !(V3_TX_FLAG_HAS_RESOLVE_INFO | V3_TX_FLAG_HAS_RECENT_BLOCKHASH);
    }

    let total = V3_TX_BUNDLE_HEADER_LEN
        + signatures.len()
        + message_bytes.len()
        + metadata_bytes.len()
        + resolve_len;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&V3_TX_BUNDLE_MAGIC);
    out.push(flags);
    out.push(signature_count);
    out.extend_from_slice(&static_account_count.to_le_bytes());
    out.extend_from_slice(&slot.to_le_bytes());
    out.extend_from_slice(&block_time.unwrap_or(i64::MIN).to_le_bytes());
    out.extend_from_slice(&tx_index.to_le_bytes());
    out.extend_from_slice(&(message_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&(metadata_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(signatures);
    out.extend_from_slice(message_bytes);
    out.extend_from_slice(metadata_bytes);

    if let Some((pubkeys, recent_bh, vote_hashes)) = resolve_info {
        out.extend_from_slice(&(pubkeys.len() as u32).to_le_bytes());
        out.extend_from_slice(&(vote_hashes.len() as u16).to_le_bytes());
        for pk in pubkeys {
            out.extend_from_slice(pk);
        }
        if let Some(bh) = recent_bh {
            out.extend_from_slice(&bh);
        }
        for vh in vote_hashes {
            let mut mask = 0u8;
            if vh.bank_hash.is_some() {
                mask |= 1;
            }
            if vh.block_id_hash.is_some() {
                mask |= 2;
            }
            out.push(mask);
            if let Some(h) = vh.bank_hash {
                out.extend_from_slice(&h);
            }
            if let Some(h) = vh.block_id_hash {
                out.extend_from_slice(&h);
            }
        }
    }
    debug_assert_eq!(out.len(), total);
    Ok(out)
}

/// Encode an owned `V3TxBundle` into `BZV3TX01` wire bytes.
pub fn encode_v3_tx_bundle(bundle: &V3TxBundle) -> Result<Vec<u8>, String> {
    let resolve = bundle.resolve_info.as_ref().map(|r| {
        (
            r.pubkeys.as_slice(),
            r.recent_blockhash,
            r.vote_hashes.as_slice(),
        )
    });
    encode_v3_tx_bundle_from_slices(
        bundle.flags,
        bundle.signature_count,
        bundle.static_account_count,
        bundle.slot,
        bundle.block_time,
        bundle.tx_index,
        &bundle.signatures,
        &bundle.message_bytes,
        &bundle.metadata_bytes,
        resolve,
    )
}

/// Zero-copy decode & strict validation of a `BZV3TX01` wire payload.
pub fn decode_v3_tx_bundle_borrowed(bytes: &[u8]) -> Result<BorrowedV3TxBundle<'_>, String> {
    if bytes.len() < V3_TX_BUNDLE_HEADER_LEN || bytes[..8] != V3_TX_BUNDLE_MAGIC {
        return Err("invalid BZV3TX01 header".into());
    }
    let flags = bytes[8];
    if (flags & !V3_TX_KNOWN_FLAGS) != 0 {
        return Err(format!("BZV3TX01 unknown flags {flags:#x}"));
    }
    let signature_count = bytes[9];
    let static_account_count = u16::from_le_bytes(bytes[10..12].try_into().unwrap());
    let slot = u64::from_le_bytes(bytes[12..20].try_into().unwrap());
    let raw_bt = i64::from_le_bytes(bytes[20..28].try_into().unwrap());
    let block_time = if (flags & V3_TX_FLAG_HAS_BLOCK_TIME) != 0 {
        Some(raw_bt)
    } else {
        None
    };
    let tx_index = u32::from_le_bytes(bytes[28..32].try_into().unwrap());
    let message_len = u32::from_le_bytes(bytes[32..36].try_into().unwrap()) as usize;
    let metadata_len = u32::from_le_bytes(bytes[36..40].try_into().unwrap()) as usize;

    if message_len == 0 || message_len > MAX_V3_TX_MESSAGE_BYTES {
        return Err("BZV3TX01 message_len empty or exceeds bound".into());
    }
    if metadata_len > MAX_V3_TX_METADATA_BYTES {
        return Err("BZV3TX01 metadata_len exceeds bound".into());
    }
    if ((flags & V3_TX_FLAG_HAS_METADATA) != 0) != (metadata_len > 0) {
        return Err("BZV3TX01 HAS_METADATA flag disagrees with metadata_len".into());
    }

    let sig_len = usize::from(signature_count) * 64;
    let sig_start = V3_TX_BUNDLE_HEADER_LEN;
    let sig_end = sig_start + sig_len;
    let msg_end = sig_end
        .checked_add(message_len)
        .ok_or("BZV3TX01 offset overflow")?;
    let meta_end = msg_end
        .checked_add(metadata_len)
        .ok_or("BZV3TX01 offset overflow")?;
    if meta_end > bytes.len() {
        return Err("BZV3TX01 truncated body".into());
    }

    let resolve_info = if (flags & V3_TX_FLAG_HAS_RESOLVE_INFO) != 0 {
        let mut cur = meta_end;
        if cur + 6 > bytes.len() {
            return Err("BZV3TX01 truncated resolve_info header".into());
        }
        let pubkey_count = u32::from_le_bytes(bytes[cur..cur + 4].try_into().unwrap()) as usize;
        let vote_hash_count =
            u16::from_le_bytes(bytes[cur + 4..cur + 6].try_into().unwrap()) as usize;
        cur += 6;
        if pubkey_count > MAX_V3_TX_PUBKEYS {
            return Err("BZV3TX01 pubkey count exceeds bound".into());
        }
        if vote_hash_count > MAX_V3_TX_VOTE_HASHES {
            return Err("BZV3TX01 vote_hash count exceeds bound".into());
        }
        let pk_bytes = pubkey_count * 32;
        if cur + pk_bytes > bytes.len() {
            return Err("BZV3TX01 truncated pubkeys".into());
        }
        let pubkeys_raw = &bytes[cur..cur + pk_bytes];
        cur += pk_bytes;

        let recent_blockhash = if (flags & V3_TX_FLAG_HAS_RECENT_BLOCKHASH) != 0 {
            if cur + 32 > bytes.len() {
                return Err("BZV3TX01 truncated recent_blockhash".into());
            }
            let h: [u8; 32] = bytes[cur..cur + 32].try_into().unwrap();
            cur += 32;
            Some(h)
        } else {
            None
        };

        let mut vote_hashes = Vec::with_capacity(vote_hash_count);
        for _ in 0..vote_hash_count {
            if cur >= bytes.len() {
                return Err("BZV3TX01 truncated vote_hash mask".into());
            }
            let mask = bytes[cur];
            cur += 1;
            if (mask & !0x03) != 0 {
                return Err(format!("BZV3TX01 invalid vote_hash mask {mask:#x}"));
            }
            let bank_hash = if (mask & 1) != 0 {
                if cur + 32 > bytes.len() {
                    return Err("BZV3TX01 truncated vote bank_hash".into());
                }
                let h: [u8; 32] = bytes[cur..cur + 32].try_into().unwrap();
                cur += 32;
                Some(h)
            } else {
                None
            };
            let block_id_hash = if (mask & 2) != 0 {
                if cur + 32 > bytes.len() {
                    return Err("BZV3TX01 truncated vote block_id_hash".into());
                }
                let h: [u8; 32] = bytes[cur..cur + 32].try_into().unwrap();
                cur += 32;
                Some(h)
            } else {
                None
            };
            vote_hashes.push(V3TxVoteHash {
                bank_hash,
                block_id_hash,
            });
        }

        if cur != bytes.len() {
            return Err(format!("BZV3TX01 has {} trailing bytes", bytes.len() - cur));
        }
        Some(BorrowedV3TxResolveInfo {
            pubkey_count,
            pubkeys_raw,
            recent_blockhash,
            vote_hashes,
        })
    } else {
        if (flags & V3_TX_FLAG_HAS_RECENT_BLOCKHASH) != 0 {
            return Err("BZV3TX01 HAS_RECENT_BLOCKHASH set without HAS_RESOLVE_INFO".into());
        }
        if meta_end != bytes.len() {
            return Err(format!(
                "BZV3TX01 has {} trailing bytes",
                bytes.len() - meta_end
            ));
        }
        None
    };

    Ok(BorrowedV3TxBundle {
        flags,
        signature_count,
        static_account_count,
        slot,
        block_time,
        tx_index,
        signatures: &bytes[sig_start..sig_end],
        message_bytes: &bytes[sig_end..msg_end],
        metadata_bytes: &bytes[msg_end..meta_end],
        resolve_info,
    })
}

/// Decode an owned `V3TxBundle` from `BZV3TX01` wire bytes.
pub fn decode_v3_tx_bundle(bytes: &[u8]) -> Result<V3TxBundle, String> {
    let b = decode_v3_tx_bundle_borrowed(bytes)?;
    let resolve_info = b.resolve_info.map(|r| {
        let mut pubkeys = Vec::with_capacity(r.pubkey_count);
        for chunk in r.pubkeys_raw.chunks_exact(32) {
            pubkeys.push(chunk.try_into().unwrap());
        }
        V3TxResolveInfo {
            pubkeys,
            recent_blockhash: r.recent_blockhash,
            vote_hashes: r.vote_hashes,
        }
    });
    Ok(V3TxBundle {
        flags: b.flags,
        signature_count: b.signature_count,
        static_account_count: b.static_account_count,
        slot: b.slot,
        block_time: b.block_time,
        tx_index: b.tx_index,
        signatures: b.signatures.to_vec(),
        message_bytes: b.message_bytes.to_vec(),
        metadata_bytes: b.metadata_bytes.to_vec(),
        resolve_info,
    })
}

/// Callbacks supplied by a caller (e.g. Worker `Resolver`, epoch `registry.bin`, or live stream)
/// to resolve compact references while rewriting a single V3 transaction into dense tx-local IDs.
pub trait V3TxResolveLookup {
    fn resolve_pubkey(&mut self, pk: CompactPubkey) -> Result<[u8; 32], String>;
    fn resolve_recent_blockhash_id(&mut self, id: i32) -> Result<[u8; 32], String>;
    fn resolve_vote_hash_block_id(
        &self,
        block_id: u32,
        is_block_id_hash: bool,
        collect: bool,
    ) -> Result<[u8; 32], String>;
}

struct TxLocalRewriteVisitor<'a, L: V3TxResolveLookup + ?Sized> {
    lookup: &'a mut L,
    static_account_count: u16,
    static_seen: bool,
    pubkeys: Vec<[u8; 32]>,
    large_key_index: Option<HashMap<[u8; 32], u32>>,
    recent_blockhash: Option<[u8; 32]>,
    vote_block_ids: Vec<u32>,
    vote_hashes: Vec<V3TxVoteHash>,
}

impl<'a, L: V3TxResolveLookup + ?Sized> TxLocalRewriteVisitor<'a, L> {
    fn new(lookup: &'a mut L) -> Self {
        Self {
            lookup,
            static_account_count: 0,
            static_seen: false,
            pubkeys: Vec::with_capacity(32),
            large_key_index: None,
            recent_blockhash: None,
            vote_block_ids: Vec::new(),
            vote_hashes: Vec::new(),
        }
    }

    #[inline]
    fn intern_pubkey(&mut self, key: [u8; 32]) -> Result<u32, String> {
        if let Some(map) = self.large_key_index.as_mut() {
            if let Some(&id) = map.get(&key) {
                return Ok(id);
            }
            if self.pubkeys.len() >= MAX_V3_TX_PUBKEYS {
                return Err("BZV3TX01 pubkey count exceeds bound".into());
            }
            let id = (self.pubkeys.len() + 1) as u32;
            self.pubkeys.push(key);
            map.insert(key, id);
            return Ok(id);
        }
        if let Some(pos) = self.pubkeys.iter().position(|k| *k == key) {
            return Ok((pos + 1) as u32);
        }
        if self.pubkeys.len() >= MAX_V3_TX_PUBKEYS {
            return Err("BZV3TX01 pubkey count exceeds bound".into());
        }
        let id = (self.pubkeys.len() + 1) as u32;
        self.pubkeys.push(key);
        if self.pubkeys.len() == 64 {
            let mut map = HashMap::with_capacity(128);
            for (idx, &k) in self.pubkeys.iter().enumerate() {
                map.insert(k, (idx + 1) as u32);
            }
            self.large_key_index = Some(map);
        }
        Ok(id)
    }
}

struct TxLocalCheckpoint {
    pubkeys_len: usize,
    recent_blockhash: Option<[u8; 32]>,
    vote_len: usize,
    vote_hashes: Vec<V3TxVoteHash>,
}

impl<L: V3TxResolveLookup + ?Sized> ArchiveV2WireRewriteVisitor for TxLocalRewriteVisitor<'_, L> {
    type Checkpoint = TxLocalCheckpoint;

    fn checkpoint(&mut self) -> Self::Checkpoint {
        TxLocalCheckpoint {
            pubkeys_len: self.pubkeys.len(),
            recent_blockhash: self.recent_blockhash,
            vote_len: self.vote_block_ids.len(),
            vote_hashes: self.vote_hashes.clone(),
        }
    }

    fn on_static_account_count(&mut self, count: usize) {
        if !self.static_seen {
            self.static_seen = true;
            self.static_account_count = u16::try_from(count).unwrap_or(u16::MAX);
        }
    }

    fn rewrite_pubkey(
        &mut self,
        pubkey: CompactPubkey,
        _class: ArchiveV2WireReferenceClass,
    ) -> anyhow::Result<CompactPubkey> {
        if pubkey == CompactPubkey::Id(0) {
            return Ok(CompactPubkey::Id(0));
        }
        let resolved = self
            .lookup
            .resolve_pubkey(pubkey)
            .map_err(|e| anyhow::anyhow!(e))?;
        let local_id = self
            .intern_pubkey(resolved)
            .map_err(|e| anyhow::anyhow!(e))?;
        Ok(CompactPubkey::Id(local_id))
    }

    fn rewrite_recent_blockhash_id(&mut self, id: i32) -> anyhow::Result<i32> {
        let bh = self
            .lookup
            .resolve_recent_blockhash_id(id)
            .map_err(|e| anyhow::anyhow!(e))?;
        self.recent_blockhash = Some(bh);
        Ok(1)
    }

    fn rewrite_vote_hash_block_id(
        &mut self,
        block_id: u32,
        is_block_id_hash: bool,
        collect: bool,
    ) -> anyhow::Result<u32> {
        let local_idx = if let Some(pos) = self.vote_block_ids.iter().position(|&b| b == block_id) {
            pos
        } else {
            if self.vote_block_ids.len() >= MAX_V3_TX_VOTE_HASHES {
                return Err(anyhow::anyhow!("BZV3TX01 vote_hash count exceeds bound"));
            }
            self.vote_block_ids.push(block_id);
            self.vote_hashes.push(V3TxVoteHash::default());
            self.vote_block_ids.len() - 1
        };
        let hash = self
            .lookup
            .resolve_vote_hash_block_id(block_id, is_block_id_hash, collect)
            .map_err(|e| anyhow::anyhow!(e))?;
        if is_block_id_hash {
            self.vote_hashes[local_idx].block_id_hash = Some(hash);
        } else {
            self.vote_hashes[local_idx].bank_hash = Some(hash);
        }
        Ok((local_idx + 1) as u32)
    }

    fn rollback(&mut self, checkpoint: Self::Checkpoint) {
        self.pubkeys.truncate(checkpoint.pubkeys_len);
        if let Some(map) = self.large_key_index.as_mut() {
            map.clear();
            for (idx, &k) in self.pubkeys.iter().enumerate() {
                map.insert(k, (idx + 1) as u32);
            }
        }
        self.recent_blockhash = checkpoint.recent_blockhash;
        self.vote_block_ids.truncate(checkpoint.vote_len);
        self.vote_hashes = checkpoint.vote_hashes;
    }
}

fn peek_current_message_static_account_count(message_slice: &[u8]) -> Result<u16, String> {
    let mut scratch = crate::v2::wire_decode::MessageScratch::default();
    scratch.decode_current(message_slice)?;
    u16::try_from(scratch.account_keys.len())
        .map_err(|_| "transaction static_account_count exceeds u16".into())
}

/// Build a `BZV3TX01` single-transaction bundle directly from Current-schema compact message and
/// metadata slices in a single pass — zero `wire_message` reconstruction and zero Ed25519 work.
///
/// - When `lookup` is `Some`: rewrites pubkeys to dense 1-based tx-local IDs `1..=K` (starting
///   with `static_account_keys` `1..=S` in exact tx order), rewrites `recent_blockhash` to `Id(1)`,
///   rewrites `ArchiveV2VoteHashRef::Block(_)` to `Block(1..=V)`, and embeds flat `V3TxResolveInfo`.
/// - When `lookup` is `None` (`?resolve=skip` / `?access=skip`): emits verbatim epoch-ID
///   `message_bytes` and `metadata_bytes` with `resolve_info = None`.
#[allow(clippy::too_many_arguments)]
pub fn build_v3_tx_bundle_from_current_slices<L: V3TxResolveLookup + ?Sized>(
    slot: u64,
    block_time: Option<i64>,
    tx_index: u32,
    signature_count: u8,
    signatures: &[u8],
    message_slice: &[u8],
    metadata_slice: Option<&[u8]>,
    lookup: Option<&mut L>,
) -> Result<Vec<u8>, String> {
    let first_tag = *message_slice
        .first()
        .ok_or_else(|| "empty message slice for BZV3TX01".to_string())?;
    let mut flags = match first_tag {
        0 => 0u8,
        1 => V3_TX_FLAG_MESSAGE_V0,
        2 => V3_TX_FLAG_MESSAGE_V1,
        other => {
            return Err(format!(
                "unsupported current message variant tag {other} for BZV3TX01"
            ));
        }
    };
    if let Some(meta) = metadata_slice {
        if !meta.is_empty() {
            flags |= V3_TX_FLAG_HAS_METADATA;
            if meta.first() == Some(&1) {
                flags |= V3_TX_FLAG_HAS_ERROR;
            }
        }
    }

    let Some(lookup) = lookup else {
        let static_count = peek_current_message_static_account_count(message_slice)?;
        let meta = metadata_slice.unwrap_or(&[]);
        return encode_v3_tx_bundle_from_slices(
            flags,
            signature_count,
            static_count,
            slot,
            block_time,
            tx_index,
            signatures,
            message_slice,
            meta,
            None,
        );
    };

    let msg_limits = ArchiveV2WireRewriteLimits {
        max_input_bytes: MAX_V3_TX_MESSAGE_BYTES,
        max_output_bytes: MAX_V3_TX_MESSAGE_BYTES,
        max_sequence_items: MAX_V3_TX_PUBKEYS,
        max_pubkey_references: MAX_V3_TX_PUBKEYS,
    };
    let meta_limits = ArchiveV2WireRewriteLimits {
        max_input_bytes: MAX_V3_TX_METADATA_BYTES,
        max_output_bytes: MAX_V3_TX_METADATA_BYTES,
        max_sequence_items: MAX_V3_TX_PUBKEYS,
        max_pubkey_references: MAX_V3_TX_PUBKEYS,
    };

    let mut visitor = TxLocalRewriteVisitor::new(lookup);
    let mut rewritten_msg = Vec::with_capacity(message_slice.len());
    rewrite_archive_v2_hot_message_wire(
        message_slice,
        &mut rewritten_msg,
        &mut visitor,
        msg_limits,
    )
    .map_err(|e| format!("rewrite BZV3TX01 message: {e}"))?;

    let mut rewritten_meta = Vec::new();
    if let Some(meta) = metadata_slice
        && !meta.is_empty()
    {
        rewritten_meta.reserve(meta.len());
        rewrite_archive_v2_current_metadata_wire(
            meta,
            &mut rewritten_meta,
            &mut visitor,
            meta_limits,
        )
        .map_err(|e| format!("rewrite BZV3TX01 metadata: {e}"))?;
    }

    // Clamp static_account_count if a pathological transaction ever duplicated a static key.
    let static_count = visitor
        .static_account_count
        .min(u16::try_from(visitor.pubkeys.len()).unwrap_or(u16::MAX));

    encode_v3_tx_bundle_from_slices(
        flags,
        signature_count,
        static_count,
        slot,
        block_time,
        tx_index,
        signatures,
        &rewritten_msg,
        &rewritten_meta,
        Some((
            &visitor.pubkeys,
            visitor.recent_blockhash,
            &visitor.vote_hashes,
        )),
    )
}

/// Resolve a `CompactVoteHashRef` against a `BorrowedV3TxResolveInfo` (1-based `Block(id)`).
#[inline]
pub fn resolve_v3_tx_vote_hash_ref(
    resolve_info: &BorrowedV3TxResolveInfo<'_>,
    value: ArchiveV2VoteHashRef,
    is_block_id_hash: bool,
) -> Result<[u8; 32], String> {
    match value {
        ArchiveV2VoteHashRef::Zero => Ok([0u8; 32]),
        ArchiveV2VoteHashRef::Raw(bytes) => Ok(bytes),
        ArchiveV2VoteHashRef::Block(local_id) => {
            let idx = local_id
                .checked_sub(1)
                .ok_or_else(|| "BZV3TX01 vote hash local id 0 is invalid".to_string())?
                as usize;
            let entry = resolve_info
                .vote_hashes
                .get(idx)
                .ok_or_else(|| format!("BZV3TX01 missing vote hash local id {local_id}"))?;
            let opt = if is_block_id_hash {
                entry.block_id_hash
            } else {
                entry.bank_hash
            };
            opt.ok_or_else(|| format!("BZV3TX01 missing vote hash column for local id {local_id}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CompactVoteRef;

    #[test]
    fn v3_block_resolve_info_roundtrips_and_zips_with_frame0_v5() {
        let f0 = ArchiveV3Frame0Header {
            format_version: 5,
            slot: 345_600_000,
            parent_slot: 345_599_999,
            blockhash_id: 10,
            previous_blockhash_id: 9,
            block_time: Some(1_760_000_000),
            block_height: Some(320_000_000),
            reward_count: 2,
            has_rewards_envelope: true,
            tx_count: 2,
            frame1a_compressed_len: 0,
            slot_stored_lens: [100, 200, 300],
            block_pubkey_ids: vec![2, 10, 50],
            block_pubkey_raws: vec![],
            reward_only_pubkey_ids: vec![5, 25],
            reward_only_pubkey_raws: vec![],
            block_program_ids: vec![10],
            block_program_raws: vec![],
            block_blockhash_ids: vec![-2, 8, 9],
            block_vote_refs: vec![
                CompactVoteRef {
                    block_id: 4,
                    presence_mask: 1,
                },
                CompactVoteRef {
                    block_id: 7,
                    presence_mask: 3,
                },
            ],
            block_mints: vec![],
            signature_counts: vec![1, 2],
        };

        // Sorted union of [2, 10, 50] and [5, 25] is [2, 5, 10, 25, 50].
        let pk_all = vec![[2u8; 32], [5u8; 32], [10u8; 32], [25u8; 32], [50u8; 32]];
        let bh_flat = vec![[0xa1u8; 32], [0xa2u8; 32], [0xa3u8; 32]];
        let vh_flat = vec![[0xb1u8; 32], [0xb2u8; 32], [0xb3u8; 32]];
        let sigs = vec![0x55u8; 3 * 64];

        let wire = encode_v3_block_resolve_info_from_slices(
            V3_BLOCK_RESOLVE_FLAG_HAS_REWARD_PUBKEYS,
            [0x11u8; 32],
            [0x22u8; 32],
            &pk_all,
            &bh_flat,
            &vh_flat,
            &sigs,
            None,
        )
        .expect("encode BZV3RSV1");

        assert!(is_v3_block_resolve_info(&wire));
        let borrowed = decode_v3_block_resolve_info_borrowed(&wire).expect("decode borrowed");
        assert_eq!(borrowed.pubkey_count, 5);
        assert_eq!(borrowed.blockhash_count, 3);
        assert_eq!(borrowed.vote_hash_count, 3);
        assert_eq!(borrowed.signature_counts, None);

        // O(1) linear tx-key extraction must return exact keys for [2, 10, 50].
        let tx_keys = borrowed.resolve_tx_pubkeys(&f0).expect("tx keys");
        assert_eq!(tx_keys, vec![[2u8; 32], [10u8; 32], [50u8; 32]]);

        let access = borrowed.to_block_access_blob(&f0).expect("access blob");
        assert_eq!(access.blockhash, [0x11u8; 32]);
        assert_eq!(access.previous_blockhash, [0x22u8; 32]);
        assert_eq!(access.signature_counts, vec![1, 2]);
        assert_eq!(access.signatures, sigs);
        assert_eq!(
            access
                .pubkeys
                .iter()
                .map(|p| (p.id, p.pubkey))
                .collect::<Vec<_>>(),
            vec![
                (2, [2u8; 32]),
                (5, [5u8; 32]),
                (10, [10u8; 32]),
                (25, [25u8; 32]),
                (50, [50u8; 32]),
            ]
        );
        assert_eq!(
            access
                .blockhashes
                .iter()
                .map(|b| (b.id, b.blockhash))
                .collect::<Vec<_>>(),
            vec![(-2, [0xa1u8; 32]), (8, [0xa2u8; 32]), (9, [0xa3u8; 32])]
        );
        assert_eq!(access.vote_hashes.len(), 2);
        assert_eq!(access.vote_hashes[0].block_id, 4);
        assert_eq!(access.vote_hashes[0].bank_hash, Some([0xb1u8; 32]));
        assert_eq!(access.vote_hashes[0].block_id_hash, None);
        assert_eq!(access.vote_hashes[1].block_id, 7);
        assert_eq!(access.vote_hashes[1].bank_hash, Some([0xb2u8; 32]));
        assert_eq!(access.vote_hashes[1].block_id_hash, Some([0xb3u8; 32]));

        // Owned roundtrip check
        let owned = decode_v3_block_resolve_info(&wire).expect("owned");
        assert_eq!(encode_v3_block_resolve_info(&owned).unwrap(), wire);
    }

    #[test]
    fn v3_tx_bundle_roundtrips_with_and_without_resolve_info() {
        let bundle = V3TxBundle {
            flags: V3_TX_FLAG_MESSAGE_V0 | V3_TX_FLAG_HAS_METADATA | V3_TX_FLAG_HAS_RESOLVE_INFO,
            signature_count: 1,
            static_account_count: 2,
            slot: 345_600_123,
            block_time: Some(1_760_000_555),
            tx_index: 42,
            signatures: vec![0x99u8; 64],
            message_bytes: vec![1, 2, 3, 4, 5],
            metadata_bytes: vec![6, 7, 8],
            resolve_info: Some(V3TxResolveInfo {
                pubkeys: vec![[1u8; 32], [2u8; 32], [3u8; 32]],
                recent_blockhash: Some([0x77u8; 32]),
                vote_hashes: vec![V3TxVoteHash {
                    bank_hash: Some([0xaa; 32]),
                    block_id_hash: Some([0xbb; 32]),
                }],
            }),
        };
        let wire = encode_v3_tx_bundle(&bundle).expect("encode BZV3TX01");
        assert!(is_v3_tx_bundle(&wire));
        let borrowed = decode_v3_tx_bundle_borrowed(&wire).expect("decode borrowed");
        assert_eq!(borrowed.slot, 345_600_123);
        assert_eq!(borrowed.tx_index, 42);
        assert_eq!(borrowed.static_account_count, 2);
        let ri = borrowed.resolve_info.as_ref().unwrap();
        assert_eq!(ri.pubkey(1), Some([1u8; 32]));
        assert_eq!(ri.pubkey(2), Some([2u8; 32]));
        assert_eq!(ri.pubkey(3), Some([3u8; 32]));
        assert_eq!(ri.pubkey(4), None);
        assert_eq!(ri.recent_blockhash, Some([0x77u8; 32]));
        assert_eq!(ri.vote_hashes.len(), 1);
        let owned = decode_v3_tx_bundle(&wire).expect("decode owned");
        assert_eq!(owned.slot, bundle.slot);
        assert_eq!(owned.resolve_info, bundle.resolve_info);

        // `?resolve=skip` variant
        let no_resolve = V3TxBundle {
            flags: V3_TX_FLAG_MESSAGE_V0,
            signature_count: 1,
            static_account_count: 2,
            slot: 345_600_123,
            block_time: None,
            tx_index: 42,
            signatures: vec![0x99u8; 64],
            message_bytes: vec![1, 2, 3],
            metadata_bytes: vec![],
            resolve_info: None,
        };
        let wire_skip = encode_v3_tx_bundle(&no_resolve).expect("encode skip");
        let dec_skip = decode_v3_tx_bundle(&wire_skip).expect("decode skip");
        assert_eq!(dec_skip.resolve_info, None);
        assert_eq!(dec_skip.block_time, None);
        assert!(dec_skip.metadata_bytes.is_empty());
    }

    #[test]
    fn bzv3frm2_and_bzv3rsv2_roundtrip_and_validate() {
        let hdr = V3StoredFramesV2Header {
            slot: 475_200_042,
            parent_slot: 475_200_041,
            block_time: Some(1_760_000_123),
            block_height: Some(390_000_000),
            f0_len: 120,
            f1a_len: 80,
            f2_len: 90,
            f1b_len: 150,
            f3_len: 60,
            c_zstd_len: 210,
            rewards_kind: crate::ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY,
            flags: V3_STORED_FRAMES_V2_FLAG_HAS_VOTE_LANE
                | V3_STORED_FRAMES_V2_FLAG_HAS_CONSENSUS_META,
        };
        let enc = encode_v3_stored_frames_v2_header(&hdr).unwrap();
        assert_eq!(enc.len(), V3_STORED_FRAMES_V2_HEADER_LEN);
        let mut blob = enc.to_vec();
        blob.resize(
            V3_STORED_FRAMES_V2_HEADER_LEN + 120 + 80 + 90 + 150 + 60 + 210,
            0xAB,
        );
        assert!(is_v3_stored_frames_v2(&blob));
        let dec = decode_v3_stored_frames_v2_header(&blob).unwrap();
        assert_eq!(dec, hdr);

        // Partial ?votes=false must have c_zstd_len == 0 when HAS_VOTE_LANE
        let mut partial = hdr;
        partial.flags |= V3_STORED_FRAMES_V2_FLAG_PARTIAL_NO_VOTES;
        partial.c_zstd_len = 0;
        let enc_p = encode_v3_stored_frames_v2_header(&partial).unwrap();
        let mut pblob = enc_p.to_vec();
        pblob.resize(
            V3_STORED_FRAMES_V2_HEADER_LEN + 120 + 80 + 90 + 150 + 60,
            0xCD,
        );
        assert_eq!(decode_v3_stored_frames_v2_header(&pblob).unwrap(), partial);

        // BZV3RSV2 roundtrip (local-ID [7a][7b?][7c?] order -> zero-copy O(1) pubkey(lid))
        let rsv = V3BlockResolveInfoV2 {
            flags: V3_BLOCK_RESOLVE_V2_FLAG_HAS_VOTE_PUBKEYS
                | V3_BLOCK_RESOLVE_V2_FLAG_HAS_REWARD_PUBKEYS,
            blockhash: [0x11; 32],
            previous_blockhash: [0x22; 32],
            pubkeys: vec![[1u8; 32], [2u8; 32], [3u8; 32]],
            blockhashes: vec![[0xAA; 32]],
            vote_hashes: vec![[0xBB; 32], [0xCC; 32]],
            main_signatures: vec![0x44; 128],
            vote_signatures: vec![0x55; 64],
        };
        let wire = encode_v3_block_resolve_info_v2(&rsv).unwrap();
        assert!(is_v3_block_resolve_info_v2(&wire));
        let b = decode_v3_block_resolve_info_v2_borrowed(&wire).unwrap();
        assert_eq!(b.pubkey_by_local_id(1), Some([1u8; 32]));
        assert_eq!(b.pubkey_by_local_id(3), Some([3u8; 32]));
        assert_eq!(b.pubkey_by_local_id(0), None);
        assert_eq!(b.pubkey_by_local_id(4), None);
        assert_eq!(b.main_signatures.len(), 128);
        assert_eq!(b.vote_signatures.len(), 64);
        assert_eq!(decode_v3_block_resolve_info_v2(&wire).unwrap(), rsv);
    }
}

// ---------------------------------------------------------------------------
// 3. `BZV3FRM2` (`64 B` cacheline header for `BZV3 v6` stored-frames delivery)
// ---------------------------------------------------------------------------

/// Magic prefix for `BZV3 v6` stored-frames `.bin` payloads (`64 B` cacheline header +
/// verbatim compressed `[F0][F1a][F2][F1b][F3][C_zstd]`).
pub const V3_STORED_FRAMES_V2_MAGIC: [u8; 8] = *b"BZV3FRM2";
pub const V3_STORED_FRAMES_V2_HEADER_LEN: usize = 64;

/// Row/delivery flags packed in `f0_len_and_flags` bits `26..=31` (`6` bits):
pub const V3_STORED_FRAMES_V2_FLAG_HAS_VOTE_LANE: u8 = 1 << 0;
pub const V3_STORED_FRAMES_V2_FLAG_HAS_CONSENSUS_META: u8 = 1 << 1;
pub const V3_STORED_FRAMES_V2_FLAG_INCOMPLETE_METADATA: u8 = 1 << 2;
pub const V3_STORED_FRAMES_V2_FLAG_PARTIAL_NO_VOTES: u8 = 1 << 3;
pub const V3_STORED_FRAMES_V2_FLAG_PARTIAL_STATE_ONLY: u8 = 1 << 4;
pub const V3_STORED_FRAMES_V2_FLAG_PARTIAL_CONSENSUS_ONLY: u8 = 1 << 5;
const V3_STORED_FRAMES_V2_KNOWN_FLAGS: u8 = 0x3F;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V3StoredFramesV2Header {
    pub slot: u64,
    pub parent_slot: u64,
    pub block_time: Option<i64>,
    pub block_height: Option<u64>,
    pub f0_len: u32,
    pub f1a_len: u32,
    pub f2_len: u32,
    pub f1b_len: u32,
    pub f3_len: u32,
    /// Compressed `C_zstd` byte length (raw vote signatures live in `BZV3RSV2`).
    pub c_zstd_len: u32,
    pub rewards_kind: u8,
    pub flags: u8,
}

impl V3StoredFramesV2Header {
    #[inline]
    pub const fn has_vote_lane(&self) -> bool {
        (self.flags & V3_STORED_FRAMES_V2_FLAG_HAS_VOTE_LANE) != 0
    }
    #[inline]
    pub const fn has_consensus_meta(&self) -> bool {
        (self.flags & V3_STORED_FRAMES_V2_FLAG_HAS_CONSENSUS_META) != 0
    }
    #[inline]
    pub const fn incomplete_metadata(&self) -> bool {
        (self.flags & V3_STORED_FRAMES_V2_FLAG_INCOMPLETE_METADATA) != 0
    }
    #[inline]
    pub const fn is_partial_no_votes(&self) -> bool {
        (self.flags & V3_STORED_FRAMES_V2_FLAG_PARTIAL_NO_VOTES) != 0
    }
    #[inline]
    pub const fn is_partial_state_only(&self) -> bool {
        (self.flags & V3_STORED_FRAMES_V2_FLAG_PARTIAL_STATE_ONLY) != 0
    }
    #[inline]
    pub const fn is_partial_consensus_only(&self) -> bool {
        (self.flags & V3_STORED_FRAMES_V2_FLAG_PARTIAL_CONSENSUS_ONLY) != 0
    }
    #[inline]
    pub const fn payload_len(&self) -> Option<usize> {
        let sum = (self.f0_len as u64)
            + (self.f1a_len as u64)
            + (self.f2_len as u64)
            + (self.f1b_len as u64)
            + (self.f3_len as u64)
            + (self.c_zstd_len as u64);
        if sum > usize::MAX as u64 {
            None
        } else {
            Some(sum as usize)
        }
    }
}

#[inline]
pub fn is_v3_stored_frames_v2(bytes: &[u8]) -> bool {
    bytes.len() >= V3_STORED_FRAMES_V2_HEADER_LEN && bytes[..8] == V3_STORED_FRAMES_V2_MAGIC
}

pub fn encode_v3_stored_frames_v2_header(
    hdr: &V3StoredFramesV2Header,
) -> Result<[u8; V3_STORED_FRAMES_V2_HEADER_LEN], String> {
    if hdr.f0_len > crate::ARCHIVE_V3_SLOT_OFFSETS_V4_MAX_F0_LEN {
        return Err("BZV3FRM2 f0_len exceeds 24 bits".into());
    }
    if hdr.rewards_kind > crate::ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY {
        return Err(format!(
            "BZV3FRM2 invalid rewards_kind {}",
            hdr.rewards_kind
        ));
    }
    if (hdr.flags & !V3_STORED_FRAMES_V2_KNOWN_FLAGS) != 0 {
        return Err(format!("BZV3FRM2 unknown flags {:#x}", hdr.flags));
    }
    let f0_and_flags =
        hdr.f0_len | (u32::from(hdr.rewards_kind) << 24) | (u32::from(hdr.flags) << 26);
    let mut out = [0u8; V3_STORED_FRAMES_V2_HEADER_LEN];
    out[0..8].copy_from_slice(&V3_STORED_FRAMES_V2_MAGIC);
    out[8..16].copy_from_slice(&hdr.slot.to_le_bytes());
    out[16..24].copy_from_slice(&hdr.parent_slot.to_le_bytes());
    out[24..32].copy_from_slice(&hdr.block_time.unwrap_or(i64::MIN).to_le_bytes());
    out[32..40].copy_from_slice(&hdr.block_height.unwrap_or(u64::MAX).to_le_bytes());
    out[40..44].copy_from_slice(&f0_and_flags.to_le_bytes());
    out[44..48].copy_from_slice(&hdr.f1a_len.to_le_bytes());
    out[48..52].copy_from_slice(&hdr.f2_len.to_le_bytes());
    out[52..56].copy_from_slice(&hdr.f1b_len.to_le_bytes());
    out[56..60].copy_from_slice(&hdr.f3_len.to_le_bytes());
    out[60..64].copy_from_slice(&hdr.c_zstd_len.to_le_bytes());
    Ok(out)
}

pub fn decode_v3_stored_frames_v2_header(bytes: &[u8]) -> Result<V3StoredFramesV2Header, String> {
    if bytes.len() < V3_STORED_FRAMES_V2_HEADER_LEN || bytes[..8] != V3_STORED_FRAMES_V2_MAGIC {
        return Err("invalid BZV3FRM2 stored-frames header".into());
    }
    let f0_and_flags = u32::from_le_bytes(bytes[40..44].try_into().unwrap());
    let f0_len = f0_and_flags & crate::ARCHIVE_V3_SLOT_OFFSETS_V4_MAX_F0_LEN;
    let rewards_kind = ((f0_and_flags >> 24) & 0x03) as u8;
    if rewards_kind > crate::ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY {
        return Err(format!("BZV3FRM2 invalid rewards_kind {rewards_kind}"));
    }
    let flags = ((f0_and_flags >> 26) & 0x3F) as u8;
    let hdr = V3StoredFramesV2Header {
        slot: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
        parent_slot: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
        block_time: {
            let v = i64::from_le_bytes(bytes[24..32].try_into().unwrap());
            (v != i64::MIN).then_some(v)
        },
        block_height: {
            let v = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
            (v != u64::MAX).then_some(v)
        },
        f0_len,
        f1a_len: u32::from_le_bytes(bytes[44..48].try_into().unwrap()),
        f2_len: u32::from_le_bytes(bytes[48..52].try_into().unwrap()),
        f1b_len: u32::from_le_bytes(bytes[52..56].try_into().unwrap()),
        f3_len: u32::from_le_bytes(bytes[56..60].try_into().unwrap()),
        c_zstd_len: u32::from_le_bytes(bytes[60..64].try_into().unwrap()),
        rewards_kind,
        flags,
    };
    let payload_len = hdr
        .payload_len()
        .ok_or_else(|| "BZV3FRM2 payload length overflow".to_string())?;
    let expected = V3_STORED_FRAMES_V2_HEADER_LEN
        .checked_add(payload_len)
        .ok_or_else(|| "BZV3FRM2 total length overflow".to_string())?;
    if bytes.len() != expected {
        return Err(format!(
            "BZV3FRM2 length {} differs from expected {expected}",
            bytes.len()
        ));
    }
    Ok(hdr)
}

// ---------------------------------------------------------------------------
// 4. `BZV3RSV2` (`96 B` zero-copy local-ID `[7a][7b?][7c?]` flat resolve info)
// ---------------------------------------------------------------------------

pub const V3_BLOCK_RESOLVE_INFO_V2_MAGIC: [u8; 8] = *b"BZV3RSV2";
pub const V3_BLOCK_RESOLVE_INFO_V2_HEADER_LEN: usize = 96;

/// `[7b]` vote-only pubkeys follow `[7a]` in flat `pubkeys`.
pub const V3_BLOCK_RESOLVE_V2_FLAG_HAS_VOTE_PUBKEYS: u32 = 1 << 0;
/// `[7c]` reward-only pubkeys follow `[7b]` (or `[7a]` if `K_vote == 0`) in flat `pubkeys`.
pub const V3_BLOCK_RESOLVE_V2_FLAG_HAS_REWARD_PUBKEYS: u32 = 1 << 1;
/// Hot-prefix pubkeys (`1 <= id <= V3_HOT_PREFIX_PUBKEY_LIMIT`) are elided from `pubkeys_raw`;
/// only cold pubkeys (`id > 65_536`) appear in `[7a_cold][7b_cold?][7c_cold?]` order and are
/// expanded against the immutable per-epoch `registry.bin[0..2 MiB]` dictionary.
pub const V3_BLOCK_RESOLVE_V2_FLAG_PREFIX_ELIDED_65K: u32 = 1 << 2;
/// Fixed hot-prefix pubkey ID cutoff (`65,536` keys = `2 MiB` of `registry.bin`).
pub const V3_HOT_PREFIX_PUBKEY_LIMIT: u32 = 65_536;
const V3_BLOCK_RESOLVE_V2_KNOWN_FLAGS: u32 = V3_BLOCK_RESOLVE_V2_FLAG_HAS_VOTE_PUBKEYS
    | V3_BLOCK_RESOLVE_V2_FLAG_HAS_REWARD_PUBKEYS
    | V3_BLOCK_RESOLVE_V2_FLAG_PREFIX_ELIDED_65K;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V3BlockResolveInfoV2 {
    pub flags: u32,
    pub blockhash: [u8; 32],
    pub previous_blockhash: [u8; 32],
    /// Flat `[u8; 32]` pubkeys in exact `BZV3 v6` local-ID order `[7a][7b?][7c?]`:
    /// local ID `lid >= 1` indexes `pubkeys[lid - 1]` in O(1) with zero translation!
    pub pubkeys: Vec<[u8; 32]>,
    pub blockhashes: Vec<[u8; 32]>,
    pub vote_hashes: Vec<[u8; 32]>,
    pub main_signatures: Vec<u8>,
    pub vote_signatures: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BorrowedV3BlockResolveInfoV2<'a> {
    pub flags: u32,
    pub blockhash: [u8; 32],
    pub previous_blockhash: [u8; 32],
    pub pubkey_count: usize,
    pub pubkeys_raw: &'a [u8],
    pub blockhash_count: usize,
    pub blockhashes_raw: &'a [u8],
    pub vote_hash_count: usize,
    pub vote_hashes_raw: &'a [u8],
    pub main_signatures: &'a [u8],
    pub vote_signatures: &'a [u8],
}

impl<'a> BorrowedV3BlockResolveInfoV2<'a> {
    #[inline]
    pub const fn has_vote_pubkeys(&self) -> bool {
        (self.flags & V3_BLOCK_RESOLVE_V2_FLAG_HAS_VOTE_PUBKEYS) != 0
    }
    #[inline]
    pub const fn has_reward_pubkeys(&self) -> bool {
        (self.flags & V3_BLOCK_RESOLVE_V2_FLAG_HAS_REWARD_PUBKEYS) != 0
    }
    #[inline]
    pub const fn is_prefix_elided_65k(&self) -> bool {
        (self.flags & V3_BLOCK_RESOLVE_V2_FLAG_PREFIX_ELIDED_65K) != 0
    }
    /// O(1) direct lookup by 1-based `BZV3 v6` local pubkey ID (`1..=pubkey_count`).
    #[inline]
    pub fn pubkey_by_local_id(&self, lid: u32) -> Option<[u8; 32]> {
        let idx = lid.checked_sub(1)? as usize;
        let off = idx.checked_mul(32)?;
        self.pubkeys_raw.get(off..off + 32)?.try_into().ok()
    }
    #[inline]
    pub fn blockhash_at(&self, idx: usize) -> Option<[u8; 32]> {
        let off = idx.checked_mul(32)?;
        self.blockhashes_raw.get(off..off + 32)?.try_into().ok()
    }
    #[inline]
    pub fn vote_hash_at(&self, idx: usize) -> Option<[u8; 32]> {
        let off = idx.checked_mul(32)?;
        self.vote_hashes_raw.get(off..off + 32)?.try_into().ok()
    }
}

/// Expand prefix-elided `BZV3 v6` cold pubkeys (`id > prefix_limit`) together with an epoch's
/// `registry.bin[0..min(len, prefix_limit * 32)]` hot-prefix dictionary into full flat
/// `[7a][7b?][7c?]` raw bytes (32 B per key). Runs in O(K) with a single bulk `memcpy` per
/// cold tail because every `[7a]`/`[7b]`/`[7c]` ID array in Frame 0 is strictly ascending.
pub fn expand_v6_elided_pubkeys_raw(
    f0: &crate::ArchiveV3Frame0V6,
    include_vote_pubkeys: bool,
    include_reward_pubkeys: bool,
    prefix_limit: u32,
    prefix_bytes: &[u8],
    cold_pubkeys_raw: &[u8],
) -> Result<Vec<u8>, String> {
    if (cold_pubkeys_raw.len() % 32) != 0 || (prefix_bytes.len() % 32) != 0 {
        return Err("elided pubkey or prefix dictionary buffer is not 32-byte aligned".into());
    }
    let sections: [&[u32]; 3] = [
        &f0.main_pubkey_ids,
        if include_vote_pubkeys {
            &f0.vote_only_pubkey_ids
        } else {
            &[]
        },
        if include_reward_pubkeys {
            &f0.reward_only_pubkey_ids
        } else {
            &[]
        },
    ];
    let total_keys: usize = sections.iter().map(|s| s.len()).sum();
    let total_bytes = total_keys
        .checked_mul(32)
        .ok_or_else(|| "expanded pubkey bytes overflow".to_string())?;
    let mut out = Vec::with_capacity(total_bytes);
    let mut cold_off = 0usize;
    let prefix_count = prefix_bytes.len() / 32;
    for ids in sections {
        if ids.is_empty() {
            continue;
        }
        let split = ids.partition_point(|&id| id <= prefix_limit);
        let hot = &ids[..split];
        if !hot.is_empty() {
            let first = hot[0];
            let last = hot[hot.len() - 1] as usize;
            if first == 0 || last > prefix_count {
                return Err(format!(
                    "elided pubkey id range {first}..={last} exceeds epoch prefix dictionary ({prefix_count} keys)"
                ));
            }
            for &id in hot {
                let off = (id as usize - 1) * 32;
                out.extend_from_slice(&prefix_bytes[off..off + 32]);
            }
        }
        let cold_bytes = (ids.len() - split) * 32;
        let cold_end = cold_off
            .checked_add(cold_bytes)
            .filter(|&end| end <= cold_pubkeys_raw.len())
            .ok_or_else(|| {
                format!(
                    "elided cold pubkeys truncated ({} < {})",
                    cold_pubkeys_raw.len(),
                    cold_off + cold_bytes
                )
            })?;
        out.extend_from_slice(&cold_pubkeys_raw[cold_off..cold_end]);
        cold_off = cold_end;
    }
    if cold_off != cold_pubkeys_raw.len() {
        return Err(format!(
            "elided cold pubkeys length {} differs from Frame 0 expected {cold_off}",
            cold_pubkeys_raw.len()
        ));
    }
    debug_assert_eq!(out.len(), total_bytes);
    Ok(out)
}

/// Typed `[u8; 32]` counterpart of [`expand_v6_elided_pubkeys_raw`].
pub fn expand_v6_elided_pubkeys(
    f0: &crate::ArchiveV3Frame0V6,
    include_vote_pubkeys: bool,
    include_reward_pubkeys: bool,
    prefix_limit: u32,
    prefix_bytes: &[u8],
    cold_pubkeys_raw: &[u8],
) -> Result<Vec<[u8; 32]>, String> {
    let raw = expand_v6_elided_pubkeys_raw(
        f0,
        include_vote_pubkeys,
        include_reward_pubkeys,
        prefix_limit,
        prefix_bytes,
        cold_pubkeys_raw,
    )?;
    let count = raw.len() / 32;
    let mut out = Vec::with_capacity(count);
    for chunk in raw.chunks_exact(32) {
        out.push(chunk.try_into().unwrap());
    }
    Ok(out)
}

#[inline]
pub fn is_v3_block_resolve_info_v2(bytes: &[u8]) -> bool {
    bytes.len() >= V3_BLOCK_RESOLVE_INFO_V2_HEADER_LEN
        && bytes[..8] == V3_BLOCK_RESOLVE_INFO_V2_MAGIC
}

/// Encode the fixed 96-byte `BZV3RSV2` header (`magic | flags | blockhash | prev_blockhash |
/// pk_count | bh_count | vh_count | main_sig_bytes | vote_sig_bytes`) and return `(header, total_len)`
/// after validating all bounds. Lets streaming callers splice raw `[pubkeys][blockhashes][vote_hashes]`
/// and signature streams directly after the header with zero copies.
#[allow(clippy::too_many_arguments)]
pub fn encode_v3_block_resolve_info_v2_header(
    flags: u32,
    blockhash: [u8; 32],
    previous_blockhash: [u8; 32],
    pk_count: usize,
    bh_count: usize,
    vh_count: usize,
    main_sig_bytes: usize,
    vote_sig_bytes: usize,
) -> Result<([u8; V3_BLOCK_RESOLVE_INFO_V2_HEADER_LEN], usize), String> {
    if (flags & !V3_BLOCK_RESOLVE_V2_KNOWN_FLAGS) != 0 {
        return Err(format!("BZV3RSV2 unknown flags {flags:#x}"));
    }
    if pk_count > MAX_V3_BLOCK_RESOLVE_ENTRIES
        || bh_count > MAX_V3_BLOCK_RESOLVE_ENTRIES
        || vh_count > MAX_V3_BLOCK_RESOLVE_ENTRIES
    {
        return Err("BZV3RSV2 entry count exceeds bound".into());
    }
    if main_sig_bytes > MAX_V3_BLOCK_RESOLVE_SIGNATURE_BYTES
        || (main_sig_bytes % 64) != 0
        || vote_sig_bytes > MAX_V3_BLOCK_RESOLVE_SIGNATURE_BYTES
        || (vote_sig_bytes % 64) != 0
        || main_sig_bytes.saturating_add(vote_sig_bytes) > MAX_V3_BLOCK_RESOLVE_SIGNATURE_BYTES
    {
        return Err("BZV3RSV2 signature byte length invalid or exceeds bound".into());
    }
    let pk_bytes = pk_count.checked_mul(32).ok_or("BZV3RSV2 overflow")?;
    let bh_bytes = bh_count.checked_mul(32).ok_or("BZV3RSV2 overflow")?;
    let vh_bytes = vh_count.checked_mul(32).ok_or("BZV3RSV2 overflow")?;
    let total = V3_BLOCK_RESOLVE_INFO_V2_HEADER_LEN
        .checked_add(pk_bytes)
        .and_then(|n| n.checked_add(bh_bytes))
        .and_then(|n| n.checked_add(vh_bytes))
        .and_then(|n| n.checked_add(main_sig_bytes))
        .and_then(|n| n.checked_add(vote_sig_bytes))
        .ok_or("BZV3RSV2 total length overflow")?;

    let mut hdr = [0u8; V3_BLOCK_RESOLVE_INFO_V2_HEADER_LEN];
    hdr[0..8].copy_from_slice(&V3_BLOCK_RESOLVE_INFO_V2_MAGIC);
    hdr[8..12].copy_from_slice(&flags.to_le_bytes());
    hdr[12..44].copy_from_slice(&blockhash);
    hdr[44..76].copy_from_slice(&previous_blockhash);
    hdr[76..80].copy_from_slice(&(pk_count as u32).to_le_bytes());
    hdr[80..84].copy_from_slice(&(bh_count as u32).to_le_bytes());
    hdr[84..88].copy_from_slice(&(vh_count as u32).to_le_bytes());
    hdr[88..92].copy_from_slice(&(main_sig_bytes as u32).to_le_bytes());
    hdr[92..96].copy_from_slice(&(vote_sig_bytes as u32).to_le_bytes());
    Ok((hdr, total))
}

#[allow(clippy::too_many_arguments)]
pub fn encode_v3_block_resolve_info_v2_from_slices(
    flags: u32,
    blockhash: [u8; 32],
    previous_blockhash: [u8; 32],
    pubkeys: &[[u8; 32]],
    blockhashes: &[[u8; 32]],
    vote_hashes: &[[u8; 32]],
    main_signatures: &[u8],
    vote_signatures: &[u8],
) -> Result<Vec<u8>, String> {
    let (hdr, total) = encode_v3_block_resolve_info_v2_header(
        flags,
        blockhash,
        previous_blockhash,
        pubkeys.len(),
        blockhashes.len(),
        vote_hashes.len(),
        main_signatures.len(),
        vote_signatures.len(),
    )?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&hdr);
    for k in pubkeys {
        out.extend_from_slice(k);
    }
    for h in blockhashes {
        out.extend_from_slice(h);
    }
    for v in vote_hashes {
        out.extend_from_slice(v);
    }
    out.extend_from_slice(main_signatures);
    out.extend_from_slice(vote_signatures);
    debug_assert_eq!(out.len(), total);
    Ok(out)
}

pub fn encode_v3_block_resolve_info_v2(info: &V3BlockResolveInfoV2) -> Result<Vec<u8>, String> {
    encode_v3_block_resolve_info_v2_from_slices(
        info.flags,
        info.blockhash,
        info.previous_blockhash,
        &info.pubkeys,
        &info.blockhashes,
        &info.vote_hashes,
        &info.main_signatures,
        &info.vote_signatures,
    )
}

pub fn decode_v3_block_resolve_info_v2_borrowed(
    bytes: &[u8],
) -> Result<BorrowedV3BlockResolveInfoV2<'_>, String> {
    if bytes.len() < V3_BLOCK_RESOLVE_INFO_V2_HEADER_LEN
        || bytes[..8] != V3_BLOCK_RESOLVE_INFO_V2_MAGIC
    {
        return Err("invalid BZV3RSV2 resolve info header".into());
    }
    let flags = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if (flags & !V3_BLOCK_RESOLVE_V2_KNOWN_FLAGS) != 0 {
        return Err(format!("BZV3RSV2 unknown flags {flags:#x}"));
    }
    let mut blockhash = [0u8; 32];
    blockhash.copy_from_slice(&bytes[12..44]);
    let mut previous_blockhash = [0u8; 32];
    previous_blockhash.copy_from_slice(&bytes[44..76]);
    let pubkey_count = u32::from_le_bytes(bytes[76..80].try_into().unwrap()) as usize;
    let blockhash_count = u32::from_le_bytes(bytes[80..84].try_into().unwrap()) as usize;
    let vote_hash_count = u32::from_le_bytes(bytes[84..88].try_into().unwrap()) as usize;
    let main_sig_bytes = u32::from_le_bytes(bytes[88..92].try_into().unwrap()) as usize;
    let vote_sig_bytes = u32::from_le_bytes(bytes[92..96].try_into().unwrap()) as usize;

    if pubkey_count > MAX_V3_BLOCK_RESOLVE_ENTRIES
        || blockhash_count > MAX_V3_BLOCK_RESOLVE_ENTRIES
        || vote_hash_count > MAX_V3_BLOCK_RESOLVE_ENTRIES
    {
        return Err("BZV3RSV2 entry count exceeds bound".into());
    }
    if main_sig_bytes > MAX_V3_BLOCK_RESOLVE_SIGNATURE_BYTES
        || (main_sig_bytes % 64) != 0
        || vote_sig_bytes > MAX_V3_BLOCK_RESOLVE_SIGNATURE_BYTES
        || (vote_sig_bytes % 64) != 0
        || main_sig_bytes.saturating_add(vote_sig_bytes) > MAX_V3_BLOCK_RESOLVE_SIGNATURE_BYTES
    {
        return Err("BZV3RSV2 signature byte length invalid or exceeds bound".into());
    }
    let pk_start = V3_BLOCK_RESOLVE_INFO_V2_HEADER_LEN;
    let pk_end = pk_start
        .checked_add(pubkey_count.checked_mul(32).ok_or("BZV3RSV2 overflow")?)
        .ok_or("BZV3RSV2 overflow")?;
    let bh_end = pk_end
        .checked_add(blockhash_count.checked_mul(32).ok_or("BZV3RSV2 overflow")?)
        .ok_or("BZV3RSV2 overflow")?;
    let vh_end = bh_end
        .checked_add(vote_hash_count.checked_mul(32).ok_or("BZV3RSV2 overflow")?)
        .ok_or("BZV3RSV2 overflow")?;
    let ms_end = vh_end
        .checked_add(main_sig_bytes)
        .ok_or("BZV3RSV2 overflow")?;
    let vs_end = ms_end
        .checked_add(vote_sig_bytes)
        .ok_or("BZV3RSV2 overflow")?;
    if vs_end != bytes.len() {
        return Err(format!(
            "BZV3RSV2 length {} differs from expected {vs_end}",
            bytes.len()
        ));
    }
    Ok(BorrowedV3BlockResolveInfoV2 {
        flags,
        blockhash,
        previous_blockhash,
        pubkey_count,
        pubkeys_raw: &bytes[pk_start..pk_end],
        blockhash_count,
        blockhashes_raw: &bytes[pk_end..bh_end],
        vote_hash_count,
        vote_hashes_raw: &bytes[bh_end..vh_end],
        main_signatures: &bytes[vh_end..ms_end],
        vote_signatures: &bytes[ms_end..vs_end],
    })
}

pub fn decode_v3_block_resolve_info_v2(bytes: &[u8]) -> Result<V3BlockResolveInfoV2, String> {
    let b = decode_v3_block_resolve_info_v2_borrowed(bytes)?;
    Ok(V3BlockResolveInfoV2 {
        flags: b.flags,
        blockhash: b.blockhash,
        previous_blockhash: b.previous_blockhash,
        pubkeys: b
            .pubkeys_raw
            .chunks_exact(32)
            .map(|c| c.try_into().unwrap())
            .collect(),
        blockhashes: b
            .blockhashes_raw
            .chunks_exact(32)
            .map(|c| c.try_into().unwrap())
            .collect(),
        vote_hashes: b
            .vote_hashes_raw
            .chunks_exact(32)
            .map(|c| c.try_into().unwrap())
            .collect(),
        main_signatures: b.main_signatures.to_vec(),
        vote_signatures: b.vote_signatures.to_vec(),
    })
}

/// Flatten sorted `ArchiveV2BlockAccessBlockhash` entries into the exact `f0.block_blockhash_ids`
/// order required by `BZV3RSV2`.
pub fn flatten_blockhashes_for_frame0_v6(
    f0: &crate::ArchiveV3Frame0V6,
    blockhashes: &[ArchiveV2BlockAccessBlockhash],
) -> Result<Vec<[u8; 32]>, String> {
    let mut out = Vec::with_capacity(f0.block_blockhash_ids.len());
    for &id in &f0.block_blockhash_ids {
        let pos = blockhashes
            .binary_search_by_key(&id, |e| e.id)
            .map_err(|_| format!("BZV3RSV2 missing blockhash id {id}"))?;
        out.push(blockhashes[pos].blockhash);
    }
    Ok(out)
}

/// Flatten sorted `ArchiveV2BlockAccessVoteHash` entries into the exact `f0.block_vote_refs`
/// order required by `BZV3RSV2`.
pub fn flatten_vote_hashes_for_frame0_v6(
    f0: &crate::ArchiveV3Frame0V6,
    vote_hashes: &[ArchiveV2BlockAccessVoteHash],
) -> Result<Vec<[u8; 32]>, String> {
    let mut out = Vec::with_capacity(f0.count_vote_hashes());
    for vref in &f0.block_vote_refs {
        let pos = vote_hashes
            .binary_search_by_key(&vref.block_id, |e| e.block_id)
            .map_err(|_| format!("BZV3RSV2 missing vote hash block_id {}", vref.block_id))?;
        let entry = &vote_hashes[pos];
        if (vref.presence_mask & 1) != 0 {
            out.push(entry.bank_hash.ok_or_else(|| {
                format!("BZV3RSV2 missing bank_hash for block_id {}", vref.block_id)
            })?);
        }
        if (vref.presence_mask & 2) != 0 {
            out.push(entry.block_id_hash.ok_or_else(|| {
                format!(
                    "BZV3RSV2 missing block_id_hash for block_id {}",
                    vref.block_id
                )
            })?);
        }
    }
    Ok(out)
}

impl<'a> BorrowedV3BlockResolveInfoV2<'a> {
    /// Extract flat `[7a]` (when `!include_votes`) or `[7a][7b]` (when `include_votes`) `[u8; 32]`
    /// pubkeys in exact 1-based local-ID order for `V3KeySource::Frame0Resolved`.
    pub fn resolve_tx_pubkeys_v6(
        &self,
        f0: &crate::ArchiveV3Frame0V6,
        include_votes: bool,
    ) -> Result<Vec<[u8; 32]>, String> {
        let k_main = f0.main_pubkey_ids.len();
        let k_vote = if include_votes && f0.has_vote_lane() {
            if !self.has_vote_pubkeys() && !f0.vote_only_pubkey_ids.is_empty() {
                return Err("BZV3RSV2 missing vote pubkeys required for include_votes=true".into());
            }
            f0.vote_only_pubkey_ids.len()
        } else {
            0
        };
        let need = k_main + k_vote;
        if self.pubkey_count < need {
            return Err(format!(
                "BZV3RSV2 pubkey_count {} < required tx pubkeys {need}",
                self.pubkey_count
            ));
        }
        let mut out = Vec::with_capacity(need);
        for chunk in self.pubkeys_raw[..need * 32].chunks_exact(32) {
            out.push(chunk.try_into().unwrap());
        }
        Ok(out)
    }

    /// Reconstruct a sorted `ArchiveV2BlockAccessBlob` from `BZV3RSV2` + `ArchiveV3Frame0V6`,
    /// interleaving `main_signatures` and `vote_signatures` via `f0.vote_bitmap` when
    /// `include_votes && f0.has_vote_lane()`.
    pub fn to_block_access_blob_v6(
        &self,
        f0: &crate::ArchiveV3Frame0V6,
        include_votes: bool,
    ) -> Result<ArchiveV2BlockAccessBlob, String> {
        let k_main = f0.main_pubkey_ids.len();
        let k_vote = if self.has_vote_pubkeys() {
            f0.vote_only_pubkey_ids.len()
        } else {
            0
        };
        let k_rew = if self.has_reward_pubkeys() {
            f0.reward_only_pubkey_ids.len()
        } else {
            0
        };
        let expected_pks = k_main + k_vote + k_rew;
        if self.pubkey_count != expected_pks {
            return Err(format!(
                "BZV3RSV2 pubkey_count {} differs from Frame 0 expected {expected_pks}",
                self.pubkey_count
            ));
        }
        if include_votes
            && f0.has_vote_lane()
            && !self.has_vote_pubkeys()
            && !f0.vote_only_pubkey_ids.is_empty()
        {
            return Err("BZV3RSV2 missing vote-only pubkeys for full decode".into());
        }

        let mut pubkeys = Vec::with_capacity(expected_pks);
        let mut pk_off = 0usize;
        for &id in &f0.main_pubkey_ids {
            let pk: [u8; 32] = self.pubkeys_raw[pk_off..pk_off + 32].try_into().unwrap();
            pubkeys.push(ArchiveV2BlockAccessPubkey { id, pubkey: pk });
            pk_off += 32;
        }
        if self.has_vote_pubkeys() {
            for &id in &f0.vote_only_pubkey_ids {
                let pk: [u8; 32] = self.pubkeys_raw[pk_off..pk_off + 32].try_into().unwrap();
                pubkeys.push(ArchiveV2BlockAccessPubkey { id, pubkey: pk });
                pk_off += 32;
            }
        }
        if self.has_reward_pubkeys() {
            for &id in &f0.reward_only_pubkey_ids {
                let pk: [u8; 32] = self.pubkeys_raw[pk_off..pk_off + 32].try_into().unwrap();
                pubkeys.push(ArchiveV2BlockAccessPubkey { id, pubkey: pk });
                pk_off += 32;
            }
        }
        pubkeys.sort_unstable_by_key(|e| e.id);

        if self.blockhash_count != f0.block_blockhash_ids.len() {
            return Err(format!(
                "BZV3RSV2 blockhash_count {} differs from Frame 0 {}",
                self.blockhash_count,
                f0.block_blockhash_ids.len()
            ));
        }
        let mut blockhashes = Vec::with_capacity(self.blockhash_count);
        for (idx, &id) in f0.block_blockhash_ids.iter().enumerate() {
            let off = idx * 32;
            blockhashes.push(ArchiveV2BlockAccessBlockhash {
                id,
                blockhash: self.blockhashes_raw[off..off + 32].try_into().unwrap(),
            });
        }

        let mut vote_hashes = Vec::new();
        if include_votes && f0.has_vote_lane() {
            let expected_vh = f0.count_vote_hashes();
            if self.vote_hash_count != expected_vh {
                return Err(format!(
                    "BZV3RSV2 vote_hash_count {} differs from Frame 0 expected {expected_vh}",
                    self.vote_hash_count
                ));
            }
            vote_hashes.reserve(f0.block_vote_refs.len());
            let mut vh_off = 0usize;
            for vref in &f0.block_vote_refs {
                let bank_hash = if (vref.presence_mask & 1) != 0 {
                    let h: [u8; 32] = self.vote_hashes_raw[vh_off..vh_off + 32]
                        .try_into()
                        .unwrap();
                    vh_off += 32;
                    Some(h)
                } else {
                    None
                };
                let block_id_hash = if (vref.presence_mask & 2) != 0 {
                    let h: [u8; 32] = self.vote_hashes_raw[vh_off..vh_off + 32]
                        .try_into()
                        .unwrap();
                    vh_off += 32;
                    Some(h)
                } else {
                    None
                };
                vote_hashes.push(ArchiveV2BlockAccessVoteHash {
                    block_id: vref.block_id,
                    bank_hash,
                    block_id_hash,
                });
            }
        }

        let expected_main_sig_bytes = (f0.main_sig_total() as usize)
            .checked_mul(64)
            .ok_or("BZV3RSV2 main_sig_bytes overflow")?;
        if self.main_signatures.len() != expected_main_sig_bytes {
            return Err(format!(
                "BZV3RSV2 main_signatures len {} differs from Frame 0 expected {expected_main_sig_bytes}",
                self.main_signatures.len()
            ));
        }

        let (signature_counts, signatures) = if include_votes && f0.has_vote_lane() {
            let expected_vote_sig_bytes = (f0.vote_sig_total() as usize)
                .checked_mul(64)
                .ok_or("BZV3RSV2 vote_sig_bytes overflow")?;
            if self.vote_signatures.len() != expected_vote_sig_bytes {
                return Err(format!(
                    "BZV3RSV2 vote_signatures len {} differs from Frame 0 expected {expected_vote_sig_bytes}",
                    self.vote_signatures.len()
                ));
            }
            let counts = f0.all_sig_counts_interleaved();
            let mut sigs =
                Vec::with_capacity(self.main_signatures.len() + self.vote_signatures.len());
            crate::interleave_sigs_by_vote_bitmap(
                self.main_signatures,
                self.vote_signatures,
                f0,
                &mut sigs,
            )?;
            (counts, sigs)
        } else {
            (f0.main_sig_counts.clone(), self.main_signatures.to_vec())
        };

        Ok(ArchiveV2BlockAccessBlob {
            version: WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
            flags: 0,
            blockhash: self.blockhash,
            previous_blockhash: self.previous_blockhash,
            signature_counts,
            signatures,
            pubkeys,
            blockhashes,
            vote_hashes,
        })
    }
}

#[cfg(test)]
mod v2_wire_tests {
    use super::*;

    #[test]
    fn bzv3frm2_and_bzv3rsv2_roundtrip_full_and_no_votes() {
        let f0 = crate::ArchiveV3Frame0V6 {
            slot: 345_600_100,
            f0_flags: crate::F0_V6_FLAG_HAS_VOTE_LANE,
            main_tx_count: 2,
            vote_tx_count: 1,
            max_main_id: 20,
            main_pubkey_ids: vec![5, 20],
            main_program_lids: vec![1],
            block_mints: vec![],
            max_vote_id: 30,
            vote_only_pubkey_ids: vec![10, 30],
            block_blockhash_ids: vec![1, 2],
            block_vote_refs: vec![crate::CompactVoteRef {
                block_id: 7,
                presence_mask: 3,
            }],
            main_sig_counts: vec![1, 2],
            vote_sig_counts: vec![1],
            vote_bitmap: vec![0b010],
            reward_only_pubkey_ids: vec![15],
        };
        let hdr = V3StoredFramesV2Header {
            slot: f0.slot,
            parent_slot: f0.slot - 1,
            block_time: Some(1_749_449_639),
            block_height: Some(323_810_930),
            f0_len: 10,
            f1a_len: 20,
            f2_len: 30,
            f1b_len: 40,
            f3_len: 50,
            c_zstd_len: 60,
            rewards_kind: crate::ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY,
            flags: V3_STORED_FRAMES_V2_FLAG_HAS_VOTE_LANE,
        };
        let mut frm = Vec::new();
        frm.extend_from_slice(&encode_v3_stored_frames_v2_header(&hdr).unwrap());
        frm.resize(frm.len() + hdr.payload_len().unwrap(), 0x55);
        assert!(is_v3_stored_frames_v2(&frm));
        assert_eq!(decode_v3_stored_frames_v2_header(&frm).unwrap(), hdr);

        let main_sigs = vec![0x11u8; 3 * 64];
        let vote_sigs = vec![0x22u8; 64];
        let rsv = encode_v3_block_resolve_info_v2_from_slices(
            V3_BLOCK_RESOLVE_V2_FLAG_HAS_VOTE_PUBKEYS | V3_BLOCK_RESOLVE_V2_FLAG_HAS_REWARD_PUBKEYS,
            [0xaa; 32],
            [0xbb; 32],
            &[[5; 32], [20; 32], [10; 32], [30; 32], [15; 32]],
            &[[0x01; 32], [0x02; 32]],
            &[[0xc1; 32], [0xc2; 32]],
            &main_sigs,
            &vote_sigs,
        )
        .unwrap();
        assert!(is_v3_block_resolve_info_v2(&rsv));
        let borrowed = decode_v3_block_resolve_info_v2_borrowed(&rsv).unwrap();
        assert_eq!(borrowed.pubkey_by_local_id(1), Some([5; 32]));
        assert_eq!(borrowed.pubkey_by_local_id(5), Some([15; 32]));
        let blob_full = borrowed.to_block_access_blob_v6(&f0, true).unwrap();
        assert_eq!(blob_full.pubkeys.len(), 5);
        assert_eq!(
            blob_full.pubkeys.iter().map(|p| p.id).collect::<Vec<_>>(),
            vec![5, 10, 15, 20, 30]
        );
        assert_eq!(blob_full.signature_counts, vec![1, 1, 2]);
        assert_eq!(&blob_full.signatures[0..64], &[0x11u8; 64]);
        assert_eq!(&blob_full.signatures[64..128], &[0x22u8; 64]);
        assert_eq!(&blob_full.signatures[128..256], &[0x11u8; 128]);
        assert_eq!(blob_full.vote_hashes.len(), 1);

        let blob_nv = borrowed.to_block_access_blob_v6(&f0, false).unwrap();
        assert_eq!(blob_nv.signature_counts, vec![1, 2]);
        assert_eq!(blob_nv.signatures, main_sigs);
        assert!(blob_nv.vote_hashes.is_empty());
    }

    #[test]
    fn expand_v6_elided_pubkeys_matches_full_array_and_rejects_truncation() {
        let f0 = crate::ArchiveV3Frame0V6 {
            slot: 345_600_100,
            f0_flags: crate::F0_V6_FLAG_HAS_VOTE_LANE,
            main_tx_count: 1,
            vote_tx_count: 1,
            max_main_id: 70_000,
            main_pubkey_ids: vec![1, 3, 65_536, 70_000],
            main_program_lids: vec![1],
            block_mints: vec![],
            max_vote_id: 80_000,
            vote_only_pubkey_ids: vec![2, 80_000],
            block_blockhash_ids: vec![1],
            block_vote_refs: vec![],
            main_sig_counts: vec![1],
            vote_sig_counts: vec![1],
            vote_bitmap: vec![0b10],
            reward_only_pubkey_ids: vec![4, 90_000],
        };
        let mut prefix = vec![0u8; 65_536 * 32];
        for id in [1usize, 2, 3, 4, 65_536] {
            let off = (id - 1) * 32;
            prefix[off..off + 4].copy_from_slice(&(id as u32).to_le_bytes());
        }
        let mut k70 = [0u8; 32];
        k70[0..4].copy_from_slice(&70_000u32.to_le_bytes());
        let mut k80 = [0u8; 32];
        k80[0..4].copy_from_slice(&80_000u32.to_le_bytes());
        let mut k90 = [0u8; 32];
        k90[0..4].copy_from_slice(&90_000u32.to_le_bytes());
        let mut cold = Vec::new();
        cold.extend_from_slice(&k70);
        cold.extend_from_slice(&k80);
        cold.extend_from_slice(&k90);

        let expanded = expand_v6_elided_pubkeys(&f0, true, true, 65_536, &prefix, &cold).unwrap();
        let ids_back: Vec<u32> = expanded
            .iter()
            .map(|k| u32::from_le_bytes(k[0..4].try_into().unwrap()))
            .collect();
        assert_eq!(ids_back, vec![1, 3, 65_536, 70_000, 2, 80_000, 4, 90_000]);

        // Truncated cold buffer fails closed
        assert!(expand_v6_elided_pubkeys(&f0, true, true, 65_536, &prefix, &cold[..64]).is_err());
        // Prefix dictionary too short for id 65_536 fails closed
        assert!(
            expand_v6_elided_pubkeys(&f0, true, true, 65_536, &prefix[..100 * 32], &cold).is_err()
        );
    }
}
