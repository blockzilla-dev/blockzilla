//! V3-native packed slot-resolution wire format (`BZV3RES1`).
//!
//! Content-negotiated on `GET /v1/block/{slot}` via `Accept: application/vnd.blockzilla.v3-slot-resolution`.
//! Compared to legacy `SlotResolutionV1`:
//! - Omits redundant 4-byte epoch `u32` pubkey IDs (saves ~20 KiB on `epoch-800`) and transmits a
//!   flat packed `[u8; 32]` array in exact ascending Frame-0 `block_pubkey_ids` order for zero-copy
//!   `Resolver::new_v3_local` indexing.
//! - Carries a 32-byte `refs_sha256` commitment over Frame 0's canonical reference sets so the
//!   Worker cryptographically verifies 100% membership equivalence against R2 Frame 0.
//! - Carries exact `frame0_compressed_len` + `slot_stored_lens: [u32; 3]` + `has_rewards_envelope`
//!   so `/block-lite` knows the exact byte span of `[Frame 0..=2]` without over-fetching Frame 3.
//! - Carries RLE `signature_counts` (~30–150 B instead of `2 * tx_count` B) so `/v3/signatures`
//!   never has to read `archive-v2-blocks.zstd`.

use crate::slot_references::{MAX_FAMILY_IDS, MAX_TRANSACTIONS, SlotReferences};
use crate::slot_resolution::{LocatorV1, MAX_RESOLUTION_BYTES};
use blockzilla_archive_v2::{
    ArchiveV2BlockAccessBlockhash, ArchiveV2BlockAccessVoteHash, ArchiveV3Frame0Context,
    ArchiveV3Frame0Header,
};
use blockzilla_primitives::{bounded_wincode_leb128_config, wincode_leb128_config};
use sha2::{Digest, Sha256};

pub const V3_RESOLUTION_CONTENT_TYPE: &str = "application/vnd.blockzilla.v3-slot-resolution";
pub const V3_RESOLUTION_MAGIC: &[u8; 8] = b"BZV3RES1";
pub const V3_RESOLUTION_V2_MAGIC: &[u8; 8] = b"BZV3RES2";
pub const V3_RANGE_RESOLUTION_CONTENT_TYPE: &str = "application/vnd.blockzilla.v3-slot-range";
pub const V3_RANGE_RESOLUTION_MAGIC: &[u8; 8] = b"BZR2\x01\x00\x00\x00";
pub const V3_RANGE_STREAM_CONTENT_TYPE: &str = "application/vnd.blockzilla.v3-block-range.v1";
pub const V3_RANGE_STREAM_MAGIC: &[u8; 8] = b"BZRNG1\x01\x00";
pub const V3_RANGE_MAX_COUNT: u32 = 64;
pub const V3_RANGE_MAX_R2_BYTES: u64 = 32 * 1024 * 1024;
pub const V3_RANGE_MAX_RES_BYTES: usize = 16 * 1024 * 1024;
pub const V3_BLOCKS_SHORT_NAME: &str = "blocks.zstd";
const V3_REFS_HASH_DOMAIN: &[u8; 8] = b"BZV3REF1";
const V3_V6_REFS_HASH_DOMAIN: &[u8; 8] = b"BZV3REF2";
const V3_V6_REFS_PREFIX_HASH_DOMAIN: &[u8; 8] = b"BZV3REF3";
const MAX_LOCATOR_BYTES: usize = 4096;

/// Canonical filename for a `4 GiB` single-part V3 block shard (`blocks-000.zstd ..`).
#[inline]
pub fn v3_blocks_shard_file_name(shard_id: u16) -> String {
    format!("blocks-{shard_id:03}.zstd")
}

/// Resolve the R2 object filename for a V3 block (sharded `blocks-NNN.zstd`, monolithic
/// `blocks.zstd`, or legacy `archive-v2-blocks.zstd`).
#[inline]
pub fn v3_blocks_file_name(
    blocks_short_name: bool,
    shard_id: Option<u16>,
) -> std::borrow::Cow<'static, str> {
    if let Some(id) = shard_id {
        std::borrow::Cow::Owned(v3_blocks_shard_file_name(id))
    } else if blocks_short_name {
        std::borrow::Cow::Borrowed(V3_BLOCKS_SHORT_NAME)
    } else {
        std::borrow::Cow::Borrowed(blockzilla_archive_v2::ARCHIVE_V2_BLOCKS_FILE)
    }
}

const FLAG_HAS_REWARDS_ENVELOPE: u8 = 1 << 0;
const FLAG_HAS_BLOCK_TIME: u8 = 1 << 1;
const FLAG_HAS_BLOCK_HEIGHT: u8 = 1 << 2;
const FLAG_INLINE_SIGNATURES: u8 = 1 << 3;
const FLAG_BLOCKS_SHORT_NAME: u8 = 1 << 4;
const FLAG_SHARDED_BLOCKS: u8 = 1 << 5;
const FLAG_INCOMPLETE_METADATA: u8 = 1 << 6;
const KNOWN_FLAGS: u8 = FLAG_HAS_REWARDS_ENVELOPE
    | FLAG_HAS_BLOCK_TIME
    | FLAG_HAS_BLOCK_HEIGHT
    | FLAG_INLINE_SIGNATURES
    | FLAG_BLOCKS_SHORT_NAME
    | FLAG_SHARDED_BLOCKS
    | FLAG_INCOMPLETE_METADATA;

/// Decoded, validated `BZV3RES1` packed resolution response.
#[derive(Debug, Clone)]
pub struct V3SlotResolutionV1 {
    pub locator: LocatorV1,
    /// Exact compressed byte length of Frame 0 inside R2 blocks object.
    pub frame0_compressed_len: u32,
    /// Exact compressed byte lengths of `[Frame 1, Frame 2, Frame 3]` inside R2 blocks object.
    pub slot_stored_lens: [u32; 3],
    pub has_rewards_envelope: bool,
    /// True for `BZSLOF3!` epochs where `signature_count * 64` raw signature bytes are appended
    /// immediately after Frame 3 inside `blocks.zstd` / `blocks-NNN.zstd` (0 `signatures.bin` GETs).
    pub inline_signatures: bool,
    /// True when the blocks object filename is `blocks.zstd` instead of `archive-v2-blocks.zstd`.
    pub blocks_short_name: bool,
    /// Optional `4 GiB` single-part shard index (`blocks-{id:03}.zstd`) for sharded `BZSLOF3!` epochs.
    pub shard_id: Option<u16>,
    /// True when the `BZSLOF3!` row sets `INCOMPLETE_METADATA` (row bit 27, `I6`/`X13`).
    pub incomplete_metadata: bool,
    pub block_time: Option<i64>,
    pub block_height: Option<u64>,
    pub reward_count: u32,
    /// SHA-256 commitment over `(slot, parent_slot, blockhash_id, previous_blockhash_id, tx_count,
    /// pubkeys, blockhashes, votes, signature_counts)`.
    pub refs_sha256: [u8; 32],
    pub signature_counts: Vec<u8>,
    /// Flat packed 32-byte pubkeys in exact ascending Frame-0 `block_pubkey_ids` order.
    pub pubkeys: Vec<[u8; 32]>,
    pub blockhashes: Vec<ArchiveV2BlockAccessBlockhash>,
    pub vote_hashes: Vec<ArchiveV2BlockAccessVoteHash>,
}

#[inline]
fn hash_u32_le_slice(h: &mut Sha256, slice: &[u32]) {
    if slice.is_empty() {
        return;
    }
    #[cfg(target_endian = "little")]
    {
        // SAFETY: `u32` has no padding bytes and on little-endian targets its in-memory
        // representation matches `to_le_bytes()` byte-for-byte.
        let bytes = unsafe {
            core::slice::from_raw_parts(slice.as_ptr().cast::<u8>(), std::mem::size_of_val(slice))
        };
        h.update(bytes);
    }
    #[cfg(not(target_endian = "little"))]
    {
        for &id in slice {
            h.update(id.to_le_bytes());
        }
    }
}

#[inline]
fn hash_i32_le_slice(h: &mut Sha256, slice: &[i32]) {
    if slice.is_empty() {
        return;
    }
    #[cfg(target_endian = "little")]
    {
        // SAFETY: `i32` has no padding bytes and on little-endian targets its in-memory
        // representation matches `to_le_bytes()` byte-for-byte.
        let bytes = unsafe {
            core::slice::from_raw_parts(slice.as_ptr().cast::<u8>(), std::mem::size_of_val(slice))
        };
        h.update(bytes);
    }
    #[cfg(not(target_endian = "little"))]
    {
        for &id in slice {
            h.update(id.to_le_bytes());
        }
    }
}

/// Compute the deterministic 32-byte SHA-256 commitment binding a `BZV3RES1` response to Frame 0's
/// exact sorted reference IDs and transaction signature counts.
pub fn compute_v3_refs_sha256(refs: &SlotReferences) -> [u8; 32] {
    let mut h = Sha256::new();
    let mut hdr = [0u8; 40];
    hdr[0..8].copy_from_slice(V3_REFS_HASH_DOMAIN);
    hdr[8..16].copy_from_slice(&refs.slot.to_le_bytes());
    hdr[16..24].copy_from_slice(&refs.parent_slot.to_le_bytes());
    hdr[24..28].copy_from_slice(&refs.blockhash_id.to_le_bytes());
    hdr[28..32].copy_from_slice(&refs.previous_blockhash_id.to_le_bytes());
    hdr[32..36].copy_from_slice(&(refs.signature_counts.len() as u32).to_le_bytes());
    hdr[36..40].copy_from_slice(&(refs.pubkeys.len() as u32).to_le_bytes());
    h.update(hdr);
    hash_u32_le_slice(&mut h, &refs.pubkeys);

    h.update((refs.blockhashes.len() as u32).to_le_bytes());
    hash_i32_le_slice(&mut h, &refs.blockhashes);

    h.update((refs.votes.len() as u32).to_le_bytes());
    let mut vbuf = [0u8; 510];
    let mut vpos = 0usize;
    for v in &refs.votes {
        if vpos + 5 > vbuf.len() {
            h.update(&vbuf[..vpos]);
            vpos = 0;
        }
        vbuf[vpos..vpos + 4].copy_from_slice(&v.block_id.to_le_bytes());
        vbuf[vpos + 4] = u8::from(v.bank_hash) | (u8::from(v.block_id_hash) << 1);
        vpos += 5;
    }
    if vpos > 0 {
        h.update(&vbuf[..vpos]);
    }

    h.update((refs.signature_counts.len() as u32).to_le_bytes());
    h.update(&refs.signature_counts);

    let out = h.finalize();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&out);
    digest
}

/// Compute the `BZV3REF1` SHA-256 commitment directly from a decoded V3 Frame 0 header and
/// per-transaction signature counts (no intermediate `SlotReferences` clone needed on Worker!).
pub fn compute_v3_refs_sha256_from_frame0(
    f0: &ArchiveV3Frame0Header,
    signature_counts: &[u8],
) -> Result<[u8; 32], String> {
    let cur = i32::try_from(f0.blockhash_id).map_err(|_| "current hash ID exceeds i32")?;
    let prev = if f0.slot == 0 {
        None
    } else if f0.blockhash_id == 0 && f0.previous_blockhash_id == 0 {
        Some(-1i32)
    } else {
        Some(i32::try_from(f0.previous_blockhash_id).map_err(|_| "previous hash ID exceeds i32")?)
    };

    // Match `build_v3_slot_references`: sorted unique blockhashes including `cur` and `prev`.
    let mut bhs: Vec<i32> = Vec::with_capacity(f0.block_blockhash_ids.len() + 2);
    bhs.extend_from_slice(&f0.block_blockhash_ids);
    if bhs.binary_search(&cur).is_err() {
        bhs.push(cur);
    }
    if let Some(p) = prev
        && bhs.binary_search(&p).is_err()
    {
        bhs.push(p);
    }
    bhs.sort_unstable();
    bhs.dedup();

    let all_pubkeys = f0.all_pubkey_ids_sorted();
    let mut h = Sha256::new();
    let mut hdr = [0u8; 40];
    hdr[0..8].copy_from_slice(V3_REFS_HASH_DOMAIN);
    hdr[8..16].copy_from_slice(&f0.slot.to_le_bytes());
    hdr[16..24].copy_from_slice(&f0.parent_slot.to_le_bytes());
    hdr[24..28].copy_from_slice(&f0.blockhash_id.to_le_bytes());
    hdr[28..32].copy_from_slice(&f0.previous_blockhash_id.to_le_bytes());
    hdr[32..36].copy_from_slice(&(signature_counts.len() as u32).to_le_bytes());
    hdr[36..40].copy_from_slice(&(all_pubkeys.len() as u32).to_le_bytes());
    h.update(hdr);
    hash_u32_le_slice(&mut h, &all_pubkeys);

    h.update((bhs.len() as u32).to_le_bytes());
    hash_i32_le_slice(&mut h, &bhs);

    h.update((f0.block_vote_refs.len() as u32).to_le_bytes());
    let mut vbuf = [0u8; 510];
    let mut vpos = 0usize;
    for v in &f0.block_vote_refs {
        if vpos + 5 > vbuf.len() {
            h.update(&vbuf[..vpos]);
            vpos = 0;
        }
        vbuf[vpos..vpos + 4].copy_from_slice(&v.block_id.to_le_bytes());
        vbuf[vpos + 4] = v.presence_mask;
        vpos += 5;
    }
    if vpos > 0 {
        h.update(&vbuf[..vpos]);
    }

    h.update((signature_counts.len() as u32).to_le_bytes());
    h.update(signature_counts);

    let out = h.finalize();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&out);
    Ok(digest)
}

impl V3SlotResolutionV1 {
    /// Object filename inside `epoch-{N}/` for this block's compressed frames
    /// (`blocks-NNN.zstd`, `blocks.zstd`, or legacy `archive-v2-blocks.zstd`).
    #[inline]
    pub fn blocks_file_name(&self) -> std::borrow::Cow<'static, str> {
        v3_blocks_file_name(self.blocks_short_name, self.shard_id)
    }

    /// External Frame 0 context for decoding stripped `BZV3 v4` Frame 0 headers from R2.
    pub fn frame0_context(&self) -> ArchiveV3Frame0Context {
        let bid = self.locator.hot.block_id;
        let hash_prefix = if self
            .blockhashes
            .binary_search_by_key(&(bid.saturating_add(1) as i32), |b| b.id)
            .ok()
            .is_some_and(|i| self.blockhashes[i].blockhash == self.locator.blockhash)
        {
            1u32
        } else {
            0u32
        };
        let blockhash_id = bid.saturating_add(hash_prefix);
        ArchiveV3Frame0Context {
            slot: self.locator.hot.slot,
            parent_slot: self.locator.parent_slot,
            blockhash_id,
            previous_blockhash_id: blockhash_id.saturating_sub(1),
            block_time: self.block_time,
            block_height: self.block_height,
            reward_count: self.reward_count,
            has_rewards_envelope: self.has_rewards_envelope,
            slot_stored_lens: self.slot_stored_lens,
        }
    }

    /// Exact byte span `[0 .. end)` of compressed frames `[F0..F3]` (excluding trailing inline sigs).
    #[inline]
    pub fn frames_only_len(&self) -> Result<usize, String> {
        (self.frame0_compressed_len as usize)
            .checked_add(self.slot_stored_lens[0] as usize)
            .and_then(|n| n.checked_add(self.slot_stored_lens[1] as usize))
            .and_then(|n| n.checked_add(self.slot_stored_lens[2] as usize))
            .ok_or_else(|| "V3 frames_only_len overflow".into())
    }

    /// Exact byte span `[0 .. end)` in R2 blocks object needed for `/block-lite`.
    #[inline]
    pub fn lite_needed_bytes(&self, include_rewards: bool) -> Result<usize, String> {
        let f0 = self.frame0_compressed_len as usize;
        let f1 = self.slot_stored_lens[0] as usize;
        let f2 = if include_rewards && self.has_rewards_envelope {
            self.slot_stored_lens[1] as usize
        } else {
            0
        };
        f0.checked_add(f1)
            .and_then(|n| n.checked_add(f2))
            .ok_or_else(|| "V3 lite_needed_bytes overflow".into())
    }

    /// Cryptographically verify that this packed resolution matches the R2 Frame 0 header
    /// (and `signature_counts`, which come directly from `f0` on `BZV3 v3` or Frame 1 on `v2`).
    pub fn verify_against_frame0(
        &self,
        f0: &ArchiveV3Frame0Header,
        signature_counts: &[u8],
    ) -> Result<(), String> {
        if f0.slot != self.locator.hot.slot
            || f0.parent_slot != self.locator.parent_slot
            || f0.tx_count != self.locator.hot.tx_count
            || f0.slot_stored_lens != self.slot_stored_lens
            || f0.has_rewards_envelope != self.has_rewards_envelope
            || f0.reward_count != self.reward_count
            || f0.block_time != self.block_time
            || f0.block_height != self.block_height
        {
            return Err("BZV3RES1 Frame 0 metadata differs from R2 Frame 0".into());
        }
        let expected_pubkey_count = f0.block_pubkey_ids.len() + f0.reward_only_pubkey_ids.len();
        if self.pubkeys.len() != expected_pubkey_count {
            return Err(format!(
                "BZV3RES1 pubkey count {} differs from R2 Frame 0 {}",
                self.pubkeys.len(),
                expected_pubkey_count
            ));
        }
        if self.signature_counts.as_slice() != signature_counts {
            return Err("BZV3RES1 signature_counts differ from R2 block".into());
        }
        let expected = compute_v3_refs_sha256_from_frame0(f0, signature_counts)?;
        if expected != self.refs_sha256 {
            return Err("BZV3RES1 refs_sha256 commitment differs from R2 Frame 0".into());
        }
        Ok(())
    }

    /// Encode into wire `BZV3RES1` bytes (validating frame geometry and ordering).
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let locator_bytes = wincode::config::serialize(&self.locator, wincode_leb128_config())
            .map_err(|e| format!("encode BZV3RES1 locator: {e}"))?;
        self.encode_with_locator_bytes(&locator_bytes)
    }

    /// Encode into wire `BZV3RES1` bytes reusing pre-serialized `locator_bytes`, avoiding a
    /// duplicate wincode serialization when the HTTP handler also emits `x-bz-foundation-locator`.
    pub fn encode_with_locator_bytes(&self, locator_bytes: &[u8]) -> Result<Vec<u8>, String> {
        let sig_bytes = if self.inline_signatures {
            u64::from(self.locator.hot.signature_count)
                .checked_mul(64)
                .ok_or("V3 inline signature bytes overflow")?
        } else {
            0
        };
        let expected_compressed = u64::from(self.frame0_compressed_len)
            .checked_add(u64::from(self.slot_stored_lens[0]))
            .and_then(|n| n.checked_add(u64::from(self.slot_stored_lens[1])))
            .and_then(|n| n.checked_add(u64::from(self.slot_stored_lens[2])))
            .and_then(|n| n.checked_add(sig_bytes))
            .ok_or("V3 frame lengths overflow")?;
        if expected_compressed != u64::from(self.locator.hot.compressed_len) {
            return Err(format!(
                "BZV3RES1 frame lengths sum ({expected_compressed}) != hot.compressed_len ({})",
                self.locator.hot.compressed_len
            ));
        }
        if self.signature_counts.len() != self.locator.hot.tx_count as usize
            || self.signature_counts.len() > MAX_TRANSACTIONS
        {
            return Err("BZV3RES1 signature_counts length differs from tx_count".into());
        }
        let sig_sum: u32 = self
            .signature_counts
            .iter()
            .try_fold(0u32, |acc, &n| acc.checked_add(u32::from(n)))
            .ok_or("BZV3RES1 signature sum overflow")?;
        if sig_sum != self.locator.hot.signature_count {
            return Err("BZV3RES1 signature count sum differs from hot row".into());
        }
        if self.pubkeys.len() > MAX_FAMILY_IDS
            || self.blockhashes.len() > MAX_FAMILY_IDS
            || self.vote_hashes.len() > MAX_FAMILY_IDS
        {
            return Err("BZV3RES1 table exceeds MAX_FAMILY_IDS".into());
        }
        if locator_bytes.is_empty() || locator_bytes.len() > MAX_LOCATOR_BYTES {
            return Err("BZV3RES1 locator exceeds MAX_LOCATOR_BYTES".into());
        }

        let est = 256
            + locator_bytes.len()
            + self.pubkeys.len() * 32
            + self.blockhashes.len() * 36
            + self.vote_hashes.len() * 69;
        let mut out = Vec::with_capacity(est);
        out.extend_from_slice(V3_RESOLUTION_MAGIC);
        out.extend_from_slice(&(locator_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(locator_bytes);

        out.extend_from_slice(&self.frame0_compressed_len.to_le_bytes());
        for len in self.slot_stored_lens {
            out.extend_from_slice(&len.to_le_bytes());
        }
        let mut flags = 0u8;
        if self.has_rewards_envelope {
            flags |= FLAG_HAS_REWARDS_ENVELOPE;
        }
        if self.block_time.is_some() {
            flags |= FLAG_HAS_BLOCK_TIME;
        }
        if self.block_height.is_some() {
            flags |= FLAG_HAS_BLOCK_HEIGHT;
        }
        if self.inline_signatures {
            flags |= FLAG_INLINE_SIGNATURES;
        }
        if self.blocks_short_name {
            flags |= FLAG_BLOCKS_SHORT_NAME;
        }
        if self.shard_id.is_some() {
            flags |= FLAG_SHARDED_BLOCKS;
        }
        if self.incomplete_metadata {
            flags |= FLAG_INCOMPLETE_METADATA;
        }
        out.push(flags);
        if let Some(shard_id) = self.shard_id {
            if shard_id >= crate::slot_index::SLOT_INDEX_V3_MAX_SHARDS {
                return Err("BZV3RES1 shard_id exceeds max shards".into());
            }
            out.extend_from_slice(&shard_id.to_le_bytes());
        }
        if let Some(t) = self.block_time {
            out.extend_from_slice(&t.to_le_bytes());
        }
        if let Some(h) = self.block_height {
            out.extend_from_slice(&h.to_le_bytes());
        }
        out.extend_from_slice(&self.reward_count.to_le_bytes());
        out.extend_from_slice(&self.refs_sha256);

        // Zero-allocation inline RLE signature_counts (backpatch `run_count` u32 in place).
        let run_count_pos = out.len();
        out.extend_from_slice(&0u32.to_le_bytes());
        let mut run_count = 0u32;
        let mut i = 0usize;
        let counts = self.signature_counts.as_slice();
        while i < counts.len() {
            let val = counts[i];
            let mut j = i + 1;
            while j < counts.len() && counts[j] == val {
                j += 1;
            }
            out.extend_from_slice(&((j - i) as u32).to_le_bytes());
            out.push(val);
            run_count += 1;
            i = j;
        }
        out[run_count_pos..run_count_pos + 4].copy_from_slice(&run_count.to_le_bytes());

        // Single bulk memcpy for flat packed pubkeys (32 B each, ascending Frame-0 ID order).
        out.extend_from_slice(&(self.pubkeys.len() as u32).to_le_bytes());
        if !self.pubkeys.is_empty() {
            // SAFETY: `[u8; 32]` has alignment 1 and no padding, so `&[[u8; 32]]` is contiguous
            // for `self.pubkeys.len() * 32` bytes.
            let flat = unsafe {
                core::slice::from_raw_parts(
                    self.pubkeys.as_ptr().cast::<u8>(),
                    self.pubkeys.len() * 32,
                )
            };
            out.extend_from_slice(flat);
        }

        // Sorted blockhashes
        out.extend_from_slice(&(self.blockhashes.len() as u32).to_le_bytes());
        for (idx, bh) in self.blockhashes.iter().enumerate() {
            if idx > 0 && bh.id <= self.blockhashes[idx - 1].id {
                return Err("BZV3RES1 blockhashes must be strictly ascending".into());
            }
            out.extend_from_slice(&bh.id.to_le_bytes());
            out.extend_from_slice(&bh.blockhash);
        }

        // Sorted vote hashes
        out.extend_from_slice(&(self.vote_hashes.len() as u32).to_le_bytes());
        for (idx, vh) in self.vote_hashes.iter().enumerate() {
            if idx > 0 && vh.block_id <= self.vote_hashes[idx - 1].block_id {
                return Err("BZV3RES1 vote_hashes must be strictly ascending".into());
            }
            let mask =
                u8::from(vh.bank_hash.is_some()) | (u8::from(vh.block_id_hash.is_some()) << 1);
            if mask == 0 {
                return Err("BZV3RES1 vote_hash entry must have at least one hash".into());
            }
            out.extend_from_slice(&vh.block_id.to_le_bytes());
            out.push(mask);
            if let Some(h) = vh.bank_hash {
                out.extend_from_slice(&h);
            }
            if let Some(h) = vh.block_id_hash {
                out.extend_from_slice(&h);
            }
        }

        if out.len() > MAX_RESOLUTION_BYTES {
            return Err("BZV3RES1 payload exceeds MAX_RESOLUTION_BYTES".into());
        }
        Ok(out)
    }

    /// Decode and strictly validate `BZV3RES1` wire bytes against expected `(source_prefix, generation, slot)`.
    pub fn decode_checked(
        bytes: &[u8],
        source_prefix: &str,
        generation: &str,
        slot: u64,
    ) -> Result<Self, String> {
        if bytes.len() > MAX_RESOLUTION_BYTES {
            return Err("BZV3RES1 payload exceeds MAX_RESOLUTION_BYTES".into());
        }
        let mut r = bytes;
        let magic = take_bytes(&mut r, 8)?;
        if magic != V3_RESOLUTION_MAGIC {
            return Err("invalid BZV3RES1 magic".into());
        }
        let loc_len = take_u32(&mut r)? as usize;
        if loc_len == 0 || loc_len > MAX_LOCATOR_BYTES {
            return Err("invalid BZV3RES1 locator length".into());
        }
        let loc_raw = take_bytes(&mut r, loc_len)?;
        let locator: LocatorV1 = wincode::config::deserialize_exact(
            loc_raw,
            bounded_wincode_leb128_config::<MAX_LOCATOR_BYTES>(),
        )
        .map_err(|e| format!("decode BZV3RES1 locator: {e}"))?;

        let frame0_compressed_len = take_u32(&mut r)?;
        let slot_stored_lens = [take_u32(&mut r)?, take_u32(&mut r)?, take_u32(&mut r)?];
        let flags = take_u8(&mut r)?;
        if (flags & !KNOWN_FLAGS) != 0 {
            return Err(format!("unknown BZV3RES1 flags {flags:#x}"));
        }
        let has_rewards_envelope = (flags & FLAG_HAS_REWARDS_ENVELOPE) != 0;
        let inline_signatures = (flags & FLAG_INLINE_SIGNATURES) != 0;
        let blocks_short_name = (flags & FLAG_BLOCKS_SHORT_NAME) != 0;
        let incomplete_metadata = (flags & FLAG_INCOMPLETE_METADATA) != 0;
        let shard_id = if (flags & FLAG_SHARDED_BLOCKS) != 0 {
            let id = take_u16(&mut r)?;
            if id >= crate::slot_index::SLOT_INDEX_V3_MAX_SHARDS {
                return Err("BZV3RES1 shard_id exceeds max shards".into());
            }
            Some(id)
        } else {
            None
        };

        locator.validate_with_options(source_prefix, generation, slot, inline_signatures)?;

        let sig_bytes = if inline_signatures {
            u64::from(locator.hot.signature_count)
                .checked_mul(64)
                .ok_or("BZV3RES1 inline signature bytes overflow")?
        } else {
            0
        };
        let total_comp = u64::from(frame0_compressed_len)
            .checked_add(u64::from(slot_stored_lens[0]))
            .and_then(|n| n.checked_add(u64::from(slot_stored_lens[1])))
            .and_then(|n| n.checked_add(u64::from(slot_stored_lens[2])))
            .and_then(|n| n.checked_add(sig_bytes))
            .ok_or("BZV3RES1 frame lengths overflow")?;
        if total_comp != u64::from(locator.hot.compressed_len) {
            return Err(format!(
                "BZV3RES1 frame lengths sum ({total_comp}) != hot.compressed_len ({})",
                locator.hot.compressed_len
            ));
        }
        let block_time = if (flags & FLAG_HAS_BLOCK_TIME) != 0 {
            Some(take_i64(&mut r)?)
        } else {
            None
        };
        let block_height = if (flags & FLAG_HAS_BLOCK_HEIGHT) != 0 {
            Some(take_u64(&mut r)?)
        } else {
            None
        };
        let reward_count = take_u32(&mut r)?;
        let refs_sha256: [u8; 32] = take_bytes(&mut r, 32)?.try_into().unwrap();

        let tx_expected = locator.hot.tx_count as usize;
        if tx_expected > MAX_TRANSACTIONS {
            return Err("BZV3RES1 tx_count exceeds MAX_TRANSACTIONS".into());
        }
        let run_count = take_u32(&mut r)? as usize;
        if run_count > tx_expected {
            return Err("BZV3RES1 signature RLE runs exceed tx_count".into());
        }
        let mut signature_counts = Vec::with_capacity(tx_expected);
        let mut sig_sum = 0u32;
        for _ in 0..run_count {
            let run_len = take_u32(&mut r)? as usize;
            let val = take_u8(&mut r)?;
            if run_len == 0 || signature_counts.len().saturating_add(run_len) > tx_expected {
                return Err("BZV3RES1 invalid signature RLE run".into());
            }
            sig_sum = sig_sum
                .checked_add(
                    (run_len as u32)
                        .checked_mul(u32::from(val))
                        .ok_or("sig overflow")?,
                )
                .ok_or("sig sum overflow")?;
            signature_counts.resize(signature_counts.len() + run_len, val);
        }
        if signature_counts.len() != tx_expected || sig_sum != locator.hot.signature_count {
            return Err("BZV3RES1 signature_counts do not match hot row".into());
        }

        let pk_count = take_u32(&mut r)? as usize;
        if pk_count > MAX_FAMILY_IDS {
            return Err("BZV3RES1 pubkey count exceeds bound".into());
        }
        let pk_bytes_len = pk_count
            .checked_mul(32)
            .ok_or("BZV3RES1 pubkey bytes overflow")?;
        let pk_raw = take_bytes(&mut r, pk_bytes_len)?;
        let mut pubkeys: Vec<[u8; 32]> = Vec::with_capacity(pk_count);
        if pk_bytes_len > 0 {
            // SAFETY: `pubkeys` has capacity for `pk_count` `[u8; 32]` elements (`pk_bytes_len`
            // contiguous bytes, alignment 1, no padding); `copy_nonoverlapping` initializes all of them.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    pk_raw.as_ptr(),
                    pubkeys.as_mut_ptr().cast::<u8>(),
                    pk_bytes_len,
                );
                pubkeys.set_len(pk_count);
            }
        }

        let bh_count = take_u32(&mut r)? as usize;
        if bh_count > MAX_FAMILY_IDS {
            return Err("BZV3RES1 blockhash count exceeds bound".into());
        }
        let mut blockhashes: Vec<ArchiveV2BlockAccessBlockhash> = Vec::with_capacity(bh_count);
        for idx in 0..bh_count {
            let id = take_i32(&mut r)?;
            let hash: [u8; 32] = take_bytes(&mut r, 32)?.try_into().unwrap();
            if idx > 0 && id <= blockhashes[idx - 1].id {
                return Err("BZV3RES1 blockhashes not strictly ascending".into());
            }
            blockhashes.push(ArchiveV2BlockAccessBlockhash {
                id,
                blockhash: hash,
            });
        }

        let vh_count = take_u32(&mut r)? as usize;
        if vh_count > MAX_FAMILY_IDS {
            return Err("BZV3RES1 vote_hash count exceeds bound".into());
        }
        let mut vote_hashes: Vec<ArchiveV2BlockAccessVoteHash> = Vec::with_capacity(vh_count);
        for idx in 0..vh_count {
            let block_id = take_u32(&mut r)?;
            let mask = take_u8(&mut r)?;
            if mask == 0 || (mask & !0x03) != 0 {
                return Err("BZV3RES1 invalid vote_hash mask".into());
            }
            if idx > 0 && block_id <= vote_hashes[idx - 1].block_id {
                return Err("BZV3RES1 vote_hashes not strictly ascending".into());
            }
            let bank_hash = if (mask & 1) != 0 {
                Some(take_bytes(&mut r, 32)?.try_into().unwrap())
            } else {
                None
            };
            let block_id_hash = if (mask & 2) != 0 {
                Some(take_bytes(&mut r, 32)?.try_into().unwrap())
            } else {
                None
            };
            vote_hashes.push(ArchiveV2BlockAccessVoteHash {
                block_id,
                bank_hash,
                block_id_hash,
            });
        }

        if !r.is_empty() {
            return Err(format!("BZV3RES1 has {} trailing bytes", r.len()));
        }

        Ok(Self {
            locator,
            frame0_compressed_len,
            slot_stored_lens,
            has_rewards_envelope,
            inline_signatures,
            blocks_short_name,
            shard_id,
            incomplete_metadata,
            block_time,
            block_height,
            reward_count,
            refs_sha256,
            signature_counts,
            pubkeys,
            blockhashes,
            vote_hashes,
        })
    }
}

// ---------------------------------------------------------------------------
// `BZV3RES2` — Packed Resolver Wire Format for `BZSLOF3! v4` + `BZV3 v6`
// ---------------------------------------------------------------------------

const V2_FLAG_HAS_BLOCK_TIME: u8 = 1 << 0;
const V2_FLAG_HAS_BLOCK_HEIGHT: u8 = 1 << 1;
const V2_FLAG_SHARDED_BLOCKS: u8 = 1 << 2;
const V2_FLAG_INCLUDE_VOTES: u8 = 1 << 3;
const V2_FLAG_INCLUDE_REWARDS: u8 = 1 << 4;
const V2_FLAG_BLOCKS_SHORT_NAME: u8 = 1 << 5;
const V2_FLAG_INCLUDE_VOTE_PUBKEYS: u8 = 1 << 6;
const V2_FLAG_CONSENSUS_ONLY: u8 = 1 << 7;
const V2_KNOWN_FLAGS: u8 = V2_FLAG_HAS_BLOCK_TIME
    | V2_FLAG_HAS_BLOCK_HEIGHT
    | V2_FLAG_SHARDED_BLOCKS
    | V2_FLAG_INCLUDE_VOTES
    | V2_FLAG_INCLUDE_REWARDS
    | V2_FLAG_BLOCKS_SHORT_NAME
    | V2_FLAG_INCLUDE_VOTE_PUBKEYS
    | V2_FLAG_CONSENSUS_ONLY;

/// Compute the deterministic 32-byte `BZV3REF2` SHA-256 commitment binding a `BZV3RES2` response
/// to `BZV3 v6` Frame 0 + `BZSLOF3! v4` context and exact partial resolution flags.
pub fn compute_v6_refs_sha256_from_frame0(
    f0: &blockzilla_archive_v2::ArchiveV3Frame0V6,
    ctx: &blockzilla_archive_v2::V6BlockContext,
    include_votes: bool,
    include_rewards: bool,
) -> [u8; 32] {
    compute_v6_refs_sha256_from_frame0_ex(
        f0,
        ctx,
        include_votes,
        include_votes,
        include_rewards,
        false,
    )
}

/// Extended `BZV3REF2` SHA-256 commitment supporting:
/// - `include_vote_pubkeys` decoupled from `include_votes` (so `?votes=false&rewards=true` on
///   TowerBFT epochs can resolve leader fee-reward pubkeys in `[7b]` without fetching Frame `C`
///   or `vote_hash_registry.bin`), and
/// - `consensus_only` (skips `[7a]/[7b]/[7c]` pubkeys and `blockhashes` completely for `?mode=consensus`).
pub fn compute_v6_refs_sha256_from_frame0_ex(
    f0: &blockzilla_archive_v2::ArchiveV3Frame0V6,
    ctx: &blockzilla_archive_v2::V6BlockContext,
    include_votes: bool,
    include_vote_pubkeys: bool,
    include_rewards: bool,
    consensus_only: bool,
) -> [u8; 32] {
    compute_v6_refs_sha256_from_frame0_with_prefix(
        f0,
        ctx,
        include_votes,
        include_vote_pubkeys,
        include_rewards,
        consensus_only,
        0,
    )
}

/// Extended `BZV3REF2`/`BZV3REF3` SHA-256 commitment supporting optional hot-prefix pubkey elision
/// (`prefix_limit = 65_536`). When `prefix_limit == 0`, output is byte-identical to `BZV3REF2`.
#[allow(clippy::too_many_arguments)]
pub fn compute_v6_refs_sha256_from_frame0_with_prefix(
    f0: &blockzilla_archive_v2::ArchiveV3Frame0V6,
    ctx: &blockzilla_archive_v2::V6BlockContext,
    include_votes: bool,
    include_vote_pubkeys: bool,
    include_rewards: bool,
    consensus_only: bool,
    prefix_limit: u32,
) -> [u8; 32] {
    let eff_vote_pks = !consensus_only && (include_votes || include_vote_pubkeys);
    let extra_vote_pks_flag = u8::from(eff_vote_pks && !include_votes);
    let mut h = Sha256::new();
    if prefix_limit > 0 {
        h.update(V3_V6_REFS_PREFIX_HASH_DOMAIN);
        h.update(prefix_limit.to_le_bytes());
    } else {
        h.update(V3_V6_REFS_HASH_DOMAIN);
    }
    h.update(ctx.slot.to_le_bytes());
    h.update(ctx.parent_slot.to_le_bytes());
    h.update(ctx.blockhash_id.to_le_bytes());
    h.update(ctx.previous_blockhash_id.to_le_bytes());
    h.update([
        ctx.rewards_kind,
        u8::from(ctx.has_vote_lane)
            | (u8::from(ctx.has_consensus_meta) << 1)
            | (u8::from(include_votes) << 2)
            | (u8::from(include_rewards) << 3)
            | (extra_vote_pks_flag << 4)
            | (u8::from(consensus_only) << 5),
    ]);
    h.update(f0.main_tx_count.to_le_bytes());
    h.update(f0.vote_tx_count.to_le_bytes());
    if consensus_only {
        h.update(0u32.to_le_bytes());
        h.update(0u32.to_le_bytes());
        h.update(0u32.to_le_bytes());
        h.update(0u32.to_le_bytes());
    } else {
        h.update((f0.main_pubkey_ids.len() as u32).to_le_bytes());
        hash_u32_le_slice(&mut h, &f0.main_pubkey_ids);
        if eff_vote_pks {
            h.update((f0.vote_only_pubkey_ids.len() as u32).to_le_bytes());
            hash_u32_le_slice(&mut h, &f0.vote_only_pubkey_ids);
        } else {
            h.update(0u32.to_le_bytes());
        }
        if include_rewards {
            h.update((f0.reward_only_pubkey_ids.len() as u32).to_le_bytes());
            hash_u32_le_slice(&mut h, &f0.reward_only_pubkey_ids);
        } else {
            h.update(0u32.to_le_bytes());
        }
        h.update((f0.block_blockhash_ids.len() as u32).to_le_bytes());
        hash_i32_le_slice(&mut h, &f0.block_blockhash_ids);
    }
    if include_votes {
        h.update((f0.block_vote_refs.len() as u32).to_le_bytes());
        let mut vbuf = [0u8; 510];
        let mut vpos = 0usize;
        for v in &f0.block_vote_refs {
            if vpos + 5 > vbuf.len() {
                h.update(&vbuf[..vpos]);
                vpos = 0;
            }
            vbuf[vpos..vpos + 4].copy_from_slice(&v.block_id.to_le_bytes());
            vbuf[vpos + 4] = v.presence_mask;
            vpos += 5;
        }
        if vpos > 0 {
            h.update(&vbuf[..vpos]);
        }
    } else {
        h.update(0u32.to_le_bytes());
    }
    h.update((f0.main_sig_counts.len() as u32).to_le_bytes());
    h.update(&f0.main_sig_counts);
    h.update((f0.vote_sig_counts.len() as u32).to_le_bytes());
    h.update(&f0.vote_sig_counts);
    h.update((f0.vote_bitmap.len() as u32).to_le_bytes());
    h.update(&f0.vote_bitmap);
    h.finalize().into()
}

/// Decoded, validated `BZV3RES2` packed resolution response for `BZSLOF3! v4` + `BZV3 v6`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V3SlotResolutionV2 {
    pub locator: LocatorV1,
    pub f0_len: u32,
    pub f1a_len: u32,
    pub f2_len: u32,
    pub f1b_len: u32,
    pub f3_len: u32,
    pub c_len: u32,
    pub rewards_kind: u8,
    /// `BZSLOF3! v4` row flags (`bit 0 = HAS_VOTE_LANE`, `bit 1 = HAS_CONSENSUS_META`,
    /// `bit 2 = INCOMPLETE_METADATA`).
    pub row_flags: u8,
    pub main_sig_units: u32,
    pub vote_sig_count: u32,
    pub shard_id: Option<u16>,
    pub blocks_short_name: bool,
    pub include_votes: bool,
    pub include_vote_pubkeys: bool,
    pub include_rewards: bool,
    pub consensus_only: bool,
    pub block_time: Option<i64>,
    pub block_height: Option<u64>,
    pub refs_sha256: [u8; 32],
    /// Flat `[u8; 32]` pubkeys in exact `BZV3 v6` local-ID order `[7a][7b?][7c?]`:
    /// `lid >= 1` indexes `pubkeys[lid - 1]` in O(1) with zero remapping!
    pub pubkeys: Vec<[u8; 32]>,
    /// Flat `[u8; 32]` blockhashes in exact `f0.block_blockhash_ids` order.
    pub blockhashes: Vec<[u8; 32]>,
    /// Flat `[u8; 32]` vote hashes in exact `f0.block_vote_refs` order (empty when `!include_votes`).
    pub vote_hashes: Vec<[u8; 32]>,
}

/// Zero-copy dispatch for `BZV3RES1` (v3/v4/v5) vs `BZV3RES2` (v4/v6) backed directly by
/// the owned wire `Vec<u8>` (0 intermediate `Vec<[u8; 32]>` copies on `BZV3RES2`).
#[derive(Debug, Clone)]
pub enum AnyV3SlotResolutionRaw {
    V1(V3SlotResolutionV1),
    V2(V3SlotResolutionV2Raw),
}

impl AnyV3SlotResolutionRaw {
    pub fn decode_checked(
        bytes: Vec<u8>,
        source_prefix: &str,
        generation: &str,
        slot: u64,
    ) -> Result<Self, String> {
        Self::decode_checked_with_prefix(bytes, source_prefix, generation, slot, 0)
    }

    pub fn decode_checked_with_prefix(
        bytes: Vec<u8>,
        source_prefix: &str,
        generation: &str,
        slot: u64,
        prefix_limit: u32,
    ) -> Result<Self, String> {
        if bytes.len() >= 8 && &bytes[..8] == V3_RESOLUTION_V2_MAGIC {
            V3SlotResolutionV2Raw::decode_checked_with_prefix(
                bytes,
                source_prefix,
                generation,
                slot,
                prefix_limit,
            )
            .map(Self::V2)
        } else {
            if prefix_limit != 0 {
                return Err("BZV3RES1 does not support hot-prefix pubkey elision".into());
            }
            V3SlotResolutionV1::decode_checked(&bytes, source_prefix, generation, slot)
                .map(Self::V1)
        }
    }

    #[inline]
    pub fn locator(&self) -> &LocatorV1 {
        match self {
            Self::V1(r) => &r.locator,
            Self::V2(r) => &r.locator,
        }
    }
}

/// Dispatches self-describing `BZV3RES1` (v3/v4/v5) vs `BZV3RES2` (v4/v6) on magic bytes.
#[derive(Debug, Clone)]
pub enum AnyV3SlotResolution {
    V1(V3SlotResolutionV1),
    V2(V3SlotResolutionV2),
}

impl AnyV3SlotResolution {
    pub fn decode_checked(
        bytes: &[u8],
        source_prefix: &str,
        generation: &str,
        slot: u64,
    ) -> Result<Self, String> {
        if bytes.len() >= 8 && &bytes[..8] == V3_RESOLUTION_V2_MAGIC {
            V3SlotResolutionV2::decode_checked(bytes, source_prefix, generation, slot).map(Self::V2)
        } else {
            V3SlotResolutionV1::decode_checked(bytes, source_prefix, generation, slot).map(Self::V1)
        }
    }

    #[inline]
    pub fn locator(&self) -> &LocatorV1 {
        match self {
            Self::V1(r) => &r.locator,
            Self::V2(r) => &r.locator,
        }
    }
}

impl V3SlotResolutionV2 {
    #[inline]
    pub fn blocks_file_name(&self) -> std::borrow::Cow<'static, str> {
        v3_blocks_file_name(self.blocks_short_name, self.shard_id)
    }

    #[inline]
    pub const fn has_vote_lane(&self) -> bool {
        (self.row_flags & crate::slot_index::SLOT_INDEX_V4_ROW_FLAG_HAS_VOTE_LANE) != 0
    }

    #[inline]
    pub const fn has_consensus_meta(&self) -> bool {
        (self.row_flags & crate::slot_index::SLOT_INDEX_V4_ROW_FLAG_HAS_CONSENSUS_META) != 0
    }

    #[inline]
    pub const fn incomplete_metadata(&self) -> bool {
        (self.row_flags & crate::slot_index::SLOT_INDEX_V4_ROW_FLAG_INCOMPLETE_METADATA) != 0
    }

    #[inline]
    pub fn frames_only_len(&self) -> Result<usize, String> {
        (self.f0_len as usize)
            .checked_add(self.f1a_len as usize)
            .and_then(|n| n.checked_add(self.f2_len as usize))
            .and_then(|n| n.checked_add(self.f1b_len as usize))
            .and_then(|n| n.checked_add(self.f3_len as usize))
            .ok_or_else(|| "BZV3RES2 frames_only_len overflow".into())
    }

    #[inline]
    pub fn main_sigs_bytes(&self) -> Result<usize, String> {
        (self.main_sig_units as usize)
            .checked_mul(64)
            .ok_or_else(|| "BZV3RES2 main_sigs_bytes overflow".into())
    }

    /// Exact `[0 .. main_end)` prefix for 1-GET `votes=false` fetch.
    #[inline]
    pub fn main_end(&self) -> Result<usize, String> {
        self.frames_only_len()?
            .checked_add(self.main_sigs_bytes()?)
            .ok_or_else(|| "BZV3RES2 main_end overflow".into())
    }

    /// Exact `[0 .. f0 + f1a + f2)` prefix for 1-GET `mode=state` fetch.
    #[inline]
    pub fn f0_f1a_f2_len(&self) -> Result<usize, String> {
        (self.f0_len as usize)
            .checked_add(self.f1a_len as usize)
            .and_then(|n| n.checked_add(self.f2_len as usize))
            .ok_or_else(|| "BZV3RES2 f0_f1a_f2_len overflow".into())
    }

    #[inline]
    pub fn total_span_len(&self) -> Result<usize, String> {
        self.main_end()?
            .checked_add(self.c_len as usize)
            .ok_or_else(|| "BZV3RES2 total_span_len overflow".into())
    }

    pub fn block_context(&self) -> blockzilla_archive_v2::V6BlockContext {
        let blockhash_id = self.locator.hot.block_id.saturating_add(1);
        blockzilla_archive_v2::V6BlockContext {
            slot: self.locator.hot.slot,
            parent_slot: self.locator.parent_slot,
            blockhash_id,
            previous_blockhash_id: blockhash_id.saturating_sub(1),
            block_time: self.block_time,
            block_height: self.block_height,
            rewards_kind: self.rewards_kind,
            has_vote_lane: self.has_vote_lane(),
            has_consensus_meta: self.has_consensus_meta(),
        }
    }

    #[inline]
    pub const fn has_vote_pubkeys(&self) -> bool {
        !self.consensus_only && (self.include_votes || self.include_vote_pubkeys)
    }

    pub fn verify_against_frame0_v6(
        &self,
        f0: &blockzilla_archive_v2::ArchiveV3Frame0V6,
    ) -> Result<(), String> {
        let ctx = self.block_context();
        if f0.slot != ctx.slot {
            return Err("BZV3RES2 Frame 0 slot differs from locator".into());
        }
        if f0.has_vote_lane() != self.has_vote_lane() {
            return Err("BZV3RES2 Frame 0 vote-lane flag differs from row_flags".into());
        }
        if f0.main_sig_total() != self.main_sig_units {
            return Err("BZV3RES2 Frame 0 main_sig_total differs from main_sig_units".into());
        }
        if f0.vote_sig_total() != self.vote_sig_count {
            return Err("BZV3RES2 Frame 0 vote_sig_total differs from vote_sig_count".into());
        }
        let eff_vote_pks = self.has_vote_pubkeys();
        let expected_pks = if self.consensus_only {
            0
        } else {
            f0.main_pubkey_ids.len()
                + if eff_vote_pks {
                    f0.vote_only_pubkey_ids.len()
                } else {
                    0
                }
                + if self.include_rewards {
                    f0.reward_only_pubkey_ids.len()
                } else {
                    0
                }
        };
        if self.pubkeys.len() != expected_pks {
            return Err(format!(
                "BZV3RES2 pubkey count {} differs from Frame 0 expected {expected_pks}",
                self.pubkeys.len()
            ));
        }
        let expected_bhs = if self.consensus_only {
            0
        } else {
            f0.block_blockhash_ids.len()
        };
        if self.blockhashes.len() != expected_bhs {
            return Err("BZV3RES2 blockhash count differs from Frame 0".into());
        }
        let expected_vhs = if self.include_votes {
            f0.count_vote_hashes()
        } else {
            0
        };
        if self.vote_hashes.len() != expected_vhs {
            return Err("BZV3RES2 vote_hash count differs from Frame 0".into());
        }
        let expected_sha = compute_v6_refs_sha256_from_frame0_ex(
            f0,
            &ctx,
            self.include_votes,
            eff_vote_pks,
            self.include_rewards,
            self.consensus_only,
        );
        if expected_sha != self.refs_sha256 {
            return Err("BZV3RES2 refs_sha256 commitment differs from R2 Frame 0".into());
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let locator_bytes = wincode::config::serialize(&self.locator, wincode_leb128_config())
            .map_err(|e| format!("encode BZV3RES2 locator: {e}"))?;
        self.encode_with_locator_bytes(&locator_bytes)
    }

    /// Write the validated `BZV3RES2` header + `locator_bytes` + `refs_sha256` directly into `out`,
    /// returning the exact total wire byte length expected once `[pk_len|pks][bh_len|bhs][vh_len|vhs]`
    /// are appended. Used by `bz-2` to assemble `BZV3RES2` in ONE single buffer with zero intermediate
    /// `Vec<[u8; 32]>` copies!
    #[allow(clippy::too_many_arguments)]
    pub fn write_wire_header_into(
        out: &mut Vec<u8>,
        locator_bytes: &[u8],
        compressed_len: u32,
        f0_len: u32,
        f1a_len: u32,
        f2_len: u32,
        f1b_len: u32,
        f3_len: u32,
        c_len: u32,
        main_sig_units: u32,
        vote_sig_count: u32,
        rewards_kind: u8,
        row_flags: u8,
        shard_id: Option<u16>,
        blocks_short_name: bool,
        include_votes: bool,
        include_vote_pubkeys: bool,
        include_rewards: bool,
        consensus_only: bool,
        block_time: Option<i64>,
        block_height: Option<u64>,
        refs_sha256: &[u8; 32],
        pk_count: usize,
        bh_count: usize,
        vh_count: usize,
    ) -> Result<usize, String> {
        let total_span = (f0_len as usize)
            .checked_add(f1a_len as usize)
            .and_then(|n| n.checked_add(f2_len as usize))
            .and_then(|n| n.checked_add(f1b_len as usize))
            .and_then(|n| n.checked_add(f3_len as usize))
            .and_then(|n| n.checked_add((main_sig_units as usize).checked_mul(64)?))
            .and_then(|n| n.checked_add(c_len as usize))
            .ok_or("BZV3RES2 total_span overflow")?;
        if total_span != compressed_len as usize {
            return Err(format!(
                "BZV3RES2 span sum ({total_span}) != hot.compressed_len ({compressed_len})"
            ));
        }
        if rewards_kind > crate::slot_index::SLOT_INDEX_V3_REWARDS_NONEMPTY {
            return Err(format!("BZV3RES2 invalid rewards_kind {rewards_kind}"));
        }
        if (row_flags & !crate::slot_index::SLOT_INDEX_V4_KNOWN_ROW_FLAGS) != 0 {
            return Err(format!("BZV3RES2 unknown row_flags {row_flags:#x}"));
        }
        if pk_count > MAX_FAMILY_IDS || bh_count > MAX_FAMILY_IDS || vh_count > MAX_FAMILY_IDS {
            return Err("BZV3RES2 table exceeds MAX_FAMILY_IDS".into());
        }
        if locator_bytes.is_empty() || locator_bytes.len() > MAX_LOCATOR_BYTES {
            return Err("BZV3RES2 locator exceeds MAX_LOCATOR_BYTES".into());
        }
        if let Some(sid) = shard_id
            && sid >= crate::slot_index::SLOT_INDEX_V3_MAX_SHARDS
        {
            return Err("BZV3RES2 shard_id exceeds max shards".into());
        }
        let fixed_opt = usize::from(shard_id.is_some()) * 2
            + usize::from(block_time.is_some()) * 8
            + usize::from(block_height.is_some()) * 8;
        let header_len = 8 + 4 + locator_bytes.len() + 32 + 3 + fixed_opt + 32;
        let arrays_len = 12usize
            .checked_add(
                pk_count
                    .checked_add(bh_count)
                    .and_then(|n| n.checked_add(vh_count))
                    .and_then(|n| n.checked_mul(32))
                    .ok_or("BZV3RES2 arrays byte length overflow")?,
            )
            .ok_or("BZV3RES2 total byte length overflow")?;
        let total_len = header_len
            .checked_add(arrays_len)
            .ok_or("BZV3RES2 total byte length overflow")?;
        if total_len > MAX_RESOLUTION_BYTES {
            return Err("BZV3RES2 payload exceeds MAX_RESOLUTION_BYTES".into());
        }
        out.reserve(total_len);
        out.extend_from_slice(V3_RESOLUTION_V2_MAGIC);
        out.extend_from_slice(&(locator_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(locator_bytes);
        out.extend_from_slice(&f0_len.to_le_bytes());
        out.extend_from_slice(&f1a_len.to_le_bytes());
        out.extend_from_slice(&f2_len.to_le_bytes());
        out.extend_from_slice(&f1b_len.to_le_bytes());
        out.extend_from_slice(&f3_len.to_le_bytes());
        out.extend_from_slice(&c_len.to_le_bytes());
        out.extend_from_slice(&main_sig_units.to_le_bytes());
        out.extend_from_slice(&vote_sig_count.to_le_bytes());
        out.push(rewards_kind);
        out.push(row_flags);
        let mut flags = 0u8;
        if block_time.is_some() {
            flags |= V2_FLAG_HAS_BLOCK_TIME;
        }
        if block_height.is_some() {
            flags |= V2_FLAG_HAS_BLOCK_HEIGHT;
        }
        if shard_id.is_some() {
            flags |= V2_FLAG_SHARDED_BLOCKS;
        }
        if include_votes {
            flags |= V2_FLAG_INCLUDE_VOTES;
        }
        if include_vote_pubkeys && !include_votes && !consensus_only {
            flags |= V2_FLAG_INCLUDE_VOTE_PUBKEYS;
        }
        if include_rewards {
            flags |= V2_FLAG_INCLUDE_REWARDS;
        }
        if blocks_short_name {
            flags |= V2_FLAG_BLOCKS_SHORT_NAME;
        }
        if consensus_only {
            flags |= V2_FLAG_CONSENSUS_ONLY;
        }
        out.push(flags);
        if let Some(sid) = shard_id {
            out.extend_from_slice(&sid.to_le_bytes());
        }
        if let Some(t) = block_time {
            out.extend_from_slice(&t.to_le_bytes());
        }
        if let Some(h) = block_height {
            out.extend_from_slice(&h.to_le_bytes());
        }
        out.extend_from_slice(refs_sha256);
        Ok(total_len)
    }

    pub fn encode_with_locator_bytes(&self, locator_bytes: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        Self::write_wire_header_into(
            &mut out,
            locator_bytes,
            self.locator.hot.compressed_len,
            self.f0_len,
            self.f1a_len,
            self.f2_len,
            self.f1b_len,
            self.f3_len,
            self.c_len,
            self.main_sig_units,
            self.vote_sig_count,
            self.rewards_kind,
            self.row_flags,
            self.shard_id,
            self.blocks_short_name,
            self.include_votes,
            self.include_vote_pubkeys,
            self.include_rewards,
            self.consensus_only,
            self.block_time,
            self.block_height,
            &self.refs_sha256,
            self.pubkeys.len(),
            self.blockhashes.len(),
            self.vote_hashes.len(),
        )?;
        for slice in [&self.pubkeys, &self.blockhashes, &self.vote_hashes] {
            out.extend_from_slice(&(slice.len() as u32).to_le_bytes());
            if !slice.is_empty() {
                let flat = unsafe {
                    core::slice::from_raw_parts(slice.as_ptr().cast::<u8>(), slice.len() * 32)
                };
                out.extend_from_slice(flat);
            }
        }
        Ok(out)
    }

    pub fn decode_checked(
        bytes: &[u8],
        source_prefix: &str,
        generation: &str,
        slot: u64,
    ) -> Result<Self, String> {
        let raw =
            V3SlotResolutionV2Raw::decode_checked(bytes.to_vec(), source_prefix, generation, slot)?;
        Ok(raw.to_owned_v2())
    }
}

/// Zero-copy validated `BZV3RES2` view backed directly by the raw wire buffer (`Vec<u8>`).
///
/// Eliminates all intermediate `Vec<[u8; 32]>` allocations and copies on Cloudflare Workers:
/// `.bin` streams the validated `[pubkeys][blockhashes][vote_hashes]` slices verbatim into
/// `BZV3RSV2` with zero reindexing and zero copies, while `.json` reads `&[[u8; 32]]` in O(1)
/// directly from the wire buffer (`align_of::<[u8; 32]>() == 1`).
#[derive(Debug, Clone)]
pub struct V3SlotResolutionV2Raw {
    pub locator: LocatorV1,
    pub f0_len: u32,
    pub f1a_len: u32,
    pub f2_len: u32,
    pub f1b_len: u32,
    pub f3_len: u32,
    pub c_len: u32,
    pub rewards_kind: u8,
    pub row_flags: u8,
    pub main_sig_units: u32,
    pub vote_sig_count: u32,
    pub shard_id: Option<u16>,
    pub blocks_short_name: bool,
    pub include_votes: bool,
    pub include_vote_pubkeys: bool,
    pub include_rewards: bool,
    pub consensus_only: bool,
    pub block_time: Option<i64>,
    pub block_height: Option<u64>,
    pub refs_sha256: [u8; 32],
    /// Non-zero (e.g. `65_536`) when `bz-2` elided hot-prefix pubkeys (`1..=prefix_limit`)
    /// from `pubkeys_raw` and bound `prefix_limit` into `refs_sha256` (`BZV3REF3`).
    pub prefix_limit: u32,
    wire: Vec<u8>,
    pubkeys_range: core::ops::Range<usize>,
    blockhashes_range: core::ops::Range<usize>,
    vote_hashes_range: core::ops::Range<usize>,
}

impl V3SlotResolutionV2Raw {
    #[inline]
    pub fn blocks_file_name(&self) -> std::borrow::Cow<'static, str> {
        v3_blocks_file_name(self.blocks_short_name, self.shard_id)
    }

    #[inline]
    pub const fn has_vote_lane(&self) -> bool {
        (self.row_flags & crate::slot_index::SLOT_INDEX_V4_ROW_FLAG_HAS_VOTE_LANE) != 0
    }

    #[inline]
    pub const fn has_consensus_meta(&self) -> bool {
        (self.row_flags & crate::slot_index::SLOT_INDEX_V4_ROW_FLAG_HAS_CONSENSUS_META) != 0
    }

    #[inline]
    pub const fn incomplete_metadata(&self) -> bool {
        (self.row_flags & crate::slot_index::SLOT_INDEX_V4_ROW_FLAG_INCOMPLETE_METADATA) != 0
    }

    #[inline]
    pub const fn has_vote_pubkeys(&self) -> bool {
        !self.consensus_only && (self.include_votes || self.include_vote_pubkeys)
    }

    #[inline]
    pub fn frames_only_len(&self) -> Result<usize, String> {
        (self.f0_len as usize)
            .checked_add(self.f1a_len as usize)
            .and_then(|n| n.checked_add(self.f2_len as usize))
            .and_then(|n| n.checked_add(self.f1b_len as usize))
            .and_then(|n| n.checked_add(self.f3_len as usize))
            .ok_or_else(|| "BZV3RES2 frames_only_len overflow".into())
    }

    #[inline]
    pub fn main_sigs_bytes(&self) -> Result<usize, String> {
        (self.main_sig_units as usize)
            .checked_mul(64)
            .ok_or_else(|| "BZV3RES2 main_sigs_bytes overflow".into())
    }

    #[inline]
    pub fn main_end(&self) -> Result<usize, String> {
        self.frames_only_len()?
            .checked_add(self.main_sigs_bytes()?)
            .ok_or_else(|| "BZV3RES2 main_end overflow".into())
    }

    #[inline]
    pub fn f0_f1a_f2_len(&self) -> Result<usize, String> {
        (self.f0_len as usize)
            .checked_add(self.f1a_len as usize)
            .and_then(|n| n.checked_add(self.f2_len as usize))
            .ok_or_else(|| "BZV3RES2 f0_f1a_f2_len overflow".into())
    }

    #[inline]
    pub fn total_span_len(&self) -> Result<usize, String> {
        self.main_end()?
            .checked_add(self.c_len as usize)
            .ok_or_else(|| "BZV3RES2 total_span_len overflow".into())
    }

    #[inline]
    pub fn pubkeys_raw(&self) -> &[u8] {
        &self.wire[self.pubkeys_range.clone()]
    }

    #[inline]
    pub fn blockhashes_raw(&self) -> &[u8] {
        &self.wire[self.blockhashes_range.clone()]
    }

    #[inline]
    pub fn vote_hashes_raw(&self) -> &[u8] {
        &self.wire[self.vote_hashes_range.clone()]
    }

    #[inline]
    pub fn pubkeys_slice(&self) -> &[[u8; 32]] {
        let raw = self.pubkeys_raw();
        // SAFETY: `align_of::<[u8; 32]>() == 1`, `size_of::<[u8; 32]>() == 32`, and
        // `decode_checked` guarantees `raw.len() % 32 == 0`.
        unsafe { core::slice::from_raw_parts(raw.as_ptr().cast::<[u8; 32]>(), raw.len() / 32) }
    }

    #[inline]
    pub fn blockhashes_slice(&self) -> &[[u8; 32]] {
        let raw = self.blockhashes_raw();
        unsafe { core::slice::from_raw_parts(raw.as_ptr().cast::<[u8; 32]>(), raw.len() / 32) }
    }

    #[inline]
    pub fn vote_hashes_slice(&self) -> &[[u8; 32]] {
        let raw = self.vote_hashes_raw();
        unsafe { core::slice::from_raw_parts(raw.as_ptr().cast::<[u8; 32]>(), raw.len() / 32) }
    }

    pub fn block_context(&self) -> blockzilla_archive_v2::V6BlockContext {
        let blockhash_id = self.locator.hot.block_id.saturating_add(1);
        blockzilla_archive_v2::V6BlockContext {
            slot: self.locator.hot.slot,
            parent_slot: self.locator.parent_slot,
            blockhash_id,
            previous_blockhash_id: blockhash_id.saturating_sub(1),
            block_time: self.block_time,
            block_height: self.block_height,
            rewards_kind: self.rewards_kind,
            has_vote_lane: self.has_vote_lane(),
            has_consensus_meta: self.has_consensus_meta(),
        }
    }

    pub fn verify_against_frame0_v6(
        &self,
        f0: &blockzilla_archive_v2::ArchiveV3Frame0V6,
    ) -> Result<(), String> {
        let ctx = self.block_context();
        if f0.slot != ctx.slot {
            return Err("BZV3RES2 Frame 0 slot differs from locator".into());
        }
        if f0.has_vote_lane() != self.has_vote_lane() {
            return Err("BZV3RES2 Frame 0 vote-lane flag differs from row_flags".into());
        }
        if f0.main_sig_total() != self.main_sig_units {
            return Err("BZV3RES2 Frame 0 main_sig_total differs from main_sig_units".into());
        }
        if f0.vote_sig_total() != self.vote_sig_count {
            return Err("BZV3RES2 Frame 0 vote_sig_total differs from vote_sig_count".into());
        }
        let eff_vote_pks = self.has_vote_pubkeys();
        let count_cold = |ids: &[u32]| -> usize {
            if self.prefix_limit == 0 {
                ids.len()
            } else {
                ids.len() - ids.partition_point(|&id| id <= self.prefix_limit)
            }
        };
        let expected_pks = if self.consensus_only {
            0
        } else {
            count_cold(&f0.main_pubkey_ids)
                + if eff_vote_pks {
                    count_cold(&f0.vote_only_pubkey_ids)
                } else {
                    0
                }
                + if self.include_rewards {
                    count_cold(&f0.reward_only_pubkey_ids)
                } else {
                    0
                }
        };
        if self.pubkeys_slice().len() != expected_pks {
            return Err(format!(
                "BZV3RES2 pubkey count {} differs from Frame 0 expected {expected_pks} (prefix_limit={})",
                self.pubkeys_slice().len(),
                self.prefix_limit,
            ));
        }
        let expected_bhs = if self.consensus_only {
            0
        } else {
            f0.block_blockhash_ids.len()
        };
        if self.blockhashes_slice().len() != expected_bhs {
            return Err("BZV3RES2 blockhash count differs from Frame 0".into());
        }
        let expected_vhs = if self.include_votes {
            f0.count_vote_hashes()
        } else {
            0
        };
        if self.vote_hashes_slice().len() != expected_vhs {
            return Err("BZV3RES2 vote_hash count differs from Frame 0".into());
        }
        let expected_sha = compute_v6_refs_sha256_from_frame0_with_prefix(
            f0,
            &ctx,
            self.include_votes,
            eff_vote_pks,
            self.include_rewards,
            self.consensus_only,
            self.prefix_limit,
        );
        if expected_sha != self.refs_sha256 {
            return Err("BZV3RES2 refs_sha256 commitment differs from R2 Frame 0".into());
        }
        Ok(())
    }

    pub fn to_owned_v2(&self) -> V3SlotResolutionV2 {
        V3SlotResolutionV2 {
            locator: self.locator.clone(),
            f0_len: self.f0_len,
            f1a_len: self.f1a_len,
            f2_len: self.f2_len,
            f1b_len: self.f1b_len,
            f3_len: self.f3_len,
            c_len: self.c_len,
            rewards_kind: self.rewards_kind,
            row_flags: self.row_flags,
            main_sig_units: self.main_sig_units,
            vote_sig_count: self.vote_sig_count,
            shard_id: self.shard_id,
            blocks_short_name: self.blocks_short_name,
            include_votes: self.include_votes,
            include_vote_pubkeys: self.include_vote_pubkeys,
            include_rewards: self.include_rewards,
            consensus_only: self.consensus_only,
            block_time: self.block_time,
            block_height: self.block_height,
            refs_sha256: self.refs_sha256,
            pubkeys: self.pubkeys_slice().to_vec(),
            blockhashes: self.blockhashes_slice().to_vec(),
            vote_hashes: self.vote_hashes_slice().to_vec(),
        }
    }

    pub fn decode_checked(
        wire: Vec<u8>,
        source_prefix: &str,
        generation: &str,
        slot: u64,
    ) -> Result<Self, String> {
        Self::decode_checked_with_prefix(wire, source_prefix, generation, slot, 0)
    }

    pub fn decode_checked_with_prefix(
        wire: Vec<u8>,
        source_prefix: &str,
        generation: &str,
        slot: u64,
        prefix_limit: u32,
    ) -> Result<Self, String> {
        let bytes = wire.as_slice();
        if bytes.len() > MAX_RESOLUTION_BYTES {
            return Err("BZV3RES2 payload exceeds MAX_RESOLUTION_BYTES".into());
        }
        let base_ptr = bytes.as_ptr() as usize;
        let mut r = bytes;
        if take_bytes(&mut r, 8)? != V3_RESOLUTION_V2_MAGIC {
            return Err("invalid BZV3RES2 magic".into());
        }
        let loc_len = take_u32(&mut r)? as usize;
        if loc_len == 0 || loc_len > MAX_LOCATOR_BYTES {
            return Err("invalid BZV3RES2 locator length".into());
        }
        let loc_raw = take_bytes(&mut r, loc_len)?;
        let locator: LocatorV1 = wincode::config::deserialize_exact(
            loc_raw,
            bounded_wincode_leb128_config::<MAX_LOCATOR_BYTES>(),
        )
        .map_err(|e| format!("decode BZV3RES2 locator: {e}"))?;
        locator.validate_with_options(source_prefix, generation, slot, true)?;

        let f0_len = take_u32(&mut r)?;
        let f1a_len = take_u32(&mut r)?;
        let f2_len = take_u32(&mut r)?;
        let f1b_len = take_u32(&mut r)?;
        let f3_len = take_u32(&mut r)?;
        let c_len = take_u32(&mut r)?;
        let main_sig_units = take_u32(&mut r)?;
        let vote_sig_count = take_u32(&mut r)?;
        let rewards_kind = take_u8(&mut r)?;
        if rewards_kind > crate::slot_index::SLOT_INDEX_V3_REWARDS_NONEMPTY {
            return Err(format!("BZV3RES2 invalid rewards_kind {rewards_kind}"));
        }
        let row_flags = take_u8(&mut r)?;
        if (row_flags & !crate::slot_index::SLOT_INDEX_V4_KNOWN_ROW_FLAGS) != 0 {
            return Err(format!("BZV3RES2 unknown row_flags {row_flags:#x}"));
        }
        let flags = take_u8(&mut r)?;
        if (flags & !V2_KNOWN_FLAGS) != 0 {
            return Err(format!("BZV3RES2 unknown flags {flags:#x}"));
        }
        let shard_id = if (flags & V2_FLAG_SHARDED_BLOCKS) != 0 {
            let sid = take_u16(&mut r)?;
            if sid >= crate::slot_index::SLOT_INDEX_V3_MAX_SHARDS {
                return Err("BZV3RES2 shard_id exceeds max shards".into());
            }
            Some(sid)
        } else {
            None
        };
        let block_time = if (flags & V2_FLAG_HAS_BLOCK_TIME) != 0 {
            Some(take_i64(&mut r)?)
        } else {
            None
        };
        let block_height = if (flags & V2_FLAG_HAS_BLOCK_HEIGHT) != 0 {
            Some(take_u64(&mut r)?)
        } else {
            None
        };
        let refs_sha256: [u8; 32] = take_bytes(&mut r, 32)?.try_into().unwrap();
        let take_flat_range =
            |r: &mut &[u8], label: &str| -> Result<core::ops::Range<usize>, String> {
                let count = take_u32(r)? as usize;
                if count > MAX_FAMILY_IDS {
                    return Err(format!("BZV3RES2 {label} count exceeds bound"));
                }
                let byte_len = count
                    .checked_mul(32)
                    .ok_or_else(|| format!("BZV3RES2 {label} overflow"))?;
                let raw = take_bytes(r, byte_len)?;
                let start = raw.as_ptr() as usize - base_ptr;
                Ok(start..start + byte_len)
            };
        let pubkeys_range = take_flat_range(&mut r, "pubkey")?;
        let blockhashes_range = take_flat_range(&mut r, "blockhash")?;
        let vote_hashes_range = take_flat_range(&mut r, "vote_hash")?;
        if !r.is_empty() {
            return Err(format!("BZV3RES2 has {} trailing bytes", r.len()));
        }
        let res = Self {
            locator,
            f0_len,
            f1a_len,
            f2_len,
            f1b_len,
            f3_len,
            c_len,
            rewards_kind,
            row_flags,
            main_sig_units,
            vote_sig_count,
            shard_id,
            blocks_short_name: (flags & V2_FLAG_BLOCKS_SHORT_NAME) != 0,
            include_votes: (flags & V2_FLAG_INCLUDE_VOTES) != 0,
            include_vote_pubkeys: (flags & (V2_FLAG_INCLUDE_VOTES | V2_FLAG_INCLUDE_VOTE_PUBKEYS))
                != 0
                && (flags & V2_FLAG_CONSENSUS_ONLY) == 0,
            include_rewards: (flags & V2_FLAG_INCLUDE_REWARDS) != 0,
            consensus_only: (flags & V2_FLAG_CONSENSUS_ONLY) != 0,
            block_time,
            block_height,
            refs_sha256,
            prefix_limit,
            wire,
            pubkeys_range,
            blockhashes_range,
            vote_hashes_range,
        };
        if res.total_span_len()? != res.locator.hot.compressed_len as usize {
            return Err("BZV3RES2 frame lengths sum differs from hot.compressed_len".into());
        }
        Ok(res)
    }
}

/// Decoded batch resolution returned by `bz-2 GET /v1/block-range/{start}/{count}` (`BZR2\x01\x00\x00\x00`).
#[derive(Debug, Clone)]
pub struct V3SlotRangeResolutionRaw {
    pub next_slot: u64,
    pub entries: Vec<(u64, V3SlotResolutionV2Raw)>,
}

impl V3SlotRangeResolutionRaw {
    pub fn decode_checked(
        bytes: &[u8],
        source_prefix: &str,
        generation: &str,
        start_slot: u64,
        count: u32,
        prefix_limit: u32,
    ) -> Result<Self, String> {
        if count == 0 || count > V3_RANGE_MAX_COUNT {
            return Err("BZR2 range count out of bounds".into());
        }
        if bytes.len() > V3_RANGE_MAX_RES_BYTES {
            return Err("BZR2 range payload exceeds bound".into());
        }
        let mut r = bytes;
        if take_bytes(&mut r, 8)? != V3_RANGE_RESOLUTION_MAGIC {
            return Err("invalid BZR2 range magic".into());
        }
        let next_slot = take_u64(&mut r)?;
        let max_end = start_slot.saturating_add(u64::from(count));
        if next_slot < start_slot || next_slot > max_end {
            return Err(format!(
                "BZR2 next_slot {next_slot} outside [{start_slot}, {max_end}]"
            ));
        }
        let entry_count = take_u32(&mut r)? as usize;
        if entry_count > count as usize {
            return Err("BZR2 entry_count exceeds requested count".into());
        }
        let mut entries = Vec::with_capacity(entry_count);
        let mut prev_slot: Option<u64> = None;
        for _ in 0..entry_count {
            let slot = take_u64(&mut r)?;
            if slot < start_slot || slot >= next_slot {
                return Err(format!(
                    "BZR2 entry slot {slot} outside [{start_slot}, {next_slot})"
                ));
            }
            if let Some(prev) = prev_slot
                && slot <= prev
            {
                return Err("BZR2 entry slots are not strictly ascending".into());
            }
            let res_len = take_u32(&mut r)? as usize;
            let res_raw = take_bytes(&mut r, res_len)?;
            let decoded = V3SlotResolutionV2Raw::decode_checked_with_prefix(
                res_raw.to_vec(),
                source_prefix,
                generation,
                slot,
                prefix_limit,
            )?;
            entries.push((slot, decoded));
            prev_slot = Some(slot);
        }
        if !r.is_empty() {
            return Err(format!("BZR2 payload has {} trailing bytes", r.len()));
        }
        Ok(Self { next_slot, entries })
    }
}

#[inline]
fn take_bytes<'a>(r: &mut &'a [u8], len: usize) -> Result<&'a [u8], String> {
    if r.len() < len {
        return Err("truncated BZV3RES1 payload".into());
    }
    let (head, tail) = r.split_at(len);
    *r = tail;
    Ok(head)
}

#[inline]
fn take_u8(r: &mut &[u8]) -> Result<u8, String> {
    Ok(take_bytes(r, 1)?[0])
}

#[inline]
fn take_u16(r: &mut &[u8]) -> Result<u16, String> {
    Ok(u16::from_le_bytes(take_bytes(r, 2)?.try_into().unwrap()))
}

#[inline]
fn take_u32(r: &mut &[u8]) -> Result<u32, String> {
    Ok(u32::from_le_bytes(take_bytes(r, 4)?.try_into().unwrap()))
}

#[inline]
fn take_i32(r: &mut &[u8]) -> Result<i32, String> {
    Ok(i32::from_le_bytes(take_bytes(r, 4)?.try_into().unwrap()))
}

#[inline]
fn take_u64(r: &mut &[u8]) -> Result<u64, String> {
    Ok(u64::from_le_bytes(take_bytes(r, 8)?.try_into().unwrap()))
}

#[inline]
fn take_i64(r: &mut &[u8]) -> Result<i64, String> {
    Ok(i64::from_le_bytes(take_bytes(r, 8)?.try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slot_references::VoteReference;
    use crate::slot_resolution::{ResolutionHotRow, SourceObjectIdentity, VERSION};
    use blockzilla_archive_v2::CompactVoteRef;

    #[test]
    fn v3_slot_resolution_roundtrips_and_verifies_frame0_commitment() {
        let f0 = ArchiveV3Frame0Header {
            format_version: 0,
            slot: 345_708_000,
            parent_slot: 345_707_999,
            blockhash_id: 10,
            previous_blockhash_id: 9,
            block_time: Some(1_749_492_465),
            block_height: Some(323_918_446),
            reward_count: 1,
            has_rewards_envelope: true,
            tx_count: 4,
            frame1a_compressed_len: 0,
            slot_stored_lens: [300, 200, 400],
            block_pubkey_ids: vec![1, 5, 100],
            block_pubkey_raws: vec![],
            reward_only_pubkey_ids: vec![],
            reward_only_pubkey_raws: vec![],
            block_program_ids: vec![5],
            block_program_raws: vec![],
            block_blockhash_ids: vec![9, 10],
            block_vote_refs: vec![CompactVoteRef {
                block_id: 7,
                presence_mask: 3,
            }],
            block_mints: vec![],
            signature_counts: vec![1, 1, 2, 1],
        };
        let refs = SlotReferences {
            slot: f0.slot,
            parent_slot: f0.parent_slot,
            blockhash_id: f0.blockhash_id,
            previous_blockhash_id: f0.previous_blockhash_id,
            signature_counts: f0.signature_counts.clone(),
            pubkeys: f0.block_pubkey_ids.clone(),
            blockhashes: f0.block_blockhash_ids.clone(),
            votes: vec![VoteReference {
                block_id: 7,
                bank_hash: true,
                block_id_hash: true,
            }],
        };
        let refs_sha256 = compute_v3_refs_sha256(&refs);
        assert_eq!(
            refs_sha256,
            compute_v3_refs_sha256_from_frame0(&f0, &f0.signature_counts).unwrap()
        );
        let res = V3SlotResolutionV1 {
            locator: LocatorV1 {
                version: VERSION,
                source_prefix: "compact-v3".into(),
                generation: "gen-v3".into(),
                epoch: 800,
                hot: ResolutionHotRow {
                    block_id: 9,
                    slot: f0.slot,
                    compressed_offset: 1024,
                    compressed_len: 1000, // 100 (f0) + 300 + 200 + 400
                    uncompressed_len: 4000,
                    tx_count: 4,
                    first_tx_ordinal: 100,
                    first_signature_ordinal: 200,
                    signature_count: 5,
                },
                parent_slot: f0.parent_slot,
                blockhash: [0xaa; 32],
                previous_blockhash: [0xbb; 32],
                message_schema: 0,
                metadata_schema: 0,
                blocks: SourceObjectIdentity {
                    length: 1_000_000,
                    etag: "\"*\"".into(),
                },
                signatures: SourceObjectIdentity {
                    length: 1_000_000,
                    etag: "\"*\"".into(),
                },
            },
            frame0_compressed_len: 100,
            slot_stored_lens: [300, 200, 400],
            has_rewards_envelope: true,
            inline_signatures: false,
            blocks_short_name: false,
            shard_id: None,
            incomplete_metadata: false,
            block_time: f0.block_time,
            block_height: f0.block_height,
            reward_count: 1,
            refs_sha256,
            signature_counts: vec![1, 1, 2, 1],
            pubkeys: vec![[1; 32], [5; 32], [100; 32]],
            blockhashes: vec![
                ArchiveV2BlockAccessBlockhash {
                    id: 9,
                    blockhash: [0xbb; 32],
                },
                ArchiveV2BlockAccessBlockhash {
                    id: 10,
                    blockhash: [0xaa; 32],
                },
            ],
            vote_hashes: vec![ArchiveV2BlockAccessVoteHash {
                block_id: 7,
                bank_hash: Some([0xcc; 32]),
                block_id_hash: Some([0xdd; 32]),
            }],
        };
        let encoded = res.encode().unwrap();
        let decoded =
            V3SlotResolutionV1::decode_checked(&encoded, "compact-v3", "gen-v3", f0.slot).unwrap();
        assert_eq!(decoded.locator, res.locator);
        assert_eq!(decoded.frame0_compressed_len, res.frame0_compressed_len);
        assert_eq!(decoded.slot_stored_lens, res.slot_stored_lens);
        assert_eq!(decoded.has_rewards_envelope, res.has_rewards_envelope);
        assert_eq!(decoded.block_time, res.block_time);
        assert_eq!(decoded.block_height, res.block_height);
        assert_eq!(decoded.reward_count, res.reward_count);
        assert_eq!(decoded.refs_sha256, res.refs_sha256);
        assert_eq!(decoded.signature_counts, res.signature_counts);
        assert_eq!(decoded.pubkeys, res.pubkeys);
        assert_eq!(decoded.blockhashes.len(), res.blockhashes.len());
        assert_eq!(
            decoded.blockhashes[0].blockhash,
            res.blockhashes[0].blockhash
        );
        assert_eq!(decoded.vote_hashes.len(), res.vote_hashes.len());
        assert_eq!(
            decoded.vote_hashes[0].bank_hash,
            res.vote_hashes[0].bank_hash
        );
        decoded
            .verify_against_frame0(&f0, &f0.signature_counts)
            .unwrap();
        assert_eq!(decoded.lite_needed_bytes(false).unwrap(), 400);
        assert_eq!(decoded.lite_needed_bytes(true).unwrap(), 600);

        // Tampering any Frame 0 ID fails commitment check!
        let mut tampered_f0 = f0.clone();
        tampered_f0.block_pubkey_ids[2] = 101;
        assert!(
            decoded
                .verify_against_frame0(&tampered_f0, &tampered_f0.signature_counts)
                .is_err()
        );

        // Inline-signatures + blocks.zstd short name roundtrip + Frame 0 v4 context decode
        let mut inline_res = res.clone();
        inline_res.inline_signatures = true;
        inline_res.blocks_short_name = true;
        inline_res.locator.hot.uncompressed_len = 0;
        inline_res.locator.hot.first_signature_ordinal = 0;
        inline_res.locator.hot.compressed_len = 100 + 300 + 200 + 400 + 5 * 64;
        inline_res.locator.signatures.length = 0;
        let inline_bytes = inline_res.encode().unwrap();
        let inline_dec =
            V3SlotResolutionV1::decode_checked(&inline_bytes, "compact-v3", "gen-v3", f0.slot)
                .unwrap();
        assert!(inline_dec.inline_signatures);
        assert!(inline_dec.blocks_short_name);
        assert_eq!(inline_dec.blocks_file_name(), V3_BLOCKS_SHORT_NAME);
        assert_eq!(inline_dec.frames_only_len().unwrap(), 1000);
        let f0_v4_bytes = f0.encode_v4().unwrap();
        let f0_v4_dec = blockzilla_archive_v2::decode_v3_frame0_with_context(
            &f0_v4_bytes,
            Some(inline_dec.frame0_context()),
        )
        .unwrap();
        let mut expected_v4 = f0.clone();
        expected_v4.format_version = blockzilla_archive_v2::ARCHIVE_V3_FRAME0_VERSION_V4;
        assert_eq!(f0_v4_dec, expected_v4);
        inline_dec
            .verify_against_frame0(&f0_v4_dec, &f0_v4_dec.signature_counts)
            .unwrap();
    }

    #[test]
    fn bulk_v3_refs_sha256_matches_scalar_byte_reference_across_large_tables() {
        let pubkeys: Vec<u32> = (1u32..=4_000).map(|i| i * 3).collect();
        let blockhashes: Vec<i32> = (-20..80).collect();
        let votes: Vec<VoteReference> = (0u32..160)
            .map(|i| VoteReference {
                block_id: i * 5 + 1,
                bank_hash: i % 3 != 0,
                block_id_hash: i % 2 == 0 || i % 3 == 0,
            })
            .collect();
        let signature_counts: Vec<u8> = (0..1500).map(|i| ((i % 4) + 1) as u8).collect();
        let refs = SlotReferences {
            slot: 475_200_500,
            parent_slot: 475_200_499,
            blockhash_id: 79,
            previous_blockhash_id: 78,
            signature_counts: signature_counts.clone(),
            pubkeys: pubkeys.clone(),
            blockhashes: blockhashes.clone(),
            votes: votes.clone(),
        };
        // Scalar reference matching the exact original byte-for-byte digest layout.
        let mut h = Sha256::new();
        h.update(V3_REFS_HASH_DOMAIN);
        h.update(refs.slot.to_le_bytes());
        h.update(refs.parent_slot.to_le_bytes());
        h.update(refs.blockhash_id.to_le_bytes());
        h.update(refs.previous_blockhash_id.to_le_bytes());
        h.update((refs.signature_counts.len() as u32).to_le_bytes());
        h.update((refs.pubkeys.len() as u32).to_le_bytes());
        for &id in &refs.pubkeys {
            h.update(id.to_le_bytes());
        }
        h.update((refs.blockhashes.len() as u32).to_le_bytes());
        for &id in &refs.blockhashes {
            h.update(id.to_le_bytes());
        }
        h.update((refs.votes.len() as u32).to_le_bytes());
        for v in &refs.votes {
            h.update(v.block_id.to_le_bytes());
            let mask = u8::from(v.bank_hash) | (u8::from(v.block_id_hash) << 1);
            h.update([mask]);
        }
        h.update((refs.signature_counts.len() as u32).to_le_bytes());
        h.update(&refs.signature_counts);
        let expected: [u8; 32] = h.finalize().into();

        assert_eq!(compute_v3_refs_sha256(&refs), expected);

        let f0 = ArchiveV3Frame0Header {
            format_version: 0,
            slot: refs.slot,
            parent_slot: refs.parent_slot,
            blockhash_id: refs.blockhash_id,
            previous_blockhash_id: refs.previous_blockhash_id,
            block_time: Some(1_700_000_000),
            block_height: Some(300_000_000),
            reward_count: 0,
            has_rewards_envelope: false,
            tx_count: signature_counts.len() as u32,
            frame1a_compressed_len: 0,
            slot_stored_lens: [10, 20, 30],
            block_pubkey_ids: pubkeys,
            block_pubkey_raws: vec![],
            reward_only_pubkey_ids: vec![],
            reward_only_pubkey_raws: vec![],
            block_program_ids: vec![],
            block_program_raws: vec![],
            block_blockhash_ids: blockhashes,
            block_vote_refs: votes
                .iter()
                .map(|v| CompactVoteRef {
                    block_id: v.block_id,
                    presence_mask: u8::from(v.bank_hash) | (u8::from(v.block_id_hash) << 1),
                })
                .collect(),
            block_mints: vec![],
            signature_counts: signature_counts.clone(),
        };
        assert_eq!(
            compute_v3_refs_sha256_from_frame0(&f0, &signature_counts).unwrap(),
            expected
        );
    }

    #[test]
    fn bzv3res2_roundtrips_and_verifies_v6_frame0_commitment() {
        let f0 = blockzilla_archive_v2::ArchiveV3Frame0V6 {
            slot: 345_708_000,
            f0_flags: blockzilla_archive_v2::F0_V6_FLAG_HAS_VOTE_LANE,
            main_tx_count: 2,
            vote_tx_count: 1,
            max_main_id: 100,
            main_pubkey_ids: vec![1, 5, 100],
            main_program_lids: vec![2],
            block_mints: vec![],
            max_vote_id: 250,
            vote_only_pubkey_ids: vec![200, 250],
            block_blockhash_ids: vec![9, 10],
            block_vote_refs: vec![CompactVoteRef {
                block_id: 7,
                presence_mask: 3,
            }],
            main_sig_counts: vec![1, 2],
            vote_sig_counts: vec![1],
            vote_bitmap: vec![0b010],
            reward_only_pubkey_ids: vec![500],
        };
        let row_flags = crate::slot_index::SLOT_INDEX_V4_ROW_FLAG_HAS_VOTE_LANE;
        let res_full = V3SlotResolutionV2 {
            locator: LocatorV1 {
                version: VERSION,
                source_prefix: "compact-v3".into(),
                generation: "gen-v6".into(),
                epoch: 800,
                hot: ResolutionHotRow {
                    block_id: 9,
                    slot: f0.slot,
                    compressed_offset: 1024,
                    compressed_len: 100 + 200 + 150 + 300 + 250 + 3 * 64 + 400,
                    uncompressed_len: 0,
                    tx_count: 3,
                    first_tx_ordinal: 0,
                    first_signature_ordinal: 0,
                    signature_count: 3,
                },
                parent_slot: f0.slot - 1,
                blockhash: [0xaa; 32],
                previous_blockhash: [0xbb; 32],
                message_schema: 0,
                metadata_schema: 0,
                blocks: SourceObjectIdentity {
                    length: 1_000_000,
                    etag: "\"*\"".into(),
                },
                signatures: SourceObjectIdentity {
                    length: 0,
                    etag: "\"*\"".into(),
                },
            },
            f0_len: 100,
            f1a_len: 200,
            f2_len: 150,
            f1b_len: 300,
            f3_len: 250,
            c_len: 400,
            rewards_kind: crate::slot_index::SLOT_INDEX_V3_REWARDS_NONEMPTY,
            row_flags,
            main_sig_units: 3,
            vote_sig_count: 1,
            shard_id: Some(2),
            blocks_short_name: true,
            include_votes: true,
            include_vote_pubkeys: true,
            include_rewards: true,
            consensus_only: false,
            block_time: Some(1_749_492_465),
            block_height: Some(323_918_446),
            refs_sha256: [0u8; 32],
            pubkeys: vec![[1; 32], [5; 32], [100; 32], [200; 32], [250; 32], [9; 32]],
            blockhashes: vec![[0xbb; 32], [0xaa; 32]],
            vote_hashes: vec![[0xcc; 32], [0xdd; 32]],
        };
        let mut res_full = res_full;
        res_full.refs_sha256 =
            compute_v6_refs_sha256_from_frame0(&f0, &res_full.block_context(), true, true);
        let wire = res_full.encode().unwrap();
        let AnyV3SlotResolution::V2(dec) =
            AnyV3SlotResolution::decode_checked(&wire, "compact-v3", "gen-v6", f0.slot).unwrap()
        else {
            panic!("expected V2");
        };
        assert_eq!(dec, res_full);
        dec.verify_against_frame0_v6(&f0).unwrap();
        assert_eq!(dec.blocks_file_name(), "blocks-002.zstd");
        assert_eq!(dec.f0_f1a_f2_len().unwrap(), 450);
        assert_eq!(dec.main_end().unwrap(), 1000 + 3 * 64);

        // Partial `votes=false, rewards=false`: skips 7b, 7c, and vote_hashes!
        let mut res_no_votes = res_full.clone();
        res_no_votes.include_votes = false;
        res_no_votes.include_vote_pubkeys = false;
        res_no_votes.include_rewards = false;
        res_no_votes.pubkeys = vec![[1; 32], [5; 32], [100; 32]];
        res_no_votes.vote_hashes = vec![];
        res_no_votes.refs_sha256 =
            compute_v6_refs_sha256_from_frame0(&f0, &res_no_votes.block_context(), false, false);
        let wire_nv = res_no_votes.encode().unwrap();
        let dec_nv =
            V3SlotResolutionV2::decode_checked(&wire_nv, "compact-v3", "gen-v6", f0.slot).unwrap();
        dec_nv.verify_against_frame0_v6(&f0).unwrap();
        assert!(!dec_nv.has_vote_pubkeys());

        // Partial `votes=false, rewards=true` on TowerBFT: includes 7b pubkeys for fee rewards
        // while still skipping Frame C vote_hashes!
        let mut res_nv_rew = res_full.clone();
        res_nv_rew.include_votes = false;
        res_nv_rew.include_vote_pubkeys = true;
        res_nv_rew.include_rewards = true;
        res_nv_rew.vote_hashes = vec![];
        res_nv_rew.refs_sha256 = compute_v6_refs_sha256_from_frame0_ex(
            &f0,
            &res_nv_rew.block_context(),
            false,
            true,
            true,
            false,
        );
        let wire_nv_rew = res_nv_rew.encode().unwrap();
        let dec_nv_rew =
            V3SlotResolutionV2::decode_checked(&wire_nv_rew, "compact-v3", "gen-v6", f0.slot)
                .unwrap();
        assert!(!dec_nv_rew.include_votes);
        assert!(dec_nv_rew.has_vote_pubkeys());
        dec_nv_rew.verify_against_frame0_v6(&f0).unwrap();

        // `consensus_only` mode: skips ALL pubkeys & blockhashes!
        let mut res_cons = res_full.clone();
        res_cons.include_votes = true;
        res_cons.include_vote_pubkeys = false;
        res_cons.include_rewards = false;
        res_cons.consensus_only = true;
        res_cons.pubkeys = vec![];
        res_cons.blockhashes = vec![];
        res_cons.refs_sha256 = compute_v6_refs_sha256_from_frame0_ex(
            &f0,
            &res_cons.block_context(),
            true,
            false,
            false,
            true,
        );
        let wire_cons = res_cons.encode().unwrap();
        let dec_cons =
            V3SlotResolutionV2::decode_checked(&wire_cons, "compact-v3", "gen-v6", f0.slot)
                .unwrap();
        assert!(dec_cons.consensus_only);
        assert!(!dec_cons.has_vote_pubkeys());
        assert!(dec_cons.pubkeys.is_empty());
        assert!(dec_cons.blockhashes.is_empty());
        dec_cons.verify_against_frame0_v6(&f0).unwrap();

        // Prefix-elided `BZV3RES2` + `BZR2` range decode check (`prefix_limit = 65_536`)
        let mut f0_mix = f0.clone();
        f0_mix.main_pubkey_ids = vec![1, 5, 70_000];
        f0_mix.vote_only_pubkey_ids = vec![200, 80_000];
        f0_mix.reward_only_pubkey_ids = vec![500, 90_000];
        let mut res_elided = res_full.clone();
        res_elided.pubkeys = vec![[70; 32], [80; 32], [90; 32]]; // ONLY ids > 65_536!
        res_elided.refs_sha256 = compute_v6_refs_sha256_from_frame0_with_prefix(
            &f0_mix,
            &res_elided.block_context(),
            true,
            true,
            true,
            false,
            65_536,
        );
        let wire_elided = res_elided.encode().unwrap();
        let raw_elided = V3SlotResolutionV2Raw::decode_checked_with_prefix(
            wire_elided.clone(),
            "compact-v3",
            "gen-v6",
            f0_mix.slot,
            65_536,
        )
        .unwrap();
        raw_elided.verify_against_frame0_v6(&f0_mix).unwrap();
        // Wrong prefix_limit fails cryptographic commitment check!
        let wrong_prefix = V3SlotResolutionV2Raw::decode_checked_with_prefix(
            wire_elided.clone(),
            "compact-v3",
            "gen-v6",
            f0_mix.slot,
            0,
        )
        .unwrap();
        assert!(wrong_prefix.verify_against_frame0_v6(&f0_mix).is_err());

        // BZR2 range decode
        let mut bzr2 = Vec::new();
        bzr2.extend_from_slice(V3_RANGE_RESOLUTION_MAGIC);
        bzr2.extend_from_slice(&(f0_mix.slot + 4).to_le_bytes());
        bzr2.extend_from_slice(&1u32.to_le_bytes());
        bzr2.extend_from_slice(&f0_mix.slot.to_le_bytes());
        bzr2.extend_from_slice(&(wire_elided.len() as u32).to_le_bytes());
        bzr2.extend_from_slice(&wire_elided);
        let range = V3SlotRangeResolutionRaw::decode_checked(
            &bzr2,
            "compact-v3",
            "gen-v6",
            f0_mix.slot,
            4,
            65_536,
        )
        .unwrap();
        assert_eq!(range.next_slot, f0_mix.slot + 4);
        assert_eq!(range.entries.len(), 1);
        range.entries[0]
            .1
            .verify_against_frame0_v6(&f0_mix)
            .unwrap();
    }
}
