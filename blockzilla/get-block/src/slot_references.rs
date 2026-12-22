//! Portable, complete block-local ID collection and bounded table resolution.
//! No index builder, network client, signature reads or persistent block copy.
use crate::archive_schema::{self, MessageSchema, MetadataSchema};
use crate::slot_resolution::{
    CheckedResolution, LocatorV1, MESSAGE_CURRENT, MESSAGE_MAY24, METADATA_CURRENT,
    METADATA_LEGACY, NamedSourceObject, ResolutionV1, SourceObjectIdentity,
    validate_resolved_table_membership,
};
use blockzilla_archive_v2::{
    ARCHIVE_V2_TX_FLAG_HAS_METADATA, ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK,
    ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK, ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN,
    ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN, ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN,
    ARCHIVE_V3_VOTE_HASH_ROW_LEN_BANK_ONLY, ARCHIVE_V3_VOTE_HASH_ROW_LEN_DUAL,
    ArchiveV2BlockAccessBlockhash, ArchiveV2BlockAccessPubkey, ArchiveV2BlockAccessVoteHash,
    ArchiveV2HotBlockBlob, ArchiveV2HotBlockHeader, ArchiveV2HotBlockIndexRow,
    ArchiveV2HotInstructionData, ArchiveV2HotMessagePayload, ArchiveV2HotTxRow,
    ArchiveV2VoteHashRef, ArchiveV3Frame0Header, BorrowedArchiveV2HotBlockBlob, V3DecodeScratch,
    decode_merged_blockhash_registry_header_v3, decode_prev_blockhash_tail_v3,
    decode_v3_concat_uncompressed_with_scratch, decode_vote_hash_registry_header_v2,
    decode_vote_hash_row_v2, deserialize_archive_v2_hot_block_blob,
    deserialize_archive_v2_hot_block_blob_borrowed_current, extract_v3_frame1_sig_counts,
    is_merged_blockhash_registry_v3, is_prev_blockhash_tail_v3, is_v3_frame0,
    is_vote_hash_registry_v2,
};
use blockzilla_primitives::CompactPubkey;
use serde::{Deserialize, Serialize};

pub const MAX_FAMILY_IDS: usize = 2_097_152;
pub const MAX_TRANSACTIONS: usize = 262_144;
pub const MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_TABLE_WINDOW: usize = 64 * 1024;
const MAX_RECORD_GAP_BYTES: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoteReference {
    pub block_id: u32,
    pub bank_hash: bool,
    pub block_id_hash: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotReferences {
    pub slot: u64,
    pub parent_slot: u64,
    pub blockhash_id: u32,
    pub previous_blockhash_id: u32,
    pub signature_counts: Vec<u8>,
    pub pubkeys: Vec<u32>,
    pub blockhashes: Vec<i32>,
    pub votes: Vec<VoteReference>,
}

impl SlotReferences {
    pub fn current_hash_id(&self) -> Result<i32, String> {
        i32::try_from(self.blockhash_id).map_err(|_| "current hash ID exceeds i32".into())
    }

    /// The legacy first block obtains its parent from the newest tail entry.
    pub fn parent_hash_id(&self) -> Result<Option<i32>, String> {
        if self.slot == 0 {
            return Ok(None);
        }
        if self.blockhash_id == 0 && self.previous_blockhash_id == 0 {
            return Ok(Some(-1));
        }
        i32::try_from(self.previous_blockhash_id)
            .map(Some)
            .map_err(|_| "previous hash ID exceeds i32".into())
    }

    pub fn validate(&self, hot: &ArchiveV2HotBlockIndexRow) -> Result<(), String> {
        if self.slot != hot.slot
            || (self.slot == 0 && self.parent_slot != 0)
            || (self.slot != 0 && self.parent_slot >= self.slot)
            || self.signature_counts.len() > MAX_TRANSACTIONS
            || self.signature_counts.len() != hot.tx_count as usize
            || self
                .signature_counts
                .iter()
                .try_fold(0u32, |sum, n| sum.checked_add(u32::from(*n)))
                != Some(hot.signature_count)
        {
            return Err("reference header or signature counts differ from hot row".into());
        }
        if self.pubkeys.len() > MAX_FAMILY_IDS
            || self.blockhashes.len() > MAX_FAMILY_IDS
            || self.votes.len() > MAX_FAMILY_IDS
            || self.pubkeys.contains(&0)
            || !self.pubkeys.windows(2).all(|v| v[0] < v[1])
            || !self.blockhashes.windows(2).all(|v| v[0] < v[1])
            || !self.votes.windows(2).all(|v| v[0].block_id < v[1].block_id)
            || self.votes.iter().any(|v| !v.bank_hash && !v.block_id_hash)
        {
            return Err("reference families must be bounded, sorted and unique".into());
        }
        if self
            .blockhashes
            .binary_search(&self.current_hash_id()?)
            .is_err()
            || self
                .parent_hash_id()?
                .is_some_and(|id| self.blockhashes.binary_search(&id).is_err())
        {
            return Err("reference set omits a current or actual previous hash".into());
        }
        Ok(())
    }
}

/// Check a service response without decoding its dictionaries a second time.
pub fn validate_resolution(
    value: &CheckedResolution,
    references: &SlotReferences,
) -> Result<(), String> {
    references.validate(&value.locator_ref().hot.into())?;
    value.validate_exact_membership_iter(
        &references.pubkeys,
        &references.blockhashes,
        references
            .votes
            .iter()
            .map(|v| (v.block_id, v.bank_hash, v.block_id_hash)),
    )?;
    value.validate_reference_header(
        references.slot,
        references.parent_slot,
        references.blockhash_id,
        references.previous_blockhash_id,
        &references.signature_counts,
    )
}

fn region(bytes: &[u8], offset: u32, length: u32) -> Result<&[u8], String> {
    let start = offset as usize;
    let end = start
        .checked_add(length as usize)
        .ok_or("reference region overflows")?;
    bytes
        .get(start..end)
        .ok_or_else(|| "reference region exceeds hot payload".into())
}

/// Collect every reference needed by full RPC rendering from an already borrowed current-schema
/// hot-block view without copying transaction rows, messages, or metadata.
pub fn collect_borrowed(
    block: &BorrowedArchiveV2HotBlockBlob<'_>,
    hot: &ArchiveV2HotBlockIndexRow,
    message_schema: u8,
    metadata_schema: u8,
) -> Result<SlotReferences, String> {
    collect_from_parts(
        &block.header,
        block.tx_count,
        block.tx_rows_len(),
        block.tx_rows(),
        block.message_bytes,
        block.metadata_bytes,
        hot,
        message_schema,
        metadata_schema,
    )
}

/// Build complete [`SlotReferences`] directly from V3 Frame 0 + Frame 1 raw bytes without
/// decompressing or decoding Frame 2 (state/balances) or Frame 3 (logs/innerInstructions).
/// When `pubkey_override` is `Some(ids)` (e.g. Lite mode), those sorted unique IDs are requested
/// instead of `f0.block_pubkey_ids`.
/// Collect complete `SlotReferences` from a `BZV3 v3` Frame 0 alone (zero Frame 1/2/3 decode!).
pub fn collect_v3_frame0_only(
    f0: &ArchiveV3Frame0Header,
    hot: &ArchiveV2HotBlockIndexRow,
    pubkey_override: Option<Vec<u32>>,
) -> Result<SlotReferences, String> {
    if !f0.has_signature_counts() {
        return Err("BZV3 Frame 0 v2 lacks inline signature_counts (Frame 1 required)".into());
    }
    build_v3_slot_references(f0, f0.signature_counts.clone(), hot, pubkey_override)
}

/// Collect complete `SlotReferences` from V3 Frame 0 (+ Frame 1 only on legacy `BZV3 v2`).
pub fn collect_v3_frame0_and_frame1(
    f0: &ArchiveV3Frame0Header,
    f1_raw: &[u8],
    hot: &ArchiveV2HotBlockIndexRow,
    pubkey_override: Option<Vec<u32>>,
) -> Result<SlotReferences, String> {
    let signature_counts = if f0.has_signature_counts() {
        f0.signature_counts.clone()
    } else {
        extract_v3_frame1_sig_counts(f0, f1_raw)?
    };
    build_v3_slot_references(f0, signature_counts, hot, pubkey_override)
}

fn build_v3_slot_references(
    f0: &ArchiveV3Frame0Header,
    signature_counts: Vec<u8>,
    hot: &ArchiveV2HotBlockIndexRow,
    pubkey_override: Option<Vec<u32>>,
) -> Result<SlotReferences, String> {
    let mut refs = SlotReferences {
        slot: f0.slot,
        parent_slot: f0.parent_slot,
        blockhash_id: f0.blockhash_id,
        previous_blockhash_id: f0.previous_blockhash_id,
        signature_counts,
        pubkeys: pubkey_override.unwrap_or_else(|| f0.all_pubkey_ids_sorted().into_owned()),
        blockhashes: f0.block_blockhash_ids.clone(),
        votes: f0
            .block_vote_refs
            .iter()
            .map(|v| VoteReference {
                block_id: v.block_id,
                bank_hash: (v.presence_mask & 1) != 0,
                block_id_hash: (v.presence_mask & 2) != 0,
            })
            .collect(),
    };
    let cur = refs.current_hash_id()?;
    if refs.blockhashes.binary_search(&cur).is_err() {
        refs.blockhashes.push(cur);
    }
    if let Some(prev) = refs.parent_hash_id()?
        && refs.blockhashes.binary_search(&prev).is_err()
    {
        refs.blockhashes.push(prev);
    }
    compact_sorted(&mut refs.blockhashes, "blockhashes")?;
    refs.validate(hot)?;
    Ok(refs)
}

/// Collect every reference needed by full RPC rendering without copying current-schema message or
/// metadata regions out of the decompressed hot-block buffer.
pub fn collect_hot_bytes(
    bytes: &[u8],
    hot: &ArchiveV2HotBlockIndexRow,
    message_schema: u8,
    metadata_schema: u8,
) -> Result<SlotReferences, String> {
    if is_v3_frame0(bytes) {
        let mut scratch = V3DecodeScratch::default();
        // Fast Ledger-only decode (skips Frame 2 & Frame 3!): Frame 0 has exact sorted
        // pubkeys/blockhashes/votes, and Frame 1 has exact per-tx signature counts.
        let (f0, blob) =
            decode_v3_concat_uncompressed_with_scratch(bytes, false, false, &mut scratch)?;
        let mut signature_counts = Vec::with_capacity(blob.tx_rows.len());
        for tx in &blob.tx_rows {
            signature_counts.push(tx.signature_count);
        }
        let mut refs = SlotReferences {
            slot: f0.slot,
            parent_slot: f0.parent_slot,
            blockhash_id: f0.blockhash_id,
            previous_blockhash_id: f0.previous_blockhash_id,
            signature_counts,
            pubkeys: f0.block_pubkey_ids,
            blockhashes: f0.block_blockhash_ids,
            votes: f0
                .block_vote_refs
                .into_iter()
                .map(|v| VoteReference {
                    block_id: v.block_id,
                    bank_hash: (v.presence_mask & 1) != 0,
                    block_id_hash: (v.presence_mask & 2) != 0,
                })
                .collect(),
        };
        let cur = refs.current_hash_id()?;
        if refs.blockhashes.binary_search(&cur).is_err() {
            refs.blockhashes.push(cur);
        }
        if let Some(prev) = refs.parent_hash_id()?
            && refs.blockhashes.binary_search(&prev).is_err()
        {
            refs.blockhashes.push(prev);
        }
        compact_sorted(&mut refs.blockhashes, "blockhashes")?;
        refs.validate(hot)?;
        return Ok(refs);
    }
    if let Ok(borrowed) = deserialize_archive_v2_hot_block_blob_borrowed_current(bytes) {
        return collect_borrowed(&borrowed, hot, message_schema, metadata_schema);
    }
    let owned = deserialize_archive_v2_hot_block_blob(bytes).map_err(|e| e.to_string())?;
    collect(&owned, hot, message_schema, metadata_schema)
}

/// Collect every reference needed by full RPC rendering, not just message accounts.
pub fn collect(
    block: &ArchiveV2HotBlockBlob,
    hot: &ArchiveV2HotBlockIndexRow,
    message_schema: u8,
    metadata_schema: u8,
) -> Result<SlotReferences, String> {
    collect_from_parts(
        &block.header,
        block.tx_count,
        block.tx_rows.len(),
        block.tx_rows.iter().copied(),
        &block.message_bytes,
        &block.metadata_bytes,
        hot,
        message_schema,
        metadata_schema,
    )
}

fn compact_sorted<T: Ord>(values: &mut Vec<T>, label: &str) -> Result<(), String> {
    values.sort_unstable();
    values.dedup();
    if values.len() > MAX_FAMILY_IDS {
        return Err(format!("{label} exceeds its bound"));
    }
    Ok(())
}

fn compact_votes(votes: &mut Vec<(u32, u8)>) -> Result<(), String> {
    if votes.len() > 1 {
        votes.sort_unstable_by_key(|(id, _)| *id);
        let mut write = 0usize;
        for read in 1..votes.len() {
            if votes[write].0 == votes[read].0 {
                votes[write].1 |= votes[read].1;
            } else {
                write += 1;
                votes[write] = votes[read];
            }
        }
        votes.truncate(write + 1);
    }
    if votes.len() > MAX_FAMILY_IDS {
        return Err("reference family exceeds its bound".into());
    }
    Ok(())
}

pub(crate) type PredecodedTxList = Vec<(
    ArchiveV2HotMessagePayload,
    Option<blockzilla_compact::CompactMetaV1>,
)>;

#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_from_parts(
    header: &ArchiveV2HotBlockHeader,
    tx_count: u32,
    tx_rows_len: usize,
    tx_rows: impl IntoIterator<Item = ArchiveV2HotTxRow>,
    message_bytes: &[u8],
    metadata_bytes: &[u8],
    hot: &ArchiveV2HotBlockIndexRow,
    message_schema: u8,
    metadata_schema: u8,
) -> Result<SlotReferences, String> {
    collect_from_parts_retaining(
        header,
        tx_count,
        tx_rows_len,
        tx_rows,
        message_bytes,
        metadata_bytes,
        hot,
        message_schema,
        metadata_schema,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_from_parts_retaining(
    header: &ArchiveV2HotBlockHeader,
    tx_count: u32,
    tx_rows_len: usize,
    tx_rows: impl IntoIterator<Item = ArchiveV2HotTxRow>,
    message_bytes: &[u8],
    metadata_bytes: &[u8],
    hot: &ArchiveV2HotBlockIndexRow,
    message_schema: u8,
    metadata_schema: u8,
    mut retained: Option<&mut PredecodedTxList>,
) -> Result<SlotReferences, String> {
    if header.slot != hot.slot
        || tx_count != hot.tx_count
        || tx_rows_len != hot.tx_count as usize
        || tx_rows_len > MAX_TRANSACTIONS
    {
        return Err("hot block identity differs from reference source row".into());
    }
    let message_schema = match message_schema {
        MESSAGE_CURRENT => MessageSchema::Current,
        MESSAGE_MAY24 => MessageSchema::May24,
        _ => return Err("unsupported reference message schema".into()),
    };
    let metadata_schema = match metadata_schema {
        METADATA_CURRENT => MetadataSchema::Current,
        METADATA_LEGACY => MetadataSchema::Legacy,
        _ => return Err("unsupported reference metadata schema".into()),
    };
    let mut refs = SlotReferences {
        slot: hot.slot,
        parent_slot: header.parent_slot,
        blockhash_id: header.blockhash_id,
        previous_blockhash_id: header.previous_blockhash_id,
        signature_counts: Vec::with_capacity(tx_rows_len),
        pubkeys: Vec::new(),
        blockhashes: Vec::new(),
        votes: Vec::new(),
    };
    let mut hashes = Vec::with_capacity(16);
    hashes.push(refs.current_hash_id()?);
    if let Some(id) = refs.parent_hash_id()? {
        hashes.push(id);
    }
    let mut pubkeys = Vec::with_capacity(tx_rows_len.saturating_mul(2).min(65_536));
    let mut votes = Vec::<(u32, u8)>::with_capacity(32);
    // Direct-mapped stack filters avoid pushing repeated hot pubkey/blockhash/vote IDs
    // thousands of times before final sort+dedup. Zero false negatives: collisions simply push.
    const PK_FILTER_LEN: usize = 2048;
    const PK_FILTER_MASK: usize = PK_FILTER_LEN - 1;
    let mut pk_seen = [0u32; PK_FILTER_LEN];
    let mut bh_seen = [i32::MIN; 32];
    for &bh in &hashes {
        if bh != i32::MIN {
            let mut h = (bh as u32) ^ ((bh as u32) >> 16);
            h = h.wrapping_mul(0x7feb_352d);
            h ^= h >> 15;
            bh_seen[(h as usize) & 31] = bh;
        }
    }
    let mut vote_seen = [(u32::MAX, 0u8); 32];
    let mut push_key = |value: CompactPubkey, out: &mut Vec<u32>| -> Result<(), String> {
        if let CompactPubkey::Id(id) = value {
            if id == 0 {
                out.push(0);
                return Ok(());
            }
            let mut h = id ^ (id >> 16);
            h = h.wrapping_mul(0x7feb_352d);
            h ^= h >> 15;
            let slot = (h as usize) & PK_FILTER_MASK;
            if pk_seen[slot] == id {
                return Ok(());
            }
            pk_seen[slot] = id;
            out.push(id);
            if out.len() >= MAX_FAMILY_IDS * 2 {
                compact_sorted(out, "pubkey reference family")?;
            }
        }
        Ok(())
    };
    if let Some(rewards) = &header.rewards {
        for reward in &rewards.decoded {
            push_key(reward.pubkey, &mut pubkeys)?;
        }
    }

    // Zero-allocation fast path when collecting references on Current schemas without retaining decoded payloads!
    if retained.is_none()
        && message_schema == MessageSchema::Current
        && metadata_schema == MetadataSchema::Current
    {
        let mut scan_scratch = crate::wire_decode::RefScanScratch::default();
        for (index, row) in tx_rows.into_iter().enumerate() {
            if row.tx_index as usize != index
                || row.reserved != [0; 3]
                || row.flags
                    & (ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK
                        | ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK)
                    != 0
            {
                return Err(
                    "raw fallback or invalid transaction row cannot supply complete references"
                        .into(),
                );
            }
            refs.signature_counts.push(row.signature_count);
            let required = crate::wire_decode::scan_message_refs_current(
                region(message_bytes, row.message_offset, row.message_len)?,
                |k| push_key(k, &mut pubkeys),
                |bh_id| {
                    if bh_id != i32::MIN {
                        let mut h = (bh_id as u32) ^ ((bh_id as u32) >> 16);
                        h = h.wrapping_mul(0x7feb_352d);
                        h ^= h >> 15;
                        let slot = (h as usize) & 31;
                        if bh_seen[slot] == bh_id {
                            return Ok(());
                        }
                        bh_seen[slot] = bh_id;
                    }
                    hashes.push(bh_id);
                    if hashes.len() >= MAX_FAMILY_IDS * 2 {
                        compact_sorted(&mut hashes, "reference family")?;
                    }
                    Ok(())
                },
                |v, mask| {
                    if let ArchiveV2VoteHashRef::Block(id) = v {
                        if id != u32::MAX {
                            let mut h = id ^ (id >> 16);
                            h = h.wrapping_mul(0x7feb_352d);
                            h ^= h >> 15;
                            let slot = (h as usize) & 31;
                            let entry = &mut vote_seen[slot];
                            if entry.0 == id && (entry.1 & mask) == mask {
                                return Ok(());
                            }
                            if entry.0 == id {
                                entry.1 |= mask;
                            } else {
                                *entry = (id, mask);
                            }
                        }
                        votes.push((id, mask));
                        if votes.len() >= MAX_FAMILY_IDS * 2 {
                            compact_votes(&mut votes)?;
                        }
                    }
                    Ok(())
                },
            )?;
            if required != row.signature_count {
                return Err("message signature count differs from hot transaction row".into());
            }
            if row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA != 0 {
                crate::wire_decode::scan_metadata_refs_current(
                    region(metadata_bytes, row.metadata_offset, row.metadata_len)?,
                    &mut scan_scratch,
                    |k| push_key(k, &mut pubkeys),
                )?;
            }
        }
        compact_sorted(&mut pubkeys, "pubkey reference family")?;
        compact_sorted(&mut hashes, "reference family")?;
        compact_votes(&mut votes)?;
        refs.pubkeys = pubkeys;
        refs.blockhashes = hashes;
        refs.votes = votes
            .into_iter()
            .map(|(block_id, mask)| VoteReference {
                block_id,
                bank_hash: mask & 1 != 0,
                block_id_hash: mask & 2 != 0,
            })
            .collect();
        refs.validate(hot)?;
        return Ok(refs);
    }
    for (index, row) in tx_rows.into_iter().enumerate() {
        if row.tx_index as usize != index
            || row.reserved != [0; 3]
            || row.flags
                & (ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK | ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK)
                != 0
        {
            return Err(
                "raw fallback or invalid transaction row cannot supply complete references".into(),
            );
        }
        refs.signature_counts.push(row.signature_count);
        let message = archive_schema::decode_message(
            message_schema,
            region(message_bytes, row.message_offset, row.message_len)?,
        )?;
        let (accounts, recent, instructions, required) = match &message {
            ArchiveV2HotMessagePayload::Legacy(v) => (
                &v.account_keys,
                &v.recent_blockhash,
                &v.instructions,
                v.header.num_required_signatures,
            ),
            ArchiveV2HotMessagePayload::V0(v) => {
                for lookup in &v.address_table_lookups {
                    push_key(lookup.account_key, &mut pubkeys)?;
                }
                (
                    &v.account_keys,
                    &v.recent_blockhash,
                    &v.instructions,
                    v.header.num_required_signatures,
                )
            }
            ArchiveV2HotMessagePayload::V1(v) => (
                &v.account_keys,
                &v.recent_blockhash,
                &v.instructions,
                v.header.num_required_signatures,
            ),
        };
        if required != row.signature_count {
            return Err("message signature count differs from hot transaction row".into());
        }
        for value in accounts {
            push_key(*value, &mut pubkeys)?;
        }
        if let blockzilla_compact::OwnedCompactRecentBlockhash::Id(id) = recent {
            hashes.push(*id);
            if hashes.len() >= MAX_FAMILY_IDS * 2 {
                compact_sorted(&mut hashes, "reference family")?;
            }
        }
        for instruction in instructions {
            let mut push_vote = |value: ArchiveV2VoteHashRef, mask: u8| -> Result<(), String> {
                if let ArchiveV2VoteHashRef::Block(id) = value {
                    votes.push((id, mask));
                    if votes.len() >= MAX_FAMILY_IDS * 2 {
                        compact_votes(&mut votes)?;
                    }
                }
                Ok(())
            };
            match &instruction.data {
                ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(v)
                | ArchiveV2HotInstructionData::VoteCompactUpdateVoteStateSwitch {
                    update: v, ..
                } => push_vote(v.hash, 1)?,
                ArchiveV2HotInstructionData::VoteTowerSync(v)
                | ArchiveV2HotInstructionData::VoteTowerSyncSwitch { tower: v, .. } => {
                    push_vote(v.update.hash, 1)?;
                    push_vote(v.block_id_hash, 2)?;
                }
                _ => {}
            }
        }
        let decoded_meta = if row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA != 0 {
            let meta = archive_schema::decode_metadata(
                metadata_schema,
                region(metadata_bytes, row.metadata_offset, row.metadata_len)?,
            )?;
            for value in meta
                .loaded_writable_addresses
                .iter()
                .chain(&meta.loaded_readonly_addresses)
            {
                push_key(*value, &mut pubkeys)?;
            }
            for balance in meta
                .pre_token_balances
                .iter()
                .chain(&meta.post_token_balances)
            {
                for value in [balance.mint, balance.owner, balance.program_id]
                    .into_iter()
                    .flatten()
                {
                    push_key(value, &mut pubkeys)?;
                }
            }
            for reward in &meta.rewards {
                push_key(reward.pubkey, &mut pubkeys)?;
            }
            if let Some(value) = &meta.return_data {
                push_key(value.program_id, &mut pubkeys)?;
            }
            if let Some(logs) = &meta.logs {
                logs.try_for_each_pubkey(|value| {
                    push_key(value, &mut pubkeys)?;
                    Ok::<(), String>(())
                })?;
            }
            Some(meta)
        } else {
            None
        };
        if let Some(out) = retained.as_deref_mut() {
            out.push((message, decoded_meta));
        }
    }
    compact_sorted(&mut pubkeys, "pubkey reference family")?;
    compact_sorted(&mut hashes, "reference family")?;
    compact_votes(&mut votes)?;
    refs.pubkeys = pubkeys;
    refs.blockhashes = hashes;
    refs.votes = votes
        .into_iter()
        .map(|(block_id, mask)| VoteReference {
            block_id,
            bank_hash: mask & 1 != 0,
            block_id_hash: mask & 2 != 0,
        })
        .collect();
    refs.validate(hot)?;
    Ok(refs)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TailSchema {
    HashOnly32,
    HashAndSlot40,
}

pub struct ResolvedTables {
    pub blockhash: [u8; 32],
    pub previous_blockhash: [u8; 32],
    pub pubkeys: Vec<ArchiveV2BlockAccessPubkey>,
    pub blockhashes: Vec<ArchiveV2BlockAccessBlockhash>,
    pub vote_hashes: Vec<ArchiveV2BlockAccessVoteHash>,
}

impl ResolvedTables {
    /// Construct the existing resolution envelope without reading or allocating signatures.
    pub fn into_resolution(
        self,
        references: &SlotReferences,
        locator: LocatorV1,
        objects: Vec<NamedSourceObject>,
    ) -> Result<ResolutionV1, String> {
        references.validate(&locator.hot.into())?;
        if references.slot != locator.hot.slot
            || references.parent_slot != locator.parent_slot
            || self.blockhash != locator.blockhash
            || self.previous_blockhash != locator.previous_blockhash
        {
            return Err("resolved block identity differs from locator".into());
        }
        validate_resolved_table_membership(
            &self.pubkeys,
            &self.blockhashes,
            &self.vote_hashes,
            &references.pubkeys,
            &references.blockhashes,
            references
                .votes
                .iter()
                .map(|v| (v.block_id, v.bank_hash, v.block_id_hash)),
        )?;
        let value = ResolutionV1::from_resolved_tables(
            locator,
            objects,
            &references.signature_counts,
            &self.pubkeys,
            &self.blockhashes,
            &self.vote_hashes,
        )?;
        Ok(value)
    }
}

fn identity<'a>(
    objects: &'a [NamedSourceObject],
    name: &str,
) -> Result<&'a SourceObjectIdentity, String> {
    let value = objects
        .iter()
        .find(|o| o.name == name)
        .ok_or_else(|| format!("missing table identity {name}"))?;
    value.identity.validate()?;
    Ok(&value.identity)
}

/// Sorted nearby reads are joined into bounded 64 KiB windows across OS-page gaps,
/// reusing a single caller-supplied scratch buffer without per-window heap allocations.
/// Reader abstraction for local fixed-width table resolution, supporting an optional
/// hot-prefix RAM slice (`0..prefix.len()`) and batched concurrent range reads.
pub trait TableRangeReader {
    /// Optional immutable leading bytes (`0..prefix.len()`) of `name` already pinned in RAM.
    fn cached_prefix(&self, _name: &str) -> Option<&[u8]> {
        None
    }

    /// Read a single byte range `[offset .. offset + length)` into `buf` (replacing its contents).
    fn read_into(
        &mut self,
        name: &str,
        offset: u64,
        length: usize,
        buf: &mut Vec<u8>,
    ) -> Result<(), String>;

    /// Read multiple byte ranges `(offset, length)` from `name` concatenated in exact order into `out`.
    fn read_batch(
        &mut self,
        name: &str,
        ranges: &[(u64, usize)],
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        let total = ranges
            .iter()
            .try_fold(0usize, |acc, &(_, len)| acc.checked_add(len))
            .ok_or_else(|| format!("{name} batch byte length overflows"))?;
        out.clear();
        if out.capacity() < total {
            out.reserve(total);
        }
        let mut tmp = Vec::new();
        for &(offset, length) in ranges {
            self.read_into(name, offset, length, &mut tmp)?;
            if tmp.len() != length {
                return Err(format!("short {name} table window"));
            }
            out.extend_from_slice(&tmp);
        }
        Ok(())
    }
}

struct ClosureTableReader<F> {
    read_into: F,
}

impl<F> TableRangeReader for ClosureTableReader<F>
where
    F: FnMut(&str, u64, usize, &mut Vec<u8>) -> Result<(), String>,
{
    fn read_into(
        &mut self,
        name: &str,
        offset: u64,
        length: usize,
        buf: &mut Vec<u8>,
    ) -> Result<(), String> {
        (self.read_into)(name, offset, length, buf)
    }
}

fn fixed_into<const N: usize, T>(
    name: &str,
    len: usize,
    id_at: impl Fn(usize) -> u64,
    object: &SourceObjectIdentity,
    scratch: &mut Vec<u8>,
    reader: &mut impl TableRangeReader,
    mut map_record: impl FnMut(usize, &[u8; N]) -> Result<T, String>,
) -> Result<Vec<T>, String> {
    let total_records = object.length / N as u64;
    if !object.length.is_multiple_of(N as u64)
        || len > MAX_FAMILY_IDS
        || !(0..len.saturating_sub(1)).all(|i| id_at(i) < id_at(i + 1))
        || (len > 0 && id_at(len - 1) >= total_records)
    {
        return Err(format!("invalid {name} table length or ID range"));
    }
    let mut out = Vec::with_capacity(len);
    let mut cold_start = 0usize;
    if let Some(prefix) = reader.cached_prefix(name) {
        let clamped_len = prefix
            .len()
            .min(usize::try_from(object.length).unwrap_or(usize::MAX));
        let prefix_records = (clamped_len / N) as u64;
        if prefix_records > 0 && len > 0 {
            let mut lo = 0usize;
            let mut hi = len;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                if id_at(mid) < prefix_records {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            cold_start = lo;
            for idx in 0..cold_start {
                let id = id_at(idx) as usize;
                let start = id * N;
                let record: &[u8; N] = prefix[start..start + N]
                    .try_into()
                    .expect("checked prefix table record");
                out.push(map_record(idx, record)?);
            }
        }
    }
    let cold_len = len - cold_start;
    if cold_len == 0 {
        return Ok(out);
    }
    let ranges = crate::range_resolver::plan_ranges_by::<N>(
        cold_len,
        |i| id_at(cold_start + i),
        total_records,
        crate::range_resolver::RangePlanConfig {
            request_overhead_bytes: MAX_RECORD_GAP_BYTES as usize,
            max_range_bytes: MAX_TABLE_WINDOW,
            max_total_bytes: 512 * 1024 * 1024,
        },
    )
    .map_err(|err| format!("invalid {name} table length or ID range: {err}"))?;
    if ranges.len() == 1 {
        let range = &ranges[0];
        let offset = range.byte_offset::<N>().ok_or("table offset overflow")?;
        let length = range.byte_len::<N>().ok_or("table length overflow")?;
        reader.read_into(name, offset, length, scratch)?;
        if scratch.len() != length {
            return Err(format!("short {name} table window"));
        }
        for rel_idx in range.id_range.clone() {
            let idx = cold_start + rel_idx;
            let id = id_at(idx);
            let start = usize::try_from((id - range.first_record) * N as u64)
                .map_err(|_| "table index overflow")?;
            let record: &[u8; N] = scratch[start..start + N]
                .try_into()
                .expect("checked fixed table window");
            out.push(map_record(idx, record)?);
        }
        return Ok(out);
    }
    let mut batch_specs = Vec::with_capacity(ranges.len());
    let mut expected_total = 0usize;
    for range in &ranges {
        let offset = range.byte_offset::<N>().ok_or("table offset overflow")?;
        let length = range.byte_len::<N>().ok_or("table length overflow")?;
        expected_total = expected_total
            .checked_add(length)
            .ok_or("table batch length overflow")?;
        batch_specs.push((offset, length));
    }
    reader.read_batch(name, &batch_specs, scratch)?;
    if scratch.len() != expected_total {
        return Err(format!("short {name} table batch"));
    }
    let mut chunk_start = 0usize;
    for (range, &(_, length)) in ranges.iter().zip(batch_specs.iter()) {
        let chunk = &scratch[chunk_start..chunk_start + length];
        for rel_idx in range.id_range.clone() {
            let idx = cold_start + rel_idx;
            let id = id_at(idx);
            let start = usize::try_from((id - range.first_record) * N as u64)
                .map_err(|_| "table index overflow")?;
            let record: &[u8; N] = chunk[start..start + N]
                .try_into()
                .expect("checked fixed table window");
            out.push(map_record(idx, record)?);
        }
        chunk_start += length;
    }
    Ok(out)
}

/// Resolve only typed IDs requested by one decoded hot block. The callback must
/// read an already pinned local object set. It is never called for signatures.
pub fn resolve(
    references: &SlotReferences,
    hot: &ArchiveV2HotBlockIndexRow,
    objects: &[NamedSourceObject],
    tail_schema: TailSchema,
    mut read: impl FnMut(&str, u64, usize) -> Result<Vec<u8>, String>,
) -> Result<ResolvedTables, String> {
    let mut scratch = Vec::new();
    resolve_with_scratch(
        references,
        hot,
        objects,
        tail_schema,
        &mut scratch,
        |name, offset, length, buf| {
            *buf = read(name, offset, length)?;
            Ok(())
        },
    )
}

/// Resolve typed IDs using a caller-reusable window buffer (`scratch`) so zero per-window
/// heap buffers or intermediate maps are allocated.
pub fn resolve_with_scratch(
    references: &SlotReferences,
    hot: &ArchiveV2HotBlockIndexRow,
    objects: &[NamedSourceObject],
    tail_schema: TailSchema,
    scratch: &mut Vec<u8>,
    read_into: impl FnMut(&str, u64, usize, &mut Vec<u8>) -> Result<(), String>,
) -> Result<ResolvedTables, String> {
    let mut reader = ClosureTableReader { read_into };
    resolve_with_reader(references, hot, objects, tail_schema, scratch, &mut reader)
}

/// Resolve typed IDs through a [`TableRangeReader`] supporting optional hot-prefix RAM slices
/// and batched concurrent range reads.
pub fn resolve_with_reader(
    references: &SlotReferences,
    hot: &ArchiveV2HotBlockIndexRow,
    objects: &[NamedSourceObject],
    tail_schema: TailSchema,
    scratch: &mut Vec<u8>,
    reader: &mut impl TableRangeReader,
) -> Result<ResolvedTables, String> {
    references.validate(hot)?;
    if objects.len() > 32 || objects.windows(2).any(|v| v[0].name >= v[1].name) {
        return Err("table source objects must be bounded, sorted and unique".into());
    }
    let pubkeys = fixed_into::<32, _>(
        "registry.bin",
        references.pubkeys.len(),
        |i| u64::from(references.pubkeys[i]) - 1,
        identity(objects, "registry.bin")?,
        scratch,
        reader,
        |i, record| {
            Ok(ArchiveV2BlockAccessPubkey {
                id: references.pubkeys[i],
                pubkey: *record,
            })
        },
    )?;
    let bh_object = identity(objects, "blockhash_registry.bin")?;
    let has_separate_tail = objects.iter().any(|o| o.name == "prev_blockhash_tail.bin");
    let merged_bh = if !has_separate_tail
        && bh_object.length >= ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN as u64
    {
        reader.read_into(
            "blockhash_registry.bin",
            0,
            ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN,
            scratch,
        )?;
        if scratch.len() == ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN
            && is_merged_blockhash_registry_v3(scratch)
        {
            let epoch = references.slot / 432_000;
            let hdr = decode_merged_blockhash_registry_header_v3(scratch, Some(epoch), 432_000)
                .map_err(|e| format!("invalid BZBHR001 blockhash_registry.bin header: {e}"))?;
            let block_count = hdr.block_count_from_file_bytes(bh_object.length)?;
            Some((hdr, block_count))
        } else {
            None
        }
    } else {
        None
    };
    let mut tail = Vec::new();
    let blockhashes = if let Some((hdr, block_count)) = merged_bh {
        let mut phys_ids = Vec::with_capacity(references.blockhashes.len());
        for &id in &references.blockhashes {
            phys_ids.push(hdr.physical_record_index_for_id(id, block_count)?);
        }
        if references.slot != 0
            && references.blockhash_id == 0
            && references.previous_blockhash_id == 0
            && hdr.prev_last_slot != 0
            && hdr.prev_last_slot != references.parent_slot
        {
            return Err("BZBHR001 predecessor slot differs from actual parent".into());
        }
        fixed_into::<32, _>(
            "blockhash_registry.bin",
            references.blockhashes.len(),
            |i| phys_ids[i],
            bh_object,
            scratch,
            reader,
            |i, record| {
                Ok(ArchiveV2BlockAccessBlockhash {
                    id: references.blockhashes[i],
                    blockhash: *record,
                })
            },
        )?
    } else {
        let pos_start = references.blockhashes.partition_point(|id| *id < 0);
        let pos_hashes = &references.blockhashes[pos_start..];
        let current_hashes = fixed_into::<32, _>(
            "blockhash_registry.bin",
            pos_hashes.len(),
            |i| pos_hashes[i] as u64,
            bh_object,
            scratch,
            reader,
            |i, record| {
                Ok(ArchiveV2BlockAccessBlockhash {
                    id: pos_hashes[i],
                    blockhash: *record,
                })
            },
        )?;
        if pos_start > 0 {
            let source = identity(objects, "prev_blockhash_tail.bin")?;
            let width = match tail_schema {
                TailSchema::HashOnly32 => 32,
                TailSchema::HashAndSlot40 => 40,
            };
            let is_v3_tail_len = tail_schema == TailSchema::HashAndSlot40
                && source.length >= (ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN as u64 + 40)
                && source.length <= (ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN as u64 + 300 * 40)
                && (source.length - ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN as u64)
                    .is_multiple_of(40);
            if !is_v3_tail_len
                && (source.length == 0
                    || source.length > 300 * width
                    || !source.length.is_multiple_of(width))
            {
                return Err("previous hash tail length differs from its declared schema".into());
            }
            reader.read_into(
                "prev_blockhash_tail.bin",
                0,
                source.length as usize,
                scratch,
            )?;
            if scratch.len() as u64 != source.length {
                return Err("short previous hash tail".into());
            }
            if is_prev_blockhash_tail_v3(scratch) {
                if tail_schema != TailSchema::HashAndSlot40 {
                    return Err("BZPHT001 previous hash tail requires HashAndSlot40 schema".into());
                }
                let epoch = references.slot / 432_000;
                let entries = decode_prev_blockhash_tail_v3(scratch, epoch, 432_000)
                    .map_err(|e| format!("invalid BZPHT001 previous hash tail: {e}"))?;
                tail.reserve(entries.len());
                for entry in entries {
                    tail.push((entry.hash, Some(entry.slot)));
                }
            } else {
                if is_v3_tail_len {
                    return Err("previous hash tail length differs from its declared schema".into());
                }
                tail.reserve(scratch.len() / width as usize);
                let epoch_first = references.slot / 432_000 * 432_000;
                let mut previous_slot = None;
                for record in scratch.chunks_exact(width as usize) {
                    let slot = if width == 40 {
                        let slot = u64::from_le_bytes(
                            record[32..40].try_into().expect("checked tail width"),
                        );
                        if slot < epoch_first.saturating_sub(432_000)
                            || slot >= epoch_first
                            || previous_slot.is_some_and(|previous| previous >= slot)
                        {
                            return Err(
                                "previous hash tail slots are outside the pinned previous epoch"
                                    .into(),
                            );
                        }
                        previous_slot = Some(slot);
                        Some(slot)
                    } else {
                        None
                    };
                    tail.push((
                        <[u8; 32]>::try_from(&record[..32]).expect("checked tail hash"),
                        slot,
                    ));
                }
            }
        }
        if pos_start == 0 {
            current_hashes
        } else {
            let mut combined = Vec::with_capacity(references.blockhashes.len());
            for id in &references.blockhashes[..pos_start] {
                let ordinal = (tail.len() as i64)
                    .checked_add(i64::from(*id))
                    .filter(|n| *n >= 0)
                    .ok_or("previous hash ID exceeds tail")? as usize;
                let value = tail.get(ordinal).ok_or("previous hash ID exceeds tail")?.0;
                combined.push(ArchiveV2BlockAccessBlockhash {
                    id: *id,
                    blockhash: value,
                });
            }
            combined.extend(current_hashes);
            combined
        }
    };
    let hash = |id| {
        blockhashes
            .binary_search_by_key(&id, |v| v.id)
            .ok()
            .map(|i| blockhashes[i].blockhash)
            .ok_or("missing resolved header hash".to_string())
    };
    let blockhash = hash(references.current_hash_id()?)?;
    let previous_blockhash = match references.parent_hash_id()? {
        Some(id) => hash(id)?,
        None => [0; 32],
    };
    if references.slot != 0
        && references.blockhash_id == 0
        && references.previous_blockhash_id == 0
        && tail
            .last()
            .and_then(|v| v.1)
            .is_some_and(|slot| slot != references.parent_slot)
    {
        return Err("legacy predecessor tail slot differs from actual parent".into());
    }
    let vote_hashes = if references.votes.is_empty() {
        Vec::new()
    } else {
        let vote_obj = identity(objects, "vote_hash_registry.bin")?;
        let v2_hdr = if vote_obj.length >= ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN as u64
            && vote_obj.length.is_multiple_of(32)
        {
            reader.read_into(
                "vote_hash_registry.bin",
                0,
                ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN,
                scratch,
            )?;
            if scratch.len() == ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN
                && is_vote_hash_registry_v2(scratch)
            {
                let epoch_u32 = u32::try_from(references.slot / 432_000).ok();
                let hdr = decode_vote_hash_registry_header_v2(scratch, epoch_u32)
                    .map_err(|e| format!("invalid BZVHR002 vote_hash_registry.bin header: {e}"))?;
                if hdr.expected_file_bytes() != Some(vote_obj.length) {
                    return Err(
                        "BZVHR002 vote_hash_registry.bin byte length differs from header".into(),
                    );
                }
                Some(hdr)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(hdr) = v2_hdr {
            match hdr.row_len {
                ARCHIVE_V3_VOTE_HASH_ROW_LEN_BANK_ONLY => fixed_into::<32, _>(
                    "vote_hash_registry.bin",
                    references.votes.len(),
                    |i| u64::from(references.votes[i].block_id) + 2,
                    vote_obj,
                    scratch,
                    reader,
                    |i, record| {
                        let request = &references.votes[i];
                        let (bank, bid) = decode_vote_hash_row_v2(record, 32)?;
                        if (request.bank_hash && bank.is_none()) || request.block_id_hash {
                            return Err("BZVHR002 32B vote record omits a required hash".into());
                        }
                        Ok(ArchiveV2BlockAccessVoteHash {
                            block_id: request.block_id,
                            bank_hash: bank,
                            block_id_hash: bid,
                        })
                    },
                )?,
                ARCHIVE_V3_VOTE_HASH_ROW_LEN_DUAL => fixed_into::<64, _>(
                    "vote_hash_registry.bin",
                    references.votes.len(),
                    |i| u64::from(references.votes[i].block_id) + 1,
                    vote_obj,
                    scratch,
                    reader,
                    |i, record| {
                        let request = &references.votes[i];
                        let (bank, bid) = decode_vote_hash_row_v2(record, 64)?;
                        if (request.bank_hash && bank.is_none())
                            || (request.block_id_hash && bid.is_none())
                        {
                            return Err("BZVHR002 64B vote record omits a required hash".into());
                        }
                        Ok(ArchiveV2BlockAccessVoteHash {
                            block_id: request.block_id,
                            bank_hash: bank,
                            block_id_hash: bid,
                        })
                    },
                )?,
                other => return Err(format!("unsupported BZVHR002 row_len {other}")),
            }
        } else {
            fixed_into::<65, _>(
                "vote_hash_registry.bin",
                references.votes.len(),
                |i| u64::from(references.votes[i].block_id),
                vote_obj,
                scratch,
                reader,
                |i, record| {
                    let request = &references.votes[i];
                    if record[0] & !3 != 0
                        || (request.bank_hash && record[0] & 1 == 0)
                        || (request.block_id_hash && record[0] & 2 == 0)
                    {
                        return Err("vote record omits a required hash or has unknown flags".into());
                    }
                    Ok(ArchiveV2BlockAccessVoteHash {
                        block_id: request.block_id,
                        bank_hash: (record[0] & 1 != 0)
                            .then(|| record[1..33].try_into().expect("checked vote width")),
                        block_id_hash: (record[0] & 2 != 0)
                            .then(|| record[33..65].try_into().expect("checked vote width")),
                    })
                },
            )?
        }
    };
    Ok(ResolvedTables {
        blockhash,
        previous_blockhash,
        pubkeys,
        blockhashes,
        vote_hashes,
    })
}

#[inline(always)]
fn prefetch_read_l1(ptr: *const u8) {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `_mm_prefetch` is a non-faulting hardware cache hint; invalid addresses are ignored by CPU.
    unsafe {
        core::arch::x86_64::_mm_prefetch(ptr.cast::<i8>(), core::arch::x86_64::_MM_HINT_T0);
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = ptr;
}

/// Zero-copy, zero-coalescing direct-slice table lookup for memory-mapped local files.
/// Touches only the exact `N`-byte records referenced by the block (no 4 KiB gap read
/// amplification and no intermediate 64 KiB scratch copies), and prefetches 12 entries ahead
/// to pipeline DRAM/TLB misses across multi-hundred-MiB `registry.bin` tables.
fn fixed_from_slice<const N: usize, T>(
    name: &str,
    len: usize,
    already_strictly_ascending: bool,
    id_at: impl Fn(usize) -> u64,
    object: &SourceObjectIdentity,
    table: &[u8],
    mut map_record: impl FnMut(usize, &[u8; N]) -> Result<T, String>,
) -> Result<Vec<T>, String> {
    let max_records = object.length / N as u64;
    if !object.length.is_multiple_of(N as u64)
        || table.len() as u64 != object.length
        || len > MAX_FAMILY_IDS
        || (!already_strictly_ascending
            && !(0..len.saturating_sub(1)).all(|i| id_at(i) < id_at(i + 1)))
        || (len > 0 && id_at(len - 1) >= max_records)
    {
        return Err(format!("invalid {name} table length or ID range"));
    }
    const PREFETCH_DIST: usize = 12;
    let base_ptr = table.as_ptr();
    let mut out = Vec::with_capacity(len);
    for idx in 0..len {
        if idx + PREFETCH_DIST < len {
            let pf_off = (id_at(idx + PREFETCH_DIST) as usize) * N;
            // SAFETY: `id_at` is strictly ascending and `id_at(len - 1) < max_records`,
            // so `pf_off + N <= table.len()`.
            unsafe {
                prefetch_read_l1(base_ptr.add(pf_off));
            }
        }
        let off = (id_at(idx) as usize) * N;
        // SAFETY: `id_at` is strictly ascending and `id_at(len - 1) < max_records`
        // with `table.len() == max_records * N`, so `off + N <= table.len()`.
        let record: &[u8; N] = unsafe { &*(base_ptr.add(off) as *const [u8; N]) };
        out.push(map_record(idx, record)?);
    }
    Ok(out)
}

/// Specialized SIMD 32-byte record gather for flat `BZV3RES1` `registry.bin` pubkey resolution.
/// Each 32-byte pubkey in `mmap`ped `registry.bin` fits in a single 256-bit AVX2 register
/// (`_mm256_loadu_si256` / `_mm256_storeu_si256`), avoiding per-record `Vec::push` capacity checks
/// and `Result` branches while prefetching 16 entries ahead to hide L3/DRAM latency.
fn gather_fixed_32_from_slice(
    name: &str,
    ids: &[u32],
    already_strictly_ascending: bool,
    object: &SourceObjectIdentity,
    table: &[u8],
) -> Result<Vec<[u8; 32]>, String> {
    let len = ids.len();
    let max_records = object.length / 32;
    if !object.length.is_multiple_of(32)
        || table.len() as u64 != object.length
        || len > MAX_FAMILY_IDS
        || (!already_strictly_ascending && !(0..len.saturating_sub(1)).all(|i| ids[i] < ids[i + 1]))
        || (len > 0 && (ids[0] == 0 || u64::from(ids[len - 1]) > max_records))
    {
        return Err(format!("invalid {name} table length or ID range"));
    }
    const PREFETCH_DIST: usize = 16;
    let base_ptr = table.as_ptr();
    let mut out = Vec::<[u8; 32]>::with_capacity(len);
    let dst_ptr = out.as_mut_ptr().cast::<u8>();
    for idx in 0..len {
        if idx + PREFETCH_DIST < len {
            let pf_off = ((ids[idx + PREFETCH_DIST] as usize) - 1) * 32;
            // SAFETY: `ids` is strictly ascending in `1..=max_records`, so `pf_off + 32 <= table.len()`.
            unsafe {
                prefetch_read_l1(base_ptr.add(pf_off));
            }
        }
        let off = ((ids[idx] as usize) - 1) * 32;
        // SAFETY: `off + 32 <= table.len()` and `idx < out.capacity()`, non-overlapping slices.
        unsafe {
            let src = base_ptr.add(off);
            let dst = dst_ptr.add(idx * 32);
            #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
            {
                use core::arch::x86_64::{__m256i, _mm256_loadu_si256, _mm256_storeu_si256};
                let v = _mm256_loadu_si256(src.cast::<__m256i>());
                _mm256_storeu_si256(dst.cast::<__m256i>(), v);
            }
            #[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
            {
                core::ptr::copy_nonoverlapping(src, dst, 32);
            }
        }
    }
    // SAFETY: All `len` elements in `0..len` were initialized above.
    unsafe {
        out.set_len(len);
    }
    Ok(out)
}

/// V3-native resolved tables with flat packed `[u8; 32]` pubkeys (avoiding an intermediate
/// `Vec<ArchiveV2BlockAccessPubkey>` allocation and 3,750-element copy on `BZV3RES1` requests).
pub struct FlatResolvedTables {
    pub blockhash: [u8; 32],
    pub previous_blockhash: [u8; 32],
    pub pubkeys: Vec<[u8; 32]>,
    pub blockhashes: Vec<ArchiveV2BlockAccessBlockhash>,
    pub vote_hashes: Vec<ArchiveV2BlockAccessVoteHash>,
}

/// Resolve typed IDs directly from memory-mapped immutable table slices without range
/// coalescing, `pread` syscalls, gap read amplification, or scratch buffer copies.
/// Supports both legacy 32/40-byte and V3 `BZPHT001` `prev_blockhash_tail.bin`.
/// Returns `(ResolvedTables, logical_bytes_read)`.
pub fn resolve_from_slices<'a>(
    references: &SlotReferences,
    hot: &ArchiveV2HotBlockIndexRow,
    objects: &[NamedSourceObject],
    tail_schema: TailSchema,
    table_slice: impl FnMut(&str) -> Result<&'a [u8], String>,
) -> Result<(ResolvedTables, u64), String> {
    let (pubkeys, blockhashes, vote_hashes, blockhash, previous_blockhash, logical_bytes) =
        resolve_from_slices_generic(
            references,
            hot,
            objects,
            tail_schema,
            false,
            table_slice,
            |i, record| {
                Ok(ArchiveV2BlockAccessPubkey {
                    id: references.pubkeys[i],
                    pubkey: *record,
                })
            },
            true,
        )?;
    Ok((
        ResolvedTables {
            blockhash,
            previous_blockhash,
            pubkeys,
            blockhashes,
            vote_hashes,
        },
        logical_bytes,
    ))
}

/// Resolve typed IDs directly into flat packed `[u8; 32]` pubkeys for `BZV3RES1` responses.
/// When `references_already_validated` is `true`, skips repeating `references.validate(hot)`.
pub fn resolve_from_slices_v3_flat<'a>(
    references: &SlotReferences,
    hot: &ArchiveV2HotBlockIndexRow,
    objects: &[NamedSourceObject],
    tail_schema: TailSchema,
    references_already_validated: bool,
    mut table_slice: impl FnMut(&str) -> Result<&'a [u8], String>,
) -> Result<(FlatResolvedTables, u64), String> {
    if !references_already_validated {
        references.validate(hot)?;
    }
    if objects.len() > 32 || objects.windows(2).any(|v| v[0].name >= v[1].name) {
        return Err("table source objects must be bounded, sorted and unique".into());
    }
    let pk_object = identity(objects, "registry.bin")?;
    let pubkeys = if references.pubkeys.is_empty() {
        if !pk_object.length.is_multiple_of(32) {
            return Err("invalid registry.bin table length or ID range".into());
        }
        Vec::new()
    } else {
        let table = table_slice("registry.bin")?;
        gather_fixed_32_from_slice("registry.bin", &references.pubkeys, true, pk_object, table)?
    };
    let pk_bytes = (references.pubkeys.len() as u64) * 32;
    let (_, blockhashes, vote_hashes, blockhash, previous_blockhash, tail_bytes) =
        resolve_from_slices_generic(
            references,
            hot,
            objects,
            tail_schema,
            true,
            table_slice,
            |_i, _record| Ok(()),
            false,
        )?;
    Ok((
        FlatResolvedTables {
            blockhash,
            previous_blockhash,
            pubkeys,
            blockhashes,
            vote_hashes,
        },
        pk_bytes.saturating_add(tail_bytes),
    ))
}

#[allow(clippy::type_complexity)]
fn resolve_from_slices_generic<'a, P>(
    references: &SlotReferences,
    hot: &ArchiveV2HotBlockIndexRow,
    objects: &[NamedSourceObject],
    tail_schema: TailSchema,
    references_already_validated: bool,
    mut table_slice: impl FnMut(&str) -> Result<&'a [u8], String>,
    map_pubkey: impl FnMut(usize, &[u8; 32]) -> Result<P, String>,
    resolve_pubkeys: bool,
) -> Result<
    (
        Vec<P>,
        Vec<ArchiveV2BlockAccessBlockhash>,
        Vec<ArchiveV2BlockAccessVoteHash>,
        [u8; 32],
        [u8; 32],
        u64,
    ),
    String,
> {
    if !references_already_validated {
        references.validate(hot)?;
    }
    if objects.len() > 32 || objects.windows(2).any(|v| v[0].name >= v[1].name) {
        return Err("table source objects must be bounded, sorted and unique".into());
    }
    let mut logical_bytes = 0u64;
    let pubkeys = if !resolve_pubkeys {
        Vec::new()
    } else if references.pubkeys.is_empty() {
        let object = identity(objects, "registry.bin")?;
        if !object.length.is_multiple_of(32) {
            return Err("invalid registry.bin table length or ID range".into());
        }
        Vec::new()
    } else {
        let object = identity(objects, "registry.bin")?;
        let table = table_slice("registry.bin")?;
        logical_bytes = logical_bytes.saturating_add((references.pubkeys.len() as u64) * 32);
        fixed_from_slice::<32, _>(
            "registry.bin",
            references.pubkeys.len(),
            true,
            |i| u64::from(references.pubkeys[i]) - 1,
            object,
            table,
            map_pubkey,
        )?
    };
    let bh_object = identity(objects, "blockhash_registry.bin")?;
    let bh_table = table_slice("blockhash_registry.bin")?;
    let mut tail = Vec::new();
    let blockhashes = if is_merged_blockhash_registry_v3(bh_table) {
        let epoch = references.slot / 432_000;
        let hdr = decode_merged_blockhash_registry_header_v3(bh_table, Some(epoch), 432_000)
            .map_err(|e| format!("invalid BZBHR001 blockhash_registry.bin header: {e}"))?;
        let block_count = hdr.block_count_from_file_bytes(bh_object.length)?;
        if references.slot != 0
            && references.blockhash_id == 0
            && references.previous_blockhash_id == 0
            && hdr.prev_last_slot != 0
            && hdr.prev_last_slot != references.parent_slot
        {
            return Err("BZBHR001 predecessor slot differs from actual parent".into());
        }
        if references.blockhashes.is_empty() {
            if bh_table.len() as u64 != bh_object.length {
                return Err("short blockhash_registry.bin table".into());
            }
            Vec::new()
        } else {
            let mut phys_ids = Vec::with_capacity(references.blockhashes.len());
            for &id in &references.blockhashes {
                phys_ids.push(hdr.physical_record_index_for_id(id, block_count)?);
            }
            logical_bytes =
                logical_bytes.saturating_add((references.blockhashes.len() as u64) * 32);
            fixed_from_slice::<32, _>(
                "blockhash_registry.bin",
                references.blockhashes.len(),
                true,
                |i| phys_ids[i],
                bh_object,
                bh_table,
                |i, record| {
                    Ok(ArchiveV2BlockAccessBlockhash {
                        id: references.blockhashes[i],
                        blockhash: *record,
                    })
                },
            )?
        }
    } else {
        let pos_start = references.blockhashes.partition_point(|id| *id < 0);
        let pos_hashes = &references.blockhashes[pos_start..];
        let current_hashes = if pos_hashes.is_empty() {
            if !bh_object.length.is_multiple_of(32) {
                return Err("invalid blockhash_registry.bin table length or ID range".into());
            }
            Vec::new()
        } else {
            logical_bytes = logical_bytes.saturating_add((pos_hashes.len() as u64) * 32);
            fixed_from_slice::<32, _>(
                "blockhash_registry.bin",
                pos_hashes.len(),
                true,
                |i| pos_hashes[i] as u64,
                bh_object,
                bh_table,
                |i, record| {
                    Ok(ArchiveV2BlockAccessBlockhash {
                        id: pos_hashes[i],
                        blockhash: *record,
                    })
                },
            )?
        };
        if pos_start > 0 {
            let source = identity(objects, "prev_blockhash_tail.bin")?;
            let width = match tail_schema {
                TailSchema::HashOnly32 => 32,
                TailSchema::HashAndSlot40 => 40,
            };
            let is_v3_tail_len = tail_schema == TailSchema::HashAndSlot40
                && source.length >= (ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN as u64 + 40)
                && source.length <= (ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN as u64 + 300 * 40)
                && (source.length - ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN as u64)
                    .is_multiple_of(40);
            if !is_v3_tail_len
                && (source.length == 0
                    || source.length > 300 * width
                    || !source.length.is_multiple_of(width))
            {
                return Err("previous hash tail length differs from its declared schema".into());
            }
            let raw_tail = table_slice("prev_blockhash_tail.bin")?;
            if raw_tail.len() as u64 != source.length {
                return Err("short previous hash tail".into());
            }
            logical_bytes = logical_bytes.saturating_add(source.length);
            if is_prev_blockhash_tail_v3(raw_tail) {
                if tail_schema != TailSchema::HashAndSlot40 {
                    return Err("BZPHT001 previous hash tail requires HashAndSlot40 schema".into());
                }
                let epoch = references.slot / 432_000;
                let entries = decode_prev_blockhash_tail_v3(raw_tail, epoch, 432_000)
                    .map_err(|e| format!("invalid BZPHT001 previous hash tail: {e}"))?;
                tail.reserve(entries.len());
                for entry in entries {
                    tail.push((entry.hash, Some(entry.slot)));
                }
            } else {
                if is_v3_tail_len {
                    return Err("previous hash tail length differs from its declared schema".into());
                }
                tail.reserve(raw_tail.len() / width as usize);
                let epoch_first = references.slot / 432_000 * 432_000;
                let mut previous_slot = None;
                for record in raw_tail.chunks_exact(width as usize) {
                    let slot = if width == 40 {
                        let slot = u64::from_le_bytes(
                            record[32..40].try_into().expect("checked tail width"),
                        );
                        if slot < epoch_first.saturating_sub(432_000)
                            || slot >= epoch_first
                            || previous_slot.is_some_and(|previous| previous >= slot)
                        {
                            return Err(
                                "previous hash tail slots are outside the pinned previous epoch"
                                    .into(),
                            );
                        }
                        previous_slot = Some(slot);
                        Some(slot)
                    } else {
                        None
                    };
                    tail.push((
                        <[u8; 32]>::try_from(&record[..32]).expect("checked tail hash"),
                        slot,
                    ));
                }
            }
        }
        if pos_start == 0 {
            current_hashes
        } else {
            let mut combined = Vec::with_capacity(references.blockhashes.len());
            for id in &references.blockhashes[..pos_start] {
                let ordinal = (tail.len() as i64)
                    .checked_add(i64::from(*id))
                    .filter(|n| *n >= 0)
                    .ok_or("previous hash ID exceeds tail")? as usize;
                let value = tail.get(ordinal).ok_or("previous hash ID exceeds tail")?.0;
                combined.push(ArchiveV2BlockAccessBlockhash {
                    id: *id,
                    blockhash: value,
                });
            }
            combined.extend(current_hashes);
            combined
        }
    };
    let hash = |id| {
        blockhashes
            .binary_search_by_key(&id, |v| v.id)
            .ok()
            .map(|i| blockhashes[i].blockhash)
            .ok_or("missing resolved header hash".to_string())
    };
    let blockhash = hash(references.current_hash_id()?)?;
    let previous_blockhash = match references.parent_hash_id()? {
        Some(id) => hash(id)?,
        None => [0; 32],
    };
    if references.slot != 0
        && references.blockhash_id == 0
        && references.previous_blockhash_id == 0
        && tail
            .last()
            .and_then(|v| v.1)
            .is_some_and(|slot| slot != references.parent_slot)
    {
        return Err("legacy predecessor tail slot differs from actual parent".into());
    }
    let vote_hashes = if references.votes.is_empty() {
        Vec::new()
    } else {
        let object = identity(objects, "vote_hash_registry.bin")?;
        let table = table_slice("vote_hash_registry.bin")?;
        if table.len() >= ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN
            && is_vote_hash_registry_v2(table)
        {
            let epoch_u32 = u32::try_from(references.slot / 432_000).ok();
            let hdr = decode_vote_hash_registry_header_v2(table, epoch_u32)
                .map_err(|e| format!("invalid BZVHR002 vote_hash_registry.bin header: {e}"))?;
            if hdr.expected_file_bytes() != Some(object.length)
                || table.len() as u64 != object.length
            {
                return Err(
                    "BZVHR002 vote_hash_registry.bin byte length differs from header".into(),
                );
            }
            logical_bytes = logical_bytes
                .saturating_add((references.votes.len() as u64) * u64::from(hdr.row_len));
            match hdr.row_len {
                ARCHIVE_V3_VOTE_HASH_ROW_LEN_BANK_ONLY => fixed_from_slice::<32, _>(
                    "vote_hash_registry.bin",
                    references.votes.len(),
                    true,
                    |i| u64::from(references.votes[i].block_id) + 2,
                    object,
                    table,
                    |i, record| {
                        let request = &references.votes[i];
                        let (bank, bid) = decode_vote_hash_row_v2(record, 32)?;
                        if (request.bank_hash && bank.is_none()) || request.block_id_hash {
                            return Err("BZVHR002 32B vote record omits a required hash".into());
                        }
                        Ok(ArchiveV2BlockAccessVoteHash {
                            block_id: request.block_id,
                            bank_hash: bank,
                            block_id_hash: bid,
                        })
                    },
                )?,
                ARCHIVE_V3_VOTE_HASH_ROW_LEN_DUAL => fixed_from_slice::<64, _>(
                    "vote_hash_registry.bin",
                    references.votes.len(),
                    true,
                    |i| u64::from(references.votes[i].block_id) + 1,
                    object,
                    table,
                    |i, record| {
                        let request = &references.votes[i];
                        let (bank, bid) = decode_vote_hash_row_v2(record, 64)?;
                        if (request.bank_hash && bank.is_none())
                            || (request.block_id_hash && bid.is_none())
                        {
                            return Err("BZVHR002 64B vote record omits a required hash".into());
                        }
                        Ok(ArchiveV2BlockAccessVoteHash {
                            block_id: request.block_id,
                            bank_hash: bank,
                            block_id_hash: bid,
                        })
                    },
                )?,
                other => return Err(format!("unsupported BZVHR002 row_len {other}")),
            }
        } else {
            logical_bytes = logical_bytes.saturating_add((references.votes.len() as u64) * 65);
            fixed_from_slice::<65, _>(
                "vote_hash_registry.bin",
                references.votes.len(),
                true,
                |i| u64::from(references.votes[i].block_id),
                object,
                table,
                |i, record| {
                    let request = &references.votes[i];
                    if record[0] & !3 != 0
                        || (request.bank_hash && record[0] & 1 == 0)
                        || (request.block_id_hash && record[0] & 2 == 0)
                    {
                        return Err("vote record omits a required hash or has unknown flags".into());
                    }
                    Ok(ArchiveV2BlockAccessVoteHash {
                        block_id: request.block_id,
                        bank_hash: (record[0] & 1 != 0)
                            .then(|| record[1..33].try_into().expect("checked vote width")),
                        block_id_hash: (record[0] & 2 != 0)
                            .then(|| record[33..65].try_into().expect("checked vote width")),
                    })
                },
            )?
        }
    };
    Ok((
        pubkeys,
        blockhashes,
        vote_hashes,
        blockhash,
        previous_blockhash,
        logical_bytes,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use blockzilla_archive_v2::{
        ArchiveV2HotBlockHeader, ArchiveV2HotInstruction, ArchiveV2HotRewards, ArchiveV2HotTxRow,
        ArchiveV2HotV0Message, ArchiveV2VoteStateUpdate, ArchiveV2VoteTowerSync,
    };
    use blockzilla_compact::{
        CompactLogStream, CompactMessageHeader, CompactMetaV1, CompactReturnData, CompactReward,
        CompactTokenBalance, LogEvent, OwnedCompactAddressTableLookup, OwnedCompactRecentBlockhash,
    };
    use blockzilla_primitives::wincode_leb128_config;
    use std::collections::BTreeMap;

    fn reward(id: u32) -> CompactReward {
        CompactReward {
            pubkey: CompactPubkey::Id(id),
            lamports: 1,
            post_balance: 2,
            reward_type: 1,
            commission: None,
            commission_bps: None,
        }
    }

    fn fixture() -> (ArchiveV2HotBlockBlob, ArchiveV2HotBlockIndexRow) {
        let message = ArchiveV2HotMessagePayload::V0(ArchiveV2HotV0Message {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 0,
            },
            account_keys: vec![CompactPubkey::Id(1), CompactPubkey::Raw([9; 32])],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(-2),
            address_table_lookups: vec![OwnedCompactAddressTableLookup {
                account_key: CompactPubkey::Id(2),
                writable_indexes: vec![],
                readonly_indexes: vec![],
            }],
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 0,
                accounts: vec![],
                data: ArchiveV2HotInstructionData::VoteTowerSync(ArchiveV2VoteTowerSync {
                    update: ArchiveV2VoteStateUpdate {
                        root: None,
                        lockout_offsets: vec![],
                        hash: ArchiveV2VoteHashRef::Block(3),
                        timestamp: None,
                    },
                    block_id_hash: ArchiveV2VoteHashRef::Block(3),
                }),
            }],
        });
        let metadata = CompactMetaV1 {
            err: None,
            fee: 1,
            pre_balances: vec![2],
            post_balances: vec![1],
            inner_instructions: None,
            logs: Some(CompactLogStream {
                events: vec![LogEvent::Invoke {
                    program: CompactPubkey::Id(10),
                    depth: 1,
                }],
                strings: Default::default(),
                data: Default::default(),
            }),
            pre_token_balances: vec![CompactTokenBalance {
                account_index: 0,
                mint: Some(CompactPubkey::Id(5)),
                owner: Some(CompactPubkey::Id(6)),
                program_id: Some(CompactPubkey::Id(7)),
                amount: 1,
                decimals: 0,
            }],
            post_token_balances: vec![],
            rewards: vec![reward(8)],
            loaded_writable_addresses: vec![CompactPubkey::Id(3)],
            loaded_readonly_addresses: vec![CompactPubkey::Id(4)],
            return_data: Some(CompactReturnData {
                program_id: CompactPubkey::Id(9),
                data: vec![],
            }),
            compute_units_consumed: None,
            cost_units: None,
        };
        let message_bytes = wincode::config::serialize(&message, wincode_leb128_config()).unwrap();
        let metadata_bytes =
            wincode::config::serialize(&metadata, wincode_leb128_config()).unwrap();
        let tx = ArchiveV2HotTxRow {
            tx_index: 0,
            flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA,
            message_offset: 0,
            message_len: message_bytes.len() as u32,
            metadata_offset: 0,
            metadata_len: metadata_bytes.len() as u32,
            signature_count: 1,
            reserved: [0; 3],
        };
        (
            ArchiveV2HotBlockBlob {
                consensus_block_id: None,
                block_markers: Vec::new(),
                header: ArchiveV2HotBlockHeader {
                    slot: 432001,
                    parent_slot: 432000,
                    blockhash_id: 2,
                    previous_blockhash_id: 1,
                    block_time: Some(1),
                    block_height: Some(2),
                    rewards: Some(ArchiveV2HotRewards {
                        num_partitions: None,
                        decoded: vec![reward(11)],
                    }),
                },
                tx_count: 1,
                tx_rows: vec![tx],
                message_bytes,
                metadata_bytes,
            },
            ArchiveV2HotBlockIndexRow {
                block_id: 1,
                slot: 432001,
                compressed_offset: 0,
                compressed_len: 1,
                uncompressed_len: 1,
                tx_count: 1,
                first_tx_ordinal: 0,
                first_signature_ordinal: 0,
                signature_count: 1,
            },
        )
    }

    fn tables() -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        out.insert(
            "registry.bin".into(),
            (1u8..=11).flat_map(|v| [v; 32]).collect(),
        );
        out.insert(
            "blockhash_registry.bin".into(),
            (100u8..=102).flat_map(|v| [v; 32]).collect(),
        );
        let mut tail = vec![];
        for (byte, slot) in [(98u8, 431998u64), (99, 431999)] {
            tail.extend_from_slice(&[byte; 32]);
            tail.extend_from_slice(&slot.to_le_bytes());
        }
        out.insert("prev_blockhash_tail.bin".into(), tail);
        let mut votes = vec![0; 4 * 65];
        votes[3 * 65] = 3;
        votes[3 * 65 + 1..3 * 65 + 33].fill(55);
        votes[3 * 65 + 33..4 * 65].fill(56);
        out.insert("vote_hash_registry.bin".into(), votes);
        out
    }

    fn sources(tables: &BTreeMap<String, Vec<u8>>) -> Vec<NamedSourceObject> {
        let mut out: Vec<_> = tables
            .iter()
            .map(|(name, data)| NamedSourceObject {
                name: name.clone(),
                identity: SourceObjectIdentity {
                    length: data.len() as u64,
                    etag: format!("\"{name}-v1\""),
                },
            })
            .collect();
        out.push(NamedSourceObject {
            name: "archive-v2-blocks.zstd".into(),
            identity: SourceObjectIdentity {
                length: 1,
                etag: "\"hot-v1\"".into(),
            },
        });
        out.push(NamedSourceObject {
            name: "signatures.bin".into(),
            identity: SourceObjectIdentity {
                length: 64,
                etag: "\"sig-v1\"".into(),
            },
        });
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    #[test]
    fn complete_collector_covers_metadata_lookup_log_reward_and_vote_columns() {
        let (block, hot) = fixture();
        let refs = collect(&block, &hot, MESSAGE_CURRENT, METADATA_CURRENT).unwrap();
        assert_eq!(refs.pubkeys, (1..=11).collect::<Vec<_>>());
        assert_eq!(refs.blockhashes, vec![-2, 1, 2]);
        assert_eq!(refs.signature_counts, vec![1]);
        assert_eq!(
            refs.votes,
            vec![VoteReference {
                block_id: 3,
                bank_hash: true,
                block_id_hash: true
            }]
        );
        let json = serde_json::to_vec(&refs).unwrap();
        assert!(json.len() < MAX_REQUEST_BYTES);
        assert_eq!(
            serde_json::from_slice::<SlotReferences>(&json).unwrap(),
            refs
        );
        let mut raw_hot = wincode::config::serialize(&block, wincode_leb128_config()).unwrap();
        assert_eq!(collect_hot_bytes(&raw_hot, &hot, 0, 0).unwrap(), refs);
        raw_hot.push(0xff);
        assert!(collect_hot_bytes(&raw_hot, &hot, 0, 0).is_err());
    }

    #[test]
    fn collector_rejects_raw_fallback_bad_rows_and_signature_disagreement() {
        for flag in [
            ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK,
            ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK,
        ] {
            let (mut block, hot) = fixture();
            block.tx_rows[0].flags |= flag;
            assert!(collect(&block, &hot, 0, 0).is_err());
        }
        let (mut block, hot) = fixture();
        block.tx_rows[0].message_len = u32::MAX;
        assert!(collect(&block, &hot, 0, 0).is_err());
        let (mut block, hot) = fixture();
        block.tx_rows[0].signature_count = 2;
        assert!(collect(&block, &hot, 0, 0).is_err());
        let (mut block, hot) = fixture();
        block.tx_rows[0].reserved[0] = 1;
        assert!(collect(&block, &hot, 0, 0).is_err());
    }

    #[test]
    fn reference_validation_rejects_missing_header_hash_duplicates_and_empty_votes() {
        let (block, hot) = fixture();
        let good = collect(&block, &hot, 0, 0).unwrap();
        let mut refs = good.clone();
        refs.blockhashes.pop();
        assert!(refs.validate(&hot).is_err());
        let mut refs = good.clone();
        refs.pubkeys.push(1);
        assert!(refs.validate(&hot).is_err());
        let mut refs = good.clone();
        refs.votes[0].bank_hash = false;
        refs.votes[0].block_id_hash = false;
        assert!(refs.validate(&hot).is_err());
        let mut refs = good;
        refs.pubkeys = vec![1; MAX_FAMILY_IDS + 1];
        assert!(refs.validate(&hot).is_err());
    }

    #[test]
    fn local_resolution_batches_tables_and_never_reads_signature_bytes() {
        let (block, hot) = fixture();
        let refs = collect(&block, &hot, 0, 0).unwrap();
        let data = tables();
        let objects = sources(&data);
        let mut calls = Vec::new();
        let resolved = resolve(
            &refs,
            &hot,
            &objects,
            TailSchema::HashAndSlot40,
            |name, offset, len| {
                assert_ne!(name, "signatures.bin");
                assert!(len <= MAX_TABLE_WINDOW);
                calls.push((name.to_string(), offset, len));
                Ok(data[name][offset as usize..offset as usize + len].to_vec())
            },
        )
        .unwrap();
        assert_eq!(calls.len(), 4);
        assert_eq!(calls[0], ("registry.bin".into(), 0, 11 * 32));
        assert_eq!(resolved.blockhash, [102; 32]);
        assert_eq!(resolved.previous_blockhash, [101; 32]);
        assert_eq!(resolved.pubkeys[0].pubkey, [1; 32]);
        assert_eq!(resolved.vote_hashes[0].bank_hash, Some([55; 32]));
        let locator = LocatorV1 {
            version: 1,
            source_prefix: "compact-v2/test".into(),
            generation: "g1".into(),
            epoch: 1,
            hot: hot.into(),
            parent_slot: refs.parent_slot,
            blockhash: resolved.blockhash,
            previous_blockhash: resolved.previous_blockhash,
            message_schema: 0,
            metadata_schema: 0,
            blocks: identity(&objects, "archive-v2-blocks.zstd")
                .unwrap()
                .clone(),
            signatures: identity(&objects, "signatures.bin").unwrap().clone(),
        };
        let value = resolved.into_resolution(&refs, locator, objects).unwrap();
        let checked = crate::slot_resolution::decode_checked(
            &crate::slot_resolution::encode(&value).unwrap(),
        )
        .unwrap();
        validate_resolution(&checked, &refs).unwrap();
        let mut subset = refs.clone();
        subset.pubkeys.pop();
        assert!(validate_resolution(&checked, &subset).is_err());
        assert!(checked.validate_membership(&[999], &[], &[]).is_err());
        assert!(
            checked
                .validate_reference_header(
                    refs.slot,
                    refs.parent_slot,
                    1,
                    2,
                    &refs.signature_counts
                )
                .is_err()
        );
    }

    #[test]
    fn legacy_first_block_uses_actual_tail_hash_and_checks_its_slot() {
        let (mut block, mut hot) = fixture();
        block.header.slot = 432000;
        hot.slot = 432000;
        hot.block_id = 0;
        block.header.parent_slot = 431999;
        block.header.blockhash_id = 0;
        block.header.previous_blockhash_id = 0;
        let refs = collect(&block, &hot, 0, 0).unwrap();
        assert!(refs.blockhashes.contains(&-1));
        let data = tables();
        let objects = sources(&data);
        let resolved = resolve(
            &refs,
            &hot,
            &objects,
            TailSchema::HashAndSlot40,
            |name, offset, len| Ok(data[name][offset as usize..offset as usize + len].to_vec()),
        )
        .unwrap();
        assert_eq!(resolved.blockhash, [100; 32]);
        assert_eq!(resolved.previous_blockhash, [99; 32]);
        let mut wrong = refs;
        wrong.parent_slot = 431998;
        assert!(
            resolve(
                &wrong,
                &hot,
                &objects,
                TailSchema::HashAndSlot40,
                |name, offset, len| Ok(data[name][offset as usize..offset as usize + len].to_vec())
            )
            .is_err()
        );
    }

    #[test]
    fn missing_vote_columns_and_short_reads_fail_closed() {
        let (block, hot) = fixture();
        let refs = collect(&block, &hot, 0, 0).unwrap();
        let mut data = tables();
        data.get_mut("vote_hash_registry.bin").unwrap()[3 * 65] = 1;
        let objects = sources(&data);
        assert!(
            resolve(
                &refs,
                &hot,
                &objects,
                TailSchema::HashAndSlot40,
                |name, offset, len| Ok(data[name][offset as usize..offset as usize + len].to_vec())
            )
            .is_err()
        );
        assert!(
            resolve(
                &refs,
                &hot,
                &objects,
                TailSchema::HashAndSlot40,
                |_, _, _| Ok(vec![])
            )
            .is_err()
        );
    }

    #[test]
    fn resolve_from_slices_matches_reader_for_legacy_and_v3_bzpht001_tails() {
        use blockzilla_archive_v2::{
            ArchiveV3PrevBlockhashTailEntry, encode_prev_blockhash_tail_v3,
        };
        let (block, hot) = fixture();
        let refs = collect(&block, &hot, 0, 0).unwrap();

        // 1. Legacy 40-byte predecessor tail
        let data = tables();
        let objects = sources(&data);
        let expected = resolve(
            &refs,
            &hot,
            &objects,
            TailSchema::HashAndSlot40,
            |name, offset, len| Ok(data[name][offset as usize..offset as usize + len].to_vec()),
        )
        .unwrap();
        let (actual, logical_bytes) =
            resolve_from_slices(&refs, &hot, &objects, TailSchema::HashAndSlot40, |name| {
                Ok(data[name].as_slice())
            })
            .unwrap();
        assert_eq!(actual.blockhash, expected.blockhash);
        assert_eq!(actual.previous_blockhash, expected.previous_blockhash);
        assert_eq!(
            actual
                .pubkeys
                .iter()
                .map(|v| (v.id, v.pubkey))
                .collect::<Vec<_>>(),
            expected
                .pubkeys
                .iter()
                .map(|v| (v.id, v.pubkey))
                .collect::<Vec<_>>(),
        );
        assert_eq!(
            actual
                .blockhashes
                .iter()
                .map(|v| (v.id, v.blockhash))
                .collect::<Vec<_>>(),
            expected
                .blockhashes
                .iter()
                .map(|v| (v.id, v.blockhash))
                .collect::<Vec<_>>(),
        );
        assert_eq!(
            actual
                .vote_hashes
                .iter()
                .map(|v| (v.block_id, v.bank_hash, v.block_id_hash))
                .collect::<Vec<_>>(),
            expected
                .vote_hashes
                .iter()
                .map(|v| (v.block_id, v.bank_hash, v.block_id_hash))
                .collect::<Vec<_>>(),
        );
        assert!(logical_bytes > 0);

        // 2. V3 BZPHT001 predecessor tail
        let mut data_v3 = tables();
        let tail_v3 = encode_prev_blockhash_tail_v3(
            1,
            &[
                ArchiveV3PrevBlockhashTailEntry {
                    hash: [98u8; 32],
                    slot: 431998,
                },
                ArchiveV3PrevBlockhashTailEntry {
                    hash: [99u8; 32],
                    slot: 431999,
                },
            ],
            432_000,
        )
        .unwrap();
        data_v3.insert("prev_blockhash_tail.bin".into(), tail_v3);
        let objects_v3 = sources(&data_v3);
        let (actual_v3, _) = resolve_from_slices(
            &refs,
            &hot,
            &objects_v3,
            TailSchema::HashAndSlot40,
            |name| Ok(data_v3[name].as_slice()),
        )
        .unwrap();
        assert_eq!(actual_v3.blockhash, expected.blockhash);
        assert_eq!(actual_v3.previous_blockhash, expected.previous_blockhash);
        assert_eq!(
            actual_v3
                .pubkeys
                .iter()
                .map(|v| (v.id, v.pubkey))
                .collect::<Vec<_>>(),
            expected
                .pubkeys
                .iter()
                .map(|v| (v.id, v.pubkey))
                .collect::<Vec<_>>(),
        );
        assert_eq!(
            actual_v3
                .blockhashes
                .iter()
                .map(|v| (v.id, v.blockhash))
                .collect::<Vec<_>>(),
            expected
                .blockhashes
                .iter()
                .map(|v| (v.id, v.blockhash))
                .collect::<Vec<_>>(),
        );
        assert_eq!(
            actual_v3
                .vote_hashes
                .iter()
                .map(|v| (v.block_id, v.bank_hash, v.block_id_hash))
                .collect::<Vec<_>>(),
            expected
                .vote_hashes
                .iter()
                .map(|v| (v.block_id, v.bank_hash, v.block_id_hash))
                .collect::<Vec<_>>(),
        );
    }

    #[cfg(feature = "cli")]
    fn real_sample(slot: u64) {
        use blockzilla_archive_v2::{
            ArchiveV2BlockAccessBlob, BlockzillaGetBlockBundleV1,
            deserialize_archive_v2_hot_block_blob,
        };
        use blockzilla_primitives::bounded_historical_source_wincode_leb128_config;
        let root = std::path::PathBuf::from(
            std::env::var_os("BLOCKZILLA_TEST_FIXTURE_ROOT")
                .expect("Set BLOCKZILLA_TEST_FIXTURE_ROOT to the saved test fixture directory"),
        );
        let input = root.join("inputs");
        let descriptor: serde_json::Value = serde_json::from_slice(
            &std::fs::read(input.join(format!("{slot}.descriptor.json"))).unwrap(),
        )
        .unwrap();
        let hot: crate::slot_resolution::ResolutionHotRow =
            serde_json::from_value(descriptor["hot_row"].clone()).unwrap();
        let hot: ArchiveV2HotBlockIndexRow = hot.into();
        let bytes = std::fs::read(input.join(format!("{slot}.bundle.wincode"))).unwrap();
        let bundle: BlockzillaGetBlockBundleV1 = wincode::config::deserialize_exact(
            &bytes,
            bounded_historical_source_wincode_leb128_config::<{ 32 * 1024 * 1024 }>(),
        )
        .unwrap();
        let decoded =
            zstd::bulk::decompress(&bundle.hot_block, hot.uncompressed_len as usize).unwrap();
        let block = deserialize_archive_v2_hot_block_blob(&decoded).unwrap();
        let access: ArchiveV2BlockAccessBlob = wincode::config::deserialize_exact(
            bundle.block_access.as_ref().unwrap(),
            bounded_historical_source_wincode_leb128_config::<{ 32 * 1024 * 1024 }>(),
        )
        .unwrap();
        let refs = collect(&block, &hot, 0, 0).unwrap();
        assert_eq!(
            refs.pubkeys,
            access.pubkeys.iter().map(|v| v.id).collect::<Vec<_>>(),
            "slot{slot} pubkey IDs"
        );
        assert_eq!(
            refs.blockhashes,
            access.blockhashes.iter().map(|v| v.id).collect::<Vec<_>>(),
            "slot{slot} hash IDs"
        );
        assert_eq!(refs.signature_counts, access.signature_counts);
        assert_eq!(
            refs.votes,
            access
                .vote_hashes
                .iter()
                .map(|v| VoteReference {
                    block_id: v.block_id,
                    bank_hash: v.bank_hash.is_some(),
                    block_id_hash: v.block_id_hash.is_some()
                })
                .collect::<Vec<_>>()
        );
        // Sparse local read facade: only original access dictionary records are available.
        let metadata: serde_json::Value = serde_json::from_slice(
            &std::fs::read(root.join("storage-current-object-metadata.json")).unwrap(),
        )
        .unwrap();
        let mut objects = Vec::new();
        for row in metadata["heads"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["epoch"] == 1089 && row["status"] == 200)
        {
            objects.push(NamedSourceObject {
                name: row["file"].as_str().unwrap().into(),
                identity: SourceObjectIdentity {
                    length: row["size"].as_u64().unwrap(),
                    etag: row["etag"].as_str().unwrap().into(),
                },
            });
        }
        objects.sort_by(|a, b| a.name.cmp(&b.name));
        let keys: BTreeMap<_, _> = access
            .pubkeys
            .iter()
            .map(|v| (u64::from(v.id) - 1, v.pubkey))
            .collect();
        let hashes: BTreeMap<_, _> = access
            .blockhashes
            .iter()
            .map(|v| (v.id, v.blockhash))
            .collect();
        let mut reads = 0;
        let resolved = resolve(
            &refs,
            &hot,
            &objects,
            TailSchema::HashAndSlot40,
            |name, offset, len| {
                reads += 1;
                assert_ne!(name, "signatures.bin");
                assert!(len <= MAX_TABLE_WINDOW);
                let mut out = vec![0; len];
                match name {
                    "registry.bin" => {
                        for (id, value) in &keys {
                            let at = *id * 32;
                            if at >= offset && at + 32 <= offset + len as u64 {
                                out[(at - offset) as usize..(at - offset + 32) as usize]
                                    .copy_from_slice(value);
                            }
                        }
                    }
                    "blockhash_registry.bin" => {
                        for (id, value) in &hashes {
                            if *id < 0 {
                                continue;
                            }
                            let at = *id as u64 * 32;
                            if at >= offset && at + 32 <= offset + len as u64 {
                                out[(at - offset) as usize..(at - offset + 32) as usize]
                                    .copy_from_slice(value);
                            }
                        }
                    }
                    _ => return Err(format!("unexpected real sample table {name}")),
                }
                Ok(out)
            },
        )
        .unwrap();
        assert_eq!(resolved.blockhash, access.blockhash);
        assert_eq!(resolved.previous_blockhash, access.previous_blockhash);
        let locator = LocatorV1 {
            version: 1,
            source_prefix: descriptor["source_prefix"].as_str().unwrap().into(),
            generation: descriptor["generation"].as_str().unwrap().into(),
            epoch: 1089,
            hot: hot.into(),
            parent_slot: block.header.parent_slot,
            blockhash: resolved.blockhash,
            previous_blockhash: resolved.previous_blockhash,
            message_schema: 0,
            metadata_schema: 0,
            blocks: identity(&objects, "archive-v2-blocks.zstd")
                .unwrap()
                .clone(),
            signatures: identity(&objects, "signatures.bin").unwrap().clone(),
        };
        let value = resolved.into_resolution(&refs, locator, objects).unwrap();
        let expected = wincode::config::serialize(
            &(&access.pubkeys, &access.blockhashes, &access.vote_hashes),
            wincode_leb128_config(),
        )
        .unwrap();
        assert_eq!(value.access_suffix(), expected);
        let checked = crate::slot_resolution::decode_checked(
            &crate::slot_resolution::encode(&value).unwrap(),
        )
        .unwrap();
        validate_resolution(&checked, &refs).unwrap();
        println!(
            "slot={slot} pubkeys={} hashIDs={} tableReads={reads} referenceJSON={} resolutionBytes={}",
            refs.pubkeys.len(),
            refs.blockhashes.len(),
            serde_json::to_vec(&refs).unwrap().len(),
            crate::slot_resolution::encode(&value).unwrap().len()
        );
    }

    #[test]
    fn v3_bzpht001_tail_and_frame0_frame1_collection() {
        use blockzilla_archive_v2::{
            ArchiveV3PrevBlockhashTailEntry, encode_prev_blockhash_tail_v3,
            encode_v3_frames_from_hot_block,
        };
        let (block, hot) = fixture();
        let parts = encode_v3_frames_from_hot_block(&block).unwrap();
        let full_refs =
            collect_v3_frame0_and_frame1(&parts.frame0, &parts.frame1_bytes, &hot, None).unwrap();
        let legacy_refs = collect(&block, &hot, MESSAGE_CURRENT, METADATA_CURRENT).unwrap();
        assert_eq!(full_refs, legacy_refs);

        // Lite pubkey subset override produces valid subset references
        let lite_refs = collect_v3_frame0_and_frame1(
            &parts.frame0,
            &parts.frame1_bytes,
            &hot,
            Some(vec![1, 2]),
        )
        .unwrap();
        assert_eq!(lite_refs.pubkeys, vec![1, 2]);
        assert_eq!(lite_refs.signature_counts, legacy_refs.signature_counts);

        // BZPHT001 headered prev_blockhash_tail.bin resolves negative IDs identically to raw 40B
        let epoch = hot.slot / 432_000;
        let epoch_first = epoch * 432_000;
        let v3_tail = encode_prev_blockhash_tail_v3(
            epoch,
            &[
                ArchiveV3PrevBlockhashTailEntry {
                    hash: [0x21u8; 32],
                    slot: epoch_first - 2,
                },
                ArchiveV3PrevBlockhashTailEntry {
                    hash: [0x22u8; 32],
                    slot: epoch_first - 1,
                },
            ],
            432_000,
        )
        .unwrap();
        let mut tables = tables();
        tables.insert("prev_blockhash_tail.bin".into(), v3_tail);
        let objects: Vec<NamedSourceObject> = tables
            .iter()
            .map(|(name, data)| NamedSourceObject {
                name: name.clone(),
                identity: SourceObjectIdentity {
                    length: data.len() as u64,
                    etag: format!("\"{name}\""),
                },
            })
            .collect();
        let resolved = resolve(
            &full_refs,
            &hot,
            &objects,
            TailSchema::HashAndSlot40,
            |name, offset, len| {
                let data = &tables[name];
                Ok(data[offset as usize..offset as usize + len].to_vec())
            },
        )
        .unwrap();
        let neg2 = resolved
            .blockhashes
            .iter()
            .find(|b| b.id == -2)
            .expect("missing -2 hash");
        assert_eq!(neg2.blockhash, [0x21u8; 32]);

        // Merged BZBHR001 blockhash_registry.bin resolves BOTH negative and positive IDs with
        // ZERO `prev_blockhash_tail.bin` object present!
        let merged_hdr = blockzilla_archive_v2::ArchiveV3BlockhashRegistryHeader {
            epoch: 1,
            tail_count: 2,
            flags: blockzilla_archive_v2::ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO,
            prev_last_slot: 431_999,
        };
        let tail_hashes = vec![[0x21u8; 32], [0x22u8; 32]];
        let old_bh = &tables["blockhash_registry.bin"];
        let epoch_hashes: Vec<[u8; 32]> = old_bh[32..]
            .chunks_exact(32)
            .map(|c| c.try_into().unwrap())
            .collect();
        let merged_bh = blockzilla_archive_v2::encode_merged_blockhash_registry_v3(
            &merged_hdr,
            &tail_hashes,
            &epoch_hashes,
            432_000,
        )
        .unwrap();
        let mut merged_tables = tables.clone();
        merged_tables.remove("prev_blockhash_tail.bin");
        merged_tables.insert("blockhash_registry.bin".into(), merged_bh);
        let merged_objects: Vec<NamedSourceObject> = merged_tables
            .iter()
            .map(|(name, data)| NamedSourceObject {
                name: name.clone(),
                identity: SourceObjectIdentity {
                    length: data.len() as u64,
                    etag: format!("\"{name}\""),
                },
            })
            .collect();
        let via_reader = resolve(
            &full_refs,
            &hot,
            &merged_objects,
            TailSchema::HashAndSlot40,
            |name, offset, len| {
                let data = &merged_tables[name];
                Ok(data[offset as usize..offset as usize + len].to_vec())
            },
        )
        .unwrap();
        let (via_slices, _) = resolve_from_slices(
            &full_refs,
            &hot,
            &merged_objects,
            TailSchema::HashAndSlot40,
            |name| Ok(merged_tables[name].as_slice()),
        )
        .unwrap();
        let to_pairs = |v: &[ArchiveV2BlockAccessBlockhash]| -> Vec<(i32, [u8; 32])> {
            v.iter().map(|b| (b.id, b.blockhash)).collect()
        };
        assert_eq!(
            to_pairs(&via_reader.blockhashes),
            to_pairs(&resolved.blockhashes)
        );
        assert_eq!(
            to_pairs(&via_slices.blockhashes),
            to_pairs(&resolved.blockhashes)
        );
        assert_eq!(via_slices.blockhash, resolved.blockhash);
        assert_eq!(via_slices.previous_blockhash, resolved.previous_blockhash);
    }

    #[cfg(feature = "cli")]
    #[test]
    #[ignore = "requires saved original session bundles; explicit fixture run"]
    fn real_470555971() {
        real_sample(470555971)
    }
    #[cfg(feature = "cli")]
    #[test]
    #[ignore = "requires saved original session bundles; explicit fixture run"]
    fn real_470663944() {
        real_sample(470663944)
    }
    #[cfg(feature = "cli")]
    #[test]
    #[ignore = "requires saved original session bundles; explicit fixture run"]
    fn real_470771932() {
        real_sample(470771932)
    }
    #[cfg(feature = "cli")]
    #[test]
    #[ignore = "requires saved original session bundles; explicit fixture run"]
    fn real_470879999() {
        real_sample(470879999)
    }
}
