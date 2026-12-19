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
    ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK, ArchiveV2BlockAccessBlockhash, ArchiveV2BlockAccessPubkey,
    ArchiveV2BlockAccessVoteHash, ArchiveV2HotBlockBlob, ArchiveV2HotBlockHeader,
    ArchiveV2HotBlockIndexRow, ArchiveV2HotInstructionData, ArchiveV2HotMessagePayload,
    ArchiveV2HotTxRow, ArchiveV2VoteHashRef, BorrowedArchiveV2HotBlockBlob,
    deserialize_archive_v2_hot_block_blob, deserialize_archive_v2_hot_block_blob_borrowed_current,
};
use blockzilla_primitives::CompactPubkey;
use serde::{Deserialize, Serialize};

pub const MAX_FAMILY_IDS: usize = 1_048_576;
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

/// Collect every reference needed by full RPC rendering without copying current-schema message or
/// metadata regions out of the decompressed hot-block buffer.
pub fn collect_hot_bytes(
    bytes: &[u8],
    hot: &ArchiveV2HotBlockIndexRow,
    message_schema: u8,
    metadata_schema: u8,
) -> Result<SlotReferences, String> {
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
fn fixed_into<const N: usize, T>(
    name: &str,
    len: usize,
    id_at: impl Fn(usize) -> u64,
    object: &SourceObjectIdentity,
    scratch: &mut Vec<u8>,
    read_into: &mut impl FnMut(&str, u64, usize, &mut Vec<u8>) -> Result<(), String>,
    mut map_record: impl FnMut(usize, &[u8; N]) -> Result<T, String>,
) -> Result<Vec<T>, String> {
    if !object.length.is_multiple_of(N as u64)
        || len > MAX_FAMILY_IDS
        || !(0..len.saturating_sub(1)).all(|i| id_at(i) < id_at(i + 1))
        || (len > 0 && id_at(len - 1) >= object.length / N as u64)
    {
        return Err(format!("invalid {name} table length or ID range"));
    }
    let ranges = crate::range_resolver::plan_ranges_by::<N>(
        len,
        &id_at,
        object.length / N as u64,
        crate::range_resolver::RangePlanConfig {
            request_overhead_bytes: MAX_RECORD_GAP_BYTES as usize,
            max_range_bytes: MAX_TABLE_WINDOW,
            max_total_bytes: 512 * 1024 * 1024,
        },
    )
    .map_err(|err| format!("invalid {name} table length or ID range: {err}"))?;
    let mut out = Vec::with_capacity(len);
    for range in ranges {
        let offset = range.byte_offset::<N>().ok_or("table offset overflow")?;
        let length = range.byte_len::<N>().ok_or("table length overflow")?;
        read_into(name, offset, length, scratch)?;
        if scratch.len() != length {
            return Err(format!("short {name} table window"));
        }
        for idx in range.id_range {
            let id = id_at(idx);
            let start = usize::try_from((id - range.first_record) * N as u64)
                .map_err(|_| "table index overflow")?;
            let record: &[u8; N] = scratch[start..start + N]
                .try_into()
                .expect("checked fixed table window");
            out.push(map_record(idx, record)?);
        }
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
    mut read_into: impl FnMut(&str, u64, usize, &mut Vec<u8>) -> Result<(), String>,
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
        &mut read_into,
        |i, record| {
            Ok(ArchiveV2BlockAccessPubkey {
                id: references.pubkeys[i],
                pubkey: *record,
            })
        },
    )?;
    let pos_start = references.blockhashes.partition_point(|id| *id < 0);
    let pos_hashes = &references.blockhashes[pos_start..];
    let current_hashes = fixed_into::<32, _>(
        "blockhash_registry.bin",
        pos_hashes.len(),
        |i| pos_hashes[i] as u64,
        identity(objects, "blockhash_registry.bin")?,
        scratch,
        &mut read_into,
        |i, record| {
            Ok(ArchiveV2BlockAccessBlockhash {
                id: pos_hashes[i],
                blockhash: *record,
            })
        },
    )?;
    let mut tail = Vec::new();
    if pos_start > 0 {
        let source = identity(objects, "prev_blockhash_tail.bin")?;
        let width = match tail_schema {
            TailSchema::HashOnly32 => 32,
            TailSchema::HashAndSlot40 => 40,
        };
        if source.length == 0 || source.length > 300 * width || !source.length.is_multiple_of(width)
        {
            return Err("previous hash tail length differs from its declared schema".into());
        }
        read_into(
            "prev_blockhash_tail.bin",
            0,
            source.length as usize,
            scratch,
        )?;
        if scratch.len() as u64 != source.length {
            return Err("short previous hash tail".into());
        }
        tail.reserve(scratch.len() / width as usize);
        let epoch_first = references.slot / 432_000 * 432_000;
        let mut previous_slot = None;
        for record in scratch.chunks_exact(width as usize) {
            let slot = if width == 40 {
                let slot =
                    u64::from_le_bytes(record[32..40].try_into().expect("checked tail width"));
                if slot < epoch_first.saturating_sub(432_000)
                    || slot >= epoch_first
                    || previous_slot.is_some_and(|previous| previous >= slot)
                {
                    return Err(
                        "previous hash tail slots are outside the pinned previous epoch".into(),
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
    let blockhashes = if pos_start == 0 {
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
        fixed_into::<65, _>(
            "vote_hash_registry.bin",
            references.votes.len(),
            |i| u64::from(references.votes[i].block_id),
            identity(objects, "vote_hash_registry.bin")?,
            scratch,
            &mut read_into,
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
    };
    Ok(ResolvedTables {
        blockhash,
        previous_blockhash,
        pubkeys,
        blockhashes,
        vote_hashes,
    })
}
