//! Pure byte-range `BZAX01` shard reader and streaming k-way merge-dedup engine.
//!
//! Zero filesystem dependencies (`wasm32-unknown-unknown` compatible): works identically
//! over Cloudflare R2 range reads (`bucket.get(key, { range: { offset, length } })`),
//! HTTP `Range` requests, or native `pread`.

use crate::wire::{
    AddressTxPageV1, FLAG_DESCENDING, FLAG_HAS_BLOCK_TIMES, FLAG_HAS_MORE,
    FLAG_HAS_RELATED_ACCOUNTS, FLAG_HAS_STATUS_BITMAP, GetTransactionsForAddressRequestV1,
    PdaScopeV1, Pubkey32, REQ_FLAG_DESCENDING, REQ_FLAG_INCLUDE_BLOCK_TIMES,
    REQ_FLAG_INCLUDE_STATUS_BITMAP, RelatedAccountMeta, RelatedAccountV1, SlotTag, TxAccountRefTag,
    TxLocator, WIRE_VERSION_V1, decode_wincode_bounded, predicted_block_time_delta_secs,
};
use std::{
    cmp::Ordering,
    collections::{BinaryHeap, HashMap, HashSet},
    io,
};
use wincode::{SchemaRead, SchemaWrite};

pub const ADDRESS_SHARD_MAGIC: &[u8; 8] = b"BZAX01\0\0";
pub const BZAX_FOOTER_LEN: usize = 24;
pub const DEFAULT_SKIP_BLOCK_SLOTS: usize = 256;
pub const MAX_PAGE_SLOTS: u32 = 50_000;

/// Wallet -> PDA/ATA registration with active `[first_slot, last_slot]` bounds for interval pruning.
#[derive(Debug, Clone, PartialEq, Eq, SchemaWrite, SchemaRead)]
pub struct RegisteredPda {
    pub wallet: Pubkey32,
    pub pda: Pubkey32,
    pub owner_program: Pubkey32,
    pub relation_kind: u8,
    pub first_slot: u64,
    pub last_slot: u64,
}

impl RegisteredPda {
    pub fn to_meta(&self) -> RelatedAccountMeta {
        RelatedAccountMeta {
            address: self.pda,
            owner_program: self.owner_program,
            relation_kind: self.relation_kind,
        }
    }

    /// Returns `true` if this PDA's active `[first_slot, last_slot]` can intersect the
    /// requested cursor window.
    pub fn intersects_cursor_window(
        &self,
        descending: bool,
        cursor: Option<TxLocator>,
        until_cursor: Option<TxLocator>,
    ) -> bool {
        if self.first_slot > self.last_slot {
            return false;
        }
        if descending {
            if let Some(c) = cursor {
                if c.tx_index() == 0 {
                    if self.first_slot >= c.slot() {
                        return false;
                    }
                } else if self.first_slot > c.slot() {
                    return false;
                }
            }
            if let Some(u) = until_cursor {
                if u.tx_index() == TxLocator::TX_INDEX_MAX {
                    if self.last_slot <= u.slot() {
                        return false;
                    }
                } else if self.last_slot < u.slot() {
                    return false;
                }
            }
        } else {
            if let Some(c) = cursor {
                if c.tx_index() == TxLocator::TX_INDEX_MAX {
                    if self.last_slot <= c.slot() {
                        return false;
                    }
                } else if self.last_slot < c.slot() {
                    return false;
                }
            }
            if let Some(u) = until_cursor {
                if u.tx_index() == 0 {
                    if self.first_slot >= u.slot() {
                        return false;
                    }
                } else if self.first_slot > u.slot() {
                    return false;
                }
            }
        }
        true
    }
}

/// One raw posting entry stored per account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountTxPosting {
    pub locator: TxLocator,
    pub err: bool,
    pub block_time: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct AddressIndexStats {
    pub accounts: usize,
    pub total_postings: u64,
    pub wallet_pda_links: usize,
    pub shard_bytes: u64,
}

/// One 256-slot skip block inside a `BZAX01` shard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, SchemaWrite, SchemaRead)]
pub struct ShardSkipBlock {
    pub first_slot: u64,
    pub last_slot: u64,
    pub byte_offset: u64,
    pub byte_len: u32,
    pub tx_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, SchemaWrite, SchemaRead)]
pub struct ShardAccountEntry {
    pub pubkey: Pubkey32,
    pub blocks: Vec<ShardSkipBlock>,
}

/// Immutable `BZAX01` directory (cacheable in Worker `ArchiveByteCache`!).
#[derive(Debug, Clone, PartialEq, Eq, SchemaWrite, SchemaRead)]
pub struct ShardDirectoryV1 {
    pub version: u8,
    pub total_postings: u64,
    /// Sorted lexicographically by `pubkey` for O(log N) binary search.
    pub accounts: Vec<ShardAccountEntry>,
    /// Sorted by `(wallet, pda)` for O(log N) wallet lookup + `[first_slot, last_slot]` pruning.
    pub wallet_pdas: Vec<RegisteredPda>,
}

impl ShardDirectoryV1 {
    pub fn wallet_pdas_slice(&self, wallet: &Pubkey32) -> &[RegisteredPda] {
        let start = self.wallet_pdas.partition_point(|r| r.wallet < *wallet);
        let end = self.wallet_pdas.partition_point(|r| r.wallet <= *wallet);
        &self.wallet_pdas[start..end]
    }

    pub fn account_blocks(&self, pubkey: &Pubkey32) -> &[ShardSkipBlock] {
        match self.accounts.binary_search_by(|a| a.pubkey.cmp(pubkey)) {
            Ok(idx) => &self.accounts[idx].blocks,
            Err(_) => &[],
        }
    }
}

/// Validate the 8-byte `BZAX01` header magic.
pub fn validate_bzax_header_magic(header8: &[u8]) -> io::Result<()> {
    if header8.len() < 8 || &header8[..8] != ADDRESS_SHARD_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid BZAX01 header magic",
        ));
    }
    Ok(())
}

/// Parse the 24-byte `BZAX01` footer and validate directory bounds against `shard_bytes`.
/// Returns `(dir_offset, dir_len)`.
pub fn parse_bzax_footer(footer24: &[u8], shard_bytes: u64) -> io::Result<(u64, u64)> {
    if footer24.len() != BZAX_FOOTER_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "BZAX01 footer must be {BZAX_FOOTER_LEN} bytes, got {}",
                footer24.len()
            ),
        ));
    }
    if &footer24[16..24] != ADDRESS_SHARD_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid BZAX01 footer magic",
        ));
    }
    let dir_offset = u64::from_le_bytes(footer24[0..8].try_into().unwrap());
    let dir_len = u64::from_le_bytes(footer24[8..16].try_into().unwrap());
    if shard_bytes < 32
        || dir_offset < 8
        || dir_offset
            .checked_add(dir_len)
            .and_then(|v| v.checked_add(BZAX_FOOTER_LEN as u64))
            != Some(shard_bytes)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupt BZAX01 directory bounds",
        ));
    }
    Ok((dir_offset, dir_len))
}

/// Decode and validate a `BZAX01` directory payload (fail-closed minimal LEB128).
pub fn parse_bzax_directory(dir_bytes: &[u8]) -> io::Result<ShardDirectoryV1> {
    let directory: ShardDirectoryV1 = decode_wincode_bounded(dir_bytes)?;
    if directory.version != WIRE_VERSION_V1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported BZAX01 directory version {}", directory.version),
        ));
    }
    Ok(directory)
}

/// Decode one compressed `AddressTxPageV1` skip block read from R2 or disk directly into a
/// caller-owned reusable buffer (cleared first) — zero intermediate `DecodedAddressTxPage` allocs!
pub fn decode_bzax_skip_block_into(
    raw_bytes: &[u8],
    expected_tx_count: Option<u32>,
    out: &mut Vec<AccountTxPosting>,
) -> io::Result<()> {
    out.clear();
    if let Some(exp) = expected_tx_count {
        out.reserve(exp as usize);
    }
    let page: AddressTxPageV1 = decode_wincode_bounded(raw_bytes)?;
    page.decode_postings_into(out)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if let Some(exp) = expected_tx_count
        && out.len() != exp as usize
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "BZAX01 skip block tx_count mismatch: expected {exp}, decoded {}",
                out.len()
            ),
        ));
    }
    Ok(())
}

/// Decode one compressed `AddressTxPageV1` skip block read from R2 or disk.
pub fn decode_bzax_skip_block(
    raw_bytes: &[u8],
    expected_tx_count: Option<u32>,
) -> io::Result<Vec<AccountTxPosting>> {
    let mut out = Vec::with_capacity(expected_tx_count.unwrap_or(0) as usize);
    decode_bzax_skip_block_into(raw_bytes, expected_tx_count, &mut out)?;
    Ok(out)
}

/// Validated query bounds parsed from [`GetTransactionsForAddressRequestV1`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedAddressQueryBounds {
    pub descending: bool,
    pub cursor: Option<TxLocator>,
    pub until_cursor: Option<TxLocator>,
    pub max_slots: usize,
}

pub fn parse_request_bounds(
    req: &GetTransactionsForAddressRequestV1,
) -> io::Result<ParsedAddressQueryBounds> {
    if req.version != WIRE_VERSION_V1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "unsupported GetTransactionsForAddressRequestV1 version {}",
                req.version
            ),
        ));
    }
    let descending = (req.flags & REQ_FLAG_DESCENDING) != 0;
    let cursor = if req.cursor == 0 {
        None
    } else {
        let loc = TxLocator(req.cursor);
        if TxLocator::try_new(loc.slot(), loc.tx_index()).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cursor out of TxLocator range",
            ));
        }
        Some(loc)
    };
    let until_cursor = if req.until_cursor == 0 {
        None
    } else {
        let loc = TxLocator(req.until_cursor);
        if TxLocator::try_new(loc.slot(), loc.tx_index()).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "until_cursor out of TxLocator range",
            ));
        }
        Some(loc)
    };
    let max_slots = if req.max_slots == 0 {
        1_000
    } else {
        req.max_slots.min(MAX_PAGE_SLOTS) as usize
    };
    Ok(ParsedAddressQueryBounds {
        descending,
        cursor,
        until_cursor,
        max_slots,
    })
}

#[inline]
pub fn locator_in_bounds(
    loc: TxLocator,
    descending: bool,
    cursor: Option<TxLocator>,
    until_cursor: Option<TxLocator>,
) -> bool {
    if descending {
        if let Some(c) = cursor
            && loc >= c
        {
            return false;
        }
        if let Some(u) = until_cursor
            && loc <= u
        {
            return false;
        }
    } else {
        if let Some(c) = cursor
            && loc <= c
        {
            return false;
        }
        if let Some(u) = until_cursor
            && loc >= u
        {
            return false;
        }
    }
    true
}

/// Ordered skip blocks to read for one account stream (wallet or active PDA).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedAccountStream {
    pub pubkey: Pubkey32,
    /// `None` = base wallet (`account_idx = 0`), `Some(meta)` = related PDA/ATA.
    pub related_meta: Option<RelatedAccountMeta>,
    /// Skip blocks ordered in query direction (first = closest to cursor).
    pub blocks: Vec<ShardSkipBlock>,
}

/// Range-read plan produced purely from a cached [`ShardDirectoryV1`] + request.
///
/// A Cloudflare Worker executes each `PlannedAccountStream::blocks` via R2 range reads
/// (stopping early per stream once `max_slots + 1` distinct slots are gathered), then calls
/// [`merge_streams_into_page`] to return a validated `AddressTxPageV1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BzaxReadPlan {
    pub bounds: ParsedAddressQueryBounds,
    pub include_related_accounts: bool,
    pub streams: Vec<PlannedAccountStream>,
}

impl BzaxReadPlan {
    /// Total byte ranges referenced across all active (post-pruning) streams.
    pub fn total_planned_blocks(&self) -> usize {
        self.streams.iter().map(|s| s.blocks.len()).sum()
    }
}

/// Select the skip blocks of one account that overlap `bounds`, ordered in query direction.
pub fn select_overlapping_blocks(
    blocks: &[ShardSkipBlock],
    bounds: ParsedAddressQueryBounds,
) -> Vec<ShardSkipBlock> {
    if blocks.is_empty() {
        return Vec::new();
    }
    if bounds.descending {
        let max_slot = bounds.cursor.map(|c| c.slot()).unwrap_or(u64::MAX);
        let min_slot = bounds.until_cursor.map(|u| u.slot()).unwrap_or(0);
        let end_blk = blocks.partition_point(|b| b.first_slot <= max_slot);
        let start_blk = blocks[..end_blk].partition_point(|b| b.last_slot < min_slot);
        let slice = &blocks[start_blk..end_blk];
        let mut selected = Vec::with_capacity(slice.len());
        selected.extend(slice.iter().rev().copied());
        selected
    } else {
        let min_slot = bounds.cursor.map(|c| c.slot()).unwrap_or(0);
        let max_slot = bounds.until_cursor.map(|u| u.slot()).unwrap_or(u64::MAX);
        let start_blk = blocks.partition_point(|b| b.last_slot < min_slot);
        let end_blk = start_blk + blocks[start_blk..].partition_point(|b| b.first_slot <= max_slot);
        blocks[start_blk..end_blk].to_vec()
    }
}

/// Plan all R2 / disk byte-range reads required for `req`, applying `PdaScopeV1` and
/// `[first_slot, last_slot]` PDA interval pruning before any skip-block I/O happens.
pub fn plan_bzax_reads(
    dir: &ShardDirectoryV1,
    req: &GetTransactionsForAddressRequestV1,
) -> io::Result<BzaxReadPlan> {
    let bounds = parse_request_bounds(req)?;
    let include_related = !matches!(req.pda_scope, PdaScopeV1::None);
    let mut streams = Vec::new();

    let base_blocks = select_overlapping_blocks(dir.account_blocks(&req.pubkey), bounds);
    if !base_blocks.is_empty() {
        streams.push(PlannedAccountStream {
            pubkey: req.pubkey,
            related_meta: None,
            blocks: base_blocks,
        });
    }

    match &req.pda_scope {
        PdaScopeV1::None => {}
        PdaScopeV1::All => {
            for pda in dir.wallet_pdas_slice(&req.pubkey) {
                if pda.pda == req.pubkey
                    || !pda.intersects_cursor_window(
                        bounds.descending,
                        bounds.cursor,
                        bounds.until_cursor,
                    )
                {
                    continue;
                }
                let blks = select_overlapping_blocks(dir.account_blocks(&pda.pda), bounds);
                if !blks.is_empty() {
                    streams.push(PlannedAccountStream {
                        pubkey: pda.pda,
                        related_meta: Some(pda.to_meta()),
                        blocks: blks,
                    });
                }
            }
        }
        PdaScopeV1::ByPrograms(progs) => {
            let prog_set: HashSet<Pubkey32> = progs.iter().copied().collect();
            for pda in dir.wallet_pdas_slice(&req.pubkey) {
                if pda.pda == req.pubkey
                    || !prog_set.contains(&pda.owner_program)
                    || !pda.intersects_cursor_window(
                        bounds.descending,
                        bounds.cursor,
                        bounds.until_cursor,
                    )
                {
                    continue;
                }
                let blks = select_overlapping_blocks(dir.account_blocks(&pda.pda), bounds);
                if !blks.is_empty() {
                    streams.push(PlannedAccountStream {
                        pubkey: pda.pda,
                        related_meta: Some(pda.to_meta()),
                        blocks: blks,
                    });
                }
            }
        }
        PdaScopeV1::ExplicitAccounts(accts) => {
            let known: HashMap<Pubkey32, &RegisteredPda> = dir
                .wallet_pdas_slice(&req.pubkey)
                .iter()
                .map(|r| (r.pda, r))
                .collect();
            let mut seen = HashSet::new();
            seen.insert(req.pubkey);
            for &acct in accts {
                if !seen.insert(acct) {
                    continue;
                }
                let meta = if let Some(reg) = known.get(&acct) {
                    if !reg.intersects_cursor_window(
                        bounds.descending,
                        bounds.cursor,
                        bounds.until_cursor,
                    ) {
                        continue;
                    }
                    reg.to_meta()
                } else {
                    RelatedAccountMeta {
                        address: acct,
                        owner_program: [0u8; 32],
                        relation_kind: 0,
                    }
                };
                let blks = select_overlapping_blocks(dir.account_blocks(&acct), bounds);
                if !blks.is_empty() {
                    streams.push(PlannedAccountStream {
                        pubkey: acct,
                        related_meta: Some(meta),
                        blocks: blks,
                    });
                }
            }
        }
    }

    Ok(BzaxReadPlan {
        bounds,
        include_related_accounts: include_related,
        streams,
    })
}

/// Filter and orient one decoded skip-block's postings slice into a stream cursor buffer,
/// returning `true` once `max_slots + 1` distinct slots have been collected (safe to stop fetching).
pub fn append_decoded_block_postings_slice(
    postings: &[AccountTxPosting],
    bounds: ParsedAddressQueryBounds,
    distinct_slots: &mut usize,
    last_slot: &mut Option<u64>,
    out: &mut Vec<AccountTxPosting>,
) -> bool {
    if bounds.descending {
        for &p in postings.iter().rev() {
            if !locator_in_bounds(p.locator, true, bounds.cursor, bounds.until_cursor) {
                continue;
            }
            if *last_slot != Some(p.locator.slot()) {
                if *distinct_slots > bounds.max_slots {
                    return true;
                }
                *distinct_slots += 1;
                *last_slot = Some(p.locator.slot());
            }
            out.push(p);
        }
    } else {
        for &p in postings {
            if !locator_in_bounds(p.locator, false, bounds.cursor, bounds.until_cursor) {
                continue;
            }
            if *last_slot != Some(p.locator.slot()) {
                if *distinct_slots > bounds.max_slots {
                    return true;
                }
                *distinct_slots += 1;
                *last_slot = Some(p.locator.slot());
            }
            out.push(p);
        }
    }
    false
}

/// Filter and orient one decoded skip-block's postings into a stream cursor buffer,
/// returning `true` once `max_slots + 1` distinct slots have been collected (safe to stop fetching).
pub fn append_decoded_block_postings(
    postings: Vec<AccountTxPosting>,
    bounds: ParsedAddressQueryBounds,
    distinct_slots: &mut usize,
    last_slot: &mut Option<u64>,
    out: &mut Vec<AccountTxPosting>,
) -> bool {
    append_decoded_block_postings_slice(&postings, bounds, distinct_slots, last_slot, out)
}

/// Pre-oriented posting stream ready for [`merge_streams_into_page`].
pub struct OrientedAccountStream {
    pub related_meta: Option<RelatedAccountMeta>,
    pub items: Vec<AccountTxPosting>,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct MergeHeapItem {
    /// Branchless sort key: `locator.raw()` when descending (max-first),
    /// `!locator.raw()` when ascending (min-first).
    sort_key: u64,
    stream_idx: u32,
}

impl MergeHeapItem {
    #[inline(always)]
    fn new(locator: TxLocator, stream_idx: u32, descending: bool) -> Self {
        Self {
            sort_key: if descending {
                locator.raw()
            } else {
                !locator.raw()
            },
            stream_idx,
        }
    }

    #[inline(always)]
    fn locator(self, descending: bool) -> TxLocator {
        TxLocator(if descending {
            self.sort_key
        } else {
            !self.sort_key
        })
    }
}

impl Ord for MergeHeapItem {
    #[inline(always)]
    fn cmp(&self, other: &Self) -> Ordering {
        self.sort_key
            .cmp(&other.sort_key)
            .then_with(|| other.stream_idx.cmp(&self.stream_idx))
    }
}

impl PartialOrd for MergeHeapItem {
    #[inline(always)]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Zero-clone, zero-BTreeMap k-way merge-dedup directly into a canonical [`AddressTxPageV1`].
///
/// Uses flat CSR `u32` stream references instead of allocating a `Vec<RelatedAccountMeta>` per
/// transaction, a branchless `u64` heap key with `PeekMut` in-place sifting, and a zero-heap
/// single-stream fast path when `streams.len() == 1`.
pub fn merge_stream_slices_into_page(
    req: &GetTransactionsForAddressRequestV1,
    descending: bool,
    max_slots: usize,
    include_related_accounts: bool,
    streams: &[OrientedAccountStream],
) -> io::Result<AddressTxPageV1> {
    let stream_count = streams.len();
    let total_input_items: usize = streams.iter().map(|s| s.items.len()).sum();
    if total_input_items == 0 {
        return Ok(AddressTxPageV1::empty(descending));
    }

    // Deduplicate any duplicate `related_meta.address` across streams once up front (`O(S)`).
    let mut canonical_stream: Vec<u32> = Vec::with_capacity(stream_count);
    let mut has_dup_stream_addrs = false;
    for (idx, st) in streams.iter().enumerate() {
        let canon = match st.related_meta {
            None => u32::MAX, // sentinel for base wallet
            Some(meta) => match streams[..idx].iter().position(|prev| {
                prev.related_meta
                    .is_some_and(|pm| pm.address == meta.address)
            }) {
                Some(prev_idx) => {
                    has_dup_stream_addrs = true;
                    prev_idx as u32
                }
                None => idx as u32,
            },
        };
        canonical_stream.push(canon);
    }

    #[derive(Clone, Copy)]
    struct MergedTx {
        tx_index: u32,
        err: bool,
        touched_base: bool,
        rel_start: u32,
        rel_len: u16,
    }

    #[derive(Clone, Copy)]
    struct SlotSpan {
        slot: u64,
        block_time: Option<i64>,
        tx_start: u32,
        tx_end: u32,
    }

    let est_slots = max_slots.min(total_input_items);
    let est_txs = total_input_items.min(max_slots.saturating_mul(8).max(64));
    let mut slot_spans: Vec<SlotSpan> = Vec::with_capacity(est_slots);
    let mut merged_txs: Vec<MergedTx> = Vec::with_capacity(est_txs);
    let mut touched_rel_streams: Vec<u32> = if include_related_accounts {
        Vec::with_capacity(total_input_items)
    } else {
        Vec::new()
    };

    let mut has_more = false;
    let mut last_slot: Option<u64> = None;

    // Fast path: single non-empty stream -> ZERO BinaryHeap!
    let mut non_empty_idx: Option<usize> = None;
    let mut non_empty_count = 0usize;
    for (i, st) in streams.iter().enumerate() {
        if !st.items.is_empty() {
            non_empty_idx = Some(i);
            non_empty_count += 1;
            if non_empty_count > 1 {
                break;
            }
        }
    }

    if non_empty_count == 1 {
        let s_idx = non_empty_idx.unwrap();
        let canon = canonical_stream[s_idx];
        let is_base = canon == u32::MAX;
        let items = &streams[s_idx].items;
        let mut i = 0usize;
        while i < items.len() {
            let p = items[i];
            let loc = p.locator;
            let slot = loc.slot();
            if last_slot != Some(slot) {
                if slot_spans.len() >= max_slots {
                    has_more = true;
                    break;
                }
                if let Some(prev) = slot_spans.last_mut() {
                    prev.tx_end = merged_txs.len() as u32;
                    if descending && prev.tx_end - prev.tx_start > 1 {
                        merged_txs[prev.tx_start as usize..prev.tx_end as usize].reverse();
                    }
                }
                slot_spans.push(SlotSpan {
                    slot,
                    block_time: p.block_time,
                    tx_start: merged_txs.len() as u32,
                    tx_end: 0,
                });
                last_slot = Some(slot);
            } else {
                let slot_entry = slot_spans.last_mut().unwrap();
                if slot_entry.block_time.is_none() {
                    slot_entry.block_time = p.block_time;
                }
            }

            let mut err = p.err;
            i += 1;
            while i < items.len() && items[i].locator == loc {
                err |= items[i].err;
                i += 1;
            }

            let rel_start = touched_rel_streams.len() as u32;
            let rel_len = if !is_base && include_related_accounts {
                touched_rel_streams.push(canon);
                1u16
            } else {
                0u16
            };
            merged_txs.push(MergedTx {
                tx_index: loc.tx_index(),
                err,
                touched_base: is_base,
                rel_start,
                rel_len,
            });
        }
    } else {
        // Multi-stream k-way merge with slice cursors + branchless `u64` `MergeHeapItem` + `PeekMut`.
        let mut rem: Vec<&[AccountTxPosting]> = Vec::with_capacity(stream_count);
        let mut heap = BinaryHeap::with_capacity(stream_count);
        for (idx, st) in streams.iter().enumerate() {
            let slice = st.items.as_slice();
            rem.push(slice);
            if let Some(first) = slice.first() {
                heap.push(MergeHeapItem::new(first.locator, idx as u32, descending));
            }
        }

        while let Some(&top) = heap.peek() {
            let loc = top.locator(descending);
            let slot = loc.slot();
            if last_slot != Some(slot) {
                if slot_spans.len() >= max_slots {
                    has_more = true;
                    break;
                }
                if let Some(prev) = slot_spans.last_mut() {
                    prev.tx_end = merged_txs.len() as u32;
                    if descending && prev.tx_end - prev.tx_start > 1 {
                        merged_txs[prev.tx_start as usize..prev.tx_end as usize].reverse();
                    }
                }
                slot_spans.push(SlotSpan {
                    slot,
                    block_time: None,
                    tx_start: merged_txs.len() as u32,
                    tx_end: 0,
                });
                last_slot = Some(slot);
            }

            let target_key = top.sort_key;
            let mut err = false;
            let mut touched_base = false;
            let rel_start = touched_rel_streams.len();
            let slot_entry = slot_spans.last_mut().unwrap();

            loop {
                let Some(mut peek) = heap.peek_mut() else {
                    break;
                };
                if peek.sort_key != target_key {
                    break;
                }
                let s_idx = peek.stream_idx as usize;
                let slice = rem[s_idx];
                let posting = slice[0];
                let rest = &slice[1..];
                rem[s_idx] = rest;
                if let Some(nxt_post) = rest.first() {
                    peek.sort_key = if descending {
                        nxt_post.locator.raw()
                    } else {
                        !nxt_post.locator.raw()
                    };
                    drop(peek); // sifts down once in-place
                } else {
                    std::collections::binary_heap::PeekMut::pop(peek);
                }
                err |= posting.err;
                if slot_entry.block_time.is_none() {
                    slot_entry.block_time = posting.block_time;
                }
                let canon = canonical_stream[s_idx];
                if canon == u32::MAX {
                    touched_base = true;
                } else if include_related_accounts
                    && (!has_dup_stream_addrs || !touched_rel_streams[rel_start..].contains(&canon))
                {
                    touched_rel_streams.push(canon);
                }
            }

            let rel_len = u16::try_from(touched_rel_streams.len() - rel_start).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "too many PDAs on single tx")
            })?;
            merged_txs.push(MergedTx {
                tx_index: loc.tx_index(),
                err,
                touched_base,
                rel_start: rel_start as u32,
                rel_len,
            });
        }
    }

    if let Some(prev) = slot_spans.last_mut() {
        prev.tx_end = merged_txs.len() as u32;
        if descending && prev.tx_end - prev.tx_start > 1 {
            merged_txs[prev.tx_start as usize..prev.tx_end as usize].reverse();
        }
    }

    if slot_spans.is_empty() {
        return Ok(AddressTxPageV1::empty(descending));
    }

    let include_status_bitmap = (req.flags & REQ_FLAG_INCLUDE_STATUS_BITMAP) != 0;
    let include_block_times = (req.flags & REQ_FLAG_INCLUDE_BLOCK_TIMES) != 0;
    let max_inline_offsets = req.max_inline_offsets;

    // Pass 1: count emitted txs, inline offsets, and per-stream PDA frequencies using a flat Vec!
    let mut emitted_txs = 0usize;
    let mut inline_total = 0usize;
    let mut stream_freq = if include_related_accounts {
        vec![0u64; stream_count]
    } else {
        Vec::new()
    };

    for sg in &slot_spans {
        let count = sg.tx_end - sg.tx_start;
        if count >= 2 && count > max_inline_offsets {
            continue;
        }
        emitted_txs += count as usize;
        if count >= 2 {
            inline_total += count as usize;
        }
        if include_related_accounts {
            for tx in &merged_txs[sg.tx_start as usize..sg.tx_end as usize] {
                let rs = tx.rel_start as usize;
                let re = rs + usize::from(tx.rel_len);
                for &canon in &touched_rel_streams[rs..re] {
                    stream_freq[canon as usize] += 1;
                }
            }
        }
    }

    // Build frequency-sorted page-scoped `programs` and `related_accounts` + direct O(1) lookup table!
    let mut programs: Vec<Pubkey32> = Vec::new();
    let mut related_accounts: Vec<RelatedAccountV1> = Vec::new();
    let mut stream_to_acct_idx: Vec<u32> = Vec::new();

    if include_related_accounts {
        let mut active: Vec<(u64, u32, RelatedAccountMeta)> = Vec::with_capacity(stream_count);
        for (s_idx, &cnt) in stream_freq.iter().enumerate() {
            if cnt > 0
                && let Some(meta) = streams[s_idx].related_meta
            {
                active.push((cnt, s_idx as u32, meta));
            }
        }
        active.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.2.address.cmp(&b.2.address)));

        stream_to_acct_idx.resize(stream_count, 0);
        related_accounts.reserve(active.len());
        programs.reserve(active.len().min(8));

        for (_, s_idx, meta) in active {
            let prog_idx = match programs.iter().position(|p| p == &meta.owner_program) {
                Some(i) => i as u32,
                None => {
                    let id = u32::try_from(programs.len()).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "too many distinct programs")
                    })?;
                    programs.push(meta.owner_program);
                    id
                }
            };
            let acct_idx = u32::try_from(related_accounts.len() + 1).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "too many distinct related accounts",
                )
            })?;
            related_accounts.push(RelatedAccountV1 {
                address: meta.address,
                owner_program_idx: prog_idx,
                relation_kind: meta.relation_kind,
            });
            stream_to_acct_idx[s_idx as usize] = acct_idx;
        }
    }

    // Pass 2: emit columnar arrays in a single linear pass (exact capacities, zero reallocs!).
    let base_slot = slot_spans[0].slot;
    let mut slot_deltas_minus_1 = Vec::with_capacity(slot_spans.len().saturating_sub(1));
    let mut slot_tags = Vec::with_capacity(slot_spans.len());
    let mut inline_offset_deltas = Vec::with_capacity(inline_total);
    let mut tx_account_refs = if include_related_accounts {
        Vec::with_capacity(emitted_txs)
    } else {
        Vec::new()
    };
    let mut tx_multi_account_deltas = if include_related_accounts {
        Vec::with_capacity(emitted_txs / 2)
    } else {
        Vec::new()
    };
    let mut tx_status_bitmap = if include_status_bitmap {
        vec![0u8; emitted_txs.div_ceil(8)]
    } else {
        Vec::new()
    };
    let mut block_time_deltas = if include_block_times {
        Vec::with_capacity(slot_spans.len())
    } else {
        Vec::new()
    };

    let mut prev_slot = base_slot;
    let mut prev_block_time = 0i64;
    let mut bit_idx = 0usize;
    let mut idxs_scratch: Vec<u32> = Vec::with_capacity(8);

    let mut push_account_ref =
        |tx: &MergedTx, refs: &mut Vec<u32>, multi: &mut Vec<u32>| -> io::Result<()> {
            let rs = tx.rel_start as usize;
            let re = rs + usize::from(tx.rel_len);
            let rels = &touched_rel_streams[rs..re];
            if rels.is_empty() {
                refs.push(
                    TxAccountRefTag::Single(0)
                        .encode()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
                );
                return Ok(());
            }
            if rels.len() == 1 {
                let id = stream_to_acct_idx[rels[0] as usize];
                let encoded = if id == 0 {
                    TxAccountRefTag::Single(0).encode()
                } else if tx.touched_base {
                    TxAccountRefTag::WalletAndPda(id).encode()
                } else {
                    TxAccountRefTag::Single(id).encode()
                }
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                refs.push(encoded);
                return Ok(());
            }
            idxs_scratch.clear();
            if tx.touched_base {
                idxs_scratch.push(0);
            }
            for &canon in rels {
                let id = stream_to_acct_idx[canon as usize];
                if id != 0 {
                    idxs_scratch.push(id);
                }
            }
            idxs_scratch.sort_unstable();
            idxs_scratch.dedup();
            if idxs_scratch.is_empty() {
                idxs_scratch.push(0);
            }
            match idxs_scratch.as_slice() {
                [only] => refs.push(
                    TxAccountRefTag::Single(*only)
                        .encode()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
                ),
                [0, pda] => refs.push(
                    TxAccountRefTag::WalletAndPda(*pda)
                        .encode()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
                ),
                many => {
                    let count = u32::try_from(many.len()).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "too many accounts in tx")
                    })?;
                    refs.push(
                        TxAccountRefTag::Multi(count)
                            .encode()
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
                    );
                    multi.push(many[0]);
                    for win in many.windows(2) {
                        multi.push(win[1] - win[0] - 1);
                    }
                }
            }
            Ok(())
        };

    for (i, sg) in slot_spans.iter().enumerate() {
        let slot = sg.slot;
        let signed_slot_delta: i64 = if i == 0 {
            0
        } else {
            let diff = if descending {
                prev_slot - slot
            } else {
                slot - prev_slot
            };
            slot_deltas_minus_1.push(diff - 1);
            let diff_i64 = i64::try_from(diff).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "slot delta exceeds i64")
            })?;
            if descending { -diff_i64 } else { diff_i64 }
        };
        prev_slot = slot;

        if include_block_times {
            let bt = sg.block_time.unwrap_or_else(|| {
                if i == 0 {
                    0
                } else {
                    prev_block_time
                        .saturating_add(predicted_block_time_delta_secs(signed_slot_delta))
                }
            });
            if i == 0 {
                block_time_deltas.push(bt);
            } else {
                block_time_deltas.push(
                    (bt - prev_block_time) - predicted_block_time_delta_secs(signed_slot_delta),
                );
            }
            prev_block_time = bt;
        }

        let slice = &merged_txs[sg.tx_start as usize..sg.tx_end as usize];
        let count = u32::try_from(slice.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "slot tx count overflow"))?;
        if count == 1 {
            let tx = &slice[0];
            slot_tags.push(
                SlotTag::Single(tx.tx_index)
                    .encode()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
            );
            if include_status_bitmap && tx.err {
                tx_status_bitmap[bit_idx / 8] |= 1u8 << (bit_idx % 8);
            }
            bit_idx += 1;
            if include_related_accounts {
                push_account_ref(tx, &mut tx_account_refs, &mut tx_multi_account_deltas)?;
            }
        } else if count > max_inline_offsets {
            slot_tags.push(
                SlotTag::Summary(count)
                    .encode()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
            );
        } else {
            slot_tags.push(
                SlotTag::Inline(count)
                    .encode()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
            );
            let mut prev_off = 0u32;
            for (j, tx) in slice.iter().enumerate() {
                if j == 0 {
                    inline_offset_deltas.push(tx.tx_index);
                } else {
                    inline_offset_deltas.push(tx.tx_index - prev_off - 1);
                }
                prev_off = tx.tx_index;
                if include_status_bitmap && tx.err {
                    tx_status_bitmap[bit_idx / 8] |= 1u8 << (bit_idx % 8);
                }
                bit_idx += 1;
                if include_related_accounts {
                    push_account_ref(tx, &mut tx_account_refs, &mut tx_multi_account_deltas)?;
                }
            }
        }
    }

    let mut flags = 0u8;
    if descending {
        flags |= FLAG_DESCENDING;
    }
    if has_more {
        flags |= FLAG_HAS_MORE;
    }
    if include_status_bitmap {
        flags |= FLAG_HAS_STATUS_BITMAP;
    }
    if include_block_times {
        flags |= FLAG_HAS_BLOCK_TIMES;
    }
    if include_related_accounts {
        flags |= FLAG_HAS_RELATED_ACCOUNTS;
    }

    let next_cursor = if has_more {
        let s = last_slot.expect("has_more implies at least one slot emitted");
        let loc = if descending {
            TxLocator::slot_start(s)
        } else {
            TxLocator::slot_end(s)
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "next_cursor out of range"))?;
        loc.raw()
    } else {
        0
    };

    let page = AddressTxPageV1 {
        version: WIRE_VERSION_V1,
        flags,
        programs,
        related_accounts,
        base_slot,
        slot_deltas_minus_1,
        slot_tags,
        inline_offset_deltas,
        tx_account_refs,
        tx_multi_account_deltas,
        tx_status_bitmap,
        block_time_deltas,
        next_cursor,
    };
    debug_assert!(page.validate().is_ok());
    Ok(page)
}

/// Merge multiple pre-oriented posting streams (base wallet + active PDAs) into one paginated,
/// deduplicated [`AddressTxPageV1`].
pub fn merge_streams_into_page(
    req: &GetTransactionsForAddressRequestV1,
    descending: bool,
    max_slots: usize,
    include_related_accounts: bool,
    streams: Vec<OrientedAccountStream>,
) -> io::Result<AddressTxPageV1> {
    merge_stream_slices_into_page(
        req,
        descending,
        max_slots,
        include_related_accounts,
        &streams,
    )
}
