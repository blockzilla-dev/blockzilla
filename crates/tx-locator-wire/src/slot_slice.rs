//! `wasm32`-compatible Compact V2 single-tx / batch-tx slot-slicing helpers for Cloudflare Workers.
//!
//! Designed to pair directly with `blockzilla-get-block`:
//! 1. [`SlotTxBatchPlan`] groups a batch of `TxLocator`s (from JSON or `GetTransactionsRequestV1`)
//!    by unique `slot` so the Worker fetches & decompresses each Compact V2 block frame **once**
//!    (reusing `ArchiveByteCache` + `SlotIndexRow` + `ruzstd` shared with `getBlock`).
//! 2. [`compute_tx_slices`] (and [`slice_hot_block_blob`] under `--features compact-v2-slice`)
//!    computes exact per-tx `signatures.bin` byte ranges (`sig_byte_offset`, `sig_byte_len`) and
//!    exact `message_bytes` / `metadata_bytes` slices for ONLY the requested `tx_index`es—avoiding
//!    full-block decoding of the other ~1,500 transactions in the slot.

use crate::wire::{GetTransactionsRequestV1, TxLocator};

/// One unique slot to fetch & decompress once during a batched `getTransactions` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedSlotFetch {
    pub slot: u64,
    /// `(result_position, tx_index)` entries requested within `slot`, sorted by `tx_index`.
    pub targets: Vec<(usize, u32)>,
}

/// Slot-grouped batch fetch plan preserving caller result order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotTxBatchPlan {
    pub total_locators: usize,
    pub slots: Vec<PlannedSlotFetch>,
}

impl SlotTxBatchPlan {
    /// Group an arbitrary slice of `TxLocator`s by unique `slot` so each block frame is
    /// fetched and decompressed at most once — zero `BTreeMap`s.
    pub fn from_locators(locators: &[TxLocator]) -> Self {
        if locators.is_empty() {
            return Self {
                total_locators: 0,
                slots: Vec::new(),
            };
        }
        // Fast path: already sorted by (slot, tx_index) (always true for `GetTransactionsRequestV1`!)
        if locators.windows(2).all(|w| w[0] <= w[1]) {
            let mut unique_slots = 1usize;
            for w in locators.windows(2) {
                if w[0].slot() != w[1].slot() {
                    unique_slots += 1;
                }
            }
            let mut slots = Vec::with_capacity(unique_slots);
            let mut pos = 0usize;
            while pos < locators.len() {
                let slot = locators[pos].slot();
                let mut end = pos + 1;
                while end < locators.len() && locators[end].slot() == slot {
                    end += 1;
                }
                let mut targets = Vec::with_capacity(end - pos);
                for (i, &loc) in locators[pos..end].iter().enumerate() {
                    targets.push((pos + i, loc.tx_index()));
                }
                slots.push(PlannedSlotFetch { slot, targets });
                pos = end;
            }
            return Self {
                total_locators: locators.len(),
                slots,
            };
        }

        // General path: single flat sort of `(TxLocator, caller_pos)` — zero `BTreeMap` nodes!
        let mut flat: Vec<(TxLocator, usize)> = locators
            .iter()
            .enumerate()
            .map(|(pos, &loc)| (loc, pos))
            .collect();
        flat.sort_unstable_by_key(|&(loc, _)| loc);

        let mut unique_slots = 1usize;
        for w in flat.windows(2) {
            if w[0].0.slot() != w[1].0.slot() {
                unique_slots += 1;
            }
        }
        let mut slots = Vec::with_capacity(unique_slots);
        let mut pos = 0usize;
        while pos < flat.len() {
            let slot = flat[pos].0.slot();
            let mut end = pos + 1;
            while end < flat.len() && flat[end].0.slot() == slot {
                end += 1;
            }
            let mut targets = Vec::with_capacity(end - pos);
            for &(loc, orig_pos) in &flat[pos..end] {
                targets.push((orig_pos, loc.tx_index()));
            }
            slots.push(PlannedSlotFetch { slot, targets });
            pos = end;
        }
        Self {
            total_locators: locators.len(),
            slots,
        }
    }

    /// Decode a `GetTransactionsRequestV1` and immediately build a slot-grouped batch plan.
    pub fn from_wincode_request(
        req: &GetTransactionsRequestV1,
        max_total_locators: usize,
    ) -> Result<(Vec<TxLocator>, Self), String> {
        let locators = req.decode_locators(max_total_locators)?;
        let plan = Self::from_locators(&locators);
        Ok((locators, plan))
    }

    #[inline]
    pub fn unique_slots(&self) -> usize {
        self.slots.len()
    }
}

/// Minimal row metadata needed to locate one tx's exact bytes inside a Compact V2 block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactTxRowMeta {
    pub signature_count: u8,
    pub message_offset: u32,
    pub message_len: u32,
    pub metadata_offset: u32,
    pub metadata_len: u32,
}

/// Exact byte slices & `signatures.bin` range for one requested transaction inside a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxSliceSpec {
    pub tx_index: u32,
    pub signature_count: u8,
    /// Exact epoch-global ordinal in `signatures.bin` (0-based 64-byte record index).
    pub sig_ordinal: u64,
    /// Exact byte offset in `signatures.bin` (`sig_ordinal * 64`).
    pub sig_byte_offset: u64,
    /// Exact byte length in `signatures.bin` (`signature_count * 64`).
    pub sig_byte_len: usize,
    pub message_start: usize,
    pub message_end: usize,
    pub metadata_start: usize,
    pub metadata_end: usize,
}

#[inline]
fn build_tx_slice_spec(
    tx_idx: u32,
    row: CompactTxRowMeta,
    sig_ordinal: u64,
    message_bytes_len: usize,
    metadata_bytes_len: usize,
) -> Result<TxSliceSpec, String> {
    if row.signature_count == 0 {
        return Err(format!("tx {tx_idx} has 0 signatures"));
    }
    let msg_start = row.message_offset as usize;
    let msg_end = msg_start
        .checked_add(row.message_len as usize)
        .ok_or_else(|| format!("tx {tx_idx} message range overflow"))?;
    if msg_end > message_bytes_len {
        return Err(format!(
            "tx {tx_idx} message range {msg_start}..{msg_end} exceeds block message_bytes ({message_bytes_len})"
        ));
    }
    let meta_start = row.metadata_offset as usize;
    let meta_end = meta_start
        .checked_add(row.metadata_len as usize)
        .ok_or_else(|| format!("tx {tx_idx} metadata range overflow"))?;
    if meta_end > metadata_bytes_len {
        return Err(format!(
            "tx {tx_idx} metadata range {meta_start}..{meta_end} exceeds block metadata_bytes ({metadata_bytes_len})"
        ));
    }
    let sig_byte_offset = sig_ordinal
        .checked_mul(64)
        .ok_or_else(|| "signatures.bin byte offset overflow".to_owned())?;
    Ok(TxSliceSpec {
        tx_index: tx_idx,
        signature_count: row.signature_count,
        sig_ordinal,
        sig_byte_offset,
        sig_byte_len: usize::from(row.signature_count) * 64,
        message_start: msg_start,
        message_end: msg_end,
        metadata_start: meta_start,
        metadata_end: meta_end,
    })
}

trait RowMetaSlice {
    fn sig_count(&self) -> u8;
    fn to_meta(&self) -> CompactTxRowMeta;
}

impl RowMetaSlice for CompactTxRowMeta {
    #[inline(always)]
    fn sig_count(&self) -> u8 {
        self.signature_count
    }

    #[inline(always)]
    fn to_meta(&self) -> CompactTxRowMeta {
        *self
    }
}

#[cfg(feature = "compact-v2-slice")]
impl RowMetaSlice for blockzilla_archive_v2::ArchiveV2HotTxRow {
    #[inline(always)]
    fn sig_count(&self) -> u8 {
        self.signature_count
    }

    #[inline(always)]
    fn to_meta(&self) -> CompactTxRowMeta {
        CompactTxRowMeta {
            signature_count: self.signature_count,
            message_offset: self.message_offset,
            message_len: self.message_len,
            metadata_offset: self.metadata_offset,
            metadata_len: self.metadata_len,
        }
    }
}

/// Zero-intermediate-allocation core slicer: iterates directly over `&[R]` with zero bounds checks
/// inside the prefix-sum loop (allowing LLVM auto-vectorization) and zero intermediate row/prefix Vecs.
fn compute_tx_slices_from_slice<R: RowMetaSlice>(
    first_signature_ordinal: u64,
    rows: &[R],
    message_bytes_len: usize,
    metadata_bytes_len: usize,
    requested_tx_indices: &[u32],
) -> Result<Vec<Option<TxSliceSpec>>, String> {
    if requested_tx_indices.is_empty() {
        return Ok(Vec::new());
    }

    // Upfront overflow check: max possible sum of `rows.len()` u8 signature counts is `rows.len() * 255`.
    let safe_unchecked_sum = first_signature_ordinal
        .checked_add((rows.len() as u64).saturating_mul(255))
        .is_some();

    #[inline]
    fn advance_ord<R: RowMetaSlice>(
        rows: &[R],
        from: usize,
        to: usize,
        ord: &mut u64,
        safe_unchecked: bool,
    ) -> Result<(), String> {
        if safe_unchecked {
            // 4-way unrolled accumulation hides L2 cache load latency across 28B ArchiveV2HotTxRow strides.
            let slice = &rows[from..to];
            let mut chunks = slice.chunks_exact(4);
            let (mut s0, mut s1, mut s2, mut s3) = (0u64, 0u64, 0u64, 0u64);
            for ch in &mut chunks {
                s0 += u64::from(ch[0].sig_count());
                s1 += u64::from(ch[1].sig_count());
                s2 += u64::from(ch[2].sig_count());
                s3 += u64::from(ch[3].sig_count());
            }
            let mut sum = (s0 + s1) + (s2 + s3);
            for r in chunks.remainder() {
                sum += u64::from(r.sig_count());
            }
            *ord += sum;
            Ok(())
        } else {
            for r in &rows[from..to] {
                *ord = ord
                    .checked_add(u64::from(r.sig_count()))
                    .ok_or_else(|| "signature ordinal overflow".to_owned())?;
            }
            Ok(())
        }
    }

    // Fast path: already ascending (100% of `SlotTxBatchPlan` calls) — ZERO extra allocations!
    if requested_tx_indices.windows(2).all(|w| w[0] <= w[1]) {
        let mut out = Vec::with_capacity(requested_tx_indices.len());
        let mut cur_row = 0usize;
        let mut ord = first_signature_ordinal;
        for &tx_idx in requested_tx_indices {
            let target = tx_idx as usize;
            if target >= rows.len() {
                out.push(None);
                continue;
            }
            if cur_row < target {
                advance_ord(rows, cur_row, target, &mut ord, safe_unchecked_sum)?;
                cur_row = target;
            }
            out.push(Some(build_tx_slice_spec(
                tx_idx,
                rows[target].to_meta(),
                ord,
                message_bytes_len,
                metadata_bytes_len,
            )?));
        }
        return Ok(out);
    }

    // Unsorted path: sort only the tiny requested-index slice (O(k log k)), never the 68k rows!
    let mut order: Vec<(u32, usize)> = requested_tx_indices
        .iter()
        .enumerate()
        .map(|(pos, &idx)| (idx, pos))
        .collect();
    order.sort_unstable_by_key(|&(idx, _)| idx);

    let mut out = vec![None; requested_tx_indices.len()];
    let mut cur_row = 0usize;
    let mut ord = first_signature_ordinal;
    for (tx_idx, orig_pos) in order {
        let target = tx_idx as usize;
        if target >= rows.len() {
            continue;
        }
        if cur_row < target {
            advance_ord(rows, cur_row, target, &mut ord, safe_unchecked_sum)?;
            cur_row = target;
        }
        out[orig_pos] = Some(build_tx_slice_spec(
            tx_idx,
            rows[target].to_meta(),
            ord,
            message_bytes_len,
            metadata_bytes_len,
        )?);
    }
    Ok(out)
}

/// Given a block's `first_signature_ordinal`, its `tx_rows`, and a list of requested
/// `tx_index` values, compute exact `signatures.bin` ranges + `message_bytes`/`metadata_bytes`
/// bounds in a single linear pass with zero intermediate row/prefix buffers.
pub fn compute_tx_slices(
    first_signature_ordinal: u64,
    rows: &[CompactTxRowMeta],
    message_bytes_len: usize,
    metadata_bytes_len: usize,
    requested_tx_indices: &[u32],
) -> Result<Vec<Option<TxSliceSpec>>, String> {
    compute_tx_slices_from_slice(
        first_signature_ordinal,
        rows,
        message_bytes_len,
        metadata_bytes_len,
        requested_tx_indices,
    )
}

/// Coalesce adjacent/nearby `signatures.bin` reads within `gap_bytes` (e.g. `4096` B) so a
/// Worker reading multiple txs from the same slot issues only 1–2 R2 range requests instead of N.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoalescedByteRange {
    pub offset: u64,
    pub len: usize,
}

pub fn coalesce_signature_ranges(
    specs: &[TxSliceSpec],
    max_gap_bytes: u64,
    max_range_bytes: usize,
) -> Vec<CoalescedByteRange> {
    if specs.is_empty() {
        return Vec::new();
    }
    let already_sorted = specs
        .windows(2)
        .all(|w| w[0].sig_byte_offset <= w[1].sig_byte_offset);

    let mut merged: Vec<CoalescedByteRange> = Vec::with_capacity(specs.len());
    let mut push_range = |off: u64, len: usize| {
        if let Some(last) = merged.last_mut() {
            let last_end = last.offset + last.len as u64;
            let new_end = (off + len as u64).max(last_end);
            let combined_len = (new_end - last.offset) as usize;
            if off <= last_end.saturating_add(max_gap_bytes) && combined_len <= max_range_bytes {
                last.len = combined_len;
                return;
            }
        }
        merged.push(CoalescedByteRange { offset: off, len });
    };

    if already_sorted {
        for s in specs {
            push_range(s.sig_byte_offset, s.sig_byte_len);
        }
    } else {
        let mut ranges: Vec<(u64, usize)> = specs
            .iter()
            .map(|s| (s.sig_byte_offset, s.sig_byte_len))
            .collect();
        ranges.sort_unstable_by_key(|&(off, _)| off);
        for (off, len) in ranges {
            push_range(off, len);
        }
    }
    merged
}

/// Direct `ArchiveV2HotBlockBlob` single/multi-tx slicer (enabled with `--features compact-v2-slice`).
#[cfg(feature = "compact-v2-slice")]
pub struct HotBlockTxSlice<'a> {
    pub spec: TxSliceSpec,
    pub message_bytes: &'a [u8],
    pub metadata_bytes: Option<&'a [u8]>,
}

#[cfg(feature = "compact-v2-slice")]
pub fn slice_hot_block_blob<'a>(
    blob: &'a blockzilla_archive_v2::ArchiveV2HotBlockBlob,
    first_signature_ordinal: u64,
    requested_tx_indices: &[u32],
) -> Result<Vec<Option<HotBlockTxSlice<'a>>>, String> {
    // Zero-copy direct slice scan over `blob.tx_rows` (eliminates up to 1.9 MB of copies on mega-blocks!).
    let specs = compute_tx_slices_from_slice(
        first_signature_ordinal,
        &blob.tx_rows,
        blob.message_bytes.len(),
        blob.metadata_bytes.len(),
        requested_tx_indices,
    )?;
    let mut out = Vec::with_capacity(specs.len());
    for opt in specs {
        out.push(opt.map(|spec| HotBlockTxSlice {
            message_bytes: &blob.message_bytes[spec.message_start..spec.message_end],
            metadata_bytes: if spec.metadata_end > spec.metadata_start {
                Some(&blob.metadata_bytes[spec.metadata_start..spec.metadata_end])
            } else {
                None
            },
            spec,
        }));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_batch_plan_groups_unique_slots_and_preserves_caller_positions() {
        let locs = vec![
            TxLocator::try_new(500, 42).unwrap(),
            TxLocator::try_new(400, 3).unwrap(),
            TxLocator::try_new(500, 7).unwrap(),
            TxLocator::try_new(500, 68_230).unwrap(),
        ];
        let plan = SlotTxBatchPlan::from_locators(&locs);
        assert_eq!(plan.unique_slots(), 2);
        assert_eq!(plan.slots[0].slot, 400);
        assert_eq!(plan.slots[0].targets, vec![(1, 3)]);
        assert_eq!(plan.slots[1].slot, 500);
        assert_eq!(plan.slots[1].targets, vec![(2, 7), (0, 42), (3, 68_230)]);
    }

    #[test]
    fn compute_tx_slices_and_coalesce_signature_ranges() {
        let rows = vec![
            CompactTxRowMeta {
                signature_count: 1,
                message_offset: 0,
                message_len: 100,
                metadata_offset: 0,
                metadata_len: 50,
            },
            CompactTxRowMeta {
                signature_count: 3,
                message_offset: 100,
                message_len: 120,
                metadata_offset: 50,
                metadata_len: 0,
            },
            CompactTxRowMeta {
                signature_count: 2,
                message_offset: 220,
                message_len: 80,
                metadata_offset: 50,
                metadata_len: 40,
            },
        ];
        let slices = compute_tx_slices(1_000, &rows, 300, 90, &[0, 2, 9]).unwrap();
        assert!(slices[2].is_none());
        let s0 = slices[0].unwrap();
        let s2 = slices[1].unwrap();
        assert_eq!(s0.sig_ordinal, 1_000);
        assert_eq!(s0.sig_byte_offset, 64_000);
        assert_eq!(s0.sig_byte_len, 64);
        // tx 1 had 3 signatures, so tx 2 starts at ordinal 1_004
        assert_eq!(s2.sig_ordinal, 1_004);
        assert_eq!(s2.sig_byte_offset, 64_256);
        assert_eq!(s2.sig_byte_len, 128);

        // Gap between s0 (64000..64064) and s2 (64256..64384) is 192 B <= 4096 B -> coalesces into 1 R2 range!
        let merged = coalesce_signature_ranges(&[s2, s0], 4096, 65536);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].offset, 64_000);
        assert_eq!(merged[0].len, 384);
    }
}
