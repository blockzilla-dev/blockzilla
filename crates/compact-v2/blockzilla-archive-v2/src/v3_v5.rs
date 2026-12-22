//! Definitive V3 v5 (`O1` + `O3`) lossless compression helpers for Frames 1, 2, and 3.
//!
//! Shared by both encoder and all decoders (`decode_v3_frames_inner`, `V3DirectCursor`,
//! `count_v3_block_with_scratch`) so prediction state machines stay bit-identical by construction:
//! - Frame 1 predictor (`V5TxFrame1Predict`): derives Solana base + priority fee, CU limit,
//!   deterministic CU / cost-unit baselines from Frame 1 messages alone.
//! - Frame 3 embedded 32-byte key replacement (`V5TxKeyMatcher`): replaces 32-byte transaction
//!   account keys inside CPI `ix.data` and `CompactLogStream.data.bytes` (`Program data:` /
//!   `Program return:`) with 2-byte `(gap, acct_idx)` patches using only the transaction's own keys.
//! - Frame 3 log call-order & CU budget prediction (`V5LogState`): predicts program ID, depth,
//!   CU limit, and final CU consumed for `Invoke`, `Consumed`, `Success`, `Failure`,
//!   `FailureCustomProgramError`, and `Return` log events with exact lossless fallback.

use blockzilla_compact::{DataArray, LogEvent};
use blockzilla_primitives::{CompactPubkey, wincode_leb128_config};
use wincode::SchemaRead;

use crate::v2::ArchiveV2ComputeBudgetInstructionData;
use crate::v2::wire_decode::{
    MessageScratch, MetaScratch, ScratchInnerGroup, ScratchInnerIx, ScratchIxData,
};
use crate::v3_compact::{ArchiveV3Frame0Header, DEFAULT_LAMPORTS_PER_SIGNATURE};

pub const V5_LOG_TAG_INVOKE_PREDICTED: u32 = 64;
pub const V5_LOG_TAG_SUCCESS_PREDICTED: u32 = 65;
pub const V5_LOG_TAG_CONSUMED_PROG_LIMIT: u32 = 66;
pub const V5_LOG_TAG_CONSUMED_ALL: u32 = 67;
pub const V5_LOG_TAG_CONSUMED_PROG: u32 = 68;
pub const V5_LOG_TAG_CONSUMED_PROG_USED: u32 = 69;
pub const V5_LOG_TAG_FAILURE_PREDICTED: u32 = 70;
pub const V5_LOG_TAG_FAILURE_CUSTOM_PREDICTED: u32 = 71;
pub const V5_LOG_TAG_RETURN_PREDICTED: u32 = 72;

const DEFAULT_CU_PER_IX: u32 = 200_000;
const MAX_TX_CU_LIMIT: u32 = 1_400_000;

/// Zero-allocation source of resolved 32-byte public keys for `BZV3 v5` Frame 3 key patching.
#[derive(Clone, Copy)]
pub enum V3KeySource<'a> {
    /// Pre-resolved Frame 0 transaction keys (`len >= frame0.block_pubkey_ids.len()`), indexed
    /// directly by 0-based `local_id - 1`. Used by Worker/WASM/resolver where Frame 0 keys are
    /// already resolved once per block.
    Frame0Resolved(&'a [[u8; 32]]),
    /// Flat `registry.bin` bytes (`32 * N`) indexed by 1-based post-remap epoch ID (`1..=N`).
    PostRemapRegistry(&'a [u8]),
    /// Flat *source* `registry.bin` bytes indexed by `old_id`, paired with a `new_id -> old_id`
    /// table (`index = new_id - 1`), for 1-pass pipelined `first-seen` conversion.
    PreRemapWithReverse {
        src_registry: &'a [u8],
        new_to_old: &'a [u32],
    },
    /// Arbitrary fallback resolver mapping a post-remap epoch `CompactPubkey` -> `[u8; 32]`.
    Resolver(&'a dyn Fn(CompactPubkey) -> Result<[u8; 32], String>),
}

impl std::fmt::Debug for V3KeySource<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Frame0Resolved(s) => write!(f, "Frame0Resolved(len={})", s.len()),
            Self::PostRemapRegistry(b) => write!(f, "PostRemapRegistry(bytes={})", b.len()),
            Self::PreRemapWithReverse {
                src_registry,
                new_to_old,
            } => write!(
                f,
                "PreRemapWithReverse(src_bytes={}, rev_len={})",
                src_registry.len(),
                new_to_old.len()
            ),
            Self::Resolver(_) => write!(f, "Resolver(..)"),
        }
    }
}

impl<'a> V3KeySource<'a> {
    /// Resolve all Frame 0 transaction pubkeys (`1..=frame0.tx_pubkey_count()`) into `out` ONCE
    /// per block so per-tx Frame 3 key expansion is a single O(1) slice load.
    pub fn resolve_frame0_tx_keys(
        self,
        frame0: &ArchiveV3Frame0Header,
        out: &mut Vec<[u8; 32]>,
    ) -> Result<(), String> {
        let tx_id_len = frame0.block_pubkey_ids.len();
        let tx_raw_len = frame0.block_pubkey_raws.len();
        let total = tx_id_len + tx_raw_len;
        out.clear();
        if out.capacity() < total {
            out.reserve(total - out.capacity());
        }
        match self {
            Self::Frame0Resolved(slice) => {
                if slice.len() < total {
                    return Err(format!(
                        "V3KeySource::Frame0Resolved len {} < frame0 tx pubkey count {total}",
                        slice.len()
                    ));
                }
                out.extend_from_slice(&slice[..total]);
            }
            Self::PostRemapRegistry(reg) => {
                for &eid in &frame0.block_pubkey_ids {
                    let idx = eid
                        .checked_sub(1)
                        .ok_or_else(|| "epoch pubkey id 0 is invalid".to_string())?
                        as usize;
                    let off = idx
                        .checked_mul(32)
                        .ok_or_else(|| "registry byte offset overflow".to_string())?;
                    let slice = reg.get(off..off + 32).ok_or_else(|| {
                        format!(
                            "epoch pubkey id {eid} out of bounds for registry ({} bytes)",
                            reg.len()
                        )
                    })?;
                    out.push(slice.try_into().unwrap());
                }
                out.extend_from_slice(&frame0.block_pubkey_raws);
            }
            Self::PreRemapWithReverse {
                src_registry,
                new_to_old,
            } => {
                for &new_id in &frame0.block_pubkey_ids {
                    let nidx = new_id
                        .checked_sub(1)
                        .ok_or_else(|| "new pubkey id 0 is invalid".to_string())?
                        as usize;
                    let old_id = *new_to_old.get(nidx).ok_or_else(|| {
                        format!("new pubkey id {new_id} missing from reverse map")
                    })?;
                    let oidx = old_id.checked_sub(1).ok_or_else(|| {
                        format!("reverse map yielded invalid old_id 0 for {new_id}")
                    })? as usize;
                    let off = oidx
                        .checked_mul(32)
                        .ok_or_else(|| "src registry byte offset overflow".to_string())?;
                    let slice = src_registry.get(off..off + 32).ok_or_else(|| {
                        format!("old pubkey id {old_id} out of bounds for src registry")
                    })?;
                    out.push(slice.try_into().unwrap());
                }
                out.extend_from_slice(&frame0.block_pubkey_raws);
            }
            Self::Resolver(f) => {
                for &eid in &frame0.block_pubkey_ids {
                    out.push(f(CompactPubkey::Id(eid))?);
                }
                out.extend_from_slice(&frame0.block_pubkey_raws);
            }
        }
        Ok(())
    }
}

/// Deterministic transaction fee / CU / cost-unit predictions derived strictly from Frame 1.
#[derive(Debug, Clone, Copy, Default)]
pub struct V5TxFrame1Predict {
    pub sig_count: u8,
    pub writable_static: u32,
    pub cu_limit: u32,
    pub predicted_fee: u64,
    /// `0` means no baseline CU prediction (encode/decode unsigned `u64` directly).
    pub predicted_cu: u64,
}

impl V5TxFrame1Predict {
    #[inline]
    pub fn from_counts(
        sig_count: u8,
        num_readonly_signed: u8,
        num_readonly_unsigned: u8,
        static_key_count: usize,
        explicit_cu_limit: Option<u32>,
        cu_price: Option<u64>,
        cb_ix_count: u32,
        non_cb_ix_count: u32,
        vote_ix_count: u32,
        system_ix_count: u32,
    ) -> Self {
        let cu_limit = explicit_cu_limit
            .map(|u| u.min(MAX_TX_CU_LIMIT))
            .unwrap_or_else(|| {
                non_cb_ix_count
                    .saturating_mul(DEFAULT_CU_PER_IX)
                    .min(MAX_TX_CU_LIMIT)
            });
        let base_fee = u64::from(sig_count) * DEFAULT_LAMPORTS_PER_SIGNATURE;
        let priority_fee = match cu_price {
            Some(price) => {
                let num = u128::from(cu_limit) * u128::from(price);
                num.div_ceil(1_000_000) as u64
            }
            None => 0,
        };
        let predicted_fee = base_fee.saturating_add(priority_fee);
        let predicted_cu = if cb_ix_count == 0 && non_cb_ix_count == 1 && vote_ix_count == 1 {
            2_100
        } else if non_cb_ix_count == 1 && system_ix_count == 1 {
            150u64.saturating_mul(1 + u64::from(cb_ix_count))
        } else {
            0
        };
        let ro_total = usize::from(num_readonly_signed) + usize::from(num_readonly_unsigned);
        let writable_static = static_key_count.saturating_sub(ro_total) as u32;
        Self {
            sig_count,
            writable_static,
            cu_limit,
            predicted_fee,
            predicted_cu,
        }
    }

    #[inline]
    pub fn from_message_scratch(msg: &MessageScratch<'_>) -> Self {
        let mut explicit_cu_limit = None;
        let mut cu_price = None;
        let mut cb_ix_count = 0u32;
        let mut non_cb_ix_count = 0u32;
        let mut vote_ix_count = 0u32;
        let mut system_ix_count = 0u32;
        for ix in &msg.instructions {
            match &ix.data {
                ScratchIxData::ComputeBudget(cb) => {
                    cb_ix_count += 1;
                    match *cb {
                        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(u) => {
                            explicit_cu_limit = Some(u);
                        }
                        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(p) => {
                            cu_price = Some(p);
                        }
                        _ => {}
                    }
                }
                ScratchIxData::System(_) => {
                    non_cb_ix_count += 1;
                    system_ix_count += 1;
                }
                ScratchIxData::VoteCompactUpdateVoteState(_)
                | ScratchIxData::VoteCompactUpdateVoteStateSwitch { .. }
                | ScratchIxData::VoteTowerSync { .. }
                | ScratchIxData::VoteTowerSyncSwitch { .. } => {
                    non_cb_ix_count += 1;
                    vote_ix_count += 1;
                }
                ScratchIxData::Raw(_)
                | ScratchIxData::UnknownSystem(_)
                | ScratchIxData::UnknownVote(_) => {
                    non_cb_ix_count += 1;
                }
            }
        }
        Self::from_counts(
            msg.header.num_required_signatures,
            msg.header.num_readonly_signed_accounts,
            msg.header.num_readonly_unsigned_accounts,
            msg.account_keys.len(),
            explicit_cu_limit,
            cu_price,
            cb_ix_count,
            non_cb_ix_count,
            vote_ix_count,
            system_ix_count,
        )
    }

    #[inline(always)]
    pub fn predicted_cost_units(&self, cu_opt: Option<u64>, loaded_w_len: usize) -> u64 {
        let writable = u64::from(self.writable_static).saturating_add(loaded_w_len as u64);
        cu_opt
            .unwrap_or(0)
            .saturating_add(u64::from(self.sig_count).saturating_mul(720))
            .saturating_add(writable.saturating_mul(300))
    }
}

/// Tiny 512-bucket 4-byte-prefix open-chained matcher for 32-byte transaction account keys.
/// Reset is strictly `O(K_tx)` (never touches untouched buckets), with zero per-tx allocations.
pub struct V5TxKeyMatcher {
    buckets: [u16; 512],
    touched_buckets: Vec<u16>,
    next: Vec<u16>,
    keys: Vec<[u8; 32]>,
    prefixes: Vec<u32>,
}

impl Default for V5TxKeyMatcher {
    fn default() -> Self {
        Self {
            buckets: [u16::MAX; 512],
            touched_buckets: Vec::with_capacity(64),
            next: Vec::with_capacity(128),
            keys: Vec::with_capacity(128),
            prefixes: Vec::with_capacity(128),
        }
    }
}

#[inline(always)]
fn prefix_hash9(p4: u32) -> usize {
    ((p4.wrapping_mul(0x9E37_79B1)) >> 23) as usize
}

impl V5TxKeyMatcher {
    pub fn clear(&mut self) {
        for &b in &self.touched_buckets {
            self.buckets[b as usize] = u16::MAX;
        }
        self.touched_buckets.clear();
        self.next.clear();
        self.keys.clear();
        self.prefixes.clear();
    }

    /// Populate from `all_keys` (local 1-based Frame 0 IDs) + pre-resolved `frame0_tx_keys`.
    pub fn reset_for_tx(&mut self, all_keys: &[CompactPubkey], frame0_tx_keys: &[[u8; 32]]) {
        self.clear();
        if frame0_tx_keys.is_empty() || all_keys.is_empty() {
            return;
        }
        let max_k = all_keys.len().min(u16::MAX as usize - 1);
        self.keys.reserve(max_k);
        self.prefixes.reserve(max_k);
        self.next.reserve(max_k);
        for (idx, &lpk) in all_keys[..max_k].iter().enumerate() {
            let key = match lpk {
                CompactPubkey::Id(lid) => {
                    let Some(&k) = lid
                        .checked_sub(1)
                        .and_then(|i| frame0_tx_keys.get(i as usize))
                    else {
                        // Keep index alignment with `all_keys` by pushing dummy and not indexing.
                        self.keys.push([0u8; 32]);
                        self.prefixes.push(0);
                        self.next.push(u16::MAX);
                        continue;
                    };
                    k
                }
                CompactPubkey::Raw(k) => k,
            };
            let p4 = u32::from_le_bytes(key[0..4].try_into().unwrap());
            let b = prefix_hash9(p4);
            let prev = self.buckets[b];
            if prev == u16::MAX {
                self.touched_buckets.push(b as u16);
            }
            self.buckets[b] = idx as u16;
            self.keys.push(key);
            self.prefixes.push(p4);
            self.next.push(prev);
        }
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.touched_buckets.is_empty()
    }

    #[inline(always)]
    fn find_key(&self, slice32: &[u8]) -> Option<u32> {
        let p4 = u32::from_le_bytes(slice32[0..4].try_into().unwrap());
        let mut cur = self.buckets[prefix_hash9(p4)];
        while cur != u16::MAX {
            let i = cur as usize;
            if self.prefixes[i] == p4 && &self.keys[i][..] == slice32 {
                return Some(i as u32);
            }
            cur = self.next[i];
        }
        None
    }
}

#[inline]
fn write_u32_leb(out: &mut Vec<u8>, mut v: u32) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline]
fn write_i64_zigzag(out: &mut Vec<u8>, v: i64) {
    let mut z = ((v << 1) ^ (v >> 63)) as u64;
    while z >= 0x80 {
        out.push(((z as u8) & 0x7f) | 0x80);
        z >>= 7;
    }
    out.push(z as u8);
}

#[inline]
fn read_u32_strict(r: &mut &[u8]) -> Result<u32, String> {
    let s = *r;
    if s.is_empty() {
        return Err("unexpected EOF reading v5 u32".into());
    }
    let b0 = s[0];
    if b0 < 0x80 {
        *r = &s[1..];
        return Ok(u32::from(b0));
    }
    let mut val = u32::from(b0 & 0x7f);
    let max_i = s.len().min(5);
    for i in 1..max_i {
        let b = s[i];
        if i == 4 && b > 0x0f {
            return Err("LEB128 v5 u32 overflow".into());
        }
        val |= u32::from(b & 0x7f) << (i * 7);
        if b < 0x80 {
            if b == 0 {
                return Err("non-minimal LEB128 v5 u32".into());
            }
            *r = &s[i + 1..];
            return Ok(val);
        }
    }
    if s.len() < 5 {
        Err("unexpected EOF reading v5 u32".into())
    } else {
        Err("LEB128 v5 u32 overflow".into())
    }
}

#[inline]
fn read_i64_zigzag(r: &mut &[u8]) -> Result<i64, String> {
    let s = *r;
    if s.is_empty() {
        return Err("unexpected EOF reading v5 i64".into());
    }
    let b0 = s[0];
    let z = if b0 < 0x80 {
        *r = &s[1..];
        u64::from(b0)
    } else {
        let mut val = u64::from(b0 & 0x7f);
        let max_i = s.len().min(10);
        let mut found = false;
        for i in 1..max_i {
            let b = s[i];
            if i == 9 && b > 1 {
                return Err("LEB128 v5 i64 overflow".into());
            }
            val |= u64::from(b & 0x7f) << (i * 7);
            if b < 0x80 {
                if b == 0 {
                    return Err("non-minimal LEB128 v5 i64".into());
                }
                *r = &s[i + 1..];
                found = true;
                break;
            }
        }
        if !found {
            return Err(if s.len() < 10 {
                "unexpected EOF reading v5 i64".into()
            } else {
                "LEB128 v5 i64 overflow".into()
            });
        }
        val
    };
    Ok(((z >> 1) as i64) ^ (-((z & 1) as i64)))
}

#[inline]
fn read_slice_v5<'a>(r: &mut &'a [u8], len: usize) -> Result<&'a [u8], String> {
    let (head, tail) = r
        .split_at_checked(len)
        .ok_or_else(|| "unexpected EOF reading v5 slice".to_string())?;
    *r = tail;
    Ok(head)
}

/// Encode `data` using V5 key-patch format: `(data.len() << 1) | has_patches`.
pub fn encode_v5_patched_bytes(
    data: &[u8],
    matcher: &V5TxKeyMatcher,
    patches: &mut Vec<(u32, u32)>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let total_u32 = u32::try_from(data.len()).map_err(|_| "v5 patched bytes exceeds u32")?;
    let shifted = total_u32
        .checked_shl(1)
        .ok_or_else(|| "v5 patched bytes length exceeds 31-bit limit".to_string())?;

    patches.clear();
    if data.len() >= 32 && !matcher.is_empty() {
        let mut p = 0usize;
        let end = data.len() - 32;
        while p <= end {
            if let Some(acct_idx) = matcher.find_key(&data[p..p + 32]) {
                patches.push((p as u32, acct_idx));
                p += 32;
            } else {
                p += 1;
            }
        }
    }

    if patches.is_empty() {
        write_u32_leb(out, shifted);
        out.extend_from_slice(data);
        return Ok(());
    }

    write_u32_leb(out, shifted | 1);
    write_u32_leb(out, patches.len() as u32);
    let mut prev_end = 0u32;
    for &(pos, acct_idx) in patches.iter() {
        write_u32_leb(out, pos - prev_end);
        write_u32_leb(out, acct_idx);
        prev_end = pos + 32;
    }
    let mut cursor = 0usize;
    for &(pos, _) in patches.iter() {
        let p = pos as usize;
        if p > cursor {
            out.extend_from_slice(&data[cursor..p]);
        }
        cursor = p + 32;
    }
    if cursor < data.len() {
        out.extend_from_slice(&data[cursor..]);
    }
    Ok(())
}

/// Decode V5 key-patched bytes and emit a standard Wincode `[len: varint][raw_bytes]` into `out`.
pub fn decode_v5_patched_bytes_to_wincode(
    r: &mut &[u8],
    all_keys: &[CompactPubkey],
    frame0_tx_keys: &[[u8; 32]],
    patches: &mut Vec<(u32, u32)>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let hdr = read_u32_strict(r)?;
    let total_len = (hdr >> 1) as usize;
    write_u32_leb(out, total_len as u32);
    if (hdr & 1) == 0 {
        let raw = read_slice_v5(r, total_len)?;
        out.extend_from_slice(raw);
        return Ok(());
    }
    expand_v5_patched_body(r, total_len, all_keys, frame0_tx_keys, patches, out)
}

/// Decode V5 key-patched bytes for zero-copy `V3DirectCursor` (`ScratchInnerIx`):
/// returns `(borrowed_slice, None)` when unpatched, or `(&[], Some((start, len)))` inside `arena`.
pub fn decode_v5_patched_bytes_direct<'a>(
    r: &mut &'a [u8],
    all_keys: &[CompactPubkey],
    frame0_tx_keys: &[[u8; 32]],
    patches: &mut Vec<(u32, u32)>,
    arena: &mut Vec<u8>,
) -> Result<(&'a [u8], Option<(u32, u32)>), String> {
    let hdr = read_u32_strict(r)?;
    let total_len = (hdr >> 1) as usize;
    if (hdr & 1) == 0 {
        let raw = read_slice_v5(r, total_len)?;
        return Ok((raw, None));
    }
    let start = u32::try_from(arena.len()).map_err(|_| "expanded inner data arena overflow")?;
    expand_v5_patched_body(r, total_len, all_keys, frame0_tx_keys, patches, arena)?;
    let len = u32::try_from(total_len).map_err(|_| "expanded inner data len overflow")?;
    Ok((&[], Some((start, len))))
}

/// Decode V5 key-patched bytes directly into `out` (without prepending a length prefix).
pub fn decode_v5_patched_bytes_raw(
    r: &mut &[u8],
    all_keys: &[CompactPubkey],
    frame0_tx_keys: &[[u8; 32]],
    patches: &mut Vec<(u32, u32)>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let hdr = read_u32_strict(r)?;
    let total_len = (hdr >> 1) as usize;
    if (hdr & 1) == 0 {
        let raw = read_slice_v5(r, total_len)?;
        out.extend_from_slice(raw);
        return Ok(());
    }
    expand_v5_patched_body(r, total_len, all_keys, frame0_tx_keys, patches, out)
}

fn expand_v5_patched_body(
    r: &mut &[u8],
    total_len: usize,
    all_keys: &[CompactPubkey],
    frame0_tx_keys: &[[u8; 32]],
    patches: &mut Vec<(u32, u32)>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let patch_count = read_u32_strict(r)? as usize;
    if patch_count == 0 {
        return Err("v5 patched bytes has 0 patches with patch bit set".into());
    }
    let key_bytes = patch_count
        .checked_mul(32)
        .ok_or_else(|| "v5 patch_count overflow".to_string())?;
    if key_bytes > total_len {
        return Err("v5 patch_count * 32 exceeds total_len".into());
    }
    patches.clear();
    patches.reserve(patch_count.min(256));
    let mut sum_gaps = 0usize;
    let residual_len = total_len - key_bytes;
    for _ in 0..patch_count {
        let gap = read_u32_strict(r)? as usize;
        let acct_idx = read_u32_strict(r)?;
        sum_gaps = sum_gaps
            .checked_add(gap)
            .ok_or_else(|| "v5 patch gap sum overflow".to_string())?;
        if sum_gaps > residual_len {
            return Err("v5 patch gaps exceed residual length".into());
        }
        patches.push((gap as u32, acct_idx));
    }
    let residual = read_slice_v5(r, residual_len)?;
    out.reserve(total_len);
    let mut res_pos = 0usize;
    for &(gap_u32, acct_idx) in patches.iter() {
        let gap = gap_u32 as usize;
        if gap > 0 {
            out.extend_from_slice(&residual[res_pos..res_pos + gap]);
            res_pos += gap;
        }
        let lpk = *all_keys.get(acct_idx as usize).ok_or_else(|| {
            format!(
                "v5 patch acct_idx {acct_idx} out of bounds (tx keys len {})",
                all_keys.len()
            )
        })?;
        match lpk {
            CompactPubkey::Id(lid) => {
                let key = lid
                    .checked_sub(1)
                    .and_then(|i| frame0_tx_keys.get(i as usize))
                    .ok_or_else(|| {
                        format!(
                            "BZV3 v5 Frame 3 requires resolved Frame 0 pubkeys to expand embedded tx key (local_id={lid}, resolved_len={})",
                            frame0_tx_keys.len()
                        )
                    })?;
                out.extend_from_slice(key);
            }
            CompactPubkey::Raw(raw) => {
                out.extend_from_slice(&raw);
            }
        }
    }
    if res_pos < residual.len() {
        out.extend_from_slice(&residual[res_pos..]);
    }
    Ok(())
}

/// Skip V5 key-patched bytes without resolving any keys (used by `count_v3_block_with_scratch`).
pub fn skip_v5_patched_bytes(r: &mut &[u8]) -> Result<(), String> {
    let hdr = read_u32_strict(r)?;
    let total_len = (hdr >> 1) as usize;
    if (hdr & 1) == 0 {
        let _ = read_slice_v5(r, total_len)?;
        return Ok(());
    }
    let patch_count = read_u32_strict(r)? as usize;
    if patch_count == 0 {
        return Err("v5 patched bytes has 0 patches with patch bit set".into());
    }
    let key_bytes = patch_count
        .checked_mul(32)
        .ok_or_else(|| "v5 patch_count overflow".to_string())?;
    if key_bytes > total_len {
        return Err("v5 patch_count * 32 exceeds total_len".into());
    }
    for _ in 0..patch_count {
        let _gap = read_u32_strict(r)?;
        let _acct_idx = read_u32_strict(r)?;
    }
    let _ = read_slice_v5(r, total_len - key_bytes)?;
    Ok(())
}

/// Recorded inner-instruction call order used by `V5LogState` to predict CPI `Invoke` programs.
#[derive(Debug, Clone, Copy)]
pub struct V5CpiTraceEntry {
    pub group_index: u32,
    pub prog_local_id: u32,
    pub stack_height: Option<u32>,
}

/// Deterministic call-stack & CU-budget prediction state machine shared by V5 Frame 3 encode & decode.
pub struct V5LogState {
    top_idx: usize,
    cpi_idx: usize,
    cur_group: u32,
    has_group: bool,
    call_stack: Vec<u32>,
    meter_remaining: u32,
    sub_remaining: u32,
    depth1_consumed: u32,
    tx_cu: Option<u64>,
}

impl Default for V5LogState {
    fn default() -> Self {
        Self {
            top_idx: 0,
            cpi_idx: 0,
            cur_group: 0,
            has_group: false,
            call_stack: Vec::with_capacity(16),
            meter_remaining: 0,
            sub_remaining: 0,
            depth1_consumed: 0,
            tx_cu: None,
        }
    }
}

impl V5LogState {
    #[inline]
    pub fn reset(&mut self, cu_limit: u32, tx_cu: Option<u64>) {
        self.top_idx = 0;
        self.cpi_idx = 0;
        self.cur_group = 0;
        self.has_group = false;
        self.call_stack.clear();
        self.meter_remaining = cu_limit;
        self.sub_remaining = cu_limit;
        self.depth1_consumed = 0;
        self.tx_cu = tx_cu;
    }

    #[inline]
    pub fn predict_invoke(
        &self,
        top_prog_lids: &[u32],
        cpi_trace: &[V5CpiTraceEntry],
    ) -> (u8, Option<u32>) {
        let expected_depth = (self.call_stack.len() + 1).min(255) as u8;
        let expected_lid = if expected_depth == 1 {
            top_prog_lids
                .get(self.top_idx)
                .copied()
                .filter(|&id| id != 0)
        } else if self.has_group {
            cpi_trace
                .get(self.cpi_idx)
                .filter(|e| {
                    e.group_index == self.cur_group
                        && e.prog_local_id != 0
                        && e.stack_height
                            .map_or(true, |sh| sh == u32::from(expected_depth))
                })
                .map(|e| e.prog_local_id)
        } else {
            None
        };
        (expected_depth, expected_lid)
    }

    #[inline]
    pub fn on_invoke(
        &mut self,
        prog_lid: u32,
        depth: u8,
        top_prog_lids: &[u32],
        cpi_trace: &[V5CpiTraceEntry],
    ) {
        if depth == 1 {
            self.call_stack.clear();
            self.call_stack.push(prog_lid);
            let group_id = self.top_idx as u32;
            if self.top_idx < top_prog_lids.len() {
                self.top_idx += 1;
            }
            self.cur_group = group_id;
            self.has_group = true;
            while self.cpi_idx < cpi_trace.len() && cpi_trace[self.cpi_idx].group_index < group_id {
                self.cpi_idx += 1;
            }
            self.sub_remaining = self.meter_remaining;
        } else {
            if self.has_group
                && let Some(e) = cpi_trace.get(self.cpi_idx)
                && e.group_index == self.cur_group
                && e.prog_local_id == prog_lid
            {
                self.cpi_idx += 1;
            }
            self.call_stack.push(prog_lid);
        }
    }

    #[inline]
    pub fn top_prog(&self) -> Option<u32> {
        self.call_stack.last().copied().filter(|&id| id != 0)
    }

    #[inline]
    pub fn on_pop(&mut self, prog_lid: u32) {
        if self.call_stack.last().copied() == Some(prog_lid) {
            self.call_stack.pop();
        }
    }

    #[inline]
    pub fn predict_consumed(&self, top_ix_count: usize) -> (Option<u32>, u32, Option<u32>) {
        let exp_prog = self.top_prog();
        let cur_depth = self.call_stack.len();
        let exp_limit = if cur_depth <= 1 {
            self.meter_remaining
        } else {
            self.sub_remaining
        };
        let exp_used = if cur_depth == 1
            && top_ix_count > 0
            && self.top_idx == top_ix_count
            && let Some(tx_cu) = self.tx_cu
            && tx_cu <= u64::from(u32::MAX)
        {
            Some((tx_cu as u32).saturating_sub(self.depth1_consumed))
        } else {
            None
        };
        (exp_prog, exp_limit, exp_used)
    }

    #[inline]
    pub fn on_consumed(&mut self, used: u32, limit: u32) {
        if self.call_stack.len() <= 1 {
            self.meter_remaining = limit.saturating_sub(used);
            self.depth1_consumed = self.depth1_consumed.saturating_add(used);
        } else {
            self.sub_remaining = limit.saturating_sub(used);
        }
    }
}

/// Encode V5 `Option<Vec<CompactInnerInstructions>>` from V2 wire bytes `inner_raw`, applying
/// 32-byte key replacement to each CPI `ix.data` and populating `cpi_trace` for log prediction.
pub fn encode_v5_inner_instructions(
    inner_raw: &[u8],
    all_keys: &[CompactPubkey],
    matcher: &V5TxKeyMatcher,
    patches: &mut Vec<(u32, u32)>,
    cpi_trace: &mut Vec<V5CpiTraceEntry>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    cpi_trace.clear();
    let mut r = inner_raw;
    let tag = *r.first().ok_or("empty inner_instructions")?;
    r = &r[1..];
    match tag {
        0 => {
            out.push(0);
            if !r.is_empty() {
                return Err("trailing bytes in None inner_instructions".into());
            }
            Ok(())
        }
        1 => {
            out.push(1);
            let mut nm = false;
            let group_count = read_u32_track_v5(&mut r, &mut nm)? as usize;
            write_u32_leb(out, group_count as u32);
            for _ in 0..group_count {
                let index = read_u32_track_v5(&mut r, &mut nm)?;
                let ix_count = read_u32_track_v5(&mut r, &mut nm)? as usize;
                write_u32_leb(out, index);
                write_u32_leb(out, ix_count as u32);
                for _ in 0..ix_count {
                    let prog_idx = read_u32_track_v5(&mut r, &mut nm)?;
                    let accts_len = read_u32_track_v5(&mut r, &mut nm)? as usize;
                    let accts = read_slice_v5(&mut r, accts_len)?;
                    let data_len = read_u32_track_v5(&mut r, &mut nm)? as usize;
                    let data = read_slice_v5(&mut r, data_len)?;
                    let stack_tag = *r.first().ok_or("EOF reading inner ix stack_height")?;
                    r = &r[1..];
                    let stack_height = match stack_tag {
                        0 => None,
                        1 => Some(read_u32_track_v5(&mut r, &mut nm)?),
                        other => return Err(format!("invalid stack_height Option tag {other}")),
                    };

                    let prog_local_id = match all_keys.get(prog_idx as usize) {
                        Some(&CompactPubkey::Id(lid)) => lid,
                        _ => 0,
                    };
                    cpi_trace.push(V5CpiTraceEntry {
                        group_index: index,
                        prog_local_id,
                        stack_height,
                    });

                    write_u32_leb(out, prog_idx);
                    write_u32_leb(out, accts.len() as u32);
                    out.extend_from_slice(accts);
                    encode_v5_patched_bytes(data, matcher, patches, out)?;
                    match stack_height {
                        None => out.push(0),
                        Some(sh) => {
                            out.push(1);
                            write_u32_leb(out, sh);
                        }
                    }
                }
            }
            if !r.is_empty() {
                return Err("trailing bytes in Some inner_instructions".into());
            }
            Ok(())
        }
        other => Err(format!("invalid inner_instructions Option tag {other}")),
    }
}

/// Decode V5 `Option<Vec<CompactInnerInstructions>>` into Wincode bytes in `out` and populate `cpi_trace`.
pub fn decode_v5_inner_instructions_to_wincode(
    r: &mut &[u8],
    all_keys: &[CompactPubkey],
    frame0_tx_keys: &[[u8; 32]],
    patches: &mut Vec<(u32, u32)>,
    cpi_trace: &mut Vec<V5CpiTraceEntry>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    cpi_trace.clear();
    let tag = *r.first().ok_or("EOF reading v5 inner_instructions")?;
    *r = &r[1..];
    match tag {
        0 => {
            out.push(0);
            Ok(())
        }
        1 => {
            out.push(1);
            let group_count = read_u32_strict(r)? as usize;
            write_u32_leb(out, group_count as u32);
            for _ in 0..group_count {
                let index = read_u32_strict(r)?;
                let ix_count = read_u32_strict(r)? as usize;
                write_u32_leb(out, index);
                write_u32_leb(out, ix_count as u32);
                for _ in 0..ix_count {
                    let prog_idx = read_u32_strict(r)?;
                    let accts_len = read_u32_strict(r)? as usize;
                    let accts = read_slice_v5(r, accts_len)?;
                    write_u32_leb(out, prog_idx);
                    write_u32_leb(out, accts.len() as u32);
                    out.extend_from_slice(accts);
                    decode_v5_patched_bytes_to_wincode(r, all_keys, frame0_tx_keys, patches, out)?;
                    let stack_tag = *r.first().ok_or("EOF reading v5 stack_height")?;
                    *r = &r[1..];
                    let stack_height = match stack_tag {
                        0 => {
                            out.push(0);
                            None
                        }
                        1 => {
                            let sh = read_u32_strict(r)?;
                            out.push(1);
                            write_u32_leb(out, sh);
                            Some(sh)
                        }
                        other => return Err(format!("invalid v5 stack_height tag {other}")),
                    };
                    let prog_local_id = match all_keys.get(prog_idx as usize) {
                        Some(&CompactPubkey::Id(lid)) => lid,
                        _ => 0,
                    };
                    cpi_trace.push(V5CpiTraceEntry {
                        group_index: index,
                        prog_local_id,
                        stack_height,
                    });
                }
            }
            Ok(())
        }
        other => Err(format!("invalid v5 inner_instructions Option tag {other}")),
    }
}

/// Decode V5 `Option<Vec<CompactInnerInstructions>>` directly into `MetaScratch` (zero-copy when unpatched!).
pub fn decode_v5_inner_instructions_direct<'a>(
    r: &mut &'a [u8],
    all_keys: &[CompactPubkey],
    frame0_tx_keys: &[[u8; 32]],
    patches: &mut Vec<(u32, u32)>,
    cpi_trace: &mut Vec<V5CpiTraceEntry>,
    meta: &mut MetaScratch<'a>,
) -> Result<(), String> {
    cpi_trace.clear();
    meta.inner_groups.clear();
    meta.inner_ixs.clear();
    meta.expanded_inner_data.clear();

    let tag = *r.first().ok_or("EOF reading v5 inner_instructions")?;
    *r = &r[1..];
    match tag {
        0 => {
            meta.has_inner_instructions = false;
            Ok(())
        }
        1 => {
            meta.has_inner_instructions = true;
            let group_count = read_u32_strict(r)? as usize;
            if group_count > r.len() {
                return Err("v5 inner_groups count exceeds input".into());
            }
            meta.inner_groups.reserve(group_count.min(256));
            for _ in 0..group_count {
                let index = read_u32_strict(r)?;
                let ix_count = read_u32_strict(r)? as usize;
                if ix_count > r.len() {
                    return Err("v5 inner_ixs count exceeds input".into());
                }
                let ix_start = meta.inner_ixs.len() as u32;
                meta.inner_ixs.reserve(ix_count.min(1024));
                for _ in 0..ix_count {
                    let program_id_index = read_u32_strict(r)?;
                    let accts_len = read_u32_strict(r)? as usize;
                    let accounts = read_slice_v5(r, accts_len)?;
                    let (data, expanded_span) = decode_v5_patched_bytes_direct(
                        r,
                        all_keys,
                        frame0_tx_keys,
                        patches,
                        &mut meta.expanded_inner_data,
                    )?;
                    let stack_tag = *r.first().ok_or("EOF reading v5 stack_height")?;
                    *r = &r[1..];
                    let stack_height = match stack_tag {
                        0 => None,
                        1 => Some(read_u32_strict(r)?),
                        other => return Err(format!("invalid v5 stack_height tag {other}")),
                    };
                    let prog_local_id = match all_keys.get(program_id_index as usize) {
                        Some(&CompactPubkey::Id(lid)) => lid,
                        _ => 0,
                    };
                    cpi_trace.push(V5CpiTraceEntry {
                        group_index: index,
                        prog_local_id,
                        stack_height,
                    });
                    meta.inner_ixs.push(ScratchInnerIx {
                        program_id_index,
                        accounts,
                        data,
                        expanded_span,
                        stack_height,
                    });
                }
                meta.inner_groups.push(ScratchInnerGroup {
                    index,
                    ix_start,
                    ix_len: ix_count as u32,
                });
            }
            Ok(())
        }
        other => Err(format!("invalid v5 inner_instructions Option tag {other}")),
    }
}

/// Count inner instructions in V5 Frame 3 without resolving any keys.
pub fn count_v5_inner_instructions(r: &mut &[u8]) -> Result<Option<u64>, String> {
    let tag = *r.first().ok_or("EOF reading v5 inner_instructions")?;
    *r = &r[1..];
    match tag {
        0 => Ok(None),
        1 => {
            let group_count = read_u32_strict(r)? as usize;
            let mut total = 0u64;
            for _ in 0..group_count {
                let _index = read_u32_strict(r)?;
                let ix_count = read_u32_strict(r)? as usize;
                total = total
                    .checked_add(ix_count as u64)
                    .ok_or("v5 inner instruction count overflow")?;
                for _ in 0..ix_count {
                    let _prog_idx = read_u32_strict(r)?;
                    let accts_len = read_u32_strict(r)? as usize;
                    let _accts = read_slice_v5(r, accts_len)?;
                    skip_v5_patched_bytes(r)?;
                    let stack_tag = *r.first().ok_or("EOF reading v5 stack_height")?;
                    *r = &r[1..];
                    match stack_tag {
                        0 => {}
                        1 => {
                            let _ = read_u32_strict(r)?;
                        }
                        other => return Err(format!("invalid v5 stack_height tag {other}")),
                    }
                }
            }
            Ok(Some(total))
        }
        other => Err(format!("invalid v5 inner_instructions Option tag {other}")),
    }
}

/// Encode V5 `Option<CompactLogStream>` from V2 wire bytes `logs_raw`, applying:
/// 1. Local pubkey ID mapping (`map_pk`),
/// 2. Call-stack program & CU-budget prediction (`tags 64..=72`),
/// 3. 32-byte tx key replacement on `DataTable.bytes`!
#[allow(clippy::too_many_arguments)]
pub fn encode_v5_logs(
    logs_raw: &[u8],
    top_prog_lids: &[u32],
    cpi_trace: &[V5CpiTraceEntry],
    log_state: &mut V5LogState,
    matcher: &V5TxKeyMatcher,
    patches: &mut Vec<(u32, u32)>,
    out: &mut Vec<u8>,
    mut map_pk: impl FnMut(CompactPubkey) -> Result<CompactPubkey, String>,
) -> Result<(), String> {
    let mut r = logs_raw;
    let tag = *r.first().ok_or("empty logs_raw")?;
    r = &r[1..];
    match tag {
        0 => {
            out.push(0);
            if !r.is_empty() {
                return Err("trailing bytes in None logs".into());
            }
            Ok(())
        }
        1 => {
            out.push(1);
            let mut nm = false;
            let ev_count = read_u32_track_v5(&mut r, &mut nm)? as usize;
            write_u32_leb(out, ev_count as u32);
            let write_cfg = wincode_leb128_config();
            let top_ix_count = top_prog_lids.len();

            for _ in 0..ev_count {
                let before = r;
                let ev_tag = read_u32_track_v5(&mut r, &mut nm)?;
                match ev_tag {
                    // Unit variants
                    1 | 2 | 9 | 10 | 11 | 12 | 13 | 38 | 39 | 43 => {
                        write_u32_leb(out, ev_tag);
                    }
                    // Single u32
                    6 | 28 | 29 | 31 | 32 | 33 | 36 | 37 | 44 | 45 => {
                        let v = read_u32_track_v5(&mut r, &mut nm)?;
                        write_u32_leb(out, ev_tag);
                        write_u32_leb(out, v);
                    }
                    // Two u32s (BpfConsumed)
                    17 => {
                        let a = read_u32_track_v5(&mut r, &mut nm)?;
                        let b = read_u32_track_v5(&mut r, &mut nm)?;
                        write_u32_leb(out, 17);
                        write_u32_leb(out, a);
                        write_u32_leb(out, b);
                    }
                    // Invoke { program, depth } -> predict (program, depth)!
                    14 => {
                        let pk = map_pk(read_cpk_track_v5(&mut r, &mut nm)?)?;
                        let depth = *r.first().ok_or("EOF reading Invoke depth")?;
                        r = &r[1..];
                        let (exp_depth, exp_lid) =
                            log_state.predict_invoke(top_prog_lids, cpi_trace);
                        if let CompactPubkey::Id(lid) = pk
                            && depth == exp_depth
                            && Some(lid) == exp_lid
                        {
                            write_u32_leb(out, V5_LOG_TAG_INVOKE_PREDICTED);
                            log_state.on_invoke(lid, depth, top_prog_lids, cpi_trace);
                        } else {
                            write_u32_leb(out, 14);
                            write_cpk_v5(out, pk);
                            out.push(depth);
                            let lid = match pk {
                                CompactPubkey::Id(id) => id,
                                CompactPubkey::Raw(_) => 0,
                            };
                            log_state.on_invoke(lid, depth, top_prog_lids, cpi_trace);
                        }
                    }
                    // Consumed { program, used, limit } -> predict program, limit, used!
                    16 => {
                        let pk = map_pk(read_cpk_track_v5(&mut r, &mut nm)?)?;
                        let used = read_u32_track_v5(&mut r, &mut nm)?;
                        let limit = read_u32_track_v5(&mut r, &mut nm)?;
                        let (exp_prog, exp_limit, exp_used) =
                            log_state.predict_consumed(top_ix_count);
                        if let CompactPubkey::Id(lid) = pk
                            && Some(lid) == exp_prog
                        {
                            let limit_hit = limit == exp_limit;
                            let used_hit = exp_used == Some(used);
                            match (limit_hit, used_hit) {
                                (true, true) => {
                                    write_u32_leb(out, V5_LOG_TAG_CONSUMED_ALL);
                                }
                                (true, false) => {
                                    write_u32_leb(out, V5_LOG_TAG_CONSUMED_PROG_LIMIT);
                                    write_u32_leb(out, used);
                                }
                                (false, true) => {
                                    write_u32_leb(out, V5_LOG_TAG_CONSUMED_PROG_USED);
                                    write_i64_zigzag(out, i64::from(limit) - i64::from(exp_limit));
                                }
                                (false, false) => {
                                    write_u32_leb(out, V5_LOG_TAG_CONSUMED_PROG);
                                    write_u32_leb(out, used);
                                    write_i64_zigzag(out, i64::from(limit) - i64::from(exp_limit));
                                }
                            }
                        } else {
                            write_u32_leb(out, 16);
                            write_cpk_v5(out, pk);
                            write_u32_leb(out, used);
                            write_u32_leb(out, limit);
                        }
                        log_state.on_consumed(used, limit);
                    }
                    // Success { program } -> predict program from top of call_stack!
                    18 => {
                        let pk = map_pk(read_cpk_track_v5(&mut r, &mut nm)?)?;
                        if let CompactPubkey::Id(lid) = pk
                            && Some(lid) == log_state.top_prog()
                        {
                            write_u32_leb(out, V5_LOG_TAG_SUCCESS_PREDICTED);
                            log_state.on_pop(lid);
                        } else {
                            write_u32_leb(out, 18);
                            write_cpk_v5(out, pk);
                            if let CompactPubkey::Id(lid) = pk {
                                log_state.on_pop(lid);
                            }
                        }
                    }
                    // Failure (20), FailureCustomProgramError (22), Return (30) -> predict program!
                    20 | 22 | 30 => {
                        let pk = map_pk(read_cpk_track_v5(&mut r, &mut nm)?)?;
                        let v = read_u32_track_v5(&mut r, &mut nm)?;
                        if let CompactPubkey::Id(lid) = pk
                            && Some(lid) == log_state.top_prog()
                        {
                            let ptag = match ev_tag {
                                20 => V5_LOG_TAG_FAILURE_PREDICTED,
                                22 => V5_LOG_TAG_FAILURE_CUSTOM_PREDICTED,
                                30 => V5_LOG_TAG_RETURN_PREDICTED,
                                _ => unreachable!(),
                            };
                            write_u32_leb(out, ptag);
                            write_u32_leb(out, v);
                            if ev_tag != 30 {
                                log_state.on_pop(lid);
                            }
                        } else {
                            write_u32_leb(out, ev_tag);
                            write_cpk_v5(out, pk);
                            write_u32_leb(out, v);
                            if ev_tag != 30
                                && let CompactPubkey::Id(lid) = pk
                            {
                                log_state.on_pop(lid);
                            }
                        }
                    }
                    // Other single-CompactPubkey variants
                    3 | 4 | 15 | 19 | 24 | 25 | 26 | 27 | 40 | 41 | 42 => {
                        let pk = map_pk(read_cpk_track_v5(&mut r, &mut nm)?)?;
                        write_u32_leb(out, ev_tag);
                        write_cpk_v5(out, pk);
                    }
                    // Other CompactPubkey + u32 variants (BpfFailure, BpfFailureCustom)
                    21 | 23 => {
                        let pk = map_pk(read_cpk_track_v5(&mut r, &mut nm)?)?;
                        let v = read_u32_track_v5(&mut r, &mut nm)?;
                        write_u32_leb(out, ev_tag);
                        write_cpk_v5(out, pk);
                        write_u32_leb(out, v);
                    }
                    // Option<CompactPubkey>
                    34 | 35 => {
                        let opt = read_opt_cpk_track_v5(&mut r, &mut nm)?;
                        let mapped = opt.map(&mut map_pk).transpose()?;
                        write_u32_leb(out, ev_tag);
                        match mapped {
                            None => out.push(0),
                            Some(p) => {
                                out.push(1);
                                write_cpk_v5(out, p);
                            }
                        }
                    }
                    // Complex sub-enums (System=0, ProgramLog=5, ProgramIdLog=7, ProgramPlainLog=8)
                    0 | 5 | 7 | 8 => {
                        r = before;
                        let mut ev = <LogEvent as SchemaRead<
                            blockzilla_primitives::BoundedHistoricalSourceWincodeLeb128Config<
                                { 32 * 1024 * 1024 },
                            >,
                        >>::get(&mut r)
                        .map_err(|e| format!("decode v5 LogEvent {ev_tag}: {e}"))?;
                        ev.try_map_pubkeys_in_place(&mut map_pk)?;
                        wincode::config::serialize_into(&mut *out, &ev, write_cfg)
                            .map_err(|e| format!("encode v5 LogEvent {ev_tag}: {e}"))?;
                    }
                    other => return Err(format!("invalid LogEvent discriminant {other}")),
                }
            }

            // StringTable: lengths: Vec<u32>, bytes: Vec<u8> (canonical LEB128!)
            let str_lens = read_u32_track_v5(&mut r, &mut nm)? as usize;
            write_u32_leb(out, str_lens as u32);
            for _ in 0..str_lens {
                write_u32_leb(out, read_u32_track_v5(&mut r, &mut nm)?);
            }
            let str_bytes_len = read_u32_track_v5(&mut r, &mut nm)? as usize;
            let str_bytes = read_slice_v5(&mut r, str_bytes_len)?;
            write_u32_leb(out, str_bytes.len() as u32);
            out.extend_from_slice(str_bytes);

            // DataTable: arrays: Vec<DataArray>, chunk_lengths: Vec<u32>, bytes: V5PatchedBytes!
            let arr_len = read_u32_track_v5(&mut r, &mut nm)? as usize;
            write_u32_leb(out, arr_len as u32);
            for _ in 0..arr_len {
                write_u32_leb(out, read_u32_track_v5(&mut r, &mut nm)?);
            }
            let chunk_len = read_u32_track_v5(&mut r, &mut nm)? as usize;
            write_u32_leb(out, chunk_len as u32);
            for _ in 0..chunk_len {
                write_u32_leb(out, read_u32_track_v5(&mut r, &mut nm)?);
            }
            let data_bytes_len = read_u32_track_v5(&mut r, &mut nm)? as usize;
            let data_bytes = read_slice_v5(&mut r, data_bytes_len)?;
            encode_v5_patched_bytes(data_bytes, matcher, patches, out)?;

            if !r.is_empty() {
                return Err("trailing bytes in Some logs".into());
            }
            Ok(())
        }
        other => Err(format!("invalid logs Option tag {other}")),
    }
}

/// Decode V5 `Option<CompactLogStream>` into standard Wincode bytes in `out` (resolving local IDs -> epoch IDs).
#[allow(clippy::too_many_arguments)]
pub fn decode_v5_logs_to_wincode(
    r: &mut &[u8],
    frame0: &ArchiveV3Frame0Header,
    all_keys: &[CompactPubkey],
    frame0_tx_keys: &[[u8; 32]],
    top_prog_lids: &[u32],
    cpi_trace: &[V5CpiTraceEntry],
    log_state: &mut V5LogState,
    patches: &mut Vec<(u32, u32)>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let tag = *r.first().ok_or("EOF reading v5 logs")?;
    *r = &r[1..];
    match tag {
        0 => {
            out.push(0);
            Ok(())
        }
        1 => {
            out.push(1);
            let ev_count = read_u32_strict(r)? as usize;
            write_u32_leb(out, ev_count as u32);
            let write_cfg = wincode_leb128_config();
            let top_ix_count = top_prog_lids.len();

            for _ in 0..ev_count {
                let before = *r;
                let ev_tag = read_u32_strict(r)?;
                match ev_tag {
                    V5_LOG_TAG_INVOKE_PREDICTED => {
                        let (exp_depth, exp_lid) =
                            log_state.predict_invoke(top_prog_lids, cpi_trace);
                        let lid = exp_lid.ok_or("v5 InvokePredicted with no predicted program")?;
                        log_state.on_invoke(lid, exp_depth, top_prog_lids, cpi_trace);
                        let epk = frame0.resolve_local_id(lid)?;
                        write_u32_leb(out, 14);
                        write_cpk_v5(out, epk);
                        out.push(exp_depth);
                    }
                    V5_LOG_TAG_SUCCESS_PREDICTED => {
                        let lid = log_state
                            .top_prog()
                            .ok_or("v5 SuccessPredicted with empty call stack")?;
                        log_state.on_pop(lid);
                        let epk = frame0.resolve_local_id(lid)?;
                        write_u32_leb(out, 18);
                        write_cpk_v5(out, epk);
                    }
                    V5_LOG_TAG_CONSUMED_PROG_LIMIT
                    | V5_LOG_TAG_CONSUMED_ALL
                    | V5_LOG_TAG_CONSUMED_PROG
                    | V5_LOG_TAG_CONSUMED_PROG_USED => {
                        let (exp_prog, exp_limit, exp_used) =
                            log_state.predict_consumed(top_ix_count);
                        let lid = exp_prog.ok_or("v5 ConsumedPredicted with empty call stack")?;
                        let (used, limit) = match ev_tag {
                            V5_LOG_TAG_CONSUMED_ALL => (
                                exp_used.ok_or("v5 ConsumedAll with no predicted used CU")?,
                                exp_limit,
                            ),
                            V5_LOG_TAG_CONSUMED_PROG_LIMIT => (read_u32_strict(r)?, exp_limit),
                            V5_LOG_TAG_CONSUMED_PROG_USED => {
                                let delta = read_i64_zigzag(r)?;
                                let lim = u32::try_from(i64::from(exp_limit) + delta)
                                    .map_err(|_| "v5 Consumed limit delta out of u32")?;
                                (
                                    exp_used
                                        .ok_or("v5 ConsumedProgUsed with no predicted used CU")?,
                                    lim,
                                )
                            }
                            V5_LOG_TAG_CONSUMED_PROG => {
                                let used = read_u32_strict(r)?;
                                let delta = read_i64_zigzag(r)?;
                                let lim = u32::try_from(i64::from(exp_limit) + delta)
                                    .map_err(|_| "v5 Consumed limit delta out of u32")?;
                                (used, lim)
                            }
                            _ => unreachable!(),
                        };
                        log_state.on_consumed(used, limit);
                        let epk = frame0.resolve_local_id(lid)?;
                        write_u32_leb(out, 16);
                        write_cpk_v5(out, epk);
                        write_u32_leb(out, used);
                        write_u32_leb(out, limit);
                    }
                    V5_LOG_TAG_FAILURE_PREDICTED
                    | V5_LOG_TAG_FAILURE_CUSTOM_PREDICTED
                    | V5_LOG_TAG_RETURN_PREDICTED => {
                        let lid = log_state
                            .top_prog()
                            .ok_or("v5 Failure/ReturnPredicted with empty call stack")?;
                        let v = read_u32_strict(r)?;
                        let real_tag = match ev_tag {
                            V5_LOG_TAG_FAILURE_PREDICTED => {
                                log_state.on_pop(lid);
                                20
                            }
                            V5_LOG_TAG_FAILURE_CUSTOM_PREDICTED => {
                                log_state.on_pop(lid);
                                22
                            }
                            V5_LOG_TAG_RETURN_PREDICTED => 30,
                            _ => unreachable!(),
                        };
                        let epk = frame0.resolve_local_id(lid)?;
                        write_u32_leb(out, real_tag);
                        write_cpk_v5(out, epk);
                        write_u32_leb(out, v);
                    }
                    // Explicit Invoke
                    14 => {
                        let lpk = read_cpk_strict_v5(r)?;
                        let depth = *r.first().ok_or("EOF reading v5 Invoke depth")?;
                        *r = &r[1..];
                        let lid = match lpk {
                            CompactPubkey::Id(id) => id,
                            CompactPubkey::Raw(_) => 0,
                        };
                        log_state.on_invoke(lid, depth, top_prog_lids, cpi_trace);
                        let epk = frame0.resolve_local_cpk(lpk)?;
                        write_u32_leb(out, 14);
                        write_cpk_v5(out, epk);
                        out.push(depth);
                    }
                    // Explicit Consumed
                    16 => {
                        let lpk = read_cpk_strict_v5(r)?;
                        let used = read_u32_strict(r)?;
                        let limit = read_u32_strict(r)?;
                        log_state.on_consumed(used, limit);
                        let epk = frame0.resolve_local_cpk(lpk)?;
                        write_u32_leb(out, 16);
                        write_cpk_v5(out, epk);
                        write_u32_leb(out, used);
                        write_u32_leb(out, limit);
                    }
                    // Explicit Success
                    18 => {
                        let lpk = read_cpk_strict_v5(r)?;
                        if let CompactPubkey::Id(lid) = lpk {
                            log_state.on_pop(lid);
                        }
                        let epk = frame0.resolve_local_cpk(lpk)?;
                        write_u32_leb(out, 18);
                        write_cpk_v5(out, epk);
                    }
                    // Explicit Failure / FailureCustom / Return
                    20 | 22 | 30 => {
                        let lpk = read_cpk_strict_v5(r)?;
                        let v = read_u32_strict(r)?;
                        if ev_tag != 30
                            && let CompactPubkey::Id(lid) = lpk
                        {
                            log_state.on_pop(lid);
                        }
                        let epk = frame0.resolve_local_cpk(lpk)?;
                        write_u32_leb(out, ev_tag);
                        write_cpk_v5(out, epk);
                        write_u32_leb(out, v);
                    }
                    // Unit variants
                    1 | 2 | 9 | 10 | 11 | 12 | 13 | 38 | 39 | 43 => {
                        write_u32_leb(out, ev_tag);
                    }
                    // Single u32
                    6 | 28 | 29 | 31 | 32 | 33 | 36 | 37 | 44 | 45 => {
                        let v = read_u32_strict(r)?;
                        write_u32_leb(out, ev_tag);
                        write_u32_leb(out, v);
                    }
                    // Two u32s
                    17 => {
                        let a = read_u32_strict(r)?;
                        let b = read_u32_strict(r)?;
                        write_u32_leb(out, 17);
                        write_u32_leb(out, a);
                        write_u32_leb(out, b);
                    }
                    // Other single-CompactPubkey variants
                    3 | 4 | 15 | 19 | 24 | 25 | 26 | 27 | 40 | 41 | 42 => {
                        let lpk = read_cpk_strict_v5(r)?;
                        write_u32_leb(out, ev_tag);
                        write_cpk_v5(out, frame0.resolve_local_cpk(lpk)?);
                    }
                    // Other CompactPubkey + u32
                    21 | 23 => {
                        let lpk = read_cpk_strict_v5(r)?;
                        let v = read_u32_strict(r)?;
                        write_u32_leb(out, ev_tag);
                        write_cpk_v5(out, frame0.resolve_local_cpk(lpk)?);
                        write_u32_leb(out, v);
                    }
                    // Option<CompactPubkey>
                    34 | 35 => {
                        let opt = read_opt_cpk_strict_v5(r)?;
                        let resolved = opt.map(|p| frame0.resolve_local_cpk(p)).transpose()?;
                        write_u32_leb(out, ev_tag);
                        match resolved {
                            None => out.push(0),
                            Some(p) => {
                                out.push(1);
                                write_cpk_v5(out, p);
                            }
                        }
                    }
                    // Complex sub-enums
                    0 | 5 | 7 | 8 => {
                        *r = before;
                        let mut ev = <LogEvent as SchemaRead<
                            blockzilla_primitives::BoundedWincodeLeb128Config<{ 32 * 1024 * 1024 }>,
                        >>::get(&mut *r)
                        .map_err(|e| format!("decode v5 LogEvent {ev_tag}: {e}"))?;
                        ev.try_map_pubkeys_in_place(&mut |p| frame0.resolve_local_cpk(p))?;
                        wincode::config::serialize_into(&mut *out, &ev, write_cfg)
                            .map_err(|e| format!("encode v5 LogEvent {ev_tag}: {e}"))?;
                    }
                    other => return Err(format!("invalid v5 LogEvent discriminant {other}")),
                }
            }

            // StringTable verbatim copy
            let str_lens = read_u32_strict(r)? as usize;
            write_u32_leb(out, str_lens as u32);
            for _ in 0..str_lens {
                write_u32_leb(out, read_u32_strict(r)?);
            }
            let str_bytes_len = read_u32_strict(r)? as usize;
            let str_bytes = read_slice_v5(r, str_bytes_len)?;
            write_u32_leb(out, str_bytes.len() as u32);
            out.extend_from_slice(str_bytes);

            // DataTable with V5 key-patched bytes expanded back into Wincode bytes!
            let arr_len = read_u32_strict(r)? as usize;
            write_u32_leb(out, arr_len as u32);
            for _ in 0..arr_len {
                write_u32_leb(out, read_u32_strict(r)?);
            }
            let chunk_len = read_u32_strict(r)? as usize;
            write_u32_leb(out, chunk_len as u32);
            for _ in 0..chunk_len {
                write_u32_leb(out, read_u32_strict(r)?);
            }
            decode_v5_patched_bytes_to_wincode(r, all_keys, frame0_tx_keys, patches, out)?;
            Ok(())
        }
        other => Err(format!("invalid v5 logs Option tag {other}")),
    }
}

/// Decode V5 `Option<CompactLogStream>` directly into `MetaScratch` (keeping local pubkey IDs intact!).
#[allow(clippy::too_many_arguments)]
pub fn decode_v5_logs_direct<'a>(
    r: &mut &'a [u8],
    all_keys: &[CompactPubkey],
    frame0_tx_keys: &[[u8; 32]],
    top_prog_lids: &[u32],
    cpi_trace: &[V5CpiTraceEntry],
    log_state: &mut V5LogState,
    patches: &mut Vec<(u32, u32)>,
    meta: &mut MetaScratch<'a>,
) -> Result<(), String> {
    meta.logs.events.clear();
    meta.logs.strings.lengths.clear();
    meta.logs.strings.bytes.clear();
    meta.logs.data.arrays.clear();
    meta.logs.data.chunk_lengths.clear();
    meta.logs.data.bytes.clear();

    let tag = *r.first().ok_or("EOF reading v5 logs")?;
    *r = &r[1..];
    match tag {
        0 => {
            meta.has_logs = false;
            Ok(())
        }
        1 => {
            meta.has_logs = true;
            let ev_count = read_u32_strict(r)? as usize;
            if ev_count > r.len() {
                return Err("v5 log ev_count exceeds input".into());
            }
            meta.logs.events.reserve(ev_count.min(4096));
            let top_ix_count = top_prog_lids.len();

            for _ in 0..ev_count {
                let before = *r;
                let ev_tag = read_u32_strict(r)?;
                let ev = match ev_tag {
                    V5_LOG_TAG_INVOKE_PREDICTED => {
                        let (exp_depth, exp_lid) =
                            log_state.predict_invoke(top_prog_lids, cpi_trace);
                        let lid = exp_lid.ok_or("v5 InvokePredicted with no predicted program")?;
                        log_state.on_invoke(lid, exp_depth, top_prog_lids, cpi_trace);
                        LogEvent::Invoke {
                            program: CompactPubkey::Id(lid),
                            depth: exp_depth,
                        }
                    }
                    V5_LOG_TAG_SUCCESS_PREDICTED => {
                        let lid = log_state
                            .top_prog()
                            .ok_or("v5 SuccessPredicted with empty call stack")?;
                        log_state.on_pop(lid);
                        LogEvent::Success {
                            program: CompactPubkey::Id(lid),
                        }
                    }
                    V5_LOG_TAG_CONSUMED_PROG_LIMIT
                    | V5_LOG_TAG_CONSUMED_ALL
                    | V5_LOG_TAG_CONSUMED_PROG
                    | V5_LOG_TAG_CONSUMED_PROG_USED => {
                        let (exp_prog, exp_limit, exp_used) =
                            log_state.predict_consumed(top_ix_count);
                        let lid = exp_prog.ok_or("v5 ConsumedPredicted with empty call stack")?;
                        let (used, limit) = match ev_tag {
                            V5_LOG_TAG_CONSUMED_ALL => (
                                exp_used.ok_or("v5 ConsumedAll with no predicted used CU")?,
                                exp_limit,
                            ),
                            V5_LOG_TAG_CONSUMED_PROG_LIMIT => (read_u32_strict(r)?, exp_limit),
                            V5_LOG_TAG_CONSUMED_PROG_USED => {
                                let delta = read_i64_zigzag(r)?;
                                let lim = u32::try_from(i64::from(exp_limit) + delta)
                                    .map_err(|_| "v5 Consumed limit delta out of u32")?;
                                (
                                    exp_used
                                        .ok_or("v5 ConsumedProgUsed with no predicted used CU")?,
                                    lim,
                                )
                            }
                            V5_LOG_TAG_CONSUMED_PROG => {
                                let used = read_u32_strict(r)?;
                                let delta = read_i64_zigzag(r)?;
                                let lim = u32::try_from(i64::from(exp_limit) + delta)
                                    .map_err(|_| "v5 Consumed limit delta out of u32")?;
                                (used, lim)
                            }
                            _ => unreachable!(),
                        };
                        log_state.on_consumed(used, limit);
                        LogEvent::Consumed {
                            program: CompactPubkey::Id(lid),
                            used,
                            limit,
                        }
                    }
                    V5_LOG_TAG_FAILURE_PREDICTED => {
                        let lid = log_state
                            .top_prog()
                            .ok_or("v5 FailurePredicted with empty call stack")?;
                        let reason = read_u32_strict(r)?;
                        log_state.on_pop(lid);
                        LogEvent::Failure {
                            program: CompactPubkey::Id(lid),
                            reason,
                        }
                    }
                    V5_LOG_TAG_FAILURE_CUSTOM_PREDICTED => {
                        let lid = log_state
                            .top_prog()
                            .ok_or("v5 FailureCustomPredicted with empty call stack")?;
                        let code = read_u32_strict(r)?;
                        log_state.on_pop(lid);
                        LogEvent::FailureCustomProgramError {
                            program: CompactPubkey::Id(lid),
                            code,
                        }
                    }
                    V5_LOG_TAG_RETURN_PREDICTED => {
                        let lid = log_state
                            .top_prog()
                            .ok_or("v5 ReturnPredicted with empty call stack")?;
                        let data = read_u32_strict(r)?;
                        LogEvent::Return {
                            program: CompactPubkey::Id(lid),
                            data,
                        }
                    }
                    14 => {
                        let lpk = read_cpk_strict_v5(r)?;
                        let depth = *r.first().ok_or("EOF reading v5 Invoke depth")?;
                        *r = &r[1..];
                        let lid = match lpk {
                            CompactPubkey::Id(id) => id,
                            CompactPubkey::Raw(_) => 0,
                        };
                        log_state.on_invoke(lid, depth, top_prog_lids, cpi_trace);
                        LogEvent::Invoke {
                            program: lpk,
                            depth,
                        }
                    }
                    16 => {
                        let lpk = read_cpk_strict_v5(r)?;
                        let used = read_u32_strict(r)?;
                        let limit = read_u32_strict(r)?;
                        log_state.on_consumed(used, limit);
                        LogEvent::Consumed {
                            program: lpk,
                            used,
                            limit,
                        }
                    }
                    18 => {
                        let lpk = read_cpk_strict_v5(r)?;
                        if let CompactPubkey::Id(lid) = lpk {
                            log_state.on_pop(lid);
                        }
                        LogEvent::Success { program: lpk }
                    }
                    20 => {
                        let lpk = read_cpk_strict_v5(r)?;
                        let reason = read_u32_strict(r)?;
                        if let CompactPubkey::Id(lid) = lpk {
                            log_state.on_pop(lid);
                        }
                        LogEvent::Failure {
                            program: lpk,
                            reason,
                        }
                    }
                    22 => {
                        let lpk = read_cpk_strict_v5(r)?;
                        let code = read_u32_strict(r)?;
                        if let CompactPubkey::Id(lid) = lpk {
                            log_state.on_pop(lid);
                        }
                        LogEvent::FailureCustomProgramError { program: lpk, code }
                    }
                    30 => {
                        let lpk = read_cpk_strict_v5(r)?;
                        let data = read_u32_strict(r)?;
                        LogEvent::Return { program: lpk, data }
                    }
                    31 => LogEvent::Data {
                        data: read_u32_strict(r)?,
                    },
                    42 => LogEvent::RuntimeAccountOwnerBalanceVerificationFailed {
                        account: read_cpk_strict_v5(r)?,
                    },
                    43 => LogEvent::CloseContextState,
                    44 => LogEvent::Plain {
                        text: read_u32_strict(r)?,
                    },
                    45 => LogEvent::Unparsed {
                        text: read_u32_strict(r)?,
                    },
                    _ => {
                        *r = before;
                        <LogEvent as SchemaRead<
                            blockzilla_primitives::BoundedWincodeLeb128Config<{ 32 * 1024 * 1024 }>,
                        >>::get(&mut *r)
                        .map_err(|e| format!("decode v5 direct LogEvent {ev_tag}: {e}"))?
                    }
                };
                meta.logs.events.push(ev);
            }

            let str_lens = read_u32_strict(r)? as usize;
            if str_lens > r.len() {
                return Err("v5 log string_table len exceeds input".into());
            }
            meta.logs.strings.lengths.reserve(str_lens.min(4096));
            for _ in 0..str_lens {
                meta.logs.strings.lengths.push(read_u32_strict(r)?);
            }
            let str_bytes_len = read_u32_strict(r)? as usize;
            let str_bytes = read_slice_v5(r, str_bytes_len)?;
            if !str_bytes.is_empty() {
                meta.logs.strings.bytes.extend_from_slice(str_bytes);
            }

            let arr_len = read_u32_strict(r)? as usize;
            if arr_len > r.len() {
                return Err("v5 log data arrays len exceeds input".into());
            }
            meta.logs.data.arrays.reserve(arr_len.min(4096));
            for _ in 0..arr_len {
                meta.logs.data.arrays.push(DataArray {
                    chunk_count: read_u32_strict(r)?,
                });
            }
            let chunk_len = read_u32_strict(r)? as usize;
            if chunk_len > r.len() {
                return Err("v5 log data chunk_lengths len exceeds input".into());
            }
            meta.logs.data.chunk_lengths.reserve(chunk_len.min(4096));
            for _ in 0..chunk_len {
                meta.logs.data.chunk_lengths.push(read_u32_strict(r)?);
            }
            decode_v5_patched_bytes_raw(
                r,
                all_keys,
                frame0_tx_keys,
                patches,
                &mut meta.logs.data.bytes,
            )?;
            meta.logs
                .validate_tables()
                .map_err(|e| format!("invalid v5 CompactLogStream: {e}"))?;
            Ok(())
        }
        other => Err(format!("invalid v5 logs Option tag {other}")),
    }
}

/// Skip V5 `Option<CompactLogStream>` without resolving any keys (used by `count_v3_block_with_scratch`).
pub fn skip_v5_logs(r: &mut &[u8]) -> Result<(), String> {
    let tag = *r.first().ok_or("EOF reading v5 logs")?;
    *r = &r[1..];
    match tag {
        0 => Ok(()),
        1 => {
            let ev_count = read_u32_strict(r)? as usize;
            for _ in 0..ev_count {
                let before = *r;
                let ev_tag = read_u32_strict(r)?;
                match ev_tag {
                    V5_LOG_TAG_INVOKE_PREDICTED
                    | V5_LOG_TAG_SUCCESS_PREDICTED
                    | V5_LOG_TAG_CONSUMED_ALL
                    | 1
                    | 2
                    | 9
                    | 10
                    | 11
                    | 12
                    | 13
                    | 38
                    | 39
                    | 43 => {}
                    V5_LOG_TAG_CONSUMED_PROG_LIMIT
                    | V5_LOG_TAG_FAILURE_PREDICTED
                    | V5_LOG_TAG_FAILURE_CUSTOM_PREDICTED
                    | V5_LOG_TAG_RETURN_PREDICTED
                    | 6
                    | 28
                    | 29
                    | 31
                    | 32
                    | 33
                    | 36
                    | 37
                    | 44
                    | 45 => {
                        let _ = read_u32_strict(r)?;
                    }
                    V5_LOG_TAG_CONSUMED_PROG_USED => {
                        let _ = read_i64_zigzag(r)?;
                    }
                    V5_LOG_TAG_CONSUMED_PROG => {
                        let _ = read_u32_strict(r)?;
                        let _ = read_i64_zigzag(r)?;
                    }
                    17 => {
                        let _ = read_u32_strict(r)?;
                        let _ = read_u32_strict(r)?;
                    }
                    3 | 4 | 15 | 18 | 19 | 24 | 25 | 26 | 27 | 40 | 41 | 42 => {
                        let _ = read_cpk_strict_v5(r)?;
                    }
                    14 => {
                        let _ = read_cpk_strict_v5(r)?;
                        if r.is_empty() {
                            return Err("EOF skipping Invoke depth".into());
                        }
                        *r = &r[1..];
                    }
                    16 => {
                        let _ = read_cpk_strict_v5(r)?;
                        let _ = read_u32_strict(r)?;
                        let _ = read_u32_strict(r)?;
                    }
                    20 | 21 | 22 | 23 | 30 => {
                        let _ = read_cpk_strict_v5(r)?;
                        let _ = read_u32_strict(r)?;
                    }
                    34 | 35 => {
                        let _ = read_opt_cpk_strict_v5(r)?;
                    }
                    0 | 5 | 7 | 8 => {
                        *r = before;
                        let _ = <LogEvent as SchemaRead<
                            blockzilla_primitives::BoundedWincodeLeb128Config<{ 32 * 1024 * 1024 }>,
                        >>::get(&mut *r)
                        .map_err(|e| format!("skip v5 LogEvent {ev_tag}: {e}"))?;
                    }
                    other => return Err(format!("invalid v5 LogEvent discriminant {other}")),
                }
            }
            let str_lens = read_u32_strict(r)? as usize;
            for _ in 0..str_lens {
                let _ = read_u32_strict(r)?;
            }
            let str_bytes_len = read_u32_strict(r)? as usize;
            let _ = read_slice_v5(r, str_bytes_len)?;
            let arr_len = read_u32_strict(r)? as usize;
            for _ in 0..arr_len {
                let _ = read_u32_strict(r)?;
            }
            let chunk_len = read_u32_strict(r)? as usize;
            for _ in 0..chunk_len {
                let _ = read_u32_strict(r)?;
            }
            skip_v5_patched_bytes(r)?;
            Ok(())
        }
        other => Err(format!("invalid v5 logs Option tag {other}")),
    }
}

#[inline]
fn write_cpk_v5(out: &mut Vec<u8>, pk: CompactPubkey) {
    match pk {
        CompactPubkey::Id(id) => write_u32_leb(out, id),
        CompactPubkey::Raw(raw) => {
            out.push(0);
            out.extend_from_slice(&raw);
        }
    }
}

#[inline]
fn read_u32_track_v5(r: &mut &[u8], nm: &mut bool) -> Result<u32, String> {
    let s = *r;
    if s.is_empty() {
        return Err("unexpected EOF reading u32".into());
    }
    let b0 = s[0];
    if b0 < 0x80 {
        *r = &s[1..];
        return Ok(u32::from(b0));
    }
    let mut val = u32::from(b0 & 0x7f);
    let max_i = s.len().min(5);
    for i in 1..max_i {
        let b = s[i];
        if i == 4 && (b & 0x7f) > 0x0f {
            return Err("LEB128 u32 overflow".into());
        }
        val |= u32::from(b & 0x7f) << (i * 7);
        if b < 0x80 {
            if b == 0 {
                *nm = true;
            }
            *r = &s[i + 1..];
            return Ok(val);
        }
    }
    Err(if s.len() < 5 {
        "unexpected EOF reading u32".into()
    } else {
        "LEB128 u32 overflow".into()
    })
}

#[inline]
fn read_cpk_track_v5(r: &mut &[u8], nm: &mut bool) -> Result<CompactPubkey, String> {
    let id = read_u32_track_v5(r, nm)?;
    if id != 0 {
        Ok(CompactPubkey::Id(id))
    } else {
        let raw = read_slice_v5(r, 32)?;
        Ok(CompactPubkey::Raw(raw.try_into().unwrap()))
    }
}

#[inline]
fn read_opt_cpk_track_v5(r: &mut &[u8], nm: &mut bool) -> Result<Option<CompactPubkey>, String> {
    let tag = *r.first().ok_or("EOF reading Option<CompactPubkey>")?;
    *r = &r[1..];
    match tag {
        0 => Ok(None),
        1 => Ok(Some(read_cpk_track_v5(r, nm)?)),
        other => Err(format!("invalid Option<CompactPubkey> tag {other}")),
    }
}

#[inline]
fn read_cpk_strict_v5(r: &mut &[u8]) -> Result<CompactPubkey, String> {
    let id = read_u32_strict(r)?;
    if id != 0 {
        Ok(CompactPubkey::Id(id))
    } else {
        let raw = read_slice_v5(r, 32)?;
        Ok(CompactPubkey::Raw(raw.try_into().unwrap()))
    }
}

#[inline]
fn read_opt_cpk_strict_v5(r: &mut &[u8]) -> Result<Option<CompactPubkey>, String> {
    let tag = *r.first().ok_or("EOF reading v5 Option<CompactPubkey>")?;
    *r = &r[1..];
    match tag {
        0 => Ok(None),
        1 => Ok(Some(read_cpk_strict_v5(r)?)),
        other => Err(format!("invalid v5 Option<CompactPubkey> tag {other}")),
    }
}
