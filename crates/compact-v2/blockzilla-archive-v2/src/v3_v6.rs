//! Definitive Lean V3 (`BZV3 v6`) Codec + Dedicated Consensus Frame `C` + Two-Stage Account Filters.
//!
//! Paired with `BZSLOF3! v4` (`40 B` dense slot index row, `block_version = 6`), storing each
//! produced block in `blocks*.zstd` in exact 1-RTT prefix order:
//! ```text
//! [F0][F1a][F2][F1b][F3][main_raw_sigs][C]
//! ```
//! where:
//! - **`F0` (`BZV3` v6)**: Unified across all eras (`f0_flags` bit 0 = `HAS_VOTE_LANE`), with
//!   Stage-1 account/program/mint filter prefix FIRST (`max_main_id`, `7a`, `main_program_lids`,
//!   `block_mints`), optional `7b` vote-only pubkeys (`max_vote_id`), `block_blockhash_ids`,
//!   optional `vote_refs`, RLE `main_sig_counts`, optional RLE `vote_sig_counts` + `vote_bitmap`,
//!   and `7c` reward-only pubkeys LAST (skipped by all tx/account filters).
//! - **`F1a` (Main Lane SoA)**: `[tx_flags: [u16 LE; M]][accounts_arena_len + accounts_arena][exec_meta_arena]`,
//!   enabling Stage-2 account filters to skip `exec_meta_arena` in `0 ns`, with inline 4-bit
//!   `static_len`/`ix_count` and single-pass per-LUT `AltCache` miss emission.
//! - **`F2` (Main Lane State + Rewards, Flipped)**: `[state_len: varint u32][state_arena][block_rewards]`,
//!   enabling O(1) `0 ns` skip of up to 1.32M epoch-boundary rewards.
//! - **`F1b` (Main Lane Pure Execution)**: `[v1_rem_config][recent_blockhash][ix_count × (accounts, data)]`
//!   with zero consensus tail and G1 prohibition of `ArchiveV2VoteHashRef::Block` refs.
//! - **`F3` (Main Lane Trace)**: V5 key-patched inner instructions + call-order/CU predicted logs.
//! - **`main_raw_sigs`**: `64 * sum(main_sig_counts)` raw Ed25519 signatures.
//! - **`C` (Dedicated Consensus Frame)**: `[C_zstd][raw_vote_sigs]`, carrying Alpenglow
//!   `consensus_block_id` / `block_markers` FIRST (0 Frame-0/registry dependency) followed by
//!   TowerBFT Vote Lane (`vote_tx_flags`, `vote_msgs_arena`, isolated `vote_state_arena`, `vote_trace_arena`).

use std::collections::HashMap;

use blockzilla_compact::{
    CompactLogStream, CompactMessageHeader, CompactReward, CompactTokenBalance,
    CompactTransactionConfig, CompactTransactionError,
};
use blockzilla_primitives::{
    COMPUTE_BUDGET_PROGRAM_ID, CompactPubkey, SYSTEM_PROGRAM_ID, StringTable, VOTE_PROGRAM_ID,
    wincode_leb128_config,
};
use wincode::SchemaRead;

use crate::v2::wire_decode::{MessageKind, MessageScratch, MetaScratch};
use crate::v3_compact::{
    AltCache, BlockRewardsReadCfg, DenseIdLookup, DenseLocalMap, FastMap, FastSet,
    MAX_FRAME0_TX_COUNT, MAX_RECORD_BYTES, MAX_SOLANA_TX_KEYS, META_STATE_BIT_COMPUTE_UNITS,
    META_STATE_BIT_COST_UNITS, META_STATE_BIT_CUSTOM_FEE, META_STATE_BIT_ERR,
    META_STATE_BIT_LOADED_ADDRS, META_STATE_BIT_RETURN_DATA, META_STATE_BIT_REWARDS,
    META_STATE_BIT_TOKEN_OPS, MintKey, ReadCfg, StrictCfg, TOKEN_OP_RAW_FALLBACK_SENTINEL,
    TokenAcctState, decode_frame0_rle_signature_counts_into, decode_tok_override_state_local,
    get_or_insert_mint, read_byte_slice_track, read_cpk, read_cpk_track, read_fixed32,
    read_i32_track, read_i64, read_message_header, read_seq_len_track, read_slice,
    read_token_balance_track, read_u8, read_u32, read_u32_fast, read_u32_gaps_into, read_u32_track,
    read_u64, read_u64_track, read_v5_f1b_v1_rem_config, read_vote_hash_ref, record_vote_ref,
    rewrite_return_data_pubkey_advancing, rewrite_rewards_pubkeys_advancing, skip_compact_tx_error,
    skip_frame0_rle_signature_counts, skip_inner_instructions, skip_logs_with_callback,
    skip_n_varints, skip_rewards, skip_rewards_with_callback, skip_system_instruction,
    skip_vote_state_update, tb_matches_state, tb_same_meta, write_cpk, write_cpk_vec, write_i32,
    write_i64, write_opt_cpk, write_tb_vec, write_tok_override, write_token_balance_wire,
    write_u32, write_u32_gaps, write_u64, write_u64_vec, write_v2_v1_config_canonical,
    write_v5_f1b_v1_rem_config,
};
use crate::v3_v5::{
    V3KeySource, V5CpiTraceEntry, V5F1aFeeMeta, V5LogState, V5TxFrame1Predict, V5TxKeyMatcher,
    decode_v5_inner_instructions_direct, decode_v5_inner_instructions_to_wincode,
    decode_v5_logs_direct, decode_v5_logs_to_wincode_with_resolver, encode_v5_inner_instructions,
    encode_v5_logs,
};
use crate::{
    ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX, ARCHIVE_V2_TX_FLAG_HAS_ERROR,
    ARCHIVE_V2_TX_FLAG_HAS_INNER_IX, ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES,
    ARCHIVE_V2_TX_FLAG_HAS_LOGS, ARCHIVE_V2_TX_FLAG_HAS_METADATA,
    ARCHIVE_V2_TX_FLAG_HAS_RETURN_DATA, ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES,
    ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK, ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK,
    ARCHIVE_V3_FRAME0_MAGIC, ARCHIVE_V3_FRAME0_VERSION_V6, ARCHIVE_V3_KNOWN_TX_FLAGS,
    ARCHIVE_V3_REPLAY_PROVENANCE_TX_FLAGS, ARCHIVE_V3_SLOT_OFFSETS_REWARDS_EMPTY,
    ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE, ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY,
    ArchiveV2ComputeBudgetInstructionData, ArchiveV2HotBlockBlob, ArchiveV2HotRewards,
    ArchiveV2HotTxRow, ArchiveV2VoteHashRef, ArchiveV3SlotOffsetsHeader, ArchiveV3SlotOffsetsRow,
    CompactBlockMint, CompactVoteRef, V3EncodeOptions, V3PubkeyRemap, V3StoredFramesV2Header,
    deserialize_archive_v2_hot_block_blob_borrowed_current, is_consensus_vote_metadata_eligible,
    is_consensus_vote_raw_bytes,
};

// ---------------------------------------------------------------------------
// 1. Wire Flag Constants & Header Types
// ---------------------------------------------------------------------------

/// `ArchiveV3Frame0V6::f0_flags` bit 0: block carries a TowerBFT Vote Lane (`vote_tx_count >= 1`).
pub const F0_V6_FLAG_HAS_VOTE_LANE: u8 = 1 << 0;
const F0_V6_KNOWN_FLAGS: u8 = F0_V6_FLAG_HAS_VOTE_LANE;

/// Dedicated Consensus Frame `C` (`C_zstd` byte 0) flag bits:
pub const C_FLAG_HAS_CONSENSUS_BLOCK_ID: u8 = 1 << 0;
pub const C_FLAG_HAS_BLOCK_MARKERS: u8 = 1 << 1;
pub const C_FLAG_HAS_VOTE_LANE: u8 = 1 << 2;
/// Reserved for future TLV consensus extensions (fail-closed in `v6`).
pub const C_FLAG_HAS_TLV_EXT: u8 = 1 << 3;
/// Reserved for future uncompressed PQ consensus cert tail after `C_zstd` (fail-closed in `v6`).
pub const C_FLAG_HAS_RAW_PQ_TAIL: u8 = 1 << 4;
const C_V6_KNOWN_FLAGS: u8 =
    C_FLAG_HAS_CONSENSUS_BLOCK_ID | C_FLAG_HAS_BLOCK_MARKERS | C_FLAG_HAS_VOTE_LANE;
const MAX_V6_BLOCK_MARKERS: usize = 1024;
const MAX_V6_BLOCK_REWARDS: usize = 2_097_152;

/// External block-header context supplied by `BZSLOF3! v4` or `BZV3FRM2` when decoding `BZV3 v6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V6BlockContext {
    pub slot: u64,
    pub parent_slot: u64,
    pub blockhash_id: u32,
    pub previous_blockhash_id: u32,
    pub block_time: Option<i64>,
    pub block_height: Option<u64>,
    pub rewards_kind: u8,
    pub has_vote_lane: bool,
    pub has_consensus_meta: bool,
}

impl V6BlockContext {
    pub fn from_slot_offsets(
        header: &ArchiveV3SlotOffsetsHeader,
        row: &ArchiveV3SlotOffsetsRow,
        slot: u64,
        parent_slot: u64,
    ) -> Result<Self, String> {
        let blockhash_id = row
            .block_id
            .checked_add(header.hash_prefix())
            .ok_or("BZSLOF3! v4 blockhash_id overflows")?;
        let previous_blockhash_id = blockhash_id.saturating_sub(1);
        Ok(Self {
            slot,
            parent_slot,
            blockhash_id,
            previous_blockhash_id,
            block_time: row.block_time_opt(header),
            block_height: header.block_height_for(row.block_id),
            rewards_kind: row.rewards_kind,
            has_vote_lane: row.has_vote_lane_v4(),
            has_consensus_meta: row.has_consensus_meta_v4(),
        })
    }

    pub const fn from_stored_frames_v2(hdr: &V3StoredFramesV2Header) -> Self {
        Self {
            slot: hdr.slot,
            parent_slot: hdr.parent_slot,
            blockhash_id: 0,
            previous_blockhash_id: 0,
            block_time: hdr.block_time,
            block_height: hdr.block_height,
            rewards_kind: hdr.rewards_kind,
            has_vote_lane: hdr.has_vote_lane(),
            has_consensus_meta: hdr.has_consensus_meta(),
        }
    }
}

/// Decoded `BZV3 v6` Frame 0 block directory and Stage-1 filter tables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArchiveV3Frame0V6 {
    pub slot: u64,
    pub f0_flags: u8,
    pub main_tx_count: u32,
    pub vote_tx_count: u32,
    /// `0` when `main_pubkey_ids` is empty; else `*main_pubkey_ids.last().unwrap()`.
    pub max_main_id: u32,
    /// `7a`: strictly ascending epoch registry IDs touched by Main Lane (local IDs `1..=K_main`).
    pub main_pubkey_ids: Vec<u32>,
    /// Strictly ascending 1-based local IDs in `1..=K_main` invoked by Main Lane (top-level or CPI).
    pub main_program_lids: Vec<u32>,
    /// Unique `(mint_lid, token_prog_lid, decimals)` entries (all lids in `1..=K_main`).
    pub block_mints: Vec<CompactBlockMint>,
    /// `0` when `vote_only_pubkey_ids` is empty; else `*vote_only_pubkey_ids.last().unwrap()`.
    pub max_vote_id: u32,
    /// `7b`: strictly ascending epoch registry IDs touched ONLY by Vote Lane, disjoint from `7a`
    /// (local IDs `K_main + 1 ..= K_main + K_vote`).
    pub vote_only_pubkey_ids: Vec<u32>,
    /// Strictly ascending epoch recent-blockhash IDs referenced across Main + Vote lanes.
    pub block_blockhash_ids: Vec<i32>,
    /// Strictly ascending vote-hash references (present ONLY when `has_vote_lane()`).
    pub block_vote_refs: Vec<CompactVoteRef>,
    /// Per-Main-Lane-tx signature counts (`len == main_tx_count`).
    pub main_sig_counts: Vec<u8>,
    /// Per-Vote-Lane-tx signature counts (`len == vote_tx_count`; each entry is `1` or `2`).
    pub vote_sig_counts: Vec<u8>,
    /// LSB-first lane bitmap (`len == ceil(total_tx_count / 8)` when `has_vote_lane()`, else empty).
    /// Bit `tx_index & 7` of byte `tx_index >> 3` is `1` iff `tx_index` belongs to Frame `C` Vote Lane.
    pub vote_bitmap: Vec<u8>,
    /// `7c`: strictly ascending epoch registry IDs touched ONLY by `block_rewards`, disjoint from
    /// `7a ∪ 7b` (local IDs `K_main + K_vote + 1 ..= K_total`). Always LAST in Frame 0!
    pub reward_only_pubkey_ids: Vec<u32>,
}

impl ArchiveV3Frame0V6 {
    #[inline]
    pub const fn has_vote_lane(&self) -> bool {
        (self.f0_flags & F0_V6_FLAG_HAS_VOTE_LANE) != 0
    }

    #[inline]
    pub const fn total_tx_count(&self) -> u32 {
        self.main_tx_count + self.vote_tx_count
    }

    #[inline]
    pub fn tx_pubkey_count(&self) -> usize {
        self.main_pubkey_ids.len() + self.vote_only_pubkey_ids.len()
    }

    #[inline]
    pub fn all_pubkey_count(&self) -> usize {
        self.main_pubkey_ids.len()
            + self.vote_only_pubkey_ids.len()
            + self.reward_only_pubkey_ids.len()
    }

    #[inline]
    pub fn main_sig_total(&self) -> u32 {
        self.main_sig_counts.iter().map(|&c| u32::from(c)).sum()
    }

    #[inline]
    pub fn vote_sig_total(&self) -> u32 {
        self.vote_sig_counts.iter().map(|&c| u32::from(c)).sum()
    }

    #[inline]
    pub fn total_sig_count(&self) -> u32 {
        self.main_sig_total() + self.vote_sig_total()
    }

    #[inline]
    pub fn count_vote_hashes(&self) -> usize {
        self.block_vote_refs
            .iter()
            .map(|v| {
                usize::from((v.presence_mask & 1) != 0) + usize::from((v.presence_mask & 2) != 0)
            })
            .sum()
    }

    #[inline]
    pub fn is_vote_tx(&self, block_tx_index: usize) -> bool {
        if !self.has_vote_lane() {
            return false;
        }
        let byte_idx = block_tx_index >> 3;
        match self.vote_bitmap.get(byte_idx) {
            Some(&b) => ((b >> (block_tx_index & 7)) & 1) != 0,
            None => false,
        }
    }

    /// Count how many vote transactions precede `block_tx_index` (`0..block_tx_index`) via word POPCNT.
    #[inline]
    pub fn vote_rank_before(&self, block_tx_index: usize) -> usize {
        if !self.has_vote_lane() || block_tx_index == 0 {
            return 0;
        }
        let full_bytes = block_tx_index >> 3;
        let rem_bits = block_tx_index & 7;
        let mut ones = 0usize;
        let mut i = 0usize;
        while i + 8 <= full_bytes {
            let word = u64::from_le_bytes(self.vote_bitmap[i..i + 8].try_into().unwrap());
            ones += word.count_ones() as usize;
            i += 8;
        }
        while i < full_bytes {
            ones += self.vote_bitmap[i].count_ones() as usize;
            i += 1;
        }
        if rem_bits > 0 && full_bytes < self.vote_bitmap.len() {
            let mask = (1u8 << rem_bits) - 1;
            ones += (self.vote_bitmap[full_bytes] & mask).count_ones() as usize;
        }
        ones
    }

    /// Map a block `tx_index` -> `(is_vote_lane, lane_tx_idx, lane_sig_start, sig_count)`.
    pub fn tx_index_to_lane_and_sig_offset(
        &self,
        block_tx_index: usize,
    ) -> Result<(bool, usize, usize, u8), String> {
        let total = self.total_tx_count() as usize;
        if block_tx_index >= total {
            return Err(format!(
                "BZV3 v6 tx_index {block_tx_index} out of bounds (total={total})"
            ));
        }
        if !self.has_vote_lane() {
            let sig_start: usize = self.main_sig_counts[..block_tx_index]
                .iter()
                .map(|&c| usize::from(c))
                .sum();
            return Ok((
                false,
                block_tx_index,
                sig_start,
                self.main_sig_counts[block_tx_index],
            ));
        }
        let vote_before = self.vote_rank_before(block_tx_index);
        if self.is_vote_tx(block_tx_index) {
            let sig_start: usize = self.vote_sig_counts[..vote_before]
                .iter()
                .map(|&c| usize::from(c))
                .sum();
            Ok((
                true,
                vote_before,
                sig_start,
                self.vote_sig_counts[vote_before],
            ))
        } else {
            let main_idx = block_tx_index - vote_before;
            let sig_start: usize = self.main_sig_counts[..main_idx]
                .iter()
                .map(|&c| usize::from(c))
                .sum();
            Ok((false, main_idx, sig_start, self.main_sig_counts[main_idx]))
        }
    }

    /// Reconstruct interleaved per-block `signature_counts` (`len == total_tx_count()`).
    pub fn all_sig_counts_interleaved(&self) -> Vec<u8> {
        if !self.has_vote_lane() {
            return self.main_sig_counts.clone();
        }
        let total = self.total_tx_count() as usize;
        let mut out = Vec::with_capacity(total);
        let mut mi = 0usize;
        let mut vi = 0usize;
        for ti in 0..total {
            if self.is_vote_tx(ti) {
                out.push(self.vote_sig_counts[vi]);
                vi += 1;
            } else {
                out.push(self.main_sig_counts[mi]);
                mi += 1;
            }
        }
        out
    }

    /// Resolve a Main-Lane local ID (`1..=K_main`) -> epoch `CompactPubkey::Id`.
    #[inline]
    pub fn resolve_main_local_id(&self, lid: u32) -> Result<CompactPubkey, String> {
        let idx = lid
            .checked_sub(1)
            .ok_or_else(|| "BZV3 v6 local pubkey id 0 is invalid".to_string())?
            as usize;
        self.main_pubkey_ids
            .get(idx)
            .copied()
            .map(CompactPubkey::Id)
            .ok_or_else(|| {
                format!(
                    "BZV3 v6 Main-Lane local pubkey id {lid} out of bounds (K_main={})",
                    self.main_pubkey_ids.len()
                )
            })
    }

    #[inline]
    pub fn resolve_main_local_cpk(&self, pk: CompactPubkey) -> Result<CompactPubkey, String> {
        match pk {
            CompactPubkey::Id(lid) => self.resolve_main_local_id(lid),
            CompactPubkey::Raw(_) => {
                Err("BZV3 v6 Main Lane forbids inline CompactPubkey::Raw".to_string())
            }
        }
    }

    /// Resolve a Transaction local ID (`1..=K_main + K_vote`) -> epoch `CompactPubkey::Id`.
    #[inline]
    pub fn resolve_tx_local_id(&self, lid: u32) -> Result<CompactPubkey, String> {
        let idx = lid
            .checked_sub(1)
            .ok_or_else(|| "BZV3 v6 local pubkey id 0 is invalid".to_string())?
            as usize;
        let k_main = self.main_pubkey_ids.len();
        if idx < k_main {
            Ok(CompactPubkey::Id(self.main_pubkey_ids[idx]))
        } else {
            self.vote_only_pubkey_ids
                .get(idx - k_main)
                .copied()
                .map(CompactPubkey::Id)
                .ok_or_else(|| {
                    format!(
                        "BZV3 v6 tx local pubkey id {lid} out of bounds (K_tx={})",
                        k_main + self.vote_only_pubkey_ids.len()
                    )
                })
        }
    }

    #[inline]
    pub fn resolve_tx_local_cpk(&self, pk: CompactPubkey) -> Result<CompactPubkey, String> {
        match pk {
            CompactPubkey::Id(lid) => self.resolve_tx_local_id(lid),
            CompactPubkey::Raw(_) => Err("BZV3 v6 forbids inline CompactPubkey::Raw".to_string()),
        }
    }

    /// Resolve any block local ID (`1..=K_main + K_vote + K_rew`, e.g. for `block_rewards`) -> epoch `CompactPubkey::Id`.
    #[inline]
    pub fn resolve_any_local_id(&self, lid: u32) -> Result<CompactPubkey, String> {
        let idx = lid
            .checked_sub(1)
            .ok_or_else(|| "BZV3 v6 local pubkey id 0 is invalid".to_string())?
            as usize;
        let k_main = self.main_pubkey_ids.len();
        if idx < k_main {
            return Ok(CompactPubkey::Id(self.main_pubkey_ids[idx]));
        }
        let k_vote = self.vote_only_pubkey_ids.len();
        if idx < k_main + k_vote {
            return Ok(CompactPubkey::Id(self.vote_only_pubkey_ids[idx - k_main]));
        }
        self.reward_only_pubkey_ids
            .get(idx - k_main - k_vote)
            .copied()
            .map(CompactPubkey::Id)
            .ok_or_else(|| {
                format!(
                    "BZV3 v6 local pubkey id {lid} out of bounds (K_all={})",
                    k_main + k_vote + self.reward_only_pubkey_ids.len()
                )
            })
    }

    #[inline]
    pub fn resolve_any_local_cpk(&self, pk: CompactPubkey) -> Result<CompactPubkey, String> {
        match pk {
            CompactPubkey::Id(lid) => self.resolve_any_local_id(lid),
            CompactPubkey::Raw(_) => Err("BZV3 v6 forbids inline CompactPubkey::Raw".to_string()),
        }
    }

    /// Return all epoch pubkey IDs in exact local-ID order `[7a][7b?][7c?]` (for `BZV3RSV2`).
    pub fn pubkey_ids_in_local_order(
        &self,
        include_vote_keys: bool,
        include_reward_keys: bool,
    ) -> Vec<u32> {
        let need_vote =
            include_vote_keys || (include_reward_keys && !self.vote_only_pubkey_ids.is_empty());
        let cap = self.main_pubkey_ids.len()
            + if need_vote {
                self.vote_only_pubkey_ids.len()
            } else {
                0
            }
            + if include_reward_keys {
                self.reward_only_pubkey_ids.len()
            } else {
                0
            };
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(&self.main_pubkey_ids);
        if need_vote {
            out.extend_from_slice(&self.vote_only_pubkey_ids);
        }
        if include_reward_keys {
            out.extend_from_slice(&self.reward_only_pubkey_ids);
        }
        out
    }

    pub fn clear(&mut self) {
        self.slot = 0;
        self.f0_flags = 0;
        self.main_tx_count = 0;
        self.vote_tx_count = 0;
        self.max_main_id = 0;
        self.main_pubkey_ids.clear();
        self.main_program_lids.clear();
        self.block_mints.clear();
        self.max_vote_id = 0;
        self.vote_only_pubkey_ids.clear();
        self.block_blockhash_ids.clear();
        self.block_vote_refs.clear();
        self.main_sig_counts.clear();
        self.vote_sig_counts.clear();
        self.vote_bitmap.clear();
        self.reward_only_pubkey_ids.clear();
    }
}

#[inline]
pub fn is_v3_frame0_v6(bytes: &[u8]) -> bool {
    bytes.len() >= 6
        && bytes[..4] == ARCHIVE_V3_FRAME0_MAGIC
        && bytes[4] == ARCHIVE_V3_FRAME0_VERSION_V6
}

fn write_rle_sig_counts(out: &mut Vec<u8>, sc: &[u8]) {
    let mut run_count = 0u32;
    let mut i = 0usize;
    while i < sc.len() {
        let val = sc[i];
        let mut j = i + 1;
        while j < sc.len() && sc[j] == val {
            j += 1;
        }
        run_count += 1;
        i = j;
    }
    write_u32(out, run_count);
    i = 0;
    while i < sc.len() {
        let val = sc[i];
        let mut j = i + 1;
        while j < sc.len() && sc[j] == val {
            j += 1;
        }
        write_u32(out, (j - i) as u32);
        out.push(val);
        i = j;
    }
}

/// Encode `ArchiveV3Frame0V6` into canonical uncompressed `BZV3 v6` Frame 0 bytes.
pub fn encode_v6_frame0_into(f0: &ArchiveV3Frame0V6, out: &mut Vec<u8>) -> Result<(), String> {
    if (f0.f0_flags & !F0_V6_KNOWN_FLAGS) != 0 {
        return Err(format!(
            "BZV3 v6 Frame 0 unknown f0_flags {:#x}",
            f0.f0_flags
        ));
    }
    let has_vote = f0.has_vote_lane();
    if has_vote != (f0.vote_tx_count > 0) {
        return Err("BZV3 v6 Frame 0 HAS_VOTE_LANE disagrees with vote_tx_count".into());
    }
    let total_tx = (f0.main_tx_count as usize)
        .checked_add(f0.vote_tx_count as usize)
        .filter(|&n| n <= MAX_FRAME0_TX_COUNT)
        .ok_or("BZV3 v6 Frame 0 total_tx_count exceeds MAX_FRAME0_TX_COUNT")?;
    if f0.main_sig_counts.len() != f0.main_tx_count as usize {
        return Err("BZV3 v6 Frame 0 main_sig_counts len != main_tx_count".into());
    }
    if f0.vote_sig_counts.len() != f0.vote_tx_count as usize {
        return Err("BZV3 v6 Frame 0 vote_sig_counts len != vote_tx_count".into());
    }
    let expected_max_main = f0.main_pubkey_ids.last().copied().unwrap_or(0);
    if f0.max_main_id != expected_max_main {
        return Err("BZV3 v6 Frame 0 max_main_id disagrees with main_pubkey_ids".into());
    }
    let expected_max_vote = f0.vote_only_pubkey_ids.last().copied().unwrap_or(0);
    if f0.max_vote_id != expected_max_vote {
        return Err("BZV3 v6 Frame 0 max_vote_id disagrees with vote_only_pubkey_ids".into());
    }
    if !has_vote
        && (!f0.vote_only_pubkey_ids.is_empty()
            || !f0.block_vote_refs.is_empty()
            || !f0.vote_bitmap.is_empty())
    {
        return Err("BZV3 v6 Frame 0 without HAS_VOTE_LANE cannot carry vote tables".into());
    }
    if has_vote {
        let bm_len = total_tx.div_ceil(8);
        if f0.vote_bitmap.len() != bm_len {
            return Err("BZV3 v6 Frame 0 vote_bitmap length mismatch".into());
        }
        let ones: u32 = f0.vote_bitmap.iter().map(|b| b.count_ones()).sum();
        if ones != f0.vote_tx_count {
            return Err("BZV3 v6 Frame 0 vote_bitmap popcount != vote_tx_count".into());
        }
        if total_tx % 8 != 0 {
            let valid_mask = (1u8 << (total_tx % 8)) - 1;
            if (*f0.vote_bitmap.last().unwrap() & !valid_mask) != 0 {
                return Err("BZV3 v6 Frame 0 vote_bitmap has nonzero trailing padding bits".into());
            }
        }
        for &sc in &f0.vote_sig_counts {
            if !(1..=2).contains(&sc) {
                return Err(format!("BZV3 v6 Frame 0 vote sig_count {sc} not in 1..=2"));
            }
        }
    }

    out.clear();
    out.extend_from_slice(&ARCHIVE_V3_FRAME0_MAGIC);
    out.push(ARCHIVE_V3_FRAME0_VERSION_V6);
    out.push(f0.f0_flags);
    write_u64(out, f0.slot);
    write_u32(out, f0.main_tx_count);
    if has_vote {
        write_u32(out, f0.vote_tx_count);
    }

    // Stage-1 filter prefix FIRST: max_main_id + 7a + main_program_lids + block_mints
    write_u32(out, f0.max_main_id);
    write_u32_gaps(out, &f0.main_pubkey_ids, "v6 main_pubkey_ids")?;
    let k_main = f0.main_pubkey_ids.len() as u32;
    write_u32_gaps(out, &f0.main_program_lids, "v6 main_program_lids")?;
    if let Some(&last_p) = f0.main_program_lids.last()
        && last_p > k_main
    {
        return Err(format!(
            "BZV3 v6 Frame 0 main_program_lid {last_p} > K_main {k_main}"
        ));
    }
    write_u32(out, f0.block_mints.len() as u32);
    for m in &f0.block_mints {
        let mint_lid = match m.mint {
            CompactPubkey::Id(lid) if lid >= 1 && lid <= k_main => lid,
            _ => return Err("BZV3 v6 block_mints mint must be local ID in 1..=K_main".into()),
        };
        let prog_lid = match m.program_id {
            None => 0u32,
            Some(CompactPubkey::Id(lid)) if lid >= 1 && lid <= k_main => lid,
            Some(_) => {
                return Err("BZV3 v6 block_mints program_id must be local ID in 1..=K_main".into());
            }
        };
        write_u32(out, mint_lid);
        write_u32(out, prog_lid);
        out.push(m.decimals);
    }

    // Optional 7b vote-only pubkeys
    if has_vote {
        write_u32(out, f0.max_vote_id);
        write_u32_gaps(out, &f0.vote_only_pubkey_ids, "v6 vote_only_pubkey_ids")?;
    }

    // Blockhashes
    write_u32(out, f0.block_blockhash_ids.len() as u32);
    let mut prev_bh = 0i64;
    for (idx, &id) in f0.block_blockhash_ids.iter().enumerate() {
        let v = i64::from(id);
        if idx > 0 && v <= prev_bh {
            return Err("BZV3 v6 block_blockhash_ids must be strictly ascending".into());
        }
        write_i64(out, if idx == 0 { v } else { v - prev_bh });
        prev_bh = v;
    }

    // Optional vote_refs (bit-packed (gap << 2) | presence_mask)
    if has_vote {
        write_u32(out, f0.block_vote_refs.len() as u32);
        let mut prev_vb = 0u32;
        for (idx, vr) in f0.block_vote_refs.iter().enumerate() {
            if vr.presence_mask == 0 || (vr.presence_mask & !0x03) != 0 {
                return Err("BZV3 v6 invalid vote_ref presence_mask".into());
            }
            if idx > 0 && vr.block_id <= prev_vb {
                return Err("BZV3 v6 block_vote_refs must be strictly ascending".into());
            }
            let gap = if idx == 0 {
                vr.block_id
            } else {
                vr.block_id - prev_vb
            };
            if gap > (u32::MAX >> 2) {
                return Err("BZV3 v6 block_vote_refs gap overflow".into());
            }
            write_u32(out, (gap << 2) | u32::from(vr.presence_mask));
            prev_vb = vr.block_id;
        }
    }

    // Signature counts + lane bitmap
    if f0.main_tx_count > 0 {
        write_rle_sig_counts(out, &f0.main_sig_counts);
    }
    if has_vote {
        write_rle_sig_counts(out, &f0.vote_sig_counts);
        out.extend_from_slice(&f0.vote_bitmap);
    }

    // 7c reward-only pubkeys LAST!
    write_u32_gaps(out, &f0.reward_only_pubkey_ids, "v6 reward_only_pubkey_ids")?;
    Ok(())
}

pub fn encode_v6_frame0(f0: &ArchiveV3Frame0V6) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(256);
    encode_v6_frame0_into(f0, &mut out)?;
    Ok(out)
}

/// Strictly decode uncompressed `BZV3 v6` Frame 0 bytes into `out` (fail-closed on any violation).
pub fn decode_v6_frame0_into(
    bytes: &[u8],
    expected_slot: Option<u64>,
    out: &mut ArchiveV3Frame0V6,
) -> Result<(), String> {
    if !is_v3_frame0_v6(bytes) {
        return Err("missing or unsupported BZV3 v6 Frame 0 magic/version".into());
    }
    out.clear();
    let mut r = &bytes[5..];
    let f0_flags = read_u8(&mut r)?;
    if (f0_flags & !F0_V6_KNOWN_FLAGS) != 0 {
        return Err(format!("BZV3 v6 Frame 0 unknown f0_flags {f0_flags:#x}"));
    }
    let has_vote = (f0_flags & F0_V6_FLAG_HAS_VOTE_LANE) != 0;
    let slot = read_u64(&mut r)?;
    if let Some(exp) = expected_slot
        && slot != exp
    {
        return Err(format!(
            "BZV3 v6 Frame 0 slot {slot} disagrees with index row slot {exp}"
        ));
    }
    let main_tx_count = read_u32(&mut r)?;
    let vote_tx_count = if has_vote {
        let vc = read_u32(&mut r)?;
        if vc == 0 {
            return Err("BZV3 v6 Frame 0 HAS_VOTE_LANE requires vote_tx_count >= 1".into());
        }
        vc
    } else {
        0
    };
    let total_tx = (main_tx_count as usize)
        .checked_add(vote_tx_count as usize)
        .filter(|&n| n <= MAX_FRAME0_TX_COUNT)
        .ok_or("BZV3 v6 Frame 0 total_tx_count exceeds MAX_FRAME0_TX_COUNT")?;

    // Stage-1 prefix: max_main_id + 7a + main_program_lids + block_mints
    let max_main_id = read_u32(&mut r)?;
    read_u32_gaps_into(&mut r, "v6 main_pubkey_ids", &mut out.main_pubkey_ids)?;
    if out.main_pubkey_ids.last().copied().unwrap_or(0) != max_main_id {
        return Err("BZV3 v6 Frame 0 max_main_id disagrees with main_pubkey_ids".into());
    }
    let k_main = out.main_pubkey_ids.len() as u32;

    read_u32_gaps_into(&mut r, "v6 main_program_lids", &mut out.main_program_lids)?;
    if let Some(&last_p) = out.main_program_lids.last()
        && last_p > k_main
    {
        return Err(format!(
            "BZV3 v6 Frame 0 main_program_lid {last_p} exceeds K_main {k_main}"
        ));
    }

    let mint_count = read_u32(&mut r)? as usize;
    if mint_count > r.len() {
        return Err("BZV3 v6 Frame 0 block_mints count exceeds remaining input".into());
    }
    out.block_mints.reserve(mint_count.min(4096));
    for _ in 0..mint_count {
        let mint_lid = read_u32(&mut r)?;
        if mint_lid == 0 || mint_lid > k_main {
            return Err(format!(
                "BZV3 v6 Frame 0 block_mints mint_lid {mint_lid} out of 1..={k_main}"
            ));
        }
        let prog_lid = read_u32(&mut r)?;
        if prog_lid > k_main {
            return Err(format!(
                "BZV3 v6 Frame 0 block_mints prog_lid {prog_lid} out of 0..={k_main}"
            ));
        }
        let decimals = read_u8(&mut r)?;
        out.block_mints.push(CompactBlockMint {
            mint: CompactPubkey::Id(mint_lid),
            program_id: (prog_lid != 0).then_some(CompactPubkey::Id(prog_lid)),
            decimals,
        });
    }

    // Optional 7b vote_only_pubkey_ids
    let max_vote_id = if has_vote {
        let mv = read_u32(&mut r)?;
        read_u32_gaps_into(
            &mut r,
            "v6 vote_only_pubkey_ids",
            &mut out.vote_only_pubkey_ids,
        )?;
        if out.vote_only_pubkey_ids.last().copied().unwrap_or(0) != mv {
            return Err("BZV3 v6 Frame 0 max_vote_id disagrees with vote_only_pubkey_ids".into());
        }
        mv
    } else {
        0
    };

    // Blockhashes
    let bh_count = read_u32(&mut r)? as usize;
    if bh_count > r.len() {
        return Err("BZV3 v6 Frame 0 block_blockhash_ids count exceeds remaining input".into());
    }
    out.block_blockhash_ids.reserve(bh_count.min(4096));
    let mut prev_bh = 0i64;
    for i in 0..bh_count {
        let d = read_i64(&mut r)?;
        let val = if i == 0 {
            d
        } else {
            if d <= 0 {
                return Err("BZV3 v6 Frame 0 non-ascending block_blockhash_ids".into());
            }
            prev_bh
                .checked_add(d)
                .ok_or("BZV3 v6 Frame 0 block_blockhash_id overflow")?
        };
        let id = i32::try_from(val).map_err(|_| "BZV3 v6 block_blockhash_id overflows i32")?;
        prev_bh = val;
        out.block_blockhash_ids.push(id);
    }

    // Optional vote_refs
    if has_vote {
        let vr_count = read_u32(&mut r)? as usize;
        if vr_count > r.len() {
            return Err("BZV3 v6 Frame 0 block_vote_refs count exceeds remaining input".into());
        }
        out.block_vote_refs.reserve(vr_count.min(4096));
        let mut prev_vb = 0u32;
        for i in 0..vr_count {
            let packed = read_u32(&mut r)?;
            let presence_mask = (packed & 0x03) as u8;
            if presence_mask == 0 {
                return Err("BZV3 v6 Frame 0 vote_ref has zero presence_mask".into());
            }
            let gap = packed >> 2;
            let block_id = if i == 0 {
                gap
            } else {
                if gap == 0 {
                    return Err("BZV3 v6 Frame 0 non-ascending block_vote_refs".into());
                }
                prev_vb
                    .checked_add(gap)
                    .ok_or("BZV3 v6 Frame 0 block_vote_ref overflow")?
            };
            prev_vb = block_id;
            out.block_vote_refs.push(CompactVoteRef {
                block_id,
                presence_mask,
            });
        }
    }

    // Signature counts & vote bitmap
    if main_tx_count > 0 {
        decode_frame0_rle_signature_counts_into(&mut r, main_tx_count, &mut out.main_sig_counts)?;
    }
    if has_vote {
        decode_frame0_rle_signature_counts_into(&mut r, vote_tx_count, &mut out.vote_sig_counts)?;
        for &sc in &out.vote_sig_counts {
            if !(1..=2).contains(&sc) {
                return Err(format!("BZV3 v6 Frame 0 invalid vote sig_count {sc}"));
            }
        }
        let bm_len = total_tx.div_ceil(8);
        let bm = read_slice(&mut r, bm_len)?;
        let ones: u32 = bm.iter().map(|b| b.count_ones()).sum();
        if ones != vote_tx_count {
            return Err(format!(
                "BZV3 v6 Frame 0 vote_bitmap popcount {ones} != vote_tx_count {vote_tx_count}"
            ));
        }
        if total_tx % 8 != 0 {
            let valid_mask = (1u8 << (total_tx % 8)) - 1;
            if (bm[bm_len - 1] & !valid_mask) != 0 {
                return Err("BZV3 v6 Frame 0 vote_bitmap has nonzero trailing padding bits".into());
            }
        }
        out.vote_bitmap.extend_from_slice(bm);
    }

    // 7c reward-only pubkeys LAST
    read_u32_gaps_into(
        &mut r,
        "v6 reward_only_pubkey_ids",
        &mut out.reward_only_pubkey_ids,
    )?;

    if !r.is_empty() {
        return Err(format!(
            "BZV3 v6 Frame 0 has {} unexpected trailing bytes",
            r.len()
        ));
    }

    out.slot = slot;
    out.f0_flags = f0_flags;
    out.main_tx_count = main_tx_count;
    out.vote_tx_count = vote_tx_count;
    out.max_main_id = max_main_id;
    out.max_vote_id = max_vote_id;

    // Enforce strict pairwise disjointness of 7a, 7b, 7c in O(K_total) linear merge.
    verify_sorted_disjoint(&out.main_pubkey_ids, &out.vote_only_pubkey_ids, "7a", "7b")?;
    if !out.reward_only_pubkey_ids.is_empty() {
        verify_sorted_disjoint(
            &out.main_pubkey_ids,
            &out.reward_only_pubkey_ids,
            "7a",
            "7c",
        )?;
        verify_sorted_disjoint(
            &out.vote_only_pubkey_ids,
            &out.reward_only_pubkey_ids,
            "7b",
            "7c",
        )?;
    }
    Ok(())
}

pub fn decode_v6_frame0(
    bytes: &[u8],
    expected_slot: Option<u64>,
) -> Result<ArchiveV3Frame0V6, String> {
    let mut out = ArchiveV3Frame0V6::default();
    decode_v6_frame0_into(bytes, expected_slot, &mut out)?;
    Ok(out)
}

#[cold]
#[inline(never)]
fn err_disjoint_dup(na: &str, nb: &str, id: u32) -> String {
    format!("BZV3 v6 Frame 0 pubkey sets {na} and {nb} share duplicate epoch ID {id}")
}

#[inline]
fn verify_sorted_disjoint(a: &[u32], b: &[u32], na: &str, nb: &str) -> Result<(), String> {
    let (alen, blen) = (a.len(), b.len());
    if alen == 0 || blen == 0 {
        return Ok(());
    }
    // O(1) range-disjointness shortcut when sets do not overlap in epoch-ID range.
    if a[alen - 1] < b[0] || b[blen - 1] < a[0] {
        return Ok(());
    }
    // When one set is much smaller than the other (e.g. `7c` reward-only = 1-5 keys vs
    // `7a` main = 4,000 keys), O(|small| log |large|) binary search beats O(|large|) scan!
    if alen <= 16 && blen > 64 {
        for &x in a {
            if b.binary_search(&x).is_ok() {
                return Err(err_disjoint_dup(na, nb, x));
            }
        }
        return Ok(());
    }
    if blen <= 16 && alen > 64 {
        for &x in b {
            if a.binary_search(&x).is_ok() {
                return Err(err_disjoint_dup(na, nb, x));
            }
        }
        return Ok(());
    }
    let (mut i, mut j) = (0usize, 0usize);
    while i < alen && j < blen {
        let av = a[i];
        let bv = b[j];
        if av < bv {
            i += 1;
        } else if av > bv {
            j += 1;
        } else {
            return Err(err_disjoint_dup(na, nb, av));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 2. Stage-1 Fast Frame 0 Account / Program / Mint Filtering (Zero-Alloc!)
// ---------------------------------------------------------------------------

/// 3-way routing verdict from Stage-1 Frame 0 `v6` account lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame0V6AccountHit {
    /// Guaranteed NOT present in any inspected key class.
    NotFound,
    /// Found in `7a` (`main_pubkey_ids`) with 1-based local ID `lid` (`1..=K_main`).
    /// Scan Stage-2 `F1a` (`accounts_arena` only)!
    Main(u32),
    /// Found in `7b` (`vote_only_pubkey_ids`) with 1-based local ID `lid` (`K_main+1..=K_main+K_vote`).
    /// Skip `F1a`/`F2`/`F1b`/`F3` completely — scan ONLY Frame `C` `vote_msgs_arena`!
    Vote(u32),
    /// Found in `7c` (`reward_only_pubkey_ids`) with 1-based local ID `lid` (`K_main+K_vote+1..=K_total`).
    /// Not referenced by ANY transaction — reward-only match!
    RewardOnly(u32),
}

/// Delta-scan a `u32_gaps` list for `target_id` with O(1) `max_id`/`first_id` rejection and early stop.
/// Returns `(Option<1-based position>, count)`. When `advance_past_end` is true, advances `*r` past
/// the full list; otherwise stops immediately upon match/exceed!
#[inline]
fn scan_u32_gaps_for_target(
    r: &mut &[u8],
    max_id: Option<u32>,
    target_id: u32,
    advance_past_end: bool,
) -> Result<(Option<u32>, u32), String> {
    let count = read_u32_fast(r)?;
    if count == 0 {
        return Ok((None, 0));
    }
    if let Some(mx) = max_id
        && target_id > mx
    {
        if advance_past_end {
            skip_n_varints(r, count as usize)?;
        }
        return Ok((None, count));
    }
    let first = read_u32_fast(r)?;
    if first == 0 {
        return Err("v6 u32_gaps contains zero id".into());
    }
    if target_id <= first {
        let hit = (target_id == first).then_some(1);
        if advance_past_end {
            skip_n_varints(r, (count - 1) as usize)?;
        }
        return Ok((hit, count));
    }
    let mut prev = first;
    for idx in 1..count {
        let gap = read_u32_fast(r)?;
        if gap == 0 {
            return Err("v6 u32_gaps contains zero gap".into());
        }
        prev = prev.checked_add(gap).ok_or("v6 u32_gaps overflow")?;
        if prev >= target_id {
            let hit = (prev == target_id).then_some(idx + 1);
            if advance_past_end {
                skip_n_varints(r, (count - 1 - idx) as usize)?;
            }
            return Ok((hit, count));
        }
    }
    Ok((None, count))
}

/// Ultra-fast zero-allocation Stage-1 single-account lookup on raw uncompressed Frame 0 `v6` bytes.
///
/// Rejects `target > max_main_id` in ~2 ns without walking `7a`, skips `7b`/`7c` unless needed,
/// and never touches `block_rewards`, `sig_counts`, or `vote_bitmap` when `include_rewards == false`.
pub fn v6_frame0_lookup_account(
    f0_bytes: &[u8],
    expected_slot: Option<u64>,
    target_epoch_id: u32,
    include_votes: bool,
    include_rewards: bool,
) -> Result<Frame0V6AccountHit, String> {
    if !is_v3_frame0_v6(f0_bytes) {
        return Err("expected BZV3 v6 Frame 0".into());
    }
    if target_epoch_id == 0 {
        return Ok(Frame0V6AccountHit::NotFound);
    }
    let mut r = &f0_bytes[5..];
    let f0_flags = read_u8(&mut r)?;
    if (f0_flags & !F0_V6_KNOWN_FLAGS) != 0 {
        return Err(format!("BZV3 v6 Frame 0 unknown f0_flags {f0_flags:#x}"));
    }
    let has_vote = (f0_flags & F0_V6_FLAG_HAS_VOTE_LANE) != 0;
    let slot = read_u64(&mut r)?;
    if let Some(exp) = expected_slot
        && slot != exp
    {
        return Err(format!("BZV3 v6 Frame 0 slot {slot} != expected {exp}"));
    }
    let main_tx_count = read_u32_fast(&mut r)?;
    let vote_tx_count = if has_vote { read_u32_fast(&mut r)? } else { 0 };

    let need_after_7a = (include_votes && has_vote) || include_rewards;
    let max_main_id = read_u32_fast(&mut r)?;
    let (main_hit, k_main) =
        scan_u32_gaps_for_target(&mut r, Some(max_main_id), target_epoch_id, need_after_7a)?;
    if let Some(lid) = main_hit {
        return Ok(Frame0V6AccountHit::Main(lid));
    }
    if !need_after_7a {
        return Ok(Frame0V6AccountHit::NotFound);
    }

    // Skip 8 (main_program_lids) and 9 (block_mints)
    let prog_count = read_u32_fast(&mut r)?;
    skip_n_varints(&mut r, prog_count as usize)?;
    let mint_count = read_u32_fast(&mut r)?;
    for _ in 0..mint_count {
        let _ = read_u32_fast(&mut r)?;
        let _ = read_u32_fast(&mut r)?;
        let _ = read_u8(&mut r)?;
    }

    // Optional 7b (vote_only_pubkey_ids)
    let mut k_vote = 0u32;
    if has_vote {
        let max_vote_id = read_u32_fast(&mut r)?;
        if include_votes {
            let (vote_hit, kv) = scan_u32_gaps_for_target(
                &mut r,
                Some(max_vote_id),
                target_epoch_id,
                include_rewards,
            )?;
            k_vote = kv;
            if let Some(vpos) = vote_hit {
                return Ok(Frame0V6AccountHit::Vote(k_main + vpos));
            }
        } else {
            k_vote = read_u32_fast(&mut r)?;
            skip_n_varints(&mut r, k_vote as usize)?;
        }
    }
    if !include_rewards {
        return Ok(Frame0V6AccountHit::NotFound);
    }

    // Skip 11 (block_blockhash_ids), optional 12 (vote_refs), 13 (main_sig_counts), optional 14+15
    let bh_count = read_u32_fast(&mut r)?;
    skip_n_varints(&mut r, bh_count as usize)?;
    if has_vote {
        let vr_count = read_u32_fast(&mut r)?;
        skip_n_varints(&mut r, vr_count as usize)?;
    }
    if main_tx_count > 0 {
        skip_frame0_rle_signature_counts(&mut r, main_tx_count)?;
    }
    if has_vote {
        skip_frame0_rle_signature_counts(&mut r, vote_tx_count)?;
        let total_tx = (main_tx_count as usize) + (vote_tx_count as usize);
        let _ = read_slice(&mut r, total_tx.div_ceil(8))?;
    }

    // 16: 7c reward_only_pubkey_ids
    let (rew_hit, _k_rew) = scan_u32_gaps_for_target(&mut r, None, target_epoch_id, false)?;
    if let Some(rpos) = rew_hit {
        return Ok(Frame0V6AccountHit::RewardOnly(k_main + k_vote + rpos));
    }
    Ok(Frame0V6AccountHit::NotFound)
}

/// Multi-axis Stage-1 filter match verdict returned by [`v6_frame0_matches_filter_raw`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct V6Frame0FilterMatch {
    pub matched: bool,
    pub has_vote_lane: bool,
    pub main_account_hit: bool,
    pub vote_account_hit: bool,
    pub reward_account_hit: bool,
    pub program_hit: bool,
    pub mint_hit: bool,
}

/// Zero-alloc Stage-1 multi-axis filter on raw uncompressed `BZV3 v6` Frame 0 bytes.
/// `account_ids`, `program_ids`, and `mint_ids` MUST be sorted ascending (empty = unconstrained).
/// When multiple axes are non-empty, all specified axes must match (logical AND, matching V5).
#[allow(clippy::too_many_arguments)]
pub fn v6_frame0_matches_filter_raw(
    f0_bytes: &[u8],
    expected_slot: Option<u64>,
    account_ids: &[u32],
    program_ids: &[u32],
    mint_ids: &[u32],
    vote_program_epoch_id: Option<u32>,
    include_votes: bool,
    include_rewards: bool,
    out_main_target_lids: Option<&mut Vec<u32>>,
    out_vote_target_lids: Option<&mut Vec<u32>>,
) -> Result<V6Frame0FilterMatch, String> {
    if !is_v3_frame0_v6(f0_bytes) {
        return Err("expected BZV3 v6 Frame 0".into());
    }
    let mut main_lids_out = out_main_target_lids;
    if let Some(v) = main_lids_out.as_deref_mut() {
        v.clear();
    }
    let mut vote_lids_out = out_vote_target_lids;
    if let Some(v) = vote_lids_out.as_deref_mut() {
        v.clear();
    }
    let mut r = &f0_bytes[5..];
    let f0_flags = read_u8(&mut r)?;
    if (f0_flags & !F0_V6_KNOWN_FLAGS) != 0 {
        return Err(format!("BZV3 v6 Frame 0 unknown f0_flags {f0_flags:#x}"));
    }
    let has_vote = (f0_flags & F0_V6_FLAG_HAS_VOTE_LANE) != 0;
    let slot = read_u64(&mut r)?;
    if let Some(exp) = expected_slot
        && slot != exp
    {
        return Err(format!("BZV3 v6 Frame 0 slot {slot} != expected {exp}"));
    }
    let main_tx_count = read_u32_fast(&mut r)?;
    let vote_tx_count = if has_vote { read_u32_fast(&mut r)? } else { 0 };

    let mut res = V6Frame0FilterMatch {
        has_vote_lane: has_vote,
        ..Default::default()
    };
    if account_ids.is_empty() && program_ids.is_empty() && mint_ids.is_empty() {
        res.matched = true;
        return Ok(res);
    }

    // Scan 7a once simultaneously against account_ids, program_ids, and mint_ids!
    let max_main_id = read_u32_fast(&mut r)?;
    let k_main = read_u32_fast(&mut r)?;
    let need_prog = !program_ids.is_empty();
    let need_mint = !mint_ids.is_empty();
    let need_acct = !account_ids.is_empty();

    let mut prog_target_lids: Vec<u32> = Vec::new();
    let mut mint_target_lids: Vec<u32> = Vec::new();

    let can_skip_7a = (!need_acct || account_ids[0] > max_main_id)
        && (!need_prog || program_ids[0] > max_main_id)
        && (!need_mint || mint_ids[0] > max_main_id);

    if can_skip_7a {
        skip_n_varints(&mut r, k_main as usize)?;
    } else {
        let (mut ai, mut pi, mut mi) = (0usize, 0usize, 0usize);
        let mut prev = 0u32;
        for lid_idx in 0..k_main {
            let gap = read_u32_fast(&mut r)?;
            if gap == 0 {
                return Err("v6 main_pubkey_ids contains zero gap".into());
            }
            prev = prev.checked_add(gap).ok_or("v6 main_pubkey_ids overflow")?;
            let lid = lid_idx + 1;
            while ai < account_ids.len() && account_ids[ai] < prev {
                ai += 1;
            }
            if ai < account_ids.len() && account_ids[ai] == prev {
                res.main_account_hit = true;
                if let Some(v) = main_lids_out.as_deref_mut() {
                    v.push(lid);
                }
                ai += 1;
            }
            while pi < program_ids.len() && program_ids[pi] < prev {
                pi += 1;
            }
            if pi < program_ids.len() && program_ids[pi] == prev {
                prog_target_lids.push(lid);
                pi += 1;
            }
            while mi < mint_ids.len() && mint_ids[mi] < prev {
                mi += 1;
            }
            if mi < mint_ids.len() && mint_ids[mi] == prev {
                mint_target_lids.push(lid);
                mi += 1;
            }
        }
    }

    // 8. main_program_lids
    let prog_count = read_u32_fast(&mut r)?;
    if need_prog {
        // Vote lane always invokes VOTE_PROGRAM_ID!
        if include_votes
            && has_vote
            && let Some(vpid) = vote_program_epoch_id
            && program_ids.binary_search(&vpid).is_ok()
        {
            res.program_hit = true;
        }
        if !res.program_hit && !prog_target_lids.is_empty() {
            let mut prev = 0u32;
            let mut pi = 0usize;
            for _ in 0..prog_count {
                let gap = read_u32_fast(&mut r)?;
                prev = prev
                    .checked_add(gap)
                    .ok_or("v6 main_program_lids overflow")?;
                while pi < prog_target_lids.len() && prog_target_lids[pi] < prev {
                    pi += 1;
                }
                if pi < prog_target_lids.len() && prog_target_lids[pi] == prev {
                    res.program_hit = true;
                    pi += 1;
                }
            }
        } else {
            skip_n_varints(&mut r, prog_count as usize)?;
        }
        if !res.program_hit {
            return Ok(res);
        }
    } else {
        skip_n_varints(&mut r, prog_count as usize)?;
    }

    // 9. block_mints
    let mint_count = read_u32_fast(&mut r)?;
    if need_mint {
        if !mint_target_lids.is_empty() {
            for _ in 0..mint_count {
                let mlid = read_u32_fast(&mut r)?;
                let _plid = read_u32_fast(&mut r)?;
                let _dec = read_u8(&mut r)?;
                if mint_target_lids.binary_search(&mlid).is_ok() {
                    res.mint_hit = true;
                }
            }
        } else {
            for _ in 0..mint_count {
                let _ = read_u32_fast(&mut r)?;
                let _ = read_u32_fast(&mut r)?;
                let _ = read_u8(&mut r)?;
            }
        }
        if !res.mint_hit {
            return Ok(res);
        }
    } else if need_acct && ((include_votes && has_vote) || include_rewards) {
        for _ in 0..mint_count {
            let _ = read_u32_fast(&mut r)?;
            let _ = read_u32_fast(&mut r)?;
            let _ = read_u8(&mut r)?;
        }
    }

    // Check 7b (vote_only_pubkey_ids) and 7c (reward_only_pubkey_ids) if account filter needs them
    if need_acct {
        let mut k_vote = 0u32;
        if has_vote && (include_votes || include_rewards) {
            let max_vote_id = read_u32_fast(&mut r)?;
            k_vote = read_u32_fast(&mut r)?;
            if include_votes && account_ids[0] <= max_vote_id {
                let mut ai = 0usize;
                let mut prev = 0u32;
                for vidx in 0..k_vote {
                    let gap = read_u32_fast(&mut r)?;
                    prev = prev
                        .checked_add(gap)
                        .ok_or("v6 vote_only_pubkey_ids overflow")?;
                    while ai < account_ids.len() && account_ids[ai] < prev {
                        ai += 1;
                    }
                    if ai < account_ids.len() && account_ids[ai] == prev {
                        res.vote_account_hit = true;
                        if let Some(v) = vote_lids_out.as_deref_mut() {
                            v.push(k_main + vidx + 1);
                        }
                        ai += 1;
                    }
                }
            } else {
                skip_n_varints(&mut r, k_vote as usize)?;
            }
        }
        if include_rewards && !res.main_account_hit && !res.vote_account_hit {
            let bh_count = read_u32_fast(&mut r)?;
            skip_n_varints(&mut r, bh_count as usize)?;
            if has_vote {
                let vr_count = read_u32_fast(&mut r)?;
                skip_n_varints(&mut r, vr_count as usize)?;
            }
            if main_tx_count > 0 {
                skip_frame0_rle_signature_counts(&mut r, main_tx_count)?;
            }
            if has_vote {
                skip_frame0_rle_signature_counts(&mut r, vote_tx_count)?;
                let total_tx = (main_tx_count as usize) + (vote_tx_count as usize);
                let _ = read_slice(&mut r, total_tx.div_ceil(8))?;
            }
            let k_rew = read_u32_fast(&mut r)?;
            let mut ai = 0usize;
            let mut prev = 0u32;
            for _ in 0..k_rew {
                let gap = read_u32_fast(&mut r)?;
                prev = prev
                    .checked_add(gap)
                    .ok_or("v6 reward_only_pubkey_ids overflow")?;
                while ai < account_ids.len() && account_ids[ai] < prev {
                    ai += 1;
                }
                if ai < account_ids.len() && account_ids[ai] == prev {
                    res.reward_account_hit = true;
                    break;
                }
            }
        }
        let _ = k_vote;
        let acct_ok = res.main_account_hit || res.vote_account_hit || res.reward_account_hit;
        if !acct_ok {
            return Ok(res);
        }
    }

    res.matched = true;
    Ok(res)
}

// ---------------------------------------------------------------------------
// 3. Stage-2 Fast Frame 1a SoA & Frame C Account Filters
// ---------------------------------------------------------------------------

/// Reusable zero-alloc scratch for Stage-2 `BZV3 v6` `F1a` account scanning.
pub struct V6F1aScanScratch {
    alt_cache: AltCache,
    static_lids: Vec<u32>,
    lut_tables: Vec<u32>,
    loaded_w_lids: Vec<u32>,
    loaded_r_lids: Vec<u32>,
}

impl Default for V6F1aScanScratch {
    fn default() -> Self {
        Self {
            alt_cache: AltCache::with_capacity(256),
            static_lids: Vec::with_capacity(64),
            lut_tables: Vec::with_capacity(8),
            loaded_w_lids: Vec::with_capacity(64),
            loaded_r_lids: Vec::with_capacity(64),
        }
    }
}

/// Borrowed per-transaction account keys yielded by [`visit_v6_f1a_accounts`].
#[derive(Debug, Clone, Copy)]
pub struct V6TxAccountLidsRef<'a> {
    pub main_tx_index: u32,
    pub block_tx_index: u32,
    pub tx_flags: u32,
    pub static_lids: &'a [u32],
    pub lut_table_lids: &'a [u32],
    pub loaded_writable_lids: &'a [u32],
    pub loaded_readonly_lids: &'a [u32],
}

/// Split uncompressed `BZV3 v6` Frame 1a into `(tx_flags_bytes, accounts_arena, exec_meta_arena)`.
#[inline]
pub fn split_v6_frame1a_sections<'a>(
    f1a_bytes: &'a [u8],
    main_tx_count: u32,
) -> Result<(&'a [u8], &'a [u8], &'a [u8]), String> {
    if main_tx_count == 0 {
        if !f1a_bytes.is_empty() {
            return Err("BZV3 v6 Frame 1a must be empty when main_tx_count == 0".into());
        }
        return Ok((&[], &[], &[]));
    }
    let flags_len = (main_tx_count as usize)
        .checked_mul(2)
        .ok_or("BZV3 v6 F1a tx_flags len overflow")?;
    let mut r = f1a_bytes;
    let flags_bytes = read_slice(&mut r, flags_len)?;
    let accounts_len = read_u32_fast(&mut r)? as usize;
    let accounts_arena = read_slice(&mut r, accounts_len)?;
    Ok((flags_bytes, accounts_arena, r))
}

#[inline(always)]
fn read_v6_local_id(r: &mut &[u8], max_local_id: u32) -> Result<u32, String> {
    let lid = read_u32_fast(r)?;
    if lid == 0 || lid > max_local_id {
        return Err(format!(
            "BZV3 v6 local pubkey id {lid} out of bounds 1..={max_local_id}"
        ));
    }
    Ok(lid)
}

#[inline(always)]
fn read_v6_tx_flags_at(flags_bytes: &[u8], idx: usize) -> Result<u32, String> {
    let off = idx * 2;
    let raw = u16::from_le_bytes([flags_bytes[off], flags_bytes[off + 1]]);
    let fl = u32::from(raw);
    if (fl & !ARCHIVE_V3_KNOWN_TX_FLAGS) != 0 {
        return Err(format!("BZV3 v6 tx {idx} has unknown tx_flags {fl:#x}"));
    }
    if (fl & ARCHIVE_V2_TX_FLAG_HAS_METADATA) == 0
        && (fl & ARCHIVE_V3_REPLAY_PROVENANCE_TX_FLAGS) != 0
    {
        return Err(format!(
            "BZV3 v6 tx {idx} has replay provenance flags without HAS_METADATA"
        ));
    }
    Ok(fl)
}

/// Ultra-fast Stage-2 Main-Lane account filter over `F1a` SoA:
/// - **NEVER reads or parses `exec_meta_arena`!** (`0 ns` spent on headers/fees/outer_progs!)
/// - Single-pass per-LUT `AltCache` resolution (ZERO rewind, ZERO `alt_slots` allocation!)
/// - Optional `exclude_failed` O(1) check against `tx_flags[i] & HAS_ERROR`!
/// - Appends exact block `tx_index` values (mapped via `f0.vote_bitmap`) into `out_block_tx_idxs`.
pub fn find_v6_f1a_matching_txs(
    f0: &ArchiveV3Frame0V6,
    f1a_bytes: &[u8],
    target_main_lids: &[u32],
    exclude_failed: bool,
    scratch: &mut V6F1aScanScratch,
    out_block_tx_idxs: &mut Vec<u32>,
) -> Result<(), String> {
    out_block_tx_idxs.clear();
    if f0.main_tx_count == 0 || target_main_lids.is_empty() {
        return Ok(());
    }
    let (flags_bytes, mut ar, _exec_meta_skipped) =
        split_v6_frame1a_sections(f1a_bytes, f0.main_tx_count)?;
    scratch.alt_cache.clear();
    let k_main = f0.main_pubkey_ids.len() as u32;
    let single_target = (target_main_lids.len() == 1).then_some(target_main_lids[0]);
    let has_vote = f0.has_vote_lane();
    let total_tx = f0.total_tx_count() as usize;
    let mut block_ti = 0usize;

    for mi in 0..f0.main_tx_count as usize {
        if has_vote {
            while block_ti < total_tx && f0.is_vote_tx(block_ti) {
                block_ti += 1;
            }
        }
        let tx_flags = read_v6_tx_flags_at(flags_bytes, mi)?;
        let skip_match = exclude_failed && (tx_flags & ARCHIVE_V2_TX_FLAG_HAS_ERROR) != 0;
        let tag = read_u8(&mut ar)?;
        let kind = tag & 0x03;
        let loaded_mode = (tag >> 2) & 0x03;
        let inline_static = (tag >> 4) as usize;
        if kind == 3 {
            return Err("BZV3 v6 F1a msg_kind=3 is reserved for future Transaction V2".into());
        }
        let is_raw = (tx_flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0;
        if (loaded_mode == 3) != is_raw {
            return Err("BZV3 v6 F1a loaded_mode=3 disagrees with TX_RAW_FALLBACK".into());
        }

        let mut hit = false;
        let check_lid = |lid: u32, hit: &mut bool| {
            if !skip_match && !*hit {
                if let Some(t) = single_target {
                    if lid == t {
                        *hit = true;
                    }
                } else if target_main_lids.binary_search(&lid).is_ok() {
                    *hit = true;
                }
            }
        };

        if loaded_mode != 3 {
            let static_len = if inline_static == 15 {
                read_u32_fast(&mut ar)? as usize
            } else {
                inline_static
            };
            if static_len > MAX_SOLANA_TX_KEYS {
                return Err(format!(
                    "BZV3 v6 F1a static_len {static_len} exceeds {MAX_SOLANA_TX_KEYS}"
                ));
            }
            for _ in 0..static_len {
                let lid = read_v6_local_id(&mut ar, k_main)?;
                check_lid(lid, &mut hit);
            }
            if kind == 1 {
                let lut_count = read_u32_fast(&mut ar)? as usize;
                if lut_count > MAX_SOLANA_TX_KEYS {
                    return Err("BZV3 v6 F1a lut_count exceeds 256".into());
                }
                let mut total_loaded = 0usize;
                for _ in 0..lut_count {
                    let table_lid = read_v6_local_id(&mut ar, k_main)?;
                    check_lid(table_lid, &mut hit);
                    let wn = read_u32_fast(&mut ar)? as usize;
                    let w_idxs = read_slice(&mut ar, wn)?;
                    total_loaded += wn;
                    if static_len + total_loaded > MAX_SOLANA_TX_KEYS {
                        return Err("BZV3 v6 F1a total keys exceeds 256".into());
                    }
                    if loaded_mode == 1 {
                        let table_pk = CompactPubkey::Id(table_lid);
                        for &idx in w_idxs {
                            let resolved =
                                scratch
                                    .alt_cache
                                    .get_or_try_insert_with(table_pk, idx, || {
                                        read_v6_local_id(&mut ar, k_main).map(CompactPubkey::Id)
                                    })?;
                            if let CompactPubkey::Id(rlid) = resolved {
                                check_lid(rlid, &mut hit);
                            }
                        }
                    }
                    let rn = read_u32_fast(&mut ar)? as usize;
                    let r_idxs = read_slice(&mut ar, rn)?;
                    total_loaded += rn;
                    if static_len + total_loaded > MAX_SOLANA_TX_KEYS {
                        return Err("BZV3 v6 F1a total keys exceeds 256".into());
                    }
                    if loaded_mode == 1 {
                        let table_pk = CompactPubkey::Id(table_lid);
                        for &idx in r_idxs {
                            let resolved =
                                scratch
                                    .alt_cache
                                    .get_or_try_insert_with(table_pk, idx, || {
                                        read_v6_local_id(&mut ar, k_main).map(CompactPubkey::Id)
                                    })?;
                            if let CompactPubkey::Id(rlid) = resolved {
                                check_lid(rlid, &mut hit);
                            }
                        }
                    }
                }
            } else if loaded_mode == 1 {
                return Err("BZV3 v6 F1a AltCachePredicted mode only valid for V0".into());
            }
            if loaded_mode == 2 {
                let lw = read_u32_fast(&mut ar)? as usize;
                let mut total_k = static_len + lw;
                if total_k > MAX_SOLANA_TX_KEYS {
                    return Err("BZV3 v6 F1a total keys exceeds 256".into());
                }
                for _ in 0..lw {
                    let lid = read_v6_local_id(&mut ar, k_main)?;
                    check_lid(lid, &mut hit);
                }
                let lr = read_u32_fast(&mut ar)? as usize;
                total_k += lr;
                if total_k > MAX_SOLANA_TX_KEYS {
                    return Err("BZV3 v6 F1a total keys exceeds 256".into());
                }
                for _ in 0..lr {
                    let lid = read_v6_local_id(&mut ar, k_main)?;
                    check_lid(lid, &mut hit);
                }
            }
        }
        if hit {
            out_block_tx_idxs.push(block_ti as u32);
        }
        block_ti += 1;
    }
    if !ar.is_empty() {
        return Err(format!(
            "BZV3 v6 F1a accounts_arena has {} trailing bytes",
            ar.len()
        ));
    }
    Ok(())
}

/// Zero-alloc visitor yielding every Main-Lane transaction's static, LUT-table, and loaded local IDs
/// directly from `F1a` SoA (`accounts_arena` only; skips `exec_meta_arena` in `0 ns`!).
pub fn visit_v6_f1a_accounts<E, F>(
    f0: &ArchiveV3Frame0V6,
    f1a_bytes: &[u8],
    scratch: &mut V6F1aScanScratch,
    mut on_tx: F,
) -> Result<(), E>
where
    E: From<String>,
    F: FnMut(V6TxAccountLidsRef<'_>) -> Result<(), E>,
{
    if f0.main_tx_count == 0 {
        if !f1a_bytes.is_empty() {
            return Err(E::from(
                "BZV3 v6 F1a must be empty when main_tx_count == 0".into(),
            ));
        }
        return Ok(());
    }
    let (flags_bytes, mut ar, _exec_meta) =
        split_v6_frame1a_sections(f1a_bytes, f0.main_tx_count).map_err(E::from)?;
    scratch.alt_cache.clear();
    let k_main = f0.main_pubkey_ids.len() as u32;
    let has_vote = f0.has_vote_lane();
    let total_tx = f0.total_tx_count() as usize;
    let mut block_ti = 0usize;

    for mi in 0..f0.main_tx_count as usize {
        if has_vote {
            while block_ti < total_tx && f0.is_vote_tx(block_ti) {
                block_ti += 1;
            }
        }
        let tx_flags = read_v6_tx_flags_at(flags_bytes, mi).map_err(E::from)?;
        let tag = read_u8(&mut ar).map_err(E::from)?;
        let kind = tag & 0x03;
        let loaded_mode = (tag >> 2) & 0x03;
        let inline_static = (tag >> 4) as usize;
        if kind == 3 {
            return Err(E::from(
                "BZV3 v6 F1a msg_kind=3 is reserved for future Transaction V2".into(),
            ));
        }
        scratch.static_lids.clear();
        scratch.lut_tables.clear();
        scratch.loaded_w_lids.clear();
        scratch.loaded_r_lids.clear();

        if loaded_mode != 3 {
            let static_len = if inline_static == 15 {
                read_u32_fast(&mut ar).map_err(E::from)? as usize
            } else {
                inline_static
            };
            if static_len > MAX_SOLANA_TX_KEYS {
                return Err(E::from("BZV3 v6 F1a static_len exceeds 256".into()));
            }
            for _ in 0..static_len {
                scratch
                    .static_lids
                    .push(read_v6_local_id(&mut ar, k_main).map_err(E::from)?);
            }
            if kind == 1 {
                let lut_count = read_u32_fast(&mut ar).map_err(E::from)? as usize;
                if lut_count > MAX_SOLANA_TX_KEYS {
                    return Err(E::from("BZV3 v6 F1a lut_count exceeds 256".into()));
                }
                for _ in 0..lut_count {
                    let table_lid = read_v6_local_id(&mut ar, k_main).map_err(E::from)?;
                    scratch.lut_tables.push(table_lid);
                    let wn = read_u32_fast(&mut ar).map_err(E::from)? as usize;
                    let w_idxs = read_slice(&mut ar, wn).map_err(E::from)?;
                    if loaded_mode == 1 {
                        let table_pk = CompactPubkey::Id(table_lid);
                        for &idx in w_idxs {
                            let resolved = scratch
                                .alt_cache
                                .get_or_try_insert_with(table_pk, idx, || {
                                    read_v6_local_id(&mut ar, k_main).map(CompactPubkey::Id)
                                })
                                .map_err(E::from)?;
                            if let CompactPubkey::Id(rlid) = resolved {
                                scratch.loaded_w_lids.push(rlid);
                            }
                        }
                    }
                    let rn = read_u32_fast(&mut ar).map_err(E::from)? as usize;
                    let r_idxs = read_slice(&mut ar, rn).map_err(E::from)?;
                    if loaded_mode == 1 {
                        let table_pk = CompactPubkey::Id(table_lid);
                        for &idx in r_idxs {
                            let resolved = scratch
                                .alt_cache
                                .get_or_try_insert_with(table_pk, idx, || {
                                    read_v6_local_id(&mut ar, k_main).map(CompactPubkey::Id)
                                })
                                .map_err(E::from)?;
                            if let CompactPubkey::Id(rlid) = resolved {
                                scratch.loaded_r_lids.push(rlid);
                            }
                        }
                    }
                }
            }
            if loaded_mode == 2 {
                let lw = read_u32_fast(&mut ar).map_err(E::from)? as usize;
                for _ in 0..lw {
                    scratch
                        .loaded_w_lids
                        .push(read_v6_local_id(&mut ar, k_main).map_err(E::from)?);
                }
                let lr = read_u32_fast(&mut ar).map_err(E::from)? as usize;
                for _ in 0..lr {
                    scratch
                        .loaded_r_lids
                        .push(read_v6_local_id(&mut ar, k_main).map_err(E::from)?);
                }
            }
            if scratch.static_lids.len() + scratch.loaded_w_lids.len() + scratch.loaded_r_lids.len()
                > MAX_SOLANA_TX_KEYS
            {
                return Err(E::from("BZV3 v6 F1a total keys exceeds 256".into()));
            }
        }
        on_tx(V6TxAccountLidsRef {
            main_tx_index: mi as u32,
            block_tx_index: block_ti as u32,
            tx_flags,
            static_lids: &scratch.static_lids,
            lut_table_lids: &scratch.lut_tables,
            loaded_writable_lids: &scratch.loaded_w_lids,
            loaded_readonly_lids: &scratch.loaded_r_lids,
        })?;
        block_ti += 1;
    }
    if !ar.is_empty() {
        return Err(E::from(format!(
            "BZV3 v6 F1a accounts_arena has {} trailing bytes",
            ar.len()
        )));
    }
    Ok(())
}

/// Fast Stage-2 Vote-Lane account filter over uncompressed `C_zstd`:
/// skips consensus metadata and stops after `vote_msgs_arena` (skipping `vote_state` & `vote_trace`!).
pub fn find_v6_frame_c_matching_vote_txs(
    f0: &ArchiveV3Frame0V6,
    frame_c_uncompressed: &[u8],
    target_tx_lids: &[u32],
    exclude_failed: bool,
    out_block_tx_idxs: &mut Vec<u32>,
) -> Result<(), String> {
    out_block_tx_idxs.clear();
    if !f0.has_vote_lane() || target_tx_lids.is_empty() {
        return Ok(());
    }
    let parsed_c = parse_v6_frame_c_sections(frame_c_uncompressed, f0.vote_tx_count)?;
    let Some(vl) = parsed_c.vote_lane else {
        return Err("BZV3 v6 Frame C missing vote lane despite Frame 0 HAS_VOTE_LANE".into());
    };
    let k_tx = f0.tx_pubkey_count() as u32;
    let total_tx = f0.total_tx_count() as usize;
    let mut r = vl.msgs_arena;
    let mut block_ti = 0usize;
    let single_target = (target_tx_lids.len() == 1).then_some(target_tx_lids[0]);

    for vi in 0..f0.vote_tx_count as usize {
        while block_ti < total_tx && !f0.is_vote_tx(block_ti) {
            block_ti += 1;
        }
        let tx_flags = read_v6_tx_flags_at(vl.tx_flags_bytes, vi)?;
        let skip_match = exclude_failed && (tx_flags & ARCHIVE_V2_TX_FLAG_HAS_ERROR) != 0;
        let _hdr = read_slice(&mut r, 2)?;
        let static_len = read_u32_fast(&mut r)? as usize;
        let mut hit = false;
        for _ in 0..static_len {
            let lid = read_v6_local_id(&mut r, k_tx)?;
            if !skip_match && !hit {
                if let Some(t) = single_target {
                    if lid == t {
                        hit = true;
                    }
                } else if target_tx_lids.binary_search(&lid).is_ok() {
                    hit = true;
                }
            }
        }
        // Skip recent_blockhash + single vote instruction
        match read_u32_fast(&mut r)? {
            0 => {
                let _ = read_u32_fast(&mut r)?;
            }
            1 => {
                let _ = read_slice(&mut r, 32)?;
            }
            other => return Err(format!("BZV3 v6 Frame C invalid rbh tag {other}")),
        }
        let _prog_idx = read_u8(&mut r)?;
        let accts_len = read_u32_fast(&mut r)? as usize;
        let _ = read_slice(&mut r, accts_len)?;
        let mut _nm = false;
        match read_u32_fast(&mut r)? {
            0 | 2 => {
                let _ = read_byte_slice_track(&mut r, &mut _nm)?;
            }
            5 => {
                let _ = skip_vote_state_update(&mut r, &mut _nm)?;
            }
            6 => {
                let _ = skip_vote_state_update(&mut r, &mut _nm)?;
                let _ = read_vote_hash_ref(&mut r, &mut _nm)?;
            }
            7 => {
                let _ = skip_vote_state_update(&mut r, &mut _nm)?;
                let _ = read_vote_hash_ref(&mut r, &mut _nm)?;
            }
            8 => {
                let _ = skip_vote_state_update(&mut r, &mut _nm)?;
                let _ = read_vote_hash_ref(&mut r, &mut _nm)?;
                let _ = read_vote_hash_ref(&mut r, &mut _nm)?;
            }
            other => return Err(format!("BZV3 v6 Frame C invalid vote ix tag {other}")),
        }
        if hit {
            out_block_tx_idxs.push(block_ti as u32);
        }
        block_ti += 1;
    }
    if !r.is_empty() {
        return Err(format!(
            "BZV3 v6 Frame C vote_msgs_arena has {} trailing bytes",
            r.len()
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 4. Dedicated Consensus Frame `C` Standalone Decoder & Section Parser
// ---------------------------------------------------------------------------

/// Alpenglow / consensus metadata decoded directly from Frame `C` with ZERO Frame-0/registry dependency.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct V6ConsensusMeta {
    pub c_flags: u8,
    pub consensus_block_id: Option<[u8; 32]>,
    pub block_markers: Vec<Vec<u8>>,
    pub has_vote_lane: bool,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct BorrowedV6VoteLane<'a> {
    pub tx_flags_bytes: &'a [u8],
    pub msgs_arena: &'a [u8],
    pub state_arena: &'a [u8],
    pub trace_arena: &'a [u8],
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedV6FrameC<'a> {
    pub consensus_block_id: Option<[u8; 32]>,
    pub block_markers: Vec<Vec<u8>>,
    pub vote_lane: Option<BorrowedV6VoteLane<'a>>,
}

/// Split raw on-disk Frame `C` bytes (`row.c_len`) into `(c_zstd_bytes, raw_vote_sigs)` using
/// `vote_sig_count` (from Frame 0 `vote_sig_total()` or `BZV3RES2`).
#[inline]
pub fn split_v6_frame_c_compressed(
    c_bytes: &[u8],
    vote_sig_count: u32,
) -> Result<(&[u8], &[u8]), String> {
    let vote_sig_bytes = (vote_sig_count as usize)
        .checked_mul(64)
        .ok_or("BZV3 v6 vote_sig_bytes overflow")?;
    if vote_sig_bytes > c_bytes.len() {
        return Err(format!(
            "BZV3 v6 Frame C len {} < raw vote sig bytes {vote_sig_bytes}",
            c_bytes.len()
        ));
    }
    let split = c_bytes.len() - vote_sig_bytes;
    Ok(c_bytes.split_at(split))
}

/// Standalone consensus-only decoder on uncompressed `C_zstd`:
/// decodes `consensus_block_id` and `block_markers` with ZERO Frame 0, ZERO `registry.bin`,
/// and ZERO Vote Lane parsing.
pub fn decode_v6_frame_c_consensus_only(c_uncompressed: &[u8]) -> Result<V6ConsensusMeta, String> {
    let mut r = c_uncompressed;
    let c_flags = read_u8(&mut r)?;
    if (c_flags & !C_V6_KNOWN_FLAGS) != 0 {
        return Err(format!("BZV3 v6 Frame C unknown c_flags {c_flags:#x}"));
    }
    if c_flags == 0 {
        return Err(
            "BZV3 v6 Frame C cannot have c_flags == 0 (empty Frame C must be elided)".into(),
        );
    }
    let consensus_block_id = if (c_flags & C_FLAG_HAS_CONSENSUS_BLOCK_ID) != 0 {
        Some(read_fixed32(&mut r)?)
    } else {
        None
    };
    let mut block_markers = Vec::new();
    if (c_flags & C_FLAG_HAS_BLOCK_MARKERS) != 0 {
        let count = read_u32_fast(&mut r)? as usize;
        if count == 0 || count > MAX_V6_BLOCK_MARKERS {
            return Err(format!(
                "BZV3 v6 Frame C invalid block_markers count {count}"
            ));
        }
        block_markers.reserve(count);
        for _ in 0..count {
            let len = read_u32_fast(&mut r)? as usize;
            let data = read_slice(&mut r, len)?;
            block_markers.push(data.to_vec());
        }
    }
    let has_vote_lane = (c_flags & C_FLAG_HAS_VOTE_LANE) != 0;
    if !has_vote_lane && !r.is_empty() {
        return Err(format!(
            "BZV3 v6 Frame C without vote lane has {} trailing bytes",
            r.len()
        ));
    }
    Ok(V6ConsensusMeta {
        c_flags,
        consensus_block_id,
        block_markers,
        has_vote_lane,
    })
}

/// Zero-alloc Frame `C` parser that populates `markers_out` with borrowed slices directly from
/// `c_uncompressed` (or copies directly into reusable `out.block_markers` without per-block allocs).
fn parse_v6_frame_c_into_markers<'a>(
    c_uncompressed: &'a [u8],
    expected_vote_tx_count: u32,
    consensus_only: bool,
    out_markers: &mut Vec<Vec<u8>>,
) -> Result<(Option<[u8; 32]>, Option<BorrowedV6VoteLane<'a>>), String> {
    let mut r = c_uncompressed;
    let c_flags = read_u8(&mut r)?;
    if (c_flags & !C_V6_KNOWN_FLAGS) != 0 {
        return Err(format!("BZV3 v6 Frame C unknown c_flags {c_flags:#x}"));
    }
    if c_flags == 0 {
        return Err("BZV3 v6 Frame C cannot have c_flags == 0".into());
    }
    let consensus_block_id = if (c_flags & C_FLAG_HAS_CONSENSUS_BLOCK_ID) != 0 {
        Some(read_fixed32(&mut r)?)
    } else {
        None
    };
    if (c_flags & C_FLAG_HAS_BLOCK_MARKERS) != 0 {
        let count = read_u32_fast(&mut r)? as usize;
        if count == 0 || count > MAX_V6_BLOCK_MARKERS {
            return Err(format!(
                "BZV3 v6 Frame C invalid block_markers count {count}"
            ));
        }
        for i in 0..count {
            let len = read_u32_fast(&mut r)? as usize;
            let data = read_slice(&mut r, len)?;
            if i < out_markers.len() {
                out_markers[i].clear();
                out_markers[i].extend_from_slice(data);
            } else {
                out_markers.push(data.to_vec());
            }
        }
        out_markers.truncate(count);
    } else {
        out_markers.clear();
    }
    let has_vote_lane = (c_flags & C_FLAG_HAS_VOTE_LANE) != 0;
    if consensus_only {
        if !has_vote_lane && !r.is_empty() {
            return Err(format!(
                "BZV3 v6 Frame C without vote lane has {} trailing bytes",
                r.len()
            ));
        }
        return Ok((consensus_block_id, None));
    }
    if has_vote_lane != (expected_vote_tx_count > 0) {
        return Err(format!(
            "BZV3 v6 Frame C HAS_VOTE_LANE ({has_vote_lane}) disagrees with Frame 0 vote_tx_count ({expected_vote_tx_count})"
        ));
    }
    let vote_lane = if has_vote_lane {
        let flags_len = (expected_vote_tx_count as usize)
            .checked_mul(2)
            .ok_or("BZV3 v6 Frame C vote_tx_flags overflow")?;
        let tx_flags_bytes = read_slice(&mut r, flags_len)?;
        let msgs_len = read_u32_fast(&mut r)? as usize;
        let msgs_arena = read_slice(&mut r, msgs_len)?;
        let state_len = read_u32_fast(&mut r)? as usize;
        let state_arena = read_slice(&mut r, state_len)?;
        let trace_arena = r;
        Some(BorrowedV6VoteLane {
            tx_flags_bytes,
            msgs_arena,
            state_arena,
            trace_arena,
        })
    } else {
        if !r.is_empty() {
            return Err(format!(
                "BZV3 v6 Frame C without vote lane has {} trailing bytes",
                r.len()
            ));
        }
        None
    };
    Ok((consensus_block_id, vote_lane))
}

pub(crate) fn parse_v6_frame_c_sections<'a>(
    c_uncompressed: &'a [u8],
    expected_vote_tx_count: u32,
) -> Result<ParsedV6FrameC<'a>, String> {
    let mut r = c_uncompressed;
    let c_flags = read_u8(&mut r)?;
    if (c_flags & !C_V6_KNOWN_FLAGS) != 0 {
        return Err(format!("BZV3 v6 Frame C unknown c_flags {c_flags:#x}"));
    }
    if c_flags == 0 {
        return Err("BZV3 v6 Frame C cannot have c_flags == 0".into());
    }
    let consensus_block_id = if (c_flags & C_FLAG_HAS_CONSENSUS_BLOCK_ID) != 0 {
        Some(read_fixed32(&mut r)?)
    } else {
        None
    };
    let mut block_markers = Vec::new();
    if (c_flags & C_FLAG_HAS_BLOCK_MARKERS) != 0 {
        let count = read_u32_fast(&mut r)? as usize;
        if count == 0 || count > MAX_V6_BLOCK_MARKERS {
            return Err(format!(
                "BZV3 v6 Frame C invalid block_markers count {count}"
            ));
        }
        block_markers.reserve(count);
        for _ in 0..count {
            let len = read_u32_fast(&mut r)? as usize;
            let data = read_slice(&mut r, len)?;
            block_markers.push(data.to_vec());
        }
    }
    let has_vote_lane = (c_flags & C_FLAG_HAS_VOTE_LANE) != 0;
    if has_vote_lane != (expected_vote_tx_count > 0) {
        return Err(format!(
            "BZV3 v6 Frame C HAS_VOTE_LANE ({has_vote_lane}) disagrees with Frame 0 vote_tx_count ({expected_vote_tx_count})"
        ));
    }
    let vote_lane = if has_vote_lane {
        let flags_len = (expected_vote_tx_count as usize)
            .checked_mul(2)
            .ok_or("BZV3 v6 Frame C vote_tx_flags overflow")?;
        let tx_flags_bytes = read_slice(&mut r, flags_len)?;
        let msgs_len = read_u32_fast(&mut r)? as usize;
        let msgs_arena = read_slice(&mut r, msgs_len)?;
        let state_len = read_u32_fast(&mut r)? as usize;
        let state_arena = read_slice(&mut r, state_len)?;
        let trace_arena = r;
        Some(BorrowedV6VoteLane {
            tx_flags_bytes,
            msgs_arena,
            state_arena,
            trace_arena,
        })
    } else {
        if !r.is_empty() {
            return Err(format!(
                "BZV3 v6 Frame C without vote lane has {} trailing bytes",
                r.len()
            ));
        }
        None
    };
    Ok(ParsedV6FrameC {
        consensus_block_id,
        block_markers,
        vote_lane,
    })
}

// ---------------------------------------------------------------------------
// 5. Zero-Copy `BZV3 v6` Encoder (`V6EncodeScratch`)
// ---------------------------------------------------------------------------

/// Per-block summary emitted by `encode_v6_frames_*_into_scratch`.
#[derive(Debug, Clone, Copy)]
pub struct V6EncodedBlockSummary {
    pub slot: u64,
    pub parent_slot: u64,
    pub block_time: Option<i64>,
    pub block_height: Option<u64>,
    pub rewards_kind: u8,
    pub has_vote_lane: bool,
    pub has_consensus_meta: bool,
    pub has_incomplete_metadata: bool,
    pub has_vote_refs: bool,
    pub main_tx_count: u32,
    pub vote_tx_count: u32,
    pub main_sig_count: u32,
    pub vote_sig_count: u32,
    pub reward_count: u64,
    pub msg_source_bytes: u64,
    pub meta_source_bytes: u64,
}

#[derive(Clone, Copy, Default)]
struct V6TxPassAMeta {
    is_vote_lane: bool,
    inner_end: u32,
    logs_end: u32,
    cpi_start: u32,
    cpi_end: u32,
}

/// Reusable encoder scratch buffers for zero-alloc `BZV3 v6` encoding across an entire epoch.
pub struct V6EncodeScratch {
    pub frame0: ArchiveV3Frame0V6,
    pub frame0_bytes: Vec<u8>,
    pub frame1a_bytes: Vec<u8>,
    pub frame2_bytes: Vec<u8>,
    pub frame1b_bytes: Vec<u8>,
    pub frame3_bytes: Vec<u8>,
    pub frame_c_bytes: Vec<u8>,

    // Per-block pass-A buffers
    tx_pass_a: Vec<V6TxPassAMeta>,
    block_cpi_prog_idxs: Vec<u32>,
    temp_tx_eids: Vec<u32>,
    temp_tx_src_ids: Vec<u32>,
    temp_tx_raws: Vec<[u8; 32]>,
    vote_ids_raw: Vec<u32>,
    src_eid_pk_pairs: Vec<(u32, [u8; 32])>,
    main_id_seen: DenseIdLookup,
    vote_id_seen: DenseIdLookup,
    rew_id_seen: DenseIdLookup,
    id_to_local: DenseIdLookup,
    main_prog_lid_seen: DenseIdLookup,

    // Main-lane Pass-B state
    main_tx_flags: Vec<u16>,
    f1a_accounts_arena: Vec<u8>,
    f1a_exec_meta_arena: Vec<u8>,
    main_state_arena: Vec<u8>,
    main_alt_cache: AltCache,
    main_sol_state: DenseLocalMap<u64>,
    main_tok_state: DenseLocalMap<TokenAcctState>,

    // Vote-lane Pass-B state (strictly isolated from Main Lane!)
    vote_tx_flags: Vec<u16>,
    vote_msgs_arena: Vec<u8>,
    vote_state_arena: Vec<u8>,
    vote_trace_arena: Vec<u8>,
    vote_sol_state: DenseLocalMap<u64>,

    // Shared per-block tables
    bh_id_set: FastSet<i32>,
    vote_refs: FastMap<u32, u8>,
    mint_to_idx_fast: FastMap<(u32, u32, u8), u32>,
    mint_to_idx_raw: HashMap<MintKey, u32>,

    // Per-tx scratch
    all_keys: Vec<CompactPubkey>,
    key_uniq_gen: Vec<u32>,
    key_uniq_cur: u32,
    top_prog_idxs: Vec<u8>,
    top_prog_lids: Vec<u32>,
    tx_luts: Vec<(CompactPubkey, u32, u32, u32, u32)>,
    tx_lut_idxs: Vec<u8>,
    alt_local_new: Vec<(CompactPubkey, u8, CompactPubkey)>,
    pre_balances: Vec<u64>,
    post_balances: Vec<u64>,
    sol_first_vals: Vec<u64>,
    sol_pre_ov: Vec<(u32, i64)>,
    sol_post_ch: Vec<(u32, i64)>,
    pre_tb: Vec<CompactTokenBalance>,
    post_tb: Vec<CompactTokenBalance>,
    tok_ops_buf: Vec<u8>,
    tok_elide_idx: Vec<u32>,
    tok_mint_stats: Vec<(CompactPubkey, u32, u32, i128, bool)>,
    loaded_w: Vec<CompactPubkey>,
    loaded_r: Vec<CompactPubkey>,
    mapped_rewards: Vec<CompactReward>,

    // Frame 3 key patching & log prediction
    tx_keys_32: Vec<[u8; 32]>,
    key_matcher: V5TxKeyMatcher,
    patches: Vec<(u32, u32)>,
    cpi_trace: Vec<V5CpiTraceEntry>,
    log_state: V5LogState,
    rare_log_stream: CompactLogStream,
    owned_v2_buf: Vec<u8>,

    // Cached resolved built-in program epoch IDs (per-block discovered + optional epoch-pinned)
    pinned_cb_eid: Option<u32>,
    pinned_sys_eid: Option<u32>,
    pinned_vote_eid: Option<u32>,
    resolved_cb_eid: Option<u32>,
    resolved_sys_eid: Option<u32>,
    resolved_vote_eid: Option<u32>,
}

impl Default for V6EncodeScratch {
    fn default() -> Self {
        Self {
            frame0: ArchiveV3Frame0V6::default(),
            frame0_bytes: Vec::with_capacity(4096),
            frame1a_bytes: Vec::with_capacity(16384),
            frame2_bytes: Vec::with_capacity(32768),
            frame1b_bytes: Vec::with_capacity(65536),
            frame3_bytes: Vec::with_capacity(65536),
            frame_c_bytes: Vec::with_capacity(32768),
            tx_pass_a: Vec::with_capacity(2048),
            block_cpi_prog_idxs: Vec::with_capacity(4096),
            temp_tx_eids: Vec::with_capacity(128),
            temp_tx_src_ids: Vec::with_capacity(128),
            temp_tx_raws: Vec::new(),
            vote_ids_raw: Vec::with_capacity(1024),
            src_eid_pk_pairs: Vec::with_capacity(2048),
            main_id_seen: DenseIdLookup::with_overflow_capacity(1024),
            vote_id_seen: DenseIdLookup::with_overflow_capacity(1024),
            rew_id_seen: DenseIdLookup::with_overflow_capacity(256),
            id_to_local: DenseIdLookup::with_overflow_capacity(2048),
            main_prog_lid_seen: DenseIdLookup::with_overflow_capacity(64),
            main_tx_flags: Vec::with_capacity(1024),
            f1a_accounts_arena: Vec::with_capacity(16384),
            f1a_exec_meta_arena: Vec::with_capacity(8192),
            main_state_arena: Vec::with_capacity(32768),
            main_alt_cache: AltCache::with_capacity(256),
            main_sol_state: DenseLocalMap::with_capacity(2048, 0),
            main_tok_state: DenseLocalMap::with_capacity(2048, TokenAcctState::EMPTY),
            vote_tx_flags: Vec::with_capacity(2048),
            vote_msgs_arena: Vec::with_capacity(16384),
            vote_state_arena: Vec::with_capacity(16384),
            vote_trace_arena: Vec::with_capacity(16384),
            vote_sol_state: DenseLocalMap::with_capacity(2048, 0),
            bh_id_set: FastSet::with_capacity_and_hasher(16, Default::default()),
            vote_refs: FastMap::with_capacity_and_hasher(64, Default::default()),
            mint_to_idx_fast: FastMap::with_capacity_and_hasher(64, Default::default()),
            mint_to_idx_raw: HashMap::new(),
            all_keys: Vec::with_capacity(128),
            key_uniq_gen: vec![0; 4096],
            key_uniq_cur: 0,
            top_prog_idxs: Vec::with_capacity(16),
            top_prog_lids: Vec::with_capacity(16),
            tx_luts: Vec::with_capacity(8),
            tx_lut_idxs: Vec::with_capacity(256),
            alt_local_new: Vec::with_capacity(32),
            pre_balances: Vec::with_capacity(128),
            post_balances: Vec::with_capacity(128),
            sol_first_vals: Vec::with_capacity(64),
            sol_pre_ov: Vec::with_capacity(16),
            sol_post_ch: Vec::with_capacity(32),
            pre_tb: Vec::with_capacity(32),
            post_tb: Vec::with_capacity(32),
            tok_ops_buf: Vec::with_capacity(512),
            tok_elide_idx: Vec::with_capacity(16),
            tok_mint_stats: Vec::with_capacity(8),
            loaded_w: Vec::with_capacity(64),
            loaded_r: Vec::with_capacity(64),
            mapped_rewards: Vec::new(),
            tx_keys_32: Vec::with_capacity(2048),
            key_matcher: V5TxKeyMatcher::default(),
            patches: Vec::with_capacity(32),
            cpi_trace: Vec::with_capacity(64),
            log_state: V5LogState::default(),
            rare_log_stream: CompactLogStream {
                events: Vec::new(),
                strings: StringTable::default(),
                data: blockzilla_compact::DataTable::default(),
            },
            owned_v2_buf: Vec::new(),
            pinned_cb_eid: None,
            pinned_sys_eid: None,
            pinned_vote_eid: None,
            resolved_cb_eid: None,
            resolved_sys_eid: None,
            resolved_vote_eid: None,
        }
    }
}

impl V6EncodeScratch {
    /// Pin the post-remap epoch registry IDs for ComputeBudget, System, and Vote programs once per
    /// epoch so Pass A/B detect consensus votes and compact raw instructions in O(1) (`0.3 ns`).
    pub fn set_builtin_program_epoch_ids(
        &mut self,
        compute_budget_eid: Option<u32>,
        system_eid: Option<u32>,
        vote_eid: Option<u32>,
    ) {
        self.pinned_cb_eid = compute_budget_eid;
        self.pinned_sys_eid = system_eid;
        self.pinned_vote_eid = vote_eid;
        self.resolved_cb_eid = compute_budget_eid;
        self.resolved_sys_eid = system_eid;
        self.resolved_vote_eid = vote_eid;
    }

    /// Returns the resolved 32-byte transaction pubkeys aligned 1-to-1 with `[7a][7b]` from the
    /// most recent `BZV3 v6` encode call (for zero-lookup `V3KeySource::Frame0Resolved` inline verify).
    #[inline]
    pub fn v6_frame0_tx_keys(&self) -> &[[u8; 32]] {
        &self.tx_keys_32
    }

    pub fn builtin_program_pks(&self) -> crate::V3CompactIxProgramKeys {
        crate::V3CompactIxProgramKeys {
            compute_budget: self.resolved_cb_eid.map(CompactPubkey::Id),
            system: self.resolved_sys_eid.map(CompactPubkey::Id),
            vote: self.resolved_vote_eid.map(CompactPubkey::Id),
        }
    }

    #[inline]
    fn check_all_keys_unique(&mut self, max_lid: usize) -> bool {
        self.key_uniq_cur = self.key_uniq_cur.wrapping_add(1);
        if self.key_uniq_cur == 0 {
            self.key_uniq_gen.fill(0);
            self.key_uniq_cur = 1;
        }
        let need = max_lid + 1;
        if self.key_uniq_gen.len() < need {
            self.key_uniq_gen.resize(need, 0);
        }
        let cur = self.key_uniq_cur;
        for &pk in &self.all_keys {
            match pk {
                CompactPubkey::Id(lid) => {
                    let idx = lid as usize;
                    if idx >= self.key_uniq_gen.len() {
                        return false;
                    }
                    if self.key_uniq_gen[idx] == cur {
                        return false;
                    }
                    self.key_uniq_gen[idx] = cur;
                }
                CompactPubkey::Raw(_) => return false,
            }
        }
        true
    }

    #[inline]
    fn record_main_prog_lid(&mut self, lid: u32) {
        if lid != 0 && self.main_prog_lid_seen.insert_if_vacant(lid, 1) {
            self.frame0.main_program_lids.push(lid);
        }
    }
}

#[inline]
fn remap_to_epoch_id(pk: CompactPubkey, remap: V3PubkeyRemap<'_>) -> Result<u32, String> {
    match remap.remap(pk)? {
        CompactPubkey::Id(id) if id != 0 => Ok(id),
        CompactPubkey::Id(_) => Err("BZV3 v6 forbids epoch pubkey id 0".into()),
        CompactPubkey::Raw(_) => {
            Err("BZV3 v6 forbids raw pubkeys (all pubkeys must be in registry.bin)".into())
        }
    }
}

/// Encode an owned `ArchiveV2HotBlockBlob` into canonical `BZV3 v6` uncompressed frames inside `scratch`.
pub fn encode_v6_frames_from_hot_block_into_scratch(
    block: &ArchiveV2HotBlockBlob,
    options: V3EncodeOptions<'_>,
    scratch: &mut V6EncodeScratch,
) -> Result<V6EncodedBlockSummary, String> {
    let write_cfg = wincode_leb128_config();
    scratch.owned_v2_buf.clear();
    wincode::config::serialize_into(&mut scratch.owned_v2_buf, block, write_cfg)
        .map_err(|e| format!("serialize ArchiveV2HotBlockBlob for v6 encode: {e}"))?;
    let owned_buf = std::mem::take(&mut scratch.owned_v2_buf);
    let res = encode_v6_frames_from_v2_blob_into_scratch(&owned_buf, options, scratch);
    scratch.owned_v2_buf = owned_buf;
    res
}

/// Direct zero-alloc V2 wire blob -> canonical `BZV3 v6` encoder (`F0`, `F1a`, `F2`, `F1b`, `F3`, `C`).
pub fn encode_v6_frames_from_v2_blob_into_scratch(
    v2_blob_bytes: &[u8],
    options: V3EncodeOptions<'_>,
    scratch: &mut V6EncodeScratch,
) -> Result<V6EncodedBlockSummary, String> {
    let borrowed = deserialize_archive_v2_hot_block_blob_borrowed_current(v2_blob_bytes)
        .map_err(|e| format!("parse V2 hot block blob for v6 encode: {e}"))?;
    let header = &borrowed.header;
    let tx_count = borrowed.tx_rows_len();
    if tx_count > MAX_FRAME0_TX_COUNT {
        return Err(format!(
            "BZV3 v6 tx_count {tx_count} exceeds bound {MAX_FRAME0_TX_COUNT}"
        ));
    }
    let key_source = options.key_source;
    let src_reg_bytes = options.src_registry_bytes;
    if key_source.is_none() && src_reg_bytes.is_none() {
        return Err(
            "BZV3 v6 encoding requires V3EncodeOptions::key_source or src_registry_bytes".into(),
        );
    }
    let use_src_reg = key_source.is_none();
    let remap = options.pubkey_remap;
    let write_cfg = wincode_leb128_config();
    let read_cfg = ReadCfg::new();

    // Reset per-block buffers
    scratch.frame0.clear();
    scratch.frame0_bytes.clear();
    scratch.frame1a_bytes.clear();
    scratch.frame2_bytes.clear();
    scratch.frame1b_bytes.clear();
    scratch.frame3_bytes.clear();
    scratch.frame_c_bytes.clear();
    scratch.tx_pass_a.clear();
    scratch.block_cpi_prog_idxs.clear();
    scratch.temp_tx_eids.clear();
    scratch.temp_tx_src_ids.clear();
    scratch.temp_tx_raws.clear();
    scratch.vote_ids_raw.clear();
    scratch.src_eid_pk_pairs.clear();
    scratch.main_id_seen.clear();
    scratch.vote_id_seen.clear();
    scratch.rew_id_seen.clear();
    scratch.id_to_local.clear();
    scratch.main_prog_lid_seen.clear();
    scratch.main_tx_flags.clear();
    scratch.f1a_accounts_arena.clear();
    scratch.f1a_exec_meta_arena.clear();
    scratch.main_state_arena.clear();
    scratch.main_alt_cache.clear();
    scratch.vote_tx_flags.clear();
    scratch.vote_msgs_arena.clear();
    scratch.vote_state_arena.clear();
    scratch.vote_trace_arena.clear();
    scratch.bh_id_set.clear();
    scratch.vote_refs.clear();
    scratch.mint_to_idx_fast.clear();
    scratch.mint_to_idx_raw.clear();

    #[inline]
    fn resolve_pre_remap_pk(k: CompactPubkey, src_reg: &[u8]) -> Result<[u8; 32], String> {
        match k {
            CompactPubkey::Raw(raw) => Ok(raw),
            CompactPubkey::Id(old_id) => {
                let idx = (old_id as usize)
                    .checked_sub(1)
                    .ok_or("pre-remap pubkey id 0 is invalid")?;
                let off = idx
                    .checked_mul(32)
                    .ok_or("src_registry_bytes offset overflow")?;
                let slice = src_reg
                    .get(off..off + 32)
                    .ok_or_else(|| format!("pre-remap pubkey id {old_id} out of bounds"))?;
                let mut out = [0u8; 32];
                out.copy_from_slice(slice);
                Ok(out)
            }
        }
    }

    // Helper: check if an epoch ID equals VOTE_PROGRAM_ID (fast O(1) when pinned/cached, else lookup).
    let mut cached_vote_eid = scratch.pinned_vote_eid;
    let mut cached_cb_eid = scratch.pinned_cb_eid;
    let mut cached_sys_eid = scratch.pinned_sys_eid;
    let mut is_vote_program_eid = |eid: u32, known_pk: Option<[u8; 32]>| -> Result<bool, String> {
        if let Some(v) = cached_vote_eid {
            return Ok(eid == v);
        }
        let pk_opt = if let Some(pk) = known_pk {
            Some(pk)
        } else if let Some(ks) = key_source {
            ks.resolve_epoch_pubkey(CompactPubkey::Id(eid))?
        } else {
            None
        };
        if let Some(pk) = pk_opt {
            if pk == VOTE_PROGRAM_ID {
                cached_vote_eid = Some(eid);
                return Ok(true);
            }
            if pk == COMPUTE_BUDGET_PROGRAM_ID {
                cached_cb_eid = Some(eid);
            } else if pk == SYSTEM_PROGRAM_ID {
                cached_sys_eid = Some(eid);
            }
        }
        Ok(false)
    };

    // ---------------- PASS A: Classify lanes + collect disjoint 7a / 7b / 7c + CPI spans ----------------
    scratch.tx_pass_a.reserve(tx_count);
    let mut main_tx_count = 0u32;
    let mut vote_tx_count = 0u32;
    let push_tx_key = |k: CompactPubkey,
                       eids: &mut Vec<u32>,
                       src_ids: &mut Vec<u32>,
                       raws: &mut Vec<[u8; 32]>|
     -> Result<(), String> {
        let eid = remap_to_epoch_id(k, remap)?;
        eids.push(eid);
        if use_src_reg {
            match k {
                CompactPubkey::Id(old_id) => src_ids.push(old_id),
                CompactPubkey::Raw(raw) => {
                    let ri = raws.len() as u32;
                    raws.push(raw);
                    src_ids.push(0x8000_0000 | ri);
                }
            }
        }
        Ok(())
    };
    #[inline]
    fn resolve_tagged_src_pk(
        tag: u32,
        raws: &[[u8; 32]],
        src_reg: &[u8],
    ) -> Result<[u8; 32], String> {
        if (tag & 0x8000_0000) != 0 {
            Ok(raws[(tag & 0x7FFF_FFFF) as usize])
        } else {
            let idx = (tag as usize)
                .checked_sub(1)
                .ok_or("pre-remap pubkey id 0 is invalid")?;
            let off = idx
                .checked_mul(32)
                .ok_or("src_registry_bytes offset overflow")?;
            let slice = src_reg
                .get(off..off + 32)
                .ok_or_else(|| format!("pre-remap pubkey id {tag} out of bounds"))?;
            let mut out = [0u8; 32];
            out.copy_from_slice(slice);
            Ok(out)
        }
    }

    for (ti, row) in borrowed.tx_rows().enumerate() {
        if (row.flags & !ARCHIVE_V3_KNOWN_TX_FLAGS) != 0 {
            return Err(format!("tx {ti} has unknown flags {:#x}", row.flags));
        }
        if options.canonicalize_v3_tx_flags {
            if (row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0 {
                return Err(format!(
                    "tx {ti} has TX_RAW_FALLBACK (forbidden in Canonical V3 v6)"
                ));
            }
            if (row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK) != 0 {
                return Err(format!(
                    "tx {ti} has METADATA_RAW_FALLBACK (forbidden in Canonical V3 v6)"
                ));
            }
        }
        let is_raw_tx = (row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0;
        let has_meta = (row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0;
        let is_raw_meta = (row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK) != 0;
        let mslice = borrowed
            .message_bytes
            .get(row.message_offset as usize..(row.message_offset + row.message_len) as usize)
            .ok_or_else(|| format!("tx {ti} message range out of bounds"))?;
        let dslice = borrowed
            .metadata_bytes
            .get(row.metadata_offset as usize..(row.metadata_offset + row.metadata_len) as usize)
            .ok_or_else(|| format!("tx {ti} metadata range out of bounds"))?;

        scratch.temp_tx_eids.clear();
        scratch.temp_tx_src_ids.clear();
        scratch.temp_tx_raws.clear();
        let mut msg_is_consensus_vote = false;

        if !is_raw_tx {
            let mut r = mslice;
            let mut nm = false;
            let variant = read_u32_track(&mut r, &mut nm)?;
            if variant > 2 {
                return Err(format!("tx {ti} invalid message variant {variant}"));
            }
            let hdr = read_message_header(&mut r)?;
            if variant == 2 {
                let cfg_start = r;
                if <CompactTransactionConfig as SchemaRead<StrictCfg>>::get(&mut r).is_err() {
                    r = cfg_start;
                    let _ = <CompactTransactionConfig as SchemaRead<ReadCfg>>::get(&mut r)
                        .map_err(|e| format!("tx {ti} V1 config: {e}"))?;
                }
            }
            let key_count = read_seq_len_track::<CompactPubkey>(&mut r, &mut nm)?;
            let static_eids_start = scratch.temp_tx_eids.len();
            for _ in 0..key_count {
                let k = read_cpk_track(&mut r, &mut nm)?;
                push_tx_key(
                    k,
                    &mut scratch.temp_tx_eids,
                    &mut scratch.temp_tx_src_ids,
                    &mut scratch.temp_tx_raws,
                )?;
            }
            let static_eids_end = scratch.temp_tx_eids.len();
            // Recent blockhash
            match read_u32_track(&mut r, &mut nm)? {
                0 => {
                    let _ = read_i32_track(&mut r, &mut nm)?;
                }
                1 => {
                    let _ = read_fixed32(&mut r)?;
                }
                other => return Err(format!("tx {ti} invalid rbh variant {other}")),
            }
            // Top-level instructions
            let ix_count = read_seq_len_track::<u8>(&mut r, &mut nm)?;
            let mut ix0_is_consensus_vote = false;
            for ixi in 0..ix_count {
                let prog_idx = read_u8(&mut r)?;
                let _accts = read_byte_slice_track(&mut r, &mut nm)?;
                let data_tag = read_u32_track(&mut r, &mut nm)?;
                let is_cons_vote_ix = match data_tag {
                    0 => {
                        let raw = read_byte_slice_track(&mut r, &mut nm)?;
                        is_consensus_vote_raw_bytes(raw)
                    }
                    1 => {
                        let _ = read_byte_slice_track(&mut r, &mut nm)?;
                        false
                    }
                    2 => {
                        let raw = read_byte_slice_track(&mut r, &mut nm)?;
                        is_consensus_vote_raw_bytes(raw)
                    }
                    3 => {
                        let cb_tag = read_u32_track(&mut r, &mut nm)?;
                        match cb_tag {
                            0 => {}
                            1 | 2 | 4 => {
                                let _ = read_u32_track(&mut r, &mut nm)?;
                            }
                            3 => {
                                let _ = read_u64_track(&mut r, &mut nm)?;
                            }
                            other => return Err(format!("tx {ti} invalid cb tag {other}")),
                        }
                        false
                    }
                    4 => {
                        skip_system_instruction(&mut r, &mut nm)?;
                        false
                    }
                    5 => {
                        let _ = skip_vote_state_update(&mut r, &mut nm)?;
                        true
                    }
                    6 | 7 => {
                        let _ = skip_vote_state_update(&mut r, &mut nm)?;
                        let _ = read_vote_hash_ref(&mut r, &mut nm)?;
                        true
                    }
                    8 => {
                        let _ = skip_vote_state_update(&mut r, &mut nm)?;
                        let _ = read_vote_hash_ref(&mut r, &mut nm)?;
                        let _ = read_vote_hash_ref(&mut r, &mut nm)?;
                        true
                    }
                    other => return Err(format!("tx {ti} invalid ix tag {other}")),
                };
                let prog_pos = static_eids_start + usize::from(prog_idx);
                if ixi == 0
                    && ix_count == 1
                    && variant == 0
                    && (1..=2).contains(&hdr.num_required_signatures)
                    && (1..=2).contains(&row.signature_count)
                    && row.signature_count == hdr.num_required_signatures
                    && is_cons_vote_ix
                    && prog_pos < static_eids_end
                {
                    let prog_eid = scratch.temp_tx_eids[prog_pos];
                    let known_pk = if let Some(sr) = src_reg_bytes
                        && use_src_reg
                    {
                        Some(resolve_tagged_src_pk(
                            scratch.temp_tx_src_ids[prog_pos],
                            &scratch.temp_tx_raws,
                            sr,
                        )?)
                    } else {
                        None
                    };
                    if is_vote_program_eid(prog_eid, known_pk)? {
                        ix0_is_consensus_vote = true;
                    }
                }
            }
            if variant == 1 {
                let lut_count = read_seq_len_track::<CompactPubkey>(&mut r, &mut nm)?;
                for _ in 0..lut_count {
                    let ak = read_cpk_track(&mut r, &mut nm)?;
                    push_tx_key(
                        ak,
                        &mut scratch.temp_tx_eids,
                        &mut scratch.temp_tx_src_ids,
                        &mut scratch.temp_tx_raws,
                    )?;
                    let _ = read_byte_slice_track(&mut r, &mut nm)?;
                    let _ = read_byte_slice_track(&mut r, &mut nm)?;
                }
            }
            if !r.is_empty() {
                return Err(format!("tx {ti} trailing {} bytes in message", r.len()));
            }
            msg_is_consensus_vote = ix0_is_consensus_vote;
        }

        // If `!msg_is_consensus_vote` (100% of Alpenglow txs & non-vote txs!), this tx is
        // guaranteed Main Lane: flush message keys into `main_id_seen` NOW and record metadata
        // keys directly without buffering, resolving 32-byte `src_reg_bytes` ONLY ONCE per unique key!
        if !msg_is_consensus_vote {
            for (k_i, &eid) in scratch.temp_tx_eids.iter().enumerate() {
                if scratch.main_id_seen.insert_if_vacant(eid, 1) {
                    scratch.frame0.main_pubkey_ids.push(eid);
                    if let Some(sr) = src_reg_bytes
                        && use_src_reg
                        && scratch.vote_id_seen.get(eid).is_none()
                    {
                        let pk32 = resolve_tagged_src_pk(
                            scratch.temp_tx_src_ids[k_i],
                            &scratch.temp_tx_raws,
                            sr,
                        )?;
                        scratch.src_eid_pk_pairs.push((eid, pk32));
                    }
                }
            }
        }

        // Scan metadata (Pass A) to collect CPI prog_idxs, inner/logs slices, pubkeys, and vote eligibility!
        let mut inner_end = 0u32;
        let mut logs_end = 0u32;
        let cpi_start = scratch.block_cpi_prog_idxs.len() as u32;
        let mut inner_nm = false;
        let mut logs_nm = false;
        let mut inner_ix_non_empty = false;
        let mut tx_rewards_non_empty = false;

        if has_meta && !is_raw_meta {
            let mut r = dslice;
            let mut nm = false;
            match read_u8(&mut r)? {
                0 => {}
                1 => skip_compact_tx_error(&mut r, &mut nm)?,
                t => return Err(format!("tx {ti} invalid err Option tag {t}")),
            }
            let _fee = read_u64_track(&mut r, &mut nm)?;
            let pre_n = read_seq_len_track::<u64>(&mut r, &mut nm)?;
            skip_n_varints(&mut r, pre_n)?;
            let post_n = read_seq_len_track::<u64>(&mut r, &mut nm)?;
            skip_n_varints(&mut r, post_n)?;

            let inner_before = r;
            let cpi_before = scratch.block_cpi_prog_idxs.len();
            skip_inner_instructions(
                &mut r,
                &mut inner_nm,
                Some(&mut scratch.block_cpi_prog_idxs),
            )
            .map_err(|e| format!("tx {ti} inner_instructions: {e}"))?;
            // Non-empty inner_instructions if Option::Some with >= 1 group
            if inner_before.first() == Some(&1) && inner_before.get(1) != Some(&0) {
                inner_ix_non_empty = true;
            }
            if scratch.block_cpi_prog_idxs.len() > cpi_before {
                inner_ix_non_empty = true;
            }
            inner_end = (dslice.len() - r.len()) as u32;

            {
                let main_id_seen = &mut scratch.main_id_seen;
                let vote_id_seen = &scratch.vote_id_seen;
                let main_pubkey_ids = &mut scratch.frame0.main_pubkey_ids;
                let src_eid_pk_pairs = &mut scratch.src_eid_pk_pairs;
                let temp_tx_eids = &mut scratch.temp_tx_eids;
                let temp_tx_src_ids = &mut scratch.temp_tx_src_ids;
                let temp_tx_raws = &mut scratch.temp_tx_raws;
                let mut record_meta_key = |k: CompactPubkey| -> Result<(), String> {
                    if !msg_is_consensus_vote {
                        let eid = remap_to_epoch_id(k, remap)?;
                        if main_id_seen.insert_if_vacant(eid, 1) {
                            main_pubkey_ids.push(eid);
                            if let Some(sr) = src_reg_bytes
                                && use_src_reg
                                && vote_id_seen.get(eid).is_none()
                            {
                                src_eid_pk_pairs.push((eid, resolve_pre_remap_pk(k, sr)?));
                            }
                        }
                        Ok(())
                    } else {
                        push_tx_key(k, temp_tx_eids, temp_tx_src_ids, temp_tx_raws)
                    }
                };

                // Logs — collect any pubkeys referenced by log events!
                skip_logs_with_callback(
                    &mut r,
                    &mut logs_nm,
                    &mut scratch.rare_log_stream,
                    &mut record_meta_key,
                )
                .map_err(|e| format!("tx {ti} logs: {e}"))?;
                logs_end = (dslice.len() - r.len()) as u32;

                // pre & post token balances
                for _side in 0..2 {
                    let tb_n = read_seq_len_track::<CompactTokenBalance>(&mut r, &mut nm)?;
                    for _ in 0..tb_n {
                        let tb = read_token_balance_track(&mut r, &mut nm)?;
                        if let Some(m) = tb.mint {
                            record_meta_key(m)?;
                        }
                        if let Some(o) = tb.owner {
                            record_meta_key(o)?;
                        }
                        if let Some(p) = tb.program_id {
                            record_meta_key(p)?;
                        }
                    }
                }

                // tx rewards
                let rw_cnt = skip_rewards_with_callback(&mut r, &mut nm, &mut record_meta_key)?;
                if rw_cnt > 0 {
                    tx_rewards_non_empty = true;
                }

                // loaded writable + readonly
                for _side in 0..2 {
                    let ln = read_seq_len_track::<CompactPubkey>(&mut r, &mut nm)?;
                    for _ in 0..ln {
                        let k = read_cpk_track(&mut r, &mut nm)?;
                        record_meta_key(k)?;
                    }
                }

                // return_data
                match read_u8(&mut r)? {
                    0 => {}
                    1 => {
                        let pid = read_cpk_track(&mut r, &mut nm)?;
                        record_meta_key(pid)?;
                        let _ = read_byte_slice_track(&mut r, &mut nm)?;
                    }
                    t => return Err(format!("tx {ti} invalid return_data tag {t}")),
                }
            }
            // CU + cost_units
            for _opt in 0..2 {
                match read_u8(&mut r)? {
                    0 => {}
                    1 => {
                        let _ = read_u64_track(&mut r, &mut nm)?;
                    }
                    t => return Err(format!("tx {ti} invalid CU/cost Option tag {t}")),
                }
            }
            if !r.is_empty() {
                return Err(format!("tx {ti} trailing {} bytes in metadata", r.len()));
            }
        }
        let cpi_end = scratch.block_cpi_prog_idxs.len() as u32;

        let is_vote_lane = msg_is_consensus_vote
            && is_consensus_vote_metadata_eligible(
                row.flags,
                inner_ix_non_empty,
                tx_rewards_non_empty,
            );
        if is_vote_lane {
            vote_tx_count += 1;
            for (k_i, &eid) in scratch.temp_tx_eids.iter().enumerate() {
                if scratch.vote_id_seen.insert_if_vacant(eid, 1) {
                    scratch.vote_ids_raw.push(eid);
                    if let Some(sr) = src_reg_bytes
                        && use_src_reg
                        && scratch.main_id_seen.get(eid).is_none()
                    {
                        let pk32 = resolve_tagged_src_pk(
                            scratch.temp_tx_src_ids[k_i],
                            &scratch.temp_tx_raws,
                            sr,
                        )?;
                        scratch.src_eid_pk_pairs.push((eid, pk32));
                    }
                }
            }
        } else {
            main_tx_count += 1;
            if msg_is_consensus_vote {
                // Rare consensus-vote message disqualified by metadata -> flush buffered keys to Main Lane!
                for (k_i, &eid) in scratch.temp_tx_eids.iter().enumerate() {
                    if scratch.main_id_seen.insert_if_vacant(eid, 1) {
                        scratch.frame0.main_pubkey_ids.push(eid);
                        if let Some(sr) = src_reg_bytes
                            && use_src_reg
                            && scratch.vote_id_seen.get(eid).is_none()
                        {
                            let pk32 = resolve_tagged_src_pk(
                                scratch.temp_tx_src_ids[k_i],
                                &scratch.temp_tx_raws,
                                sr,
                            )?;
                            scratch.src_eid_pk_pairs.push((eid, pk32));
                        }
                    }
                }
            }
        }

        scratch.tx_pass_a.push(V6TxPassAMeta {
            is_vote_lane,
            inner_end,
            logs_end,
            cpi_start,
            cpi_end,
        });
    }

    // Persist discovered built-in program IDs on scratch for this block!
    scratch.resolved_vote_eid = cached_vote_eid;
    scratch.resolved_cb_eid = cached_cb_eid;
    scratch.resolved_sys_eid = cached_sys_eid;

    // Finalize strictly sorted disjoint 7a / 7b / 7c and build `id_to_local`!
    scratch.frame0.main_pubkey_ids.sort_unstable();
    let k_main = scratch.frame0.main_pubkey_ids.len() as u32;
    for (idx, &eid) in scratch.frame0.main_pubkey_ids.iter().enumerate() {
        scratch.id_to_local.insert(eid, (idx as u32) + 1);
    }
    scratch.frame0.max_main_id = scratch.frame0.main_pubkey_ids.last().copied().unwrap_or(0);

    // 7b = vote_ids_raw \ 7a
    if vote_tx_count > 0 {
        for &eid in &scratch.vote_ids_raw {
            if scratch.id_to_local.get(eid).is_none() {
                scratch.frame0.vote_only_pubkey_ids.push(eid);
            }
        }
        scratch.frame0.vote_only_pubkey_ids.sort_unstable();
        for (idx, &eid) in scratch.frame0.vote_only_pubkey_ids.iter().enumerate() {
            scratch.id_to_local.insert(eid, k_main + (idx as u32) + 1);
        }
        scratch.frame0.max_vote_id = scratch
            .frame0
            .vote_only_pubkey_ids
            .last()
            .copied()
            .unwrap_or(0);
    }
    let k_tx = k_main + (scratch.frame0.vote_only_pubkey_ids.len() as u32);

    // 7c = header.rewards pubkeys \ (7a ∪ 7b)
    if let Some(rw) = header.rewards.as_ref() {
        for r in &rw.decoded {
            let eid = remap_to_epoch_id(r.pubkey, remap)?;
            if scratch.id_to_local.get(eid).is_none()
                && scratch.rew_id_seen.insert_if_vacant(eid, 1)
            {
                scratch.frame0.reward_only_pubkey_ids.push(eid);
            }
        }
        scratch.frame0.reward_only_pubkey_ids.sort_unstable();
        for (idx, &eid) in scratch.frame0.reward_only_pubkey_ids.iter().enumerate() {
            scratch.id_to_local.insert(eid, k_tx + (idx as u32) + 1);
        }
    }

    // Resolve [7a][7b] 32-byte pubkeys ONCE for Frame 3 key patching!
    if use_src_reg {
        scratch.tx_keys_32.clear();
        scratch.tx_keys_32.resize(k_tx as usize, [0u8; 32]);
        for &(eid, pk32) in &scratch.src_eid_pk_pairs {
            if let Some(lid) = scratch.id_to_local.get(eid) {
                let idx = (lid - 1) as usize;
                if idx < k_tx as usize {
                    scratch.tx_keys_32[idx] = pk32;
                }
            }
        }
    } else if let Some(ks) = key_source {
        ks.resolve_epoch_id_slices(
            &[
                &scratch.frame0.main_pubkey_ids,
                &scratch.frame0.vote_only_pubkey_ids,
            ],
            &[],
            &mut scratch.tx_keys_32,
        )?;
    }

    // Resolve local IDs for F2/S3 raw instruction compaction (ComputeBudget, System, Vote)
    let mut compact_cb_lid = 0u32;
    let mut compact_sys_lid = 0u32;
    let mut compact_vote_lid = 0u32;
    if options.compact_raw_instructions {
        // Fast check from cached epoch IDs or scan resolved tx_keys_32 once
        if let Some(id) = scratch.resolved_cb_eid {
            compact_cb_lid = scratch.id_to_local.get(id).unwrap_or(0);
        }
        if let Some(id) = scratch.resolved_sys_eid {
            compact_sys_lid = scratch.id_to_local.get(id).unwrap_or(0);
        }
        if let Some(id) = scratch.resolved_vote_eid {
            compact_vote_lid = scratch.id_to_local.get(id).unwrap_or(0);
        }
        if compact_cb_lid == 0 || compact_sys_lid == 0 || compact_vote_lid == 0 {
            for (idx, pk) in scratch.tx_keys_32.iter().enumerate() {
                let lid = (idx as u32) + 1;
                if compact_cb_lid == 0 && *pk == COMPUTE_BUDGET_PROGRAM_ID {
                    compact_cb_lid = lid;
                    if let Some(&eid) = scratch.frame0.main_pubkey_ids.get(idx) {
                        scratch.resolved_cb_eid = Some(eid);
                    }
                } else if compact_sys_lid == 0 && *pk == SYSTEM_PROGRAM_ID {
                    compact_sys_lid = lid;
                    if let Some(&eid) = scratch.frame0.main_pubkey_ids.get(idx) {
                        scratch.resolved_sys_eid = Some(eid);
                    }
                } else if compact_vote_lid == 0 && *pk == VOTE_PROGRAM_ID {
                    compact_vote_lid = lid;
                    let eid = if idx < scratch.frame0.main_pubkey_ids.len() {
                        scratch.frame0.main_pubkey_ids[idx]
                    } else {
                        scratch.frame0.vote_only_pubkey_ids
                            [idx - scratch.frame0.main_pubkey_ids.len()]
                    };
                    scratch.resolved_vote_eid = Some(eid);
                }
            }
        }
    }

    // Reset lane state maps
    scratch.main_sol_state.reset(k_main as usize, 0);
    scratch
        .main_tok_state
        .reset(k_main as usize, TokenAcctState::EMPTY);
    scratch.vote_sol_state.reset(k_tx as usize, 0);

    let has_vote_lane = vote_tx_count > 0;
    if has_vote_lane {
        scratch.frame0.vote_bitmap.resize(tx_count.div_ceil(8), 0);
    }

    // ---------------- PASS B: Emit Main Lane (F1a/F1b/F2/F3) + Vote Lane (C) ----------------
    let mut has_incomplete_metadata = false;
    let mut all_txs_empty_logs_and_inner = tx_count > 0;
    let mut main_sig_count_total = 0u32;
    let mut vote_sig_count_total = 0u32;

    for (ti, row) in borrowed.tx_rows().enumerate() {
        let meta_span = scratch.tx_pass_a[ti];
        let is_vote_lane = meta_span.is_vote_lane;
        let is_raw_tx = (row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0;
        let has_meta = (row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0;
        let is_raw_meta = (row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK) != 0;

        if is_raw_tx || !has_meta || is_raw_meta {
            has_incomplete_metadata = true;
            all_txs_empty_logs_and_inner = false;
        }

        let mslice = &borrowed.message_bytes
            [row.message_offset as usize..(row.message_offset + row.message_len) as usize];
        let dslice = &borrowed.metadata_bytes
            [row.metadata_offset as usize..(row.metadata_offset + row.metadata_len) as usize];

        if is_vote_lane {
            scratch.frame0.vote_bitmap[ti >> 3] |= 1u8 << (ti & 7);
            scratch.frame0.vote_sig_counts.push(row.signature_count);
            vote_sig_count_total += u32::from(row.signature_count);
            encode_v6_vote_tx_pass_b(
                ti,
                &row,
                mslice,
                dslice,
                meta_span,
                options,
                compact_vote_lid,
                &mut has_incomplete_metadata,
                &mut all_txs_empty_logs_and_inner,
                scratch,
                read_cfg,
                write_cfg,
            )?;
        } else {
            scratch.frame0.main_sig_counts.push(row.signature_count);
            main_sig_count_total += u32::from(row.signature_count);
            encode_v6_main_tx_pass_b(
                ti,
                &row,
                mslice,
                dslice,
                meta_span,
                k_main,
                options,
                compact_cb_lid,
                compact_sys_lid,
                compact_vote_lid,
                &mut has_incomplete_metadata,
                &mut all_txs_empty_logs_and_inner,
                scratch,
                read_cfg,
                write_cfg,
            )?;
        }
    }

    if options.mark_empty_logs_and_inner_ix_gap && all_txs_empty_logs_and_inner {
        has_incomplete_metadata = true;
    }

    // ---------------- Finalize F1a, F1b, F2 (flipped!), F3, C, F0 ----------------
    // 1. F1a (elided if main_tx_count == 0)
    if main_tx_count > 0 {
        scratch.frame1a_bytes.reserve(
            scratch.main_tx_flags.len() * 2
                + 8
                + scratch.f1a_accounts_arena.len()
                + scratch.f1a_exec_meta_arena.len(),
        );
        for &fl in &scratch.main_tx_flags {
            scratch.frame1a_bytes.extend_from_slice(&fl.to_le_bytes());
        }
        write_u32(
            &mut scratch.frame1a_bytes,
            scratch.f1a_accounts_arena.len() as u32,
        );
        scratch
            .frame1a_bytes
            .extend_from_slice(&scratch.f1a_accounts_arena);
        scratch
            .frame1a_bytes
            .extend_from_slice(&scratch.f1a_exec_meta_arena);
    }

    // 2. F1b (already accumulated directly in scratch.frame1b_bytes; empty if main_tx_count == 0)
    debug_assert!(main_tx_count > 0 || scratch.frame1b_bytes.is_empty());

    // 3. F2 (flipped: [state_len][state_arena][block_rewards_bytes]; elided iff BOTH are empty!)
    let (rewards_kind, reward_count, emit_rewards_tail) = match header.rewards.as_ref() {
        None => (ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE, 0u64, false),
        Some(rw) if rw.decoded.is_empty() => (
            ARCHIVE_V3_SLOT_OFFSETS_REWARDS_EMPTY,
            0u64,
            rw.num_partitions.is_some(),
        ),
        Some(rw) => (
            ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY,
            rw.decoded.len() as u64,
            true,
        ),
    };
    if !scratch.main_state_arena.is_empty() || emit_rewards_tail {
        write_u32(
            &mut scratch.frame2_bytes,
            scratch.main_state_arena.len() as u32,
        );
        scratch
            .frame2_bytes
            .extend_from_slice(&scratch.main_state_arena);
        if emit_rewards_tail {
            let rw = header.rewards.as_ref().unwrap();
            scratch.mapped_rewards.clear();
            scratch.mapped_rewards.reserve(rw.decoded.len());
            for r in &rw.decoded {
                let eid = remap_to_epoch_id(r.pubkey, remap)?;
                let lid = scratch.id_to_local.get(eid).ok_or_else(|| {
                    format!("reward pubkey epoch id {eid} missing from local table")
                })?;
                let mut r2 = r.clone();
                r2.pubkey = CompactPubkey::Id(lid);
                scratch.mapped_rewards.push(r2);
            }
            let mapped = ArchiveV2HotRewards {
                num_partitions: rw.num_partitions,
                decoded: std::mem::take(&mut scratch.mapped_rewards),
            };
            wincode::config::serialize_into(&mut scratch.frame2_bytes, &mapped, write_cfg)
                .map_err(|e| format!("encode BZV3 v6 Frame 2 block_rewards: {e}"))?;
            scratch.mapped_rewards = mapped.decoded;
        }
    }

    // 4. F3 (already accumulated directly in scratch.frame3_bytes; empty if no main tx has trace!)

    // 5. Dedicated Consensus Frame `C` (elided iff no consensus meta AND no vote lane!)
    let has_consensus_meta =
        borrowed.consensus_block_id.is_some() || !borrowed.block_markers.is_empty();
    if has_consensus_meta || has_vote_lane {
        let mut c_flags = 0u8;
        if borrowed.consensus_block_id.is_some() {
            c_flags |= C_FLAG_HAS_CONSENSUS_BLOCK_ID;
        }
        if !borrowed.block_markers.is_empty() {
            c_flags |= C_FLAG_HAS_BLOCK_MARKERS;
        }
        if has_vote_lane {
            c_flags |= C_FLAG_HAS_VOTE_LANE;
        }
        scratch.frame_c_bytes.push(c_flags);
        if let Some(cbid) = borrowed.consensus_block_id {
            scratch.frame_c_bytes.extend_from_slice(&cbid);
        }
        if !borrowed.block_markers.is_empty() {
            write_u32(
                &mut scratch.frame_c_bytes,
                borrowed.block_markers.len() as u32,
            );
            for m in borrowed.block_markers.iter() {
                write_u32(&mut scratch.frame_c_bytes, m.len() as u32);
                scratch.frame_c_bytes.extend_from_slice(m);
            }
        }
        if has_vote_lane {
            for &fl in &scratch.vote_tx_flags {
                scratch.frame_c_bytes.extend_from_slice(&fl.to_le_bytes());
            }
            write_u32(
                &mut scratch.frame_c_bytes,
                scratch.vote_msgs_arena.len() as u32,
            );
            scratch
                .frame_c_bytes
                .extend_from_slice(&scratch.vote_msgs_arena);
            write_u32(
                &mut scratch.frame_c_bytes,
                scratch.vote_state_arena.len() as u32,
            );
            scratch
                .frame_c_bytes
                .extend_from_slice(&scratch.vote_state_arena);
            scratch
                .frame_c_bytes
                .extend_from_slice(&scratch.vote_trace_arena);
        }
    }

    // 6. Finalize Frame 0 `v6`!
    scratch.frame0.slot = header.slot;
    scratch.frame0.f0_flags = if has_vote_lane {
        F0_V6_FLAG_HAS_VOTE_LANE
    } else {
        0
    };
    scratch.frame0.main_tx_count = main_tx_count;
    scratch.frame0.vote_tx_count = vote_tx_count;
    scratch.frame0.main_program_lids.sort_unstable();
    scratch
        .frame0
        .block_blockhash_ids
        .extend(scratch.bh_id_set.iter().copied());
    scratch.frame0.block_blockhash_ids.sort_unstable();
    scratch
        .frame0
        .block_vote_refs
        .extend(
            scratch
                .vote_refs
                .iter()
                .map(|(&block_id, &presence_mask)| CompactVoteRef {
                    block_id,
                    presence_mask,
                }),
        );
    scratch
        .frame0
        .block_vote_refs
        .sort_unstable_by_key(|v| v.block_id);
    encode_v6_frame0_into(&scratch.frame0, &mut scratch.frame0_bytes)?;

    Ok(V6EncodedBlockSummary {
        slot: header.slot,
        parent_slot: header.parent_slot,
        block_time: header.block_time,
        block_height: header.block_height,
        rewards_kind,
        has_vote_lane,
        has_consensus_meta,
        has_incomplete_metadata,
        has_vote_refs: !scratch.frame0.block_vote_refs.is_empty(),
        main_tx_count,
        vote_tx_count,
        main_sig_count: main_sig_count_total,
        vote_sig_count: vote_sig_count_total,
        reward_count,
        msg_source_bytes: borrowed.message_bytes.len() as u64,
        meta_source_bytes: borrowed.metadata_bytes.len() as u64,
    })
}

/// Encode a single Main-Lane transaction in Pass B into `F1a` SoA, `F1b`, `F2`, and `F3`.
#[allow(clippy::too_many_arguments)]
fn encode_v6_main_tx_pass_b(
    ti: usize,
    row: &ArchiveV2HotTxRow,
    mslice: &[u8],
    dslice: &[u8],
    meta_span: V6TxPassAMeta,
    k_main: u32,
    options: V3EncodeOptions<'_>,
    compact_cb_lid: u32,
    compact_sys_lid: u32,
    compact_vote_lid: u32,
    has_incomplete_metadata: &mut bool,
    all_txs_empty_logs_and_inner: &mut bool,
    scratch: &mut V6EncodeScratch,
    read_cfg: ReadCfg,
    write_cfg: impl wincode::config::Config + Copy,
) -> Result<(), String> {
    let remap = options.pubkey_remap;
    let is_raw_tx = (row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0;
    let has_meta = (row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0;
    let is_raw_meta = (row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK) != 0;

    scratch.all_keys.clear();
    scratch.top_prog_idxs.clear();
    scratch.tx_luts.clear();
    scratch.tx_lut_idxs.clear();

    let mut tx_kind = 0u8;
    let mut tx_hdr = [0u8; 3];
    let mut expected_w_len = 0usize;
    let mut expected_r_len = 0usize;
    let mut has_compact_vote = false;
    let mut fee_meta = V5F1aFeeMeta::default();
    let mut tx_pred = V5TxFrame1Predict::default();

    if !is_raw_tx {
        let mut r = mslice;
        let mut nm = false;
        let variant = read_u32_track(&mut r, &mut nm)?;
        tx_kind = variant as u8;
        let header = read_message_header(&mut r)?;
        tx_hdr = [
            header.num_required_signatures,
            header.num_readonly_signed_accounts,
            header.num_readonly_unsigned_accounts,
        ];
        if row.signature_count != header.num_required_signatures {
            return Err(format!(
                "tx {ti} signature_count {} != header.num_required_signatures {}",
                row.signature_count, header.num_required_signatures
            ));
        }

        let mut explicit_cu_limit: Option<u32> = None;
        let mut cu_price: Option<u64> = None;
        if variant == 2 {
            let cfg_start = r;
            let cfg = match <CompactTransactionConfig as SchemaRead<StrictCfg>>::get(&mut r) {
                Ok(c) => c,
                Err(_) => {
                    r = cfg_start;
                    nm = true;
                    <CompactTransactionConfig as SchemaRead<ReadCfg>>::get(&mut r)
                        .map_err(|e| format!("tx {ti} decode V1 config: {e}"))?
                }
            };
            explicit_cu_limit = cfg.compute_unit_limit;
            cu_price = cfg.priority_fee;
            write_v5_f1b_v1_rem_config(&cfg, &mut scratch.frame1b_bytes);
        }

        let key_count = read_seq_len_track::<CompactPubkey>(&mut r, &mut nm)?;
        if key_count > MAX_SOLANA_TX_KEYS {
            return Err(format!("tx {ti} static key_count {key_count} > 256"));
        }
        scratch.all_keys.reserve(key_count);
        for _ in 0..key_count {
            let eid = remap_to_epoch_id(read_cpk_track(&mut r, &mut nm)?, remap)?;
            let lid = scratch
                .id_to_local
                .get(eid)
                .filter(|&l| l >= 1 && l <= k_main)
                .ok_or_else(|| format!("tx {ti} static key {eid} missing from 7a"))?;
            scratch.all_keys.push(CompactPubkey::Id(lid));
        }

        // Recent blockhash -> F1b
        let rbh_start = r;
        match read_u32_track(&mut r, &mut nm)? {
            0 => {
                let mut id = read_i32_track(&mut r, &mut nm)?;
                if options.recent_blockhash_shift != 0 && id >= 0 {
                    id += options.recent_blockhash_shift;
                }
                scratch.bh_id_set.insert(id);
                if options.recent_blockhash_shift != 0 || nm {
                    scratch.frame1b_bytes.push(0);
                    write_i32(&mut scratch.frame1b_bytes, id);
                } else {
                    scratch
                        .frame1b_bytes
                        .extend_from_slice(&rbh_start[..rbh_start.len() - r.len()]);
                }
            }
            1 => {
                let hash = read_fixed32(&mut r)?;
                scratch.frame1b_bytes.push(1);
                scratch.frame1b_bytes.extend_from_slice(&hash);
            }
            other => return Err(format!("tx {ti} invalid rbh tag {other}")),
        }

        // Instructions -> outer_progs to F1a exec_meta, (accounts, data) to F1b!
        let ix_count = read_seq_len_track::<u8>(&mut r, &mut nm)?;
        scratch.top_prog_idxs.reserve(ix_count);
        let mut cb_ix_count = 0u32;
        let mut non_cb_ix_count = 0u32;
        let mut vote_ix_count = 0u32;
        let mut system_ix_count = 0u32;
        let is_v1 = variant == 2;
        let compact_any = compact_cb_lid != 0 || compact_sys_lid != 0 || compact_vote_lid != 0;

        for _ in 0..ix_count {
            let prog_idx = read_u8(&mut r)?;
            scratch.top_prog_idxs.push(prog_idx);
            let ix_body_start = r;
            let _accts = read_byte_slice_track(&mut r, &mut nm)?;
            let accts_len = ix_body_start.len() - r.len();
            let data_tag = read_u32_track(&mut r, &mut nm)?;
            let mut emitted_custom = false;
            match data_tag {
                0 => {
                    let raw = read_byte_slice_track(&mut r, &mut nm)?;
                    if compact_any
                        && let Some(&CompactPubkey::Id(prog_lid)) =
                            scratch.all_keys.get(usize::from(prog_idx))
                    {
                        if prog_lid == compact_cb_lid {
                            if let Some(cb) =
                                crate::v2::try_compact_compute_budget_instruction_data(raw)
                            {
                                cb_ix_count += 1;
                                scratch
                                    .frame1b_bytes
                                    .extend_from_slice(&ix_body_start[..accts_len]);
                                if !is_v1 {
                                    match cb {
                                        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(u)
                                            if explicit_cu_limit.is_none() =>
                                        {
                                            explicit_cu_limit = Some(u);
                                            scratch.frame1b_bytes.push(3);
                                            scratch.frame1b_bytes.push(2);
                                            emitted_custom = true;
                                        }
                                        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(p)
                                            if cu_price.is_none() =>
                                        {
                                            cu_price = Some(p);
                                            scratch.frame1b_bytes.push(3);
                                            scratch.frame1b_bytes.push(3);
                                            emitted_custom = true;
                                        }
                                        _ => {
                                            crate::v2::write_compact_compute_budget_ix_wincode_leb128(
                                                &cb,
                                                &mut scratch.frame1b_bytes,
                                            );
                                            emitted_custom = true;
                                        }
                                    }
                                } else {
                                    crate::v2::write_compact_compute_budget_ix_wincode_leb128(
                                        &cb,
                                        &mut scratch.frame1b_bytes,
                                    );
                                    emitted_custom = true;
                                }
                            } else {
                                non_cb_ix_count += 1;
                            }
                        } else if prog_lid == compact_sys_lid {
                            let mark = scratch.frame1b_bytes.len();
                            scratch
                                .frame1b_bytes
                                .extend_from_slice(&ix_body_start[..accts_len]);
                            if crate::v2::try_write_compact_system_ix_wincode_leb128(
                                raw,
                                &mut scratch.frame1b_bytes,
                            ) {
                                non_cb_ix_count += 1;
                                system_ix_count += 1;
                                emitted_custom = true;
                            } else {
                                scratch.frame1b_bytes.truncate(mark);
                                non_cb_ix_count += 1;
                            }
                        } else if prog_lid == compact_vote_lid {
                            let mark = scratch.frame1b_bytes.len();
                            scratch
                                .frame1b_bytes
                                .extend_from_slice(&ix_body_start[..accts_len]);
                            // Emits inline Raw/Zero vote hashes (never Block refs -> G1 safe!)
                            if crate::v2::try_write_compact_vote_ix_wincode_leb128(
                                raw,
                                &mut scratch.frame1b_bytes,
                            ) {
                                has_compact_vote = true;
                                non_cb_ix_count += 1;
                                vote_ix_count += 1;
                                emitted_custom = true;
                            } else {
                                scratch.frame1b_bytes.truncate(mark);
                                non_cb_ix_count += 1;
                            }
                        } else {
                            non_cb_ix_count += 1;
                        }
                    } else {
                        non_cb_ix_count += 1;
                    }
                }
                1 | 2 => {
                    non_cb_ix_count += 1;
                    let _ = read_byte_slice_track(&mut r, &mut nm)?;
                }
                3 => {
                    cb_ix_count += 1;
                    match read_u32_track(&mut r, &mut nm)? {
                        0 => {}
                        1 | 4 => {
                            let _ = read_u32_track(&mut r, &mut nm)?;
                        }
                        2 => {
                            let u = read_u32_track(&mut r, &mut nm)?;
                            if !is_v1 && explicit_cu_limit.is_none() {
                                explicit_cu_limit = Some(u);
                                scratch
                                    .frame1b_bytes
                                    .extend_from_slice(&ix_body_start[..accts_len]);
                                scratch.frame1b_bytes.push(3);
                                scratch.frame1b_bytes.push(2);
                                emitted_custom = true;
                            }
                        }
                        3 => {
                            let p = read_u64_track(&mut r, &mut nm)?;
                            if !is_v1 && cu_price.is_none() {
                                cu_price = Some(p);
                                scratch
                                    .frame1b_bytes
                                    .extend_from_slice(&ix_body_start[..accts_len]);
                                scratch.frame1b_bytes.push(3);
                                scratch.frame1b_bytes.push(3);
                                emitted_custom = true;
                            }
                        }
                        other => return Err(format!("tx {ti} invalid cb variant {other}")),
                    }
                }
                4 => {
                    non_cb_ix_count += 1;
                    system_ix_count += 1;
                    skip_system_instruction(&mut r, &mut nm)?;
                }
                5 | 6 | 7 | 8 => {
                    // Main-Lane compact vote instruction: MUST NOT contain ArchiveV2VoteHashRef::Block!
                    has_compact_vote = true;
                    non_cb_ix_count += 1;
                    vote_ix_count += 1;
                    let h0 = skip_vote_state_update(&mut r, &mut nm)?;
                    if matches!(h0, ArchiveV2VoteHashRef::Block(_)) {
                        return Err(format!(
                            "BZV3 v6 Main Lane tx {ti} forbids ArchiveV2VoteHashRef::Block (G1 must keep Main-Lane vote hashes Raw/Zero)"
                        ));
                    }
                    if data_tag == 6 || data_tag == 7 {
                        let h1 = read_vote_hash_ref(&mut r, &mut nm)?;
                        if matches!(h1, ArchiveV2VoteHashRef::Block(_)) {
                            return Err(format!(
                                "BZV3 v6 Main Lane tx {ti} forbids ArchiveV2VoteHashRef::Block"
                            ));
                        }
                    } else if data_tag == 8 {
                        let h1 = read_vote_hash_ref(&mut r, &mut nm)?;
                        let h2 = read_vote_hash_ref(&mut r, &mut nm)?;
                        if matches!(h1, ArchiveV2VoteHashRef::Block(_))
                            || matches!(h2, ArchiveV2VoteHashRef::Block(_))
                        {
                            return Err(format!(
                                "BZV3 v6 Main Lane tx {ti} forbids ArchiveV2VoteHashRef::Block"
                            ));
                        }
                    }
                }
                other => return Err(format!("tx {ti} invalid ix tag {other}")),
            }
            if !emitted_custom {
                scratch
                    .frame1b_bytes
                    .extend_from_slice(&ix_body_start[..ix_body_start.len() - r.len()]);
            }
        }

        // V0 address table lookups -> saved for F1a single-pass per-LUT emission!
        if variant == 1 {
            let lut_count = read_seq_len_track::<CompactPubkey>(&mut r, &mut nm)?;
            for _ in 0..lut_count {
                let eid = remap_to_epoch_id(read_cpk_track(&mut r, &mut nm)?, remap)?;
                let lid = scratch
                    .id_to_local
                    .get(eid)
                    .filter(|&l| l >= 1 && l <= k_main)
                    .ok_or_else(|| format!("tx {ti} LUT key {eid} missing from 7a"))?;
                let w_idxs = read_byte_slice_track(&mut r, &mut nm)?;
                let r_idxs = read_byte_slice_track(&mut r, &mut nm)?;
                expected_w_len += w_idxs.len();
                expected_r_len += r_idxs.len();
                let w_start = scratch.tx_lut_idxs.len() as u32;
                scratch.tx_lut_idxs.extend_from_slice(w_idxs);
                let r_start = scratch.tx_lut_idxs.len() as u32;
                scratch.tx_lut_idxs.extend_from_slice(r_idxs);
                scratch.tx_luts.push((
                    CompactPubkey::Id(lid),
                    w_start,
                    w_idxs.len() as u32,
                    r_start,
                    r_idxs.len() as u32,
                ));
            }
        }
        if !r.is_empty() {
            return Err(format!("tx {ti} trailing message bytes"));
        }

        fee_meta = V5F1aFeeMeta::from_tx_stats(
            tx_kind,
            explicit_cu_limit,
            cu_price,
            cb_ix_count,
            non_cb_ix_count,
            vote_ix_count,
            system_ix_count,
        );
        tx_pred = V5TxFrame1Predict::from_v5_f1a(
            tx_hdr[0], tx_hdr[1], tx_hdr[2], key_count, ix_count, fee_meta,
        );
    } else {
        write_u32(&mut scratch.frame1b_bytes, mslice.len() as u32);
        scratch.frame1b_bytes.extend_from_slice(mslice);
    }

    let mut out_flags = row.flags;
    if options.canonicalize_v3_tx_flags && !is_raw_tx {
        if has_compact_vote {
            out_flags |= ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX;
        } else {
            out_flags &= !ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX;
        }
    }
    scratch.main_tx_flags.push(out_flags as u16);

    if !has_meta || is_raw_meta {
        emit_v6_f1a_main_entry(scratch, is_raw_tx, tx_kind, tx_hdr, fee_meta, 0);
        if !is_raw_tx {
            for i in 0..scratch.top_prog_idxs.len() {
                if let Some(&CompactPubkey::Id(lid)) =
                    scratch.all_keys.get(usize::from(scratch.top_prog_idxs[i]))
                {
                    scratch.record_main_prog_lid(lid);
                }
            }
        }
        if has_meta && is_raw_meta {
            write_u32(&mut scratch.main_state_arena, dslice.len() as u32);
            scratch.main_state_arena.extend_from_slice(dslice);
        }
        return Ok(());
    }

    // Parse metadata fast
    let parsed = parse_v6_meta_fast(dslice, meta_span, k_main, remap, scratch)?;
    let has_loaded = !scratch.loaded_w.is_empty() || !scratch.loaded_r.is_empty();
    let has_tok = !scratch.pre_tb.is_empty() || !scratch.post_tb.is_empty();
    if options.canonicalize_v3_tx_flags {
        if ((out_flags & ARCHIVE_V2_TX_FLAG_HAS_RETURN_DATA) != 0) != parsed.rd_raw.is_some() {
            return Err(format!(
                "tx {ti} HAS_RETURN_DATA flag disagrees with metadata"
            ));
        }
        let has_logs = parsed.logs_raw.first() == Some(&1);
        if ((out_flags & ARCHIVE_V2_TX_FLAG_HAS_LOGS) != 0) != has_logs {
            return Err(format!("tx {ti} HAS_LOGS flag disagrees with metadata"));
        }
        let has_inner = parsed.inner_raw.first() == Some(&1);
        if ((out_flags & ARCHIVE_V2_TX_FLAG_HAS_INNER_IX) != 0) != has_inner {
            return Err(format!("tx {ti} HAS_INNER_IX flag disagrees with metadata"));
        }
        if ((out_flags & ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES) != 0) != has_tok {
            return Err(format!(
                "tx {ti} HAS_TOKEN_BALANCES flag disagrees with metadata"
            ));
        }
        if ((out_flags & ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES) != 0) != has_loaded {
            return Err(format!(
                "tx {ti} HAS_LOADED_ADDRESSES flag disagrees with metadata"
            ));
        }
        if ((out_flags & ARCHIVE_V2_TX_FLAG_HAS_ERROR) != 0) != parsed.err_raw.is_some() {
            return Err(format!("tx {ti} HAS_ERROR flag disagrees with metadata"));
        }
    }

    // Determine single-pass per-LUT `AltCache` prediction (`loaded_mode`) BEFORE extending `all_keys`!
    let loaded_mode = if is_raw_tx {
        3u8
    } else if !has_loaded {
        0u8
    } else {
        scratch.alt_local_new.clear();
        let mut can_predict = tx_kind == 1
            && scratch.loaded_w.len() == expected_w_len
            && scratch.loaded_r.len() == expected_r_len;
        if can_predict {
            let mut w_cur = 0usize;
            let mut r_cur = 0usize;
            'lut_check: for &(alt_pk, w_start, w_len, r_start, r_len) in &scratch.tx_luts {
                let w_idxs = &scratch.tx_lut_idxs[w_start as usize..(w_start + w_len) as usize];
                let r_idxs = &scratch.tx_lut_idxs[r_start as usize..(r_start + r_len) as usize];
                for &idx in w_idxs {
                    let actual = scratch.loaded_w[w_cur];
                    w_cur += 1;
                    if let Some(cached) = scratch.main_alt_cache.get(alt_pk, idx) {
                        if cached != actual {
                            can_predict = false;
                            break 'lut_check;
                        }
                    } else if let Some(&(_, _, prev)) = scratch
                        .alt_local_new
                        .iter()
                        .find(|&&(p, i, _)| p == alt_pk && i == idx)
                    {
                        if prev != actual {
                            can_predict = false;
                            break 'lut_check;
                        }
                    } else {
                        scratch.alt_local_new.push((alt_pk, idx, actual));
                    }
                }
                for &idx in r_idxs {
                    let actual = scratch.loaded_r[r_cur];
                    r_cur += 1;
                    if let Some(cached) = scratch.main_alt_cache.get(alt_pk, idx) {
                        if cached != actual {
                            can_predict = false;
                            break 'lut_check;
                        }
                    } else if let Some(&(_, _, prev)) = scratch
                        .alt_local_new
                        .iter()
                        .find(|&&(p, i, _)| p == alt_pk && i == idx)
                    {
                        if prev != actual {
                            can_predict = false;
                            break 'lut_check;
                        }
                    } else {
                        scratch.alt_local_new.push((alt_pk, idx, actual));
                    }
                }
            }
        }
        if can_predict { 1u8 } else { 2u8 }
    };

    let total_keys = scratch.all_keys.len() + scratch.loaded_w.len() + scratch.loaded_r.len();
    if total_keys > MAX_SOLANA_TX_KEYS {
        return Err(format!("tx {ti} total keys {total_keys} exceeds 256"));
    }

    // Emit F1a SoA entry (`accounts_arena` + `exec_meta_arena`), committing `main_alt_cache` inline!
    emit_v6_f1a_main_entry(scratch, is_raw_tx, tx_kind, tx_hdr, fee_meta, loaded_mode);

    // Extend `all_keys` with loaded addresses
    scratch.all_keys.extend_from_slice(&scratch.loaded_w);
    scratch.all_keys.extend_from_slice(&scratch.loaded_r);

    // Record Main-Lane invoked programs (top-level + CPI) in `main_program_lids`
    if !is_raw_tx {
        for i in 0..scratch.top_prog_idxs.len() {
            if let Some(&CompactPubkey::Id(lid)) =
                scratch.all_keys.get(usize::from(scratch.top_prog_idxs[i]))
            {
                scratch.record_main_prog_lid(lid);
            }
        }
        for ci in meta_span.cpi_start as usize..meta_span.cpi_end as usize {
            let p_idx = scratch.block_cpi_prog_idxs[ci] as usize;
            if let Some(&CompactPubkey::Id(lid)) = scratch.all_keys.get(p_idx) {
                scratch.record_main_prog_lid(lid);
            }
        }
    }

    // Frame 3 (Main Lane Trace)
    // Solana fees-only pre-execution failures (`err: Some(_)`, `inner_instructions: None`,
    // `logs: None`) never ran BPF/CPI and therefore have complete Frame-0 metadata!
    let is_fees_only_failed = parsed.err_raw.is_some()
        && parsed.inner_raw.first() == Some(&0)
        && parsed.logs_raw.first() == Some(&0);
    if parsed.inner_raw.first() == Some(&0) && !is_fees_only_failed {
        *has_incomplete_metadata = true;
    }
    if options.mark_absent_logs_incomplete
        && parsed.logs_raw.first() == Some(&0)
        && !is_fees_only_failed
    {
        *has_incomplete_metadata = true;
    }
    if *all_txs_empty_logs_and_inner {
        let inner_empty = parsed.inner_raw == [0] || parsed.inner_raw == [1, 0];
        let logs_empty = parsed.logs_raw == [0]
            || (parsed.logs_raw.len() >= 2 && parsed.logs_raw[0] == 1 && parsed.logs_raw[1] == 0);
        if !inner_empty || !logs_empty {
            *all_txs_empty_logs_and_inner = false;
        }
    }
    scratch.top_prog_lids.clear();
    if !is_raw_tx {
        for &p_idx in &scratch.top_prog_idxs {
            let lid = match scratch.all_keys.get(usize::from(p_idx)) {
                Some(&CompactPubkey::Id(id)) => id,
                _ => 0,
            };
            scratch.top_prog_lids.push(lid);
        }
    }
    scratch.key_matcher.reset_lazy();
    encode_v5_inner_instructions(
        parsed.inner_raw,
        &scratch.all_keys,
        &scratch.tx_keys_32,
        &mut scratch.key_matcher,
        &mut scratch.patches,
        &mut scratch.cpi_trace,
        &mut scratch.frame3_bytes,
    )
    .map_err(|e| format!("encode BZV3 v6 F3 tx {ti} inner_instructions: {e}"))?;
    scratch
        .log_state
        .reset(tx_pred.cu_limit, parsed.compute_units_consumed);
    let id_map = &scratch.id_to_local;
    encode_v5_logs(
        parsed.logs_raw,
        &scratch.all_keys,
        &scratch.tx_keys_32,
        &scratch.top_prog_lids,
        &scratch.cpi_trace,
        &mut scratch.log_state,
        &mut scratch.key_matcher,
        &mut scratch.patches,
        &mut scratch.frame3_bytes,
        |pk| {
            let eid = remap_to_epoch_id(pk, remap)?;
            id_map
                .get(eid)
                .filter(|&l| l >= 1 && l <= k_main)
                .map(CompactPubkey::Id)
                .ok_or_else(|| format!("tx {ti} log pubkey {eid} missing from 7a"))
        },
    )
    .map_err(|e| format!("encode BZV3 v6 F3 tx {ti} logs: {e}"))?;

    // Frame 2 (Main Lane State into `scratch.main_state_arena`)
    encode_v6_state_tx(
        ti, k_main, is_raw_tx, tx_pred, parsed, remap, false, scratch, read_cfg, write_cfg,
    )
}

/// Emit `accounts_arena` + `exec_meta_arena` entries for one Main-Lane transaction in `BZV3 v6`.
fn emit_v6_f1a_main_entry(
    scratch: &mut V6EncodeScratch,
    is_raw_tx: bool,
    tx_kind: u8,
    tx_hdr: [u8; 3],
    fee_meta: V5F1aFeeMeta,
    loaded_mode: u8,
) {
    // 1. accounts_arena
    if is_raw_tx {
        scratch.f1a_accounts_arena.push(3u8 << 2);
        return;
    }
    let static_len = scratch.all_keys.len();
    let inline_static: u8 = if static_len < 15 {
        static_len as u8
    } else {
        15
    };
    let acct_tag = (tx_kind & 0x03) | ((loaded_mode & 0x03) << 2) | (inline_static << 4);
    scratch.f1a_accounts_arena.push(acct_tag);
    if inline_static == 15 {
        write_u32(&mut scratch.f1a_accounts_arena, static_len as u32);
    }
    for &pk in &scratch.all_keys {
        write_cpk(&mut scratch.f1a_accounts_arena, pk);
    }
    if tx_kind == 1 {
        write_u32(
            &mut scratch.f1a_accounts_arena,
            scratch.tx_luts.len() as u32,
        );
        let mut w_cur = 0usize;
        let mut r_cur = 0usize;
        for &(alt_pk, w_start, w_len, r_start, r_len) in &scratch.tx_luts {
            let w_idxs = &scratch.tx_lut_idxs[w_start as usize..(w_start + w_len) as usize];
            let r_idxs = &scratch.tx_lut_idxs[r_start as usize..(r_start + r_len) as usize];
            write_cpk(&mut scratch.f1a_accounts_arena, alt_pk);
            write_u32(&mut scratch.f1a_accounts_arena, w_idxs.len() as u32);
            scratch.f1a_accounts_arena.extend_from_slice(w_idxs);
            if loaded_mode == 1 {
                for &idx in w_idxs {
                    let actual = scratch.loaded_w[w_cur];
                    w_cur += 1;
                    if scratch.main_alt_cache.get(alt_pk, idx).is_none() {
                        write_cpk(&mut scratch.f1a_accounts_arena, actual);
                        scratch.main_alt_cache.insert(alt_pk, idx, actual);
                    }
                }
            }
            write_u32(&mut scratch.f1a_accounts_arena, r_idxs.len() as u32);
            scratch.f1a_accounts_arena.extend_from_slice(r_idxs);
            if loaded_mode == 1 {
                for &idx in r_idxs {
                    let actual = scratch.loaded_r[r_cur];
                    r_cur += 1;
                    if scratch.main_alt_cache.get(alt_pk, idx).is_none() {
                        write_cpk(&mut scratch.f1a_accounts_arena, actual);
                        scratch.main_alt_cache.insert(alt_pk, idx, actual);
                    }
                }
            }
        }
    }
    if loaded_mode == 2 {
        write_cpk_vec(&mut scratch.f1a_accounts_arena, &scratch.loaded_w);
        write_cpk_vec(&mut scratch.f1a_accounts_arena, &scratch.loaded_r);
    }

    // 2. exec_meta_arena (skipped in 0 ns by Stage-2 account filters!)
    let ix_count = scratch.top_prog_idxs.len();
    let inline_ix: u8 = if ix_count < 15 { ix_count as u8 } else { 15 };
    let exec_tag = inline_ix | fee_meta.tag_high_bits();
    scratch.f1a_exec_meta_arena.push(exec_tag);
    scratch.f1a_exec_meta_arena.extend_from_slice(&tx_hdr[1..3]);
    if let Some(lim) = fee_meta.limit {
        write_u32(&mut scratch.f1a_exec_meta_arena, lim);
    }
    if let Some(price) = fee_meta.price {
        write_u64(&mut scratch.f1a_exec_meta_arena, price);
    }
    if fee_meta.cu_class == 2 || fee_meta.cu_class == 3 {
        write_u32(&mut scratch.f1a_exec_meta_arena, fee_meta.cb_ix_count);
    }
    if inline_ix == 15 {
        write_u32(&mut scratch.f1a_exec_meta_arena, ix_count as u32);
    }
    scratch
        .f1a_exec_meta_arena
        .extend_from_slice(&scratch.top_prog_idxs);
}

/// Encode a single Vote-Lane consensus vote transaction in Pass B into Frame `C` arenas.
#[allow(clippy::too_many_arguments)]
fn encode_v6_vote_tx_pass_b(
    ti: usize,
    row: &ArchiveV2HotTxRow,
    mslice: &[u8],
    dslice: &[u8],
    meta_span: V6TxPassAMeta,
    options: V3EncodeOptions<'_>,
    compact_vote_lid: u32,
    has_incomplete_metadata: &mut bool,
    all_txs_empty_logs_and_inner: &mut bool,
    scratch: &mut V6EncodeScratch,
    read_cfg: ReadCfg,
    write_cfg: impl wincode::config::Config + Copy,
) -> Result<(), String> {
    let remap = options.pubkey_remap;
    let k_tx = scratch.frame0.tx_pubkey_count() as u32;
    let has_meta = (row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0;

    scratch.all_keys.clear();
    let mut r = mslice;
    let mut nm = false;
    let variant = read_u32_track(&mut r, &mut nm)?;
    if variant != 0 {
        return Err(format!(
            "vote tx {ti} must be Legacy, got variant {variant}"
        ));
    }
    let header = read_message_header(&mut r)?;
    if row.signature_count != header.num_required_signatures
        || !(1..=2).contains(&header.num_required_signatures)
    {
        return Err(format!("vote tx {ti} invalid signature count"));
    }

    // Header tail [h1, h2]
    scratch
        .vote_msgs_arena
        .push(header.num_readonly_signed_accounts);
    scratch
        .vote_msgs_arena
        .push(header.num_readonly_unsigned_accounts);

    let key_count = read_seq_len_track::<CompactPubkey>(&mut r, &mut nm)?;
    write_u32(&mut scratch.vote_msgs_arena, key_count as u32);
    scratch.all_keys.reserve(key_count);
    for _ in 0..key_count {
        let eid = remap_to_epoch_id(read_cpk_track(&mut r, &mut nm)?, remap)?;
        let lid = scratch
            .id_to_local
            .get(eid)
            .filter(|&l| l >= 1 && l <= k_tx)
            .ok_or_else(|| format!("vote tx {ti} static key {eid} missing from 7a|7b"))?;
        scratch.all_keys.push(CompactPubkey::Id(lid));
        write_u32(&mut scratch.vote_msgs_arena, lid);
    }

    // Recent blockhash
    let rbh_start = r;
    match read_u32_track(&mut r, &mut nm)? {
        0 => {
            let mut id = read_i32_track(&mut r, &mut nm)?;
            if options.recent_blockhash_shift != 0 && id >= 0 {
                id += options.recent_blockhash_shift;
            }
            scratch.bh_id_set.insert(id);
            if options.recent_blockhash_shift != 0 || nm {
                scratch.vote_msgs_arena.push(0);
                write_i32(&mut scratch.vote_msgs_arena, id);
            } else {
                scratch
                    .vote_msgs_arena
                    .extend_from_slice(&rbh_start[..rbh_start.len() - r.len()]);
            }
        }
        1 => {
            let hash = read_fixed32(&mut r)?;
            scratch.vote_msgs_arena.push(1);
            scratch.vote_msgs_arena.extend_from_slice(&hash);
        }
        other => return Err(format!("vote tx {ti} invalid rbh tag {other}")),
    }

    // Single instruction (ix_count == 1)
    let ix_count = read_seq_len_track::<u8>(&mut r, &mut nm)?;
    if ix_count != 1 {
        return Err(format!("vote tx {ti} must have ix_count=1, got {ix_count}"));
    }
    let prog_idx = read_u8(&mut r)?;
    scratch.vote_msgs_arena.push(prog_idx);
    let ix_body_start = r;
    let _accts = read_byte_slice_track(&mut r, &mut nm)?;
    let accts_len = ix_body_start.len() - r.len();
    let data_tag = read_u32_track(&mut r, &mut nm)?;
    let mut has_compact_vote = false;
    let mut emitted_custom = false;
    match data_tag {
        0 => {
            let raw = read_byte_slice_track(&mut r, &mut nm)?;
            if compact_vote_lid != 0
                && scratch.all_keys.get(usize::from(prog_idx))
                    == Some(&CompactPubkey::Id(compact_vote_lid))
            {
                let mark = scratch.vote_msgs_arena.len();
                scratch
                    .vote_msgs_arena
                    .extend_from_slice(&ix_body_start[..accts_len]);
                if crate::v2::try_write_compact_vote_ix_wincode_leb128(
                    raw,
                    &mut scratch.vote_msgs_arena,
                ) {
                    has_compact_vote = true;
                    emitted_custom = true;
                } else {
                    scratch.vote_msgs_arena.truncate(mark);
                }
            }
        }
        2 => {
            let _raw = read_byte_slice_track(&mut r, &mut nm)?;
        }
        5 => {
            has_compact_vote = true;
            let h = skip_vote_state_update(&mut r, &mut nm)?;
            record_vote_ref(h, 1, &mut scratch.vote_refs);
        }
        6 => {
            has_compact_vote = true;
            let h = skip_vote_state_update(&mut r, &mut nm)?;
            let sw = read_vote_hash_ref(&mut r, &mut nm)?;
            record_vote_ref(h, 1, &mut scratch.vote_refs);
            record_vote_ref(sw, 1, &mut scratch.vote_refs);
        }
        7 => {
            has_compact_vote = true;
            let h = skip_vote_state_update(&mut r, &mut nm)?;
            let bid = read_vote_hash_ref(&mut r, &mut nm)?;
            record_vote_ref(h, 1, &mut scratch.vote_refs);
            record_vote_ref(bid, 2, &mut scratch.vote_refs);
        }
        8 => {
            has_compact_vote = true;
            let h = skip_vote_state_update(&mut r, &mut nm)?;
            let bid = read_vote_hash_ref(&mut r, &mut nm)?;
            let sw = read_vote_hash_ref(&mut r, &mut nm)?;
            record_vote_ref(h, 1, &mut scratch.vote_refs);
            record_vote_ref(bid, 2, &mut scratch.vote_refs);
            record_vote_ref(sw, 1, &mut scratch.vote_refs);
        }
        other => return Err(format!("vote tx {ti} unexpected ix tag {other}")),
    }
    if !emitted_custom {
        scratch
            .vote_msgs_arena
            .extend_from_slice(&ix_body_start[..ix_body_start.len() - r.len()]);
    }
    if !r.is_empty() {
        return Err(format!("vote tx {ti} trailing message bytes"));
    }

    let mut out_flags = row.flags;
    if has_compact_vote {
        out_flags |= ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX;
    } else {
        out_flags &= !ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX;
    }
    scratch.vote_tx_flags.push(out_flags as u16);

    if !has_meta {
        return Ok(());
    }

    let parsed = parse_v6_meta_fast(dslice, meta_span, k_tx, remap, scratch)?;
    let is_fees_only_failed = parsed.err_raw.is_some()
        && parsed.inner_raw.first() == Some(&0)
        && parsed.logs_raw.first() == Some(&0);
    if parsed.inner_raw.first() == Some(&0) && !is_fees_only_failed {
        *has_incomplete_metadata = true;
    }
    if options.mark_absent_logs_incomplete
        && parsed.logs_raw.first() == Some(&0)
        && !is_fees_only_failed
    {
        *has_incomplete_metadata = true;
    }
    if *all_txs_empty_logs_and_inner {
        let inner_empty = parsed.inner_raw == [0] || parsed.inner_raw == [1, 0];
        let logs_empty = parsed.logs_raw == [0]
            || (parsed.logs_raw.len() >= 2 && parsed.logs_raw[0] == 1 && parsed.logs_raw[1] == 0);
        if !inner_empty || !logs_empty {
            *all_txs_empty_logs_and_inner = false;
        }
    }

    let fee_meta = V5F1aFeeMeta {
        kind: 0,
        limit: None,
        price: None,
        cu_class: if has_compact_vote { 1 } else { 0 },
        cb_ix_count: 0,
    };
    let tx_pred = V5TxFrame1Predict::from_v5_f1a(
        header.num_required_signatures,
        header.num_readonly_signed_accounts,
        header.num_readonly_unsigned_accounts,
        key_count,
        1,
        fee_meta,
    );

    // Vote trace -> `scratch.vote_trace_arena`
    scratch.top_prog_lids.clear();
    let prog_lid = match scratch.all_keys.get(usize::from(prog_idx)) {
        Some(&CompactPubkey::Id(id)) => id,
        _ => 0,
    };
    scratch.top_prog_lids.push(prog_lid);
    scratch.key_matcher.reset_lazy();
    encode_v5_inner_instructions(
        parsed.inner_raw,
        &scratch.all_keys,
        &scratch.tx_keys_32,
        &mut scratch.key_matcher,
        &mut scratch.patches,
        &mut scratch.cpi_trace,
        &mut scratch.vote_trace_arena,
    )
    .map_err(|e| format!("encode BZV3 v6 Frame C vote tx {ti} inner_instructions: {e}"))?;
    scratch
        .log_state
        .reset(tx_pred.cu_limit, parsed.compute_units_consumed);
    let id_map = &scratch.id_to_local;
    encode_v5_logs(
        parsed.logs_raw,
        &scratch.all_keys,
        &scratch.tx_keys_32,
        &scratch.top_prog_lids,
        &scratch.cpi_trace,
        &mut scratch.log_state,
        &mut scratch.key_matcher,
        &mut scratch.patches,
        &mut scratch.vote_trace_arena,
        |pk| {
            let eid = remap_to_epoch_id(pk, remap)?;
            id_map
                .get(eid)
                .filter(|&l| l >= 1 && l <= k_tx)
                .map(CompactPubkey::Id)
                .ok_or_else(|| format!("vote tx {ti} log pubkey {eid} missing from 7a|7b"))
        },
    )
    .map_err(|e| format!("encode BZV3 v6 Frame C vote tx {ti} logs: {e}"))?;

    // Vote state -> `scratch.vote_state_arena` (using strictly isolated `vote_sol_state`!)
    encode_v6_state_tx(
        ti, k_tx, false, tx_pred, parsed, remap, true, scratch, read_cfg, write_cfg,
    )
}

struct ScannedV6Meta<'a> {
    err_raw: Option<&'a [u8]>,
    err_nm: bool,
    fee: u64,
    inner_raw: &'a [u8],
    logs_raw: &'a [u8],
    rewards_raw: Option<&'a [u8]>,
    rd_raw: Option<&'a [u8]>,
    compute_units_consumed: Option<u64>,
    cost_units: Option<u64>,
}

fn parse_v6_meta_fast<'a>(
    dslice: &'a [u8],
    span: V6TxPassAMeta,
    max_lid: u32,
    remap: V3PubkeyRemap<'_>,
    scratch: &mut V6EncodeScratch,
) -> Result<ScannedV6Meta<'a>, String> {
    if dslice.len() > MAX_RECORD_BYTES {
        return Err("metadata exceeds MAX_RECORD_BYTES".into());
    }
    scratch.pre_balances.clear();
    scratch.post_balances.clear();
    scratch.pre_tb.clear();
    scratch.post_tb.clear();
    scratch.loaded_w.clear();
    scratch.loaded_r.clear();

    let mut r = dslice;
    let mut nm = false;
    let mut err_nm = false;
    let err_raw = match read_u8(&mut r)? {
        0 => None,
        1 => {
            let s = r;
            skip_compact_tx_error(&mut r, &mut err_nm)?;
            Some(&s[..s.len() - r.len()])
        }
        t => return Err(format!("invalid err tag {t}")),
    };
    let fee = read_u64_track(&mut r, &mut nm)?;
    let pre_n = read_seq_len_track::<u64>(&mut r, &mut nm)?;
    scratch.pre_balances.reserve(pre_n);
    for _ in 0..pre_n {
        scratch.pre_balances.push(read_u64_track(&mut r, &mut nm)?);
    }
    let post_n = read_seq_len_track::<u64>(&mut r, &mut nm)?;
    scratch.post_balances.reserve(post_n);
    for _ in 0..post_n {
        scratch.post_balances.push(read_u64_track(&mut r, &mut nm)?);
    }

    let inner_start = dslice.len() - r.len();
    let inner_raw = dslice
        .get(inner_start..span.inner_end as usize)
        .ok_or("Pass A inner_end out of bounds")?;
    let logs_raw = dslice
        .get(span.inner_end as usize..span.logs_end as usize)
        .ok_or("Pass A logs_end out of bounds")?;
    r = &dslice[span.logs_end as usize..];

    let map_pk = |pk: CompactPubkey, id_map: &DenseIdLookup| -> Result<CompactPubkey, String> {
        let eid = remap_to_epoch_id(pk, remap)?;
        id_map
            .get(eid)
            .filter(|&l| l >= 1 && l <= max_lid)
            .map(CompactPubkey::Id)
            .ok_or_else(|| format!("meta pubkey {eid} missing from lane local table"))
    };

    for side in 0..2 {
        let n = read_seq_len_track::<CompactTokenBalance>(&mut r, &mut nm)?;
        let dst = if side == 0 {
            &mut scratch.pre_tb
        } else {
            &mut scratch.post_tb
        };
        dst.reserve(n);
        for _ in 0..n {
            let mut tb = read_token_balance_track(&mut r, &mut nm)?;
            if let Some(m) = tb.mint {
                tb.mint = Some(map_pk(m, &scratch.id_to_local)?);
            }
            if let Some(o) = tb.owner {
                tb.owner = Some(map_pk(o, &scratch.id_to_local)?);
            }
            if let Some(p) = tb.program_id {
                tb.program_id = Some(map_pk(p, &scratch.id_to_local)?);
            }
            dst.push(tb);
        }
    }

    let rw_start = r;
    let mut rw_nm = false;
    let rw_count = skip_rewards(&mut r, &mut rw_nm, remap, None)?;
    let rewards_raw = (rw_count > 0).then(|| &rw_start[..rw_start.len() - r.len()]);

    let lw_n = read_seq_len_track::<CompactPubkey>(&mut r, &mut nm)?;
    scratch.loaded_w.reserve(lw_n);
    for _ in 0..lw_n {
        scratch.loaded_w.push(map_pk(
            read_cpk_track(&mut r, &mut nm)?,
            &scratch.id_to_local,
        )?);
    }
    let lr_n = read_seq_len_track::<CompactPubkey>(&mut r, &mut nm)?;
    scratch.loaded_r.reserve(lr_n);
    for _ in 0..lr_n {
        scratch.loaded_r.push(map_pk(
            read_cpk_track(&mut r, &mut nm)?,
            &scratch.id_to_local,
        )?);
    }

    let mut rd_nm = false;
    let rd_raw = match read_u8(&mut r)? {
        0 => None,
        1 => {
            let s = r;
            let _ = read_cpk_track(&mut r, &mut rd_nm)?;
            let _ = read_byte_slice_track(&mut r, &mut rd_nm)?;
            Some(&s[..s.len() - r.len()])
        }
        t => return Err(format!("invalid return_data tag {t}")),
    };
    let compute_units_consumed = match read_u8(&mut r)? {
        0 => None,
        1 => Some(read_u64_track(&mut r, &mut nm)?),
        t => return Err(format!("invalid CU tag {t}")),
    };
    let cost_units = match read_u8(&mut r)? {
        0 => None,
        1 => Some(read_u64_track(&mut r, &mut nm)?),
        t => return Err(format!("invalid cost_units tag {t}")),
    };
    if !r.is_empty() {
        return Err(format!("trailing {} bytes in metadata", r.len()));
    }
    Ok(ScannedV6Meta {
        err_raw,
        err_nm,
        fee,
        inner_raw,
        logs_raw,
        rewards_raw,
        rd_raw,
        compute_units_consumed,
        cost_units,
    })
}

/// Shared state-arena encoder for BOTH Main Lane (`main_sol_state` + `main_tok_state`) and
/// Vote Lane (`vote_sol_state` only — zero tokens/rewards/return_data!).
#[allow(clippy::too_many_arguments)]
fn encode_v6_state_tx(
    ti: usize,
    max_lid: u32,
    is_raw_tx: bool,
    tx_pred: V5TxFrame1Predict,
    parsed: ScannedV6Meta<'_>,
    remap: V3PubkeyRemap<'_>,
    is_vote_lane: bool,
    scratch: &mut V6EncodeScratch,
    read_cfg: ReadCfg,
    write_cfg: impl wincode::config::Config + Copy,
) -> Result<(), String> {
    let expected_fee = tx_pred.predicted_fee;
    let has_custom_fee = parsed.fee != expected_fee;

    let mut mask = 0u8;
    if parsed.err_raw.is_some() {
        mask |= META_STATE_BIT_ERR;
    }
    if has_custom_fee {
        mask |= META_STATE_BIT_CUSTOM_FEE;
    }
    if parsed.rewards_raw.is_some() {
        mask |= META_STATE_BIT_REWARDS;
    }
    if parsed.rd_raw.is_some() {
        mask |= META_STATE_BIT_RETURN_DATA;
    }
    if parsed.compute_units_consumed.is_some() {
        mask |= META_STATE_BIT_COMPUTE_UNITS;
    }
    if parsed.cost_units.is_some() {
        mask |= META_STATE_BIT_COST_UNITS;
    }

    let unique_keys = !is_raw_tx && scratch.check_all_keys_unique(max_lid as usize);

    // Borrow the lane's state arena + sol_state cleanly
    let state_arena = if is_vote_lane {
        &mut scratch.vote_state_arena
    } else {
        &mut scratch.main_state_arena
    };
    let mask_pos = state_arena.len();
    state_arena.push(0);

    // 0a. err
    if let Some(err_raw) = parsed.err_raw {
        if !parsed.err_nm {
            state_arena.extend_from_slice(err_raw);
        } else {
            let err_owned: CompactTransactionError =
                wincode::config::deserialize(err_raw, read_cfg)
                    .map_err(|e| format!("re-decode tx {ti} err: {e}"))?;
            state_arena.extend_from_slice(
                &wincode::config::serialize(&err_owned, write_cfg)
                    .map_err(|e| format!("re-encode tx {ti} err: {e}"))?,
            );
        }
    }
    // 0b. custom fee delta
    if has_custom_fee {
        write_i64(state_arena, parsed.fee.wrapping_sub(expected_fee) as i64);
    }

    // 2. SOL balances (v5 zero-sum fee-payer elision, isolated per lane!)
    {
        let sol_state = if is_vote_lane {
            &mut scratch.vote_sol_state
        } else {
            &mut scratch.main_sol_state
        };
        let can_predict_sol = unique_keys
            && scratch.pre_balances.len() == scratch.all_keys.len()
            && scratch.post_balances.len() == scratch.all_keys.len();
        if can_predict_sol {
            scratch.sol_first_vals.clear();
            scratch.sol_pre_ov.clear();
            scratch.sol_post_ch.clear();
            let mut sum_sol_delta = 0i128;
            let mut all_deltas_fit_i64 = true;
            for i in 0..scratch.all_keys.len() {
                let pk = scratch.all_keys[i];
                let pre = scratch.pre_balances[i];
                let post = scratch.post_balances[i];
                match sol_state.insert(pk, post) {
                    None => scratch.sol_first_vals.push(pre),
                    Some(prev) if prev != pre => {
                        scratch
                            .sol_pre_ov
                            .push((i as u32, pre.wrapping_sub(prev) as i64));
                    }
                    Some(_) => {}
                }
                if post != pre {
                    let diff128 = i128::from(post) - i128::from(pre);
                    sum_sol_delta += diff128;
                    if i64::try_from(diff128).is_err() {
                        all_deltas_fit_i64 = false;
                    }
                    scratch
                        .sol_post_ch
                        .push((i as u32, post.wrapping_sub(pre) as i64));
                }
            }
            let sol_zero_sum = !scratch.all_keys.is_empty()
                && all_deltas_fit_i64
                && scratch
                    .sol_post_ch
                    .first()
                    .is_some_and(|&(idx, _)| idx == 0)
                && sum_sol_delta + i128::from(parsed.fee) == 0;
            let emit_ch = if sol_zero_sum {
                &scratch.sol_post_ch[1..]
            } else {
                &scratch.sol_post_ch[..]
            };
            let ch_len = emit_ch.len();
            let mut hdr = 0u8;
            if !scratch.sol_pre_ov.is_empty() {
                hdr |= 1 << 1;
            }
            if sol_zero_sum {
                hdr |= 1 << 2;
            }
            if ch_len < 31 {
                hdr |= (ch_len as u8) << 3;
                state_arena.push(hdr);
            } else {
                hdr |= 31u8 << 3;
                state_arena.push(hdr);
                write_u32(state_arena, ch_len as u32);
            }
            for &v in &scratch.sol_first_vals {
                write_u64(state_arena, v);
            }
            if !scratch.sol_pre_ov.is_empty() {
                write_u32(state_arena, scratch.sol_pre_ov.len() as u32);
                let mut prev_pos = 0u32;
                for (oi, &(pos, d)) in scratch.sol_pre_ov.iter().enumerate() {
                    write_u32(state_arena, if oi == 0 { pos } else { pos - prev_pos });
                    prev_pos = pos;
                    write_i64(state_arena, d);
                }
            }
            let mut prev_pos = 0u32;
            for (ci, &(pos, d)) in emit_ch.iter().enumerate() {
                write_u32(state_arena, if ci == 0 { pos } else { pos - prev_pos });
                prev_pos = pos;
                write_i64(state_arena, d);
            }
        } else {
            state_arena.push(0x01);
            write_u64_vec(state_arena, &scratch.pre_balances);
            write_u64_vec(state_arena, &scratch.post_balances);
        }
    }

    // 3. Token balances (Main Lane ONLY — Vote Lane has zero token balances!)
    if !is_vote_lane {
        let pre_len = scratch.pre_tb.len();
        let post_len = scratch.post_tb.len();
        let keys_len = scratch.all_keys.len();
        if !(unique_keys && pre_len == 0 && post_len == 0 && scratch.main_tok_state.is_empty()) {
            let pre_sorted = scratch
                .pre_tb
                .windows(2)
                .all(|w| w[0].account_index < w[1].account_index);
            let post_sorted = scratch
                .post_tb
                .windows(2)
                .all(|w| w[0].account_index < w[1].account_index);
            let can_predict_tok = unique_keys
                && pre_sorted
                && post_sorted
                && scratch
                    .pre_tb
                    .last()
                    .is_none_or(|t| (t.account_index as usize) < keys_len)
                && scratch
                    .post_tb
                    .last()
                    .is_none_or(|t| (t.account_index as usize) < keys_len);

            if !can_predict_tok {
                for tb in scratch.pre_tb.iter().chain(scratch.post_tb.iter()) {
                    if let Some(mint_pk) = tb.mint {
                        let _ = get_or_insert_mint(
                            mint_pk,
                            tb.program_id,
                            tb.decimals,
                            &mut scratch.mint_to_idx_fast,
                            &mut scratch.mint_to_idx_raw,
                            &mut scratch.frame0.block_mints,
                        );
                    }
                }
                mask |= META_STATE_BIT_TOKEN_OPS;
                write_u32(
                    &mut scratch.main_state_arena,
                    TOKEN_OP_RAW_FALLBACK_SENTINEL,
                );
                write_tb_vec(&mut scratch.main_state_arena, &scratch.pre_tb);
                write_tb_vec(&mut scratch.main_state_arena, &scratch.post_tb);
            } else {
                scratch.tok_elide_idx.clear();
                if pre_len >= 2 && post_len >= 2 {
                    scratch.tok_mint_stats.clear();
                    let (mut p2, mut q2) = (0usize, 0usize);
                    while p2 < pre_len || q2 < post_len {
                        let pre_i = if p2 < pre_len {
                            scratch.pre_tb[p2].account_index
                        } else {
                            u32::MAX
                        };
                        let post_i = if q2 < post_len {
                            scratch.post_tb[q2].account_index
                        } else {
                            u32::MAX
                        };
                        if pre_i == post_i {
                            let a = &scratch.pre_tb[p2];
                            let b = &scratch.post_tb[q2];
                            p2 += 1;
                            q2 += 1;
                            if let (Some(m1), Some(m2)) = (a.mint, b.mint)
                                && m1 == m2
                                && a.decimals == b.decimals
                            {
                                let d128 = i128::from(b.amount) - i128::from(a.amount);
                                let eligible = d128 != 0
                                    && tb_same_meta(a, b)
                                    && a.owner.is_some()
                                    && scratch
                                        .main_tok_state
                                        .get(scratch.all_keys[pre_i as usize])
                                        .map_or(true, |st| {
                                            tb_matches_state(a, st) && a.amount == st.amount
                                        });
                                if let Some(s) =
                                    scratch.tok_mint_stats.iter_mut().find(|s| s.0 == m1)
                                {
                                    s.3 += d128;
                                    if d128 != 0 {
                                        s.1 += 1;
                                        s.2 = pre_i;
                                        if !eligible {
                                            s.4 = false;
                                        }
                                    }
                                } else {
                                    scratch.tok_mint_stats.push((
                                        m1,
                                        u32::from(d128 != 0),
                                        pre_i,
                                        d128,
                                        if d128 != 0 { eligible } else { true },
                                    ));
                                }
                            } else {
                                for m in a.mint.into_iter().chain(b.mint) {
                                    if let Some(s) =
                                        scratch.tok_mint_stats.iter_mut().find(|s| s.0 == m)
                                    {
                                        s.4 = false;
                                    } else {
                                        scratch.tok_mint_stats.push((m, 0, 0, 0, false));
                                    }
                                }
                            }
                        } else if pre_i < post_i {
                            if let Some(m) = scratch.pre_tb[p2].mint {
                                if let Some(s) =
                                    scratch.tok_mint_stats.iter_mut().find(|s| s.0 == m)
                                {
                                    s.4 = false;
                                } else {
                                    scratch.tok_mint_stats.push((m, 0, 0, 0, false));
                                }
                            }
                            p2 += 1;
                        } else {
                            if let Some(m) = scratch.post_tb[q2].mint {
                                if let Some(s) =
                                    scratch.tok_mint_stats.iter_mut().find(|s| s.0 == m)
                                {
                                    s.4 = false;
                                } else {
                                    scratch.tok_mint_stats.push((m, 0, 0, 0, false));
                                }
                            }
                            q2 += 1;
                        }
                    }
                    for &(_, ch_cnt, last_idx, sum, ok) in &scratch.tok_mint_stats {
                        if ok && ch_cnt >= 2 && sum == 0 {
                            scratch.tok_elide_idx.push(last_idx);
                        }
                    }
                }

                scratch.tok_ops_buf.clear();
                let mut op_count = 0u32;
                let mut prev_idx = 0u32;
                let (mut pi, mut qi) = (0usize, 0usize);
                for idx_usize in 0..keys_len {
                    let idx = idx_usize as u32;
                    let pk = scratch.all_keys[idx_usize];
                    let po = if pi < pre_len && scratch.pre_tb[pi].account_index == idx {
                        let r = &scratch.pre_tb[pi];
                        pi += 1;
                        Some(r)
                    } else {
                        None
                    };
                    let qo = if qi < post_len && scratch.post_tb[qi].account_index == idx {
                        let r = &scratch.post_tb[qi];
                        qi += 1;
                        Some(r)
                    } else {
                        None
                    };
                    let predicted = scratch.main_tok_state.get(pk).copied();
                    if let Some(st) = predicted {
                        match (po, qo) {
                            (None, None) => {
                                scratch.tok_ops_buf.push(3);
                                write_u32(
                                    &mut scratch.tok_ops_buf,
                                    if op_count == 0 { idx } else { idx - prev_idx },
                                );
                                prev_idx = idx;
                                op_count += 1;
                            }
                            (Some(a), Some(b))
                                if tb_matches_state(a, &st)
                                    && tb_matches_state(b, &st)
                                    && a.amount == st.amount =>
                            {
                                if b.amount != a.amount {
                                    let elide = !scratch.tok_elide_idx.is_empty()
                                        && scratch.tok_elide_idx.contains(&idx);
                                    if elide {
                                        scratch.tok_ops_buf.push(5);
                                        write_u32(
                                            &mut scratch.tok_ops_buf,
                                            if op_count == 0 { idx } else { idx - prev_idx },
                                        );
                                    } else {
                                        scratch.tok_ops_buf.push(0);
                                        write_u32(
                                            &mut scratch.tok_ops_buf,
                                            if op_count == 0 { idx } else { idx - prev_idx },
                                        );
                                        write_i64(
                                            &mut scratch.tok_ops_buf,
                                            b.amount.wrapping_sub(a.amount) as i64,
                                        );
                                    }
                                    prev_idx = idx;
                                    op_count += 1;
                                }
                            }
                            (Some(a), None)
                                if tb_matches_state(a, &st) && a.amount == st.amount =>
                            {
                                scratch.tok_ops_buf.push(2);
                                write_u32(
                                    &mut scratch.tok_ops_buf,
                                    if op_count == 0 { idx } else { idx - prev_idx },
                                );
                                prev_idx = idx;
                                op_count += 1;
                            }
                            _ => {
                                for tb in [po, qo].into_iter().flatten() {
                                    if let Some(mint_pk) = tb.mint {
                                        let _ = get_or_insert_mint(
                                            mint_pk,
                                            tb.program_id,
                                            tb.decimals,
                                            &mut scratch.mint_to_idx_fast,
                                            &mut scratch.mint_to_idx_raw,
                                            &mut scratch.frame0.block_mints,
                                        );
                                    }
                                }
                                scratch.tok_ops_buf.push(4);
                                write_u32(
                                    &mut scratch.tok_ops_buf,
                                    if op_count == 0 { idx } else { idx - prev_idx },
                                );
                                prev_idx = idx;
                                write_tok_override(&mut scratch.tok_ops_buf, po, qo);
                                op_count += 1;
                            }
                        }
                    } else if po.is_some() || qo.is_some() {
                        let primary = po.or(qo).unwrap();
                        let same_meta = match (po, qo) {
                            (Some(a), Some(b)) => tb_same_meta(a, b),
                            _ => true,
                        };
                        if same_meta && primary.mint.is_some() && primary.owner.is_some() {
                            let mint_idx = get_or_insert_mint(
                                primary.mint.unwrap(),
                                primary.program_id,
                                primary.decimals,
                                &mut scratch.mint_to_idx_fast,
                                &mut scratch.mint_to_idx_raw,
                                &mut scratch.frame0.block_mints,
                            );
                            let kind = match (po, qo) {
                                (Some(a), Some(b)) if a.amount == b.amount => 0u8,
                                (Some(_), Some(_)) => 1,
                                (Some(_), None) => 2,
                                (None, Some(_)) => 3,
                                _ => unreachable!(),
                            };
                            let elide = kind == 1
                                && !scratch.tok_elide_idx.is_empty()
                                && scratch.tok_elide_idx.contains(&idx);
                            if elide {
                                scratch.tok_ops_buf.push(6);
                                write_u32(
                                    &mut scratch.tok_ops_buf,
                                    if op_count == 0 { idx } else { idx - prev_idx },
                                );
                                prev_idx = idx;
                                write_u32(&mut scratch.tok_ops_buf, mint_idx);
                                write_cpk(&mut scratch.tok_ops_buf, primary.owner.unwrap());
                                write_u64(&mut scratch.tok_ops_buf, primary.amount);
                            } else {
                                scratch.tok_ops_buf.push(1 | (kind << 3));
                                write_u32(
                                    &mut scratch.tok_ops_buf,
                                    if op_count == 0 { idx } else { idx - prev_idx },
                                );
                                prev_idx = idx;
                                write_u32(&mut scratch.tok_ops_buf, mint_idx);
                                write_cpk(&mut scratch.tok_ops_buf, primary.owner.unwrap());
                                write_u64(&mut scratch.tok_ops_buf, primary.amount);
                                if kind == 1 {
                                    write_i64(
                                        &mut scratch.tok_ops_buf,
                                        qo.unwrap().amount.wrapping_sub(po.unwrap().amount) as i64,
                                    );
                                }
                            }
                            op_count += 1;
                        } else {
                            for tb in [po, qo].into_iter().flatten() {
                                if let Some(mint_pk) = tb.mint {
                                    let _ = get_or_insert_mint(
                                        mint_pk,
                                        tb.program_id,
                                        tb.decimals,
                                        &mut scratch.mint_to_idx_fast,
                                        &mut scratch.mint_to_idx_raw,
                                        &mut scratch.frame0.block_mints,
                                    );
                                }
                            }
                            scratch.tok_ops_buf.push(4);
                            write_u32(
                                &mut scratch.tok_ops_buf,
                                if op_count == 0 { idx } else { idx - prev_idx },
                            );
                            prev_idx = idx;
                            write_tok_override(&mut scratch.tok_ops_buf, po, qo);
                            op_count += 1;
                        }
                    }
                    if let Some(b) = qo {
                        scratch
                            .main_tok_state
                            .insert(pk, TokenAcctState::from_tb(b));
                    } else if po.is_some() {
                        scratch.main_tok_state.remove(pk);
                    }
                }
                if op_count > 0 {
                    mask |= META_STATE_BIT_TOKEN_OPS;
                    write_u32(&mut scratch.main_state_arena, op_count);
                    scratch
                        .main_state_arena
                        .extend_from_slice(&scratch.tok_ops_buf);
                }
            }
        }
    }

    // 4. Tx rewards + 5. Return data (Main Lane only; Vote Lane guaranteed None)
    let state_arena = if is_vote_lane {
        &mut scratch.vote_state_arena
    } else {
        &mut scratch.main_state_arena
    };
    let id_map = &scratch.id_to_local;
    if let Some(rewards_raw) = parsed.rewards_raw {
        let mut rr = rewards_raw;
        rewrite_rewards_pubkeys_advancing(&mut rr, state_arena, |pk| {
            let eid = remap_to_epoch_id(pk, remap)?;
            id_map
                .get(eid)
                .filter(|&l| l >= 1 && l <= max_lid)
                .map(CompactPubkey::Id)
                .ok_or_else(|| format!("tx {ti} reward pubkey {eid} missing"))
        })?;
    }
    if let Some(rd_raw) = parsed.rd_raw {
        let mut rdr = rd_raw;
        rewrite_return_data_pubkey_advancing(&mut rdr, state_arena, |pk| {
            let eid = remap_to_epoch_id(pk, remap)?;
            id_map
                .get(eid)
                .filter(|&l| l >= 1 && l <= max_lid)
                .map(CompactPubkey::Id)
                .ok_or_else(|| format!("tx {ti} return_data pubkey {eid} missing"))
        })?;
    }
    // 6. CU + cost_units
    if let Some(cu) = parsed.compute_units_consumed {
        if tx_pred.predicted_cu != 0 {
            write_i64(state_arena, cu.wrapping_sub(tx_pred.predicted_cu) as i64);
        } else {
            write_u64(state_arena, cu);
        }
    }
    if let Some(cs) = parsed.cost_units {
        let pred_cost = tx_pred.predicted_cost_units(
            parsed.compute_units_consumed,
            if is_vote_lane {
                0
            } else {
                scratch.loaded_w.len()
            },
        );
        write_i64(state_arena, cs.wrapping_sub(pred_cost) as i64);
    }

    state_arena[mask_pos] = mask;
    Ok(())
}

// ---------------------------------------------------------------------------
// 6. Zero-Alloc `BZV3 v6` Decoders (Full, `votes=false`, & Streaming Cursors)
// ---------------------------------------------------------------------------

/// Reusable decode scratch buffers for `BZV3 v6` (full decode, `votes=false`, and `V6DirectCursor`).
pub struct V6DecodeScratch {
    main_alt_cache: AltCache,
    main_sol_state: DenseLocalMap<u64>,
    main_tok_state: DenseLocalMap<TokenAcctState>,
    vote_sol_state: DenseLocalMap<u64>,
    all_keys: Vec<CompactPubkey>,
    loaded_w: Vec<CompactPubkey>,
    loaded_r: Vec<CompactPubkey>,
    pre_balances: Vec<u64>,
    post_balances: Vec<u64>,
    pre_tb_gen: Vec<u32>,
    pre_tb_val: Vec<TokenAcctState>,
    post_tb_gen: Vec<u32>,
    post_tb_val: Vec<TokenAcctState>,
    tb_cur_gen: u32,
    tx_keys_32: Vec<[u8; 32]>,
    top_prog_lids: Vec<u32>,
    patches: Vec<(u32, u32)>,
    cpi_trace: Vec<V5CpiTraceEntry>,
    log_state: V5LogState,
    meta_tail: Vec<u8>,
    tx_luts_w: Vec<(CompactPubkey, u32, u32, u32, u32)>,
    tx_lut_idxs: Vec<u8>,
}

impl Default for V6DecodeScratch {
    fn default() -> Self {
        Self {
            main_alt_cache: AltCache::with_capacity(256),
            main_sol_state: DenseLocalMap::with_capacity(2048, 0),
            main_tok_state: DenseLocalMap::with_capacity(2048, TokenAcctState::EMPTY),
            vote_sol_state: DenseLocalMap::with_capacity(2048, 0),
            all_keys: Vec::with_capacity(128),
            loaded_w: Vec::with_capacity(64),
            loaded_r: Vec::with_capacity(64),
            pre_balances: Vec::with_capacity(128),
            post_balances: Vec::with_capacity(128),
            pre_tb_gen: vec![0; 128],
            pre_tb_val: vec![TokenAcctState::EMPTY; 128],
            post_tb_gen: vec![0; 128],
            post_tb_val: vec![TokenAcctState::EMPTY; 128],
            tb_cur_gen: 0,
            tx_keys_32: Vec::with_capacity(2048),
            top_prog_lids: Vec::with_capacity(16),
            patches: Vec::with_capacity(32),
            cpi_trace: Vec::with_capacity(64),
            log_state: V5LogState::default(),
            meta_tail: Vec::with_capacity(512),
            tx_luts_w: Vec::with_capacity(8),
            tx_lut_idxs: Vec::with_capacity(256),
        }
    }
}

impl V6DecodeScratch {
    fn reset_block(&mut self, k_main: usize, k_tx: usize) {
        self.main_alt_cache.clear();
        self.main_sol_state.reset(k_main, 0);
        self.main_tok_state.reset(k_main, TokenAcctState::EMPTY);
        self.vote_sol_state.reset(k_tx, 0);
        self.tx_keys_32.clear();
    }

    #[inline]
    fn ensure_tb_slots(&mut self, keys_len: usize) -> u32 {
        self.tb_cur_gen = self.tb_cur_gen.wrapping_add(1);
        if self.tb_cur_gen == 0 {
            self.pre_tb_gen.fill(0);
            self.post_tb_gen.fill(0);
            self.tb_cur_gen = 1;
        }
        if self.pre_tb_gen.len() < keys_len {
            self.pre_tb_gen.resize(keys_len, 0);
            self.pre_tb_val.resize(keys_len, TokenAcctState::EMPTY);
            self.post_tb_gen.resize(keys_len, 0);
            self.post_tb_val.resize(keys_len, TokenAcctState::EMPTY);
        }
        self.tb_cur_gen
    }
}

/// Zero-`Vec` O(1) reward reader over flipped `BZV3 v6` Frame 2 (`[state_len][state_arena][block_rewards]`).
///
/// Jumps directly to `&frame2[state_end..]` in `O(1)` (`0 ns` when `rewards=false`!), returning
/// `state_arena` immediately without ever parsing rewards!
pub struct V6RewardsStream<'a> {
    pub state_arena: &'a [u8],
    cursor: &'a [u8],
    pub num_partitions: Option<u64>,
    pub total_count: usize,
    remaining: usize,
    has_envelope: bool,
}

impl<'a> V6RewardsStream<'a> {
    /// Open `BZV3 v6` Frame 2 in O(1). Works for empty (`&[]`, elided) and non-empty `F2`.
    pub fn open(rewards_kind: u8, frame2_bytes: &'a [u8]) -> Result<Self, String> {
        if frame2_bytes.is_empty() {
            return match rewards_kind {
                ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE => Ok(Self {
                    state_arena: &[],
                    cursor: &[],
                    num_partitions: None,
                    total_count: 0,
                    remaining: 0,
                    has_envelope: false,
                }),
                ARCHIVE_V3_SLOT_OFFSETS_REWARDS_EMPTY => Ok(Self {
                    state_arena: &[],
                    cursor: &[],
                    num_partitions: None,
                    total_count: 0,
                    remaining: 0,
                    has_envelope: true,
                }),
                ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY => {
                    Err("BZV3 v6 Frame 2 is empty despite rewards_kind == NONEMPTY".into())
                }
                other => Err(format!("BZV3 v6 invalid rewards_kind {other}")),
            };
        }
        let mut r = frame2_bytes;
        let state_len = read_u32_fast(&mut r)? as usize;
        let state_arena = read_slice(&mut r, state_len)?;
        if r.is_empty() {
            return match rewards_kind {
                ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE => Ok(Self {
                    state_arena,
                    cursor: &[],
                    num_partitions: None,
                    total_count: 0,
                    remaining: 0,
                    has_envelope: false,
                }),
                ARCHIVE_V3_SLOT_OFFSETS_REWARDS_EMPTY => Ok(Self {
                    state_arena,
                    cursor: &[],
                    num_partitions: None,
                    total_count: 0,
                    remaining: 0,
                    has_envelope: true,
                }),
                ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY => Err(
                    "BZV3 v6 Frame 2 missing block_rewards tail despite rewards_kind == NONEMPTY"
                        .into(),
                ),
                other => Err(format!("BZV3 v6 invalid rewards_kind {other}")),
            };
        }
        if rewards_kind == ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE {
            return Err(
                "BZV3 v6 Frame 2 has unexpected trailing rewards with rewards_kind == NONE".into(),
            );
        }
        let num_partitions = <Option<u64> as SchemaRead<BlockRewardsReadCfg>>::get(&mut r)
            .map_err(|e| format!("decode BZV3 v6 Frame 2 rewards num_partitions: {e}"))?;
        let count_u64 = read_u64(&mut r)?;
        let total_count = usize::try_from(count_u64)
            .map_err(|_| "BZV3 v6 Frame 2 reward count overflows usize")?;
        if total_count > MAX_V6_BLOCK_REWARDS {
            return Err(format!(
                "BZV3 v6 Frame 2 reward count {total_count} exceeds max {MAX_V6_BLOCK_REWARDS}"
            ));
        }
        if rewards_kind == ARCHIVE_V3_SLOT_OFFSETS_REWARDS_EMPTY {
            if total_count != 0 || num_partitions.is_none() {
                return Err(
                    "BZV3 v6 Frame 2 rewards_kind == EMPTY tail requires 0 rewards and Some(num_partitions)"
                        .into(),
                );
            }
            if !r.is_empty() {
                return Err("BZV3 v6 Frame 2 empty rewards tail has trailing bytes".into());
            }
        } else if total_count == 0 {
            return Err("BZV3 v6 Frame 2 rewards_kind == NONEMPTY requires >= 1 reward".into());
        }
        Ok(Self {
            state_arena,
            cursor: r,
            num_partitions,
            total_count,
            remaining: total_count,
            has_envelope: true,
        })
    }

    #[inline]
    pub const fn has_envelope(&self) -> bool {
        self.has_envelope
    }

    #[inline]
    pub const fn remaining(&self) -> usize {
        self.remaining
    }

    /// Decode the next `CompactReward` in-place (preserving local pubkey IDs for O(1) resolution).
    pub fn next_reward(&mut self) -> Result<Option<CompactReward>, String> {
        if self.remaining == 0 {
            return Ok(None);
        }
        let reward = <CompactReward as SchemaRead<BlockRewardsReadCfg>>::get(&mut self.cursor)
            .map_err(|e| format!("decode BZV3 v6 Frame 2 streaming reward: {e}"))?;
        self.remaining -= 1;
        if self.remaining == 0 && !self.cursor.is_empty() {
            return Err(format!(
                "BZV3 v6 Frame 2 rewards has {} trailing bytes",
                self.cursor.len()
            ));
        }
        Ok(Some(reward))
    }

    /// Collect all rewards into a reusable `Option<ArchiveV2HotRewards>` (zero per-block `Vec` allocs!).
    pub fn collect_into(
        mut self,
        f0_for_epoch_resolve: Option<&ArchiveV3Frame0V6>,
        dst: &mut Option<ArchiveV2HotRewards>,
    ) -> Result<(), String> {
        if !self.has_envelope {
            *dst = None;
            return Ok(());
        }
        let mut decoded = dst
            .take()
            .map(|mut prev| {
                prev.decoded.clear();
                prev.decoded
            })
            .unwrap_or_default();
        decoded.reserve(self.total_count);
        while let Some(mut rw) = self.next_reward()? {
            if let Some(f0) = f0_for_epoch_resolve {
                rw.pubkey = f0.resolve_any_local_cpk(rw.pubkey)?;
            }
            decoded.push(rw);
        }
        *dst = Some(ArchiveV2HotRewards {
            num_partitions: self.num_partitions,
            decoded,
        });
        Ok(())
    }

    /// Collect all rewards into an owned `Option<ArchiveV2HotRewards>`, optionally resolving local IDs -> epoch IDs.
    pub fn collect_owned(
        self,
        f0_for_epoch_resolve: Option<&ArchiveV3Frame0V6>,
    ) -> Result<Option<ArchiveV2HotRewards>, String> {
        let mut out = None;
        self.collect_into(f0_for_epoch_resolve, &mut out)?;
        Ok(out)
    }
}

/// O(1) zero-copy state-arena slice extractor from `BZV3 v6` Frame 2 — skips 1.32M rewards in `0 ns`!
#[inline]
pub fn extract_v6_frame2_state_arena_only(frame2_bytes: &[u8]) -> Result<&[u8], String> {
    if frame2_bytes.is_empty() {
        return Ok(&[]);
    }
    let mut r = frame2_bytes;
    let state_len = read_u32_fast(&mut r)? as usize;
    read_slice(&mut r, state_len)
}

/// Decode uncompressed `BZV3 v6` frames into an owned `ArchiveV2HotBlockBlob` (with epoch pubkey IDs).
///
/// - When `include_votes == true`: decodes Main Lane + Vote Lane (from `frame_c`) interleaved in
///   exact original block `tx_index` order via `f0.vote_bitmap` (bit-identical to V2 source!).
/// - When `include_votes == false`: decodes ONLY Main Lane (`main_tx_count` txs) with ZERO bytes
///   of Vote Lane required (`frame_c` may be `None`, or `Some` on Alpenglow blocks for markers!).
#[allow(clippy::too_many_arguments)]
pub fn decode_v6_frames_to_hot_block_into(
    f0: &ArchiveV3Frame0V6,
    ctx: V6BlockContext,
    f1a_bytes: &[u8],
    f2_bytes: &[u8],
    f1b_bytes: &[u8],
    f3_bytes: &[u8],
    frame_c_bytes: Option<&[u8]>,
    include_votes: bool,
    key_source: Option<V3KeySource<'_>>,
    scratch: &mut V6DecodeScratch,
    out: &mut ArchiveV2HotBlockBlob,
) -> Result<(), String> {
    decode_v6_frames_selective_into(
        f0,
        ctx,
        f1a_bytes,
        Some(f2_bytes),
        f1b_bytes,
        Some(f3_bytes),
        frame_c_bytes,
        include_votes,
        false,
        key_source,
        scratch,
        out,
    )
}

/// Selective `BZV3 v6` decoder supporting:
/// - `f2_bytes: None` (`LedgerOnly` — skips Frame 2 state & rewards and Frame 3 trace),
/// - `f3_bytes: None` (`StateWithoutTrace` — decodes Frame 2 state without Frame 3 trace),
/// - `discard_rewards: true` (O(1) reward skip via `extract_v6_frame2_state_arena_only`),
/// - `include_votes: false` (`votes=false` — Main Lane only, 0 bytes of Vote Lane).
#[allow(clippy::too_many_arguments)]
pub fn decode_v6_frames_selective_into(
    f0: &ArchiveV3Frame0V6,
    ctx: V6BlockContext,
    f1a_bytes: &[u8],
    f2_bytes: Option<&[u8]>,
    f1b_bytes: &[u8],
    f3_bytes: Option<&[u8]>,
    frame_c_bytes: Option<&[u8]>,
    include_votes: bool,
    discard_rewards: bool,
    key_source: Option<V3KeySource<'_>>,
    scratch: &mut V6DecodeScratch,
    out: &mut ArchiveV2HotBlockBlob,
) -> Result<(), String> {
    decode_v6_frames_core_into(
        f0,
        ctx,
        f1a_bytes,
        f2_bytes,
        f1b_bytes,
        f3_bytes,
        frame_c_bytes,
        include_votes,
        discard_rewards,
        key_source,
        None,
        None,
        scratch,
        out,
    )?;
    Ok(())
}

/// Surgical prefix `BZV3 v6` decoder for single-tx / small-batch lookups (`only_tx_indices`):
/// - Decodes ONLY `0..=max_tx_index` (skips the rest of the block and trailing EOF checks).
/// - When `sparse_resolved_keys` is `None` (Pass 1 — key discovery), uses zeroed placeholder
///   `tx_keys_32` and returns `Ok(true)` iff any transaction in `target_indices` actually used a
///   Frame 3 32-byte key patch (requiring a tiny ~0.05 ms Pass 2 after resolving ONLY those ~15 IDs!).
/// - When `sparse_resolved_keys` is `Some(pairs)` (Pass 2), populates ONLY the resolved `(epoch_id, pk)`
///   entries in `tx_keys_32` (`O(M log K)`) and enforces `VOTE_PROGRAM_ID` on target vote txs.
#[allow(clippy::too_many_arguments)]
pub fn decode_v6_frames_prefix_surgical_into(
    f0: &ArchiveV3Frame0V6,
    ctx: V6BlockContext,
    f1a_bytes: &[u8],
    f2_bytes: Option<&[u8]>,
    f1b_bytes: &[u8],
    f3_bytes: Option<&[u8]>,
    frame_c_bytes: Option<&[u8]>,
    include_votes: bool,
    target_indices: &[u32],
    sparse_resolved_keys: Option<&[(u32, [u8; 32])]>,
    scratch: &mut V6DecodeScratch,
    out: &mut ArchiveV2HotBlockBlob,
) -> Result<bool, String> {
    decode_v6_frames_core_into(
        f0,
        ctx,
        f1a_bytes,
        f2_bytes,
        f1b_bytes,
        f3_bytes,
        frame_c_bytes,
        include_votes,
        true,
        None,
        Some(target_indices),
        sparse_resolved_keys,
        scratch,
        out,
    )
}

#[allow(clippy::too_many_arguments)]
fn decode_v6_frames_core_into(
    f0: &ArchiveV3Frame0V6,
    ctx: V6BlockContext,
    f1a_bytes: &[u8],
    f2_bytes: Option<&[u8]>,
    f1b_bytes: &[u8],
    f3_bytes: Option<&[u8]>,
    frame_c_bytes: Option<&[u8]>,
    include_votes: bool,
    discard_rewards: bool,
    key_source: Option<V3KeySource<'_>>,
    target_indices: Option<&[u32]>,
    sparse_resolved_keys: Option<&[(u32, [u8; 32])]>,
    scratch: &mut V6DecodeScratch,
    out: &mut ArchiveV2HotBlockBlob,
) -> Result<bool, String> {
    if f0.slot != ctx.slot {
        return Err(format!(
            "BZV3 v6 Frame 0 slot {} != context slot {}",
            f0.slot, ctx.slot
        ));
    }
    if f0.has_vote_lane() != ctx.has_vote_lane {
        return Err("BZV3 v6 Frame 0 HAS_VOTE_LANE disagrees with context".into());
    }
    let k_main = f0.main_pubkey_ids.len();
    let k_tx = f0.tx_pubkey_count();
    scratch.reset_block(k_main, k_tx);

    // Resolve 32-byte keys for Frame 3 key patching + Vote-Lane VOTE_PROGRAM_ID check
    let surgical_mode = target_indices.is_some();
    if surgical_mode {
        scratch.tx_keys_32.clear();
        scratch.tx_keys_32.resize(k_tx, [0u8; 32]);
        if let Some(pairs) = sparse_resolved_keys {
            for &(eid, pk) in pairs {
                if let Ok(i) = f0.main_pubkey_ids.binary_search(&eid) {
                    scratch.tx_keys_32[i] = pk;
                } else if include_votes && let Ok(i) = f0.vote_only_pubkey_ids.binary_search(&eid) {
                    scratch.tx_keys_32[k_main + i] = pk;
                }
            }
        }
    } else if let Some(ks) = key_source {
        if include_votes && f0.has_vote_lane() {
            ks.resolve_epoch_id_slices(
                &[&f0.main_pubkey_ids, &f0.vote_only_pubkey_ids],
                &[],
                &mut scratch.tx_keys_32,
            )?;
        } else {
            ks.resolve_epoch_id_slices(&[&f0.main_pubkey_ids], &[], &mut scratch.tx_keys_32)?;
        }
    }

    let out_tx_count = if include_votes {
        f0.total_tx_count() as usize
    } else {
        f0.main_tx_count as usize
    };
    let decode_limit = if let Some(indices) = target_indices {
        match indices.iter().copied().max() {
            Some(max_ti) => (max_ti as usize).saturating_add(1).min(out_tx_count),
            None => 0,
        }
    } else {
        out_tx_count
    };
    let is_prefix = target_indices.is_some() && decode_limit < out_tx_count;
    let (decode_main_lane, decode_vote_lane) = if let Some(indices) = target_indices {
        let any_vote = include_votes
            && indices
                .iter()
                .any(|&ti| (ti as usize) < decode_limit && f0.is_vote_tx(ti as usize));
        let any_main = indices.iter().any(|&ti| {
            (ti as usize) < decode_limit && !(include_votes && f0.is_vote_tx(ti as usize))
        });
        (any_main, any_vote)
    } else {
        (true, include_votes && f0.has_vote_lane())
    };

    // Parse Frame 2 (O(1) state_arena + optional rewards reusing `out.header.rewards` capacity!)
    let (mut main_state_r, include_state) = match f2_bytes {
        Some(f2) if decode_main_lane || !discard_rewards => {
            if discard_rewards {
                out.header.rewards = None;
                (extract_v6_frame2_state_arena_only(f2)?, true)
            } else {
                let rewards_stream = V6RewardsStream::open(ctx.rewards_kind, f2)?;
                let sr = rewards_stream.state_arena;
                rewards_stream.collect_into(Some(f0), &mut out.header.rewards)?;
                (sr, true)
            }
        }
        _ => {
            out.header.rewards = None;
            (
                &[][..],
                surgical_mode && !decode_main_lane && decode_vote_lane && frame_c_bytes.is_some(),
            )
        }
    };
    let include_trace = include_state
        && (f3_bytes.is_some()
            || (surgical_mode && !decode_main_lane && decode_vote_lane && frame_c_bytes.is_some()));

    // Parse Frame C directly into reusable `out.block_markers` (zero per-block marker Vec allocs!)
    let (consensus_block_id, vote_lane) = match frame_c_bytes {
        Some(cb) if !cb.is_empty() => {
            if decode_vote_lane {
                parse_v6_frame_c_into_markers(cb, f0.vote_tx_count, false, &mut out.block_markers)?
            } else if !f0.has_vote_lane() {
                parse_v6_frame_c_into_markers(cb, 0, false, &mut out.block_markers)?
            } else if surgical_mode {
                out.block_markers.clear();
                (None, None)
            } else {
                // votes=false on a block with votes: caller optionally passed C; extract consensus meta only
                parse_v6_frame_c_into_markers(cb, 0, true, &mut out.block_markers)?
            }
        }
        _ => {
            if (!surgical_mode && include_votes && (f0.has_vote_lane() || ctx.has_consensus_meta))
                || (surgical_mode && decode_vote_lane)
            {
                return Err("BZV3 v6 full decode requires non-empty Frame C".into());
            }
            out.block_markers.clear();
            (None, None)
        }
    };

    // Parse Frame 1a SoA + Frame 1b + Frame 3 (skipped completely on surgical vote-only decodes!)
    let (main_flags_bytes, mut main_acct_r, mut main_exec_r) = if decode_main_lane {
        split_v6_frame1a_sections(f1a_bytes, f0.main_tx_count)?
    } else {
        (&[][..], &[][..], &[][..])
    };
    let mut main_f1b_r = if decode_main_lane { f1b_bytes } else { &[] };
    let mut main_f3_r = if decode_main_lane {
        f3_bytes.unwrap_or(&[])
    } else {
        &[]
    };
    if decode_main_lane && f0.main_tx_count == 0 && (!f1b_bytes.is_empty() || !main_f3_r.is_empty())
    {
        return Err("BZV3 v6 F1b/F3 must be empty when main_tx_count == 0".into());
    }

    let mut vote_flags_bytes: &[u8] = &[];
    let mut vote_msgs_r: &[u8] = &[];
    let mut vote_state_r: &[u8] = &[];
    let mut vote_trace_r: &[u8] = &[];
    if let Some(vl) = vote_lane {
        vote_flags_bytes = vl.tx_flags_bytes;
        vote_msgs_r = vl.msgs_arena;
        vote_state_r = vl.state_arena;
        vote_trace_r = vl.trace_arena;
    }

    out.header.slot = ctx.slot;
    out.header.parent_slot = ctx.parent_slot;
    out.header.blockhash_id = ctx.blockhash_id;
    out.header.previous_blockhash_id = ctx.previous_blockhash_id;
    out.header.block_time = ctx.block_time;
    out.header.block_height = ctx.block_height;

    out.tx_count = out_tx_count as u32;
    out.tx_rows.clear();
    out.tx_rows.reserve(decode_limit);
    out.message_bytes.clear();
    out.metadata_bytes.clear();
    out.consensus_block_id = consensus_block_id;

    let mut main_idx = 0usize;
    let mut vote_idx = 0usize;
    let mut target_had_key_patches = false;

    for out_ti in 0..decode_limit {
        let is_target = target_indices.is_some_and(|indices| indices.contains(&(out_ti as u32)));
        let is_vote = include_votes && f0.is_vote_tx(out_ti);
        if is_vote {
            let vi = vote_idx;
            vote_idx += 1;
            let sig_count = f0.vote_sig_counts[vi];
            if !decode_vote_lane {
                out.tx_rows.push(ArchiveV2HotTxRow {
                    tx_index: out_ti as u32,
                    signature_count: sig_count,
                    message_offset: 0,
                    message_len: 0,
                    metadata_offset: 0,
                    metadata_len: 0,
                    flags: 0,
                    reserved: [0; 3],
                });
                continue;
            }
            let tx_flags = read_v6_tx_flags_at(vote_flags_bytes, vi)?;
            let msg_off = out.message_bytes.len() as u32;
            let check_vote_keys: &[[u8; 32]] =
                if surgical_mode && (sparse_resolved_keys.is_none() || !is_target) {
                    &[]
                } else {
                    &scratch.tx_keys_32
                };
            let (tx_pred, prog_lid) = decode_v6_vote_msg_to_v2_bytes(
                vi,
                sig_count,
                tx_flags,
                f0,
                &mut vote_msgs_r,
                check_vote_keys,
                &mut scratch.all_keys,
                &mut out.message_bytes,
            )?;
            let msg_len = out.message_bytes.len() as u32 - msg_off;

            let meta_off = out.metadata_bytes.len() as u32;
            if include_state && (tx_flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0 {
                scratch.top_prog_lids.clear();
                scratch.top_prog_lids.push(prog_lid);
                scratch.patches.clear();
                decode_v6_state_and_trace_to_v2_bytes(
                    out_ti,
                    f0,
                    true,
                    tx_pred,
                    &mut vote_state_r,
                    include_trace.then_some(&mut vote_trace_r),
                    scratch,
                    &mut out.metadata_bytes,
                )?;
                if is_target && !scratch.patches.is_empty() {
                    target_had_key_patches = true;
                }
            }
            let meta_len = out.metadata_bytes.len() as u32 - meta_off;
            out.tx_rows.push(ArchiveV2HotTxRow {
                tx_index: out_ti as u32,
                signature_count: sig_count,
                message_offset: msg_off,
                message_len: msg_len,
                metadata_offset: meta_off,
                metadata_len: meta_len,
                flags: tx_flags,
                reserved: [0; 3],
            });
        } else {
            let mi = main_idx;
            main_idx += 1;
            let sig_count = f0.main_sig_counts[mi];
            if !decode_main_lane {
                out.tx_rows.push(ArchiveV2HotTxRow {
                    tx_index: out_ti as u32,
                    signature_count: sig_count,
                    message_offset: 0,
                    message_len: 0,
                    metadata_offset: 0,
                    metadata_len: 0,
                    flags: 0,
                    reserved: [0; 3],
                });
                continue;
            }
            let tx_flags = read_v6_tx_flags_at(main_flags_bytes, mi)?;
            let is_raw_tx = (tx_flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0;
            let has_meta = (tx_flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0;
            let is_raw_meta = (tx_flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK) != 0;

            let msg_off = out.message_bytes.len() as u32;
            let tx_pred = decode_v6_main_msg_to_v2_bytes(
                mi,
                sig_count,
                tx_flags,
                f0,
                &mut main_acct_r,
                &mut main_exec_r,
                &mut main_f1b_r,
                scratch,
                &mut out.message_bytes,
            )?;
            let msg_len = out.message_bytes.len() as u32 - msg_off;

            let meta_off = out.metadata_bytes.len() as u32;
            if include_state && has_meta {
                if is_raw_meta {
                    let raw_len = read_u32_fast(&mut main_state_r)? as usize;
                    let raw = read_slice(&mut main_state_r, raw_len)?;
                    out.metadata_bytes.extend_from_slice(raw);
                } else {
                    if !is_raw_tx {
                        for lid_slot in &mut scratch.top_prog_lids {
                            let p_idx = *lid_slot as usize;
                            *lid_slot = match scratch.all_keys.get(p_idx) {
                                Some(&CompactPubkey::Id(lid)) => lid,
                                _ => 0,
                            };
                        }
                    }
                    if include_trace && main_f3_r.is_empty() {
                        return Err(format!(
                            "BZV3 v6 main tx {out_ti} has HAS_METADATA but Frame 3 is empty"
                        ));
                    }
                    scratch.patches.clear();
                    decode_v6_state_and_trace_to_v2_bytes(
                        out_ti,
                        f0,
                        false,
                        tx_pred,
                        &mut main_state_r,
                        include_trace.then_some(&mut main_f3_r),
                        scratch,
                        &mut out.metadata_bytes,
                    )?;
                    if is_target && !scratch.patches.is_empty() {
                        target_had_key_patches = true;
                    }
                }
            }
            let meta_len = out.metadata_bytes.len() as u32 - meta_off;
            out.tx_rows.push(ArchiveV2HotTxRow {
                tx_index: out_ti as u32,
                signature_count: sig_count,
                message_offset: msg_off,
                message_len: msg_len,
                metadata_offset: meta_off,
                metadata_len: meta_len,
                flags: tx_flags,
                reserved: [0; 3],
            });
        }
    }

    if is_prefix {
        return Ok(target_had_key_patches);
    }

    // Strict EOF checks on every decoded arena
    if decode_main_lane {
        if !main_acct_r.is_empty() || !main_exec_r.is_empty() {
            return Err(format!(
                "BZV3 v6 F1a trailing bytes (acct={}, exec={})",
                main_acct_r.len(),
                main_exec_r.len()
            ));
        }
        if !main_f1b_r.is_empty() {
            return Err(format!(
                "BZV3 v6 F1b has {} trailing bytes",
                main_f1b_r.len()
            ));
        }
        if include_state && !main_state_r.is_empty() {
            return Err(format!(
                "BZV3 v6 F2 state_arena has {} trailing bytes",
                main_state_r.len()
            ));
        }
        if include_trace && !main_f3_r.is_empty() {
            return Err(format!("BZV3 v6 F3 has {} trailing bytes", main_f3_r.len()));
        }
    }
    if decode_vote_lane
        && (!vote_msgs_r.is_empty()
            || (include_state && !vote_state_r.is_empty())
            || (include_trace && !vote_trace_r.is_empty()))
    {
        return Err(format!(
            "BZV3 v6 Frame C vote lane trailing bytes (msgs={}, state={}, trace={})",
            vote_msgs_r.len(),
            vote_state_r.len(),
            vote_trace_r.len()
        ));
    }
    Ok(target_had_key_patches)
}

#[allow(clippy::too_many_arguments)]
pub fn decode_v6_frames_to_hot_block(
    f0: &ArchiveV3Frame0V6,
    ctx: V6BlockContext,
    f1a_bytes: &[u8],
    f2_bytes: &[u8],
    f1b_bytes: &[u8],
    f3_bytes: &[u8],
    frame_c_bytes: Option<&[u8]>,
    include_votes: bool,
    key_source: Option<V3KeySource<'_>>,
    scratch: &mut V6DecodeScratch,
) -> Result<ArchiveV2HotBlockBlob, String> {
    let mut out = crate::empty_hot_block_blob();
    decode_v6_frames_to_hot_block_into(
        f0,
        ctx,
        f1a_bytes,
        f2_bytes,
        f1b_bytes,
        f3_bytes,
        frame_c_bytes,
        include_votes,
        key_source,
        scratch,
        &mut out,
    )?;
    Ok(out)
}

/// Decode one Main-Lane transaction (`F1a` SoA + `F1b`) directly into canonical V2 message wire bytes.
#[allow(clippy::too_many_arguments)]
fn decode_v6_main_msg_to_v2_bytes(
    mi: usize,
    sig_count: u8,
    tx_flags: u32,
    f0: &ArchiveV3Frame0V6,
    acct_r: &mut &[u8],
    exec_r: &mut &[u8],
    f1b_r: &mut &[u8],
    scratch: &mut V6DecodeScratch,
    out_msg: &mut Vec<u8>,
) -> Result<V5TxFrame1Predict, String> {
    let k_main = f0.main_pubkey_ids.len() as u32;
    let acct_tag = read_u8(acct_r)?;
    let kind = acct_tag & 0x03;
    let loaded_mode = (acct_tag >> 2) & 0x03;
    let inline_static = (acct_tag >> 4) as usize;
    if kind == 3 {
        return Err(format!(
            "BZV3 v6 main tx {mi}: msg_kind=3 reserved for Tx V2"
        ));
    }
    let is_raw = (tx_flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0;
    if (loaded_mode == 3) != is_raw {
        return Err(format!(
            "BZV3 v6 main tx {mi}: loaded_mode disagrees with TX_RAW_FALLBACK"
        ));
    }
    scratch.all_keys.clear();
    scratch.loaded_w.clear();
    scratch.loaded_r.clear();
    scratch.top_prog_lids.clear();
    scratch.tx_luts_w.clear();
    scratch.tx_lut_idxs.clear();

    if loaded_mode == 3 {
        let raw_len = read_u32_fast(f1b_r)? as usize;
        let raw = read_slice(f1b_r, raw_len)?;
        out_msg.extend_from_slice(raw);
        return Ok(V5TxFrame1Predict::default());
    }

    // 1. accounts_arena
    let static_len = if inline_static == 15 {
        read_u32_fast(acct_r)? as usize
    } else {
        inline_static
    };
    if static_len > MAX_SOLANA_TX_KEYS || usize::from(sig_count) > static_len {
        return Err(format!(
            "BZV3 v6 main tx {mi}: invalid static_len {static_len} for sig_count {sig_count}"
        ));
    }
    scratch.all_keys.reserve(static_len);
    for _ in 0..static_len {
        let lid = read_v6_local_id(acct_r, k_main)?;
        scratch.all_keys.push(CompactPubkey::Id(lid));
    }
    if kind == 1 {
        let lut_count = read_u32_fast(acct_r)? as usize;
        if lut_count > MAX_SOLANA_TX_KEYS {
            return Err(format!("BZV3 v6 main tx {mi}: lut_count {lut_count} > 256"));
        }
        for _ in 0..lut_count {
            let table_lid = read_v6_local_id(acct_r, k_main)?;
            let table_pk = CompactPubkey::Id(table_lid);
            let wn = read_u32_fast(acct_r)? as usize;
            let w_idxs = read_slice(acct_r, wn)?;
            if loaded_mode == 1 {
                for &idx in w_idxs {
                    let resolved =
                        scratch
                            .main_alt_cache
                            .get_or_try_insert_with(table_pk, idx, || {
                                read_v6_local_id(acct_r, k_main).map(CompactPubkey::Id)
                            })?;
                    scratch.loaded_w.push(resolved);
                }
            }
            let rn = read_u32_fast(acct_r)? as usize;
            let r_idxs = read_slice(acct_r, rn)?;
            if loaded_mode == 1 {
                for &idx in r_idxs {
                    let resolved =
                        scratch
                            .main_alt_cache
                            .get_or_try_insert_with(table_pk, idx, || {
                                read_v6_local_id(acct_r, k_main).map(CompactPubkey::Id)
                            })?;
                    scratch.loaded_r.push(resolved);
                }
            }
            let w_start = scratch.tx_lut_idxs.len() as u32;
            scratch.tx_lut_idxs.extend_from_slice(w_idxs);
            let r_start = scratch.tx_lut_idxs.len() as u32;
            scratch.tx_lut_idxs.extend_from_slice(r_idxs);
            scratch.tx_luts_w.push((
                table_pk,
                w_start,
                w_idxs.len() as u32,
                r_start,
                r_idxs.len() as u32,
            ));
        }
    } else if loaded_mode == 1 {
        return Err(format!(
            "BZV3 v6 main tx {mi}: AltCachePredicted requires V0"
        ));
    }
    if loaded_mode == 2 {
        let lw = read_u32_fast(acct_r)? as usize;
        for _ in 0..lw {
            scratch
                .loaded_w
                .push(CompactPubkey::Id(read_v6_local_id(acct_r, k_main)?));
        }
        let lr = read_u32_fast(acct_r)? as usize;
        for _ in 0..lr {
            scratch
                .loaded_r
                .push(CompactPubkey::Id(read_v6_local_id(acct_r, k_main)?));
        }
    }
    if static_len + scratch.loaded_w.len() + scratch.loaded_r.len() > MAX_SOLANA_TX_KEYS {
        return Err(format!("BZV3 v6 main tx {mi}: total keys exceeds 256"));
    }

    // 2. exec_meta_arena
    let exec_tag = read_u8(exec_r)?;
    let inline_ix = (exec_tag & 0x0F) as usize;
    let has_limit = (exec_tag & 0x10) != 0;
    let has_price = (exec_tag & 0x20) != 0;
    let cu_class = (exec_tag >> 6) & 0x03;
    let h_tail = read_slice(exec_r, 2)?;
    let limit = if has_limit {
        Some(read_u32(exec_r)?)
    } else {
        None
    };
    let price = if has_price {
        Some(read_u64(exec_r)?)
    } else {
        None
    };
    let cb_ix_count = match cu_class {
        0 => V5F1aFeeMeta::implicit_cb_ix_count(kind, has_limit, has_price),
        1 => 0,
        2 | 3 => read_u32(exec_r)?,
        _ => unreachable!(),
    };
    let ix_count = if inline_ix == 15 {
        read_u32_fast(exec_r)? as usize
    } else {
        inline_ix
    };
    let outer_progs = read_slice(exec_r, ix_count)?;
    let fee_meta = V5F1aFeeMeta {
        kind,
        limit,
        price,
        cu_class,
        cb_ix_count,
    };
    fee_meta.validate_for_ix_count(ix_count)?;
    for &p in outer_progs {
        scratch.top_prog_lids.push(u32::from(p));
    }

    // 3. Emit canonical V2 message wire bytes from F1a + F1b (with epoch pubkey IDs!)
    out_msg.push(kind);
    out_msg.push(sig_count);
    out_msg.extend_from_slice(h_tail);
    if kind == 2 {
        let cfg = read_v5_f1b_v1_rem_config(f1b_r, fee_meta)?;
        write_v2_v1_config_canonical(&cfg, out_msg);
    }
    write_u32(out_msg, static_len as u32);
    for &lpk in &scratch.all_keys {
        write_cpk(out_msg, f0.resolve_main_local_cpk(lpk)?);
    }
    // Recent blockhash from F1b
    let mut _nm = false;
    let rbh_start = *f1b_r;
    match read_u32(f1b_r)? {
        0 => {
            let _ = read_i32_track(f1b_r, &mut _nm)?;
        }
        1 => {
            let _ = read_fixed32(f1b_r)?;
        }
        other => return Err(format!("BZV3 v6 main tx {mi} invalid rbh tag {other}")),
    }
    out_msg.extend_from_slice(&rbh_start[..rbh_start.len() - f1b_r.len()]);

    // Instructions from F1b + outer_progs
    write_u32(out_msg, ix_count as u32);
    let mut seen_first_limit = false;
    let mut seen_first_price = false;
    let mut actual_cb = 0u32;
    let mut actual_non_cb = 0u32;
    let mut actual_vote = 0u32;
    let mut actual_sys = 0u32;
    let is_v1 = kind == 2;
    for &prog_idx in outer_progs {
        out_msg.push(prog_idx);
        let accts = read_byte_slice_track(f1b_r, &mut _nm)?;
        write_u32(out_msg, accts.len() as u32);
        out_msg.extend_from_slice(accts);
        let ix_data_start = *f1b_r;
        let data_tag = read_u32(f1b_r)?;
        match data_tag {
            0 | 1 | 2 => {
                actual_non_cb += 1;
                let _ = read_byte_slice_track(f1b_r, &mut _nm)?;
                out_msg.extend_from_slice(&ix_data_start[..ix_data_start.len() - f1b_r.len()]);
            }
            3 => {
                actual_cb += 1;
                match read_u32(f1b_r)? {
                    0 => out_msg.extend_from_slice(&[3, 0]),
                    1 => {
                        let v = read_u32(f1b_r)?;
                        out_msg.extend_from_slice(&[3, 1]);
                        write_u32(out_msg, v);
                    }
                    2 => {
                        let lim = if !is_v1 && !seen_first_limit {
                            seen_first_limit = true;
                            fee_meta.limit.ok_or("BZV3 v6 F1b missing F1a limit")?
                        } else {
                            read_u32(f1b_r)?
                        };
                        out_msg.extend_from_slice(&[3, 2]);
                        write_u32(out_msg, lim);
                    }
                    3 => {
                        let pr = if !is_v1 && !seen_first_price {
                            seen_first_price = true;
                            fee_meta.price.ok_or("BZV3 v6 F1b missing F1a price")?
                        } else {
                            read_u64(f1b_r)?
                        };
                        out_msg.extend_from_slice(&[3, 3]);
                        write_u64(out_msg, pr);
                    }
                    4 => {
                        let v = read_u32(f1b_r)?;
                        out_msg.extend_from_slice(&[3, 4]);
                        write_u32(out_msg, v);
                    }
                    other => return Err(format!("BZV3 v6 main tx {mi} invalid cb tag {other}")),
                }
            }
            4 => {
                actual_non_cb += 1;
                actual_sys += 1;
                skip_system_instruction(f1b_r, &mut _nm)?;
                out_msg.extend_from_slice(&ix_data_start[..ix_data_start.len() - f1b_r.len()]);
            }
            5 | 6 | 7 | 8 => {
                actual_non_cb += 1;
                actual_vote += 1;
                let h0 = skip_vote_state_update(f1b_r, &mut _nm)?;
                if matches!(h0, ArchiveV2VoteHashRef::Block(_)) {
                    return Err("BZV3 v6 Main Lane F1b forbids ArchiveV2VoteHashRef::Block".into());
                }
                if data_tag == 6 || data_tag == 7 {
                    if matches!(
                        read_vote_hash_ref(f1b_r, &mut _nm)?,
                        ArchiveV2VoteHashRef::Block(_)
                    ) {
                        return Err(
                            "BZV3 v6 Main Lane F1b forbids ArchiveV2VoteHashRef::Block".into()
                        );
                    }
                } else if data_tag == 8 {
                    let h1 = read_vote_hash_ref(f1b_r, &mut _nm)?;
                    let h2 = read_vote_hash_ref(f1b_r, &mut _nm)?;
                    if matches!(h1, ArchiveV2VoteHashRef::Block(_))
                        || matches!(h2, ArchiveV2VoteHashRef::Block(_))
                    {
                        return Err(
                            "BZV3 v6 Main Lane F1b forbids ArchiveV2VoteHashRef::Block".into()
                        );
                    }
                }
                out_msg.extend_from_slice(&ix_data_start[..ix_data_start.len() - f1b_r.len()]);
            }
            other => return Err(format!("BZV3 v6 main tx {mi} invalid ix tag {other}")),
        }
    }
    fee_meta.verify_against_f1b(
        seen_first_limit,
        seen_first_price,
        actual_cb,
        actual_non_cb,
        actual_vote,
        actual_sys,
    )?;

    // V0 address table lookups -> emit at tail of V2 message with epoch pubkey IDs!
    if kind == 1 {
        write_u32(out_msg, scratch.tx_luts_w.len() as u32);
        for &(table_pk, w_start, w_len, r_start, r_len) in &scratch.tx_luts_w {
            let w_idxs = &scratch.tx_lut_idxs[w_start as usize..(w_start + w_len) as usize];
            let r_idxs = &scratch.tx_lut_idxs[r_start as usize..(r_start + r_len) as usize];
            write_cpk(out_msg, f0.resolve_main_local_cpk(table_pk)?);
            write_u32(out_msg, w_idxs.len() as u32);
            out_msg.extend_from_slice(w_idxs);
            write_u32(out_msg, r_idxs.len() as u32);
            out_msg.extend_from_slice(r_idxs);
        }
    }

    // Extend `all_keys` with loaded addresses for Frame 2 / Frame 3
    scratch.all_keys.extend_from_slice(&scratch.loaded_w);
    scratch.all_keys.extend_from_slice(&scratch.loaded_r);

    Ok(V5TxFrame1Predict::from_v5_f1a(
        sig_count, h_tail[0], h_tail[1], static_len, ix_count, fee_meta,
    ))
}

/// Decode one Frame `C` vote-lane transaction directly into canonical V2 Legacy message wire bytes.
#[allow(clippy::too_many_arguments)]
fn decode_v6_vote_msg_to_v2_bytes(
    vi: usize,
    sig_count: u8,
    tx_flags: u32,
    f0: &ArchiveV3Frame0V6,
    vote_r: &mut &[u8],
    tx_keys_32: &[[u8; 32]],
    all_keys: &mut Vec<CompactPubkey>,
    out_msg: &mut Vec<u8>,
) -> Result<(V5TxFrame1Predict, u32), String> {
    if !(1..=2).contains(&sig_count) {
        return Err(format!(
            "BZV3 v6 vote tx {vi} invalid sig_count {sig_count}"
        ));
    }
    let k_tx = f0.tx_pubkey_count() as u32;
    let h_tail = read_slice(vote_r, 2)?;
    let static_len = read_u32_fast(vote_r)? as usize;
    if static_len == 0 || static_len > MAX_SOLANA_TX_KEYS || usize::from(sig_count) > static_len {
        return Err(format!(
            "BZV3 v6 vote tx {vi} invalid static_len {static_len}"
        ));
    }
    all_keys.clear();
    all_keys.reserve(static_len);

    out_msg.push(0); // Legacy variant
    out_msg.push(sig_count);
    out_msg.extend_from_slice(h_tail);
    write_u32(out_msg, static_len as u32);
    for _ in 0..static_len {
        let lid = read_v6_local_id(vote_r, k_tx)?;
        all_keys.push(CompactPubkey::Id(lid));
        write_cpk(out_msg, f0.resolve_tx_local_id(lid)?);
    }

    // Recent blockhash
    let mut _nm = false;
    let rbh_start = *vote_r;
    match read_u32(vote_r)? {
        0 => {
            let _ = read_i32_track(vote_r, &mut _nm)?;
        }
        1 => {
            let _ = read_fixed32(vote_r)?;
        }
        other => return Err(format!("BZV3 v6 vote tx {vi} invalid rbh tag {other}")),
    }
    out_msg.extend_from_slice(&rbh_start[..rbh_start.len() - vote_r.len()]);

    // Single instruction (ix_count == 1)
    let prog_idx = read_u8(vote_r)?;
    let prog_lid = match all_keys.get(usize::from(prog_idx)) {
        Some(&CompactPubkey::Id(lid)) => lid,
        _ => return Err(format!("BZV3 v6 vote tx {vi} prog_idx out of bounds")),
    };
    if !tx_keys_32.is_empty() {
        let pk32 = tx_keys_32
            .get((prog_lid - 1) as usize)
            .ok_or("BZV3 v6 vote tx prog_lid out of tx_keys_32")?;
        if *pk32 != VOTE_PROGRAM_ID {
            return Err(format!(
                "BZV3 v6 Frame C vote tx {vi} program is not VOTE_PROGRAM_ID"
            ));
        }
    }
    out_msg.push(1); // ix_count = 1
    out_msg.push(prog_idx);
    let accts = read_byte_slice_track(vote_r, &mut _nm)?;
    write_u32(out_msg, accts.len() as u32);
    out_msg.extend_from_slice(accts);
    let ix_data_start = *vote_r;
    let data_tag = read_u32(vote_r)?;
    let is_compact_vote = match data_tag {
        0 | 2 => {
            let raw = read_byte_slice_track(vote_r, &mut _nm)?;
            if !is_consensus_vote_raw_bytes(raw) {
                return Err(format!(
                    "BZV3 v6 Frame C vote tx {vi} raw ix is not a consensus vote"
                ));
            }
            false
        }
        5 => {
            let _ = skip_vote_state_update(vote_r, &mut _nm)?;
            true
        }
        6 | 7 => {
            let _ = skip_vote_state_update(vote_r, &mut _nm)?;
            let _ = read_vote_hash_ref(vote_r, &mut _nm)?;
            true
        }
        8 => {
            let _ = skip_vote_state_update(vote_r, &mut _nm)?;
            let _ = read_vote_hash_ref(vote_r, &mut _nm)?;
            let _ = read_vote_hash_ref(vote_r, &mut _nm)?;
            true
        }
        other => return Err(format!("BZV3 v6 vote tx {vi} invalid ix tag {other}")),
    };
    if ((tx_flags & ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX) != 0) != is_compact_vote {
        return Err(format!(
            "BZV3 v6 vote tx {vi} HAS_COMPACT_VOTE_IX disagrees with ix tag {data_tag}"
        ));
    }
    out_msg.extend_from_slice(&ix_data_start[..ix_data_start.len() - vote_r.len()]);

    let fee_meta = V5F1aFeeMeta {
        kind: 0,
        limit: None,
        price: None,
        cu_class: if is_compact_vote { 1 } else { 0 },
        cb_ix_count: 0,
    };
    let pred =
        V5TxFrame1Predict::from_v5_f1a(sig_count, h_tail[0], h_tail[1], static_len, 1, fee_meta);
    Ok((pred, prog_lid))
}

/// Shared state + trace decoder into V2 `CompactMetaV1` wire bytes for BOTH Main Lane and Vote Lane.
#[allow(clippy::too_many_arguments)]
fn decode_v6_state_and_trace_to_v2_bytes(
    out_ti: usize,
    f0: &ArchiveV3Frame0V6,
    is_vote_lane: bool,
    tx_pred: V5TxFrame1Predict,
    sr: &mut &[u8],
    mut trace_r: Option<&mut &[u8]>,
    scratch: &mut V6DecodeScratch,
    out_meta: &mut Vec<u8>,
) -> Result<(), String> {
    let mask = read_u8(sr)?;
    if (mask & META_STATE_BIT_LOADED_ADDRS) != 0 {
        return Err(format!(
            "BZV3 v6 tx {out_ti} state must not set META_STATE_BIT_LOADED_ADDRS"
        ));
    }
    if is_vote_lane
        && (mask & (META_STATE_BIT_TOKEN_OPS | META_STATE_BIT_REWARDS | META_STATE_BIT_RETURN_DATA))
            != 0
    {
        return Err(format!(
            "BZV3 v6 vote tx {out_ti} forbids token_ops/rewards/return_data in Frame C"
        ));
    }

    // 1. err
    let err_raw = if (mask & META_STATE_BIT_ERR) != 0 {
        let s = *sr;
        let mut _nm = false;
        skip_compact_tx_error(sr, &mut _nm)?;
        Some(&s[..s.len() - sr.len()])
    } else {
        None
    };
    // 2. fee
    let fee = if (mask & META_STATE_BIT_CUSTOM_FEE) != 0 {
        tx_pred.predicted_fee.wrapping_add(read_i64(sr)? as u64)
    } else {
        tx_pred.predicted_fee
    };

    // 3. SOL balances (isolated per lane!)
    let sol_hdr = read_u8(sr)?;
    let sol_raw_fallback = if (sol_hdr & 1) != 0 {
        if sol_hdr != 0x01 {
            return Err(format!(
                "BZV3 v6 tx {out_ti} invalid SOL RawFallback {sol_hdr:#x}"
            ));
        }
        let s = *sr;
        let pre_n = read_u32(sr)? as usize;
        for _ in 0..pre_n {
            let _ = read_u64(sr)?;
        }
        let post_n = read_u32(sr)? as usize;
        for _ in 0..post_n {
            let _ = read_u64(sr)?;
        }
        Some(&s[..s.len() - sr.len()])
    } else {
        let sol_state = if is_vote_lane {
            &mut scratch.vote_sol_state
        } else {
            &mut scratch.main_sol_state
        };
        let has_pre_ov = (sol_hdr & (1 << 1)) != 0;
        let sol_zero_sum = (sol_hdr & (1 << 2)) != 0;
        let inline_ch = (sol_hdr >> 3) as usize;
        let changed_count = if inline_ch == 31 {
            read_u32(sr)? as usize
        } else {
            inline_ch
        };
        scratch.pre_balances.clear();
        scratch.pre_balances.reserve(scratch.all_keys.len());
        for i in 0..scratch.all_keys.len() {
            let pk = scratch.all_keys[i];
            let val = sol_state.get_or_try_insert_with(pk, || read_u64(sr))?;
            scratch.pre_balances.push(val);
        }
        if has_pre_ov {
            let ov_count = read_u32(sr)? as usize;
            let mut pos = 0u32;
            for oi in 0..ov_count {
                let d = read_u32(sr)?;
                pos = if oi == 0 {
                    d
                } else {
                    if d == 0 {
                        return Err("non-ascending SOL pre_override index".into());
                    }
                    pos.checked_add(d).ok_or("SOL index overflow")?
                };
                let delta = read_i64(sr)?;
                let slot = scratch
                    .pre_balances
                    .get_mut(pos as usize)
                    .ok_or("SOL pre_override OOB")?;
                *slot = slot.wrapping_add(delta as u64);
                sol_state.insert(scratch.all_keys[pos as usize], *slot);
            }
        }
        scratch.post_balances.clear();
        scratch
            .post_balances
            .extend_from_slice(&scratch.pre_balances);
        let mut pos = 0u32;
        let mut sum_other = 0i128;
        for ci in 0..changed_count {
            let d = read_u32(sr)?;
            pos = if ci == 0 {
                d
            } else {
                if d == 0 {
                    return Err("non-ascending SOL post_change index".into());
                }
                pos.checked_add(d).ok_or("SOL index overflow")?
            };
            if sol_zero_sum && pos == 0 {
                return Err("v6 SOL zero-sum must not include account 0".into());
            }
            let delta = read_i64(sr)?;
            sum_other += i128::from(delta);
            let slot = scratch
                .post_balances
                .get_mut(pos as usize)
                .ok_or("SOL post_change OOB")?;
            *slot = slot.wrapping_add(delta as u64);
            sol_state.insert(scratch.all_keys[pos as usize], *slot);
        }
        if sol_zero_sum {
            let pre0 = *scratch
                .pre_balances
                .first()
                .ok_or("v6 SOL zero-sum on empty account list")?;
            let post0 = u64::try_from(i128::from(pre0) - i128::from(fee) - sum_other)
                .map_err(|_| "v6 SOL zero-sum reconstructed balance out of u64")?;
            scratch.post_balances[0] = post0;
            sol_state.insert(scratch.all_keys[0], post0);
        }
        None
    };

    // Write CompactMetaV1 prefix: err, fee, pre_balances, post_balances
    if let Some(raw) = err_raw {
        out_meta.push(1);
        out_meta.extend_from_slice(raw);
    } else {
        out_meta.push(0);
    }
    write_u64(out_meta, fee);
    if let Some(raw_both) = sol_raw_fallback {
        out_meta.extend_from_slice(raw_both);
    } else {
        write_u64_vec(out_meta, &scratch.pre_balances);
        write_u64_vec(out_meta, &scratch.post_balances);
    }

    // Buffer tail (token balances, rewards, loaded, return_data, CU, cost) so we get CU BEFORE Frame 3 logs!
    let mut tail = std::mem::take(&mut scratch.meta_tail);
    tail.clear();

    // 7 & 8. Token balances (Main Lane only)
    if is_vote_lane {
        tail.push(0);
        tail.push(0);
    } else {
        let op_count = if (mask & META_STATE_BIT_TOKEN_OPS) != 0 {
            read_u32(sr)?
        } else {
            0
        };
        if op_count == TOKEN_OP_RAW_FALLBACK_SENTINEL {
            for _side in 0..2 {
                let mut _nm = false;
                let count = read_seq_len_track::<CompactTokenBalance>(sr, &mut _nm)?;
                write_u32(&mut tail, count as u32);
                for _ in 0..count {
                    let tb = read_token_balance_track(sr, &mut _nm)?;
                    write_u32(&mut tail, tb.account_index);
                    write_opt_cpk(
                        &mut tail,
                        tb.mint.map(|m| f0.resolve_main_local_cpk(m)).transpose()?,
                    );
                    write_opt_cpk(
                        &mut tail,
                        tb.owner.map(|o| f0.resolve_main_local_cpk(o)).transpose()?,
                    );
                    write_opt_cpk(
                        &mut tail,
                        tb.program_id
                            .map(|p| f0.resolve_main_local_cpk(p))
                            .transpose()?,
                    );
                    write_u64(&mut tail, tb.amount);
                    tail.push(tb.decimals);
                }
            }
        } else if op_count == 0 && scratch.main_tok_state.is_empty() {
            tail.push(0);
            tail.push(0);
        } else {
            let keys_len = scratch.all_keys.len();
            let cur_gen = scratch.ensure_tb_slots(keys_len);
            let mut pre_count = 0usize;
            let mut post_count = 0usize;
            let mut max_touched = 0usize;

            if !scratch.main_tok_state.is_empty() {
                for i in 0..keys_len {
                    if let Some(&st) = scratch.main_tok_state.get(scratch.all_keys[i]) {
                        scratch.pre_tb_gen[i] = cur_gen;
                        scratch.pre_tb_val[i] = st;
                        scratch.post_tb_gen[i] = cur_gen;
                        scratch.post_tb_val[i] = st;
                        pre_count += 1;
                        post_count += 1;
                        max_touched = i + 1;
                    }
                }
            }
            let mut idx = 0u32;
            for oi in 0..op_count {
                let tag = read_u8(sr)?;
                let pd = read_u32(sr)?;
                idx = if oi == 0 {
                    pd
                } else {
                    if pd == 0 {
                        return Err("non-ascending token op index".into());
                    }
                    idx.checked_add(pd).ok_or("token op index overflow")?
                };
                let iu = idx as usize;
                if iu >= keys_len {
                    return Err(format!("tx {out_ti} token op idx {idx} OOB"));
                }
                if iu + 1 > max_touched {
                    max_touched = iu + 1;
                }
                let op_code = tag & 0x07;
                let allowed_mask: u8 = if op_code == 1 { 0x1F } else { 0x07 };
                if (tag & !allowed_mask) != 0 {
                    return Err(format!("token op tag {tag:#x} has nonzero reserved bits"));
                }
                match op_code {
                    0 => {
                        let delta = read_i64(sr)?;
                        if scratch.post_tb_gen[iu] != cur_gen {
                            return Err("token delta op on unpredicted index".into());
                        }
                        scratch.post_tb_val[iu].amount =
                            scratch.post_tb_val[iu].amount.wrapping_add(delta as u64);
                    }
                    1 => {
                        let kind = (tag >> 3) & 0x03;
                        let mint_idx = read_u32(sr)? as usize;
                        let bm = f0.block_mints.get(mint_idx).ok_or("mint_idx OOB")?;
                        let res_mint = Some(f0.resolve_main_local_cpk(bm.mint)?);
                        let res_prog = bm
                            .program_id
                            .map(|p| f0.resolve_main_local_cpk(p))
                            .transpose()?;
                        let owner = Some(f0.resolve_main_local_cpk(read_cpk(sr)?)?);
                        let amt1 = read_u64(sr)?;
                        let amt2 = if kind == 1 {
                            amt1.wrapping_add(read_i64(sr)? as u64)
                        } else {
                            amt1
                        };
                        if kind == 0 || kind == 1 || kind == 2 {
                            if scratch.pre_tb_gen[iu] != cur_gen {
                                scratch.pre_tb_gen[iu] = cur_gen;
                                pre_count += 1;
                            }
                            scratch.pre_tb_val[iu] = TokenAcctState {
                                mint: res_mint,
                                owner,
                                program_id: res_prog,
                                decimals: bm.decimals,
                                amount: amt1,
                            };
                        }
                        if kind == 0 || kind == 1 || kind == 3 {
                            if scratch.post_tb_gen[iu] != cur_gen {
                                scratch.post_tb_gen[iu] = cur_gen;
                                post_count += 1;
                            }
                            scratch.post_tb_val[iu] = TokenAcctState {
                                mint: res_mint,
                                owner,
                                program_id: res_prog,
                                decimals: bm.decimals,
                                amount: amt2,
                            };
                        }
                    }
                    2 => {
                        if scratch.post_tb_gen[iu] == cur_gen {
                            scratch.post_tb_gen[iu] = 0;
                            post_count -= 1;
                        }
                    }
                    3 => {
                        if scratch.pre_tb_gen[iu] == cur_gen {
                            scratch.pre_tb_gen[iu] = 0;
                            pre_count -= 1;
                        }
                        if scratch.post_tb_gen[iu] == cur_gen {
                            scratch.post_tb_gen[iu] = 0;
                            post_count -= 1;
                        }
                    }
                    4 => {
                        let pmask = read_u8(sr)?;
                        if (pmask & !0x03) != 0 {
                            return Err("token override reserved bits".into());
                        }
                        if scratch.pre_tb_gen[iu] == cur_gen {
                            scratch.pre_tb_gen[iu] = 0;
                            pre_count -= 1;
                        }
                        if scratch.post_tb_gen[iu] == cur_gen {
                            scratch.post_tb_gen[iu] = 0;
                            post_count -= 1;
                        }
                        let resolve_ov = |st: TokenAcctState| -> Result<TokenAcctState, String> {
                            Ok(TokenAcctState {
                                mint: st.mint.map(|m| f0.resolve_main_local_cpk(m)).transpose()?,
                                owner: st
                                    .owner
                                    .map(|o| f0.resolve_main_local_cpk(o))
                                    .transpose()?,
                                program_id: st
                                    .program_id
                                    .map(|p| f0.resolve_main_local_cpk(p))
                                    .transpose()?,
                                decimals: st.decimals,
                                amount: st.amount,
                            })
                        };
                        if (pmask & 1) != 0 {
                            scratch.pre_tb_val[iu] =
                                resolve_ov(decode_tok_override_state_local(sr)?)?;
                            scratch.pre_tb_gen[iu] = cur_gen;
                            pre_count += 1;
                        }
                        if (pmask & 2) != 0 {
                            scratch.post_tb_val[iu] =
                                resolve_ov(decode_tok_override_state_local(sr)?)?;
                            scratch.post_tb_gen[iu] = cur_gen;
                            post_count += 1;
                        }
                    }
                    5 => {
                        if scratch.pre_tb_gen[iu] != cur_gen || scratch.post_tb_gen[iu] != cur_gen {
                            return Err("v6 token zero-sum op 5 on unpredicted index".into());
                        }
                        let target_mint = scratch.pre_tb_val[iu]
                            .mint
                            .ok_or("v6 token op 5 missing mint")?;
                        let mut sum_other = 0i128;
                        for j in 0..iu {
                            if scratch.pre_tb_gen[j] == cur_gen
                                && scratch.post_tb_gen[j] == cur_gen
                                && scratch.pre_tb_val[j].mint == Some(target_mint)
                                && scratch.post_tb_val[j].mint == Some(target_mint)
                            {
                                sum_other += i128::from(scratch.post_tb_val[j].amount)
                                    - i128::from(scratch.pre_tb_val[j].amount);
                            }
                        }
                        let post_amt =
                            u64::try_from(i128::from(scratch.pre_tb_val[iu].amount) - sum_other)
                                .map_err(|_| "v6 token op 5 balance out of u64")?;
                        scratch.post_tb_val[iu].amount = post_amt;
                    }
                    6 => {
                        let mint_idx = read_u32(sr)? as usize;
                        let bm = f0.block_mints.get(mint_idx).ok_or("mint_idx OOB")?;
                        let res_mint = Some(f0.resolve_main_local_cpk(bm.mint)?);
                        let res_prog = bm
                            .program_id
                            .map(|p| f0.resolve_main_local_cpk(p))
                            .transpose()?;
                        let owner = Some(f0.resolve_main_local_cpk(read_cpk(sr)?)?);
                        let pre_amt = read_u64(sr)?;
                        let mut sum_other = 0i128;
                        for j in 0..iu {
                            if scratch.pre_tb_gen[j] == cur_gen
                                && scratch.post_tb_gen[j] == cur_gen
                                && scratch.pre_tb_val[j].mint == res_mint
                                && scratch.post_tb_val[j].mint == res_mint
                            {
                                sum_other += i128::from(scratch.post_tb_val[j].amount)
                                    - i128::from(scratch.pre_tb_val[j].amount);
                            }
                        }
                        let post_amt = u64::try_from(i128::from(pre_amt) - sum_other)
                            .map_err(|_| "v6 token op 6 balance out of u64")?;
                        if scratch.pre_tb_gen[iu] != cur_gen {
                            scratch.pre_tb_gen[iu] = cur_gen;
                            pre_count += 1;
                        }
                        scratch.pre_tb_val[iu] = TokenAcctState {
                            mint: res_mint,
                            owner,
                            program_id: res_prog,
                            decimals: bm.decimals,
                            amount: pre_amt,
                        };
                        if scratch.post_tb_gen[iu] != cur_gen {
                            scratch.post_tb_gen[iu] = cur_gen;
                            post_count += 1;
                        }
                        scratch.post_tb_val[iu] = TokenAcctState {
                            mint: res_mint,
                            owner,
                            program_id: res_prog,
                            decimals: bm.decimals,
                            amount: post_amt,
                        };
                    }
                    other => return Err(format!("invalid token op code {other}")),
                }
            }

            // Write pre_token_balances & post_token_balances and update running main_tok_state!
            write_u32(&mut tail, pre_count as u32);
            for i in 0..max_touched {
                if scratch.pre_tb_gen[i] == cur_gen {
                    write_token_balance_wire(&mut tail, i as u32, &scratch.pre_tb_val[i]);
                }
            }
            write_u32(&mut tail, post_count as u32);
            for i in 0..max_touched {
                if scratch.post_tb_gen[i] == cur_gen {
                    write_token_balance_wire(&mut tail, i as u32, &scratch.post_tb_val[i]);
                    scratch
                        .main_tok_state
                        .insert(scratch.all_keys[i], scratch.post_tb_val[i]);
                } else if scratch.pre_tb_gen[i] == cur_gen {
                    scratch.main_tok_state.remove(scratch.all_keys[i]);
                }
            }
        }
    }

    // 9. tx rewards
    if (mask & META_STATE_BIT_REWARDS) != 0 {
        rewrite_rewards_pubkeys_advancing(sr, &mut tail, |pk| f0.resolve_main_local_cpk(pk))?;
    } else {
        tail.push(0);
    }
    // 10 & 11. loaded_writable & loaded_readonly (epoch IDs!)
    if is_vote_lane {
        tail.push(0);
        tail.push(0);
    } else {
        write_u32(&mut tail, scratch.loaded_w.len() as u32);
        for &pk in &scratch.loaded_w {
            write_cpk(&mut tail, f0.resolve_main_local_cpk(pk)?);
        }
        write_u32(&mut tail, scratch.loaded_r.len() as u32);
        for &pk in &scratch.loaded_r {
            write_cpk(&mut tail, f0.resolve_main_local_cpk(pk)?);
        }
    }
    // 12. return_data
    if (mask & META_STATE_BIT_RETURN_DATA) != 0 {
        tail.push(1);
        rewrite_return_data_pubkey_advancing(sr, &mut tail, |pk| f0.resolve_main_local_cpk(pk))?;
    } else {
        tail.push(0);
    }
    // 13 & 14. CU + cost_units
    let cu_consumed = if (mask & META_STATE_BIT_COMPUTE_UNITS) != 0 {
        let cu = if tx_pred.predicted_cu != 0 {
            tx_pred.predicted_cu.wrapping_add(read_i64(sr)? as u64)
        } else {
            read_u64(sr)?
        };
        tail.push(1);
        write_u64(&mut tail, cu);
        Some(cu)
    } else {
        tail.push(0);
        None
    };
    if (mask & META_STATE_BIT_COST_UNITS) != 0 {
        let pred_cost = tx_pred.predicted_cost_units(
            cu_consumed,
            if is_vote_lane {
                0
            } else {
                scratch.loaded_w.len()
            },
        );
        let cs = pred_cost.wrapping_add(read_i64(sr)? as u64);
        tail.push(1);
        write_u64(&mut tail, cs);
    } else {
        tail.push(0);
    }

    // 5 & 6. Frame 3 trace (inner_instructions + logs) — now that we know `cu_consumed`!
    if let Some(tr) = trace_r.as_mut() {
        decode_v5_inner_instructions_to_wincode(
            tr,
            &scratch.all_keys,
            &scratch.tx_keys_32,
            &mut scratch.patches,
            &mut scratch.cpi_trace,
            out_meta,
        )
        .map_err(|e| format!("decode BZV3 v6 tx {out_ti} inner_instructions: {e}"))?;
        scratch.log_state.reset(tx_pred.cu_limit, cu_consumed);
        decode_v5_logs_to_wincode_with_resolver(
            tr,
            |pk| {
                if is_vote_lane {
                    f0.resolve_tx_local_cpk(pk)
                } else {
                    f0.resolve_main_local_cpk(pk)
                }
            },
            &scratch.all_keys,
            &scratch.tx_keys_32,
            &scratch.top_prog_lids,
            &scratch.cpi_trace,
            &mut scratch.log_state,
            &mut scratch.patches,
            out_meta,
        )
        .map_err(|e| format!("decode BZV3 v6 tx {out_ti} logs: {e}"))?;
    } else {
        out_meta.push(0);
        out_meta.push(0);
    }
    out_meta.extend_from_slice(&tail);
    scratch.meta_tail = tail;
    Ok(())
}

// ---------------------------------------------------------------------------
// 7. Zero-Copy Streaming Cursor (`V6DirectCursor`) — Full, `votes=false`, `mode=state`, `lite`
// ---------------------------------------------------------------------------

/// Mode for [`V6DirectCursor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V6DirectCursorMode {
    /// Full block: Main Lane + Vote Lane interleaved via `vote_bitmap`, full messages + state + trace.
    Full,
    /// `votes=false`: Main Lane ONLY (0 bytes of Frame `C` vote lane!), full messages + state + trace.
    NoVotes,
    /// `mode=state`: `F0 + F1a + F2` ONLY — exact `all_keys`, `header`, `fee`, `pre/post_balances`,
    /// `pre/post_token_balances`, `err`, `return_data`, `compute_units`, `cost_units` with O(1) reward skip
    /// and ZERO bytes of `F1b`, `F3`, or `C`!
    StateOnly,
    /// `lite` mode: messages + optional rewards only (0 bytes of Frame 2 state or Frame 3 trace).
    Lite { include_votes: bool },
}

/// Metadata yielded per transaction by [`V6DirectCursor::next_tx_into`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V6DirectTxMeta {
    pub block_tx_index: u32,
    pub lane_tx_index: u32,
    pub is_vote_lane: bool,
    pub tx_flags: u32,
    pub has_meta: bool,
    pub sig_count: u8,
}

/// Zero-V2-reserialization streaming cursor over uncompressed `BZV3 v6` frames.
/// Keeps dense 1-based local pubkey IDs (`1..=K_main` / `1..=K_main+K_vote` / `1..=K_total`)
/// intact so Worker / WASM / native consumers resolve every pubkey in `O(1)` (`pubkeys[lid - 1]`).
pub struct V6DirectCursor<'a, 's> {
    f0: &'a ArchiveV3Frame0V6,
    scratch: &'s mut V6DecodeScratch,
    mode: V6DirectCursorMode,
    main_flags_bytes: &'a [u8],
    main_acct_r: &'a [u8],
    main_exec_r: &'a [u8],
    main_f1b_r: &'a [u8],
    main_state_r: Option<&'a [u8]>,
    main_f3_r: Option<&'a [u8]>,
    vote_flags_bytes: &'a [u8],
    vote_msgs_r: &'a [u8],
    vote_state_r: Option<&'a [u8]>,
    vote_trace_r: Option<&'a [u8]>,
    pub consensus_block_id: Option<[u8; 32]>,
    pub block_markers: Vec<Vec<u8>>,
    out_tx_index: usize,
    out_tx_total: usize,
    main_idx: usize,
    vote_idx: usize,
}

impl<'a, 's> V6DirectCursor<'a, 's> {
    /// Open a zero-copy `BZV3 v6` streaming cursor and return `(cursor, Option<V6RewardsStream>)`.
    /// Note: `V6RewardsStream` sits at the tail of `F2` so callers that want `rewards=false` simply
    /// drop it in `0 ns` without skipping a single reward!
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        f0: &'a ArchiveV3Frame0V6,
        rewards_kind: u8,
        mode: V6DirectCursorMode,
        f1a_bytes: &'a [u8],
        f2_bytes: Option<&'a [u8]>,
        f1b_bytes: Option<&'a [u8]>,
        f3_bytes: Option<&'a [u8]>,
        frame_c_bytes: Option<&'a [u8]>,
        key_source: Option<V3KeySource<'_>>,
        scratch: &'s mut V6DecodeScratch,
    ) -> Result<(Self, Option<V6RewardsStream<'a>>), String> {
        let include_votes = matches!(
            mode,
            V6DirectCursorMode::Full
                | V6DirectCursorMode::Lite {
                    include_votes: true
                }
        );
        let need_state = !matches!(mode, V6DirectCursorMode::Lite { .. });
        let need_trace = matches!(mode, V6DirectCursorMode::Full | V6DirectCursorMode::NoVotes);

        scratch.reset_block(f0.main_pubkey_ids.len(), f0.tx_pubkey_count());
        if let Some(ks) = key_source {
            if include_votes && f0.has_vote_lane() {
                ks.resolve_epoch_id_slices(
                    &[&f0.main_pubkey_ids, &f0.vote_only_pubkey_ids],
                    &[],
                    &mut scratch.tx_keys_32,
                )?;
            } else {
                ks.resolve_epoch_id_slices(&[&f0.main_pubkey_ids], &[], &mut scratch.tx_keys_32)?;
            }
        }

        let (main_flags_bytes, main_acct_r, main_exec_r) =
            split_v6_frame1a_sections(f1a_bytes, f0.main_tx_count)?;

        let (rewards_stream, main_state_r) = match f2_bytes {
            Some(b) => {
                let rs = V6RewardsStream::open(rewards_kind, b)?;
                let st = need_state.then_some(rs.state_arena);
                (Some(rs), st)
            }
            None => (None, None),
        };

        let parsed_c = match frame_c_bytes {
            Some(cb) if !cb.is_empty() => {
                if include_votes {
                    Some(parse_v6_frame_c_sections(cb, f0.vote_tx_count)?)
                } else if !f0.has_vote_lane() {
                    Some(parse_v6_frame_c_sections(cb, 0)?)
                } else {
                    let cm = decode_v6_frame_c_consensus_only(cb)?;
                    Some(ParsedV6FrameC {
                        consensus_block_id: cm.consensus_block_id,
                        block_markers: cm.block_markers,
                        vote_lane: None,
                    })
                }
            }
            _ => {
                if include_votes && f0.has_vote_lane() {
                    return Err("V6DirectCursor with include_votes=true requires Frame C".into());
                }
                None
            }
        };

        let (vote_flags_bytes, vote_msgs_r, vote_state_r, vote_trace_r) =
            if let Some(vl) = parsed_c.as_ref().and_then(|c| c.vote_lane) {
                (
                    vl.tx_flags_bytes,
                    vl.msgs_arena,
                    need_state.then_some(vl.state_arena),
                    need_trace.then_some(vl.trace_arena),
                )
            } else {
                (&[][..], &[][..], None, None)
            };

        let out_tx_total = if include_votes {
            f0.total_tx_count() as usize
        } else {
            f0.main_tx_count as usize
        };

        Ok((
            Self {
                f0,
                scratch,
                mode,
                main_flags_bytes,
                main_acct_r,
                main_exec_r,
                main_f1b_r: f1b_bytes.unwrap_or(&[]),
                main_state_r,
                main_f3_r: if need_trace {
                    f3_bytes.filter(|b| !b.is_empty())
                } else {
                    None
                },
                vote_flags_bytes,
                vote_msgs_r,
                vote_state_r,
                vote_trace_r,
                consensus_block_id: parsed_c.as_ref().and_then(|c| c.consensus_block_id),
                block_markers: parsed_c.map(|c| c.block_markers).unwrap_or_default(),
                out_tx_index: 0,
                out_tx_total,
                main_idx: 0,
                vote_idx: 0,
            },
            rewards_stream,
        ))
    }

    #[inline]
    pub const fn tx_count(&self) -> usize {
        self.out_tx_total
    }

    /// Decode the next transaction directly into `msg` and `meta` (local pubkey IDs intact).
    pub fn next_tx_into(
        &mut self,
        msg: &mut MessageScratch<'a>,
        meta: &mut MetaScratch<'a>,
    ) -> Result<Option<V6DirectTxMeta>, String> {
        if self.out_tx_index >= self.out_tx_total {
            return Ok(None);
        }
        let include_votes = matches!(
            self.mode,
            V6DirectCursorMode::Full
                | V6DirectCursorMode::Lite {
                    include_votes: true
                }
        );
        let is_vote = include_votes && self.f0.is_vote_tx(self.out_tx_index);
        let block_tx_index = if include_votes {
            self.out_tx_index as u32
        } else {
            // Find true block_tx_index for this Main-Lane tx when skipping votes
            let mut bti = self.out_tx_index + self.vote_idx;
            while self.f0.is_vote_tx(bti) {
                self.vote_idx += 1;
                bti += 1;
            }
            bti as u32
        };
        self.out_tx_index += 1;

        if is_vote {
            let vi = self.vote_idx;
            self.vote_idx += 1;
            let tx_flags = read_v6_tx_flags_at(self.vote_flags_bytes, vi)?;
            let sig_count = self.f0.vote_sig_counts[vi];
            let is_compact_vote = msg.decode_v6_vote_tx(
                sig_count,
                self.f0.tx_pubkey_count() as u32,
                &mut self.vote_msgs_r,
            )?;
            if ((tx_flags & ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX) != 0) != is_compact_vote {
                return Err(format!(
                    "V6DirectCursor vote tx {vi} HAS_COMPACT_VOTE_IX disagrees with ix tag"
                ));
            }
            let prog_lid = match msg
                .instructions
                .first()
                .and_then(|ix| msg.account_keys.get(usize::from(ix.program_id_index)))
            {
                Some(&CompactPubkey::Id(lid)) => lid,
                _ => return Err("V6DirectCursor vote tx invalid program_id_index".into()),
            };
            if !self.scratch.tx_keys_32.is_empty()
                && self.scratch.tx_keys_32.get((prog_lid - 1) as usize) != Some(&VOTE_PROGRAM_ID)
            {
                return Err(format!(
                    "V6DirectCursor vote tx {vi} program is not VOTE_PROGRAM_ID"
                ));
            }
            let fee_meta = V5F1aFeeMeta {
                kind: 0,
                limit: None,
                price: None,
                cu_class: if is_compact_vote { 1 } else { 0 },
                cb_ix_count: 0,
            };
            let tx_pred = V5TxFrame1Predict::from_v5_f1a(
                sig_count,
                msg.header.num_readonly_signed_accounts,
                msg.header.num_readonly_unsigned_accounts,
                msg.account_keys.len(),
                1,
                fee_meta,
            );
            let has_meta =
                (tx_flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0 && self.vote_state_r.is_some();
            if has_meta {
                self.scratch.all_keys.clear();
                self.scratch.all_keys.extend_from_slice(&msg.account_keys);
                self.scratch.loaded_w.clear();
                self.scratch.loaded_r.clear();
                self.scratch.top_prog_lids.clear();
                self.scratch.top_prog_lids.push(prog_lid);
                decode_v6_direct_meta_into(
                    block_tx_index as usize,
                    self.f0,
                    true,
                    tx_pred,
                    self.vote_state_r.as_mut().unwrap(),
                    self.vote_trace_r.as_mut(),
                    self.scratch,
                    meta,
                )?;
            } else {
                meta.clear_all();
            }
            return Ok(Some(V6DirectTxMeta {
                block_tx_index,
                lane_tx_index: vi as u32,
                is_vote_lane: true,
                tx_flags,
                has_meta,
                sig_count,
            }));
        }

        // Main Lane transaction
        let mi = self.main_idx;
        self.main_idx += 1;
        let tx_flags = read_v6_tx_flags_at(self.main_flags_bytes, mi)?;
        if (tx_flags
            & (ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK | ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK))
            != 0
        {
            return Err(format!(
                "V6DirectCursor forbids raw fallback flags {tx_flags:#x}"
            ));
        }
        let sig_count = self.f0.main_sig_counts[mi];
        let k_main = self.f0.main_pubkey_ids.len() as u32;

        // Decode F1a accounts_arena + exec_meta_arena into `msg`
        let acct_tag = read_u8(&mut self.main_acct_r)?;
        let kind = acct_tag & 0x03;
        let loaded_mode = (acct_tag >> 2) & 0x03;
        let inline_static = (acct_tag >> 4) as usize;
        if kind == 3 || loaded_mode == 3 {
            return Err(format!("V6DirectCursor invalid F1a tag {acct_tag:#x}"));
        }
        msg.kind = match kind {
            0 => MessageKind::Legacy,
            1 => MessageKind::V0,
            2 => MessageKind::V1,
            _ => unreachable!(),
        };
        msg.account_keys.clear();
        msg.lookups.clear();
        msg.instructions.clear();
        msg.lockouts.clear();
        msg.config = None;
        self.scratch.loaded_w.clear();
        self.scratch.loaded_r.clear();

        let static_len = if inline_static == 15 {
            read_u32_fast(&mut self.main_acct_r)? as usize
        } else {
            inline_static
        };
        if static_len > MAX_SOLANA_TX_KEYS || usize::from(sig_count) > static_len {
            return Err(format!("V6DirectCursor invalid static_len {static_len}"));
        }
        msg.account_keys.reserve(static_len);
        for _ in 0..static_len {
            let lid = read_v6_local_id(&mut self.main_acct_r, k_main)?;
            msg.account_keys.push(CompactPubkey::Id(lid));
        }
        if kind == 1 {
            let lut_count = read_u32_fast(&mut self.main_acct_r)? as usize;
            if lut_count > MAX_SOLANA_TX_KEYS {
                return Err("V6DirectCursor lut_count > 256".into());
            }
            msg.lookups.reserve(lut_count);
            for _ in 0..lut_count {
                let table_lid = read_v6_local_id(&mut self.main_acct_r, k_main)?;
                let table_pk = CompactPubkey::Id(table_lid);
                let wn = read_u32_fast(&mut self.main_acct_r)? as usize;
                let w_idxs = read_slice(&mut self.main_acct_r, wn)?;
                if loaded_mode == 1 {
                    for &idx in w_idxs {
                        let resolved = self.scratch.main_alt_cache.get_or_try_insert_with(
                            table_pk,
                            idx,
                            || {
                                read_v6_local_id(&mut self.main_acct_r, k_main)
                                    .map(CompactPubkey::Id)
                            },
                        )?;
                        self.scratch.loaded_w.push(resolved);
                    }
                }
                let rn = read_u32_fast(&mut self.main_acct_r)? as usize;
                let r_idxs = read_slice(&mut self.main_acct_r, rn)?;
                if loaded_mode == 1 {
                    for &idx in r_idxs {
                        let resolved = self.scratch.main_alt_cache.get_or_try_insert_with(
                            table_pk,
                            idx,
                            || {
                                read_v6_local_id(&mut self.main_acct_r, k_main)
                                    .map(CompactPubkey::Id)
                            },
                        )?;
                        self.scratch.loaded_r.push(resolved);
                    }
                }
                msg.lookups.push(crate::wire_decode::ScratchLookup {
                    account_key: table_pk,
                    writable_indexes: w_idxs,
                    readonly_indexes: r_idxs,
                });
            }
        }
        if loaded_mode == 2 {
            let lw = read_u32_fast(&mut self.main_acct_r)? as usize;
            for _ in 0..lw {
                self.scratch
                    .loaded_w
                    .push(CompactPubkey::Id(read_v6_local_id(
                        &mut self.main_acct_r,
                        k_main,
                    )?));
            }
            let lr = read_u32_fast(&mut self.main_acct_r)? as usize;
            for _ in 0..lr {
                self.scratch
                    .loaded_r
                    .push(CompactPubkey::Id(read_v6_local_id(
                        &mut self.main_acct_r,
                        k_main,
                    )?));
            }
        }

        // exec_meta_arena
        let exec_tag = read_u8(&mut self.main_exec_r)?;
        let inline_ix = (exec_tag & 0x0F) as usize;
        let has_limit = (exec_tag & 0x10) != 0;
        let has_price = (exec_tag & 0x20) != 0;
        let cu_class = (exec_tag >> 6) & 0x03;
        let h_tail = read_slice(&mut self.main_exec_r, 2)?;
        msg.header = CompactMessageHeader {
            num_required_signatures: sig_count,
            num_readonly_signed_accounts: h_tail[0],
            num_readonly_unsigned_accounts: h_tail[1],
        };
        let limit = if has_limit {
            Some(read_u32(&mut self.main_exec_r)?)
        } else {
            None
        };
        let price = if has_price {
            Some(read_u64(&mut self.main_exec_r)?)
        } else {
            None
        };
        let cb_ix_count = match cu_class {
            0 => V5F1aFeeMeta::implicit_cb_ix_count(kind, has_limit, has_price),
            1 => 0,
            2 | 3 => read_u32(&mut self.main_exec_r)?,
            _ => unreachable!(),
        };
        let ix_count = if inline_ix == 15 {
            read_u32_fast(&mut self.main_exec_r)? as usize
        } else {
            inline_ix
        };
        let outer_progs = read_slice(&mut self.main_exec_r, ix_count)?;
        let fee_meta = V5F1aFeeMeta {
            kind,
            limit,
            price,
            cu_class,
            cb_ix_count,
        };
        fee_meta.validate_for_ix_count(ix_count)?;
        let tx_pred = V5TxFrame1Predict::from_v5_f1a(
            sig_count, h_tail[0], h_tail[1], static_len, ix_count, fee_meta,
        );

        if self.mode != V6DirectCursorMode::StateOnly {
            msg.decode_v6_main_split_body(outer_progs, fee_meta, &mut self.main_f1b_r)?;
        }

        let has_meta =
            (tx_flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0 && self.main_state_r.is_some();
        if has_meta {
            self.scratch.all_keys.clear();
            self.scratch.all_keys.extend_from_slice(&msg.account_keys);
            self.scratch
                .all_keys
                .extend_from_slice(&self.scratch.loaded_w);
            self.scratch
                .all_keys
                .extend_from_slice(&self.scratch.loaded_r);
            self.scratch.top_prog_lids.clear();
            for &p_idx in outer_progs {
                let lid = match self.scratch.all_keys.get(usize::from(p_idx)) {
                    Some(&CompactPubkey::Id(id)) => id,
                    _ => 0,
                };
                self.scratch.top_prog_lids.push(lid);
            }
            decode_v6_direct_meta_into(
                block_tx_index as usize,
                self.f0,
                false,
                tx_pred,
                self.main_state_r.as_mut().unwrap(),
                self.main_f3_r.as_mut(),
                self.scratch,
                meta,
            )?;
        } else {
            meta.clear_all();
        }

        Ok(Some(V6DirectTxMeta {
            block_tx_index,
            lane_tx_index: mi as u32,
            is_vote_lane: false,
            tx_flags,
            has_meta,
            sig_count,
        }))
    }
}

/// Shared zero-copy direct `MetaScratch` decoder (keeping local pubkey IDs intact!).
#[allow(clippy::too_many_arguments)]
fn decode_v6_direct_meta_into<'a>(
    out_ti: usize,
    f0: &ArchiveV3Frame0V6,
    is_vote_lane: bool,
    tx_pred: V5TxFrame1Predict,
    sr: &mut &'a [u8],
    mut trace_r: Option<&mut &'a [u8]>,
    scratch: &mut V6DecodeScratch,
    meta: &mut MetaScratch<'a>,
) -> Result<(), String> {
    meta.clear_all();
    let mask = read_u8(sr)?;
    if (mask & META_STATE_BIT_LOADED_ADDRS) != 0 {
        return Err(format!(
            "V6DirectCursor tx {out_ti} must not set META_STATE_BIT_LOADED_ADDRS"
        ));
    }

    if (mask & META_STATE_BIT_ERR) != 0 {
        meta.err = Some(crate::wire_decode::read_tx_error(sr)?);
    }
    meta.fee = if (mask & META_STATE_BIT_CUSTOM_FEE) != 0 {
        tx_pred.predicted_fee.wrapping_add(read_i64(sr)? as u64)
    } else {
        tx_pred.predicted_fee
    };
    if !is_vote_lane {
        meta.loaded_writable_addresses
            .extend_from_slice(&scratch.loaded_w);
        meta.loaded_readonly_addresses
            .extend_from_slice(&scratch.loaded_r);
    }

    // SOL balances
    let sol_hdr = read_u8(sr)?;
    if (sol_hdr & 1) != 0 {
        if sol_hdr != 0x01 {
            return Err(format!(
                "V6DirectCursor invalid SOL RawFallback {sol_hdr:#x}"
            ));
        }
        let pre_n = read_u32(sr)? as usize;
        meta.pre_balances.reserve(pre_n.min(4096));
        for _ in 0..pre_n {
            meta.pre_balances.push(read_u64(sr)?);
        }
        let post_n = read_u32(sr)? as usize;
        meta.post_balances.reserve(post_n.min(4096));
        for _ in 0..post_n {
            meta.post_balances.push(read_u64(sr)?);
        }
    } else {
        let sol_state = if is_vote_lane {
            &mut scratch.vote_sol_state
        } else {
            &mut scratch.main_sol_state
        };
        let has_pre_ov = (sol_hdr & (1 << 1)) != 0;
        let sol_zero_sum = (sol_hdr & (1 << 2)) != 0;
        let inline_ch = (sol_hdr >> 3) as usize;
        let changed_count = if inline_ch == 31 {
            read_u32(sr)? as usize
        } else {
            inline_ch
        };
        meta.pre_balances.reserve(scratch.all_keys.len());
        for i in 0..scratch.all_keys.len() {
            let val = sol_state.get_or_try_insert_with(scratch.all_keys[i], || read_u64(sr))?;
            meta.pre_balances.push(val);
        }
        if has_pre_ov {
            let ov_count = read_u32(sr)? as usize;
            let mut pos = 0u32;
            for oi in 0..ov_count {
                let d = read_u32(sr)?;
                pos = if oi == 0 {
                    d
                } else {
                    if d == 0 {
                        return Err("non-ascending SOL pre_override index".into());
                    }
                    pos.checked_add(d).ok_or("SOL index overflow")?
                };
                let delta = read_i64(sr)?;
                let slot = meta
                    .pre_balances
                    .get_mut(pos as usize)
                    .ok_or("SOL pre_override OOB")?;
                *slot = slot.wrapping_add(delta as u64);
                sol_state.insert(scratch.all_keys[pos as usize], *slot);
            }
        }
        meta.post_balances.extend_from_slice(&meta.pre_balances);
        let mut pos = 0u32;
        let mut sum_other = 0i128;
        for ci in 0..changed_count {
            let d = read_u32(sr)?;
            pos = if ci == 0 {
                d
            } else {
                if d == 0 {
                    return Err("non-ascending SOL post_change index".into());
                }
                pos.checked_add(d).ok_or("SOL index overflow")?
            };
            if sol_zero_sum && pos == 0 {
                return Err("v6 SOL zero-sum must not include account 0".into());
            }
            let delta = read_i64(sr)?;
            sum_other += i128::from(delta);
            let slot = meta
                .post_balances
                .get_mut(pos as usize)
                .ok_or("SOL post_change OOB")?;
            *slot = slot.wrapping_add(delta as u64);
            sol_state.insert(scratch.all_keys[pos as usize], *slot);
        }
        if sol_zero_sum {
            let pre0 = *meta
                .pre_balances
                .first()
                .ok_or("v6 SOL zero-sum on empty account list")?;
            let post0 = u64::try_from(i128::from(pre0) - i128::from(meta.fee) - sum_other)
                .map_err(|_| "v6 SOL zero-sum reconstructed balance out of u64")?;
            meta.post_balances[0] = post0;
            sol_state.insert(scratch.all_keys[0], post0);
        }
    }

    // Token balances (Main Lane only, keeping local pubkey IDs!)
    if !is_vote_lane {
        let op_count = if (mask & META_STATE_BIT_TOKEN_OPS) != 0 {
            read_u32(sr)?
        } else {
            0
        };
        if op_count == TOKEN_OP_RAW_FALLBACK_SENTINEL {
            let pre_n = read_u32(sr)? as usize;
            meta.pre_token_balances.reserve(pre_n.min(1024));
            for _ in 0..pre_n {
                meta.pre_token_balances
                    .push(crate::wire_decode::read_token_balance(sr)?);
            }
            let post_n = read_u32(sr)? as usize;
            meta.post_token_balances.reserve(post_n.min(1024));
            for _ in 0..post_n {
                meta.post_token_balances
                    .push(crate::wire_decode::read_token_balance(sr)?);
            }
        } else if !(op_count == 0 && scratch.main_tok_state.is_empty()) {
            let keys_len = scratch.all_keys.len();
            let cur_gen = scratch.ensure_tb_slots(keys_len);
            let mut max_touched = 0usize;
            if !scratch.main_tok_state.is_empty() {
                for i in 0..keys_len {
                    if let Some(&st) = scratch.main_tok_state.get(scratch.all_keys[i]) {
                        scratch.pre_tb_gen[i] = cur_gen;
                        scratch.pre_tb_val[i] = st;
                        scratch.post_tb_gen[i] = cur_gen;
                        scratch.post_tb_val[i] = st;
                        max_touched = i + 1;
                    }
                }
            }
            let mut idx = 0u32;
            for oi in 0..op_count {
                let tag = read_u8(sr)?;
                let pd = read_u32(sr)?;
                idx = if oi == 0 {
                    pd
                } else {
                    if pd == 0 {
                        return Err("non-ascending token op index".into());
                    }
                    idx.checked_add(pd).ok_or("token op index overflow")?
                };
                let iu = idx as usize;
                if iu >= keys_len {
                    return Err("token op idx OOB".into());
                }
                if iu + 1 > max_touched {
                    max_touched = iu + 1;
                }
                let op_code = tag & 0x07;
                match op_code {
                    0 => {
                        let delta = read_i64(sr)?;
                        scratch.post_tb_val[iu].amount =
                            scratch.post_tb_val[iu].amount.wrapping_add(delta as u64);
                    }
                    1 => {
                        let kind = (tag >> 3) & 0x03;
                        let mint_idx = read_u32(sr)? as usize;
                        let bm = f0.block_mints.get(mint_idx).ok_or("mint_idx OOB")?;
                        let owner = Some(read_cpk(sr)?);
                        let amt1 = read_u64(sr)?;
                        let amt2 = if kind == 1 {
                            amt1.wrapping_add(read_i64(sr)? as u64)
                        } else {
                            amt1
                        };
                        if kind == 0 || kind == 1 || kind == 2 {
                            scratch.pre_tb_gen[iu] = cur_gen;
                            scratch.pre_tb_val[iu] = TokenAcctState {
                                mint: Some(bm.mint),
                                owner,
                                program_id: bm.program_id,
                                decimals: bm.decimals,
                                amount: amt1,
                            };
                        }
                        if kind == 0 || kind == 1 || kind == 3 {
                            scratch.post_tb_gen[iu] = cur_gen;
                            scratch.post_tb_val[iu] = TokenAcctState {
                                mint: Some(bm.mint),
                                owner,
                                program_id: bm.program_id,
                                decimals: bm.decimals,
                                amount: amt2,
                            };
                        }
                    }
                    2 => scratch.post_tb_gen[iu] = 0,
                    3 => {
                        scratch.pre_tb_gen[iu] = 0;
                        scratch.post_tb_gen[iu] = 0;
                    }
                    4 => {
                        let pmask = read_u8(sr)?;
                        scratch.pre_tb_gen[iu] = 0;
                        scratch.post_tb_gen[iu] = 0;
                        if (pmask & 1) != 0 {
                            scratch.pre_tb_val[iu] = decode_tok_override_state_local(sr)?;
                            scratch.pre_tb_gen[iu] = cur_gen;
                        }
                        if (pmask & 2) != 0 {
                            scratch.post_tb_val[iu] = decode_tok_override_state_local(sr)?;
                            scratch.post_tb_gen[iu] = cur_gen;
                        }
                    }
                    5 => {
                        let target_mint = scratch.pre_tb_val[iu]
                            .mint
                            .ok_or("v6 direct token op 5 missing mint")?;
                        let mut sum_other = 0i128;
                        for j in 0..iu {
                            if scratch.pre_tb_gen[j] == cur_gen
                                && scratch.post_tb_gen[j] == cur_gen
                                && scratch.pre_tb_val[j].mint == Some(target_mint)
                                && scratch.post_tb_val[j].mint == Some(target_mint)
                            {
                                sum_other += i128::from(scratch.post_tb_val[j].amount)
                                    - i128::from(scratch.pre_tb_val[j].amount);
                            }
                        }
                        scratch.post_tb_val[iu].amount =
                            u64::try_from(i128::from(scratch.pre_tb_val[iu].amount) - sum_other)
                                .map_err(|_| "v6 direct token op 5 out of u64")?;
                    }
                    6 => {
                        let mint_idx = read_u32(sr)? as usize;
                        let bm = f0.block_mints.get(mint_idx).ok_or("mint_idx OOB")?;
                        let owner = Some(read_cpk(sr)?);
                        let pre_amt = read_u64(sr)?;
                        let mut sum_other = 0i128;
                        for j in 0..iu {
                            if scratch.pre_tb_gen[j] == cur_gen
                                && scratch.post_tb_gen[j] == cur_gen
                                && scratch.pre_tb_val[j].mint == Some(bm.mint)
                                && scratch.post_tb_val[j].mint == Some(bm.mint)
                            {
                                sum_other += i128::from(scratch.post_tb_val[j].amount)
                                    - i128::from(scratch.pre_tb_val[j].amount);
                            }
                        }
                        let post_amt = u64::try_from(i128::from(pre_amt) - sum_other)
                            .map_err(|_| "v6 direct token op 6 out of u64")?;
                        scratch.pre_tb_gen[iu] = cur_gen;
                        scratch.pre_tb_val[iu] = TokenAcctState {
                            mint: Some(bm.mint),
                            owner,
                            program_id: bm.program_id,
                            decimals: bm.decimals,
                            amount: pre_amt,
                        };
                        scratch.post_tb_gen[iu] = cur_gen;
                        scratch.post_tb_val[iu] = TokenAcctState {
                            mint: Some(bm.mint),
                            owner,
                            program_id: bm.program_id,
                            decimals: bm.decimals,
                            amount: post_amt,
                        };
                    }
                    other => return Err(format!("V6DirectCursor invalid token op {other}")),
                }
            }
            for i in 0..max_touched {
                if scratch.pre_tb_gen[i] == cur_gen {
                    let st = scratch.pre_tb_val[i];
                    meta.pre_token_balances.push(CompactTokenBalance {
                        account_index: i as u32,
                        mint: st.mint,
                        owner: st.owner,
                        program_id: st.program_id,
                        amount: st.amount,
                        decimals: st.decimals,
                    });
                }
                if scratch.post_tb_gen[i] == cur_gen {
                    let st = scratch.post_tb_val[i];
                    meta.post_token_balances.push(CompactTokenBalance {
                        account_index: i as u32,
                        mint: st.mint,
                        owner: st.owner,
                        program_id: st.program_id,
                        amount: st.amount,
                        decimals: st.decimals,
                    });
                    scratch.main_tok_state.insert(scratch.all_keys[i], st);
                } else if scratch.pre_tb_gen[i] == cur_gen {
                    scratch.main_tok_state.remove(scratch.all_keys[i]);
                }
            }
        }
    }

    // Rewards, return_data, CU, cost_units
    if (mask & META_STATE_BIT_REWARDS) != 0 {
        let count = read_u32(sr)? as usize;
        meta.rewards.reserve(count.min(256));
        for _ in 0..count {
            meta.rewards.push(crate::wire_decode::read_reward(sr)?);
        }
    }
    if (mask & META_STATE_BIT_RETURN_DATA) != 0 {
        let pid = read_cpk(sr)?;
        let len = read_u32(sr)? as usize;
        let data = read_slice(sr, len)?;
        meta.return_data = Some((pid, data));
    }
    if (mask & META_STATE_BIT_COMPUTE_UNITS) != 0 {
        meta.compute_units_consumed = Some(if tx_pred.predicted_cu != 0 {
            tx_pred.predicted_cu.wrapping_add(read_i64(sr)? as u64)
        } else {
            read_u64(sr)?
        });
    }
    if (mask & META_STATE_BIT_COST_UNITS) != 0 {
        let pred_cost = tx_pred.predicted_cost_units(
            meta.compute_units_consumed,
            if is_vote_lane {
                0
            } else {
                scratch.loaded_w.len()
            },
        );
        meta.cost_units = Some(pred_cost.wrapping_add(read_i64(sr)? as u64));
    }

    if let Some(tr) = trace_r.as_mut() {
        decode_v5_inner_instructions_direct(
            tr,
            &scratch.all_keys,
            &scratch.tx_keys_32,
            &mut scratch.patches,
            &mut scratch.cpi_trace,
            meta,
        )?;
        scratch
            .log_state
            .reset(tx_pred.cu_limit, meta.compute_units_consumed);
        let tx_key_bound = if is_vote_lane {
            f0.tx_pubkey_count()
        } else {
            f0.main_pubkey_ids.len()
        };
        decode_v5_logs_direct(
            tr,
            &scratch.all_keys,
            &scratch.tx_keys_32,
            tx_key_bound,
            &scratch.top_prog_lids,
            &scratch.cpi_trace,
            &mut scratch.log_state,
            &mut scratch.patches,
            meta,
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 8. Signature Split / Interleave & Strict Frame-0 / Lane Verifier
// ---------------------------------------------------------------------------

/// Split block-order raw Ed25519 signatures (`64 * total_sigs`) into `[main_sigs]` and `[vote_sigs]`
/// using `f0.vote_bitmap`, `f0.main_sig_counts`, and `f0.vote_sig_counts`.
pub fn split_sigs_by_vote_bitmap(
    all_sigs: &[u8],
    f0: &ArchiveV3Frame0V6,
    main_out: &mut Vec<u8>,
    vote_out: &mut Vec<u8>,
) -> Result<(), String> {
    let expected_bytes = (f0.total_sig_count() as usize)
        .checked_mul(64)
        .ok_or("signature byte count overflow")?;
    if all_sigs.len() != expected_bytes {
        return Err(format!(
            "split_sigs_by_vote_bitmap: all_sigs len {} != expected {expected_bytes}",
            all_sigs.len()
        ));
    }
    main_out.clear();
    vote_out.clear();
    if !f0.has_vote_lane() {
        main_out.extend_from_slice(all_sigs);
        return Ok(());
    }
    main_out.reserve((f0.main_sig_total() as usize) * 64);
    vote_out.reserve((f0.vote_sig_total() as usize) * 64);

    let total_tx = f0.total_tx_count() as usize;
    let mut off = 0usize;
    let mut mi = 0usize;
    let mut vi = 0usize;
    for ti in 0..total_tx {
        if f0.is_vote_tx(ti) {
            let n = usize::from(f0.vote_sig_counts[vi]) * 64;
            vi += 1;
            vote_out.extend_from_slice(&all_sigs[off..off + n]);
            off += n;
        } else {
            let n = usize::from(f0.main_sig_counts[mi]) * 64;
            mi += 1;
            main_out.extend_from_slice(&all_sigs[off..off + n]);
            off += n;
        }
    }
    debug_assert_eq!(off, all_sigs.len());
    Ok(())
}

/// Re-interleave `[main_sigs]` and `[vote_sigs]` back into exact block-order raw Ed25519 signatures
/// (`64 * total_sigs`) for PoH / Ed25519 / full `getBlock` verification.
pub fn interleave_sigs_by_vote_bitmap(
    main_sigs: &[u8],
    vote_sigs: &[u8],
    f0: &ArchiveV3Frame0V6,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let exp_main = (f0.main_sig_total() as usize) * 64;
    let exp_vote = (f0.vote_sig_total() as usize) * 64;
    if main_sigs.len() != exp_main || vote_sigs.len() != exp_vote {
        return Err(format!(
            "interleave_sigs_by_vote_bitmap: got ({}, {}) != expected ({exp_main}, {exp_vote})",
            main_sigs.len(),
            vote_sigs.len()
        ));
    }
    out.clear();
    if !f0.has_vote_lane() {
        out.extend_from_slice(main_sigs);
        return Ok(());
    }
    out.reserve(exp_main + exp_vote);
    let total_tx = f0.total_tx_count() as usize;
    let mut m_off = 0usize;
    let mut v_off = 0usize;
    let mut mi = 0usize;
    let mut vi = 0usize;
    for ti in 0..total_tx {
        if f0.is_vote_tx(ti) {
            let n = usize::from(f0.vote_sig_counts[vi]) * 64;
            vi += 1;
            out.extend_from_slice(&vote_sigs[v_off..v_off + n]);
            v_off += n;
        } else {
            let n = usize::from(f0.main_sig_counts[mi]) * 64;
            mi += 1;
            out.extend_from_slice(&main_sigs[m_off..m_off + n]);
            m_off += n;
        }
    }
    Ok(())
}

/// Fast Frame-0 `v6` signature-counts + lane-bitmap extractor (skips `7c` reward-only keys!).
pub fn decode_v6_frame0_sig_counts_for_slot(
    f0_bytes: &[u8],
    expected_slot: Option<u64>,
) -> Result<(u32, u32, Vec<u8>, Vec<u8>, Vec<u8>), String> {
    if !is_v3_frame0_v6(f0_bytes) {
        return Err("missing or unsupported BZV3 v6 Frame 0".into());
    }
    let mut r = &f0_bytes[5..];
    let f0_flags = read_u8(&mut r)?;
    if (f0_flags & !F0_V6_KNOWN_FLAGS) != 0 {
        return Err(format!("BZV3 v6 Frame 0 unknown f0_flags {f0_flags:#x}"));
    }
    let has_vote = (f0_flags & F0_V6_FLAG_HAS_VOTE_LANE) != 0;
    let slot = read_u64(&mut r)?;
    if let Some(exp) = expected_slot
        && slot != exp
    {
        return Err(format!("BZV3 v6 Frame 0 slot {slot} != expected {exp}"));
    }
    let main_tx_count = read_u32_fast(&mut r)?;
    let vote_tx_count = if has_vote { read_u32_fast(&mut r)? } else { 0 };
    let total_tx = (main_tx_count as usize)
        .checked_add(vote_tx_count as usize)
        .filter(|&n| n <= MAX_FRAME0_TX_COUNT)
        .ok_or("BZV3 v6 Frame 0 total_tx_count overflow")?;

    // Skip 6..=12
    let _max_main = read_u32_fast(&mut r)?;
    let k_main = read_u32_fast(&mut r)?;
    skip_n_varints(&mut r, k_main as usize)?;
    let p_cnt = read_u32_fast(&mut r)?;
    skip_n_varints(&mut r, p_cnt as usize)?;
    let m_cnt = read_u32_fast(&mut r)?;
    for _ in 0..m_cnt {
        let _ = read_u32_fast(&mut r)?;
        let _ = read_u32_fast(&mut r)?;
        let _ = read_u8(&mut r)?;
    }
    if has_vote {
        let _max_vote = read_u32_fast(&mut r)?;
        let k_vote = read_u32_fast(&mut r)?;
        skip_n_varints(&mut r, k_vote as usize)?;
    }
    let bh_cnt = read_u32_fast(&mut r)?;
    skip_n_varints(&mut r, bh_cnt as usize)?;
    if has_vote {
        let vr_cnt = read_u32_fast(&mut r)?;
        skip_n_varints(&mut r, vr_cnt as usize)?;
    }

    let mut main_sc = Vec::new();
    if main_tx_count > 0 {
        decode_frame0_rle_signature_counts_into(&mut r, main_tx_count, &mut main_sc)?;
    }
    let mut vote_sc = Vec::new();
    let mut vote_bm = Vec::new();
    if has_vote {
        decode_frame0_rle_signature_counts_into(&mut r, vote_tx_count, &mut vote_sc)?;
        let bm = read_slice(&mut r, total_tx.div_ceil(8))?;
        vote_bm.extend_from_slice(bm);
    }
    Ok((main_tx_count, vote_tx_count, main_sc, vote_sc, vote_bm))
}

/// Reusable scratch for zero-alloc independent `BZV3 v6` Frame 0 filter & lane verification.
pub struct V6Frame0VerifyScratch {
    id_to_local: DenseIdLookup,
    main_bits: Vec<u64>,
    vote_only_bits: Vec<u64>,
    rew_only_bits: Vec<u64>,
    main_prog_bits: Vec<u64>,
    mint_seen: FastSet<(u32, u32, u8)>,
    bh_seen: FastSet<i32>,
    vote_refs: FastMap<u32, u8>,
    exp_vrefs: Vec<CompactVoteRef>,
    main_sig_counts: Vec<u8>,
    vote_sig_counts: Vec<u8>,
    vote_bitmap: Vec<u8>,
    tx_lids: Vec<u32>,
    tx_static_lids: Vec<u32>,
    tx_loaded_lids: Vec<u32>,
    tx_top_prog_idxs: Vec<u8>,
    tx_cpi_prog_idxs: Vec<u32>,
    tx_mints: Vec<(u32, u32, u8)>,
    tx_vote_refs: Vec<(u32, u8)>,
    rare_log_stream: CompactLogStream,
}

impl Default for V6Frame0VerifyScratch {
    fn default() -> Self {
        Self {
            id_to_local: DenseIdLookup::with_overflow_capacity(2048),
            main_bits: Vec::with_capacity(64),
            vote_only_bits: Vec::with_capacity(64),
            rew_only_bits: Vec::with_capacity(16),
            main_prog_bits: Vec::with_capacity(64),
            mint_seen: FastSet::with_capacity_and_hasher(64, Default::default()),
            bh_seen: FastSet::with_capacity_and_hasher(16, Default::default()),
            vote_refs: FastMap::with_capacity_and_hasher(64, Default::default()),
            exp_vrefs: Vec::with_capacity(64),
            main_sig_counts: Vec::with_capacity(1024),
            vote_sig_counts: Vec::with_capacity(2048),
            vote_bitmap: Vec::with_capacity(512),
            tx_lids: Vec::with_capacity(128),
            tx_static_lids: Vec::with_capacity(64),
            tx_loaded_lids: Vec::with_capacity(64),
            tx_top_prog_idxs: Vec::with_capacity(16),
            tx_cpi_prog_idxs: Vec::with_capacity(64),
            tx_mints: Vec::with_capacity(16),
            tx_vote_refs: Vec::with_capacity(4),
            rare_log_stream: CompactLogStream {
                events: Vec::new(),
                strings: StringTable::default(),
                data: blockzilla_compact::DataTable::default(),
            },
        }
    }
}

#[inline(always)]
fn set_bitset_bit(bits: &mut [u64], idx: usize) -> bool {
    let word = &mut bits[idx >> 6];
    let mask = 1u64 << (idx & 63);
    let was_zero = (*word & mask) == 0;
    *word |= mask;
    was_zero
}

#[inline]
fn all_bitset_bits_set(bits: &[u64], count: usize) -> bool {
    let full_words = count >> 6;
    for &w in &bits[..full_words] {
        if w != u64::MAX {
            return false;
        }
    }
    let rem = count & 63;
    if rem != 0 {
        let mask = (1u64 << rem) - 1;
        if (bits[full_words] & mask) != mask {
            return false;
        }
    }
    true
}

/// Zero-alloc independent verifier for `BZV3 v6` Frame 0 filter completeness, 7a/7b/7c disjointness,
/// `main_program_lids`, `block_mints`, `block_blockhash_ids`, `block_vote_refs`, `vote_bitmap`,
/// signature counts, and Main-Lane G1 prohibition against a decoded block.
pub fn verify_v6_frame0_filters_against_block_with_scratch(
    f0: &ArchiveV3Frame0V6,
    block: &ArchiveV2HotBlockBlob,
    key_source: V3KeySource<'_>,
    scratch: &mut V6Frame0VerifyScratch,
) -> Result<(), String> {
    if f0.slot != block.header.slot {
        return Err(format!(
            "verify_v6_frame0: slot {} != block slot {}",
            f0.slot, block.header.slot
        ));
    }
    let tx_count = block.tx_rows.len();
    if f0.total_tx_count() != block.tx_count || tx_count != block.tx_count as usize {
        return Err(format!(
            "verify_v6_frame0: total_tx_count {} != block tx_count {}",
            f0.total_tx_count(),
            block.tx_count
        ));
    }

    // Build `f0` local ID lookup across 7a (`1..=k_main`), 7b (`k_main+1..=k_tx`), and
    // 7c (`k_tx+1..=k_all`), verifying strict ascending order, disjointness, and `max_*_id`.
    scratch.id_to_local.clear();
    let mut prev_id = 0u32;
    for (idx, &eid) in f0.main_pubkey_ids.iter().enumerate() {
        if eid <= prev_id {
            return Err("verify_v6_frame0: 7a main_pubkey_ids not strictly ascending".into());
        }
        prev_id = eid;
        scratch.id_to_local.insert(eid, (idx as u32) + 1);
    }
    let exp_max_main = f0.main_pubkey_ids.last().copied().unwrap_or(0);
    if f0.max_main_id != exp_max_main {
        return Err(format!(
            "verify_v6_frame0: max_main_id {} != {exp_max_main}",
            f0.max_main_id
        ));
    }
    let k_main = f0.main_pubkey_ids.len() as u32;
    prev_id = 0;
    for (idx, &eid) in f0.vote_only_pubkey_ids.iter().enumerate() {
        if eid <= prev_id {
            return Err("verify_v6_frame0: 7b vote_only_pubkey_ids not strictly ascending".into());
        }
        if scratch.id_to_local.get(eid).is_some() {
            return Err(format!(
                "verify_v6_frame0: 7b pubkey {eid} overlaps with 7a"
            ));
        }
        prev_id = eid;
        scratch.id_to_local.insert(eid, k_main + (idx as u32) + 1);
    }
    let exp_max_vote = f0.vote_only_pubkey_ids.last().copied().unwrap_or(0);
    if f0.max_vote_id != exp_max_vote {
        return Err(format!(
            "verify_v6_frame0: max_vote_id {} != {exp_max_vote}",
            f0.max_vote_id
        ));
    }
    let k_vote = f0.vote_only_pubkey_ids.len() as u32;
    let k_tx = k_main + k_vote;
    prev_id = 0;
    for (idx, &eid) in f0.reward_only_pubkey_ids.iter().enumerate() {
        if eid <= prev_id {
            return Err(
                "verify_v6_frame0: 7c reward_only_pubkey_ids not strictly ascending".into(),
            );
        }
        if scratch.id_to_local.get(eid).is_some() {
            return Err(format!(
                "verify_v6_frame0: 7c pubkey {eid} overlaps with 7a/7b"
            ));
        }
        prev_id = eid;
        scratch.id_to_local.insert(eid, k_tx + (idx as u32) + 1);
    }
    let k_rew = f0.reward_only_pubkey_ids.len() as u32;

    // Validate `main_program_lids` and `block_blockhash_ids` are strictly ascending up front
    // so exact set equality reduces to O(1) bitset / count checks with zero sorting.
    let mut prev_prog = 0u32;
    for &lid in &f0.main_program_lids {
        if lid <= prev_prog || lid > k_main {
            return Err(format!(
                "verify_v6_frame0: main_program_lids invalid or unsorted at slot {}",
                f0.slot
            ));
        }
        prev_prog = lid;
    }
    let mut prev_bh: Option<i32> = None;
    for &bh in &f0.block_blockhash_ids {
        if let Some(p) = prev_bh
            && bh <= p
        {
            return Err(format!(
                "verify_v6_frame0: block_blockhash_ids not strictly ascending at slot {}",
                f0.slot
            ));
        }
        prev_bh = Some(bh);
    }

    // Reset L1-resident bitsets & scratch accumulators
    let main_words = (k_main as usize).div_ceil(64);
    let vote_words = (k_vote as usize).div_ceil(64);
    let rew_words = (k_rew as usize).div_ceil(64);
    scratch.main_bits.clear();
    scratch.main_bits.resize(main_words, 0);
    scratch.vote_only_bits.clear();
    scratch.vote_only_bits.resize(vote_words, 0);
    scratch.rew_only_bits.clear();
    scratch.rew_only_bits.resize(rew_words, 0);
    scratch.main_prog_bits.clear();
    scratch.main_prog_bits.resize(main_words, 0);
    scratch.mint_seen.clear();
    scratch.bh_seen.clear();
    scratch.vote_refs.clear();
    scratch.exp_vrefs.clear();
    scratch.main_sig_counts.clear();
    scratch.vote_sig_counts.clear();
    scratch.vote_bitmap.clear();

    // Pre-resolve VOTE_PROGRAM_ID local ID from `key_source` (O(1) if `Frame0Resolved`!).
    let mut cached_vote_lid: Option<u32> = None;
    let resolve_eid = |pk: CompactPubkey| -> Result<u32, String> {
        match pk {
            CompactPubkey::Id(id) if id != 0 => Ok(id),
            _ => Err("verify_v6_frame0: raw or zero pubkey in decoded v6 block".into()),
        }
    };
    let mut is_vote_prog_lid = |lid: u32| -> Result<bool, String> {
        if let Some(v) = cached_vote_lid {
            return Ok(lid == v);
        }
        let pk_opt = match key_source {
            V3KeySource::Frame0Resolved(keys) => keys.get((lid - 1) as usize).copied(),
            other => {
                let eid = if lid <= k_main {
                    f0.main_pubkey_ids[(lid - 1) as usize]
                } else if lid <= k_tx {
                    f0.vote_only_pubkey_ids[(lid - k_main - 1) as usize]
                } else {
                    return Ok(false);
                };
                other.resolve_epoch_pubkey(CompactPubkey::Id(eid))?
            }
        };
        if pk_opt == Some(VOTE_PROGRAM_ID) {
            cached_vote_lid = Some(lid);
            return Ok(true);
        }
        Ok(false)
    };

    let has_vote_lane = f0.has_vote_lane();
    if has_vote_lane {
        scratch.vote_bitmap.resize(tx_count.div_ceil(8), 0);
    }
    let mut main_prog_count = 0usize;

    for (ti, row) in block.tx_rows.iter().enumerate() {
        if has_vote_lane {
            scratch.tx_lids.clear();
        }
        scratch.tx_static_lids.clear();
        scratch.tx_loaded_lids.clear();
        scratch.tx_top_prog_idxs.clear();
        scratch.tx_cpi_prog_idxs.clear();
        scratch.tx_mints.clear();
        scratch.tx_vote_refs.clear();

        let mslice = block
            .message_bytes
            .get(row.message_offset as usize..(row.message_offset + row.message_len) as usize)
            .ok_or_else(|| format!("verify_v6_frame0: tx {ti} message range out of bounds"))?;
        let dslice = block
            .metadata_bytes
            .get(row.metadata_offset as usize..(row.metadata_offset + row.metadata_len) as usize)
            .ok_or_else(|| format!("verify_v6_frame0: tx {ti} metadata range out of bounds"))?;

        let mut msg_is_consensus_vote = false;
        let is_raw_tx = (row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0;
        let has_meta = (row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0;
        let is_raw_meta = (row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK) != 0;

        if !is_raw_tx {
            let mut r = mslice;
            let mut nm = false;
            let variant = read_u32_track(&mut r, &mut nm)?;
            let hdr = read_message_header(&mut r)?;
            if variant == 2 {
                let _ = <CompactTransactionConfig as SchemaRead<StrictCfg>>::get(&mut r)
                    .map_err(|e| format!("verify_v6_frame0: tx {ti} V1 cfg: {e}"))?;
            }
            let key_count = read_seq_len_track::<CompactPubkey>(&mut r, &mut nm)?;
            for _ in 0..key_count {
                let eid = resolve_eid(read_cpk_track(&mut r, &mut nm)?)?;
                let lid = scratch.id_to_local.get(eid).ok_or_else(|| {
                    format!(
                        "verify_v6_frame0: pubkey {eid} missing from Frame 0 at slot {}",
                        f0.slot
                    )
                })?;
                scratch.tx_static_lids.push(lid);
                if has_vote_lane {
                    scratch.tx_lids.push(lid);
                } else {
                    if lid > k_main {
                        return Err(format!(
                            "verify_v6_frame0: 7a main_pubkey_ids mismatch at slot {}",
                            f0.slot
                        ));
                    }
                    set_bitset_bit(&mut scratch.main_bits, (lid - 1) as usize);
                }
            }
            match read_u32_track(&mut r, &mut nm)? {
                0 => {
                    let bhid = read_i32_track(&mut r, &mut nm)?;
                    scratch.bh_seen.insert(bhid);
                }
                1 => {
                    let _ = read_fixed32(&mut r)?;
                }
                other => return Err(format!("verify_v6_frame0: tx {ti} rbh tag {other}")),
            }
            let ix_count = read_seq_len_track::<u8>(&mut r, &mut nm)?;
            let mut ix0_is_consensus_vote = false;
            for ixi in 0..ix_count {
                let prog_idx = read_u8(&mut r)?;
                scratch.tx_top_prog_idxs.push(prog_idx);
                let _accts = read_byte_slice_track(&mut r, &mut nm)?;
                let data_tag = read_u32_track(&mut r, &mut nm)?;
                let is_cons_vote_ix = match data_tag {
                    0 => is_consensus_vote_raw_bytes(read_byte_slice_track(&mut r, &mut nm)?),
                    1 => {
                        let _ = read_byte_slice_track(&mut r, &mut nm)?;
                        false
                    }
                    2 => is_consensus_vote_raw_bytes(read_byte_slice_track(&mut r, &mut nm)?),
                    3 => {
                        match read_u32_track(&mut r, &mut nm)? {
                            0 => {}
                            1 | 2 | 4 => {
                                let _ = read_u32_track(&mut r, &mut nm)?;
                            }
                            3 => {
                                let _ = read_u64_track(&mut r, &mut nm)?;
                            }
                            other => return Err(format!("verify_v6_frame0: cb tag {other}")),
                        }
                        false
                    }
                    4 => {
                        skip_system_instruction(&mut r, &mut nm)?;
                        false
                    }
                    5 => {
                        let h = skip_vote_state_update(&mut r, &mut nm)?;
                        if let ArchiveV2VoteHashRef::Block(bid) = h {
                            scratch.tx_vote_refs.push((bid, 1));
                        }
                        true
                    }
                    6 => {
                        let h = skip_vote_state_update(&mut r, &mut nm)?;
                        let _sw = read_vote_hash_ref(&mut r, &mut nm)?;
                        if let ArchiveV2VoteHashRef::Block(bid) = h {
                            scratch.tx_vote_refs.push((bid, 1));
                        }
                        true
                    }
                    7 => {
                        let h = skip_vote_state_update(&mut r, &mut nm)?;
                        let bid_h = read_vote_hash_ref(&mut r, &mut nm)?;
                        if let ArchiveV2VoteHashRef::Block(bid) = h {
                            scratch.tx_vote_refs.push((bid, 1));
                        }
                        if let ArchiveV2VoteHashRef::Block(bid) = bid_h {
                            scratch.tx_vote_refs.push((bid, 2));
                        }
                        true
                    }
                    8 => {
                        let h = skip_vote_state_update(&mut r, &mut nm)?;
                        let bid_h = read_vote_hash_ref(&mut r, &mut nm)?;
                        let _sw = read_vote_hash_ref(&mut r, &mut nm)?;
                        if let ArchiveV2VoteHashRef::Block(bid) = h {
                            scratch.tx_vote_refs.push((bid, 1));
                        }
                        if let ArchiveV2VoteHashRef::Block(bid) = bid_h {
                            scratch.tx_vote_refs.push((bid, 2));
                        }
                        true
                    }
                    other => return Err(format!("verify_v6_frame0: ix tag {other}")),
                };
                if ixi == 0
                    && ix_count == 1
                    && variant == 0
                    && (1..=2).contains(&hdr.num_required_signatures)
                    && (1..=2).contains(&row.signature_count)
                    && row.signature_count == hdr.num_required_signatures
                    && is_cons_vote_ix
                    && let Some(&prog_lid) = scratch.tx_static_lids.get(usize::from(prog_idx))
                    && is_vote_prog_lid(prog_lid)?
                {
                    ix0_is_consensus_vote = true;
                }
            }
            if variant == 1 {
                let lut_count = read_seq_len_track::<CompactPubkey>(&mut r, &mut nm)?;
                for _ in 0..lut_count {
                    let eid = resolve_eid(read_cpk_track(&mut r, &mut nm)?)?;
                    let lid = scratch.id_to_local.get(eid).ok_or_else(|| {
                        format!(
                            "verify_v6_frame0: LUT pubkey {eid} missing from Frame 0 at slot {}",
                            f0.slot
                        )
                    })?;
                    if has_vote_lane {
                        scratch.tx_lids.push(lid);
                    } else {
                        if lid > k_main {
                            return Err(format!(
                                "verify_v6_frame0: 7a main_pubkey_ids mismatch at slot {}",
                                f0.slot
                            ));
                        }
                        set_bitset_bit(&mut scratch.main_bits, (lid - 1) as usize);
                    }
                    let _ = read_byte_slice_track(&mut r, &mut nm)?;
                    let _ = read_byte_slice_track(&mut r, &mut nm)?;
                }
            }
            msg_is_consensus_vote = ix0_is_consensus_vote;
        }

        let mut inner_ix_non_empty = false;
        let mut tx_rewards_non_empty = false;
        if has_meta && !is_raw_meta {
            let mut r = dslice;
            let mut nm = false;
            match read_u8(&mut r)? {
                0 => {}
                1 => skip_compact_tx_error(&mut r, &mut nm)?,
                t => return Err(format!("verify_v6_frame0: tx {ti} err tag {t}")),
            }
            let _fee = read_u64_track(&mut r, &mut nm)?;
            let pre_n = read_seq_len_track::<u64>(&mut r, &mut nm)?;
            skip_n_varints(&mut r, pre_n)?;
            let post_n = read_seq_len_track::<u64>(&mut r, &mut nm)?;
            skip_n_varints(&mut r, post_n)?;
            let inner_before = r;
            let cpi_before = scratch.tx_cpi_prog_idxs.len();
            skip_inner_instructions(&mut r, &mut nm, Some(&mut scratch.tx_cpi_prog_idxs))?;
            if (inner_before.first() == Some(&1) && inner_before.get(1) != Some(&0))
                || scratch.tx_cpi_prog_idxs.len() > cpi_before
            {
                inner_ix_non_empty = true;
            }
            {
                let id_map = &scratch.id_to_local;
                let tx_lids = &mut scratch.tx_lids;
                let main_bits = &mut scratch.main_bits;
                let slot_num = f0.slot;
                skip_logs_with_callback(&mut r, &mut nm, &mut scratch.rare_log_stream, |pk| {
                    let eid = resolve_eid(pk)?;
                    let lid = id_map.get(eid).ok_or_else(|| {
                        format!(
                            "verify_v6_frame0: log pubkey {eid} missing from Frame 0 at slot {slot_num}"
                        )
                    })?;
                    if has_vote_lane {
                        tx_lids.push(lid);
                    } else {
                        if lid > k_main {
                            return Err(format!(
                                "verify_v6_frame0: 7a main_pubkey_ids mismatch at slot {slot_num}"
                            ));
                        }
                        set_bitset_bit(main_bits, (lid - 1) as usize);
                    }
                    Ok(())
                })?;
            }
            for _side in 0..2 {
                let tb_n = read_seq_len_track::<CompactTokenBalance>(&mut r, &mut nm)?;
                for _ in 0..tb_n {
                    let tb = read_token_balance_track(&mut r, &mut nm)?;
                    let mut m_lid = 0u32;
                    let mut p_lid = 0u32;
                    if let Some(m) = tb.mint {
                        let eid = resolve_eid(m)?;
                        m_lid = scratch.id_to_local.get(eid).ok_or_else(|| {
                            format!(
                                "verify_v6_frame0: mint pubkey {eid} missing from Frame 0 at slot {}",
                                f0.slot
                            )
                        })?;
                        if has_vote_lane {
                            scratch.tx_lids.push(m_lid);
                        } else {
                            if m_lid > k_main {
                                return Err(format!(
                                    "verify_v6_frame0: mint pubkey missing from 7a at slot {}",
                                    f0.slot
                                ));
                            }
                            set_bitset_bit(&mut scratch.main_bits, (m_lid - 1) as usize);
                        }
                    }
                    if let Some(o) = tb.owner {
                        let eid = resolve_eid(o)?;
                        let lid = scratch.id_to_local.get(eid).ok_or_else(|| {
                            format!(
                                "verify_v6_frame0: owner pubkey {eid} missing from Frame 0 at slot {}",
                                f0.slot
                            )
                        })?;
                        if has_vote_lane {
                            scratch.tx_lids.push(lid);
                        } else {
                            if lid > k_main {
                                return Err(format!(
                                    "verify_v6_frame0: 7a main_pubkey_ids mismatch at slot {}",
                                    f0.slot
                                ));
                            }
                            set_bitset_bit(&mut scratch.main_bits, (lid - 1) as usize);
                        }
                    }
                    if let Some(p) = tb.program_id {
                        let eid = resolve_eid(p)?;
                        p_lid = scratch.id_to_local.get(eid).ok_or_else(|| {
                            format!(
                                "verify_v6_frame0: token program {eid} missing from Frame 0 at slot {}",
                                f0.slot
                            )
                        })?;
                        if has_vote_lane {
                            scratch.tx_lids.push(p_lid);
                        } else {
                            if p_lid > k_main {
                                return Err(format!(
                                    "verify_v6_frame0: token program missing from 7a at slot {}",
                                    f0.slot
                                ));
                            }
                            set_bitset_bit(&mut scratch.main_bits, (p_lid - 1) as usize);
                        }
                    }
                    if m_lid != 0 {
                        scratch.tx_mints.push((m_lid, p_lid, tb.decimals));
                    }
                }
            }
            let rw_cnt = {
                let id_map = &scratch.id_to_local;
                let tx_lids = &mut scratch.tx_lids;
                let main_bits = &mut scratch.main_bits;
                let slot_num = f0.slot;
                skip_rewards_with_callback(&mut r, &mut nm, |pk| {
                    let eid = resolve_eid(pk)?;
                    let lid = id_map.get(eid).ok_or_else(|| {
                        format!(
                            "verify_v6_frame0: tx reward pubkey {eid} missing from Frame 0 at slot {slot_num}"
                        )
                    })?;
                    if has_vote_lane {
                        tx_lids.push(lid);
                    } else {
                        if lid > k_main {
                            return Err(format!(
                                "verify_v6_frame0: 7a main_pubkey_ids mismatch at slot {slot_num}"
                            ));
                        }
                        set_bitset_bit(main_bits, (lid - 1) as usize);
                    }
                    Ok(())
                })?
            };
            if rw_cnt > 0 {
                tx_rewards_non_empty = true;
            }
            for _side in 0..2 {
                let ln = read_seq_len_track::<CompactPubkey>(&mut r, &mut nm)?;
                for _ in 0..ln {
                    let eid = resolve_eid(read_cpk_track(&mut r, &mut nm)?)?;
                    let lid = scratch.id_to_local.get(eid).ok_or_else(|| {
                        format!(
                            "verify_v6_frame0: loaded pubkey {eid} missing from Frame 0 at slot {}",
                            f0.slot
                        )
                    })?;
                    scratch.tx_loaded_lids.push(lid);
                    if has_vote_lane {
                        scratch.tx_lids.push(lid);
                    } else {
                        if lid > k_main {
                            return Err(format!(
                                "verify_v6_frame0: 7a main_pubkey_ids mismatch at slot {}",
                                f0.slot
                            ));
                        }
                        set_bitset_bit(&mut scratch.main_bits, (lid - 1) as usize);
                    }
                }
            }
            match read_u8(&mut r)? {
                0 => {}
                1 => {
                    let eid = resolve_eid(read_cpk_track(&mut r, &mut nm)?)?;
                    let lid = scratch.id_to_local.get(eid).ok_or_else(|| {
                        format!(
                            "verify_v6_frame0: return_data pubkey {eid} missing from Frame 0 at slot {}",
                            f0.slot
                        )
                    })?;
                    if has_vote_lane {
                        scratch.tx_lids.push(lid);
                    } else {
                        if lid > k_main {
                            return Err(format!(
                                "verify_v6_frame0: 7a main_pubkey_ids mismatch at slot {}",
                                f0.slot
                            ));
                        }
                        set_bitset_bit(&mut scratch.main_bits, (lid - 1) as usize);
                    }
                    let _ = read_byte_slice_track(&mut r, &mut nm)?;
                }
                t => return Err(format!("verify_v6_frame0: tx {ti} return_data tag {t}")),
            }
            for _opt in 0..2 {
                match read_u8(&mut r)? {
                    0 => {}
                    1 => {
                        let _ = read_u64_track(&mut r, &mut nm)?;
                    }
                    t => return Err(format!("verify_v6_frame0: tx {ti} cu tag {t}")),
                }
            }
        }

        let is_vote_lane = msg_is_consensus_vote
            && is_consensus_vote_metadata_eligible(
                row.flags,
                inner_ix_non_empty,
                tx_rewards_non_empty,
            );
        if is_vote_lane != f0.is_vote_tx(ti) {
            return Err(format!(
                "verify_v6_frame0: tx {ti} lane mismatch (expected vote={is_vote_lane}, f0={})",
                f0.is_vote_tx(ti)
            ));
        }
        if is_vote_lane {
            scratch.vote_sig_counts.push(row.signature_count);
            if !scratch.vote_bitmap.is_empty() {
                scratch.vote_bitmap[ti >> 3] |= 1u8 << (ti & 7);
            }
            for &lid in &scratch.tx_lids {
                if lid > k_tx {
                    return Err(format!(
                        "verify_v6_frame0: 7b vote_only_pubkey_ids mismatch at slot {}",
                        f0.slot
                    ));
                }
                if lid > k_main {
                    set_bitset_bit(&mut scratch.vote_only_bits, (lid - k_main - 1) as usize);
                }
            }
            for &(bid, mask) in &scratch.tx_vote_refs {
                record_vote_ref(
                    ArchiveV2VoteHashRef::Block(bid),
                    mask,
                    &mut scratch.vote_refs,
                );
            }
        } else {
            if !scratch.tx_vote_refs.is_empty() {
                return Err(format!(
                    "verify_v6_frame0: G1 violation: Main-Lane tx {ti} contains VoteHashRef::Block"
                ));
            }
            scratch.main_sig_counts.push(row.signature_count);
            if has_vote_lane {
                for &lid in &scratch.tx_lids {
                    if lid > k_main {
                        return Err(format!(
                            "verify_v6_frame0: 7a main_pubkey_ids mismatch at slot {}",
                            f0.slot
                        ));
                    }
                    set_bitset_bit(&mut scratch.main_bits, (lid - 1) as usize);
                }
            }
            let static_n = scratch.tx_static_lids.len();
            for &pi in &scratch.tx_top_prog_idxs {
                let idx = usize::from(pi);
                let lid_opt = if idx < static_n {
                    Some(scratch.tx_static_lids[idx])
                } else {
                    scratch.tx_loaded_lids.get(idx - static_n).copied()
                };
                if let Some(lid) = lid_opt
                    && lid <= k_main
                    && set_bitset_bit(&mut scratch.main_prog_bits, (lid - 1) as usize)
                {
                    main_prog_count += 1;
                }
            }
            for &pi in &scratch.tx_cpi_prog_idxs {
                let idx = pi as usize;
                let lid_opt = if idx < static_n {
                    Some(scratch.tx_static_lids[idx])
                } else {
                    scratch.tx_loaded_lids.get(idx - static_n).copied()
                };
                if let Some(lid) = lid_opt
                    && lid <= k_main
                    && set_bitset_bit(&mut scratch.main_prog_bits, (lid - 1) as usize)
                {
                    main_prog_count += 1;
                }
            }
            for &(m_lid, p_lid, dec) in &scratch.tx_mints {
                if m_lid > k_main {
                    return Err("verify_v6_frame0: mint pubkey missing from 7a".into());
                }
                if p_lid > k_main {
                    return Err("verify_v6_frame0: token program missing from 7a".into());
                }
                scratch.mint_seen.insert((m_lid, p_lid, dec));
            }
        }
    }

    // Verify 7a / 7b / 7c exact sets in O(K/64) via L1 bitsets!
    if !all_bitset_bits_set(&scratch.main_bits, k_main as usize) {
        return Err(format!(
            "verify_v6_frame0: 7a main_pubkey_ids mismatch at slot {}",
            f0.slot
        ));
    }
    if !all_bitset_bits_set(&scratch.vote_only_bits, k_vote as usize) {
        return Err(format!(
            "verify_v6_frame0: 7b vote_only_pubkey_ids mismatch at slot {}",
            f0.slot
        ));
    }
    if let Some(rw) = block.header.rewards.as_ref() {
        for r in &rw.decoded {
            let eid = resolve_eid(r.pubkey)?;
            let lid = scratch.id_to_local.get(eid).ok_or_else(|| {
                format!(
                    "verify_v6_frame0: 7c reward_only_pubkey_ids mismatch at slot {}",
                    f0.slot
                )
            })?;
            if lid > k_tx {
                set_bitset_bit(&mut scratch.rew_only_bits, (lid - k_tx - 1) as usize);
            }
        }
    }
    if !all_bitset_bits_set(&scratch.rew_only_bits, k_rew as usize) {
        return Err(format!(
            "verify_v6_frame0: 7c reward_only_pubkey_ids mismatch at slot {}",
            f0.slot
        ));
    }

    // Verify `main_program_lids`, `block_mints`, `block_blockhash_ids`, `block_vote_refs`, sig counts & bitmap!
    if main_prog_count != f0.main_program_lids.len()
        || !f0.main_program_lids.iter().all(|&lid| {
            let idx = (lid - 1) as usize;
            (scratch.main_prog_bits[idx >> 6] & (1u64 << (idx & 63))) != 0
        })
    {
        return Err(format!(
            "verify_v6_frame0: main_program_lids mismatch at slot {}",
            f0.slot
        ));
    }
    if scratch.mint_seen.len() != f0.block_mints.len()
        || !f0.block_mints.iter().all(|m| {
            let m_lid = match m.mint {
                CompactPubkey::Id(l) => l,
                _ => 0,
            };
            let p_lid = match m.program_id {
                Some(CompactPubkey::Id(l)) => l,
                None => 0,
                _ => u32::MAX,
            };
            scratch.mint_seen.remove(&(m_lid, p_lid, m.decimals))
        })
        || !scratch.mint_seen.is_empty()
    {
        return Err(format!(
            "verify_v6_frame0: block_mints mismatch at slot {}",
            f0.slot
        ));
    }
    if scratch.bh_seen.len() != f0.block_blockhash_ids.len()
        || !f0
            .block_blockhash_ids
            .iter()
            .all(|bh| scratch.bh_seen.contains(bh))
    {
        return Err(format!(
            "verify_v6_frame0: block_blockhash_ids mismatch at slot {}",
            f0.slot
        ));
    }
    scratch
        .exp_vrefs
        .extend(
            scratch
                .vote_refs
                .iter()
                .map(|(&block_id, &presence_mask)| CompactVoteRef {
                    block_id,
                    presence_mask,
                }),
        );
    scratch.exp_vrefs.sort_unstable_by_key(|v| v.block_id);
    if scratch.exp_vrefs != f0.block_vote_refs {
        return Err(format!(
            "verify_v6_frame0: block_vote_refs mismatch at slot {}",
            f0.slot
        ));
    }
    if scratch.main_sig_counts != f0.main_sig_counts
        || scratch.vote_sig_counts != f0.vote_sig_counts
        || scratch.vote_bitmap != f0.vote_bitmap
        || (has_vote_lane != !scratch.vote_sig_counts.is_empty())
    {
        return Err(format!(
            "verify_v6_frame0: lane counts/bitmap mismatch at slot {}",
            f0.slot
        ));
    }
    Ok(())
}

/// Independent strict verifier for `BZV3 v6` Frame 0 filter completeness, 7a/7b/7c disjointness,
/// `main_program_lids`, `block_mints`, `vote_bitmap`, and signature counts against a decoded block.
pub fn verify_v6_frame0_against_block(
    f0: &ArchiveV3Frame0V6,
    block: &ArchiveV2HotBlockBlob,
    key_source: V3KeySource<'_>,
) -> Result<(), String> {
    let mut scratch = V6Frame0VerifyScratch::default();
    verify_v6_frame0_filters_against_block_with_scratch(f0, block, key_source, &mut scratch)
}

// ---------------------------------------------------------------------------
// 9. Comprehensive Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ARCHIVE_V2_TX_FLAG_MESSAGE_V0, ArchiveV2HotBlockHeader, ArchiveV2HotInstruction,
        ArchiveV2HotInstructionData, ArchiveV2HotLegacyMessage, ArchiveV2HotMessagePayload,
        ArchiveV2HotV0Message, ArchiveV2HotV1Message, ArchiveV2SystemInstructionData,
        ArchiveV2VoteLockoutOffset, ArchiveV2VoteStateUpdate, ArchiveV2VoteTowerSync,
    };
    use blockzilla_compact::{
        CompactInnerInstruction, CompactInnerInstructions, CompactMetaV1, CompactReturnData,
        DataArray, DataTable, LogEvent, OwnedCompactAddressTableLookup,
        OwnedCompactRecentBlockhash,
    };

    fn empty_log_stream() -> CompactLogStream {
        CompactLogStream {
            events: Vec::new(),
            strings: StringTable::default(),
            data: DataTable::default(),
        }
    }

    fn assert_hot_blocks_eq(a: &ArchiveV2HotBlockBlob, b: &ArchiveV2HotBlockBlob) {
        let ba = wincode::config::serialize(a, wincode_leb128_config()).unwrap();
        let bb = wincode::config::serialize(b, wincode_leb128_config()).unwrap();
        assert_eq!(ba, bb, "serialized ArchiveV2HotBlockBlob mismatch");
    }

    fn make_test_registry() -> Vec<u8> {
        let mut reg = Vec::new();
        reg.extend_from_slice(&VOTE_PROGRAM_ID);
        reg.extend_from_slice(&SYSTEM_PROGRAM_ID);
        reg.extend_from_slice(&COMPUTE_BUDGET_PROGRAM_ID);
        for id in 4u8..=40 {
            let mut k = [0u8; 32];
            k[0] = id;
            k[31] = id.wrapping_mul(7);
            reg.extend_from_slice(&k);
        }
        reg
    }

    fn ser_msg(m: &ArchiveV2HotMessagePayload) -> Vec<u8> {
        wincode::config::serialize(m, wincode_leb128_config()).unwrap()
    }

    fn ser_meta(m: &CompactMetaV1) -> Vec<u8> {
        wincode::config::serialize(m, wincode_leb128_config()).unwrap()
    }

    fn build_tx(
        tx_idx: &mut u32,
        sig_count: u8,
        msg: &ArchiveV2HotMessagePayload,
        meta: Option<&CompactMetaV1>,
        extra_flags: u32,
        msg_arena: &mut Vec<u8>,
        meta_arena: &mut Vec<u8>,
    ) -> ArchiveV2HotTxRow {
        let mb = ser_msg(msg);
        let m_off = msg_arena.len() as u32;
        msg_arena.extend_from_slice(&mb);
        let d_off = meta_arena.len() as u32;
        let mut flags = extra_flags;
        if matches!(msg, ArchiveV2HotMessagePayload::V0(_)) {
            flags |= ARCHIVE_V2_TX_FLAG_MESSAGE_V0;
        }
        let d_len = if let Some(md) = meta {
            flags |= ARCHIVE_V2_TX_FLAG_HAS_METADATA;
            if md.err.is_some() {
                flags |= ARCHIVE_V2_TX_FLAG_HAS_ERROR;
            }
            if md.return_data.is_some() {
                flags |= ARCHIVE_V2_TX_FLAG_HAS_RETURN_DATA;
            }
            if md.logs.is_some() {
                flags |= ARCHIVE_V2_TX_FLAG_HAS_LOGS;
            }
            if md.inner_instructions.is_some() {
                flags |= ARCHIVE_V2_TX_FLAG_HAS_INNER_IX;
            }
            if !md.pre_token_balances.is_empty() || !md.post_token_balances.is_empty() {
                flags |= ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES;
            }
            if !md.loaded_writable_addresses.is_empty() || !md.loaded_readonly_addresses.is_empty()
            {
                flags |= ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES;
            }
            let db = ser_meta(md);
            meta_arena.extend_from_slice(&db);
            db.len() as u32
        } else {
            0
        };
        let row = ArchiveV2HotTxRow {
            tx_index: *tx_idx,
            signature_count: sig_count,
            message_offset: m_off,
            message_len: mb.len() as u32,
            metadata_offset: d_off,
            metadata_len: d_len,
            flags,
            reserved: [0; 3],
        };
        *tx_idx += 1;
        row
    }

    #[test]
    fn v6_hybrid_block_roundtrip_votes_false_state_only_filters_and_consensus_only() {
        let reg = make_test_registry();
        let ks = V3KeySource::PostRemapRegistry(&reg);
        let mut msg_arena = Vec::new();
        let mut meta_arena = Vec::new();
        let mut tx_idx = 0u32;
        let mut rows = Vec::new();

        // Tx 0: Consensus TowerSync vote (Vote Lane, 2 sigs, uses vote-only keys 30, 31 + VOTE_PROGRAM 1)
        let vote_msg0 = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 2,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![
                CompactPubkey::Id(30),
                CompactPubkey::Id(31),
                CompactPubkey::Id(1),
            ],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(100),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 2,
                accounts: vec![1, 0],
                data: ArchiveV2HotInstructionData::VoteTowerSync(ArchiveV2VoteTowerSync {
                    update: ArchiveV2VoteStateUpdate {
                        root: Some(1000),
                        lockout_offsets: vec![ArchiveV2VoteLockoutOffset {
                            offset: 1,
                            confirmation_count: 1,
                        }],
                        hash: ArchiveV2VoteHashRef::Block(55),
                        timestamp: Some(1_750_000_000),
                    },
                    block_id_hash: ArchiveV2VoteHashRef::Block(55),
                }),
            }],
        });
        let vote_meta0 = CompactMetaV1 {
            err: None,
            fee: 10_000,
            pre_balances: vec![500_000, 1_000_000, 1],
            post_balances: vec![490_000, 1_000_000, 1],
            inner_instructions: Some(vec![]),
            logs: Some(CompactLogStream {
                events: vec![
                    LogEvent::Invoke {
                        program: CompactPubkey::Id(1),
                        depth: 1,
                    },
                    LogEvent::Success {
                        program: CompactPubkey::Id(1),
                    },
                ],
                strings: StringTable::default(),
                data: DataTable::default(),
            }),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(2_100),
            cost_units: Some(3_428),
        };
        rows.push(build_tx(
            &mut tx_idx,
            2,
            &vote_msg0,
            Some(&vote_meta0),
            ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX,
            &mut msg_arena,
            &mut meta_arena,
        ));

        // Tx 1: VoteWithdraw (discriminant 3!) -> MUST STAY IN MAIN LANE even though program == VOTE_PROGRAM_ID!
        let mut withdraw_raw = 3u32.to_le_bytes().to_vec();
        withdraw_raw.extend_from_slice(&42_000u64.to_le_bytes());
        let withdraw_msg = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![
                CompactPubkey::Id(10),
                CompactPubkey::Id(11),
                CompactPubkey::Id(1),
            ],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(100),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 2,
                accounts: vec![0, 1],
                data: ArchiveV2HotInstructionData::UnknownVote(withdraw_raw),
            }],
        });
        let withdraw_meta = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![1_000_000, 100_000, 1],
            post_balances: vec![953_000, 142_000, 1],
            inner_instructions: Some(vec![]),
            logs: Some(empty_log_stream()),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(1_500),
            cost_units: None,
        };
        rows.push(build_tx(
            &mut tx_idx,
            1,
            &withdraw_msg,
            Some(&withdraw_meta),
            0,
            &mut msg_arena,
            &mut meta_arena,
        ));

        // Tx 2: V0 DeFi tx with ComputeBudget + multi-LUT + zero-sum token swap + CPI + return_data
        let v0_msg = ArchiveV2HotMessagePayload::V0(ArchiveV2HotV0Message {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 2,
            },
            account_keys: vec![
                CompactPubkey::Id(10),
                CompactPubkey::Id(12),
                CompactPubkey::Id(3),
                CompactPubkey::Id(2),
            ],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(101),
            instructions: vec![
                ArchiveV2HotInstruction {
                    program_id_index: 2,
                    accounts: vec![],
                    data: ArchiveV2HotInstructionData::ComputeBudget(
                        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(400_000),
                    ),
                },
                ArchiveV2HotInstruction {
                    program_id_index: 2,
                    accounts: vec![],
                    data: ArchiveV2HotInstructionData::ComputeBudget(
                        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(5_000),
                    ),
                },
                ArchiveV2HotInstruction {
                    program_id_index: 3,
                    accounts: vec![0, 1],
                    data: ArchiveV2HotInstructionData::System(
                        ArchiveV2SystemInstructionData::Transfer { lamports: 1_000 },
                    ),
                },
            ],
            address_table_lookups: vec![
                OwnedCompactAddressTableLookup {
                    account_key: CompactPubkey::Id(15),
                    writable_indexes: vec![0, 2],
                    readonly_indexes: vec![5],
                },
                OwnedCompactAddressTableLookup {
                    account_key: CompactPubkey::Id(16),
                    writable_indexes: vec![1],
                    readonly_indexes: vec![3],
                },
            ],
        });
        let v0_meta = CompactMetaV1 {
            err: None,
            fee: 7_000,
            pre_balances: vec![
                953_000, 10_000, 1, 1, 50_000, 60_000, 70_000, 80_000, 90_000,
            ],
            post_balances: vec![
                945_000, 11_000, 1, 1, 50_000, 60_000, 70_000, 80_000, 90_000,
            ],
            inner_instructions: Some(vec![CompactInnerInstructions {
                index: 2,
                instructions: vec![CompactInnerInstruction {
                    program_id_index: 3,
                    accounts: vec![0, 1],
                    data: reg[9 * 32..10 * 32].to_vec(),
                    stack_height: Some(2),
                }],
            }]),
            logs: Some(CompactLogStream {
                events: vec![
                    LogEvent::Invoke {
                        program: CompactPubkey::Id(3),
                        depth: 1,
                    },
                    LogEvent::Success {
                        program: CompactPubkey::Id(3),
                    },
                    LogEvent::Invoke {
                        program: CompactPubkey::Id(2),
                        depth: 1,
                    },
                    LogEvent::Return {
                        program: CompactPubkey::Id(2),
                        data: 0,
                    },
                    LogEvent::Success {
                        program: CompactPubkey::Id(2),
                    },
                ],
                strings: StringTable::default(),
                data: DataTable {
                    arrays: vec![DataArray { chunk_count: 1 }],
                    chunk_lengths: vec![32],
                    bytes: reg[11 * 32..12 * 32].to_vec(),
                },
            }),
            pre_token_balances: vec![
                CompactTokenBalance {
                    account_index: 4,
                    mint: Some(CompactPubkey::Id(20)),
                    owner: Some(CompactPubkey::Id(10)),
                    program_id: Some(CompactPubkey::Id(21)),
                    amount: 500,
                    decimals: 6,
                },
                CompactTokenBalance {
                    account_index: 5,
                    mint: Some(CompactPubkey::Id(20)),
                    owner: Some(CompactPubkey::Id(12)),
                    program_id: Some(CompactPubkey::Id(21)),
                    amount: 100,
                    decimals: 6,
                },
            ],
            post_token_balances: vec![
                CompactTokenBalance {
                    account_index: 4,
                    mint: Some(CompactPubkey::Id(20)),
                    owner: Some(CompactPubkey::Id(10)),
                    program_id: Some(CompactPubkey::Id(21)),
                    amount: 350,
                    decimals: 6,
                },
                CompactTokenBalance {
                    account_index: 5,
                    mint: Some(CompactPubkey::Id(20)),
                    owner: Some(CompactPubkey::Id(12)),
                    program_id: Some(CompactPubkey::Id(21)),
                    amount: 250,
                    decimals: 6,
                },
            ],
            rewards: vec![],
            loaded_writable_addresses: vec![
                CompactPubkey::Id(17),
                CompactPubkey::Id(18),
                CompactPubkey::Id(19),
            ],
            loaded_readonly_addresses: vec![CompactPubkey::Id(22), CompactPubkey::Id(23)],
            return_data: Some(CompactReturnData {
                program_id: CompactPubkey::Id(2),
                data: vec![0xDE, 0xAD, 0xBE, 0xEF],
            }),
            compute_units_consumed: Some(450),
            cost_units: Some(12_000),
        };
        rows.push(build_tx(
            &mut tx_idx,
            1,
            &v0_msg,
            Some(&v0_meta),
            0,
            &mut msg_arena,
            &mut meta_arena,
        ));

        // Tx 3: V1 message with priority_fee + Failed status!
        let v1_msg = ArchiveV2HotMessagePayload::V1(ArchiveV2HotV1Message {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            config: CompactTransactionConfig {
                priority_fee: Some(2_500),
                compute_unit_limit: Some(150_000),
                loaded_accounts_data_size_limit: Some(65_536),
                heap_size: None,
            },
            account_keys: vec![CompactPubkey::Id(10), CompactPubkey::Id(2)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(101),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0, 0],
                data: ArchiveV2HotInstructionData::System(
                    ArchiveV2SystemInstructionData::Transfer { lamports: 10 },
                ),
            }],
        });
        let v1_meta = CompactMetaV1 {
            err: Some(CompactTransactionError::AccountNotFound),
            fee: 7_500,
            pre_balances: vec![945_000, 1],
            post_balances: vec![937_500, 1],
            inner_instructions: Some(vec![]),
            logs: Some(empty_log_stream()),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(150),
            cost_units: Some(5_000),
        };
        rows.push(build_tx(
            &mut tx_idx,
            1,
            &v1_msg,
            Some(&v1_meta),
            0,
            &mut msg_arena,
            &mut meta_arena,
        ));

        // Tx 4: Legacy consensus Vote (discriminant 2, Raw -> Vote Lane, 1 sig, uses vote-only key 32)
        let mut legacy_vote_raw = 2u32.to_le_bytes().to_vec();
        legacy_vote_raw.extend_from_slice(&[0x77; 16]);
        let vote_msg4 = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![
                CompactPubkey::Id(30),
                CompactPubkey::Id(32),
                CompactPubkey::Id(1),
            ],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(100),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 2,
                accounts: vec![0, 1],
                data: ArchiveV2HotInstructionData::UnknownVote(legacy_vote_raw),
            }],
        });
        let vote_meta4 = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![490_000, 2_000_000, 1],
            post_balances: vec![485_000, 2_000_000, 1],
            inner_instructions: Some(vec![]),
            logs: Some(empty_log_stream()),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(2_100),
            cost_units: None,
        };
        rows.push(build_tx(
            &mut tx_idx,
            1,
            &vote_msg4,
            Some(&vote_meta4),
            0,
            &mut msg_arena,
            &mut meta_arena,
        ));

        let orig = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: 459_648_123,
                parent_slot: 459_648_122,
                blockhash_id: 124,
                previous_blockhash_id: 123,
                block_time: Some(1_760_123_456),
                block_height: Some(380_000_123),
                rewards: Some(ArchiveV2HotRewards {
                    num_partitions: Some(4),
                    decoded: vec![
                        CompactReward {
                            pubkey: CompactPubkey::Id(39),
                            lamports: 123_456,
                            post_balance: 999_999,
                            reward_type: 1,
                            commission: None,
                            commission_bps: Some(500),
                        },
                        CompactReward {
                            pubkey: CompactPubkey::Id(31),
                            lamports: 50_000,
                            post_balance: 1_050_000,
                            reward_type: 3,
                            commission: Some(5),
                            commission_bps: None,
                        },
                    ],
                }),
            },
            tx_count: rows.len() as u32,
            tx_rows: rows,
            message_bytes: msg_arena,
            metadata_bytes: meta_arena,
            consensus_block_id: Some([0xAB; 32]),
            block_markers: vec![vec![1, 2, 3, 4], vec![5, 6, 7, 8, 9]],
        };

        let mut enc_scratch = V6EncodeScratch::default();
        let opts = V3EncodeOptions {
            canonicalize_v3_tx_flags: true,
            emit_v5: true,
            key_source: Some(ks),
            compact_raw_instructions: true,
            ..Default::default()
        };
        let summary = encode_v6_frames_from_hot_block_into_scratch(&orig, opts, &mut enc_scratch)
            .expect("v6 encode");

        assert!(summary.has_vote_lane);
        assert!(summary.has_consensus_meta);
        assert!(summary.has_vote_refs);
        assert_eq!(summary.main_tx_count, 3);
        assert_eq!(summary.vote_tx_count, 2);
        assert_eq!(summary.main_sig_count, 3);
        assert_eq!(summary.vote_sig_count, 3);

        let f0 = decode_v6_frame0(&enc_scratch.frame0_bytes, Some(orig.header.slot)).unwrap();
        assert_eq!(f0, enc_scratch.frame0);
        assert!(f0.is_vote_tx(0));
        assert!(!f0.is_vote_tx(1));
        assert!(!f0.is_vote_tx(2));
        assert!(!f0.is_vote_tx(3));
        assert!(f0.is_vote_tx(4));
        assert!(!f0.main_pubkey_ids.contains(&30));
        assert!(f0.vote_only_pubkey_ids.contains(&30));
        assert!(f0.vote_only_pubkey_ids.contains(&31));
        assert!(f0.vote_only_pubkey_ids.contains(&32));
        assert_eq!(f0.reward_only_pubkey_ids, vec![39]);

        // 1. Standalone consensus-only decode
        let cmeta = decode_v6_frame_c_consensus_only(&enc_scratch.frame_c_bytes).unwrap();
        assert_eq!(cmeta.consensus_block_id, orig.consensus_block_id);
        assert_eq!(cmeta.block_markers, orig.block_markers);
        assert!(cmeta.has_vote_lane);

        // 2. Full decode -> bit-identical to original `ArchiveV2HotBlockBlob`!
        let ctx = V6BlockContext {
            slot: orig.header.slot,
            parent_slot: orig.header.parent_slot,
            blockhash_id: orig.header.blockhash_id,
            previous_blockhash_id: orig.header.previous_blockhash_id,
            block_time: orig.header.block_time,
            block_height: orig.header.block_height,
            rewards_kind: summary.rewards_kind,
            has_vote_lane: summary.has_vote_lane,
            has_consensus_meta: summary.has_consensus_meta,
        };
        let mut dec_scratch = V6DecodeScratch::default();
        let decoded = decode_v6_frames_to_hot_block(
            &f0,
            ctx,
            &enc_scratch.frame1a_bytes,
            &enc_scratch.frame2_bytes,
            &enc_scratch.frame1b_bytes,
            &enc_scratch.frame3_bytes,
            Some(&enc_scratch.frame_c_bytes),
            true,
            Some(ks),
            &mut dec_scratch,
        )
        .expect("v6 full decode");
        assert_hot_blocks_eq(&decoded, &orig);

        // 3. `votes=false` decode with ZERO bytes of Frame C!
        let no_votes = decode_v6_frames_to_hot_block(
            &f0,
            ctx,
            &enc_scratch.frame1a_bytes,
            &enc_scratch.frame2_bytes,
            &enc_scratch.frame1b_bytes,
            &enc_scratch.frame3_bytes,
            None,
            false,
            Some(ks),
            &mut dec_scratch,
        )
        .expect("v6 votes=false decode");
        assert_eq!(no_votes.tx_rows.len(), 3);
        assert_eq!(
            wincode::config::serialize(&no_votes.header.rewards, wincode_leb128_config()).unwrap(),
            wincode::config::serialize(&orig.header.rewards, wincode_leb128_config()).unwrap()
        );

        // 4. Stage-1 account lookup
        let hit_main = v6_frame0_lookup_account(
            &enc_scratch.frame0_bytes,
            Some(orig.header.slot),
            18,
            true,
            false,
        )
        .unwrap();
        let lid_18 = match hit_main {
            Frame0V6AccountHit::Main(lid) => lid,
            other => panic!("expected Main hit for key 18, got {other:?}"),
        };
        let hit_vote = v6_frame0_lookup_account(
            &enc_scratch.frame0_bytes,
            Some(orig.header.slot),
            32,
            true,
            false,
        )
        .unwrap();
        let lid_32 = match hit_vote {
            Frame0V6AccountHit::Vote(lid) => lid,
            other => panic!("expected Vote hit for key 32, got {other:?}"),
        };
        assert_eq!(
            v6_frame0_lookup_account(&enc_scratch.frame0_bytes, None, 39, true, false).unwrap(),
            Frame0V6AccountHit::NotFound
        );
        assert!(matches!(
            v6_frame0_lookup_account(&enc_scratch.frame0_bytes, None, 39, true, true).unwrap(),
            Frame0V6AccountHit::RewardOnly(_)
        ));
        assert_eq!(
            v6_frame0_lookup_account(&enc_scratch.frame0_bytes, None, 40, true, true).unwrap(),
            Frame0V6AccountHit::NotFound
        );

        // 5. Stage-2 F1a account filter + exclude_failed + Frame C vote filter
        let mut f1a_scan = V6F1aScanScratch::default();
        let mut matched_txs = Vec::new();
        find_v6_f1a_matching_txs(
            &f0,
            &enc_scratch.frame1a_bytes,
            &[lid_18],
            false,
            &mut f1a_scan,
            &mut matched_txs,
        )
        .unwrap();
        assert_eq!(matched_txs, vec![2]);

        let lid_10 =
            match v6_frame0_lookup_account(&enc_scratch.frame0_bytes, None, 10, false, false)
                .unwrap()
            {
                Frame0V6AccountHit::Main(lid) => lid,
                other => panic!("expected Main hit for key 10, got {other:?}"),
            };
        find_v6_f1a_matching_txs(
            &f0,
            &enc_scratch.frame1a_bytes,
            &[lid_10],
            false,
            &mut f1a_scan,
            &mut matched_txs,
        )
        .unwrap();
        assert_eq!(matched_txs, vec![1, 2, 3]);
        find_v6_f1a_matching_txs(
            &f0,
            &enc_scratch.frame1a_bytes,
            &[lid_10],
            true,
            &mut f1a_scan,
            &mut matched_txs,
        )
        .unwrap();
        assert_eq!(matched_txs, vec![1, 2]);

        find_v6_frame_c_matching_vote_txs(
            &f0,
            &enc_scratch.frame_c_bytes,
            &[lid_32],
            false,
            &mut matched_txs,
        )
        .unwrap();
        assert_eq!(matched_txs, vec![4]);

        // 6. V6DirectCursor: StateOnly + Full
        let mut msg_s = MessageScratch::default();
        let mut meta_s = MetaScratch::default();
        {
            let (mut cur, rstream) = V6DirectCursor::open(
                &f0,
                summary.rewards_kind,
                V6DirectCursorMode::StateOnly,
                &enc_scratch.frame1a_bytes,
                Some(&enc_scratch.frame2_bytes),
                None,
                None,
                None,
                None,
                &mut dec_scratch,
            )
            .unwrap();
            let rs = rstream.unwrap();
            assert_eq!(rs.total_count, 2);
            drop(rs);

            let mut fees = Vec::new();
            let mut cus = Vec::new();
            let mut btis = Vec::new();
            while let Some(info) = cur.next_tx_into(&mut msg_s, &mut meta_s).unwrap() {
                btis.push(info.block_tx_index);
                fees.push(meta_s.fee);
                cus.push(meta_s.compute_units_consumed);
            }
            assert_eq!(btis, vec![1, 2, 3]);
            assert_eq!(fees, vec![5_000, 7_000, 7_500]);
            assert_eq!(cus, vec![Some(1_500), Some(450), Some(150)]);
        }

        {
            let (mut cur, rstream) = V6DirectCursor::open(
                &f0,
                summary.rewards_kind,
                V6DirectCursorMode::Full,
                &enc_scratch.frame1a_bytes,
                Some(&enc_scratch.frame2_bytes),
                Some(&enc_scratch.frame1b_bytes),
                Some(&enc_scratch.frame3_bytes),
                Some(&enc_scratch.frame_c_bytes),
                Some(ks),
                &mut dec_scratch,
            )
            .unwrap();
            let mut seen = Vec::new();
            while let Some(info) = cur.next_tx_into(&mut msg_s, &mut meta_s).unwrap() {
                seen.push((info.block_tx_index, info.is_vote_lane, meta_s.fee));
            }
            assert_eq!(
                seen,
                vec![
                    (0, true, 10_000),
                    (1, false, 5_000),
                    (2, false, 7_000),
                    (3, false, 7_500),
                    (4, true, 5_000),
                ]
            );
            let rw_owned = rstream.unwrap().collect_owned(Some(&f0)).unwrap();
            assert_eq!(
                wincode::config::serialize(&rw_owned, wincode_leb128_config()).unwrap(),
                wincode::config::serialize(&orig.header.rewards, wincode_leb128_config()).unwrap()
            );
        }

        // 7. Signature split & interleave roundtrip
        let total_sigs = f0.total_sig_count() as usize;
        let all_sigs: Vec<u8> = (0..total_sigs)
            .flat_map(|i| vec![(i as u8) + 1; 64])
            .collect();
        let (mut m_sigs, mut v_sigs, mut re_sigs) = (Vec::new(), Vec::new(), Vec::new());
        split_sigs_by_vote_bitmap(&all_sigs, &f0, &mut m_sigs, &mut v_sigs).unwrap();
        assert_eq!(m_sigs.len(), 3 * 64);
        assert_eq!(v_sigs.len(), 3 * 64);
        assert_eq!(v_sigs[0], 1);
        assert_eq!(v_sigs[64], 2);
        assert_eq!(v_sigs[128], 6);
        assert_eq!(m_sigs[0], 3);
        assert_eq!(m_sigs[64], 4);
        assert_eq!(m_sigs[128], 5);
        interleave_sigs_by_vote_bitmap(&m_sigs, &v_sigs, &f0, &mut re_sigs).unwrap();
        assert_eq!(re_sigs, all_sigs);

        // 8. tx_index_to_lane_and_sig_offset O(1) POPCNT check
        assert_eq!(
            f0.tx_index_to_lane_and_sig_offset(0).unwrap(),
            (true, 0, 0, 2)
        );
        assert_eq!(
            f0.tx_index_to_lane_and_sig_offset(1).unwrap(),
            (false, 0, 0, 1)
        );
        assert_eq!(
            f0.tx_index_to_lane_and_sig_offset(2).unwrap(),
            (false, 1, 1, 1)
        );
        assert_eq!(
            f0.tx_index_to_lane_and_sig_offset(3).unwrap(),
            (false, 2, 2, 1)
        );
        assert_eq!(
            f0.tx_index_to_lane_and_sig_offset(4).unwrap(),
            (true, 1, 2, 1)
        );
    }

    #[test]
    fn v6_empty_and_alpenglow_only_elide_empty_frames() {
        let reg = make_test_registry();
        let ks = V3KeySource::PostRemapRegistry(&reg);
        let block = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: 480_000_000,
                parent_slot: 479_999_999,
                blockhash_id: 1,
                previous_blockhash_id: 0,
                block_time: Some(1_770_000_000),
                block_height: Some(400_000_000),
                rewards: Some(ArchiveV2HotRewards {
                    num_partitions: None,
                    decoded: vec![],
                }),
            },
            tx_count: 0,
            tx_rows: vec![],
            message_bytes: vec![],
            metadata_bytes: vec![],
            consensus_block_id: Some([0xEE; 32]),
            block_markers: vec![vec![9, 8, 7]],
        };
        let mut enc = V6EncodeScratch::default();
        let opts = V3EncodeOptions {
            canonicalize_v3_tx_flags: true,
            emit_v5: true,
            key_source: Some(ks),
            ..Default::default()
        };
        let s = encode_v6_frames_from_hot_block_into_scratch(&block, opts, &mut enc).unwrap();
        assert!(!s.has_vote_lane);
        assert!(s.has_consensus_meta);
        assert!(enc.frame1a_bytes.is_empty());
        assert!(enc.frame2_bytes.is_empty());
        assert!(enc.frame1b_bytes.is_empty());
        assert!(enc.frame3_bytes.is_empty());
        assert!(!enc.frame_c_bytes.is_empty());

        let f0 = decode_v6_frame0(&enc.frame0_bytes, Some(block.header.slot)).unwrap();
        let ctx = V6BlockContext {
            slot: block.header.slot,
            parent_slot: block.header.parent_slot,
            blockhash_id: 1,
            previous_blockhash_id: 0,
            block_time: block.header.block_time,
            block_height: block.header.block_height,
            rewards_kind: s.rewards_kind,
            has_vote_lane: false,
            has_consensus_meta: true,
        };
        let mut dec = V6DecodeScratch::default();
        let out = decode_v6_frames_to_hot_block(
            &f0,
            ctx,
            &enc.frame1a_bytes,
            &enc.frame2_bytes,
            &enc.frame1b_bytes,
            &enc.frame3_bytes,
            Some(&enc.frame_c_bytes),
            true,
            Some(ks),
            &mut dec,
        )
        .unwrap();
        assert_hot_blocks_eq(&out, &block);
    }

    #[test]
    fn v6_vote_only_block_elides_main_frames_and_rejects_main_lane_vote_block_ref() {
        let reg = make_test_registry();
        let ks = V3KeySource::PostRemapRegistry(&reg);
        let mut msg_arena = Vec::new();
        let mut meta_arena = Vec::new();
        let mut tx_idx = 0u32;

        let vote_msg = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(35), CompactPubkey::Id(1)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(10),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0],
                data: ArchiveV2HotInstructionData::VoteTowerSync(ArchiveV2VoteTowerSync {
                    update: ArchiveV2VoteStateUpdate {
                        root: None,
                        lockout_offsets: vec![],
                        hash: ArchiveV2VoteHashRef::Block(9),
                        timestamp: None,
                    },
                    block_id_hash: ArchiveV2VoteHashRef::Zero,
                }),
            }],
        });
        let row = build_tx(
            &mut tx_idx,
            1,
            &vote_msg,
            None,
            ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX,
            &mut msg_arena,
            &mut meta_arena,
        );
        let block = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: 100,
                parent_slot: 99,
                blockhash_id: 10,
                previous_blockhash_id: 9,
                block_time: None,
                block_height: None,
                rewards: None,
            },
            tx_count: 1,
            tx_rows: vec![row],
            message_bytes: msg_arena,
            metadata_bytes: meta_arena,
            consensus_block_id: None,
            block_markers: vec![],
        };
        let mut enc = V6EncodeScratch::default();
        let opts = V3EncodeOptions {
            canonicalize_v3_tx_flags: true,
            emit_v5: true,
            key_source: Some(ks),
            ..Default::default()
        };
        let s = encode_v6_frames_from_hot_block_into_scratch(&block, opts, &mut enc).unwrap();
        assert!(s.has_vote_lane);
        assert!(!s.has_consensus_meta);
        assert!(enc.frame1a_bytes.is_empty());
        assert!(enc.frame2_bytes.is_empty());
        assert!(enc.frame1b_bytes.is_empty());
        assert!(enc.frame3_bytes.is_empty());
        assert!(!enc.frame_c_bytes.is_empty());

        let f0 = decode_v6_frame0(&enc.frame0_bytes, Some(100)).unwrap();
        let ctx = V6BlockContext {
            slot: 100,
            parent_slot: 99,
            blockhash_id: 10,
            previous_blockhash_id: 9,
            block_time: None,
            block_height: None,
            rewards_kind: s.rewards_kind,
            has_vote_lane: true,
            has_consensus_meta: false,
        };
        let mut dec = V6DecodeScratch::default();
        let out = decode_v6_frames_to_hot_block(
            &f0,
            ctx,
            &enc.frame1a_bytes,
            &enc.frame2_bytes,
            &enc.frame1b_bytes,
            &enc.frame3_bytes,
            Some(&enc.frame_c_bytes),
            true,
            Some(ks),
            &mut dec,
        )
        .unwrap();
        assert_hot_blocks_eq(&out, &block);

        // Main-lane tx (ComputeBudget + TowerSync) with ArchiveV2VoteHashRef::Block MUST fail closed!
        let mut m2 = Vec::new();
        let mut d2 = Vec::new();
        let mut ti2 = 0u32;
        let bad_main_vote = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 2,
            },
            account_keys: vec![
                CompactPubkey::Id(35),
                CompactPubkey::Id(3),
                CompactPubkey::Id(1),
            ],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(10),
            instructions: vec![
                ArchiveV2HotInstruction {
                    program_id_index: 1,
                    accounts: vec![],
                    data: ArchiveV2HotInstructionData::ComputeBudget(
                        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(100),
                    ),
                },
                ArchiveV2HotInstruction {
                    program_id_index: 2,
                    accounts: vec![0],
                    data: ArchiveV2HotInstructionData::VoteTowerSync(ArchiveV2VoteTowerSync {
                        update: ArchiveV2VoteStateUpdate {
                            root: None,
                            lockout_offsets: vec![],
                            hash: ArchiveV2VoteHashRef::Block(9),
                            timestamp: None,
                        },
                        block_id_hash: ArchiveV2VoteHashRef::Zero,
                    }),
                },
            ],
        });
        let r2 = build_tx(
            &mut ti2,
            1,
            &bad_main_vote,
            None,
            ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX,
            &mut m2,
            &mut d2,
        );
        let bad_blk = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: 100,
                parent_slot: 99,
                blockhash_id: 10,
                previous_blockhash_id: 9,
                block_time: None,
                block_height: None,
                rewards: None,
            },
            tx_count: 1,
            tx_rows: vec![r2],
            message_bytes: m2,
            metadata_bytes: d2,
            consensus_block_id: None,
            block_markers: vec![],
        };
        assert!(encode_v6_frames_from_hot_block_into_scratch(&bad_blk, opts, &mut enc).is_err());
    }

    #[test]
    fn v6_surgical_single_lane_skips_unused_lane_frames() {
        let reg = make_test_registry();
        let ks = V3KeySource::PostRemapRegistry(&reg);
        let mut tx_idx = 0u32;
        let mut msg_arena = Vec::new();
        let mut meta_arena = Vec::new();

        let vote_msg = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(35), CompactPubkey::Id(1)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(10),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0],
                data: ArchiveV2HotInstructionData::VoteTowerSync(ArchiveV2VoteTowerSync {
                    update: ArchiveV2VoteStateUpdate {
                        root: None,
                        lockout_offsets: vec![],
                        hash: ArchiveV2VoteHashRef::Block(9),
                        timestamp: None,
                    },
                    block_id_hash: ArchiveV2VoteHashRef::Zero,
                }),
            }],
        });
        let main_msg = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![
                CompactPubkey::Id(12),
                CompactPubkey::Id(13),
                CompactPubkey::Id(2),
            ],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(10),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 2,
                accounts: vec![0, 1],
                data: ArchiveV2HotInstructionData::System(
                    ArchiveV2SystemInstructionData::Transfer { lamports: 500 },
                ),
            }],
        });
        let vote_meta = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![100_000, 1],
            post_balances: vec![95_000, 1],
            inner_instructions: Some(vec![]),
            logs: Some(empty_log_stream()),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(2_100),
            cost_units: Some(3_420),
        };
        let main_meta = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![200_000, 10_000, 1],
            post_balances: vec![194_500, 10_500, 1],
            inner_instructions: Some(vec![]),
            logs: Some(empty_log_stream()),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(150),
            cost_units: Some(1_470),
        };

        // Block with [vote(0), main(1), vote(2)]
        let r0 = build_tx(
            &mut tx_idx,
            1,
            &vote_msg,
            Some(&vote_meta),
            ARCHIVE_V2_TX_FLAG_HAS_METADATA | ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX,
            &mut msg_arena,
            &mut meta_arena,
        );
        let r1 = build_tx(
            &mut tx_idx,
            1,
            &main_msg,
            Some(&main_meta),
            ARCHIVE_V2_TX_FLAG_HAS_METADATA,
            &mut msg_arena,
            &mut meta_arena,
        );
        let r2 = build_tx(
            &mut tx_idx,
            1,
            &vote_msg,
            Some(&vote_meta),
            ARCHIVE_V2_TX_FLAG_HAS_METADATA | ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX,
            &mut msg_arena,
            &mut meta_arena,
        );
        let block = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: 200,
                parent_slot: 199,
                blockhash_id: 10,
                previous_blockhash_id: 9,
                block_time: None,
                block_height: None,
                rewards: None,
            },
            tx_count: 3,
            tx_rows: vec![r0, r1, r2],
            message_bytes: msg_arena,
            metadata_bytes: meta_arena,
            consensus_block_id: None,
            block_markers: vec![],
        };
        let mut enc = V6EncodeScratch::default();
        let opts = V3EncodeOptions {
            canonicalize_v3_tx_flags: true,
            emit_v5: true,
            key_source: Some(ks),
            ..Default::default()
        };
        let s = encode_v6_frames_from_hot_block_into_scratch(&block, opts, &mut enc).unwrap();
        let f0 = decode_v6_frame0(&enc.frame0_bytes, Some(200)).unwrap();
        let ctx = V6BlockContext {
            slot: 200,
            parent_slot: 199,
            blockhash_id: 10,
            previous_blockhash_id: 9,
            block_time: None,
            block_height: None,
            rewards_kind: s.rewards_kind,
            has_vote_lane: true,
            has_consensus_meta: false,
        };
        let mut dec = V6DecodeScratch::default();

        // 1) Target ONLY main tx 1 -> passes `frame_c_bytes = None` (skips Frame C & vote tx 0)!
        let mut out_main = crate::empty_hot_block_blob();
        decode_v6_frames_prefix_surgical_into(
            &f0,
            ctx,
            &enc.frame1a_bytes,
            Some(&enc.frame2_bytes),
            &enc.frame1b_bytes,
            Some(&enc.frame3_bytes),
            None,
            true,
            &[1],
            None,
            &mut dec,
            &mut out_main,
        )
        .unwrap();
        assert_eq!(out_main.tx_rows.len(), 2);
        assert_eq!(out_main.tx_rows[0].signature_count, 1);
        assert_eq!(out_main.tx_rows[0].message_len, 0);
        let m1_got = &out_main.message_bytes[out_main.tx_rows[1].message_offset as usize
            ..(out_main.tx_rows[1].message_offset + out_main.tx_rows[1].message_len) as usize];
        let m1_exp = &block.message_bytes[block.tx_rows[1].message_offset as usize
            ..(block.tx_rows[1].message_offset + block.tx_rows[1].message_len) as usize];
        assert_eq!(m1_got, m1_exp);
        let d1_got = &out_main.metadata_bytes[out_main.tx_rows[1].metadata_offset as usize
            ..(out_main.tx_rows[1].metadata_offset + out_main.tx_rows[1].metadata_len) as usize];
        let d1_exp = &block.metadata_bytes[block.tx_rows[1].metadata_offset as usize
            ..(block.tx_rows[1].metadata_offset + block.tx_rows[1].metadata_len) as usize];
        assert_eq!(d1_got, d1_exp);

        // 2) Target ONLY vote tx 2 (the VERY LAST tx!) -> passes empty F1a/F2/F1b/F3!
        let mut out_vote = crate::empty_hot_block_blob();
        decode_v6_frames_prefix_surgical_into(
            &f0,
            ctx,
            &[],
            None,
            &[],
            None,
            Some(&enc.frame_c_bytes),
            true,
            &[2],
            None,
            &mut dec,
            &mut out_vote,
        )
        .unwrap();
        assert_eq!(out_vote.tx_rows.len(), 3);
        assert_eq!(out_vote.tx_rows[1].signature_count, 1);
        assert_eq!(out_vote.tx_rows[1].message_len, 0);
        let m2_got = &out_vote.message_bytes[out_vote.tx_rows[2].message_offset as usize
            ..(out_vote.tx_rows[2].message_offset + out_vote.tx_rows[2].message_len) as usize];
        let m2_exp = &block.message_bytes[block.tx_rows[2].message_offset as usize
            ..(block.tx_rows[2].message_offset + block.tx_rows[2].message_len) as usize];
        assert_eq!(m2_got, m2_exp);
        let d2_got = &out_vote.metadata_bytes[out_vote.tx_rows[2].metadata_offset as usize
            ..(out_vote.tx_rows[2].metadata_offset + out_vote.tx_rows[2].metadata_len) as usize];
        let d2_exp = &block.metadata_bytes[block.tx_rows[2].metadata_offset as usize
            ..(block.tx_rows[2].metadata_offset + block.tx_rows[2].metadata_len) as usize];
        assert_eq!(d2_got, d2_exp);
    }
}
