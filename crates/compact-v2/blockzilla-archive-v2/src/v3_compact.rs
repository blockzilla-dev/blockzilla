//! Self-contained 4-Frame Canonical Compact V3 hot-block codec (`COMPACT_HOT_PAYLOAD`).
//!
//! Implements §2.3.1 of `docs/canonical-archive-v3-spec.md`:
//! - **Frame 0 (`ArchiveV3Frame0Header`):** `b"BZV3"` + `v1`, block header core,
//!   `slot_stored_lens: [u32; 3]`, exact sorted `block_pubkey_ids` (0%-FP address filter
//!   + O(1) resolver IDs), `block_program_ids` (0%-FP invoked program filter),
//!   `block_blockhash_ids`, `block_vote_refs`, and `block_mints`.
//! - **Frame 1 (`ArchiveV3Frame1Ledger`):** 32-tx delta `row_restarts`, `tx_flags`,
//!   concatenated self-delimiting `message_bytes`, and mandatory consensus tail.
//! - **Frame 2 (`ArchiveV3Frame2State`):** `block_rewards` + concatenated `CompactMetaStateV3`
//!   (1-byte `presence_mask`, block ALT cache `CompactLoadedAddressesV3`, block SOL state
//!   `CompactBalanceDeltaV3`, zero-byte predicted Token T3 `CompactTokenBalanceDeltaV3`).
//! - **Frame 3 (`ArchiveV3Frame3Trace`):** concatenated unchanged
//!   `(Option<Vec<CompactInnerInstructions>>, Option<CompactLogStream>)` records.
//!
//! Zero new dependencies and `wasm32-unknown-unknown`-compatible. Zstd framing is handled
//! by callers (native `zstd`, `node:zlib`, or `ruzstd`) so each frame can be compressed at
//! level `3`, `6`, or `-1` and selectively decompressed.

use std::collections::{HashMap, HashSet, hash_map::Entry};
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::atomic::{AtomicU32, Ordering};

use blockzilla_compact::{
    CompactInnerInstructions, CompactLogStream, CompactMessageHeader, CompactReward,
    CompactTokenBalance, CompactTransactionConfig, CompactTransactionError, LogEvent,
    OwnedCompactRecentBlockhash,
};
use blockzilla_primitives::{
    BoundedHistoricalSourceWincodeLeb128Config, BoundedWincodeLeb128Config,
    COMPUTE_BUDGET_PROGRAM_ID, CompactPubkey, SYSTEM_PROGRAM_ID, VOTE_PROGRAM_ID,
    historical_source_wincode_leb128_config, wincode_leb128_config,
};
use wincode::SchemaRead;

use crate::v3_v5::V3KeySource;
use crate::{
    ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX, ARCHIVE_V2_TX_FLAG_HAS_ERROR,
    ARCHIVE_V2_TX_FLAG_HAS_INNER_IX, ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES,
    ARCHIVE_V2_TX_FLAG_HAS_LOGS, ARCHIVE_V2_TX_FLAG_HAS_METADATA,
    ARCHIVE_V2_TX_FLAG_HAS_RETURN_DATA, ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES,
    ARCHIVE_V2_TX_FLAG_MESSAGE_V0, ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK,
    ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK, ARCHIVE_V3_KNOWN_TX_FLAGS,
    ARCHIVE_V3_REPLAY_PROVENANCE_TX_FLAGS, ArchiveV2ComputeBudgetInstructionData,
    ArchiveV2HotBlockBlob, ArchiveV2HotBlockHeader, ArchiveV2HotInstructionData,
    ArchiveV2HotMessagePayload, ArchiveV2HotRewards, ArchiveV2HotTxRow, ArchiveV2VoteHashRef,
    deserialize_archive_v2_hot_block_blob, deserialize_archive_v2_hot_block_blob_borrowed_current,
};

/// `archive-v2-meta.wincode` Header flag bit signalling §2.3.1 4-frame `COMPACT_HOT_PAYLOAD`.
pub const WINCODE_ARCHIVE_V3_FLAG_COMPACT_HOT_PAYLOAD: u32 = 1 << 5;
/// `archive-v2-blocks.index` Header flag bit signalling §2.3.1 4-frame `COMPACT_HOT_PAYLOAD`.
pub const ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD: u32 = 1 << 2;
/// Fixed transaction stride for delta-encoded `CompactRowRestart` checkpoints.
pub const ARCHIVE_V3_ROW_RESTART_INTERVAL: u32 = 32;
/// Unambiguous 4-byte magic at byte 0 of uncompressed Frame 0.
pub const ARCHIVE_V3_FRAME0_MAGIC: [u8; 4] = *b"BZV3";
/// Legacy Frame 0 version (`2` = unified `Id`+`Raw` block-local indices, without `signature_counts`).
pub const ARCHIVE_V3_FRAME0_VERSION_V2: u8 = 2;
/// Frame 0 version `3` = `v2` + trailing RLE `signature_counts` for zero-Frame-1 resolution.
pub const ARCHIVE_V3_FRAME0_VERSION: u8 = 3;
/// Compact Frame 0 version `4` (paired with `BZSLOF3!` 32 B `slot_offsets.bin`):
/// - Fixed 9 B header (`b"BZV3"` + `4u8` + `tx_count: u32 LE`),
/// - Priority-ordered RLE `signature_counts` FIRST (for early-stop `/v3/signatures` & single-tx offset),
/// - Registry-only `block_pubkey_ids` & `block_program_ids` (zero raw pubkey arrays),
/// - Compact `block_mints` (`mint_lid: varint u32`, `token_program_lid: varint u32` with `0 = None`, `decimals: u8`).
/// Header metadata (`slot`, `parent_slot`, `blockhash_id`, `previous_blockhash_id`, `block_time`,
/// `block_height`, `rewards_kind`, `slot_stored_lens`) lives strictly in `BZSLOF3!` / `BZV3RES1`.
pub const ARCHIVE_V3_FRAME0_VERSION_V4: u8 = 4;
/// Definitive V3 Frame 0 version `5` (`I1-lite` + `I8` reward-only split + `O1` + `O3`):
/// - Header: `b"BZV3"` + `5u8` + `slot: u64 LEB128` (verified against `BZSLOF3!` row slot at
///   0% decompression cost) + `tx_count: u32 LE`,
/// - Priority-ordered RLE `signature_counts`,
/// - Transaction pubkeys `block_pubkey_ids` (exact tx account filter, zero reward false positives),
/// - Disjoint `reward_only_pubkey_ids` (skipped on `rewards=false` requests),
/// - Pairs with Frame 1 v5 (no restart rows, `O3`), Frame 2 v5 (fee/CU/cost prediction + SOL & token
///   zero-sum elision, `O1`), and Frame 3 v5 (32 B tx-key patching + call-order & CU log prediction, `O1`).
pub const ARCHIVE_V3_FRAME0_VERSION_V5: u8 = 5;
/// Definitive Lean V3 Frame 0 version `6` (paired with `BZSLOF3! v4` 40 B rows + Dedicated Consensus Frame `C`):
/// - Unified across all eras (TowerBFT `0..=1063`, hybrid `1064`, Alpenglow `1065+` via `f0_flags` bit 0 `HAS_VOTE_LANE`),
/// - Stage-1 account/program/mint filter prefix FIRST (`max_main_id`, `7a`, `main_program_lids`, `block_mints`),
/// - Optional `7b` vote-only pubkeys (`max_vote_id`), `block_blockhash_ids`, optional `vote_refs`,
///   RLE `main_sig_counts`, optional RLE `vote_sig_counts`, optional `vote_bitmap`, and `7c` reward-only pubkeys LAST,
/// - Pairs with `[F0][F1a SoA][F2 flipped state->rewards][F1b pure exec][F3][main_raw_sigs][C_zstd + raw_vote_sigs]`.
pub const ARCHIVE_V3_FRAME0_VERSION_V6: u8 = 6;
/// Sentinel value for `ArchiveV3Frame0Header::reward_count` when decoded from `BZSLOF3!`
/// `rewards_kind == 2` (`Some(non-empty rows in Frame 2)`), where exact reward count is carried by Frame 2.
pub const ARCHIVE_V3_REWARD_COUNT_DEFERRED: u32 = u32::MAX;

/// Max transactions bounded per block when decoding RLE `signature_counts` in Frame 0 v3/v4.
pub(crate) const MAX_FRAME0_TX_COUNT: usize = 262_144;
/// Hard Solana protocol bound on total account keys per transaction (static + loaded <= 256,
/// since instruction account indexes are `u8`) (`B4`).
pub(crate) const MAX_SOLANA_TX_KEYS: usize = 256;

/// Resolver mirror Frame 0 sidecar index filename (`BZF001\0\0`).
pub const FRAME0_SIDECAR_INDEX: &str = "frame0.index";
/// Resolver mirror Frame 0 sidecar zstd data filename (concatenated raw Frame 0 zstd frames).
pub const FRAME0_SIDECAR_DATA: &str = "frame0.zstd";
/// Magic bytes for legacy `frame0.index` header (`BZF001\0\0`).
pub const FRAME0_SIDECAR_INDEX_MAGIC: &[u8; 8] = b"BZF001\0\0";
/// Current format version of `frame0.index`.
pub const FRAME0_SIDECAR_INDEX_VERSION: u16 = 1;
/// Magic bytes for unified self-contained single-file `frame0.zstd` (`BZF002\0\0`:
/// `24 B` header + `row_count * 16 B` offset table + concatenated raw Frame 0 zstd payloads).
pub const FRAME0_SIDECAR_V2_MAGIC: &[u8; 8] = b"BZF002\0\0";
pub const FRAME0_SIDECAR_V2_VERSION: u16 = 2;
/// Magic bytes for cacheline-aligned Definitive V3 `frame0.zstd` (`BZF003\0\0`:
/// `64 B` header + `(row_count + 1) * 8 B` `f0_offsets: [u64]` + concatenated verbatim Frame 0 v4 Zstd frames).
/// Eliminates `compressed_len` (computed as `f0_offsets[i+1] - f0_offsets[i]`) and `uncompressed_len`
/// (carried in Zstd frame content size header), cutting the embedded index table in half (`8 B/block`)
/// while aligning `f0_offsets[0]` cleanly to byte `64` (1 CPU cacheline).
pub const FRAME0_SIDECAR_V3_MAGIC: &[u8; 8] = b"BZF003\0\0";
pub const FRAME0_SIDECAR_V3_VERSION: u16 = 3;
/// Fixed header length in bytes of `BZF003` `frame0.zstd` (1 CPU cacheline).
pub const FRAME0_SIDECAR_V3_HEADER_LEN: usize = 64;
/// Fixed header length in bytes of `frame0.index` / `BZF002` `frame0.zstd`.
pub const FRAME0_SIDECAR_INDEX_HEADER_LEN: usize = 24;
/// Fixed row length in bytes of `frame0.index` (`[offset: u64, compressed_len: u32, uncompressed_len: u32]`).
pub const FRAME0_SIDECAR_INDEX_ROW_LEN: usize = 16;

/// Header of a compact cacheline-aligned `BZF003` single-file `frame0.zstd` sidecar (`64 B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame0V3Header {
    pub epoch: u32,
    pub row_count: u32,
    pub data_bytes: u64,
    /// `I4` 16-byte conversion build identifier matching `slot_offsets.bin` (all-zero on pre-I4 files).
    pub build_id: [u8; 16],
}

#[inline]
pub fn is_frame0_v3(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && &bytes[..8] == FRAME0_SIDECAR_V3_MAGIC
}

pub fn encode_frame0_v3_header(
    epoch: u32,
    row_count: u32,
    data_bytes: u64,
) -> [u8; FRAME0_SIDECAR_V3_HEADER_LEN] {
    encode_frame0_v3_header_with_build_id(epoch, row_count, data_bytes, [0u8; 16])
}

pub fn encode_frame0_v3_header_with_build_id(
    epoch: u32,
    row_count: u32,
    data_bytes: u64,
    build_id: [u8; 16],
) -> [u8; FRAME0_SIDECAR_V3_HEADER_LEN] {
    let mut out = [0u8; FRAME0_SIDECAR_V3_HEADER_LEN];
    out[0..8].copy_from_slice(FRAME0_SIDECAR_V3_MAGIC);
    out[8..10].copy_from_slice(&FRAME0_SIDECAR_V3_VERSION.to_le_bytes());
    out[10..12].copy_from_slice(&(FRAME0_SIDECAR_V3_HEADER_LEN as u16).to_le_bytes());
    // [12..14] flags = 0, [14..16] reserved = 0
    out[16..20].copy_from_slice(&epoch.to_le_bytes());
    out[20..24].copy_from_slice(&row_count.to_le_bytes());
    out[24..32].copy_from_slice(&data_bytes.to_le_bytes());
    out[32..48].copy_from_slice(&build_id);
    // [48..64] reserved zero
    out
}

pub fn decode_frame0_v3_header(raw: &[u8]) -> Result<Frame0V3Header, String> {
    if raw.len() < FRAME0_SIDECAR_V3_HEADER_LEN {
        return Err("BZF003 frame0.zstd header is truncated".to_string());
    }
    if &raw[0..8] != FRAME0_SIDECAR_V3_MAGIC
        || u16::from_le_bytes(raw[8..10].try_into().unwrap()) != FRAME0_SIDECAR_V3_VERSION
        || u16::from_le_bytes(raw[10..12].try_into().unwrap())
            != FRAME0_SIDECAR_V3_HEADER_LEN as u16
        || raw[12..16] != [0, 0, 0, 0]
        || raw[48..64].iter().any(|&b| b != 0)
    {
        return Err("invalid BZF003 frame0.zstd header/magic/version/reserved".to_string());
    }
    Ok(Frame0V3Header {
        epoch: u32::from_le_bytes(raw[16..20].try_into().unwrap()),
        row_count: u32::from_le_bytes(raw[20..24].try_into().unwrap()),
        data_bytes: u64::from_le_bytes(raw[24..32].try_into().unwrap()),
        build_id: raw[32..48].try_into().unwrap(),
    })
}

/// Byte offset of `f0_offsets[ordinal]` inside `BZF003` `frame0.zstd` (`64 + ordinal * 8`).
/// Reading `16` bytes here yields `(f0_offsets[ordinal], f0_offsets[ordinal + 1])`.
#[inline]
pub fn frame0_v3_offset_entry_pos(ordinal: usize) -> Result<u64, String> {
    (ordinal as u64)
        .checked_mul(8)
        .and_then(|n| n.checked_add(FRAME0_SIDECAR_V3_HEADER_LEN as u64))
        .ok_or_else(|| "BZF003 frame0.zstd offset table position overflows".to_string())
}

/// Byte offset where concatenated Frame 0 Zstd payloads begin in `BZF003` `frame0.zstd`
/// (`64 + (row_count + 1) * 8`).
#[inline]
pub fn frame0_v3_data_offset(row_count: u32) -> Result<u64, String> {
    (u64::from(row_count) + 1)
        .checked_mul(8)
        .and_then(|n| n.checked_add(FRAME0_SIDECAR_V3_HEADER_LEN as u64))
        .ok_or_else(|| "BZF003 frame0.zstd data offset overflows".to_string())
}

/// Total expected byte length of a `BZF003` `frame0.zstd` file.
#[inline]
pub fn frame0_v3_expected_file_len(row_count: u32, data_bytes: u64) -> Result<u64, String> {
    frame0_v3_data_offset(row_count)?
        .checked_add(data_bytes)
        .ok_or_else(|| "BZF003 frame0.zstd file length overflows".to_string())
}

/// External block-header context supplied by `BZSLOF3!` (`slot_offsets.bin`) or `BZV3RES1`
/// when decoding stripped `BZV3 v4` Frame 0 headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveV3Frame0Context {
    pub slot: u64,
    pub parent_slot: u64,
    pub blockhash_id: u32,
    pub previous_blockhash_id: u32,
    pub block_time: Option<i64>,
    pub block_height: Option<u64>,
    pub reward_count: u32,
    pub has_rewards_envelope: bool,
    pub slot_stored_lens: [u32; 3],
}

/// Header of a `BZF001` `frame0.index` or `BZF002` merged `frame0.zstd` sidecar file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame0IndexHeader {
    pub row_count: u32,
    pub data_bytes: u64,
}

#[inline]
pub fn is_frame0_v2(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && &bytes[..8] == FRAME0_SIDECAR_V2_MAGIC
}

pub fn encode_frame0_v2_header(
    row_count: u32,
    data_bytes: u64,
) -> [u8; FRAME0_SIDECAR_INDEX_HEADER_LEN] {
    let mut out = [0u8; FRAME0_SIDECAR_INDEX_HEADER_LEN];
    out[0..8].copy_from_slice(FRAME0_SIDECAR_V2_MAGIC);
    out[8..10].copy_from_slice(&FRAME0_SIDECAR_V2_VERSION.to_le_bytes());
    out[10..12].copy_from_slice(&0u16.to_le_bytes());
    out[12..16].copy_from_slice(&row_count.to_le_bytes());
    out[16..24].copy_from_slice(&data_bytes.to_le_bytes());
    out
}

pub fn decode_frame0_v2_header(raw: &[u8]) -> Result<Frame0IndexHeader, String> {
    if raw.len() < FRAME0_SIDECAR_INDEX_HEADER_LEN {
        return Err("BZF002 frame0.zstd header is truncated".to_string());
    }
    if &raw[0..8] != FRAME0_SIDECAR_V2_MAGIC
        || u16::from_le_bytes(raw[8..10].try_into().unwrap()) != FRAME0_SIDECAR_V2_VERSION
        || raw[10..12] != [0, 0]
    {
        return Err("invalid BZF002 frame0.zstd magic/version/flags".to_string());
    }
    Ok(Frame0IndexHeader {
        row_count: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
        data_bytes: u64::from_le_bytes(raw[16..24].try_into().unwrap()),
    })
}

#[inline]
pub fn frame0_v2_data_offset(row_count: u32) -> Result<u64, String> {
    (row_count as u64)
        .checked_mul(FRAME0_SIDECAR_INDEX_ROW_LEN as u64)
        .and_then(|n| n.checked_add(FRAME0_SIDECAR_INDEX_HEADER_LEN as u64))
        .ok_or_else(|| "BZF002 frame0.zstd data offset overflows".to_string())
}

/// Fixed 16-byte row in `frame0.index`, O(1)-indexed by `block_id`.
///
/// A `(compressed_len == 0, uncompressed_len == 0)` sentinel marks a skipped oversized block
/// that falls back to standard pending resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame0IndexRow {
    pub offset: u64,
    pub compressed_len: u32,
    pub uncompressed_len: u32,
}

pub fn encode_frame0_index_header(
    row_count: u32,
    data_bytes: u64,
) -> [u8; FRAME0_SIDECAR_INDEX_HEADER_LEN] {
    let mut out = [0u8; FRAME0_SIDECAR_INDEX_HEADER_LEN];
    out[0..8].copy_from_slice(FRAME0_SIDECAR_INDEX_MAGIC);
    out[8..10].copy_from_slice(&FRAME0_SIDECAR_INDEX_VERSION.to_le_bytes());
    out[10..12].copy_from_slice(&0u16.to_le_bytes());
    out[12..16].copy_from_slice(&row_count.to_le_bytes());
    out[16..24].copy_from_slice(&data_bytes.to_le_bytes());
    out
}

pub fn decode_frame0_index_header(raw: &[u8]) -> Result<Frame0IndexHeader, String> {
    if raw.len() < FRAME0_SIDECAR_INDEX_HEADER_LEN {
        return Err("frame0.index header is truncated".to_string());
    }
    if &raw[0..8] != FRAME0_SIDECAR_INDEX_MAGIC
        || u16::from_le_bytes(raw[8..10].try_into().unwrap()) != FRAME0_SIDECAR_INDEX_VERSION
        || raw[10..12] != [0, 0]
    {
        return Err("invalid frame0.index magic/version/flags".to_string());
    }
    Ok(Frame0IndexHeader {
        row_count: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
        data_bytes: u64::from_le_bytes(raw[16..24].try_into().unwrap()),
    })
}

pub fn encode_frame0_index_row(row: Frame0IndexRow) -> [u8; FRAME0_SIDECAR_INDEX_ROW_LEN] {
    let mut out = [0u8; FRAME0_SIDECAR_INDEX_ROW_LEN];
    out[0..8].copy_from_slice(&row.offset.to_le_bytes());
    out[8..12].copy_from_slice(&row.compressed_len.to_le_bytes());
    out[12..16].copy_from_slice(&row.uncompressed_len.to_le_bytes());
    out
}

#[inline]
pub fn decode_frame0_index_row(raw: &[u8]) -> Frame0IndexRow {
    Frame0IndexRow {
        offset: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
        compressed_len: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
        uncompressed_len: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
    }
}

#[inline]
pub fn frame0_index_row_offset(ordinal: usize) -> Result<u64, String> {
    (ordinal as u64)
        .checked_mul(FRAME0_SIDECAR_INDEX_ROW_LEN as u64)
        .and_then(|off| off.checked_add(FRAME0_SIDECAR_INDEX_HEADER_LEN as u64))
        .ok_or_else(|| "frame0.index offset overflows".to_string())
}

pub(crate) const MAX_RECORD_BYTES: usize = crate::ARCHIVE_V2_DECODE_PREALLOCATION_LIMIT_BYTES;
pub(crate) const MAX_BLOCK_REWARDS_BYTES: usize = 128 * 1024 * 1024;
pub(crate) type ReadCfg = BoundedHistoricalSourceWincodeLeb128Config<MAX_RECORD_BYTES>;
pub(crate) type BlockRewardsReadCfg =
    BoundedHistoricalSourceWincodeLeb128Config<MAX_BLOCK_REWARDS_BYTES>;
pub(crate) type StrictCfg = BoundedWincodeLeb128Config<MAX_RECORD_BYTES>;
pub(crate) type PkKey = (u32, [u8; 32]);
pub(crate) type MintKey = (PkKey, Option<PkKey>, u8);

/// Presence mask bits at byte 0 of every `CompactMetaStateV3` record.
pub const META_STATE_BIT_ERR: u8 = 1 << 0;
pub const META_STATE_BIT_CUSTOM_FEE: u8 = 1 << 1;
pub const META_STATE_BIT_LOADED_ADDRS: u8 = 1 << 2;
pub const META_STATE_BIT_TOKEN_OPS: u8 = 1 << 3;
pub const META_STATE_BIT_REWARDS: u8 = 1 << 4;
pub const META_STATE_BIT_RETURN_DATA: u8 = 1 << 5;
pub const META_STATE_BIT_COMPUTE_UNITS: u8 = 1 << 6;
pub const META_STATE_BIT_COST_UNITS: u8 = 1 << 7;

pub(crate) const TOKEN_OP_RAW_FALLBACK_SENTINEL: u32 = u32::MAX;
pub(crate) const DEFAULT_LAMPORTS_PER_SIGNATURE: u64 = 5_000;

// ---- Fast Non-Cryptographic Integer Hasher (zero external dependencies) ----

#[derive(Default)]
pub(crate) struct FastIntHasher(u64);

impl Hasher for FastIntHasher {
    #[inline(always)]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        for &b in bytes {
            h = h
                .wrapping_mul(0x517cc1b727220a95)
                .wrapping_add(u64::from(b));
        }
        self.0 = h;
    }

    #[inline(always)]
    fn write_u8(&mut self, i: u8) {
        let mut h = self.0 ^ u64::from(i);
        h = h.wrapping_mul(0x9e3779b97f4a7c15);
        self.0 = h ^ (h >> 32);
    }

    #[inline(always)]
    fn write_u32(&mut self, i: u32) {
        let mut h = self
            .0
            .wrapping_add(u64::from(i))
            .wrapping_mul(0x9e3779b97f4a7c15);
        h ^= h >> 32;
        self.0 = h;
    }

    #[inline(always)]
    fn write_i32(&mut self, i: i32) {
        self.write_u32(i as u32);
    }

    #[inline(always)]
    fn write_u64(&mut self, i: u64) {
        let mut h = self.0.wrapping_add(i).wrapping_mul(0x9e3779b97f4a7c15);
        h ^= h >> 32;
        self.0 = h;
    }
}

pub(crate) type FastMap<K, V> = HashMap<K, V, BuildHasherDefault<FastIntHasher>>;
pub(crate) type FastSet<K> = HashSet<K, BuildHasherDefault<FastIntHasher>>;

/// Generation-stamped `O(1)` direct-indexed table for hot pubkey IDs (`0..4_096`, 32 KiB,
/// fits completely inside L1D cache with zero L2 eviction of Zstd's compression context),
/// backed by `FastMap` for tail IDs (`>= 4_096`). Reset per block is `O(1)` (`cur_gen += 1`).
const FAST_ID_LOOKUP_LIMIT: usize = 4_096;

pub(crate) struct DenseIdLookup {
    entries: Box<[(u32, u32)]>,
    cur_gen: u32,
    overflow: FastMap<u32, u32>,
}

impl DenseIdLookup {
    pub(crate) fn with_overflow_capacity(cap: usize) -> Self {
        Self {
            entries: vec![(0u32, 0u32); FAST_ID_LOOKUP_LIMIT].into_boxed_slice(),
            cur_gen: 1,
            overflow: FastMap::with_capacity_and_hasher(cap, Default::default()),
        }
    }

    #[inline(always)]
    pub(crate) fn clear(&mut self) {
        self.cur_gen = self.cur_gen.wrapping_add(1);
        if self.cur_gen == 0 {
            self.entries.fill((0, 0));
            self.cur_gen = 1;
        }
        if !self.overflow.is_empty() {
            self.overflow.clear();
        }
    }

    #[inline(always)]
    pub(crate) fn get(&self, id: u32) -> Option<u32> {
        let idx = id as usize;
        if idx < FAST_ID_LOOKUP_LIMIT {
            // SAFETY: `self.entries.len() == FAST_ID_LOOKUP_LIMIT` and `idx < FAST_ID_LOOKUP_LIMIT`.
            let (g, v) = unsafe { *self.entries.get_unchecked(idx) };
            if g == self.cur_gen { Some(v) } else { None }
        } else {
            self.overflow.get(&id).copied()
        }
    }

    #[inline(always)]
    pub(crate) fn insert(&mut self, id: u32, val: u32) {
        let idx = id as usize;
        if idx < FAST_ID_LOOKUP_LIMIT {
            // SAFETY: `self.entries.len() == FAST_ID_LOOKUP_LIMIT` and `idx < FAST_ID_LOOKUP_LIMIT`.
            unsafe {
                *self.entries.get_unchecked_mut(idx) = (self.cur_gen, val);
            }
        } else {
            self.overflow.insert(id, val);
        }
    }

    #[inline(always)]
    pub(crate) fn insert_if_vacant(&mut self, id: u32, val: u32) -> bool {
        let idx = id as usize;
        if idx < FAST_ID_LOOKUP_LIMIT {
            // SAFETY: `self.entries.len() == FAST_ID_LOOKUP_LIMIT` and `idx < FAST_ID_LOOKUP_LIMIT`.
            let slot = unsafe { self.entries.get_unchecked_mut(idx) };
            if slot.0 != self.cur_gen {
                *slot = (self.cur_gen, val);
                true
            } else {
                false
            }
        } else if let Entry::Vacant(e) = self.overflow.entry(id) {
            e.insert(val);
            true
        } else {
            false
        }
    }
}

/// Split-key map: 99.9999% of keys hit `ids: FastMap<u32, V>` (4-byte integer key,
/// 2-instruction hash) while `raws` stays unallocated on normal blocks.
struct PkMap<V> {
    ids: FastMap<u32, V>,
    raws: HashMap<[u8; 32], V>,
}

impl<V> PkMap<V> {
    fn with_capacity(cap: usize) -> Self {
        Self {
            ids: FastMap::with_capacity_and_hasher(cap, Default::default()),
            raws: HashMap::new(),
        }
    }

    #[inline]
    fn clear(&mut self) {
        self.ids.clear();
        if !self.raws.is_empty() {
            self.raws.clear();
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.ids.is_empty() && self.raws.is_empty()
    }

    #[inline(always)]
    fn get(&self, pk: CompactPubkey) -> Option<&V> {
        match pk {
            CompactPubkey::Id(id) => self.ids.get(&id),
            CompactPubkey::Raw(raw) => {
                if self.raws.is_empty() {
                    None
                } else {
                    self.raws.get(&raw)
                }
            }
        }
    }

    #[inline(always)]
    fn insert(&mut self, pk: CompactPubkey, val: V) -> Option<V> {
        match pk {
            CompactPubkey::Id(id) => self.ids.insert(id, val),
            CompactPubkey::Raw(raw) => self.raws.insert(raw, val),
        }
    }

    #[inline(always)]
    fn remove(&mut self, pk: CompactPubkey) {
        match pk {
            CompactPubkey::Id(id) => {
                self.ids.remove(&id);
            }
            CompactPubkey::Raw(raw) => {
                if !self.raws.is_empty() {
                    self.raws.remove(&raw);
                }
            }
        }
    }

    #[inline(always)]
    fn get_or_try_insert_with<E>(
        &mut self,
        pk: CompactPubkey,
        f: impl FnOnce() -> Result<V, E>,
    ) -> Result<V, E>
    where
        V: Copy,
    {
        match pk {
            CompactPubkey::Id(id) => match self.ids.entry(id) {
                Entry::Occupied(e) => Ok(*e.get()),
                Entry::Vacant(e) => {
                    let v = f()?;
                    e.insert(v);
                    Ok(v)
                }
            },
            CompactPubkey::Raw(raw) => match self.raws.entry(raw) {
                Entry::Occupied(e) => Ok(*e.get()),
                Entry::Vacant(e) => {
                    let v = f()?;
                    e.insert(v);
                    Ok(v)
                }
            },
        }
    }
}

/// Generation-stamped `O(1)` dense array map keyed by 1-based V3 local pubkey IDs (`1..=K`).
///
/// In `V3-LocalIdx v2`, every pubkey inside Frames 1–3 is a dense 1-based local integer
/// `1..=K` (`K ≈ 1,500–4,000` per block). Using a generation-stamped flat array eliminates all
/// hashing, probing, collisions, and per-block `clear()` sweeps on both encode and decode while
/// keeping a cold `PkMap` fallback if an out-of-range/raw key ever arrives.
pub(crate) struct DenseLocalMap<V> {
    gens: Vec<u32>,
    vals: Vec<V>,
    cur_gen: u32,
    count: usize,
    fallback: PkMap<V>,
}

impl<V: Copy> DenseLocalMap<V> {
    pub(crate) fn with_capacity(cap: usize, empty_val: V) -> Self {
        Self {
            gens: vec![0u32; cap],
            vals: vec![empty_val; cap],
            cur_gen: 0,
            count: 0,
            fallback: PkMap::with_capacity(0),
        }
    }

    #[inline]
    pub(crate) fn reset(&mut self, max_local_id: usize, empty_val: V) {
        self.cur_gen = self.cur_gen.wrapping_add(1);
        if self.cur_gen == 0 {
            self.gens.fill(0);
            self.cur_gen = 1;
        }
        let needed = max_local_id.saturating_add(1);
        if self.gens.len() < needed {
            self.gens.resize(needed, 0);
            self.vals.resize(needed, empty_val);
        }
        self.count = 0;
        if !self.fallback.is_empty() {
            self.fallback.clear();
        }
    }

    #[inline(always)]
    pub(crate) fn is_empty(&self) -> bool {
        self.count == 0 && self.fallback.is_empty()
    }

    #[inline(always)]
    pub(crate) fn get(&self, pk: CompactPubkey) -> Option<&V> {
        if let CompactPubkey::Id(id) = pk {
            let idx = id as usize;
            if idx < self.gens.len() {
                return if self.gens[idx] == self.cur_gen {
                    Some(&self.vals[idx])
                } else {
                    None
                };
            }
        }
        if self.fallback.is_empty() {
            None
        } else {
            self.fallback.get(pk)
        }
    }

    #[inline(always)]
    pub(crate) fn insert(&mut self, pk: CompactPubkey, val: V) -> Option<V> {
        if let CompactPubkey::Id(id) = pk {
            let idx = id as usize;
            if idx < self.gens.len() {
                if self.gens[idx] == self.cur_gen {
                    let prev = self.vals[idx];
                    self.vals[idx] = val;
                    return Some(prev);
                } else {
                    self.gens[idx] = self.cur_gen;
                    self.vals[idx] = val;
                    self.count += 1;
                    return None;
                }
            }
        }
        self.fallback.insert(pk, val)
    }

    #[inline(always)]
    pub(crate) fn remove(&mut self, pk: CompactPubkey) {
        if let CompactPubkey::Id(id) = pk {
            let idx = id as usize;
            if idx < self.gens.len() {
                if self.gens[idx] == self.cur_gen {
                    self.gens[idx] = 0;
                    self.count = self.count.saturating_sub(1);
                }
                return;
            }
        }
        if !self.fallback.is_empty() {
            self.fallback.remove(pk);
        }
    }

    #[inline(always)]
    pub(crate) fn get_or_try_insert_with<E>(
        &mut self,
        pk: CompactPubkey,
        f: impl FnOnce() -> Result<V, E>,
    ) -> Result<V, E> {
        if let CompactPubkey::Id(id) = pk {
            let idx = id as usize;
            if idx < self.gens.len() {
                if self.gens[idx] == self.cur_gen {
                    return Ok(self.vals[idx]);
                }
                let v = f()?;
                self.gens[idx] = self.cur_gen;
                self.vals[idx] = v;
                self.count += 1;
                return Ok(v);
            }
        }
        self.fallback.get_or_try_insert_with(pk, f)
    }
}

/// Split-key ALT slot cache: `(CompactPubkey::Id(id), idx)` packs into one `u64`.
pub(crate) struct AltCache {
    ids: FastMap<u64, CompactPubkey>,
    raws: HashMap<([u8; 32], u8), CompactPubkey>,
}

impl AltCache {
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self {
            ids: FastMap::with_capacity_and_hasher(cap, Default::default()),
            raws: HashMap::new(),
        }
    }

    #[inline]
    pub(crate) fn clear(&mut self) {
        self.ids.clear();
        if !self.raws.is_empty() {
            self.raws.clear();
        }
    }

    #[inline(always)]
    fn pack_id(id: u32, idx: u8) -> u64 {
        (u64::from(id) << 8) | u64::from(idx)
    }

    #[inline(always)]
    pub(crate) fn get(&self, alt_pk: CompactPubkey, idx: u8) -> Option<CompactPubkey> {
        match alt_pk {
            CompactPubkey::Id(id) => self.ids.get(&Self::pack_id(id, idx)).copied(),
            CompactPubkey::Raw(raw) => {
                if self.raws.is_empty() {
                    None
                } else {
                    self.raws.get(&(raw, idx)).copied()
                }
            }
        }
    }

    #[inline(always)]
    pub(crate) fn insert(&mut self, alt_pk: CompactPubkey, idx: u8, resolved: CompactPubkey) {
        match alt_pk {
            CompactPubkey::Id(id) => {
                self.ids.insert(Self::pack_id(id, idx), resolved);
            }
            CompactPubkey::Raw(raw) => {
                self.raws.insert((raw, idx), resolved);
            }
        }
    }

    #[inline(always)]
    pub(crate) fn get_or_try_insert_with<E>(
        &mut self,
        alt_pk: CompactPubkey,
        idx: u8,
        f: impl FnOnce() -> Result<CompactPubkey, E>,
    ) -> Result<CompactPubkey, E> {
        match alt_pk {
            CompactPubkey::Id(id) => match self.ids.entry(Self::pack_id(id, idx)) {
                Entry::Occupied(e) => Ok(*e.get()),
                Entry::Vacant(e) => {
                    let v = f()?;
                    e.insert(v);
                    Ok(v)
                }
            },
            CompactPubkey::Raw(raw) => match self.raws.entry((raw, idx)) {
                Entry::Occupied(e) => Ok(*e.get()),
                Entry::Vacant(e) => {
                    let v = f()?;
                    e.insert(v);
                    Ok(v)
                }
            },
        }
    }
}

/// Unique token mint metadata entry stored once in Frame 0 (`block_mints`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactBlockMint {
    pub mint: CompactPubkey,
    pub program_id: Option<CompactPubkey>,
    pub decimals: u8,
}

/// Sorted block-level vote-hash reference stored in Frame 0 (`block_vote_refs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactVoteRef {
    pub block_id: u32,
    /// Bit 0 = `bank_hash`, Bit 1 = `block_id_hash`.
    pub presence_mask: u8,
}

/// Delta-encoded checkpoint every `ARCHIVE_V3_ROW_RESTART_INTERVAL` (32) transactions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CompactRowRestart {
    pub msg_offset_delta: u32,
    pub state_offset_delta: u32,
    pub trace_offset_delta: u32,
    pub sig_delta: u32,
}

/// Decoded Frame 0 directory, exact 3-axis filter sets, and mint table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArchiveV3Frame0Header {
    /// Wire format version (`2`, `3`, `4`, or `5`; `0` = unset / pre-v5).
    pub format_version: u8,
    pub slot: u64,
    pub parent_slot: u64,
    pub blockhash_id: u32,
    pub previous_blockhash_id: u32,
    pub block_time: Option<i64>,
    pub block_height: Option<u64>,
    pub reward_count: u32,
    pub has_rewards_envelope: bool,
    pub tx_count: u32,
    /// `BZV3 v5` (`1b-2F`) exact compressed byte length of the leading `F1a` Zstd frame
    /// (per-tx `tx_flags`, static accounts, LUT lookups/resolutions, and outer program indices)
    /// inside `slot_stored_lens[0]` (`f1_len = f1a_zlen + f1b_zlen`). `0` on `v2..v4` or
    /// uncompressed in-memory headers.
    pub frame1a_compressed_len: u32,
    /// Exact compressed byte lengths of `[Frame 1, Frame 2, Frame 3]`.
    pub slot_stored_lens: [u32; 3],
    /// Strictly ascending sorted epoch `registry.bin` pubkey IDs referenced by transactions
    /// (in v2..v4 this also includes reward pubkeys; in v5 reward-only pubkeys live in `reward_only_pubkey_ids`).
    pub block_pubkey_ids: Vec<u32>,
    /// Strictly ascending sorted inline raw 32-byte pubkeys (empty on registry-only V3 epochs).
    pub block_pubkey_raws: Vec<[u8; 32]>,
    /// `I8` (`BZV3 v5`) strictly ascending epoch `registry.bin` pubkey IDs referenced ONLY by
    /// `header.rewards` and NOT by any transaction (disjoint from `block_pubkey_ids`).
    pub reward_only_pubkey_ids: Vec<u32>,
    /// Inline raw reward-only pubkeys (empty on registry-only V3 epochs).
    pub reward_only_pubkey_raws: Vec<[u8; 32]>,
    /// Strictly ascending sorted epoch `registry.bin` IDs invoked as a top-level or CPI program.
    pub block_program_ids: Vec<u32>,
    /// Strictly ascending sorted inline raw invoked programs (empty on usage-sorted V3 epochs).
    pub block_program_raws: Vec<[u8; 32]>,
    /// Strictly ascending sorted epoch recent-blockhash IDs.
    pub block_blockhash_ids: Vec<i32>,
    /// Strictly ascending sorted vote-hash references.
    pub block_vote_refs: Vec<CompactVoteRef>,
    /// Block-level unique `(mint, program_id, decimals)` table.
    pub block_mints: Vec<CompactBlockMint>,
    /// Per-transaction signature counts (`len == tx_count` in `BZV3 v3..v5`; empty for legacy `v2` when `tx_count > 0`).
    pub signature_counts: Vec<u8>,
}

impl ArchiveV3Frame0Header {
    /// Returns `true` iff this header uses the `BZV3 v5` (`O1` + `O3` + reward-only split) wire format.
    #[inline]
    pub const fn is_v5(&self) -> bool {
        self.format_version >= ARCHIVE_V3_FRAME0_VERSION_V5
    }

    /// Number of transaction-referenced pubkeys (`block_pubkey_ids + block_pubkey_raws`).
    #[inline]
    pub fn tx_pubkey_count(&self) -> usize {
        self.block_pubkey_ids.len() + self.block_pubkey_raws.len()
    }

    /// Total block pubkeys including reward-only pubkeys.
    #[inline]
    pub fn total_pubkey_count(&self) -> usize {
        self.tx_pubkey_count()
            + self.reward_only_pubkey_ids.len()
            + self.reward_only_pubkey_raws.len()
    }

    /// Return the sorted union of `block_pubkey_ids` and `reward_only_pubkey_ids`.
    /// Zero-copy borrow when `reward_only_pubkey_ids` is empty; linear O(N) merge otherwise.
    pub fn all_pubkey_ids_sorted(&self) -> std::borrow::Cow<'_, [u32]> {
        if self.reward_only_pubkey_ids.is_empty() {
            return std::borrow::Cow::Borrowed(&self.block_pubkey_ids);
        }
        let a = &self.block_pubkey_ids;
        let b = &self.reward_only_pubkey_ids;
        let mut merged = Vec::with_capacity(a.len() + b.len());
        let (mut i, mut j) = (0usize, 0usize);
        while i < a.len() && j < b.len() {
            if a[i] < b[j] {
                merged.push(a[i]);
                i += 1;
            } else if b[j] < a[i] {
                merged.push(b[j]);
                j += 1;
            } else {
                merged.push(a[i]);
                i += 1;
                j += 1;
            }
        }
        merged.extend_from_slice(&a[i..]);
        merged.extend_from_slice(&b[j..]);
        std::borrow::Cow::Owned(merged)
    }

    /// Returns `true` iff this header carries complete per-tx `signature_counts` (always true for `BZV3 v3..v5` or empty blocks).
    #[inline]
    pub fn has_signature_counts(&self) -> bool {
        self.tx_count == 0 || self.signature_counts.len() == self.tx_count as usize
    }

    /// Total Ed25519 signature count summed across `signature_counts`, or `Ok(None)` for legacy
    /// `BZV3 v2` headers that do not embed per-tx signature counts (`I11`).
    #[inline]
    pub fn checked_total_signatures(&self) -> Result<Option<u32>, String> {
        if !self.has_signature_counts() {
            return Ok(None);
        }
        let mut total = 0u32;
        for &c in &self.signature_counts {
            total = total
                .checked_add(u32::from(c))
                .ok_or_else(|| "BZV3 Frame 0 signature count sum overflow".to_string())?;
        }
        Ok(Some(total))
    }

    #[inline]
    pub fn contains_tx_pubkey_id(&self, id: u32) -> bool {
        self.block_pubkey_ids.binary_search(&id).is_ok()
    }

    #[inline]
    pub fn contains_pubkey_id(&self, id: u32) -> bool {
        self.block_pubkey_ids.binary_search(&id).is_ok()
            || self.reward_only_pubkey_ids.binary_search(&id).is_ok()
    }

    #[inline]
    pub fn contains_pubkey_raw(&self, raw: &[u8; 32]) -> bool {
        self.block_pubkey_raws.binary_search(raw).is_ok()
            || self.reward_only_pubkey_raws.binary_search(raw).is_ok()
    }

    #[inline]
    pub fn contains_program_id(&self, id: u32) -> bool {
        self.block_program_ids.binary_search(&id).is_ok()
    }

    #[inline]
    pub fn contains_program_raw(&self, raw: &[u8; 32]) -> bool {
        self.block_program_raws.binary_search(raw).is_ok()
    }

    #[inline]
    pub fn contains_mint(&self, mint: CompactPubkey) -> bool {
        self.find_local_id(mint).is_some_and(|lid| {
            self.block_mints
                .iter()
                .any(|m| m.mint == CompactPubkey::Id(lid))
        })
    }

    /// Compute `(local_signature_ordinal_start, signature_count)` for `tx_index` directly from
    /// Frame 0's RLE-decoded `signature_counts` in `< 1 µs` (no Frame 1 decode required).
    /// Returns `None` if `tx_index >= tx_count` or this is a legacy v2 Frame 0 without `signature_counts`.
    #[inline]
    pub fn tx_signature_slice_range(&self, tx_index: usize) -> Option<(u64, u32)> {
        if !self.has_signature_counts() || tx_index >= self.signature_counts.len() {
            return None;
        }
        let mut start = 0u64;
        for &c in &self.signature_counts[..tx_index] {
            start += u64::from(c);
        }
        Some((start, u32::from(self.signature_counts[tx_index])))
    }

    /// Collect 1-based block-local pubkey IDs matching any of `ids` / `raws` into `out` (cleared first).
    /// Useful for O(1) local-ID transaction-level filtering once a block passes Frame 0 prefiltering.
    pub fn matched_local_ids(&self, ids: &[u32], raws: &[[u8; 32]], out: &mut Vec<u32>) {
        out.clear();
        for &id in ids {
            if let Ok(pos) = self.block_pubkey_ids.binary_search(&id) {
                out.push((pos as u32) + 1);
            }
        }
        let k_id = self.block_pubkey_ids.len() as u32;
        for raw in raws {
            if let Ok(pos) = self.block_pubkey_raws.binary_search(raw) {
                out.push(k_id + (pos as u32) + 1);
            }
        }
        out.sort_unstable();
        out.dedup();
    }

    /// Map an epoch-level `CompactPubkey` (`Id` or `Raw`) to its 1-based unified local index:
    /// - `1..=K_tx_id` in `block_pubkey_ids`
    /// - `K_tx_id+1..=K_tx_id+K_tx_raw` in `block_pubkey_raws`
    /// - `..+K_rew_id` in `reward_only_pubkey_ids`
    /// - `..+K_rew_raw` in `reward_only_pubkey_raws`
    #[inline]
    pub fn find_local_id(&self, pk: CompactPubkey) -> Option<u32> {
        let tx_id = self.block_pubkey_ids.len() as u32;
        let tx_raw = self.block_pubkey_raws.len() as u32;
        let rew_id = self.reward_only_pubkey_ids.len() as u32;
        match pk {
            CompactPubkey::Id(id) => {
                if let Ok(i) = self.block_pubkey_ids.binary_search(&id) {
                    return Some((i as u32) + 1);
                }
                if !self.reward_only_pubkey_ids.is_empty()
                    && let Ok(i) = self.reward_only_pubkey_ids.binary_search(&id)
                {
                    return Some(tx_id + tx_raw + (i as u32) + 1);
                }
                None
            }
            CompactPubkey::Raw(raw) => {
                if let Ok(i) = self.block_pubkey_raws.binary_search(&raw) {
                    return Some(tx_id + (i as u32) + 1);
                }
                if !self.reward_only_pubkey_raws.is_empty()
                    && let Ok(i) = self.reward_only_pubkey_raws.binary_search(&raw)
                {
                    return Some(tx_id + tx_raw + rew_id + (i as u32) + 1);
                }
                None
            }
        }
    }

    /// Resolve a 1-based unified local index back to its epoch `CompactPubkey::Id` or `Raw`.
    #[inline]
    pub fn resolve_local_id(&self, local_id: u32) -> Result<CompactPubkey, String> {
        if local_id == 0 {
            return Err("BZV3 local pubkey id 0 is invalid".to_string());
        }
        let idx = (local_id - 1) as usize;
        let k_id = self.block_pubkey_ids.len();
        if idx < k_id {
            return Ok(CompactPubkey::Id(self.block_pubkey_ids[idx]));
        }
        let idx = idx - k_id;
        let k_raw = self.block_pubkey_raws.len();
        if idx < k_raw {
            return Ok(CompactPubkey::Raw(self.block_pubkey_raws[idx]));
        }
        let idx = idx - k_raw;
        let r_id = self.reward_only_pubkey_ids.len();
        if idx < r_id {
            return Ok(CompactPubkey::Id(self.reward_only_pubkey_ids[idx]));
        }
        let idx = idx - r_id;
        self.reward_only_pubkey_raws
            .get(idx)
            .copied()
            .map(CompactPubkey::Raw)
            .ok_or_else(|| {
                format!(
                    "BZV3 local pubkey id {local_id} out of bounds (table size {})",
                    self.total_pubkey_count()
                )
            })
    }

    /// Resolve a `CompactPubkey` stored inside Frames 1–3 or `block_mints` back to its
    /// epoch `CompactPubkey::Id` or `CompactPubkey::Raw`.
    #[inline]
    pub fn resolve_local_cpk(&self, pk: CompactPubkey) -> Result<CompactPubkey, String> {
        match pk {
            CompactPubkey::Id(lid) => self.resolve_local_id(lid),
            CompactPubkey::Raw(_) => Err(
                "BZV3 v2 payload forbids inline CompactPubkey::Raw (must use local index)"
                    .to_string(),
            ),
        }
    }

    /// Resolve a 1-based transaction local pubkey ID strictly within `1..=self.tx_pubkey_count()`
    /// (excluding `reward_only_pubkey_ids` / `reward_only_pubkey_raws` on `BZV3 v5`) (`X7`).
    #[inline]
    pub fn resolve_tx_local_id(&self, local_id: u32) -> Result<CompactPubkey, String> {
        if local_id == 0 {
            return Err("BZV3 local pubkey id 0 is invalid".to_string());
        }
        let idx = (local_id - 1) as usize;
        let k_id = self.block_pubkey_ids.len();
        if idx < k_id {
            return Ok(CompactPubkey::Id(self.block_pubkey_ids[idx]));
        }
        let idx = idx - k_id;
        self.block_pubkey_raws
            .get(idx)
            .copied()
            .map(CompactPubkey::Raw)
            .ok_or_else(|| {
                format!(
                    "BZV3 tx local pubkey id {local_id} out of tx bounds (tx table size {})",
                    self.tx_pubkey_count()
                )
            })
    }

    /// Resolve a transaction `CompactPubkey` strictly within `1..=self.tx_pubkey_count()`,
    /// rejecting inline `Raw` keys and `reward_only_pubkey_ids` (`X7`).
    #[inline]
    pub fn resolve_tx_local_cpk(&self, pk: CompactPubkey) -> Result<CompactPubkey, String> {
        match pk {
            CompactPubkey::Id(lid) => self.resolve_tx_local_id(lid),
            CompactPubkey::Raw(_) => Err(
                "BZV3 payload forbids inline CompactPubkey::Raw (must use local index)".to_string(),
            ),
        }
    }

    /// Encode Frame 0 to uncompressed bytes (after filling `slot_stored_lens` from compressed
    /// Frame 1, 2, 3 byte lengths).
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(
            64 + self.block_pubkey_ids.len() * 2
                + self.block_program_ids.len() * 2
                + self.block_mints.len() * 8,
        );
        self.encode_into(&mut out)?;
        Ok(out)
    }

    /// Encode Frame 0 directly into an existing buffer (cleared first).
    ///
    /// Emits `BZV3 v3` (with RLE `signature_counts`) whenever `has_signature_counts()` is true,
    /// and falls back to `BZV3 v2` otherwise for lossless legacy re-encoding.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), String> {
        let emit_v3 = self.has_signature_counts();
        if !self.signature_counts.is_empty()
            && self.signature_counts.len() != self.tx_count as usize
        {
            return Err(format!(
                "BZV3 Frame 0 signature_counts len {} != tx_count {}",
                self.signature_counts.len(),
                self.tx_count
            ));
        }
        out.clear();
        out.extend_from_slice(&ARCHIVE_V3_FRAME0_MAGIC);
        out.push(if emit_v3 {
            ARCHIVE_V3_FRAME0_VERSION
        } else {
            ARCHIVE_V3_FRAME0_VERSION_V2
        });
        write_u64(out, self.slot);
        write_u64(out, self.parent_slot);
        write_u32(out, self.blockhash_id);
        write_u32(out, self.previous_blockhash_id);
        match self.block_time {
            None => out.push(0),
            Some(t) => {
                out.push(1);
                write_i64(out, t);
            }
        }
        match self.block_height {
            None => out.push(0),
            Some(h) => {
                out.push(1);
                write_u64(out, h);
            }
        }
        write_u32(out, self.reward_count);
        out.push(u8::from(self.has_rewards_envelope));
        write_u32(out, self.tx_count);
        for len in self.slot_stored_lens {
            write_u32(out, len);
        }

        // 1. block_pubkey_ids (strictly ascending gaps) + raws
        write_u32_gaps(out, &self.block_pubkey_ids, "block_pubkey_ids")?;
        write_u32(out, self.block_pubkey_raws.len() as u32);
        for raw in &self.block_pubkey_raws {
            out.extend_from_slice(raw);
        }

        // 2. block_program_ids + raws
        write_u32_gaps(out, &self.block_program_ids, "block_program_ids")?;
        write_u32(out, self.block_program_raws.len() as u32);
        for raw in &self.block_program_raws {
            out.extend_from_slice(raw);
        }

        // 3. block_blockhash_ids (strictly ascending deltas)
        write_u32(out, self.block_blockhash_ids.len() as u32);
        let mut prev_bh = 0i64;
        for (i, &id) in self.block_blockhash_ids.iter().enumerate() {
            let v = i64::from(id);
            if i > 0 && v <= prev_bh {
                return Err("block_blockhash_ids must be strictly ascending".to_string());
            }
            write_i64(out, if i == 0 { v } else { v - prev_bh });
            prev_bh = v;
        }

        // 4. block_vote_refs (strictly ascending block_id gaps)
        write_u32(out, self.block_vote_refs.len() as u32);
        let mut prev_vb = 0u32;
        for (i, vr) in self.block_vote_refs.iter().enumerate() {
            if vr.presence_mask == 0 || (vr.presence_mask & !0x03) != 0 {
                return Err(format!(
                    "invalid vote ref presence_mask {}",
                    vr.presence_mask
                ));
            }
            if i > 0 && vr.block_id <= prev_vb {
                return Err("block_vote_refs must be strictly ascending".to_string());
            }
            write_u32(
                out,
                if i == 0 {
                    vr.block_id
                } else {
                    vr.block_id - prev_vb
                },
            );
            out.push(vr.presence_mask);
            prev_vb = vr.block_id;
        }

        // 5. block_mints
        write_u32(out, self.block_mints.len() as u32);
        for m in &self.block_mints {
            write_cpk(out, m.mint);
            write_opt_cpk(out, m.program_id);
            out.push(m.decimals);
        }

        // 6. RLE per-transaction signature_counts (BZV3 v3)
        if emit_v3 {
            let mut run_count = 0u32;
            let mut i = 0usize;
            while i < self.signature_counts.len() {
                let val = self.signature_counts[i];
                let mut j = i + 1;
                while j < self.signature_counts.len() && self.signature_counts[j] == val {
                    j += 1;
                }
                run_count += 1;
                i = j;
            }
            write_u32(out, run_count);
            i = 0;
            while i < self.signature_counts.len() {
                let val = self.signature_counts[i];
                let mut j = i + 1;
                while j < self.signature_counts.len() && self.signature_counts[j] == val {
                    j += 1;
                }
                write_u32(out, (j - i) as u32);
                out.push(val);
                i = j;
            }
        }

        Ok(())
    }

    /// Encode compact stripped `BZV3 v4` Frame 0 bytes (fixed 9 B prefix -> priority-ordered
    /// RLE `signature_counts` -> registry-only IDs & compact mints).
    pub fn encode_v4(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(
            32 + self.block_pubkey_ids.len() * 2
                + self.block_program_ids.len() * 2
                + self.block_mints.len() * 4,
        );
        self.encode_v4_into(&mut out)?;
        Ok(out)
    }

    /// Encode compact stripped `BZV3 v4` Frame 0 directly into an existing buffer (cleared first).
    pub fn encode_v4_into(&self, out: &mut Vec<u8>) -> Result<(), String> {
        if self.tx_count as usize > MAX_FRAME0_TX_COUNT {
            return Err(format!(
                "BZV3 v4 Frame 0 tx_count {} exceeds bound {MAX_FRAME0_TX_COUNT}",
                self.tx_count
            ));
        }
        if self.signature_counts.len() != self.tx_count as usize {
            return Err(format!(
                "BZV3 v4 Frame 0 signature_counts len {} != tx_count {}",
                self.signature_counts.len(),
                self.tx_count
            ));
        }
        if !self.block_pubkey_raws.is_empty() || !self.block_program_raws.is_empty() {
            return Err(
                "BZV3 v4 Frame 0 forbids inline raw pubkeys/programs (all IDs must be in registry.bin)"
                    .to_string(),
            );
        }

        out.clear();
        // Fixed 9 B header: magic (4 B) + version (1 B) + tx_count (u32 LE, 4 B)
        out.extend_from_slice(&ARCHIVE_V3_FRAME0_MAGIC);
        out.push(ARCHIVE_V3_FRAME0_VERSION_V4);
        out.extend_from_slice(&self.tx_count.to_le_bytes());

        // 1. RLE signature_counts FIRST (enables early-stop sig offset & /v3/signatures without decoding tables)
        let mut run_count = 0u32;
        let mut i = 0usize;
        while i < self.signature_counts.len() {
            let val = self.signature_counts[i];
            let mut j = i + 1;
            while j < self.signature_counts.len() && self.signature_counts[j] == val {
                j += 1;
            }
            run_count += 1;
            i = j;
        }
        write_u32(out, run_count);
        i = 0;
        while i < self.signature_counts.len() {
            let val = self.signature_counts[i];
            let mut j = i + 1;
            while j < self.signature_counts.len() && self.signature_counts[j] == val {
                j += 1;
            }
            write_u32(out, (j - i) as u32);
            out.push(val);
            i = j;
        }

        // 2. block_pubkey_ids (strictly ascending gaps, 1-based epoch registry.bin IDs)
        write_u32_gaps(out, &self.block_pubkey_ids, "block_pubkey_ids")?;

        // 3. block_program_lids (strictly ascending 1-based LOCAL IDs into block_pubkey_ids!)
        write_u32(out, self.block_program_ids.len() as u32);
        let mut prev_prog_lid = 0u32;
        for (idx, &prog_epoch_id) in self.block_program_ids.iter().enumerate() {
            let pos = self
                .block_pubkey_ids
                .binary_search(&prog_epoch_id)
                .map_err(|_| {
                    format!(
                        "BZV3 v4 block_program_id {prog_epoch_id} not present in block_pubkey_ids"
                    )
                })?;
            let lid = (pos as u32) + 1;
            if idx > 0 && lid <= prev_prog_lid {
                return Err("BZV3 v4 block_program_ids must be strictly ascending".to_string());
            }
            write_u32(out, if idx == 0 { lid } else { lid - prev_prog_lid });
            prev_prog_lid = lid;
        }

        // 4. block_blockhash_ids (strictly ascending deltas)
        write_u32(out, self.block_blockhash_ids.len() as u32);
        let mut prev_bh = 0i64;
        for (idx, &id) in self.block_blockhash_ids.iter().enumerate() {
            let v = i64::from(id);
            if idx > 0 && v <= prev_bh {
                return Err("block_blockhash_ids must be strictly ascending".to_string());
            }
            write_i64(out, if idx == 0 { v } else { v - prev_bh });
            prev_bh = v;
        }

        // 5. block_vote_refs (bit-packed `(gap << 2) | presence_mask` varint u32 — 1 B per consecutive ref!)
        write_u32(out, self.block_vote_refs.len() as u32);
        let mut prev_vb = 0u32;
        for (idx, vr) in self.block_vote_refs.iter().enumerate() {
            if vr.presence_mask == 0 || (vr.presence_mask & !0x03) != 0 {
                return Err(format!(
                    "invalid vote ref presence_mask {}",
                    vr.presence_mask
                ));
            }
            if idx > 0 && vr.block_id <= prev_vb {
                return Err("block_vote_refs must be strictly ascending".to_string());
            }
            let gap = if idx == 0 {
                vr.block_id
            } else {
                vr.block_id - prev_vb
            };
            if gap > (u32::MAX >> 2) {
                return Err("BZV3 v4 block_vote_refs gap exceeds 30-bit bitpack limit".to_string());
            }
            write_u32(out, (gap << 2) | u32::from(vr.presence_mask));
            prev_vb = vr.block_id;
        }

        // 6. block_mints (mint_lid: varint u32, token_program_lid: varint u32 [0 = None], decimals: u8)
        let max_lid = self.block_pubkey_ids.len() as u32;
        write_u32(out, self.block_mints.len() as u32);
        for m in &self.block_mints {
            let mint_lid = match m.mint {
                CompactPubkey::Id(lid) if lid >= 1 && lid <= max_lid => lid,
                _ => {
                    return Err(
                        "BZV3 v4 block_mints mint must be a valid 1-based local pubkey ID"
                            .to_string(),
                    );
                }
            };
            let prog_lid = match m.program_id {
                None => 0u32,
                Some(CompactPubkey::Id(lid)) if lid >= 1 && lid <= max_lid => lid,
                Some(_) => {
                    return Err(
                        "BZV3 v4 block_mints program_id must be a valid 1-based local pubkey ID"
                            .to_string(),
                    );
                }
            };
            write_u32(out, mint_lid);
            write_u32(out, prog_lid);
            out.push(m.decimals);
        }

        Ok(())
    }

    /// Encode Definitive V3 `BZV3 v5` Frame 0 (`slot` + RLE `signature_counts` + split
    /// `block_pubkey_ids` & `reward_only_pubkey_ids` + `block_program_lids` + blockhash/vote/mint).
    pub fn encode_v5(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(
            40 + (self.block_pubkey_ids.len() + self.reward_only_pubkey_ids.len()) * 2
                + self.block_program_ids.len() * 2
                + self.block_mints.len() * 4,
        );
        self.encode_v5_into(&mut out)?;
        Ok(out)
    }

    /// Encode `BZV3 v5` Frame 0 directly into `out` (cleared first).
    pub fn encode_v5_into(&self, out: &mut Vec<u8>) -> Result<(), String> {
        if self.tx_count as usize > MAX_FRAME0_TX_COUNT {
            return Err(format!(
                "BZV3 v5 Frame 0 tx_count {} exceeds bound {MAX_FRAME0_TX_COUNT}",
                self.tx_count
            ));
        }
        if self.signature_counts.len() != self.tx_count as usize {
            return Err(format!(
                "BZV3 v5 Frame 0 signature_counts len {} != tx_count {}",
                self.signature_counts.len(),
                self.tx_count
            ));
        }
        if !self.block_pubkey_raws.is_empty()
            || !self.block_program_raws.is_empty()
            || !self.reward_only_pubkey_raws.is_empty()
        {
            return Err(
                "BZV3 v5 Frame 0 forbids inline raw pubkeys/programs (all IDs must be in registry.bin)"
                    .to_string(),
            );
        }

        if self.frame1a_compressed_len == 0 {
            return Err(
                "BZV3 v5 Frame 0 requires non-zero frame1a_compressed_len (compress F1a first)"
                    .to_string(),
            );
        }

        out.clear();
        out.extend_from_slice(&ARCHIVE_V3_FRAME0_MAGIC);
        out.push(ARCHIVE_V3_FRAME0_VERSION_V5);
        write_u64(out, self.slot);
        out.extend_from_slice(&self.tx_count.to_le_bytes());
        write_u32(out, self.frame1a_compressed_len);

        // 1. RLE signature_counts FIRST
        let mut run_count = 0u32;
        let mut i = 0usize;
        while i < self.signature_counts.len() {
            let val = self.signature_counts[i];
            let mut j = i + 1;
            while j < self.signature_counts.len() && self.signature_counts[j] == val {
                j += 1;
            }
            run_count += 1;
            i = j;
        }
        write_u32(out, run_count);
        i = 0;
        while i < self.signature_counts.len() {
            let val = self.signature_counts[i];
            let mut j = i + 1;
            while j < self.signature_counts.len() && self.signature_counts[j] == val {
                j += 1;
            }
            write_u32(out, (j - i) as u32);
            out.push(val);
            i = j;
        }

        // 2a. tx block_pubkey_ids (strictly ascending gaps)
        write_u32_gaps(out, &self.block_pubkey_ids, "block_pubkey_ids")?;
        // 2b. reward_only_pubkey_ids (strictly ascending gaps, disjoint from block_pubkey_ids)
        write_u32_gaps(out, &self.reward_only_pubkey_ids, "reward_only_pubkey_ids")?;

        // 3. block_program_lids (1-based local IDs into tx block_pubkey_ids)
        write_u32(out, self.block_program_ids.len() as u32);
        let mut prev_prog_lid = 0u32;
        for (idx, &prog_epoch_id) in self.block_program_ids.iter().enumerate() {
            let pos = self
                .block_pubkey_ids
                .binary_search(&prog_epoch_id)
                .map_err(|_| {
                    format!(
                        "BZV3 v5 block_program_id {prog_epoch_id} not present in block_pubkey_ids"
                    )
                })?;
            let lid = (pos as u32) + 1;
            if idx > 0 && lid <= prev_prog_lid {
                return Err("BZV3 v5 block_program_ids must be strictly ascending".to_string());
            }
            write_u32(out, if idx == 0 { lid } else { lid - prev_prog_lid });
            prev_prog_lid = lid;
        }

        // 4. block_blockhash_ids
        write_u32(out, self.block_blockhash_ids.len() as u32);
        let mut prev_bh = 0i64;
        for (idx, &id) in self.block_blockhash_ids.iter().enumerate() {
            let v = i64::from(id);
            if idx > 0 && v <= prev_bh {
                return Err("block_blockhash_ids must be strictly ascending".to_string());
            }
            write_i64(out, if idx == 0 { v } else { v - prev_bh });
            prev_bh = v;
        }

        // 5. block_vote_refs (bit-packed `(gap << 2) | presence_mask`)
        write_u32(out, self.block_vote_refs.len() as u32);
        let mut prev_vb = 0u32;
        for (idx, vr) in self.block_vote_refs.iter().enumerate() {
            if vr.presence_mask == 0 || (vr.presence_mask & !0x03) != 0 {
                return Err(format!(
                    "invalid vote ref presence_mask {}",
                    vr.presence_mask
                ));
            }
            if idx > 0 && vr.block_id <= prev_vb {
                return Err("block_vote_refs must be strictly ascending".to_string());
            }
            let gap = if idx == 0 {
                vr.block_id
            } else {
                vr.block_id - prev_vb
            };
            if gap > (u32::MAX >> 2) {
                return Err("BZV3 v5 block_vote_refs gap exceeds 30-bit bitpack limit".to_string());
            }
            write_u32(out, (gap << 2) | u32::from(vr.presence_mask));
            prev_vb = vr.block_id;
        }

        // 6. block_mints (local IDs strictly into tx block_pubkey_ids)
        let max_lid = self.block_pubkey_ids.len() as u32;
        write_u32(out, self.block_mints.len() as u32);
        for m in &self.block_mints {
            let mint_lid = match m.mint {
                CompactPubkey::Id(lid) if lid >= 1 && lid <= max_lid => lid,
                _ => {
                    return Err(
                        "BZV3 v5 block_mints mint must be a valid 1-based local pubkey ID"
                            .to_string(),
                    );
                }
            };
            let prog_lid = match m.program_id {
                None => 0u32,
                Some(CompactPubkey::Id(lid)) if lid >= 1 && lid <= max_lid => lid,
                Some(_) => {
                    return Err(
                        "BZV3 v5 block_mints program_id must be a valid 1-based local pubkey ID"
                            .to_string(),
                    );
                }
            };
            write_u32(out, mint_lid);
            write_u32(out, prog_lid);
            out.push(m.decimals);
        }

        Ok(())
    }
}

/// Fast sorted-slice intersection (`O(m log K)` for small `needles`, `O(m + K)` merge for large).
#[inline]
fn sorted_intersects<T: Ord>(haystack: &[T], needles: &[T]) -> bool {
    if haystack.is_empty() || needles.is_empty() {
        return false;
    }
    if needles.len() <= 8 || !needles.is_sorted() {
        return needles.iter().any(|n| haystack.binary_search(n).is_ok());
    }
    let (mut i, mut j) = (0usize, 0usize);
    while i < haystack.len() && j < needles.len() {
        match haystack[i].cmp(&needles[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => return true,
        }
    }
    false
}

/// Zero-false-negative block-level prefilter evaluated against 4-frame Canonical/Definitive V3
/// Frame 0 (`ArchiveV3Frame0Header`) in `< 50 ns` BEFORE decompressing Frames 1, 2, or 3.
///
/// Each non-empty predicate group is ANDed together (OR within each group):
/// - `any_pubkey_ids` / `any_pubkey_raws`: block references at least one listed pubkey
///   (signers, static accounts, loaded ALT addresses, programs, or mints).
/// - `any_program_ids` / `any_program_raws`: block invokes at least one listed program
///   (covers both outer instructions and inner CPIs).
/// - `any_mint_ids` / `any_mint_raws`: block references at least one listed mint in
///   `block_mints` OR `block_pubkey_ids`/`block_pubkey_raws` (0% FN even on `InitializeMint`
///   transactions with zero pre/post token balances).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct V3Frame0BlockFilter {
    pub any_pubkey_ids: Vec<u32>,
    pub any_pubkey_raws: Vec<[u8; 32]>,
    pub any_program_ids: Vec<u32>,
    pub any_program_raws: Vec<[u8; 32]>,
    pub any_mint_ids: Vec<u32>,
    pub any_mint_raws: Vec<[u8; 32]>,
    /// True when a required filter group had zero matching keys in a registry-only epoch,
    /// allowing instant 0-byte skipping of every block without even reading Frame 0.
    pub impossible: bool,
}

impl V3Frame0BlockFilter {
    /// Normalize (sort + dedup) all internal ID/key slices for fast binary-search / merge checks.
    pub fn normalized(mut self) -> Self {
        self.any_pubkey_ids.sort_unstable();
        self.any_pubkey_ids.dedup();
        self.any_pubkey_raws.sort_unstable();
        self.any_pubkey_raws.dedup();
        self.any_program_ids.sort_unstable();
        self.any_program_ids.dedup();
        self.any_program_raws.sort_unstable();
        self.any_program_raws.dedup();
        self.any_mint_ids.sort_unstable();
        self.any_mint_ids.dedup();
        self.any_mint_raws.sort_unstable();
        self.any_mint_raws.dedup();
        self
    }

    pub fn for_pubkeys(
        ids: impl IntoIterator<Item = u32>,
        raws: impl IntoIterator<Item = [u8; 32]>,
    ) -> Self {
        Self {
            any_pubkey_ids: ids.into_iter().collect(),
            any_pubkey_raws: raws.into_iter().collect(),
            ..Self::default()
        }
        .normalized()
    }

    pub fn for_programs(
        ids: impl IntoIterator<Item = u32>,
        raws: impl IntoIterator<Item = [u8; 32]>,
    ) -> Self {
        Self {
            any_program_ids: ids.into_iter().collect(),
            any_program_raws: raws.into_iter().collect(),
            ..Self::default()
        }
        .normalized()
    }

    pub fn for_mints(
        ids: impl IntoIterator<Item = u32>,
        raws: impl IntoIterator<Item = [u8; 32]>,
    ) -> Self {
        Self {
            any_mint_ids: ids.into_iter().collect(),
            any_mint_raws: raws.into_iter().collect(),
            ..Self::default()
        }
        .normalized()
    }

    /// Returns `true` when at least one predicate (or `impossible`) is active.
    #[inline]
    pub fn is_active(&self) -> bool {
        self.impossible
            || !self.any_pubkey_ids.is_empty()
            || !self.any_pubkey_raws.is_empty()
            || !self.any_program_ids.is_empty()
            || !self.any_program_raws.is_empty()
            || !self.any_mint_ids.is_empty()
            || !self.any_mint_raws.is_empty()
    }

    /// Evaluate the block-level filter against a decoded V3 Frame 0 header.
    #[inline]
    pub fn matches(&self, f0: &ArchiveV3Frame0Header) -> bool {
        if self.impossible {
            return false;
        }
        if !self.any_pubkey_ids.is_empty() || !self.any_pubkey_raws.is_empty() {
            let hit = sorted_intersects(&f0.block_pubkey_ids, &self.any_pubkey_ids)
                || sorted_intersects(&f0.block_pubkey_raws, &self.any_pubkey_raws);
            if !hit {
                return false;
            }
        }
        if !self.any_program_ids.is_empty() || !self.any_program_raws.is_empty() {
            let hit = sorted_intersects(&f0.block_program_ids, &self.any_program_ids)
                || sorted_intersects(&f0.block_program_raws, &self.any_program_raws);
            if !hit {
                return false;
            }
        }
        if !self.any_mint_ids.is_empty() || !self.any_mint_raws.is_empty() {
            // Check both `block_mints` (token balances) and `block_pubkey_ids`/`block_pubkey_raws`
            // (mint accounts in `InitializeMint` / `InitializeAccount` with zero balances).
            let hit = sorted_intersects(&f0.block_pubkey_ids, &self.any_mint_ids)
                || sorted_intersects(&f0.block_pubkey_raws, &self.any_mint_raws)
                || self
                    .any_mint_ids
                    .iter()
                    .any(|&id| f0.contains_mint(CompactPubkey::Id(id)))
                || self
                    .any_mint_raws
                    .iter()
                    .any(|&raw| f0.contains_mint(CompactPubkey::Raw(raw)));
            if !hit {
                return false;
            }
        }
        true
    }
}

/// Zero-allocation raw Frame 0 block filter evaluation directly over uncompressed `BZV3` bytes.
///
/// For `BZV3 v4` (Definitive V3), this skips `signature_counts` RLE expansion without allocating
/// or zero-filling `tx_count` bytes, streams `block_pubkey_ids` gap-deltas with branchless BMI2
/// `_pext_u32` (on x86_64+BMI2), early-exits the instant `id > max_target` for pubkey/mint-only
/// filters, and never parses `block_blockhash_ids`, `block_vote_refs`, or `block_mints`.
///
/// For legacy `BZV3 v2/v3` Frame 0 headers, reuses `header_scratch` (`decode_v3_frame0_into`)
/// so all formats execute with zero per-block heap allocations.
pub fn v3_frame0_matches_filter_raw_with_scratch(
    bytes: &[u8],
    filter: &V3Frame0BlockFilter,
    pubkey_scratch: &mut Vec<u32>,
    header_scratch: &mut ArchiveV3Frame0Header,
) -> Result<bool, String> {
    v3_frame0_matches_filter_raw_for_slot_with_scratch(
        bytes,
        None,
        filter,
        pubkey_scratch,
        header_scratch,
    )
}

/// Like [`v3_frame0_matches_filter_raw_with_scratch`], additionally enforcing that the embedded
/// `BZV3 v5` Frame 0 `slot` equals `expected_slot` (when provided) and `frame1a_compressed_len > 0`
/// (`X5`, `B6`).
pub fn v3_frame0_matches_filter_raw_for_slot_with_scratch(
    bytes: &[u8],
    expected_slot: Option<u64>,
    filter: &V3Frame0BlockFilter,
    pubkey_scratch: &mut Vec<u32>,
    header_scratch: &mut ArchiveV3Frame0Header,
) -> Result<bool, String> {
    if filter.impossible {
        return Ok(false);
    }
    if !filter.is_active() {
        return Ok(true);
    }
    if !filter.any_pubkey_ids.is_sorted()
        || !filter.any_program_ids.is_sorted()
        || !filter.any_mint_ids.is_sorted()
    {
        let norm = filter.clone().normalized();
        return v3_frame0_matches_filter_raw_for_slot_with_scratch(
            bytes,
            expected_slot,
            &norm,
            pubkey_scratch,
            header_scratch,
        );
    }
    if !is_v3_frame0(bytes) {
        return Err(err_static(
            "missing or unsupported BZV3 Frame 0 magic/version",
        ));
    }
    let version = bytes[4];
    if version != ARCHIVE_V3_FRAME0_VERSION_V4 && version != ARCHIVE_V3_FRAME0_VERSION_V5 {
        decode_v3_frame0_into_with_context(bytes, None, header_scratch)?;
        if let Some(exp) = expected_slot
            && header_scratch.slot != exp
        {
            return Err(format!(
                "BZV3 Frame 0 slot {} disagrees with expected slot {exp}",
                header_scratch.slot
            ));
        }
        return Ok(filter.matches(header_scratch));
    }

    let mut r = &bytes[5..];
    if version == ARCHIVE_V3_FRAME0_VERSION_V5 {
        let slot = read_u64(&mut r)?;
        if let Some(exp) = expected_slot
            && slot != exp
        {
            return Err(format!(
                "BZV3 v5 Frame 0 slot {slot} disagrees with expected slot {exp}"
            ));
        }
    }
    if r.len() < 4 {
        return Err(err_static("BZV3 v4/v5 Frame 0 truncated before tx_count"));
    }
    let tx_count = u32::from_le_bytes(r[0..4].try_into().unwrap());
    r = &r[4..];
    if version == ARCHIVE_V3_FRAME0_VERSION_V5 {
        let f1a_zlen = read_u32(&mut r)?;
        if f1a_zlen == 0 {
            return Err(err_static(
                "BZV3 v5 Frame 0 frame1a_compressed_len must be > 0",
            ));
        }
    }

    // 1. Validate & skip signature_counts RLE without allocating or filling `tx_count` bytes.
    skip_frame0_rle_signature_counts(&mut r, tx_count)?;

    let need_pubkeys = !filter.any_pubkey_ids.is_empty() || !filter.any_pubkey_raws.is_empty();
    let need_programs = !filter.any_program_ids.is_empty() || !filter.any_program_raws.is_empty();
    let need_mints = !filter.any_mint_ids.is_empty() || !filter.any_mint_raws.is_empty();

    // BZV3 v4 is strictly registry-only (`block_pubkey_raws` & `block_program_raws` are empty).
    if (need_pubkeys && filter.any_pubkey_ids.is_empty())
        || (need_programs && filter.any_program_ids.is_empty())
        || (need_mints && filter.any_mint_ids.is_empty())
    {
        return Ok(false);
    }

    // Fast streaming path: when `any_program_ids` is NOT active, every v4 pubkey and every v4
    // mint lives in strictly ascending `block_pubkey_ids`, so we intersect on the fly in
    // registers with ZERO buffer writes and early-exit as soon as `id > max_target`!
    if !need_programs {
        let count = read_u32(&mut r)? as usize;
        if count == 0 {
            return Ok(false);
        }
        // Single-group streaming intersection (99%+ of queries: wallet(s) OR mint(s)).
        if need_pubkeys ^ need_mints {
            let needles = if need_pubkeys {
                &filter.any_pubkey_ids
            } else {
                &filter.any_mint_ids
            };
            return stream_u32_gaps_intersects(&mut r, count, needles);
        }
        // Both pubkey and mint predicates active (ANDed): single streaming pass with early exit!
        let pk_needles = &filter.any_pubkey_ids;
        let mint_needles = &filter.any_mint_ids;
        let mut pi = 0usize;
        let mut mi = 0usize;
        let mut hit_pk = false;
        let mut hit_mint = false;
        let max_target = (*pk_needles.last().unwrap()).max(*mint_needles.last().unwrap());
        let mut prev = 0u32;
        for i in 0..count {
            let gap = read_u32_gap(&mut r)?;
            if gap == 0 {
                return Err(err_static("block_pubkey_ids contains zero gap/id"));
            }
            let id = if i == 0 {
                gap
            } else {
                prev.checked_add(gap)
                    .ok_or_else(|| err_static("block_pubkey_ids id overflow"))?
            };
            prev = id;
            if !hit_pk {
                while pi < pk_needles.len() && pk_needles[pi] < id {
                    pi += 1;
                }
                if pi < pk_needles.len() && pk_needles[pi] == id {
                    hit_pk = true;
                }
            }
            if !hit_mint {
                while mi < mint_needles.len() && mint_needles[mi] < id {
                    mi += 1;
                }
                if mi < mint_needles.len() && mint_needles[mi] == id {
                    hit_mint = true;
                }
            }
            if hit_pk && hit_mint {
                return Ok(true);
            }
            if id > max_target {
                return Ok(false);
            }
        }
        return Ok(false);
    }

    // Program predicate active: decode `block_pubkey_ids` into reusable `pubkey_scratch` so
    // `block_program_lids` (1-based local IDs) map to epoch IDs in O(1).
    read_u32_gaps_into(&mut r, "block_pubkey_ids", pubkey_scratch)?;
    if need_pubkeys && !sorted_intersects(pubkey_scratch, &filter.any_pubkey_ids) {
        return Ok(false);
    }
    if need_mints && !sorted_intersects(pubkey_scratch, &filter.any_mint_ids) {
        return Ok(false);
    }
    if version == ARCHIVE_V3_FRAME0_VERSION_V5 {
        // Skip disjoint `reward_only_pubkey_ids` before reading `block_program_lids`.
        let rew_count = read_u32(&mut r)? as usize;
        if rew_count > 0 {
            skip_n_varints(&mut r, rew_count)?;
        }
    }

    // Stream `block_program_lids`: since both `lids` and `pubkey_scratch` are strictly
    // ascending, the resolved epoch program IDs are also strictly ascending -> merge & early-exit!
    let prog_count = read_u32(&mut r)? as usize;
    if prog_count == 0 {
        return Ok(false);
    }
    let max_lid = pubkey_scratch.len() as u32;
    let needles = &filter.any_program_ids;
    let max_prog_target = *needles.last().unwrap();
    let mut prev_lid = 0u32;
    let mut ni = 0usize;
    for i in 0..prog_count {
        let gap = read_u32_gap(&mut r)?;
        let lid = if i == 0 {
            if gap == 0 {
                return Err(err_static(
                    "BZV3 v4 block_program_lids cannot contain local ID 0",
                ));
            }
            gap
        } else {
            if gap == 0 {
                return Err(err_static("non-ascending BZV3 v4 block_program_lids gap"));
            }
            prev_lid
                .checked_add(gap)
                .ok_or_else(|| err_static("BZV3 v4 block_program_lids overflow"))?
        };
        if lid > max_lid {
            return Err(format!(
                "BZV3 v4 block_program local ID {lid} out of bounds (table size {max_lid})"
            ));
        }
        prev_lid = lid;
        let epk_id = pubkey_scratch[(lid - 1) as usize];
        while ni < needles.len() && needles[ni] < epk_id {
            ni += 1;
        }
        if ni < needles.len() && needles[ni] == epk_id {
            return Ok(true);
        }
        if epk_id > max_prog_target {
            return Ok(false);
        }
    }
    Ok(false)
}

#[inline(always)]
pub(crate) fn skip_frame0_rle_signature_counts(r: &mut &[u8], tx_count: u32) -> Result<(), String> {
    let tx_expected = tx_count as usize;
    if tx_expected > MAX_FRAME0_TX_COUNT {
        return Err(format!(
            "BZV3 Frame 0 tx_count {tx_expected} exceeds bound {MAX_FRAME0_TX_COUNT}"
        ));
    }
    let run_count = read_u32(r)? as usize;
    if run_count > tx_expected {
        return Err(format!(
            "BZV3 Frame 0 signature RLE run count {run_count} exceeds tx_count {tx_expected}"
        ));
    }
    let mut total = 0usize;
    for _ in 0..run_count {
        let run_len = read_u32(r)? as usize;
        let _sig_count = read_u8(r)?;
        if run_len == 0 {
            return Err(err_static(
                "BZV3 Frame 0 signature RLE run_len cannot be zero",
            ));
        }
        total = total.saturating_add(run_len);
        if total > tx_expected {
            return Err(err_static(
                "BZV3 Frame 0 signature RLE total exceeds tx_count",
            ));
        }
    }
    if total != tx_expected {
        return Err(format!(
            "BZV3 Frame 0 signature RLE total {total} != tx_count {tx_expected}"
        ));
    }
    Ok(())
}

#[inline]
fn stream_u32_gaps_intersects(
    r: &mut &[u8],
    count: usize,
    needles: &[u32],
) -> Result<bool, String> {
    let mut s = *r;
    if needles.len() == 1 {
        let target = needles[0];
        let mut prev = 0u32;
        for _ in 0..count {
            let gap = read_u32_fast(&mut s)?;
            if gap == 0 {
                return Err(err_static("block_pubkey_ids contains zero gap/id"));
            }
            let id = prev
                .checked_add(gap)
                .ok_or_else(|| err_static("block_pubkey_ids id overflow"))?;
            prev = id;
            if id >= target {
                *r = s;
                return Ok(id == target);
            }
        }
        *r = s;
        return Ok(false);
    }
    let max_target = *needles.last().unwrap();
    let mut ni = 0usize;
    let mut cur_target = needles[0];
    let mut prev = 0u32;
    for _ in 0..count {
        let gap = read_u32_fast(&mut s)?;
        if gap == 0 {
            return Err(err_static("block_pubkey_ids contains zero gap/id"));
        }
        let id = prev
            .checked_add(gap)
            .ok_or_else(|| err_static("block_pubkey_ids id overflow"))?;
        prev = id;
        if id >= cur_target {
            if id == cur_target {
                *r = s;
                return Ok(true);
            }
            if id > max_target {
                *r = s;
                return Ok(false);
            }
            ni += 1;
            while ni < needles.len() && needles[ni] < id {
                ni += 1;
            }
            if ni >= needles.len() {
                *r = s;
                return Ok(false);
            }
            cur_target = needles[ni];
            if id == cur_target {
                *r = s;
                return Ok(true);
            }
        }
    }
    *r = s;
    Ok(false)
}

/// Decoded Frame 1 (Slot 1: Ledger).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveV3Frame1Ledger {
    pub row_restarts: Vec<CompactRowRestart>,
    pub tx_flags: Vec<u32>,
    pub message_bytes: Vec<u8>,
    pub consensus_block_id: Option<[u8; 32]>,
    pub block_markers: Vec<Vec<u8>>,
}

/// Decoded Frame 2 (Slot 2: State & Balance Changes).
#[derive(Debug)]
pub struct ArchiveV3Frame2State {
    pub block_rewards: Option<ArchiveV2HotRewards>,
    pub state_bytes: Vec<u8>,
}

/// Uncompressed output of `encode_v3_frames_from_v2_blob`.
/// Callers compress `frame1`, `frame2`, `frame3` first, set `frame0.slot_stored_lens`,
/// encode & compress `frame0`, and concatenate `[f0_zstd | f1_zstd | f2_zstd | f3_zstd]`.
#[derive(Debug)]
pub struct ArchiveV3EncodedParts {
    pub frame0: ArchiveV3Frame0Header,
    pub frame1_bytes: Vec<u8>,
    /// Byte split inside `frame1_bytes` separating `F1a` (`[..frame1a_len]`) from `F1b`
    /// (`[frame1a_len..]`) on `BZV3 v5`; `0` on `v2..v4`.
    pub frame1a_len: usize,
    pub frame2_bytes: Vec<u8>,
    pub frame3_bytes: Vec<u8>,
}

impl ArchiveV3EncodedParts {
    #[inline]
    pub fn frame1a_bytes(&self) -> &[u8] {
        if self.frame1a_len > 0 {
            &self.frame1_bytes[..self.frame1a_len]
        } else {
            &self.frame1_bytes
        }
    }

    #[inline]
    pub fn frame1b_bytes(&self) -> &[u8] {
        if self.frame1a_len > 0 {
            &self.frame1_bytes[self.frame1a_len..]
        } else {
            &[]
        }
    }
}

/// Source-ID -> Target-ID lookup table (1-based IDs; index `old_id - 1` stores `new_id`, `0` = unmapped).
#[derive(Clone, Copy)]
pub enum V3PubkeyIdRemap<'a> {
    /// Immutable slice (used after Pass 1 finishes in 2-pass usage-sorted rebuilds).
    Slice(&'a [u32]),
    /// Write-once atomic slice (used in 1-pass pipelined `first-seen` rebuilds where
    /// an ordered ID assigner publishes `new_id` before sending the block to workers).
    AtomicSlice(&'a [AtomicU32]),
}

impl std::fmt::Debug for V3PubkeyIdRemap<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Slice(s) => write!(f, "Slice(len={})", s.len()),
            Self::AtomicSlice(s) => write!(f, "AtomicSlice(len={})", s.len()),
        }
    }
}

/// Optional zero-copy pubkey remap applied on the fly during V2 -> V3 4-frame encoding.
#[derive(Debug, Clone, Copy, Default)]
pub struct V3PubkeyRemap<'a> {
    /// Maps `CompactPubkey::Id(old_id)` -> `CompactPubkey::Id(new_id)`.
    pub id_map: Option<V3PubkeyIdRemap<'a>>,
    /// Sorted slice of `(raw_pubkey, new_id)` mapping rare `CompactPubkey::Raw` -> `CompactPubkey::Id(new_id)`.
    pub raw_map: Option<&'a [([u8; 32], u32)]>,
}

impl<'a> V3PubkeyRemap<'a> {
    #[inline(always)]
    pub fn is_active(&self) -> bool {
        self.id_map.is_some() || self.raw_map.is_some()
    }

    #[inline(always)]
    pub fn remap(&self, pk: CompactPubkey) -> Result<CompactPubkey, String> {
        if self.id_map.is_none() && self.raw_map.is_none() {
            return Ok(pk);
        }
        match pk {
            CompactPubkey::Id(old_id) => {
                let Some(id_map) = self.id_map else {
                    return Ok(pk);
                };
                let idx = old_id
                    .checked_sub(1)
                    .ok_or_else(|| "source pubkey ID 0 is reserved".to_string())?
                    as usize;
                let new_id = match id_map {
                    V3PubkeyIdRemap::Slice(s) => s.get(idx).copied().unwrap_or(0),
                    V3PubkeyIdRemap::AtomicSlice(s) => {
                        s.get(idx).map_or(0, |a| a.load(Ordering::Relaxed))
                    }
                };
                if new_id == 0 {
                    return Err(format!(
                        "unmapped source pubkey ID {old_id} in V3PubkeyRemap"
                    ));
                }
                Ok(CompactPubkey::Id(new_id))
            }
            CompactPubkey::Raw(raw) => {
                if let Some(raw_map) = self.raw_map
                    && let Ok(pos) = raw_map.binary_search_by_key(&raw, |&(k, _)| k)
                {
                    let new_id = raw_map[pos].1;
                    if new_id == 0 {
                        return Err("mapped raw pubkey ID 0 is reserved".to_string());
                    }
                    return Ok(CompactPubkey::Id(new_id));
                }
                if self.id_map.is_some() {
                    return Err("unmapped CompactPubkey::Raw in V3PubkeyRemap".to_string());
                }
                Ok(pk)
            }
        }
    }
}

/// Options controlling direct zero-copy V2 -> Canonical V3 transcoding.
#[derive(Debug, Clone, Copy, Default)]
pub struct V3EncodeOptions<'a> {
    /// Optional `(blockhash_id, previous_blockhash_id)` override for Frame 0 (e.g. `(block_id + 1, block_id)`).
    pub blockhash_id_override: Option<(u32, u32)>,
    /// Shift added to non-negative `OwnedCompactRecentBlockhash::Id(id >= 0)` inside messages.
    pub recent_blockhash_shift: i32,
    /// When true, rejects `TX_RAW_FALLBACK` / `METADATA_RAW_FALLBACK` and canonicalizes
    /// `ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX` directly from the decoded instruction tags.
    pub canonicalize_v3_tx_flags: bool,
    /// Optional zero-copy pubkey ID/Raw remap (used by 2-pass `usage-sorted` and 1-pass `first-seen`).
    pub pubkey_remap: V3PubkeyRemap<'a>,
    /// When true, emit Definitive V3 `BZV3 v5` (`slot` in Frame 0, reward-only account split,
    /// `O3` no Frame 1 restarts, `O1` Frame 2/3 predictions + 32 B tx-key patching).
    pub emit_v5: bool,
    /// Resolved 32-byte key source for `BZV3 v5` Frame 3 embedded tx-key replacement (`O1`).
    pub key_source: Option<V3KeySource<'a>>,
    /// Optional flat *source* `registry.bin` bytes (`32 * N`, indexed by 1-based pre-remap `old_id`).
    /// When set alongside `emit_v5: true` on the prescanned encode path, Frame 0's resolved 32-byte
    /// tx keys are populated directly from `(new_id, old_id)` in O(K) with zero reverse map or
    /// binary search.
    pub src_registry_bytes: Option<&'a [u8]>,
    /// When true (`D2`, mainnet partial-gap epochs 148, 156, 158), mark any non-empty block
    /// whose transactions all have empty/absent logs AND empty/absent inner instructions with
    /// `has_incomplete_metadata = true` (row bit 27).
    pub mark_empty_logs_and_inner_ix_gap: bool,
    /// When true (`G4` point 6, mainnet full-gap epochs 150..=152, 154, 155, 157, 289), mark any
    /// block containing a transaction with metadata whose `logs` are `None` (absent) with
    /// `has_incomplete_metadata = true` (row bit 27).
    pub mark_absent_logs_incomplete: bool,
    /// When true (`F2` / `S3`, `BZV3 v5`), normalize `ArchiveV2HotInstructionData::Raw` payloads
    /// targeting `ComputeBudget`, `System`, or canonical `Vote` (`12..=15`) into their typed
    /// variants (`tags 3, 4, 5..=8`, with inline `Zero`/`Raw` vote hashes) during Pass B so
    /// `F1b` stays compact and `F2`/`F3` fee & CU predictions fire accurately.
    pub compact_raw_instructions: bool,
}

/// Optional post-remap epoch-level `CompactPubkey` identifiers for the three built-in programs
/// whose `Raw` instructions can be bijectively compacted (`F2` / `S3`) during `BZV3 v5` encoding.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct V3CompactIxProgramKeys {
    pub compute_budget: Option<CompactPubkey>,
    pub system: Option<CompactPubkey>,
    pub vote: Option<CompactPubkey>,
}

impl V3CompactIxProgramKeys {
    #[inline]
    pub const fn any_present(self) -> bool {
        self.compute_budget.is_some() || self.system.is_some() || self.vote.is_some()
    }
}

/// Lightweight per-block summary returned by zero-alloc `encode_v3_frames_*_into_scratch`.
#[derive(Debug, Clone, Copy)]
pub struct V3EncodedBlockSummary {
    pub slot: u64,
    pub parent_slot: u64,
    pub block_time: Option<i64>,
    pub block_height: Option<u64>,
    /// `0` = `None`, `1` = `Some([])`, `2` = `Some(non-empty rows in Frame 2)`.
    pub rewards_kind: u8,
    pub has_alpenglow_markers: bool,
    /// True when any tx in the block lacks `HAS_METADATA`, lacks `inner_instructions` (`None`),
    /// or uses raw tx/metadata fallback. Maps to `ARCHIVE_V3_SLOT_OFFSETS_ROW_FLAG_INCOMPLETE_METADATA`.
    pub has_incomplete_metadata: bool,
    /// True when Frame 0 recorded at least one compact vote hash reference (`!block_vote_refs.is_empty()`).
    pub has_vote_refs: bool,
    pub tx_count: u32,
    pub reward_count: u64,
    pub msg_source_bytes: u64,
    pub meta_source_bytes: u64,
}

#[derive(Clone, Copy, Default)]
struct TxMetaPassASpan {
    inner_end: u32,
    logs_end: u32,
    cpi_start: u32,
    cpi_end: u32,
    inner_nm: bool,
    logs_nm: bool,
}

/// Reusable prescan metadata captured during Stage 2 (`scan_v2_blob_pubkeys_ordered_with_prescan`)
/// so Stage 3 (`encode_v3_frames_from_prescanned_v2_blob_into_scratch`) can skip Pass A completely.
pub struct V3BlockPrescan {
    tx_meta_spans: Vec<TxMetaPassASpan>,
    block_cpi_prog_idxs: Vec<u32>,
    /// Fast path for 99.9% of blocks (`<= 8` rewards in `header.rewards`): tracks whether each
    /// reward pubkey also appears in at least one transaction so V5 splits `reward_only_pubkey_ids`
    /// without re-running Pass A.
    small_reward_pks: [(CompactPubkey, bool); 8],
    small_reward_len: u8,
    large_rewards: bool,
}

impl Default for V3BlockPrescan {
    fn default() -> Self {
        Self {
            tx_meta_spans: Vec::new(),
            block_cpi_prog_idxs: Vec::new(),
            small_reward_pks: [(CompactPubkey::Id(0), false); 8],
            small_reward_len: 0,
            large_rewards: false,
        }
    }
}

impl V3BlockPrescan {
    #[inline]
    pub fn clear(&mut self) {
        self.tx_meta_spans.clear();
        self.block_cpi_prog_idxs.clear();
        self.small_reward_len = 0;
        self.large_rewards = false;
    }

    #[inline]
    pub fn has_large_rewards(&self) -> bool {
        self.large_rewards
    }
}

/// Reusable encoder scratch buffers — eliminates all per-block and per-tx heap allocations
/// and amortizes block-level tables & arenas across blocks in batch archive conversion.
pub struct V3EncodeScratch {
    /// Persistent Frame 0 header (its internal `Vec`s are cleared & reused every block).
    pub frame0: ArchiveV3Frame0Header,
    /// Persistent encoded uncompressed Frame 0 output buffer.
    pub frame0_bytes: Vec<u8>,
    /// Persistent encoded uncompressed Frame 1 output buffer (`[F1a][F1b]` on `BZV3 v5`).
    pub frame1_bytes: Vec<u8>,
    /// Uncompressed split boundary inside `frame1_bytes` on `BZV3 v5` (`0` on `v2..v4`).
    pub frame1a_len: usize,
    /// Persistent encoded uncompressed Frame 2 output buffer.
    pub frame2_bytes: Vec<u8>,
    /// Persistent encoded uncompressed Frame 3 output buffer.
    pub frame3_bytes: Vec<u8>,
    /// Per-transaction signature counts collected during Pass B (zero extra scan for PoH rewrite).
    pub block_sig_counts: Vec<u8>,

    bh_id_set: FastSet<i32>,
    vote_refs: FastMap<u32, u8>,
    mint_to_idx_fast: FastMap<(u32, u32, u8), u32>,
    mint_to_idx_raw: HashMap<MintKey, u32>,

    alt_cache: AltCache,
    sol_state: DenseLocalMap<u64>,
    tok_state: DenseLocalMap<TokenAcctState>,

    tx_rows_buf: Vec<ArchiveV2HotTxRow>,
    id_to_local: DenseIdLookup,
    raw_to_local: HashMap<[u8; 32], u32>,
    prescan_pairs: Vec<(u32, u32)>,
    prescan_raw_pairs: Vec<(u32, [u8; 32])>,

    // Generation-stamped dense program tracker (`1..=K`, zero HashSets / zero [u8; 32] sorts!)
    prog_gens: Vec<u32>,
    prog_gen: u32,
    prog_lids: Vec<u32>,

    // Generation-stamped dense `all_keys` uniqueness check (`1..=K`, O(1) zero-collision!)
    uniq_gens: Vec<u32>,
    uniq_gen: u32,

    restarts: Vec<CompactRowRestart>,
    tx_flags: Vec<u32>,
    f1a_arena: Vec<u8>,
    v5_tx_lut_buf: Vec<u8>,
    msg_arena: Vec<u8>,
    state_arena: Vec<u8>,
    mapped_rewards: Vec<CompactReward>,

    // Per-tx reusable buffers
    all_keys: Vec<CompactPubkey>,
    top_prog_idxs: Vec<u8>,
    tx_meta_spans: Vec<TxMetaPassASpan>,
    block_cpi_prog_idxs: Vec<u32>,
    alt_slots: Vec<(CompactPubkey, u8)>,
    alt_ro_spans: Vec<(CompactPubkey, u32, u32)>,
    alt_local_new: Vec<(CompactPubkey, u8, CompactPubkey)>,
    pre_balances: Vec<u64>,
    post_balances: Vec<u64>,
    sol_first_vals: Vec<u64>,
    sol_pre_ov: Vec<(u32, i64)>,
    sol_post_ch: Vec<(u32, i64)>,
    pre_tb: Vec<CompactTokenBalance>,
    post_tb: Vec<CompactTokenBalance>,
    loaded_w: Vec<CompactPubkey>,
    loaded_r: Vec<CompactPubkey>,
    tok_ops_buf: Vec<u8>,
    rare_log_stream: CompactLogStream,

    // BZV3 v5 (`O1` + `O3` + reward-only split) reusable buffers
    v5_frame0_tx_keys: Vec<[u8; 32]>,
    v5_key_matcher: crate::v3_v5::V5TxKeyMatcher,
    v5_patches: Vec<(u32, u32)>,
    v5_cpi_trace: Vec<crate::v3_v5::V5CpiTraceEntry>,
    v5_log_state: crate::v3_v5::V5LogState,
    v5_top_prog_lids: Vec<u32>,
    v5_tok_mint_stats: Vec<(CompactPubkey, i128, u32, u32, bool)>,
    v5_tok_elide_idx: Vec<u32>,
    v5_compact_ix_program_pks: V3CompactIxProgramKeys,
}

impl Default for V3EncodeScratch {
    fn default() -> Self {
        Self {
            frame0: ArchiveV3Frame0Header {
                format_version: 0,
                slot: 0,
                parent_slot: 0,
                blockhash_id: 0,
                previous_blockhash_id: 0,
                block_time: None,
                block_height: None,
                reward_count: 0,
                has_rewards_envelope: false,
                tx_count: 0,
                frame1a_compressed_len: 0,
                slot_stored_lens: [0, 0, 0],
                block_pubkey_ids: Vec::with_capacity(4096),
                block_pubkey_raws: Vec::new(),
                reward_only_pubkey_ids: Vec::new(),
                reward_only_pubkey_raws: Vec::new(),
                block_program_ids: Vec::with_capacity(256),
                block_program_raws: Vec::new(),
                block_blockhash_ids: Vec::with_capacity(256),
                block_vote_refs: Vec::with_capacity(64),
                block_mints: Vec::with_capacity(128),
                signature_counts: Vec::with_capacity(4096),
            },
            frame0_bytes: Vec::with_capacity(32 * 1024),
            frame1_bytes: Vec::with_capacity(256 * 1024),
            frame1a_len: 0,
            frame2_bytes: Vec::with_capacity(256 * 1024),
            frame3_bytes: Vec::with_capacity(256 * 1024),
            block_sig_counts: Vec::with_capacity(4096),
            bh_id_set: FastSet::with_capacity_and_hasher(256, Default::default()),
            vote_refs: FastMap::with_capacity_and_hasher(64, Default::default()),
            mint_to_idx_fast: FastMap::with_capacity_and_hasher(128, Default::default()),
            mint_to_idx_raw: HashMap::new(),
            alt_cache: AltCache::with_capacity(1024),
            sol_state: DenseLocalMap::with_capacity(4096, 0u64),
            tok_state: DenseLocalMap::with_capacity(4096, TokenAcctState::EMPTY),
            tx_rows_buf: Vec::with_capacity(4096),
            id_to_local: DenseIdLookup::with_overflow_capacity(2048),
            raw_to_local: HashMap::new(),
            prescan_pairs: Vec::with_capacity(4096),
            prescan_raw_pairs: Vec::new(),
            prog_gens: vec![0u32; 4096],
            prog_gen: 0,
            prog_lids: Vec::with_capacity(256),
            uniq_gens: vec![0u32; 4096],
            uniq_gen: 0,
            restarts: Vec::with_capacity(128),
            tx_flags: Vec::with_capacity(4096),
            f1a_arena: Vec::with_capacity(64 * 1024),
            v5_tx_lut_buf: Vec::with_capacity(256),
            msg_arena: Vec::with_capacity(256 * 1024),
            state_arena: Vec::with_capacity(128 * 1024),
            mapped_rewards: Vec::new(),
            all_keys: Vec::with_capacity(128),
            top_prog_idxs: Vec::with_capacity(16),
            tx_meta_spans: Vec::with_capacity(4096),
            block_cpi_prog_idxs: Vec::with_capacity(4096),
            alt_slots: Vec::with_capacity(64),
            alt_ro_spans: Vec::with_capacity(16),
            alt_local_new: Vec::with_capacity(16),
            pre_balances: Vec::with_capacity(128),
            post_balances: Vec::with_capacity(128),
            sol_first_vals: Vec::with_capacity(64),
            sol_pre_ov: Vec::with_capacity(16),
            sol_post_ch: Vec::with_capacity(16),
            pre_tb: Vec::with_capacity(16),
            post_tb: Vec::with_capacity(16),
            loaded_w: Vec::with_capacity(32),
            loaded_r: Vec::with_capacity(32),
            tok_ops_buf: Vec::with_capacity(256),
            rare_log_stream: CompactLogStream {
                events: Vec::with_capacity(16),
                strings: Default::default(),
                data: Default::default(),
            },
            v5_frame0_tx_keys: Vec::new(),
            v5_key_matcher: crate::v3_v5::V5TxKeyMatcher::default(),
            v5_patches: Vec::with_capacity(16),
            v5_cpi_trace: Vec::with_capacity(32),
            v5_log_state: crate::v3_v5::V5LogState::default(),
            v5_top_prog_lids: Vec::with_capacity(16),
            v5_tok_mint_stats: Vec::with_capacity(8),
            v5_tok_elide_idx: Vec::with_capacity(8),
            v5_compact_ix_program_pks: V3CompactIxProgramKeys::default(),
        }
    }
}

impl V3EncodeScratch {
    /// Set `slot_stored_lens` on `self.frame0` and encode uncompressed Frame 0 (`BZV3 v3`) into `self.frame0_bytes`.
    pub fn encode_frame0_into_buf(&mut self, slot_stored_lens: [u32; 3]) -> Result<&[u8], String> {
        self.frame0.slot_stored_lens = slot_stored_lens;
        self.frame0.encode_into(&mut self.frame0_bytes)?;
        Ok(&self.frame0_bytes)
    }

    /// Zero-search fast encoder for compact stripped `BZV3 v4` Frame 0 directly into `self.frame0_bytes`.
    ///
    /// Uses `self.prog_lids` directly (already strictly ascending 1-based local IDs into
    /// `self.frame0.block_pubkey_ids`), avoiding `binary_search` over `block_pubkey_ids` and
    /// removing any dependency on `slot_stored_lens` so `[F0 v4][F1][F2][F3]` can be compressed
    /// straight into a single output buffer with zero intermediate frame copies.
    pub fn encode_frame0_v4_into_buf(&mut self) -> Result<&[u8], String> {
        let f0 = &self.frame0;
        if f0.tx_count as usize > MAX_FRAME0_TX_COUNT {
            return Err(format!(
                "BZV3 v4 Frame 0 tx_count {} exceeds bound {MAX_FRAME0_TX_COUNT}",
                f0.tx_count
            ));
        }
        if f0.signature_counts.len() != f0.tx_count as usize {
            return Err(format!(
                "BZV3 v4 Frame 0 signature_counts len {} != tx_count {}",
                f0.signature_counts.len(),
                f0.tx_count
            ));
        }
        if !f0.block_pubkey_raws.is_empty() || !f0.block_program_raws.is_empty() {
            return Err(
                "BZV3 v4 Frame 0 forbids inline raw pubkeys/programs (all IDs must be in registry.bin)"
                    .to_string(),
            );
        }

        let out = &mut self.frame0_bytes;
        out.clear();
        out.extend_from_slice(&ARCHIVE_V3_FRAME0_MAGIC);
        out.push(ARCHIVE_V3_FRAME0_VERSION_V4);
        out.extend_from_slice(&f0.tx_count.to_le_bytes());

        // 1. RLE signature_counts FIRST
        let sc = f0.signature_counts.as_slice();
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

        // 2. block_pubkey_ids (strictly ascending epoch registry.bin IDs)
        write_u32_gaps(out, &f0.block_pubkey_ids, "block_pubkey_ids")?;

        // 3. block_program_lids (directly from sorted `self.prog_lids`, 0 binary searches!)
        let max_lid = f0.block_pubkey_ids.len() as u32;
        write_u32(out, self.prog_lids.len() as u32);
        let mut prev_prog_lid = 0u32;
        for (idx, &lid) in self.prog_lids.iter().enumerate() {
            if lid == 0 || lid > max_lid {
                return Err(format!(
                    "BZV3 v4 block_program local ID {lid} out of bounds (table size {max_lid})"
                ));
            }
            if idx > 0 && lid <= prev_prog_lid {
                return Err("BZV3 v4 block_program_lids must be strictly ascending".to_string());
            }
            write_u32(out, if idx == 0 { lid } else { lid - prev_prog_lid });
            prev_prog_lid = lid;
        }

        // 4. block_blockhash_ids
        write_u32(out, f0.block_blockhash_ids.len() as u32);
        let mut prev_bh = 0i64;
        for (idx, &id) in f0.block_blockhash_ids.iter().enumerate() {
            let v = i64::from(id);
            if idx > 0 && v <= prev_bh {
                return Err("block_blockhash_ids must be strictly ascending".to_string());
            }
            write_i64(out, if idx == 0 { v } else { v - prev_bh });
            prev_bh = v;
        }

        // 5. block_vote_refs (bit-packed `(gap << 2) | presence_mask`)
        write_u32(out, f0.block_vote_refs.len() as u32);
        let mut prev_vb = 0u32;
        for (idx, vr) in f0.block_vote_refs.iter().enumerate() {
            if vr.presence_mask == 0 || (vr.presence_mask & !0x03) != 0 {
                return Err(format!(
                    "invalid vote ref presence_mask {}",
                    vr.presence_mask
                ));
            }
            if idx > 0 && vr.block_id <= prev_vb {
                return Err("block_vote_refs must be strictly ascending".to_string());
            }
            let gap = if idx == 0 {
                vr.block_id
            } else {
                vr.block_id - prev_vb
            };
            if gap > (u32::MAX >> 2) {
                return Err("BZV3 v4 block_vote_refs gap exceeds 30-bit bitpack limit".to_string());
            }
            write_u32(out, (gap << 2) | u32::from(vr.presence_mask));
            prev_vb = vr.block_id;
        }

        // 6. block_mints
        write_u32(out, f0.block_mints.len() as u32);
        for m in &f0.block_mints {
            let mint_lid = match m.mint {
                CompactPubkey::Id(lid) if lid >= 1 && lid <= max_lid => lid,
                _ => {
                    return Err(
                        "BZV3 v4 block_mints mint must be a valid 1-based local pubkey ID"
                            .to_string(),
                    );
                }
            };
            let prog_lid = match m.program_id {
                None => 0u32,
                Some(CompactPubkey::Id(lid)) if lid >= 1 && lid <= max_lid => lid,
                Some(_) => {
                    return Err(
                        "BZV3 v4 block_mints program_id must be a valid 1-based local pubkey ID"
                            .to_string(),
                    );
                }
            };
            write_u32(out, mint_lid);
            write_u32(out, prog_lid);
            out.push(m.decimals);
        }

        Ok(&self.frame0_bytes)
    }

    /// Uncompressed `F1a` slice (`tx_flags` + per-tx static/LUT accounts + outer program indices)
    /// for `BZV3 v5`; returns full `frame1_bytes` on `v2..v4`.
    #[inline]
    pub fn frame1a_bytes(&self) -> &[u8] {
        if self.frame1a_len > 0 {
            &self.frame1_bytes[..self.frame1a_len]
        } else {
            &self.frame1_bytes
        }
    }

    /// Uncompressed `F1b` slice (blockhashes + instructions + consensus tail) for `BZV3 v5`;
    /// empty on `v2..v4`.
    #[inline]
    pub fn frame1b_bytes(&self) -> &[u8] {
        if self.frame1a_len > 0 {
            &self.frame1_bytes[self.frame1a_len..]
        } else {
            &[]
        }
    }

    /// Set `frame1a_compressed_len` and encode `BZV3 v5` Frame 0 directly into `self.frame0_bytes`.
    pub fn encode_frame0_v5_with_f1a_len_into_buf(
        &mut self,
        frame1a_compressed_len: u32,
    ) -> Result<&[u8], String> {
        self.frame0.frame1a_compressed_len = frame1a_compressed_len;
        self.encode_frame0_v5_into_buf()
    }

    /// Zero-search fast encoder for `BZV3 v5` Frame 0 directly into `self.frame0_bytes`:
    /// embeds `slot` LEB128 (`I1`), `frame1a_compressed_len` (`1b-2F`), and disjoint
    /// `reward_only_pubkey_ids` (`I8`), while using `self.prog_lids` directly with zero binary searches.
    pub fn encode_frame0_v5_into_buf(&mut self) -> Result<&[u8], String> {
        let f0 = &self.frame0;
        if f0.tx_count as usize > MAX_FRAME0_TX_COUNT {
            return Err(format!(
                "BZV3 v5 Frame 0 tx_count {} exceeds bound {MAX_FRAME0_TX_COUNT}",
                f0.tx_count
            ));
        }
        if f0.signature_counts.len() != f0.tx_count as usize {
            return Err(format!(
                "BZV3 v5 Frame 0 signature_counts len {} != tx_count {}",
                f0.signature_counts.len(),
                f0.tx_count
            ));
        }
        if !f0.block_pubkey_raws.is_empty()
            || !f0.reward_only_pubkey_raws.is_empty()
            || !f0.block_program_raws.is_empty()
        {
            return Err(
                "BZV3 v5 Frame 0 forbids inline raw pubkeys/programs (all IDs must be in registry.bin)"
                    .to_string(),
            );
        }

        if f0.frame1a_compressed_len == 0 {
            return Err(
                "BZV3 v5 Frame 0 requires non-zero frame1a_compressed_len (call encode_frame0_v5_with_f1a_len_into_buf)"
                    .to_string(),
            );
        }

        let out = &mut self.frame0_bytes;
        out.clear();
        out.extend_from_slice(&ARCHIVE_V3_FRAME0_MAGIC);
        out.push(ARCHIVE_V3_FRAME0_VERSION_V5);
        write_u64(out, f0.slot);
        out.extend_from_slice(&f0.tx_count.to_le_bytes());
        write_u32(out, f0.frame1a_compressed_len);

        // 1. RLE signature_counts FIRST
        let sc = f0.signature_counts.as_slice();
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

        // 2a. block_pubkey_ids (transaction-referenced epoch registry IDs)
        write_u32_gaps(out, &f0.block_pubkey_ids, "block_pubkey_ids")?;
        // 2b. reward_only_pubkey_ids (disjoint epoch registry IDs referenced only by block rewards)
        write_u32_gaps(out, &f0.reward_only_pubkey_ids, "reward_only_pubkey_ids")?;

        // 3. block_program_lids (1-based local IDs into block_pubkey_ids)
        let max_lid = f0.block_pubkey_ids.len() as u32;
        write_u32(out, self.prog_lids.len() as u32);
        let mut prev_prog_lid = 0u32;
        for (idx, &lid) in self.prog_lids.iter().enumerate() {
            if lid == 0 || lid > max_lid {
                return Err(format!(
                    "BZV3 v5 block_program local ID {lid} out of bounds (table size {max_lid})"
                ));
            }
            if idx > 0 && lid <= prev_prog_lid {
                return Err("BZV3 v5 block_program_lids must be strictly ascending".to_string());
            }
            write_u32(out, if idx == 0 { lid } else { lid - prev_prog_lid });
            prev_prog_lid = lid;
        }

        // 4. block_blockhash_ids
        write_u32(out, f0.block_blockhash_ids.len() as u32);
        let mut prev_bh = 0i64;
        for (idx, &id) in f0.block_blockhash_ids.iter().enumerate() {
            let v = i64::from(id);
            if idx > 0 && v <= prev_bh {
                return Err("block_blockhash_ids must be strictly ascending".to_string());
            }
            write_i64(out, if idx == 0 { v } else { v - prev_bh });
            prev_bh = v;
        }

        // 5. block_vote_refs (bit-packed `(gap << 2) | presence_mask`)
        write_u32(out, f0.block_vote_refs.len() as u32);
        let mut prev_vb = 0u32;
        for (idx, vr) in f0.block_vote_refs.iter().enumerate() {
            if vr.presence_mask == 0 || (vr.presence_mask & !0x03) != 0 {
                return Err(format!(
                    "invalid vote ref presence_mask {}",
                    vr.presence_mask
                ));
            }
            if idx > 0 && vr.block_id <= prev_vb {
                return Err("block_vote_refs must be strictly ascending".to_string());
            }
            let gap = if idx == 0 {
                vr.block_id
            } else {
                vr.block_id - prev_vb
            };
            if gap > (u32::MAX >> 2) {
                return Err("BZV3 v5 block_vote_refs gap exceeds 30-bit bitpack limit".to_string());
            }
            write_u32(out, (gap << 2) | u32::from(vr.presence_mask));
            prev_vb = vr.block_id;
        }

        // 6. block_mints
        write_u32(out, f0.block_mints.len() as u32);
        for m in &f0.block_mints {
            let mint_lid = match m.mint {
                CompactPubkey::Id(lid) if lid >= 1 && lid <= max_lid => lid,
                _ => {
                    return Err(
                        "BZV3 v5 block_mints mint must be a valid 1-based local pubkey ID"
                            .to_string(),
                    );
                }
            };
            let prog_lid = match m.program_id {
                None => 0u32,
                Some(CompactPubkey::Id(lid)) if lid >= 1 && lid <= max_lid => lid,
                Some(_) => {
                    return Err(
                        "BZV3 v5 block_mints program_id must be a valid 1-based local pubkey ID"
                            .to_string(),
                    );
                }
            };
            write_u32(out, mint_lid);
            write_u32(out, prog_lid);
            out.push(m.decimals);
        }

        Ok(&self.frame0_bytes)
    }

    /// Returns the resolved 32-byte transaction pubkeys aligned 1-to-1 with
    /// `self.frame0.block_pubkey_ids` followed by `self.frame0.block_pubkey_raws` from the most
    /// recent `BZV3 v5` encode call (for zero-lookup `V3KeySource::Frame0Resolved` inline verify).
    #[inline]
    pub fn v5_frame0_tx_keys(&self) -> &[[u8; 32]] {
        &self.v5_frame0_tx_keys
    }

    /// Returns the post-remap epoch-level `CompactPubkey` identifiers for `ComputeBudget`,
    /// `System`, and `Vote` detected in the most recent `BZV3 v5` encode call when
    /// `compact_raw_instructions` was enabled (`F2` / `S3`), for zero-alloc inline verification.
    #[inline]
    pub fn v5_compact_ix_program_pks(&self) -> V3CompactIxProgramKeys {
        self.v5_compact_ix_program_pks
    }

    fn reset_block(&mut self) {
        self.frame0.format_version = 0;
        self.frame0.frame1a_compressed_len = 0;
        self.frame0.block_pubkey_ids.clear();
        self.frame0.block_pubkey_raws.clear();
        self.frame0.reward_only_pubkey_ids.clear();
        self.frame0.reward_only_pubkey_raws.clear();
        self.frame0.block_program_ids.clear();
        self.frame0.block_program_raws.clear();
        self.frame0.block_blockhash_ids.clear();
        self.frame0.block_vote_refs.clear();
        self.frame0.block_mints.clear();
        self.frame0.signature_counts.clear();
        self.frame0_bytes.clear();
        self.frame1_bytes.clear();
        self.frame1a_len = 0;
        self.frame2_bytes.clear();
        self.frame3_bytes.clear();
        self.block_sig_counts.clear();
        self.bh_id_set.clear();
        self.vote_refs.clear();
        self.mint_to_idx_fast.clear();
        if !self.mint_to_idx_raw.is_empty() {
            self.mint_to_idx_raw.clear();
        }
        self.alt_cache.clear();
        self.tx_rows_buf.clear();
        self.id_to_local.clear();
        if !self.raw_to_local.is_empty() {
            self.raw_to_local.clear();
        }
        self.prescan_pairs.clear();
        if !self.prescan_raw_pairs.is_empty() {
            self.prescan_raw_pairs.clear();
        }
        self.prog_lids.clear();
        self.restarts.clear();
        self.tx_flags.clear();
        self.f1a_arena.clear();
        self.v5_tx_lut_buf.clear();
        self.msg_arena.clear();
        self.state_arena.clear();
        self.mapped_rewards.clear();
        self.tx_meta_spans.clear();
        self.block_cpi_prog_idxs.clear();
        self.v5_frame0_tx_keys.clear();
        self.v5_compact_ix_program_pks = V3CompactIxProgramKeys::default();
    }

    fn prepare_dense_tables(&mut self, max_local_id: usize) {
        self.sol_state.reset(max_local_id, 0u64);
        self.tok_state.reset(max_local_id, TokenAcctState::EMPTY);
        let needed = max_local_id.saturating_add(1);
        self.prog_gen = self.prog_gen.wrapping_add(1);
        if self.prog_gen == 0 {
            self.prog_gens.fill(0);
            self.prog_gen = 1;
        }
        if self.prog_gens.len() < needed {
            self.prog_gens.resize(needed, 0);
        }
        if self.uniq_gens.len() < needed {
            self.uniq_gens.resize(needed, 0);
        }
    }

    #[inline(always)]
    fn insert_pk(&mut self, pk: CompactPubkey) {
        match pk {
            CompactPubkey::Id(id) => {
                if self.id_to_local.insert_if_vacant(id, 0) {
                    self.frame0.block_pubkey_ids.push(id);
                }
            }
            CompactPubkey::Raw(raw) => {
                if let Entry::Vacant(e) = self.raw_to_local.entry(raw) {
                    e.insert(0);
                    self.frame0.block_pubkey_raws.push(raw);
                }
            }
        }
    }

    #[inline(always)]
    fn insert_pk_remapped(
        &mut self,
        pk: CompactPubkey,
        remap: V3PubkeyRemap<'_>,
    ) -> Result<(), String> {
        let mapped = remap.remap(pk)?;
        self.insert_pk(mapped);
        Ok(())
    }

    #[inline(always)]
    fn record_prog_local(&mut self, lid: u32) {
        let idx = lid as usize;
        if idx < self.prog_gens.len() && self.prog_gens[idx] != self.prog_gen {
            self.prog_gens[idx] = self.prog_gen;
            self.prog_lids.push(lid);
        }
    }

    #[inline(always)]
    fn to_local_cpk(
        &self,
        pk: CompactPubkey,
        remap: V3PubkeyRemap<'_>,
    ) -> Result<CompactPubkey, String> {
        let pk = remap.remap(pk)?;
        let lid = match pk {
            CompactPubkey::Id(id) => self
                .id_to_local
                .get(id)
                .ok_or_else(|| format!("epoch pubkey id {id} missing from Frame 0 table"))?,
            CompactPubkey::Raw(raw) => self
                .raw_to_local
                .get(&raw)
                .copied()
                .ok_or_else(|| "raw pubkey missing from Frame 0 table".to_string())?,
        };
        Ok(CompactPubkey::Id(lid))
    }

    /// O(n) direct-indexed uniqueness check for `self.all_keys` (zero hashing, zero collisions!).
    #[inline(always)]
    fn check_all_keys_unique(&mut self) -> bool {
        let len = self.all_keys.len();
        if len <= 1 {
            return true;
        }
        self.uniq_gen = self.uniq_gen.wrapping_add(1);
        if self.uniq_gen == 0 {
            self.uniq_gens.fill(0);
            self.uniq_gen = 1;
        }
        let cur_gen = self.uniq_gen;
        for &pk in &self.all_keys {
            if let CompactPubkey::Id(lid) = pk {
                let idx = lid as usize;
                if idx < self.uniq_gens.len() {
                    if self.uniq_gens[idx] == cur_gen {
                        return false;
                    }
                    self.uniq_gens[idx] = cur_gen;
                    continue;
                }
            }
            return false;
        }
        true
    }
}

/// Reusable decoder scratch buffers — eliminates all per-tx allocations (no `BTreeMap`,
/// no `CompactMetaV1`, no `ArchiveV2HotMessagePayload`, no double-parse).
pub struct V3DecodeScratch {
    tx_flags: Vec<u32>,
    alt_cache: AltCache,
    sol_state: DenseLocalMap<u64>,
    tok_state: DenseLocalMap<TokenAcctState>,

    all_keys: Vec<CompactPubkey>,
    alt_slots: Vec<(CompactPubkey, u8)>,
    loaded_w: Vec<CompactPubkey>,
    loaded_r: Vec<CompactPubkey>,
    pre_balances: Vec<u64>,
    post_balances: Vec<u64>,

    // Dense generation-tagged token slots indexed by tx account_index
    pre_tb_gen: Vec<u32>,
    pre_tb_val: Vec<TokenAcctState>,
    post_tb_gen: Vec<u32>,
    post_tb_val: Vec<TokenAcctState>,
    tb_gen: u32,

    // BZV3 v5 (`O1` + `O3`) reusable decoder buffers
    v5_frame0_tx_keys: Vec<[u8; 32]>,
    v5_patches: Vec<(u32, u32)>,
    v5_cpi_trace: Vec<crate::v3_v5::V5CpiTraceEntry>,
    v5_log_state: crate::v3_v5::V5LogState,
    v5_top_prog_lids: Vec<u32>,
    v5_meta_tail: Vec<u8>,
}

impl Default for V3DecodeScratch {
    fn default() -> Self {
        Self {
            tx_flags: Vec::with_capacity(4096),
            alt_cache: AltCache::with_capacity(1024),
            sol_state: DenseLocalMap::with_capacity(4096, 0u64),
            tok_state: DenseLocalMap::with_capacity(4096, TokenAcctState::EMPTY),
            all_keys: Vec::with_capacity(128),
            alt_slots: Vec::with_capacity(64),
            loaded_w: Vec::with_capacity(32),
            loaded_r: Vec::with_capacity(32),
            pre_balances: Vec::with_capacity(128),
            post_balances: Vec::with_capacity(128),
            pre_tb_gen: Vec::with_capacity(128),
            pre_tb_val: Vec::with_capacity(128),
            post_tb_gen: Vec::with_capacity(128),
            post_tb_val: Vec::with_capacity(128),
            tb_gen: 0,
            v5_frame0_tx_keys: Vec::new(),
            v5_patches: Vec::with_capacity(16),
            v5_cpi_trace: Vec::with_capacity(32),
            v5_log_state: crate::v3_v5::V5LogState::default(),
            v5_top_prog_lids: Vec::with_capacity(16),
            v5_meta_tail: Vec::with_capacity(1024),
        }
    }
}

impl V3DecodeScratch {
    fn reset_block(&mut self, max_local_id: usize) {
        self.tx_flags.clear();
        self.alt_cache.clear();
        self.sol_state.reset(max_local_id, 0u64);
        self.tok_state.reset(max_local_id, TokenAcctState::EMPTY);
        self.v5_frame0_tx_keys.clear();
    }

    #[inline]
    fn ensure_tb_slots(&mut self, len: usize) -> u32 {
        self.tb_gen = self.tb_gen.wrapping_add(1);
        if self.tb_gen == 0 {
            self.pre_tb_gen.fill(0);
            self.post_tb_gen.fill(0);
            self.tb_gen = 1;
        }
        if self.pre_tb_gen.len() < len {
            self.pre_tb_gen.resize(len, 0);
            self.pre_tb_val.resize(len, TokenAcctState::EMPTY);
            self.post_tb_gen.resize(len, 0);
            self.post_tb_val.resize(len, TokenAcctState::EMPTY);
        }
        self.tb_gen
    }
}

/// Returns `true` iff `bytes` begins with the V3 Frame 0 magic (`BZV3`) and a supported version (`2`, `3`, `4`, or `5`).
#[inline]
pub fn is_v3_frame0(bytes: &[u8]) -> bool {
    bytes.len() >= 5
        && bytes[0..4] == ARCHIVE_V3_FRAME0_MAGIC
        && matches!(
            bytes[4],
            ARCHIVE_V3_FRAME0_VERSION_V2
                | ARCHIVE_V3_FRAME0_VERSION
                | ARCHIVE_V3_FRAME0_VERSION_V4
                | ARCHIVE_V3_FRAME0_VERSION_V5
        )
}

/// Returns `true` iff `bytes` begins with compact stripped `BZV3 v4` Frame 0 magic + version.
#[inline]
pub fn is_v3_frame0_v4(bytes: &[u8]) -> bool {
    bytes.len() >= 9
        && bytes[0..4] == ARCHIVE_V3_FRAME0_MAGIC
        && bytes[4] == ARCHIVE_V3_FRAME0_VERSION_V4
}

/// Returns `true` iff `bytes` begins with compact stripped `BZV3 v5` Frame 0 magic + version.
#[inline]
pub fn is_v3_frame0_v5(bytes: &[u8]) -> bool {
    bytes.len() >= 10
        && bytes[0..4] == ARCHIVE_V3_FRAME0_MAGIC
        && bytes[4] == ARCHIVE_V3_FRAME0_VERSION_V5
}

/// Early-stop decoder for stripped `BZV3 v4` or `BZV3 v5` Frame 0: reads only the leading prefix
/// (`slot` on v5 + `tx_count`) and leading RLE `signature_counts`, skipping pubkey/program/mint tables.
pub fn decode_v3_frame0_v4_sig_counts(bytes: &[u8]) -> Result<(u32, Vec<u8>), String> {
    decode_v3_frame0_v4_sig_counts_for_slot(bytes, None)
}

/// Slot-checked variant of [`decode_v3_frame0_v4_sig_counts`]: on `BZV3 v5`, fails closed if the
/// embedded slot disagrees with `expected_slot` (`X6`).
pub fn decode_v3_frame0_v4_sig_counts_for_slot(
    bytes: &[u8],
    expected_slot: Option<u64>,
) -> Result<(u32, Vec<u8>), String> {
    if is_v3_frame0_v4(bytes) {
        let tx_count = u32::from_le_bytes(bytes[5..9].try_into().unwrap());
        let mut r = &bytes[9..];
        let sig_counts = decode_frame0_rle_signature_counts(&mut r, tx_count)?;
        return Ok((tx_count, sig_counts));
    }
    if is_v3_frame0_v5(bytes) {
        let mut r = &bytes[5..];
        let embedded_slot = read_u64(&mut r)?;
        if let Some(exp) = expected_slot
            && embedded_slot != exp
        {
            return Err(format!(
                "BZV3 v5 Frame 0 embedded slot {embedded_slot} disagrees with expected slot {exp}"
            ));
        }
        if r.len() < 4 {
            return Err("BZV3 v5 Frame 0 truncated before tx_count".to_string());
        }
        let tx_count = u32::from_le_bytes(r[0..4].try_into().unwrap());
        r = &r[4..];
        let f1a_zlen = read_u32(&mut r)?;
        if f1a_zlen == 0 {
            return Err("BZV3 v5 Frame 0 frame1a_compressed_len cannot be zero".to_string());
        }
        let sig_counts = decode_frame0_rle_signature_counts(&mut r, tx_count)?;
        return Ok((tx_count, sig_counts));
    }
    Err("missing or unsupported BZV3 v4/v5 Frame 0 magic/version".to_string())
}

fn decode_frame0_rle_signature_counts(r: &mut &[u8], tx_count: u32) -> Result<Vec<u8>, String> {
    let mut sigs = Vec::with_capacity((tx_count as usize).min(MAX_FRAME0_TX_COUNT));
    decode_frame0_rle_signature_counts_into(r, tx_count, &mut sigs)?;
    Ok(sigs)
}

pub(crate) fn decode_frame0_rle_signature_counts_into(
    r: &mut &[u8],
    tx_count: u32,
    sigs: &mut Vec<u8>,
) -> Result<(), String> {
    let tx_expected = tx_count as usize;
    if tx_expected > MAX_FRAME0_TX_COUNT {
        return Err(format!(
            "BZV3 Frame 0 tx_count {tx_expected} exceeds bound {MAX_FRAME0_TX_COUNT}"
        ));
    }
    let run_count = read_u32(r)? as usize;
    if run_count > tx_expected {
        return Err(format!(
            "BZV3 Frame 0 signature RLE run count {run_count} exceeds tx_count {tx_expected}"
        ));
    }
    sigs.clear();
    if sigs.capacity() < tx_expected {
        sigs.reserve(tx_expected);
    }
    for _ in 0..run_count {
        let run_len = read_u32(r)? as usize;
        let sig_count = read_u8(r)?;
        if run_len == 0 {
            return Err("BZV3 Frame 0 signature RLE run_len cannot be zero".to_string());
        }
        if sigs.len().saturating_add(run_len) > tx_expected {
            return Err("BZV3 Frame 0 signature RLE total exceeds tx_count".to_string());
        }
        sigs.resize(sigs.len() + run_len, sig_count);
    }
    if sigs.len() != tx_expected {
        return Err(format!(
            "BZV3 Frame 0 signature RLE total {} != tx_count {tx_expected}",
            sigs.len()
        ));
    }
    Ok(())
}

/// Decode uncompressed Frame 0 bytes (fail-closed on trailing bytes or unsorted filter lists).
/// For `BZV3 v4` headers, use [`decode_v3_frame0_with_context`].
pub fn decode_v3_frame0(bytes: &[u8]) -> Result<ArchiveV3Frame0Header, String> {
    decode_v3_frame0_with_context(bytes, None)
}

/// Decode uncompressed Frame 0 bytes (`v2`, `v3`, or stripped `v4` with external `BZSLOF3!` context).
pub fn decode_v3_frame0_with_context(
    bytes: &[u8],
    ctx: Option<ArchiveV3Frame0Context>,
) -> Result<ArchiveV3Frame0Header, String> {
    let mut out = ArchiveV3Frame0Header::default();
    decode_v3_frame0_into_with_context(bytes, ctx, &mut out)?;
    Ok(out)
}

/// Zero-allocation Frame 0 decoder reusing all 6 internal `Vec`s in `out`.
pub fn decode_v3_frame0_into(bytes: &[u8], out: &mut ArchiveV3Frame0Header) -> Result<(), String> {
    decode_v3_frame0_into_with_context(bytes, None, out)
}

/// Zero-allocation Frame 0 decoder (`v2`, `v3`, or stripped `v4` with external `BZSLOF3!` context)
/// reusing all internal `Vec` capacities in `out` across blocks (~3M fewer `malloc`/`free` per epoch).
pub fn decode_v3_frame0_into_with_context(
    bytes: &[u8],
    ctx: Option<ArchiveV3Frame0Context>,
    out: &mut ArchiveV3Frame0Header,
) -> Result<(), String> {
    let mut r = bytes;
    decode_v3_frame0_prefix_into_with_context(&mut r, ctx, out)?;
    if !r.is_empty() {
        return Err(format!("BZV3 Frame 0 has {} trailing bytes", r.len()));
    }
    Ok(())
}

/// Decode uncompressed Frame 0 from the front of `r`, advancing `r` to byte 0 of Frame 1.
pub fn decode_v3_frame0_prefix(r: &mut &[u8]) -> Result<ArchiveV3Frame0Header, String> {
    decode_v3_frame0_prefix_with_context(r, None)
}

/// Decode uncompressed Frame 0 (`v2`, `v3`, or stripped `v4` with `ctx`) from the front of `r`.
pub fn decode_v3_frame0_prefix_with_context(
    r: &mut &[u8],
    ctx: Option<ArchiveV3Frame0Context>,
) -> Result<ArchiveV3Frame0Header, String> {
    let mut out = ArchiveV3Frame0Header::default();
    decode_v3_frame0_prefix_into_with_context(r, ctx, &mut out)?;
    Ok(out)
}

/// Zero-allocation prefix Frame 0 decoder (`v2`, `v3`, or stripped `v4` with `ctx`) reusing `out`.
pub fn decode_v3_frame0_prefix_into_with_context(
    r: &mut &[u8],
    ctx: Option<ArchiveV3Frame0Context>,
    out: &mut ArchiveV3Frame0Header,
) -> Result<(), String> {
    if !is_v3_frame0(r) {
        return Err("missing or unsupported BZV3 Frame 0 magic/version".to_string());
    }
    let version = r[4];
    *r = &r[5..];
    out.format_version = version;
    out.block_pubkey_ids.clear();
    out.block_pubkey_raws.clear();
    out.reward_only_pubkey_ids.clear();
    out.reward_only_pubkey_raws.clear();
    out.block_program_ids.clear();
    out.block_program_raws.clear();
    out.block_blockhash_ids.clear();
    out.block_vote_refs.clear();
    out.block_mints.clear();
    out.signature_counts.clear();

    if version == ARCHIVE_V3_FRAME0_VERSION_V4 || version == ARCHIVE_V3_FRAME0_VERSION_V5 {
        let is_v5 = version == ARCHIVE_V3_FRAME0_VERSION_V5;
        let ctx = ctx.ok_or_else(|| {
            format!(
                "BZV3 v{version} Frame 0 requires ArchiveV3Frame0Context from slot_offsets.bin or BZV3RES1"
            )
        })?;
        if is_v5 {
            let embedded_slot = read_u64(r)?;
            if embedded_slot != ctx.slot {
                return Err(format!(
                    "BZV3 v5 Frame 0 embedded slot {embedded_slot} disagrees with index row slot {}",
                    ctx.slot
                ));
            }
        }
        if r.len() < 4 {
            return Err(format!("BZV3 v{version} Frame 0 truncated before tx_count"));
        }
        let tx_count = u32::from_le_bytes(r[0..4].try_into().unwrap());
        *r = &r[4..];
        let frame1a_compressed_len = if is_v5 {
            let f1a_zlen = read_u32(r)?;
            if ctx.slot_stored_lens[0] == 0 {
                return Err(
                    "BZV3 v5 Frame 0 requires non-zero f1_len in ArchiveV3Frame0Context"
                        .to_string(),
                );
            }
            if f1a_zlen == 0 || f1a_zlen >= ctx.slot_stored_lens[0] {
                return Err(format!(
                    "BZV3 v5 Frame 0 frame1a_compressed_len {f1a_zlen} out of bounds for f1_len {}",
                    ctx.slot_stored_lens[0]
                ));
            }
            f1a_zlen
        } else {
            0
        };

        decode_frame0_rle_signature_counts_into(r, tx_count, &mut out.signature_counts)?;
        read_u32_gaps_into(r, "block_pubkey_ids", &mut out.block_pubkey_ids)?;
        if is_v5 {
            read_u32_gaps_into(r, "reward_only_pubkey_ids", &mut out.reward_only_pubkey_ids)?;
            // Fail closed if `reward_only_pubkey_ids` overlaps `block_pubkey_ids` (O(N+M) merge check).
            if !out.reward_only_pubkey_ids.is_empty()
                && sorted_intersects(&out.block_pubkey_ids, &out.reward_only_pubkey_ids)
            {
                return Err(
                    "BZV3 v5 Frame 0 reward_only_pubkey_ids overlaps block_pubkey_ids".to_string(),
                );
            }
        }
        let max_lid = out.block_pubkey_ids.len() as u32;

        // 3. block_program_lids (1-based local IDs into block_pubkey_ids -> resolve to epoch IDs in O(1))
        let prog_count = read_u32(r)? as usize;
        out.block_program_ids.reserve(prog_count.min(4096));
        let mut prev_prog_lid = 0u32;
        for i in 0..prog_count {
            let gap = read_u32(r)?;
            let lid = if i == 0 {
                if gap == 0 {
                    return Err("BZV3 v4 block_program_lids cannot contain local ID 0".to_string());
                }
                gap
            } else {
                if gap == 0 {
                    return Err("non-ascending BZV3 v4 block_program_lids gap".to_string());
                }
                prev_prog_lid
                    .checked_add(gap)
                    .ok_or("BZV3 v4 block_program_lids overflow")?
            };
            if lid > max_lid {
                return Err(format!(
                    "BZV3 v4 block_program local ID {lid} out of bounds (table size {max_lid})"
                ));
            }
            prev_prog_lid = lid;
            out.block_program_ids
                .push(out.block_pubkey_ids[(lid - 1) as usize]);
        }

        let bh_count = read_u32(r)? as usize;
        out.block_blockhash_ids.reserve(bh_count.min(1024));
        let mut prev_bh = 0i64;
        for i in 0..bh_count {
            let d = read_i64(r)?;
            let val = if i == 0 {
                d
            } else {
                if d <= 0 {
                    return Err("non-ascending block_blockhash_ids delta".to_string());
                }
                prev_bh.checked_add(d).ok_or("blockhash id overflow")?
            };
            prev_bh = val;
            out.block_blockhash_ids
                .push(i32::try_from(val).map_err(|_| "blockhash id out of i32")?);
        }

        // 5. block_vote_refs (bit-packed `(gap << 2) | presence_mask`)
        let vr_count = read_u32(r)? as usize;
        out.block_vote_refs.reserve(vr_count.min(1024));
        let mut prev_vb = 0u32;
        for i in 0..vr_count {
            let packed = read_u32(r)?;
            let mask = (packed & 0x03) as u8;
            if mask == 0 {
                return Err("BZV3 v4 vote ref presence_mask cannot be zero".to_string());
            }
            let gap = packed >> 2;
            let bid = if i == 0 {
                gap
            } else {
                if gap == 0 {
                    return Err("non-ascending BZV3 v4 block_vote_refs gap".to_string());
                }
                prev_vb
                    .checked_add(gap)
                    .ok_or("vote ref block_id overflow")?
            };
            prev_vb = bid;
            out.block_vote_refs.push(CompactVoteRef {
                block_id: bid,
                presence_mask: mask,
            });
        }

        let mint_count = read_u32(r)? as usize;
        out.block_mints.reserve(mint_count.min(4096));
        for _ in 0..mint_count {
            let mint_lid = read_u32(r)?;
            if mint_lid == 0 || mint_lid > max_lid {
                return Err(format!(
                    "BZV3 v4 block_mints mint local ID {mint_lid} out of bounds (table size {max_lid})"
                ));
            }
            let prog_lid = read_u32(r)?;
            if prog_lid > max_lid {
                return Err(format!(
                    "BZV3 v4 block_mints program local ID {prog_lid} out of bounds (table size {max_lid})"
                ));
            }
            let decimals = read_u8(r)?;
            out.block_mints.push(CompactBlockMint {
                mint: CompactPubkey::Id(mint_lid),
                program_id: if prog_lid == 0 {
                    None
                } else {
                    Some(CompactPubkey::Id(prog_lid))
                },
                decimals,
            });
        }

        out.slot = ctx.slot;
        out.parent_slot = ctx.parent_slot;
        out.blockhash_id = ctx.blockhash_id;
        out.previous_blockhash_id = ctx.previous_blockhash_id;
        out.block_time = ctx.block_time;
        out.block_height = ctx.block_height;
        out.reward_count = ctx.reward_count;
        out.has_rewards_envelope = ctx.has_rewards_envelope;
        out.tx_count = tx_count;
        out.frame1a_compressed_len = frame1a_compressed_len;
        out.slot_stored_lens = ctx.slot_stored_lens;
        return Ok(());
    }

    let slot = read_u64(r)?;
    let parent_slot = read_u64(r)?;
    let blockhash_id = read_u32(r)?;
    let previous_blockhash_id = read_u32(r)?;
    let block_time = match read_u8(r)? {
        0 => None,
        1 => Some(read_i64(r)?),
        t => return Err(format!("invalid block_time option tag {t}")),
    };
    let block_height = match read_u8(r)? {
        0 => None,
        1 => Some(read_u64(r)?),
        t => return Err(format!("invalid block_height option tag {t}")),
    };
    let reward_count = read_u32(r)?;
    let has_rewards_envelope = match read_u8(r)? {
        0 => false,
        1 => true,
        t => return Err(format!("invalid has_rewards_envelope bool {t}")),
    };
    let tx_count = read_u32(r)?;
    let slot_stored_lens = [read_u32(r)?, read_u32(r)?, read_u32(r)?];

    read_u32_gaps_into(r, "block_pubkey_ids", &mut out.block_pubkey_ids)?;
    let raw_pk_count = read_u32(r)? as usize;
    out.block_pubkey_raws.reserve(raw_pk_count.min(4096));
    for i in 0..raw_pk_count {
        let raw = read_fixed32(r)?;
        if i > 0 && raw <= out.block_pubkey_raws[i - 1] {
            return Err("non-ascending block_pubkey_raws".to_string());
        }
        out.block_pubkey_raws.push(raw);
    }

    read_u32_gaps_into(r, "block_program_ids", &mut out.block_program_ids)?;
    let raw_prog_count = read_u32(r)? as usize;
    out.block_program_raws.reserve(raw_prog_count.min(1024));
    for i in 0..raw_prog_count {
        let raw = read_fixed32(r)?;
        if i > 0 && raw <= out.block_program_raws[i - 1] {
            return Err("non-ascending block_program_raws".to_string());
        }
        out.block_program_raws.push(raw);
    }

    let bh_count = read_u32(r)? as usize;
    out.block_blockhash_ids.reserve(bh_count.min(1024));
    let mut prev_bh = 0i64;
    for i in 0..bh_count {
        let d = read_i64(r)?;
        let val = if i == 0 {
            d
        } else {
            if d <= 0 {
                return Err("non-ascending block_blockhash_ids delta".to_string());
            }
            prev_bh.checked_add(d).ok_or("blockhash id overflow")?
        };
        prev_bh = val;
        out.block_blockhash_ids
            .push(i32::try_from(val).map_err(|_| "blockhash id out of i32")?);
    }

    let vr_count = read_u32(r)? as usize;
    out.block_vote_refs.reserve(vr_count.min(1024));
    let mut prev_vb = 0u32;
    for i in 0..vr_count {
        let gap = read_u32(r)?;
        let bid = if i == 0 {
            gap
        } else {
            if gap == 0 {
                return Err("non-ascending block_vote_refs gap".to_string());
            }
            prev_vb
                .checked_add(gap)
                .ok_or("vote ref block_id overflow")?
        };
        let mask = read_u8(r)?;
        if mask == 0 || (mask & !0x03) != 0 {
            return Err(format!("invalid vote ref presence_mask {mask}"));
        }
        prev_vb = bid;
        out.block_vote_refs.push(CompactVoteRef {
            block_id: bid,
            presence_mask: mask,
        });
    }

    let mint_count = read_u32(r)? as usize;
    out.block_mints.reserve(mint_count.min(4096));
    for _ in 0..mint_count {
        let mint = read_cpk(r)?;
        let program_id = read_opt_cpk(r)?;
        let decimals = read_u8(r)?;
        out.block_mints.push(CompactBlockMint {
            mint,
            program_id,
            decimals,
        });
    }

    if version == ARCHIVE_V3_FRAME0_VERSION {
        decode_frame0_rle_signature_counts_into(r, tx_count, &mut out.signature_counts)?;
    }

    out.slot = slot;
    out.parent_slot = parent_slot;
    out.blockhash_id = blockhash_id;
    out.previous_blockhash_id = previous_blockhash_id;
    out.block_time = block_time;
    out.block_height = block_height;
    out.reward_count = reward_count;
    out.has_rewards_envelope = has_rewards_envelope;
    out.tx_count = tx_count;
    out.frame1a_compressed_len = 0;
    out.slot_stored_lens = slot_stored_lens;
    Ok(())
}

/// Decode uncompressed Frame 1 (Slot 1: Ledger) bytes (`v2..v4` with `row_restarts`).
pub fn decode_v3_frame1(bytes: &[u8], tx_count: u32) -> Result<ArchiveV3Frame1Ledger, String> {
    decode_v3_frame1_versioned(bytes, tx_count, false)
}

/// Version-aware uncompressed Frame 1 decoder (`is_v5 = true` decodes split `[F1a][F1b]`,
/// omitting `row_restarts` `O3` and storing concatenated `[accounts_len][accounts][instr_len][instr]`
/// in `message_bytes`).
pub fn decode_v3_frame1_versioned(
    bytes: &[u8],
    tx_count: u32,
    is_v5: bool,
) -> Result<ArchiveV3Frame1Ledger, String> {
    let mut r = bytes;
    let row_restarts = if is_v5 {
        Vec::new()
    } else {
        let expected_restarts = tx_count.div_ceil(ARCHIVE_V3_ROW_RESTART_INTERVAL) as usize;
        let restart_count = read_u32(&mut r)? as usize;
        if restart_count != expected_restarts {
            return Err(format!(
                "Frame 1 row_restarts count {restart_count} differs from expected {expected_restarts}"
            ));
        }
        let mut rr_vec = Vec::with_capacity(restart_count);
        for i in 0..restart_count {
            let rr = CompactRowRestart {
                msg_offset_delta: read_u32(&mut r)?,
                state_offset_delta: read_u32(&mut r)?,
                trace_offset_delta: read_u32(&mut r)?,
                sig_delta: read_u32(&mut r)?,
            };
            if i == 0
                && (rr.msg_offset_delta != 0
                    || rr.state_offset_delta != 0
                    || rr.trace_offset_delta != 0
                    || rr.sig_delta != 0)
            {
                return Err("Frame 1 row_restarts[0] must be all zeros".to_string());
            }
            rr_vec.push(rr);
        }
        rr_vec
    };

    let flag_count = read_u32(&mut r)? as usize;
    if flag_count != tx_count as usize {
        return Err(format!(
            "Frame 1 tx_flags len {flag_count} differs from tx_count {tx_count}"
        ));
    }
    let mut tx_flags = Vec::with_capacity(flag_count);
    for _ in 0..flag_count {
        tx_flags.push(read_u32(&mut r)?);
    }

    let message_bytes = if is_v5 {
        let start = r;
        let acct_len = read_u32(&mut r)? as usize;
        let _ = read_slice(&mut r, acct_len)?;
        let instr_len = read_u32(&mut r)? as usize;
        let _ = read_slice(&mut r, instr_len)?;
        start[..start.len() - r.len()].to_vec()
    } else {
        let msg_len = read_u32(&mut r)? as usize;
        read_slice(&mut r, msg_len)?.to_vec()
    };

    let consensus_block_id = match read_u8(&mut r)? {
        0 => None,
        1 => Some(read_fixed32(&mut r)?),
        t => return Err(format!("invalid consensus_block_id tag {t}")),
    };
    let marker_count = read_u32(&mut r)? as usize;
    let mut block_markers = Vec::with_capacity(marker_count.min(256));
    for _ in 0..marker_count {
        let len = read_u32(&mut r)? as usize;
        block_markers.push(read_slice(&mut r, len)?.to_vec());
    }
    if !r.is_empty() {
        return Err(format!("BZV3 Frame 1 has {} trailing bytes", r.len()));
    }

    Ok(ArchiveV3Frame1Ledger {
        row_restarts,
        tx_flags,
        message_bytes,
        consensus_block_id,
        block_markers,
    })
}

/// Zero-copy borrowed Frame 1 parser for full sequential decode (avoids cloning `message_bytes`
/// and allocating `row_restarts`).
struct BorrowedFrame1<'a> {
    /// On `v2..v4`: interleaved `message_bytes`. On `v5`: `F1b` `instr_section` bytes.
    message_bytes: &'a [u8],
    /// On `v5`: `F1a` `accounts_section` bytes (`None` on `v2..v4`).
    accounts_bytes: Option<&'a [u8]>,
    consensus_block_id: Option<[u8; 32]>,
    block_markers: Vec<Vec<u8>>,
}

/// Parse ONLY the `BZV3 v5` `F1a` prefix (`tx_flags` + `accounts_len` + `accounts_section`),
/// accepting either standalone uncompressed `F1a` bytes or concatenated `[F1a][F1b]` bytes.
fn decode_v3_frame1a_prefix<'a>(
    r: &mut &'a [u8],
    tx_count: u32,
    tx_flags_out: &mut Vec<u32>,
) -> Result<&'a [u8], String> {
    let flag_count = read_u32(r)? as usize;
    if flag_count != tx_count as usize {
        return Err(format!(
            "Frame 1a tx_flags len {flag_count} differs from tx_count {tx_count}"
        ));
    }
    tx_flags_out.clear();
    tx_flags_out.reserve(flag_count);
    for ti in 0..flag_count {
        let fl = read_u32(r)?;
        // `X2`: reject unknown high flag bits (15..=31), forbidden raw fallback bits (2, 3),
        // and illegal metadata/replay flags when HAS_METADATA == 0.
        if (fl & !ARCHIVE_V3_KNOWN_TX_FLAGS) != 0 {
            return Err(format!(
                "Frame 1a tx {ti} has unknown tx_flags bits {fl:#x}"
            ));
        }
        if (fl & (ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK | ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK))
            != 0
        {
            return Err(format!(
                "Frame 1a tx {ti} forbids raw fallback tx_flags {fl:#x}"
            ));
        }
        if (fl & ARCHIVE_V2_TX_FLAG_HAS_METADATA) == 0
            && (fl & ARCHIVE_V3_REPLAY_PROVENANCE_TX_FLAGS) != 0
        {
            return Err(format!(
                "Frame 1a tx {ti} has replay flags {fl:#x} without HAS_METADATA"
            ));
        }
        tx_flags_out.push(fl);
    }
    let acct_len = read_u32(r)? as usize;
    read_slice(r, acct_len)
}

fn decode_v3_frame1_borrowed_prefix<'a>(
    r: &mut &'a [u8],
    tx_count: u32,
    is_v5: bool,
    tx_flags_out: &mut Vec<u32>,
) -> Result<BorrowedFrame1<'a>, String> {
    let (accounts_bytes, message_bytes) = if is_v5 {
        let acct_bytes = decode_v3_frame1a_prefix(r, tx_count, tx_flags_out)?;
        let instr_len = read_u32(r)? as usize;
        let instr_bytes = read_slice(r, instr_len)?;
        (Some(acct_bytes), instr_bytes)
    } else {
        let expected_restarts = tx_count.div_ceil(ARCHIVE_V3_ROW_RESTART_INTERVAL) as usize;
        let restart_count = read_u32(r)? as usize;
        if restart_count != expected_restarts {
            return Err(format!(
                "Frame 1 row_restarts count {restart_count} differs from expected {expected_restarts}"
            ));
        }
        for i in 0..restart_count {
            let md = read_u32(r)?;
            let sd = read_u32(r)?;
            let td = read_u32(r)?;
            let gd = read_u32(r)?;
            if i == 0 && (md != 0 || sd != 0 || td != 0 || gd != 0) {
                return Err("Frame 1 row_restarts[0] must be all zeros".to_string());
            }
        }
        let flag_count = read_u32(r)? as usize;
        if flag_count != tx_count as usize {
            return Err(format!(
                "Frame 1 tx_flags len {flag_count} differs from tx_count {tx_count}"
            ));
        }
        tx_flags_out.clear();
        tx_flags_out.reserve(flag_count);
        for ti in 0..flag_count {
            let fl = read_u32(r)?;
            // `X2`: reject unknown high flag bits (15..=31), forbidden METADATA_RAW_FALLBACK,
            // and replay flags when HAS_METADATA == 0.
            if (fl & !ARCHIVE_V3_KNOWN_TX_FLAGS) != 0 {
                return Err(format!("Frame 1 tx {ti} has unknown tx_flags bits {fl:#x}"));
            }
            if (fl & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK) != 0 {
                return Err(format!(
                    "Frame 1 tx {ti} forbids METADATA_RAW_FALLBACK flag {fl:#x}"
                ));
            }
            if (fl & ARCHIVE_V2_TX_FLAG_HAS_METADATA) == 0
                && (fl & ARCHIVE_V3_REPLAY_PROVENANCE_TX_FLAGS) != 0
            {
                return Err(format!(
                    "Frame 1 tx {ti} has replay flags {fl:#x} without HAS_METADATA"
                ));
            }
            tx_flags_out.push(fl);
        }
        let msg_len = read_u32(r)? as usize;
        let msg_bytes = read_slice(r, msg_len)?;
        (None, msg_bytes)
    };

    let consensus_block_id = match read_u8(r)? {
        0 => None,
        1 => Some(read_fixed32(r)?),
        t => return Err(format!("invalid consensus_block_id tag {t}")),
    };
    let marker_count = read_u32(r)? as usize;
    let mut block_markers = Vec::with_capacity(marker_count.min(256));
    for _ in 0..marker_count {
        let len = read_u32(r)? as usize;
        block_markers.push(read_slice(r, len)?.to_vec());
    }

    Ok(BorrowedFrame1 {
        message_bytes,
        accounts_bytes,
        consensus_block_id,
        block_markers,
    })
}

fn decode_v3_frame1_borrowed<'a>(
    bytes: &'a [u8],
    tx_count: u32,
    is_v5: bool,
    tx_flags_out: &mut Vec<u32>,
) -> Result<BorrowedFrame1<'a>, String> {
    let mut r = bytes;
    let f1 = decode_v3_frame1_borrowed_prefix(&mut r, tx_count, is_v5, tx_flags_out)?;
    if !r.is_empty() {
        return Err(format!("BZV3 Frame 1 has {} trailing bytes", r.len()));
    }
    Ok(f1)
}

/// Decode uncompressed Frame 2 (Slot 2: State & Balance Changes) container.
pub fn decode_v3_frame2(bytes: &[u8]) -> Result<ArchiveV3Frame2State, String> {
    let (block_rewards, state_slice) = decode_v3_frame2_borrowed(bytes)?;
    Ok(ArchiveV3Frame2State {
        block_rewards,
        state_bytes: state_slice.to_vec(),
    })
}

fn decode_v3_frame2_borrowed_prefix<'a>(
    r: &mut &'a [u8],
) -> Result<(Option<ArchiveV2HotRewards>, &'a [u8]), String> {
    let block_rewards =
        <Option<ArchiveV2HotRewards> as SchemaRead<BlockRewardsReadCfg>>::get(&mut *r)
            .map_err(|e| format!("decode Frame 2 block_rewards: {e}"))?;
    let state_len = read_u32(r)? as usize;
    let state_bytes = read_slice(r, state_len)?;
    Ok((block_rewards, state_bytes))
}

fn decode_v3_frame2_borrowed<'a>(
    bytes: &'a [u8],
) -> Result<(Option<ArchiveV2HotRewards>, &'a [u8]), String> {
    let mut r = bytes;
    let out = decode_v3_frame2_borrowed_prefix(&mut r)?;
    if !r.is_empty() {
        return Err(format!("BZV3 Frame 2 has {} trailing bytes", r.len()));
    }
    Ok(out)
}

/// O(1) structural check on uncompressed Frame 1 bytes returning whether `block_markers` is non-empty
/// (used by zero-recompression Early-V3 -> Definitive-V3 splicing to set `has_alpenglow_markers` with
/// 100% mathematical certainty without decoding messages or recompressing Frame 1).
pub fn decode_v3_frame1_has_block_markers(bytes: &[u8], tx_count: u32) -> Result<bool, String> {
    decode_v3_frame1_has_block_markers_versioned(bytes, tx_count, false)
}

/// Version-aware O(1) structural check for `block_markers` (`is_v5 = true` skips `[F1a][F1b]`).
pub fn decode_v3_frame1_has_block_markers_versioned(
    bytes: &[u8],
    tx_count: u32,
    is_v5: bool,
) -> Result<bool, String> {
    let mut r = bytes;
    if !is_v5 {
        let expected_restarts = tx_count.div_ceil(ARCHIVE_V3_ROW_RESTART_INTERVAL) as usize;
        let restart_count = read_u32(&mut r)? as usize;
        if restart_count != expected_restarts {
            return Err(format!(
                "Frame 1 row_restarts count {restart_count} differs from expected {expected_restarts}"
            ));
        }
        skip_n_varints(&mut r, restart_count * 4)?;
    }
    let flag_count = read_u32(&mut r)? as usize;
    if flag_count != tx_count as usize {
        return Err(format!(
            "Frame 1 tx_flags len {flag_count} differs from tx_count {tx_count}"
        ));
    }
    skip_n_varints(&mut r, flag_count)?;
    if is_v5 {
        let acct_len = read_u32(&mut r)? as usize;
        let _ = read_slice(&mut r, acct_len)?;
        let instr_len = read_u32(&mut r)? as usize;
        let _ = read_slice(&mut r, instr_len)?;
    } else {
        let msg_len = read_u32(&mut r)? as usize;
        let _ = read_slice(&mut r, msg_len)?;
    }
    match read_u8(&mut r)? {
        0 => {}
        1 => {
            let _ = read_fixed32(&mut r)?;
        }
        t => return Err(format!("invalid consensus_block_id tag {t}")),
    }
    let marker_count = read_u32(&mut r)? as usize;
    Ok(marker_count > 0)
}

/// Zero-allocation check on a decoded [`ArchiveV2HotBlockBlob`] returning whether any transaction
/// lacks complete metadata / CPI recording (`HAS_METADATA == 0`, `TX_RAW_FALLBACK`,
/// `METADATA_RAW_FALLBACK`, or `inner_instructions.is_none()`).
pub fn hot_block_has_incomplete_metadata(block: &ArchiveV2HotBlockBlob) -> Result<bool, String> {
    for tx in &block.tx_rows {
        if (tx.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0
            || (tx.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) == 0
            || (tx.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK) != 0
        {
            return Ok(true);
        }
        let d_start = tx.metadata_offset as usize;
        let d_end = d_start
            .checked_add(tx.metadata_len as usize)
            .ok_or_else(|| format!("tx {} metadata offset overflow", tx.tx_index))?;
        let dslice = block
            .metadata_bytes
            .get(d_start..d_end)
            .ok_or_else(|| format!("tx {} metadata slice out of bounds", tx.tx_index))?;
        if dslice.len() > MAX_RECORD_BYTES {
            return Err(format!(
                "tx {} metadata exceeds MAX_RECORD_BYTES",
                tx.tx_index
            ));
        }
        let mut r = dslice;
        let mut _nm = false;
        let has_err = match read_u8(&mut r).map_err(|e| {
            format!(
                "decode tx {} metadata for incomplete check: {e}",
                tx.tx_index
            )
        })? {
            0 => false,
            1 => {
                skip_compact_tx_error(&mut r, &mut _nm).map_err(|e| {
                    format!(
                        "decode tx {} metadata err for incomplete check: {e}",
                        tx.tx_index
                    )
                })?;
                true
            }
            t => {
                return Err(format!(
                    "decode tx {} metadata for incomplete check: invalid err Option tag {t}",
                    tx.tx_index
                ));
            }
        };
        skip_varint(&mut r).map_err(|e| {
            format!(
                "decode tx {} metadata fee for incomplete check: {e}",
                tx.tx_index
            )
        })?;
        let pre_len = read_seq_len_track::<u64>(&mut r, &mut _nm).map_err(|e| {
            format!(
                "decode tx {} metadata pre_balances for incomplete check: {e}",
                tx.tx_index
            )
        })?;
        skip_n_varints(&mut r, pre_len).map_err(|e| {
            format!(
                "decode tx {} metadata pre_balances for incomplete check: {e}",
                tx.tx_index
            )
        })?;
        let post_len = read_seq_len_track::<u64>(&mut r, &mut _nm).map_err(|e| {
            format!(
                "decode tx {} metadata post_balances for incomplete check: {e}",
                tx.tx_index
            )
        })?;
        skip_n_varints(&mut r, post_len).map_err(|e| {
            format!(
                "decode tx {} metadata post_balances for incomplete check: {e}",
                tx.tx_index
            )
        })?;
        match read_u8(&mut r).map_err(|e| {
            format!(
                "decode tx {} metadata inner_ix for incomplete check: {e}",
                tx.tx_index
            )
        })? {
            0 => {
                // Solana fees-only pre-execution failures (`err: Some(_)`, `inner_instructions: None`,
                // `logs: None`) never ran BPF/CPI and therefore have complete Frame-0 metadata.
                let logs_tag = read_u8(&mut r).map_err(|e| {
                    format!(
                        "decode tx {} metadata logs tag for incomplete check: {e}",
                        tx.tx_index
                    )
                })?;
                if !(has_err && logs_tag == 0) {
                    return Ok(true);
                }
            }
            1 => {}
            t => {
                return Err(format!(
                    "decode tx {} metadata for incomplete check: invalid inner_instructions Option tag {t}",
                    tx.tx_index
                ));
            }
        }
    }
    Ok(false)
}

/// Zero-allocation check on a decoded [`ArchiveV2HotBlockBlob`] returning
/// `(all_logs_empty_or_absent, all_inner_ix_empty_or_absent)` when `tx_count > 0`
/// (and `(false, false)` for empty blocks).
///
/// Used by `G3` (`D2`: partial-gap detection for mainnet epochs 148, 156, 158):
/// - If `all_logs_empty_or_absent` is `true`, empty `logs` become `None`.
/// - Only if BOTH `all_logs_empty_or_absent` AND `all_inner_ix_empty_or_absent` are `true`,
///   empty `inner_instructions` also become `None` (preventing false corruption of genuine
///   empty CPI lists on any hypothetical block that recorded CPI without logs).
pub fn hot_block_empty_logs_and_inner_ix_gaps(
    block: &ArchiveV2HotBlockBlob,
) -> Result<(bool, bool), String> {
    if block.tx_rows.is_empty() {
        return Ok((false, false));
    }
    let mut all_logs_empty = true;
    let mut all_inner_empty = true;
    for tx in &block.tx_rows {
        if (tx.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) == 0
            || (tx.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK) != 0
        {
            continue;
        }
        let d_start = tx.metadata_offset as usize;
        let d_end = d_start
            .checked_add(tx.metadata_len as usize)
            .ok_or_else(|| format!("tx {} metadata offset overflow", tx.tx_index))?;
        let dslice = block
            .metadata_bytes
            .get(d_start..d_end)
            .ok_or_else(|| format!("tx {} metadata slice out of bounds", tx.tx_index))?;
        if dslice.len() > MAX_RECORD_BYTES {
            return Err(format!(
                "tx {} metadata exceeds MAX_RECORD_BYTES",
                tx.tx_index
            ));
        }
        let mut r = dslice;
        let mut _nm = false;
        match read_u8(&mut r).map_err(|e| format!("gap check tx {} err tag: {e}", tx.tx_index))? {
            0 => {}
            1 => skip_compact_tx_error(&mut r, &mut _nm)
                .map_err(|e| format!("gap check tx {} err: {e}", tx.tx_index))?,
            t => {
                return Err(format!("gap check tx {} invalid err tag {t}", tx.tx_index));
            }
        }
        skip_varint(&mut r).map_err(|e| format!("gap check tx {} fee: {e}", tx.tx_index))?;
        let pre_len = read_seq_len_track::<u64>(&mut r, &mut _nm)
            .map_err(|e| format!("gap check tx {} pre_balances: {e}", tx.tx_index))?;
        skip_n_varints(&mut r, pre_len)
            .map_err(|e| format!("gap check tx {} pre_balances: {e}", tx.tx_index))?;
        let post_len = read_seq_len_track::<u64>(&mut r, &mut _nm)
            .map_err(|e| format!("gap check tx {} post_balances: {e}", tx.tx_index))?;
        skip_n_varints(&mut r, post_len)
            .map_err(|e| format!("gap check tx {} post_balances: {e}", tx.tx_index))?;
        // 5. inner_instructions: Option<Vec<CompactInnerInstructions>>
        match read_u8(&mut r)
            .map_err(|e| format!("gap check tx {} inner_ix tag: {e}", tx.tx_index))?
        {
            0 => {}
            1 => {
                let inner_len = read_u32_track(&mut r, &mut _nm)
                    .map_err(|e| format!("gap check tx {} inner_ix len: {e}", tx.tx_index))?;
                if inner_len > 0 {
                    all_inner_empty = false;
                    // Skip remaining inner instructions so we can still check `logs`!
                    for _ in 0..inner_len {
                        let _ = read_u8(&mut r).map_err(|e| {
                            format!("gap check tx {} inner_ix outer idx: {e}", tx.tx_index)
                        })?;
                        let sub_len = read_u32_track(&mut r, &mut _nm).map_err(|e| {
                            format!("gap check tx {} inner_ix sub len: {e}", tx.tx_index)
                        })?;
                        for _ in 0..sub_len {
                            let _ = read_u32_track(&mut r, &mut _nm).map_err(|e| {
                                format!("gap check tx {} inner_ix prog: {e}", tx.tx_index)
                            })?;
                            let _ = read_byte_slice_track(&mut r, &mut _nm).map_err(|e| {
                                format!("gap check tx {} inner_ix accts: {e}", tx.tx_index)
                            })?;
                            let _ = read_byte_slice_track(&mut r, &mut _nm).map_err(|e| {
                                format!("gap check tx {} inner_ix data: {e}", tx.tx_index)
                            })?;
                            if read_u8(&mut r).map_err(|e| {
                                format!("gap check tx {} inner_ix stack tag: {e}", tx.tx_index)
                            })? == 1
                            {
                                let _ = read_u32_track(&mut r, &mut _nm).map_err(|e| {
                                    format!("gap check tx {} inner_ix stack: {e}", tx.tx_index)
                                })?;
                            }
                        }
                    }
                }
            }
            t => {
                return Err(format!(
                    "gap check tx {} invalid inner_ix tag {t}",
                    tx.tx_index
                ));
            }
        }
        // 6. logs: Option<CompactLogStream> (first field inside CompactLogStream is `events: Vec<LogEvent>`)
        match read_u8(&mut r).map_err(|e| format!("gap check tx {} logs tag: {e}", tx.tx_index))? {
            0 => {}
            1 => {
                let event_len = read_u32_track(&mut r, &mut _nm)
                    .map_err(|e| format!("gap check tx {} logs len: {e}", tx.tx_index))?;
                if event_len > 0 {
                    all_logs_empty = false;
                }
            }
            t => {
                return Err(format!("gap check tx {} invalid logs tag {t}", tx.tx_index));
            }
        }
        if !all_logs_empty && !all_inner_empty {
            return Ok((false, false));
        }
    }
    Ok((all_logs_empty, all_inner_empty))
}

/// Zero-allocation check on a decoded [`ArchiveV2HotBlockBlob`] returning `true` when `tx_count > 0`
/// and EVERY transaction in the block has empty or absent `inner_instructions` AND empty or absent
/// `logs` (`D2`: partial-gap detection for mainnet epochs 148, 156, 158).
pub fn hot_block_is_empty_logs_and_inner_ix_gap(
    block: &ArchiveV2HotBlockBlob,
) -> Result<bool, String> {
    let (all_logs_empty, all_inner_empty) = hot_block_empty_logs_and_inner_ix_gaps(block)?;
    Ok(all_logs_empty && all_inner_empty)
}

struct FastU32Deduper {
    keys: Vec<u32>,
    gens: Vec<u32>,
    cur_gen: u32,
    len: usize,
}

impl Default for FastU32Deduper {
    fn default() -> Self {
        Self {
            keys: vec![0; 1024],
            gens: vec![0; 1024],
            cur_gen: 1,
            len: 0,
        }
    }
}

impl FastU32Deduper {
    #[inline]
    fn clear(&mut self) {
        self.len = 0;
        self.cur_gen = self.cur_gen.wrapping_add(1);
        if self.cur_gen == 0 {
            self.gens.fill(0);
            self.cur_gen = 1;
        }
    }

    fn grow(&mut self) {
        let new_cap = (self.keys.len() * 2).max(1024);
        let mut new_keys = vec![0u32; new_cap];
        let mut new_gens = vec![0u32; new_cap];
        let mask = new_cap - 1;
        let g = self.cur_gen;
        for (&k, &eg) in self.keys.iter().zip(self.gens.iter()) {
            if eg == g {
                let mut pos = (k.wrapping_mul(0x9E37_79B1) as usize) & mask;
                while new_gens[pos] == g {
                    pos = (pos + 1) & mask;
                }
                new_keys[pos] = k;
                new_gens[pos] = g;
            }
        }
        self.keys = new_keys;
        self.gens = new_gens;
    }

    #[inline(always)]
    fn insert(&mut self, k: u32, out: &mut Vec<u32>) {
        if (self.len + 1) * 2 >= self.keys.len() {
            self.grow();
        }
        let mask = self.keys.len() - 1;
        let g = self.cur_gen;
        let mut pos = (k.wrapping_mul(0x9E37_79B1) as usize) & mask;
        loop {
            if self.gens[pos] != g {
                self.gens[pos] = g;
                self.keys[pos] = k;
                self.len += 1;
                out.push(k);
                return;
            }
            if self.keys[pos] == k {
                return;
            }
            pos = (pos + 1) & mask;
        }
    }

    #[inline(always)]
    fn contains(&self, k: u32) -> bool {
        let mask = self.keys.len() - 1;
        let g = self.cur_gen;
        let mut pos = (k.wrapping_mul(0x9E37_79B1) as usize) & mask;
        loop {
            if self.gens[pos] != g {
                return false;
            }
            if self.keys[pos] == k {
                return true;
            }
            pos = (pos + 1) & mask;
        }
    }
}

/// Reusable zero-allocation scratch for [`verify_v3_frame0_filters_against_block_with_scratch`].
#[derive(Default)]
pub struct V3Frame0VerifyScratch {
    pk_dedup: FastU32Deduper,
    rew_pk_dedup: FastU32Deduper,
    prog_dedup: FastU32Deduper,
    expected_pk_ids: Vec<u32>,
    expected_pk_raws: Vec<[u8; 32]>,
    expected_rew_pk_ids: Vec<u32>,
    expected_rew_pk_raws: Vec<[u8; 32]>,
    expected_prog_ids: Vec<u32>,
    expected_prog_raws: Vec<[u8; 32]>,
    expected_bh_ids: Vec<i32>,
    expected_vote_refs: FastMap<u32, u8>,
    expected_vote_refs_vec: Vec<CompactVoteRef>,
    expected_mints: Vec<MintKey>,
    f0_mints: Vec<MintKey>,
    all_keys: Vec<CompactPubkey>,
    outer_prog_idxs: Vec<u8>,
    inner_prog_idxs: Vec<u32>,
}

/// Independent zero-allocation verifier that rebuilds Frame 0's `block_pubkey_ids`/`raws`,
/// `reward_only_pubkey_ids`/`raws`, `block_program_ids`/`raws`, `block_blockhash_ids`,
/// `block_vote_refs` (`N10`), and `block_mints` directly from a decoded
/// [`ArchiveV2HotBlockBlob`]'s wire bytes and asserts exact set equality against `frame0`.
pub fn verify_v3_frame0_filters_against_block_with_scratch(
    frame0: &ArchiveV3Frame0Header,
    block: &ArchiveV2HotBlockBlob,
    scratch: &mut V3Frame0VerifyScratch,
) -> Result<(), String> {
    let is_v5 = frame0.is_v5();
    scratch.pk_dedup.clear();
    scratch.rew_pk_dedup.clear();
    scratch.prog_dedup.clear();
    scratch.expected_pk_ids.clear();
    scratch.expected_pk_raws.clear();
    scratch.expected_rew_pk_ids.clear();
    scratch.expected_rew_pk_raws.clear();
    scratch.expected_prog_ids.clear();
    scratch.expected_prog_raws.clear();
    scratch.expected_bh_ids.clear();
    scratch.expected_vote_refs.clear();
    scratch.expected_vote_refs_vec.clear();
    scratch.expected_mints.clear();
    scratch.f0_mints.clear();

    if let Some(rw) = &block.header.rewards {
        for r in &rw.decoded {
            if is_v5 {
                match r.pubkey {
                    CompactPubkey::Id(id) => {
                        scratch
                            .rew_pk_dedup
                            .insert(id, &mut scratch.expected_rew_pk_ids);
                    }
                    CompactPubkey::Raw(raw) => {
                        scratch.expected_rew_pk_raws.push(raw);
                    }
                }
            } else {
                match r.pubkey {
                    CompactPubkey::Id(id) => {
                        scratch.pk_dedup.insert(id, &mut scratch.expected_pk_ids);
                    }
                    CompactPubkey::Raw(raw) => {
                        scratch.expected_pk_raws.push(raw);
                    }
                }
            }
        }
    }

    for tx in &block.tx_rows {
        scratch.all_keys.clear();
        scratch.outer_prog_idxs.clear();
        scratch.inner_prog_idxs.clear();
        let is_raw_tx = (tx.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0;

        if !is_raw_tx {
            let m_start = tx.message_offset as usize;
            let m_end = m_start
                .checked_add(tx.message_len as usize)
                .ok_or_else(|| format!("tx {} message offset overflow", tx.tx_index))?;
            let mslice = block
                .message_bytes
                .get(m_start..m_end)
                .ok_or_else(|| format!("tx {} message slice out of bounds", tx.tx_index))?;
            if mslice.len() > MAX_RECORD_BYTES {
                return Err(format!(
                    "tx {} message exceeds MAX_RECORD_BYTES",
                    tx.tx_index
                ));
            }
            let mut r = mslice;
            let mut _nm = false;
            let variant = read_u32_track(&mut r, &mut _nm).map_err(|e| {
                format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
            })?;
            let _hdr = read_message_header(&mut r).map_err(|e| {
                format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
            })?;
            if variant == 2 {
                let _ = <CompactTransactionConfig as SchemaRead<ReadCfg>>::get(&mut r).map_err(
                    |e| {
                        format!(
                            "decode tx {} V1 config for Frame 0 verify: {e}",
                            tx.tx_index
                        )
                    },
                )?;
            } else if variant > 2 {
                return Err(format!(
                    "decode tx {} message for Frame 0 verify: invalid variant {variant}",
                    tx.tx_index
                ));
            }
            let key_count = read_seq_len_track::<CompactPubkey>(&mut r, &mut _nm).map_err(|e| {
                format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
            })?;
            for _ in 0..key_count {
                let k = read_cpk_track(&mut r, &mut _nm).map_err(|e| {
                    format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
                })?;
                match k {
                    CompactPubkey::Id(id) => {
                        scratch.pk_dedup.insert(id, &mut scratch.expected_pk_ids);
                    }
                    CompactPubkey::Raw(raw) => scratch.expected_pk_raws.push(raw),
                }
                scratch.all_keys.push(k);
            }
            match read_u32_track(&mut r, &mut _nm)
                .map_err(|e| format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index))?
            {
                0 => {
                    let bh_id = read_i32_track(&mut r, &mut _nm).map_err(|e| {
                        format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
                    })?;
                    scratch.expected_bh_ids.push(bh_id);
                }
                1 => {
                    let _ = read_fixed32(&mut r).map_err(|e| {
                        format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
                    })?;
                }
                other => {
                    return Err(format!(
                        "decode tx {} message for Frame 0 verify: invalid blockhash tag {other}",
                        tx.tx_index
                    ));
                }
            }
            let ix_count = read_seq_len_track::<u8>(&mut r, &mut _nm).map_err(|e| {
                format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
            })?;
            for _ in 0..ix_count {
                let prog_idx = read_u8(&mut r).map_err(|e| {
                    format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
                })?;
                scratch.outer_prog_idxs.push(prog_idx);
                let _accts = read_byte_slice_track(&mut r, &mut _nm).map_err(|e| {
                    format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
                })?;
                let data_tag = read_u32_track(&mut r, &mut _nm).map_err(|e| {
                    format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
                })?;
                match data_tag {
                    0 | 1 | 2 => {
                        let _raw = read_byte_slice_track(&mut r, &mut _nm).map_err(|e| {
                            format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
                        })?;
                    }
                    3 => skip_compute_budget(&mut r, &mut _nm).map_err(|e| {
                        format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
                    })?,
                    4 => skip_system_instruction(&mut r, &mut _nm).map_err(|e| {
                        format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
                    })?,
                    5 => {
                        let hash = skip_vote_state_update(&mut r, &mut _nm).map_err(|e| {
                            format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
                        })?;
                        record_vote_ref(hash, 1, &mut scratch.expected_vote_refs);
                    }
                    6 => {
                        let hash = skip_vote_state_update(&mut r, &mut _nm).map_err(|e| {
                            format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
                        })?;
                        let switch = read_vote_hash_ref(&mut r, &mut _nm).map_err(|e| {
                            format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
                        })?;
                        record_vote_ref(hash, 1, &mut scratch.expected_vote_refs);
                        record_vote_ref(switch, 1, &mut scratch.expected_vote_refs);
                    }
                    7 => {
                        let hash = skip_vote_state_update(&mut r, &mut _nm).map_err(|e| {
                            format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
                        })?;
                        let block_id_hash = read_vote_hash_ref(&mut r, &mut _nm).map_err(|e| {
                            format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
                        })?;
                        record_vote_ref(hash, 1, &mut scratch.expected_vote_refs);
                        record_vote_ref(block_id_hash, 2, &mut scratch.expected_vote_refs);
                    }
                    8 => {
                        let hash = skip_vote_state_update(&mut r, &mut _nm).map_err(|e| {
                            format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
                        })?;
                        let block_id_hash = read_vote_hash_ref(&mut r, &mut _nm).map_err(|e| {
                            format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
                        })?;
                        let switch = read_vote_hash_ref(&mut r, &mut _nm).map_err(|e| {
                            format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
                        })?;
                        record_vote_ref(hash, 1, &mut scratch.expected_vote_refs);
                        record_vote_ref(block_id_hash, 2, &mut scratch.expected_vote_refs);
                        record_vote_ref(switch, 1, &mut scratch.expected_vote_refs);
                    }
                    other => {
                        return Err(format!(
                            "decode tx {} message for Frame 0 verify: invalid ix data tag {other}",
                            tx.tx_index
                        ));
                    }
                }
            }
            if variant == 1 {
                let lookup_count =
                    read_seq_len_track::<CompactPubkey>(&mut r, &mut _nm).map_err(|e| {
                        format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
                    })?;
                for _ in 0..lookup_count {
                    let ak = read_cpk_track(&mut r, &mut _nm).map_err(|e| {
                        format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
                    })?;
                    match ak {
                        CompactPubkey::Id(id) => {
                            scratch.pk_dedup.insert(id, &mut scratch.expected_pk_ids);
                        }
                        CompactPubkey::Raw(raw) => scratch.expected_pk_raws.push(raw),
                    }
                    let _w = read_byte_slice_track(&mut r, &mut _nm).map_err(|e| {
                        format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
                    })?;
                    let _ro = read_byte_slice_track(&mut r, &mut _nm).map_err(|e| {
                        format!("decode tx {} message for Frame 0 verify: {e}", tx.tx_index)
                    })?;
                }
            }
            if !r.is_empty() {
                return Err(format!(
                    "decode tx {} message for Frame 0 verify: trailing {} bytes",
                    tx.tx_index,
                    r.len()
                ));
            }
        }

        if (tx.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0
            && (tx.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK) == 0
        {
            let d_start = tx.metadata_offset as usize;
            let d_end = d_start
                .checked_add(tx.metadata_len as usize)
                .ok_or_else(|| format!("tx {} metadata offset overflow", tx.tx_index))?;
            let dslice = block
                .metadata_bytes
                .get(d_start..d_end)
                .ok_or_else(|| format!("tx {} metadata slice out of bounds", tx.tx_index))?;
            if dslice.len() > MAX_RECORD_BYTES {
                return Err(format!(
                    "tx {} metadata exceeds MAX_RECORD_BYTES",
                    tx.tx_index
                ));
            }
            let mut r = dslice;
            let mut _nm = false;

            match read_u8(&mut r).map_err(|e| {
                format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
            })? {
                0 => {}
                1 => skip_compact_tx_error(&mut r, &mut _nm).map_err(|e| {
                    format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                })?,
                t => {
                    return Err(format!(
                        "decode tx {} metadata for Frame 0 verify: invalid err tag {t}",
                        tx.tx_index
                    ));
                }
            }
            skip_varint(&mut r).map_err(|e| {
                format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
            })?;
            let pre_len = read_seq_len_track::<u64>(&mut r, &mut _nm).map_err(|e| {
                format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
            })?;
            skip_n_varints(&mut r, pre_len).map_err(|e| {
                format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
            })?;
            let post_len = read_seq_len_track::<u64>(&mut r, &mut _nm).map_err(|e| {
                format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
            })?;
            skip_n_varints(&mut r, post_len).map_err(|e| {
                format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
            })?;

            skip_inner_instructions(&mut r, &mut _nm, Some(&mut scratch.inner_prog_idxs)).map_err(
                |e| format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index),
            )?;

            // Logs
            match read_u8(&mut r).map_err(|e| {
                format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
            })? {
                0 => {}
                1 => {
                    let ev_count =
                        read_seq_len_track::<LogEvent>(&mut r, &mut _nm).map_err(|e| {
                            format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                        })?;
                    for _ in 0..ev_count {
                        let before = r;
                        let tag = read_u32_track(&mut r, &mut _nm).map_err(|e| {
                            format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                        })?;
                        match tag {
                            1 | 2 | 9 | 10 | 11 | 12 | 13 | 38 | 39 | 43 => {}
                            6 | 28 | 29 | 31 | 32 | 33 | 36 | 37 | 44 | 45 => {
                                let _ = read_u32_track(&mut r, &mut _nm).map_err(|e| {
                                    format!(
                                        "decode tx {} metadata for Frame 0 verify: {e}",
                                        tx.tx_index
                                    )
                                })?;
                            }
                            17 => {
                                let _ = read_u32_track(&mut r, &mut _nm).map_err(|e| {
                                    format!(
                                        "decode tx {} metadata for Frame 0 verify: {e}",
                                        tx.tx_index
                                    )
                                })?;
                                let _ = read_u32_track(&mut r, &mut _nm).map_err(|e| {
                                    format!(
                                        "decode tx {} metadata for Frame 0 verify: {e}",
                                        tx.tx_index
                                    )
                                })?;
                            }
                            3 | 4 | 15 | 18 | 19 | 24 | 25 | 26 | 27 | 40 | 41 | 42 => {
                                let pk = read_cpk_track(&mut r, &mut _nm).map_err(|e| {
                                    format!(
                                        "decode tx {} metadata for Frame 0 verify: {e}",
                                        tx.tx_index
                                    )
                                })?;
                                match pk {
                                    CompactPubkey::Id(id) => {
                                        scratch.pk_dedup.insert(id, &mut scratch.expected_pk_ids);
                                    }
                                    CompactPubkey::Raw(raw) => scratch.expected_pk_raws.push(raw),
                                }
                            }
                            14 => {
                                let pk = read_cpk_track(&mut r, &mut _nm).map_err(|e| {
                                    format!(
                                        "decode tx {} metadata for Frame 0 verify: {e}",
                                        tx.tx_index
                                    )
                                })?;
                                let _depth = read_u8(&mut r).map_err(|e| {
                                    format!(
                                        "decode tx {} metadata for Frame 0 verify: {e}",
                                        tx.tx_index
                                    )
                                })?;
                                match pk {
                                    CompactPubkey::Id(id) => {
                                        scratch.pk_dedup.insert(id, &mut scratch.expected_pk_ids);
                                    }
                                    CompactPubkey::Raw(raw) => scratch.expected_pk_raws.push(raw),
                                }
                            }
                            16 => {
                                let pk = read_cpk_track(&mut r, &mut _nm).map_err(|e| {
                                    format!(
                                        "decode tx {} metadata for Frame 0 verify: {e}",
                                        tx.tx_index
                                    )
                                })?;
                                let _used = read_u32_track(&mut r, &mut _nm).map_err(|e| {
                                    format!(
                                        "decode tx {} metadata for Frame 0 verify: {e}",
                                        tx.tx_index
                                    )
                                })?;
                                let _limit = read_u32_track(&mut r, &mut _nm).map_err(|e| {
                                    format!(
                                        "decode tx {} metadata for Frame 0 verify: {e}",
                                        tx.tx_index
                                    )
                                })?;
                                match pk {
                                    CompactPubkey::Id(id) => {
                                        scratch.pk_dedup.insert(id, &mut scratch.expected_pk_ids);
                                    }
                                    CompactPubkey::Raw(raw) => scratch.expected_pk_raws.push(raw),
                                }
                            }
                            20 | 21 | 22 | 23 | 30 => {
                                let pk = read_cpk_track(&mut r, &mut _nm).map_err(|e| {
                                    format!(
                                        "decode tx {} metadata for Frame 0 verify: {e}",
                                        tx.tx_index
                                    )
                                })?;
                                let _v = read_u32_track(&mut r, &mut _nm).map_err(|e| {
                                    format!(
                                        "decode tx {} metadata for Frame 0 verify: {e}",
                                        tx.tx_index
                                    )
                                })?;
                                match pk {
                                    CompactPubkey::Id(id) => {
                                        scratch.pk_dedup.insert(id, &mut scratch.expected_pk_ids);
                                    }
                                    CompactPubkey::Raw(raw) => scratch.expected_pk_raws.push(raw),
                                }
                            }
                            34 | 35 => {
                                if let Some(pk) =
                                    read_opt_cpk_track(&mut r, &mut _nm).map_err(|e| {
                                        format!(
                                            "decode tx {} metadata for Frame 0 verify: {e}",
                                            tx.tx_index
                                        )
                                    })?
                                {
                                    match pk {
                                        CompactPubkey::Id(id) => {
                                            scratch
                                                .pk_dedup
                                                .insert(id, &mut scratch.expected_pk_ids);
                                        }
                                        CompactPubkey::Raw(raw) => {
                                            scratch.expected_pk_raws.push(raw)
                                        }
                                    }
                                }
                            }
                            5 | 8 => {
                                if let Some(res) = try_skip_fast_program_log(&mut r, &mut _nm) {
                                    res.map_err(|e| {
                                        format!(
                                            "decode tx {} metadata for Frame 0 verify: {e}",
                                            tx.tx_index
                                        )
                                    })?;
                                    continue;
                                }
                                r = before;
                                let mut ev = <LogEvent as SchemaRead<ReadCfg>>::get(&mut r)
                                    .map_err(|e| {
                                        format!(
                                            "decode tx {} metadata for Frame 0 verify: {e}",
                                            tx.tx_index
                                        )
                                    })?;
                                ev.try_map_pubkeys_in_place(&mut |pk| {
                                    match pk {
                                        CompactPubkey::Id(id) => {
                                            scratch
                                                .pk_dedup
                                                .insert(id, &mut scratch.expected_pk_ids);
                                        }
                                        CompactPubkey::Raw(raw) => {
                                            scratch.expected_pk_raws.push(raw)
                                        }
                                    }
                                    Ok::<CompactPubkey, String>(pk)
                                })?;
                            }
                            7 => {
                                let pk = read_cpk_track(&mut r, &mut _nm).map_err(|e| {
                                    format!(
                                        "decode tx {} metadata for Frame 0 verify: {e}",
                                        tx.tx_index
                                    )
                                })?;
                                if let Some(res) = try_skip_fast_program_log(&mut r, &mut _nm) {
                                    res.map_err(|e| {
                                        format!(
                                            "decode tx {} metadata for Frame 0 verify: {e}",
                                            tx.tx_index
                                        )
                                    })?;
                                    match pk {
                                        CompactPubkey::Id(id) => {
                                            scratch
                                                .pk_dedup
                                                .insert(id, &mut scratch.expected_pk_ids);
                                        }
                                        CompactPubkey::Raw(raw) => {
                                            scratch.expected_pk_raws.push(raw)
                                        }
                                    }
                                    continue;
                                }
                                r = before;
                                let mut ev = <LogEvent as SchemaRead<ReadCfg>>::get(&mut r)
                                    .map_err(|e| {
                                        format!(
                                            "decode tx {} metadata for Frame 0 verify: {e}",
                                            tx.tx_index
                                        )
                                    })?;
                                ev.try_map_pubkeys_in_place(&mut |pk| {
                                    match pk {
                                        CompactPubkey::Id(id) => {
                                            scratch
                                                .pk_dedup
                                                .insert(id, &mut scratch.expected_pk_ids);
                                        }
                                        CompactPubkey::Raw(raw) => {
                                            scratch.expected_pk_raws.push(raw)
                                        }
                                    }
                                    Ok::<CompactPubkey, String>(pk)
                                })?;
                            }
                            0 => {
                                r = before;
                                let mut ev = <LogEvent as SchemaRead<ReadCfg>>::get(&mut r)
                                    .map_err(|e| {
                                        format!(
                                            "decode tx {} metadata for Frame 0 verify: {e}",
                                            tx.tx_index
                                        )
                                    })?;
                                ev.try_map_pubkeys_in_place(&mut |pk| {
                                    match pk {
                                        CompactPubkey::Id(id) => {
                                            scratch
                                                .pk_dedup
                                                .insert(id, &mut scratch.expected_pk_ids);
                                        }
                                        CompactPubkey::Raw(raw) => {
                                            scratch.expected_pk_raws.push(raw)
                                        }
                                    }
                                    Ok::<CompactPubkey, String>(pk)
                                })?;
                            }
                            other => {
                                return Err(format!(
                                    "decode tx {} metadata for Frame 0 verify: invalid LogEvent tag {other}",
                                    tx.tx_index
                                ));
                            }
                        }
                    }
                    let str_lens = read_seq_len_track::<u32>(&mut r, &mut _nm).map_err(|e| {
                        format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                    })?;
                    skip_n_varints(&mut r, str_lens).map_err(|e| {
                        format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                    })?;
                    let _str_bytes = read_byte_slice_track(&mut r, &mut _nm).map_err(|e| {
                        format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                    })?;
                    let arr_len = read_seq_len_track::<u32>(&mut r, &mut _nm).map_err(|e| {
                        format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                    })?;
                    skip_n_varints(&mut r, arr_len).map_err(|e| {
                        format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                    })?;
                    let chunk_len = read_seq_len_track::<u32>(&mut r, &mut _nm).map_err(|e| {
                        format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                    })?;
                    skip_n_varints(&mut r, chunk_len).map_err(|e| {
                        format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                    })?;
                    let _data_bytes = read_byte_slice_track(&mut r, &mut _nm).map_err(|e| {
                        format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                    })?;
                }
                t => {
                    return Err(format!(
                        "decode tx {} metadata for Frame 0 verify: invalid logs tag {t}",
                        tx.tx_index
                    ));
                }
            }

            // Pre & post token balances
            for _ in 0..2 {
                let tb_len =
                    read_seq_len_track::<CompactTokenBalance>(&mut r, &mut _nm).map_err(|e| {
                        format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                    })?;
                for _ in 0..tb_len {
                    let tb = read_token_balance_track(&mut r, &mut _nm).map_err(|e| {
                        format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                    })?;
                    if let Some(m) = tb.mint {
                        match m {
                            CompactPubkey::Id(id) => {
                                scratch.pk_dedup.insert(id, &mut scratch.expected_pk_ids);
                            }
                            CompactPubkey::Raw(raw) => scratch.expected_pk_raws.push(raw),
                        }
                        scratch.expected_mints.push((
                            cpk_key(m),
                            tb.program_id.map(cpk_key),
                            tb.decimals,
                        ));
                    }
                    if let Some(o) = tb.owner {
                        match o {
                            CompactPubkey::Id(id) => {
                                scratch.pk_dedup.insert(id, &mut scratch.expected_pk_ids);
                            }
                            CompactPubkey::Raw(raw) => scratch.expected_pk_raws.push(raw),
                        }
                    }
                    if let Some(p) = tb.program_id {
                        match p {
                            CompactPubkey::Id(id) => {
                                scratch.pk_dedup.insert(id, &mut scratch.expected_pk_ids);
                            }
                            CompactPubkey::Raw(raw) => scratch.expected_pk_raws.push(raw),
                        }
                    }
                }
            }

            // Tx rewards
            let rw_count = read_seq_len_track::<CompactReward>(&mut r, &mut _nm).map_err(|e| {
                format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
            })?;
            for _ in 0..rw_count {
                let pk = read_cpk_track(&mut r, &mut _nm).map_err(|e| {
                    format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                })?;
                match pk {
                    CompactPubkey::Id(id) => {
                        scratch.pk_dedup.insert(id, &mut scratch.expected_pk_ids);
                    }
                    CompactPubkey::Raw(raw) => scratch.expected_pk_raws.push(raw),
                }
                let _lamports = read_u64_track(&mut r, &mut _nm).map_err(|e| {
                    format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                })?;
                let _post_balance = read_u64_track(&mut r, &mut _nm).map_err(|e| {
                    format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                })?;
                let _reward_type = read_u32_track(&mut r, &mut _nm).map_err(|e| {
                    format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                })?;
                match read_u8(&mut r).map_err(|e| {
                    format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                })? {
                    0 => {}
                    1 => {
                        let _ = read_u8(&mut r).map_err(|e| {
                            format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                        })?;
                    }
                    2 => {
                        let v = read_u32_track(&mut r, &mut _nm).map_err(|e| {
                            format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                        })?;
                        if v > u32::from(u16::MAX) {
                            return Err(format!("reward commission_bps overflow {v}"));
                        }
                    }
                    3 => {
                        let _ = read_u8(&mut r).map_err(|e| {
                            format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                        })?;
                        let v = read_u32_track(&mut r, &mut _nm).map_err(|e| {
                            format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                        })?;
                        if v > u32::from(u16::MAX) {
                            return Err(format!("reward commission_bps overflow {v}"));
                        }
                    }
                    t => {
                        return Err(format!(
                            "decode tx {} metadata for Frame 0 verify: invalid reward commission tag {t}",
                            tx.tx_index
                        ));
                    }
                }
            }

            // Loaded writable & readonly addresses
            for _ in 0..2 {
                let l_len = read_seq_len_track::<CompactPubkey>(&mut r, &mut _nm).map_err(|e| {
                    format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                })?;
                for _ in 0..l_len {
                    let k = read_cpk_track(&mut r, &mut _nm).map_err(|e| {
                        format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                    })?;
                    match k {
                        CompactPubkey::Id(id) => {
                            scratch.pk_dedup.insert(id, &mut scratch.expected_pk_ids);
                        }
                        CompactPubkey::Raw(raw) => scratch.expected_pk_raws.push(raw),
                    }
                    scratch.all_keys.push(k);
                }
            }

            // Return data
            match read_u8(&mut r).map_err(|e| {
                format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
            })? {
                0 => {}
                1 => {
                    let pid = read_cpk_track(&mut r, &mut _nm).map_err(|e| {
                        format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                    })?;
                    match pid {
                        CompactPubkey::Id(id) => {
                            scratch.pk_dedup.insert(id, &mut scratch.expected_pk_ids);
                        }
                        CompactPubkey::Raw(raw) => scratch.expected_pk_raws.push(raw),
                    }
                    let _data = read_byte_slice_track(&mut r, &mut _nm).map_err(|e| {
                        format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                    })?;
                }
                t => {
                    return Err(format!(
                        "decode tx {} metadata for Frame 0 verify: invalid return_data tag {t}",
                        tx.tx_index
                    ));
                }
            }
            // Trailing CU / cost_units
            for _ in 0..2 {
                match read_u8(&mut r).map_err(|e| {
                    format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                })? {
                    0 => {}
                    1 => {
                        let _ = read_u64_track(&mut r, &mut _nm).map_err(|e| {
                            format!("decode tx {} metadata for Frame 0 verify: {e}", tx.tx_index)
                        })?;
                    }
                    t => {
                        return Err(format!(
                            "decode tx {} metadata for Frame 0 verify: invalid trailing u64 Option tag {t}",
                            tx.tx_index
                        ));
                    }
                }
            }
            if !r.is_empty() {
                return Err(format!(
                    "decode tx {} metadata for Frame 0 verify: trailing {} bytes",
                    tx.tx_index,
                    r.len()
                ));
            }
        }

        if !is_raw_tx {
            for &p_idx in &scratch.outer_prog_idxs {
                if let Some(&pk) = scratch.all_keys.get(usize::from(p_idx)) {
                    match pk {
                        CompactPubkey::Id(id) => {
                            scratch
                                .prog_dedup
                                .insert(id, &mut scratch.expected_prog_ids);
                        }
                        CompactPubkey::Raw(raw) => scratch.expected_prog_raws.push(raw),
                    }
                }
            }
            for &p_idx in &scratch.inner_prog_idxs {
                if let Some(&pk) = scratch.all_keys.get(p_idx as usize) {
                    match pk {
                        CompactPubkey::Id(id) => {
                            scratch
                                .prog_dedup
                                .insert(id, &mut scratch.expected_prog_ids);
                        }
                        CompactPubkey::Raw(raw) => scratch.expected_prog_raws.push(raw),
                    }
                }
            }
        }
    }

    scratch.expected_pk_ids.sort_unstable();
    if frame0.block_pubkey_ids != scratch.expected_pk_ids {
        return Err(format!(
            "slot {} Frame 0 block_pubkey_ids mismatch (f0 len={}, rebuilt len={})",
            block.header.slot,
            frame0.block_pubkey_ids.len(),
            scratch.expected_pk_ids.len()
        ));
    }
    if !scratch.expected_pk_raws.is_empty() {
        scratch.expected_pk_raws.sort_unstable();
        scratch.expected_pk_raws.dedup();
    }
    if frame0.block_pubkey_raws != scratch.expected_pk_raws {
        return Err(format!(
            "slot {} Frame 0 block_pubkey_raws mismatch (f0 len={}, rebuilt len={})",
            block.header.slot,
            frame0.block_pubkey_raws.len(),
            scratch.expected_pk_raws.len()
        ));
    }
    if is_v5 {
        if !scratch.expected_rew_pk_ids.is_empty() {
            let pk_dedup = &scratch.pk_dedup;
            scratch
                .expected_rew_pk_ids
                .retain(|id| !pk_dedup.contains(*id));
            scratch.expected_rew_pk_ids.sort_unstable();
        }
        if frame0.reward_only_pubkey_ids != scratch.expected_rew_pk_ids {
            return Err(format!(
                "slot {} Frame 0 reward_only_pubkey_ids mismatch (f0 len={}, rebuilt len={})",
                block.header.slot,
                frame0.reward_only_pubkey_ids.len(),
                scratch.expected_rew_pk_ids.len()
            ));
        }
        if !scratch.expected_rew_pk_raws.is_empty() {
            scratch.expected_rew_pk_raws.sort_unstable();
            scratch.expected_rew_pk_raws.dedup();
            let pk_raws = &scratch.expected_pk_raws;
            scratch
                .expected_rew_pk_raws
                .retain(|raw| pk_raws.binary_search(raw).is_err());
        }
        if frame0.reward_only_pubkey_raws != scratch.expected_rew_pk_raws {
            return Err(format!(
                "slot {} Frame 0 reward_only_pubkey_raws mismatch (f0 len={}, rebuilt len={})",
                block.header.slot,
                frame0.reward_only_pubkey_raws.len(),
                scratch.expected_rew_pk_raws.len()
            ));
        }
    } else if !frame0.reward_only_pubkey_ids.is_empty()
        || !frame0.reward_only_pubkey_raws.is_empty()
    {
        return Err(format!(
            "slot {} pre-v5 Frame 0 has unexpected reward_only_pubkey entries",
            block.header.slot
        ));
    }
    scratch.expected_prog_ids.sort_unstable();
    if frame0.block_program_ids != scratch.expected_prog_ids {
        return Err(format!(
            "slot {} Frame 0 block_program_ids mismatch (f0 len={}, rebuilt len={})",
            block.header.slot,
            frame0.block_program_ids.len(),
            scratch.expected_prog_ids.len()
        ));
    }
    if !scratch.expected_prog_raws.is_empty() {
        scratch.expected_prog_raws.sort_unstable();
        scratch.expected_prog_raws.dedup();
    }
    if frame0.block_program_raws != scratch.expected_prog_raws {
        return Err(format!(
            "slot {} Frame 0 block_program_raws mismatch (f0 len={}, rebuilt len={})",
            block.header.slot,
            frame0.block_program_raws.len(),
            scratch.expected_prog_raws.len()
        ));
    }

    if !scratch.expected_mints.is_empty() {
        scratch.expected_mints.sort_unstable();
        scratch.expected_mints.dedup();
    }
    scratch.f0_mints.reserve(frame0.block_mints.len());
    for m in &frame0.block_mints {
        let mint_epoch = frame0.resolve_tx_local_cpk(m.mint)?;
        let prog_epoch = match m.program_id {
            Some(p) => Some(frame0.resolve_tx_local_cpk(p)?),
            None => None,
        };
        scratch
            .f0_mints
            .push((cpk_key(mint_epoch), prog_epoch.map(cpk_key), m.decimals));
    }
    scratch.f0_mints.sort_unstable();
    for w in scratch.f0_mints.windows(2) {
        if w[0] == w[1] {
            return Err(format!(
                "slot {} Frame 0 block_mints contains duplicate {:?}",
                block.header.slot, w[0]
            ));
        }
    }
    if scratch.f0_mints != scratch.expected_mints {
        return Err(format!(
            "slot {} Frame 0 block_mints mismatch (f0 len={}, rebuilt len={})",
            block.header.slot,
            scratch.f0_mints.len(),
            scratch.expected_mints.len()
        ));
    }
    // `N10`: verify `block_blockhash_ids` and `block_vote_refs` match the decoded messages!
    if !scratch.expected_bh_ids.is_empty() {
        scratch.expected_bh_ids.sort_unstable();
        scratch.expected_bh_ids.dedup();
    }
    if frame0.block_blockhash_ids != scratch.expected_bh_ids {
        return Err(format!(
            "slot {} Frame 0 block_blockhash_ids mismatch (f0 len={}, rebuilt len={})",
            block.header.slot,
            frame0.block_blockhash_ids.len(),
            scratch.expected_bh_ids.len()
        ));
    }
    scratch
        .expected_vote_refs_vec
        .extend(
            scratch
                .expected_vote_refs
                .iter()
                .map(|(&block_id, &presence_mask)| CompactVoteRef {
                    block_id,
                    presence_mask,
                }),
        );
    scratch
        .expected_vote_refs_vec
        .sort_unstable_by_key(|v| v.block_id);
    if frame0.block_vote_refs != scratch.expected_vote_refs_vec {
        return Err(format!(
            "slot {} Frame 0 block_vote_refs mismatch (f0 len={}, rebuilt len={})",
            block.header.slot,
            frame0.block_vote_refs.len(),
            scratch.expected_vote_refs_vec.len()
        ));
    }
    Ok(())
}

/// Independent verifier that rebuilds Frame 0's `block_pubkey_ids`/`raws`,
/// `block_program_ids`/`raws`, and `block_mints` directly from a decoded [`ArchiveV2HotBlockBlob`]
/// and asserts exact set equality against `frame0`.
pub fn verify_v3_frame0_filters_against_block(
    frame0: &ArchiveV3Frame0Header,
    block: &ArchiveV2HotBlockBlob,
) -> Result<(), String> {
    let mut scratch = V3Frame0VerifyScratch::default();
    verify_v3_frame0_filters_against_block_with_scratch(frame0, block, &mut scratch)
}

#[inline(always)]
fn read_i32_strict(r: &mut &[u8]) -> Result<i32, String> {
    let u = read_u32(r)?;
    Ok(((u >> 1) as i32) ^ (-((u & 1) as i32)))
}

#[inline(always)]
fn read_byte_slice_strict<'a>(r: &mut &'a [u8]) -> Result<&'a [u8], String> {
    let len = read_u32(r)? as usize;
    read_slice(r, len)
}

#[inline(always)]
fn cpk_equal_remapped(sr: &mut &[u8], dr: &mut &[u8], remap: V3PubkeyRemap<'_>) -> bool {
    cpk_equal_remapped_dst(sr, dr, remap).is_some()
}

#[inline(always)]
fn cpk_equal_remapped_dst(
    sr: &mut &[u8],
    dr: &mut &[u8],
    remap: V3PubkeyRemap<'_>,
) -> Option<CompactPubkey> {
    let mut snm = false;
    let spk = read_cpk_track(sr, &mut snm).ok()?;
    let dpk = read_cpk(dr).ok()?;
    (remap.remap(spk).ok() == Some(dpk)).then_some(dpk)
}

#[inline(always)]
fn opt_cpk_equal_remapped(sr: &mut &[u8], dr: &mut &[u8], remap: V3PubkeyRemap<'_>) -> bool {
    let mut snm = false;
    let Ok(spk) = read_opt_cpk_track(sr, &mut snm) else {
        return false;
    };
    let Ok(dtag) = read_u8(dr) else {
        return false;
    };
    match (spk, dtag) {
        (None, 0) => true,
        (Some(s), 1) => {
            let Ok(d) = read_cpk(dr) else {
                return false;
            };
            remap.remap(s).ok() == Some(d)
        }
        _ => false,
    }
}

/// Zero-allocation wire comparator proving `dmsg` (canonical decoded V3 message) equals `smsg`
/// (source V2 message) after pubkey remapping and non-negative `recent_blockhash` shifting.
/// Returns `Some(has_compact_vote)` when proven byte-identical (Legacy, V0, and V1), or `None` on
/// any mismatch or non-minimal raw region so callers fall back to full owned normalization.
pub fn wire_message_equal_with_remap_and_bh_shift(
    smsg: &[u8],
    dmsg: &[u8],
    bh_shift: i32,
    remap: V3PubkeyRemap<'_>,
) -> Option<bool> {
    let mut unused = Vec::new();
    wire_message_equal_with_remap_and_bh_shift_ex(smsg, dmsg, bh_shift, remap, None, &mut unused)
}

/// Extended zero-allocation wire comparator that additionally verifies `F2` / `S3` bijective
/// `Raw -> ComputeBudget / System / Vote*` instruction compaction (`N2`) by rendering each
/// decoded typed instruction back to Solana wire bytes via the production renderer
/// [`crate::v2::render_canonical_wincode_hot_instruction_into`] and comparing against `s_raw`!
///
/// `ix_scratch` is reused across calls so zero heap allocations occur on the hot path.
pub fn wire_message_equal_with_remap_and_bh_shift_ex(
    smsg: &[u8],
    dmsg: &[u8],
    bh_shift: i32,
    remap: V3PubkeyRemap<'_>,
    compact_ix_pks: Option<V3CompactIxProgramKeys>,
    ix_scratch: &mut Vec<u8>,
) -> Option<bool> {
    wire_message_equal_with_remap_bh_shift_and_votes(
        smsg,
        dmsg,
        bh_shift,
        remap,
        compact_ix_pks,
        None,
        None,
        ix_scratch,
    )
}

/// Full wire comparator supporting `N2` production rendering AND `G1` canonical `vote_hash_registry`
/// reference comparison (resolving `VoteHashRef::Block(id)` on both source and destination sides!).
#[allow(clippy::too_many_arguments)]
pub fn wire_message_equal_with_remap_bh_shift_and_votes(
    smsg: &[u8],
    dmsg: &[u8],
    bh_shift: i32,
    remap: V3PubkeyRemap<'_>,
    compact_ix_pks: Option<V3CompactIxProgramKeys>,
    src_vote_rows: Option<&[(Option<[u8; 32]>, Option<[u8; 32]>)]>,
    dst_vote_rows: Option<&[(Option<[u8; 32]>, Option<[u8; 32]>)]>,
    ix_scratch: &mut Vec<u8>,
) -> Option<bool> {
    let mut sr = smsg;
    let mut dr = dmsg;
    let mut snm = false;
    let (Ok(sv), Ok(dv)) = (read_u32_track(&mut sr, &mut snm), read_u32(&mut dr)) else {
        return None;
    };
    if sv != dv || sv > 2 {
        return None;
    }
    if sr.len() < 3 || dr.len() < 3 || sr[..3] != dr[..3] {
        return None;
    }
    sr = &sr[3..];
    dr = &dr[3..];
    if sv == 2 {
        // V1 messages carry `CompactTransactionConfig` (zero pubkeys, pure Option<u64/u32> fields).
        let cfg_start = sr;
        if <CompactTransactionConfig as SchemaRead<StrictCfg>>::get(&mut sr).is_err() {
            return None;
        }
        let cfg_len = cfg_start.len() - sr.len();
        if dr.len() < cfg_len || cfg_start[..cfg_len] != dr[..cfg_len] {
            return None;
        }
        dr = &dr[cfg_len..];
    }
    let (Ok(sk_len), Ok(dk_len)) = (read_u32_track(&mut sr, &mut snm), read_u32(&mut dr)) else {
        return None;
    };
    if sk_len != dk_len {
        return None;
    }
    let active_pks = compact_ix_pks.filter(|p| p.any_present());
    let mut acct_prog_kind = [0u8; 256];
    let tracked_keys = (sk_len as usize).min(256);
    if let Some(pks) = active_pks {
        for i in 0..sk_len as usize {
            let dpk = cpk_equal_remapped_dst(&mut sr, &mut dr, remap)?;
            if i < tracked_keys {
                acct_prog_kind[i] = if pks.compute_budget == Some(dpk) {
                    1
                } else if pks.system == Some(dpk) {
                    2
                } else if pks.vote == Some(dpk) {
                    3
                } else {
                    0
                };
            }
        }
    } else {
        for _ in 0..sk_len {
            if !cpk_equal_remapped(&mut sr, &mut dr, remap) {
                return None;
            }
        }
    }
    let (Ok(sbh_tag), Ok(dbh_tag)) = (read_u32_track(&mut sr, &mut snm), read_u32(&mut dr)) else {
        return None;
    };
    if sbh_tag != dbh_tag {
        return None;
    }
    match sbh_tag {
        0 => {
            let (Ok(sid), Ok(did)) = (read_i32_track(&mut sr, &mut snm), read_i32_strict(&mut dr))
            else {
                return None;
            };
            let expected_id = if sid >= 0 { sid + bh_shift } else { sid };
            if did != expected_id {
                return None;
            }
        }
        1 => {
            if sr.len() < 32 || dr.len() < 32 || sr[..32] != dr[..32] {
                return None;
            }
            sr = &sr[32..];
            dr = &dr[32..];
        }
        _ => return None,
    }
    let mut has_compact_vote = false;
    if active_pks.is_none() && src_vote_rows.is_none() && dst_vote_rows.is_none() {
        // Fast path: walk instructions on `sr` to detect `has_compact_vote` and measure `ix_bytes`
        // for a single memcmp!
        let ix_start = sr;
        let Ok(ix_count) = read_seq_len_track::<u8>(&mut sr, &mut snm) else {
            return None;
        };
        for _ in 0..ix_count {
            if read_u8(&mut sr).is_err() {
                return None;
            }
            if read_byte_slice_track(&mut sr, &mut snm).is_err() {
                return None;
            }
            let Ok(data_tag) = read_u32_track(&mut sr, &mut snm) else {
                return None;
            };
            let ok = match data_tag {
                0 | 1 | 2 => read_byte_slice_track(&mut sr, &mut snm).is_ok(),
                3 => skip_compute_budget(&mut sr, &mut snm).is_ok(),
                4 => skip_system_instruction(&mut sr, &mut snm).is_ok(),
                5 => {
                    has_compact_vote = true;
                    skip_vote_state_update(&mut sr, &mut snm).is_ok()
                }
                6 | 7 => {
                    has_compact_vote = true;
                    skip_vote_state_update(&mut sr, &mut snm).is_ok()
                        && read_vote_hash_ref(&mut sr, &mut snm).is_ok()
                }
                8 => {
                    has_compact_vote = true;
                    skip_vote_state_update(&mut sr, &mut snm).is_ok()
                        && read_vote_hash_ref(&mut sr, &mut snm).is_ok()
                        && read_vote_hash_ref(&mut sr, &mut snm).is_ok()
                }
                _ => false,
            };
            if !ok {
                return None;
            }
        }
        let ix_bytes = ix_start.len() - sr.len();
        if dr.len() < ix_bytes || ix_start[..ix_bytes] != dr[..ix_bytes] {
            return None;
        }
        dr = &dr[ix_bytes..];
    } else {
        // Lockstep instruction comparator allowing bijective `Raw` -> typed `ComputeBudget` (3),
        // `System` (4), or canonical `Vote` (`5..=8`) normalization when program ID matches.
        let Ok(s_ix_count) = read_seq_len_track::<u8>(&mut sr, &mut snm) else {
            return None;
        };
        let Ok(d_ix_count) = read_u32(&mut dr) else {
            return None;
        };
        if s_ix_count != d_ix_count as usize {
            return None;
        }
        let mut dnm = false;
        for _ in 0..s_ix_count {
            let s_prog = read_u8(&mut sr).ok()?;
            let d_prog = read_u8(&mut dr).ok()?;
            if s_prog != d_prog {
                return None;
            }
            let s_accts = read_byte_slice_track(&mut sr, &mut snm).ok()?;
            let d_accts = read_byte_slice_strict(&mut dr).ok()?;
            if s_accts != d_accts {
                return None;
            }
            let s_data_start = sr;
            let d_data_start = dr;
            let s_tag = read_u32_track(&mut sr, &mut snm).ok()?;
            let d_tag = read_u32(&mut dr).ok()?;
            if s_tag == d_tag {
                let s_ok = match s_tag {
                    0 | 1 | 2 => read_byte_slice_track(&mut sr, &mut snm).is_ok(),
                    3 => skip_compute_budget(&mut sr, &mut snm).is_ok(),
                    4 => skip_system_instruction(&mut sr, &mut snm).is_ok(),
                    5 => {
                        has_compact_vote = true;
                        skip_vote_state_update(&mut sr, &mut snm).is_ok()
                    }
                    6 | 7 => {
                        has_compact_vote = true;
                        skip_vote_state_update(&mut sr, &mut snm).is_ok()
                            && read_vote_hash_ref(&mut sr, &mut snm).is_ok()
                    }
                    8 => {
                        has_compact_vote = true;
                        skip_vote_state_update(&mut sr, &mut snm).is_ok()
                            && read_vote_hash_ref(&mut sr, &mut snm).is_ok()
                            && read_vote_hash_ref(&mut sr, &mut snm).is_ok()
                    }
                    _ => false,
                };
                if !s_ok {
                    return None;
                }
                let s_len = s_data_start.len() - sr.len();
                if d_data_start.len() >= s_len && s_data_start[..s_len] == d_data_start[..s_len] {
                    dr = &d_data_start[s_len..];
                } else if (5..=8).contains(&s_tag)
                    && (src_vote_rows.is_some() || dst_vote_rows.is_some())
                {
                    // `G1` point 5: vote hashes may differ in representation (`Raw` vs `Block(id)`)
                    // — advance `dr` across the decoded vote ix, render BOTH sides through the
                    // production renderer resolving each side's vote hash registry, and compare!
                    let mut dnm2 = false;
                    let d_ok = match d_tag {
                        5 => skip_vote_state_update(&mut dr, &mut dnm2).is_ok(),
                        6 | 7 => {
                            skip_vote_state_update(&mut dr, &mut dnm2).is_ok()
                                && read_vote_hash_ref(&mut dr, &mut dnm2).is_ok()
                        }
                        8 => {
                            skip_vote_state_update(&mut dr, &mut dnm2).is_ok()
                                && read_vote_hash_ref(&mut dr, &mut dnm2).is_ok()
                                && read_vote_hash_ref(&mut dr, &mut dnm2).is_ok()
                        }
                        _ => false,
                    };
                    if !d_ok || dnm2 {
                        return None;
                    }
                    let s_bytes = &s_data_start[..s_len];
                    let d_bytes = &d_data_start[..d_data_start.len() - dr.len()];
                    ix_scratch.clear();
                    crate::v2::render_canonical_wincode_hot_instruction_into(
                        s_bytes,
                        |bid, slot| {
                            let row = src_vote_rows.ok_or(())?.get(bid as usize).ok_or(())?;
                            match slot {
                                crate::v2::CanonicalVoteHashSlot::Bank => row.0,
                                crate::v2::CanonicalVoteHashSlot::BlockId => row.1,
                                crate::v2::CanonicalVoteHashSlot::AuxSwitch => None,
                            }
                            .ok_or(())
                        },
                        ix_scratch,
                    )
                    .ok()?;
                    let s_rendered_len = ix_scratch.len();
                    crate::v2::render_canonical_wincode_hot_instruction_into(
                        d_bytes,
                        |bid, slot| {
                            let row = dst_vote_rows.ok_or(())?.get(bid as usize).ok_or(())?;
                            match slot {
                                crate::v2::CanonicalVoteHashSlot::Bank => row.0,
                                crate::v2::CanonicalVoteHashSlot::BlockId => row.1,
                                crate::v2::CanonicalVoteHashSlot::AuxSwitch => None,
                            }
                            .ok_or(())
                        },
                        ix_scratch,
                    )
                    .ok()?;
                    if ix_scratch[..s_rendered_len] != ix_scratch[s_rendered_len..] {
                        return None;
                    }
                } else {
                    return None;
                }
            } else if s_tag == 0 && (3..=8).contains(&d_tag) {
                let s_raw = read_byte_slice_track(&mut sr, &mut snm).ok()?;
                let d_ok = match d_tag {
                    3 => skip_compute_budget(&mut dr, &mut dnm).is_ok(),
                    4 => skip_system_instruction(&mut dr, &mut dnm).is_ok(),
                    5 => skip_vote_state_update(&mut dr, &mut dnm).is_ok(),
                    6 | 7 => {
                        skip_vote_state_update(&mut dr, &mut dnm).is_ok()
                            && read_vote_hash_ref(&mut dr, &mut dnm).is_ok()
                    }
                    8 => {
                        skip_vote_state_update(&mut dr, &mut dnm).is_ok()
                            && read_vote_hash_ref(&mut dr, &mut dnm).is_ok()
                            && read_vote_hash_ref(&mut dr, &mut dnm).is_ok()
                    }
                    _ => false,
                };
                if !d_ok || dnm {
                    return None;
                }
                let d_data_bytes = &d_data_start[..d_data_start.len() - dr.len()];
                let prog_kind = if usize::from(s_prog) < tracked_keys {
                    acct_prog_kind[usize::from(s_prog)]
                } else {
                    0
                };
                let expected_prog = match (prog_kind, d_tag) {
                    (1, 3) | (2, 4) => true,
                    (3, 5..=8) => {
                        has_compact_vote = true;
                        true
                    }
                    _ => false,
                };
                if !expected_prog {
                    return None;
                }
                // `N2` + `G1` point 5: render the decoded typed instruction back to on-chain wire
                // bytes using the production renderer (resolving `VoteHashRef::Block(id)` against
                // `dst_vote_rows`) and assert byte-for-byte equality with raw source `s_raw`!
                ix_scratch.clear();
                crate::v2::render_canonical_wincode_hot_instruction_into(
                    d_data_bytes,
                    |bid, slot| {
                        let row = dst_vote_rows.ok_or(())?.get(bid as usize).ok_or(())?;
                        match slot {
                            crate::v2::CanonicalVoteHashSlot::Bank => row.0,
                            crate::v2::CanonicalVoteHashSlot::BlockId => row.1,
                            crate::v2::CanonicalVoteHashSlot::AuxSwitch => None,
                        }
                        .ok_or(())
                    },
                    ix_scratch,
                )
                .ok()?;
                if ix_scratch.as_slice() != s_raw {
                    return None;
                }
            } else {
                return None;
            }
        }
    }

    if sv == 0 || sv == 2 {
        return (sr.is_empty() && dr.is_empty()).then_some(has_compact_vote);
    }

    // V0 address_table_lookups: compare remapped account_key + raw writable/readonly index slices.
    let (Ok(sl_len), Ok(dl_len)) = (read_u32_track(&mut sr, &mut snm), read_u32(&mut dr)) else {
        return None;
    };
    if sl_len != dl_len {
        return None;
    }
    for _ in 0..sl_len {
        if !cpk_equal_remapped(&mut sr, &mut dr, remap) {
            return None;
        }
        let (Ok(sw), Ok(dw)) = (
            read_byte_slice_track(&mut sr, &mut snm),
            read_byte_slice_strict(&mut dr),
        ) else {
            return None;
        };
        if sw != dw {
            return None;
        }
        let (Ok(sro), Ok(dro)) = (
            read_byte_slice_track(&mut sr, &mut snm),
            read_byte_slice_strict(&mut dr),
        ) else {
            return None;
        };
        if sro != dro {
            return None;
        }
    }
    (sr.is_empty() && dr.is_empty()).then_some(has_compact_vote)
}

/// Zero-allocation wire comparator proving `dmeta` (canonical decoded V3 `CompactMetaV1`) equals
/// `smeta` (source V2 `CompactMetaV1`) after pubkey remapping. Returns `false` on any mismatch or
/// non-minimal raw prefix so callers fall back to full owned normalization + assertion.
pub fn wire_metadata_equal_with_remap(
    smeta: &[u8],
    dmeta: &[u8],
    remap: V3PubkeyRemap<'_>,
) -> bool {
    let mut sr = smeta;
    let mut dr = dmeta;
    let mut snm = false;

    // 1..5: err, fee, pre_balances, post_balances, inner_instructions contain ZERO pubkeys -> one memcmp!
    match read_u8(&mut sr) {
        Ok(0) => {}
        Ok(1) => {
            if skip_compact_tx_error(&mut sr, &mut snm).is_err() {
                return false;
            }
        }
        _ => return false,
    }
    if skip_varint(&mut sr).is_err() {
        return false;
    }
    let Ok(pre_len) = read_seq_len_track::<u64>(&mut sr, &mut snm) else {
        return false;
    };
    if skip_n_varints(&mut sr, pre_len).is_err() {
        return false;
    }
    let Ok(post_len) = read_seq_len_track::<u64>(&mut sr, &mut snm) else {
        return false;
    };
    if skip_n_varints(&mut sr, post_len).is_err() {
        return false;
    }
    if skip_inner_instructions(&mut sr, &mut snm, None).is_err() {
        return false;
    }
    let prefix_len = smeta.len() - sr.len();
    if dr.len() < prefix_len || smeta[..prefix_len] != dr[..prefix_len] {
        return false;
    }
    dr = &dr[prefix_len..];

    // 6: logs
    let (Ok(slog_tag), Ok(dlog_tag)) = (read_u8(&mut sr), read_u8(&mut dr)) else {
        return false;
    };
    if slog_tag != dlog_tag {
        return false;
    }
    match slog_tag {
        0 => {}
        1 => {
            let (Ok(sev_count), Ok(dev_count)) =
                (read_u32_track(&mut sr, &mut snm), read_u32(&mut dr))
            else {
                return false;
            };
            if sev_count != dev_count {
                return false;
            }
            for _ in 0..sev_count {
                let s_before = sr;
                let d_before = dr;
                let (Ok(stag), Ok(dtag)) = (read_u32_track(&mut sr, &mut snm), read_u32(&mut dr))
                else {
                    return false;
                };
                if stag != dtag {
                    return false;
                }
                match stag {
                    1 | 2 | 9 | 10 | 11 | 12 | 13 | 38 | 39 | 43 => {}
                    6 | 28 | 29 | 31 | 32 | 33 | 36 | 37 | 44 | 45 => {
                        let (Ok(sv), Ok(dv)) =
                            (read_u32_track(&mut sr, &mut snm), read_u32(&mut dr))
                        else {
                            return false;
                        };
                        if sv != dv {
                            return false;
                        }
                    }
                    17 => {
                        let (Ok(sa), Ok(da), Ok(sb), Ok(db)) = (
                            read_u32_track(&mut sr, &mut snm),
                            read_u32(&mut dr),
                            read_u32_track(&mut sr, &mut snm),
                            read_u32(&mut dr),
                        ) else {
                            return false;
                        };
                        if sa != da || sb != db {
                            return false;
                        }
                    }
                    3 | 4 | 15 | 18 | 19 | 24 | 25 | 26 | 27 | 40 | 41 | 42 => {
                        if !cpk_equal_remapped(&mut sr, &mut dr, remap) {
                            return false;
                        }
                    }
                    14 => {
                        if !cpk_equal_remapped(&mut sr, &mut dr, remap) {
                            return false;
                        }
                        if read_u8(&mut sr).ok() != read_u8(&mut dr).ok() {
                            return false;
                        }
                    }
                    16 => {
                        if !cpk_equal_remapped(&mut sr, &mut dr, remap) {
                            return false;
                        }
                        let (Ok(su), Ok(du), Ok(sl), Ok(dl)) = (
                            read_u32_track(&mut sr, &mut snm),
                            read_u32(&mut dr),
                            read_u32_track(&mut sr, &mut snm),
                            read_u32(&mut dr),
                        ) else {
                            return false;
                        };
                        if su != du || sl != dl {
                            return false;
                        }
                    }
                    20 | 21 | 22 | 23 | 30 => {
                        if !cpk_equal_remapped(&mut sr, &mut dr, remap) {
                            return false;
                        }
                        let (Ok(sv), Ok(dv)) =
                            (read_u32_track(&mut sr, &mut snm), read_u32(&mut dr))
                        else {
                            return false;
                        };
                        if sv != dv {
                            return false;
                        }
                    }
                    34 | 35 => {
                        if !opt_cpk_equal_remapped(&mut sr, &mut dr, remap) {
                            return false;
                        }
                    }
                    5 | 8 => {
                        let s_body = sr;
                        if let Some(Ok(())) = try_skip_fast_program_log(&mut sr, &mut snm) {
                            let body_len = s_body.len() - sr.len();
                            if dr.len() < body_len || s_body[..body_len] != dr[..body_len] {
                                return false;
                            }
                            dr = &dr[body_len..];
                            continue;
                        }
                        sr = s_before;
                        dr = d_before;
                        let Ok(mut sev) = <LogEvent as SchemaRead<ReadCfg>>::get(&mut sr) else {
                            return false;
                        };
                        if sev
                            .try_map_pubkeys_in_place(&mut |pk| remap.remap(pk))
                            .is_err()
                        {
                            return false;
                        }
                        let Ok(enc_sev) = wincode::config::serialize(&sev, wincode_leb128_config())
                        else {
                            return false;
                        };
                        if dr.len() < enc_sev.len() || dr[..enc_sev.len()] != enc_sev[..] {
                            return false;
                        }
                        dr = &dr[enc_sev.len()..];
                    }
                    7 => {
                        if !cpk_equal_remapped(&mut sr, &mut dr, remap) {
                            return false;
                        }
                        let s_body = sr;
                        if let Some(Ok(())) = try_skip_fast_program_log(&mut sr, &mut snm) {
                            let body_len = s_body.len() - sr.len();
                            if dr.len() < body_len || s_body[..body_len] != dr[..body_len] {
                                return false;
                            }
                            dr = &dr[body_len..];
                            continue;
                        }
                        sr = s_before;
                        dr = d_before;
                        let Ok(mut sev) = <LogEvent as SchemaRead<ReadCfg>>::get(&mut sr) else {
                            return false;
                        };
                        if sev
                            .try_map_pubkeys_in_place(&mut |pk| remap.remap(pk))
                            .is_err()
                        {
                            return false;
                        }
                        let Ok(enc_sev) = wincode::config::serialize(&sev, wincode_leb128_config())
                        else {
                            return false;
                        };
                        if dr.len() < enc_sev.len() || dr[..enc_sev.len()] != enc_sev[..] {
                            return false;
                        }
                        dr = &dr[enc_sev.len()..];
                    }
                    0 => {
                        sr = s_before;
                        dr = d_before;
                        let Ok(mut sev) = <LogEvent as SchemaRead<ReadCfg>>::get(&mut sr) else {
                            return false;
                        };
                        if sev
                            .try_map_pubkeys_in_place(&mut |pk| remap.remap(pk))
                            .is_err()
                        {
                            return false;
                        }
                        let Ok(enc_sev) = wincode::config::serialize(&sev, wincode_leb128_config())
                        else {
                            return false;
                        };
                        if dr.len() < enc_sev.len() || dr[..enc_sev.len()] != enc_sev[..] {
                            return false;
                        }
                        dr = &dr[enc_sev.len()..];
                    }
                    _ => return false,
                }
            }
            // StringTable + DataTable contain ZERO pubkeys -> measure and memcmp!
            let tables_start = sr;
            let Ok(str_lens) = read_seq_len_track::<u32>(&mut sr, &mut snm) else {
                return false;
            };
            if skip_n_varints(&mut sr, str_lens).is_err()
                || read_byte_slice_track(&mut sr, &mut snm).is_err()
            {
                return false;
            }
            let Ok(arr_len) = read_seq_len_track::<u32>(&mut sr, &mut snm) else {
                return false;
            };
            if skip_n_varints(&mut sr, arr_len).is_err() {
                return false;
            }
            let Ok(chunk_len) = read_seq_len_track::<u32>(&mut sr, &mut snm) else {
                return false;
            };
            if skip_n_varints(&mut sr, chunk_len).is_err()
                || read_byte_slice_track(&mut sr, &mut snm).is_err()
            {
                return false;
            }
            let tables_len = tables_start.len() - sr.len();
            if dr.len() < tables_len || tables_start[..tables_len] != dr[..tables_len] {
                return false;
            }
            dr = &dr[tables_len..];
        }
        _ => return false,
    }

    // 7 & 8: pre_token_balances, post_token_balances
    for _ in 0..2 {
        let (Ok(slen), Ok(dlen)) = (read_u32_track(&mut sr, &mut snm), read_u32(&mut dr)) else {
            return false;
        };
        if slen != dlen {
            return false;
        }
        for _ in 0..slen {
            let (Ok(sa), Ok(da)) = (read_u32_track(&mut sr, &mut snm), read_u32(&mut dr)) else {
                return false;
            };
            if sa != da
                || !opt_cpk_equal_remapped(&mut sr, &mut dr, remap)
                || !opt_cpk_equal_remapped(&mut sr, &mut dr, remap)
                || !opt_cpk_equal_remapped(&mut sr, &mut dr, remap)
            {
                return false;
            }
            let (Ok(samt), Ok(damt)) = (read_u64_track(&mut sr, &mut snm), read_u64(&mut dr))
            else {
                return false;
            };
            if samt != damt || read_u8(&mut sr).ok() != read_u8(&mut dr).ok() {
                return false;
            }
        }
    }

    // 9: rewards
    let (Ok(srw_len), Ok(drw_len)) = (read_u32_track(&mut sr, &mut snm), read_u32(&mut dr)) else {
        return false;
    };
    if srw_len != drw_len {
        return false;
    }
    for _ in 0..srw_len {
        if !cpk_equal_remapped(&mut sr, &mut dr, remap) {
            return false;
        }
        let s_rest = sr;
        if read_u64_track(&mut sr, &mut snm).is_err()
            || read_u64_track(&mut sr, &mut snm).is_err()
            || read_u32_track(&mut sr, &mut snm).is_err()
        {
            return false;
        }
        let comm_ok = match read_u8(&mut sr) {
            Ok(0) => true,
            Ok(1) => read_u8(&mut sr).is_ok(),
            Ok(2) => matches!(read_u32_track(&mut sr, &mut snm), Ok(v) if v <= u32::from(u16::MAX)),
            Ok(3) => {
                read_u8(&mut sr).is_ok()
                    && matches!(read_u32_track(&mut sr, &mut snm), Ok(v) if v <= u32::from(u16::MAX))
            }
            _ => false,
        };
        if !comm_ok {
            return false;
        }
        let rest_len = s_rest.len() - sr.len();
        if dr.len() < rest_len || s_rest[..rest_len] != dr[..rest_len] {
            return false;
        }
        dr = &dr[rest_len..];
    }

    // 10 & 11: loaded_writable_addresses, loaded_readonly_addresses
    for _ in 0..2 {
        let (Ok(slen), Ok(dlen)) = (read_u32_track(&mut sr, &mut snm), read_u32(&mut dr)) else {
            return false;
        };
        if slen != dlen {
            return false;
        }
        for _ in 0..slen {
            if !cpk_equal_remapped(&mut sr, &mut dr, remap) {
                return false;
            }
        }
    }

    // 12: return_data
    let (Ok(srd_tag), Ok(drd_tag)) = (read_u8(&mut sr), read_u8(&mut dr)) else {
        return false;
    };
    if srd_tag != drd_tag {
        return false;
    }
    match srd_tag {
        0 => {}
        1 => {
            if !cpk_equal_remapped(&mut sr, &mut dr, remap) {
                return false;
            }
            let (Ok(sd), Ok(dd)) = (
                read_byte_slice_track(&mut sr, &mut snm),
                read_byte_slice_strict(&mut dr),
            ) else {
                return false;
            };
            if sd != dd {
                return false;
            }
        }
        _ => return false,
    }

    // 13 & 14: compute_units_consumed, cost_units contain ZERO pubkeys -> single memcmp to EOF!
    sr == dr
}

/// Decode concatenated uncompressed V3 frames `[f0 | f1 | (f2) | (f3)]` (e.g. from RFC 8878
/// multi-frame `zstd::decompress` or `node:zlib.zstdDecompressSync`) into `(Frame0, HotBlock)`.
pub fn decode_v3_concat_uncompressed_with_scratch(
    concat_bytes: &[u8],
    include_state: bool,
    include_trace: bool,
    scratch: &mut V3DecodeScratch,
) -> Result<(ArchiveV3Frame0Header, ArchiveV2HotBlockBlob), String> {
    decode_v3_concat_uncompressed_with_context_and_scratch(
        concat_bytes,
        None,
        include_state,
        include_trace,
        scratch,
    )
}

/// Context-aware version of [`decode_v3_concat_uncompressed_with_scratch`] supporting stripped
/// `BZV3 v4` and `BZV3 v5` Frame 0 headers paired with `BZSLOF3!` / `BZV3RES1` metadata.
pub fn decode_v3_concat_uncompressed_with_context_and_scratch(
    concat_bytes: &[u8],
    ctx: Option<ArchiveV3Frame0Context>,
    include_state: bool,
    include_trace: bool,
    scratch: &mut V3DecodeScratch,
) -> Result<(ArchiveV3Frame0Header, ArchiveV2HotBlockBlob), String> {
    decode_v3_concat_uncompressed_with_keys_and_scratch(
        concat_bytes,
        ctx,
        include_state,
        include_trace,
        None,
        scratch,
    )
}

/// Key-source-aware version of [`decode_v3_concat_uncompressed_with_context_and_scratch`]
/// supporting `BZV3 v5` Frame 3 embedded 32-byte key expansion (`O1`).
pub fn decode_v3_concat_uncompressed_with_keys_and_scratch(
    concat_bytes: &[u8],
    ctx: Option<ArchiveV3Frame0Context>,
    include_state: bool,
    include_trace: bool,
    key_source: Option<crate::v3_v5::V3KeySource<'_>>,
    scratch: &mut V3DecodeScratch,
) -> Result<(ArchiveV3Frame0Header, ArchiveV2HotBlockBlob), String> {
    let mut blob = empty_hot_block_blob();
    let frame0 = decode_v3_concat_uncompressed_into_with_keys_and_scratch(
        concat_bytes,
        ctx,
        include_state,
        include_trace,
        key_source,
        scratch,
        &mut blob,
    )?;
    Ok((frame0, blob))
}

/// Reusable-output-buffer version of [`decode_v3_concat_uncompressed_with_keys_and_scratch`]:
/// reuses `out_blob.tx_rows`, `out_blob.message_bytes`, and `out_blob.metadata_bytes` across
/// blocks to avoid per-block heap allocation and reallocation churn during tight decode/verify
/// loops.
pub fn decode_v3_concat_uncompressed_into_with_keys_and_scratch(
    concat_bytes: &[u8],
    ctx: Option<ArchiveV3Frame0Context>,
    include_state: bool,
    include_trace: bool,
    key_source: Option<crate::v3_v5::V3KeySource<'_>>,
    scratch: &mut V3DecodeScratch,
    out_blob: &mut ArchiveV2HotBlockBlob,
) -> Result<ArchiveV3Frame0Header, String> {
    let mut r = concat_bytes;
    let frame0 = decode_v3_frame0_prefix_with_context(&mut r, ctx)?;
    scratch.reset_block(frame0.tx_pubkey_count());
    let f1 = decode_v3_frame1_borrowed_prefix(
        &mut r,
        frame0.tx_count,
        frame0.is_v5(),
        &mut scratch.tx_flags,
    )?;

    let (block_rewards, state_r) = if include_state {
        if r.is_empty() {
            return Err("BZV3 payload missing Frame 2".to_string());
        }
        let (rw, sb) = decode_v3_frame2_borrowed_prefix(&mut r)?;
        validate_frame2_rewards(&frame0, &rw)?;
        (rw, Some(sb))
    } else if !r.is_empty() {
        let _ = decode_v3_frame2_borrowed_prefix(&mut r)?;
        (None, None)
    } else {
        (None, None)
    };
    let f3_bytes = if include_state && include_trace {
        Some(r)
    } else {
        None
    };

    decode_v3_frames_inner_into(
        &frame0,
        f1,
        block_rewards,
        state_r,
        f3_bytes,
        key_source,
        scratch,
        None,
        out_blob,
    )?;
    Ok(frame0)
}

#[inline]
pub fn empty_hot_block_blob() -> ArchiveV2HotBlockBlob {
    ArchiveV2HotBlockBlob {
        header: ArchiveV2HotBlockHeader {
            slot: 0,
            parent_slot: 0,
            blockhash_id: 0,
            previous_blockhash_id: 0,
            block_time: None,
            block_height: None,
            rewards: None,
        },
        tx_count: 0,
        tx_rows: Vec::new(),
        message_bytes: Vec::new(),
        metadata_bytes: Vec::new(),
        consensus_block_id: None,
        block_markers: Vec::new(),
    }
}

fn validate_frame2_rewards(
    frame0: &ArchiveV3Frame0Header,
    rw: &Option<ArchiveV2HotRewards>,
) -> Result<(), String> {
    if rw.is_some() != frame0.has_rewards_envelope {
        return Err("Frame 2 block_rewards presence disagrees with Frame 0".to_string());
    }
    let actual_rc = rw.as_ref().map_or(0, |r| r.decoded.len() as u32);
    if frame0.reward_count == ARCHIVE_V3_REWARD_COUNT_DEFERRED {
        if actual_rc == 0 {
            return Err(
                "Frame 2 block_rewards unexpectedly empty for non-empty rewards_kind".to_string(),
            );
        }
    } else if actual_rc != frame0.reward_count {
        return Err(format!(
            "Frame 2 reward_count {actual_rc} differs from Frame 0 {}",
            frame0.reward_count
        ));
    }
    Ok(())
}

/// Encode an uncompressed V2 `ArchiveV2HotBlockBlob` byte slice into the 4-frame Canonical V3
/// payload parts (ready for Zstd compression at level `3`, `6`, or `-1`).
pub fn encode_v3_frames_from_v2_blob(
    v2_uncompressed: &[u8],
) -> Result<ArchiveV3EncodedParts, String> {
    let mut scratch = V3EncodeScratch::default();
    encode_v3_frames_from_v2_blob_with_scratch(v2_uncompressed, &mut scratch)
}

/// Reusable-scratch version of [`encode_v3_frames_from_v2_blob`]. Zero initial copy of the
/// V2 hot block (`BorrowedArchiveV2HotBlockBlob`) and zero per-tx heap allocations.
pub fn encode_v3_frames_from_v2_blob_with_scratch(
    v2_uncompressed: &[u8],
    scratch: &mut V3EncodeScratch,
) -> Result<ArchiveV3EncodedParts, String> {
    encode_v3_frames_from_v2_blob_into_scratch(
        v2_uncompressed,
        V3EncodeOptions::default(),
        scratch,
    )?;
    Ok(ArchiveV3EncodedParts {
        frame0: scratch.frame0.clone(),
        frame1_bytes: scratch.frame1_bytes.clone(),
        frame1a_len: scratch.frame1a_len,
        frame2_bytes: scratch.frame2_bytes.clone(),
        frame3_bytes: scratch.frame3_bytes.clone(),
    })
}

/// Zero-allocation V2 -> V3 4-frame encoder writing all frames directly into persistent buffers
/// on `scratch` (`scratch.frame0`, `scratch.frame1_bytes`, `scratch.frame2_bytes`,
/// `scratch.frame3_bytes`, and `scratch.block_sig_counts`), with inline `recent_blockhash_shift`
/// and zero-copy borrowed V2 block parsing.
pub fn encode_v3_frames_from_v2_blob_into_scratch(
    v2_uncompressed: &[u8],
    options: V3EncodeOptions<'_>,
    scratch: &mut V3EncodeScratch,
) -> Result<V3EncodedBlockSummary, String> {
    match deserialize_archive_v2_hot_block_blob_borrowed_current(v2_uncompressed) {
        Ok(borrowed) => encode_v3_frames_into_scratch_inner(
            &borrowed.header,
            borrowed.tx_count,
            borrowed.tx_rows(),
            borrowed.message_bytes,
            borrowed.metadata_bytes,
            borrowed.consensus_block_id,
            borrowed.block_markers.iter(),
            options,
            scratch,
        ),
        Err(_) => {
            let owned = deserialize_archive_v2_hot_block_blob(v2_uncompressed)
                .map_err(|e| format!("decode V2 source hot block: {e}"))?;
            encode_v3_frames_from_hot_block_into_scratch(&owned, options, scratch)
        }
    }
}

/// Prescanned zero-allocation V2 -> V3 4-frame encoder.
///
/// Consumes `unique_old_ids`, `unique_raws`, and `prescan` already computed during Stage 2
/// (`scan_v2_blob_pubkeys_ordered_with_prescan`), completely eliminating Stage 3 Pass A and
/// resolving `options.pubkey_remap` ONCE per unique block key instead of once per occurrence!
pub fn encode_v3_frames_from_prescanned_v2_blob_into_scratch(
    v2_uncompressed: &[u8],
    options: V3EncodeOptions<'_>,
    unique_old_ids: &[(u32, u32)],
    unique_raws: &[([u8; 32], u32)],
    prescan: &V3BlockPrescan,
    scratch: &mut V3EncodeScratch,
) -> Result<V3EncodedBlockSummary, String> {
    match deserialize_archive_v2_hot_block_blob_borrowed_current(v2_uncompressed) {
        Ok(borrowed) => encode_v3_frames_prescanned_inner(
            &borrowed.header,
            borrowed.tx_count,
            borrowed.tx_rows(),
            borrowed.message_bytes,
            borrowed.metadata_bytes,
            borrowed.consensus_block_id,
            borrowed.block_markers.iter(),
            options,
            unique_old_ids,
            unique_raws,
            prescan,
            scratch,
        ),
        Err(_) => {
            let owned = deserialize_archive_v2_hot_block_blob(v2_uncompressed)
                .map_err(|e| format!("decode V2 source hot block: {e}"))?;
            encode_v3_frames_prescanned_inner(
                &owned.header,
                owned.tx_count,
                owned.tx_rows.iter().copied(),
                &owned.message_bytes,
                &owned.metadata_bytes,
                owned.consensus_block_id,
                owned.block_markers.iter().map(Vec::as_slice),
                options,
                unique_old_ids,
                unique_raws,
                prescan,
                scratch,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_v3_frames_prescanned_inner<'a>(
    header: &ArchiveV2HotBlockHeader,
    tx_count: u32,
    tx_rows: impl ExactSizeIterator<Item = ArchiveV2HotTxRow>,
    message_bytes: &[u8],
    metadata_bytes: &[u8],
    consensus_block_id: Option<[u8; 32]>,
    block_markers: impl ExactSizeIterator<Item = &'a [u8]>,
    options: V3EncodeOptions<'_>,
    unique_old_ids: &[(u32, u32)],
    unique_raws: &[([u8; 32], u32)],
    prescan: &V3BlockPrescan,
    scratch: &mut V3EncodeScratch,
) -> Result<V3EncodedBlockSummary, String> {
    let tx_count_usize = tx_count as usize;
    if tx_rows.len() != tx_count_usize {
        return Err(format!(
            "tx_rows len {} != tx_count {}",
            tx_rows.len(),
            tx_count
        ));
    }
    if prescan.tx_meta_spans.len() != tx_count_usize {
        return Err(format!(
            "prescan tx_meta_spans len {} != tx_count {}",
            prescan.tx_meta_spans.len(),
            tx_count
        ));
    }

    // Rare epoch-boundary blocks (>8 rewards) in V5 mode run Pass A once to split `reward_only_pubkey_ids` cleanly.
    if options.emit_v5 && prescan.large_rewards {
        return encode_v3_frames_into_scratch_inner(
            header,
            tx_count,
            tx_rows,
            message_bytes,
            metadata_bytes,
            consensus_block_id,
            block_markers,
            options,
            scratch,
        );
    }

    scratch.reset_block();
    scratch.tx_rows_buf.extend(tx_rows);
    let remap = options.pubkey_remap;

    // For BZV3 v5 with <= 8 rewards, identify any reward-only source pubkeys (not seen in any tx).
    let mut rew_only_src: [CompactPubkey; 8] = [CompactPubkey::Id(0); 8];
    let mut rew_only_src_len = 0usize;
    if options.emit_v5 {
        for i in 0..usize::from(prescan.small_reward_len) {
            let (pk, in_tx) = prescan.small_reward_pks[i];
            if !in_tx {
                rew_only_src[rew_only_src_len] = pk;
                rew_only_src_len += 1;
            }
        }
    }
    let is_rew_only_id = |oid: u32| -> bool {
        rew_only_src[..rew_only_src_len]
            .iter()
            .any(|&p| p == CompactPubkey::Id(oid))
    };
    let is_rew_only_raw = |rk: [u8; 32]| -> bool {
        rew_only_src[..rew_only_src_len]
            .iter()
            .any(|&p| p == CompactPubkey::Raw(rk))
    };

    // Resolve remap ONCE per unique block key (instead of once per pubkey occurrence in Pass A + B!).
    let mut rew_only_id_pairs: [(u32, u32); 8] = [(0, 0); 8];
    let mut rew_only_id_len = 0usize;
    let mut rew_only_raw_to_id: [(u32, [u8; 32]); 8] = [(0, [0u8; 32]); 8];
    let mut rew_only_raw_to_id_len = 0usize;

    scratch.prescan_pairs.reserve(unique_old_ids.len());
    for &(oid, _) in unique_old_ids {
        match remap.remap(CompactPubkey::Id(oid))? {
            CompactPubkey::Id(nid) => {
                if rew_only_src_len > 0 && is_rew_only_id(oid) {
                    rew_only_id_pairs[rew_only_id_len] = (nid, oid);
                    rew_only_id_len += 1;
                } else {
                    scratch.prescan_pairs.push((nid, oid));
                }
            }
            CompactPubkey::Raw(_) => {
                return Err(format!("id remap returned Raw for source id {oid}"));
            }
        }
    }
    if !unique_raws.is_empty() {
        for &(raw_k, _) in unique_raws {
            match remap.remap(CompactPubkey::Raw(raw_k))? {
                CompactPubkey::Id(nid) => {
                    if rew_only_src_len > 0 && is_rew_only_raw(raw_k) {
                        rew_only_raw_to_id[rew_only_raw_to_id_len] = (nid, raw_k);
                        rew_only_raw_to_id_len += 1;
                    } else {
                        scratch.prescan_raw_pairs.push((nid, raw_k));
                    }
                }
                CompactPubkey::Raw(rk) => {
                    if rew_only_src_len > 0 && is_rew_only_raw(raw_k) {
                        scratch.frame0.reward_only_pubkey_raws.push(rk);
                    } else {
                        scratch.frame0.block_pubkey_raws.push(rk);
                    }
                }
            }
        }
    }

    // Build strictly sorted Frame 0 pubkey tables and populate `id_to_local` keyed directly by
    // source `old_id -> local_id` (and `raw_to_local` by source `raw_k -> local_id`) so Pass B
    // runs with `V3PubkeyRemap::default()` (ZERO atomic remap table touches during Pass B!).
    // When `emit_v5 && options.src_registry_bytes.is_some()`, also populate `v5_frame0_tx_keys`
    // directly in the same linear pass — zero `per_block_rev` allocation and zero binary search!
    let src_reg_v5 = if options.emit_v5 {
        options.src_registry_bytes
    } else {
        None
    };
    let mut v5_keys_prepopulated = false;
    if scratch.prescan_raw_pairs.is_empty() && scratch.frame0.block_pubkey_raws.is_empty() {
        scratch.prescan_pairs.sort_unstable_by_key(|&(nid, _)| nid);
        scratch
            .frame0
            .block_pubkey_ids
            .reserve(scratch.prescan_pairs.len());
        if let Some(src_reg) = src_reg_v5 {
            scratch
                .v5_frame0_tx_keys
                .reserve(scratch.prescan_pairs.len());
            v5_keys_prepopulated = true;
            let mut prev_nid = 0u32;
            let mut local_id = 0u32;
            for i in 0..scratch.prescan_pairs.len() {
                let (nid, oid) = scratch.prescan_pairs[i];
                if nid != prev_nid {
                    scratch.frame0.block_pubkey_ids.push(nid);
                    let off = ((oid as usize) - 1) * 32;
                    let key_slice = src_reg.get(off..off + 32).ok_or_else(|| {
                        format!(
                            "source pubkey id {oid} out of bounds for src_registry_bytes ({})",
                            src_reg.len()
                        )
                    })?;
                    scratch
                        .v5_frame0_tx_keys
                        .push(key_slice.try_into().unwrap());
                    local_id += 1;
                    prev_nid = nid;
                }
                scratch.id_to_local.insert(oid, local_id);
            }
        } else {
            let mut prev_nid = 0u32;
            let mut local_id = 0u32;
            for i in 0..scratch.prescan_pairs.len() {
                let (nid, oid) = scratch.prescan_pairs[i];
                if nid != prev_nid {
                    scratch.frame0.block_pubkey_ids.push(nid);
                    local_id += 1;
                    prev_nid = nid;
                }
                scratch.id_to_local.insert(oid, local_id);
            }
        }
    } else {
        scratch
            .frame0
            .block_pubkey_ids
            .reserve(scratch.prescan_pairs.len() + scratch.prescan_raw_pairs.len());
        for &(nid, _) in &scratch.prescan_pairs {
            scratch.frame0.block_pubkey_ids.push(nid);
        }
        for &(nid, _) in &scratch.prescan_raw_pairs {
            scratch.frame0.block_pubkey_ids.push(nid);
        }
        scratch.frame0.block_pubkey_ids.sort_unstable();
        scratch.frame0.block_pubkey_ids.dedup();
        if src_reg_v5.is_some() {
            scratch
                .v5_frame0_tx_keys
                .resize(scratch.frame0.block_pubkey_ids.len(), [0u8; 32]);
            v5_keys_prepopulated = true;
        }
        for i in 0..scratch.prescan_pairs.len() {
            let (nid, oid) = scratch.prescan_pairs[i];
            let pos = scratch
                .frame0
                .block_pubkey_ids
                .binary_search(&nid)
                .map_err(|_| format!("prescan nid {nid} missing after sort"))?;
            scratch.id_to_local.insert(oid, (pos as u32) + 1);
            if let Some(src_reg) = src_reg_v5 {
                let off = ((oid as usize) - 1) * 32;
                let key_slice = src_reg.get(off..off + 32).ok_or_else(|| {
                    format!(
                        "source pubkey id {oid} out of bounds for src_registry_bytes ({})",
                        src_reg.len()
                    )
                })?;
                scratch.v5_frame0_tx_keys[pos] = key_slice.try_into().unwrap();
            }
        }
        for i in 0..scratch.prescan_raw_pairs.len() {
            let (nid, raw_k) = scratch.prescan_raw_pairs[i];
            let pos = scratch
                .frame0
                .block_pubkey_ids
                .binary_search(&nid)
                .map_err(|_| format!("prescan raw nid {nid} missing after sort"))?;
            scratch.raw_to_local.insert(raw_k, (pos as u32) + 1);
            if v5_keys_prepopulated {
                scratch.v5_frame0_tx_keys[pos] = raw_k;
            }
        }
        if !scratch.frame0.block_pubkey_raws.is_empty() {
            scratch.frame0.block_pubkey_raws.sort_unstable();
            scratch.frame0.block_pubkey_raws.dedup();
            let k_id = scratch.frame0.block_pubkey_ids.len() as u32;
            for (idx, &raw_k) in scratch.frame0.block_pubkey_raws.iter().enumerate() {
                scratch.raw_to_local.insert(raw_k, k_id + (idx as u32) + 1);
            }
            if v5_keys_prepopulated {
                scratch
                    .v5_frame0_tx_keys
                    .extend_from_slice(&scratch.frame0.block_pubkey_raws);
            }
        }
    }

    // Finalize any disjoint `reward_only_pubkey_ids` / `raws` for BZV3 v5.
    if rew_only_id_len > 0
        || rew_only_raw_to_id_len > 0
        || !scratch.frame0.reward_only_pubkey_raws.is_empty()
    {
        for &(nid, _) in &rew_only_id_pairs[..rew_only_id_len] {
            if scratch.frame0.block_pubkey_ids.binary_search(&nid).is_err() {
                scratch.frame0.reward_only_pubkey_ids.push(nid);
            }
        }
        for &(nid, _) in &rew_only_raw_to_id[..rew_only_raw_to_id_len] {
            if scratch.frame0.block_pubkey_ids.binary_search(&nid).is_err() {
                scratch.frame0.reward_only_pubkey_ids.push(nid);
            }
        }
        scratch.frame0.reward_only_pubkey_ids.sort_unstable();
        scratch.frame0.reward_only_pubkey_ids.dedup();

        let tx_total = scratch.frame0.tx_pubkey_count() as u32;
        for &(nid, oid) in &rew_only_id_pairs[..rew_only_id_len] {
            let lid = if let Ok(pos) = scratch.frame0.block_pubkey_ids.binary_search(&nid) {
                (pos as u32) + 1
            } else {
                let pos = scratch
                    .frame0
                    .reward_only_pubkey_ids
                    .binary_search(&nid)
                    .map_err(|_| format!("prescan reward-only nid {nid} missing"))?;
                tx_total + (pos as u32) + 1
            };
            scratch.id_to_local.insert(oid, lid);
        }
        for &(nid, raw_k) in &rew_only_raw_to_id[..rew_only_raw_to_id_len] {
            let lid = if let Ok(pos) = scratch.frame0.block_pubkey_ids.binary_search(&nid) {
                (pos as u32) + 1
            } else {
                let pos = scratch
                    .frame0
                    .reward_only_pubkey_ids
                    .binary_search(&nid)
                    .map_err(|_| format!("prescan reward-only raw nid {nid} missing"))?;
                tx_total + (pos as u32) + 1
            };
            scratch.raw_to_local.insert(raw_k, lid);
        }
        if !scratch.frame0.reward_only_pubkey_raws.is_empty() {
            scratch.frame0.reward_only_pubkey_raws.sort_unstable();
            scratch.frame0.reward_only_pubkey_raws.dedup();
            scratch
                .frame0
                .reward_only_pubkey_raws
                .retain(|rk| scratch.frame0.block_pubkey_raws.binary_search(rk).is_err());
            let base = tx_total + scratch.frame0.reward_only_pubkey_ids.len() as u32;
            for (idx, &rk) in scratch.frame0.reward_only_pubkey_raws.iter().enumerate() {
                scratch.raw_to_local.insert(rk, base + (idx as u32) + 1);
            }
        }
    }

    encode_v3_frames_pass_b_inner(
        header,
        tx_count,
        message_bytes,
        metadata_bytes,
        consensus_block_id,
        block_markers,
        options,
        V3PubkeyRemap::default(),
        &prescan.tx_meta_spans,
        &prescan.block_cpi_prog_idxs,
        v5_keys_prepopulated,
        scratch,
    )
}

/// Encode a decoded `ArchiveV2HotBlockBlob` into the 4-frame Canonical V3 parts.
pub fn encode_v3_frames_from_hot_block(
    block: &ArchiveV2HotBlockBlob,
) -> Result<ArchiveV3EncodedParts, String> {
    let mut scratch = V3EncodeScratch::default();
    encode_v3_frames_from_hot_block_with_scratch(block, &mut scratch)
}

/// Reusable-scratch version of [`encode_v3_frames_from_hot_block`].
pub fn encode_v3_frames_from_hot_block_with_scratch(
    block: &ArchiveV2HotBlockBlob,
    scratch: &mut V3EncodeScratch,
) -> Result<ArchiveV3EncodedParts, String> {
    encode_v3_frames_from_hot_block_into_scratch(block, V3EncodeOptions::default(), scratch)?;
    Ok(ArchiveV3EncodedParts {
        frame0: scratch.frame0.clone(),
        frame1_bytes: scratch.frame1_bytes.clone(),
        frame1a_len: scratch.frame1a_len,
        frame2_bytes: scratch.frame2_bytes.clone(),
        frame3_bytes: scratch.frame3_bytes.clone(),
    })
}

/// Zero-allocation version of [`encode_v3_frames_from_hot_block_with_scratch`] writing all frames
/// directly into persistent buffers on `scratch`.
pub fn encode_v3_frames_from_hot_block_into_scratch(
    block: &ArchiveV2HotBlockBlob,
    options: V3EncodeOptions<'_>,
    scratch: &mut V3EncodeScratch,
) -> Result<V3EncodedBlockSummary, String> {
    encode_v3_frames_into_scratch_inner(
        &block.header,
        block.tx_count,
        block.tx_rows.iter().copied(),
        &block.message_bytes,
        &block.metadata_bytes,
        block.consensus_block_id,
        block.block_markers.iter().map(Vec::as_slice),
        options,
        scratch,
    )
}

#[allow(clippy::too_many_arguments)]
fn encode_v3_frames_into_scratch_inner<'a>(
    header: &ArchiveV2HotBlockHeader,
    tx_count: u32,
    tx_rows: impl ExactSizeIterator<Item = ArchiveV2HotTxRow>,
    message_bytes: &[u8],
    metadata_bytes: &[u8],
    consensus_block_id: Option<[u8; 32]>,
    block_markers: impl ExactSizeIterator<Item = &'a [u8]>,
    options: V3EncodeOptions<'_>,
    scratch: &mut V3EncodeScratch,
) -> Result<V3EncodedBlockSummary, String> {
    if tx_rows.len() != tx_count as usize {
        return Err(format!(
            "tx_rows len {} != tx_count {}",
            tx_rows.len(),
            tx_count
        ));
    }

    scratch.reset_block();
    let read_cfg = historical_source_wincode_leb128_config();
    let write_cfg = wincode_leb128_config();
    let remap = options.pubkey_remap;
    let _ = (read_cfg, write_cfg);

    scratch.tx_rows_buf.extend(tx_rows);
    let tx_count_usize = tx_count as usize;
    scratch
        .tx_meta_spans
        .resize(tx_count_usize, TxMetaPassASpan::default());

    // ---- Pass A: Collect all unique epoch IDs & raw pubkeys in block to build sorted Frame 0 table ----
    if !options.emit_v5
        && let Some(rw) = &header.rewards
    {
        for r in &rw.decoded {
            scratch.insert_pk_remapped(r.pubkey, remap)?;
        }
    }
    for ti in 0..tx_count_usize {
        let row = scratch.tx_rows_buf[ti];
        let is_raw_tx = (row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0;
        if options.canonicalize_v3_tx_flags {
            // `X2`: reject unknown flag bits (15..=31) and raw fallback flags even when HAS_METADATA == 0.
            if (row.flags & !ARCHIVE_V3_KNOWN_TX_FLAGS) != 0 {
                return Err(format!(
                    "tx {ti} has unknown tx_flags bits {:#x} (forbidden in Canonical V3)",
                    row.flags
                ));
            }
            if is_raw_tx {
                return Err(format!(
                    "tx {ti} has ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK (forbidden in Canonical V3)"
                ));
            }
            if (row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK) != 0 {
                return Err(format!(
                    "tx {ti} has ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK (forbidden in Canonical V3)"
                ));
            }
            if (row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) == 0
                && (row.flags
                    & (ARCHIVE_V2_TX_FLAG_HAS_RETURN_DATA
                        | ARCHIVE_V2_TX_FLAG_HAS_LOGS
                        | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX
                        | ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES
                        | ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES
                        | ARCHIVE_V2_TX_FLAG_HAS_ERROR
                        | ARCHIVE_V3_REPLAY_PROVENANCE_TX_FLAGS))
                    != 0
            {
                return Err(format!(
                    "tx {ti} has metadata/replay flags {:#x} without HAS_METADATA",
                    row.flags
                ));
            }
        }
        if !is_raw_tx {
            let m_start = row.message_offset as usize;
            let m_end = m_start + row.message_len as usize;
            let mslice = message_bytes
                .get(m_start..m_end)
                .ok_or_else(|| format!("tx {ti} message slice out of bounds"))?;
            collect_message_pks(mslice, remap, scratch)
                .map_err(|e| format!("collect tx {ti} message pubkeys: {e}"))?;
        }
        if (row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0 {
            if (row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK) != 0 {
                return Err(format!(
                    "tx {ti} has ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK (forbidden in Canonical V3)"
                ));
            }
            let d_start = row.metadata_offset as usize;
            let d_end = d_start + row.metadata_len as usize;
            let dslice = metadata_bytes
                .get(d_start..d_end)
                .ok_or_else(|| format!("tx {ti} metadata slice out of bounds"))?;
            let span = collect_meta_pks(dslice, remap, scratch)
                .map_err(|e| format!("collect tx {ti} metadata pubkeys: {e}"))?;
            scratch.tx_meta_spans[ti] = span;
        }
    }

    // Finalize strictly sorted Frame 0 pubkey lookup tables & unified 1-based local index maps:
    //   1..=K_id           -> block_pubkey_ids[i - 1]
    //   K_id+1..=K_id+K_raw -> block_pubkey_raws[i - 1 - K_id]
    //   (v5) ..+R_id       -> reward_only_pubkey_ids
    //   (v5) ..+R_raw      -> reward_only_pubkey_raws
    scratch.frame0.block_pubkey_ids.sort_unstable();
    scratch.frame0.block_pubkey_raws.sort_unstable();
    for (idx, &eid) in scratch.frame0.block_pubkey_ids.iter().enumerate() {
        scratch.id_to_local.insert(eid, (idx as u32) + 1);
    }
    let k_id = scratch.frame0.block_pubkey_ids.len() as u32;
    if !scratch.frame0.block_pubkey_raws.is_empty() {
        for (idx, &raw) in scratch.frame0.block_pubkey_raws.iter().enumerate() {
            scratch.raw_to_local.insert(raw, k_id + (idx as u32) + 1);
        }
    }

    if options.emit_v5
        && let Some(rw) = &header.rewards
    {
        for r in &rw.decoded {
            match remap.remap(r.pubkey)? {
                CompactPubkey::Id(eid) => {
                    if scratch.id_to_local.insert_if_vacant(eid, 0) {
                        scratch.frame0.reward_only_pubkey_ids.push(eid);
                    }
                }
                CompactPubkey::Raw(raw) => {
                    if let Entry::Vacant(e) = scratch.raw_to_local.entry(raw) {
                        e.insert(0);
                        scratch.frame0.reward_only_pubkey_raws.push(raw);
                    }
                }
            }
        }
        scratch.frame0.reward_only_pubkey_ids.sort_unstable();
        scratch.frame0.reward_only_pubkey_raws.sort_unstable();
        let tx_total = scratch.frame0.tx_pubkey_count() as u32;
        for (idx, &eid) in scratch.frame0.reward_only_pubkey_ids.iter().enumerate() {
            scratch.id_to_local.insert(eid, tx_total + (idx as u32) + 1);
        }
        let r_id = scratch.frame0.reward_only_pubkey_ids.len() as u32;
        for (idx, &raw) in scratch.frame0.reward_only_pubkey_raws.iter().enumerate() {
            scratch
                .raw_to_local
                .insert(raw, tx_total + r_id + (idx as u32) + 1);
        }
    }

    let spans = std::mem::take(&mut scratch.tx_meta_spans);
    let cpis = std::mem::take(&mut scratch.block_cpi_prog_idxs);
    let res = encode_v3_frames_pass_b_inner(
        header,
        tx_count,
        message_bytes,
        metadata_bytes,
        consensus_block_id,
        block_markers,
        options,
        remap,
        &spans,
        &cpis,
        false,
        scratch,
    );
    scratch.tx_meta_spans = spans;
    scratch.block_cpi_prog_idxs = cpis;
    res
}

#[allow(clippy::too_many_arguments)]
fn encode_v3_frames_pass_b_inner<'a>(
    header: &ArchiveV2HotBlockHeader,
    tx_count: u32,
    message_bytes: &[u8],
    metadata_bytes: &[u8],
    consensus_block_id: Option<[u8; 32]>,
    block_markers: impl ExactSizeIterator<Item = &'a [u8]>,
    options: V3EncodeOptions<'_>,
    remap: V3PubkeyRemap<'_>,
    tx_meta_spans: &[TxMetaPassASpan],
    block_cpi_prog_idxs: &[u32],
    v5_keys_prepopulated: bool,
    scratch: &mut V3EncodeScratch,
) -> Result<V3EncodedBlockSummary, String> {
    let read_cfg = historical_source_wincode_leb128_config();
    let write_cfg = wincode_leb128_config();
    let is_v5 = options.emit_v5;
    let tx_count_usize = tx_count as usize;
    let max_local_id = scratch.frame0.tx_pubkey_count();
    scratch.prepare_dense_tables(max_local_id);

    if is_v5 && !v5_keys_prepopulated {
        if let Some(ks) = options.key_source {
            ks.resolve_frame0_tx_keys(&scratch.frame0, &mut scratch.v5_frame0_tx_keys)?;
        } else {
            scratch.v5_frame0_tx_keys.clear();
        }
    }

    // `F2` / `S3`: identify block-local 1-based IDs of ComputeBudget / System / Vote ONCE per
    // block so `scan_and_emit_message_local_v5` compacts `Raw` instructions with zero 32 B compares
    // and zero heap allocations on the per-tx hot loop.
    let mut compact_cb_lid: u32 = 0;
    let mut compact_sys_lid: u32 = 0;
    let mut compact_vote_lid: u32 = 0;
    scratch.v5_compact_ix_program_pks = V3CompactIxProgramKeys::default();
    if is_v5 && options.compact_raw_instructions {
        if !scratch.v5_frame0_tx_keys.is_empty() {
            for (idx, key) in scratch.v5_frame0_tx_keys.iter().enumerate() {
                let lid = (idx as u32) + 1;
                if *key == COMPUTE_BUDGET_PROGRAM_ID {
                    compact_cb_lid = lid;
                } else if *key == SYSTEM_PROGRAM_ID {
                    compact_sys_lid = lid;
                } else if *key == VOTE_PROGRAM_ID {
                    compact_vote_lid = lid;
                }
            }
        } else if !scratch.frame0.block_pubkey_raws.is_empty() {
            let k_id = scratch.frame0.block_pubkey_ids.len() as u32;
            for (idx, key) in scratch.frame0.block_pubkey_raws.iter().enumerate() {
                let lid = k_id + (idx as u32) + 1;
                if *key == COMPUTE_BUDGET_PROGRAM_ID {
                    compact_cb_lid = lid;
                } else if *key == SYSTEM_PROGRAM_ID {
                    compact_sys_lid = lid;
                } else if *key == VOTE_PROGRAM_ID {
                    compact_vote_lid = lid;
                }
            }
        }
        scratch.v5_compact_ix_program_pks = V3CompactIxProgramKeys {
            compute_budget: (compact_cb_lid != 0)
                .then(|| {
                    scratch
                        .frame0
                        .resolve_tx_local_cpk(CompactPubkey::Id(compact_cb_lid))
                        .ok()
                })
                .flatten(),
            system: (compact_sys_lid != 0)
                .then(|| {
                    scratch
                        .frame0
                        .resolve_tx_local_cpk(CompactPubkey::Id(compact_sys_lid))
                        .ok()
                })
                .flatten(),
            vote: (compact_vote_lid != 0)
                .then(|| {
                    scratch
                        .frame0
                        .resolve_tx_local_cpk(CompactPubkey::Id(compact_vote_lid))
                        .ok()
                })
                .flatten(),
        };
    }

    let restart_cap = if is_v5 {
        0
    } else {
        tx_count.div_ceil(ARCHIVE_V3_ROW_RESTART_INTERVAL) as usize
    };
    if scratch.restarts.capacity() < restart_cap {
        scratch.restarts.reserve(restart_cap);
    }
    if scratch.tx_flags.capacity() < tx_count_usize {
        scratch.tx_flags.reserve(tx_count_usize);
    }
    if scratch.block_sig_counts.capacity() < tx_count_usize {
        scratch.block_sig_counts.reserve(tx_count_usize);
    }
    if scratch.msg_arena.capacity() < message_bytes.len() {
        scratch.msg_arena.reserve(message_bytes.len());
    }
    if is_v5 {
        let est_f1a = message_bytes.len() / 4;
        if scratch.f1a_arena.capacity() < est_f1a {
            scratch.f1a_arena.reserve(est_f1a);
        }
    }
    let est_state = metadata_bytes.len() / 4;
    if scratch.state_arena.capacity() < est_state {
        scratch.state_arena.reserve(est_state);
    }
    let est_trace = metadata_bytes.len() / 2;
    if scratch.frame3_bytes.capacity() < est_trace {
        scratch.frame3_bytes.reserve(est_trace);
    }

    let mut prev_msg_off = 0u32;
    let mut prev_state_off = 0u32;
    let mut prev_trace_off = 0u32;
    let mut prev_sig_tot = 0u32;
    let mut sig_tot = 0u32;
    let mut has_incomplete_metadata = false;
    let mut all_txs_empty_logs_and_inner = tx_count > 0;

    // ---- Pass B: Zero-alloc emit of Frames 1, 2, 3 using unified 1-based local pubkey IDs ----
    for ti in 0..tx_count_usize {
        let row = scratch.tx_rows_buf[ti];
        let cur_msg_off = scratch.msg_arena.len() as u32;
        if !is_v5 && ti % (ARCHIVE_V3_ROW_RESTART_INTERVAL as usize) == 0 {
            let cur_state_off = scratch.state_arena.len() as u32;
            let cur_trace_off = scratch.frame3_bytes.len() as u32;
            scratch.restarts.push(CompactRowRestart {
                msg_offset_delta: cur_msg_off - prev_msg_off,
                state_offset_delta: cur_state_off - prev_state_off,
                trace_offset_delta: cur_trace_off - prev_trace_off,
                sig_delta: sig_tot - prev_sig_tot,
            });
            prev_msg_off = cur_msg_off;
            prev_state_off = cur_state_off;
            prev_trace_off = cur_trace_off;
            prev_sig_tot = sig_tot;
        }
        sig_tot = sig_tot
            .checked_add(u32::from(row.signature_count))
            .ok_or("signature total overflow")?;
        scratch.block_sig_counts.push(row.signature_count);

        let m_start = row.message_offset as usize;
        let m_end = m_start + row.message_len as usize;
        let mslice = message_bytes
            .get(m_start..m_end)
            .ok_or_else(|| format!("tx {ti} message slice out of bounds"))?;

        let is_raw_tx = (row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0;
        if options.canonicalize_v3_tx_flags {
            // `X2`: reject unknown flag bits (15..=31) and raw fallback flags even when HAS_METADATA == 0.
            if (row.flags & !ARCHIVE_V3_KNOWN_TX_FLAGS) != 0 {
                return Err(format!(
                    "tx {ti} has unknown tx_flags bits {:#x} (forbidden in Canonical V3)",
                    row.flags
                ));
            }
            if is_raw_tx {
                return Err(format!(
                    "tx {ti} has ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK (forbidden in Canonical V3)"
                ));
            }
            if (row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK) != 0 {
                return Err(format!(
                    "tx {ti} has ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK (forbidden in Canonical V3)"
                ));
            }
            if (row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) == 0
                && (row.flags
                    & (ARCHIVE_V2_TX_FLAG_HAS_RETURN_DATA
                        | ARCHIVE_V2_TX_FLAG_HAS_LOGS
                        | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX
                        | ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES
                        | ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES
                        | ARCHIVE_V2_TX_FLAG_HAS_ERROR
                        | ARCHIVE_V3_REPLAY_PROVENANCE_TX_FLAGS))
                    != 0
            {
                return Err(format!(
                    "tx {ti} has metadata/replay flags {:#x} without HAS_METADATA",
                    row.flags
                ));
            }
        }
        scratch.all_keys.clear();
        scratch.top_prog_idxs.clear();
        scratch.alt_slots.clear();
        let mut expected_w_len = 0usize;
        let mut expected_r_len = 0usize;
        let mut out_flags = row.flags;
        let mut v5_tx_kind: u8 = 0;
        let mut v5_tx_header: [u8; 3] = [0; 3];
        let mut v5_fee_meta = crate::v3_v5::V5F1aFeeMeta::default();
        let mut tx_pred = crate::v3_v5::V5TxFrame1Predict {
            sig_count: row.signature_count,
            predicted_fee: u64::from(row.signature_count) * DEFAULT_LAMPORTS_PER_SIGNATURE,
            ..Default::default()
        };

        if is_raw_tx {
            v5_tx_kind = 3;
            v5_fee_meta.kind = 3;
            write_u32(&mut scratch.msg_arena, mslice.len() as u32);
            scratch.msg_arena.extend_from_slice(mslice);
        } else if is_v5 {
            let (kind, hdr_bytes, w_len, r_len, msg_non_minimal, has_compact_vote, fee_meta, pred) =
                scan_and_emit_message_local_v5(
                    mslice,
                    options.recent_blockhash_shift,
                    remap,
                    compact_cb_lid,
                    compact_sys_lid,
                    compact_vote_lid,
                    scratch,
                )
                .map_err(|e| format!("decode tx {ti} message: {e}"))?;
            v5_tx_kind = kind;
            v5_tx_header = hdr_bytes;
            v5_fee_meta = fee_meta;
            tx_pred = pred;
            if hdr_bytes[0] != row.signature_count {
                return Err(format!("tx {ti} signature_count differs from header"));
            }
            if usize::from(hdr_bytes[0]) > scratch.all_keys.len() {
                return Err(format!(
                    "tx {ti} num_required_signatures {} exceeds static_len {}",
                    hdr_bytes[0],
                    scratch.all_keys.len()
                ));
            }
            if scratch.all_keys.len() > MAX_SOLANA_TX_KEYS {
                return Err(format!(
                    "tx {ti} static_len {} exceeds MAX_SOLANA_TX_KEYS {MAX_SOLANA_TX_KEYS}",
                    scratch.all_keys.len()
                ));
            }
            if options.canonicalize_v3_tx_flags {
                if has_compact_vote {
                    out_flags |= ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX;
                } else {
                    out_flags &= !ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX;
                }
            }
            expected_w_len = w_len;
            expected_r_len = r_len;
            if msg_non_minimal {
                // Rare historical non-minimal LEB128 fallback: re-serialize canonical split F1b/LUT
                scratch.msg_arena.truncate(cur_msg_off as usize);
                let mut msg_owned: ArchiveV2HotMessagePayload =
                    wincode::config::deserialize(mslice, read_cfg)
                        .map_err(|e| format!("decode tx {ti} message: {e}"))?;
                if options.recent_blockhash_shift != 0 {
                    shift_hot_message_blockhash(&mut msg_owned, options.recent_blockhash_shift);
                }
                map_hot_message_pubkeys_in_place(&mut msg_owned, |pk| {
                    scratch.to_local_cpk(pk, remap)
                })?;
                if options.compact_raw_instructions
                    && (compact_cb_lid != 0 || compact_sys_lid != 0 || compact_vote_lid != 0)
                {
                    let _ = crate::v2::compact_hot_message_raw_instructions_in_place(
                        &mut msg_owned,
                        |pk| match pk {
                            CompactPubkey::Id(lid) if lid == compact_cb_lid => {
                                Ok(COMPUTE_BUDGET_PROGRAM_ID)
                            }
                            CompactPubkey::Id(lid) if lid == compact_sys_lid => {
                                Ok(SYSTEM_PROGRAM_ID)
                            }
                            CompactPubkey::Id(lid) if lid == compact_vote_lid => {
                                Ok(VOTE_PROGRAM_ID)
                            }
                            _ => Ok([0xFF; 32]),
                        },
                    )?;
                }
                let (owned_fee_meta, owned_pred) = emit_v5_owned_message_body_and_luts(
                    &msg_owned,
                    &mut scratch.msg_arena,
                    &mut scratch.v5_tx_lut_buf,
                    write_cfg,
                )
                .map_err(|e| format!("encode tx {ti} message: {e}"))?;
                v5_fee_meta = owned_fee_meta;
                tx_pred = owned_pred;
            }
        } else {
            let (msg_sig_count, w_len, r_len, msg_non_minimal, has_compact_vote, pred) =
                scan_and_emit_message_local(mslice, options.recent_blockhash_shift, remap, scratch)
                    .map_err(|e| format!("decode tx {ti} message: {e}"))?;
            tx_pred = pred;
            if msg_sig_count != row.signature_count {
                return Err(format!("tx {ti} signature_count differs from header"));
            }
            if options.canonicalize_v3_tx_flags {
                if has_compact_vote {
                    out_flags |= ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX;
                } else {
                    out_flags &= !ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX;
                }
            }
            expected_w_len = w_len;
            expected_r_len = r_len;
            if msg_non_minimal {
                // Rare historical non-minimal LEB128 fallback: re-serialize canonical with local IDs
                scratch.msg_arena.truncate(cur_msg_off as usize);
                let mut msg_owned: ArchiveV2HotMessagePayload =
                    wincode::config::deserialize(mslice, read_cfg)
                        .map_err(|e| format!("decode tx {ti} message: {e}"))?;
                if options.recent_blockhash_shift != 0 {
                    shift_hot_message_blockhash(&mut msg_owned, options.recent_blockhash_shift);
                }
                map_hot_message_pubkeys_in_place(&mut msg_owned, |pk| {
                    scratch.to_local_cpk(pk, remap)
                })?;
                let enc_msg = wincode::config::serialize(&msg_owned, write_cfg)
                    .map_err(|e| format!("encode tx {ti} message: {e}"))?;
                scratch.msg_arena.extend_from_slice(&enc_msg);
            }
        }
        scratch.tx_flags.push(out_flags);

        if (row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) == 0 {
            has_incomplete_metadata = true;
            if is_v5 {
                emit_v5_f1a_tx_entry(
                    &mut scratch.f1a_arena,
                    v5_tx_kind,
                    v5_tx_header,
                    v5_fee_meta,
                    &scratch.all_keys,
                    &scratch.top_prog_idxs,
                    &scratch.v5_tx_lut_buf,
                    0,
                    &[],
                    &[],
                    &[],
                );
            }
            if !is_raw_tx {
                for i in 0..scratch.top_prog_idxs.len() {
                    let p_idx = usize::from(scratch.top_prog_idxs[i]);
                    if let Some(&CompactPubkey::Id(lid)) = scratch.all_keys.get(p_idx) {
                        scratch.record_prog_local(lid);
                    }
                }
            }
            continue;
        }
        if is_raw_tx {
            has_incomplete_metadata = true;
        }
        if (row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK) != 0 {
            return Err(format!(
                "tx {ti} has ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK (forbidden in Canonical V3)"
            ));
        }

        let d_start = row.metadata_offset as usize;
        let d_end = d_start + row.metadata_len as usize;
        let dslice = metadata_bytes
            .get(d_start..d_end)
            .ok_or_else(|| format!("tx {ti} metadata slice out of bounds"))?;

        // Zero-alloc single-pass wire parse of CompactMetaV1 (O(1) skips over inner_ix & logs from Pass A / Stage 2!)
        let meta_span = tx_meta_spans[ti];
        let parsed = scan_meta_for_encode(dslice, meta_span, remap, scratch)
            .map_err(|e| format!("decode tx {ti} metadata: {e}"))?;

        let has_loaded = !scratch.loaded_w.is_empty() || !scratch.loaded_r.is_empty();
        // `B11`: cross-check tx_flags bits 4 (HAS_RETURN_DATA), 5 (HAS_LOGS), 6 (HAS_INNER_IX),
        // 7 (HAS_TOKEN_BALANCES), 8 (HAS_LOADED_ADDRESSES), and 9 (HAS_ERROR) against metadata!
        if options.canonicalize_v3_tx_flags {
            let has_ret = parsed.rd_raw.is_some();
            if ((out_flags & ARCHIVE_V2_TX_FLAG_HAS_RETURN_DATA) != 0) != has_ret {
                return Err(format!(
                    "tx {ti} HAS_RETURN_DATA flag disagrees with metadata (flag={}, actual={has_ret})",
                    (out_flags & ARCHIVE_V2_TX_FLAG_HAS_RETURN_DATA) != 0
                ));
            }
            let has_logs = parsed.logs_raw.first() == Some(&1);
            if ((out_flags & ARCHIVE_V2_TX_FLAG_HAS_LOGS) != 0) != has_logs {
                return Err(format!(
                    "tx {ti} HAS_LOGS flag disagrees with metadata (flag={}, actual={has_logs})",
                    (out_flags & ARCHIVE_V2_TX_FLAG_HAS_LOGS) != 0
                ));
            }
            let has_inner = parsed.inner_raw.first() == Some(&1);
            if ((out_flags & ARCHIVE_V2_TX_FLAG_HAS_INNER_IX) != 0) != has_inner {
                return Err(format!(
                    "tx {ti} HAS_INNER_IX flag disagrees with metadata (flag={}, actual={has_inner})",
                    (out_flags & ARCHIVE_V2_TX_FLAG_HAS_INNER_IX) != 0
                ));
            }
            let has_tok = !scratch.pre_tb.is_empty() || !scratch.post_tb.is_empty();
            if ((out_flags & ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES) != 0) != has_tok {
                return Err(format!(
                    "tx {ti} HAS_TOKEN_BALANCES flag disagrees with metadata (flag={}, actual={has_tok})",
                    (out_flags & ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES) != 0
                ));
            }
            if ((out_flags & ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES) != 0) != has_loaded {
                return Err(format!(
                    "tx {ti} HAS_LOADED_ADDRESSES flag disagrees with metadata (flag={}, actual={has_loaded})",
                    (out_flags & ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES) != 0
                ));
            }
            let has_err = parsed.err_raw.is_some();
            if ((out_flags & ARCHIVE_V2_TX_FLAG_HAS_ERROR) != 0) != has_err {
                return Err(format!(
                    "tx {ti} HAS_ERROR flag disagrees with metadata (flag={}, actual={has_err})",
                    (out_flags & ARCHIVE_V2_TX_FLAG_HAS_ERROR) != 0
                ));
            }
        }
        // On BZV3 v5 (`1b-2F`), resolve ALT cache & emit F1a entry BEFORE extending `all_keys`
        // (so `scratch.all_keys` holds strictly `static_keys` here) and omit loaded addrs from F2!
        if is_v5 {
            let loaded_mode = if !has_loaded {
                0u8
            } else {
                scratch.alt_local_new.clear();
                let mut can_predict_alt = !is_raw_tx
                    && v5_tx_kind == 1
                    && scratch.loaded_w.len() == expected_w_len
                    && scratch.loaded_r.len() == expected_r_len;
                if can_predict_alt {
                    for (&(alt_pk, idx), &actual) in scratch
                        .alt_slots
                        .iter()
                        .zip(scratch.loaded_w.iter().chain(scratch.loaded_r.iter()))
                    {
                        if let Some(cached) = scratch.alt_cache.get(alt_pk, idx) {
                            if cached != actual {
                                can_predict_alt = false;
                                break;
                            }
                        } else if let Some(&(_, _, prev)) = scratch
                            .alt_local_new
                            .iter()
                            .find(|&&(p, i, _)| p == alt_pk && i == idx)
                        {
                            if prev != actual {
                                can_predict_alt = false;
                                break;
                            }
                        } else {
                            scratch.alt_local_new.push((alt_pk, idx, actual));
                        }
                    }
                }
                if can_predict_alt {
                    for i in 0..scratch.alt_local_new.len() {
                        let (alt_pk, idx, actual) = scratch.alt_local_new[i];
                        scratch.alt_cache.insert(alt_pk, idx, actual);
                    }
                    1u8
                } else {
                    2u8
                }
            };
            let total_keys = scratch
                .all_keys
                .len()
                .saturating_add(scratch.loaded_w.len())
                .saturating_add(scratch.loaded_r.len());
            if total_keys > MAX_SOLANA_TX_KEYS {
                return Err(format!(
                    "tx {ti} total keys ({}+{}+{}) exceeds MAX_SOLANA_TX_KEYS {MAX_SOLANA_TX_KEYS}",
                    scratch.all_keys.len(),
                    scratch.loaded_w.len(),
                    scratch.loaded_r.len()
                ));
            }
            emit_v5_f1a_tx_entry(
                &mut scratch.f1a_arena,
                v5_tx_kind,
                v5_tx_header,
                v5_fee_meta,
                &scratch.all_keys,
                &scratch.top_prog_idxs,
                &scratch.v5_tx_lut_buf,
                loaded_mode,
                &scratch.alt_local_new,
                &scratch.loaded_w,
                &scratch.loaded_r,
            );
        }

        // Append loaded addresses to all_keys (for program resolution + SOL/Token/Frame 3 prediction)
        scratch.all_keys.extend_from_slice(&scratch.loaded_w);
        scratch.all_keys.extend_from_slice(&scratch.loaded_r);

        if !is_raw_tx {
            for i in 0..scratch.top_prog_idxs.len() {
                let p_idx = usize::from(scratch.top_prog_idxs[i]);
                if let Some(&CompactPubkey::Id(lid)) = scratch.all_keys.get(p_idx) {
                    scratch.record_prog_local(lid);
                }
            }
            for ci in meta_span.cpi_start as usize..meta_span.cpi_end as usize {
                let p_idx = block_cpi_prog_idxs[ci] as usize;
                if let Some(&CompactPubkey::Id(lid)) = scratch.all_keys.get(p_idx) {
                    scratch.record_prog_local(lid);
                }
            }
        }

        // ---- Frame 3 (Slot 3: Execution Trace — v2..v4 memcpy/rewrite or v5 O1 predicted + key-patched!) ----
        let is_fees_only_failed = parsed.err_raw.is_some()
            && parsed.inner_raw.first() == Some(&0)
            && parsed.logs_raw.first() == Some(&0);
        if parsed.inner_raw.first() == Some(&0) && !is_fees_only_failed {
            // `Option<Vec<CompactInnerInstructions>>::None` => missing CPI recording!
            has_incomplete_metadata = true;
        }
        if options.mark_absent_logs_incomplete
            && parsed.logs_raw.first() == Some(&0)
            && !is_fees_only_failed
        {
            // `G4` point 6: on full-gap epochs (150..=152, 154, 155, 157, 289), an absent log
            // list on a transaction with metadata also sets row bit 27 (`INCOMPLETE_METADATA`).
            has_incomplete_metadata = true;
        }
        if all_txs_empty_logs_and_inner {
            let inner_empty = parsed.inner_raw == [0] || parsed.inner_raw == [1, 0];
            let logs_empty = parsed.logs_raw == [0]
                || (parsed.logs_raw.len() >= 2
                    && parsed.logs_raw[0] == 1
                    && parsed.logs_raw[1] == 0);
            if !inner_empty || !logs_empty {
                all_txs_empty_logs_and_inner = false;
            }
        }
        if is_v5 {
            scratch.v5_top_prog_lids.clear();
            if !is_raw_tx {
                for &p_idx in &scratch.top_prog_idxs {
                    let lid = match scratch.all_keys.get(usize::from(p_idx)) {
                        Some(&CompactPubkey::Id(id)) => id,
                        _ => 0,
                    };
                    scratch.v5_top_prog_lids.push(lid);
                }
            }
            scratch.v5_key_matcher.reset_lazy();
            crate::v3_v5::encode_v5_inner_instructions(
                parsed.inner_raw,
                &scratch.all_keys,
                &scratch.v5_frame0_tx_keys,
                &mut scratch.v5_key_matcher,
                &mut scratch.v5_patches,
                &mut scratch.v5_cpi_trace,
                &mut scratch.frame3_bytes,
            )
            .map_err(|e| format!("encode Frame 3 v5 tx {ti} inner_instructions: {e}"))?;
            scratch
                .v5_log_state
                .reset(tx_pred.cu_limit, parsed.compute_units_consumed);
            let id_map = &scratch.id_to_local;
            let raw_map = &scratch.raw_to_local;
            crate::v3_v5::encode_v5_logs(
                parsed.logs_raw,
                &scratch.all_keys,
                &scratch.v5_frame0_tx_keys,
                &scratch.v5_top_prog_lids,
                &scratch.v5_cpi_trace,
                &mut scratch.v5_log_state,
                &mut scratch.v5_key_matcher,
                &mut scratch.v5_patches,
                &mut scratch.frame3_bytes,
                |pk| lookup_local_cpk(id_map, raw_map, remap, pk),
            )
            .map_err(|e| format!("encode Frame 3 v5 tx {ti} logs: {e}"))?;
        } else {
            if !parsed.inner_nm {
                scratch.frame3_bytes.extend_from_slice(parsed.inner_raw);
            } else {
                let mut ir = parsed.inner_raw;
                let cpis =
                    <Option<Vec<CompactInnerInstructions>> as SchemaRead<ReadCfg>>::get(&mut ir)
                        .map_err(|e| format!("re-decode tx {ti} inner_instructions: {e}"))?;
                scratch.frame3_bytes.extend_from_slice(
                    &wincode::config::serialize(&cpis, write_cfg)
                        .map_err(|e| format!("re-encode tx {ti} inner_instructions: {e}"))?,
                );
            }
            {
                let mut lr = parsed.logs_raw;
                let f3 = &mut scratch.frame3_bytes;
                let id_map = &scratch.id_to_local;
                let raw_map = &scratch.raw_to_local;
                rewrite_logs_pubkeys_advancing(&mut lr, f3, !parsed.logs_nm, |pk| {
                    lookup_local_cpk(id_map, raw_map, remap, pk)
                })
                .map_err(|e| format!("encode Frame 3 tx {ti} logs: {e}"))?;
            }
        }

        // ---- Frame 2 (Slot 2: CompactMetaStateV3 streamed directly into state_arena!) ----
        let expected_fee = if is_v5 {
            tx_pred.predicted_fee
        } else {
            u64::from(row.signature_count) * DEFAULT_LAMPORTS_PER_SIGNATURE
        };
        let has_custom_fee = parsed.fee != expected_fee;
        let emit_f2_loaded = !is_v5 && has_loaded;

        let mut mask = 0u8;
        if parsed.err_raw.is_some() {
            mask |= META_STATE_BIT_ERR;
        }
        if has_custom_fee {
            mask |= META_STATE_BIT_CUSTOM_FEE;
        }
        if emit_f2_loaded {
            mask |= META_STATE_BIT_LOADED_ADDRS;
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

        let mask_pos = scratch.state_arena.len();
        scratch.state_arena.push(0); // patched once has_tok_ops is known

        // 0a. err
        if let Some(err_raw) = parsed.err_raw {
            if !parsed.err_nm {
                scratch.state_arena.extend_from_slice(err_raw);
            } else {
                let err_owned: CompactTransactionError =
                    wincode::config::deserialize(err_raw, read_cfg)
                        .map_err(|e| format!("re-decode tx {ti} err: {e}"))?;
                scratch.state_arena.extend_from_slice(
                    &wincode::config::serialize(&err_owned, write_cfg)
                        .map_err(|e| format!("re-encode tx {ti} err: {e}"))?,
                );
            }
        }
        // 0b. custom fee delta
        if has_custom_fee {
            write_i64(
                &mut scratch.state_arena,
                parsed.fee.wrapping_sub(expected_fee) as i64,
            );
        }

        // 1. Loaded addresses (ALT cache) — emitted in Frame 2 ONLY on v2..v4 (`v5` moves them to F1a!)
        if emit_f2_loaded {
            scratch.alt_local_new.clear();
            let mut can_predict_alt = !is_raw_tx
                && scratch.loaded_w.len() == expected_w_len
                && scratch.loaded_r.len() == expected_r_len;
            if can_predict_alt {
                for (&(alt_pk, idx), &actual) in scratch
                    .alt_slots
                    .iter()
                    .zip(scratch.loaded_w.iter().chain(scratch.loaded_r.iter()))
                {
                    if let Some(cached) = scratch.alt_cache.get(alt_pk, idx) {
                        if cached != actual {
                            can_predict_alt = false;
                            break;
                        }
                    } else if let Some(&(_, _, prev)) = scratch
                        .alt_local_new
                        .iter()
                        .find(|&&(p, i, _)| p == alt_pk && i == idx)
                    {
                        if prev != actual {
                            can_predict_alt = false;
                            break;
                        }
                    } else {
                        scratch.alt_local_new.push((alt_pk, idx, actual));
                    }
                }
            }
            if can_predict_alt {
                scratch.state_arena.push(1); // AltCachePredicted
                for i in 0..scratch.alt_local_new.len() {
                    let (alt_pk, idx, actual) = scratch.alt_local_new[i];
                    write_cpk(&mut scratch.state_arena, actual);
                    scratch.alt_cache.insert(alt_pk, idx, actual);
                }
            } else {
                scratch.state_arena.push(2); // RawFallback
                write_cpk_vec(&mut scratch.state_arena, &scratch.loaded_w);
                write_cpk_vec(&mut scratch.state_arena, &scratch.loaded_r);
            }
        }

        // Compute all_keys uniqueness ONCE for both SOL and Token prediction!
        let unique_keys = !is_raw_tx && scratch.check_all_keys_unique();

        // 2. SOL balances (`CompactBalanceDeltaV3`)
        {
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
                    // ONE hash lookup (insert returns old value!)
                    match scratch.sol_state.insert(pk, post) {
                        None => scratch.sol_first_vals.push(pre),
                        Some(prev) => {
                            if prev != pre {
                                scratch
                                    .sol_pre_ov
                                    .push((i as u32, pre.wrapping_sub(prev) as i64));
                            }
                        }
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
                let sol_zero_sum = is_v5
                    && !scratch.all_keys.is_empty()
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
                if is_v5 {
                    if sol_zero_sum {
                        hdr |= 1 << 2;
                    }
                    if ch_len < 31 {
                        hdr |= (ch_len as u8) << 3;
                        scratch.state_arena.push(hdr);
                    } else {
                        hdr |= 31u8 << 3;
                        scratch.state_arena.push(hdr);
                        write_u32(&mut scratch.state_arena, ch_len as u32);
                    }
                } else if ch_len < 63 {
                    hdr |= (ch_len as u8) << 2;
                    scratch.state_arena.push(hdr);
                } else {
                    hdr |= 63u8 << 2;
                    scratch.state_arena.push(hdr);
                    write_u32(&mut scratch.state_arena, ch_len as u32);
                }
                for &v in &scratch.sol_first_vals {
                    write_u64(&mut scratch.state_arena, v);
                }
                if !scratch.sol_pre_ov.is_empty() {
                    write_u32(&mut scratch.state_arena, scratch.sol_pre_ov.len() as u32);
                    let mut prev_pos = 0u32;
                    for (oi, &(pos, d)) in scratch.sol_pre_ov.iter().enumerate() {
                        write_u32(
                            &mut scratch.state_arena,
                            if oi == 0 { pos } else { pos - prev_pos },
                        );
                        prev_pos = pos;
                        write_i64(&mut scratch.state_arena, d);
                    }
                }
                let mut prev_pos = 0u32;
                for (ci, &(pos, d)) in emit_ch.iter().enumerate() {
                    write_u32(
                        &mut scratch.state_arena,
                        if ci == 0 { pos } else { pos - prev_pos },
                    );
                    prev_pos = pos;
                    write_i64(&mut scratch.state_arena, d);
                }
            } else {
                scratch.state_arena.push(0x01); // RawFallback
                write_u64_vec(&mut scratch.state_arena, &scratch.pre_balances);
                write_u64_vec(&mut scratch.state_arena, &scratch.post_balances);
            }
        }

        // 3. Token balances (`CompactTokenBalanceDeltaV3`) — two-cursor scan, ZERO HashMaps, ZERO per-op Vecs!
        {
            let pre_len = scratch.pre_tb.len();
            let post_len = scratch.post_tb.len();
            let keys_len = scratch.all_keys.len();

            // Fast exit when no token accounts exist yet in block AND tx has no token balances
            if unique_keys && pre_len == 0 && post_len == 0 && scratch.tok_state.is_empty() {
                // 0 ops, nothing to write, META_STATE_BIT_TOKEN_OPS remains 0
            } else {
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
                        .map_or(true, |t| (t.account_index as usize) < keys_len)
                    && scratch
                        .post_tb
                        .last()
                        .map_or(true, |t| (t.account_index as usize) < keys_len);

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
                    write_u32(&mut scratch.state_arena, TOKEN_OP_RAW_FALLBACK_SENTINEL);
                    write_tb_vec(&mut scratch.state_arena, &scratch.pre_tb);
                    write_tb_vec(&mut scratch.state_arena, &scratch.post_tb);
                } else {
                    // BZV3 v5 (`O1`): identify zero-sum token mints whose last changed account can omit its delta.
                    scratch.v5_tok_elide_idx.clear();
                    if is_v5 && pre_len >= 2 && post_len >= 2 {
                        scratch.v5_tok_mint_stats.clear();
                        let mut p2 = 0usize;
                        let mut q2 = 0usize;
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
                            let (po2, qo2, acct_idx) = if pre_i == post_i {
                                let a = &scratch.pre_tb[p2];
                                let b = &scratch.post_tb[q2];
                                p2 += 1;
                                q2 += 1;
                                (Some(a), Some(b), pre_i)
                            } else if pre_i < post_i {
                                let a = &scratch.pre_tb[p2];
                                p2 += 1;
                                (Some(a), None, pre_i)
                            } else {
                                let b = &scratch.post_tb[q2];
                                q2 += 1;
                                (None, Some(b), post_i)
                            };
                            match (po2, qo2) {
                                (Some(a), Some(b)) if a.mint.is_some() && a.mint == b.mint => {
                                    let mint_pk = a.mint.unwrap();
                                    let diff = i128::from(b.amount) - i128::from(a.amount);
                                    let changed = b.amount != a.amount;
                                    if let Some(entry) = scratch
                                        .v5_tok_mint_stats
                                        .iter_mut()
                                        .find(|e| e.0 == mint_pk)
                                    {
                                        entry.1 += diff;
                                        if changed {
                                            entry.2 += 1;
                                            entry.3 = acct_idx;
                                        }
                                    } else {
                                        scratch.v5_tok_mint_stats.push((
                                            mint_pk,
                                            diff,
                                            u32::from(changed),
                                            if changed { acct_idx } else { u32::MAX },
                                            true,
                                        ));
                                    }
                                }
                                _ => {
                                    for tb in [po2, qo2].into_iter().flatten() {
                                        if let Some(mint_pk) = tb.mint {
                                            if let Some(entry) = scratch
                                                .v5_tok_mint_stats
                                                .iter_mut()
                                                .find(|e| e.0 == mint_pk)
                                            {
                                                entry.4 = false;
                                            } else {
                                                scratch.v5_tok_mint_stats.push((
                                                    mint_pk,
                                                    0,
                                                    0,
                                                    u32::MAX,
                                                    false,
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        for &(_, sum_d, ch_cnt, last_idx, elig) in &scratch.v5_tok_mint_stats {
                            if elig && ch_cnt >= 2 && sum_d == 0 && last_idx != u32::MAX {
                                scratch.v5_tok_elide_idx.push(last_idx);
                            }
                        }
                    }

                    scratch.tok_ops_buf.clear();
                    let mut op_count = 0u32;
                    let mut prev_idx = 0u32;
                    let mut pi = 0usize;
                    let mut qi = 0usize;

                    for i in 0..keys_len {
                        let idx = i as u32;
                        let pk = scratch.all_keys[i];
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

                        if let Some(&st) = scratch.tok_state.get(pk) {
                            match (po, qo) {
                                (None, None) => {
                                    // Op 3: Absent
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
                                        let elide_delta = !scratch.v5_tok_elide_idx.is_empty()
                                            && scratch.v5_tok_elide_idx.contains(&idx);
                                        if elide_delta {
                                            // Op 5 (v5): Zero-sum predicted Delta (0 delta bytes!)
                                            scratch.tok_ops_buf.push(5);
                                            write_u32(
                                                &mut scratch.tok_ops_buf,
                                                if op_count == 0 { idx } else { idx - prev_idx },
                                            );
                                        } else {
                                            // Op 0: Delta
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
                                    // Op 2: Closed
                                    scratch.tok_ops_buf.push(2);
                                    write_u32(
                                        &mut scratch.tok_ops_buf,
                                        if op_count == 0 { idx } else { idx - prev_idx },
                                    );
                                    prev_idx = idx;
                                    op_count += 1;
                                }
                                _ => {
                                    // Op 4: Override — still register every present mint in Frame 0!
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
                                let mint_pk = primary.mint.unwrap();
                                let owner_pk = primary.owner.unwrap();
                                let mint_idx = get_or_insert_mint(
                                    mint_pk,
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
                                let elide_delta = kind == 1
                                    && !scratch.v5_tok_elide_idx.is_empty()
                                    && scratch.v5_tok_elide_idx.contains(&idx);
                                if elide_delta {
                                    // Op 6 (v5): FirstSeen with zero-sum elided delta
                                    scratch.tok_ops_buf.push(6);
                                    write_u32(
                                        &mut scratch.tok_ops_buf,
                                        if op_count == 0 { idx } else { idx - prev_idx },
                                    );
                                    prev_idx = idx;
                                    write_u32(&mut scratch.tok_ops_buf, mint_idx);
                                    write_cpk(&mut scratch.tok_ops_buf, owner_pk);
                                    write_u64(&mut scratch.tok_ops_buf, primary.amount);
                                } else {
                                    scratch.tok_ops_buf.push(1 | (kind << 3));
                                    write_u32(
                                        &mut scratch.tok_ops_buf,
                                        if op_count == 0 { idx } else { idx - prev_idx },
                                    );
                                    prev_idx = idx;
                                    write_u32(&mut scratch.tok_ops_buf, mint_idx);
                                    write_cpk(&mut scratch.tok_ops_buf, owner_pk);
                                    write_u64(&mut scratch.tok_ops_buf, primary.amount);
                                    if kind == 1 {
                                        write_i64(
                                            &mut scratch.tok_ops_buf,
                                            qo.unwrap().amount.wrapping_sub(po.unwrap().amount)
                                                as i64,
                                        );
                                    }
                                }
                                op_count += 1;
                            } else {
                                // Op 4: Override (e.g. missing owner in epochs 146..255 or changed
                                // metadata between pre/post) — register every present mint in Frame 0!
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

                        // Update running block token state
                        if let Some(b) = qo {
                            let st_new = TokenAcctState::from_tb(b);
                            scratch.tok_state.insert(pk, st_new);
                        } else if po.is_some() {
                            scratch.tok_state.remove(pk);
                        }
                    }

                    if op_count > 0 {
                        mask |= META_STATE_BIT_TOKEN_OPS;
                        write_u32(&mut scratch.state_arena, op_count);
                        scratch.state_arena.extend_from_slice(&scratch.tok_ops_buf);
                    }
                }
            }
        }

        // 4. Rewards (map pubkeys to unified local IDs!)
        if let Some(rewards_raw) = parsed.rewards_raw {
            let mut rr = rewards_raw;
            let state_out = &mut scratch.state_arena;
            let id_map = &scratch.id_to_local;
            let raw_map = &scratch.raw_to_local;
            rewrite_rewards_pubkeys_advancing(&mut rr, state_out, |pk| {
                lookup_local_cpk(id_map, raw_map, remap, pk)
            })
            .map_err(|e| format!("encode tx {ti} rewards: {e}"))?;
        }
        // 5. Return data (map program_id to unified local ID!)
        if let Some(rd_raw) = parsed.rd_raw {
            let mut rdr = rd_raw;
            let state_out = &mut scratch.state_arena;
            let id_map = &scratch.id_to_local;
            let raw_map = &scratch.raw_to_local;
            rewrite_return_data_pubkey_advancing(&mut rdr, state_out, |pk| {
                lookup_local_cpk(id_map, raw_map, remap, pk)
            })
            .map_err(|e| format!("encode tx {ti} return_data: {e}"))?;
        }
        // 6. CU / Cost units (v5 predicts deterministic CU & cost-unit baselines!)
        if let Some(cu) = parsed.compute_units_consumed {
            if is_v5 && tx_pred.predicted_cu != 0 {
                write_i64(
                    &mut scratch.state_arena,
                    cu.wrapping_sub(tx_pred.predicted_cu) as i64,
                );
            } else {
                write_u64(&mut scratch.state_arena, cu);
            }
        }
        if let Some(cs) = parsed.cost_units {
            if is_v5 {
                let pred_cost = tx_pred
                    .predicted_cost_units(parsed.compute_units_consumed, scratch.loaded_w.len());
                write_i64(&mut scratch.state_arena, cs.wrapping_sub(pred_cost) as i64);
            } else {
                write_u64(&mut scratch.state_arena, cs);
            }
        }

        // Patch 1-byte presence_mask
        scratch.state_arena[mask_pos] = mask;
    }

    // Serialize Frame 1 directly into persistent `scratch.frame1_bytes`:
    // - `v5` (`1b-2F`): `[F1a: tx_flags + accounts_len + f1a_arena][F1b: instr_len + msg_arena + consensus_tail]`
    // - `v2..v4`: `[restarts][tx_flags][msg_len][msg_arena][consensus_tail]`
    let f1_need = 64
        + scratch.restarts.len() * 8
        + scratch.tx_flags.len() * 2
        + scratch.f1a_arena.len()
        + scratch.msg_arena.len();
    if scratch.frame1_bytes.capacity() < f1_need {
        scratch.frame1_bytes.reserve(f1_need);
    }
    if is_v5 {
        write_u32(&mut scratch.frame1_bytes, scratch.tx_flags.len() as u32);
        for &f in &scratch.tx_flags {
            write_u32(&mut scratch.frame1_bytes, f);
        }
        write_u32(&mut scratch.frame1_bytes, scratch.f1a_arena.len() as u32);
        scratch.frame1_bytes.extend_from_slice(&scratch.f1a_arena);
        scratch.frame1a_len = scratch.frame1_bytes.len();
        write_u32(&mut scratch.frame1_bytes, scratch.msg_arena.len() as u32);
        scratch.frame1_bytes.extend_from_slice(&scratch.msg_arena);
    } else {
        scratch.frame1a_len = 0;
        write_u32(&mut scratch.frame1_bytes, scratch.restarts.len() as u32);
        for rr in &scratch.restarts {
            write_u32(&mut scratch.frame1_bytes, rr.msg_offset_delta);
            write_u32(&mut scratch.frame1_bytes, rr.state_offset_delta);
            write_u32(&mut scratch.frame1_bytes, rr.trace_offset_delta);
            write_u32(&mut scratch.frame1_bytes, rr.sig_delta);
        }
        write_u32(&mut scratch.frame1_bytes, scratch.tx_flags.len() as u32);
        for &f in &scratch.tx_flags {
            write_u32(&mut scratch.frame1_bytes, f);
        }
        write_u32(&mut scratch.frame1_bytes, scratch.msg_arena.len() as u32);
        scratch.frame1_bytes.extend_from_slice(&scratch.msg_arena);
    }
    match consensus_block_id {
        None => scratch.frame1_bytes.push(0),
        Some(id) => {
            scratch.frame1_bytes.push(1);
            scratch.frame1_bytes.extend_from_slice(&id);
        }
    }
    let block_markers_len = block_markers.len();
    write_u32(&mut scratch.frame1_bytes, block_markers_len as u32);
    for m in block_markers {
        write_u32(&mut scratch.frame1_bytes, m.len() as u32);
        scratch.frame1_bytes.extend_from_slice(m);
    }

    // Serialize Frame 2 directly into persistent `scratch.frame2_bytes` (zero alloc for common None rewards!)
    if let Some(rw) = header.rewards.as_ref() {
        scratch.mapped_rewards.clear();
        scratch.mapped_rewards.reserve(rw.decoded.len());
        for r in &rw.decoded {
            let mut r2 = r.clone();
            r2.pubkey = scratch.to_local_cpk(r.pubkey, remap)?;
            scratch.mapped_rewards.push(r2);
        }
        let mapped_rw = Some(ArchiveV2HotRewards {
            num_partitions: rw.num_partitions,
            decoded: std::mem::take(&mut scratch.mapped_rewards),
        });
        wincode::config::serialize_into(&mut scratch.frame2_bytes, &mapped_rw, write_cfg)
            .map_err(|e| format!("encode Frame 2 block_rewards: {e}"))?;
        if let Some(rw_back) = mapped_rw {
            scratch.mapped_rewards = rw_back.decoded;
        }
    } else {
        // Option::<ArchiveV2HotRewards>::None encodes as single 0x00 byte in wincode!
        scratch.frame2_bytes.push(0);
    }
    write_u32(&mut scratch.frame2_bytes, scratch.state_arena.len() as u32);
    scratch.frame2_bytes.extend_from_slice(&scratch.state_arena);

    // Finalize strictly sorted Frame 0 filter lists directly inside `scratch.frame0`!
    // Because `1..=k_id` are already sorted by `block_pubkey_ids` ASC and `k_id+1..` by
    // `block_pubkey_raws` ASC, sorting `prog_lids` directly yields strictly ascending IDs & raws!
    scratch.prog_lids.sort_unstable();
    let k_id_usize = scratch.frame0.block_pubkey_ids.len();
    for &lid in &scratch.prog_lids {
        let idx = (lid - 1) as usize;
        if idx < k_id_usize {
            scratch
                .frame0
                .block_program_ids
                .push(scratch.frame0.block_pubkey_ids[idx]);
        } else {
            scratch
                .frame0
                .block_program_raws
                .push(scratch.frame0.block_pubkey_raws[idx - k_id_usize]);
        }
    }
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

    let (blockhash_id, previous_blockhash_id) = options
        .blockhash_id_override
        .unwrap_or((header.blockhash_id, header.previous_blockhash_id));
    let reward_count = header
        .rewards
        .as_ref()
        .map_or(0, |r| r.decoded.len() as u32);

    scratch.frame0.format_version = if is_v5 {
        ARCHIVE_V3_FRAME0_VERSION_V5
    } else {
        ARCHIVE_V3_FRAME0_VERSION
    };
    scratch.frame0.slot = header.slot;
    scratch.frame0.parent_slot = header.parent_slot;
    scratch.frame0.blockhash_id = blockhash_id;
    scratch.frame0.previous_blockhash_id = previous_blockhash_id;
    scratch.frame0.block_time = header.block_time;
    scratch.frame0.block_height = header.block_height;
    scratch.frame0.reward_count = reward_count;
    scratch.frame0.has_rewards_envelope = header.rewards.is_some();
    scratch.frame0.tx_count = tx_count;
    scratch.frame0.slot_stored_lens = [0, 0, 0];
    scratch
        .frame0
        .signature_counts
        .extend_from_slice(&scratch.block_sig_counts);

    let rewards_kind = match header.rewards.as_ref() {
        None => crate::ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE,
        Some(r) if r.decoded.is_empty() => crate::ARCHIVE_V3_SLOT_OFFSETS_REWARDS_EMPTY,
        Some(_) => crate::ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY,
    };

    if options.mark_empty_logs_and_inner_ix_gap && all_txs_empty_logs_and_inner {
        has_incomplete_metadata = true;
    }

    Ok(V3EncodedBlockSummary {
        slot: header.slot,
        parent_slot: header.parent_slot,
        block_time: header.block_time,
        block_height: header.block_height,
        rewards_kind,
        has_alpenglow_markers: block_markers_len > 0,
        has_incomplete_metadata,
        has_vote_refs: !scratch.frame0.block_vote_refs.is_empty(),
        tx_count,
        reward_count: u64::from(reward_count),
        msg_source_bytes: message_bytes.len() as u64,
        meta_source_bytes: metadata_bytes.len() as u64,
    })
}

/// Reconstruct a full `ArchiveV2HotBlockBlob` from uncompressed V3 Frames 0..=3.
///
/// Passing `frame2_bytes = None` yields a Ledger-only block (`metadata_bytes` empty);
/// passing `frame3_bytes = None` yields a Ledger + State block (with `inner_instructions = None`,
/// `logs = None` on all txs) without ever decompressing Frame 3 (`41.5%` of bytes).
pub fn decode_v3_frames_to_hot_block(
    frame0: &ArchiveV3Frame0Header,
    frame1_bytes: &[u8],
    frame2_bytes: Option<&[u8]>,
    frame3_bytes: Option<&[u8]>,
) -> Result<ArchiveV2HotBlockBlob, String> {
    let mut scratch = V3DecodeScratch::default();
    decode_v3_frames_to_hot_block_with_scratch(
        frame0,
        frame1_bytes,
        frame2_bytes,
        frame3_bytes,
        &mut scratch,
    )
}

/// Reusable-scratch zero-per-tx-allocation version of [`decode_v3_frames_to_hot_block`].
pub fn decode_v3_frames_to_hot_block_with_scratch(
    frame0: &ArchiveV3Frame0Header,
    frame1_bytes: &[u8],
    frame2_bytes: Option<&[u8]>,
    frame3_bytes: Option<&[u8]>,
    scratch: &mut V3DecodeScratch,
) -> Result<ArchiveV2HotBlockBlob, String> {
    decode_v3_frames_to_hot_block_prefix_with_scratch(
        frame0,
        frame1_bytes,
        frame2_bytes,
        frame3_bytes,
        scratch,
        None,
    )
}

/// Key-source-aware version of [`decode_v3_frames_to_hot_block_with_scratch`] supporting `BZV3 v5`.
pub fn decode_v3_frames_to_hot_block_with_keys_and_scratch(
    frame0: &ArchiveV3Frame0Header,
    frame1_bytes: &[u8],
    frame2_bytes: Option<&[u8]>,
    frame3_bytes: Option<&[u8]>,
    key_source: Option<crate::v3_v5::V3KeySource<'_>>,
    scratch: &mut V3DecodeScratch,
) -> Result<ArchiveV2HotBlockBlob, String> {
    decode_v3_frames_to_hot_block_prefix_with_keys_and_scratch(
        frame0,
        frame1_bytes,
        frame2_bytes,
        frame3_bytes,
        key_source,
        scratch,
        None,
    )
}

/// Decode only transactions `0..=max_tx_index` (or all transactions when `None`),
/// avoiding sibling transaction decoding/stitching and multi-MB buffer reservations
/// on surgical single-tx (`SURGICAL_TX`) lookups.
pub fn decode_v3_frames_to_hot_block_prefix_with_scratch(
    frame0: &ArchiveV3Frame0Header,
    frame1_bytes: &[u8],
    frame2_bytes: Option<&[u8]>,
    frame3_bytes: Option<&[u8]>,
    scratch: &mut V3DecodeScratch,
    max_tx_index: Option<usize>,
) -> Result<ArchiveV2HotBlockBlob, String> {
    decode_v3_frames_to_hot_block_prefix_with_keys_and_scratch(
        frame0,
        frame1_bytes,
        frame2_bytes,
        frame3_bytes,
        None,
        scratch,
        max_tx_index,
    )
}

/// Key-source-aware prefix decoder supporting `BZV3 v5` Frame 3 embedded key expansion (`O1`).
pub fn decode_v3_frames_to_hot_block_prefix_with_keys_and_scratch(
    frame0: &ArchiveV3Frame0Header,
    frame1_bytes: &[u8],
    frame2_bytes: Option<&[u8]>,
    frame3_bytes: Option<&[u8]>,
    key_source: Option<crate::v3_v5::V3KeySource<'_>>,
    scratch: &mut V3DecodeScratch,
    max_tx_index: Option<usize>,
) -> Result<ArchiveV2HotBlockBlob, String> {
    scratch.reset_block(frame0.tx_pubkey_count());
    let f1 = decode_v3_frame1_borrowed(
        frame1_bytes,
        frame0.tx_count,
        frame0.is_v5(),
        &mut scratch.tx_flags,
    )?;
    let (block_rewards, state_r) = match frame2_bytes {
        Some(b) => {
            let (rw, sb) = decode_v3_frame2_borrowed(b)?;
            validate_frame2_rewards(frame0, &rw)?;
            (rw, Some(sb))
        }
        None => (None, None),
    };
    decode_v3_frames_inner(
        frame0,
        f1,
        block_rewards,
        state_r,
        frame3_bytes,
        key_source,
        scratch,
        max_tx_index,
    )
}

#[allow(clippy::too_many_arguments)]
fn decode_v3_frames_inner<'a>(
    frame0: &ArchiveV3Frame0Header,
    f1: BorrowedFrame1<'a>,
    block_rewards: Option<ArchiveV2HotRewards>,
    state_r: Option<&'a [u8]>,
    frame3_bytes: Option<&'a [u8]>,
    key_source: Option<crate::v3_v5::V3KeySource<'_>>,
    scratch: &mut V3DecodeScratch,
    max_tx_index: Option<usize>,
) -> Result<ArchiveV2HotBlockBlob, String> {
    let mut blob = empty_hot_block_blob();
    decode_v3_frames_inner_into(
        frame0,
        f1,
        block_rewards,
        state_r,
        frame3_bytes,
        key_source,
        scratch,
        max_tx_index,
        &mut blob,
    )?;
    Ok(blob)
}

#[allow(clippy::too_many_arguments)]
fn decode_v3_frames_inner_into<'a>(
    frame0: &ArchiveV3Frame0Header,
    f1: BorrowedFrame1<'a>,
    mut block_rewards: Option<ArchiveV2HotRewards>,
    mut state_r: Option<&'a [u8]>,
    frame3_bytes: Option<&'a [u8]>,
    key_source: Option<crate::v3_v5::V3KeySource<'_>>,
    scratch: &mut V3DecodeScratch,
    max_tx_index: Option<usize>,
    out_blob: &mut ArchiveV2HotBlockBlob,
) -> Result<(), String> {
    let is_v5 = frame0.is_v5();
    if is_v5
        && frame3_bytes.is_some()
        && let Some(ks) = key_source
    {
        ks.resolve_frame0_tx_keys(frame0, &mut scratch.v5_frame0_tx_keys)?;
    }

    if let Some(ref mut rw) = block_rewards {
        for r in &mut rw.decoded {
            r.pubkey = frame0.resolve_local_cpk(r.pubkey)?;
        }
    }

    let total_txs = scratch.tx_flags.len();
    let limit = max_tx_index.map_or(total_txs, |m| m.saturating_add(1).min(total_txs));
    let mut tx_rows = std::mem::take(&mut out_blob.tx_rows);
    tx_rows.clear();
    if tx_rows.capacity() < limit {
        tx_rows.reserve(limit);
    }
    let msg_cap = if limit < total_txs {
        limit
            .saturating_mul(512)
            .min(f1.message_bytes.len() + f1.message_bytes.len() / 8)
    } else {
        f1.message_bytes.len() + f1.message_bytes.len() / 8
    };
    let meta_full_cap = state_r.map_or(0, |s| s.len() * 2) + frame3_bytes.map_or(0, |t| t.len());
    let meta_cap = if limit < total_txs {
        limit.saturating_mul(1024).min(meta_full_cap)
    } else {
        meta_full_cap
    };
    let mut message_bytes = std::mem::take(&mut out_blob.message_bytes);
    message_bytes.clear();
    if message_bytes.capacity() < msg_cap {
        message_bytes.reserve(msg_cap);
    }
    let mut metadata_bytes = std::mem::take(&mut out_blob.metadata_bytes);
    metadata_bytes.clear();
    if metadata_bytes.capacity() < meta_cap {
        metadata_bytes.reserve(meta_cap);
    }

    let mut msg_r = f1.message_bytes;
    let mut acct_r = f1.accounts_bytes.unwrap_or(&[]);
    let mut trace_r = frame3_bytes;
    let need_state = state_r.is_some();

    for ti in 0..limit {
        let flags = scratch.tx_flags[ti];
        let is_raw_tx = (flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0;
        let msg_offset: u32 = message_bytes.len() as u32;
        let msg_len: u32;
        let sig_count: u8;
        let mut expected_w_len = 0usize;
        let mut expected_r_len = 0usize;
        let mut tx_pred = crate::v3_v5::V5TxFrame1Predict::default();

        scratch.all_keys.clear();
        scratch.alt_slots.clear();
        scratch.loaded_w.clear();
        scratch.loaded_r.clear();
        scratch.v5_top_prog_lids.clear();

        if is_v5 {
            let f0_sig_count = *frame0
                .signature_counts
                .get(ti)
                .ok_or_else(|| format!("BZV3 v5 Frame 0 missing signature_count for tx {ti}"))?;
            let (sc, pred) = decode_v5_split_message_to_v2_bytes(
                &mut acct_r,
                &mut msg_r,
                &mut message_bytes,
                frame0,
                flags,
                f0_sig_count,
                need_state,
                &mut scratch.all_keys,
                &mut scratch.alt_slots,
                &mut scratch.alt_cache,
                &mut scratch.loaded_w,
                &mut scratch.loaded_r,
                &mut scratch.v5_top_prog_lids,
            )
            .map_err(|e| format!("decode Frame 1 v5 tx {ti} message: {e}"))?;
            sig_count = sc;
            tx_pred = pred;
            msg_len = (message_bytes.len() as u32) - msg_offset;
        } else if is_raw_tx {
            let len = read_u32(&mut msg_r)? as usize;
            let raw = read_slice(&mut msg_r, len)?;
            sig_count = raw.first().copied().unwrap_or(0);
            tx_pred.sig_count = sig_count;
            tx_pred.predicted_fee = u64::from(sig_count) * DEFAULT_LAMPORTS_PER_SIGNATURE;
            message_bytes.extend_from_slice(raw);
            msg_len = raw.len() as u32;
        } else {
            let (sc, w_len, r_len, pred) = decode_message_from_local(
                &mut msg_r,
                &mut message_bytes,
                frame0,
                need_state,
                false,
                &mut scratch.all_keys,
                &mut scratch.alt_slots,
                &mut scratch.v5_top_prog_lids,
            )
            .map_err(|e| format!("decode Frame 1 tx {ti} message: {e}"))?;
            sig_count = sc;
            expected_w_len = w_len;
            expected_r_len = r_len;
            tx_pred = pred;
            msg_len = (message_bytes.len() as u32) - msg_offset;
        }

        let meta_offset = metadata_bytes.len() as u32;
        let mut meta_len = 0u32;
        let mut out_flags = flags;

        if (flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0 {
            if let Some(sr) = state_r.as_mut() {
                let mask = read_u8(sr)?;

                // 1. err -> slice directly from Frame 2!
                let err_raw = if (mask & META_STATE_BIT_ERR) != 0 {
                    let s = *sr;
                    let mut _nm = false;
                    skip_compact_tx_error(sr, &mut _nm)
                        .map_err(|e| format!("decode tx {ti} err: {e}"))?;
                    Some(&s[..s.len() - sr.len()])
                } else {
                    None
                };

                // 2. fee
                let expected_fee = if is_v5 {
                    tx_pred.predicted_fee
                } else {
                    u64::from(sig_count) * DEFAULT_LAMPORTS_PER_SIGNATURE
                };
                let fee = if (mask & META_STATE_BIT_CUSTOM_FEE) != 0 {
                    expected_fee.wrapping_add(read_i64(sr)? as u64)
                } else {
                    expected_fee
                };

                // 3. loaded addresses -> on v5 already decoded from F1a; on v2..v4 decode from F2!
                if is_v5 {
                    if (mask & META_STATE_BIT_LOADED_ADDRS) != 0 {
                        return Err(format!(
                            "BZV3 v5 Frame 2 tx {ti} unexpectedly sets META_STATE_BIT_LOADED_ADDRS"
                        ));
                    }
                    if !scratch.loaded_w.is_empty() || !scratch.loaded_r.is_empty() {
                        scratch.all_keys.extend_from_slice(&scratch.loaded_w);
                        scratch.all_keys.extend_from_slice(&scratch.loaded_r);
                    }
                } else if (mask & META_STATE_BIT_LOADED_ADDRS) != 0 {
                    match read_u8(sr)? {
                        1 => {
                            let total = scratch.alt_slots.len();
                            if expected_w_len + expected_r_len != total {
                                return Err(format!("tx {ti} ALT loaded length mismatch"));
                            }
                            scratch.loaded_w.reserve(expected_w_len);
                            scratch.loaded_r.reserve(expected_r_len);
                            for idx_i in 0..total {
                                let (alt_pk, idx) = scratch.alt_slots[idx_i];
                                let pk = scratch.alt_cache.get_or_try_insert_with(
                                    alt_pk,
                                    idx,
                                    || read_cpk(sr),
                                )?;
                                if idx_i < expected_w_len {
                                    scratch.loaded_w.push(pk);
                                } else {
                                    scratch.loaded_r.push(pk);
                                }
                            }
                        }
                        2 => {
                            let lw_len = read_u32(sr)? as usize;
                            scratch.loaded_w.reserve(lw_len.min(1024));
                            for _ in 0..lw_len {
                                scratch.loaded_w.push(read_cpk(sr)?);
                            }
                            let lr_len = read_u32(sr)? as usize;
                            scratch.loaded_r.reserve(lr_len.min(1024));
                            for _ in 0..lr_len {
                                scratch.loaded_r.push(read_cpk(sr)?);
                            }
                        }
                        m => return Err(format!("tx {ti} invalid ALT mode {m}")),
                    }
                    scratch.all_keys.extend_from_slice(&scratch.loaded_w);
                    scratch.all_keys.extend_from_slice(&scratch.loaded_r);
                }

                // Resolve v5 top-level program indices -> local pubkey IDs once all_keys is complete
                if is_v5 && trace_r.is_some() {
                    for slot_p in &mut scratch.v5_top_prog_lids {
                        let p_idx = *slot_p as usize;
                        *slot_p = match scratch.all_keys.get(p_idx) {
                            Some(&CompactPubkey::Id(lid)) => lid,
                            _ => 0,
                        };
                    }
                }

                // 4. SOL balances
                let sol_hdr = read_u8(sr)?;
                let sol_raw_fallback = if (sol_hdr & 1) != 0 {
                    if sol_hdr != 0x01 {
                        return Err(format!(
                            "tx {ti} invalid SOL RawFallback header {sol_hdr:#x}"
                        ));
                    }
                    let start = *sr;
                    let pre_n = read_u32(sr)? as usize;
                    for _ in 0..pre_n {
                        let _ = read_u64(sr)?;
                    }
                    let post_n = read_u32(sr)? as usize;
                    for _ in 0..post_n {
                        let _ = read_u64(sr)?;
                    }
                    Some(&start[..start.len() - sr.len()])
                } else {
                    let has_pre_ov = (sol_hdr & (1 << 1)) != 0;
                    let sol_zero_sum = is_v5 && (sol_hdr & (1 << 2)) != 0;
                    let changed_count = if is_v5 {
                        let inline_ch = (sol_hdr >> 3) as usize;
                        if inline_ch == 31 {
                            read_u32(sr)? as usize
                        } else {
                            inline_ch
                        }
                    } else {
                        let inline_ch = (sol_hdr >> 2) as usize;
                        if inline_ch == 63 {
                            read_u32(sr)? as usize
                        } else {
                            inline_ch
                        }
                    };
                    scratch.pre_balances.clear();
                    scratch.pre_balances.reserve(scratch.all_keys.len());
                    for i in 0..scratch.all_keys.len() {
                        let pk = scratch.all_keys[i];
                        let val = scratch
                            .sol_state
                            .get_or_try_insert_with(pk, || read_u64(sr))?;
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
                                    return Err("non-ascending SOL pre_override index".to_string());
                                }
                                pos.checked_add(d).ok_or("SOL index overflow")?
                            };
                            let delta = read_i64(sr)?;
                            let slot = scratch
                                .pre_balances
                                .get_mut(pos as usize)
                                .ok_or("SOL pre_override index out of bounds")?;
                            *slot = slot.wrapping_add(delta as u64);
                            scratch
                                .sol_state
                                .insert(scratch.all_keys[pos as usize], *slot);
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
                                return Err("non-ascending SOL post_change index".to_string());
                            }
                            pos.checked_add(d).ok_or("SOL index overflow")?
                        };
                        if sol_zero_sum && pos == 0 {
                            return Err(
                                "v5 SOL zero-sum stream must not include account 0".to_string()
                            );
                        }
                        let delta = read_i64(sr)?;
                        sum_other += i128::from(delta);
                        let slot = scratch
                            .post_balances
                            .get_mut(pos as usize)
                            .ok_or("SOL post_change index out of bounds")?;
                        *slot = slot.wrapping_add(delta as u64);
                        scratch
                            .sol_state
                            .insert(scratch.all_keys[pos as usize], *slot);
                    }
                    if sol_zero_sum {
                        let pre0 = *scratch
                            .pre_balances
                            .first()
                            .ok_or("v5 SOL zero-sum on empty account list")?;
                        let post0 =
                            u64::try_from(i128::from(pre0) - i128::from(fee) - sum_other)
                                .map_err(|_| "v5 SOL zero-sum reconstructed balance out of u64")?;
                        scratch.post_balances[0] = post0;
                        scratch.sol_state.insert(scratch.all_keys[0], post0);
                    }
                    None
                };

                // ---- Begin direct streaming write of CompactMetaV1 into metadata_bytes! ----
                // 1. err
                if let Some(raw) = err_raw {
                    metadata_bytes.push(1);
                    metadata_bytes.extend_from_slice(raw);
                } else {
                    metadata_bytes.push(0);
                }
                // 2. fee
                write_u64(&mut metadata_bytes, fee);
                // 3 & 4. pre_balances & post_balances
                if let Some(raw_both) = sol_raw_fallback {
                    metadata_bytes.extend_from_slice(raw_both);
                } else {
                    write_u64_vec(&mut metadata_bytes, &scratch.pre_balances);
                    write_u64_vec(&mut metadata_bytes, &scratch.post_balances);
                }

                let mut v5_tail = if is_v5 {
                    let mut buf = std::mem::take(&mut scratch.v5_meta_tail);
                    buf.clear();
                    buf
                } else {
                    Vec::new()
                };
                if !is_v5 {
                    if let Some(tr) = trace_r.as_mut() {
                        let i_start = *tr;
                        let mut _nm = false;
                        skip_inner_instructions(tr, &mut _nm, None)
                            .map_err(|e| format!("decode tx {ti} inner_instructions: {e}"))?;
                        metadata_bytes.extend_from_slice(&i_start[..i_start.len() - tr.len()]);
                        rewrite_logs_pubkeys_advancing(tr, &mut metadata_bytes, false, |pk| {
                            frame0.resolve_tx_local_cpk(pk)
                        })
                        .map_err(|e| format!("decode tx {ti} logs: {e}"))?;
                    } else {
                        metadata_bytes.push(0); // inner_instructions = None
                        metadata_bytes.push(0); // logs = None
                    }
                }
                let tail_out: &mut Vec<u8> = if is_v5 {
                    &mut v5_tail
                } else {
                    &mut metadata_bytes
                };

                // 7 & 8. pre_token_balances & post_token_balances (dense O(1) slots, ZERO BTreeMap!)
                {
                    let op_count = if (mask & META_STATE_BIT_TOKEN_OPS) != 0 {
                        read_u32(sr)?
                    } else {
                        0
                    };
                    if op_count == TOKEN_OP_RAW_FALLBACK_SENTINEL {
                        rewrite_tb_vec_from_local(sr, tail_out, frame0)?;
                        rewrite_tb_vec_from_local(sr, tail_out, frame0)?;
                    } else if op_count == 0 && scratch.tok_state.is_empty() {
                        tail_out.push(0);
                        tail_out.push(0);
                    } else {
                        let keys_len = scratch.all_keys.len();
                        let cur_gen = scratch.ensure_tb_slots(keys_len);
                        let mut pre_count = 0usize;
                        let mut post_count = 0usize;
                        let mut max_touched = 0usize;

                        if !scratch.tok_state.is_empty() {
                            for i in 0..keys_len {
                                if let Some(&st) = scratch.tok_state.get(scratch.all_keys[i]) {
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
                                    return Err("non-ascending token op index".to_string());
                                }
                                idx.checked_add(pd).ok_or("token op index overflow")?
                            };
                            let iu = idx as usize;
                            if iu >= keys_len {
                                return Err(format!("tx {ti} token op idx {idx} out of bounds"));
                            }
                            if iu + 1 > max_touched {
                                max_touched = iu + 1;
                            }
                            let op_code = tag & 0x07;
                            let allowed_tag_mask: u8 = if op_code == 1 { 0x1F } else { 0x07 };
                            if (tag & !allowed_tag_mask) != 0 {
                                return Err(format!(
                                    "token op tag {tag:#x} has nonzero reserved bits"
                                ));
                            }
                            match op_code {
                                0 => {
                                    let delta = read_i64(sr)?;
                                    if scratch.post_tb_gen[iu] != cur_gen {
                                        return Err(
                                            "token delta op on unpredicted index".to_string()
                                        );
                                    }
                                    scratch.post_tb_val[iu].amount =
                                        scratch.post_tb_val[iu].amount.wrapping_add(delta as u64);
                                }
                                1 => {
                                    let kind = (tag >> 3) & 0x03;
                                    let mint_idx = read_u32(sr)? as usize;
                                    let bm = frame0
                                        .block_mints
                                        .get(mint_idx)
                                        .ok_or("mint_idx out of bounds")?;
                                    let res_mint = Some(frame0.resolve_tx_local_cpk(bm.mint)?);
                                    let res_prog = bm
                                        .program_id
                                        .map(|p| frame0.resolve_tx_local_cpk(p))
                                        .transpose()?;
                                    let owner = Some(frame0.resolve_tx_local_cpk(read_cpk(sr)?)?);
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
                                        return Err(format!(
                                            "token override pmask {pmask:#x} has nonzero reserved bits"
                                        ));
                                    }
                                    if scratch.pre_tb_gen[iu] == cur_gen {
                                        scratch.pre_tb_gen[iu] = 0;
                                        pre_count -= 1;
                                    }
                                    if scratch.post_tb_gen[iu] == cur_gen {
                                        scratch.post_tb_gen[iu] = 0;
                                        post_count -= 1;
                                    }
                                    if (pmask & 1) != 0 {
                                        scratch.pre_tb_val[iu] =
                                            decode_tok_override_state_resolved(sr, frame0)?;
                                        scratch.pre_tb_gen[iu] = cur_gen;
                                        pre_count += 1;
                                    }
                                    if (pmask & 2) != 0 {
                                        scratch.post_tb_val[iu] =
                                            decode_tok_override_state_resolved(sr, frame0)?;
                                        scratch.post_tb_gen[iu] = cur_gen;
                                        post_count += 1;
                                    }
                                }
                                5 if is_v5 => {
                                    if scratch.pre_tb_gen[iu] != cur_gen
                                        || scratch.post_tb_gen[iu] != cur_gen
                                    {
                                        return Err("v5 token zero-sum op 5 on unpredicted index"
                                            .to_string());
                                    }
                                    let target_mint = scratch.pre_tb_val[iu]
                                        .mint
                                        .ok_or("v5 token zero-sum op 5 missing mint")?;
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
                                    let pre_amt = scratch.pre_tb_val[iu].amount;
                                    scratch.post_tb_val[iu].amount = u64::try_from(
                                        i128::from(pre_amt) - sum_other,
                                    )
                                    .map_err(|_| "v5 token zero-sum op 5 balance out of u64")?;
                                }
                                6 if is_v5 => {
                                    let mint_idx = read_u32(sr)? as usize;
                                    let bm = frame0
                                        .block_mints
                                        .get(mint_idx)
                                        .ok_or("mint_idx out of bounds")?;
                                    let res_mint = frame0.resolve_tx_local_cpk(bm.mint)?;
                                    let res_prog = bm
                                        .program_id
                                        .map(|p| frame0.resolve_tx_local_cpk(p))
                                        .transpose()?;
                                    let owner = Some(frame0.resolve_tx_local_cpk(read_cpk(sr)?)?);
                                    let amt1 = read_u64(sr)?;
                                    let mut sum_other = 0i128;
                                    for j in 0..iu {
                                        if scratch.pre_tb_gen[j] == cur_gen
                                            && scratch.post_tb_gen[j] == cur_gen
                                            && scratch.pre_tb_val[j].mint == Some(res_mint)
                                            && scratch.post_tb_val[j].mint == Some(res_mint)
                                        {
                                            sum_other += i128::from(scratch.post_tb_val[j].amount)
                                                - i128::from(scratch.pre_tb_val[j].amount);
                                        }
                                    }
                                    let amt2 = u64::try_from(i128::from(amt1) - sum_other)
                                        .map_err(|_| "v5 token zero-sum op 6 balance out of u64")?;
                                    if scratch.pre_tb_gen[iu] != cur_gen {
                                        scratch.pre_tb_gen[iu] = cur_gen;
                                        pre_count += 1;
                                    }
                                    scratch.pre_tb_val[iu] = TokenAcctState {
                                        mint: Some(res_mint),
                                        owner,
                                        program_id: res_prog,
                                        decimals: bm.decimals,
                                        amount: amt1,
                                    };
                                    if scratch.post_tb_gen[iu] != cur_gen {
                                        scratch.post_tb_gen[iu] = cur_gen;
                                        post_count += 1;
                                    }
                                    scratch.post_tb_val[iu] = TokenAcctState {
                                        mint: Some(res_mint),
                                        owner,
                                        program_id: res_prog,
                                        decimals: bm.decimals,
                                        amount: amt2,
                                    };
                                }
                                other => return Err(format!("invalid token op_code {other}")),
                            }
                        }

                        // Emit pre_token_balances + post_token_balances & update tok_state
                        if pre_count == 0 && post_count == 0 {
                            tail_out.push(0);
                            tail_out.push(0);
                        } else {
                            write_u32(tail_out, pre_count as u32);
                            if pre_count > 0 {
                                for i in 0..max_touched {
                                    if scratch.pre_tb_gen[i] == cur_gen {
                                        write_token_balance_wire(
                                            tail_out,
                                            i as u32,
                                            &scratch.pre_tb_val[i],
                                        );
                                    }
                                }
                            }
                            write_u32(tail_out, post_count as u32);
                            if post_count > 0 {
                                for i in 0..max_touched {
                                    if scratch.post_tb_gen[i] == cur_gen {
                                        write_token_balance_wire(
                                            tail_out,
                                            i as u32,
                                            &scratch.post_tb_val[i],
                                        );
                                    }
                                }
                            }
                            for i in 0..max_touched {
                                if scratch.post_tb_gen[i] == cur_gen {
                                    scratch
                                        .tok_state
                                        .insert(scratch.all_keys[i], scratch.post_tb_val[i]);
                                } else if scratch.pre_tb_gen[i] == cur_gen {
                                    scratch.tok_state.remove(scratch.all_keys[i]);
                                }
                            }
                        }
                    }
                }

                // 9. rewards (resolve local -> epoch pubkeys!)
                if (mask & META_STATE_BIT_REWARDS) != 0 {
                    rewrite_rewards_pubkeys_advancing(sr, tail_out, |pk| {
                        frame0.resolve_tx_local_cpk(pk)
                    })
                    .map_err(|e| format!("decode tx {ti} rewards: {e}"))?;
                } else {
                    tail_out.push(0);
                }

                // 10 & 11. loaded_writable_addresses & loaded_readonly_addresses
                write_u32(tail_out, scratch.loaded_w.len() as u32);
                for &pk in &scratch.loaded_w {
                    write_cpk(tail_out, frame0.resolve_tx_local_cpk(pk)?);
                }
                write_u32(tail_out, scratch.loaded_r.len() as u32);
                for &pk in &scratch.loaded_r {
                    write_cpk(tail_out, frame0.resolve_tx_local_cpk(pk)?);
                }

                // 12. return_data (resolve local -> epoch program_id!)
                if (mask & META_STATE_BIT_RETURN_DATA) != 0 {
                    tail_out.push(1);
                    rewrite_return_data_pubkey_advancing(sr, tail_out, |pk| {
                        frame0.resolve_tx_local_cpk(pk)
                    })
                    .map_err(|e| format!("decode tx {ti} return_data: {e}"))?;
                } else {
                    tail_out.push(0);
                }

                // 13. compute_units_consumed
                let tx_cu = if (mask & META_STATE_BIT_COMPUTE_UNITS) != 0 {
                    let cu = if is_v5 && tx_pred.predicted_cu != 0 {
                        tx_pred.predicted_cu.wrapping_add(read_i64(sr)? as u64)
                    } else {
                        read_u64(sr)?
                    };
                    tail_out.push(1);
                    write_u64(tail_out, cu);
                    Some(cu)
                } else {
                    tail_out.push(0);
                    None
                };

                // 14. cost_units
                if (mask & META_STATE_BIT_COST_UNITS) != 0 {
                    let cs = if is_v5 {
                        tx_pred
                            .predicted_cost_units(tx_cu, scratch.loaded_w.len())
                            .wrapping_add(read_i64(sr)? as u64)
                    } else {
                        read_u64(sr)?
                    };
                    tail_out.push(1);
                    write_u64(tail_out, cs);
                } else {
                    tail_out.push(0);
                }

                // For BZV3 v5, now emit Frame 3 (fields 5 & 6) using `tx_cu` and append `v5_meta_tail` (fields 7..14)!
                if is_v5 {
                    if let Some(tr) = trace_r.as_mut() {
                        crate::v3_v5::decode_v5_inner_instructions_to_wincode(
                            tr,
                            &scratch.all_keys,
                            &scratch.v5_frame0_tx_keys,
                            &mut scratch.v5_patches,
                            &mut scratch.v5_cpi_trace,
                            &mut metadata_bytes,
                        )
                        .map_err(|e| {
                            format!("decode Frame 3 v5 tx {ti} inner_instructions: {e}")
                        })?;
                        scratch.v5_log_state.reset(tx_pred.cu_limit, tx_cu);
                        crate::v3_v5::decode_v5_logs_to_wincode(
                            tr,
                            frame0,
                            &scratch.all_keys,
                            &scratch.v5_frame0_tx_keys,
                            &scratch.v5_top_prog_lids,
                            &scratch.v5_cpi_trace,
                            &mut scratch.v5_log_state,
                            &mut scratch.v5_patches,
                            &mut metadata_bytes,
                        )
                        .map_err(|e| format!("decode Frame 3 v5 tx {ti} logs: {e}"))?;
                    } else {
                        metadata_bytes.push(0);
                        metadata_bytes.push(0);
                    }
                    metadata_bytes.extend_from_slice(&v5_tail);
                    scratch.v5_meta_tail = v5_tail;
                }

                meta_len = metadata_bytes.len() as u32 - meta_offset;
            } else {
                out_flags &= !ARCHIVE_V2_TX_FLAG_HAS_METADATA;
            }
        }

        tx_rows.push(ArchiveV2HotTxRow {
            tx_index: ti as u32,
            flags: out_flags,
            message_offset: msg_offset,
            message_len: msg_len,
            metadata_offset: meta_offset,
            metadata_len: meta_len,
            signature_count: sig_count,
            reserved: [0; 3],
        });
    }

    if limit == total_txs {
        if !acct_r.is_empty() {
            return Err(format!(
                "Frame 1a accounts_bytes has {} trailing bytes",
                acct_r.len()
            ));
        }
        if !msg_r.is_empty() {
            return Err(format!(
                "Frame 1 message_bytes has {} trailing bytes",
                msg_r.len()
            ));
        }
        if let Some(sr) = state_r
            && !sr.is_empty()
        {
            return Err(format!(
                "Frame 2 state_bytes has {} trailing bytes",
                sr.len()
            ));
        }
        if let Some(tr) = trace_r
            && !tr.is_empty()
        {
            return Err(format!(
                "Frame 3 trace_bytes has {} trailing bytes",
                tr.len()
            ));
        }
    }

    *out_blob = ArchiveV2HotBlockBlob {
        header: ArchiveV2HotBlockHeader {
            slot: frame0.slot,
            parent_slot: frame0.parent_slot,
            blockhash_id: frame0.blockhash_id,
            previous_blockhash_id: frame0.previous_blockhash_id,
            block_time: frame0.block_time,
            block_height: frame0.block_height,
            rewards: block_rewards,
        },
        tx_count: frame0.tx_count,
        tx_rows,
        message_bytes,
        metadata_bytes,
        consensus_block_id: f1.consensus_block_id,
        block_markers: f1.block_markers,
    };
    Ok(())
}

/// Fast Frame-1-only signature-count extractor for `GET /block/:slot.bin` and
/// `transactionDetails: "signatures"`: skips Frames 2 & 3 and avoids allocating
/// or re-serializing any V2 `message_bytes` / `metadata_bytes`.
pub fn extract_v3_frame1_sig_counts(
    frame0: &ArchiveV3Frame0Header,
    frame1_bytes: &[u8],
) -> Result<Vec<u8>, String> {
    if frame0.has_signature_counts() {
        return Ok(frame0.signature_counts.clone());
    }
    if frame0.is_v5() {
        return Err("BZV3 v5 Frame 0 must always carry inline signature_counts".to_string());
    }
    let mut tx_flags = Vec::with_capacity(frame0.tx_count as usize);
    let mut sig_counts = Vec::with_capacity(frame0.tx_count as usize);
    let f1 = decode_v3_frame1_borrowed(frame1_bytes, frame0.tx_count, false, &mut tx_flags)?;
    let mut msg_r = f1.message_bytes;
    let mut msg_scratch = crate::wire_decode::MessageScratch::default();
    for (ti, &flags) in tx_flags.iter().enumerate() {
        if (flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0 {
            let len = read_u32(&mut msg_r)? as usize;
            let raw = read_slice(&mut msg_r, len)?;
            sig_counts.push(raw.first().copied().unwrap_or(0));
        } else {
            msg_scratch
                .decode_current_prefix(&mut msg_r)
                .map_err(|e| format!("scan Frame 1 tx {ti} sig count: {e}"))?;
            sig_counts.push(msg_scratch.header.num_required_signatures);
        }
    }
    if !msg_r.is_empty() {
        return Err(format!(
            "Frame 1 message_bytes has {} trailing bytes",
            msg_r.len()
        ));
    }
    Ok(sig_counts)
}

/// Decode ONLY the leading `block_rewards` envelope of Frame 2 without decoding any per-tx state.
pub fn decode_v3_frame2_rewards_only(
    frame0: &ArchiveV3Frame0Header,
    frame2_bytes: &[u8],
) -> Result<Option<ArchiveV2HotRewards>, String> {
    let mut r = frame2_bytes;
    let block_rewards =
        <Option<ArchiveV2HotRewards> as SchemaRead<BlockRewardsReadCfg>>::get(&mut r)
            .map_err(|e| format!("decode Frame 2 block_rewards: {e}"))?;
    validate_frame2_rewards(frame0, &block_rewards)?;
    Ok(block_rewards)
}

/// Scan Frame 1 messages (+ optional Frame 2 `block_rewards`) and return ONLY the strictly
/// ascending subset of `frame0.block_pubkey_ids` referenced by `/block-lite/:slot`.
/// Skips all metadata-only pubkeys (loaded ALT addresses, token balance mints/owners/programs,
/// and log programs) to cut cold `registry.bin` R2 GETs by 40-60% on modern eras.
pub fn extract_v3_frame1_lite_pubkey_ids(
    frame0: &ArchiveV3Frame0Header,
    frame1_bytes: &[u8],
    block_rewards: Option<&ArchiveV2HotRewards>,
) -> Result<Vec<u32>, String> {
    let k_id = frame0.block_pubkey_ids.len();
    let r_id = frame0.reward_only_pubkey_ids.len();
    let k_raw = frame0.block_pubkey_raws.len();
    let mut used = vec![false; k_id];
    let mut used_rew = if r_id > 0 {
        vec![false; r_id]
    } else {
        Vec::new()
    };
    if let Some(rw) = block_rewards {
        for reward in &rw.decoded {
            if let CompactPubkey::Id(id) = reward.pubkey
                && id >= 1
            {
                let idx = (id - 1) as usize;
                if idx < k_id {
                    used[idx] = true;
                } else if idx >= k_id + k_raw {
                    let r_idx = idx - k_id - k_raw;
                    if r_idx < r_id {
                        used_rew[r_idx] = true;
                    }
                }
            }
        }
    }
    let mut tx_flags = Vec::with_capacity(frame0.tx_count as usize);
    if frame0.is_v5() {
        let mut r = frame1_bytes;
        let mut ar = decode_v3_frame1a_prefix(&mut r, frame0.tx_count, &mut tx_flags)?;
        let max_tx_lid = frame0.tx_pubkey_count() as u32;
        let mut alt_cache = AltCache::with_capacity(256);
        let mut alt_slots = Vec::with_capacity(32);
        let mut scratch_keys = Vec::with_capacity(64);
        for (ti, &flags) in tx_flags.iter().enumerate() {
            if (flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0 {
                return Err(format!(
                    "Canonical V3 transaction {ti} forbids raw fallback"
                ));
            }
            let f0_sig_count = *frame0
                .signature_counts
                .get(ti)
                .ok_or_else(|| format!("BZV3 v5 Frame 0 missing signature_count for tx {ti}"))?;
            let (_kind, _hdr, static_len, _progs, _lw, _lr, _fee_meta) = scan_v5_f1a_tx_accounts(
                &mut ar,
                flags,
                f0_sig_count,
                max_tx_lid,
                &mut scratch_keys,
                &mut alt_slots,
                &mut alt_cache,
                |table_pk| {
                    if let CompactPubkey::Id(id) = table_pk
                        && id >= 1
                        && (id as usize) <= k_id
                    {
                        used[(id - 1) as usize] = true;
                    }
                },
            )
            .map_err(|e| format!("scan Frame 1a v5 tx {ti} lite pubkeys: {e}"))?;
            for &pk in &scratch_keys[..static_len] {
                if let CompactPubkey::Id(id) = pk
                    && id >= 1
                    && (id as usize) <= k_id
                {
                    used[(id - 1) as usize] = true;
                }
            }
        }
        if !ar.is_empty() {
            return Err(format!(
                "Frame 1a accounts_bytes has {} trailing bytes",
                ar.len()
            ));
        }
    } else {
        let f1 = decode_v3_frame1_borrowed(frame1_bytes, frame0.tx_count, false, &mut tx_flags)?;
        let mut msg_r = f1.message_bytes;
        let mut msg_scratch = crate::wire_decode::MessageScratch::default();
        for (ti, &flags) in tx_flags.iter().enumerate() {
            if (flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0 {
                return Err(format!(
                    "Canonical V3 transaction {ti} forbids raw fallback"
                ));
            }
            msg_scratch
                .decode_current_prefix(&mut msg_r)
                .map_err(|e| format!("scan Frame 1 tx {ti} lite pubkeys: {e}"))?;
            for &pk in &msg_scratch.account_keys {
                if let CompactPubkey::Id(id) = pk
                    && id >= 1
                    && (id as usize) <= k_id
                {
                    used[(id - 1) as usize] = true;
                }
            }
            for lookup in &msg_scratch.lookups {
                if let CompactPubkey::Id(id) = lookup.account_key
                    && id >= 1
                    && (id as usize) <= k_id
                {
                    used[(id - 1) as usize] = true;
                }
            }
        }
        if !msg_r.is_empty() {
            return Err(format!(
                "Frame 1 message_bytes has {} trailing bytes",
                msg_r.len()
            ));
        }
    }
    let mut out = Vec::new();
    for (idx, &is_used) in used.iter().enumerate() {
        if is_used {
            out.push(frame0.block_pubkey_ids[idx]);
        }
    }
    if !used_rew.is_empty() {
        let mut added_rew = false;
        for (idx, &is_used) in used_rew.iter().enumerate() {
            if is_used {
                out.push(frame0.reward_only_pubkey_ids[idx]);
                added_rew = true;
            }
        }
        if added_rew {
            out.sort_unstable();
            out.dedup();
        }
    }
    Ok(out)
}

#[inline]
pub(crate) fn decode_tok_override_state_local(r: &mut &[u8]) -> Result<TokenAcctState, String> {
    let mint = read_opt_cpk(r)?;
    let owner = read_opt_cpk(r)?;
    let program_id = read_opt_cpk(r)?;
    let decimals = read_u8(r)?;
    let amount = read_u64(r)?;
    Ok(TokenAcctState {
        mint,
        owner,
        program_id,
        decimals,
        amount,
    })
}

/// Magic header for `BlockzillaGetBlockBlobEncoding::V3StoredFrames` (`O4`):
/// fixed 72-byte `ArchiveV3Frame0Context` + exact `[f0..f3]` compressed lengths, immediately
/// followed by the verbatim stored compressed `[F0][F1][F2][F3]` zstd frames.
pub const V3_STORED_FRAMES_MAGIC: [u8; 8] = *b"BZV3FRM1";
pub const V3_STORED_FRAMES_HEADER_LEN: usize = 72;
const V3_STORED_FRAMES_FLAG_HAS_REWARDS_ENVELOPE: u32 = 1 << 0;

#[inline]
pub fn is_v3_stored_frames(bytes: &[u8]) -> bool {
    bytes.len() >= V3_STORED_FRAMES_HEADER_LEN && bytes[..8] == V3_STORED_FRAMES_MAGIC
}

/// Encode the fixed 72-byte `BZV3FRM1` header prepended to raw compressed `[F0..F3]` frames.
pub fn encode_v3_stored_frames_header(
    ctx: &ArchiveV3Frame0Context,
    f0_zlen: u32,
) -> [u8; V3_STORED_FRAMES_HEADER_LEN] {
    encode_v3_stored_frames_header_ex(ctx, f0_zlen, false)
}

/// Flag bit 1 in `BZV3FRM1` header `flags` (`u32` at bytes `68..72`): block has incomplete
/// metadata / CPI recording (`BZSLOF3!` row bit 27, `X13`).
pub const V3_STORED_FRAMES_FLAG_INCOMPLETE_METADATA: u32 = 1 << 1;

/// Extended `BZV3FRM1` header encoder carrying the `INCOMPLETE_METADATA` row bit (`X13`).
pub fn encode_v3_stored_frames_header_ex(
    ctx: &ArchiveV3Frame0Context,
    f0_zlen: u32,
    incomplete_metadata: bool,
) -> [u8; V3_STORED_FRAMES_HEADER_LEN] {
    let mut out = [0u8; V3_STORED_FRAMES_HEADER_LEN];
    out[0..8].copy_from_slice(&V3_STORED_FRAMES_MAGIC);
    out[8..16].copy_from_slice(&ctx.slot.to_le_bytes());
    out[16..24].copy_from_slice(&ctx.parent_slot.to_le_bytes());
    out[24..28].copy_from_slice(&ctx.blockhash_id.to_le_bytes());
    out[28..32].copy_from_slice(&ctx.previous_blockhash_id.to_le_bytes());
    out[32..40].copy_from_slice(&ctx.block_time.unwrap_or(i64::MIN).to_le_bytes());
    out[40..48].copy_from_slice(&ctx.block_height.unwrap_or(u64::MAX).to_le_bytes());
    out[48..52].copy_from_slice(&ctx.reward_count.to_le_bytes());
    out[52..56].copy_from_slice(&f0_zlen.to_le_bytes());
    out[56..60].copy_from_slice(&ctx.slot_stored_lens[0].to_le_bytes());
    out[60..64].copy_from_slice(&ctx.slot_stored_lens[1].to_le_bytes());
    out[64..68].copy_from_slice(&ctx.slot_stored_lens[2].to_le_bytes());
    let mut flags = if ctx.has_rewards_envelope {
        V3_STORED_FRAMES_FLAG_HAS_REWARDS_ENVELOPE
    } else {
        0
    };
    if incomplete_metadata {
        flags |= V3_STORED_FRAMES_FLAG_INCOMPLETE_METADATA;
    }
    out[68..72].copy_from_slice(&flags.to_le_bytes());
    out
}

/// Decode the 72-byte `BZV3FRM1` header and validate that `bytes.len()` matches
/// `72 + f0_zlen + f1_zlen + f2_zlen + f3_zlen`.
pub fn decode_v3_stored_frames_header(
    bytes: &[u8],
) -> Result<(ArchiveV3Frame0Context, [u32; 4]), String> {
    let (ctx, lens, _incomplete) = decode_v3_stored_frames_header_ex(bytes)?;
    Ok((ctx, lens))
}

/// Extended `BZV3FRM1` header decoder returning `(ctx, [f0, f1, f2, f3], incomplete_metadata)` (`X13`).
pub fn decode_v3_stored_frames_header_ex(
    bytes: &[u8],
) -> Result<(ArchiveV3Frame0Context, [u32; 4], bool), String> {
    if bytes.len() < V3_STORED_FRAMES_HEADER_LEN || bytes[..8] != V3_STORED_FRAMES_MAGIC {
        return Err("invalid BZV3FRM1 stored-frames header".into());
    }
    let flags = u32::from_le_bytes(bytes[68..72].try_into().unwrap());
    const KNOWN_FLAGS: u32 =
        V3_STORED_FRAMES_FLAG_HAS_REWARDS_ENVELOPE | V3_STORED_FRAMES_FLAG_INCOMPLETE_METADATA;
    if (flags & !KNOWN_FLAGS) != 0 {
        return Err(format!("BZV3FRM1 unknown header flags {flags:#x}"));
    }
    let f0_zlen = u32::from_le_bytes(bytes[52..56].try_into().unwrap());
    let f1_zlen = u32::from_le_bytes(bytes[56..60].try_into().unwrap());
    let f2_zlen = u32::from_le_bytes(bytes[60..64].try_into().unwrap());
    let f3_zlen = u32::from_le_bytes(bytes[64..68].try_into().unwrap());
    let total = V3_STORED_FRAMES_HEADER_LEN
        .checked_add(f0_zlen as usize)
        .and_then(|n| n.checked_add(f1_zlen as usize))
        .and_then(|n| n.checked_add(f2_zlen as usize))
        .and_then(|n| n.checked_add(f3_zlen as usize))
        .ok_or_else(|| "BZV3FRM1 frame length overflow".to_string())?;
    if bytes.len() != total {
        return Err(format!(
            "BZV3FRM1 length {} differs from expected {total}",
            bytes.len()
        ));
    }
    let raw_bt = i64::from_le_bytes(bytes[32..40].try_into().unwrap());
    let raw_bh = u64::from_le_bytes(bytes[40..48].try_into().unwrap());
    let ctx = ArchiveV3Frame0Context {
        slot: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
        parent_slot: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
        blockhash_id: u32::from_le_bytes(bytes[24..28].try_into().unwrap()),
        previous_blockhash_id: u32::from_le_bytes(bytes[28..32].try_into().unwrap()),
        block_time: (raw_bt != i64::MIN).then_some(raw_bt),
        block_height: (raw_bh != u64::MAX).then_some(raw_bh),
        reward_count: u32::from_le_bytes(bytes[48..52].try_into().unwrap()),
        has_rewards_envelope: (flags & V3_STORED_FRAMES_FLAG_HAS_REWARDS_ENVELOPE) != 0,
        slot_stored_lens: [f1_zlen, f2_zlen, f3_zlen],
    };
    let incomplete_metadata = (flags & V3_STORED_FRAMES_FLAG_INCOMPLETE_METADATA) != 0;
    Ok((
        ctx,
        [f0_zlen, f1_zlen, f2_zlen, f3_zlen],
        incomplete_metadata,
    ))
}

/// Zero-`Vec` streaming reader over `Option<ArchiveV2HotRewards>` at the start of Frame 2 (`I8`).
///
/// Decodes one `CompactReward` at a time straight out of `&frame2_raw`, eliminating the ~84 MB
/// `Vec<CompactReward>` peak allocation on 1.3M-reward epoch-boundary blocks (epochs 500–700).
pub struct V3RewardsStream<'a> {
    cursor: &'a [u8],
    pub num_partitions: Option<u64>,
    pub total_count: usize,
    remaining: usize,
    has_envelope: bool,
    expect_state_tail: bool,
}

impl<'a> V3RewardsStream<'a> {
    /// Open a streaming reward reader on raw uncompressed Frame 2 bytes.
    pub fn open(
        frame0: &ArchiveV3Frame0Header,
        frame2_bytes: &'a [u8],
        expect_state_tail: bool,
    ) -> Result<Self, String> {
        let mut r = frame2_bytes;
        let has_envelope = match read_u8(&mut r)? {
            0 => false,
            1 => true,
            tag => return Err(format!("invalid Frame 2 rewards Option tag {tag}")),
        };
        if has_envelope != frame0.has_rewards_envelope {
            return Err(format!(
                "V3 Frame 2 rewards presence ({has_envelope}) differs from Frame 0 ({})",
                frame0.has_rewards_envelope
            ));
        }
        if !has_envelope {
            if frame0.reward_count != 0 {
                return Err(format!(
                    "V3 Frame 2 omitted rewards but Frame 0 declared {}",
                    frame0.reward_count
                ));
            }
            return Ok(Self {
                cursor: r,
                num_partitions: None,
                total_count: 0,
                remaining: 0,
                has_envelope: false,
                expect_state_tail,
            });
        }
        let num_partitions = <Option<u64> as SchemaRead<BlockRewardsReadCfg>>::get(&mut r)
            .map_err(|e| format!("decode Frame 2 rewards num_partitions: {e}"))?;
        let count_u64 = read_u64(&mut r)?;
        let total_count = usize::try_from(count_u64)
            .map_err(|_| "Frame 2 reward count overflows usize".to_string())?;
        if total_count > 2_097_152 {
            return Err(format!(
                "Frame 2 reward count {total_count} exceeds maximum 2,097,152"
            ));
        }
        if frame0.reward_count == ARCHIVE_V3_REWARD_COUNT_DEFERRED {
            if total_count == 0 {
                return Err(
                    "V3 Frame 2 has 0 rewards but Frame 0 deferred non-empty reward count".into(),
                );
            }
        } else if total_count != frame0.reward_count as usize {
            return Err(format!(
                "V3 Frame 2 reward count {total_count} differs from Frame 0 {}",
                frame0.reward_count
            ));
        }
        Ok(Self {
            cursor: r,
            num_partitions,
            total_count,
            remaining: total_count,
            has_envelope: true,
            expect_state_tail,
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

    /// Decode the next `CompactReward` in-place (zero Vec allocation).
    pub fn next_reward(&mut self) -> Result<Option<CompactReward>, String> {
        if self.remaining == 0 {
            return Ok(None);
        }
        let reward = <CompactReward as SchemaRead<BlockRewardsReadCfg>>::get(&mut self.cursor)
            .map_err(|e| format!("decode Frame 2 streaming reward: {e}"))?;
        self.remaining -= 1;
        Ok(Some(reward))
    }

    /// Consume any unread rewards (e.g. when `rewards=false`) and return the Frame 2 per-tx state slice.
    pub fn finish_into_state_bytes(mut self) -> Result<&'a [u8], String> {
        while self.next_reward()?.is_some() {}
        if !self.expect_state_tail {
            return Ok(&[]);
        }
        let state_len = read_u32(&mut self.cursor)? as usize;
        let state_bytes = read_slice(&mut self.cursor, state_len)?;
        if !self.cursor.is_empty() {
            return Err(format!(
                "BZV3 Frame 2 has {} trailing bytes",
                self.cursor.len()
            ));
        }
        Ok(state_bytes)
    }
}

/// Zero-V2-reserialization streaming cursor over uncompressed V3 Frames 1, 2, and 3.
///
/// Decodes each transaction directly into reusable [`crate::wire_decode::MessageScratch`]
/// and [`crate::wire_decode::MetaScratch`] while keeping dense 1-based Frame-0 local
/// pubkey IDs (`1..=K_id+K_raw`) intact so callers resolve every pubkey in `O(1)`
/// via direct array indexing instead of building/probing a hash table.
pub struct V3DirectCursor<'a, 's> {
    frame0: &'a ArchiveV3Frame0Header,
    scratch: &'s mut V3DecodeScratch,
    acct_r: &'a [u8],
    msg_r: &'a [u8],
    state_r: Option<&'a [u8]>,
    trace_r: Option<&'a [u8]>,
    f1a_only: bool,
    tx_index: usize,
}

impl<'a, 's> V3DirectCursor<'a, 's> {
    pub fn open(
        frame0: &'a ArchiveV3Frame0Header,
        frame1_bytes: &'a [u8],
        frame2_bytes: Option<&'a [u8]>,
        frame3_bytes: Option<&'a [u8]>,
        scratch: &'s mut V3DecodeScratch,
    ) -> Result<(Self, Option<ArchiveV2HotRewards>), String> {
        Self::open_with_keys(
            frame0,
            frame1_bytes,
            frame2_bytes,
            frame3_bytes,
            None,
            scratch,
        )
    }

    /// Key-source-aware streaming cursor supporting `BZV3 v5` Frame 3 embedded key expansion (`O1`)
    /// AND zero-`Vec` reward streaming (`I8`). Call [`Self::attach_frame2_state`] with the slice
    /// returned by [`V3RewardsStream::finish_into_state_bytes`] before calling [`Self::next_tx_into`].
    pub fn open_with_keys_streaming_rewards(
        frame0: &'a ArchiveV3Frame0Header,
        frame1_bytes: &'a [u8],
        frame2_bytes: Option<&'a [u8]>,
        frame3_bytes: Option<&'a [u8]>,
        key_source: Option<crate::v3_v5::V3KeySource<'_>>,
        scratch: &'s mut V3DecodeScratch,
    ) -> Result<(Self, Option<V3RewardsStream<'a>>), String> {
        scratch.reset_block(frame0.tx_pubkey_count());
        if frame0.is_v5()
            && frame3_bytes.is_some()
            && let Some(ks) = key_source
        {
            ks.resolve_frame0_tx_keys(frame0, &mut scratch.v5_frame0_tx_keys)?;
        }
        let f1 = decode_v3_frame1_borrowed(
            frame1_bytes,
            frame0.tx_count,
            frame0.is_v5(),
            &mut scratch.tx_flags,
        )?;
        let rewards_stream = match frame2_bytes {
            Some(b) => Some(V3RewardsStream::open(frame0, b, true)?),
            None => None,
        };
        Ok((
            Self {
                frame0,
                scratch,
                acct_r: f1.accounts_bytes.unwrap_or(&[]),
                msg_r: f1.message_bytes,
                state_r: None,
                trace_r: frame3_bytes,
                f1a_only: false,
                tx_index: 0,
            },
            rewards_stream,
        ))
    }

    /// `F0 + F1a + F2` state-only streaming cursor for `BZV3 v5` (`F3` / `P4`):
    /// decodes fees, SOL balances, token balances, rewards, return data, compute units, and cost
    /// units without ever decompressing or parsing Frame 1b or Frame 3!
    pub fn open_v5_f1a_f2_state_only(
        frame0: &'a ArchiveV3Frame0Header,
        frame1a_bytes: &'a [u8],
        frame2_bytes: &'a [u8],
        scratch: &'s mut V3DecodeScratch,
    ) -> Result<(Self, Option<ArchiveV2HotRewards>), String> {
        if !frame0.is_v5() {
            return Err("open_v5_f1a_f2_state_only requires BZV3 v5 Frame 0".to_string());
        }
        scratch.reset_block(frame0.tx_pubkey_count());
        let mut r = frame1a_bytes;
        let acct_r = decode_v3_frame1a_prefix(&mut r, frame0.tx_count, &mut scratch.tx_flags)?;
        if !r.is_empty() {
            return Err(format!(
                "standalone Frame 1a has {} unexpected trailing bytes after accounts_section",
                r.len()
            ));
        }
        let (block_rewards, state_r) = decode_v3_frame2_borrowed(frame2_bytes)?;
        validate_frame2_rewards(frame0, &block_rewards)?;
        Ok((
            Self {
                frame0,
                scratch,
                acct_r,
                msg_r: &[],
                state_r: Some(state_r),
                trace_r: None,
                f1a_only: true,
                tx_index: 0,
            },
            block_rewards,
        ))
    }

    /// Attach Frame 2 per-tx state slice after draining [`V3RewardsStream`].
    #[inline]
    pub fn attach_frame2_state(&mut self, state_bytes: &'a [u8]) {
        self.state_r = Some(state_bytes);
    }

    /// Lite-mode streaming cursor (`I8`): streams rewards directly from Frame 2 without
    /// allocating `Vec<CompactReward>`.
    pub fn open_lite_streaming_rewards(
        frame0: &'a ArchiveV3Frame0Header,
        frame1_bytes: &'a [u8],
        frame2_bytes_for_rewards: Option<&'a [u8]>,
        scratch: &'s mut V3DecodeScratch,
    ) -> Result<(Self, Option<V3RewardsStream<'a>>), String> {
        scratch.reset_block(0);
        let f1 = decode_v3_frame1_borrowed(
            frame1_bytes,
            frame0.tx_count,
            frame0.is_v5(),
            &mut scratch.tx_flags,
        )?;
        let rewards_stream = match frame2_bytes_for_rewards {
            Some(b) => Some(V3RewardsStream::open(frame0, b, false)?),
            None => None,
        };
        Ok((
            Self {
                frame0,
                scratch,
                acct_r: f1.accounts_bytes.unwrap_or(&[]),
                msg_r: f1.message_bytes,
                state_r: None,
                trace_r: None,
                f1a_only: false,
                tx_index: 0,
            },
            rewards_stream,
        ))
    }

    /// Key-source-aware streaming cursor supporting `BZV3 v5` Frame 3 embedded key expansion (`O1`).
    pub fn open_with_keys(
        frame0: &'a ArchiveV3Frame0Header,
        frame1_bytes: &'a [u8],
        frame2_bytes: Option<&'a [u8]>,
        frame3_bytes: Option<&'a [u8]>,
        key_source: Option<crate::v3_v5::V3KeySource<'_>>,
        scratch: &'s mut V3DecodeScratch,
    ) -> Result<(Self, Option<ArchiveV2HotRewards>), String> {
        scratch.reset_block(frame0.tx_pubkey_count());
        if frame0.is_v5()
            && frame3_bytes.is_some()
            && let Some(ks) = key_source
        {
            ks.resolve_frame0_tx_keys(frame0, &mut scratch.v5_frame0_tx_keys)?;
        }
        let f1 = decode_v3_frame1_borrowed(
            frame1_bytes,
            frame0.tx_count,
            frame0.is_v5(),
            &mut scratch.tx_flags,
        )?;
        let (block_rewards, state_r) = match frame2_bytes {
            Some(b) => {
                let (rw, sb) = decode_v3_frame2_borrowed(b)?;
                validate_frame2_rewards(frame0, &rw)?;
                (rw, Some(sb))
            }
            None => (None, None),
        };
        Ok((
            Self {
                frame0,
                scratch,
                acct_r: f1.accounts_bytes.unwrap_or(&[]),
                msg_r: f1.message_bytes,
                state_r,
                trace_r: frame3_bytes,
                f1a_only: false,
                tx_index: 0,
            },
            block_rewards,
        ))
    }

    /// Lite-mode cursor for `/block-lite/:slot`: decodes Frame 1 messages and (optionally) ONLY
    /// the leading `block_rewards` of Frame 2, never decoding Frame 2 per-tx state or Frame 3.
    pub fn open_lite(
        frame0: &'a ArchiveV3Frame0Header,
        frame1_bytes: &'a [u8],
        frame2_bytes_for_rewards: Option<&'a [u8]>,
        scratch: &'s mut V3DecodeScratch,
    ) -> Result<(Self, Option<ArchiveV2HotRewards>), String> {
        scratch.reset_block(0);
        let f1 = decode_v3_frame1_borrowed(
            frame1_bytes,
            frame0.tx_count,
            frame0.is_v5(),
            &mut scratch.tx_flags,
        )?;
        let block_rewards = match frame2_bytes_for_rewards {
            Some(b) => decode_v3_frame2_rewards_only(frame0, b)?,
            None => None,
        };
        Ok((
            Self {
                frame0,
                scratch,
                acct_r: f1.accounts_bytes.unwrap_or(&[]),
                msg_r: f1.message_bytes,
                state_r: None,
                trace_r: None,
                f1a_only: false,
                tx_index: 0,
            },
            block_rewards,
        ))
    }

    #[inline]
    pub fn tx_count(&self) -> usize {
        self.scratch.tx_flags.len()
    }

    /// Decode the next transaction directly into `msg` and `meta` (keeping local pubkey IDs).
    /// Returns `Ok(Some((tx_index, flags, has_meta)))` or `Ok(None)` at end of block.
    pub fn next_tx_into(
        &mut self,
        msg: &mut crate::wire_decode::MessageScratch<'a>,
        meta: &mut crate::wire_decode::MetaScratch<'a>,
    ) -> Result<Option<(u32, u32, bool)>, String> {
        let ti = self.tx_index;
        if ti >= self.scratch.tx_flags.len() {
            return Ok(None);
        }
        self.tx_index += 1;
        let flags = self.scratch.tx_flags[ti];
        if (flags & (ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK | ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK))
            != 0
        {
            return Err(format!(
                "Canonical V3 transaction {ti} forbids raw fallback flags {flags:#x}"
            ));
        }

        let is_v5 = self.frame0.is_v5();
        let mut tx_pred_v5 = crate::v3_v5::V5TxFrame1Predict::default();
        if is_v5 {
            let f0_sig_count =
                *self.frame0.signature_counts.get(ti).ok_or_else(|| {
                    format!("BZV3 v5 Frame 0 missing signature_count for tx {ti}")
                })?;
            self.scratch.loaded_w.clear();
            self.scratch.loaded_r.clear();
            self.scratch.alt_slots.clear();
            let (outer_progs, fee_meta, pred) = decode_v5_f1a_tx_into_message_scratch(
                &mut self.acct_r,
                flags,
                f0_sig_count,
                self.frame0.tx_pubkey_count() as u32,
                msg,
                &mut self.scratch.alt_slots,
                &mut self.scratch.alt_cache,
                &mut self.scratch.loaded_w,
                &mut self.scratch.loaded_r,
            )
            .map_err(|e| format!("decode V3 direct v5 tx {ti} F1a: {e}"))?;
            tx_pred_v5 = pred;
            if self.f1a_only {
                msg.instructions.clear();
                msg.lockouts.clear();
                msg.config = None;
            } else {
                msg.decode_v5_split_body(outer_progs, fee_meta, &mut self.msg_r)
                    .map_err(|e| format!("decode V3 direct v5 tx {ti} F1b: {e}"))?;
            }
        } else {
            msg.decode_current_prefix(&mut self.msg_r)
                .map_err(|e| format!("decode V3 direct tx {ti} message: {e}"))?;
        }
        let sig_count = msg.header.num_required_signatures;

        let has_meta = (flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0 && self.state_r.is_some();
        if has_meta {
            let tx_pred = if is_v5 {
                tx_pred_v5
            } else {
                crate::v3_v5::V5TxFrame1Predict::default()
            };
            let sr = self.state_r.as_mut().expect("checked is_some");
            self.scratch.all_keys.clear();
            self.scratch.all_keys.extend_from_slice(&msg.account_keys);
            let mut expected_w_len = 0usize;
            let mut expected_r_len = 0usize;
            if !is_v5 {
                self.scratch.alt_slots.clear();
                if msg.kind == crate::wire_decode::MessageKind::V0 {
                    for l in &msg.lookups {
                        expected_w_len += l.writable_indexes.len();
                        for &i in l.writable_indexes {
                            self.scratch.alt_slots.push((l.account_key, i));
                        }
                    }
                    for l in &msg.lookups {
                        expected_r_len += l.readonly_indexes.len();
                        for &i in l.readonly_indexes {
                            self.scratch.alt_slots.push((l.account_key, i));
                        }
                    }
                }
            }

            meta.clear_all();
            let mask = read_u8(sr)?;

            // 1. err
            if (mask & META_STATE_BIT_ERR) != 0 {
                meta.err = Some(
                    crate::wire_decode::read_tx_error(sr)
                        .map_err(|e| format!("decode V3 direct tx {ti} err: {e}"))?,
                );
            }

            // 2. fee
            let expected_fee = if is_v5 {
                tx_pred.predicted_fee
            } else {
                u64::from(sig_count) * DEFAULT_LAMPORTS_PER_SIGNATURE
            };
            meta.fee = if (mask & META_STATE_BIT_CUSTOM_FEE) != 0 {
                expected_fee.wrapping_add(read_i64(sr)? as u64)
            } else {
                expected_fee
            };

            // 3. loaded addresses (keep local IDs! On v5 already decoded from F1a!)
            if is_v5 {
                if (mask & META_STATE_BIT_LOADED_ADDRS) != 0 {
                    return Err(format!(
                        "BZV3 v5 Frame 2 tx {ti} unexpectedly sets META_STATE_BIT_LOADED_ADDRS"
                    ));
                }
                if !self.scratch.loaded_w.is_empty() || !self.scratch.loaded_r.is_empty() {
                    meta.loaded_writable_addresses
                        .extend_from_slice(&self.scratch.loaded_w);
                    meta.loaded_readonly_addresses
                        .extend_from_slice(&self.scratch.loaded_r);
                    self.scratch
                        .all_keys
                        .extend_from_slice(&meta.loaded_writable_addresses);
                    self.scratch
                        .all_keys
                        .extend_from_slice(&meta.loaded_readonly_addresses);
                }
            } else if (mask & META_STATE_BIT_LOADED_ADDRS) != 0 {
                match read_u8(sr)? {
                    1 => {
                        let total = self.scratch.alt_slots.len();
                        if expected_w_len + expected_r_len != total {
                            return Err(format!("tx {ti} ALT loaded length mismatch"));
                        }
                        meta.loaded_writable_addresses.reserve(expected_w_len);
                        meta.loaded_readonly_addresses.reserve(expected_r_len);
                        for idx_i in 0..total {
                            let (alt_pk, idx) = self.scratch.alt_slots[idx_i];
                            let pk = self.scratch.alt_cache.get_or_try_insert_with(
                                alt_pk,
                                idx,
                                || read_cpk(sr),
                            )?;
                            if idx_i < expected_w_len {
                                meta.loaded_writable_addresses.push(pk);
                            } else {
                                meta.loaded_readonly_addresses.push(pk);
                            }
                        }
                    }
                    2 => {
                        let lw_len = read_u32(sr)? as usize;
                        meta.loaded_writable_addresses.reserve(lw_len.min(1024));
                        for _ in 0..lw_len {
                            meta.loaded_writable_addresses.push(read_cpk(sr)?);
                        }
                        let lr_len = read_u32(sr)? as usize;
                        meta.loaded_readonly_addresses.reserve(lr_len.min(1024));
                        for _ in 0..lr_len {
                            meta.loaded_readonly_addresses.push(read_cpk(sr)?);
                        }
                    }
                    m => return Err(format!("tx {ti} invalid ALT mode {m}")),
                }
                self.scratch
                    .all_keys
                    .extend_from_slice(&meta.loaded_writable_addresses);
                self.scratch
                    .all_keys
                    .extend_from_slice(&meta.loaded_readonly_addresses);
            }

            // 4. SOL balances
            let sol_hdr = read_u8(sr)?;
            if (sol_hdr & 1) != 0 {
                if sol_hdr != 0x01 {
                    return Err(format!(
                        "tx {ti} invalid SOL RawFallback header {sol_hdr:#x}"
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
                let has_pre_ov = (sol_hdr & (1 << 1)) != 0;
                let sol_zero_sum = is_v5 && (sol_hdr & (1 << 2)) != 0;
                let changed_count = if is_v5 {
                    let inline_ch = (sol_hdr >> 3) as usize;
                    if inline_ch == 31 {
                        read_u32(sr)? as usize
                    } else {
                        inline_ch
                    }
                } else {
                    let inline_ch = (sol_hdr >> 2) as usize;
                    if inline_ch == 63 {
                        read_u32(sr)? as usize
                    } else {
                        inline_ch
                    }
                };
                meta.pre_balances.reserve(self.scratch.all_keys.len());
                for i in 0..self.scratch.all_keys.len() {
                    let pk = self.scratch.all_keys[i];
                    let val = self
                        .scratch
                        .sol_state
                        .get_or_try_insert_with(pk, || read_u64(sr))?;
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
                                return Err("non-ascending SOL pre_override index".to_string());
                            }
                            pos.checked_add(d).ok_or("SOL index overflow")?
                        };
                        let delta = read_i64(sr)?;
                        let slot = meta
                            .pre_balances
                            .get_mut(pos as usize)
                            .ok_or("SOL pre_override index out of bounds")?;
                        *slot = slot.wrapping_add(delta as u64);
                        self.scratch
                            .sol_state
                            .insert(self.scratch.all_keys[pos as usize], *slot);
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
                            return Err("non-ascending SOL post_change index".to_string());
                        }
                        pos.checked_add(d).ok_or("SOL index overflow")?
                    };
                    if sol_zero_sum && pos == 0 {
                        return Err("v5 SOL zero-sum stream must not include account 0".to_string());
                    }
                    let delta = read_i64(sr)?;
                    sum_other += i128::from(delta);
                    let slot = meta
                        .post_balances
                        .get_mut(pos as usize)
                        .ok_or("SOL post_change index out of bounds")?;
                    *slot = slot.wrapping_add(delta as u64);
                    self.scratch
                        .sol_state
                        .insert(self.scratch.all_keys[pos as usize], *slot);
                }
                if sol_zero_sum {
                    let pre0 = *meta
                        .pre_balances
                        .first()
                        .ok_or("v5 SOL zero-sum on empty account list")?;
                    let post0 = u64::try_from(i128::from(pre0) - i128::from(meta.fee) - sum_other)
                        .map_err(|_| "v5 SOL zero-sum reconstructed balance out of u64")?;
                    meta.post_balances[0] = post0;
                    self.scratch
                        .sol_state
                        .insert(self.scratch.all_keys[0], post0);
                }
            }

            // 5 & 6. Frame 3 for v2..v4 (v5 decodes Frame 3 after CU below!)
            if !is_v5 && let Some(tr) = self.trace_r.as_mut() {
                meta.decode_trace_prefix(tr)
                    .map_err(|e| format!("decode V3 direct tx {ti} trace: {e}"))?;
            }

            // 7 & 8. pre_token_balances & post_token_balances (local IDs intact!)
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
            } else if op_count > 0 || !self.scratch.tok_state.is_empty() {
                let keys_len = self.scratch.all_keys.len();
                let cur_gen = self.scratch.ensure_tb_slots(keys_len);
                let mut pre_count = 0usize;
                let mut post_count = 0usize;
                let mut max_touched = 0usize;

                if !self.scratch.tok_state.is_empty() {
                    for i in 0..keys_len {
                        if let Some(&st) = self.scratch.tok_state.get(self.scratch.all_keys[i]) {
                            self.scratch.pre_tb_gen[i] = cur_gen;
                            self.scratch.pre_tb_val[i] = st;
                            self.scratch.post_tb_gen[i] = cur_gen;
                            self.scratch.post_tb_val[i] = st;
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
                            return Err("non-ascending token op index".to_string());
                        }
                        idx.checked_add(pd).ok_or("token op index overflow")?
                    };
                    let iu = idx as usize;
                    if iu >= keys_len {
                        return Err(format!("tx {ti} token op idx {idx} out of bounds"));
                    }
                    if iu + 1 > max_touched {
                        max_touched = iu + 1;
                    }
                    let op_code = tag & 0x07;
                    let allowed_tag_mask: u8 = if op_code == 1 { 0x1F } else { 0x07 };
                    if (tag & !allowed_tag_mask) != 0 {
                        return Err(format!("token op tag {tag:#x} has nonzero reserved bits"));
                    }
                    match op_code {
                        0 => {
                            let delta = read_i64(sr)?;
                            if self.scratch.post_tb_gen[iu] != cur_gen {
                                return Err("token delta op on unpredicted index".to_string());
                            }
                            self.scratch.post_tb_val[iu].amount = self.scratch.post_tb_val[iu]
                                .amount
                                .wrapping_add(delta as u64);
                        }
                        1 => {
                            let kind = (tag >> 3) & 0x03;
                            let mint_idx = read_u32(sr)? as usize;
                            let bm = self
                                .frame0
                                .block_mints
                                .get(mint_idx)
                                .ok_or("mint_idx out of bounds")?;
                            let owner = Some(read_cpk(sr)?);
                            let amt1 = read_u64(sr)?;
                            let amt2 = if kind == 1 {
                                amt1.wrapping_add(read_i64(sr)? as u64)
                            } else {
                                amt1
                            };
                            if kind == 0 || kind == 1 || kind == 2 {
                                if self.scratch.pre_tb_gen[iu] != cur_gen {
                                    self.scratch.pre_tb_gen[iu] = cur_gen;
                                    pre_count += 1;
                                }
                                self.scratch.pre_tb_val[iu] = TokenAcctState {
                                    mint: Some(bm.mint),
                                    owner,
                                    program_id: bm.program_id,
                                    decimals: bm.decimals,
                                    amount: amt1,
                                };
                            }
                            if kind == 0 || kind == 1 || kind == 3 {
                                if self.scratch.post_tb_gen[iu] != cur_gen {
                                    self.scratch.post_tb_gen[iu] = cur_gen;
                                    post_count += 1;
                                }
                                self.scratch.post_tb_val[iu] = TokenAcctState {
                                    mint: Some(bm.mint),
                                    owner,
                                    program_id: bm.program_id,
                                    decimals: bm.decimals,
                                    amount: amt2,
                                };
                            }
                        }
                        2 => {
                            if self.scratch.post_tb_gen[iu] == cur_gen {
                                self.scratch.post_tb_gen[iu] = 0;
                                post_count -= 1;
                            }
                        }
                        3 => {
                            if self.scratch.pre_tb_gen[iu] == cur_gen {
                                self.scratch.pre_tb_gen[iu] = 0;
                                pre_count -= 1;
                            }
                            if self.scratch.post_tb_gen[iu] == cur_gen {
                                self.scratch.post_tb_gen[iu] = 0;
                                post_count -= 1;
                            }
                        }
                        4 => {
                            let pmask = read_u8(sr)?;
                            if (pmask & !0x03) != 0 {
                                return Err(format!(
                                    "token override pmask {pmask:#x} has nonzero reserved bits"
                                ));
                            }
                            if self.scratch.pre_tb_gen[iu] == cur_gen {
                                self.scratch.pre_tb_gen[iu] = 0;
                                pre_count -= 1;
                            }
                            if self.scratch.post_tb_gen[iu] == cur_gen {
                                self.scratch.post_tb_gen[iu] = 0;
                                post_count -= 1;
                            }
                            if (pmask & 1) != 0 {
                                self.scratch.pre_tb_val[iu] = decode_tok_override_state_local(sr)?;
                                self.scratch.pre_tb_gen[iu] = cur_gen;
                                pre_count += 1;
                            }
                            if (pmask & 2) != 0 {
                                self.scratch.post_tb_val[iu] = decode_tok_override_state_local(sr)?;
                                self.scratch.post_tb_gen[iu] = cur_gen;
                                post_count += 1;
                            }
                        }
                        5 if is_v5 => {
                            if self.scratch.pre_tb_gen[iu] != cur_gen
                                || self.scratch.post_tb_gen[iu] != cur_gen
                            {
                                return Err(
                                    "v5 token zero-sum op 5 on unpredicted index".to_string()
                                );
                            }
                            let target_mint = self.scratch.pre_tb_val[iu]
                                .mint
                                .ok_or("v5 token zero-sum op 5 missing mint")?;
                            let mut sum_other = 0i128;
                            for j in 0..iu {
                                if self.scratch.pre_tb_gen[j] == cur_gen
                                    && self.scratch.post_tb_gen[j] == cur_gen
                                    && self.scratch.pre_tb_val[j].mint == Some(target_mint)
                                    && self.scratch.post_tb_val[j].mint == Some(target_mint)
                                {
                                    sum_other += i128::from(self.scratch.post_tb_val[j].amount)
                                        - i128::from(self.scratch.pre_tb_val[j].amount);
                                }
                            }
                            let pre_amt = self.scratch.pre_tb_val[iu].amount;
                            self.scratch.post_tb_val[iu].amount =
                                u64::try_from(i128::from(pre_amt) - sum_other)
                                    .map_err(|_| "v5 token zero-sum op 5 balance out of u64")?;
                        }
                        6 if is_v5 => {
                            let mint_idx = read_u32(sr)? as usize;
                            let bm = self
                                .frame0
                                .block_mints
                                .get(mint_idx)
                                .ok_or("mint_idx out of bounds")?;
                            let owner = Some(read_cpk(sr)?);
                            let amt1 = read_u64(sr)?;
                            let mut sum_other = 0i128;
                            for j in 0..iu {
                                if self.scratch.pre_tb_gen[j] == cur_gen
                                    && self.scratch.post_tb_gen[j] == cur_gen
                                    && self.scratch.pre_tb_val[j].mint == Some(bm.mint)
                                    && self.scratch.post_tb_val[j].mint == Some(bm.mint)
                                {
                                    sum_other += i128::from(self.scratch.post_tb_val[j].amount)
                                        - i128::from(self.scratch.pre_tb_val[j].amount);
                                }
                            }
                            let amt2 = u64::try_from(i128::from(amt1) - sum_other)
                                .map_err(|_| "v5 token zero-sum op 6 balance out of u64")?;
                            if self.scratch.pre_tb_gen[iu] != cur_gen {
                                self.scratch.pre_tb_gen[iu] = cur_gen;
                                pre_count += 1;
                            }
                            self.scratch.pre_tb_val[iu] = TokenAcctState {
                                mint: Some(bm.mint),
                                owner,
                                program_id: bm.program_id,
                                decimals: bm.decimals,
                                amount: amt1,
                            };
                            if self.scratch.post_tb_gen[iu] != cur_gen {
                                self.scratch.post_tb_gen[iu] = cur_gen;
                                post_count += 1;
                            }
                            self.scratch.post_tb_val[iu] = TokenAcctState {
                                mint: Some(bm.mint),
                                owner,
                                program_id: bm.program_id,
                                decimals: bm.decimals,
                                amount: amt2,
                            };
                        }
                        other => return Err(format!("invalid token op_code {other}")),
                    }
                }

                if pre_count > 0 {
                    meta.pre_token_balances.reserve(pre_count);
                    for i in 0..max_touched {
                        if self.scratch.pre_tb_gen[i] == cur_gen {
                            let st = &self.scratch.pre_tb_val[i];
                            meta.pre_token_balances.push(CompactTokenBalance {
                                account_index: i as u32,
                                mint: st.mint,
                                owner: st.owner,
                                program_id: st.program_id,
                                amount: st.amount,
                                decimals: st.decimals,
                            });
                        }
                    }
                }
                if post_count > 0 {
                    meta.post_token_balances.reserve(post_count);
                    for i in 0..max_touched {
                        if self.scratch.post_tb_gen[i] == cur_gen {
                            let st = &self.scratch.post_tb_val[i];
                            meta.post_token_balances.push(CompactTokenBalance {
                                account_index: i as u32,
                                mint: st.mint,
                                owner: st.owner,
                                program_id: st.program_id,
                                amount: st.amount,
                                decimals: st.decimals,
                            });
                        }
                    }
                }
                for i in 0..max_touched {
                    if self.scratch.post_tb_gen[i] == cur_gen {
                        self.scratch
                            .tok_state
                            .insert(self.scratch.all_keys[i], self.scratch.post_tb_val[i]);
                    } else if self.scratch.pre_tb_gen[i] == cur_gen {
                        self.scratch.tok_state.remove(self.scratch.all_keys[i]);
                    }
                }
            }

            // 9. rewards (keep local IDs!)
            if (mask & META_STATE_BIT_REWARDS) != 0 {
                let rew_len = read_u32(sr)? as usize;
                meta.rewards.reserve(rew_len.min(1024));
                for _ in 0..rew_len {
                    meta.rewards.push(crate::wire_decode::read_reward(sr)?);
                }
            }

            // 12. return_data (keep local ID!)
            if (mask & META_STATE_BIT_RETURN_DATA) != 0 {
                let program_id = read_cpk(sr)?;
                let len = read_u32(sr)? as usize;
                let data = read_slice(sr, len)?;
                meta.return_data = Some((program_id, data));
            }

            // 13 & 14. compute_units_consumed & cost_units
            if (mask & META_STATE_BIT_COMPUTE_UNITS) != 0 {
                meta.compute_units_consumed = Some(if is_v5 && tx_pred.predicted_cu != 0 {
                    tx_pred.predicted_cu.wrapping_add(read_i64(sr)? as u64)
                } else {
                    read_u64(sr)?
                });
            }
            if (mask & META_STATE_BIT_COST_UNITS) != 0 {
                meta.cost_units = Some(if is_v5 {
                    tx_pred
                        .predicted_cost_units(
                            meta.compute_units_consumed,
                            meta.loaded_writable_addresses.len(),
                        )
                        .wrapping_add(read_i64(sr)? as u64)
                } else {
                    read_u64(sr)?
                });
            }

            // 5 & 6. Frame 3 for BZV3 v5 (decoded after `compute_units_consumed` is known!)
            if is_v5 && let Some(tr) = self.trace_r.as_mut() {
                self.scratch.v5_top_prog_lids.clear();
                for ix in &msg.instructions {
                    let lid = match self.scratch.all_keys.get(usize::from(ix.program_id_index)) {
                        Some(&CompactPubkey::Id(id)) => id,
                        _ => 0,
                    };
                    self.scratch.v5_top_prog_lids.push(lid);
                }
                crate::v3_v5::decode_v5_inner_instructions_direct(
                    tr,
                    &self.scratch.all_keys,
                    &self.scratch.v5_frame0_tx_keys,
                    &mut self.scratch.v5_patches,
                    &mut self.scratch.v5_cpi_trace,
                    meta,
                )
                .map_err(|e| format!("decode V3 direct v5 tx {ti} inner_instructions: {e}"))?;
                self.scratch
                    .v5_log_state
                    .reset(tx_pred.cu_limit, meta.compute_units_consumed);
                crate::v3_v5::decode_v5_logs_direct(
                    tr,
                    &self.scratch.all_keys,
                    &self.scratch.v5_frame0_tx_keys,
                    self.frame0.block_pubkey_ids.len(),
                    &self.scratch.v5_top_prog_lids,
                    &self.scratch.v5_cpi_trace,
                    &mut self.scratch.v5_log_state,
                    &mut self.scratch.v5_patches,
                    meta,
                )
                .map_err(|e| format!("decode V3 direct v5 tx {ti} logs: {e}"))?;
            }
        }

        Ok(Some((ti as u32, flags, has_meta)))
    }

    pub fn finish(self) -> Result<(), String> {
        if self.tx_index != self.scratch.tx_flags.len() {
            return Err("V3DirectCursor finished before reading all transactions".to_string());
        }
        if !self.acct_r.is_empty() {
            return Err(format!(
                "Frame 1a accounts_bytes has {} trailing bytes",
                self.acct_r.len()
            ));
        }
        if !self.msg_r.is_empty() {
            return Err(format!(
                "Frame 1 message_bytes has {} trailing bytes",
                self.msg_r.len()
            ));
        }
        if let Some(sr) = self.state_r
            && !sr.is_empty()
        {
            return Err(format!(
                "Frame 2 state_bytes has {} trailing bytes",
                sr.len()
            ));
        }
        if let Some(tr) = self.trace_r
            && !tr.is_empty()
        {
            return Err(format!(
                "Frame 3 trace_bytes has {} trailing bytes",
                tr.len()
            ));
        }
        Ok(())
    }
}

/// Generation-stamped dense set for 1-based block-local pubkey IDs (`O(1)` reset & membership).
struct DenseLocalSet {
    gens: Vec<u32>,
    cur_gen: u32,
    fallback_ids: FastSet<u32>,
    fallback_raws: HashSet<[u8; 32]>,
}

impl DenseLocalSet {
    fn with_capacity(cap: usize) -> Self {
        Self {
            gens: vec![0u32; cap + 1],
            cur_gen: 0,
            fallback_ids: FastSet::default(),
            fallback_raws: HashSet::new(),
        }
    }

    #[inline]
    fn reset(&mut self, max_local_id: usize) {
        self.cur_gen = self.cur_gen.wrapping_add(1);
        if self.cur_gen == 0 {
            self.gens.fill(0);
            self.cur_gen = 1;
        }
        if self.gens.len() <= max_local_id {
            self.gens.resize(max_local_id + 1, 0);
        }
        if !self.fallback_ids.is_empty() {
            self.fallback_ids.clear();
        }
        if !self.fallback_raws.is_empty() {
            self.fallback_raws.clear();
        }
    }

    /// Marks `pk` as seen and returns `true` iff `pk` was previously unseen in this block.
    #[inline(always)]
    fn mark_if_unseen(&mut self, pk: CompactPubkey) -> bool {
        match pk {
            CompactPubkey::Id(id) => self.mark_if_unseen_id(id),
            CompactPubkey::Raw(raw) => self.fallback_raws.insert(raw),
        }
    }

    /// Direct 4-byte local-ID fast path (zero `CompactPubkey` enum branching).
    #[inline(always)]
    fn mark_if_unseen_id(&mut self, id: u32) -> bool {
        let idx = id as usize;
        if idx < self.gens.len() {
            // SAFETY: `idx < self.gens.len()` verified above.
            let slot = unsafe { self.gens.get_unchecked_mut(idx) };
            if *slot == self.cur_gen {
                false
            } else {
                *slot = self.cur_gen;
                true
            }
        } else {
            self.fallback_ids.insert(id)
        }
    }
}

/// Lightweight token account metadata (mint + owner in block-local `CompactPubkey` space)
/// tracked by [`visit_v3_block_tx_accounts_with_scratch`] in [`V3TxAccountScanMode::WithTokenBalances`].
#[derive(Clone, Copy, PartialEq, Eq)]
struct LiteTokMeta {
    mint: Option<CompactPubkey>,
    owner: Option<CompactPubkey>,
}

impl LiteTokMeta {
    const EMPTY: Self = Self {
        mint: None,
        owner: None,
    };
}

/// Scanning detail level for [`visit_v3_block_tx_accounts_with_scratch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V3TxAccountScanMode {
    /// Extract static account keys, ALT loaded writable/readonly addresses,
    /// and outer instruction program indices. Skips Frame 2 token-balance
    /// state tracking completely (fastest mode for `BZAX02` and `wallet-dump`).
    AccountsOnly,
    /// Extract everything in [`Self::AccountsOnly`] plus block-local token
    /// balance `owner` and `mint` keys from Frame 2 (`pre_token_balances` ∪
    /// `post_token_balances`), without materializing `ArchiveV2HotBlockBlob`.
    WithTokenBalances,
}

/// Borrowed zero-allocation view of one transaction's touched accounts in
/// **block-local** `CompactPubkey` space (1-based indices into `frame0.block_pubkey_ids`
/// / `frame0.block_pubkey_raws`).
#[derive(Debug, Clone, Copy)]
pub struct V3TxAccountsRef<'a> {
    pub tx_index: u32,
    pub flags: u32,
    pub signature_count: u8,
    pub num_required_signatures: u8,
    /// `true` when `ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK` is set (account slices are empty).
    pub is_raw_tx: bool,
    /// Static message account keys in message order (`0..num_required_signatures` are signers).
    pub static_keys: &'a [CompactPubkey],
    /// V0 ALT loaded writable addresses (populated when `frame2_bytes` is `Some`).
    pub loaded_writable: &'a [CompactPubkey],
    /// V0 ALT loaded readonly addresses (populated when `frame2_bytes` is `Some`).
    pub loaded_readonly: &'a [CompactPubkey],
    /// Outer (top-level) instruction `program_id_index` bytes (index into `static_keys ++ loaded_writable ++ loaded_readonly`).
    pub outer_program_indices: &'a [u8],
    /// Block-local token account owners appearing in pre/post token balances
    /// (populated when `frame2_bytes` is `Some` and `mode == WithTokenBalances`).
    pub token_owners: &'a [CompactPubkey],
    /// Block-local token mints appearing in pre/post token balances
    /// (populated when `frame2_bytes` is `Some` and `mode == WithTokenBalances`).
    pub token_mints: &'a [CompactPubkey],
}

impl<'a> V3TxAccountsRef<'a> {
    #[inline]
    pub fn required_signers(&self) -> &'a [CompactPubkey] {
        let n = usize::from(self.num_required_signatures).min(self.static_keys.len());
        &self.static_keys[..n]
    }

    #[inline]
    pub fn account_at(&self, idx: usize) -> Option<CompactPubkey> {
        if idx < self.static_keys.len() {
            return Some(self.static_keys[idx]);
        }
        let rem = idx - self.static_keys.len();
        if rem < self.loaded_writable.len() {
            return Some(self.loaded_writable[rem]);
        }
        self.loaded_readonly
            .get(rem - self.loaded_writable.len())
            .copied()
    }

    #[inline]
    pub const fn has_metadata(&self) -> bool {
        (self.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0
    }

    #[inline]
    pub const fn has_error(&self) -> bool {
        (self.flags & ARCHIVE_V2_TX_FLAG_HAS_ERROR) != 0
    }

    #[inline]
    pub const fn has_loaded_addresses(&self) -> bool {
        (self.flags & ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES) != 0
    }

    #[inline]
    pub const fn is_message_v0(&self) -> bool {
        (self.flags & ARCHIVE_V2_TX_FLAG_MESSAGE_V0) != 0
    }
}

/// Reusable per-worker scratch for [`visit_v3_block_tx_accounts_with_scratch`]
/// (zero per-transaction heap allocations across an entire epoch).
pub struct V3TxAccountScanScratch {
    tx_flags: Vec<u32>,
    alt_cache: AltCache,
    alt_local_cache: FastMap<u64, u32>,
    sol_seen: DenseLocalSet,
    tok_state: DenseLocalMap<LiteTokMeta>,
    all_keys: Vec<CompactPubkey>,
    local_keys: Vec<u32>,
    alt_slots: Vec<(CompactPubkey, u8)>,
    alt_w_local: Vec<(u32, u8)>,
    alt_r_local: Vec<(u32, u8)>,
    outer_program_indices: Vec<u8>,
    token_owners: Vec<CompactPubkey>,
    token_mints: Vec<CompactPubkey>,
    pre_tb_gen: Vec<u32>,
    pre_tb_val: Vec<LiteTokMeta>,
    post_tb_gen: Vec<u32>,
    post_tb_val: Vec<LiteTokMeta>,
    tb_gen: u32,
}

impl Default for V3TxAccountScanScratch {
    fn default() -> Self {
        Self {
            tx_flags: Vec::with_capacity(4096),
            alt_cache: AltCache::with_capacity(1024),
            alt_local_cache: FastMap::with_capacity_and_hasher(1024, Default::default()),
            sol_seen: DenseLocalSet::with_capacity(4096),
            tok_state: DenseLocalMap::with_capacity(4096, LiteTokMeta::EMPTY),
            all_keys: Vec::with_capacity(128),
            local_keys: Vec::with_capacity(128),
            alt_slots: Vec::with_capacity(64),
            alt_w_local: Vec::with_capacity(64),
            alt_r_local: Vec::with_capacity(64),
            outer_program_indices: Vec::with_capacity(16),
            token_owners: Vec::with_capacity(16),
            token_mints: Vec::with_capacity(16),
            pre_tb_gen: Vec::with_capacity(128),
            pre_tb_val: Vec::with_capacity(128),
            post_tb_gen: Vec::with_capacity(128),
            post_tb_val: Vec::with_capacity(128),
            tb_gen: 0,
        }
    }
}

impl V3TxAccountScanScratch {
    #[inline]
    fn reset_block(&mut self, max_local_id: usize, need_frame2: bool, track_tokens: bool) {
        self.tx_flags.clear();
        if need_frame2 {
            self.alt_cache.clear();
            self.alt_local_cache.clear();
            self.sol_seen.reset(max_local_id);
            if track_tokens {
                self.tok_state.reset(max_local_id, LiteTokMeta::EMPTY);
            }
        }
    }

    #[inline]
    fn ensure_tb_slots(&mut self, len: usize) -> u32 {
        self.tb_gen = self.tb_gen.wrapping_add(1);
        if self.tb_gen == 0 {
            self.pre_tb_gen.fill(0);
            self.post_tb_gen.fill(0);
            self.tb_gen = 1;
        }
        if self.pre_tb_gen.len() < len {
            self.pre_tb_gen.resize(len, 0);
            self.pre_tb_val.resize(len, LiteTokMeta::EMPTY);
            self.post_tb_gen.resize(len, 0);
            self.post_tb_val.resize(len, LiteTokMeta::EMPTY);
        }
        self.tb_gen
    }
}

/// Inspect ONLY Frame 1's `tx_flags` header (without decoding any messages) and
/// return `true` iff at least one transaction in the block is a V0 or ALT-loaded
/// transaction (`ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES | ARCHIVE_V2_TX_FLAG_MESSAGE_V0`).
///
/// When this returns `false`, [`V3TxAccountScanMode::AccountsOnly`] callers such
/// as `BZAX02` can skip decompressing **both** Frame 2 and Frame 3!
pub fn v3_frame1_needs_frame2_for_accounts(
    frame1_bytes: &[u8],
    tx_count: u32,
) -> Result<bool, String> {
    v3_frame1_needs_frame2_for_accounts_versioned(frame1_bytes, tx_count, false)
}

/// Version-aware [`v3_frame1_needs_frame2_for_accounts`].
///
/// On `BZV3 v5` (`is_v5 = true`), resolved ALT loaded addresses live directly inside `F1a`,
/// so `AccountsOnly` scans **never** need Frame 2 (always returns `Ok(false)` after validating
/// the `tx_flags` count).
pub fn v3_frame1_needs_frame2_for_accounts_versioned(
    frame1_bytes: &[u8],
    tx_count: u32,
    is_v5: bool,
) -> Result<bool, String> {
    let mut r = frame1_bytes;
    if !is_v5 {
        let expected_restarts = tx_count.div_ceil(ARCHIVE_V3_ROW_RESTART_INTERVAL) as usize;
        let restart_count = read_u32(&mut r)? as usize;
        if restart_count != expected_restarts {
            return Err(format!(
                "Frame 1 row_restarts count {restart_count} differs from expected {expected_restarts}"
            ));
        }
        skip_n_varints(&mut r, restart_count * 4)?;
    }
    let flag_count = read_u32(&mut r)? as usize;
    if flag_count != tx_count as usize {
        return Err(format!(
            "Frame 1 tx_flags len {flag_count} differs from tx_count {tx_count}"
        ));
    }
    if is_v5 {
        skip_n_varints(&mut r, flag_count)?;
        return Ok(false);
    }
    const NEED_F2_MASK: u32 =
        ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES | ARCHIVE_V2_TX_FLAG_MESSAGE_V0;
    for _ in 0..flag_count {
        if (read_u32(&mut r)? & NEED_F2_MASK) != 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

#[inline]
fn skip_v3_frame2_block_rewards<'a>(
    frame0: &ArchiveV3Frame0Header,
    frame2_bytes: &'a [u8],
) -> Result<&'a [u8], String> {
    let mut r = frame2_bytes;
    let mut _nm = false;
    let (has_envelope, actual_rc) = match read_u8(&mut r)? {
        0 => (false, 0u32),
        1 => {
            match read_u8(&mut r)? {
                0 => {}
                1 => {
                    let _ = read_u64_track(&mut r, &mut _nm)?;
                }
                t => return Err(format!("invalid block_rewards num_partitions tag {t}")),
            }
            let len_u64 = read_u64_track(&mut r, &mut _nm)?;
            let count = usize::try_from(len_u64)
                .map_err(|_| "block_rewards sequence length overflow".to_string())?;
            let elem_size = core::mem::size_of::<CompactReward>();
            if elem_size != 0 && count > MAX_BLOCK_REWARDS_BYTES / elem_size {
                return Err(format!(
                    "block_rewards sequence length {count} exceeds preallocation limit"
                ));
            }
            for _ in 0..count {
                let _pk = read_cpk_track(&mut r, &mut _nm)?;
                let _lamports = read_u64_track(&mut r, &mut _nm)?;
                let _post_balance = read_u64_track(&mut r, &mut _nm)?;
                let _reward_type = read_u32_track(&mut r, &mut _nm)?;
                match read_u8(&mut r)? {
                    0 => {}
                    1 => {
                        let _ = read_u8(&mut r)?;
                    }
                    2 => {
                        let v = read_u32_track(&mut r, &mut _nm)?;
                        if v > u32::from(u16::MAX) {
                            return Err(format!("reward commission_bps overflow {v}"));
                        }
                    }
                    3 => {
                        let _ = read_u8(&mut r)?;
                        let v = read_u32_track(&mut r, &mut _nm)?;
                        if v > u32::from(u16::MAX) {
                            return Err(format!("reward commission_bps overflow {v}"));
                        }
                    }
                    t => return Err(format!("invalid reward commission Option tag {t}")),
                }
            }
            let rc = u32::try_from(count).map_err(|_| "block_rewards count overflow")?;
            (true, rc)
        }
        t => return Err(format!("invalid block_rewards Option tag {t}")),
    };
    if has_envelope != frame0.has_rewards_envelope {
        return Err("Frame 2 block_rewards presence disagrees with Frame 0".to_string());
    }
    if frame0.reward_count == ARCHIVE_V3_REWARD_COUNT_DEFERRED {
        if actual_rc == 0 {
            return Err(
                "Frame 2 block_rewards unexpectedly empty for non-empty rewards_kind".to_string(),
            );
        }
    } else if actual_rc != frame0.reward_count {
        return Err(format!(
            "Frame 2 reward_count {actual_rc} differs from Frame 0 {}",
            frame0.reward_count
        ));
    }
    let state_len = read_u32(&mut r)? as usize;
    let state_bytes = read_slice(&mut r, state_len)?;
    if !r.is_empty() {
        return Err(format!("BZV3 Frame 2 has {} trailing bytes", r.len()));
    }
    Ok(state_bytes)
}

#[inline]
fn skip_tok_override_state(r: &mut &[u8]) -> Result<(), String> {
    let _mint = read_opt_cpk(r)?;
    let _owner = read_opt_cpk(r)?;
    let _program_id = read_opt_cpk(r)?;
    let _decimals = read_u8(r)?;
    let _amount = read_u64(r)?;
    Ok(())
}

#[inline]
fn decode_lite_tok_override_state(r: &mut &[u8]) -> Result<LiteTokMeta, String> {
    let mint = read_opt_cpk(r)?;
    let owner = read_opt_cpk(r)?;
    let _program_id = read_opt_cpk(r)?;
    let _decimals = read_u8(r)?;
    let _amount = read_u64(r)?;
    Ok(LiteTokMeta { mint, owner })
}

#[inline]
fn scan_message_accounts_local(
    r: &mut &[u8],
    need_alt_slots: bool,
    all_keys: &mut Vec<CompactPubkey>,
    outer_program_indices: &mut Vec<u8>,
    alt_slots: &mut Vec<(CompactPubkey, u8)>,
) -> Result<(u8, usize, usize), String> {
    let mut _nm = false;
    let variant = read_u32_track(r, &mut _nm)?;
    let header = read_message_header(r)?;
    if variant == 2 {
        let _ = <CompactTransactionConfig as SchemaRead<ReadCfg>>::get(&mut *r)
            .map_err(|e| format!("decode V1 config: {e}"))?;
    } else if variant > 2 {
        return Err(format!("invalid message variant {variant}"));
    }

    let key_count = read_seq_len_track::<CompactPubkey>(r, &mut _nm)?;
    all_keys.reserve(key_count);
    for _ in 0..key_count {
        all_keys.push(read_cpk_track(r, &mut _nm)?);
    }

    // Recent blockhash
    match read_u32_track(r, &mut _nm)? {
        0 => {
            let _ = read_i32_track(r, &mut _nm)?;
        }
        1 => {
            let _ = read_fixed32(r)?;
        }
        other => return Err(format!("invalid recent_blockhash variant {other}")),
    }

    // Top-level instructions: capture outer program_id_index and skip accounts + data
    let ix_count = read_seq_len_track::<u8>(r, &mut _nm)?;
    outer_program_indices.reserve(ix_count);
    for _ in 0..ix_count {
        outer_program_indices.push(read_u8(r)?);
        let _accts = read_byte_slice_track(r, &mut _nm)?;
        let data_tag = read_u32_track(r, &mut _nm)?;
        match data_tag {
            0 | 1 | 2 => {
                let _raw = read_byte_slice_track(r, &mut _nm)?;
            }
            3 => skip_compute_budget(r, &mut _nm)?,
            4 => skip_system_instruction(r, &mut _nm)?,
            5 => {
                let _ = skip_vote_state_update(r, &mut _nm)?;
            }
            6 | 7 => {
                let _ = skip_vote_state_update(r, &mut _nm)?;
                let _ = read_vote_hash_ref(r, &mut _nm)?;
            }
            8 => {
                let _ = skip_vote_state_update(r, &mut _nm)?;
                let _ = read_vote_hash_ref(r, &mut _nm)?;
                let _ = read_vote_hash_ref(r, &mut _nm)?;
            }
            other => return Err(format!("invalid instruction data variant {other}")),
        }
    }

    let mut expected_w_len = 0usize;
    let mut expected_r_len = 0usize;
    if variant == 1 {
        let lookup_count = read_seq_len_track::<CompactPubkey>(r, &mut _nm)?;
        if lookup_count > 0 {
            let lookups_start = *r;
            for _ in 0..lookup_count {
                let lak = read_cpk_track(r, &mut _nm)?;
                let w_idxs = read_byte_slice_track(r, &mut _nm)?;
                let r_idxs = read_byte_slice_track(r, &mut _nm)?;
                if need_alt_slots {
                    for &idx in w_idxs {
                        alt_slots.push((lak, idx));
                    }
                }
                expected_w_len += w_idxs.len();
                expected_r_len += r_idxs.len();
            }
            if need_alt_slots && expected_r_len > 0 {
                let mut rr = lookups_start;
                let mut _nm2 = false;
                for _ in 0..lookup_count {
                    let lak = read_cpk_track(&mut rr, &mut _nm2)?;
                    let _w = read_byte_slice_track(&mut rr, &mut _nm2)?;
                    let r_idxs = read_byte_slice_track(&mut rr, &mut _nm2)?;
                    for &idx in r_idxs {
                        alt_slots.push((lak, idx));
                    }
                }
            }
        }
    }

    Ok((
        header.num_required_signatures,
        expected_w_len,
        expected_r_len,
    ))
}

/// Zero-materialization streaming account→transaction scanner over uncompressed V3 Frames 0, 1,
/// and (optionally) 2.
///
/// - **Never touches Frame 3** (`41.4%` CPI + logs) or trailing `raw_sigs` (`~25%`).
/// - **Never materializes `ArchiveV2HotBlockBlob`**, `CompactMetaV1`, SOL balance vectors,
///   or `block_rewards`.
/// - Emits every transaction's touched accounts in **block-local** `CompactPubkey` space so
///   callers (`BZAX02`, `wallet-dump`, `scan_v3_account_txs`) match target accounts directly
///   against `frame0.find_local_id(...)` in O(1) or map `local_id -> epoch_id` straight from
///   `frame0.block_pubkey_ids`.
/// - Passing `frame2_bytes = None` scans Frame 1 only (static keys, required signers, outer
///   program indices, and `tx_flags`), skipping Frame 2 decompression completely.
pub fn visit_v3_block_tx_accounts_with_scratch<E, F>(
    frame0: &ArchiveV3Frame0Header,
    frame1_bytes: &[u8],
    frame2_bytes: Option<&[u8]>,
    mode: V3TxAccountScanMode,
    scratch: &mut V3TxAccountScanScratch,
    mut on_tx: F,
) -> Result<(), E>
where
    E: From<String>,
    F: FnMut(V3TxAccountsRef<'_>) -> Result<(), E>,
{
    let is_v5 = frame0.is_v5();
    let need_frame2 = frame2_bytes.is_some();
    let track_tokens = need_frame2 && mode == V3TxAccountScanMode::WithTokenBalances;
    let max_local_id = frame0.tx_pubkey_count();
    let max_local_id_u32 = max_local_id as u32;
    scratch.reset_block(max_local_id, need_frame2 || is_v5, track_tokens);

    let (mut acct_r, mut msg_r) = if is_v5 {
        let mut r = frame1_bytes;
        let ar = decode_v3_frame1a_prefix(&mut r, frame0.tx_count, &mut scratch.tx_flags)
            .map_err(E::from)?;
        (ar, &[][..])
    } else {
        let f1 =
            decode_v3_frame1_borrowed(frame1_bytes, frame0.tx_count, false, &mut scratch.tx_flags)
                .map_err(E::from)?;
        (&[][..], f1.message_bytes)
    };
    let mut state_r = match frame2_bytes {
        Some(b) => Some(skip_v3_frame2_block_rewards(frame0, b).map_err(E::from)?),
        None => None,
    };

    let total_txs = scratch.tx_flags.len();
    let mut _nm = false;

    for ti in 0..total_txs {
        let flags = scratch.tx_flags[ti];
        let is_raw_tx = (flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0;

        scratch.all_keys.clear();
        scratch.outer_program_indices.clear();
        scratch.alt_slots.clear();
        scratch.token_owners.clear();
        scratch.token_mints.clear();

        let sig_count: u8;
        let num_required_signatures: u8;
        let mut expected_w_len = 0usize;
        let mut expected_r_len = 0usize;
        let static_len: usize;
        let mut loaded_w_len = 0usize;
        let mut loaded_r_len = 0usize;

        if is_v5 {
            let f0_sig_count = *frame0.signature_counts.get(ti).ok_or_else(|| {
                E::from(format!(
                    "BZV3 v5 Frame 0 missing signature_count for tx {ti}"
                ))
            })?;
            let (_kind, hdr, s_len, outer_progs, lw, lr, _fee_meta) = scan_v5_f1a_tx_accounts(
                &mut acct_r,
                flags,
                f0_sig_count,
                max_local_id_u32,
                &mut scratch.all_keys,
                &mut scratch.alt_slots,
                &mut scratch.alt_cache,
                |_| {},
            )
            .map_err(|e| E::from(format!("scan Frame 1a v5 tx {ti}: {e}")))?;
            static_len = s_len;
            loaded_w_len = lw;
            loaded_r_len = lr;
            scratch.outer_program_indices.extend_from_slice(outer_progs);
            if is_raw_tx {
                sig_count = f0_sig_count;
                num_required_signatures = 0;
            } else {
                sig_count = hdr[0];
                num_required_signatures = hdr[0];
            }
        } else if is_raw_tx {
            let len = read_u32(&mut msg_r).map_err(E::from)? as usize;
            let raw = read_slice(&mut msg_r, len).map_err(E::from)?;
            sig_count = raw.first().copied().unwrap_or(0);
            num_required_signatures = 0;
            static_len = 0;
        } else {
            let (sc, w_len, r_len) = scan_message_accounts_local(
                &mut msg_r,
                need_frame2,
                &mut scratch.all_keys,
                &mut scratch.outer_program_indices,
                &mut scratch.alt_slots,
            )
            .map_err(|e| E::from(format!("scan Frame 1 tx {ti} message: {e}")))?;
            sig_count = sc;
            num_required_signatures = sc;
            expected_w_len = w_len;
            expected_r_len = r_len;
            static_len = scratch.all_keys.len();
        }

        if (flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0
            && let Some(sr) = state_r.as_mut()
        {
            let mask = read_u8(sr).map_err(E::from)?;

            // 1. err -> skip in-place
            if (mask & META_STATE_BIT_ERR) != 0 {
                skip_compact_tx_error(sr, &mut _nm)
                    .map_err(|e| E::from(format!("scan Frame 2 tx {ti} err: {e}")))?;
            }

            // 2. custom fee delta -> skip 1 varint
            if (mask & META_STATE_BIT_CUSTOM_FEE) != 0 {
                skip_n_varints(sr, 1).map_err(E::from)?;
            }

            // 3. loaded addresses -> on v5 already decoded from F1a; on v2..v4 decode from F2!
            if is_v5 {
                if (mask & META_STATE_BIT_LOADED_ADDRS) != 0 {
                    return Err(E::from(format!(
                        "BZV3 v5 Frame 2 tx {ti} unexpectedly sets META_STATE_BIT_LOADED_ADDRS"
                    )));
                }
            } else if (mask & META_STATE_BIT_LOADED_ADDRS) != 0 {
                match read_u8(sr).map_err(E::from)? {
                    1 => {
                        let total = scratch.alt_slots.len();
                        if expected_w_len + expected_r_len != total {
                            return Err(E::from(format!("tx {ti} ALT loaded length mismatch")));
                        }
                        scratch.all_keys.reserve(total);
                        for idx_i in 0..total {
                            let (alt_pk, idx) = scratch.alt_slots[idx_i];
                            let pk = scratch
                                .alt_cache
                                .get_or_try_insert_with(alt_pk, idx, || read_cpk(sr))
                                .map_err(E::from)?;
                            scratch.all_keys.push(pk);
                        }
                        loaded_w_len = expected_w_len;
                        loaded_r_len = expected_r_len;
                    }
                    2 => {
                        let lw_len = read_u32(sr).map_err(E::from)? as usize;
                        scratch.all_keys.reserve(lw_len.min(1024));
                        for _ in 0..lw_len {
                            scratch.all_keys.push(read_cpk(sr).map_err(E::from)?);
                        }
                        let lr_len = read_u32(sr).map_err(E::from)? as usize;
                        scratch.all_keys.reserve(lr_len.min(1024));
                        for _ in 0..lr_len {
                            scratch.all_keys.push(read_cpk(sr).map_err(E::from)?);
                        }
                        loaded_w_len = lw_len;
                        loaded_r_len = lr_len;
                    }
                    m => return Err(E::from(format!("tx {ti} invalid ALT mode {m}"))),
                }
            }

            // 4. SOL balances -> skip in-place using only key membership (zero lamport arrays!)
            let sol_hdr = read_u8(sr).map_err(E::from)?;
            if (sol_hdr & 1) != 0 {
                if sol_hdr != 0x01 {
                    return Err(E::from(format!(
                        "tx {ti} invalid SOL RawFallback header {sol_hdr:#x}"
                    )));
                }
                let pre_n = read_u32(sr).map_err(E::from)? as usize;
                skip_n_varints(sr, pre_n).map_err(E::from)?;
                let post_n = read_u32(sr).map_err(E::from)? as usize;
                skip_n_varints(sr, post_n).map_err(E::from)?;
            } else {
                let has_pre_ov = (sol_hdr & (1 << 1)) != 0;
                let changed_count = if is_v5 {
                    let inline_ch = (sol_hdr >> 3) as usize;
                    if inline_ch == 31 {
                        read_u32(sr).map_err(E::from)? as usize
                    } else {
                        inline_ch
                    }
                } else {
                    let inline_ch = (sol_hdr >> 2) as usize;
                    if inline_ch == 63 {
                        read_u32(sr).map_err(E::from)? as usize
                    } else {
                        inline_ch
                    }
                };
                let mut unseen = 0usize;
                for &pk in &scratch.all_keys {
                    if scratch.sol_seen.mark_if_unseen(pk) {
                        unseen += 1;
                    }
                }
                if unseen > 0 {
                    skip_n_varints(sr, unseen).map_err(E::from)?;
                }
                if has_pre_ov {
                    let ov_count = read_u32(sr).map_err(E::from)? as usize;
                    skip_n_varints(
                        sr,
                        ov_count.checked_mul(2).ok_or_else(|| {
                            E::from("SOL pre_override count overflow".to_string())
                        })?,
                    )
                    .map_err(E::from)?;
                }
                if changed_count > 0 {
                    skip_n_varints(
                        sr,
                        changed_count
                            .checked_mul(2)
                            .ok_or_else(|| E::from("SOL changed count overflow".to_string()))?,
                    )
                    .map_err(E::from)?;
                }
            }

            // 5. Token balances: skip in-place for AccountsOnly, or track local (mint, owner)
            let op_count = if (mask & META_STATE_BIT_TOKEN_OPS) != 0 {
                read_u32(sr).map_err(E::from)?
            } else {
                0
            };
            if !track_tokens {
                if op_count == TOKEN_OP_RAW_FALLBACK_SENTINEL {
                    for _ in 0..2 {
                        let count = read_seq_len_track::<CompactTokenBalance>(sr, &mut _nm)
                            .map_err(E::from)?;
                        for _ in 0..count {
                            let _ = read_token_balance_track(sr, &mut _nm).map_err(E::from)?;
                        }
                    }
                } else if op_count > 0 {
                    for _ in 0..op_count {
                        let tag = read_u8(sr).map_err(E::from)?;
                        let _pd = read_u32(sr).map_err(E::from)?;
                        let op_code = tag & 0x07;
                        let allowed_tag_mask: u8 = if op_code == 1 { 0x1F } else { 0x07 };
                        if (tag & !allowed_tag_mask) != 0 {
                            return Err(E::from(format!(
                                "token op tag {tag:#x} has nonzero reserved bits"
                            )));
                        }
                        match op_code {
                            0 => skip_n_varints(sr, 1).map_err(E::from)?,
                            1 => {
                                let kind = (tag >> 3) & 0x03;
                                let _mint_idx = read_u32(sr).map_err(E::from)?;
                                let _owner = read_cpk(sr).map_err(E::from)?;
                                skip_n_varints(sr, if kind == 1 { 2 } else { 1 })
                                    .map_err(E::from)?;
                            }
                            2 | 3 => {}
                            4 => {
                                let pmask = read_u8(sr).map_err(E::from)?;
                                if (pmask & !0x03) != 0 {
                                    return Err(E::from(format!(
                                        "token override pmask {pmask:#x} has nonzero reserved bits"
                                    )));
                                }
                                if (pmask & 1) != 0 {
                                    skip_tok_override_state(sr).map_err(E::from)?;
                                }
                                if (pmask & 2) != 0 {
                                    skip_tok_override_state(sr).map_err(E::from)?;
                                }
                            }
                            5 if is_v5 => {}
                            6 if is_v5 => {
                                let _mint_idx = read_u32(sr).map_err(E::from)?;
                                let _owner = read_cpk(sr).map_err(E::from)?;
                                skip_n_varints(sr, 1).map_err(E::from)?;
                            }
                            other => {
                                return Err(E::from(format!("invalid token op_code {other}")));
                            }
                        }
                    }
                }
            } else if op_count == TOKEN_OP_RAW_FALLBACK_SENTINEL {
                for _ in 0..2 {
                    let count =
                        read_seq_len_track::<CompactTokenBalance>(sr, &mut _nm).map_err(E::from)?;
                    for _ in 0..count {
                        let tb = read_token_balance_track(sr, &mut _nm).map_err(E::from)?;
                        if let Some(o) = tb.owner {
                            scratch.token_owners.push(o);
                        }
                        if let Some(m) = tb.mint {
                            scratch.token_mints.push(m);
                        }
                    }
                }
            } else if op_count > 0 || !scratch.tok_state.is_empty() {
                let keys_len = scratch.all_keys.len();
                let cur_gen = scratch.ensure_tb_slots(keys_len);
                let mut max_touched = 0usize;

                if !scratch.tok_state.is_empty() {
                    for i in 0..keys_len {
                        if let Some(&st) = scratch.tok_state.get(scratch.all_keys[i]) {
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
                    let tag = read_u8(sr).map_err(E::from)?;
                    let pd = read_u32(sr).map_err(E::from)?;
                    idx = if oi == 0 {
                        pd
                    } else {
                        if pd == 0 {
                            return Err(E::from("non-ascending token op index".to_string()));
                        }
                        idx.checked_add(pd)
                            .ok_or_else(|| E::from("token op index overflow".to_string()))?
                    };
                    let iu = idx as usize;
                    if iu >= keys_len {
                        return Err(E::from(format!("tx {ti} token op idx {idx} out of bounds")));
                    }
                    if iu + 1 > max_touched {
                        max_touched = iu + 1;
                    }
                    let op_code = tag & 0x07;
                    let allowed_tag_mask: u8 = if op_code == 1 { 0x1F } else { 0x07 };
                    if (tag & !allowed_tag_mask) != 0 {
                        return Err(E::from(format!(
                            "token op tag {tag:#x} has nonzero reserved bits"
                        )));
                    }
                    match op_code {
                        0 => {
                            skip_n_varints(sr, 1).map_err(E::from)?;
                            if scratch.post_tb_gen[iu] != cur_gen {
                                return Err(E::from(
                                    "token delta op on unpredicted index".to_string(),
                                ));
                            }
                        }
                        1 => {
                            let kind = (tag >> 3) & 0x03;
                            let mint_idx = read_u32(sr).map_err(E::from)? as usize;
                            let bm = frame0
                                .block_mints
                                .get(mint_idx)
                                .ok_or_else(|| E::from("mint_idx out of bounds".to_string()))?;
                            let owner = Some(read_cpk(sr).map_err(E::from)?);
                            skip_n_varints(sr, if kind == 1 { 2 } else { 1 }).map_err(E::from)?;
                            let st = LiteTokMeta {
                                mint: Some(bm.mint),
                                owner,
                            };
                            if kind == 0 || kind == 1 || kind == 2 {
                                scratch.pre_tb_gen[iu] = cur_gen;
                                scratch.pre_tb_val[iu] = st;
                            }
                            if kind == 0 || kind == 1 || kind == 3 {
                                scratch.post_tb_gen[iu] = cur_gen;
                                scratch.post_tb_val[iu] = st;
                            }
                        }
                        2 => {
                            if scratch.post_tb_gen[iu] == cur_gen {
                                scratch.post_tb_gen[iu] = 0;
                            }
                        }
                        3 => {
                            scratch.pre_tb_gen[iu] = 0;
                            scratch.post_tb_gen[iu] = 0;
                        }
                        4 => {
                            let pmask = read_u8(sr).map_err(E::from)?;
                            if (pmask & !0x03) != 0 {
                                return Err(E::from(format!(
                                    "token override pmask {pmask:#x} has nonzero reserved bits"
                                )));
                            }
                            scratch.pre_tb_gen[iu] = 0;
                            scratch.post_tb_gen[iu] = 0;
                            if (pmask & 1) != 0 {
                                scratch.pre_tb_val[iu] =
                                    decode_lite_tok_override_state(sr).map_err(E::from)?;
                                scratch.pre_tb_gen[iu] = cur_gen;
                            }
                            if (pmask & 2) != 0 {
                                scratch.post_tb_val[iu] =
                                    decode_lite_tok_override_state(sr).map_err(E::from)?;
                                scratch.post_tb_gen[iu] = cur_gen;
                            }
                        }
                        5 if is_v5 => {
                            if scratch.post_tb_gen[iu] != cur_gen {
                                return Err(E::from(
                                    "v5 token zero-sum op 5 on unpredicted index".to_string(),
                                ));
                            }
                        }
                        6 if is_v5 => {
                            let mint_idx = read_u32(sr).map_err(E::from)? as usize;
                            let bm = frame0
                                .block_mints
                                .get(mint_idx)
                                .ok_or_else(|| E::from("mint_idx out of bounds".to_string()))?;
                            let owner = Some(read_cpk(sr).map_err(E::from)?);
                            skip_n_varints(sr, 1).map_err(E::from)?;
                            let st = LiteTokMeta {
                                mint: Some(bm.mint),
                                owner,
                            };
                            scratch.pre_tb_gen[iu] = cur_gen;
                            scratch.pre_tb_val[iu] = st;
                            scratch.post_tb_gen[iu] = cur_gen;
                            scratch.post_tb_val[iu] = st;
                        }
                        other => return Err(E::from(format!("invalid token op_code {other}"))),
                    }
                }

                for i in 0..max_touched {
                    let has_post = scratch.post_tb_gen[i] == cur_gen;
                    let has_pre = scratch.pre_tb_gen[i] == cur_gen;
                    if has_post {
                        let post_val = scratch.post_tb_val[i];
                        if let Some(o) = post_val.owner {
                            scratch.token_owners.push(o);
                        }
                        if let Some(m) = post_val.mint {
                            scratch.token_mints.push(m);
                        }
                        if has_pre {
                            let pre_val = scratch.pre_tb_val[i];
                            if pre_val.owner != post_val.owner
                                && let Some(o) = pre_val.owner
                            {
                                scratch.token_owners.push(o);
                            }
                            if pre_val.mint != post_val.mint
                                && let Some(m) = pre_val.mint
                            {
                                scratch.token_mints.push(m);
                            }
                        }
                        scratch.tok_state.insert(scratch.all_keys[i], post_val);
                    } else if has_pre {
                        let pre_val = scratch.pre_tb_val[i];
                        if let Some(o) = pre_val.owner {
                            scratch.token_owners.push(o);
                        }
                        if let Some(m) = pre_val.mint {
                            scratch.token_mints.push(m);
                        }
                        scratch.tok_state.remove(scratch.all_keys[i]);
                    }
                }
            }

            // 6. tx rewards -> skip in-place
            if (mask & META_STATE_BIT_REWARDS) != 0 {
                let _ = skip_rewards(sr, &mut _nm, V3PubkeyRemap::default(), None)
                    .map_err(|e| E::from(format!("scan Frame 2 tx {ti} rewards: {e}")))?;
            }

            // 7. return_data -> skip in-place
            if (mask & META_STATE_BIT_RETURN_DATA) != 0 {
                let _pid = read_cpk_track(sr, &mut _nm).map_err(E::from)?;
                let _data = read_byte_slice_track(sr, &mut _nm).map_err(E::from)?;
            }

            // 8 & 9. compute_units_consumed & cost_units -> skip 1 varint each
            if (mask & META_STATE_BIT_COMPUTE_UNITS) != 0 {
                skip_n_varints(sr, 1).map_err(E::from)?;
            }
            if (mask & META_STATE_BIT_COST_UNITS) != 0 {
                skip_n_varints(sr, 1).map_err(E::from)?;
            }
        }

        let loaded_w_end = static_len + loaded_w_len;
        let loaded_r_end = loaded_w_end + loaded_r_len;
        on_tx(V3TxAccountsRef {
            tx_index: ti as u32,
            flags,
            signature_count: sig_count,
            num_required_signatures,
            is_raw_tx,
            static_keys: &scratch.all_keys[..static_len],
            loaded_writable: &scratch.all_keys[static_len..loaded_w_end],
            loaded_readonly: &scratch.all_keys[loaded_w_end..loaded_r_end],
            outer_program_indices: &scratch.outer_program_indices,
            token_owners: &scratch.token_owners,
            token_mints: &scratch.token_mints,
        })?;
    }

    if is_v5 {
        if !acct_r.is_empty() {
            return Err(E::from(format!(
                "Frame 1a accounts_bytes has {} trailing bytes",
                acct_r.len()
            )));
        }
    } else if !msg_r.is_empty() {
        return Err(E::from(format!(
            "Frame 1 message_bytes has {} trailing bytes",
            msg_r.len()
        )));
    }
    if let Some(sr) = state_r
        && !sr.is_empty()
    {
        return Err(E::from(format!(
            "Frame 2 state_bytes has {} trailing bytes",
            sr.len()
        )));
    }
    Ok(())
}

/// Verified per-block transaction/instruction summary returned by [`count_v3_block_with_scratch`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct V3BlockSummaryCounts {
    pub transactions: u64,
    pub instructions: u64,
    pub inner_instructions: u64,
    pub incomplete_instructions: u64,
    pub incomplete_cpi: u64,
    pub checksum: u64,
}

#[inline]
fn count_inner_instructions(r: &mut &[u8], nm: &mut bool) -> Result<Option<u64>, String> {
    match read_u8(r)? {
        0 => Ok(None),
        1 => {
            let group_count = read_seq_len_track::<u32>(r, nm)?;
            let mut total = 0u64;
            for _ in 0..group_count {
                let _index = read_u32_track(r, nm)?;
                let ix_count = read_seq_len_track::<u32>(r, nm)?;
                total += ix_count as u64;
                for _ in 0..ix_count {
                    let _prog = read_u32_track(r, nm)?;
                    let _accts = read_byte_slice_track(r, nm)?;
                    let _data = read_byte_slice_track(r, nm)?;
                    match read_u8(r)? {
                        0 => {}
                        1 => {
                            let _stack = read_u32_track(r, nm)?;
                        }
                        t => return Err(format!("invalid stack_height Option tag {t}")),
                    }
                }
            }
            Ok(Some(total))
        }
        t => Err(format!("invalid inner_instructions Option tag {t}")),
    }
}

#[inline(always)]
fn read_local_id_checked(r: &mut &[u8], max_local_id: u32, nm: &mut bool) -> Result<u32, String> {
    let lid = read_u32_track(r, nm)?;
    if lid.wrapping_sub(1) < max_local_id {
        Ok(lid)
    } else if lid == 0 {
        Err("BZV3 payload forbids inline CompactPubkey::Raw".to_string())
    } else {
        Err(format!(
            "V3 local pubkey id {lid} out of bounds (table size {max_local_id})"
        ))
    }
}

#[inline(always)]
fn read_local_id_strict(r: &mut &[u8], max_local_id: u32) -> Result<u32, String> {
    let lid = read_u32(r)?;
    if lid.wrapping_sub(1) < max_local_id {
        Ok(lid)
    } else if lid == 0 {
        Err("BZV3 payload forbids inline CompactPubkey::Raw".to_string())
    } else {
        Err(format!(
            "V3 local pubkey id {lid} out of bounds (table size {max_local_id})"
        ))
    }
}

#[inline(always)]
fn scan_message_summary_local<const NEED_FRAME2: bool>(
    r: &mut &[u8],
    max_local_id: u32,
    local_keys: &mut Vec<u32>,
    alt_w_local: &mut Vec<(u32, u8)>,
    alt_r_local: &mut Vec<(u32, u8)>,
) -> Result<(u32, u8, usize, usize, usize), String> {
    let mut _nm = false;
    let variant = read_u32_track(r, &mut _nm)?;
    let header = read_message_header(r)?;
    if variant == 2 {
        let _ = <CompactTransactionConfig as SchemaRead<ReadCfg>>::get(&mut *r)
            .map_err(|e| format!("decode V1 config: {e}"))?;
    } else if variant > 2 {
        return Err(format!("invalid message variant {variant}"));
    }

    let key_count = read_seq_len_track::<CompactPubkey>(r, &mut _nm)?;
    if NEED_FRAME2 {
        local_keys.reserve(key_count);
    }
    for _ in 0..key_count {
        let lid = read_local_id_checked(r, max_local_id, &mut _nm)?;
        if NEED_FRAME2 {
            local_keys.push(lid);
        }
    }

    match read_u32_track(r, &mut _nm)? {
        0 => {
            let _ = read_i32_track(r, &mut _nm)?;
        }
        1 => {
            let _ = read_fixed32(r)?;
        }
        other => return Err(format!("invalid recent_blockhash variant {other}")),
    }

    let ix_count = read_seq_len_track::<u8>(r, &mut _nm)?;
    for _ in 0..ix_count {
        let _prog = read_u8(r)?;
        let _accts = read_byte_slice_track(r, &mut _nm)?;
        let data_tag = read_u32_track(r, &mut _nm)?;
        match data_tag {
            0 | 1 | 2 => {
                let _raw = read_byte_slice_track(r, &mut _nm)?;
            }
            3 => skip_compute_budget(r, &mut _nm)?,
            4 => skip_system_instruction(r, &mut _nm)?,
            5 => {
                let _ = skip_vote_state_update(r, &mut _nm)?;
            }
            6 | 7 => {
                let _ = skip_vote_state_update(r, &mut _nm)?;
                let _ = read_vote_hash_ref(r, &mut _nm)?;
            }
            8 => {
                let _ = skip_vote_state_update(r, &mut _nm)?;
                let _ = read_vote_hash_ref(r, &mut _nm)?;
                let _ = read_vote_hash_ref(r, &mut _nm)?;
            }
            other => return Err(format!("invalid instruction data variant {other}")),
        }
    }

    let mut expected_w_len = 0usize;
    let mut expected_r_len = 0usize;
    if variant == 1 {
        let lookup_count = read_seq_len_track::<CompactPubkey>(r, &mut _nm)?;
        // Single-pass V0 ALT lookup scan (collect writable and readonly into dense 8-byte tuples).
        for _ in 0..lookup_count {
            let lak_lid = read_local_id_checked(r, max_local_id, &mut _nm)?;
            let w_idxs = read_byte_slice_track(r, &mut _nm)?;
            let r_idxs = read_byte_slice_track(r, &mut _nm)?;
            if NEED_FRAME2 {
                for &idx in w_idxs {
                    alt_w_local.push((lak_lid, idx));
                }
                for &idx in r_idxs {
                    alt_r_local.push((lak_lid, idx));
                }
            }
            expected_w_len += w_idxs.len();
            expected_r_len += r_idxs.len();
        }
    }

    Ok((
        variant,
        header.num_required_signatures,
        ix_count,
        expected_w_len,
        expected_r_len,
    ))
}

/// Zero-materialization full/selective V3 block decoder & counter for high-throughput
/// firehose TPS streaming (`Full` = F0+F1+F2+F3, `State` = F0+F1+F2, `Ledger` = F0+F1).
///
/// Decodes and validates every transaction message, flag invariant (`V0`, `HAS_ERROR`,
/// `HAS_LOADED_ADDRESSES`, `HAS_INNER_IX`), ALT loaded address count, inner CPI instruction
/// count, and log stream directly from the V3 frames without allocating `ArchiveV2HotBlockBlob`
/// or re-serializing Wincode.
pub fn count_v3_block_with_scratch(
    frame0: &ArchiveV3Frame0Header,
    frame1_bytes: &[u8],
    frame2_bytes: Option<&[u8]>,
    frame3_bytes: Option<&[u8]>,
    scratch: &mut V3TxAccountScanScratch,
) -> Result<V3BlockSummaryCounts, String> {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2")
        && std::arch::is_x86_feature_detected!("popcnt")
        && std::arch::is_x86_feature_detected!("bmi1")
        && std::arch::is_x86_feature_detected!("bmi2")
    {
        // SAFETY: Runtime CPUID verified AVX2 + POPCNT + BMI1 + BMI2 support.
        return unsafe {
            count_v3_block_with_scratch_avx2(
                frame0,
                frame1_bytes,
                frame2_bytes,
                frame3_bytes,
                scratch,
            )
        };
    }
    count_v3_block_with_scratch_impl::<false>(
        frame0,
        frame1_bytes,
        frame2_bytes,
        frame3_bytes,
        scratch,
    )
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,popcnt,bmi1,bmi2")]
unsafe fn count_v3_block_with_scratch_avx2(
    frame0: &ArchiveV3Frame0Header,
    frame1_bytes: &[u8],
    frame2_bytes: Option<&[u8]>,
    frame3_bytes: Option<&[u8]>,
    scratch: &mut V3TxAccountScanScratch,
) -> Result<V3BlockSummaryCounts, String> {
    count_v3_block_with_scratch_impl::<true>(
        frame0,
        frame1_bytes,
        frame2_bytes,
        frame3_bytes,
        scratch,
    )
}

#[inline(always)]
fn count_v3_block_with_scratch_impl<const USE_AVX2: bool>(
    frame0: &ArchiveV3Frame0Header,
    frame1_bytes: &[u8],
    frame2_bytes: Option<&[u8]>,
    frame3_bytes: Option<&[u8]>,
    scratch: &mut V3TxAccountScanScratch,
) -> Result<V3BlockSummaryCounts, String> {
    let is_v5 = frame0.is_v5();
    let need_frame2 = frame2_bytes.is_some();
    let max_local_id = frame0.tx_pubkey_count();
    let max_local_id_u32 =
        u32::try_from(max_local_id).map_err(|_| "local pubkey table overflow")?;
    scratch.reset_block(max_local_id, need_frame2 || is_v5, false);

    let f1 =
        decode_v3_frame1_borrowed(frame1_bytes, frame0.tx_count, is_v5, &mut scratch.tx_flags)?;
    let mut state_r = match frame2_bytes {
        Some(b) => Some(skip_v3_frame2_block_rewards(frame0, b)?),
        None => None,
    };
    let mut trace_r = frame3_bytes;

    let mut acct_r = f1.accounts_bytes.unwrap_or(&[]);
    let mut msg_r = f1.message_bytes;
    let total_txs = scratch.tx_flags.len();
    let has_f0_sigs = frame0.has_signature_counts();
    let mut _nm = false;
    let mut out = V3BlockSummaryCounts::default();

    for ti in 0..total_txs {
        let flags = scratch.tx_flags[ti];
        if (flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK) != 0
            && (flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) == 0
        {
            return Err(format!("tx {ti}: raw metadata flag without metadata"));
        }
        out.transactions += 1;

        let is_raw_tx = (flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0;
        let has_metadata = (flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0;
        let raw_metadata = (flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK) != 0;

        if need_frame2 || is_v5 {
            scratch.local_keys.clear();
            scratch.alt_w_local.clear();
            scratch.alt_r_local.clear();
        }

        let mut ix_count = 0usize;
        let mut expected_w_len = 0usize;
        let mut expected_r_len = 0usize;

        if is_v5 {
            let f0_sig_count = *frame0
                .signature_counts
                .get(ti)
                .ok_or_else(|| format!("BZV3 v5 Frame 0 missing signature_count for tx {ti}"))?;
            scratch.all_keys.clear();
            scratch.alt_slots.clear();
            let (kind, _hdr, _s_len, outer_progs, lw, lr, fee_meta) = scan_v5_f1a_tx_accounts(
                &mut acct_r,
                flags,
                f0_sig_count,
                max_local_id_u32,
                &mut scratch.all_keys,
                &mut scratch.alt_slots,
                &mut scratch.alt_cache,
                |_| {},
            )
            .map_err(|e| format!("count Frame 1a v5 tx {ti}: {e}"))?;
            skip_v5_f1b_tx_body(&mut msg_r, kind, outer_progs.len(), fee_meta)
                .map_err(|e| format!("count Frame 1b v5 tx {ti}: {e}"))?;
            if is_raw_tx {
                out.incomplete_instructions += 1;
                out.incomplete_cpi += 1;
            } else {
                if (kind == 1) != ((flags & ARCHIVE_V2_TX_FLAG_MESSAGE_V0) != 0) {
                    return Err(format!("tx {ti}: message version differs from row flags"));
                }
                ix_count = outer_progs.len();
                expected_w_len = if has_metadata {
                    lw
                } else {
                    scratch.alt_slots.len()
                };
                expected_r_len = if has_metadata { lr } else { 0 };
            }
            if need_frame2 {
                scratch.local_keys.reserve(scratch.all_keys.len());
                for &pk in &scratch.all_keys {
                    match pk {
                        CompactPubkey::Id(id) if id >= 1 && id <= max_local_id_u32 => {
                            scratch.local_keys.push(id);
                        }
                        _ => {
                            return Err(format!("tx {ti}: invalid local pubkey in F1a"));
                        }
                    }
                }
            }
        } else if is_raw_tx {
            let len = read_u32(&mut msg_r)? as usize;
            let _raw = read_slice(&mut msg_r, len)?;
            out.incomplete_instructions += 1;
            out.incomplete_cpi += 1;
        } else {
            let (variant, sig_count, top_ix, w_len, r_len) = if need_frame2 {
                scan_message_summary_local::<true>(
                    &mut msg_r,
                    max_local_id_u32,
                    &mut scratch.local_keys,
                    &mut scratch.alt_w_local,
                    &mut scratch.alt_r_local,
                )
            } else {
                scan_message_summary_local::<false>(
                    &mut msg_r,
                    max_local_id_u32,
                    &mut scratch.local_keys,
                    &mut scratch.alt_w_local,
                    &mut scratch.alt_r_local,
                )
            }
            .map_err(|e| format!("count Frame 1 tx {ti} message: {e}"))?;
            if has_f0_sigs && frame0.signature_counts[ti] != sig_count {
                return Err(format!(
                    "tx {ti}: signature count {sig_count} differs from Frame 0 {}",
                    frame0.signature_counts[ti]
                ));
            }
            if (variant == 1) != ((flags & ARCHIVE_V2_TX_FLAG_MESSAGE_V0) != 0) {
                return Err(format!("tx {ti}: message version differs from row flags"));
            }
            ix_count = top_ix;
            expected_w_len = w_len;
            expected_r_len = r_len;
        }

        if !has_metadata {
            if (flags
                & (ARCHIVE_V2_TX_FLAG_HAS_ERROR
                    | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX
                    | ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES))
                != 0
            {
                return Err(format!("tx {ti}: metadata flags without metadata"));
            }
            if !is_raw_tx {
                out.incomplete_cpi += 1;
                if expected_w_len + expected_r_len == 0 {
                    out.instructions += ix_count as u64;
                } else {
                    out.incomplete_instructions += 1;
                }
            }
            continue;
        }

        if let Some(sr) = state_r.as_mut() {
            let mask = read_u8(sr)?;
            if !is_raw_tx && !raw_metadata {
                let has_err = (mask & META_STATE_BIT_ERR) != 0;
                if ((flags & ARCHIVE_V2_TX_FLAG_HAS_ERROR) != 0) != has_err {
                    return Err(format!("tx {ti}: error flag differs from metadata"));
                }
                if ((flags & ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES) != 0)
                    != (expected_w_len + expected_r_len != 0)
                {
                    return Err(format!("tx {ti}: loaded-key flag differs from metadata"));
                }
            }

            if (mask & META_STATE_BIT_ERR) != 0 {
                skip_compact_tx_error(sr, &mut _nm)
                    .map_err(|e| format!("count Frame 2 tx {ti} err: {e}"))?;
            }
            if (mask & META_STATE_BIT_CUSTOM_FEE) != 0 {
                skip_varint(sr)?;
            }
            if is_v5 {
                if (mask & META_STATE_BIT_LOADED_ADDRS) != 0 {
                    return Err(format!(
                        "BZV3 v5 Frame 2 tx {ti} unexpectedly sets META_STATE_BIT_LOADED_ADDRS"
                    ));
                }
            } else if (mask & META_STATE_BIT_LOADED_ADDRS) != 0 {
                match read_u8(sr)? {
                    1 => {
                        let total = scratch.alt_w_local.len() + scratch.alt_r_local.len();
                        if expected_w_len + expected_r_len != total {
                            return Err(format!("tx {ti} ALT loaded length mismatch"));
                        }
                        scratch.local_keys.reserve(total);
                        for &(alt_lid, idx) in
                            scratch.alt_w_local.iter().chain(scratch.alt_r_local.iter())
                        {
                            let cache_key = (u64::from(alt_lid) << 8) | u64::from(idx);
                            let lid = match scratch.alt_local_cache.entry(cache_key) {
                                Entry::Occupied(e) => *e.get(),
                                Entry::Vacant(e) => {
                                    let v = read_local_id_strict(sr, max_local_id_u32)?;
                                    e.insert(v);
                                    v
                                }
                            };
                            scratch.local_keys.push(lid);
                        }
                    }
                    2 => {
                        let lw_len = read_u32(sr)? as usize;
                        scratch.local_keys.reserve(lw_len.min(1024));
                        for _ in 0..lw_len {
                            scratch
                                .local_keys
                                .push(read_local_id_strict(sr, max_local_id_u32)?);
                        }
                        let lr_len = read_u32(sr)? as usize;
                        scratch.local_keys.reserve(lr_len.min(1024));
                        for _ in 0..lr_len {
                            scratch
                                .local_keys
                                .push(read_local_id_strict(sr, max_local_id_u32)?);
                        }
                    }
                    m => return Err(format!("tx {ti} invalid ALT mode {m}")),
                }
            }

            // SOL balances: 4-byte local ID membership + AVX2/SWAR varint skip
            let sol_hdr = read_u8(sr)?;
            if (sol_hdr & 1) != 0 {
                if sol_hdr != 0x01 {
                    return Err(format!(
                        "tx {ti} invalid SOL RawFallback header {sol_hdr:#x}"
                    ));
                }
                let pre_n = read_u32(sr)? as usize;
                skip_n_varints_mode::<USE_AVX2>(sr, pre_n)?;
                let post_n = read_u32(sr)? as usize;
                skip_n_varints_mode::<USE_AVX2>(sr, post_n)?;
            } else {
                let has_pre_ov = (sol_hdr & (1 << 1)) != 0;
                let changed_count = if is_v5 {
                    let inline_ch = (sol_hdr >> 3) as usize;
                    if inline_ch == 31 {
                        read_u32(sr)? as usize
                    } else {
                        inline_ch
                    }
                } else {
                    let inline_ch = (sol_hdr >> 2) as usize;
                    if inline_ch == 63 {
                        read_u32(sr)? as usize
                    } else {
                        inline_ch
                    }
                };
                let mut unseen = 0usize;
                for &lid in &scratch.local_keys {
                    if scratch.sol_seen.mark_if_unseen_id(lid) {
                        unseen += 1;
                    }
                }
                if unseen > 0 {
                    skip_n_varints_mode::<USE_AVX2>(sr, unseen)?;
                }
                if has_pre_ov {
                    let ov_count = read_u32(sr)? as usize;
                    skip_n_varints_mode::<USE_AVX2>(
                        sr,
                        ov_count
                            .checked_mul(2)
                            .ok_or_else(|| "SOL pre_override count overflow".to_string())?,
                    )?;
                }
                if changed_count > 0 {
                    skip_n_varints_mode::<USE_AVX2>(
                        sr,
                        changed_count
                            .checked_mul(2)
                            .ok_or_else(|| "SOL changed count overflow".to_string())?,
                    )?;
                }
            }

            // Token ops: skip in-place
            let op_count = if (mask & META_STATE_BIT_TOKEN_OPS) != 0 {
                read_u32(sr)?
            } else {
                0
            };
            if op_count == TOKEN_OP_RAW_FALLBACK_SENTINEL {
                for _ in 0..2 {
                    let count = read_seq_len_track::<CompactTokenBalance>(sr, &mut _nm)?;
                    for _ in 0..count {
                        let _ = read_token_balance_track(sr, &mut _nm)?;
                    }
                }
            } else if op_count > 0 {
                for _ in 0..op_count {
                    let tag = read_u8(sr)?;
                    let _pd = read_u32(sr)?;
                    let op_code = tag & 0x07;
                    let allowed_tag_mask: u8 = if op_code == 1 { 0x1F } else { 0x07 };
                    if (tag & !allowed_tag_mask) != 0 {
                        return Err(format!("token op tag {tag:#x} has nonzero reserved bits"));
                    }
                    match op_code {
                        0 => skip_varint(sr)?,
                        1 => {
                            let kind = (tag >> 3) & 0x03;
                            let _mint_idx = read_u32(sr)?;
                            let _owner = read_cpk(sr)?;
                            skip_varint(sr)?;
                            if kind == 1 {
                                skip_varint(sr)?;
                            }
                        }
                        2 | 3 => {}
                        4 => {
                            let pmask = read_u8(sr)?;
                            if (pmask & !0x03) != 0 {
                                return Err(format!(
                                    "token override pmask {pmask:#x} has nonzero reserved bits"
                                ));
                            }
                            if (pmask & 1) != 0 {
                                skip_tok_override_state(sr)?;
                            }
                            if (pmask & 2) != 0 {
                                skip_tok_override_state(sr)?;
                            }
                        }
                        5 if is_v5 => {}
                        6 if is_v5 => {
                            let _mint_idx = read_u32(sr)?;
                            let _owner = read_cpk(sr)?;
                            skip_varint(sr)?;
                        }
                        other => return Err(format!("invalid token op_code {other}")),
                    }
                }
            }

            if (mask & META_STATE_BIT_REWARDS) != 0 {
                let _ = skip_rewards(sr, &mut _nm, V3PubkeyRemap::default(), None)
                    .map_err(|e| format!("count Frame 2 tx {ti} rewards: {e}"))?;
            }
            if (mask & META_STATE_BIT_RETURN_DATA) != 0 {
                let _pid = read_cpk_track(sr, &mut _nm)?;
                let _data = read_byte_slice_track(sr, &mut _nm)?;
            }
            if (mask & META_STATE_BIT_COMPUTE_UNITS) != 0 {
                skip_varint(sr)?;
            }
            if (mask & META_STATE_BIT_COST_UNITS) != 0 {
                skip_varint(sr)?;
            }
        }

        if let Some(tr) = trace_r.as_mut() {
            let inner_opt = if is_v5 {
                let inner = crate::v3_v5::count_v5_inner_instructions(tr)
                    .map_err(|e| format!("count Frame 3 v5 tx {ti} inner_instructions: {e}"))?;
                crate::v3_v5::skip_v5_logs(tr)
                    .map_err(|e| format!("count Frame 3 v5 tx {ti} logs: {e}"))?;
                inner
            } else {
                let inner = count_inner_instructions(tr, &mut _nm)
                    .map_err(|e| format!("count Frame 3 tx {ti} inner_instructions: {e}"))?;
                skip_logs_fast::<USE_AVX2>(tr)
                    .map_err(|e| format!("count Frame 3 tx {ti} logs: {e}"))?;
                inner
            };
            if !is_raw_tx && !raw_metadata {
                if ((flags & ARCHIVE_V2_TX_FLAG_HAS_INNER_IX) != 0) != inner_opt.is_some() {
                    return Err(format!("tx {ti}: CPI flag differs from metadata"));
                }
                let inner = inner_opt.unwrap_or(0);
                out.instructions += (ix_count as u64) + inner;
                out.inner_instructions += inner;
                out.incomplete_cpi += u64::from(inner_opt.is_none());
            }
        } else if !is_raw_tx {
            out.instructions += ix_count as u64;
            out.incomplete_cpi += 1;
        }
    }

    if !acct_r.is_empty() {
        return Err(format!(
            "Frame 1a accounts_bytes has {} trailing bytes",
            acct_r.len()
        ));
    }
    if !msg_r.is_empty() {
        return Err(format!(
            "Frame 1 message_bytes has {} trailing bytes",
            msg_r.len()
        ));
    }
    if let Some(sr) = state_r
        && !sr.is_empty()
    {
        return Err(format!(
            "Frame 2 state_bytes has {} trailing bytes",
            sr.len()
        ));
    }
    if let Some(tr) = trace_r
        && !tr.is_empty()
    {
        return Err(format!(
            "Frame 3 trace_bytes has {} trailing bytes",
            tr.len()
        ));
    }

    out.checksum = out.transactions ^ (out.instructions << 17) ^ frame0.slot;
    Ok(out)
}

/// Ultra-fast `Block`-level V3 summary counter: validates Frame 1 container + `tx_flags`
/// without decoding individual transaction messages, Frame 2, or Frame 3.
pub fn count_v3_block_rows_only(
    frame0: &ArchiveV3Frame0Header,
    frame1_bytes: &[u8],
    scratch: &mut V3TxAccountScanScratch,
) -> Result<V3BlockSummaryCounts, String> {
    scratch.tx_flags.clear();
    let payload_len = if frame0.is_v5() {
        let mut r = frame1_bytes;
        let ar = decode_v3_frame1a_prefix(&mut r, frame0.tx_count, &mut scratch.tx_flags)?;
        ar.len() as u64
    } else {
        let f1 =
            decode_v3_frame1_borrowed(frame1_bytes, frame0.tx_count, false, &mut scratch.tx_flags)?;
        f1.message_bytes.len() as u64
    };
    let mut chk = payload_len;
    for &flags in &scratch.tx_flags {
        chk = chk.wrapping_add(u64::from(flags));
    }
    Ok(V3BlockSummaryCounts {
        transactions: scratch.tx_flags.len() as u64,
        instructions: 0,
        inner_instructions: 0,
        incomplete_instructions: 0,
        incomplete_cpi: 0,
        checksum: chk,
    })
}

// ---- Zero-Alloc Wire Scanners & Local-ID Rewriters (Encode & Decode) ----

#[inline(always)]
fn lookup_local_cpk(
    id_map: &DenseIdLookup,
    raw_map: &HashMap<[u8; 32], u32>,
    remap: V3PubkeyRemap<'_>,
    pk: CompactPubkey,
) -> Result<CompactPubkey, String> {
    let pk = remap.remap(pk)?;
    let lid = match pk {
        CompactPubkey::Id(id) => id_map
            .get(id)
            .ok_or_else(|| format!("epoch pubkey id {id} missing from Frame 0 table"))?,
        CompactPubkey::Raw(raw) => raw_map
            .get(&raw)
            .copied()
            .ok_or_else(|| "raw pubkey missing from Frame 0 table".to_string())?,
    };
    Ok(CompactPubkey::Id(lid))
}

/// Pass A: ultra-fast scan of a single message to collect all unique pubkeys into `scratch`.
fn collect_message_pks(
    mslice: &[u8],
    remap: V3PubkeyRemap<'_>,
    scratch: &mut V3EncodeScratch,
) -> Result<(), String> {
    if mslice.len() > MAX_RECORD_BYTES {
        return Err("message exceeds MAX_RECORD_BYTES".to_string());
    }
    let mut r = mslice;
    let mut _nm = false;
    let variant = read_u32_track(&mut r, &mut _nm)?;
    let _header = read_message_header(&mut r)?;
    if variant == 2 {
        let _ = <CompactTransactionConfig as SchemaRead<ReadCfg>>::get(&mut r)
            .map_err(|e| format!("decode V1 config: {e}"))?;
    } else if variant > 2 {
        return Err(format!("invalid message variant {variant}"));
    }

    let key_count = read_seq_len_track::<CompactPubkey>(&mut r, &mut _nm)?;
    for _ in 0..key_count {
        let k = read_cpk_track(&mut r, &mut _nm)?;
        scratch.insert_pk_remapped(k, remap)?;
    }

    // Only V0 (`variant == 1`) has trailing `address_table_lookups` with additional pubkeys!
    if variant != 1 {
        return Ok(());
    }

    match read_u32_track(&mut r, &mut _nm)? {
        0 => {
            let _ = read_i32_track(&mut r, &mut _nm)?;
        }
        1 => {
            let _ = read_fixed32(&mut r)?;
        }
        other => return Err(format!("invalid recent_blockhash variant {other}")),
    }

    let ix_count = read_seq_len_track::<u8>(&mut r, &mut _nm)?;
    for _ in 0..ix_count {
        let _prog = read_u8(&mut r)?;
        let _accts = read_byte_slice_track(&mut r, &mut _nm)?;
        let data_tag = read_u32_track(&mut r, &mut _nm)?;
        match data_tag {
            0 | 1 | 2 => {
                let _raw = read_byte_slice_track(&mut r, &mut _nm)?;
            }
            3 => skip_compute_budget(&mut r, &mut _nm)?,
            4 => skip_system_instruction(&mut r, &mut _nm)?,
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
            other => return Err(format!("invalid instruction data variant {other}")),
        }
    }

    let lookup_count = read_seq_len_track::<CompactPubkey>(&mut r, &mut _nm)?;
    for _ in 0..lookup_count {
        let ak = read_cpk_track(&mut r, &mut _nm)?;
        scratch.insert_pk_remapped(ak, remap)?;
        let _w = read_byte_slice_track(&mut r, &mut _nm)?;
        let _r = read_byte_slice_track(&mut r, &mut _nm)?;
    }
    Ok(())
}

/// Pass A: ultra-fast scan of `CompactMetaV1` to collect all unique pubkeys, CPI program indices,
/// and exact byte end offsets of `inner_instructions` and `logs` so Pass B skips both in O(1)!
fn collect_meta_pks(
    dslice: &[u8],
    remap: V3PubkeyRemap<'_>,
    scratch: &mut V3EncodeScratch,
) -> Result<TxMetaPassASpan, String> {
    if dslice.len() > MAX_RECORD_BYTES {
        return Err("metadata exceeds MAX_RECORD_BYTES".to_string());
    }
    let mut r = dslice;
    let mut _nm = false;

    // 1. err
    match read_u8(&mut r)? {
        0 => {}
        1 => skip_compact_tx_error(&mut r, &mut _nm)?,
        t => return Err(format!("invalid err Option tag {t}")),
    }
    // 2. fee
    skip_varint(&mut r)?;
    // 3 & 4. pre/post balances (zero pubkeys — fast varint skip!)
    let pre_len = read_seq_len_track::<u64>(&mut r, &mut _nm)?;
    skip_n_varints(&mut r, pre_len)?;
    let post_len = read_seq_len_track::<u64>(&mut r, &mut _nm)?;
    skip_n_varints(&mut r, post_len)?;
    // 5. inner_instructions (collect CPI program indices & record exact end offset + non-minimal flag)
    let cpi_start = scratch.block_cpi_prog_idxs.len() as u32;
    let mut inner_nm = false;
    skip_inner_instructions(
        &mut r,
        &mut inner_nm,
        Some(&mut scratch.block_cpi_prog_idxs),
    )?;
    let cpi_end = scratch.block_cpi_prog_idxs.len() as u32;
    let inner_end = (dslice.len() - r.len()) as u32;
    // 6. logs (collect pubkeys & record exact end offset + minimal flag so Pass B skips tail scan!)
    let mut logs_nm = false;
    skip_logs(&mut r, &mut logs_nm, remap, Some(scratch))?;
    let logs_end = (dslice.len() - r.len()) as u32;
    // 7 & 8. pre/post token balances
    for _ in 0..2 {
        let tb_len = read_seq_len_track::<CompactTokenBalance>(&mut r, &mut _nm)?;
        for _ in 0..tb_len {
            let tb = read_token_balance_track(&mut r, &mut _nm)?;
            if let Some(m) = tb.mint {
                scratch.insert_pk_remapped(m, remap)?;
            }
            if let Some(o) = tb.owner {
                scratch.insert_pk_remapped(o, remap)?;
            }
            if let Some(p) = tb.program_id {
                scratch.insert_pk_remapped(p, remap)?;
            }
        }
    }
    // 9. rewards
    let _ = skip_rewards(&mut r, &mut _nm, remap, Some(scratch))?;
    // 10 & 11. loaded_w & loaded_r
    for _ in 0..2 {
        let l_len = read_seq_len_track::<CompactPubkey>(&mut r, &mut _nm)?;
        for _ in 0..l_len {
            let k = read_cpk_track(&mut r, &mut _nm)?;
            scratch.insert_pk_remapped(k, remap)?;
        }
    }
    // 12. return_data
    match read_u8(&mut r)? {
        0 => {}
        1 => {
            let pid = read_cpk_track(&mut r, &mut _nm)?;
            scratch.insert_pk_remapped(pid, remap)?;
            let _data = read_byte_slice_track(&mut r, &mut _nm)?;
        }
        t => return Err(format!("invalid return_data Option tag {t}")),
    }
    Ok(TxMetaPassASpan {
        inner_end,
        logs_end,
        cpi_start,
        cpi_end,
        inner_nm,
        logs_nm,
    })
}

fn map_hot_message_pubkeys_in_place(
    msg: &mut ArchiveV2HotMessagePayload,
    mut map_pk: impl FnMut(CompactPubkey) -> Result<CompactPubkey, String>,
) -> Result<(), String> {
    match msg {
        ArchiveV2HotMessagePayload::Legacy(m) => {
            for pk in &mut m.account_keys {
                *pk = map_pk(*pk)?;
            }
        }
        ArchiveV2HotMessagePayload::V0(m) => {
            for pk in &mut m.account_keys {
                *pk = map_pk(*pk)?;
            }
            for lookup in &mut m.address_table_lookups {
                lookup.account_key = map_pk(lookup.account_key)?;
            }
        }
        ArchiveV2HotMessagePayload::V1(m) => {
            for pk in &mut m.account_keys {
                *pk = map_pk(*pk)?;
            }
        }
    }
    Ok(())
}

fn shift_hot_message_blockhash(msg: &mut ArchiveV2HotMessagePayload, shift: i32) {
    let bh = match msg {
        ArchiveV2HotMessagePayload::Legacy(m) => &mut m.recent_blockhash,
        ArchiveV2HotMessagePayload::V0(m) => &mut m.recent_blockhash,
        ArchiveV2HotMessagePayload::V1(m) => &mut m.recent_blockhash,
    };
    if let OwnedCompactRecentBlockhash::Id(id) = bh
        && *id >= 0
    {
        *id += shift;
    }
}

/// Pass B: single-pass scan of V2 message + direct emit of local-ID message into `scratch.msg_arena`.
/// Copies `header(+config)`, `recent_blockhash + instructions`, and ALT index slices verbatim,
/// and applies optional `recent_blockhash_shift` inline with zero intermediate struct deserialization!
fn scan_and_emit_message_local(
    mslice: &[u8],
    recent_blockhash_shift: i32,
    remap: V3PubkeyRemap<'_>,
    scratch: &mut V3EncodeScratch,
) -> Result<
    (
        u8,
        usize,
        usize,
        bool,
        bool,
        crate::v3_v5::V5TxFrame1Predict,
    ),
    String,
> {
    if mslice.len() > MAX_RECORD_BYTES {
        return Err("message exceeds MAX_RECORD_BYTES".to_string());
    }
    let mut r = mslice;
    let mut nm = false;

    let prefix_start = r;
    let variant = read_u32_track(&mut r, &mut nm)?;
    let header = read_message_header(&mut r)?;
    if variant == 2 {
        let before = r;
        if <CompactTransactionConfig as SchemaRead<StrictCfg>>::get(&mut r).is_err() {
            r = before;
            nm = true;
            let _ = <CompactTransactionConfig as SchemaRead<ReadCfg>>::get(&mut r)
                .map_err(|e| format!("decode V1 config: {e}"))?;
        }
    } else if variant > 2 {
        return Err(format!("invalid message variant {variant}"));
    }
    scratch
        .msg_arena
        .extend_from_slice(&prefix_start[..prefix_start.len() - r.len()]);

    let key_count = read_seq_len_track::<CompactPubkey>(&mut r, &mut nm)?;
    write_u32(&mut scratch.msg_arena, key_count as u32);
    scratch.all_keys.reserve(key_count);
    for _ in 0..key_count {
        let k = read_cpk_track(&mut r, &mut nm)?;
        let lk = lookup_local_cpk(&scratch.id_to_local, &scratch.raw_to_local, remap, k)?;
        write_cpk(&mut scratch.msg_arena, lk);
        scratch.all_keys.push(lk);
    }

    // Recent blockhash + instructions: ZERO CompactPubkeys — single memcpy (or 5-instruction bh_shift)!
    let mid_start = r;
    match read_u32_track(&mut r, &mut nm)? {
        0 => {
            let mut id = read_i32_track(&mut r, &mut nm)?;
            if recent_blockhash_shift != 0 && id >= 0 {
                id += recent_blockhash_shift;
            }
            scratch.bh_id_set.insert(id);
            if recent_blockhash_shift != 0 {
                scratch.msg_arena.push(0);
                write_i32(&mut scratch.msg_arena, id);
            }
        }
        1 => {
            let hash = read_fixed32(&mut r)?;
            if recent_blockhash_shift != 0 {
                scratch.msg_arena.push(1);
                scratch.msg_arena.extend_from_slice(&hash);
            }
        }
        other => return Err(format!("invalid recent_blockhash variant {other}")),
    }
    let ix_start = if recent_blockhash_shift != 0 {
        r
    } else {
        mid_start
    };

    let ix_count = read_seq_len_track::<u8>(&mut r, &mut nm)?;
    scratch.top_prog_idxs.reserve(ix_count);
    let mut has_compact_vote = false;
    let mut explicit_cu_limit = None;
    let mut cu_price = None;
    let mut cb_ix_count = 0u32;
    let mut non_cb_ix_count = 0u32;
    let mut vote_ix_count = 0u32;
    let mut system_ix_count = 0u32;
    for _ in 0..ix_count {
        let prog_idx = read_u8(&mut r)?;
        scratch.top_prog_idxs.push(prog_idx);
        let _accts = read_byte_slice_track(&mut r, &mut nm)?;
        let data_tag = read_u32_track(&mut r, &mut nm)?;
        match data_tag {
            0 | 1 | 2 => {
                non_cb_ix_count += 1;
                let _raw = read_byte_slice_track(&mut r, &mut nm)?;
            }
            3 => {
                cb_ix_count += 1;
                scan_compute_budget_for_predict(
                    &mut r,
                    &mut nm,
                    &mut explicit_cu_limit,
                    &mut cu_price,
                )?;
            }
            4 => {
                non_cb_ix_count += 1;
                system_ix_count += 1;
                skip_system_instruction(&mut r, &mut nm)?;
            }
            5 => {
                has_compact_vote = true;
                non_cb_ix_count += 1;
                vote_ix_count += 1;
                let hash = skip_vote_state_update(&mut r, &mut nm)?;
                record_vote_ref(hash, 1, &mut scratch.vote_refs);
            }
            6 => {
                has_compact_vote = true;
                non_cb_ix_count += 1;
                vote_ix_count += 1;
                let hash = skip_vote_state_update(&mut r, &mut nm)?;
                let switch = read_vote_hash_ref(&mut r, &mut nm)?;
                record_vote_ref(hash, 1, &mut scratch.vote_refs);
                record_vote_ref(switch, 1, &mut scratch.vote_refs);
            }
            7 => {
                has_compact_vote = true;
                non_cb_ix_count += 1;
                vote_ix_count += 1;
                let hash = skip_vote_state_update(&mut r, &mut nm)?;
                let block_id_hash = read_vote_hash_ref(&mut r, &mut nm)?;
                record_vote_ref(hash, 1, &mut scratch.vote_refs);
                record_vote_ref(block_id_hash, 2, &mut scratch.vote_refs);
            }
            8 => {
                has_compact_vote = true;
                non_cb_ix_count += 1;
                vote_ix_count += 1;
                let hash = skip_vote_state_update(&mut r, &mut nm)?;
                let block_id_hash = read_vote_hash_ref(&mut r, &mut nm)?;
                let switch = read_vote_hash_ref(&mut r, &mut nm)?;
                record_vote_ref(hash, 1, &mut scratch.vote_refs);
                record_vote_ref(block_id_hash, 2, &mut scratch.vote_refs);
                record_vote_ref(switch, 1, &mut scratch.vote_refs);
            }
            other => return Err(format!("invalid instruction data variant {other}")),
        }
    }
    scratch
        .msg_arena
        .extend_from_slice(&ix_start[..ix_start.len() - r.len()]);

    let mut expected_w_len = 0usize;
    let mut expected_r_len = 0usize;
    if variant == 1 {
        let lookup_count = read_seq_len_track::<CompactPubkey>(&mut r, &mut nm)?;
        write_u32(&mut scratch.msg_arena, lookup_count as u32);
        if lookup_count > 0 {
            scratch.alt_ro_spans.clear();
            let base_ptr = mslice.as_ptr() as usize;
            for _ in 0..lookup_count {
                let ak = read_cpk_track(&mut r, &mut nm)?;
                let lak = lookup_local_cpk(&scratch.id_to_local, &scratch.raw_to_local, remap, ak)?;
                write_cpk(&mut scratch.msg_arena, lak);
                let idx_start = r;
                let w_idxs = read_byte_slice_track(&mut r, &mut nm)?;
                let r_idxs = read_byte_slice_track(&mut r, &mut nm)?;
                scratch
                    .msg_arena
                    .extend_from_slice(&idx_start[..idx_start.len() - r.len()]);
                for &idx in w_idxs {
                    scratch.alt_slots.push((lak, idx));
                }
                expected_w_len += w_idxs.len();
                if !r_idxs.is_empty() {
                    let ro_off = (r_idxs.as_ptr() as usize - base_ptr) as u32;
                    scratch
                        .alt_ro_spans
                        .push((lak, ro_off, r_idxs.len() as u32));
                    expected_r_len += r_idxs.len();
                }
            }
            for i in 0..scratch.alt_ro_spans.len() {
                let (lak, off, len) = scratch.alt_ro_spans[i];
                let r_idxs = &mslice[off as usize..(off as usize + len as usize)];
                for &idx in r_idxs {
                    scratch.alt_slots.push((lak, idx));
                }
            }
        }
    }

    if !r.is_empty() {
        return Err(format!("trailing {} bytes in message", r.len()));
    }
    let pred = crate::v3_v5::V5TxFrame1Predict::from_counts(
        header.num_required_signatures,
        header.num_readonly_signed_accounts,
        header.num_readonly_unsigned_accounts,
        key_count,
        explicit_cu_limit,
        cu_price,
        cb_ix_count,
        non_cb_ix_count,
        vote_ix_count,
        system_ix_count,
    );
    Ok((
        header.num_required_signatures,
        expected_w_len,
        expected_r_len,
        nm,
        has_compact_vote,
        pred,
    ))
}

/// Decode one local-ID message from Frame 1, emitting exact resolved V2 message bytes into `out`
/// while populating `all_keys`, `alt_slots`, and (on v5) `top_prog_idxs` with local IDs!
#[allow(clippy::too_many_arguments)]
fn decode_message_from_local(
    r: &mut &[u8],
    out: &mut Vec<u8>,
    frame0: &ArchiveV3Frame0Header,
    need_keys: bool,
    is_v5: bool,
    all_keys: &mut Vec<CompactPubkey>,
    alt_slots: &mut Vec<(CompactPubkey, u8)>,
    top_prog_idxs_out: &mut Vec<u32>,
) -> Result<(u8, usize, usize, crate::v3_v5::V5TxFrame1Predict), String> {
    let mut _nm = false;
    let prefix_start = *r;
    let variant = read_u32_track(r, &mut _nm)?;
    let header = read_message_header(r)?;
    if variant == 2 {
        let _ = <CompactTransactionConfig as SchemaRead<ReadCfg>>::get(&mut *r)
            .map_err(|e| format!("decode V1 config: {e}"))?;
    } else if variant > 2 {
        return Err(format!("invalid message variant {variant}"));
    }
    out.extend_from_slice(&prefix_start[..prefix_start.len() - r.len()]);

    let key_count = read_seq_len_track::<CompactPubkey>(r, &mut _nm)?;
    write_u32(out, key_count as u32);
    if need_keys {
        all_keys.reserve(key_count);
    }
    for _ in 0..key_count {
        let lpk = read_cpk_track(r, &mut _nm)?;
        let epk = frame0.resolve_tx_local_cpk(lpk)?;
        write_cpk(out, epk);
        if need_keys {
            all_keys.push(lpk);
        }
    }

    // Recent blockhash + instructions: ZERO CompactPubkeys — emit in one single memcpy!
    let mid_start = *r;
    match read_u32_track(r, &mut _nm)? {
        0 => {
            let _ = read_i32_track(r, &mut _nm)?;
        }
        1 => {
            let _ = read_fixed32(r)?;
        }
        other => return Err(format!("invalid recent_blockhash variant {other}")),
    }

    let ix_count = read_seq_len_track::<u8>(r, &mut _nm)?;
    let mut explicit_cu_limit = None;
    let mut cu_price = None;
    let mut cb_ix_count = 0u32;
    let mut non_cb_ix_count = 0u32;
    let mut vote_ix_count = 0u32;
    let mut system_ix_count = 0u32;
    if is_v5 && need_keys {
        top_prog_idxs_out.reserve(ix_count);
    }
    for _ in 0..ix_count {
        let prog_idx = read_u8(r)?;
        if is_v5 && need_keys {
            top_prog_idxs_out.push(u32::from(prog_idx));
        }
        let _accts = read_byte_slice_track(r, &mut _nm)?;
        let data_tag = read_u32_track(r, &mut _nm)?;
        match data_tag {
            0 | 1 | 2 => {
                non_cb_ix_count += 1;
                let _raw = read_byte_slice_track(r, &mut _nm)?;
            }
            3 => {
                cb_ix_count += 1;
                scan_compute_budget_for_predict(
                    r,
                    &mut _nm,
                    &mut explicit_cu_limit,
                    &mut cu_price,
                )?;
            }
            4 => {
                non_cb_ix_count += 1;
                system_ix_count += 1;
                skip_system_instruction(r, &mut _nm)?;
            }
            5 => {
                non_cb_ix_count += 1;
                vote_ix_count += 1;
                let _ = skip_vote_state_update(r, &mut _nm)?;
            }
            6 => {
                non_cb_ix_count += 1;
                vote_ix_count += 1;
                let _ = skip_vote_state_update(r, &mut _nm)?;
                let _ = read_vote_hash_ref(r, &mut _nm)?;
            }
            7 => {
                non_cb_ix_count += 1;
                vote_ix_count += 1;
                let _ = skip_vote_state_update(r, &mut _nm)?;
                let _ = read_vote_hash_ref(r, &mut _nm)?;
            }
            8 => {
                non_cb_ix_count += 1;
                vote_ix_count += 1;
                let _ = skip_vote_state_update(r, &mut _nm)?;
                let _ = read_vote_hash_ref(r, &mut _nm)?;
                let _ = read_vote_hash_ref(r, &mut _nm)?;
            }
            other => return Err(format!("invalid instruction data variant {other}")),
        }
    }
    out.extend_from_slice(&mid_start[..mid_start.len() - r.len()]);

    let mut expected_w_len = 0usize;
    let mut expected_r_len = 0usize;
    if variant == 1 {
        let lookup_count = read_seq_len_track::<CompactPubkey>(r, &mut _nm)?;
        write_u32(out, lookup_count as u32);
        if lookup_count > 0 {
            let lookups_start = *r;
            for _ in 0..lookup_count {
                let lak = read_cpk_track(r, &mut _nm)?;
                let eak = frame0.resolve_tx_local_cpk(lak)?;
                write_cpk(out, eak);
                let idx_start = *r;
                let w_idxs = read_byte_slice_track(r, &mut _nm)?;
                let r_idxs = read_byte_slice_track(r, &mut _nm)?;
                out.extend_from_slice(&idx_start[..idx_start.len() - r.len()]);
                if need_keys {
                    for &idx in w_idxs {
                        alt_slots.push((lak, idx));
                    }
                }
                expected_w_len += w_idxs.len();
                expected_r_len += r_idxs.len();
            }
            if need_keys && expected_r_len > 0 {
                let mut rr = lookups_start;
                let mut _nm2 = false;
                for _ in 0..lookup_count {
                    let lak = read_cpk_track(&mut rr, &mut _nm2)?;
                    let _w = read_byte_slice_track(&mut rr, &mut _nm2)?;
                    let r_idxs = read_byte_slice_track(&mut rr, &mut _nm2)?;
                    for &idx in r_idxs {
                        alt_slots.push((lak, idx));
                    }
                }
            }
        }
    }

    let pred = if is_v5 {
        crate::v3_v5::V5TxFrame1Predict::from_counts(
            header.num_required_signatures,
            header.num_readonly_signed_accounts,
            header.num_readonly_unsigned_accounts,
            key_count,
            explicit_cu_limit,
            cu_price,
            cb_ix_count,
            non_cb_ix_count,
            vote_ix_count,
            system_ix_count,
        )
    } else {
        crate::v3_v5::V5TxFrame1Predict::default()
    };

    Ok((
        header.num_required_signatures,
        expected_w_len,
        expected_r_len,
        pred,
    ))
}

// ---- `BZV3 v5` (`1b-2F` + `F3`) Split Frame 1 (`F1a` accounts+fee+LUT+outer_progs / `F1b` body) Helpers ----

#[inline]
pub(crate) fn write_v5_f1b_v1_rem_config(cfg: &CompactTransactionConfig, out: &mut Vec<u8>) {
    let mask = (cfg.loaded_accounts_data_size_limit.is_some() as u8)
        | ((cfg.heap_size.is_some() as u8) << 1);
    out.push(mask);
    if let Some(v) = cfg.loaded_accounts_data_size_limit {
        write_u32(out, v);
    }
    if let Some(v) = cfg.heap_size {
        write_u32(out, v);
    }
}

#[inline]
pub(crate) fn read_v5_f1b_v1_rem_config(
    ir: &mut &[u8],
    fee_meta: crate::v3_v5::V5F1aFeeMeta,
) -> Result<CompactTransactionConfig, String> {
    let rem_mask = read_u8(ir)?;
    if (rem_mask & !0x03) != 0 {
        return Err(format!(
            "BZV3 v5 F1b V1 config rem_mask {rem_mask:#x} has nonzero reserved bits"
        ));
    }
    let loaded_accounts_data_size_limit = if (rem_mask & 0x01) != 0 {
        Some(read_u32(ir)?)
    } else {
        None
    };
    let heap_size = if (rem_mask & 0x02) != 0 {
        Some(read_u32(ir)?)
    } else {
        None
    };
    Ok(CompactTransactionConfig {
        priority_fee: fee_meta.price,
        compute_unit_limit: fee_meta.limit,
        loaded_accounts_data_size_limit,
        heap_size,
    })
}

#[inline]
pub(crate) fn write_v2_v1_config_canonical(cfg: &CompactTransactionConfig, out: &mut Vec<u8>) {
    match cfg.priority_fee {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            write_u64(out, v);
        }
    }
    match cfg.compute_unit_limit {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            write_u32(out, v);
        }
    }
    match cfg.loaded_accounts_data_size_limit {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            write_u32(out, v);
        }
    }
    match cfg.heap_size {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            write_u32(out, v);
        }
    }
}

#[inline]
fn read_v5_f1a_fee_meta(
    ar: &mut &[u8],
    kind: u8,
    tag: u8,
) -> Result<crate::v3_v5::V5F1aFeeMeta, String> {
    let has_limit = (tag & 0x10) != 0;
    let has_price = (tag & 0x20) != 0;
    let cu_class = (tag >> 6) & 0x03;
    let limit = if has_limit { Some(read_u32(ar)?) } else { None };
    let price = if has_price { Some(read_u64(ar)?) } else { None };
    let cb_ix_count = match cu_class {
        0 => crate::v3_v5::V5F1aFeeMeta::implicit_cb_ix_count(kind, has_limit, has_price),
        1 => 0,
        2 | 3 => read_u32(ar)?,
        _ => unreachable!(),
    };
    Ok(crate::v3_v5::V5F1aFeeMeta {
        kind,
        limit,
        price,
        cu_class,
        cb_ix_count,
    })
}

#[allow(clippy::too_many_arguments)]
fn emit_v5_f1a_tx_entry(
    out: &mut Vec<u8>,
    kind: u8,
    header: [u8; 3],
    fee_meta: crate::v3_v5::V5F1aFeeMeta,
    static_keys: &[CompactPubkey],
    outer_progs: &[u8],
    v0_lut_buf: &[u8],
    loaded_mode: u8,
    alt_misses: &[(CompactPubkey, u8, CompactPubkey)],
    loaded_w: &[CompactPubkey],
    loaded_r: &[CompactPubkey],
) {
    debug_assert!(kind <= 3 && loaded_mode <= 2);
    let high_bits = if kind == 3 {
        0
    } else {
        fee_meta.tag_high_bits()
    };
    out.push(kind | (loaded_mode << 2) | high_bits);
    if kind != 3 {
        // `S7`: omit `header[0]` (`num_required_signatures`), which is reconstructed directly
        // from mandatory Frame 0 v5 RLE `signature_counts[tx_index]`.
        out.extend_from_slice(&header[1..3]);
        // `F3` / `P4`: limit (u32), price (u64), and optional cb_ix_count (u32) follow header[1..3].
        if let Some(lim) = fee_meta.limit {
            write_u32(out, lim);
        }
        if let Some(price) = fee_meta.price {
            write_u64(out, price);
        }
        if fee_meta.cu_class == 2 || fee_meta.cu_class == 3 {
            write_u32(out, fee_meta.cb_ix_count);
        }
        write_u32(out, static_keys.len() as u32);
        for &pk in static_keys {
            write_cpk(out, pk);
        }
        write_u32(out, outer_progs.len() as u32);
        out.extend_from_slice(outer_progs);
        if kind == 1 {
            out.extend_from_slice(v0_lut_buf);
        }
    }
    match loaded_mode {
        0 => {}
        1 => {
            for &(_, _, actual) in alt_misses {
                write_cpk(out, actual);
            }
        }
        2 => {
            write_cpk_vec(out, loaded_w);
            write_cpk_vec(out, loaded_r);
        }
        _ => unreachable!(),
    }
}

fn emit_v5_owned_message_body_and_luts(
    msg: &ArchiveV2HotMessagePayload,
    msg_out: &mut Vec<u8>,
    lut_out: &mut Vec<u8>,
    write_cfg: impl wincode::config::Config + Copy,
) -> Result<(crate::v3_v5::V5F1aFeeMeta, crate::v3_v5::V5TxFrame1Predict), String> {
    lut_out.clear();
    let (kind, header, static_len, v1_cfg, rbh, instructions) = match msg {
        ArchiveV2HotMessagePayload::Legacy(m) => (
            0u8,
            m.header,
            m.account_keys.len(),
            None,
            &m.recent_blockhash,
            &m.instructions,
        ),
        ArchiveV2HotMessagePayload::V0(m) => {
            write_u32(lut_out, m.address_table_lookups.len() as u32);
            for lut in &m.address_table_lookups {
                write_cpk(lut_out, lut.account_key);
                write_u32(lut_out, lut.writable_indexes.len() as u32);
                lut_out.extend_from_slice(&lut.writable_indexes);
                write_u32(lut_out, lut.readonly_indexes.len() as u32);
                lut_out.extend_from_slice(&lut.readonly_indexes);
            }
            (
                1u8,
                m.header,
                m.account_keys.len(),
                None,
                &m.recent_blockhash,
                &m.instructions,
            )
        }
        ArchiveV2HotMessagePayload::V1(m) => {
            write_v5_f1b_v1_rem_config(&m.config, msg_out);
            (
                2u8,
                m.header,
                m.account_keys.len(),
                Some(m.config),
                &m.recent_blockhash,
                &m.instructions,
            )
        }
    };
    wincode::config::serialize_into(&mut *msg_out, rbh, write_cfg).map_err(|e| e.to_string())?;
    let mut explicit_cu_limit = v1_cfg.and_then(|c| c.compute_unit_limit);
    let mut cu_price = v1_cfg.and_then(|c| c.priority_fee);
    let mut cb_ix_count = 0u32;
    let mut non_cb_ix_count = 0u32;
    let mut vote_ix_count = 0u32;
    let mut system_ix_count = 0u32;
    let is_v1 = kind == 2;

    for ix in instructions {
        write_u32(msg_out, ix.accounts.len() as u32);
        msg_out.extend_from_slice(&ix.accounts);
        match &ix.data {
            ArchiveV2HotInstructionData::ComputeBudget(cb) => {
                cb_ix_count += 1;
                if !is_v1 {
                    match *cb {
                        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(u)
                            if explicit_cu_limit.is_none() =>
                        {
                            explicit_cu_limit = Some(u);
                            msg_out.push(3);
                            msg_out.push(2);
                            continue;
                        }
                        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(p)
                            if cu_price.is_none() =>
                        {
                            cu_price = Some(p);
                            msg_out.push(3);
                            msg_out.push(3);
                            continue;
                        }
                        _ => {}
                    }
                }
                wincode::config::serialize_into(&mut *msg_out, &ix.data, write_cfg)
                    .map_err(|e| e.to_string())?;
            }
            ArchiveV2HotInstructionData::System(_) => {
                non_cb_ix_count += 1;
                system_ix_count += 1;
                wincode::config::serialize_into(&mut *msg_out, &ix.data, write_cfg)
                    .map_err(|e| e.to_string())?;
            }
            ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(_)
            | ArchiveV2HotInstructionData::VoteCompactUpdateVoteStateSwitch { .. }
            | ArchiveV2HotInstructionData::VoteTowerSync(_)
            | ArchiveV2HotInstructionData::VoteTowerSyncSwitch { .. } => {
                non_cb_ix_count += 1;
                vote_ix_count += 1;
                wincode::config::serialize_into(&mut *msg_out, &ix.data, write_cfg)
                    .map_err(|e| e.to_string())?;
            }
            ArchiveV2HotInstructionData::Raw(_)
            | ArchiveV2HotInstructionData::UnknownSystem(_)
            | ArchiveV2HotInstructionData::UnknownVote(_) => {
                non_cb_ix_count += 1;
                wincode::config::serialize_into(&mut *msg_out, &ix.data, write_cfg)
                    .map_err(|e| e.to_string())?;
            }
        }
    }
    let fee_meta = crate::v3_v5::V5F1aFeeMeta::from_tx_stats(
        kind,
        explicit_cu_limit,
        cu_price,
        cb_ix_count,
        non_cb_ix_count,
        vote_ix_count,
        system_ix_count,
    );
    let pred = crate::v3_v5::V5TxFrame1Predict::from_v5_f1a(
        header.num_required_signatures,
        header.num_readonly_signed_accounts,
        header.num_readonly_unsigned_accounts,
        static_len,
        instructions.len(),
        fee_meta,
    );
    Ok((fee_meta, pred))
}

/// Pass B (`BZV3 v5` `1b-2F` + `F3`): single-pass zero-alloc scan of a V2 message that writes the
/// `F1b` body (`[v1_rem_config][recent_blockhash][ix_count × (accounts, data)]`, omitting the first
/// `SetComputeUnitLimit` & `SetComputeUnitPrice` payloads on Legacy/V0 and `compute_unit_limit` /
/// `priority_fee` on V1) into `scratch.msg_arena` and populates `scratch.all_keys`,
/// `scratch.top_prog_idxs`, `scratch.v5_tx_lut_buf`, `scratch.alt_slots`, and `V5F1aFeeMeta`.
#[allow(clippy::too_many_arguments)]
fn scan_and_emit_message_local_v5(
    mslice: &[u8],
    recent_blockhash_shift: i32,
    remap: V3PubkeyRemap<'_>,
    compact_cb_lid: u32,
    compact_sys_lid: u32,
    compact_vote_lid: u32,
    scratch: &mut V3EncodeScratch,
) -> Result<
    (
        u8,
        [u8; 3],
        usize,
        usize,
        bool,
        bool,
        crate::v3_v5::V5F1aFeeMeta,
        crate::v3_v5::V5TxFrame1Predict,
    ),
    String,
> {
    if mslice.len() > MAX_RECORD_BYTES {
        return Err("message exceeds MAX_RECORD_BYTES".to_string());
    }
    let mut r = mslice;
    let mut nm = false;

    let variant = read_u32_track(&mut r, &mut nm)?;
    if variant > 2 {
        return Err(format!("invalid message variant {variant}"));
    }
    let header = read_message_header(&mut r)?;
    let hdr_bytes = [
        header.num_required_signatures,
        header.num_readonly_signed_accounts,
        header.num_readonly_unsigned_accounts,
    ];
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
                    .map_err(|e| format!("decode V1 config: {e}"))?
            }
        };
        explicit_cu_limit = cfg.compute_unit_limit;
        cu_price = cfg.priority_fee;
        write_v5_f1b_v1_rem_config(&cfg, &mut scratch.msg_arena);
    }

    let key_count = read_seq_len_track::<CompactPubkey>(&mut r, &mut nm)?;
    scratch.all_keys.reserve(key_count);
    for _ in 0..key_count {
        let k = read_cpk_track(&mut r, &mut nm)?;
        let lk = lookup_local_cpk(&scratch.id_to_local, &scratch.raw_to_local, remap, k)?;
        scratch.all_keys.push(lk);
    }

    // Recent blockhash -> emit directly into `scratch.msg_arena` (`F1b`)
    let rbh_start = r;
    match read_u32_track(&mut r, &mut nm)? {
        0 => {
            let mut id = read_i32_track(&mut r, &mut nm)?;
            if recent_blockhash_shift != 0 && id >= 0 {
                id += recent_blockhash_shift;
            }
            scratch.bh_id_set.insert(id);
            if recent_blockhash_shift != 0 {
                scratch.msg_arena.push(0);
                write_i32(&mut scratch.msg_arena, id);
            } else {
                scratch
                    .msg_arena
                    .extend_from_slice(&rbh_start[..rbh_start.len() - r.len()]);
            }
        }
        1 => {
            let hash = read_fixed32(&mut r)?;
            scratch.msg_arena.push(1);
            scratch.msg_arena.extend_from_slice(&hash);
        }
        other => return Err(format!("invalid recent_blockhash variant {other}")),
    }

    // Top-level instructions: extract `program_id_index` into `scratch.top_prog_idxs` (`F1a`)
    // and emit `(accounts, data)` directly into `scratch.msg_arena` (`F1b`).
    let ix_count = read_seq_len_track::<u8>(&mut r, &mut nm)?;
    scratch.top_prog_idxs.reserve(ix_count);
    let mut has_compact_vote = false;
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
                                .msg_arena
                                .extend_from_slice(&ix_body_start[..accts_len]);
                            if !is_v1 {
                                match cb {
                                    ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(
                                        u,
                                    ) if explicit_cu_limit.is_none() => {
                                        explicit_cu_limit = Some(u);
                                        scratch.msg_arena.push(3);
                                        scratch.msg_arena.push(2);
                                        emitted_custom = true;
                                    }
                                    ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(
                                        p,
                                    ) if cu_price.is_none() => {
                                        cu_price = Some(p);
                                        scratch.msg_arena.push(3);
                                        scratch.msg_arena.push(3);
                                        emitted_custom = true;
                                    }
                                    _ => {
                                        crate::v2::write_compact_compute_budget_ix_wincode_leb128(
                                            &cb,
                                            &mut scratch.msg_arena,
                                        );
                                        emitted_custom = true;
                                    }
                                }
                            } else {
                                crate::v2::write_compact_compute_budget_ix_wincode_leb128(
                                    &cb,
                                    &mut scratch.msg_arena,
                                );
                                emitted_custom = true;
                            }
                        } else {
                            non_cb_ix_count += 1;
                        }
                    } else if prog_lid == compact_sys_lid {
                        let mark = scratch.msg_arena.len();
                        scratch
                            .msg_arena
                            .extend_from_slice(&ix_body_start[..accts_len]);
                        if crate::v2::try_write_compact_system_ix_wincode_leb128(
                            raw,
                            &mut scratch.msg_arena,
                        ) {
                            non_cb_ix_count += 1;
                            system_ix_count += 1;
                            emitted_custom = true;
                        } else {
                            scratch.msg_arena.truncate(mark);
                            non_cb_ix_count += 1;
                        }
                    } else if prog_lid == compact_vote_lid {
                        let mark = scratch.msg_arena.len();
                        scratch
                            .msg_arena
                            .extend_from_slice(&ix_body_start[..accts_len]);
                        if crate::v2::try_write_compact_vote_ix_wincode_leb128(
                            raw,
                            &mut scratch.msg_arena,
                        ) {
                            has_compact_vote = true;
                            non_cb_ix_count += 1;
                            vote_ix_count += 1;
                            emitted_custom = true;
                        } else {
                            scratch.msg_arena.truncate(mark);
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
                let _raw = read_byte_slice_track(&mut r, &mut nm)?;
            }
            3 => {
                cb_ix_count += 1;
                let cb_tag = read_u32_track(&mut r, &mut nm)?;
                match cb_tag {
                    0 => {}
                    1 | 4 => {
                        let _ = read_u32_track(&mut r, &mut nm)?;
                    }
                    2 => {
                        let u = read_u32_track(&mut r, &mut nm)?;
                        if !is_v1 && explicit_cu_limit.is_none() {
                            explicit_cu_limit = Some(u);
                            scratch
                                .msg_arena
                                .extend_from_slice(&ix_body_start[..accts_len]);
                            scratch.msg_arena.push(3);
                            scratch.msg_arena.push(2);
                            emitted_custom = true;
                        }
                    }
                    3 => {
                        let p = read_u64_track(&mut r, &mut nm)?;
                        if !is_v1 && cu_price.is_none() {
                            cu_price = Some(p);
                            scratch
                                .msg_arena
                                .extend_from_slice(&ix_body_start[..accts_len]);
                            scratch.msg_arena.push(3);
                            scratch.msg_arena.push(3);
                            emitted_custom = true;
                        }
                    }
                    other => {
                        return Err(format!("invalid compute budget variant {other}"));
                    }
                }
            }
            4 => {
                non_cb_ix_count += 1;
                system_ix_count += 1;
                skip_system_instruction(&mut r, &mut nm)?;
            }
            5 => {
                has_compact_vote = true;
                non_cb_ix_count += 1;
                vote_ix_count += 1;
                let hash = skip_vote_state_update(&mut r, &mut nm)?;
                record_vote_ref(hash, 1, &mut scratch.vote_refs);
            }
            6 => {
                has_compact_vote = true;
                non_cb_ix_count += 1;
                vote_ix_count += 1;
                let hash = skip_vote_state_update(&mut r, &mut nm)?;
                let switch = read_vote_hash_ref(&mut r, &mut nm)?;
                record_vote_ref(hash, 1, &mut scratch.vote_refs);
                record_vote_ref(switch, 1, &mut scratch.vote_refs);
            }
            7 => {
                has_compact_vote = true;
                non_cb_ix_count += 1;
                vote_ix_count += 1;
                let hash = skip_vote_state_update(&mut r, &mut nm)?;
                let block_id_hash = read_vote_hash_ref(&mut r, &mut nm)?;
                record_vote_ref(hash, 1, &mut scratch.vote_refs);
                record_vote_ref(block_id_hash, 2, &mut scratch.vote_refs);
            }
            8 => {
                has_compact_vote = true;
                non_cb_ix_count += 1;
                vote_ix_count += 1;
                let hash = skip_vote_state_update(&mut r, &mut nm)?;
                let block_id_hash = read_vote_hash_ref(&mut r, &mut nm)?;
                let switch = read_vote_hash_ref(&mut r, &mut nm)?;
                record_vote_ref(hash, 1, &mut scratch.vote_refs);
                record_vote_ref(block_id_hash, 2, &mut scratch.vote_refs);
                record_vote_ref(switch, 1, &mut scratch.vote_refs);
            }
            other => return Err(format!("invalid instruction data variant {other}")),
        }
        if !emitted_custom {
            scratch
                .msg_arena
                .extend_from_slice(&ix_body_start[..ix_body_start.len() - r.len()]);
        }
    }

    scratch.v5_tx_lut_buf.clear();
    let mut expected_w_len = 0usize;
    let mut expected_r_len = 0usize;
    if variant == 1 {
        let lookup_count = read_seq_len_track::<CompactPubkey>(&mut r, &mut nm)?;
        write_u32(&mut scratch.v5_tx_lut_buf, lookup_count as u32);
        if lookup_count > 0 {
            scratch.alt_ro_spans.clear();
            let base_ptr = mslice.as_ptr() as usize;
            for _ in 0..lookup_count {
                let ak = read_cpk_track(&mut r, &mut nm)?;
                let lak = lookup_local_cpk(&scratch.id_to_local, &scratch.raw_to_local, remap, ak)?;
                write_cpk(&mut scratch.v5_tx_lut_buf, lak);
                let idx_start = r;
                let w_idxs = read_byte_slice_track(&mut r, &mut nm)?;
                let r_idxs = read_byte_slice_track(&mut r, &mut nm)?;
                scratch
                    .v5_tx_lut_buf
                    .extend_from_slice(&idx_start[..idx_start.len() - r.len()]);
                for &idx in w_idxs {
                    scratch.alt_slots.push((lak, idx));
                }
                expected_w_len += w_idxs.len();
                if !r_idxs.is_empty() {
                    let ro_off = (r_idxs.as_ptr() as usize - base_ptr) as u32;
                    scratch
                        .alt_ro_spans
                        .push((lak, ro_off, r_idxs.len() as u32));
                    expected_r_len += r_idxs.len();
                }
            }
            for i in 0..scratch.alt_ro_spans.len() {
                let (lak, off, len) = scratch.alt_ro_spans[i];
                let r_idxs = &mslice[off as usize..(off as usize + len as usize)];
                for &idx in r_idxs {
                    scratch.alt_slots.push((lak, idx));
                }
            }
        }
    }

    if !r.is_empty() {
        return Err(format!("trailing {} bytes in message", r.len()));
    }
    let fee_meta = crate::v3_v5::V5F1aFeeMeta::from_tx_stats(
        variant as u8,
        explicit_cu_limit,
        cu_price,
        cb_ix_count,
        non_cb_ix_count,
        vote_ix_count,
        system_ix_count,
    );
    let pred = crate::v3_v5::V5TxFrame1Predict::from_v5_f1a(
        header.num_required_signatures,
        header.num_readonly_signed_accounts,
        header.num_readonly_unsigned_accounts,
        key_count,
        ix_count,
        fee_meta,
    );
    Ok((
        variant as u8,
        hdr_bytes,
        expected_w_len,
        expected_r_len,
        nm,
        has_compact_vote,
        fee_meta,
        pred,
    ))
}

/// Strict standalone `F1a`-only transaction account scanner (`B3`): rejects any trailing bytes
/// after `accounts_section` (in addition to per-key bounds and signer-count checks).
pub fn visit_v3_block_tx_accounts_from_f1a_only_with_scratch<E, F>(
    frame0: &ArchiveV3Frame0Header,
    frame1a_bytes: &[u8],
    frame2_bytes: Option<&[u8]>,
    mode: V3TxAccountScanMode,
    scratch: &mut V3TxAccountScanScratch,
    on_tx: F,
) -> Result<(), E>
where
    E: From<String>,
    F: FnMut(V3TxAccountsRef<'_>) -> Result<(), E>,
{
    if frame0.is_v5() {
        let mut r = frame1a_bytes;
        let _ = decode_v3_frame1a_prefix(&mut r, frame0.tx_count, &mut scratch.tx_flags)
            .map_err(E::from)?;
        if !r.is_empty() {
            return Err(E::from(format!(
                "standalone Frame 1a has {} unexpected trailing bytes after accounts_section",
                r.len()
            )));
        }
    }
    visit_v3_block_tx_accounts_with_scratch(
        frame0,
        frame1a_bytes,
        frame2_bytes,
        mode,
        scratch,
        on_tx,
    )
}

#[inline(always)]
fn read_v5_tx_local_cpk(r: &mut &[u8], max_tx_local_id: u32) -> Result<CompactPubkey, String> {
    let pk = read_cpk(r)?;
    match pk {
        CompactPubkey::Id(lid) if lid >= 1 && lid <= max_tx_local_id => Ok(pk),
        CompactPubkey::Id(lid) => Err(format!(
            "BZV3 v5 F1a local pubkey id {lid} out of tx bounds 1..={max_tx_local_id}"
        )),
        CompactPubkey::Raw(_) => Err("BZV3 v5 F1a forbids inline CompactPubkey::Raw".to_string()),
    }
}

/// Zero-alloc single-tx `F1a` account + fee-meta + LUT + outer-program scanner (`BZV3 v5`).
/// Populates `all_keys` with `[static_keys, loaded_writable, loaded_readonly]` and returns
/// `(kind, header_3b, static_len, outer_progs_slice, loaded_w_len, loaded_r_len, fee_meta)`.
#[allow(clippy::too_many_arguments)]
fn scan_v5_f1a_tx_accounts<'a>(
    ar: &mut &'a [u8],
    tx_flags: u32,
    f0_sig_count: u8,
    max_tx_local_id: u32,
    all_keys: &mut Vec<CompactPubkey>,
    alt_slots: &mut Vec<(CompactPubkey, u8)>,
    alt_cache: &mut AltCache,
    mut on_lut_table: impl FnMut(CompactPubkey),
) -> Result<
    (
        u8,
        [u8; 3],
        usize,
        &'a [u8],
        usize,
        usize,
        crate::v3_v5::V5F1aFeeMeta,
    ),
    String,
> {
    let tag = read_u8(ar)?;
    let kind = tag & 0x03;
    let loaded_mode = (tag >> 2) & 0x03;
    if loaded_mode > 2 {
        return Err(format!("BZV3 v5 F1a invalid loaded_mode {loaded_mode}"));
    }
    let is_raw = (tx_flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0;
    if (kind == 3) != is_raw {
        return Err(format!(
            "BZV3 v5 F1a kind {kind} disagrees with TX_RAW_FALLBACK flag"
        ));
    }
    if kind == 3 && (tag & 0xF0) != 0 {
        return Err(format!(
            "BZV3 v5 F1a raw tx tag {tag:#x} must have zero bits 4..=7"
        ));
    }
    if (tx_flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) == 0 && loaded_mode != 0 {
        return Err("BZV3 v5 F1a loaded_mode != 0 without HAS_METADATA".to_string());
    }

    all_keys.clear();
    alt_slots.clear();
    let mut hdr = [0u8; 3];
    let mut static_len = 0usize;
    let mut outer_progs: &'a [u8] = &[];
    let mut expected_w_len = 0usize;
    let mut expected_r_len = 0usize;
    let mut fee_meta = crate::v3_v5::V5F1aFeeMeta {
        kind,
        ..Default::default()
    };

    if kind != 3 {
        // `S7`: `F1a` stores `[num_readonly_signed, num_readonly_unsigned]`; `num_required_signatures`
        // comes directly from mandatory Frame 0 v5 RLE `signature_counts[tx_index]`.
        let h = read_slice(ar, 2)?;
        hdr = [f0_sig_count, h[0], h[1]];
        fee_meta = read_v5_f1a_fee_meta(ar, kind, tag)?;
        static_len = read_u32(ar)? as usize;
        if static_len > MAX_SOLANA_TX_KEYS {
            return Err(format!(
                "BZV3 v5 F1a static_len {static_len} exceeds protocol limit {MAX_SOLANA_TX_KEYS}"
            ));
        }
        if usize::from(f0_sig_count) > static_len {
            return Err(format!(
                "BZV3 v5 F1a num_required_signatures {f0_sig_count} exceeds static_len {static_len}"
            ));
        }
        all_keys.reserve(static_len);
        for _ in 0..static_len {
            all_keys.push(read_v5_tx_local_cpk(ar, max_tx_local_id)?);
        }
        let ix_count = read_u32(ar)? as usize;
        fee_meta.validate_for_ix_count(ix_count)?;
        outer_progs = read_slice(ar, ix_count)?;
        if kind == 1 {
            let lut_count = read_u32(ar)? as usize;
            if lut_count > MAX_SOLANA_TX_KEYS {
                return Err(format!(
                    "BZV3 v5 F1a lut_count {lut_count} exceeds protocol limit {MAX_SOLANA_TX_KEYS}"
                ));
            }
            if lut_count > 0 {
                let lookups_start = *ar;
                for _ in 0..lut_count {
                    let lak = read_v5_tx_local_cpk(ar, max_tx_local_id)?;
                    on_lut_table(lak);
                    let wn = read_u32(ar)? as usize;
                    let w_idxs = read_slice(ar, wn)?;
                    expected_w_len = expected_w_len
                        .checked_add(wn)
                        .ok_or("BZV3 v5 F1a writable lookup count overflow")?;
                    let rn = read_u32(ar)? as usize;
                    let _r_idxs = read_slice(ar, rn)?;
                    expected_r_len = expected_r_len
                        .checked_add(rn)
                        .ok_or("BZV3 v5 F1a readonly lookup count overflow")?;
                    if static_len + expected_w_len + expected_r_len > MAX_SOLANA_TX_KEYS {
                        return Err(format!(
                            "BZV3 v5 F1a total keys ({} + {} + {}) exceeds {MAX_SOLANA_TX_KEYS}",
                            static_len, expected_w_len, expected_r_len
                        ));
                    }
                    for &idx in w_idxs {
                        alt_slots.push((lak, idx));
                    }
                }
                if expected_r_len > 0 {
                    let mut rr = lookups_start;
                    for _ in 0..lut_count {
                        let lak = read_v5_tx_local_cpk(&mut rr, max_tx_local_id)?;
                        let wn = read_u32(&mut rr)? as usize;
                        let _w = read_slice(&mut rr, wn)?;
                        let rn = read_u32(&mut rr)? as usize;
                        let r_idxs = read_slice(&mut rr, rn)?;
                        for &idx in r_idxs {
                            alt_slots.push((lak, idx));
                        }
                    }
                }
            }
        }
    }

    let mut lw_len = 0usize;
    let mut lr_len = 0usize;
    match loaded_mode {
        0 => {}
        1 => {
            if kind != 1 {
                return Err("BZV3 v5 F1a AltCachePredicted mode only valid for V0".to_string());
            }
            let total = alt_slots.len();
            if expected_w_len + expected_r_len != total {
                return Err("BZV3 v5 F1a ALT loaded length mismatch".to_string());
            }
            all_keys.reserve(total);
            for i in 0..total {
                let (alt_pk, idx) = alt_slots[i];
                let pk = alt_cache.get_or_try_insert_with(alt_pk, idx, || {
                    read_v5_tx_local_cpk(ar, max_tx_local_id)
                })?;
                all_keys.push(pk);
            }
            lw_len = expected_w_len;
            lr_len = expected_r_len;
        }
        2 => {
            lw_len = read_u32(ar)? as usize;
            if static_len.saturating_add(lw_len) > MAX_SOLANA_TX_KEYS {
                return Err(format!(
                    "BZV3 v5 F1a loaded_w {lw_len} + static {static_len} exceeds {MAX_SOLANA_TX_KEYS}"
                ));
            }
            all_keys.reserve(lw_len);
            for _ in 0..lw_len {
                all_keys.push(read_v5_tx_local_cpk(ar, max_tx_local_id)?);
            }
            lr_len = read_u32(ar)? as usize;
            if static_len.saturating_add(lw_len).saturating_add(lr_len) > MAX_SOLANA_TX_KEYS {
                return Err(format!(
                    "BZV3 v5 F1a total keys ({static_len}+{lw_len}+{lr_len}) exceeds {MAX_SOLANA_TX_KEYS}"
                ));
            }
            all_keys.reserve(lr_len);
            for _ in 0..lr_len {
                all_keys.push(read_v5_tx_local_cpk(ar, max_tx_local_id)?);
            }
        }
        _ => unreachable!(),
    }

    Ok((kind, hdr, static_len, outer_progs, lw_len, lr_len, fee_meta))
}

/// Populate `MessageScratch` (accounts + lookups) and `loaded_w`/`loaded_r` directly from `F1a`,
/// returning `(outer_progs, fee_meta, pred)` for `MessageScratch::decode_v5_split_body` and
/// `F0 + F1a + F2` state decoding.
#[allow(clippy::too_many_arguments)]
fn decode_v5_f1a_tx_into_message_scratch<'a>(
    ar: &mut &'a [u8],
    tx_flags: u32,
    f0_sig_count: u8,
    max_tx_local_id: u32,
    msg: &mut crate::wire_decode::MessageScratch<'a>,
    alt_slots: &mut Vec<(CompactPubkey, u8)>,
    alt_cache: &mut AltCache,
    loaded_w: &mut Vec<CompactPubkey>,
    loaded_r: &mut Vec<CompactPubkey>,
) -> Result<
    (
        &'a [u8],
        crate::v3_v5::V5F1aFeeMeta,
        crate::v3_v5::V5TxFrame1Predict,
    ),
    String,
> {
    let tag = read_u8(ar)?;
    let kind = tag & 0x03;
    let loaded_mode = (tag >> 2) & 0x03;
    if loaded_mode > 2 {
        return Err(format!("BZV3 v5 F1a invalid loaded_mode {loaded_mode}"));
    }
    if (tx_flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) == 0 && loaded_mode != 0 {
        return Err("BZV3 v5 F1a loaded_mode != 0 without HAS_METADATA".to_string());
    }
    msg.kind = match kind {
        0 => crate::wire_decode::MessageKind::Legacy,
        1 => crate::wire_decode::MessageKind::V0,
        2 => crate::wire_decode::MessageKind::V1,
        other => return Err(format!("BZV3 v5 direct cursor invalid kind {other}")),
    };
    let h = read_slice(ar, 2)?;
    msg.header = CompactMessageHeader {
        num_required_signatures: f0_sig_count,
        num_readonly_signed_accounts: h[0],
        num_readonly_unsigned_accounts: h[1],
    };
    let fee_meta = read_v5_f1a_fee_meta(ar, kind, tag)?;

    msg.account_keys.clear();
    let static_len = read_u32(ar)? as usize;
    if static_len > MAX_SOLANA_TX_KEYS {
        return Err(format!(
            "BZV3 v5 F1a static_len {static_len} exceeds protocol limit {MAX_SOLANA_TX_KEYS}"
        ));
    }
    if usize::from(f0_sig_count) > static_len {
        return Err(format!(
            "BZV3 v5 F1a num_required_signatures {f0_sig_count} exceeds static_len {static_len}"
        ));
    }
    msg.account_keys.reserve(static_len);
    for _ in 0..static_len {
        msg.account_keys
            .push(read_v5_tx_local_cpk(ar, max_tx_local_id)?);
    }

    let ix_count = read_u32(ar)? as usize;
    fee_meta.validate_for_ix_count(ix_count)?;
    let outer_progs = read_slice(ar, ix_count)?;

    msg.lookups.clear();
    alt_slots.clear();
    let mut expected_w_len = 0usize;
    let mut expected_r_len = 0usize;
    if kind == 1 {
        let lut_count = read_u32(ar)? as usize;
        if lut_count > MAX_SOLANA_TX_KEYS {
            return Err(format!(
                "BZV3 v5 F1a lut_count {lut_count} exceeds protocol limit {MAX_SOLANA_TX_KEYS}"
            ));
        }
        msg.lookups.reserve(lut_count);
        for _ in 0..lut_count {
            let account_key = read_v5_tx_local_cpk(ar, max_tx_local_id)?;
            let wn = read_u32(ar)? as usize;
            let writable_indexes = read_slice(ar, wn)?;
            let rn = read_u32(ar)? as usize;
            let readonly_indexes = read_slice(ar, rn)?;
            expected_w_len = expected_w_len
                .checked_add(wn)
                .ok_or("BZV3 v5 F1a writable lookup count overflow")?;
            expected_r_len = expected_r_len
                .checked_add(rn)
                .ok_or("BZV3 v5 F1a readonly lookup count overflow")?;
            if static_len + expected_w_len + expected_r_len > MAX_SOLANA_TX_KEYS {
                return Err(format!(
                    "BZV3 v5 F1a total keys ({static_len}+{expected_w_len}+{expected_r_len}) exceeds {MAX_SOLANA_TX_KEYS}"
                ));
            }
            msg.lookups.push(crate::wire_decode::ScratchLookup {
                account_key,
                writable_indexes,
                readonly_indexes,
            });
        }
        if loaded_mode == 1 {
            alt_slots.reserve(expected_w_len + expected_r_len);
            for l in &msg.lookups {
                for &idx in l.writable_indexes {
                    alt_slots.push((l.account_key, idx));
                }
            }
            for l in &msg.lookups {
                for &idx in l.readonly_indexes {
                    alt_slots.push((l.account_key, idx));
                }
            }
        }
    }

    match loaded_mode {
        0 => {}
        1 => {
            if kind != 1 {
                return Err("BZV3 v5 F1a AltCachePredicted mode only valid for V0".to_string());
            }
            let total = alt_slots.len();
            loaded_w.reserve(expected_w_len);
            loaded_r.reserve(expected_r_len);
            for i in 0..total {
                let (alt_pk, idx) = alt_slots[i];
                let pk = alt_cache.get_or_try_insert_with(alt_pk, idx, || {
                    read_v5_tx_local_cpk(ar, max_tx_local_id)
                })?;
                if i < expected_w_len {
                    loaded_w.push(pk);
                } else {
                    loaded_r.push(pk);
                }
            }
        }
        2 => {
            let lw_len = read_u32(ar)? as usize;
            if static_len.saturating_add(lw_len) > MAX_SOLANA_TX_KEYS {
                return Err(format!(
                    "BZV3 v5 F1a loaded_w {lw_len} + static {static_len} exceeds {MAX_SOLANA_TX_KEYS}"
                ));
            }
            loaded_w.reserve(lw_len);
            for _ in 0..lw_len {
                loaded_w.push(read_v5_tx_local_cpk(ar, max_tx_local_id)?);
            }
            let lr_len = read_u32(ar)? as usize;
            if static_len.saturating_add(lw_len).saturating_add(lr_len) > MAX_SOLANA_TX_KEYS {
                return Err(format!(
                    "BZV3 v5 F1a total keys ({static_len}+{lw_len}+{lr_len}) exceeds {MAX_SOLANA_TX_KEYS}"
                ));
            }
            loaded_r.reserve(lr_len);
            for _ in 0..lr_len {
                loaded_r.push(read_v5_tx_local_cpk(ar, max_tx_local_id)?);
            }
        }
        _ => unreachable!(),
    }

    let pred = crate::v3_v5::V5TxFrame1Predict::from_v5_f1a(
        f0_sig_count,
        h[0],
        h[1],
        static_len,
        ix_count,
        fee_meta,
    );
    Ok((outer_progs, fee_meta, pred))
}

/// Lockstep `F1a` + `F1b` decoder for `BZV3 v5`: reconstructs canonical V2 `ArchiveV2HotMessagePayload`
/// bytes into `out` while populating `all_keys` (static keys), `loaded_w`, `loaded_r`,
/// `top_prog_idxs_out`, and `V5TxFrame1Predict`, and strictly verifying `F1a`↔`F1b` consistency.
#[allow(clippy::too_many_arguments)]
fn decode_v5_split_message_to_v2_bytes(
    ar: &mut &[u8],
    ir: &mut &[u8],
    out: &mut Vec<u8>,
    frame0: &ArchiveV3Frame0Header,
    tx_flags: u32,
    f0_sig_count: u8,
    need_keys: bool,
    all_keys: &mut Vec<CompactPubkey>,
    alt_slots: &mut Vec<(CompactPubkey, u8)>,
    alt_cache: &mut AltCache,
    loaded_w: &mut Vec<CompactPubkey>,
    loaded_r: &mut Vec<CompactPubkey>,
    top_prog_idxs_out: &mut Vec<u32>,
) -> Result<(u8, crate::v3_v5::V5TxFrame1Predict), String> {
    let mut _nm = false;
    let tag = read_u8(ar)?;
    let kind = tag & 0x03;
    let loaded_mode = (tag >> 2) & 0x03;
    if loaded_mode > 2 {
        return Err(format!("BZV3 v5 F1a invalid loaded_mode {loaded_mode}"));
    }
    let is_raw = (tx_flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0;
    if (kind == 3) != is_raw {
        return Err(format!(
            "BZV3 v5 F1a kind {kind} disagrees with TX_RAW_FALLBACK flag"
        ));
    }
    if kind == 3 {
        return Err("BZV3 v5 forbids raw transaction fallback (kind 3)".to_string());
    }
    if (tx_flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) == 0 && loaded_mode != 0 {
        return Err("BZV3 v5 F1a loaded_mode != 0 without HAS_METADATA".to_string());
    }

    // 1. Read F1a 2-byte header (`S7`) + fee_meta (`F3`) + static_keys + outer_progs + V0 LUTs
    let max_tx_lid = frame0.tx_pubkey_count() as u32;
    let h = read_slice(ar, 2)?;
    let hdr = [f0_sig_count, h[0], h[1]];
    let fee_meta = read_v5_f1a_fee_meta(ar, kind, tag)?;
    let static_len = read_u32(ar)? as usize;
    if static_len > MAX_SOLANA_TX_KEYS {
        return Err(format!(
            "BZV3 v5 F1a static_len {static_len} exceeds protocol limit {MAX_SOLANA_TX_KEYS}"
        ));
    }
    if usize::from(f0_sig_count) > static_len {
        return Err(format!(
            "BZV3 v5 F1a num_required_signatures {f0_sig_count} exceeds static_len {static_len}"
        ));
    }

    // Emit variant + header + (reconstructed V1 config from F1a + F1b) + resolved static account_keys
    write_u32(out, u32::from(kind));
    out.extend_from_slice(&hdr);
    if kind == 2 {
        let cfg = read_v5_f1b_v1_rem_config(ir, fee_meta)?;
        write_v2_v1_config_canonical(&cfg, out);
    }
    write_u32(out, static_len as u32);
    if need_keys {
        all_keys.reserve(static_len);
    }
    for _ in 0..static_len {
        let lpk = read_v5_tx_local_cpk(ar, max_tx_lid)?;
        let epk = frame0.resolve_tx_local_cpk(lpk)?;
        write_cpk(out, epk);
        if need_keys {
            all_keys.push(lpk);
        }
    }

    let ix_count = read_u32(ar)? as usize;
    fee_meta.validate_for_ix_count(ix_count)?;
    let outer_progs = read_slice(ar, ix_count)?;
    if need_keys {
        top_prog_idxs_out.reserve(ix_count);
        for &p in outer_progs {
            top_prog_idxs_out.push(u32::from(p));
        }
    }

    // Read V0 lookups slice from F1a (will resolve & emit into `out` right after instructions!)
    let mut lut_count = 0usize;
    let mut lookups_slice: &[u8] = &[];
    let mut expected_w_len = 0usize;
    let mut expected_r_len = 0usize;
    if kind == 1 {
        lut_count = read_u32(ar)? as usize;
        if lut_count > MAX_SOLANA_TX_KEYS {
            return Err(format!(
                "BZV3 v5 F1a lut_count {lut_count} exceeds protocol limit {MAX_SOLANA_TX_KEYS}"
            ));
        }
        lookups_slice = *ar;
        for _ in 0..lut_count {
            let lak = read_v5_tx_local_cpk(ar, max_tx_lid)?;
            let wn = read_u32(ar)? as usize;
            let w_idxs = read_slice(ar, wn)?;
            expected_w_len = expected_w_len
                .checked_add(wn)
                .ok_or("BZV3 v5 F1a writable lookup count overflow")?;
            let rn = read_u32(ar)? as usize;
            let _r_idxs = read_slice(ar, rn)?;
            expected_r_len = expected_r_len
                .checked_add(rn)
                .ok_or("BZV3 v5 F1a readonly lookup count overflow")?;
            if static_len + expected_w_len + expected_r_len > MAX_SOLANA_TX_KEYS {
                return Err(format!(
                    "BZV3 v5 F1a total keys ({static_len}+{expected_w_len}+{expected_r_len}) exceeds {MAX_SOLANA_TX_KEYS}"
                ));
            }
            if loaded_mode == 1 {
                for &idx in w_idxs {
                    alt_slots.push((lak, idx));
                }
            }
        }
        if loaded_mode == 1 && expected_r_len > 0 {
            let mut rr = lookups_slice;
            for _ in 0..lut_count {
                let lak = read_v5_tx_local_cpk(&mut rr, max_tx_lid)?;
                let wn = read_u32(&mut rr)? as usize;
                let _w = read_slice(&mut rr, wn)?;
                let rn = read_u32(&mut rr)? as usize;
                let r_idxs = read_slice(&mut rr, rn)?;
                for &idx in r_idxs {
                    alt_slots.push((lak, idx));
                }
            }
        }
    }

    // Resolve loaded addresses directly from F1a (always advance `ar` + update `alt_cache`!)
    match loaded_mode {
        0 => {}
        1 => {
            if kind != 1 {
                return Err("BZV3 v5 F1a AltCachePredicted mode only valid for V0".to_string());
            }
            let total = alt_slots.len();
            if expected_w_len + expected_r_len != total {
                return Err("BZV3 v5 F1a ALT loaded length mismatch".to_string());
            }
            if need_keys {
                loaded_w.reserve(expected_w_len);
                loaded_r.reserve(expected_r_len);
            }
            for i in 0..total {
                let (alt_pk, idx) = alt_slots[i];
                let pk = alt_cache
                    .get_or_try_insert_with(alt_pk, idx, || read_v5_tx_local_cpk(ar, max_tx_lid))?;
                if need_keys {
                    if i < expected_w_len {
                        loaded_w.push(pk);
                    } else {
                        loaded_r.push(pk);
                    }
                }
            }
        }
        2 => {
            let lw_len = read_u32(ar)? as usize;
            if static_len.saturating_add(lw_len) > MAX_SOLANA_TX_KEYS {
                return Err(format!(
                    "BZV3 v5 F1a loaded_w {lw_len} + static {static_len} exceeds {MAX_SOLANA_TX_KEYS}"
                ));
            }
            if need_keys {
                loaded_w.reserve(lw_len);
            }
            for _ in 0..lw_len {
                let pk = read_v5_tx_local_cpk(ar, max_tx_lid)?;
                if need_keys {
                    loaded_w.push(pk);
                }
            }
            let lr_len = read_u32(ar)? as usize;
            if static_len.saturating_add(lw_len).saturating_add(lr_len) > MAX_SOLANA_TX_KEYS {
                return Err(format!(
                    "BZV3 v5 F1a total keys ({static_len}+{lw_len}+{lr_len}) exceeds {MAX_SOLANA_TX_KEYS}"
                ));
            }
            if need_keys {
                loaded_r.reserve(lr_len);
            }
            for _ in 0..lr_len {
                let pk = read_v5_tx_local_cpk(ar, max_tx_lid)?;
                if need_keys {
                    loaded_r.push(pk);
                }
            }
        }
        _ => unreachable!(),
    }

    // 2. Read F1b recent_blockhash + instructions, reassembling canonical V2 bytes into `out`!
    let rbh_start = *ir;
    match read_u32_track(ir, &mut _nm)? {
        0 => {
            let _ = read_i32_track(ir, &mut _nm)?;
        }
        1 => {
            let _ = read_fixed32(ir)?;
        }
        other => return Err(format!("invalid recent_blockhash variant {other}")),
    }
    out.extend_from_slice(&rbh_start[..rbh_start.len() - ir.len()]);

    write_u32(out, ix_count as u32);
    let mut seen_first_limit = false;
    let mut seen_first_price = false;
    let mut cb_ix_count = 0u32;
    let mut non_cb_ix_count = 0u32;
    let mut vote_ix_count = 0u32;
    let mut system_ix_count = 0u32;
    let is_v1 = kind == 2;
    for &prog_idx in outer_progs {
        out.push(prog_idx);
        let ix_body_start = *ir;
        let _accts = read_byte_slice_track(ir, &mut _nm)?;
        let accts_len = ix_body_start.len() - ir.len();
        let data_tag = read_u32_track(ir, &mut _nm)?;
        let mut emitted_custom = false;
        match data_tag {
            0 | 1 | 2 => {
                non_cb_ix_count += 1;
                let _raw = read_byte_slice_track(ir, &mut _nm)?;
            }
            3 => {
                cb_ix_count += 1;
                let cb_tag = read_u32_track(ir, &mut _nm)?;
                match cb_tag {
                    0 => {}
                    1 | 4 => {
                        let _ = read_u32_track(ir, &mut _nm)?;
                    }
                    2 => {
                        if !is_v1 && !seen_first_limit {
                            let lim = fee_meta.limit.ok_or_else(|| {
                                "BZV3 v5 F1b has SetComputeUnitLimit without F1a has_limit bit"
                                    .to_string()
                            })?;
                            seen_first_limit = true;
                            out.extend_from_slice(&ix_body_start[..accts_len]);
                            out.push(3);
                            out.push(2);
                            write_u32(out, lim);
                            emitted_custom = true;
                        } else {
                            let _ = read_u32_track(ir, &mut _nm)?;
                        }
                    }
                    3 => {
                        if !is_v1 && !seen_first_price {
                            let price = fee_meta.price.ok_or_else(|| {
                                "BZV3 v5 F1b has SetComputeUnitPrice without F1a has_price bit"
                                    .to_string()
                            })?;
                            seen_first_price = true;
                            out.extend_from_slice(&ix_body_start[..accts_len]);
                            out.push(3);
                            out.push(3);
                            write_u64(out, price);
                            emitted_custom = true;
                        } else {
                            let _ = read_u64_track(ir, &mut _nm)?;
                        }
                    }
                    other => {
                        return Err(format!("invalid compute budget variant {other}"));
                    }
                }
            }
            4 => {
                non_cb_ix_count += 1;
                system_ix_count += 1;
                skip_system_instruction(ir, &mut _nm)?;
            }
            5 => {
                non_cb_ix_count += 1;
                vote_ix_count += 1;
                let _ = skip_vote_state_update(ir, &mut _nm)?;
            }
            6 | 7 => {
                non_cb_ix_count += 1;
                vote_ix_count += 1;
                let _ = skip_vote_state_update(ir, &mut _nm)?;
                let _ = read_vote_hash_ref(ir, &mut _nm)?;
            }
            8 => {
                non_cb_ix_count += 1;
                vote_ix_count += 1;
                let _ = skip_vote_state_update(ir, &mut _nm)?;
                let _ = read_vote_hash_ref(ir, &mut _nm)?;
                let _ = read_vote_hash_ref(ir, &mut _nm)?;
            }
            other => return Err(format!("invalid instruction data variant {other}")),
        }
        if !emitted_custom {
            out.extend_from_slice(&ix_body_start[..ix_body_start.len() - ir.len()]);
        }
    }

    fee_meta.verify_against_f1b(
        seen_first_limit,
        seen_first_price,
        cb_ix_count,
        non_cb_ix_count,
        vote_ix_count,
        system_ix_count,
    )?;

    // 3. For V0, emit resolved address_table_lookups into `out` (from saved `lookups_slice` in F1a!)
    if kind == 1 {
        write_u32(out, lut_count as u32);
        let mut rr = lookups_slice;
        for _ in 0..lut_count {
            let lak = read_cpk(&mut rr)?;
            let eak = frame0.resolve_tx_local_cpk(lak)?;
            write_cpk(out, eak);
            let idx_start = rr;
            let wn = read_u32(&mut rr)? as usize;
            let _ = read_slice(&mut rr, wn)?;
            let rn = read_u32(&mut rr)? as usize;
            let _ = read_slice(&mut rr, rn)?;
            out.extend_from_slice(&idx_start[..idx_start.len() - rr.len()]);
        }
    }

    let pred = crate::v3_v5::V5TxFrame1Predict::from_v5_f1a(
        hdr[0], hdr[1], hdr[2], static_len, ix_count, fee_meta,
    );
    Ok((hdr[0], pred))
}

/// Fast validator/skipper for one transaction's `F1b` body (`BZV3 v5`) used by `count_v3_block`.
fn skip_v5_f1b_tx_body(
    ir: &mut &[u8],
    kind: u8,
    ix_count: usize,
    fee_meta: crate::v3_v5::V5F1aFeeMeta,
) -> Result<(), String> {
    let mut _nm = false;
    if kind == 3 {
        let len = read_u32(ir)? as usize;
        let _ = read_slice(ir, len)?;
        return Ok(());
    }
    if kind == 2 {
        let _ = read_v5_f1b_v1_rem_config(ir, fee_meta)?;
    }
    match read_u32_track(ir, &mut _nm)? {
        0 => {
            let _ = read_i32_track(ir, &mut _nm)?;
        }
        1 => {
            let _ = read_fixed32(ir)?;
        }
        other => return Err(format!("invalid recent_blockhash variant {other}")),
    }
    let mut seen_first_limit = false;
    let mut seen_first_price = false;
    let mut cb_ix_count = 0u32;
    let mut non_cb_ix_count = 0u32;
    let mut vote_ix_count = 0u32;
    let mut system_ix_count = 0u32;
    let is_v1 = kind == 2;
    for _ in 0..ix_count {
        let _accts = read_byte_slice_track(ir, &mut _nm)?;
        match read_u32_track(ir, &mut _nm)? {
            0 | 1 | 2 => {
                non_cb_ix_count += 1;
                let _raw = read_byte_slice_track(ir, &mut _nm)?;
            }
            3 => {
                cb_ix_count += 1;
                let cb_tag = read_u32_track(ir, &mut _nm)?;
                match cb_tag {
                    0 => {}
                    1 | 4 => {
                        let _ = read_u32_track(ir, &mut _nm)?;
                    }
                    2 => {
                        if !is_v1 && !seen_first_limit {
                            if fee_meta.limit.is_none() {
                                return Err(
                                    "BZV3 v5 F1b has SetComputeUnitLimit without F1a has_limit bit"
                                        .to_string(),
                                );
                            }
                            seen_first_limit = true;
                        } else {
                            let _ = read_u32_track(ir, &mut _nm)?;
                        }
                    }
                    3 => {
                        if !is_v1 && !seen_first_price {
                            if fee_meta.price.is_none() {
                                return Err(
                                    "BZV3 v5 F1b has SetComputeUnitPrice without F1a has_price bit"
                                        .to_string(),
                                );
                            }
                            seen_first_price = true;
                        } else {
                            let _ = read_u64_track(ir, &mut _nm)?;
                        }
                    }
                    other => {
                        return Err(format!("invalid compute budget variant {other}"));
                    }
                }
            }
            4 => {
                non_cb_ix_count += 1;
                system_ix_count += 1;
                skip_system_instruction(ir, &mut _nm)?;
            }
            5 => {
                non_cb_ix_count += 1;
                vote_ix_count += 1;
                let _ = skip_vote_state_update(ir, &mut _nm)?;
            }
            6 | 7 => {
                non_cb_ix_count += 1;
                vote_ix_count += 1;
                let _ = skip_vote_state_update(ir, &mut _nm)?;
                let _ = read_vote_hash_ref(ir, &mut _nm)?;
            }
            8 => {
                non_cb_ix_count += 1;
                vote_ix_count += 1;
                let _ = skip_vote_state_update(ir, &mut _nm)?;
                let _ = read_vote_hash_ref(ir, &mut _nm)?;
                let _ = read_vote_hash_ref(ir, &mut _nm)?;
            }
            other => return Err(format!("invalid instruction data variant {other}")),
        }
    }
    fee_meta.verify_against_f1b(
        seen_first_limit,
        seen_first_price,
        cb_ix_count,
        non_cb_ix_count,
        vote_ix_count,
        system_ix_count,
    )?;
    Ok(())
}

struct ScannedMeta<'a> {
    err_raw: Option<&'a [u8]>,
    err_nm: bool,
    fee: u64,
    inner_raw: &'a [u8],
    inner_nm: bool,
    logs_raw: &'a [u8],
    logs_nm: bool,
    rewards_raw: Option<&'a [u8]>,
    rd_raw: Option<&'a [u8]>,
    compute_units_consumed: Option<u64>,
    cost_units: Option<u64>,
}

fn scan_meta_for_encode<'a>(
    dslice: &'a [u8],
    span: TxMetaPassASpan,
    remap: V3PubkeyRemap<'_>,
    scratch: &mut V3EncodeScratch,
) -> Result<ScannedMeta<'a>, String> {
    if dslice.len() > MAX_RECORD_BYTES {
        return Err("metadata exceeds MAX_RECORD_BYTES".to_string());
    }
    scratch.pre_balances.clear();
    scratch.post_balances.clear();
    scratch.pre_tb.clear();
    scratch.post_tb.clear();
    scratch.loaded_w.clear();
    scratch.loaded_r.clear();

    let mut r = dslice;
    let mut _nm = false;

    // 1. err: Option<CompactTransactionError>
    let mut err_nm = false;
    let err_raw = match read_u8(&mut r)? {
        0 => None,
        1 => {
            let s = r;
            skip_compact_tx_error(&mut r, &mut err_nm)?;
            Some(&s[..s.len() - r.len()])
        }
        t => return Err(format!("invalid err Option tag {t}")),
    };

    // 2. fee
    let fee = read_u64_track(&mut r, &mut _nm)?;

    // 3 & 4. pre_balances & post_balances
    let pre_len = read_seq_len_track::<u64>(&mut r, &mut _nm)?;
    scratch.pre_balances.reserve(pre_len);
    for _ in 0..pre_len {
        scratch.pre_balances.push(read_u64_track(&mut r, &mut _nm)?);
    }
    let post_len = read_seq_len_track::<u64>(&mut r, &mut _nm)?;
    scratch.post_balances.reserve(post_len);
    for _ in 0..post_len {
        scratch
            .post_balances
            .push(read_u64_track(&mut r, &mut _nm)?);
    }

    // 5 & 6. inner_instructions + logs — O(1) direct slice jumps using Pass A offsets!
    let inner_start_off = dslice.len() - r.len();
    let inner_end_off = span.inner_end as usize;
    let logs_end_off = span.logs_end as usize;
    let inner_raw = dslice
        .get(inner_start_off..inner_end_off)
        .ok_or("Pass A inner_end out of bounds")?;
    let logs_raw = dslice
        .get(inner_end_off..logs_end_off)
        .ok_or("Pass A logs_end out of bounds")?;
    let inner_nm = span.inner_nm;
    let logs_nm = span.logs_nm;
    r = &dslice[logs_end_off..];

    // 7 & 8. pre_token_balances & post_token_balances (mapped to unified local IDs!)
    let pre_tb_len = read_seq_len_track::<CompactTokenBalance>(&mut r, &mut _nm)?;
    scratch.pre_tb.reserve(pre_tb_len);
    for _ in 0..pre_tb_len {
        let mut tb = read_token_balance_track(&mut r, &mut _nm)?;
        if let Some(m) = tb.mint {
            tb.mint = Some(lookup_local_cpk(
                &scratch.id_to_local,
                &scratch.raw_to_local,
                remap,
                m,
            )?);
        }
        if let Some(o) = tb.owner {
            tb.owner = Some(lookup_local_cpk(
                &scratch.id_to_local,
                &scratch.raw_to_local,
                remap,
                o,
            )?);
        }
        if let Some(p) = tb.program_id {
            tb.program_id = Some(lookup_local_cpk(
                &scratch.id_to_local,
                &scratch.raw_to_local,
                remap,
                p,
            )?);
        }
        scratch.pre_tb.push(tb);
    }
    let post_tb_len = read_seq_len_track::<CompactTokenBalance>(&mut r, &mut _nm)?;
    scratch.post_tb.reserve(post_tb_len);
    for _ in 0..post_tb_len {
        let mut tb = read_token_balance_track(&mut r, &mut _nm)?;
        if let Some(m) = tb.mint {
            tb.mint = Some(lookup_local_cpk(
                &scratch.id_to_local,
                &scratch.raw_to_local,
                remap,
                m,
            )?);
        }
        if let Some(o) = tb.owner {
            tb.owner = Some(lookup_local_cpk(
                &scratch.id_to_local,
                &scratch.raw_to_local,
                remap,
                o,
            )?);
        }
        if let Some(p) = tb.program_id {
            tb.program_id = Some(lookup_local_cpk(
                &scratch.id_to_local,
                &scratch.raw_to_local,
                remap,
                p,
            )?);
        }
        scratch.post_tb.push(tb);
    }

    // 9. rewards: Vec<CompactReward>
    let rw_start = r;
    let mut _rewards_nm = false;
    let rw_count = skip_rewards(&mut r, &mut _rewards_nm, remap, None)?;
    let rewards_raw = if rw_count > 0 {
        Some(&rw_start[..rw_start.len() - r.len()])
    } else {
        None
    };

    // 10 & 11. loaded_writable_addresses & loaded_readonly_addresses (mapped to local IDs!)
    let lw_len = read_seq_len_track::<CompactPubkey>(&mut r, &mut _nm)?;
    scratch.loaded_w.reserve(lw_len);
    for _ in 0..lw_len {
        let k = read_cpk_track(&mut r, &mut _nm)?;
        let lk = lookup_local_cpk(&scratch.id_to_local, &scratch.raw_to_local, remap, k)?;
        scratch.loaded_w.push(lk);
    }
    let lr_len = read_seq_len_track::<CompactPubkey>(&mut r, &mut _nm)?;
    scratch.loaded_r.reserve(lr_len);
    for _ in 0..lr_len {
        let k = read_cpk_track(&mut r, &mut _nm)?;
        let lk = lookup_local_cpk(&scratch.id_to_local, &scratch.raw_to_local, remap, k)?;
        scratch.loaded_r.push(lk);
    }

    // 12. return_data: Option<CompactReturnData>
    let mut _rd_nm = false;
    let rd_raw = match read_u8(&mut r)? {
        0 => None,
        1 => {
            let s = r;
            let _pid = read_cpk_track(&mut r, &mut _rd_nm)?;
            let _data = read_byte_slice_track(&mut r, &mut _rd_nm)?;
            Some(&s[..s.len() - r.len()])
        }
        t => return Err(format!("invalid return_data Option tag {t}")),
    };

    // 13 & 14. compute_units_consumed & cost_units
    let compute_units_consumed = match read_u8(&mut r)? {
        0 => None,
        1 => Some(read_u64_track(&mut r, &mut _nm)?),
        t => return Err(format!("invalid compute_units Option tag {t}")),
    };
    let cost_units = match read_u8(&mut r)? {
        0 => None,
        1 => Some(read_u64_track(&mut r, &mut _nm)?),
        t => return Err(format!("invalid cost_units Option tag {t}")),
    };

    if !r.is_empty() {
        return Err(format!("trailing {} bytes in CompactMetaV1", r.len()));
    }

    Ok(ScannedMeta {
        err_raw,
        err_nm,
        fee,
        inner_raw,
        inner_nm,
        logs_raw,
        logs_nm,
        rewards_raw,
        rd_raw,
        compute_units_consumed,
        cost_units,
    })
}

#[inline]
pub(crate) fn rewrite_rewards_pubkeys_advancing(
    r: &mut &[u8],
    out: &mut Vec<u8>,
    mut map_pk: impl FnMut(CompactPubkey) -> Result<CompactPubkey, String>,
) -> Result<(), String> {
    let mut _nm = false;
    let count = read_seq_len_track::<CompactReward>(r, &mut _nm)?;
    write_u32(out, count as u32);
    for _ in 0..count {
        let pk = read_cpk_track(r, &mut _nm)?;
        write_cpk(out, map_pk(pk)?);
        let lamports = read_u64_track(r, &mut _nm)?;
        let post_balance = read_u64_track(r, &mut _nm)?;
        let reward_type = read_u32_track(r, &mut _nm)?;
        write_u64(out, lamports);
        write_u64(out, post_balance);
        write_u32(out, reward_type);
        match read_u8(r)? {
            0 => out.push(0),
            1 => {
                out.push(1);
                out.push(read_u8(r)?);
            }
            2 => {
                let v = read_u32_track(r, &mut _nm)?;
                let bps =
                    u16::try_from(v).map_err(|_| format!("reward commission_bps overflow {v}"))?;
                out.push(2);
                write_u32(out, u32::from(bps));
            }
            3 => {
                let c = read_u8(r)?;
                let v = read_u32_track(r, &mut _nm)?;
                let bps =
                    u16::try_from(v).map_err(|_| format!("reward commission_bps overflow {v}"))?;
                out.push(3);
                out.push(c);
                write_u32(out, u32::from(bps));
            }
            t => return Err(format!("invalid reward commission Option tag {t}")),
        }
    }
    Ok(())
}

#[inline]
pub(crate) fn rewrite_return_data_pubkey_advancing(
    r: &mut &[u8],
    out: &mut Vec<u8>,
    mut map_pk: impl FnMut(CompactPubkey) -> Result<CompactPubkey, String>,
) -> Result<(), String> {
    let mut _nm = false;
    let pid = read_cpk_track(r, &mut _nm)?;
    let data = read_byte_slice_track(r, &mut _nm)?;
    write_cpk(out, map_pk(pid)?);
    write_u32(out, data.len() as u32);
    out.extend_from_slice(data);
    Ok(())
}

#[inline]
fn rewrite_tb_vec_from_local(
    r: &mut &[u8],
    out: &mut Vec<u8>,
    frame0: &ArchiveV3Frame0Header,
) -> Result<(), String> {
    let mut _nm = false;
    let count = read_seq_len_track::<CompactTokenBalance>(r, &mut _nm)?;
    write_u32(out, count as u32);
    for _ in 0..count {
        let tb = read_token_balance_track(r, &mut _nm)?;
        let mint = tb
            .mint
            .map(|m| frame0.resolve_tx_local_cpk(m))
            .transpose()?;
        let owner = tb
            .owner
            .map(|o| frame0.resolve_tx_local_cpk(o))
            .transpose()?;
        let program_id = tb
            .program_id
            .map(|p| frame0.resolve_tx_local_cpk(p))
            .transpose()?;
        write_u32(out, tb.account_index);
        write_opt_cpk(out, mint);
        write_opt_cpk(out, owner);
        write_opt_cpk(out, program_id);
        write_u64(out, tb.amount);
        out.push(tb.decimals);
    }
    Ok(())
}

#[inline]
fn decode_tok_override_state_resolved(
    r: &mut &[u8],
    frame0: &ArchiveV3Frame0Header,
) -> Result<TokenAcctState, String> {
    let mint = read_opt_cpk(r)?
        .map(|m| frame0.resolve_tx_local_cpk(m))
        .transpose()?;
    let owner = read_opt_cpk(r)?
        .map(|o| frame0.resolve_tx_local_cpk(o))
        .transpose()?;
    let program_id = read_opt_cpk(r)?
        .map(|p| frame0.resolve_tx_local_cpk(p))
        .transpose()?;
    let decimals = read_u8(r)?;
    let amount = read_u64(r)?;
    Ok(TokenAcctState {
        mint,
        owner,
        program_id,
        decimals,
        amount,
    })
}

/// Zero-alloc fast skipper for ALL zero-pubkey `ProgramLog` variants (`Empty`, `Token`,
/// `Token2022` Error/Static/CalculatedFee/AccountNeedsResize, `Ata`, `AddressLookupTable`,
/// `LoaderV3`, `LoaderV4`, `Memo`, `Record`, `TransferHook`, `AccountCompression`, `Stake`,
/// `ZkElgamalProof`, `AnchorInstruction`, `AnchorErrorOccurred`, `AnchorErrorThrown`, `Unknown`,
/// and all 6 `KnownProgramLog` sub-enums: `Drift`, `OkxRouter`, `PhoenixPerps`, `PhoenixV1`,
/// `RaydiumAmm`, `Static`).
///
/// Returns `None` (rewinding `*r`) for pubkey-carrying variants (`Token2022::ErrorHarvestingFrom*`)
/// or any unrecognized/corrupt discriminant so callers fall back to authoritative `SchemaRead`.
#[inline(always)]
pub(crate) fn try_skip_fast_program_log(
    r: &mut &[u8],
    nm: &mut bool,
) -> Option<Result<(), String>> {
    let saved = *r;
    let mut local_nm = false;
    let pl_tag = match read_u32_track(r, &mut local_nm) {
        Ok(t) => t,
        Err(e) => return Some(Err(e)),
    };
    let ok = match pl_tag {
        0 => true,
        1 => match read_u32_track(r, &mut local_nm) {
            Ok(0) => matches!(read_u32_track(r, &mut local_nm), Ok(e) if e <= 19),
            Ok(1..=29) => true,
            _ => false,
        },
        // Token2022: variants 0..=4 carry zero pubkeys; variants 5..=8 carry a CompactPubkey (fallback!).
        2 => match read_u32_track(r, &mut local_nm) {
            Ok(0) => matches!(read_u32_track(r, &mut local_nm), Ok(e) if e <= 68),
            Ok(1) => matches!(read_u32_track(r, &mut local_nm), Ok(s) if s <= 112),
            Ok(2) => {
                read_u64_track(r, &mut local_nm).is_ok() && read_u64_track(r, &mut local_nm).is_ok()
            }
            Ok(3 | 4) => read_u64_track(r, &mut local_nm).is_ok(),
            _ => false,
        },
        // Associated Token Account
        3 => match read_u32_track(r, &mut local_nm) {
            Ok(0) => matches!(read_u32_track(r, &mut local_nm), Ok(e) if e <= 11),
            Ok(1..=7) => true,
            _ => false,
        },
        // AddressLookupTable
        4 => match read_u32_track(r, &mut local_nm) {
            Ok(0 | 1) => matches!(read_u32_track(r, &mut local_nm), Ok(v) if v <= 4),
            Ok(2 | 3 | 5) => read_u32_track(r, &mut local_nm).is_ok(),
            Ok(4) => {
                read_u32_track(r, &mut local_nm).is_ok() && read_u32_track(r, &mut local_nm).is_ok()
            }
            _ => false,
        },
        // LoaderV3
        5 => match read_u32_track(r, &mut local_nm) {
            Ok(0) => matches!(read_u32_track(r, &mut local_nm), Ok(s) if s <= 45),
            Ok(1 | 11) => {
                read_u32_track(r, &mut local_nm).is_ok() && read_u32_track(r, &mut local_nm).is_ok()
            }
            Ok(2..=10 | 12 | 13) => read_u32_track(r, &mut local_nm).is_ok(),
            _ => false,
        },
        // LoaderV4
        6 => match read_u32_track(r, &mut local_nm) {
            Ok(0) => matches!(read_u32_track(r, &mut local_nm), Ok(s) if s <= 20),
            Ok(1) => read_u32_track(r, &mut local_nm).is_ok(),
            _ => false,
        },
        // Memo
        7 => match read_u32_track(r, &mut local_nm) {
            Ok(0 | 1) => read_u32_track(r, &mut local_nm).is_ok(),
            Ok(2) => {
                read_u32_track(r, &mut local_nm).is_ok() && read_u32_track(r, &mut local_nm).is_ok()
            }
            _ => false,
        },
        // Record
        8 => {
            matches!(read_u32_track(r, &mut local_nm), Ok(0))
                && read_u32_track(r, &mut local_nm).is_ok()
        }
        // TransferHook
        9 => {
            matches!(read_u32_track(r, &mut local_nm), Ok(0))
                && matches!(read_u32_track(r, &mut local_nm), Ok(e) if e <= 3)
        }
        // AccountCompression
        10 => match read_u32_track(r, &mut local_nm) {
            Ok(0) => {
                read_u32_track(r, &mut local_nm).is_ok() && read_u32_track(r, &mut local_nm).is_ok()
            }
            Ok(1) => {
                read_u32_track(r, &mut local_nm).is_ok()
                    && read_u32_track(r, &mut local_nm).is_ok()
                    && read_u32_track(r, &mut local_nm).is_ok()
            }
            _ => false,
        },
        // Stake
        11 => match read_u32_track(r, &mut local_nm) {
            Ok(0) => matches!(read_u32_track(r, &mut local_nm), Ok(s) if s <= 23),
            Ok(1) => read_u32_track(r, &mut local_nm).is_ok(),
            _ => false,
        },
        // ZkElgamalProof
        12 => match read_u32_track(r, &mut local_nm) {
            Ok(0) => matches!(read_u32_track(r, &mut local_nm), Ok(s) if s <= 14),
            Ok(1) => read_u32_track(r, &mut local_nm).is_ok(),
            _ => false,
        },
        13 | 16 => read_u32_track(r, &mut local_nm).is_ok(),
        14 => {
            read_u32_track(r, &mut local_nm).is_ok()
                && read_u32_track(r, &mut local_nm).is_ok()
                && read_u32_track(r, &mut local_nm).is_ok()
        }
        15 => {
            read_u32_track(r, &mut local_nm).is_ok()
                && read_u32_track(r, &mut local_nm).is_ok()
                && read_u32_track(r, &mut local_nm).is_ok()
                && read_u32_track(r, &mut local_nm).is_ok()
                && read_u32_track(r, &mut local_nm).is_ok()
        }
        #[cfg(feature = "known-program-logs")]
        17 => try_skip_fast_known_program_log(r, &mut local_nm),
        _ => false,
    };
    if ok {
        *nm |= local_nm;
        Some(Ok(()))
    } else {
        *r = saved;
        None
    }
}

#[cfg(feature = "known-program-logs")]
#[inline]
fn try_skip_fast_known_program_log(r: &mut &[u8], nm: &mut bool) -> bool {
    let Ok(known_tag) = read_u32_track(r, nm) else {
        return false;
    };
    match known_tag {
        // 0: DriftLog
        0 => match read_u32_track(r, nm) {
            Ok(0) => read_byte_slice_track(r, nm).is_ok(),
            Ok(1) => read_u64_track(r, nm).is_ok(),
            Ok(2 | 5 | 6 | 12 | 16) => {
                read_u64_track(r, nm).is_ok() && read_u64_track(r, nm).is_ok()
            }
            Ok(3 | 4 | 7 | 8 | 9 | 10 | 11 | 13 | 14 | 15) => true,
            _ => false,
        },
        // 1: OkxRouterLog
        1 => match read_u32_track(r, nm) {
            Ok(0) => {
                skip_utf8_slice_track(r, nm).is_ok()
                    && read_u64_track(r, nm).is_ok()
                    && read_u64_track(r, nm).is_ok()
                    && matches!(read_u32_track(r, nm), Ok(s) if s <= 1)
            }
            Ok(1) => skip_utf8_slice_track(r, nm).is_ok(),
            Ok(2 | 3 | 4) => read_u64_track(r, nm).is_ok(),
            Ok(5 | 11) => true,
            Ok(6 | 7) => read_u64_track(r, nm).is_ok() && read_u64_track(r, nm).is_ok(),
            Ok(8) => {
                read_u64_track(r, nm).is_ok()
                    && read_u64_track(r, nm).is_ok()
                    && skip_utf8_slice_track(r, nm).is_ok()
            }
            Ok(9) => {
                read_u8(r).is_ok() && read_u64_track(r, nm).is_ok() && read_u64_track(r, nm).is_ok()
            }
            Ok(10) => matches!(read_u32_track(r, nm), Ok(l) if l <= 3),
            Ok(12) => matches!(read_u32_track(r, nm), Ok(m) if m <= 5),
            _ => false,
        },
        // 2: PhoenixPerpsLog
        2 => match read_u32_track(r, nm) {
            Ok(0) => read_byte_slice_track(r, nm).is_ok(),
            Ok(1) => matches!(read_u32_track(r, nm), Ok(s) if s <= 30),
            Ok(2) => read_u64_track(r, nm).is_ok(),
            _ => false,
        },
        // 3: PhoenixLog (PhoenixV1)
        3 => match read_u32_track(r, nm) {
            Ok(0) => matches!(read_u32_track(r, nm), Ok(i) if i <= 26),
            Ok(1) => {
                read_u64_track(r, nm).is_ok()
                    && read_u64_track(r, nm).is_ok()
                    && read_u64_track(r, nm).is_ok()
            }
            Ok(2) => skip_utf8_slice_track(r, nm).is_ok() && read_u64_track(r, nm).is_ok(),
            Ok(3) => matches!(read_u32_track(r, nm), Ok(s) if s <= 25),
            _ => false,
        },
        // 4: RaydiumAmmLog
        4 => match read_u32_track(r, nm) {
            Ok(0) => {
                read_u64_track(r, nm).is_ok()
                    && read_u8(r).is_ok()
                    && read_u8(r).is_ok()
                    && read_u64_track(r, nm).is_ok()
                    && read_u64_track(r, nm).is_ok()
                    && read_u64_track(r, nm).is_ok()
                    && read_u64_track(r, nm).is_ok()
                    && read_fixed32(r).is_ok()
            }
            Ok(1) => {
                (0..6).all(|_| read_u64_track(r, nm).is_ok())
                    && read_u128_track(r, nm).is_ok()
                    && read_u128_track(r, nm).is_ok()
                    && (0..3).all(|_| read_u64_track(r, nm).is_ok())
            }
            Ok(2) => {
                (0..5).all(|_| read_u64_track(r, nm).is_ok())
                    && read_u128_track(r, nm).is_ok()
                    && read_u128_track(r, nm).is_ok()
                    && read_u64_track(r, nm).is_ok()
                    && read_u64_track(r, nm).is_ok()
            }
            Ok(3 | 4) => (0..7).all(|_| read_u64_track(r, nm).is_ok()),
            _ => false,
        },
        // 5: StaticProgramLog
        5 => match read_u32_track(r, nm) {
            Ok(0..=4) => true,
            Ok(5) => read_u64_track(r, nm).is_ok(),
            _ => false,
        },
        _ => false,
    }
}

/// Zero-alloc streaming rewriter for `Option<CompactLogStream>`: rewrites every `CompactPubkey`
/// inside `LogEvent`s via `map_pk`, copying `StringTable` and `DataTable` in one single memcpy!
#[inline]
pub(crate) fn rewrite_logs_pubkeys_advancing(
    r: &mut &[u8],
    out: &mut Vec<u8>,
    exact_slice_tail_minimal: bool,
    mut map_pk: impl FnMut(CompactPubkey) -> Result<CompactPubkey, String>,
) -> Result<(), String> {
    let mut _nm = false;
    match read_u8(r)? {
        0 => {
            out.push(0);
            Ok(())
        }
        1 => {
            out.push(1);
            let ev_count = read_seq_len_track::<LogEvent>(r, &mut _nm)?;
            write_u32(out, ev_count as u32);
            let write_cfg = wincode_leb128_config();
            // 2-register MRU cache: Solana logs repeat the same program ID across
            // Invoke -> ProgramIdLog -> Consumed -> Success back-to-back!
            let mut last_in_id = 0u32;
            let mut last_out_pk = CompactPubkey::Id(0);
            let mut map_pk = |pk: CompactPubkey| -> Result<CompactPubkey, String> {
                if let CompactPubkey::Id(id) = pk
                    && id == last_in_id
                    && id != 0
                {
                    return Ok(last_out_pk);
                }
                let out_pk = map_pk(pk)?;
                if let CompactPubkey::Id(id) = pk {
                    last_in_id = id;
                    last_out_pk = out_pk;
                }
                Ok(out_pk)
            };
            for _ in 0..ev_count {
                let before = *r;
                let mut ev_nm = false;
                let tag = read_u32_track(r, &mut ev_nm)?;
                match tag {
                    // Unit variants (0 payload bytes)
                    1 | 2 | 9 | 10 | 11 | 12 | 13 | 38 | 39 | 43 => {
                        write_u32(out, tag);
                    }
                    // Single u32
                    6 | 28 | 29 | 31 | 32 | 33 | 36 | 37 | 44 | 45 => {
                        let v = read_u32_track(r, &mut _nm)?;
                        write_u32(out, tag);
                        write_u32(out, v);
                    }
                    // Two u32s (BpfConsumed)
                    17 => {
                        let a = read_u32_track(r, &mut _nm)?;
                        let b = read_u32_track(r, &mut _nm)?;
                        write_u32(out, tag);
                        write_u32(out, a);
                        write_u32(out, b);
                    }
                    // Single CompactPubkey
                    3 | 4 | 15 | 18 | 19 | 24 | 25 | 26 | 27 | 40 | 41 | 42 => {
                        let pk = read_cpk_track(r, &mut _nm)?;
                        write_u32(out, tag);
                        write_cpk(out, map_pk(pk)?);
                    }
                    // Invoke { program, depth: u8 }
                    14 => {
                        let pk = read_cpk_track(r, &mut _nm)?;
                        let depth = read_u8(r)?;
                        write_u32(out, tag);
                        write_cpk(out, map_pk(pk)?);
                        out.push(depth);
                    }
                    // Consumed { program, used: u32, limit: u32 }
                    16 => {
                        let pk = read_cpk_track(r, &mut _nm)?;
                        let used = read_u32_track(r, &mut _nm)?;
                        let limit = read_u32_track(r, &mut _nm)?;
                        write_u32(out, tag);
                        write_cpk(out, map_pk(pk)?);
                        write_u32(out, used);
                        write_u32(out, limit);
                    }
                    // CompactPubkey + u32 (Failure, BpfFailure, CustomProgramError, Return)
                    20 | 21 | 22 | 23 | 30 => {
                        let pk = read_cpk_track(r, &mut _nm)?;
                        let v = read_u32_track(r, &mut _nm)?;
                        write_u32(out, tag);
                        write_cpk(out, map_pk(pk)?);
                        write_u32(out, v);
                    }
                    // Option<CompactPubkey> (ProgramNotDeployed, ProgramNotCached)
                    34 | 35 => {
                        let pk = read_opt_cpk_track(r, &mut _nm)?;
                        let mapped = pk.map(&mut map_pk).transpose()?;
                        write_u32(out, tag);
                        write_opt_cpk(out, mapped);
                    }
                    // ProgramLog (5) & ProgramPlainLog (8): zero-alloc fast path for common zero-pubkey variants!
                    5 | 8 => {
                        if let Some(res) = try_skip_fast_program_log(r, &mut ev_nm) {
                            res?;
                            if !ev_nm {
                                out.extend_from_slice(&before[..before.len() - r.len()]);
                                continue;
                            }
                        }
                        *r = before;
                        let mut ev = match <LogEvent as SchemaRead<StrictCfg>>::get(&mut *r) {
                            Ok(e) => e,
                            Err(_) => {
                                *r = before;
                                <LogEvent as SchemaRead<ReadCfg>>::get(&mut *r)
                                    .map_err(|e| format!("decode LogEvent: {e}"))?
                            }
                        };
                        ev.try_map_pubkeys_in_place(&mut map_pk)?;
                        wincode::config::serialize_into(&mut *out, &ev, write_cfg)
                            .map_err(|e| format!("encode LogEvent: {e}"))?;
                    }
                    // ProgramIdLog (7): map program + zero-alloc fast path for common zero-pubkey ProgramLog!
                    7 => {
                        let pk = read_cpk_track(r, &mut ev_nm)?;
                        let log_start = *r;
                        let mut log_nm = false;
                        if let Some(res) = try_skip_fast_program_log(r, &mut log_nm) {
                            res?;
                            if !log_nm {
                                write_u32(out, 7);
                                write_cpk(out, map_pk(pk)?);
                                out.extend_from_slice(&log_start[..log_start.len() - r.len()]);
                                continue;
                            }
                        }
                        *r = before;
                        let mut ev = match <LogEvent as SchemaRead<StrictCfg>>::get(&mut *r) {
                            Ok(e) => e,
                            Err(_) => {
                                *r = before;
                                <LogEvent as SchemaRead<ReadCfg>>::get(&mut *r)
                                    .map_err(|e| format!("decode LogEvent: {e}"))?
                            }
                        };
                        ev.try_map_pubkeys_in_place(&mut map_pk)?;
                        wincode::config::serialize_into(&mut *out, &ev, write_cfg)
                            .map_err(|e| format!("encode LogEvent: {e}"))?;
                    }
                    // Rich sub-enum: System (0)
                    0 => {
                        *r = before;
                        let mut ev = match <LogEvent as SchemaRead<StrictCfg>>::get(&mut *r) {
                            Ok(e) => e,
                            Err(_) => {
                                *r = before;
                                <LogEvent as SchemaRead<ReadCfg>>::get(&mut *r)
                                    .map_err(|e| format!("decode LogEvent: {e}"))?
                            }
                        };
                        ev.try_map_pubkeys_in_place(&mut map_pk)?;
                        wincode::config::serialize_into(&mut *out, &ev, write_cfg)
                            .map_err(|e| format!("encode LogEvent: {e}"))?;
                    }
                    other => return Err(format!("invalid LogEvent discriminant {other}")),
                }
            }

            if exact_slice_tail_minimal {
                out.extend_from_slice(*r);
                *r = &[];
                return Ok(());
            }

            // Copy StringTable + DataTable tail in ONE memcpy (canonicalizing only if non-minimal)!
            let tail_start = *r;
            let mut tail_nm = false;
            let str_lens = read_seq_len_track::<u32>(r, &mut tail_nm)?;
            skip_n_varints_track(r, str_lens, &mut tail_nm)?;
            let _str_bytes = read_byte_slice_track(r, &mut tail_nm)?;
            let arr_len = read_seq_len_track::<u32>(r, &mut tail_nm)?;
            skip_n_varints_track(r, arr_len, &mut tail_nm)?;
            let chunk_len = read_seq_len_track::<u32>(r, &mut tail_nm)?;
            skip_n_varints_track(r, chunk_len, &mut tail_nm)?;
            let _data_bytes = read_byte_slice_track(r, &mut tail_nm)?;

            if !tail_nm {
                out.extend_from_slice(&tail_start[..tail_start.len() - r.len()]);
            } else {
                // Rare non-minimal LEB128 in string/data tables: re-emit minimal LEB128
                let mut tr = &tail_start[..tail_start.len() - r.len()];
                let mut _dummy = false;
                let sl = read_seq_len_track::<u32>(&mut tr, &mut _dummy)?;
                write_u32(out, sl as u32);
                for _ in 0..sl {
                    write_u32(out, read_u32_track(&mut tr, &mut _dummy)?);
                }
                let sb = read_byte_slice_track(&mut tr, &mut _dummy)?;
                write_u32(out, sb.len() as u32);
                out.extend_from_slice(sb);
                let al = read_seq_len_track::<u32>(&mut tr, &mut _dummy)?;
                write_u32(out, al as u32);
                for _ in 0..al {
                    write_u32(out, read_u32_track(&mut tr, &mut _dummy)?);
                }
                let cl = read_seq_len_track::<u32>(&mut tr, &mut _dummy)?;
                write_u32(out, cl as u32);
                for _ in 0..cl {
                    write_u32(out, read_u32_track(&mut tr, &mut _dummy)?);
                }
                let db = read_byte_slice_track(&mut tr, &mut _dummy)?;
                write_u32(out, db.len() as u32);
                out.extend_from_slice(db);
            }
            Ok(())
        }
        t => Err(format!("invalid logs Option tag {t}")),
    }
}

#[inline]
pub(crate) fn skip_compact_tx_error(r: &mut &[u8], nm: &mut bool) -> Result<(), String> {
    let tag = read_u8(r)?;
    match tag {
        8 => {
            let _ix_idx = read_u8(r)?;
            let ie_tag = read_u8(r)?;
            match ie_tag {
                25 => {
                    let _code = read_u32_track(r, nm)?;
                }
                44 => {
                    let s = read_byte_slice_track(r, nm)?;
                    std::str::from_utf8(s)
                        .map_err(|e| format!("invalid BorshIoError utf8: {e}"))?;
                }
                0..=53 => {}
                other => return Err(format!("invalid CompactInstructionError tag {other}")),
            }
        }
        30 | 31 | 35 => {
            let _ = read_u8(r)?;
        }
        0..=38 => {}
        other => return Err(format!("invalid CompactTransactionError tag {other}")),
    }
    Ok(())
}

#[inline]
pub(crate) fn skip_inner_instructions(
    r: &mut &[u8],
    nm: &mut bool,
    mut prog_idxs_out: Option<&mut Vec<u32>>,
) -> Result<(), String> {
    match read_u8(r)? {
        0 => Ok(()),
        1 => {
            let group_count = read_seq_len_track::<u32>(r, nm)?;
            for _ in 0..group_count {
                let _index = read_u32_track(r, nm)?;
                let ix_count = read_seq_len_track::<u32>(r, nm)?;
                for _ in 0..ix_count {
                    let prog = read_u32_track(r, nm)?;
                    if let Some(out) = prog_idxs_out.as_deref_mut() {
                        out.push(prog);
                    }
                    let _accts = read_byte_slice_track(r, nm)?;
                    let _data = read_byte_slice_track(r, nm)?;
                    match read_u8(r)? {
                        0 => {}
                        1 => {
                            let _stack = read_u32_track(r, nm)?;
                        }
                        t => return Err(format!("invalid stack_height Option tag {t}")),
                    }
                }
            }
            Ok(())
        }
        t => Err(format!("invalid inner_instructions Option tag {t}")),
    }
}

#[inline(always)]
fn skip_pubkey_or_string(r: &mut &[u8], nm: &mut bool) -> Result<(), String> {
    match read_u32_track(r, nm)? {
        0 => {
            let _ = read_cpk_track(r, nm)?;
            Ok(())
        }
        1 => {
            let _ = read_u32_track(r, nm)?;
            Ok(())
        }
        other => Err(format!("invalid PubkeyOrString variant {other}")),
    }
}

#[inline(always)]
fn skip_system_address(r: &mut &[u8], nm: &mut bool) -> Result<(), String> {
    match read_u32_track(r, nm)? {
        0 => skip_pubkey_or_string(r, nm),
        1 => {
            skip_pubkey_or_string(r, nm)?;
            match read_u8(r)? {
                0 => Ok(()),
                1 => skip_pubkey_or_string(r, nm),
                t => Err(format!("invalid SystemAddress base Option tag {t}")),
            }
        }
        other => Err(format!("invalid SystemAddress variant {other}")),
    }
}

#[inline(always)]
fn skip_nonce_action(r: &mut &[u8], nm: &mut bool) -> Result<(), String> {
    let a = read_u32_track(r, nm)?;
    if a <= 3 {
        Ok(())
    } else {
        Err(format!("invalid NonceAction variant {a}"))
    }
}

/// Zero-allocation skipper for `LogEvent::System(SystemProgramLog)` (all 23 variants `0..=22`).
#[inline]
fn skip_system_program_log(r: &mut &[u8], nm: &mut bool) -> Result<(), String> {
    match read_u32_track(r, nm)? {
        0 => {
            let v = read_u32_track(r, nm)?;
            if v == 0 {
                Ok(())
            } else {
                Err(format!("invalid SystemInstructionLog variant {v}"))
            }
        }
        1 | 13 => {
            let _ = read_cpk_track(r, nm)?;
            skip_pubkey_or_string(r, nm)
        }
        2 | 3 | 4 | 5 | 7 | 8 => skip_system_address(r, nm),
        6 | 12 => {
            let _ = read_u64_track(r, nm)?;
            let _ = read_u64_track(r, nm)?;
            Ok(())
        }
        9 => {
            let _ = read_u64_track(r, nm)?;
            Ok(())
        }
        10 | 14 | 15 => Ok(()),
        11 => {
            let _ = read_cpk_track(r, nm)?;
            Ok(())
        }
        16 => {
            let _ = read_u32_track(r, nm)?;
            Ok(())
        }
        17 | 18 | 19 | 20 => {
            skip_nonce_action(r, nm)?;
            skip_pubkey_or_string(r, nm)
        }
        21 => {
            skip_nonce_action(r, nm)?;
            let _ = read_u64_track(r, nm)?;
            let _ = read_u64_track(r, nm)?;
            Ok(())
        }
        22 => skip_nonce_action(r, nm),
        other => Err(format!("invalid SystemProgramLog variant {other}")),
    }
}

/// Zero-allocation, zero-collect Frame 3 log skipper for `count_v3_block_with_scratch`.
/// Fast-skips `System(0)` without Wincode heap deserialization and uses AVX2/SWAR
/// `skip_n_varints_mode` for `StringTable` and `DataTable`.
#[inline]
fn skip_logs_fast<const USE_AVX2: bool>(r: &mut &[u8]) -> Result<(), String> {
    let mut _nm = false;
    match read_u8(r)? {
        0 => Ok(()),
        1 => {
            let ev_count = read_seq_len_track::<LogEvent>(r, &mut _nm)?;
            for _ in 0..ev_count {
                let before = *r;
                let tag = read_u32_track(r, &mut _nm)?;
                match tag {
                    1 | 2 | 9 | 10 | 11 | 12 | 13 | 38 | 39 | 43 => {}
                    6 | 28 | 29 | 31 | 32 | 33 | 36 | 37 | 44 | 45 => {
                        skip_varint(r)?;
                    }
                    17 => {
                        skip_varint(r)?;
                        skip_varint(r)?;
                    }
                    3 | 4 | 15 | 18 | 19 | 24 | 25 | 26 | 27 | 40 | 41 | 42 => {
                        let _ = read_cpk_track(r, &mut _nm)?;
                    }
                    14 => {
                        let _ = read_cpk_track(r, &mut _nm)?;
                        let _ = read_u8(r)?;
                    }
                    16 => {
                        let _ = read_cpk_track(r, &mut _nm)?;
                        skip_varint(r)?;
                        skip_varint(r)?;
                    }
                    20 | 21 | 22 | 23 | 30 => {
                        let _ = read_cpk_track(r, &mut _nm)?;
                        skip_varint(r)?;
                    }
                    34 | 35 => {
                        let _ = read_opt_cpk_track(r, &mut _nm)?;
                    }
                    5 | 8 => {
                        if let Some(res) = try_skip_fast_program_log(r, &mut _nm) {
                            res?;
                            continue;
                        }
                        *r = before;
                        if <LogEvent as SchemaRead<StrictCfg>>::get(&mut *r).is_err() {
                            *r = before;
                            <LogEvent as SchemaRead<ReadCfg>>::get(&mut *r)
                                .map_err(|e| format!("decode LogEvent: {e}"))?;
                        }
                    }
                    7 => {
                        let _ = read_cpk_track(r, &mut _nm)?;
                        if let Some(res) = try_skip_fast_program_log(r, &mut _nm) {
                            res?;
                            continue;
                        }
                        *r = before;
                        if <LogEvent as SchemaRead<StrictCfg>>::get(&mut *r).is_err() {
                            *r = before;
                            <LogEvent as SchemaRead<ReadCfg>>::get(&mut *r)
                                .map_err(|e| format!("decode LogEvent: {e}"))?;
                        }
                    }
                    0 => {
                        skip_system_program_log(r, &mut _nm)?;
                    }
                    other => return Err(format!("invalid LogEvent discriminant {other}")),
                }
            }
            let str_lens = read_seq_len_track::<u32>(r, &mut _nm)?;
            skip_n_varints_mode::<USE_AVX2>(r, str_lens)?;
            let _str_bytes = read_byte_slice_track(r, &mut _nm)?;
            let arr_len = read_seq_len_track::<u32>(r, &mut _nm)?;
            skip_n_varints_mode::<USE_AVX2>(r, arr_len)?;
            let chunk_len = read_seq_len_track::<u32>(r, &mut _nm)?;
            skip_n_varints_mode::<USE_AVX2>(r, chunk_len)?;
            let _data_bytes = read_byte_slice_track(r, &mut _nm)?;
            Ok(())
        }
        t => Err(format!("invalid logs Option tag {t}")),
    }
}

#[inline]
pub(crate) fn skip_logs_with_callback(
    r: &mut &[u8],
    nm: &mut bool,
    rare_buf: &mut CompactLogStream,
    mut on_pk: impl FnMut(CompactPubkey) -> Result<(), String>,
) -> Result<(), String> {
    match read_u8(r)? {
        0 => Ok(()),
        1 => {
            let ev_count = read_seq_len_track::<LogEvent>(r, nm)?;
            rare_buf.events.clear();
            for _ in 0..ev_count {
                let before = *r;
                let tag = read_u32_track(r, nm)?;
                match tag {
                    1 | 2 | 9 | 10 | 11 | 12 | 13 | 38 | 39 | 43 => {}
                    6 | 28 | 29 | 31 | 32 | 33 | 36 | 37 | 44 | 45 => {
                        let _ = read_u32_track(r, nm)?;
                    }
                    17 => {
                        let _ = read_u32_track(r, nm)?;
                        let _ = read_u32_track(r, nm)?;
                    }
                    3 | 4 | 15 | 18 | 19 | 24 | 25 | 26 | 27 | 40 | 41 | 42 => {
                        on_pk(read_cpk_track(r, nm)?)?;
                    }
                    14 => {
                        let pk = read_cpk_track(r, nm)?;
                        let _depth = read_u8(r)?;
                        on_pk(pk)?;
                    }
                    16 => {
                        let pk = read_cpk_track(r, nm)?;
                        let _used = read_u32_track(r, nm)?;
                        let _limit = read_u32_track(r, nm)?;
                        on_pk(pk)?;
                    }
                    20 | 21 | 22 | 23 | 30 => {
                        let pk = read_cpk_track(r, nm)?;
                        let _v = read_u32_track(r, nm)?;
                        on_pk(pk)?;
                    }
                    34 | 35 => {
                        if let Some(pk) = read_opt_cpk_track(r, nm)? {
                            on_pk(pk)?;
                        }
                    }
                    5 | 8 => {
                        if let Some(res) = try_skip_fast_program_log(r, nm) {
                            res?;
                            continue;
                        }
                        *r = before;
                        let ev = match <LogEvent as SchemaRead<StrictCfg>>::get(&mut *r) {
                            Ok(e) => e,
                            Err(_) => {
                                *r = before;
                                *nm = true;
                                <LogEvent as SchemaRead<ReadCfg>>::get(&mut *r)
                                    .map_err(|e| format!("decode LogEvent: {e}"))?
                            }
                        };
                        rare_buf.events.push(ev);
                    }
                    7 => {
                        let pk = read_cpk_track(r, nm)?;
                        if let Some(res) = try_skip_fast_program_log(r, nm) {
                            res?;
                            on_pk(pk)?;
                            continue;
                        }
                        *r = before;
                        let ev = match <LogEvent as SchemaRead<StrictCfg>>::get(&mut *r) {
                            Ok(e) => e,
                            Err(_) => {
                                *r = before;
                                *nm = true;
                                <LogEvent as SchemaRead<ReadCfg>>::get(&mut *r)
                                    .map_err(|e| format!("decode LogEvent: {e}"))?
                            }
                        };
                        rare_buf.events.push(ev);
                    }
                    0 => {
                        *r = before;
                        let ev = match <LogEvent as SchemaRead<StrictCfg>>::get(&mut *r) {
                            Ok(e) => e,
                            Err(_) => {
                                *r = before;
                                *nm = true;
                                <LogEvent as SchemaRead<ReadCfg>>::get(&mut *r)
                                    .map_err(|e| format!("decode LogEvent: {e}"))?
                            }
                        };
                        rare_buf.events.push(ev);
                    }
                    other => return Err(format!("invalid LogEvent discriminant {other}")),
                }
            }
            if !rare_buf.events.is_empty() {
                rare_buf.try_for_each_pubkey::<String>(|pk| on_pk(pk))?;
            }
            let str_lens = read_seq_len_track::<u32>(r, nm)?;
            skip_n_varints_track(r, str_lens, nm)?;
            let _str_bytes = read_byte_slice_track(r, nm)?;
            let arr_len = read_seq_len_track::<u32>(r, nm)?;
            skip_n_varints_track(r, arr_len, nm)?;
            let chunk_len = read_seq_len_track::<u32>(r, nm)?;
            skip_n_varints_track(r, chunk_len, nm)?;
            let _data_bytes = read_byte_slice_track(r, nm)?;
            Ok(())
        }
        t => Err(format!("invalid logs Option tag {t}")),
    }
}

#[inline]
pub(crate) fn skip_rewards_with_callback(
    r: &mut &[u8],
    nm: &mut bool,
    mut on_pk: impl FnMut(CompactPubkey) -> Result<(), String>,
) -> Result<usize, String> {
    let count = read_seq_len_track::<CompactReward>(r, nm)?;
    for _ in 0..count {
        on_pk(read_cpk_track(r, nm)?)?;
        let _lamports = read_u64_track(r, nm)?;
        let _post_balance = read_u64_track(r, nm)?;
        let _reward_type = read_u32_track(r, nm)?;
        match read_u8(r)? {
            0 => {}
            1 => {
                let _ = read_u8(r)?;
            }
            2 => {
                let v = read_u32_track(r, nm)?;
                if v > u32::from(u16::MAX) {
                    return Err(format!("reward commission_bps overflow {v}"));
                }
            }
            3 => {
                let _ = read_u8(r)?;
                let v = read_u32_track(r, nm)?;
                if v > u32::from(u16::MAX) {
                    return Err(format!("reward commission_bps overflow {v}"));
                }
            }
            t => return Err(format!("invalid reward commission Option tag {t}")),
        }
    }
    Ok(count)
}

#[inline]
pub(crate) fn skip_logs(
    r: &mut &[u8],
    nm: &mut bool,
    remap: V3PubkeyRemap<'_>,
    mut collect_scratch: Option<&mut V3EncodeScratch>,
) -> Result<(), String> {
    match read_u8(r)? {
        0 => Ok(()),
        1 => {
            let ev_count = read_seq_len_track::<LogEvent>(r, nm)?;
            if let Some(sc) = collect_scratch.as_deref_mut() {
                sc.rare_log_stream.events.clear();
            }
            for _ in 0..ev_count {
                let before = *r;
                let tag = read_u32_track(r, nm)?;
                match tag {
                    // Unit variants (0 payload bytes)
                    1 | 2 | 9 | 10 | 11 | 12 | 13 | 38 | 39 | 43 => {}
                    // Single u32 (StrId / DataId / u32)
                    6 | 28 | 29 | 31 | 32 | 33 | 36 | 37 | 44 | 45 => {
                        let _ = read_u32_track(r, nm)?;
                    }
                    // Two u32s (BpfConsumed)
                    17 => {
                        let _ = read_u32_track(r, nm)?;
                        let _ = read_u32_track(r, nm)?;
                    }
                    // Single CompactPubkey
                    3 | 4 | 15 | 18 | 19 | 24 | 25 | 26 | 27 | 40 | 41 | 42 => {
                        let pk = read_cpk_track(r, nm)?;
                        if let Some(sc) = collect_scratch.as_deref_mut() {
                            sc.insert_pk_remapped(pk, remap)?;
                        }
                    }
                    // Invoke { program, depth: u8 }
                    14 => {
                        let pk = read_cpk_track(r, nm)?;
                        let _depth = read_u8(r)?;
                        if let Some(sc) = collect_scratch.as_deref_mut() {
                            sc.insert_pk_remapped(pk, remap)?;
                        }
                    }
                    // Consumed { program, used: u32, limit: u32 }
                    16 => {
                        let pk = read_cpk_track(r, nm)?;
                        let _used = read_u32_track(r, nm)?;
                        let _limit = read_u32_track(r, nm)?;
                        if let Some(sc) = collect_scratch.as_deref_mut() {
                            sc.insert_pk_remapped(pk, remap)?;
                        }
                    }
                    // CompactPubkey + u32 (Failure, BpfFailure, CustomProgramError, Return)
                    20 | 21 | 22 | 23 | 30 => {
                        let pk = read_cpk_track(r, nm)?;
                        let _v = read_u32_track(r, nm)?;
                        if let Some(sc) = collect_scratch.as_deref_mut() {
                            sc.insert_pk_remapped(pk, remap)?;
                        }
                    }
                    // Option<CompactPubkey> (ProgramNotDeployed, ProgramNotCached)
                    34 | 35 => {
                        if let Some(pk) = read_opt_cpk_track(r, nm)?
                            && let Some(sc) = collect_scratch.as_deref_mut()
                        {
                            sc.insert_pk_remapped(pk, remap)?;
                        }
                    }
                    // ProgramLog (5) & ProgramPlainLog (8): zero-alloc fast path for common zero-pubkey variants!
                    5 | 8 => {
                        if let Some(res) = try_skip_fast_program_log(r, nm) {
                            res?;
                            continue;
                        }
                        *r = before;
                        let ev = match <LogEvent as SchemaRead<StrictCfg>>::get(&mut *r) {
                            Ok(e) => e,
                            Err(_) => {
                                *r = before;
                                *nm = true;
                                <LogEvent as SchemaRead<ReadCfg>>::get(&mut *r)
                                    .map_err(|e| format!("decode LogEvent: {e}"))?
                            }
                        };
                        if let Some(sc) = collect_scratch.as_deref_mut() {
                            sc.rare_log_stream.events.push(ev);
                        }
                    }
                    // ProgramIdLog (7): collect program + zero-alloc fast path for common zero-pubkey ProgramLog!
                    7 => {
                        let pk = read_cpk_track(r, nm)?;
                        if let Some(res) = try_skip_fast_program_log(r, nm) {
                            res?;
                            if let Some(sc) = collect_scratch.as_deref_mut() {
                                sc.insert_pk_remapped(pk, remap)?;
                            }
                            continue;
                        }
                        *r = before;
                        let ev = match <LogEvent as SchemaRead<StrictCfg>>::get(&mut *r) {
                            Ok(e) => e,
                            Err(_) => {
                                *r = before;
                                *nm = true;
                                <LogEvent as SchemaRead<ReadCfg>>::get(&mut *r)
                                    .map_err(|e| format!("decode LogEvent: {e}"))?
                            }
                        };
                        if let Some(sc) = collect_scratch.as_deref_mut() {
                            sc.rare_log_stream.events.push(ev);
                        }
                    }
                    // Rich sub-enum: System (0)
                    0 => {
                        *r = before;
                        let ev = match <LogEvent as SchemaRead<StrictCfg>>::get(&mut *r) {
                            Ok(e) => e,
                            Err(_) => {
                                *r = before;
                                *nm = true;
                                <LogEvent as SchemaRead<ReadCfg>>::get(&mut *r)
                                    .map_err(|e| format!("decode LogEvent: {e}"))?
                            }
                        };
                        if let Some(sc) = collect_scratch.as_deref_mut() {
                            sc.rare_log_stream.events.push(ev);
                        }
                    }
                    other => return Err(format!("invalid LogEvent discriminant {other}")),
                }
            }
            if let Some(sc) = collect_scratch.as_deref_mut()
                && !sc.rare_log_stream.events.is_empty()
            {
                let id_map = &mut sc.id_to_local;
                let pk_ids = &mut sc.frame0.block_pubkey_ids;
                let raw_map = &mut sc.raw_to_local;
                let pk_raws = &mut sc.frame0.block_pubkey_raws;
                sc.rare_log_stream.try_for_each_pubkey::<String>(|pk| {
                    let pk = remap.remap(pk)?;
                    match pk {
                        CompactPubkey::Id(id) => {
                            if id_map.insert_if_vacant(id, 0) {
                                pk_ids.push(id);
                            }
                        }
                        CompactPubkey::Raw(raw) => {
                            if let Entry::Vacant(e) = raw_map.entry(raw) {
                                e.insert(0);
                                pk_raws.push(raw);
                            }
                        }
                    }
                    Ok(())
                })?;
            }

            // Skip StringTable { lengths: Vec<u32>, bytes: Vec<u8> }
            let str_lens = read_seq_len_track::<u32>(r, nm)?;
            skip_n_varints_track(r, str_lens, nm)?;
            let _str_bytes = read_byte_slice_track(r, nm)?;
            // Skip DataTable { arrays: Vec<DataArray(u32)>, chunk_lengths: Vec<u32>, bytes: Vec<u8> }
            let arr_len = read_seq_len_track::<u32>(r, nm)?;
            skip_n_varints_track(r, arr_len, nm)?;
            let chunk_len = read_seq_len_track::<u32>(r, nm)?;
            skip_n_varints_track(r, chunk_len, nm)?;
            let _data_bytes = read_byte_slice_track(r, nm)?;
            Ok(())
        }
        t => Err(format!("invalid logs Option tag {t}")),
    }
}

#[inline]
pub(crate) fn skip_rewards(
    r: &mut &[u8],
    nm: &mut bool,
    remap: V3PubkeyRemap<'_>,
    mut collect_scratch: Option<&mut V3EncodeScratch>,
) -> Result<usize, String> {
    let count = read_seq_len_track::<CompactReward>(r, nm)?;
    for _ in 0..count {
        let pk = read_cpk_track(r, nm)?;
        if let Some(sc) = collect_scratch.as_deref_mut() {
            sc.insert_pk_remapped(pk, remap)?;
        }
        let _lamports = read_u64_track(r, nm)?;
        let _post_balance = read_u64_track(r, nm)?;
        let _reward_type = read_u32_track(r, nm)?;
        match read_u8(r)? {
            0 => {}
            1 => {
                let _ = read_u8(r)?;
            }
            2 => {
                let v = read_u32_track(r, nm)?;
                if v > u32::from(u16::MAX) {
                    return Err(format!("reward commission_bps overflow {v}"));
                }
            }
            3 => {
                let _ = read_u8(r)?;
                let v = read_u32_track(r, nm)?;
                if v > u32::from(u16::MAX) {
                    return Err(format!("reward commission_bps overflow {v}"));
                }
            }
            t => return Err(format!("invalid reward commission Option tag {t}")),
        }
    }
    Ok(count)
}

/// Reusable zero-allocation scratch for [`scan_v2_blob_pubkeys_ordered`].
#[derive(Default)]
pub struct V3KeyScanScratch {
    tx_rows_buf: Vec<ArchiveV2HotTxRow>,
}

/// Zero-allocation ordered pubkey scanner for an uncompressed V2 hot block blob.
///
/// Visits every pubkey in exact canonical block order (`header.rewards`, then per-tx
/// message keys, V0 ALT keys, metadata logs, token balances, tx rewards, loaded addresses,
/// and return data), passing `eligible: bool` matching `ArchiveV2WireReferenceClass::Eligible`
/// (`false` for `header.rewards` and metadata `logs`, `true` for all other fields).
pub fn scan_v2_blob_pubkeys_ordered(
    v2_uncompressed: &[u8],
    scratch: &mut V3KeyScanScratch,
    on_pk: impl FnMut(CompactPubkey, bool) -> Result<(), String>,
) -> Result<(), String> {
    scan_v2_blob_pubkeys_ordered_with_prescan(v2_uncompressed, scratch, None, on_pk)
}

/// Zero-allocation ordered pubkey scanner that optionally populates `prescan` (`tx_meta_spans`
/// and `block_cpi_prog_idxs`) in the same pass so Stage 3 can encode directly via
/// [`encode_v3_frames_from_prescanned_v2_blob_into_scratch`] without re-running Pass A.
pub fn scan_v2_blob_pubkeys_ordered_with_prescan(
    v2_uncompressed: &[u8],
    scratch: &mut V3KeyScanScratch,
    prescan: Option<&mut V3BlockPrescan>,
    on_pk: impl FnMut(CompactPubkey, bool) -> Result<(), String>,
) -> Result<(), String> {
    match deserialize_archive_v2_hot_block_blob_borrowed_current(v2_uncompressed) {
        Ok(borrowed) => scan_pubkeys_ordered_inner(
            &borrowed.header,
            borrowed.tx_count,
            borrowed.tx_rows(),
            borrowed.message_bytes,
            borrowed.metadata_bytes,
            scratch,
            prescan,
            on_pk,
        ),
        Err(_) => {
            let owned = deserialize_archive_v2_hot_block_blob(v2_uncompressed)
                .map_err(|e| format!("decode V2 source hot block for key scan: {e}"))?;
            scan_pubkeys_ordered_inner(
                &owned.header,
                owned.tx_count,
                owned.tx_rows.iter().copied(),
                &owned.message_bytes,
                &owned.metadata_bytes,
                scratch,
                prescan,
                on_pk,
            )
        }
    }
}

/// Zero-allocation ordered pubkey scanner for a decoded `ArchiveV2HotBlockBlob`.
pub fn scan_hot_block_pubkeys_ordered(
    block: &ArchiveV2HotBlockBlob,
    scratch: &mut V3KeyScanScratch,
    on_pk: impl FnMut(CompactPubkey, bool) -> Result<(), String>,
) -> Result<(), String> {
    scan_pubkeys_ordered_inner(
        &block.header,
        block.tx_count,
        block.tx_rows.iter().copied(),
        &block.message_bytes,
        &block.metadata_bytes,
        scratch,
        None,
        on_pk,
    )
}

#[allow(clippy::too_many_arguments)]
fn scan_pubkeys_ordered_inner(
    header: &ArchiveV2HotBlockHeader,
    tx_count: u32,
    tx_rows: impl ExactSizeIterator<Item = ArchiveV2HotTxRow>,
    message_bytes: &[u8],
    metadata_bytes: &[u8],
    scratch: &mut V3KeyScanScratch,
    mut prescan: Option<&mut V3BlockPrescan>,
    mut on_pk: impl FnMut(CompactPubkey, bool) -> Result<(), String>,
) -> Result<(), String> {
    let tx_count_usize = tx_count as usize;
    if tx_rows.len() != tx_count_usize {
        return Err(format!(
            "tx_rows len {} != tx_count {}",
            tx_rows.len(),
            tx_count
        ));
    }
    scratch.tx_rows_buf.clear();
    scratch.tx_rows_buf.extend(tx_rows);
    if let Some(ps) = prescan.as_deref_mut() {
        ps.clear();
        ps.tx_meta_spans
            .resize(tx_count_usize, TxMetaPassASpan::default());
    }

    if let Some(rw) = &header.rewards {
        if let Some(ps) = prescan.as_deref_mut() {
            if rw.decoded.len() > 8 {
                ps.large_rewards = true;
            } else {
                for r in &rw.decoded {
                    let len = usize::from(ps.small_reward_len);
                    if !ps.small_reward_pks[..len]
                        .iter()
                        .any(|&(p, _)| p == r.pubkey)
                    {
                        ps.small_reward_pks[len] = (r.pubkey, false);
                        ps.small_reward_len += 1;
                    }
                }
            }
        }
        for r in &rw.decoded {
            on_pk(r.pubkey, false)?;
        }
    }

    let track_small_rew = prescan
        .as_deref()
        .is_some_and(|ps| !ps.large_rewards && ps.small_reward_len > 0);
    let mut small_rew_buf = [(CompactPubkey::Id(0), false); 8];
    let small_rew_len = if let Some(ps) = prescan.as_deref()
        && track_small_rew
    {
        small_rew_buf = ps.small_reward_pks;
        usize::from(ps.small_reward_len)
    } else {
        0
    };
    let mut on_tx_pk = |pk: CompactPubkey, elig: bool| -> Result<(), String> {
        if small_rew_len > 0 {
            for slot in &mut small_rew_buf[..small_rew_len] {
                if slot.0 == pk {
                    slot.1 = true;
                }
            }
        }
        on_pk(pk, elig)
    };

    for ti in 0..scratch.tx_rows_buf.len() {
        let row = scratch.tx_rows_buf[ti];
        if (row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) != 0 {
            return Err(format!("tx {ti} has TX_RAW_FALLBACK"));
        }
        let m_start = row.message_offset as usize;
        let m_end = m_start + row.message_len as usize;
        let mslice = message_bytes
            .get(m_start..m_end)
            .ok_or_else(|| format!("tx {ti} message slice out of bounds"))?;
        scan_message_pubkeys_ordered(mslice, &mut on_tx_pk)
            .map_err(|e| format!("scan tx {ti} message pubkeys: {e}"))?;

        if (row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0 {
            if (row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK) != 0 {
                return Err(format!("tx {ti} has METADATA_RAW_FALLBACK"));
            }
            let d_start = row.metadata_offset as usize;
            let d_end = d_start + row.metadata_len as usize;
            let dslice = metadata_bytes
                .get(d_start..d_end)
                .ok_or_else(|| format!("tx {ti} metadata slice out of bounds"))?;
            let span = scan_meta_pubkeys_ordered(
                dslice,
                &mut on_tx_pk,
                prescan.as_deref_mut().map(|ps| &mut ps.block_cpi_prog_idxs),
            )
            .map_err(|e| format!("scan tx {ti} metadata pubkeys: {e}"))?;
            if let Some(ps) = prescan.as_deref_mut() {
                ps.tx_meta_spans[ti] = span;
            }
        }
    }
    if small_rew_len > 0
        && let Some(ps) = prescan.as_deref_mut()
    {
        ps.small_reward_pks = small_rew_buf;
    }
    Ok(())
}

fn scan_message_pubkeys_ordered(
    mslice: &[u8],
    on_pk: &mut impl FnMut(CompactPubkey, bool) -> Result<(), String>,
) -> Result<(), String> {
    if mslice.len() > MAX_RECORD_BYTES {
        return Err("message exceeds MAX_RECORD_BYTES".to_string());
    }
    let mut r = mslice;
    let mut _nm = false;
    let variant = read_u32_track(&mut r, &mut _nm)?;
    let _header = read_message_header(&mut r)?;
    if variant == 2 {
        let _ = <CompactTransactionConfig as SchemaRead<ReadCfg>>::get(&mut r)
            .map_err(|e| format!("decode V1 config: {e}"))?;
    } else if variant > 2 {
        return Err(format!("invalid message variant {variant}"));
    }
    let key_count = read_seq_len_track::<CompactPubkey>(&mut r, &mut _nm)?;
    for _ in 0..key_count {
        let k = read_cpk_track(&mut r, &mut _nm)?;
        on_pk(k, true)?;
    }
    if variant != 1 {
        return Ok(());
    }
    match read_u32_track(&mut r, &mut _nm)? {
        0 => {
            let _ = read_i32_track(&mut r, &mut _nm)?;
        }
        1 => {
            let _ = read_fixed32(&mut r)?;
        }
        other => return Err(format!("invalid recent_blockhash variant {other}")),
    }
    let ix_count = read_seq_len_track::<u8>(&mut r, &mut _nm)?;
    for _ in 0..ix_count {
        let _prog = read_u8(&mut r)?;
        let _accts = read_byte_slice_track(&mut r, &mut _nm)?;
        let data_tag = read_u32_track(&mut r, &mut _nm)?;
        match data_tag {
            0 | 1 | 2 => {
                let _raw = read_byte_slice_track(&mut r, &mut _nm)?;
            }
            3 => skip_compute_budget(&mut r, &mut _nm)?,
            4 => skip_system_instruction(&mut r, &mut _nm)?,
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
            other => return Err(format!("invalid instruction data variant {other}")),
        }
    }
    let lookup_count = read_seq_len_track::<CompactPubkey>(&mut r, &mut _nm)?;
    for _ in 0..lookup_count {
        let ak = read_cpk_track(&mut r, &mut _nm)?;
        on_pk(ak, true)?;
        let _w = read_byte_slice_track(&mut r, &mut _nm)?;
        let _r = read_byte_slice_track(&mut r, &mut _nm)?;
    }
    Ok(())
}

fn scan_meta_pubkeys_ordered(
    dslice: &[u8],
    on_pk: &mut impl FnMut(CompactPubkey, bool) -> Result<(), String>,
    mut cpi_prog_idxs_out: Option<&mut Vec<u32>>,
) -> Result<TxMetaPassASpan, String> {
    if dslice.len() > MAX_RECORD_BYTES {
        return Err("metadata exceeds MAX_RECORD_BYTES".to_string());
    }
    let mut r = dslice;
    let mut _nm = false;

    match read_u8(&mut r)? {
        0 => {}
        1 => skip_compact_tx_error(&mut r, &mut _nm)?,
        t => return Err(format!("invalid err Option tag {t}")),
    }
    skip_varint(&mut r)?;
    let pre_len = read_seq_len_track::<u64>(&mut r, &mut _nm)?;
    skip_n_varints(&mut r, pre_len)?;
    let post_len = read_seq_len_track::<u64>(&mut r, &mut _nm)?;
    skip_n_varints(&mut r, post_len)?;
    let cpi_start = cpi_prog_idxs_out
        .as_deref()
        .map_or(0u32, |v| v.len() as u32);
    let mut inner_nm = false;
    skip_inner_instructions(&mut r, &mut inner_nm, cpi_prog_idxs_out.as_deref_mut())?;
    let cpi_end = cpi_prog_idxs_out
        .as_deref()
        .map_or(0u32, |v| v.len() as u32);
    let inner_end = (dslice.len() - r.len()) as u32;

    // Logs (excluded from eligible count, visited in exact event order; track `logs_nm` + `logs_end` identically to `collect_meta_pks`)
    let mut logs_nm = false;
    match read_u8(&mut r)? {
        0 => {}
        1 => {
            let ev_count = read_seq_len_track::<LogEvent>(&mut r, &mut logs_nm)?;
            for _ in 0..ev_count {
                let before = r;
                let tag = read_u32_track(&mut r, &mut logs_nm)?;
                match tag {
                    1 | 2 | 9 | 10 | 11 | 12 | 13 | 38 | 39 | 43 => {}
                    6 | 28 | 29 | 31 | 32 | 33 | 36 | 37 | 44 | 45 => {
                        let _ = read_u32_track(&mut r, &mut logs_nm)?;
                    }
                    17 => {
                        let _ = read_u32_track(&mut r, &mut logs_nm)?;
                        let _ = read_u32_track(&mut r, &mut logs_nm)?;
                    }
                    3 | 4 | 15 | 18 | 19 | 24 | 25 | 26 | 27 | 40 | 41 | 42 => {
                        let pk = read_cpk_track(&mut r, &mut logs_nm)?;
                        on_pk(pk, false)?;
                    }
                    14 => {
                        let pk = read_cpk_track(&mut r, &mut logs_nm)?;
                        let _depth = read_u8(&mut r)?;
                        on_pk(pk, false)?;
                    }
                    16 => {
                        let pk = read_cpk_track(&mut r, &mut logs_nm)?;
                        let _used = read_u32_track(&mut r, &mut logs_nm)?;
                        let _limit = read_u32_track(&mut r, &mut logs_nm)?;
                        on_pk(pk, false)?;
                    }
                    20 | 21 | 22 | 23 | 30 => {
                        let pk = read_cpk_track(&mut r, &mut logs_nm)?;
                        let _v = read_u32_track(&mut r, &mut logs_nm)?;
                        on_pk(pk, false)?;
                    }
                    34 | 35 => {
                        if let Some(pk) = read_opt_cpk_track(&mut r, &mut logs_nm)? {
                            on_pk(pk, false)?;
                        }
                    }
                    5 | 8 => {
                        if let Some(res) = try_skip_fast_program_log(&mut r, &mut logs_nm) {
                            res?;
                            continue;
                        }
                        r = before;
                        let mut ev = match <LogEvent as SchemaRead<StrictCfg>>::get(&mut r) {
                            Ok(e) => e,
                            Err(_) => {
                                r = before;
                                logs_nm = true;
                                <LogEvent as SchemaRead<ReadCfg>>::get(&mut r)
                                    .map_err(|e| format!("decode LogEvent: {e}"))?
                            }
                        };
                        ev.try_map_pubkeys_in_place(&mut |pk| {
                            on_pk(pk, false)?;
                            Ok::<CompactPubkey, String>(pk)
                        })?;
                    }
                    7 => {
                        let pk = read_cpk_track(&mut r, &mut logs_nm)?;
                        if let Some(res) = try_skip_fast_program_log(&mut r, &mut logs_nm) {
                            res?;
                            on_pk(pk, false)?;
                            continue;
                        }
                        r = before;
                        let mut ev = match <LogEvent as SchemaRead<StrictCfg>>::get(&mut r) {
                            Ok(e) => e,
                            Err(_) => {
                                r = before;
                                logs_nm = true;
                                <LogEvent as SchemaRead<ReadCfg>>::get(&mut r)
                                    .map_err(|e| format!("decode LogEvent: {e}"))?
                            }
                        };
                        ev.try_map_pubkeys_in_place(&mut |pk| {
                            on_pk(pk, false)?;
                            Ok::<CompactPubkey, String>(pk)
                        })?;
                    }
                    0 => {
                        r = before;
                        let mut ev = match <LogEvent as SchemaRead<StrictCfg>>::get(&mut r) {
                            Ok(e) => e,
                            Err(_) => {
                                r = before;
                                logs_nm = true;
                                <LogEvent as SchemaRead<ReadCfg>>::get(&mut r)
                                    .map_err(|e| format!("decode LogEvent: {e}"))?
                            }
                        };
                        ev.try_map_pubkeys_in_place(&mut |pk| {
                            on_pk(pk, false)?;
                            Ok::<CompactPubkey, String>(pk)
                        })?;
                    }
                    other => return Err(format!("invalid LogEvent discriminant {other}")),
                }
            }
            let str_lens = read_seq_len_track::<u32>(&mut r, &mut logs_nm)?;
            skip_n_varints_track(&mut r, str_lens, &mut logs_nm)?;
            let _str_bytes = read_byte_slice_track(&mut r, &mut logs_nm)?;
            let arr_len = read_seq_len_track::<u32>(&mut r, &mut logs_nm)?;
            skip_n_varints_track(&mut r, arr_len, &mut logs_nm)?;
            let chunk_len = read_seq_len_track::<u32>(&mut r, &mut logs_nm)?;
            skip_n_varints_track(&mut r, chunk_len, &mut logs_nm)?;
            let _data_bytes = read_byte_slice_track(&mut r, &mut logs_nm)?;
        }
        t => return Err(format!("invalid logs Option tag {t}")),
    }
    let logs_end = (dslice.len() - r.len()) as u32;

    // Pre & post token balances (eligible)
    for _ in 0..2 {
        let tb_len = read_seq_len_track::<CompactTokenBalance>(&mut r, &mut _nm)?;
        for _ in 0..tb_len {
            let tb = read_token_balance_track(&mut r, &mut _nm)?;
            if let Some(m) = tb.mint {
                on_pk(m, true)?;
            }
            if let Some(o) = tb.owner {
                on_pk(o, true)?;
            }
            if let Some(p) = tb.program_id {
                on_pk(p, true)?;
            }
        }
    }
    // Tx rewards (eligible)
    let rw_count = read_seq_len_track::<CompactReward>(&mut r, &mut _nm)?;
    for _ in 0..rw_count {
        let pk = read_cpk_track(&mut r, &mut _nm)?;
        on_pk(pk, true)?;
        let _lamports = read_u64_track(&mut r, &mut _nm)?;
        let _post_balance = read_u64_track(&mut r, &mut _nm)?;
        let _reward_type = read_u32_track(&mut r, &mut _nm)?;
        match read_u8(&mut r)? {
            0 => {}
            1 => {
                let _ = read_u8(&mut r)?;
            }
            2 => {
                let v = read_u32_track(&mut r, &mut _nm)?;
                if v > u32::from(u16::MAX) {
                    return Err(format!("reward commission_bps overflow {v}"));
                }
            }
            3 => {
                let _ = read_u8(&mut r)?;
                let v = read_u32_track(&mut r, &mut _nm)?;
                if v > u32::from(u16::MAX) {
                    return Err(format!("reward commission_bps overflow {v}"));
                }
            }
            t => return Err(format!("invalid reward commission Option tag {t}")),
        }
    }
    // Loaded addresses (eligible)
    for _ in 0..2 {
        let l_len = read_seq_len_track::<CompactPubkey>(&mut r, &mut _nm)?;
        for _ in 0..l_len {
            let k = read_cpk_track(&mut r, &mut _nm)?;
            on_pk(k, true)?;
        }
    }
    // Return data (eligible)
    match read_u8(&mut r)? {
        0 => {}
        1 => {
            let pid = read_cpk_track(&mut r, &mut _nm)?;
            on_pk(pid, true)?;
            let _data = read_byte_slice_track(&mut r, &mut _nm)?;
        }
        t => return Err(format!("invalid return_data Option tag {t}")),
    }
    // Validate trailing CU / cost_units
    match read_u8(&mut r)? {
        0 => {}
        1 => {
            let _ = read_u64_track(&mut r, &mut _nm)?;
        }
        t => return Err(format!("invalid compute_units Option tag {t}")),
    }
    match read_u8(&mut r)? {
        0 => {}
        1 => {
            let _ = read_u64_track(&mut r, &mut _nm)?;
        }
        t => return Err(format!("invalid cost_units Option tag {t}")),
    }
    if !r.is_empty() {
        return Err(format!("trailing {} bytes in CompactMetaV1", r.len()));
    }
    Ok(TxMetaPassASpan {
        inner_end,
        logs_end,
        cpi_start,
        cpi_end,
        inner_nm,
        logs_nm,
    })
}

#[inline]
pub(crate) fn read_message_header(r: &mut &[u8]) -> Result<CompactMessageHeader, String> {
    let h = read_slice(r, 3)?;
    Ok(CompactMessageHeader {
        num_required_signatures: h[0],
        num_readonly_signed_accounts: h[1],
        num_readonly_unsigned_accounts: h[2],
    })
}

#[inline]
pub(crate) fn read_vote_hash_ref(
    r: &mut &[u8],
    nm: &mut bool,
) -> Result<ArchiveV2VoteHashRef, String> {
    match read_u32_track(r, nm)? {
        0 => Ok(ArchiveV2VoteHashRef::Zero),
        1 => Ok(ArchiveV2VoteHashRef::Block(read_u32_track(r, nm)?)),
        2 => Ok(ArchiveV2VoteHashRef::Raw(read_fixed32(r)?)),
        other => Err(format!("invalid vote hash ref variant {other}")),
    }
}

#[inline]
pub(crate) fn skip_vote_state_update(
    r: &mut &[u8],
    nm: &mut bool,
) -> Result<ArchiveV2VoteHashRef, String> {
    match read_u8(r)? {
        0 => {}
        1 => {
            let _ = read_u64_track(r, nm)?;
        }
        t => return Err(format!("invalid vote root Option tag {t}")),
    }
    let lockout_count = read_seq_len_track::<u64>(r, nm)?;
    for _ in 0..lockout_count {
        let _ = read_u64_track(r, nm)?;
        let _ = read_u8(r)?;
    }
    let hash = read_vote_hash_ref(r, nm)?;
    match read_u8(r)? {
        0 => {}
        1 => {
            let _ = read_u64_track(r, nm)?;
        }
        t => return Err(format!("invalid vote timestamp Option tag {t}")),
    }
    Ok(hash)
}

#[inline]
fn skip_compute_budget(r: &mut &[u8], nm: &mut bool) -> Result<(), String> {
    let mut _lim = None;
    let mut _price = None;
    scan_compute_budget_for_predict(r, nm, &mut _lim, &mut _price)
}

#[inline]
fn scan_compute_budget_for_predict(
    r: &mut &[u8],
    nm: &mut bool,
    explicit_cu_limit: &mut Option<u32>,
    cu_price: &mut Option<u64>,
) -> Result<(), String> {
    match read_u32_track(r, nm)? {
        0 => Ok(()),
        1 | 4 => {
            let _ = read_u32_track(r, nm)?;
            Ok(())
        }
        2 => {
            *explicit_cu_limit = Some(read_u32_track(r, nm)?);
            Ok(())
        }
        3 => {
            *cu_price = Some(read_u64_track(r, nm)?);
            Ok(())
        }
        other => Err(format!("invalid compute budget variant {other}")),
    }
}

#[inline]
pub(crate) fn skip_system_instruction(r: &mut &[u8], nm: &mut bool) -> Result<(), String> {
    match read_u32_track(r, nm)? {
        0 | 13 => {
            let _ = read_u64_track(r, nm)?;
            let _ = read_u64_track(r, nm)?;
            let _ = read_fixed32(r)?;
        }
        1 | 6 | 7 => {
            let _ = read_fixed32(r)?;
        }
        2 | 5 | 8 => {
            let _ = read_u64_track(r, nm)?;
        }
        3 => {
            let _ = read_fixed32(r)?;
            let s = read_byte_slice_track(r, nm)?;
            std::str::from_utf8(s).map_err(|e| format!("invalid system seed utf8: {e}"))?;
            let _ = read_u64_track(r, nm)?;
            let _ = read_u64_track(r, nm)?;
            let _ = read_fixed32(r)?;
        }
        4 | 12 => {}
        9 => {
            let _ = read_fixed32(r)?;
            let s = read_byte_slice_track(r, nm)?;
            std::str::from_utf8(s).map_err(|e| format!("invalid system seed utf8: {e}"))?;
            let _ = read_u64_track(r, nm)?;
            let _ = read_fixed32(r)?;
        }
        10 => {
            let _ = read_fixed32(r)?;
            let s = read_byte_slice_track(r, nm)?;
            std::str::from_utf8(s).map_err(|e| format!("invalid system seed utf8: {e}"))?;
            let _ = read_fixed32(r)?;
        }
        11 => {
            let _ = read_u64_track(r, nm)?;
            let s = read_byte_slice_track(r, nm)?;
            std::str::from_utf8(s).map_err(|e| format!("invalid system seed utf8: {e}"))?;
            let _ = read_fixed32(r)?;
        }
        other => return Err(format!("invalid system instruction variant {other}")),
    }
    Ok(())
}

#[inline(always)]
pub(crate) fn read_token_balance_track(
    r: &mut &[u8],
    nm: &mut bool,
) -> Result<CompactTokenBalance, String> {
    let account_index = read_u32_track(r, nm)?;
    let mint = read_opt_cpk_track(r, nm)?;
    let owner = read_opt_cpk_track(r, nm)?;
    let program_id = read_opt_cpk_track(r, nm)?;
    let amount = read_u64_track(r, nm)?;
    let decimals = read_u8(r)?;
    Ok(CompactTokenBalance {
        account_index,
        mint,
        owner,
        program_id,
        amount,
        decimals,
    })
}

#[inline(always)]
pub(crate) fn record_vote_ref(hash: ArchiveV2VoteHashRef, bit: u8, out: &mut FastMap<u32, u8>) {
    if let ArchiveV2VoteHashRef::Block(b) = hash {
        *out.entry(b).or_insert(0) |= bit;
    }
}

// ---- Internal State & Wire Helpers ----

#[derive(Clone, Copy)]
pub(crate) struct TokenAcctState {
    pub(crate) mint: Option<CompactPubkey>,
    pub(crate) owner: Option<CompactPubkey>,
    pub(crate) program_id: Option<CompactPubkey>,
    pub(crate) decimals: u8,
    pub(crate) amount: u64,
}

impl TokenAcctState {
    pub(crate) const EMPTY: Self = Self {
        mint: None,
        owner: None,
        program_id: None,
        decimals: 0,
        amount: 0,
    };

    #[inline(always)]
    pub(crate) fn from_tb(tb: &CompactTokenBalance) -> Self {
        Self {
            mint: tb.mint,
            owner: tb.owner,
            program_id: tb.program_id,
            decimals: tb.decimals,
            amount: tb.amount,
        }
    }
}

#[inline(always)]
fn cpk_key(pk: CompactPubkey) -> PkKey {
    match pk {
        CompactPubkey::Id(id) => (id, [0u8; 32]),
        CompactPubkey::Raw(r) => (0, r),
    }
}

#[inline(always)]
pub(crate) fn get_or_insert_mint(
    mint: CompactPubkey,
    program_id: Option<CompactPubkey>,
    decimals: u8,
    fast_map: &mut FastMap<(u32, u32, u8), u32>,
    raw_map: &mut HashMap<MintKey, u32>,
    block_mints: &mut Vec<CompactBlockMint>,
) -> u32 {
    if let CompactPubkey::Id(mid) = mint {
        let pid_opt = match program_id {
            None => Some(0u32),
            Some(CompactPubkey::Id(pid)) => Some(pid),
            Some(CompactPubkey::Raw(_)) => None,
        };
        if let Some(pid) = pid_opt {
            return *fast_map.entry((mid, pid, decimals)).or_insert_with(|| {
                let id = block_mints.len() as u32;
                block_mints.push(CompactBlockMint {
                    mint,
                    program_id,
                    decimals,
                });
                id
            });
        }
    }
    let mk: MintKey = (cpk_key(mint), program_id.map(cpk_key), decimals);
    *raw_map.entry(mk).or_insert_with(|| {
        let id = block_mints.len() as u32;
        block_mints.push(CompactBlockMint {
            mint,
            program_id,
            decimals,
        });
        id
    })
}

#[inline(always)]
pub(crate) fn tb_same_meta(a: &CompactTokenBalance, b: &CompactTokenBalance) -> bool {
    a.decimals == b.decimals
        && a.mint == b.mint
        && a.owner == b.owner
        && a.program_id == b.program_id
}

#[inline(always)]
pub(crate) fn tb_matches_state(tb: &CompactTokenBalance, st: &TokenAcctState) -> bool {
    tb.decimals == st.decimals
        && tb.mint == st.mint
        && tb.owner == st.owner
        && tb.program_id == st.program_id
}

#[inline]
pub(crate) fn write_tok_override(
    out: &mut Vec<u8>,
    pre: Option<&CompactTokenBalance>,
    post: Option<&CompactTokenBalance>,
) {
    out.push(if pre.is_some() { 1 } else { 0 } | if post.is_some() { 2 } else { 0 });
    for side in [pre, post].into_iter().flatten() {
        write_opt_cpk(out, side.mint);
        write_opt_cpk(out, side.owner);
        write_opt_cpk(out, side.program_id);
        out.push(side.decimals);
        write_u64(out, side.amount);
    }
}

#[inline]
pub(crate) fn write_token_balance_wire(out: &mut Vec<u8>, account_index: u32, st: &TokenAcctState) {
    write_u32(out, account_index);
    write_opt_cpk(out, st.mint);
    write_opt_cpk(out, st.owner);
    write_opt_cpk(out, st.program_id);
    write_u64(out, st.amount);
    out.push(st.decimals);
}

#[inline]
pub(crate) fn write_u64_vec(out: &mut Vec<u8>, vals: &[u64]) {
    write_u32(out, vals.len() as u32);
    for &v in vals {
        write_u64(out, v);
    }
}

#[inline]
pub(crate) fn write_cpk_vec(out: &mut Vec<u8>, vals: &[CompactPubkey]) {
    write_u32(out, vals.len() as u32);
    for &pk in vals {
        write_cpk(out, pk);
    }
}

#[inline]
pub(crate) fn write_tb_vec(out: &mut Vec<u8>, vals: &[CompactTokenBalance]) {
    write_u32(out, vals.len() as u32);
    for tb in vals {
        write_u32(out, tb.account_index);
        write_opt_cpk(out, tb.mint);
        write_opt_cpk(out, tb.owner);
        write_opt_cpk(out, tb.program_id);
        write_u64(out, tb.amount);
        out.push(tb.decimals);
    }
}

#[inline(always)]
pub(crate) fn write_u64(out: &mut Vec<u8>, v: u64) {
    if v < 0x80 {
        out.push(v as u8);
        return;
    }
    if v < 0x4000 {
        out.extend_from_slice(&[((v as u8) & 0x7f) | 0x80, (v >> 7) as u8]);
        return;
    }
    write_u64_multi(out, v);
}

#[inline(always)]
fn write_u64_multi(out: &mut Vec<u8>, v: u64) {
    #[cfg(all(target_arch = "x86_64", target_feature = "bmi2"))]
    {
        if v < (1u64 << 56) {
            let bits = 64 - v.leading_zeros();
            let n = (((bits - 1) / 7) + 1) as usize;
            let spread = unsafe { core::arch::x86_64::_pdep_u64(v, 0x7f7f_7f7f_7f7f_7f7f) };
            let cont_mask = 0x8080_8080_8080_8080u64 >> ((9 - n) * 8);
            let bytes = (spread | cont_mask).to_le_bytes();
            out.extend_from_slice(&bytes[..n]);
            return;
        }
    }
    write_u64_multi_scalar(out, v);
}

#[inline]
fn write_u64_multi_scalar(out: &mut Vec<u8>, mut v: u64) {
    let mut buf = [0u8; 10];
    let mut n = 0usize;
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
            buf[n] = b;
            n += 1;
        } else {
            buf[n] = b;
            n += 1;
            break;
        }
    }
    out.extend_from_slice(&buf[..n]);
}

#[inline(always)]
pub(crate) fn write_u32(out: &mut Vec<u8>, v: u32) {
    write_u64(out, u64::from(v));
}

#[inline(always)]
pub(crate) fn write_i32(out: &mut Vec<u8>, v: i32) {
    write_u32(out, ((v << 1) ^ (v >> 31)) as u32);
}

#[inline(always)]
pub(crate) fn write_i64(out: &mut Vec<u8>, v: i64) {
    write_u64(out, ((v << 1) ^ (v >> 63)) as u64);
}

#[inline(always)]
pub(crate) fn write_cpk(out: &mut Vec<u8>, pk: CompactPubkey) {
    match pk {
        CompactPubkey::Id(id) => write_u32(out, id),
        CompactPubkey::Raw(r) => {
            out.push(0);
            out.extend_from_slice(&r);
        }
    }
}

#[inline(always)]
pub(crate) fn write_opt_cpk(out: &mut Vec<u8>, pk: Option<CompactPubkey>) {
    match pk {
        None => out.push(0),
        Some(k) => {
            out.push(1);
            write_cpk(out, k);
        }
    }
}

pub(crate) fn write_u32_gaps(out: &mut Vec<u8>, sorted: &[u32], name: &str) -> Result<(), String> {
    write_u32(out, sorted.len() as u32);
    let mut prev = 0u32;
    for (i, &id) in sorted.iter().enumerate() {
        if id == 0 {
            return Err(format!("{name} must not contain reserved id 0"));
        }
        if i > 0 && id <= prev {
            return Err(format!("{name} must be strictly ascending"));
        }
        write_u32(out, if i == 0 { id } else { id - prev });
        prev = id;
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn err_static(msg: &'static str) -> String {
    msg.to_string()
}

/// Low-latency strict minimal LEB128 u32 reader with 1/2/3-byte inline fast paths and `#[cold]`
/// out-of-line error construction (avoids 9-cycle BMI2 `_pext_u32` loop-carried stall on 1–2 B gaps).
#[inline(always)]
pub(crate) fn read_u32_fast(r: &mut &[u8]) -> Result<u32, String> {
    let s = *r;
    if s.is_empty() {
        return Err(err_static("unexpected EOF reading u32"));
    }
    let b0 = s[0];
    if b0 < 0x80 {
        *r = &s[1..];
        return Ok(u32::from(b0));
    }
    if s.len() >= 2 {
        let b1 = s[1];
        if b1 < 0x80 {
            if b1 == 0 {
                return Err(err_static("non-minimal LEB128 u32"));
            }
            *r = &s[2..];
            return Ok(u32::from(b0 & 0x7f) | (u32::from(b1) << 7));
        }
        if s.len() >= 3 {
            let b2 = s[2];
            if b2 < 0x80 {
                if b2 == 0 {
                    return Err(err_static("non-minimal LEB128 u32"));
                }
                *r = &s[3..];
                return Ok(u32::from(b0 & 0x7f)
                    | (u32::from(b1 & 0x7f) << 7)
                    | (u32::from(b2) << 14));
            }
        }
    }
    read_u32_slow(r, b0)
}

#[cold]
#[inline(never)]
fn read_u32_slow(r: &mut &[u8], b0: u8) -> Result<u32, String> {
    let v = read_u64_multi_strict(r, b0)?;
    u32::try_from(v).map_err(|_| err_static("LEB128 u32 overflow"))
}

#[inline(always)]
fn read_u32_gap(r: &mut &[u8]) -> Result<u32, String> {
    read_u32_fast(r)
}

#[cold]
#[inline(never)]
fn err_gap_zero(name: &str) -> String {
    format!("{name} contains zero gap/id")
}

#[cold]
#[inline(never)]
fn err_gap_overflow(name: &str) -> String {
    format!("{name} id overflow")
}

pub(crate) fn read_u32_gaps_into(
    r: &mut &[u8],
    name: &str,
    out: &mut Vec<u32>,
) -> Result<(), String> {
    let count = read_u32_fast(r)? as usize;
    out.clear();
    if count == 0 {
        return Ok(());
    }
    let mut s = *r;
    if count > s.len() {
        return Err(err_static("unexpected EOF reading u32 gap list"));
    }
    let reserve = count.min(16384);
    if out.capacity() < reserve {
        out.reserve(reserve);
    }
    let mut prev = 0u32;
    let mut i = 0usize;
    let mut pos = 0usize;
    let len = s.len();
    // Tight inline 1/2/3-byte LEB128 fast path (99%+ of sorted pubkey gaps fit in 1-3 bytes).
    while i < count {
        if pos >= len {
            return Err(err_static("unexpected EOF reading u32"));
        }
        let b0 = s[pos];
        let gap = if b0 < 0x80 {
            pos += 1;
            u32::from(b0)
        } else if pos + 1 < len {
            let b1 = s[pos + 1];
            if b1 < 0x80 {
                if b1 == 0 {
                    return Err(err_static("non-minimal LEB128 u32"));
                }
                pos += 2;
                u32::from(b0 & 0x7f) | (u32::from(b1) << 7)
            } else if pos + 2 < len && s[pos + 2] < 0x80 {
                let b2 = s[pos + 2];
                if b2 == 0 {
                    return Err(err_static("non-minimal LEB128 u32"));
                }
                pos += 3;
                u32::from(b0 & 0x7f) | (u32::from(b1 & 0x7f) << 7) | (u32::from(b2) << 14)
            } else {
                let mut tail = &s[pos..];
                let v = read_u32_slow(&mut tail, b0)?;
                pos = len - tail.len();
                v
            }
        } else {
            return Err(err_static("unexpected EOF reading u32"));
        };
        if gap == 0 {
            return Err(err_gap_zero(name));
        }
        let Some(id) = prev.checked_add(gap) else {
            return Err(err_gap_overflow(name));
        };
        prev = id;
        out.push(id);
        i += 1;
    }
    s = &s[pos..];
    *r = s;
    Ok(())
}

#[inline(always)]
pub(crate) fn read_u8(r: &mut &[u8]) -> Result<u8, String> {
    let (&b, tail) = r.split_first().ok_or("unexpected EOF reading u8")?;
    *r = tail;
    Ok(b)
}

#[inline(always)]
pub(crate) fn read_slice<'a>(r: &mut &'a [u8], len: usize) -> Result<&'a [u8], String> {
    let (head, tail) = r
        .split_at_checked(len)
        .ok_or("unexpected EOF reading byte slice")?;
    *r = tail;
    Ok(head)
}

#[inline(always)]
pub(crate) fn read_fixed32(r: &mut &[u8]) -> Result<[u8; 32], String> {
    let s = read_slice(r, 32)?;
    Ok(s.try_into().expect("checked 32 bytes"))
}

/// Fast strict minimal LEB128 u64 reader (1-byte fast path).
#[inline(always)]
fn skip_varint(r: &mut &[u8]) -> Result<(), String> {
    let bytes = *r;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        i += 1;
        if b < 0x80 {
            *r = &bytes[i..];
            return Ok(());
        }
        if i >= 10 {
            return Err("varint overflow".to_string());
        }
    }
    Err("unexpected EOF reading varint".to_string())
}

#[inline(always)]
pub(crate) fn skip_n_varints(r: &mut &[u8], count: usize) -> Result<(), String> {
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        return skip_n_varints_mode::<true>(r, count);
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
    skip_n_varints_mode::<false>(r, count)
}

/// 32-byte/iteration AVX2 `_mm256_movemask_epi8` + 8-byte SWAR varint skipper
/// enforcing the exact 10-byte LEB128 u64 limit without scalar byte-by-byte branching.
#[inline(always)]
fn skip_n_varints_mode<const USE_AVX2: bool>(r: &mut &[u8], count: usize) -> Result<(), String> {
    let bytes = *r;
    let len = bytes.len();
    let mut i = 0usize;
    let mut rem = count;
    let mut cont_run = 0usize;

    #[cfg(target_arch = "x86_64")]
    if USE_AVX2 && rem > 32 && len >= 32 {
        // SAFETY: `USE_AVX2` is only `true` inside `#[target_feature(enable = "avx2,...")]`
        // or when compiled with `target_feature = "avx2"`.
        let (ni, nrem, ncont) = unsafe { skip_n_varints_avx2_loop(bytes, rem) }?;
        i = ni;
        rem = nrem;
        cont_run = ncont;
    }

    // SWAR 8-byte-at-a-time branchless varint skip: counts terminating bytes (MSB == 0)
    // via single POPCNT while enforcing the exact 10-byte LEB128 u64 limit.
    while rem > 8 && i + 8 <= len {
        let word = u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap());
        let terms = (!word) & 0x8080_8080_8080_8080u64;
        if terms == 0 {
            cont_run += 8;
            if cont_run >= 10 {
                return Err("varint overflow".to_string());
            }
            i += 8;
            continue;
        }
        let first_cont = (terms.trailing_zeros() >> 3) as usize;
        if cont_run + first_cont >= 10 {
            return Err("varint overflow".to_string());
        }
        cont_run = (terms.leading_zeros() >> 3) as usize;
        rem -= terms.count_ones() as usize;
        i += 8;
    }
    // Rewind to the exact start of any partially consumed varint before finishing tail.
    i -= cont_run;

    for _ in 0..rem {
        if i < len && bytes[i] < 0x80 {
            i += 1;
            continue;
        }
        let start = i;
        loop {
            if i >= len {
                return Err("unexpected EOF reading varint".to_string());
            }
            let b = bytes[i];
            i += 1;
            if b < 0x80 {
                break;
            }
            if i - start >= 10 {
                return Err("varint overflow".to_string());
            }
        }
    }
    *r = &bytes[i..];
    Ok(())
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,popcnt,bmi1")]
unsafe fn skip_n_varints_avx2_loop(
    bytes: &[u8],
    mut rem: usize,
) -> Result<(usize, usize, usize), String> {
    use core::arch::x86_64::{__m256i, _mm256_loadu_si256, _mm256_movemask_epi8};
    let len = bytes.len();
    let ptr = bytes.as_ptr();
    let mut i = 0usize;
    let mut cont_run = 0usize;
    while rem > 32 && i + 32 <= len {
        // SAFETY: `i + 32 <= len`, unaligned load is valid.
        let v = unsafe { _mm256_loadu_si256(ptr.add(i) as *const __m256i) };
        let cont_mask = _mm256_movemask_epi8(v) as u32;
        let term_mask = !cont_mask;
        if term_mask == 0 {
            return Err("varint overflow".to_string());
        }
        let lead_cont = term_mask.trailing_zeros() as usize;
        let c2 = cont_mask & (cont_mask >> 1);
        let c4 = c2 & (c2 >> 2);
        let c8 = c4 & (c4 >> 4);
        let has_10_cont = (c8 & (c2 >> 8)) != 0;
        if cont_run + lead_cont >= 10 || has_10_cont {
            return Err("varint overflow".to_string());
        }
        cont_run = term_mask.leading_zeros() as usize;
        rem -= term_mask.count_ones() as usize;
        i += 32;
    }
    Ok((i, rem, cont_run))
}

#[inline(always)]
fn skip_n_varints_track(r: &mut &[u8], count: usize, nm: &mut bool) -> Result<(), String> {
    let bytes = *r;
    let len = bytes.len();
    let mut i = 0usize;
    let mut rem = count;

    // SWAR fast path when 8 consecutive bytes are all single-byte minimal varints (< 0x80).
    while rem >= 8 && i + 8 <= len {
        let word = u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap());
        if (word & 0x8080_8080_8080_8080u64) == 0 {
            rem -= 8;
            i += 8;
        } else {
            break;
        }
    }

    for _ in 0..rem {
        if i < len && bytes[i] < 0x80 {
            i += 1;
            continue;
        }
        let start = i;
        loop {
            if i >= len {
                return Err("unexpected EOF reading varint".to_string());
            }
            let b = bytes[i];
            i += 1;
            if b < 0x80 {
                if b == 0 && i - start > 1 {
                    *nm = true;
                }
                break;
            }
            if i - start >= 10 {
                return Err("varint overflow".to_string());
            }
        }
    }
    *r = &bytes[i..];
    Ok(())
}

#[inline(always)]
pub(crate) fn read_u64(r: &mut &[u8]) -> Result<u64, String> {
    let s = *r;
    if s.is_empty() {
        return Err("unexpected EOF reading u64".to_string());
    }
    let b0 = s[0];
    if b0 < 0x80 {
        *r = &s[1..];
        return Ok(u64::from(b0));
    }
    read_u64_multi_strict(r, b0)
}

#[inline]
fn read_u64_multi_strict(r: &mut &[u8], b0: u8) -> Result<u64, String> {
    let s = *r;
    if s.len() >= 2 {
        let b1 = s[1];
        if b1 < 0x80 {
            if b1 == 0 {
                return Err("non-minimal LEB128 u64".to_string());
            }
            *r = &s[2..];
            return Ok(u64::from(b0 & 0x7f) | (u64::from(b1) << 7));
        }
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "bmi2"))]
    if s.len() >= 8 {
        let word = u64::from_le_bytes(s[..8].try_into().unwrap());
        let term = (!word) & 0x8080_8080_8080_8080u64;
        if term != 0 {
            let tz = term.trailing_zeros();
            if ((word >> (tz - 7)) & 0x7f) == 0 {
                return Err("non-minimal LEB128 u64".to_string());
            }
            let n = ((tz >> 3) + 1) as usize;
            let mask = 0x7f7f_7f7f_7f7f_7f7fu64 >> (63 - tz);
            let val = unsafe { core::arch::x86_64::_pext_u64(word, mask) };
            *r = &s[n..];
            return Ok(val);
        }
    }
    let mut val = u64::from(b0 & 0x7f);
    let max_i = s.len().min(10);
    let mut i = 1usize;
    while i < max_i {
        let b = s[i];
        if i == 9 && b > 1 {
            return Err("LEB128 u64 overflow".to_string());
        }
        val |= u64::from(b & 0x7f) << (i * 7);
        if b < 0x80 {
            if b == 0 {
                return Err("non-minimal LEB128 u64".to_string());
            }
            *r = &s[i + 1..];
            return Ok(val);
        }
        i += 1;
    }
    if s.len() < 10 {
        Err("unexpected EOF reading u64".to_string())
    } else {
        Err("LEB128 u64 overflow".to_string())
    }
}

/// Historical-tolerant LEB128 u64 reader that flips `*nm = true` if non-minimal bytes appear.
/// Checks 1-byte (`< 0x80`) BEFORE entering multi-byte BMI2 `_pext_u64` to preserve 1-cycle
/// critical-path latency on ~90% of varints.
#[inline(always)]
pub(crate) fn read_u64_track(r: &mut &[u8], nm: &mut bool) -> Result<u64, String> {
    let s = *r;
    if s.is_empty() {
        return Err("unexpected EOF reading u64".to_string());
    }
    let b0 = s[0];
    if b0 < 0x80 {
        *r = &s[1..];
        return Ok(u64::from(b0));
    }
    read_u64_multi_track(r, b0, nm)
}

#[inline]
fn read_u64_multi_track(r: &mut &[u8], b0: u8, nm: &mut bool) -> Result<u64, String> {
    let s = *r;
    if s.len() >= 2 {
        let b1 = s[1];
        if b1 < 0x80 {
            if b1 == 0 {
                *nm = true;
            }
            *r = &s[2..];
            return Ok(u64::from(b0 & 0x7f) | (u64::from(b1) << 7));
        }
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "bmi2"))]
    if s.len() >= 8 {
        let word = u64::from_le_bytes(s[..8].try_into().unwrap());
        let term = (!word) & 0x8080_8080_8080_8080u64;
        if term != 0 {
            let tz = term.trailing_zeros();
            let n = ((tz >> 3) + 1) as usize;
            if ((word >> (tz - 7)) & 0x7f) == 0 {
                *nm = true;
            }
            let mask = 0x7f7f_7f7f_7f7f_7f7fu64 >> (63 - tz);
            let val = unsafe { core::arch::x86_64::_pext_u64(word, mask) };
            *r = &s[n..];
            return Ok(val);
        }
    }
    let mut val = u64::from(b0 & 0x7f);
    let max_i = s.len().min(10);
    let mut i = 1usize;
    while i < max_i {
        let b = s[i];
        if i == 9 && (b & 0x7f) > 1 {
            return Err("LEB128 u64 overflow".to_string());
        }
        val |= u64::from(b & 0x7f) << (i * 7);
        if b < 0x80 {
            if b == 0 {
                *nm = true;
            }
            *r = &s[i + 1..];
            return Ok(val);
        }
        i += 1;
    }
    if s.len() < 10 {
        Err("unexpected EOF reading u64".to_string())
    } else {
        Err("LEB128 u64 overflow".to_string())
    }
}

#[inline(always)]
pub(crate) fn read_u32(r: &mut &[u8]) -> Result<u32, String> {
    let s = *r;
    if s.is_empty() {
        return Err("unexpected EOF reading u32".to_string());
    }
    let b0 = s[0];
    if b0 < 0x80 {
        *r = &s[1..];
        return Ok(u32::from(b0));
    }
    if s.len() >= 2 {
        let b1 = s[1];
        if b1 < 0x80 {
            if b1 == 0 {
                return Err("non-minimal LEB128 u32".to_string());
            }
            *r = &s[2..];
            return Ok(u32::from(b0 & 0x7f) | (u32::from(b1) << 7));
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "bmi2"))]
        if s.len() >= 4 {
            let word = u32::from_le_bytes(s[..4].try_into().unwrap());
            let term = (!word) & 0x8080_8080u32;
            if term != 0 {
                let tz = term.trailing_zeros();
                if ((word >> (tz - 7)) & 0x7f) == 0 {
                    return Err("non-minimal LEB128 u32".to_string());
                }
                let n = ((tz >> 3) + 1) as usize;
                let mask = 0x7f7f_7f7fu32 >> (31 - tz);
                let val = unsafe { core::arch::x86_64::_pext_u32(word, mask) };
                *r = &s[n..];
                return Ok(val);
            }
        }
        if s.len() >= 3 {
            let b2 = s[2];
            if b2 < 0x80 {
                if b2 == 0 {
                    return Err("non-minimal LEB128 u32".to_string());
                }
                *r = &s[3..];
                return Ok(u32::from(b0 & 0x7f)
                    | (u32::from(b1 & 0x7f) << 7)
                    | (u32::from(b2) << 14));
            }
        }
    }
    let v = read_u64_multi_strict(r, b0)?;
    u32::try_from(v).map_err(|_| "LEB128 u32 overflow".to_string())
}

#[inline(always)]
pub(crate) fn read_u32_track(r: &mut &[u8], nm: &mut bool) -> Result<u32, String> {
    let s = *r;
    if s.is_empty() {
        return Err("unexpected EOF reading u32".to_string());
    }
    let b0 = s[0];
    if b0 < 0x80 {
        *r = &s[1..];
        return Ok(u32::from(b0));
    }
    if s.len() >= 2 {
        let b1 = s[1];
        if b1 < 0x80 {
            if b1 == 0 {
                *nm = true;
            }
            *r = &s[2..];
            return Ok(u32::from(b0 & 0x7f) | (u32::from(b1) << 7));
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "bmi2"))]
        if s.len() >= 4 {
            let word = u32::from_le_bytes(s[..4].try_into().unwrap());
            let term = (!word) & 0x8080_8080u32;
            if term != 0 {
                let tz = term.trailing_zeros();
                let n = ((tz >> 3) + 1) as usize;
                if ((word >> (tz - 7)) & 0x7f) == 0 {
                    *nm = true;
                }
                let mask = 0x7f7f_7f7fu32 >> (31 - tz);
                let val = unsafe { core::arch::x86_64::_pext_u32(word, mask) };
                *r = &s[n..];
                return Ok(val);
            }
        }
        if s.len() >= 3 {
            let b2 = s[2];
            if b2 < 0x80 {
                if b2 == 0 {
                    *nm = true;
                }
                *r = &s[3..];
                return Ok(u32::from(b0 & 0x7f)
                    | (u32::from(b1 & 0x7f) << 7)
                    | (u32::from(b2) << 14));
            }
        }
    }
    let v = read_u64_multi_track(r, b0, nm)?;
    u32::try_from(v).map_err(|_| "LEB128 u32 overflow".to_string())
}

#[inline(always)]
pub(crate) fn read_i32_track(r: &mut &[u8], nm: &mut bool) -> Result<i32, String> {
    let v = read_u32_track(r, nm)?;
    Ok(((v >> 1) as i32) ^ (-((v & 1) as i32)))
}

#[inline(always)]
pub(crate) fn read_i64(r: &mut &[u8]) -> Result<i64, String> {
    let v = read_u64(r)?;
    Ok(((v >> 1) as i64) ^ (-((v & 1) as i64)))
}

#[inline(always)]
pub(crate) fn read_seq_len_track<T>(r: &mut &[u8], nm: &mut bool) -> Result<usize, String> {
    let len_u64 = read_u64_track(r, nm)?;
    let len = usize::try_from(len_u64).map_err(|_| "sequence length overflow".to_string())?;
    let elem_size = core::mem::size_of::<T>();
    if elem_size != 0 && len > MAX_RECORD_BYTES / elem_size {
        return Err(format!("sequence length {len} exceeds preallocation limit"));
    }
    Ok(len)
}

#[cfg(feature = "known-program-logs")]
#[inline(always)]
fn read_u128_track(r: &mut &[u8], nm: &mut bool) -> Result<u128, String> {
    let s = *r;
    if s.is_empty() {
        return Err("unexpected EOF reading u128".to_string());
    }
    let b0 = s[0];
    if b0 < 0x80 {
        *r = &s[1..];
        return Ok(u128::from(b0));
    }
    let mut val = u128::from(b0 & 0x7f);
    let max_i = s.len().min(19);
    let mut i = 1usize;
    while i < max_i {
        let b = s[i];
        if i == 18 && (b & 0x7f) > 3 {
            return Err("LEB128 u128 overflow".to_string());
        }
        val |= u128::from(b & 0x7f) << (i * 7);
        if b < 0x80 {
            if b == 0 {
                *nm = true;
            }
            *r = &s[i + 1..];
            return Ok(val);
        }
        i += 1;
    }
    if s.len() < 19 {
        Err("unexpected EOF reading u128".to_string())
    } else {
        Err("LEB128 u128 overflow".to_string())
    }
}

#[cfg(feature = "known-program-logs")]
#[inline(always)]
fn skip_utf8_slice_track(r: &mut &[u8], nm: &mut bool) -> Result<(), String> {
    let bytes = read_byte_slice_track(r, nm)?;
    std::str::from_utf8(bytes).map_err(|e| format!("invalid utf8 string: {e}"))?;
    Ok(())
}

#[inline(always)]
pub(crate) fn read_byte_slice_track<'a>(
    r: &mut &'a [u8],
    nm: &mut bool,
) -> Result<&'a [u8], String> {
    let len = read_seq_len_track::<u8>(r, nm)?;
    read_slice(r, len)
}

#[inline(always)]
pub(crate) fn read_cpk(r: &mut &[u8]) -> Result<CompactPubkey, String> {
    let id = read_u32(r)?;
    if id != 0 {
        Ok(CompactPubkey::Id(id))
    } else {
        Ok(CompactPubkey::Raw(read_fixed32(r)?))
    }
}

#[inline(always)]
pub(crate) fn read_cpk_track(r: &mut &[u8], nm: &mut bool) -> Result<CompactPubkey, String> {
    let id = read_u32_track(r, nm)?;
    if id != 0 {
        Ok(CompactPubkey::Id(id))
    } else {
        Ok(CompactPubkey::Raw(read_fixed32(r)?))
    }
}

#[inline(always)]
pub(crate) fn read_opt_cpk(r: &mut &[u8]) -> Result<Option<CompactPubkey>, String> {
    match read_u8(r)? {
        0 => Ok(None),
        1 => Ok(Some(read_cpk(r)?)),
        t => Err(format!("invalid Option<CompactPubkey> tag {t}")),
    }
}

#[inline(always)]
pub(crate) fn read_opt_cpk_track(
    r: &mut &[u8],
    nm: &mut bool,
) -> Result<Option<CompactPubkey>, String> {
    match read_u8(r)? {
        0 => Ok(None),
        1 => Ok(Some(read_cpk_track(r, nm)?)),
        t => Err(format!("invalid Option<CompactPubkey> tag {t}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v3_v5::V3KeySource;
    use crate::{
        ARCHIVE_V2_TX_FLAG_HAS_ERROR, ArchiveV2HotInstruction, ArchiveV2HotInstructionData,
        ArchiveV2HotLegacyMessage, ArchiveV2HotV0Message,
    };
    use blockzilla_compact::{
        CompactInnerInstruction, CompactInstructionError, CompactMetaV1,
        OwnedCompactAddressTableLookup, OwnedCompactRecentBlockhash,
    };

    #[test]
    fn roundtrip_4frame_v3_codec_full_and_selective() {
        let cfg = wincode_leb128_config();
        let m0 = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(1), CompactPubkey::Id(2)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(10),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0],
                data: ArchiveV2HotInstructionData::Raw(vec![1, 2, 3]),
            }],
        });
        let meta0 = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![1_000_000, 1],
            post_balances: vec![995_000, 1],
            inner_instructions: Some(vec![]),
            logs: None,
            pre_token_balances: vec![CompactTokenBalance {
                account_index: 0,
                mint: Some(CompactPubkey::Id(10)),
                owner: Some(CompactPubkey::Id(11)),
                program_id: Some(CompactPubkey::Id(2)),
                amount: 500,
                decimals: 6,
            }],
            post_token_balances: vec![CompactTokenBalance {
                account_index: 0,
                mint: Some(CompactPubkey::Id(10)),
                owner: Some(CompactPubkey::Id(11)),
                program_id: Some(CompactPubkey::Id(2)),
                amount: 450,
                decimals: 6,
            }],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(1_000),
            cost_units: Some(2_000),
        };

        let m1 = ArchiveV2HotMessagePayload::V0(ArchiveV2HotV0Message {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(1), CompactPubkey::Id(3)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(10),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0, 2],
                data: ArchiveV2HotInstructionData::Raw(vec![9, 8]),
            }],
            address_table_lookups: vec![OwnedCompactAddressTableLookup {
                account_key: CompactPubkey::Id(4),
                writable_indexes: vec![0],
                readonly_indexes: vec![1],
            }],
        });
        let meta1 = CompactMetaV1 {
            err: Some(CompactTransactionError::InstructionError(
                0,
                CompactInstructionError::Custom(7),
            )),
            fee: 12_500,
            pre_balances: vec![995_000, 1, 100, 200],
            post_balances: vec![982_500, 1, 100, 200],
            inner_instructions: Some(vec![CompactInnerInstructions {
                index: 0,
                instructions: vec![CompactInnerInstruction {
                    program_id_index: 3,
                    accounts: vec![0],
                    data: vec![0xaa],
                    stack_height: Some(2),
                }],
            }]),
            logs: None,
            pre_token_balances: vec![CompactTokenBalance {
                account_index: 0,
                mint: Some(CompactPubkey::Id(10)),
                owner: Some(CompactPubkey::Id(11)),
                program_id: Some(CompactPubkey::Id(2)),
                amount: 450,
                decimals: 6,
            }],
            post_token_balances: vec![CompactTokenBalance {
                account_index: 0,
                mint: Some(CompactPubkey::Id(10)),
                owner: Some(CompactPubkey::Id(11)),
                program_id: Some(CompactPubkey::Id(2)),
                amount: 450,
                decimals: 6,
            }],
            rewards: vec![],
            loaded_writable_addresses: vec![CompactPubkey::Id(5)],
            loaded_readonly_addresses: vec![CompactPubkey::Id(6)],
            return_data: None,
            compute_units_consumed: Some(3_000),
            cost_units: None,
        };

        let em0 = wincode::config::serialize(&m0, cfg).unwrap();
        let em1 = wincode::config::serialize(&m1, cfg).unwrap();
        let ed0 = wincode::config::serialize(&meta0, cfg).unwrap();
        let ed1 = wincode::config::serialize(&meta1, cfg).unwrap();
        let orig = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: 475_000_000,
                parent_slot: 474_999_999,
                blockhash_id: 1,
                previous_blockhash_id: 0,
                block_time: Some(1_760_000_000),
                block_height: Some(450_000_000),
                rewards: Some(ArchiveV2HotRewards {
                    num_partitions: Some(1),
                    decoded: vec![CompactReward {
                        pubkey: CompactPubkey::Raw([0xab; 32]),
                        lamports: 42_000,
                        post_balance: 1_042_000,
                        reward_type: 2,
                        commission: Some(5),
                        commission_bps: None,
                    }],
                }),
            },
            tx_count: 2,
            tx_rows: vec![
                ArchiveV2HotTxRow {
                    tx_index: 0,
                    flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA,
                    message_offset: 0,
                    message_len: em0.len() as u32,
                    metadata_offset: 0,
                    metadata_len: ed0.len() as u32,
                    signature_count: 1,
                    reserved: [0; 3],
                },
                ArchiveV2HotTxRow {
                    tx_index: 1,
                    flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA | ARCHIVE_V2_TX_FLAG_HAS_ERROR,
                    message_offset: em0.len() as u32,
                    message_len: em1.len() as u32,
                    metadata_offset: ed0.len() as u32,
                    metadata_len: ed1.len() as u32,
                    signature_count: 1,
                    reserved: [0; 3],
                },
            ],
            message_bytes: [em0, em1].concat(),
            metadata_bytes: [ed0, ed1].concat(),
            consensus_block_id: Some([0x55; 32]),
            block_markers: vec![vec![1, 2, 3]],
        };

        let mut enc_scratch = V3EncodeScratch::default();
        let mut parts =
            encode_v3_frames_from_hot_block_with_scratch(&orig, &mut enc_scratch).unwrap();
        parts.frame0.slot_stored_lens = [
            parts.frame1_bytes.len() as u32,
            parts.frame2_bytes.len() as u32,
            parts.frame3_bytes.len() as u32,
        ];
        let f0_enc = parts.frame0.encode().unwrap();
        assert!(is_v3_frame0(&f0_enc));
        let f0_dec = decode_v3_frame0(&f0_enc).unwrap();
        assert_eq!(f0_dec, parts.frame0);
        assert!(f0_dec.contains_pubkey_id(5));
        assert!(f0_dec.contains_program_id(2));
        assert!(f0_dec.contains_program_id(6)); // CPI program from ALT!
        assert!(!f0_dec.contains_program_id(5));
        assert!(f0_dec.contains_mint(CompactPubkey::Id(10)));

        // Full 4-frame decode must reproduce exact V2 bytes!
        let mut dec_scratch = V3DecodeScratch::default();
        let decoded = decode_v3_frames_to_hot_block_with_scratch(
            &f0_dec,
            &parts.frame1_bytes,
            Some(&parts.frame2_bytes),
            Some(&parts.frame3_bytes),
            &mut dec_scratch,
        )
        .unwrap();
        assert_eq!(decoded.tx_count, orig.tx_count);
        assert_eq!(decoded.tx_rows, orig.tx_rows);
        assert_eq!(decoded.message_bytes, orig.message_bytes);
        assert_eq!(decoded.metadata_bytes, orig.metadata_bytes);
        assert_eq!(decoded.consensus_block_id, orig.consensus_block_id);
        assert_eq!(decoded.block_markers, orig.block_markers);

        // Selective decode: Ledger-only (skip Frames 2 & 3)
        let ledger_only = decode_v3_frames_to_hot_block_with_scratch(
            &f0_dec,
            &parts.frame1_bytes,
            None,
            None,
            &mut dec_scratch,
        )
        .unwrap();
        assert_eq!(ledger_only.message_bytes, orig.message_bytes);
        assert!(ledger_only.metadata_bytes.is_empty());

        // Concatenated uncompressed frames (RFC 8878 multi-frame zstd output)
        let concat_all = [
            f0_enc.as_slice(),
            parts.frame1_bytes.as_slice(),
            parts.frame2_bytes.as_slice(),
            parts.frame3_bytes.as_slice(),
        ]
        .concat();
        let (f0_c, decoded_c) =
            decode_v3_concat_uncompressed_with_scratch(&concat_all, true, true, &mut dec_scratch)
                .unwrap();
        assert_eq!(f0_c, parts.frame0);
        assert_eq!(decoded_c.message_bytes, orig.message_bytes);
        assert_eq!(decoded_c.metadata_bytes, orig.metadata_bytes);

        // Verify zero-copy V3PubkeyRemap (both Slice & AtomicSlice) + scan_hot_block_pubkeys_ordered!
        let mut scanned = Vec::new();
        let mut scan_scratch = V3KeyScanScratch::default();
        scan_hot_block_pubkeys_ordered(&orig, &mut scan_scratch, |pk, eligible| {
            scanned.push((pk, eligible));
            Ok(())
        })
        .unwrap();
        assert!(
            scanned
                .iter()
                .any(|&(pk, el)| pk == CompactPubkey::Raw([0xab; 32]) && !el)
        ); // header reward = excluded
        assert!(
            scanned
                .iter()
                .any(|&(pk, el)| pk == CompactPubkey::Id(5) && el)
        ); // message key = eligible
        assert!(
            scanned
                .iter()
                .any(|&(pk, el)| pk == CompactPubkey::Id(10) && el)
        ); // token mint = eligible

        // Reverse-remap all IDs 1..=100 -> 101 - id, and map Raw([0xab; 32]) -> Id(200)!
        let slice_map: Vec<u32> = (1u32..=100).map(|id| 101 - id).collect();
        let atomic_map: Vec<AtomicU32> = slice_map.iter().map(|&v| AtomicU32::new(v)).collect();
        let raw_map = [([0xab; 32], 200u32)];
        let mut sc_slice = V3EncodeScratch::default();
        encode_v3_frames_from_hot_block_into_scratch(
            &orig,
            V3EncodeOptions {
                pubkey_remap: V3PubkeyRemap {
                    id_map: Some(V3PubkeyIdRemap::Slice(&slice_map)),
                    raw_map: Some(&raw_map),
                },
                ..Default::default()
            },
            &mut sc_slice,
        )
        .unwrap();
        let mut sc_atomic = V3EncodeScratch::default();
        encode_v3_frames_from_hot_block_into_scratch(
            &orig,
            V3EncodeOptions {
                pubkey_remap: V3PubkeyRemap {
                    id_map: Some(V3PubkeyIdRemap::AtomicSlice(&atomic_map)),
                    raw_map: Some(&raw_map),
                },
                ..Default::default()
            },
            &mut sc_atomic,
        )
        .unwrap();
        assert_eq!(sc_slice.frame0, sc_atomic.frame0);
        assert_eq!(sc_slice.frame1_bytes, sc_atomic.frame1_bytes);
        assert_eq!(sc_slice.frame2_bytes, sc_atomic.frame2_bytes);
        assert_eq!(sc_slice.frame3_bytes, sc_atomic.frame3_bytes);
        assert!(sc_slice.frame0.block_pubkey_raws.is_empty());
        assert!(sc_slice.frame0.contains_pubkey_id(101 - 5));
        assert!(sc_slice.frame0.contains_pubkey_id(200));
        assert!(sc_slice.frame0.contains_program_id(101 - 2));
        assert!(sc_slice.frame0.contains_program_id(101 - 6));
        assert!(sc_slice.frame0.contains_mint(CompactPubkey::Id(101 - 10)));
        // Decode remapped frames and verify every pubkey was remapped cleanly
        let remapped_dec = decode_v3_frames_to_hot_block_with_scratch(
            &sc_slice.frame0,
            &sc_slice.frame1_bytes,
            Some(&sc_slice.frame2_bytes),
            Some(&sc_slice.frame3_bytes),
            &mut dec_scratch,
        )
        .unwrap();
        assert_eq!(
            remapped_dec.header.rewards.as_ref().unwrap().decoded[0].pubkey,
            CompactPubkey::Id(200)
        );
    }

    #[test]
    fn v3_frame0_v3_rle_signature_counts_and_v2_compat_and_bzf001() {
        let mut h = ArchiveV3Frame0Header {
            format_version: ARCHIVE_V3_FRAME0_VERSION,
            slot: 345_708_000,
            parent_slot: 345_707_999,
            blockhash_id: 100,
            previous_blockhash_id: 99,
            block_time: Some(1_749_492_465),
            block_height: Some(323_918_446),
            reward_count: 1,
            has_rewards_envelope: true,
            tx_count: 6,
            frame1a_compressed_len: 0,
            slot_stored_lens: [120, 80, 200],
            block_pubkey_ids: vec![1, 5, 42, 1000],
            block_pubkey_raws: vec![],
            reward_only_pubkey_ids: vec![],
            reward_only_pubkey_raws: vec![],
            block_program_ids: vec![5],
            block_program_raws: vec![],
            block_blockhash_ids: vec![99, 100],
            block_vote_refs: vec![CompactVoteRef {
                block_id: 95,
                presence_mask: 3,
            }],
            block_mints: vec![],
            signature_counts: vec![1, 1, 1, 2, 1, 3],
        };
        assert!(h.has_signature_counts());
        let enc_v3 = h.encode().unwrap();
        assert_eq!(enc_v3[4], ARCHIVE_V3_FRAME0_VERSION);
        assert!(is_v3_frame0(&enc_v3));
        let dec_v3 = decode_v3_frame0(&enc_v3).unwrap();
        assert_eq!(dec_v3, h);
        // Fast path returns Frame 0 signature counts without reading Frame 1!
        assert_eq!(
            extract_v3_frame1_sig_counts(&dec_v3, &[]).unwrap(),
            vec![1, 1, 1, 2, 1, 3]
        );

        // Legacy v2 compat (empty signature_counts on non-empty block -> emits v2 and decodes back)
        h.format_version = ARCHIVE_V3_FRAME0_VERSION_V2;
        h.signature_counts.clear();
        assert!(!h.has_signature_counts());
        let enc_v2 = h.encode().unwrap();
        assert_eq!(enc_v2[4], ARCHIVE_V3_FRAME0_VERSION_V2);
        assert!(is_v3_frame0(&enc_v2));
        let dec_v2 = decode_v3_frame0(&enc_v2).unwrap();
        assert_eq!(dec_v2, h);

        // BZF001 index header + row roundtrip
        let hdr = encode_frame0_index_header(430_282, 1_440_000_000);
        let dec_hdr = decode_frame0_index_header(&hdr).unwrap();
        assert_eq!(
            dec_hdr,
            Frame0IndexHeader {
                row_count: 430_282,
                data_bytes: 1_440_000_000
            }
        );
        let row = Frame0IndexRow {
            offset: 123_456,
            compressed_len: 3_505,
            uncompressed_len: 6_542,
        };
        assert_eq!(decode_frame0_index_row(&encode_frame0_index_row(row)), row);
        assert_eq!(frame0_index_row_offset(0).unwrap(), 24);
        assert_eq!(frame0_index_row_offset(10).unwrap(), 184);
    }

    #[test]
    fn v3_frame0_v4_and_bzf003_roundtrip_and_sig_counts_fast_path() {
        let h = ArchiveV3Frame0Header {
            format_version: ARCHIVE_V3_FRAME0_VERSION_V4,
            slot: 43_200_050,
            parent_slot: 43_200_048,
            blockhash_id: 41,
            previous_blockhash_id: 40,
            block_time: Some(1_602_000_123),
            block_height: None,
            reward_count: ARCHIVE_V3_REWARD_COUNT_DEFERRED,
            has_rewards_envelope: true,
            tx_count: 6,
            frame1a_compressed_len: 0,
            slot_stored_lens: [512, 256, 1024],
            block_pubkey_ids: vec![1, 5, 42, 1000],
            block_pubkey_raws: vec![],
            reward_only_pubkey_ids: vec![],
            reward_only_pubkey_raws: vec![],
            block_program_ids: vec![5],
            block_program_raws: vec![],
            block_blockhash_ids: vec![-2, 40, 41],
            block_vote_refs: vec![CompactVoteRef {
                block_id: 35,
                presence_mask: 3,
            }],
            block_mints: vec![
                CompactBlockMint {
                    mint: CompactPubkey::Id(3),
                    program_id: Some(CompactPubkey::Id(2)),
                    decimals: 6,
                },
                CompactBlockMint {
                    mint: CompactPubkey::Id(4),
                    program_id: None,
                    decimals: 9,
                },
            ],
            signature_counts: vec![1, 1, 1, 2, 1, 3],
        };
        let enc_v4 = h.encode_v4().unwrap();
        assert_eq!(&enc_v4[0..4], b"BZV3");
        assert_eq!(enc_v4[4], ARCHIVE_V3_FRAME0_VERSION_V4);
        assert_eq!(u32::from_le_bytes(enc_v4[5..9].try_into().unwrap()), 6);
        assert!(is_v3_frame0(&enc_v4));
        assert!(is_v3_frame0_v4(&enc_v4));
        // Smaller than v3!
        let enc_v3 = h.encode().unwrap();
        assert!(enc_v4.len() < enc_v3.len());

        // Decoding v4 without context must fail closed!
        assert!(decode_v3_frame0(&enc_v4).is_err());

        // Early-stop signature_counts decoder works without context and stops right after RLE!
        assert_eq!(
            decode_v3_frame0_v4_sig_counts(&enc_v4).unwrap(),
            (6, vec![1, 1, 1, 2, 1, 3])
        );

        let ctx = ArchiveV3Frame0Context {
            slot: h.slot,
            parent_slot: h.parent_slot,
            blockhash_id: h.blockhash_id,
            previous_blockhash_id: h.previous_blockhash_id,
            block_time: h.block_time,
            block_height: h.block_height,
            reward_count: h.reward_count,
            has_rewards_envelope: h.has_rewards_envelope,
            slot_stored_lens: h.slot_stored_lens,
        };
        let dec_v4 = decode_v3_frame0_with_context(&enc_v4, Some(ctx)).unwrap();
        assert_eq!(dec_v4, h);

        // BZF003 cacheline-aligned compact sidecar header & offset math
        let bzf3 = encode_frame0_v3_header_with_build_id(800, 430_282, 744_000_000, [0x99; 16]);
        assert_eq!(bzf3.len(), 64);
        assert!(is_frame0_v3(&bzf3));
        assert_eq!(
            decode_frame0_v3_header(&bzf3).unwrap(),
            Frame0V3Header {
                epoch: 800,
                row_count: 430_282,
                data_bytes: 744_000_000,
                build_id: [0x99; 16],
            }
        );
        assert_eq!(frame0_v3_offset_entry_pos(0).unwrap(), 64);
        assert_eq!(frame0_v3_offset_entry_pos(10).unwrap(), 144);
        assert_eq!(frame0_v3_data_offset(430_282).unwrap(), 64 + 430_283 * 8);
        assert_eq!(
            frame0_v3_expected_file_len(430_282, 744_000_000).unwrap(),
            64 + 430_283 * 8 + 744_000_000
        );
    }

    #[test]
    fn try_skip_fast_program_log_matches_wincode_across_all_variants() {
        use blockzilla_program_logs::program_logs::{
            ProgramLog,
            account_compression::AccountCompressionLog,
            address_lookup_table::{
                AddressLookupTableErrorLog, AddressLookupTableInstructionLog, AddressLookupTableLog,
            },
            associated_token_account::{TokenErrorLog as AtaErrorLog, TokenLog as AtaLog},
            loader_v3::{LoaderV3Log, LoaderV3StaticLog},
            loader_v4::{LoaderV4Log, LoaderV4StaticLog},
            memo::MemoLog,
            record::RecordLog,
            stake::{StakeProgramLog, StakeStaticLog},
            token::{TokenErrorLog, TokenLog},
            token_2022::{Token2022ErrorLog, Token2022Log, Token2022StaticLog},
            transfer_hook::{TransferHookErrorLog, TransferHookLog},
            zk_elgamal_proof::{ZkElgamalProofLog, ZkElgamalProofStaticLog},
        };
        let cfg = wincode_leb128_config();

        let mut fast_cases: Vec<ProgramLog> = vec![
            ProgramLog::Empty,
            ProgramLog::Token(TokenLog::Error(TokenErrorLog::OwnerMismatch)),
            ProgramLog::Token(TokenLog::InstructionTransferChecked),
            ProgramLog::Token2022(Token2022Log::Error(
                Token2022ErrorLog::PendingBalanceNonZero,
            )),
            ProgramLog::Token2022(Token2022Log::Static(
                Token2022StaticLog::TokenGroupInitializeMember,
            )),
            ProgramLog::Token2022(Token2022Log::CalculatedFee {
                calculated_fee: 123_456_789,
                fee: 987_654_321,
            }),
            ProgramLog::Token2022(Token2022Log::AccountNeedsResizePlusBytesDebug { bytes: 4096 }),
            ProgramLog::Token2022(Token2022Log::AccountNeedsResizePlusBytesDebug2 { bytes: 8192 }),
            ProgramLog::Ata(AtaLog::Error(AtaErrorLog::InvalidOwner)),
            ProgramLog::Ata(AtaLog::InstructionCreateIdempotent),
            ProgramLog::Ata(AtaLog::InitAta),
            ProgramLog::AddressLookupTable(AddressLookupTableLog::Error(
                AddressLookupTableErrorLog::ReadonlyLamportsChanged,
            )),
            ProgramLog::AddressLookupTable(AddressLookupTableLog::Instruction(
                AddressLookupTableInstructionLog::CloseLookupTable,
            )),
            ProgramLog::AddressLookupTable(
                AddressLookupTableLog::ExtendedLookupTableLengthWouldExceedMaxCapacity {
                    new_table_addresses_len: 1,
                    lookup_table_max_addresses: 2,
                },
            ),
            ProgramLog::LoaderV3(LoaderV3Log::Static(LoaderV3StaticLog::AuthorityDidNotSign)),
            ProgramLog::LoaderV3(LoaderV3Log::WriteOverflow {
                buffer_data_len: 3,
                end_offset: 4,
            }),
            ProgramLog::LoaderV3(LoaderV3Log::NewAuthorityDebug2 { new_authority: 5 }),
            ProgramLog::LoaderV4(LoaderV4Log::Static(LoaderV4StaticLog::ProgramIsNotCached)),
            ProgramLog::LoaderV4(LoaderV4Log::InsufficientLamportsRequired {
                required_lamports: 6,
            }),
            ProgramLog::Memo(MemoLog::SignedByDebug { address: 7 }),
            ProgramLog::Memo(MemoLog::MemoLenAndDebug { len: 8, memo: 9 }),
            ProgramLog::Record(RecordLog::ReallocatingPlusBytesDebug { bytes: 10 }),
            ProgramLog::TransferHook(TransferHookLog::Error(
                TransferHookErrorLog::ProgramCalledOutsideOfTransfer,
            )),
            ProgramLog::AccountCompression(AccountCompressionLog::CanopyLengthMismatch {
                canopy_bytes_len: 11,
                node_size: 12,
            }),
            ProgramLog::AccountCompression(AccountCompressionLog::FailedToLoadTypeSizeMismatch {
                type_name: 13,
                data_len: 14,
                expected_size: 15,
            }),
            ProgramLog::Stake(StakeProgramLog::Static(
                StakeStaticLog::InstructionMoveLamports,
            )),
            ProgramLog::Stake(StakeProgramLog::Error { msg: 16 }),
            ProgramLog::ZkElgamalProof(ZkElgamalProofLog::Static(
                ZkElgamalProofStaticLog::VerifyBatchedGroupedCiphertext3HandlesValidity,
            )),
            ProgramLog::ZkElgamalProof(ZkElgamalProofLog::ProofVerificationFailed { err: 17 }),
            ProgramLog::AnchorInstruction { name: 18 },
            ProgramLog::AnchorErrorOccurred {
                code: 19,
                number: 6000,
                msg: 20,
            },
            ProgramLog::AnchorErrorThrown {
                file: 21,
                line: 42,
                code: 22,
                number: 6001,
                msg: 23,
            },
            ProgramLog::Unknown(24),
        ];

        #[cfg(feature = "known-program-logs")]
        {
            use blockzilla_program_logs::program_logs::known_programs::{
                KnownProgramLog,
                drift::DriftLog,
                okx_router::{AmountInSpelling, OkxMarker, OkxRouteLabel, OkxRouterLog},
                phoenix_perps::{PhoenixPerpsLog, PhoenixPerpsStaticLog},
                phoenix_v1::{PhoenixInstructionLog, PhoenixLog, PhoenixStaticLog},
                raydium_amm::{
                    DepositLog, InitLog, RaydiumAmmLog, SwapBaseInLog, SwapBaseOutLog, WithdrawLog,
                },
                static_programs::StaticProgramLog,
            };
            fast_cases.extend([
                ProgramLog::Known(KnownProgramLog::Drift(DriftLog::Event(vec![1, 2, 3, 4, 5]))),
                ProgramLog::Known(KnownProgramLog::Drift(DriftLog::PriceUpdatedTo(999_999))),
                ProgramLog::Known(KnownProgramLog::Drift(DriftLog::TakerDoesNotCrossAmm {
                    taker_price: 100,
                    amm_price: 200,
                })),
                ProgramLog::Known(KnownProgramLog::Drift(DriftLog::NoPartialFill)),
                ProgramLog::Known(KnownProgramLog::OkxRouter(OkxRouterLog::DexAmountIn {
                    dex: "MeteoraDlmm".to_string(),
                    amount_in: 1_000_000,
                    offset: 3,
                    spelling: AmountInSpelling::Space,
                })),
                ProgramLog::Known(KnownProgramLog::OkxRouter(OkxRouterLog::DexAbort {
                    dex: "Tessera".to_string(),
                })),
                ProgramLog::Known(KnownProgramLog::OkxRouter(
                    OkxRouterLog::SolTransferredWithRentExemption {
                        actual_transfer_amount: 1000,
                        requested_amount: 500,
                        to: "dest".to_string(),
                    },
                )),
                ProgramLog::Known(KnownProgramLog::OkxRouter(OkxRouterLog::SwapEvent {
                    dex: 7,
                    amount_in: 10,
                    amount_out: 20,
                })),
                ProgramLog::Known(KnownProgramLog::OkxRouter(OkxRouterLog::RouteLabel(
                    OkxRouteLabel::V5ToV5Arrow,
                ))),
                ProgramLog::Known(KnownProgramLog::OkxRouter(OkxRouterLog::Marker(
                    OkxMarker::Crab,
                ))),
                ProgramLog::Known(KnownProgramLog::PhoenixPerps(PhoenixPerpsLog::Event(vec![
                    9, 8, 7,
                ]))),
                ProgramLog::Known(KnownProgramLog::PhoenixPerps(PhoenixPerpsLog::Static(
                    PhoenixPerpsStaticLog::PhoenixEternalCancelUpTo,
                ))),
                ProgramLog::Known(KnownProgramLog::PhoenixPerps(
                    PhoenixPerpsLog::BidPlacedSuccessfully(42),
                )),
                ProgramLog::Known(KnownProgramLog::PhoenixV1(PhoenixLog::Instruction(
                    PhoenixInstructionLog::ChangeFeeRecipient,
                ))),
                ProgramLog::Known(KnownProgramLog::PhoenixV1(PhoenixLog::SendingBatch {
                    batch: 1,
                    market_events: 2,
                    total_events_sent: 3,
                })),
                ProgramLog::Known(KnownProgramLog::PhoenixV1(PhoenixLog::Discriminant {
                    type_name: "MarketHeader".to_string(),
                    value: 123456789,
                })),
                ProgramLog::Known(KnownProgramLog::PhoenixV1(PhoenixLog::Static(
                    PhoenixStaticLog::BookIsEmpty,
                ))),
                ProgramLog::Known(KnownProgramLog::RaydiumAmm(RaydiumAmmLog::Init(InitLog {
                    time: 1,
                    pc_decimals: 6,
                    coin_decimals: 9,
                    pc_lot_size: 2,
                    coin_lot_size: 3,
                    pc_amount: 4,
                    coin_amount: 5,
                    market: [0x55; 32],
                }))),
                ProgramLog::Known(KnownProgramLog::RaydiumAmm(RaydiumAmmLog::Deposit(
                    DepositLog {
                        max_coin: 1,
                        max_pc: 2,
                        base: 3,
                        pool_coin: 4,
                        pool_pc: 5,
                        pool_lp: 6,
                        calc_pnl_x: u128::MAX,
                        calc_pnl_y: (1u128 << 127) + 42,
                        deduct_coin: 7,
                        deduct_pc: 8,
                        mint_lp: 9,
                    },
                ))),
                ProgramLog::Known(KnownProgramLog::RaydiumAmm(RaydiumAmmLog::Withdraw(
                    WithdrawLog {
                        withdraw_lp: 1,
                        user_lp: 2,
                        pool_coin: 3,
                        pool_pc: 4,
                        pool_lp: 5,
                        calc_pnl_x: 123_456_789_012_345_678_901_234_567_890u128,
                        calc_pnl_y: 0,
                        out_coin: 6,
                        out_pc: 7,
                    },
                ))),
                ProgramLog::Known(KnownProgramLog::RaydiumAmm(RaydiumAmmLog::SwapBaseIn(
                    SwapBaseInLog {
                        amount_in: 1,
                        minimum_out: 2,
                        direction: 3,
                        user_source: 4,
                        pool_coin: 5,
                        pool_pc: 6,
                        out_amount: 7,
                    },
                ))),
                ProgramLog::Known(KnownProgramLog::RaydiumAmm(RaydiumAmmLog::SwapBaseOut(
                    SwapBaseOutLog {
                        max_in: 1,
                        amount_out: 2,
                        direction: 3,
                        user_source: 4,
                        pool_coin: 5,
                        pool_pc: 6,
                        deduct_in: 7,
                    },
                ))),
                ProgramLog::Known(KnownProgramLog::Static(StaticProgramLog::MoneyBag)),
                ProgramLog::Known(KnownProgramLog::Static(
                    StaticProgramLog::NoArbitrageProfitFoundIndex(99),
                )),
            ]);
        }

        for (i, log) in fast_cases.iter().enumerate() {
            let mut bytes = wincode::config::serialize(log, cfg).unwrap();
            let exact_len = bytes.len();
            bytes.extend_from_slice(&[0xde, 0xad]);
            let mut slice = bytes.as_slice();
            let mut nm = false;
            let res = try_skip_fast_program_log(&mut slice, &mut nm);
            assert!(
                matches!(res, Some(Ok(()))),
                "case {i} ({log:?}) failed fast skip: {res:?}"
            );
            assert!(!nm, "case {i} unexpectedly flagged non-minimal");
            assert_eq!(
                bytes.len() - slice.len(),
                exact_len,
                "case {i} ({log:?}) consumed wrong byte count"
            );
        }

        // Pubkey-carrying Token2022 variants MUST return None and rewind `*r`!
        let fallback_log = ProgramLog::Token2022(Token2022Log::ErrorHarvestingFrom {
            account_key: CompactPubkey::Id(42),
            error: 7,
        });
        let bytes = wincode::config::serialize(&fallback_log, cfg).unwrap();
        let mut slice = bytes.as_slice();
        let mut nm = false;
        assert!(try_skip_fast_program_log(&mut slice, &mut nm).is_none());
        assert_eq!(slice.len(), bytes.len());
    }

    #[test]
    fn prescanned_v3_encode_matches_pass_a_bit_for_bit() {
        use blockzilla_program_logs::program_logs::{
            ProgramLog,
            token_2022::{Token2022Log, Token2022StaticLog},
        };
        let cfg = wincode_leb128_config();
        let raw_pk = [0xab; 32];
        let m0 = ArchiveV2HotMessagePayload::V0(ArchiveV2HotV0Message {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(10), CompactPubkey::Id(20)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(5),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0],
                data: ArchiveV2HotInstructionData::Raw(vec![7, 8, 9]),
            }],
            address_table_lookups: vec![OwnedCompactAddressTableLookup {
                account_key: CompactPubkey::Id(30),
                writable_indexes: vec![0],
                readonly_indexes: vec![],
            }],
        });
        let meta0 = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![1_000_000, 1, 500],
            post_balances: vec![995_000, 1, 500],
            inner_instructions: Some(vec![CompactInnerInstructions {
                index: 0,
                instructions: vec![CompactInnerInstruction {
                    program_id_index: 2,
                    accounts: vec![0],
                    data: vec![1],
                    stack_height: Some(2),
                }],
            }]),
            logs: Some(CompactLogStream {
                events: vec![
                    LogEvent::Invoke {
                        program: CompactPubkey::Id(20),
                        depth: 1,
                    },
                    LogEvent::ProgramLog(ProgramLog::Token2022(Token2022Log::Static(
                        Token2022StaticLog::InstructionTransferChecked,
                    ))),
                    LogEvent::ProgramLog(ProgramLog::Token2022(
                        Token2022Log::ErrorHarvestingFrom {
                            account_key: CompactPubkey::Raw(raw_pk),
                            error: 0,
                        },
                    )),
                ],
                strings: Default::default(),
                data: Default::default(),
            }),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![CompactPubkey::Id(40)],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(1234),
            cost_units: Some(5678),
        };
        let m0_bytes = wincode::config::serialize(&m0, cfg).unwrap();
        let d0_bytes = wincode::config::serialize(&meta0, cfg).unwrap();
        let blob = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: 100,
                parent_slot: 99,
                blockhash_id: 2,
                previous_blockhash_id: 1,
                block_time: Some(1_700_000_000),
                block_height: Some(50),
                rewards: None,
            },
            tx_count: 1,
            tx_rows: vec![ArchiveV2HotTxRow {
                tx_index: 0,
                flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA
                    | ARCHIVE_V2_TX_FLAG_HAS_LOGS
                    | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX
                    | ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES,
                message_offset: 0,
                message_len: m0_bytes.len() as u32,
                metadata_offset: 0,
                metadata_len: d0_bytes.len() as u32,
                signature_count: 1,
                reserved: [0; 3],
            }],
            message_bytes: m0_bytes,
            metadata_bytes: d0_bytes,
            consensus_block_id: None,
            block_markers: vec![],
        };
        let v2_bytes = wincode::config::serialize(&blob, cfg).unwrap();

        let mut scan_scratch = V3KeyScanScratch::default();
        let mut prescan = V3BlockPrescan::default();
        let mut ordered_ids: Vec<(u32, u32)> = Vec::new();
        let mut ordered_raws: Vec<([u8; 32], u32)> = Vec::new();
        scan_v2_blob_pubkeys_ordered_with_prescan(
            &v2_bytes,
            &mut scan_scratch,
            Some(&mut prescan),
            |pk, elig| {
                match pk {
                    CompactPubkey::Id(id) => {
                        if !ordered_ids.iter().any(|&(x, _)| x == id) {
                            ordered_ids.push((id, u32::from(elig)));
                        }
                    }
                    CompactPubkey::Raw(k) => {
                        if !ordered_raws.iter().any(|&(x, _)| x == k) {
                            ordered_raws.push((k, u32::from(elig)));
                        }
                    }
                }
                Ok(())
            },
        )
        .unwrap();

        // Remap: 10->4, 20->3, 30->2, 40->1, and Raw(raw_pk) -> Id(2) (aliasing old_id=30!)
        let atomic_map: Vec<AtomicU32> = (0..50).map(|_| AtomicU32::new(0)).collect();
        atomic_map[9].store(4, Ordering::Relaxed);
        atomic_map[19].store(3, Ordering::Relaxed);
        atomic_map[29].store(2, Ordering::Relaxed);
        atomic_map[39].store(1, Ordering::Relaxed);
        let raw_map = [(raw_pk, 2u32)];
        let opts = V3EncodeOptions {
            blockhash_id_override: Some((3, 2)),
            recent_blockhash_shift: 1,
            canonicalize_v3_tx_flags: true,
            pubkey_remap: V3PubkeyRemap {
                id_map: Some(V3PubkeyIdRemap::AtomicSlice(&atomic_map)),
                raw_map: Some(&raw_map),
            },
            ..Default::default()
        };

        let mut scratch_a = V3EncodeScratch::default();
        encode_v3_frames_from_v2_blob_into_scratch(&v2_bytes, opts, &mut scratch_a).unwrap();
        let mut scratch_p = V3EncodeScratch::default();
        encode_v3_frames_from_prescanned_v2_blob_into_scratch(
            &v2_bytes,
            opts,
            &ordered_ids,
            &ordered_raws,
            &prescan,
            &mut scratch_p,
        )
        .unwrap();

        assert_eq!(scratch_p.frame0, scratch_a.frame0);
        assert_eq!(scratch_p.frame1_bytes, scratch_a.frame1_bytes);
        assert_eq!(scratch_p.frame2_bytes, scratch_a.frame2_bytes);
        assert_eq!(scratch_p.frame3_bytes, scratch_a.frame3_bytes);
        assert_eq!(scratch_p.block_sig_counts, scratch_a.block_sig_counts);
    }

    #[test]
    fn fast_varint_read_write_and_swar_skip_match_scalar_across_all_boundaries() {
        let mut vals: Vec<u64> = vec![
            0,
            1,
            0x7f,
            0x80,
            0x81,
            0x3fff,
            0x4000,
            0x1f_ffff,
            0x20_0000,
            0x0fff_ffff,
            0x1000_0000,
            u32::MAX as u64,
            (u32::MAX as u64) + 1,
            (1u64 << 35) - 1,
            1u64 << 35,
            (1u64 << 42) - 1,
            1u64 << 42,
            (1u64 << 49) - 1,
            1u64 << 49,
            (1u64 << 56) - 1,
            1u64 << 56,
            (1u64 << 63) - 1,
            1u64 << 63,
            u64::MAX,
        ];
        for i in 0..256u64 {
            vals.push(i.wrapping_mul(1_000_000_007));
        }
        let mut buf = Vec::new();
        let mut scalar_buf = Vec::new();
        for &v in &vals {
            write_u64(&mut buf, v);
            if v < 0x80 {
                scalar_buf.push(v as u8);
            } else {
                write_u64_multi_scalar(&mut scalar_buf, v);
            }
        }
        assert_eq!(
            buf, scalar_buf,
            "BMI2/fast write_u64 must match scalar exact bytes"
        );

        // Verify read_u64_track across the entire packed buffer (including short tail < 8 bytes)
        let mut r = buf.as_slice();
        let mut nm = false;
        for &expected in &vals {
            assert_eq!(read_u64_track(&mut r, &mut nm).unwrap(), expected);
        }
        assert!(r.is_empty());
        assert!(!nm);

        // Verify SWAR skip_n_varints consumes exact buffer length
        let mut r_skip = buf.as_slice();
        skip_n_varints(&mut r_skip, vals.len()).unwrap();
        assert!(r_skip.is_empty());

        // Verify read_u32_track across u32 boundary values
        let u32_vals = [
            0u32,
            1,
            127,
            128,
            16383,
            16384,
            2_097_151,
            2_097_152,
            268_435_455,
            268_435_456,
            u32::MAX,
        ];
        let mut b32 = Vec::new();
        for &v in &u32_vals {
            write_u32(&mut b32, v);
        }
        let mut r32 = b32.as_slice();
        let mut nm32 = false;
        for &expected in &u32_vals {
            assert_eq!(read_u32_track(&mut r32, &mut nm32).unwrap(), expected);
        }
        assert!(r32.is_empty());
        assert!(!nm32);

        // Verify non-minimal detection in BMI2/scalar paths
        let non_min_2b = [0x81u8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let mut r_nm = non_min_2b.as_slice();
        let mut flag = false;
        assert_eq!(read_u64_track(&mut r_nm, &mut flag).unwrap(), 1);
        assert!(flag);
        let mut r_nm32 = non_min_2b.as_slice();
        let mut flag32 = false;
        assert_eq!(read_u32_track(&mut r_nm32, &mut flag32).unwrap(), 1);
        assert!(flag32);

        // Verify overflow rejection in SWAR skip_n_varints (11 continuation bytes)
        let mut bad = vec![0x81u8; 20];
        bad.push(0x01);
        let mut r_bad = bad.as_slice();
        assert!(skip_n_varints(&mut r_bad, 12).is_err());
    }

    #[test]
    fn scratch_encode_frame0_v4_matches_header_v4_and_roundtrips_with_context() {
        let cfg = wincode_leb128_config();
        let m0 = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(10), CompactPubkey::Id(20)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(5),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0],
                data: ArchiveV2HotInstructionData::Raw(vec![7, 8, 9]),
            }],
        });
        let meta0 = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![1_000_000, 1],
            post_balances: vec![995_000, 1],
            inner_instructions: None,
            logs: None,
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(1234),
            cost_units: Some(5678),
        };
        let m0_bytes = wincode::config::serialize(&m0, cfg).unwrap();
        let meta0_bytes = wincode::config::serialize(&meta0, cfg).unwrap();
        let block = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: 432_005,
                parent_slot: 432_004,
                blockhash_id: 6,
                previous_blockhash_id: 5,
                block_time: Some(1_700_000_005),
                block_height: Some(123_456),
                rewards: Some(ArchiveV2HotRewards {
                    num_partitions: None,
                    decoded: vec![CompactReward {
                        pubkey: CompactPubkey::Id(10),
                        lamports: 5_000,
                        post_balance: 995_000,
                        reward_type: 1,
                        commission: None,
                        commission_bps: None,
                    }],
                }),
            },
            tx_count: 1,
            tx_rows: vec![ArchiveV2HotTxRow {
                tx_index: 0,
                flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA
                    | ARCHIVE_V2_TX_FLAG_HAS_LOGS
                    | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX
                    | ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES,
                message_offset: 0,
                message_len: m0_bytes.len() as u32,
                metadata_offset: 0,
                metadata_len: meta0_bytes.len() as u32,
                signature_count: 1,
                reserved: [0; 3],
            }],
            message_bytes: m0_bytes,
            metadata_bytes: meta0_bytes,
            consensus_block_id: None,
            block_markers: vec![vec![0xde, 0xad, 0xbe, 0xef]],
        };
        let mut scratch = V3EncodeScratch::default();
        let summary = encode_v3_frames_from_hot_block_into_scratch(
            &block,
            V3EncodeOptions::default(),
            &mut scratch,
        )
        .unwrap();
        assert_eq!(summary.slot, block.header.slot);
        assert_eq!(summary.parent_slot, block.header.parent_slot);
        assert_eq!(summary.block_height, block.header.block_height);
        assert_eq!(
            summary.rewards_kind,
            crate::ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY
        );
        assert!(summary.has_alpenglow_markers);
        assert!(
            decode_v3_frame1_has_block_markers(&scratch.frame1_bytes, summary.tx_count).unwrap()
        );

        let via_header = scratch.frame0.encode_v4().unwrap();
        let via_scratch = scratch.encode_frame0_v4_into_buf().unwrap().to_vec();
        assert_eq!(via_scratch, via_header);

        let mut concat = Vec::new();
        concat.extend_from_slice(&via_scratch);
        concat.extend_from_slice(&scratch.frame1_bytes);
        concat.extend_from_slice(&scratch.frame2_bytes);
        concat.extend_from_slice(&scratch.frame3_bytes);

        let ctx = ArchiveV3Frame0Context {
            slot: block.header.slot,
            parent_slot: block.header.parent_slot,
            blockhash_id: block.header.blockhash_id,
            previous_blockhash_id: block.header.previous_blockhash_id,
            block_time: block.header.block_time,
            block_height: block.header.block_height,
            reward_count: ARCHIVE_V3_REWARD_COUNT_DEFERRED,
            has_rewards_envelope: true,
            slot_stored_lens: [11, 22, 33],
        };
        let mut dec_scratch = V3DecodeScratch::default();
        let (f0_dec, blob_dec) = decode_v3_concat_uncompressed_with_context_and_scratch(
            &concat,
            Some(ctx),
            true,
            true,
            &mut dec_scratch,
        )
        .unwrap();
        assert_eq!(f0_dec.slot, block.header.slot);
        assert_eq!(f0_dec.block_program_ids, scratch.frame0.block_program_ids);
        assert_eq!(blob_dec.block_markers, block.block_markers);
        assert_eq!(blob_dec.message_bytes, block.message_bytes);
        assert_eq!(blob_dec.metadata_bytes, block.metadata_bytes);
    }

    #[test]
    fn v3_frame0_block_filter_and_tx_sig_slice_range() {
        let f0 = ArchiveV3Frame0Header {
            format_version: ARCHIVE_V3_FRAME0_VERSION,
            slot: 100,
            parent_slot: 99,
            blockhash_id: 10,
            previous_blockhash_id: 9,
            block_time: Some(1_700_000_000),
            block_height: Some(50),
            tx_count: 3,
            reward_count: 0,
            has_rewards_envelope: false,
            frame1a_compressed_len: 0,
            slot_stored_lens: [1, 2, 3],
            block_pubkey_ids: vec![5, 10, 42, 99],
            block_pubkey_raws: vec![[7u8; 32]],
            reward_only_pubkey_ids: Vec::new(),
            reward_only_pubkey_raws: Vec::new(),
            block_program_ids: vec![10, 99],
            block_program_raws: Vec::new(),
            block_blockhash_ids: vec![9, 10],
            block_vote_refs: Vec::new(),
            block_mints: vec![CompactBlockMint {
                mint: CompactPubkey::Id(3), // local ID 3 -> epoch ID 42
                program_id: Some(CompactPubkey::Id(2)),
                decimals: 6,
            }],
            signature_counts: vec![1, 3, 2],
        };

        assert_eq!(f0.tx_signature_slice_range(0), Some((0, 1)));
        assert_eq!(f0.tx_signature_slice_range(1), Some((1, 3)));
        assert_eq!(f0.tx_signature_slice_range(2), Some((4, 2)));
        assert_eq!(f0.tx_signature_slice_range(3), None);

        let mut lids = Vec::new();
        f0.matched_local_ids(&[42, 777, 5], &[[7u8; 32]], &mut lids);
        assert_eq!(lids, vec![1, 3, 5]);

        assert!(V3Frame0BlockFilter::default().matches(&f0));
        assert!(V3Frame0BlockFilter::for_pubkeys([42], []).matches(&f0));
        assert!(!V3Frame0BlockFilter::for_pubkeys([43], []).matches(&f0));
        assert!(V3Frame0BlockFilter::for_pubkeys([], [[7u8; 32]]).matches(&f0));
        assert!(V3Frame0BlockFilter::for_programs([99], []).matches(&f0));
        assert!(!V3Frame0BlockFilter::for_programs([42], []).matches(&f0));
        assert!(V3Frame0BlockFilter::for_mints([42], []).matches(&f0));
        assert!(!V3Frame0BlockFilter::for_mints([43], []).matches(&f0));
        // Conjunctive AND across program + mint groups
        let mut combined = V3Frame0BlockFilter::for_programs([10], []);
        combined.any_mint_ids = vec![42];
        assert!(combined.matches(&f0));
        combined.any_mint_ids = vec![43];
        assert!(!combined.matches(&f0));
        combined.impossible = true;
        assert!(!combined.matches(&f0));
    }

    #[test]
    fn visit_v3_block_tx_accounts_matches_full_decode_across_alt_tokens_and_errors() {
        let cfg = wincode_leb128_config();
        // tx 0: Legacy, opens/modifies token account on key Id(1) owned by Id(11), mint Id(10)
        let m0 = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(1), CompactPubkey::Id(2)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(10),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0],
                data: ArchiveV2HotInstructionData::Raw(vec![1, 2, 3]),
            }],
        });
        let meta0 = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![1_000_000, 1],
            post_balances: vec![995_000, 1],
            inner_instructions: Some(vec![]),
            logs: None,
            pre_token_balances: vec![CompactTokenBalance {
                account_index: 0,
                mint: Some(CompactPubkey::Id(10)),
                owner: Some(CompactPubkey::Id(11)),
                program_id: Some(CompactPubkey::Id(2)),
                amount: 500,
                decimals: 6,
            }],
            post_token_balances: vec![CompactTokenBalance {
                account_index: 0,
                mint: Some(CompactPubkey::Id(10)),
                owner: Some(CompactPubkey::Id(11)),
                program_id: Some(CompactPubkey::Id(2)),
                amount: 450,
                decimals: 6,
            }],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(1_000),
            cost_units: Some(2_000),
        };

        // tx 1: V0 with ALT lookup (cache miss), custom fee, err, token delta + new token acct on loaded key, return_data
        let m1 = ArchiveV2HotMessagePayload::V0(ArchiveV2HotV0Message {
            header: CompactMessageHeader {
                num_required_signatures: 2,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![
                CompactPubkey::Id(1),
                CompactPubkey::Id(7),
                CompactPubkey::Id(3),
            ],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(10),
            instructions: vec![
                ArchiveV2HotInstruction {
                    program_id_index: 2,
                    accounts: vec![0, 3],
                    data: ArchiveV2HotInstructionData::Raw(vec![9, 8]),
                },
                ArchiveV2HotInstruction {
                    program_id_index: 4,
                    accounts: vec![1],
                    data: ArchiveV2HotInstructionData::Raw(vec![7]),
                },
            ],
            address_table_lookups: vec![OwnedCompactAddressTableLookup {
                account_key: CompactPubkey::Id(4),
                writable_indexes: vec![0],
                readonly_indexes: vec![1],
            }],
        });
        let meta1 = CompactMetaV1 {
            err: Some(CompactTransactionError::InstructionError(
                0,
                CompactInstructionError::Custom(7),
            )),
            fee: 15_000,
            pre_balances: vec![995_000, 50_000, 1, 100, 200],
            post_balances: vec![980_000, 50_000, 1, 100, 200],
            inner_instructions: Some(vec![]),
            logs: None,
            pre_token_balances: vec![CompactTokenBalance {
                account_index: 0,
                mint: Some(CompactPubkey::Id(10)),
                owner: Some(CompactPubkey::Id(11)),
                program_id: Some(CompactPubkey::Id(2)),
                amount: 450,
                decimals: 6,
            }],
            post_token_balances: vec![
                CompactTokenBalance {
                    account_index: 0,
                    mint: Some(CompactPubkey::Id(10)),
                    owner: Some(CompactPubkey::Id(11)),
                    program_id: Some(CompactPubkey::Id(2)),
                    amount: 400,
                    decimals: 6,
                },
                CompactTokenBalance {
                    account_index: 3,
                    mint: Some(CompactPubkey::Id(12)),
                    owner: Some(CompactPubkey::Id(13)),
                    program_id: Some(CompactPubkey::Id(2)),
                    amount: 99,
                    decimals: 9,
                },
            ],
            rewards: vec![CompactReward {
                pubkey: CompactPubkey::Id(14),
                lamports: 10,
                post_balance: 10,
                reward_type: 1,
                commission: None,
                commission_bps: None,
            }],
            loaded_writable_addresses: vec![CompactPubkey::Id(5)],
            loaded_readonly_addresses: vec![CompactPubkey::Id(6)],
            return_data: Some(blockzilla_compact::CompactReturnData {
                program_id: CompactPubkey::Id(3),
                data: vec![0xde, 0xad],
            }),
            compute_units_consumed: Some(3_000),
            cost_units: None,
        };

        // tx 2: V0 hitting ALT cache + closing token acct 3 (pre only!) + changing owner on acct 0 (override!)
        let m2 = ArchiveV2HotMessagePayload::V0(ArchiveV2HotV0Message {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(1), CompactPubkey::Id(3)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(10),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0, 2],
                data: ArchiveV2HotInstructionData::Raw(vec![5]),
            }],
            address_table_lookups: vec![OwnedCompactAddressTableLookup {
                account_key: CompactPubkey::Id(4),
                writable_indexes: vec![0],
                readonly_indexes: vec![1],
            }],
        });
        let meta2 = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![980_000, 1, 100, 200],
            post_balances: vec![975_000, 1, 100, 200],
            inner_instructions: Some(vec![]),
            logs: None,
            pre_token_balances: vec![
                CompactTokenBalance {
                    account_index: 0,
                    mint: Some(CompactPubkey::Id(10)),
                    owner: Some(CompactPubkey::Id(11)),
                    program_id: Some(CompactPubkey::Id(2)),
                    amount: 400,
                    decimals: 6,
                },
                CompactTokenBalance {
                    account_index: 2,
                    mint: Some(CompactPubkey::Id(12)),
                    owner: Some(CompactPubkey::Id(13)),
                    program_id: Some(CompactPubkey::Id(2)),
                    amount: 99,
                    decimals: 9,
                },
            ],
            post_token_balances: vec![CompactTokenBalance {
                account_index: 0,
                mint: Some(CompactPubkey::Id(10)),
                owner: Some(CompactPubkey::Id(15)), // owner changed -> Override op!
                program_id: Some(CompactPubkey::Id(2)),
                amount: 400,
                decimals: 6,
            }],
            rewards: vec![],
            loaded_writable_addresses: vec![CompactPubkey::Id(5)],
            loaded_readonly_addresses: vec![CompactPubkey::Id(6)],
            return_data: None,
            compute_units_consumed: None,
            cost_units: Some(500),
        };

        let em0 = wincode::config::serialize(&m0, cfg).unwrap();
        let em1 = wincode::config::serialize(&m1, cfg).unwrap();
        let em2 = wincode::config::serialize(&m2, cfg).unwrap();
        let ed0 = wincode::config::serialize(&meta0, cfg).unwrap();
        let ed1 = wincode::config::serialize(&meta1, cfg).unwrap();
        let ed2 = wincode::config::serialize(&meta2, cfg).unwrap();

        let mut message_bytes = Vec::new();
        let mut metadata_bytes = Vec::new();
        let mut tx_rows = Vec::new();
        for (ti, (em, ed, flags, sigs)) in [
            (em0, ed0, ARCHIVE_V2_TX_FLAG_HAS_METADATA, 1u8),
            (
                em1,
                ed1,
                ARCHIVE_V2_TX_FLAG_HAS_METADATA
                    | ARCHIVE_V2_TX_FLAG_HAS_ERROR
                    | ARCHIVE_V2_TX_FLAG_MESSAGE_V0
                    | ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES,
                2u8,
            ),
            (
                em2,
                ed2,
                ARCHIVE_V2_TX_FLAG_HAS_METADATA
                    | ARCHIVE_V2_TX_FLAG_MESSAGE_V0
                    | ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES,
                1u8,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let m_off = message_bytes.len() as u32;
            message_bytes.extend_from_slice(&em);
            let d_off = metadata_bytes.len() as u32;
            metadata_bytes.extend_from_slice(&ed);
            tx_rows.push(ArchiveV2HotTxRow {
                tx_index: ti as u32,
                flags,
                message_offset: m_off,
                message_len: em.len() as u32,
                metadata_offset: d_off,
                metadata_len: ed.len() as u32,
                signature_count: sigs,
                reserved: [0; 3],
            });
        }

        let orig = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: 475_000_000,
                parent_slot: 474_999_999,
                blockhash_id: 1,
                previous_blockhash_id: 0,
                block_time: Some(1_760_000_000),
                block_height: Some(450_000_000),
                rewards: Some(ArchiveV2HotRewards {
                    num_partitions: Some(1),
                    decoded: vec![CompactReward {
                        pubkey: CompactPubkey::Id(16),
                        lamports: 42_000,
                        post_balance: 1_042_000,
                        reward_type: 1,
                        commission: Some(5),
                        commission_bps: None,
                    }],
                }),
            },
            tx_count: 3,
            tx_rows,
            message_bytes,
            metadata_bytes,
            consensus_block_id: None,
            block_markers: vec![],
        };

        let parts = encode_v3_frames_from_hot_block(&orig).unwrap();
        assert!(v3_frame1_needs_frame2_for_accounts(&parts.frame1_bytes, 3).unwrap());

        let mut scan_scratch = V3TxAccountScanScratch::default();

        // 1. WithTokenBalances mode: verify 100% exact parity with original tx accounts, signers,
        // loaded writable/readonly, outer program indices, token owners, and token mints.
        let mut seen = Vec::new();
        visit_v3_block_tx_accounts_with_scratch::<String, _>(
            &parts.frame0,
            &parts.frame1_bytes,
            Some(&parts.frame2_bytes),
            V3TxAccountScanMode::WithTokenBalances,
            &mut scan_scratch,
            |tx| {
                let res_slice = |s: &[CompactPubkey]| -> Vec<CompactPubkey> {
                    s.iter()
                        .map(|&pk| parts.frame0.resolve_local_cpk(pk).unwrap())
                        .collect()
                };
                let sort_key = |pk: &CompactPubkey| match *pk {
                    CompactPubkey::Id(id) => (0u8, id, [0u8; 32]),
                    CompactPubkey::Raw(r) => (1u8, 0u32, r),
                };
                let mut owners = res_slice(tx.token_owners);
                owners.sort_unstable_by_key(sort_key);
                owners.dedup();
                let mut mints = res_slice(tx.token_mints);
                mints.sort_unstable_by_key(sort_key);
                mints.dedup();
                seen.push((
                    tx.tx_index,
                    tx.flags,
                    tx.signature_count,
                    tx.num_required_signatures,
                    res_slice(tx.static_keys),
                    res_slice(tx.loaded_writable),
                    res_slice(tx.loaded_readonly),
                    tx.outer_program_indices.to_vec(),
                    owners,
                    mints,
                ));
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(seen.len(), 3);
        // tx 0
        assert_eq!(seen[0].0, 0);
        assert_eq!(seen[0].2, 1);
        assert_eq!(seen[0].4, vec![CompactPubkey::Id(1), CompactPubkey::Id(2)]);
        assert!(seen[0].5.is_empty());
        assert!(seen[0].6.is_empty());
        assert_eq!(seen[0].7, vec![1]);
        assert_eq!(seen[0].8, vec![CompactPubkey::Id(11)]);
        assert_eq!(seen[0].9, vec![CompactPubkey::Id(10)]);
        // tx 1 (ALT miss + new token acct on loaded key)
        assert_eq!(seen[1].0, 1);
        assert_eq!(seen[1].2, 2);
        assert_eq!(seen[1].3, 2);
        assert_eq!(
            seen[1].4,
            vec![
                CompactPubkey::Id(1),
                CompactPubkey::Id(7),
                CompactPubkey::Id(3)
            ]
        );
        assert_eq!(seen[1].5, vec![CompactPubkey::Id(5)]);
        assert_eq!(seen[1].6, vec![CompactPubkey::Id(6)]);
        assert_eq!(seen[1].7, vec![2, 4]);
        assert_eq!(
            seen[1].8,
            vec![CompactPubkey::Id(11), CompactPubkey::Id(13)]
        );
        assert_eq!(
            seen[1].9,
            vec![CompactPubkey::Id(10), CompactPubkey::Id(12)]
        );
        // tx 2 (ALT hit + closed token acct + owner override!)
        assert_eq!(seen[2].0, 2);
        assert_eq!(seen[2].4, vec![CompactPubkey::Id(1), CompactPubkey::Id(3)]);
        assert_eq!(seen[2].5, vec![CompactPubkey::Id(5)]);
        assert_eq!(seen[2].6, vec![CompactPubkey::Id(6)]);
        assert_eq!(seen[2].7, vec![1]);
        assert_eq!(
            seen[2].8,
            vec![
                CompactPubkey::Id(11),
                CompactPubkey::Id(13),
                CompactPubkey::Id(15)
            ]
        );
        assert_eq!(
            seen[2].9,
            vec![CompactPubkey::Id(10), CompactPubkey::Id(12)]
        );

        // 2. AccountsOnly mode: exact same static/loaded/outer_program_indices, empty token slices.
        let mut acct_only_count = 0usize;
        visit_v3_block_tx_accounts_with_scratch::<String, _>(
            &parts.frame0,
            &parts.frame1_bytes,
            Some(&parts.frame2_bytes),
            V3TxAccountScanMode::AccountsOnly,
            &mut scan_scratch,
            |tx| {
                let i = tx.tx_index as usize;
                let res = |s: &[CompactPubkey]| -> Vec<CompactPubkey> {
                    s.iter()
                        .map(|&pk| parts.frame0.resolve_local_cpk(pk).unwrap())
                        .collect()
                };
                assert_eq!(res(tx.static_keys), seen[i].4);
                assert_eq!(res(tx.loaded_writable), seen[i].5);
                assert_eq!(res(tx.loaded_readonly), seen[i].6);
                assert_eq!(tx.outer_program_indices, seen[i].7.as_slice());
                assert!(tx.token_owners.is_empty());
                assert!(tx.token_mints.is_empty());
                acct_only_count += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(acct_only_count, 3);

        // 3. F0+F1 only (frame2_bytes = None): exact signers, flags (HAS_METADATA/HAS_ERROR intact!), static keys.
        let mut f1_flags = Vec::new();
        visit_v3_block_tx_accounts_with_scratch::<String, _>(
            &parts.frame0,
            &parts.frame1_bytes,
            None,
            V3TxAccountScanMode::AccountsOnly,
            &mut scan_scratch,
            |tx| {
                assert!(tx.has_metadata());
                assert_eq!(tx.has_error(), tx.tx_index == 1);
                assert!(tx.loaded_writable.is_empty());
                assert!(tx.loaded_readonly.is_empty());
                f1_flags.push((tx.tx_index, tx.required_signers().len(), tx.has_error()));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(f1_flags, vec![(0, 1, false), (1, 2, true), (2, 1, false)]);
    }

    #[test]
    fn count_v3_block_with_scratch_matches_full_state_ledger_and_block_modes() {
        let cfg = wincode_leb128_config();
        let m0 = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(1), CompactPubkey::Id(2)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(10),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0],
                data: ArchiveV2HotInstructionData::Raw(vec![1, 2, 3]),
            }],
        });
        let meta0 = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![1_000_000, 1],
            post_balances: vec![995_000, 1],
            inner_instructions: Some(vec![CompactInnerInstructions {
                index: 0,
                instructions: vec![
                    CompactInnerInstruction {
                        program_id_index: 1,
                        accounts: vec![0],
                        data: vec![0xaa],
                        stack_height: Some(2),
                    },
                    CompactInnerInstruction {
                        program_id_index: 1,
                        accounts: vec![0],
                        data: vec![0xbb],
                        stack_height: Some(2),
                    },
                ],
            }]),
            logs: None,
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(1_000),
            cost_units: None,
        };
        let m1 = ArchiveV2HotMessagePayload::V0(ArchiveV2HotV0Message {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(1), CompactPubkey::Id(3)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(10),
            instructions: vec![
                ArchiveV2HotInstruction {
                    program_id_index: 1,
                    accounts: vec![0],
                    data: ArchiveV2HotInstructionData::Raw(vec![9]),
                },
                ArchiveV2HotInstruction {
                    program_id_index: 1,
                    accounts: vec![0],
                    data: ArchiveV2HotInstructionData::Raw(vec![8]),
                },
            ],
            address_table_lookups: vec![OwnedCompactAddressTableLookup {
                account_key: CompactPubkey::Id(4),
                writable_indexes: vec![0],
                readonly_indexes: vec![1],
            }],
        });
        let meta1 = CompactMetaV1 {
            err: Some(CompactTransactionError::AccountInUse),
            fee: 5_000,
            pre_balances: vec![995_000, 1, 10, 20],
            post_balances: vec![990_000, 1, 10, 20],
            inner_instructions: Some(vec![]),
            logs: None,
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![CompactPubkey::Id(5)],
            loaded_readonly_addresses: vec![CompactPubkey::Id(6)],
            return_data: None,
            compute_units_consumed: None,
            cost_units: None,
        };

        let em0 = wincode::config::serialize(&m0, cfg).unwrap();
        let em1 = wincode::config::serialize(&m1, cfg).unwrap();
        let ed0 = wincode::config::serialize(&meta0, cfg).unwrap();
        let ed1 = wincode::config::serialize(&meta1, cfg).unwrap();

        let mut message_bytes = Vec::new();
        let mut metadata_bytes = Vec::new();
        message_bytes.extend_from_slice(&em0);
        let m1_off = message_bytes.len() as u32;
        message_bytes.extend_from_slice(&em1);
        metadata_bytes.extend_from_slice(&ed0);
        let d1_off = metadata_bytes.len() as u32;
        metadata_bytes.extend_from_slice(&ed1);

        let orig = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: 475_000_001,
                parent_slot: 475_000_000,
                blockhash_id: 2,
                previous_blockhash_id: 1,
                block_time: Some(1_760_000_001),
                block_height: Some(450_000_001),
                rewards: None,
            },
            tx_count: 2,
            tx_rows: vec![
                ArchiveV2HotTxRow {
                    tx_index: 0,
                    flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX,
                    message_offset: 0,
                    message_len: em0.len() as u32,
                    metadata_offset: 0,
                    metadata_len: ed0.len() as u32,
                    signature_count: 1,
                    reserved: [0; 3],
                },
                ArchiveV2HotTxRow {
                    tx_index: 1,
                    flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA
                        | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX
                        | ARCHIVE_V2_TX_FLAG_HAS_ERROR
                        | ARCHIVE_V2_TX_FLAG_MESSAGE_V0
                        | ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES,
                    message_offset: m1_off,
                    message_len: em1.len() as u32,
                    metadata_offset: d1_off,
                    metadata_len: ed1.len() as u32,
                    signature_count: 1,
                    reserved: [0; 3],
                },
            ],
            message_bytes,
            metadata_bytes,
            consensus_block_id: None,
            block_markers: vec![],
        };

        let parts = encode_v3_frames_from_hot_block(&orig).unwrap();
        let mut scratch = V3TxAccountScanScratch::default();

        // Full (F0+F1+F2+F3): 2 txs, 1 + 2 outer + 2 inner = 5 ix, 2 inner_ix!
        let full = count_v3_block_with_scratch(
            &parts.frame0,
            &parts.frame1_bytes,
            Some(&parts.frame2_bytes),
            Some(&parts.frame3_bytes),
            &mut scratch,
        )
        .unwrap();
        assert_eq!(full.transactions, 2);
        assert_eq!(full.instructions, 5);
        assert_eq!(full.inner_instructions, 2);
        assert_eq!(full.incomplete_cpi, 0);
        assert_eq!(full.checksum, 2u64 ^ (5u64 << 17) ^ 475_000_001);

        // State (F0+F1+F2): 2 txs, 3 outer ix, 0 inner_ix
        let state = count_v3_block_with_scratch(
            &parts.frame0,
            &parts.frame1_bytes,
            Some(&parts.frame2_bytes),
            None,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(state.transactions, 2);
        assert_eq!(state.instructions, 3);
        assert_eq!(state.inner_instructions, 0);

        // Ledger (F0+F1): 2 txs, 3 outer ix, 0 inner_ix
        let ledger = count_v3_block_with_scratch(
            &parts.frame0,
            &parts.frame1_bytes,
            None,
            None,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(ledger.transactions, 2);
        assert_eq!(ledger.instructions, 3);
        assert_eq!(ledger.inner_instructions, 0);

        // Block (rows only): 2 txs
        let blk =
            count_v3_block_rows_only(&parts.frame0, &parts.frame1_bytes, &mut scratch).unwrap();
        assert_eq!(blk.transactions, 2);

        // Zero-alloc Frame 0 decode reuse parity across v3 and v4
        let enc_v3 = parts.frame0.encode().unwrap();
        let mut reused = ArchiveV3Frame0Header::default();
        decode_v3_frame0_into(&enc_v3, &mut reused).unwrap();
        assert_eq!(reused, parts.frame0);
        // Second call into the same struct must overwrite cleanly without stale elements
        decode_v3_frame0_into(&enc_v3, &mut reused).unwrap();
        assert_eq!(reused, parts.frame0);
    }

    #[test]
    fn skip_system_program_log_matches_wincode_across_all_23_variants() {
        use blockzilla_program_logs::program_logs::system_program::{
            NonceAction, PubkeyOrString, SystemAddress, SystemInstructionLog, SystemProgramLog,
        };
        let cfg = wincode_leb128_config();
        let pk = CompactPubkey::Id(7);
        let pos_pk = PubkeyOrString::Pubkey(CompactPubkey::Id(9));
        let pos_txt = PubkeyOrString::Text(42);
        let addr_pk = SystemAddress::Pubkey(pos_pk);
        let addr_dbg_some = SystemAddress::Debug {
            address: pos_txt,
            base: Some(pos_pk),
        };
        let addr_dbg_none = SystemAddress::Debug {
            address: pos_pk,
            base: None,
        };
        let cases = [
            SystemProgramLog::Instruction(SystemInstructionLog::RevokePendingActivation),
            SystemProgramLog::CreateAddressMismatch {
                provided_addr: pk,
                derived_addr: pos_txt,
            },
            SystemProgramLog::CreateAccountAlreadyInUse { addr: addr_pk },
            SystemProgramLog::AllocateAlreadyInUse {
                addr: addr_dbg_some,
            },
            SystemProgramLog::AllocateToMustSign {
                addr: addr_dbg_none,
            },
            SystemProgramLog::AllocateAccountAlreadyInUse { addr: addr_pk },
            SystemProgramLog::AllocateRequestedTooLarge {
                requested: 1_000_000,
                max_allowed: 10_000_000,
            },
            SystemProgramLog::AssignAccountMustSign {
                addr: addr_dbg_some,
            },
            SystemProgramLog::CreateAccountAccountAlreadyInUse {
                addr: addr_dbg_none,
            },
            SystemProgramLog::CreateAccountDataSizeLimitedInInnerInstructions { limit: 10_240 },
            SystemProgramLog::TransferFromMustNotCarryData,
            SystemProgramLog::TransferFromMustSign { from: pk },
            SystemProgramLog::TransferInsufficient {
                have: 500,
                need: 900_000,
            },
            SystemProgramLog::TransferFromAddressMismatch {
                provided_addr: pk,
                derived_addr: pos_pk,
            },
            SystemProgramLog::AdvanceNonceRecentBlockhashesEmpty,
            SystemProgramLog::InitializeNonceRecentBlockhashesEmpty,
            SystemProgramLog::AuthorizeNonceAccount { msg: 123 },
            SystemProgramLog::NonceAccountMustBeWriteable {
                action: NonceAction::Advance,
                account: pos_pk,
            },
            SystemProgramLog::NonceAccountMustBeSigner {
                action: NonceAction::Withdraw,
                account: pos_txt,
            },
            SystemProgramLog::NonceAccountMustSign {
                action: NonceAction::Initialize,
                account: pos_pk,
            },
            SystemProgramLog::NonceAccountStateInvalid {
                action: NonceAction::Authorize,
                account: pos_txt,
            },
            SystemProgramLog::NonceInsufficientLamports {
                action: NonceAction::Withdraw,
                have: 1,
                need: 2_000_000,
            },
            SystemProgramLog::NonceCanOnlyAdvanceOncePerSlot {
                action: NonceAction::Advance,
            },
        ];
        for (idx, sys) in cases.iter().enumerate() {
            let ev = LogEvent::System(*sys);
            let mut bytes = wincode::config::serialize(&ev, cfg).unwrap();
            bytes.push(0xAA); // sentinel byte
            let mut r = bytes.as_slice();
            let mut nm = false;
            assert_eq!(read_u32_track(&mut r, &mut nm).unwrap(), 0);
            skip_system_program_log(&mut r, &mut nm)
                .unwrap_or_else(|e| panic!("variant {idx} failed: {e}"));
            assert_eq!(r, &[0xAA], "variant {idx} consumed wrong byte count");
        }
    }

    #[test]
    fn skip_n_varints_handles_long_runs_and_exact_10_byte_overflow_boundary() {
        // 64 mixed 1..=10-byte varints (exercises AVX2 32-byte loop + SWAR 8-byte loop + scalar tail)
        let mut buf = Vec::new();
        let vals: [u64; 64] = core::array::from_fn(|i| match i % 5 {
            0 => i as u64,
            1 => 300 + i as u64,
            2 => 100_000 + i as u64,
            3 => 1u64 << 42,
            _ => u64::MAX, // 10-byte max valid LEB128 (9 continuation bytes + 1 term byte)
        });
        for v in vals {
            write_u64(&mut buf, v);
        }
        buf.push(0x5A);
        let mut r = buf.as_slice();
        skip_n_varints(&mut r, vals.len()).unwrap();
        assert_eq!(r, &[0x5A]);

        // 10 continuation bytes inside a 64-varint buffer MUST fail overflow!
        let mut bad = vec![0x01u8; 25];
        bad.extend_from_slice(&[0x80u8; 10]); // 10 continuation bytes -> >= 11-byte varint!
        bad.push(0x01);
        bad.extend_from_slice(&[0x01u8; 40]);
        let mut br = bad.as_slice();
        assert!(skip_n_varints(&mut br, 60).is_err());
    }

    #[test]
    fn v3_frame0_matches_filter_raw_matches_full_decode_across_all_predicates() {
        let f0 = ArchiveV3Frame0Header {
            format_version: ARCHIVE_V3_FRAME0_VERSION_V4,
            slot: 100,
            parent_slot: 99,
            blockhash_id: 1,
            previous_blockhash_id: 0,
            block_time: Some(1_700_000_000),
            block_height: Some(50),
            reward_count: 0,
            has_rewards_envelope: false,
            tx_count: 4,
            frame1a_compressed_len: 0,
            slot_stored_lens: [10, 20, 30],
            block_pubkey_ids: vec![2, 150, 20_000, 1_500_000, 24_000_000],
            block_pubkey_raws: Vec::new(),
            reward_only_pubkey_ids: Vec::new(),
            reward_only_pubkey_raws: Vec::new(),
            block_program_ids: vec![150, 1_500_000],
            block_program_raws: Vec::new(),
            block_blockhash_ids: vec![1],
            block_vote_refs: Vec::new(),
            block_mints: vec![CompactBlockMint {
                mint: CompactPubkey::Id(3), // local ID 3 -> epoch ID 20_000
                program_id: Some(CompactPubkey::Id(2)),
                decimals: 6,
            }],
            signature_counts: vec![1, 1, 2, 1],
        };
        let mut raw_v4 = Vec::new();
        f0.encode_v4_into(&mut raw_v4).unwrap();
        let ctx = ArchiveV3Frame0Context {
            slot: f0.slot,
            parent_slot: f0.parent_slot,
            blockhash_id: f0.blockhash_id,
            previous_blockhash_id: f0.previous_blockhash_id,
            block_time: f0.block_time,
            block_height: f0.block_height,
            reward_count: f0.reward_count,
            has_rewards_envelope: f0.has_rewards_envelope,
            slot_stored_lens: f0.slot_stored_lens,
        };
        let decoded = decode_v3_frame0_with_context(&raw_v4, Some(ctx)).unwrap();

        let filters = vec![
            V3Frame0BlockFilter::default(),
            V3Frame0BlockFilter {
                impossible: true,
                ..V3Frame0BlockFilter::default()
            },
            V3Frame0BlockFilter::for_pubkeys([1], []),
            V3Frame0BlockFilter::for_pubkeys([2], []),
            V3Frame0BlockFilter::for_pubkeys([150], []),
            V3Frame0BlockFilter::for_pubkeys([20_000], []),
            V3Frame0BlockFilter::for_pubkeys([24_000_000], []),
            V3Frame0BlockFilter::for_pubkeys([24_000_001], []),
            V3Frame0BlockFilter::for_pubkeys([1, 3, 19_999, 20_001, 25_000_000], []),
            V3Frame0BlockFilter::for_pubkeys([1, 3, 1_500_000, 25_000_000], []),
            V3Frame0BlockFilter::for_pubkeys([], [[7u8; 32]]),
            V3Frame0BlockFilter::for_programs([2], []),
            V3Frame0BlockFilter::for_programs([150], []),
            V3Frame0BlockFilter::for_programs([1_500_000], []),
            V3Frame0BlockFilter::for_programs([24_000_000], []),
            V3Frame0BlockFilter::for_mints([20_000], []),
            V3Frame0BlockFilter::for_mints([999_999], []),
            V3Frame0BlockFilter {
                any_pubkey_ids: vec![2],
                any_mint_ids: vec![20_000],
                ..V3Frame0BlockFilter::default()
            }
            .normalized(),
            V3Frame0BlockFilter {
                any_pubkey_ids: vec![2],
                any_mint_ids: vec![999_999],
                ..V3Frame0BlockFilter::default()
            }
            .normalized(),
            V3Frame0BlockFilter {
                any_pubkey_ids: vec![24_000_000],
                any_program_ids: vec![1_500_000],
                any_mint_ids: vec![20_000],
                ..V3Frame0BlockFilter::default()
            }
            .normalized(),
            V3Frame0BlockFilter {
                any_pubkey_ids: vec![24_000_000],
                any_program_ids: vec![20_000], // not a program!
                any_mint_ids: vec![20_000],
                ..V3Frame0BlockFilter::default()
            }
            .normalized(),
        ];

        let mut pk_scratch = Vec::new();
        let mut hdr_scratch = ArchiveV3Frame0Header::default();
        for (i, flt) in filters.iter().enumerate() {
            let expected = flt.matches(&decoded);
            let actual = v3_frame0_matches_filter_raw_with_scratch(
                &raw_v4,
                flt,
                &mut pk_scratch,
                &mut hdr_scratch,
            )
            .unwrap();
            assert_eq!(actual, expected, "filter case {i} mismatch: {flt:?}");
        }
    }

    #[test]
    fn i6_mints_override_ownerless_raw_fallback_and_independent_verifier_plus_commission_bps() {
        let cfg = wincode_leb128_config();
        let make_msg = |keys: Vec<u32>| {
            wincode::config::serialize(
                &ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
                    header: CompactMessageHeader {
                        num_required_signatures: 1,
                        num_readonly_signed_accounts: 0,
                        num_readonly_unsigned_accounts: 1,
                    },
                    account_keys: keys.into_iter().map(CompactPubkey::Id).collect(),
                    recent_blockhash: OwnedCompactRecentBlockhash::Id(1),
                    instructions: vec![ArchiveV2HotInstruction {
                        program_id_index: 1,
                        accounts: vec![0],
                        data: ArchiveV2HotInstructionData::Raw(vec![1]),
                    }],
                }),
                cfg,
            )
            .unwrap()
        };

        // tx 0: ownerless token balance (epochs 146..255 -> Override path) + commission_bps tx reward
        let m0 = make_msg(vec![1, 2, 3]);
        let d0 = wincode::config::serialize(
            &CompactMetaV1 {
                err: None,
                fee: 5_000,
                pre_balances: vec![10, 20, 30],
                post_balances: vec![5, 20, 30],
                inner_instructions: Some(vec![]),
                logs: None,
                pre_token_balances: vec![CompactTokenBalance {
                    account_index: 2,
                    mint: Some(CompactPubkey::Id(50)),
                    owner: None, // forces Op 4: Override!
                    program_id: None,
                    amount: 100,
                    decimals: 6,
                }],
                post_token_balances: vec![CompactTokenBalance {
                    account_index: 2,
                    mint: Some(CompactPubkey::Id(50)),
                    owner: None,
                    program_id: None,
                    amount: 150,
                    decimals: 6,
                }],
                rewards: vec![CompactReward {
                    pubkey: CompactPubkey::Id(1),
                    lamports: 1000,
                    post_balance: 1005,
                    reward_type: 3,
                    commission: None,
                    commission_bps: Some(725),
                }],
                loaded_writable_addresses: vec![],
                loaded_readonly_addresses: vec![],
                return_data: None,
                compute_units_consumed: Some(1_000),
                cost_units: None,
            },
            cfg,
        )
        .unwrap();

        // tx 1: unsorted token balances -> RawFallback path, plus inner_instructions: None -> incomplete metadata!
        let m1 = make_msg(vec![1, 2, 3, 4]);
        let d1 = wincode::config::serialize(
            &CompactMetaV1 {
                err: None,
                fee: 5_000,
                pre_balances: vec![10, 20, 30, 40],
                post_balances: vec![5, 20, 30, 40],
                inner_instructions: None, // missing CPI -> has_incomplete_metadata = true!
                logs: None,
                pre_token_balances: vec![
                    CompactTokenBalance {
                        account_index: 3,
                        mint: Some(CompactPubkey::Id(60)),
                        owner: Some(CompactPubkey::Id(61)),
                        program_id: Some(CompactPubkey::Id(62)),
                        amount: 10,
                        decimals: 9,
                    },
                    CompactTokenBalance {
                        account_index: 2, // out-of-order -> forces TOKEN_OP_RAW_FALLBACK_SENTINEL!
                        mint: Some(CompactPubkey::Id(70)),
                        owner: Some(CompactPubkey::Id(71)),
                        program_id: Some(CompactPubkey::Id(62)),
                        amount: 20,
                        decimals: 8,
                    },
                ],
                post_token_balances: vec![],
                rewards: vec![],
                loaded_writable_addresses: vec![],
                loaded_readonly_addresses: vec![],
                return_data: None,
                compute_units_consumed: None,
                cost_units: None,
            },
            cfg,
        )
        .unwrap();

        let mut message_bytes = Vec::new();
        let mut metadata_bytes = Vec::new();
        let mut tx_rows = Vec::new();
        for (ti, (m, d)) in [(m0, d0), (m1, d1)].into_iter().enumerate() {
            let mo = message_bytes.len() as u32;
            message_bytes.extend_from_slice(&m);
            let doff = metadata_bytes.len() as u32;
            metadata_bytes.extend_from_slice(&d);
            tx_rows.push(ArchiveV2HotTxRow {
                tx_index: ti as u32,
                flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA,
                message_offset: mo,
                message_len: m.len() as u32,
                metadata_offset: doff,
                metadata_len: d.len() as u32,
                signature_count: 1,
                reserved: [0; 3],
            });
        }

        let block = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: 433_296_000,
                parent_slot: 433_295_999,
                blockhash_id: 1,
                previous_blockhash_id: 0,
                block_time: Some(1_760_000_000),
                block_height: Some(400_000_000),
                rewards: Some(ArchiveV2HotRewards {
                    num_partitions: Some(16),
                    decoded: vec![CompactReward {
                        pubkey: CompactPubkey::Id(80),
                        lamports: 9_999,
                        post_balance: 19_999,
                        reward_type: 3,
                        commission: None,
                        commission_bps: Some(500),
                    }],
                }),
            },
            tx_count: 2,
            tx_rows,
            message_bytes,
            metadata_bytes,
            consensus_block_id: None,
            block_markers: vec![],
        };

        let mut scratch = V3EncodeScratch::default();
        let summary = encode_v3_frames_from_hot_block_into_scratch(
            &block,
            V3EncodeOptions::default(),
            &mut scratch,
        )
        .unwrap();
        assert!(summary.has_incomplete_metadata);
        assert!(!summary.has_vote_refs);

        // All 3 mints (ownerless Override 50, RawFallback 60 & 70) MUST be in Frame 0!
        assert!(scratch.frame0.contains_mint(CompactPubkey::Id(50)));
        assert!(scratch.frame0.contains_mint(CompactPubkey::Id(60)));
        assert!(scratch.frame0.contains_mint(CompactPubkey::Id(70)));

        // Decode back and confirm 100% lossless commission_bps + independent filter verification!
        let mut dec_scratch = V3DecodeScratch::default();
        let decoded = decode_v3_frames_to_hot_block_with_scratch(
            &scratch.frame0,
            &scratch.frame1_bytes,
            Some(&scratch.frame2_bytes),
            Some(&scratch.frame3_bytes),
            &mut dec_scratch,
        )
        .unwrap();
        assert!(hot_block_has_incomplete_metadata(&decoded).unwrap());
        let blk_rw = &decoded.header.rewards.as_ref().unwrap().decoded[0];
        assert_eq!(blk_rw.commission, None);
        assert_eq!(blk_rw.commission_bps, Some(500));

        let tx0_meta: blockzilla_compact::CompactMetaV1 = wincode::config::deserialize(
            &decoded.metadata_bytes[..decoded.tx_rows[0].metadata_len as usize],
            cfg,
        )
        .unwrap();
        assert_eq!(tx0_meta.rewards[0].commission, None);
        assert_eq!(tx0_meta.rewards[0].commission_bps, Some(725));

        verify_v3_frame0_filters_against_block(&scratch.frame0, &decoded).unwrap();

        // Tampering Frame 0 (empty programs or missing mint) MUST be rejected!
        let mut bad_prog = scratch.frame0.clone();
        bad_prog.block_program_ids.clear();
        assert!(verify_v3_frame0_filters_against_block(&bad_prog, &decoded).is_err());

        let mut bad_mint = scratch.frame0.clone();
        bad_mint.block_mints.pop();
        assert!(verify_v3_frame0_filters_against_block(&bad_mint, &decoded).is_err());
    }

    #[test]
    fn bzv3_v5_full_roundtrip_o1_o3_i1_i8_and_all_4_decoders() {
        use crate::v2::{
            ArchiveV2ComputeBudgetInstructionData, ArchiveV2HotInstruction,
            ArchiveV2HotInstructionData, ArchiveV2HotLegacyMessage, ArchiveV2HotMessagePayload,
            ArchiveV2HotV0Message, ArchiveV2SystemInstructionData,
        };
        use blockzilla_compact::{
            CompactInnerInstruction, CompactInnerInstructions, CompactInstructionError,
            CompactMessageHeader, CompactMetaV1, CompactReward, CompactTokenBalance,
            CompactTransactionError, DataArray, DataTable, LogEvent,
            OwnedCompactAddressTableLookup, OwnedCompactRecentBlockhash,
        };

        let cfg = wincode_leb128_config();

        // Build deterministic 32-byte keys for epoch IDs 1..=25 in flat `registry.bin` format.
        let mut reg_bytes = Vec::with_capacity(25 * 32);
        let mut reg_keys = Vec::with_capacity(25);
        for id in 1u32..=25 {
            let mut k = [0u8; 32];
            for (b_i, b) in k.iter_mut().enumerate() {
                *b = ((id as usize * 37 + b_i * 13 + 7) & 0xff) as u8;
            }
            reg_keys.push(k);
            reg_bytes.extend_from_slice(&k);
        }
        let key_of = |id: u32| reg_keys[(id - 1) as usize];

        // Tx 0: ComputeBudget(SetComputeUnitLimit + SetComputeUnitPrice) + DEX swap with:
        // - Exact predicted priority fee (5000 + ceil(300_000 * 10_000 / 1_000_000) = 8_000)
        // - SOL zero-sum across 3 accounts (fee payer -508_000, recipient +500_000)
        // - Token zero-sum (FirstSeen Op 6 across accounts 0 and 1 for mint 10!)
        // - CPI `ix.data` embedding TWO 32-byte tx keys (key_of(1) and key_of(3))!
        // - Logs exercising Invoke/Consumed/Success/Return + nested CPI + DataTable embedding key_of(2)!
        let mut cpi_data = Vec::new();
        cpi_data.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
        cpi_data.extend_from_slice(&key_of(1));
        cpi_data.extend_from_slice(&[0xde, 0xad]);
        cpi_data.extend_from_slice(&key_of(3));
        cpi_data.push(0xff);

        let mut log_data_bytes = Vec::new();
        log_data_bytes.extend_from_slice(&[1, 2, 3, 4]);
        log_data_bytes.extend_from_slice(&key_of(2));
        log_data_bytes.extend_from_slice(&[5, 6]);

        let m0 = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 2,
            },
            account_keys: vec![
                CompactPubkey::Id(1), // fee payer + token acct A
                CompactPubkey::Id(2), // recipient + token acct B
                CompactPubkey::Id(3), // DEX program (outer)
                CompactPubkey::Id(4), // ComputeBudget program
                CompactPubkey::Id(5), // Token program (CPI)
            ],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(100),
            instructions: vec![
                ArchiveV2HotInstruction {
                    program_id_index: 3,
                    accounts: vec![],
                    data: ArchiveV2HotInstructionData::ComputeBudget(
                        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(300_000),
                    ),
                },
                ArchiveV2HotInstruction {
                    program_id_index: 3,
                    accounts: vec![],
                    data: ArchiveV2HotInstructionData::ComputeBudget(
                        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(10_000),
                    ),
                },
                ArchiveV2HotInstruction {
                    program_id_index: 2,
                    accounts: vec![0, 1, 4],
                    data: ArchiveV2HotInstructionData::Raw(vec![7, 8, 9]),
                },
            ],
        });
        let meta0 = CompactMetaV1 {
            err: None,
            fee: 8_000, // exact predicted fee!
            pre_balances: vec![1_000_000, 200_000, 1, 1, 1],
            post_balances: vec![492_000, 700_000, 1, 1, 1], // -508_000 + 500_000 + 8_000 == 0!
            inner_instructions: Some(vec![CompactInnerInstructions {
                index: 2,
                instructions: vec![CompactInnerInstruction {
                    program_id_index: 4, // Token program (Id 5)
                    accounts: vec![0, 1],
                    data: cpi_data.clone(),
                    stack_height: Some(2),
                }],
            }]),
            logs: Some(CompactLogStream {
                events: vec![
                    LogEvent::Invoke {
                        program: CompactPubkey::Id(4),
                        depth: 1,
                    },
                    LogEvent::Success {
                        program: CompactPubkey::Id(4),
                    },
                    LogEvent::Invoke {
                        program: CompactPubkey::Id(4),
                        depth: 1,
                    },
                    LogEvent::Success {
                        program: CompactPubkey::Id(4),
                    },
                    LogEvent::Invoke {
                        program: CompactPubkey::Id(3),
                        depth: 1,
                    },
                    LogEvent::Invoke {
                        program: CompactPubkey::Id(5),
                        depth: 2,
                    },
                    LogEvent::Data { data: 0 },
                    LogEvent::Consumed {
                        program: CompactPubkey::Id(5),
                        used: 4_500,
                        limit: 299_700,
                    },
                    LogEvent::Success {
                        program: CompactPubkey::Id(5),
                    },
                    LogEvent::Return {
                        program: CompactPubkey::Id(3),
                        data: 0,
                    },
                    LogEvent::Consumed {
                        program: CompactPubkey::Id(3),
                        used: 12_000,
                        limit: 300_000,
                    },
                    LogEvent::Success {
                        program: CompactPubkey::Id(3),
                    },
                ],
                strings: Default::default(),
                data: DataTable {
                    arrays: vec![DataArray { chunk_count: 1 }],
                    chunk_lengths: vec![log_data_bytes.len() as u32],
                    bytes: log_data_bytes.clone(),
                },
            }),
            pre_token_balances: vec![
                CompactTokenBalance {
                    account_index: 0,
                    mint: Some(CompactPubkey::Id(10)),
                    owner: Some(CompactPubkey::Id(11)),
                    program_id: Some(CompactPubkey::Id(5)),
                    amount: 1_000,
                    decimals: 6,
                },
                CompactTokenBalance {
                    account_index: 1,
                    mint: Some(CompactPubkey::Id(10)),
                    owner: Some(CompactPubkey::Id(12)),
                    program_id: Some(CompactPubkey::Id(5)),
                    amount: 500,
                    decimals: 6,
                },
            ],
            post_token_balances: vec![
                CompactTokenBalance {
                    account_index: 0,
                    mint: Some(CompactPubkey::Id(10)),
                    owner: Some(CompactPubkey::Id(11)),
                    program_id: Some(CompactPubkey::Id(5)),
                    amount: 750, // -250
                    decimals: 6,
                },
                CompactTokenBalance {
                    account_index: 1,
                    mint: Some(CompactPubkey::Id(10)),
                    owner: Some(CompactPubkey::Id(12)),
                    program_id: Some(CompactPubkey::Id(5)),
                    amount: 750, // +250 -> Op 6 zero-sum!
                    decimals: 6,
                },
            ],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(12_000),
            cost_units: Some(13_620),
        };

        // Tx 1: V0 tx exercising:
        // - Predicted token state -> Op 5 zero-sum on accounts 0 and 1!
        // - SOL zero-sum fee-only (0 emitted SOL changes!)
        // - FailureCustomProgramError predicted log event + explicit fallback program mismatch!
        // - Loaded ALT keys!
        let m1 = ArchiveV2HotMessagePayload::V0(ArchiveV2HotV0Message {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![
                CompactPubkey::Id(1),
                CompactPubkey::Id(2),
                CompactPubkey::Id(6), // System program
            ],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(100),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 2,
                accounts: vec![0, 1],
                data: ArchiveV2HotInstructionData::System(
                    ArchiveV2SystemInstructionData::Transfer { lamports: 10 },
                ),
            }],
            address_table_lookups: vec![OwnedCompactAddressTableLookup {
                account_key: CompactPubkey::Id(7),
                writable_indexes: vec![0],
                readonly_indexes: vec![1],
            }],
        });
        let meta1 = CompactMetaV1 {
            err: Some(CompactTransactionError::InstructionError(
                0,
                CompactInstructionError::Custom(42),
            )),
            fee: 5_000,
            pre_balances: vec![492_000, 700_000, 1, 100, 200],
            post_balances: vec![487_000, 700_000, 1, 100, 200], // fee-only SOL zero-sum!
            inner_instructions: Some(vec![]),
            logs: Some(CompactLogStream {
                events: vec![
                    LogEvent::Invoke {
                        program: CompactPubkey::Id(6),
                        depth: 1,
                    },
                    LogEvent::FailureCustomProgramError {
                        program: CompactPubkey::Id(6),
                        code: 42,
                    },
                    // Deliberate unexpected Invoke program to exercise explicit fallback tag 14
                    LogEvent::Invoke {
                        program: CompactPubkey::Id(9),
                        depth: 1,
                    },
                    LogEvent::Success {
                        program: CompactPubkey::Id(9),
                    },
                ],
                strings: Default::default(),
                data: DataTable::default(),
            }),
            pre_token_balances: vec![
                CompactTokenBalance {
                    account_index: 0,
                    mint: Some(CompactPubkey::Id(10)),
                    owner: Some(CompactPubkey::Id(11)),
                    program_id: Some(CompactPubkey::Id(5)),
                    amount: 750,
                    decimals: 6,
                },
                CompactTokenBalance {
                    account_index: 1,
                    mint: Some(CompactPubkey::Id(10)),
                    owner: Some(CompactPubkey::Id(12)),
                    program_id: Some(CompactPubkey::Id(5)),
                    amount: 750,
                    decimals: 6,
                },
            ],
            post_token_balances: vec![
                CompactTokenBalance {
                    account_index: 0,
                    mint: Some(CompactPubkey::Id(10)),
                    owner: Some(CompactPubkey::Id(11)),
                    program_id: Some(CompactPubkey::Id(5)),
                    amount: 850, // +100
                    decimals: 6,
                },
                CompactTokenBalance {
                    account_index: 1,
                    mint: Some(CompactPubkey::Id(10)),
                    owner: Some(CompactPubkey::Id(12)),
                    program_id: Some(CompactPubkey::Id(5)),
                    amount: 650, // -100 -> Op 5 zero-sum on predicted account!
                    decimals: 6,
                },
            ],
            rewards: vec![],
            loaded_writable_addresses: vec![CompactPubkey::Id(8)],
            loaded_readonly_addresses: vec![CompactPubkey::Id(9)],
            return_data: None,
            compute_units_consumed: Some(150), // exact System predicted_cu!
            cost_units: Some(1_770),           // exact predicted_cost_units!
        };

        // Block rewards include BOTH an overlap key (Id 1, also in txs) AND two reward-only keys (Id 20, Id 21)!
        let em0 = wincode::config::serialize(&m0, cfg).unwrap();
        let em1 = wincode::config::serialize(&m1, cfg).unwrap();
        let ed0 = wincode::config::serialize(&meta0, cfg).unwrap();
        let ed1 = wincode::config::serialize(&meta1, cfg).unwrap();
        let mut message_bytes = Vec::new();
        let mut metadata_bytes = Vec::new();
        message_bytes.extend_from_slice(&em0);
        let m1_off = message_bytes.len() as u32;
        message_bytes.extend_from_slice(&em1);
        metadata_bytes.extend_from_slice(&ed0);
        let d1_off = metadata_bytes.len() as u32;
        metadata_bytes.extend_from_slice(&ed1);

        let orig = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: 475_200_123,
                parent_slot: 475_200_122,
                blockhash_id: 101,
                previous_blockhash_id: 100,
                block_time: Some(1_770_000_000),
                block_height: Some(450_100_000),
                rewards: Some(ArchiveV2HotRewards {
                    num_partitions: Some(1),
                    decoded: vec![
                        CompactReward {
                            pubkey: CompactPubkey::Id(1),
                            lamports: 13_000,
                            post_balance: 500_000,
                            reward_type: 1,
                            commission: None,
                            commission_bps: None,
                        },
                        CompactReward {
                            pubkey: CompactPubkey::Id(20),
                            lamports: 500_000,
                            post_balance: 1_500_000,
                            reward_type: 3,
                            commission: None,
                            commission_bps: Some(500),
                        },
                        CompactReward {
                            pubkey: CompactPubkey::Id(21),
                            lamports: 750_000,
                            post_balance: 2_250_000,
                            reward_type: 2,
                            commission: Some(7),
                            commission_bps: None,
                        },
                    ],
                }),
            },
            tx_count: 2,
            tx_rows: vec![
                ArchiveV2HotTxRow {
                    tx_index: 0,
                    flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX,
                    message_offset: 0,
                    message_len: em0.len() as u32,
                    metadata_offset: 0,
                    metadata_len: ed0.len() as u32,
                    signature_count: 1,
                    reserved: [0; 3],
                },
                ArchiveV2HotTxRow {
                    tx_index: 1,
                    flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA
                        | ARCHIVE_V2_TX_FLAG_MESSAGE_V0
                        | ARCHIVE_V2_TX_FLAG_HAS_ERROR
                        | ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES
                        | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX,
                    message_offset: m1_off,
                    message_len: em1.len() as u32,
                    metadata_offset: d1_off,
                    metadata_len: ed1.len() as u32,
                    signature_count: 1,
                    reserved: [0; 3],
                },
            ],
            message_bytes,
            metadata_bytes,
            consensus_block_id: Some([0x55; 32]),
            block_markers: vec![vec![1, 2, 3]],
        };

        // Encode BOTH v4 and v5 for direct comparison!
        let mut sc_v4 = V3EncodeScratch::default();
        encode_v3_frames_from_hot_block_into_scratch(&orig, V3EncodeOptions::default(), &mut sc_v4)
            .unwrap();

        let key_source = V3KeySource::PostRemapRegistry(&reg_bytes);
        let mut sc_v5 = V3EncodeScratch::default();
        let sum_v5 = encode_v3_frames_from_hot_block_into_scratch(
            &orig,
            V3EncodeOptions {
                emit_v5: true,
                key_source: Some(key_source),
                ..Default::default()
            },
            &mut sc_v5,
        )
        .unwrap();
        assert!(sc_v5.frame0.is_v5());
        assert!(!sum_v5.has_incomplete_metadata);
        assert!(sum_v5.has_alpenglow_markers);

        // Verify reward-only split: Ids 20 & 21 live ONLY in `reward_only_pubkey_ids` (disjoint from tx keys!)
        assert_eq!(sc_v5.frame0.reward_only_pubkey_ids, vec![20, 21]);
        assert!(!sc_v5.frame0.contains_tx_pubkey_id(20));
        assert!(sc_v5.frame0.contains_pubkey_id(20));
        assert!(sc_v5.frame0.contains_tx_pubkey_id(1));

        // Verify O1 + O3 + 1b-2F split frames!
        assert!(sc_v5.frame1a_len > 0 && sc_v5.frame1a_len < sc_v5.frame1_bytes.len());
        assert_eq!(
            sc_v5.frame1a_bytes().len() + sc_v5.frame1b_bytes().len(),
            sc_v5.frame1_bytes.len()
        );
        assert!(
            sc_v5.frame2_bytes.len() < sc_v4.frame2_bytes.len(),
            "O1 + 1b-2F Frame 2 should be smaller with SOL/token zero-sum + fee/CU prediction + LUT moved to F1a ({} vs {})",
            sc_v5.frame2_bytes.len(),
            sc_v4.frame2_bytes.len()
        );
        assert!(
            sc_v5.frame3_bytes.len() < sc_v4.frame3_bytes.len(),
            "O1 Frame 3 should be smaller with embedded key patches + log prediction ({} vs {})",
            sc_v5.frame3_bytes.len(),
            sc_v4.frame3_bytes.len()
        );

        // `B6`: encoding Frame 0 v5 with `frame1a_compressed_len == 0` MUST fail closed!
        assert!(sc_v5.encode_frame0_v5_into_buf().is_err());
        assert!(sc_v5.frame0.encode_v5().is_err());

        // Verify Frame 0 v5 wire encoding (`encode_frame0_v5_with_f1a_len_into_buf` == `header.encode_v5()`)
        let f0_v5_fast = sc_v5
            .encode_frame0_v5_with_f1a_len_into_buf(40)
            .unwrap()
            .to_vec();
        let f0_v5_hdr = sc_v5.frame0.encode_v5().unwrap();
        assert_eq!(f0_v5_fast, f0_v5_hdr);
        assert!(is_v3_frame0(&f0_v5_fast));
        assert!(is_v3_frame0_v5(&f0_v5_fast));
        assert_eq!(
            decode_v3_frame0_v4_sig_counts(&f0_v5_fast).unwrap(),
            (2, vec![1, 1])
        );
        // `X6`: slot-checked sig counts must fail closed on slot mismatch!
        assert_eq!(
            decode_v3_frame0_v4_sig_counts_for_slot(&f0_v5_fast, Some(orig.header.slot)).unwrap(),
            (2, vec![1, 1])
        );
        assert!(
            decode_v3_frame0_v4_sig_counts_for_slot(&f0_v5_fast, Some(orig.header.slot + 1))
                .is_err()
        );

        let ctx = ArchiveV3Frame0Context {
            slot: orig.header.slot,
            parent_slot: orig.header.parent_slot,
            blockhash_id: orig.header.blockhash_id,
            previous_blockhash_id: orig.header.previous_blockhash_id,
            block_time: orig.header.block_time,
            block_height: orig.header.block_height,
            reward_count: 3,
            has_rewards_envelope: true,
            slot_stored_lens: [100, 50, 50],
        };
        let dec_f0 = decode_v3_frame0_with_context(&f0_v5_fast, Some(ctx)).unwrap();
        let mut expected_f0 = sc_v5.frame0.clone();
        expected_f0.slot_stored_lens = [100, 50, 50];
        assert_eq!(dec_f0, expected_f0);

        // `B5`: `f1_len == 0` in ArchiveV3Frame0Context MUST fail closed on v5!
        let mut zero_f1_ctx = ctx;
        zero_f1_ctx.slot_stored_lens = [0, 0, 0];
        assert!(decode_v3_frame0_with_context(&f0_v5_fast, Some(zero_f1_ctx)).is_err());

        // `1b-2F`: `frame1a_compressed_len >= f1_len` MUST fail closed!
        let mut small_f1_ctx = ctx;
        small_f1_ctx.slot_stored_lens = [40, 50, 50];
        assert!(decode_v3_frame0_with_context(&f0_v5_fast, Some(small_f1_ctx)).is_err());

        // `I1`: mismatched slot between index row and embedded Frame 0 v5 slot MUST fail closed!
        let mut wrong_ctx = ctx;
        wrong_ctx.slot += 1;
        assert!(decode_v3_frame0_with_context(&f0_v5_fast, Some(wrong_ctx)).is_err());

        // Frame 1 v5 versioned helpers (`1b-2F`: AccountsOnly NEVER needs Frame 2!)
        assert!(
            decode_v3_frame1_has_block_markers_versioned(&sc_v5.frame1_bytes, 2, true).unwrap()
        );
        assert!(
            !v3_frame1_needs_frame2_for_accounts_versioned(&sc_v5.frame1_bytes, 2, true).unwrap()
        );
        assert!(
            !v3_frame1_needs_frame2_for_accounts_versioned(sc_v5.frame1a_bytes(), 2, true).unwrap()
        );
        let f1_decoded = decode_v3_frame1_versioned(&sc_v5.frame1_bytes, 2, true).unwrap();
        assert!(f1_decoded.row_restarts.is_empty());

        // 1) Decoder 1: Full hot-block decode with `V3KeySource::PostRemapRegistry` & concat decode!
        let mut dec_scratch = V3DecodeScratch::default();
        let dec_blob = decode_v3_frames_to_hot_block_with_keys_and_scratch(
            &dec_f0,
            &sc_v5.frame1_bytes,
            Some(&sc_v5.frame2_bytes),
            Some(&sc_v5.frame3_bytes),
            Some(key_source),
            &mut dec_scratch,
        )
        .unwrap();
        assert_eq!(
            wincode::config::serialize(&dec_blob, cfg).unwrap(),
            wincode::config::serialize(&orig, cfg).unwrap()
        );
        verify_v3_frame0_filters_against_block(&dec_f0, &dec_blob).unwrap();

        let mut concat = Vec::new();
        concat.extend_from_slice(&f0_v5_fast);
        concat.extend_from_slice(&sc_v5.frame1_bytes);
        concat.extend_from_slice(&sc_v5.frame2_bytes);
        concat.extend_from_slice(&sc_v5.frame3_bytes);
        let (concat_f0, concat_blob) = decode_v3_concat_uncompressed_with_keys_and_scratch(
            &concat,
            Some(ctx),
            true,
            true,
            Some(key_source),
            &mut dec_scratch,
        )
        .unwrap();
        assert_eq!(concat_f0, dec_f0);
        assert_eq!(
            wincode::config::serialize(&concat_blob, cfg).unwrap(),
            wincode::config::serialize(&orig, cfg).unwrap()
        );
        for (sr, dr) in orig.tx_rows.iter().zip(concat_blob.tx_rows.iter()) {
            let smsg = &orig.message_bytes
                [sr.message_offset as usize..(sr.message_offset + sr.message_len) as usize];
            let dmsg = &concat_blob.message_bytes
                [dr.message_offset as usize..(dr.message_offset + dr.message_len) as usize];
            assert!(
                wire_message_equal_with_remap_and_bh_shift(smsg, dmsg, 0, V3PubkeyRemap::default())
                    .is_some(),
                "wire_message_equal failed on tx {}",
                sr.tx_index
            );
            let smeta = &orig.metadata_bytes
                [sr.metadata_offset as usize..(sr.metadata_offset + sr.metadata_len) as usize];
            let dmeta = &concat_blob.metadata_bytes
                [dr.metadata_offset as usize..(dr.metadata_offset + dr.metadata_len) as usize];
            assert!(
                wire_metadata_equal_with_remap(smeta, dmeta, V3PubkeyRemap::default()),
                "wire_metadata_equal failed on tx {}",
                sr.tx_index
            );
        }

        // Fail closed when embedded key patches exist but no key_source is supplied!
        assert!(
            decode_v3_frames_to_hot_block_with_scratch(
                &dec_f0,
                &sc_v5.frame1_bytes,
                Some(&sc_v5.frame2_bytes),
                Some(&sc_v5.frame3_bytes),
                &mut dec_scratch,
            )
            .is_err()
        );

        // 2) Decoder 2: `V3DirectCursor::open_with_keys` using `Frame0Resolved` keys!
        let f0_resolved_keys: Vec<[u8; 32]> = dec_f0
            .block_pubkey_ids
            .iter()
            .map(|&eid| key_of(eid))
            .collect();
        let (mut cursor, cur_rewards) = V3DirectCursor::open_with_keys(
            &dec_f0,
            &sc_v5.frame1_bytes,
            Some(&sc_v5.frame2_bytes),
            Some(&sc_v5.frame3_bytes),
            Some(V3KeySource::Frame0Resolved(&f0_resolved_keys)),
            &mut dec_scratch,
        )
        .unwrap();
        assert_eq!(cur_rewards.as_ref().unwrap().decoded.len(), 3);
        let mut msg_sc = crate::wire_decode::MessageScratch::default();
        let mut meta_sc = crate::wire_decode::MetaScratch::default();

        // Check Tx 0 via V3DirectCursor (expanded CPI data, expanded log DataTable, balances, tokens!)
        let (ti0, _, has_m0) = cursor
            .next_tx_into(&mut msg_sc, &mut meta_sc)
            .unwrap()
            .unwrap();
        assert_eq!(ti0, 0);
        assert!(has_m0);
        assert_eq!(meta_sc.fee, 8_000);
        assert_eq!(meta_sc.pre_balances, meta0.pre_balances);
        assert_eq!(meta_sc.post_balances, meta0.post_balances);
        assert_eq!(meta_sc.compute_units_consumed, Some(12_000));
        assert_eq!(meta_sc.cost_units, Some(13_620));
        assert_eq!(meta_sc.inner_ixs.len(), 1);
        assert_eq!(
            meta_sc.inner_ix_data(&meta_sc.inner_ixs[0]),
            cpi_data.as_slice()
        );
        assert_eq!(meta_sc.logs.data.bytes, log_data_bytes);
        assert_eq!(meta_sc.logs.events.len(), 12);
        assert_eq!(meta_sc.post_token_balances[0].amount, 750);
        assert_eq!(meta_sc.post_token_balances[1].amount, 750);

        // Check Tx 1 via V3DirectCursor (Op 5 token zero-sum, SOL fee-only zero-sum, CU/cost prediction!)
        let (ti1, _, has_m1) = cursor
            .next_tx_into(&mut msg_sc, &mut meta_sc)
            .unwrap()
            .unwrap();
        assert_eq!(ti1, 1);
        assert!(has_m1);
        assert_eq!(meta_sc.fee, 5_000);
        assert_eq!(meta_sc.pre_balances, meta1.pre_balances);
        assert_eq!(meta_sc.post_balances, meta1.post_balances);
        assert_eq!(meta_sc.compute_units_consumed, Some(150));
        assert_eq!(meta_sc.cost_units, Some(1_770));
        assert_eq!(meta_sc.post_token_balances[0].amount, 850);
        assert_eq!(meta_sc.post_token_balances[1].amount, 650);
        assert_eq!(meta_sc.logs.events.len(), 4);
        assert!(
            cursor
                .next_tx_into(&mut msg_sc, &mut meta_sc)
                .unwrap()
                .is_none()
        );
        cursor.finish().unwrap();

        // 3) Decoder 3: `visit_v3_block_tx_accounts_with_scratch` (F1a-ONLY AccountsOnly & WithTokenBalances!)
        let mut scan_sc = V3TxAccountScanScratch::default();
        let mut f1a_only_seen = Vec::new();
        visit_v3_block_tx_accounts_with_scratch::<String, _>(
            &dec_f0,
            sc_v5.frame1a_bytes(),
            None,
            V3TxAccountScanMode::AccountsOnly,
            &mut scan_sc,
            |tx_ref| {
                f1a_only_seen.push((
                    tx_ref.tx_index,
                    tx_ref.static_keys.to_vec(),
                    tx_ref.loaded_writable.to_vec(),
                    tx_ref.loaded_readonly.to_vec(),
                    tx_ref.outer_program_indices.to_vec(),
                ));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(f1a_only_seen.len(), 2);
        // Tx 0 is Legacy (3 outer progs); Tx 1 is V0 with LUT loaded writable & readonly directly in F1a
        // (ZERO Frame 1b and ZERO Frame 2 needed!)
        assert!(f1a_only_seen[0].2.is_empty() && f1a_only_seen[0].3.is_empty());
        assert_eq!(f1a_only_seen[0].4.len(), 3);
        assert_eq!(f1a_only_seen[1].2.len(), 1);
        assert_eq!(f1a_only_seen[1].3.len(), 1);
        assert_eq!(f1a_only_seen[1].4.len(), 1);

        let mut visited_txs = 0usize;
        visit_v3_block_tx_accounts_with_scratch::<String, _>(
            &dec_f0,
            sc_v5.frame1a_bytes(),
            Some(&sc_v5.frame2_bytes),
            V3TxAccountScanMode::WithTokenBalances,
            &mut scan_sc,
            |tx_ref| {
                let idx = visited_txs;
                visited_txs += 1;
                assert_eq!(tx_ref.static_keys, f1a_only_seen[idx].1.as_slice());
                assert_eq!(tx_ref.loaded_writable, f1a_only_seen[idx].2.as_slice());
                assert_eq!(tx_ref.loaded_readonly, f1a_only_seen[idx].3.as_slice());
                assert_eq!(
                    tx_ref.outer_program_indices,
                    f1a_only_seen[idx].4.as_slice()
                );
                assert!(!tx_ref.token_mints.is_empty());
                assert!(!tx_ref.token_owners.is_empty());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(visited_txs, 2);

        // 4) Decoder 4: `count_v3_block_with_scratch` & F1a-only `count_v3_block_rows_only`!
        let rows_only =
            count_v3_block_rows_only(&dec_f0, sc_v5.frame1a_bytes(), &mut scan_sc).unwrap();
        assert_eq!(rows_only.transactions, 2);
        let counts = count_v3_block_with_scratch(
            &dec_f0,
            &sc_v5.frame1_bytes,
            Some(&sc_v5.frame2_bytes),
            Some(&sc_v5.frame3_bytes),
            &mut scan_sc,
        )
        .unwrap();
        assert_eq!(counts.transactions, 2);
        assert_eq!(counts.inner_instructions, 1);
        assert_eq!(counts.instructions, 5); // 3 outer + 1 inner in tx0, 1 outer in tx1

        // 5) `extract_v3_frame1_lite_pubkey_ids` works on F1a-ONLY and includes reward-only keys when passed!
        let lite_with_rw =
            extract_v3_frame1_lite_pubkey_ids(&dec_f0, sc_v5.frame1a_bytes(), cur_rewards.as_ref())
                .unwrap();
        assert!(lite_with_rw.contains(&20));
        assert!(lite_with_rw.contains(&21));
        let lite_no_rw =
            extract_v3_frame1_lite_pubkey_ids(&dec_f0, sc_v5.frame1a_bytes(), None).unwrap();
        assert!(!lite_no_rw.contains(&20));
        assert!(!lite_no_rw.contains(&21));

        // 6) Prescanned V5 encode matches non-prescanned V5 bit-for-bit!
        let v2_bytes = wincode::config::serialize(&orig, cfg).unwrap();
        let mut ks_sc = V3KeyScanScratch::default();
        let mut prescan = V3BlockPrescan::default();
        let mut u_ids: Vec<(u32, u32)> = Vec::new();
        let mut u_raws: Vec<([u8; 32], u32)> = Vec::new();
        scan_v2_blob_pubkeys_ordered_with_prescan(
            &v2_bytes,
            &mut ks_sc,
            Some(&mut prescan),
            |pk, elig| {
                match pk {
                    CompactPubkey::Id(id) => {
                        if !u_ids.iter().any(|&(x, _)| x == id) {
                            u_ids.push((id, u32::from(elig)));
                        }
                    }
                    CompactPubkey::Raw(r) => {
                        if !u_raws.iter().any(|&(x, _)| x == r) {
                            u_raws.push((r, u32::from(elig)));
                        }
                    }
                }
                Ok(())
            },
        )
        .unwrap();
        let mut sc_v5_pre = V3EncodeScratch::default();
        encode_v3_frames_from_prescanned_v2_blob_into_scratch(
            &v2_bytes,
            V3EncodeOptions {
                emit_v5: true,
                key_source: Some(key_source),
                ..Default::default()
            },
            &u_ids,
            &u_raws,
            &prescan,
            &mut sc_v5_pre,
        )
        .unwrap();
        sc_v5_pre.frame0.frame1a_compressed_len = sc_v5.frame0.frame1a_compressed_len;
        assert_eq!(sc_v5_pre.frame0, sc_v5.frame0);
        assert_eq!(sc_v5_pre.frame1_bytes, sc_v5.frame1_bytes);
        assert_eq!(sc_v5_pre.frame2_bytes, sc_v5.frame2_bytes);
        assert_eq!(sc_v5_pre.frame3_bytes, sc_v5.frame3_bytes);

        // 7) `I11`: Unsorted filter with >8 keys matches both decoded & raw v5 Frame 0!
        let unsorted_filter = V3Frame0BlockFilter {
            any_pubkey_ids: vec![999, 888, 777, 666, 555, 444, 333, 222, 111, 5],
            ..Default::default()
        };
        assert!(unsorted_filter.matches(&dec_f0));
        let mut pk_buf = Vec::new();
        let mut hdr_buf = ArchiveV3Frame0Header::default();
        assert!(
            v3_frame0_matches_filter_raw_with_scratch(
                &f0_v5_fast,
                &unsorted_filter,
                &mut pk_buf,
                &mut hdr_buf,
            )
            .unwrap()
        );
        // Program filter over raw v5 Frame 0 skips `reward_only_pubkey_ids` cleanly!
        let prog_filter = V3Frame0BlockFilter::for_programs([5], []);
        assert!(
            v3_frame0_matches_filter_raw_with_scratch(
                &f0_v5_fast,
                &prog_filter,
                &mut pk_buf,
                &mut hdr_buf,
            )
            .unwrap()
        );
        let miss_prog = V3Frame0BlockFilter::for_programs([20], []);
        assert!(
            !v3_frame0_matches_filter_raw_with_scratch(
                &f0_v5_fast,
                &miss_prog,
                &mut pk_buf,
                &mut hdr_buf,
            )
            .unwrap()
        );

        // 8) `O4` `BZV3FRM1` stored-frames header roundtrip & `I8` zero-Vec `V3RewardsStream`!
        let ctx_hdr = ArchiveV3Frame0Context {
            slot: sc_v5.frame0.slot,
            parent_slot: sc_v5.frame0.parent_slot,
            blockhash_id: sc_v5.frame0.blockhash_id,
            previous_blockhash_id: sc_v5.frame0.previous_blockhash_id,
            block_time: sc_v5.frame0.block_time,
            block_height: sc_v5.frame0.block_height,
            reward_count: sc_v5.frame0.reward_count,
            has_rewards_envelope: sc_v5.frame0.has_rewards_envelope,
            slot_stored_lens: [11, 22, 33],
        };
        let hdr_bytes = encode_v3_stored_frames_header(&ctx_hdr, 7);
        let mut fake_env = hdr_bytes.to_vec();
        fake_env.extend_from_slice(&[0xaa; 7 + 11 + 22 + 33]);
        assert!(is_v3_stored_frames(&fake_env));
        let (dec_ctx, lens) = decode_v3_stored_frames_header(&fake_env).unwrap();
        assert_eq!(dec_ctx, ctx_hdr);
        assert_eq!(lens, [7, 11, 22, 33]);

        // Zero-Vec `V3RewardsStream` produces exact same rewards & state slice as `decode_v3_frame2`!
        let (expected_rw, expected_state) = decode_v3_frame2_borrowed(&sc_v5.frame2_bytes).unwrap();
        let mut rstream = V3RewardsStream::open(&dec_f0, &sc_v5.frame2_bytes, true).unwrap();
        assert_eq!(rstream.has_envelope(), expected_rw.is_some());
        let mut streamed_rewards = Vec::new();
        while let Some(rw) = rstream.next_reward().unwrap() {
            streamed_rewards.push(rw);
        }
        assert_eq!(streamed_rewards, expected_rw.unwrap().decoded);
        let state_slice = rstream.finish_into_state_bytes().unwrap();
        assert_eq!(state_slice, expected_state);
    }

    #[test]
    fn wire_message_equal_supports_v1_messages_and_bh_shift() {
        use crate::{ArchiveV2HotInstruction, ArchiveV2HotInstructionData, ArchiveV2HotV1Message};
        use blockzilla_compact::{
            CompactMessageHeader, CompactTransactionConfig, OwnedCompactRecentBlockhash,
        };
        let cfg = wincode_leb128_config();
        let make_v1 = |p1: u32, p2: u32, bh_id: i32, prio: Option<u64>| {
            ArchiveV2HotMessagePayload::V1(ArchiveV2HotV1Message {
                header: CompactMessageHeader {
                    num_required_signatures: 1,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 1,
                },
                config: CompactTransactionConfig {
                    priority_fee: prio,
                    compute_unit_limit: Some(200_000),
                    loaded_accounts_data_size_limit: None,
                    heap_size: Some(65_536),
                },
                account_keys: vec![CompactPubkey::Id(p1), CompactPubkey::Id(p2)],
                recent_blockhash: OwnedCompactRecentBlockhash::Id(bh_id),
                instructions: vec![ArchiveV2HotInstruction {
                    program_id_index: 1,
                    accounts: vec![0],
                    data: ArchiveV2HotInstructionData::Raw(vec![1, 2, 3, 4]),
                }],
            })
        };
        let sbytes = wincode::config::serialize(&make_v1(1, 2, 10, Some(5_000)), cfg).unwrap();
        let dbytes = wincode::config::serialize(&make_v1(5, 9, 17, Some(5_000)), cfg).unwrap();
        let bad_bytes = wincode::config::serialize(&make_v1(5, 9, 17, Some(5_001)), cfg).unwrap();
        let remap_arr = [5u32, 9u32];
        let remap = V3PubkeyRemap {
            id_map: Some(V3PubkeyIdRemap::Slice(&remap_arr)),
            raw_map: None,
        };
        assert_eq!(
            wire_message_equal_with_remap_and_bh_shift(&sbytes, &dbytes, 7, remap),
            Some(false)
        );
        assert_eq!(
            wire_message_equal_with_remap_and_bh_shift(&sbytes, &dbytes, 6, remap),
            None
        );
        assert_eq!(
            wire_message_equal_with_remap_and_bh_shift(&sbytes, &bad_bytes, 7, remap),
            None
        );
    }

    #[test]
    fn v5_f2_compacts_raw_compute_budget_system_vote_and_s7_omits_f1a_sig_count() {
        use crate::{
            ArchiveV2ComputeBudgetInstructionData, ArchiveV2HotInstruction,
            ArchiveV2HotInstructionData, ArchiveV2HotLegacyMessage, ArchiveV2SystemInstructionData,
            ArchiveV2VoteHashRef, ArchiveV2VoteLockoutOffset, ArchiveV2VoteStateUpdate,
            ArchiveV2VoteTowerSync,
        };
        use blockzilla_compact::{
            CompactMessageHeader, CompactMetaV1, OwnedCompactRecentBlockhash,
        };
        let cfg = wincode_leb128_config();

        // Registry: 1 = payer, 2 = recipient, 3 = ComputeBudget, 4 = System, 5 = Vote, 6 = custom prog
        let payer = [0x11u8; 32];
        let recipient = [0x22u8; 32];
        let custom_prog = [0x99u8; 32];
        let reg_keys = [
            payer,
            recipient,
            COMPUTE_BUDGET_PROGRAM_ID,
            SYSTEM_PROGRAM_ID,
            VOTE_PROGRAM_ID,
            custom_prog,
        ];
        let mut reg_bytes = Vec::with_capacity(reg_keys.len() * 32);
        for k in &reg_keys {
            reg_bytes.extend_from_slice(k);
        }

        // Raw wire payloads matching ComputeBudget::SetComputeUnitLimit(150_000),
        // ComputeBudget::SetComputeUnitPrice(10_000), System::Transfer(500), and VoteTowerSync.
        let mut cb_limit_raw = vec![2u8];
        cb_limit_raw.extend_from_slice(&150_000u32.to_le_bytes());
        let mut cb_price_raw = vec![3u8];
        cb_price_raw.extend_from_slice(&10_000u64.to_le_bytes());
        let mut sys_xfer_raw = Vec::new();
        sys_xfer_raw.extend_from_slice(&2u32.to_le_bytes());
        sys_xfer_raw.extend_from_slice(&500u64.to_le_bytes());
        let mut vote_tower_raw = Vec::new();
        vote_tower_raw.extend_from_slice(&14u32.to_le_bytes());
        vote_tower_raw.extend_from_slice(&475_200_000u64.to_le_bytes());
        vote_tower_raw.push(1); // 1 lockout
        vote_tower_raw.push(2); // offset=2
        vote_tower_raw.push(1); // conf=1
        vote_tower_raw.extend_from_slice(&[0x77u8; 32]); // bank hash
        vote_tower_raw.push(1); // Some(ts)
        vote_tower_raw.extend_from_slice(&1_766_000_000i64.to_le_bytes());
        vote_tower_raw.extend_from_slice(&[0x88u8; 32]); // block_id

        // Tx 0 (2 sigs): ComputeBudget limit + price + System::Transfer (exact fee = 10_000 + ceil(150_000*10_000/1e6) = 11_500; exact CU = 150 * 3 = 450)
        let msg0 = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 2,
                num_readonly_signed_accounts: 1,
                num_readonly_unsigned_accounts: 2,
            },
            account_keys: vec![
                CompactPubkey::Id(1),
                CompactPubkey::Id(2),
                CompactPubkey::Id(3),
                CompactPubkey::Id(4),
            ],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(1),
            instructions: vec![
                ArchiveV2HotInstruction {
                    program_id_index: 2,
                    accounts: vec![],
                    data: ArchiveV2HotInstructionData::Raw(cb_limit_raw.clone()),
                },
                ArchiveV2HotInstruction {
                    program_id_index: 2,
                    accounts: vec![],
                    data: ArchiveV2HotInstructionData::Raw(cb_price_raw.clone()),
                },
                ArchiveV2HotInstruction {
                    program_id_index: 3,
                    accounts: vec![0, 1],
                    data: ArchiveV2HotInstructionData::Raw(sys_xfer_raw.clone()),
                },
            ],
        });
        let meta0 = CompactMetaV1 {
            err: None,
            fee: 11_500,
            pre_balances: vec![1_000_000, 0, 1, 1],
            post_balances: vec![988_000, 500, 1, 1],
            inner_instructions: Some(vec![]),
            logs: Some(CompactLogStream {
                events: vec![],
                strings: Default::default(),
                data: Default::default(),
            }),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(450),
            cost_units: None,
        };

        // Tx 1 (1 sig): pure VoteTowerSync (exact CU = 2_100, exact fee = 5_000)
        let msg1 = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(1), CompactPubkey::Id(5)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(1),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0],
                data: ArchiveV2HotInstructionData::Raw(vote_tower_raw.clone()),
            }],
        });
        let meta1 = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![988_000, 1],
            post_balances: vec![983_000, 1],
            inner_instructions: Some(vec![]),
            logs: Some(CompactLogStream {
                events: vec![],
                strings: Default::default(),
                data: Default::default(),
            }),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(2_100),
            cost_units: None,
        };

        // Tx 2 (1 sig): custom program + malformed System raw bytes (must remain Raw!)
        let msg2 = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 2,
            },
            account_keys: vec![
                CompactPubkey::Id(1),
                CompactPubkey::Id(4),
                CompactPubkey::Id(6),
            ],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(1),
            instructions: vec![
                ArchiveV2HotInstruction {
                    program_id_index: 1,
                    accounts: vec![0],
                    data: ArchiveV2HotInstructionData::Raw(vec![0xff, 0xee]), // invalid System ix
                },
                ArchiveV2HotInstruction {
                    program_id_index: 2,
                    accounts: vec![0],
                    data: ArchiveV2HotInstructionData::Raw(vec![1, 2, 3]),
                },
            ],
        });
        let meta2 = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![983_000, 1, 1],
            post_balances: vec![978_000, 1, 1],
            inner_instructions: Some(vec![]),
            logs: Some(CompactLogStream {
                events: vec![],
                strings: Default::default(),
                data: Default::default(),
            }),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(10_000),
            cost_units: None,
        };

        let mut message_bytes = Vec::new();
        let mut metadata_bytes = Vec::new();
        let mut tx_rows = Vec::new();
        for (ti, (m, d, sc)) in [
            (&msg0, &meta0, 2u8),
            (&msg1, &meta1, 1u8),
            (&msg2, &meta2, 1u8),
        ]
        .into_iter()
        .enumerate()
        {
            let mb = wincode::config::serialize(m, cfg).unwrap();
            let db = wincode::config::serialize(d, cfg).unwrap();
            tx_rows.push(ArchiveV2HotTxRow {
                tx_index: ti as u32,
                flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA
                    | ARCHIVE_V2_TX_FLAG_HAS_LOGS
                    | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX,
                message_offset: message_bytes.len() as u32,
                message_len: mb.len() as u32,
                metadata_offset: metadata_bytes.len() as u32,
                metadata_len: db.len() as u32,
                signature_count: sc,
                reserved: [0; 3],
            });
            message_bytes.extend_from_slice(&mb);
            metadata_bytes.extend_from_slice(&db);
        }
        let orig = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: 475_200_001,
                parent_slot: 475_200_000,
                blockhash_id: 2,
                previous_blockhash_id: 1,
                block_time: Some(1_766_000_001),
                block_height: Some(400_000_001),
                rewards: None,
            },
            tx_count: 3,
            tx_rows,
            message_bytes,
            metadata_bytes,
            consensus_block_id: None,
            block_markers: vec![],
        };

        let ks = V3KeySource::PostRemapRegistry(&reg_bytes);
        // Encode WITH `compact_raw_instructions: false` vs `true` and verify `F2` shrinks Frame 2!
        let mut sc_raw = V3EncodeScratch::default();
        encode_v3_frames_from_hot_block_into_scratch(
            &orig,
            V3EncodeOptions {
                canonicalize_v3_tx_flags: true,
                emit_v5: true,
                key_source: Some(ks),
                compact_raw_instructions: false,
                ..Default::default()
            },
            &mut sc_raw,
        )
        .unwrap();

        let mut sc_opt = V3EncodeScratch::default();
        encode_v3_frames_from_hot_block_into_scratch(
            &orig,
            V3EncodeOptions {
                canonicalize_v3_tx_flags: true,
                emit_v5: true,
                key_source: Some(ks),
                compact_raw_instructions: true,
                ..Default::default()
            },
            &mut sc_opt,
        )
        .unwrap();

        assert!(
            sc_opt.frame2_bytes.len() < sc_raw.frame2_bytes.len(),
            "F2 compaction should shrink Frame 2 via fee/CU prediction hits ({} vs {})",
            sc_opt.frame2_bytes.len(),
            sc_raw.frame2_bytes.len()
        );
        assert!(sc_opt.frame0.block_vote_refs.is_empty());

        // Decode back via full decoder, direct cursor, account scanner, and lite-pubkey scanner.
        sc_opt.encode_frame0_v5_with_f1a_len_into_buf(42).unwrap();
        let dec_f0 = decode_v3_frame0_with_context(
            &sc_opt.frame0_bytes,
            Some(ArchiveV3Frame0Context {
                slot: orig.header.slot,
                parent_slot: orig.header.parent_slot,
                blockhash_id: orig.header.blockhash_id,
                previous_blockhash_id: orig.header.previous_blockhash_id,
                block_time: orig.header.block_time,
                block_height: orig.header.block_height,
                reward_count: 0,
                has_rewards_envelope: false,
                slot_stored_lens: [100, 200, 300],
            }),
        )
        .unwrap();
        let mut dec_sc = V3DecodeScratch::default();
        let dec_blob = decode_v3_frames_to_hot_block_with_keys_and_scratch(
            &dec_f0,
            &sc_opt.frame1_bytes,
            Some(&sc_opt.frame2_bytes),
            Some(&sc_opt.frame3_bytes),
            Some(ks),
            &mut dec_sc,
        )
        .unwrap();

        // Tx 0: compacted ComputeBudget + System, header sig_count=2 reconstructed from Frame 0 (S7)
        assert_eq!(dec_blob.tx_rows[0].signature_count, 2);
        let dm0: ArchiveV2HotMessagePayload = wincode::config::deserialize(
            &dec_blob.message_bytes[dec_blob.tx_rows[0].message_offset as usize
                ..(dec_blob.tx_rows[0].message_offset + dec_blob.tx_rows[0].message_len) as usize],
            cfg,
        )
        .unwrap();
        match dm0 {
            ArchiveV2HotMessagePayload::Legacy(m) => {
                assert_eq!(m.header.num_required_signatures, 2);
                assert_eq!(m.header.num_readonly_signed_accounts, 1);
                assert_eq!(m.header.num_readonly_unsigned_accounts, 2);
                assert!(matches!(
                    m.instructions[0].data,
                    ArchiveV2HotInstructionData::ComputeBudget(
                        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(150_000)
                    )
                ));
                assert!(matches!(
                    m.instructions[1].data,
                    ArchiveV2HotInstructionData::ComputeBudget(
                        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(10_000)
                    )
                ));
                assert!(matches!(
                    m.instructions[2].data,
                    ArchiveV2HotInstructionData::System(ArchiveV2SystemInstructionData::Transfer {
                        lamports: 500
                    })
                ));
            }
            _ => panic!("expected Legacy"),
        }

        // Tx 1: compacted VoteTowerSync + HAS_COMPACT_VOTE_IX set
        assert_ne!(
            dec_blob.tx_rows[1].flags & ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX,
            0
        );
        let dm1: ArchiveV2HotMessagePayload = wincode::config::deserialize(
            &dec_blob.message_bytes[dec_blob.tx_rows[1].message_offset as usize
                ..(dec_blob.tx_rows[1].message_offset + dec_blob.tx_rows[1].message_len) as usize],
            cfg,
        )
        .unwrap();
        match dm1 {
            ArchiveV2HotMessagePayload::Legacy(m) => {
                assert_eq!(m.header.num_required_signatures, 1);
                match &m.instructions[0].data {
                    ArchiveV2HotInstructionData::VoteTowerSync(ArchiveV2VoteTowerSync {
                        update:
                            ArchiveV2VoteStateUpdate {
                                root: Some(475_200_000),
                                lockout_offsets,
                                hash: ArchiveV2VoteHashRef::Raw(h),
                                timestamp: Some(1_766_000_000),
                            },
                        block_id_hash: ArchiveV2VoteHashRef::Raw(bid),
                    }) => {
                        assert_eq!(
                            lockout_offsets,
                            &[ArchiveV2VoteLockoutOffset {
                                offset: 2,
                                confirmation_count: 1
                            }]
                        );
                        assert_eq!(h, &[0x77u8; 32]);
                        assert_eq!(bid, &[0x88u8; 32]);
                    }
                    other => panic!("expected VoteTowerSync, got {other:?}"),
                }
            }
            _ => panic!("expected Legacy"),
        }

        // Tx 2: malformed System ix + custom ix stayed Raw
        assert_eq!(
            dec_blob.tx_rows[2].flags & ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX,
            0
        );

        // Zero-alloc inline wire verifier proves exact equivalence on all 3 txs!
        let pks = sc_opt.v5_compact_ix_program_pks();
        assert_eq!(pks.compute_budget, Some(CompactPubkey::Id(3)));
        assert_eq!(pks.system, Some(CompactPubkey::Id(4)));
        assert_eq!(pks.vote, Some(CompactPubkey::Id(5)));
        let mut ix_scratch = Vec::new();
        for (ti, expected_vote) in [(0usize, false), (1, true), (2, false)] {
            let sr = &orig.tx_rows[ti];
            let dr = &dec_blob.tx_rows[ti];
            let smsg = &orig.message_bytes
                [sr.message_offset as usize..(sr.message_offset + sr.message_len) as usize];
            let dmsg = &dec_blob.message_bytes
                [dr.message_offset as usize..(dr.message_offset + dr.message_len) as usize];
            assert_eq!(
                wire_message_equal_with_remap_and_bh_shift_ex(
                    smsg,
                    dmsg,
                    0,
                    V3PubkeyRemap::default(),
                    Some(pks),
                    &mut ix_scratch,
                ),
                Some(expected_vote),
                "tx {ti} should verify via zero-alloc F2 wire comparator"
            );
        }

        // S7: verify V3DirectCursor, account scanner, and count_v3_block all reconstruct sig_counts=[2,1,1]
        let (mut cursor, _) = V3DirectCursor::open_with_keys(
            &dec_f0,
            &sc_opt.frame1_bytes,
            Some(&sc_opt.frame2_bytes),
            Some(&sc_opt.frame3_bytes),
            Some(ks),
            &mut dec_sc,
        )
        .unwrap();
        let mut msg_sc = crate::wire_decode::MessageScratch::default();
        let mut meta_sc = crate::wire_decode::MetaScratch::default();
        let mut cursor_sigs = Vec::new();
        while cursor
            .next_tx_into(&mut msg_sc, &mut meta_sc)
            .unwrap()
            .is_some()
        {
            cursor_sigs.push(msg_sc.header.num_required_signatures);
        }
        assert_eq!(cursor_sigs, vec![2, 1, 1]);

        let mut scan_sc = V3TxAccountScanScratch::default();
        let mut scanned_sigs = Vec::new();
        visit_v3_block_tx_accounts_from_f1a_only_with_scratch::<String, _>(
            &dec_f0,
            sc_opt.frame1a_bytes(),
            None,
            V3TxAccountScanMode::AccountsOnly,
            &mut scan_sc,
            |tx| {
                scanned_sigs.push(tx.num_required_signatures);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(scanned_sigs, vec![2, 1, 1]);

        let counts = count_v3_block_with_scratch(
            &dec_f0,
            &sc_opt.frame1_bytes,
            Some(&sc_opt.frame2_bytes),
            None,
            &mut scan_sc,
        )
        .unwrap();
        assert_eq!(counts.transactions, 3);
        let lite =
            extract_v3_frame1_lite_pubkey_ids(&dec_f0, sc_opt.frame1a_bytes(), None).unwrap();
        assert_eq!(lite, vec![1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn v5_f3_f1a_fee_state_only_parity_duplicate_cb_and_v1_messages() {
        use crate::{
            ArchiveV2ComputeBudgetInstructionData, ArchiveV2HotInstruction,
            ArchiveV2HotInstructionData, ArchiveV2HotLegacyMessage, ArchiveV2HotRewards,
            ArchiveV2HotV1Message, ArchiveV2SystemInstructionData, ArchiveV2VoteHashRef,
            ArchiveV2VoteLockoutOffset, ArchiveV2VoteStateUpdate, ArchiveV2VoteTowerSync,
        };
        use blockzilla_compact::{
            CompactInstructionError, CompactMessageHeader, CompactMetaV1, CompactReturnData,
            CompactReward, CompactTokenBalance, CompactTransactionConfig, CompactTransactionError,
            OwnedCompactRecentBlockhash,
        };
        let cfg = wincode_leb128_config();

        // Registry: 1=payer, 2=recip, 3=CB, 4=System, 5=Vote, 6=Custom, 7=Mint, 8=TokenProg, 9=Owner, 10=RewardOnly
        let mut reg_bytes = Vec::new();
        let keys = [
            [0x11u8; 32],
            [0x22u8; 32],
            COMPUTE_BUDGET_PROGRAM_ID,
            SYSTEM_PROGRAM_ID,
            VOTE_PROGRAM_ID,
            [0x66u8; 32],
            [0x77u8; 32],
            [0x88u8; 32],
            [0x99u8; 32],
            [0xAAu8; 32],
        ];
        for k in &keys {
            reg_bytes.extend_from_slice(k);
        }

        // Tx 0 (Legacy, 2 sigs): duplicate SetComputeUnitLimit + duplicate SetComputeUnitPrice
        // + RequestHeapFrame (exercises cu_class=3 explicit cb_ix_count=5 and 1st-omitted / 2nd-inline!)
        // Predicted fee uses FIRST limit (150_000) & FIRST price (10_000): 2*5000 + ceil(150k*10k/1e6) = 11_500.
        let m0 = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 2,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 2,
            },
            account_keys: vec![
                CompactPubkey::Id(1),
                CompactPubkey::Id(2),
                CompactPubkey::Id(3),
                CompactPubkey::Id(6),
            ],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(1),
            instructions: vec![
                ArchiveV2HotInstruction {
                    program_id_index: 2,
                    accounts: vec![],
                    data: ArchiveV2HotInstructionData::ComputeBudget(
                        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(150_000),
                    ),
                },
                ArchiveV2HotInstruction {
                    program_id_index: 2,
                    accounts: vec![],
                    data: ArchiveV2HotInstructionData::ComputeBudget(
                        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(10_000),
                    ),
                },
                ArchiveV2HotInstruction {
                    program_id_index: 2,
                    accounts: vec![],
                    data: ArchiveV2HotInstructionData::ComputeBudget(
                        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(300_000),
                    ),
                },
                ArchiveV2HotInstruction {
                    program_id_index: 2,
                    accounts: vec![],
                    data: ArchiveV2HotInstructionData::ComputeBudget(
                        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(20_000),
                    ),
                },
                ArchiveV2HotInstruction {
                    program_id_index: 2,
                    accounts: vec![],
                    data: ArchiveV2HotInstructionData::ComputeBudget(
                        ArchiveV2ComputeBudgetInstructionData::RequestHeapFrame(65_536),
                    ),
                },
                ArchiveV2HotInstruction {
                    program_id_index: 3,
                    accounts: vec![0, 1],
                    data: ArchiveV2HotInstructionData::Raw(vec![1, 2, 3]),
                },
            ],
        });
        let meta0 = CompactMetaV1 {
            err: None,
            fee: 11_500,
            pre_balances: vec![1_000_000, 100_000, 1, 1],
            post_balances: vec![988_000, 100_500, 1, 1], // exact sol_zero_sum!
            inner_instructions: Some(vec![]),
            logs: Some(CompactLogStream {
                events: vec![],
                strings: Default::default(),
                data: Default::default(),
            }),
            pre_token_balances: vec![CompactTokenBalance {
                account_index: 1,
                mint: Some(CompactPubkey::Id(7)),
                owner: Some(CompactPubkey::Id(9)),
                program_id: Some(CompactPubkey::Id(8)),
                amount: 1_000,
                decimals: 6,
            }],
            post_token_balances: vec![CompactTokenBalance {
                account_index: 1,
                mint: Some(CompactPubkey::Id(7)),
                owner: Some(CompactPubkey::Id(9)),
                program_id: Some(CompactPubkey::Id(8)),
                amount: 1_250,
                decimals: 6,
            }],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: Some(CompactReturnData {
                program_id: CompactPubkey::Id(6),
                data: vec![0xDE, 0xAD],
            }),
            compute_units_consumed: Some(9_000),
            cost_units: Some(11_040),
        };

        // Tx 1 (Legacy, 1 sig): cu_class=2 (single System + 1 CB) -> predicted_cu = 300, predicted_fee = 5_000
        let m1 = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 2,
            },
            account_keys: vec![
                CompactPubkey::Id(1),
                CompactPubkey::Id(2),
                CompactPubkey::Id(3),
                CompactPubkey::Id(4),
            ],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(1),
            instructions: vec![
                ArchiveV2HotInstruction {
                    program_id_index: 2,
                    accounts: vec![],
                    data: ArchiveV2HotInstructionData::ComputeBudget(
                        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(200_000),
                    ),
                },
                ArchiveV2HotInstruction {
                    program_id_index: 3,
                    accounts: vec![0, 1],
                    data: ArchiveV2HotInstructionData::System(
                        ArchiveV2SystemInstructionData::Transfer { lamports: 500 },
                    ),
                },
            ],
        });
        let meta1 = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![988_000, 100_500, 1, 1],
            post_balances: vec![982_500, 101_000, 1, 1],
            inner_instructions: Some(vec![]),
            logs: Some(CompactLogStream {
                events: vec![],
                strings: Default::default(),
                data: Default::default(),
            }),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(300),
            cost_units: Some(1_620),
        };

        // Tx 2 (Legacy, 1 sig): cu_class=1 (pure Vote) -> predicted_cu = 2_100
        let m2 = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(1), CompactPubkey::Id(5)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(1),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0],
                data: ArchiveV2HotInstructionData::VoteTowerSync(ArchiveV2VoteTowerSync {
                    update: ArchiveV2VoteStateUpdate {
                        root: Some(100),
                        lockout_offsets: vec![ArchiveV2VoteLockoutOffset {
                            offset: 1,
                            confirmation_count: 1,
                        }],
                        hash: ArchiveV2VoteHashRef::Raw([0x33u8; 32]),
                        timestamp: None,
                    },
                    block_id_hash: ArchiveV2VoteHashRef::Raw([0x44u8; 32]),
                }),
            }],
        });
        let meta2 = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![982_500, 1],
            post_balances: vec![977_500, 1],
            inner_instructions: Some(vec![]),
            logs: Some(CompactLogStream {
                events: vec![],
                strings: Default::default(),
                data: Default::default(),
            }),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(2_100),
            cost_units: Some(3_120),
        };

        // Tx 3 (V1, 1 sig): WITH config priority_fee/cu_limit/loaded_data_size/heap_size AND
        // a ComputeBudget::SetComputeUnitLimit instruction (V1 keeps CB ix payload inline in F1b!).
        // S3 V1 fee rule: 1*5000 + 12_345 = 17_345.
        let m3 = ArchiveV2HotMessagePayload::V1(ArchiveV2HotV1Message {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 2,
            },
            config: CompactTransactionConfig {
                priority_fee: Some(12_345),
                compute_unit_limit: Some(180_000),
                loaded_accounts_data_size_limit: Some(1_048_576),
                heap_size: Some(65_536),
            },
            account_keys: vec![
                CompactPubkey::Id(1),
                CompactPubkey::Id(3),
                CompactPubkey::Id(6),
            ],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(1),
            instructions: vec![
                ArchiveV2HotInstruction {
                    program_id_index: 1,
                    accounts: vec![],
                    data: ArchiveV2HotInstructionData::ComputeBudget(
                        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(99_999),
                    ),
                },
                ArchiveV2HotInstruction {
                    program_id_index: 2,
                    accounts: vec![0],
                    data: ArchiveV2HotInstructionData::Raw(vec![7, 8]),
                },
            ],
        });
        let meta3 = CompactMetaV1 {
            err: Some(CompactTransactionError::InstructionError(
                1,
                CompactInstructionError::Custom(7),
            )),
            fee: 17_345,
            pre_balances: vec![977_500, 1, 1],
            post_balances: vec![960_155, 1, 1], // exact sol_zero_sum with V1 priority_fee!
            inner_instructions: Some(vec![]),
            logs: Some(CompactLogStream {
                events: vec![],
                strings: Default::default(),
                data: Default::default(),
            }),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(4_500),
            cost_units: Some(5_520),
        };

        // Tx 4 (V1, 1 sig): empty config & NO ComputeBudget instructions (v1_rem_mask == 0, cu_class == 0)
        let m4 = ArchiveV2HotMessagePayload::V1(ArchiveV2HotV1Message {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            config: CompactTransactionConfig::default(),
            account_keys: vec![CompactPubkey::Id(1), CompactPubkey::Id(6)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(1),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0],
                data: ArchiveV2HotInstructionData::Raw(vec![9]),
            }],
        });
        let meta4 = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![960_155, 1],
            post_balances: vec![955_155, 1],
            inner_instructions: Some(vec![]),
            logs: Some(CompactLogStream {
                events: vec![],
                strings: Default::default(),
                data: Default::default(),
            }),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(1_111),
            cost_units: Some(2_131),
        };

        let mut message_bytes = Vec::new();
        let mut metadata_bytes = Vec::new();
        let mut tx_rows = Vec::new();
        let specs = [
            (
                &m0,
                &meta0,
                2u8,
                ARCHIVE_V2_TX_FLAG_HAS_METADATA
                    | ARCHIVE_V2_TX_FLAG_HAS_LOGS
                    | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX
                    | ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES
                    | ARCHIVE_V2_TX_FLAG_HAS_RETURN_DATA,
            ),
            (
                &m1,
                &meta1,
                1u8,
                ARCHIVE_V2_TX_FLAG_HAS_METADATA
                    | ARCHIVE_V2_TX_FLAG_HAS_LOGS
                    | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX,
            ),
            (
                &m2,
                &meta2,
                1u8,
                ARCHIVE_V2_TX_FLAG_HAS_METADATA
                    | ARCHIVE_V2_TX_FLAG_HAS_LOGS
                    | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX
                    | ARCHIVE_V2_TX_FLAG_HAS_COMPACT_VOTE_IX,
            ),
            (
                &m3,
                &meta3,
                1u8,
                ARCHIVE_V2_TX_FLAG_HAS_METADATA
                    | ARCHIVE_V2_TX_FLAG_HAS_LOGS
                    | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX
                    | ARCHIVE_V2_TX_FLAG_HAS_ERROR,
            ),
            (
                &m4,
                &meta4,
                1u8,
                ARCHIVE_V2_TX_FLAG_HAS_METADATA
                    | ARCHIVE_V2_TX_FLAG_HAS_LOGS
                    | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX,
            ),
        ];
        for (ti, (m, d, sc, fl)) in specs.iter().enumerate() {
            let mb = wincode::config::serialize(m, cfg).unwrap();
            let db = wincode::config::serialize(d, cfg).unwrap();
            tx_rows.push(ArchiveV2HotTxRow {
                tx_index: ti as u32,
                flags: *fl,
                message_offset: message_bytes.len() as u32,
                message_len: mb.len() as u32,
                metadata_offset: metadata_bytes.len() as u32,
                metadata_len: db.len() as u32,
                signature_count: *sc,
                reserved: [0; 3],
            });
            message_bytes.extend_from_slice(&mb);
            metadata_bytes.extend_from_slice(&db);
        }
        let orig = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: 500_000_001,
                parent_slot: 500_000_000,
                blockhash_id: 2,
                previous_blockhash_id: 1,
                block_time: Some(1_766_000_001),
                block_height: Some(450_000_001),
                rewards: Some(ArchiveV2HotRewards {
                    num_partitions: None,
                    decoded: vec![CompactReward {
                        pubkey: CompactPubkey::Id(10),
                        lamports: 42_000,
                        post_balance: 142_000,
                        reward_type: 1,
                        commission: None,
                        commission_bps: Some(500),
                    }],
                }),
            },
            tx_count: 5,
            tx_rows,
            message_bytes,
            metadata_bytes,
            consensus_block_id: None,
            block_markers: vec![],
        };

        let ks = V3KeySource::PostRemapRegistry(&reg_bytes);
        let mut sc = V3EncodeScratch::default();
        encode_v3_frames_from_hot_block_into_scratch(
            &orig,
            V3EncodeOptions {
                canonicalize_v3_tx_flags: true,
                emit_v5: true,
                key_source: Some(ks),
                ..Default::default()
            },
            &mut sc,
        )
        .unwrap();
        sc.encode_frame0_v5_with_f1a_len_into_buf(42).unwrap();
        let dec_f0 = decode_v3_frame0_with_context(
            &sc.frame0_bytes,
            Some(ArchiveV3Frame0Context {
                slot: orig.header.slot,
                parent_slot: orig.header.parent_slot,
                blockhash_id: orig.header.blockhash_id,
                previous_blockhash_id: orig.header.previous_blockhash_id,
                block_time: orig.header.block_time,
                block_height: orig.header.block_height,
                reward_count: ARCHIVE_V3_REWARD_COUNT_DEFERRED,
                has_rewards_envelope: true,
                slot_stored_lens: [100, 200, 300],
            }),
        )
        .unwrap();

        // 1) Full 5-frame decode must match original byte-for-byte (including duplicate CB ixs & V1 config/CB)!
        let mut dec_sc = V3DecodeScratch::default();
        let full_blob = decode_v3_frames_to_hot_block_with_keys_and_scratch(
            &dec_f0,
            &sc.frame1_bytes,
            Some(&sc.frame2_bytes),
            Some(&sc.frame3_bytes),
            Some(ks),
            &mut dec_sc,
        )
        .unwrap();
        assert_eq!(
            wincode::config::serialize(&full_blob, cfg).unwrap(),
            wincode::config::serialize(&orig, cfg).unwrap()
        );

        // 2) `F3` / `A1` point 12: `F0 + F1a + F2` state-only cursor (ZERO Frame 1b, ZERO Frame 3!)
        //    must match FULL 5-frame cursor on fee, SOL balances, token balances, CU, cost, err, return_data, and rewards!
        let mut sc_full_cur = V3DecodeScratch::default();
        let (mut full_cur, full_rw) = V3DirectCursor::open_with_keys(
            &dec_f0,
            &sc.frame1_bytes,
            Some(&sc.frame2_bytes),
            Some(&sc.frame3_bytes),
            Some(ks),
            &mut sc_full_cur,
        )
        .unwrap();
        let mut sc_state_cur = V3DecodeScratch::default();
        let (mut state_cur, state_rw) = V3DirectCursor::open_v5_f1a_f2_state_only(
            &dec_f0,
            sc.frame1a_bytes(),
            &sc.frame2_bytes,
            &mut sc_state_cur,
        )
        .unwrap();
        assert_eq!(
            wincode::config::serialize(&state_rw, cfg).unwrap(),
            wincode::config::serialize(&full_rw, cfg).unwrap()
        );
        let mut fm = crate::wire_decode::MessageScratch::default();
        let mut fd = crate::wire_decode::MetaScratch::default();
        let mut sm = crate::wire_decode::MessageScratch::default();
        let mut sd = crate::wire_decode::MetaScratch::default();
        for ti in 0..5u32 {
            let (_fi, ffl, fhm) = full_cur.next_tx_into(&mut fm, &mut fd).unwrap().unwrap();
            let (si, sfl, shm) = state_cur.next_tx_into(&mut sm, &mut sd).unwrap().unwrap();
            assert_eq!((si, sfl, shm), (ti, ffl, fhm));
            assert_eq!(sd.fee, fd.fee, "tx {ti} fee");
            assert_eq!(sd.pre_balances, fd.pre_balances, "tx {ti} pre_balances");
            assert_eq!(sd.post_balances, fd.post_balances, "tx {ti} post_balances");
            assert_eq!(
                wincode::config::serialize(&sd.pre_token_balances, cfg).unwrap(),
                wincode::config::serialize(&fd.pre_token_balances, cfg).unwrap(),
                "tx {ti} pre_token_balances"
            );
            assert_eq!(
                wincode::config::serialize(&sd.post_token_balances, cfg).unwrap(),
                wincode::config::serialize(&fd.post_token_balances, cfg).unwrap(),
                "tx {ti} post_token_balances"
            );
            assert_eq!(
                sd.compute_units_consumed, fd.compute_units_consumed,
                "tx {ti} cu"
            );
            assert_eq!(sd.cost_units, fd.cost_units, "tx {ti} cost_units");
            assert_eq!(
                wincode::config::serialize(&sd.err, cfg).unwrap(),
                wincode::config::serialize(&fd.err, cfg).unwrap(),
                "tx {ti} err"
            );
            assert_eq!(
                wincode::config::serialize(&sd.return_data, cfg).unwrap(),
                wincode::config::serialize(&fd.return_data, cfg).unwrap(),
                "tx {ti} return_data"
            );
            assert_eq!(sm.account_keys, fm.account_keys, "tx {ti} static keys");
            assert_eq!(sm.header, fm.header, "tx {ti} header");
        }
        assert!(full_cur.next_tx_into(&mut fm, &mut fd).unwrap().is_none());
        assert!(state_cur.next_tx_into(&mut sm, &mut sd).unwrap().is_none());
        full_cur.finish().unwrap();
        state_cur.finish().unwrap();
    }

    #[test]
    fn v5_f3_f1a_f1b_strict_refusals_and_n10_n13_x7() {
        use crate::{
            ArchiveV2ComputeBudgetInstructionData, ArchiveV2HotInstruction,
            ArchiveV2HotInstructionData, ArchiveV2HotLegacyMessage, ArchiveV2HotRewards,
            ArchiveV2HotV1Message, ArchiveV2SystemInstructionData,
        };
        use blockzilla_compact::{
            CompactMessageHeader, CompactMetaV1, CompactReward, CompactTransactionConfig, LogEvent,
            OwnedCompactRecentBlockhash,
        };
        let cfg = wincode_leb128_config();
        let mut reg_bytes = Vec::new();
        for k in [
            [0x11u8; 32],
            [0x22u8; 32],
            COMPUTE_BUDGET_PROGRAM_ID,
            SYSTEM_PROGRAM_ID,
            [0x55u8; 32], // reward-only key (Id 5)
        ] {
            reg_bytes.extend_from_slice(&k);
        }
        let ks = V3KeySource::PostRemapRegistry(&reg_bytes);

        let encode_one = |msg: ArchiveV2HotMessagePayload,
                          meta: CompactMetaV1,
                          flags: u32,
                          sig_count: u8,
                          rewards: Option<ArchiveV2HotRewards>| {
            let mb = wincode::config::serialize(&msg, cfg).unwrap();
            let db = wincode::config::serialize(&meta, cfg).unwrap();
            let blob = ArchiveV2HotBlockBlob {
                header: ArchiveV2HotBlockHeader {
                    slot: 42,
                    parent_slot: 41,
                    blockhash_id: 2,
                    previous_blockhash_id: 1,
                    block_time: Some(1_700_000_000),
                    block_height: Some(42),
                    rewards,
                },
                tx_count: 1,
                tx_rows: vec![ArchiveV2HotTxRow {
                    tx_index: 0,
                    flags,
                    message_offset: 0,
                    message_len: mb.len() as u32,
                    metadata_offset: 0,
                    metadata_len: db.len() as u32,
                    signature_count: sig_count,
                    reserved: [0; 3],
                }],
                message_bytes: mb,
                metadata_bytes: db,
                consensus_block_id: None,
                block_markers: vec![],
            };
            let mut sc = V3EncodeScratch::default();
            encode_v3_frames_from_hot_block_into_scratch(
                &blob,
                V3EncodeOptions {
                    canonicalize_v3_tx_flags: true,
                    emit_v5: true,
                    key_source: Some(ks),
                    ..Default::default()
                },
                &mut sc,
            )
            .unwrap();
            sc.encode_frame0_v5_with_f1a_len_into_buf(42).unwrap();
            let f0 = decode_v3_frame0_with_context(
                &sc.frame0_bytes,
                Some(ArchiveV3Frame0Context {
                    slot: 42,
                    parent_slot: 41,
                    blockhash_id: 2,
                    previous_blockhash_id: 1,
                    block_time: Some(1_700_000_000),
                    block_height: Some(42),
                    reward_count: if blob.header.rewards.is_some() {
                        ARCHIVE_V3_REWARD_COUNT_DEFERRED
                    } else {
                        0
                    },
                    has_rewards_envelope: blob.header.rewards.is_some(),
                    slot_stored_lens: [100, 200, 300],
                }),
            )
            .unwrap();
            (blob, f0, sc)
        };

        // Helper: find byte offset of tx0's F1a tag byte (after tx_count, tx_flags[0], accounts_len).
        let f1a_tx0_tag_offset = |f1a: &[u8]| -> usize {
            let mut pos = 0usize;
            for _ in 0..3 {
                loop {
                    let b = f1a[pos];
                    pos += 1;
                    if b < 0x80 {
                        break;
                    }
                }
            }
            pos
        };

        let base_meta = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![100_000, 10_000, 1, 1],
            post_balances: vec![94_900, 10_100, 1, 1],
            inner_instructions: Some(vec![]),
            logs: Some(CompactLogStream {
                events: vec![LogEvent::Invoke {
                    program: CompactPubkey::Id(4),
                    depth: 1,
                }],
                strings: Default::default(),
                data: Default::default(),
            }),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(300),
            cost_units: None,
        };
        let sys_msg = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 2,
            },
            account_keys: vec![
                CompactPubkey::Id(1),
                CompactPubkey::Id(2),
                CompactPubkey::Id(3),
                CompactPubkey::Id(4),
            ],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(1),
            instructions: vec![
                ArchiveV2HotInstruction {
                    program_id_index: 2,
                    accounts: vec![],
                    data: ArchiveV2HotInstructionData::ComputeBudget(
                        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(200_000),
                    ),
                },
                ArchiveV2HotInstruction {
                    program_id_index: 3,
                    accounts: vec![0, 1],
                    data: ArchiveV2HotInstructionData::System(
                        ArchiveV2SystemInstructionData::Transfer { lamports: 100 },
                    ),
                },
            ],
        });
        let (blob, f0, sc) = encode_one(
            sys_msg,
            base_meta,
            ARCHIVE_V2_TX_FLAG_HAS_METADATA
                | ARCHIVE_V2_TX_FLAG_HAS_LOGS
                | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX,
            1,
            Some(ArchiveV2HotRewards {
                num_partitions: None,
                decoded: vec![CompactReward {
                    pubkey: CompactPubkey::Id(5),
                    lamports: 100,
                    post_balance: 100,
                    reward_type: 1,
                    commission: None,
                    commission_bps: None,
                }],
            }),
        );
        let tag_off = f1a_tx0_tag_offset(sc.frame1a_bytes());
        let mut dec_sc = V3DecodeScratch::default();

        // Refusal 1: Mismatched `cu_class` (change class 2 -> class 3 with cb_ix_count == implicit 1 -> non-canonical class 3!)
        {
            let mut bad_f1 = sc.frame1_bytes.clone();
            bad_f1[tag_off] = (bad_f1[tag_off] & 0x3f) | (3 << 6);
            assert!(
                decode_v3_frames_to_hot_block_with_keys_and_scratch(
                    &f0,
                    &bad_f1,
                    Some(&sc.frame2_bytes),
                    Some(&sc.frame3_bytes),
                    Some(ks),
                    &mut dec_sc,
                )
                .is_err(),
                "non-canonical cu_class=3 must be rejected"
            );
        }

        // Refusal 2: Mismatched `cb_ix_count` (class 2 has explicit cb_ix_count right after limit varint)
        {
            let mut bad_f1 = sc.frame1_bytes.clone();
            // After tag (1B) + hdr (2B) + limit=200_000 (3B LEB128) sits cb_ix_count=1 (1B).
            let cb_off = tag_off + 1 + 2 + 3;
            assert_eq!(bad_f1[cb_off], 1);
            bad_f1[cb_off] = 2; // > ix_count - 1 for cu_class=2 -> rejected!
            assert!(
                decode_v3_frames_to_hot_block_with_keys_and_scratch(
                    &f0,
                    &bad_f1,
                    Some(&sc.frame2_bytes),
                    Some(&sc.frame3_bytes),
                    Some(ks),
                    &mut dec_sc,
                )
                .is_err(),
                "mismatched cb_ix_count must be rejected"
            );
        }

        // Refusal 3: Mismatched `has_limit` / `has_price` (old pre-F3 block had bits 4..=7 == 0!)
        // Clearing bit 4 (has_limit) AND cu_class -> 0 without limit varint makes F1a disagree with F1b!
        {
            let mut bad_f1a = Vec::new();
            bad_f1a.extend_from_slice(&sc.frame1a_bytes()[..tag_off]);
            bad_f1a.push(0x00); // kind=0, loaded=0, has_limit=0, has_price=0, cu_class=0
            bad_f1a.extend_from_slice(&sc.frame1a_bytes()[tag_off + 1..tag_off + 3]); // hdr[1..3]
            // Skip limit (3B) + cb_ix_count (1B), keep rest of accounts_section
            bad_f1a.extend_from_slice(&sc.frame1a_bytes()[tag_off + 1 + 2 + 3 + 1..]);
            // Patch accounts_section length (single byte right before tag_off)
            bad_f1a[tag_off - 1] -= 4;
            let mut bad_f1 = bad_f1a;
            bad_f1.extend_from_slice(sc.frame1b_bytes());
            assert!(
                decode_v3_frames_to_hot_block_with_keys_and_scratch(
                    &f0,
                    &bad_f1,
                    Some(&sc.frame2_bytes),
                    Some(&sc.frame3_bytes),
                    Some(ks),
                    &mut dec_sc,
                )
                .is_err(),
                "pre-F3 zeroed bits 4..=7 against CB/System F1b must be rejected"
            );
        }

        // Refusal 4: Mismatched `has_price` (set bit 5 + insert price=0 varint in F1a when F1b has no SetComputeUnitPrice)
        {
            let mut bad_f1a = Vec::new();
            bad_f1a.extend_from_slice(&sc.frame1a_bytes()[..tag_off]);
            bad_f1a.push(sc.frame1a_bytes()[tag_off] | (1 << 5));
            bad_f1a.extend_from_slice(&sc.frame1a_bytes()[tag_off + 1..tag_off + 1 + 2 + 3]);
            bad_f1a.push(0); // price = 0 varint
            bad_f1a.extend_from_slice(&sc.frame1a_bytes()[tag_off + 1 + 2 + 3..]);
            bad_f1a[tag_off - 1] += 1;
            let mut bad_f1 = bad_f1a;
            bad_f1.extend_from_slice(sc.frame1b_bytes());
            assert!(
                decode_v3_frames_to_hot_block_with_keys_and_scratch(
                    &f0,
                    &bad_f1,
                    Some(&sc.frame2_bytes),
                    Some(&sc.frame3_bytes),
                    Some(ks),
                    &mut dec_sc,
                )
                .is_err(),
                "mismatched F1a has_price=true vs F1b without SetComputeUnitPrice must be rejected"
            );
        }

        // Refusal 5: Invalid V1 `v1_rem_mask` high bits in Frame 1b (`0x04`)
        {
            let v1_msg = ArchiveV2HotMessagePayload::V1(ArchiveV2HotV1Message {
                header: CompactMessageHeader {
                    num_required_signatures: 1,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 1,
                },
                config: CompactTransactionConfig::default(),
                account_keys: vec![CompactPubkey::Id(1), CompactPubkey::Id(4)],
                recent_blockhash: OwnedCompactRecentBlockhash::Id(1),
                instructions: vec![ArchiveV2HotInstruction {
                    program_id_index: 1,
                    accounts: vec![0],
                    data: ArchiveV2HotInstructionData::Raw(vec![1]),
                }],
            });
            let v1_meta = CompactMetaV1 {
                err: None,
                fee: 5_000,
                pre_balances: vec![10_000, 1],
                post_balances: vec![5_000, 1],
                inner_instructions: Some(vec![]),
                logs: Some(CompactLogStream {
                    events: vec![],
                    strings: Default::default(),
                    data: Default::default(),
                }),
                pre_token_balances: vec![],
                post_token_balances: vec![],
                rewards: vec![],
                loaded_writable_addresses: vec![],
                loaded_readonly_addresses: vec![],
                return_data: None,
                compute_units_consumed: Some(150),
                cost_units: None,
            };
            let (_, v1_f0, v1_sc) = encode_one(
                v1_msg,
                v1_meta,
                ARCHIVE_V2_TX_FLAG_HAS_METADATA
                    | ARCHIVE_V2_TX_FLAG_HAS_LOGS
                    | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX,
                1,
                None,
            );
            let mut bad_f1 = v1_sc.frame1_bytes.clone();
            // Frame 1b starts at v1_sc.frame1a_len: [instr_len (1B), v1_rem_mask (1B)]
            let mask_off = v1_sc.frame1a_len + 1;
            assert_eq!(bad_f1[mask_off], 0x00);
            bad_f1[mask_off] = 0x04;
            assert!(
                decode_v3_frames_to_hot_block_with_keys_and_scratch(
                    &v1_f0,
                    &bad_f1,
                    Some(&v1_sc.frame2_bytes),
                    Some(&v1_sc.frame3_bytes),
                    Some(ks),
                    &mut dec_sc,
                )
                .is_err(),
                "invalid V1 v1_rem_mask high bits must be rejected"
            );
        }

        // Refusal 6 (`N13`): `f0_sig_count > static_len` rejected across scan, cursor, and full decode!
        {
            let mut bad_f0 = f0.clone();
            bad_f0.signature_counts = vec![10]; // > static_len (4)
            let mut scan_sc = V3TxAccountScanScratch::default();
            assert!(
                visit_v3_block_tx_accounts_from_f1a_only_with_scratch::<String, _>(
                    &bad_f0,
                    sc.frame1a_bytes(),
                    None,
                    V3TxAccountScanMode::AccountsOnly,
                    &mut scan_sc,
                    |_| Ok(()),
                )
                .is_err(),
                "N13: F1a scan must reject f0_sig_count > static_len"
            );
            assert!(
                decode_v3_frames_to_hot_block_with_keys_and_scratch(
                    &bad_f0,
                    &sc.frame1_bytes,
                    Some(&sc.frame2_bytes),
                    Some(&sc.frame3_bytes),
                    Some(ks),
                    &mut dec_sc,
                )
                .is_err(),
                "N13: full decode must reject f0_sig_count > static_len"
            );
        }

        // Refusal 7 (`N10`): corrupted `block_blockhash_ids` or `block_vote_refs` caught by verifier!
        {
            verify_v3_frame0_filters_against_block(&f0, &blob).unwrap();
            let mut bad_bh_f0 = f0.clone();
            bad_bh_f0.block_blockhash_ids.clear();
            assert!(
                verify_v3_frame0_filters_against_block(&bad_bh_f0, &blob)
                    .unwrap_err()
                    .contains("block_blockhash_ids"),
                "N10: missing blockhash id in Frame 0 must fail filter verification"
            );
            let mut bad_vr_f0 = f0.clone();
            bad_vr_f0.block_vote_refs.push(CompactVoteRef {
                block_id: 0,
                presence_mask: 1,
            });
            assert!(
                verify_v3_frame0_filters_against_block(&bad_vr_f0, &blob)
                    .unwrap_err()
                    .contains("block_vote_refs"),
                "N10: spurious vote ref in Frame 0 must fail filter verification"
            );
        }

        // Refusal 8 (`X7`): reward-only key ID (`K_tx + 1 = 5`) inside Frame 3 log tag 14 (`Invoke`)
        // MUST be rejected by BOTH full decoder AND `V3DirectCursor`!
        {
            // Build Frame 3 directly with explicit tag 14 referencing reward-only local ID `5` (`K_tx = 4`).
            let mut bad_f3 = Vec::new();
            bad_f3.push(1); // inner_instructions = Some
            bad_f3.push(0); // 0 groups
            bad_f3.push(1); // logs = Some
            bad_f3.push(1); // 1 event
            bad_f3.push(14); // LogEvent::Invoke
            bad_f3.push(5); // reward-only local ID (K_tx + 1 = 5)
            bad_f3.push(1); // depth = 1
            bad_f3.push(0); // strings.lengths len
            bad_f3.push(0); // strings.bytes len
            bad_f3.push(0); // data.arrays len
            bad_f3.push(0); // data.chunk_lengths len
            bad_f3.push(0); // data.bytes patched hdr (0 len, no patches)

            assert!(
                decode_v3_frames_to_hot_block_with_keys_and_scratch(
                    &f0,
                    &sc.frame1_bytes,
                    Some(&sc.frame2_bytes),
                    Some(&bad_f3),
                    Some(ks),
                    &mut dec_sc,
                )
                .is_err(),
                "X7: full decoder must reject reward-only local ID in Frame 3 log tag 14"
            );
            let (mut cur, _) = V3DirectCursor::open_with_keys(
                &f0,
                &sc.frame1_bytes,
                Some(&sc.frame2_bytes),
                Some(&bad_f3),
                Some(ks),
                &mut dec_sc,
            )
            .unwrap();
            let mut msc = crate::wire_decode::MessageScratch::default();
            let mut dsc = crate::wire_decode::MetaScratch::default();
            assert!(
                cur.next_tx_into(&mut msc, &mut dsc).is_err(),
                "X7: V3DirectCursor must reject reward-only local ID in Frame 3 log tag 14"
            );
        }
    }
}
