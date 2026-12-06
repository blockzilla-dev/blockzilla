//! Zero-copy SPL Token and Token-2022 event extraction and ordered lifecycle tracking.
//!
//! Parallel decode workers scan borrowed Compact V2 blocks using reusable
//! scratch storage (zero per-transaction heap allocations) and emit flat 32-byte
//! [`CompactTokenOp`] records carrying compact 4-byte [`KeyHandle`] references
//! instead of resolved 32-byte public keys.
//!
//! The ordered consumer tracks mints and token accounts in strict ledger order
//! using O(1) dense bitsets over `registry.bin` IDs, resolves matched public
//! keys lazily or in a single deferred range batch, and emits committed mint
//! creations, token-account creations/closes, transfers, mints, and burns.

use std::{
    collections::{HashMap, HashSet},
    hash::{BuildHasherDefault, Hasher},
};

use blockzilla_archive_v2::{
    ARCHIVE_V2_PUBKEY_REGISTRY_FILE, ARCHIVE_V2_TX_FLAG_HAS_ERROR, ARCHIVE_V2_TX_FLAG_HAS_INNER_IX,
    ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES, ARCHIVE_V2_TX_FLAG_HAS_METADATA,
    ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES, ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK,
    ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK, ArchiveV2HotTxRow,
};
use blockzilla_model::token::CLASSIC_SPL_TOKEN_PROGRAM_ID;
use blockzilla_primitives::CompactPubkey;

use crate::{
    CompactV2MessageProjector, CompactV2MessageSchema, CompactV2MetadataProjector,
    CompactV2MetadataSchema, MAX_COMPACT_V2_MESSAGE_ACCOUNTS, RangeSource, SourceError,
    query_keys::BoundQueryKeys,
};

/// Classic SPL Token program ID (`TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`).
pub const SPL_TOKEN_PROGRAM_ID: [u8; 32] = CLASSIC_SPL_TOKEN_PROGRAM_ID;

/// SPL Token-2022 program ID (`TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`).
pub const TOKEN_2022_PROGRAM_ID: [u8; 32] = [
    6, 221, 246, 225, 238, 117, 143, 222, 24, 66, 93, 188, 228, 108, 205, 218, 182, 26, 252, 77,
    131, 185, 13, 39, 254, 189, 249, 40, 216, 161, 139, 252,
];

/// Inline key flag bit on [`KeyHandle`].
const INLINE_KEY_FLAG: u32 = 0x8000_0000;
const INLINE_KEY_MASK: u32 = 0x7FFF_FFFF;

/// Compact 4-byte key reference inside a [`BlockTokenOps`] buffer.
///
/// - `0`: absent (`None`)
/// - `1..0x8000_0000`: 1-based `registry.bin` ID
/// - `>= 0x8000_0000`: index `(raw & 0x7FFF_FFFF)` into `BlockTokenOps::inline_keys`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(transparent)]
pub struct KeyHandle(pub u32);

impl KeyHandle {
    pub const NONE: Self = Self(0);

    #[inline]
    pub const fn is_none(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn is_inline(self) -> bool {
        (self.0 & INLINE_KEY_FLAG) != 0
    }

    #[inline]
    pub const fn registry_id(self) -> Option<u32> {
        if self.0 != 0 && (self.0 & INLINE_KEY_FLAG) == 0 {
            Some(self.0)
        } else {
            None
        }
    }

    #[inline]
    pub const fn inline_index(self) -> Option<usize> {
        if (self.0 & INLINE_KEY_FLAG) != 0 {
            Some((self.0 & INLINE_KEY_MASK) as usize)
        } else {
            None
        }
    }

    #[inline]
    pub const fn from_registry_id(id: u32) -> Self {
        Self(id)
    }

    #[inline]
    pub const fn from_inline_index(index: u32) -> Self {
        Self(INLINE_KEY_FLAG | (index & INLINE_KEY_MASK))
    }
}

/// Token program variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TokenProgramKind {
    SplToken = 0,
    Token2022 = 1,
}

impl TokenProgramKind {
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        if v == 1 {
            Self::Token2022
        } else {
            Self::SplToken
        }
    }

    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SplToken => "spl-token",
            Self::Token2022 => "token-2022",
        }
    }
}

/// Kind of committed SPL Token / Token-2022 instruction extracted by workers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TokenOpKind {
    /// `InitializeMint` (0) or `InitializeMint2` (20).
    /// `mint = mint`, `account_a = mint_authority`, `account_b = freeze_authority`.
    InitMint = 1,
    /// `InitializeAccount` (1), `InitializeAccount2` (16), or `InitializeAccount3` (18).
    /// `mint = mint`, `account_a = token_account`, `account_b = owner`.
    InitAccount = 2,
    /// Unchecked `Transfer` (3).
    /// `mint = NONE`, `account_a = source`, `account_b = destination`, `amount = amount`.
    Transfer = 3,
    /// `TransferChecked` (12) or Token-2022 `TransferCheckedWithFee` (26, sub 1).
    /// `mint = mint`, `account_a = source`, `account_b = destination`, `amount = amount`.
    TransferChecked = 4,
    /// `MintTo` (7) or `MintToChecked` (14).
    /// `mint = mint`, `account_b = destination`, `amount = amount`.
    MintTo = 5,
    /// `Burn` (8) or `BurnChecked` (15).
    /// `mint = mint`, `account_a = source`, `amount = amount`.
    Burn = 6,
    /// `CloseAccount` (9).
    /// `account_a = token_account`, `account_b = lamport_destination`.
    CloseAccount = 7,
    /// `SetAuthority` (6) with `authority_type == 2` (`AccountOwner`).
    /// `account_a = token_account`, `account_b = new_owner`.
    SetAccountOwner = 8,
}

/// Flat 32-byte `Copy` token operation emitted by parallel decode workers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct CompactTokenOp {
    pub tx_index: u32,
    pub ix_order: u16,
    pub kind: TokenOpKind,
    /// Bit 7: `1` = Token-2022, `0` = SPL Token.
    /// Bit 6: `1` = inner CPI, `0` = outer instruction.
    /// Bits 0..6: decimals (`0..=63`, `63` if unknown/absent).
    pub flags_and_decimals: u8,
    pub mint: KeyHandle,
    pub account_a: KeyHandle,
    pub account_b: KeyHandle,
    /// Low 32 bits of expected transfer fee for `TransferCheckedWithFee`, or 0.
    pub extra: u32,
    pub amount: u64,
}

const _: () = assert!(std::mem::size_of::<CompactTokenOp>() == 32);

impl CompactTokenOp {
    const FLAG_TOKEN_2022: u8 = 0x80;
    const FLAG_INNER_CPI: u8 = 0x40;
    const DECIMALS_MASK: u8 = 0x3F;
    pub const UNKNOWN_DECIMALS: u8 = 0x3F;

    #[inline]
    pub const fn pack_flags(program: TokenProgramKind, is_inner: bool, decimals: Option<u8>) -> u8 {
        let mut b = match decimals {
            Some(d) if d < Self::UNKNOWN_DECIMALS => d,
            _ => Self::UNKNOWN_DECIMALS,
        };
        if matches!(program, TokenProgramKind::Token2022) {
            b |= Self::FLAG_TOKEN_2022;
        }
        if is_inner {
            b |= Self::FLAG_INNER_CPI;
        }
        b
    }

    #[inline]
    pub const fn program(self) -> TokenProgramKind {
        if (self.flags_and_decimals & Self::FLAG_TOKEN_2022) != 0 {
            TokenProgramKind::Token2022
        } else {
            TokenProgramKind::SplToken
        }
    }

    #[inline]
    pub const fn is_inner_cpi(self) -> bool {
        (self.flags_and_decimals & Self::FLAG_INNER_CPI) != 0
    }

    #[inline]
    pub const fn decimals(self) -> Option<u8> {
        let d = self.flags_and_decimals & Self::DECIMALS_MASK;
        if d == Self::UNKNOWN_DECIMALS {
            None
        } else {
            Some(d)
        }
    }
}

/// Optional token-balance `(account -> mint)` hint used when scanning a mid-history
/// epoch for one or more target mints whose accounts were initialized earlier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BalanceMintHint {
    pub tx_index: u32,
    pub token_account: KeyHandle,
    pub mint: KeyHandle,
}

/// Per-block output produced by a parallel decode worker and delivered to the
/// ordered consumer in ascending slot order.
#[derive(Debug, Default)]
pub struct BlockTokenOps {
    pub ops: Vec<CompactTokenOp>,
    pub balance_hints: Vec<BalanceMintHint>,
    pub inline_keys: Vec<[u8; 32]>,
    pub token_txs: u32,
    pub skipped_failed_txs: u32,
    pub skipped_raw_fallback_txs: u32,
    pub unparsed_batch_errors: u32,
}

/// Compact program and optional target-mint ID matcher resolved once per epoch
/// through `registry.mphf`.
#[derive(Debug, Clone)]
pub struct TokenProgramMatcher {
    pub spl_token_id: Option<u32>,
    pub token_2022_id: Option<u32>,
    /// Optional target mints resolved to `(raw_pubkey, Option<registry_id>)`.
    /// When non-empty, workers drop explicit-mint ops (`InitMint`, `InitAccount`,
    /// `MintTo`, `Burn`, `TransferChecked`) for non-target mints immediately.
    pub target_mints: Vec<([u8; 32], Option<u32>)>,
    /// Fast path for single-target-mint filtering (no slice loop in worker).
    single_target_id: Option<u32>,
    single_target_raw: Option<[u8; 32]>,
    pub seed_from_balances: bool,
}

impl TokenProgramMatcher {
    /// Resolve SPL Token, Token-2022, and optional target mints once.
    ///
    /// Probes the hot prefix of `registry.bin` (first 4,096 entries = 128 KiB,
    /// one single HTTP range GET) first because SPL Token, Token-2022, and major
    /// mints are seeded at the start of every Compact V2 registry. Falls back to
    /// `registry.mphf` only for keys absent from the hot prefix.
    pub fn bind_from_source(
        source: &dyn RangeSource,
        registry_entries: u32,
        target_mints: &[[u8; 32]],
        seed_from_balances: bool,
    ) -> Result<Self, SourceError> {
        let mut unique_targets: Vec<[u8; 32]> = Vec::with_capacity(target_mints.len());
        for &mint in target_mints {
            if !unique_targets.contains(&mint) {
                unique_targets.push(mint);
            }
        }

        let mut spl_token_id = None;
        let mut token_2022_id = None;
        let mut resolved_targets: Vec<([u8; 32], Option<u32>)> =
            unique_targets.iter().map(|&m| (m, None)).collect();

        // Fast hot-prefix scan: 1 single 128 KiB range read resolves SPL Token,
        // Token-2022, and major mints in ~15ms instead of traversing `registry.mphf`.
        let prefix_entries = registry_entries.min(4_096);
        if prefix_entries > 0 {
            let mut prefix_buf = Vec::with_capacity(prefix_entries as usize * 32);
            source.read_range_into(
                ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
                0,
                prefix_entries as usize * 32,
                &mut prefix_buf,
            )?;
            for (idx, chunk) in prefix_buf.chunks_exact(32).enumerate() {
                let id = (idx as u32) + 1;
                if chunk == SPL_TOKEN_PROGRAM_ID {
                    spl_token_id = Some(id);
                } else if chunk == TOKEN_2022_PROGRAM_ID {
                    token_2022_id = Some(id);
                }
                for (mint, slot) in &mut resolved_targets {
                    if slot.is_none() && chunk == mint {
                        *slot = Some(id);
                    }
                }
            }
        }

        // Fall back to `registry.mphf` ONLY for keys not found in the hot prefix.
        let mut missing = Vec::new();
        if spl_token_id.is_none() {
            missing.push(SPL_TOKEN_PROGRAM_ID);
        }
        if token_2022_id.is_none() {
            missing.push(TOKEN_2022_PROGRAM_ID);
        }
        for &(mint, id) in &resolved_targets {
            if id.is_none() {
                missing.push(mint);
            }
        }

        if !missing.is_empty() && registry_entries > prefix_entries {
            let bound = BoundQueryKeys::bind_keys(source, registry_entries, missing)
                .map_err(|e| SourceError::Protocol(format!("bind token program/mint keys: {e}")))?;
            if spl_token_id.is_none() {
                spl_token_id = bound.registry_id(&SPL_TOKEN_PROGRAM_ID).flatten();
            }
            if token_2022_id.is_none() {
                token_2022_id = bound.registry_id(&TOKEN_2022_PROGRAM_ID).flatten();
            }
            for (mint, slot) in &mut resolved_targets {
                if slot.is_none() {
                    *slot = bound.registry_id(mint).flatten();
                }
            }
        }

        let (single_target_id, single_target_raw) = if resolved_targets.len() == 1 {
            (resolved_targets[0].1, Some(resolved_targets[0].0))
        } else {
            (None, None)
        };
        Ok(Self {
            spl_token_id,
            token_2022_id,
            target_mints: resolved_targets,
            single_target_id,
            single_target_raw,
            seed_from_balances,
        })
    }

    /// Build a matcher directly from known registry IDs (useful in unit tests).
    pub fn from_ids(
        spl_token_id: Option<u32>,
        token_2022_id: Option<u32>,
        target_mints: Vec<([u8; 32], Option<u32>)>,
        seed_from_balances: bool,
    ) -> Self {
        let (single_target_id, single_target_raw) = if target_mints.len() == 1 {
            (target_mints[0].1, Some(target_mints[0].0))
        } else {
            (None, None)
        };
        Self {
            spl_token_id,
            token_2022_id,
            target_mints,
            single_target_id,
            single_target_raw,
            seed_from_balances,
        }
    }

    #[inline]
    pub fn match_program(&self, key: CompactPubkey) -> Option<u8> {
        match key {
            CompactPubkey::Id(id) => {
                if self.spl_token_id == Some(id) {
                    Some(0)
                } else if self.token_2022_id == Some(id) {
                    Some(1)
                } else {
                    None
                }
            }
            CompactPubkey::Raw(raw) => {
                if raw == SPL_TOKEN_PROGRAM_ID {
                    Some(0)
                } else if raw == TOKEN_2022_PROGRAM_ID {
                    Some(1)
                } else {
                    None
                }
            }
        }
    }

    #[inline]
    pub fn has_target_filter(&self) -> bool {
        !self.target_mints.is_empty()
    }

    #[inline]
    pub fn matches_target_mint(&self, key: CompactPubkey) -> bool {
        if self.target_mints.is_empty() {
            return true;
        }
        if let Some(target_raw) = self.single_target_raw {
            return match key {
                CompactPubkey::Id(id) => self.single_target_id == Some(id),
                CompactPubkey::Raw(raw) => raw == target_raw,
            };
        }
        match key {
            CompactPubkey::Id(id) => self.target_mints.iter().any(|(_, tid)| *tid == Some(id)),
            CompactPubkey::Raw(raw) => self.target_mints.iter().any(|(traw, _)| *traw == raw),
        }
    }
}

#[derive(Clone, Copy)]
struct Span {
    start: u32,
    end: u32,
}

impl Span {
    #[inline]
    fn slice(self, base: &[u8]) -> &[u8] {
        &base[self.start as usize..self.end as usize]
    }
}

#[derive(Clone, Copy)]
struct StagedOuterIx {
    outer_idx: u16,
    program: u8,
    accounts: Span,
    data: Span,
}

#[derive(Clone, Copy)]
struct StagedInnerIx {
    outer_idx: u16,
    program_idx: u16,
    accounts: Span,
    data: Span,
}

/// Per-worker reusable scratch buffers (`'static`, zero allocations per tx).
pub struct TokenExtractorScratch {
    accounts: [CompactPubkey; MAX_COMPACT_V2_MESSAGE_ACCOUNTS],
    outer_ixs: Vec<StagedOuterIx>,
    inner_ixs: Vec<StagedInnerIx>,
    balance_hints: Vec<(u16, CompactPubkey)>,
}

impl Default for TokenExtractorScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl TokenExtractorScratch {
    pub fn new() -> Self {
        Self {
            accounts: [CompactPubkey::Id(1); MAX_COMPACT_V2_MESSAGE_ACCOUNTS],
            outer_ixs: Vec::with_capacity(16),
            inner_ixs: Vec::with_capacity(64),
            balance_hints: Vec::with_capacity(32),
        }
    }

    #[inline]
    fn clear_tx(&mut self) {
        self.outer_ixs.clear();
        self.inner_ixs.clear();
        self.balance_hints.clear();
    }
}

#[inline]
fn subslice_range(base: &[u8], sub: &[u8]) -> Span {
    if sub.is_empty() {
        return Span { start: 0, end: 0 };
    }
    let start = ((sub.as_ptr() as usize) - (base.as_ptr() as usize)) as u32;
    Span {
        start,
        end: start + sub.len() as u32,
    }
}

#[inline]
fn lane_slice(lane: &[u8], offset: u32, len: u32) -> Result<&[u8], SourceError> {
    let start = offset as usize;
    let end = start
        .checked_add(len as usize)
        .ok_or_else(|| SourceError::Protocol("lane slice overflow".into()))?;
    lane.get(start..end).ok_or_else(|| {
        SourceError::Protocol(format!(
            "lane slice {start}..{end} out of bounds {}",
            lane.len()
        ))
    })
}

#[inline]
fn key_handle(key: CompactPubkey, inline_keys: &mut Vec<[u8; 32]>) -> KeyHandle {
    match key {
        CompactPubkey::Id(id) => KeyHandle::from_registry_id(id),
        CompactPubkey::Raw(raw) => push_inline_key(raw, inline_keys),
    }
}

#[inline]
fn push_inline_key(raw: [u8; 32], inline_keys: &mut Vec<[u8; 32]>) -> KeyHandle {
    let idx = inline_keys.len() as u32;
    inline_keys.push(raw);
    KeyHandle::from_inline_index(idx)
}

#[inline]
fn read_u64_le(data: &[u8], offset: usize) -> Option<u64> {
    let bytes: [u8; 8] = data.get(offset..offset + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

#[inline]
fn read_pubkey32(data: &[u8], offset: usize) -> Option<[u8; 32]> {
    data.get(offset..offset + 32)?.try_into().ok()
}

/// Fast pre-filter for SPL Token / Token-2022 opcodes handled by
/// `decode_and_emit_token_ix`. Drops `SyncNative`, `Approve`, `Revoke`,
/// `FreezeAccount`, Anchor/non-token discriminators, etc. before staging or
/// loading ALT addresses.
#[inline(always)]
fn is_candidate_token_ix(ix_accounts: &[u8], data: &[u8]) -> bool {
    let Some(&tag) = data.first() else {
        return false;
    };
    match tag {
        0 => ix_accounts.len() >= 2 && data.len() >= 35,
        1 => ix_accounts.len() >= 3,
        3 => ix_accounts.len() >= 3 && data.len() >= 9,
        6 => ix_accounts.len() >= 2 && data.len() >= 35 && data[1] == 2 && data[2] == 1,
        7 | 8 => ix_accounts.len() >= 3 && data.len() >= 9,
        9 => ix_accounts.len() >= 3,
        12 => ix_accounts.len() >= 4 && data.len() >= 10,
        14 | 15 => ix_accounts.len() >= 3 && data.len() >= 10,
        16 | 18 => ix_accounts.len() >= 2 && data.len() >= 33,
        20 => !ix_accounts.is_empty() && data.len() >= 35,
        26 => ix_accounts.len() >= 4 && data.len() >= 19 && data[1] == 1,
        255 => true,
        _ => false,
    }
}

/// Returns `true` if any account slot actually consumed by `decode_and_emit_token_ix`
/// for this instruction refers to a loaded ALT index (`>= static_account_count`).
#[inline(always)]
fn ix_refs_loaded_account(ix_accounts: &[u8], data: &[u8], static_account_count: usize) -> bool {
    let Some(&tag) = data.first() else {
        return false;
    };
    let prefix = match tag {
        0 | 6 | 20 => 1,
        3 | 7 | 8 | 9 | 14 | 15 | 16 | 18 => 2,
        1 | 12 | 26 => 3,
        _ => ix_accounts.len(),
    };
    let check_len = prefix.min(ix_accounts.len());
    ix_accounts[..check_len]
        .iter()
        .any(|&idx| usize::from(idx) >= static_account_count)
}

/// Extract all committed SPL Token & Token-2022 operations from one borrowed
/// Compact V2 block without per-transaction heap allocations.
#[allow(clippy::too_many_arguments)]
pub fn extract_block_token_ops<'a>(
    scratch: &mut TokenExtractorScratch,
    matcher: &TokenProgramMatcher,
    message_schema: CompactV2MessageSchema,
    metadata_schema: CompactV2MetadataSchema,
    registry_entries: u32,
    slot: u64,
    tx_rows: impl Iterator<Item = ArchiveV2HotTxRow>,
    message_lane: &'a [u8],
    metadata_lane: &'a [u8],
) -> Result<(u64, u64, u64, BlockTokenOps), SourceError> {
    let msg_projector = CompactV2MessageProjector::new(message_schema, registry_entries);
    let meta_projector = CompactV2MetadataProjector::new(metadata_schema, registry_entries);
    let mut out = BlockTokenOps::default();
    let mut tx_count = 0u64;
    let mut outer_token_ixs_total = 0u64;
    let mut inner_token_ixs_total = 0u64;

    for row in tx_rows {
        tx_count += 1;
        // 1. Instant skip of failed transactions (1 bitwise AND, zero decoding).
        if (row.flags & ARCHIVE_V2_TX_FLAG_HAS_ERROR) != 0 {
            out.skipped_failed_txs += 1;
            continue;
        }
        // 2. Skip opaque raw fallbacks or missing metadata (counted explicitly).
        if (row.flags
            & (ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK | ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK))
            != 0
            || (row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) == 0
        {
            out.skipped_raw_fallback_txs += 1;
            continue;
        }

        let has_loaded = (row.flags & ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES) != 0;
        let has_inner = (row.flags & ARCHIVE_V2_TX_FLAG_HAS_INNER_IX) != 0;
        let has_balances = (row.flags & ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES) != 0;
        let want_balances = matcher.seed_from_balances && has_balances;

        // If no static key is SPL Token / Token-2022, this tx can ONLY touch a
        // token program via loaded ALT addresses (inner CPI) or via balance hints.
        let can_skip_if_no_static_token = !(has_inner && has_loaded) && !want_balances;

        let msg_bytes = lane_slice(message_lane, row.message_offset, row.message_len)?;
        scratch.clear_tx();

        let outer_ixs = &mut scratch.outer_ixs;
        let scan = msg_projector
            .visit_for_token_events(
                msg_bytes,
                &mut scratch.accounts,
                can_skip_if_no_static_token,
                has_loaded,
                |key| matcher.match_program(key),
                |outer_idx, program, ix_accounts, ix_data| {
                    if is_candidate_token_ix(ix_accounts, ix_data) {
                        outer_ixs.push(StagedOuterIx {
                            outer_idx,
                            program,
                            accounts: subslice_range(msg_bytes, ix_accounts),
                            data: subslice_range(msg_bytes, ix_data),
                        });
                    }
                },
            )
            .map_err(|e| {
                SourceError::Protocol(format!("slot {} tx {} message: {e}", slot, row.tx_index))
            })?;

        if scan.early_skipped {
            continue;
        }

        let mut outer_refs_loaded = false;
        if has_loaded {
            for o in &scratch.outer_ixs {
                if ix_refs_loaded_account(
                    o.accounts.slice(msg_bytes),
                    o.data.slice(msg_bytes),
                    scan.static_account_count,
                ) {
                    outer_refs_loaded = true;
                    break;
                }
            }
        }

        let need_metadata = has_inner || want_balances || outer_refs_loaded;
        let meta_bytes = if need_metadata {
            lane_slice(metadata_lane, row.metadata_offset, row.metadata_len)?
        } else {
            &[]
        };

        let mut loaded_populated = false;
        if need_metadata {
            let limits = scan.metadata_limits();
            let inner_ixs = &mut scratch.inner_ixs;
            let balance_hints = &mut scratch.balance_hints;
            let static_count = scan.static_account_count;
            let (succeeded, populated) = meta_projector
                .visit_for_token_events(
                    meta_bytes,
                    limits,
                    static_count,
                    &mut scratch.accounts,
                    has_inner,
                    want_balances,
                    outer_refs_loaded,
                    |outer_idx, program_idx, ix_accounts, ix_data| {
                        let is_loaded_prog = usize::from(program_idx) >= static_count;
                        if !is_loaded_prog && !scan.is_static_token_program(program_idx) {
                            return false;
                        }
                        if !is_candidate_token_ix(ix_accounts, ix_data) {
                            return false;
                        }
                        inner_ixs.push(StagedInnerIx {
                            outer_idx,
                            program_idx,
                            accounts: subslice_range(meta_bytes, ix_accounts),
                            data: subslice_range(meta_bytes, ix_data),
                        });
                        is_loaded_prog
                            || (has_loaded
                                && ix_refs_loaded_account(ix_accounts, ix_data, static_count))
                    },
                    |account_index, mint| {
                        if matcher.matches_target_mint(mint)
                            && let Ok(idx) = u16::try_from(account_index)
                        {
                            balance_hints.push((idx, mint));
                        }
                    },
                )
                .map_err(|e| {
                    SourceError::Protocol(format!("slot {} tx {} meta: {e}", slot, row.tx_index))
                })?;
            if !succeeded {
                out.skipped_failed_txs += 1;
                continue;
            }
            loaded_populated = populated;
        }

        let total_accounts = if loaded_populated {
            scan.static_account_count
                + scan.expected_loaded_writable
                + scan.expected_loaded_readonly
        } else {
            scan.static_account_count
        };
        let accounts = &scratch.accounts[..total_accounts];

        // Emit balance-seeding hints (if requested for target mints).
        for &(acct_idx, mint) in &scratch.balance_hints {
            if let Some(&acct_key) = accounts.get(usize::from(acct_idx)) {
                let acct_h = key_handle(acct_key, &mut out.inline_keys);
                let mint_h = key_handle(mint, &mut out.inline_keys);
                out.balance_hints.push(BalanceMintHint {
                    tx_index: row.tx_index,
                    token_account: acct_h,
                    mint: mint_h,
                });
            }
        }

        if scratch.outer_ixs.is_empty() && scratch.inner_ixs.is_empty() {
            continue;
        }

        // Merge outer and inner token instructions in strict Solana execution order:
        // outer[k] executes, then inner CPIs with outer_idx == k, then outer[k+1], ...
        let ops_before = out.ops.len();
        let mut ix_order = 0u16;
        let mut o_pos = 0usize;
        let mut i_pos = 0usize;
        let o_len = scratch.outer_ixs.len();
        let i_len = scratch.inner_ixs.len();

        while o_pos < o_len || i_pos < i_len {
            let take_outer = match (scratch.outer_ixs.get(o_pos), scratch.inner_ixs.get(i_pos)) {
                (Some(o), Some(i)) => o.outer_idx <= i.outer_idx,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => break,
            };

            if take_outer {
                let o = scratch.outer_ixs[o_pos];
                o_pos += 1;
                outer_token_ixs_total += 1;
                let ix_accounts = o.accounts.slice(msg_bytes);
                let ix_data = o.data.slice(msg_bytes);
                decode_and_emit_token_ix(
                    matcher,
                    TokenProgramKind::from_u8(o.program),
                    false,
                    row.tx_index,
                    &mut ix_order,
                    accounts,
                    ix_accounts,
                    ix_data,
                    &mut out,
                );
            } else {
                let inner = scratch.inner_ixs[i_pos];
                i_pos += 1;
                let Some(&prog_key) = accounts.get(usize::from(inner.program_idx)) else {
                    continue;
                };
                let Some(prog_tag) = matcher.match_program(prog_key) else {
                    continue;
                };
                inner_token_ixs_total += 1;
                let ix_accounts = inner.accounts.slice(meta_bytes);
                let ix_data = inner.data.slice(meta_bytes);
                decode_and_emit_token_ix(
                    matcher,
                    TokenProgramKind::from_u8(prog_tag),
                    true,
                    row.tx_index,
                    &mut ix_order,
                    accounts,
                    ix_accounts,
                    ix_data,
                    &mut out,
                );
            }
        }

        if out.ops.len() > ops_before {
            out.token_txs += 1;
        }
    }

    Ok((tx_count, outer_token_ixs_total, inner_token_ixs_total, out))
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn decode_and_emit_token_ix(
    matcher: &TokenProgramMatcher,
    program: TokenProgramKind,
    is_inner: bool,
    tx_index: u32,
    ix_order: &mut u16,
    tx_accounts: &[CompactPubkey],
    ix_accounts: &[u8],
    data: &[u8],
    out: &mut BlockTokenOps,
) {
    let Some(&tag) = data.first() else {
        return;
    };

    // Token-2022 Batch (tag 255): expand child instructions sequentially.
    if tag == 255 && matches!(program, TokenProgramKind::Token2022) {
        let mut rem = &data[1..];
        let mut acct_cursor = 0usize;
        while !rem.is_empty() {
            if rem.len() < 2 {
                out.unparsed_batch_errors += 1;
                break;
            }
            let child_accts = usize::from(rem[0]);
            let child_len = usize::from(rem[1]);
            if child_len == 0 || rem.len() - 2 < child_len {
                out.unparsed_batch_errors += 1;
                break;
            }
            let child_data = &rem[2..2 + child_len];
            rem = &rem[2 + child_len..];
            if child_data.first() == Some(&255) {
                out.unparsed_batch_errors += 1;
                break;
            }
            let Some(child_ix_accounts) = ix_accounts.get(acct_cursor..acct_cursor + child_accts)
            else {
                out.unparsed_batch_errors += 1;
                break;
            };
            acct_cursor += child_accts;
            decode_single_token_ix(
                matcher,
                program,
                is_inner,
                tx_index,
                ix_order,
                tx_accounts,
                child_ix_accounts,
                child_data,
                out,
            );
        }
        return;
    }

    decode_single_token_ix(
        matcher,
        program,
        is_inner,
        tx_index,
        ix_order,
        tx_accounts,
        ix_accounts,
        data,
        out,
    );
}

#[inline]
fn resolve_ix_account(
    tx_accounts: &[CompactPubkey],
    ix_accounts: &[u8],
    pos: usize,
) -> Option<CompactPubkey> {
    let idx = *ix_accounts.get(pos)?;
    tx_accounts.get(usize::from(idx)).copied()
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn decode_single_token_ix(
    matcher: &TokenProgramMatcher,
    program: TokenProgramKind,
    is_inner: bool,
    tx_index: u32,
    ix_order: &mut u16,
    tx_accounts: &[CompactPubkey],
    ix_accounts: &[u8],
    data: &[u8],
    out: &mut BlockTokenOps,
) {
    let Some(&tag) = data.first() else {
        return;
    };

    match tag {
        // InitializeMint (0) / InitializeMint2 (20)
        0 | 20 => {
            let min_accts = if tag == 0 { 2 } else { 1 };
            if ix_accounts.len() < min_accts || data.len() < 35 {
                return;
            }
            let Some(mint) = resolve_ix_account(tx_accounts, ix_accounts, 0) else {
                return;
            };
            if !matcher.matches_target_mint(mint) {
                return;
            }
            let decimals = data[1];
            let Some(mint_auth) = read_pubkey32(data, 2) else {
                return;
            };
            let freeze_auth = match data[34] {
                0 => None,
                1 => {
                    let Some(fa) = read_pubkey32(data, 35) else {
                        return;
                    };
                    Some(fa)
                }
                _ => return,
            };
            let mint_h = key_handle(mint, &mut out.inline_keys);
            let auth_h = push_inline_key(mint_auth, &mut out.inline_keys);
            let freeze_h = freeze_auth
                .map(|fa| push_inline_key(fa, &mut out.inline_keys))
                .unwrap_or(KeyHandle::NONE);
            let order = *ix_order;
            *ix_order = ix_order.saturating_add(1);
            out.ops.push(CompactTokenOp {
                tx_index,
                ix_order: order,
                kind: TokenOpKind::InitMint,
                flags_and_decimals: CompactTokenOp::pack_flags(program, is_inner, Some(decimals)),
                mint: mint_h,
                account_a: auth_h,
                account_b: freeze_h,
                extra: 0,
                amount: 0,
            });
        }

        // InitializeAccount (1)
        1 => {
            if ix_accounts.len() < 3 {
                return;
            }
            let (Some(acct), Some(mint), Some(owner)) = (
                resolve_ix_account(tx_accounts, ix_accounts, 0),
                resolve_ix_account(tx_accounts, ix_accounts, 1),
                resolve_ix_account(tx_accounts, ix_accounts, 2),
            ) else {
                return;
            };
            if !matcher.matches_target_mint(mint) {
                return;
            }
            let mint_h = key_handle(mint, &mut out.inline_keys);
            let acct_h = key_handle(acct, &mut out.inline_keys);
            let owner_h = key_handle(owner, &mut out.inline_keys);
            let order = *ix_order;
            *ix_order = ix_order.saturating_add(1);
            out.ops.push(CompactTokenOp {
                tx_index,
                ix_order: order,
                kind: TokenOpKind::InitAccount,
                flags_and_decimals: CompactTokenOp::pack_flags(program, is_inner, None),
                mint: mint_h,
                account_a: acct_h,
                account_b: owner_h,
                extra: 0,
                amount: 0,
            });
        }

        // InitializeAccount2 (16) / InitializeAccount3 (18)
        16 | 18 => {
            if ix_accounts.len() < 2 || data.len() < 33 {
                return;
            }
            let (Some(acct), Some(mint)) = (
                resolve_ix_account(tx_accounts, ix_accounts, 0),
                resolve_ix_account(tx_accounts, ix_accounts, 1),
            ) else {
                return;
            };
            if !matcher.matches_target_mint(mint) {
                return;
            }
            let Some(owner) = read_pubkey32(data, 1) else {
                return;
            };
            let mint_h = key_handle(mint, &mut out.inline_keys);
            let acct_h = key_handle(acct, &mut out.inline_keys);
            let owner_h = push_inline_key(owner, &mut out.inline_keys);
            let order = *ix_order;
            *ix_order = ix_order.saturating_add(1);
            out.ops.push(CompactTokenOp {
                tx_index,
                ix_order: order,
                kind: TokenOpKind::InitAccount,
                flags_and_decimals: CompactTokenOp::pack_flags(program, is_inner, None),
                mint: mint_h,
                account_a: acct_h,
                account_b: owner_h,
                extra: 0,
                amount: 0,
            });
        }

        // Unchecked Transfer (3)
        3 => {
            if ix_accounts.len() < 3 {
                return;
            }
            let Some(amount) = read_u64_le(data, 1) else {
                return;
            };
            let (Some(src), Some(dst)) = (
                resolve_ix_account(tx_accounts, ix_accounts, 0),
                resolve_ix_account(tx_accounts, ix_accounts, 1),
            ) else {
                return;
            };
            let src_h = key_handle(src, &mut out.inline_keys);
            let dst_h = key_handle(dst, &mut out.inline_keys);
            let order = *ix_order;
            *ix_order = ix_order.saturating_add(1);
            out.ops.push(CompactTokenOp {
                tx_index,
                ix_order: order,
                kind: TokenOpKind::Transfer,
                flags_and_decimals: CompactTokenOp::pack_flags(program, is_inner, None),
                mint: KeyHandle::NONE,
                account_a: src_h,
                account_b: dst_h,
                extra: 0,
                amount,
            });
        }

        // TransferChecked (12)
        12 => {
            if ix_accounts.len() < 4 || data.len() < 10 {
                return;
            }
            let Some(amount) = read_u64_le(data, 1) else {
                return;
            };
            let decimals = data[9];
            let (Some(src), Some(mint), Some(dst)) = (
                resolve_ix_account(tx_accounts, ix_accounts, 0),
                resolve_ix_account(tx_accounts, ix_accounts, 1),
                resolve_ix_account(tx_accounts, ix_accounts, 2),
            ) else {
                return;
            };
            if !matcher.matches_target_mint(mint) {
                return;
            }
            let mint_h = key_handle(mint, &mut out.inline_keys);
            let src_h = key_handle(src, &mut out.inline_keys);
            let dst_h = key_handle(dst, &mut out.inline_keys);
            let order = *ix_order;
            *ix_order = ix_order.saturating_add(1);
            out.ops.push(CompactTokenOp {
                tx_index,
                ix_order: order,
                kind: TokenOpKind::TransferChecked,
                flags_and_decimals: CompactTokenOp::pack_flags(program, is_inner, Some(decimals)),
                mint: mint_h,
                account_a: src_h,
                account_b: dst_h,
                extra: 0,
                amount,
            });
        }

        // Token-2022 TransferFeeExtension (26) -> subtype 1: TransferCheckedWithFee
        26 if matches!(program, TokenProgramKind::Token2022) => {
            if data.get(1) != Some(&1) || ix_accounts.len() < 4 || data.len() < 19 {
                return;
            }
            let Some(amount) = read_u64_le(data, 2) else {
                return;
            };
            let decimals = data[10];
            let Some(fee) = read_u64_le(data, 11) else {
                return;
            };
            let (Some(src), Some(mint), Some(dst)) = (
                resolve_ix_account(tx_accounts, ix_accounts, 0),
                resolve_ix_account(tx_accounts, ix_accounts, 1),
                resolve_ix_account(tx_accounts, ix_accounts, 2),
            ) else {
                return;
            };
            if !matcher.matches_target_mint(mint) {
                return;
            }
            let mint_h = key_handle(mint, &mut out.inline_keys);
            let src_h = key_handle(src, &mut out.inline_keys);
            let dst_h = key_handle(dst, &mut out.inline_keys);
            let order = *ix_order;
            *ix_order = ix_order.saturating_add(1);
            out.ops.push(CompactTokenOp {
                tx_index,
                ix_order: order,
                kind: TokenOpKind::TransferChecked,
                flags_and_decimals: CompactTokenOp::pack_flags(program, is_inner, Some(decimals)),
                mint: mint_h,
                account_a: src_h,
                account_b: dst_h,
                extra: fee.min(u64::from(u32::MAX)) as u32,
                amount,
            });
        }

        // MintTo (7) / MintToChecked (14)
        7 | 14 => {
            let min_len = if tag == 14 { 10 } else { 9 };
            if ix_accounts.len() < 3 || data.len() < min_len {
                return;
            }
            let Some(amount) = read_u64_le(data, 1) else {
                return;
            };
            let decimals = (tag == 14).then(|| data[9]);
            let (Some(mint), Some(dst)) = (
                resolve_ix_account(tx_accounts, ix_accounts, 0),
                resolve_ix_account(tx_accounts, ix_accounts, 1),
            ) else {
                return;
            };
            if !matcher.matches_target_mint(mint) {
                return;
            }
            let mint_h = key_handle(mint, &mut out.inline_keys);
            let dst_h = key_handle(dst, &mut out.inline_keys);
            let order = *ix_order;
            *ix_order = ix_order.saturating_add(1);
            out.ops.push(CompactTokenOp {
                tx_index,
                ix_order: order,
                kind: TokenOpKind::MintTo,
                flags_and_decimals: CompactTokenOp::pack_flags(program, is_inner, decimals),
                mint: mint_h,
                account_a: KeyHandle::NONE,
                account_b: dst_h,
                extra: 0,
                amount,
            });
        }

        // Burn (8) / BurnChecked (15)
        8 | 15 => {
            let min_len = if tag == 15 { 10 } else { 9 };
            if ix_accounts.len() < 3 || data.len() < min_len {
                return;
            }
            let Some(amount) = read_u64_le(data, 1) else {
                return;
            };
            let decimals = (tag == 15).then(|| data[9]);
            let (Some(src), Some(mint)) = (
                resolve_ix_account(tx_accounts, ix_accounts, 0),
                resolve_ix_account(tx_accounts, ix_accounts, 1),
            ) else {
                return;
            };
            if !matcher.matches_target_mint(mint) {
                return;
            }
            let mint_h = key_handle(mint, &mut out.inline_keys);
            let src_h = key_handle(src, &mut out.inline_keys);
            let order = *ix_order;
            *ix_order = ix_order.saturating_add(1);
            out.ops.push(CompactTokenOp {
                tx_index,
                ix_order: order,
                kind: TokenOpKind::Burn,
                flags_and_decimals: CompactTokenOp::pack_flags(program, is_inner, decimals),
                mint: mint_h,
                account_a: src_h,
                account_b: KeyHandle::NONE,
                extra: 0,
                amount,
            });
        }

        // CloseAccount (9)
        9 => {
            if ix_accounts.len() < 3 {
                return;
            }
            let (Some(acct), Some(dst)) = (
                resolve_ix_account(tx_accounts, ix_accounts, 0),
                resolve_ix_account(tx_accounts, ix_accounts, 1),
            ) else {
                return;
            };
            let acct_h = key_handle(acct, &mut out.inline_keys);
            let dst_h = key_handle(dst, &mut out.inline_keys);
            let order = *ix_order;
            *ix_order = ix_order.saturating_add(1);
            out.ops.push(CompactTokenOp {
                tx_index,
                ix_order: order,
                kind: TokenOpKind::CloseAccount,
                flags_and_decimals: CompactTokenOp::pack_flags(program, is_inner, None),
                mint: KeyHandle::NONE,
                account_a: acct_h,
                account_b: dst_h,
                extra: 0,
                amount: 0,
            });
        }

        // SetAuthority (6), authority_type == 2 (AccountOwner)
        6 => {
            if ix_accounts.len() < 2 || data.len() < 35 || data[1] != 2 || data[2] != 1 {
                return;
            }
            let Some(acct) = resolve_ix_account(tx_accounts, ix_accounts, 0) else {
                return;
            };
            let Some(new_owner) = read_pubkey32(data, 3) else {
                return;
            };
            let acct_h = key_handle(acct, &mut out.inline_keys);
            let owner_h = push_inline_key(new_owner, &mut out.inline_keys);
            let order = *ix_order;
            *ix_order = ix_order.saturating_add(1);
            out.ops.push(CompactTokenOp {
                tx_index,
                ix_order: order,
                kind: TokenOpKind::SetAccountOwner,
                flags_and_decimals: CompactTokenOp::pack_flags(program, is_inner, None),
                mint: KeyHandle::NONE,
                account_a: acct_h,
                account_b: owner_h,
                extra: 0,
                amount: 0,
            });
        }

        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Ordered mint & token-account tracker (O(1) bitset-accelerated)
// ---------------------------------------------------------------------------

/// Fast non-cryptographic hasher for dense integer keys (`u32` / `[u8; 32]`).
#[derive(Default)]
struct FastFxHasher(u64);

impl Hasher for FastFxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        let mut chunks = bytes.chunks_exact(8);
        for chunk in chunks.by_ref() {
            let v = u64::from_ne_bytes(chunk.try_into().unwrap());
            h = (h.rotate_left(5) ^ v).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
        for &b in chunks.remainder() {
            h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
        self.0 = h;
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0.rotate_left(5) ^ u64::from(i)).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

type FastMap<K, V> = HashMap<K, V, BuildHasherDefault<FastFxHasher>>;
type FastSet<K> = HashSet<K, BuildHasherDefault<FastFxHasher>>;

/// Dense bitset over 1-based `u32` registry IDs (`4.65 MiB` for 37M entries).
struct DenseIdBitset {
    words: Vec<u64>,
}

impl DenseIdBitset {
    fn new(max_id: u32) -> Self {
        let words_len = (max_id as usize / 64) + 1;
        Self {
            words: vec![0u64; words_len],
        }
    }

    #[inline]
    fn contains(&self, id: u32) -> bool {
        let idx = (id as usize) >> 6;
        let bit = 1u64 << (id & 63);
        self.words.get(idx).is_some_and(|w| (*w & bit) != 0)
    }

    /// Returns `true` if the bit was newly inserted.
    #[inline]
    fn insert(&mut self, id: u32) -> bool {
        let idx = (id as usize) >> 6;
        let bit = 1u64 << (id & 63);
        if idx >= self.words.len() {
            self.words.resize(idx + 1, 0);
        }
        let word = &mut self.words[idx];
        let existed = (*word & bit) != 0;
        *word |= bit;
        !existed
    }

    #[inline]
    fn remove(&mut self, id: u32) {
        let idx = (id as usize) >> 6;
        let bit = 1u64 << (id & 63);
        if let Some(word) = self.words.get_mut(idx) {
            *word &= !bit;
        }
    }
}

/// Stable database key ID assigned by [`TokenEventTracker`].
///
/// - `1..=registry_entries`: identical to the epoch's 1-based `registry.bin` ID
///   (zero remapping during streaming; resolved in a single deferred batch).
/// - `> registry_entries`: deduplicated inline 32-byte key (e.g. `owner` embedded
///   in `InitializeAccount2`/`3`, or rare `CompactPubkey::Raw` keys).
pub type PubkeyId = u32;

/// Tracking scope for [`TokenEventTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenTrackingMode {
    /// Track mints as they are created (`InitializeMint`/`InitializeMint2`),
    /// their token accounts as they are created (`InitializeAccount*`), and
    /// all committed transfers, mints, burns, and closes on those accounts.
    CreatedMints,
    /// Track only the configured `--mint` target(s) and their token accounts.
    TargetMints,
    /// Track all mints and token accounts observed across the scanned blocks.
    AllMints,
}

/// Cumulative tracker statistics.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TokenTrackerStats {
    pub blocks: u64,
    pub transactions: u64,
    pub token_txs: u64,
    pub skipped_failed_txs: u64,
    pub skipped_raw_fallback_txs: u64,
    pub raw_ops_seen: u64,
    pub mints_created: u64,
    pub accounts_created: u64,
    pub accounts_closed: u64,
    pub transfers: u64,
    pub mint_tos: u64,
    pub burns: u64,
    pub owner_changes: u64,
    pub balance_seeds: u64,
}

/// Sink receiving matched, ledger-ordered token lifecycle and movement events.
pub trait TokenEventSink {
    fn on_mint_created(
        &mut self,
        slot: u64,
        tx_index: u32,
        program: TokenProgramKind,
        mint_id: PubkeyId,
        decimals: u8,
        mint_authority_id: Option<PubkeyId>,
        freeze_authority_id: Option<PubkeyId>,
    ) -> Result<(), SourceError>;

    #[allow(clippy::too_many_arguments)]
    fn on_account_created(
        &mut self,
        slot: u64,
        tx_index: u32,
        program: TokenProgramKind,
        account_id: PubkeyId,
        generation: u32,
        mint_id: PubkeyId,
        owner_id: Option<PubkeyId>,
    ) -> Result<(), SourceError>;

    fn on_account_closed(
        &mut self,
        slot: u64,
        tx_index: u32,
        account_id: PubkeyId,
        generation: u32,
    ) -> Result<(), SourceError>;

    fn on_account_owner_changed(
        &mut self,
        slot: u64,
        tx_index: u32,
        account_id: PubkeyId,
        generation: u32,
        new_owner_id: PubkeyId,
    ) -> Result<(), SourceError>;

    #[allow(clippy::too_many_arguments)]
    fn on_transfer(
        &mut self,
        slot: u64,
        tx_index: u32,
        ix_order: u16,
        program: TokenProgramKind,
        mint_id: PubkeyId,
        src_id: PubkeyId,
        dst_id: PubkeyId,
        amount: u64,
    ) -> Result<(), SourceError>;

    #[allow(clippy::too_many_arguments)]
    fn on_mint_to(
        &mut self,
        slot: u64,
        tx_index: u32,
        ix_order: u16,
        program: TokenProgramKind,
        mint_id: PubkeyId,
        dst_id: PubkeyId,
        amount: u64,
    ) -> Result<(), SourceError>;

    #[allow(clippy::too_many_arguments)]
    fn on_burn(
        &mut self,
        slot: u64,
        tx_index: u32,
        ix_order: u16,
        program: TokenProgramKind,
        mint_id: PubkeyId,
        src_id: PubkeyId,
        amount: u64,
    ) -> Result<(), SourceError>;

    fn on_block_complete(&mut self, _slot: u64) -> Result<(), SourceError> {
        Ok(())
    }
}

/// Counting-only [`TokenEventSink`] for zero-I/O throughput benchmarks.
#[derive(Default)]
pub struct CountingTokenEventSink;

impl TokenEventSink for CountingTokenEventSink {
    #[inline]
    fn on_mint_created(
        &mut self,
        _: u64,
        _: u32,
        _: TokenProgramKind,
        _: PubkeyId,
        _: u8,
        _: Option<PubkeyId>,
        _: Option<PubkeyId>,
    ) -> Result<(), SourceError> {
        Ok(())
    }
    #[inline]
    fn on_account_created(
        &mut self,
        _: u64,
        _: u32,
        _: TokenProgramKind,
        _: PubkeyId,
        _: u32,
        _: PubkeyId,
        _: Option<PubkeyId>,
    ) -> Result<(), SourceError> {
        Ok(())
    }
    #[inline]
    fn on_account_closed(
        &mut self,
        _: u64,
        _: u32,
        _: PubkeyId,
        _: u32,
    ) -> Result<(), SourceError> {
        Ok(())
    }
    #[inline]
    fn on_account_owner_changed(
        &mut self,
        _: u64,
        _: u32,
        _: PubkeyId,
        _: u32,
        _: PubkeyId,
    ) -> Result<(), SourceError> {
        Ok(())
    }
    #[inline]
    fn on_transfer(
        &mut self,
        _: u64,
        _: u32,
        _: u16,
        _: TokenProgramKind,
        _: PubkeyId,
        _: PubkeyId,
        _: PubkeyId,
        _: u64,
    ) -> Result<(), SourceError> {
        Ok(())
    }
    #[inline]
    fn on_mint_to(
        &mut self,
        _: u64,
        _: u32,
        _: u16,
        _: TokenProgramKind,
        _: PubkeyId,
        _: PubkeyId,
        _: u64,
    ) -> Result<(), SourceError> {
        Ok(())
    }
    #[inline]
    fn on_burn(
        &mut self,
        _: u64,
        _: u32,
        _: u16,
        _: TokenProgramKind,
        _: PubkeyId,
        _: PubkeyId,
        _: u64,
    ) -> Result<(), SourceError> {
        Ok(())
    }
}

/// Ordered mint and token-account lifecycle tracker using L3-resident dense
/// bitsets (`4.65 MiB` for 37M registry entries) in front of a compact flat
/// `account_mint` table (and zero table allocation for single-target-mint runs).
pub struct TokenEventTracker {
    mode: TokenTrackingMode,
    registry_entries: u32,
    next_inline_id: u32,
    inline_to_id: FastMap<[u8; 32], PubkeyId>,
    inline_keys: Vec<(PubkeyId, [u8; 32])>,

    // Fast O(1) bitset for tracked mints (4.65 MiB for 37M entries).
    tracked_mints_bits: DenseIdBitset,
    tracked_mints_extra: FastSet<PubkeyId>,
    /// Set when `mode == TargetMints` and exactly 1 target mint is configured:
    /// every tracked account belongs to this mint, avoiding the 149 MiB
    /// `account_mint` table completely.
    single_target_mint_id: Option<PubkeyId>,

    // L3-resident active-account filter (4.65 MiB) eliminates DRAM misses on
    // the 75–97% of ops touching untracked accounts.
    active_accounts_bits: DenseIdBitset,
    // Tracks whether a registry account was ever seen (gen >= 1); only accounts
    // re-initialized to gen >= 2 touch `reopened_generations`.
    ever_seen_accounts_bits: DenseIdBitset,
    // Compact flat mint table for `1..=registry_entries` (empty in single-target mode).
    account_mint: Vec<PubkeyId>,
    reopened_generations: FastMap<PubkeyId, u32>,
    active_reg_accounts: usize,

    // Rare fallback only for inline keys (`id > registry_entries`).
    inline_account_state: FastMap<PubkeyId, (PubkeyId, u32)>,
    inline_account_generations: FastMap<PubkeyId, u32>,

    // Referenced registry IDs (deduplicated for deferred bulk `registry.bin` resolution).
    referenced_reg_bits: DenseIdBitset,
    referenced_reg_ids: Vec<u32>,

    pub stats: TokenTrackerStats,
}

impl TokenEventTracker {
    pub fn new(
        mode: TokenTrackingMode,
        registry_entries: u32,
        target_mints: &[([u8; 32], Option<u32>)],
    ) -> Self {
        let single_target_mode =
            matches!(mode, TokenTrackingMode::TargetMints) && target_mints.len() == 1;
        let table_len = if single_target_mode {
            0
        } else {
            (registry_entries as usize).saturating_add(1)
        };
        let mut tracker = Self {
            mode,
            registry_entries,
            next_inline_id: registry_entries.saturating_add(1),
            inline_to_id: FastMap::default(),
            inline_keys: Vec::new(),
            tracked_mints_bits: DenseIdBitset::new(registry_entries),
            tracked_mints_extra: FastSet::default(),
            single_target_mint_id: None,
            active_accounts_bits: DenseIdBitset::new(registry_entries),
            ever_seen_accounts_bits: DenseIdBitset::new(registry_entries),
            account_mint: vec![0u32; table_len],
            reopened_generations: FastMap::default(),
            active_reg_accounts: 0,
            inline_account_state: FastMap::default(),
            inline_account_generations: FastMap::default(),
            referenced_reg_bits: DenseIdBitset::new(registry_entries),
            referenced_reg_ids: Vec::new(),
            stats: TokenTrackerStats::default(),
        };
        for &(raw, reg_id) in target_mints {
            let id = match reg_id {
                Some(id) => id,
                None => tracker.intern_inline_key(raw),
            };
            tracker.mark_mint_tracked(id);
            tracker.record_referenced(id);
            if single_target_mode {
                tracker.single_target_mint_id = Some(id);
            }
        }
        tracker
    }

    pub fn referenced_registry_ids(&self) -> &[u32] {
        &self.referenced_reg_ids
    }

    pub fn inline_keys(&self) -> &[(PubkeyId, [u8; 32])] {
        &self.inline_keys
    }

    pub fn active_tracked_accounts(&self) -> usize {
        self.active_reg_accounts + self.inline_account_state.len()
    }

    #[inline]
    fn intern_inline_key(&mut self, raw: [u8; 32]) -> PubkeyId {
        if let Some(&id) = self.inline_to_id.get(&raw) {
            return id;
        }
        let id = self.next_inline_id;
        self.next_inline_id = self.next_inline_id.saturating_add(1);
        self.inline_to_id.insert(raw, id);
        self.inline_keys.push((id, raw));
        id
    }

    #[inline]
    fn resolve_handle(&mut self, handle: KeyHandle, block_inline: &[[u8; 32]]) -> Option<PubkeyId> {
        if handle.is_none() {
            return None;
        }
        if let Some(reg_id) = handle.registry_id() {
            Some(reg_id)
        } else {
            let idx = handle.inline_index()?;
            let raw = *block_inline.get(idx)?;
            Some(self.intern_inline_key(raw))
        }
    }

    /// Cheap read-only check before interning inline keys on non-matching ops.
    #[inline]
    fn is_handle_mint_tracked(&self, handle: KeyHandle, block_inline: &[[u8; 32]]) -> bool {
        if matches!(self.mode, TokenTrackingMode::AllMints) {
            return !handle.is_none();
        }
        if let Some(reg_id) = handle.registry_id() {
            return self.tracked_mints_bits.contains(reg_id);
        }
        let Some(idx) = handle.inline_index() else {
            return false;
        };
        let Some(raw) = block_inline.get(idx) else {
            return false;
        };
        let Some(&id) = self.inline_to_id.get(raw) else {
            return false;
        };
        self.tracked_mints_extra.contains(&id)
    }

    #[inline(always)]
    fn active_reg_mint(&self, reg_id: u32) -> PubkeyId {
        if let Some(single) = self.single_target_mint_id {
            single
        } else {
            self.account_mint[reg_id as usize]
        }
    }

    #[inline(always)]
    fn current_reg_generation(&self, reg_id: u32) -> u32 {
        if self.reopened_generations.is_empty() {
            1
        } else {
            self.reopened_generations.get(&reg_id).copied().unwrap_or(1)
        }
    }

    /// O(1) L3-bitset-guarded lookup for registry IDs; HashMap fallback only for inline keys.
    #[inline]
    fn lookup_tracked_account(
        &self,
        handle: KeyHandle,
        block_inline: &[[u8; 32]],
    ) -> Option<(PubkeyId, PubkeyId, u32)> {
        if let Some(reg_id) = handle.registry_id() {
            if reg_id > self.registry_entries || !self.active_accounts_bits.contains(reg_id) {
                return None;
            }
            let mint_id = self.active_reg_mint(reg_id);
            let generation = self.current_reg_generation(reg_id);
            return Some((reg_id, mint_id, generation));
        }
        let idx = handle.inline_index()?;
        let raw = block_inline.get(idx)?;
        let &id = self.inline_to_id.get(raw)?;
        let &(mint_id, generation) = self.inline_account_state.get(&id)?;
        Some((id, mint_id, generation))
    }

    #[inline]
    fn mark_mint_tracked(&mut self, mint_id: PubkeyId) {
        if mint_id <= self.registry_entries {
            self.tracked_mints_bits.insert(mint_id);
        } else {
            self.tracked_mints_extra.insert(mint_id);
        }
    }

    #[inline]
    fn record_referenced(&mut self, id: PubkeyId) {
        if id > 0 && id <= self.registry_entries && self.referenced_reg_bits.insert(id) {
            self.referenced_reg_ids.push(id);
        }
    }

    #[inline]
    fn ensure_account_registered(&mut self, account_id: PubkeyId, mint_id: PubkeyId) -> bool {
        if account_id <= self.registry_entries {
            let was_active = self.active_accounts_bits.contains(account_id);
            if was_active && self.active_reg_mint(account_id) == mint_id {
                return false;
            }
            if !was_active {
                self.active_accounts_bits.insert(account_id);
                self.ever_seen_accounts_bits.insert(account_id);
                self.active_reg_accounts += 1;
            }
            if self.single_target_mint_id.is_none() {
                self.account_mint[account_id as usize] = mint_id;
            }
            self.record_referenced(account_id);
            return true;
        }
        if let Some(&(existing_mint, _)) = self.inline_account_state.get(&account_id)
            && existing_mint == mint_id
        {
            return false;
        }
        let gen_entry = self
            .inline_account_generations
            .entry(account_id)
            .or_insert(0);
        if *gen_entry == 0 {
            *gen_entry = 1;
        }
        self.inline_account_state
            .insert(account_id, (mint_id, *gen_entry));
        true
    }

    #[inline]
    fn init_account_state(&mut self, account_id: PubkeyId, mint_id: PubkeyId) -> u32 {
        if account_id <= self.registry_entries {
            if self.active_accounts_bits.insert(account_id) {
                self.active_reg_accounts += 1;
            }
            if self.single_target_mint_id.is_none() {
                self.account_mint[account_id as usize] = mint_id;
            }
            let generation = if self.ever_seen_accounts_bits.insert(account_id) {
                1
            } else {
                let entry = self.reopened_generations.entry(account_id).or_insert(1);
                *entry = entry.saturating_add(1);
                *entry
            };
            self.record_referenced(account_id);
            return generation;
        }
        let gen_entry = self
            .inline_account_generations
            .entry(account_id)
            .or_insert(0);
        *gen_entry = gen_entry.saturating_add(1);
        let generation = *gen_entry;
        self.inline_account_state
            .insert(account_id, (mint_id, generation));
        generation
    }

    #[inline]
    fn unregister_account(&mut self, account_id: PubkeyId) {
        if account_id <= self.registry_entries {
            if self.active_accounts_bits.contains(account_id) {
                self.active_accounts_bits.remove(account_id);
                self.active_reg_accounts = self.active_reg_accounts.saturating_sub(1);
            }
            return;
        }
        self.inline_account_state.remove(&account_id);
    }

    /// Apply one ordered block of [`BlockTokenOps`] and emit matched events to `sink`.
    pub fn process_block<S: TokenEventSink>(
        &mut self,
        slot: u64,
        tx_count: u64,
        block: &BlockTokenOps,
        sink: &mut S,
    ) -> Result<(), SourceError> {
        self.stats.blocks += 1;
        self.stats.transactions += tx_count;
        self.stats.token_txs += u64::from(block.token_txs);
        self.stats.skipped_failed_txs += u64::from(block.skipped_failed_txs);
        self.stats.skipped_raw_fallback_txs += u64::from(block.skipped_raw_fallback_txs);
        self.stats.raw_ops_seen += block.ops.len() as u64;

        let inline = &block.inline_keys;
        let mut hint_pos = 0usize;
        let hints = &block.balance_hints;
        let reg_limit = self.registry_entries;

        for &op in &block.ops {
            // Apply any balance-seeding hints for transactions <= op.tx_index
            // BEFORE processing unchecked transfers in that same transaction.
            while hint_pos < hints.len() && hints[hint_pos].tx_index <= op.tx_index {
                let h = hints[hint_pos];
                hint_pos += 1;
                if self.is_handle_mint_tracked(h.mint, inline)
                    && let (Some(acct_id), Some(mint_id)) = (
                        self.resolve_handle(h.token_account, inline),
                        self.resolve_handle(h.mint, inline),
                    )
                    && self.ensure_account_registered(acct_id, mint_id)
                {
                    self.record_referenced(mint_id);
                    self.stats.balance_seeds += 1;
                }
            }

            let program = op.program();
            match op.kind {
                TokenOpKind::Transfer => {
                    // Ultra-fast L3-resident bitset hot path (99.99% of transfers):
                    // unmatched ops hit only the 4.65 MiB bitset (zero DRAM loads!).
                    if let (Some(src_id), Some(dst_id)) =
                        (op.account_a.registry_id(), op.account_b.registry_id())
                        && src_id <= reg_limit
                        && dst_id <= reg_limit
                    {
                        if self.active_accounts_bits.contains(src_id) {
                            let src_mint = self.active_reg_mint(src_id);
                            if !self.active_accounts_bits.contains(dst_id) {
                                self.active_accounts_bits.insert(dst_id);
                                self.ever_seen_accounts_bits.insert(dst_id);
                                self.active_reg_accounts += 1;
                                if self.single_target_mint_id.is_none() {
                                    self.account_mint[dst_id as usize] = src_mint;
                                }
                                self.record_referenced(dst_id);
                            }
                            self.stats.transfers += 1;
                            sink.on_transfer(
                                slot,
                                op.tx_index,
                                op.ix_order,
                                program,
                                src_mint,
                                src_id,
                                dst_id,
                                op.amount,
                            )?;
                            continue;
                        }
                        if self.active_accounts_bits.contains(dst_id) {
                            let dst_mint = self.active_reg_mint(dst_id);
                            self.active_accounts_bits.insert(src_id);
                            self.ever_seen_accounts_bits.insert(src_id);
                            self.active_reg_accounts += 1;
                            if self.single_target_mint_id.is_none() {
                                self.account_mint[src_id as usize] = dst_mint;
                            }
                            self.record_referenced(src_id);
                            self.stats.transfers += 1;
                            sink.on_transfer(
                                slot,
                                op.tx_index,
                                op.ix_order,
                                program,
                                dst_mint,
                                src_id,
                                dst_id,
                                op.amount,
                            )?;
                        }
                        continue;
                    }

                    // Fallback when either endpoint is an inline key.
                    let found = self
                        .lookup_tracked_account(op.account_a, inline)
                        .or_else(|| self.lookup_tracked_account(op.account_b, inline));
                    let Some((_, mint_id, _)) = found else {
                        continue;
                    };
                    let (Some(src_id), Some(dst_id)) = (
                        self.resolve_handle(op.account_a, inline),
                        self.resolve_handle(op.account_b, inline),
                    ) else {
                        continue;
                    };
                    self.ensure_account_registered(src_id, mint_id);
                    self.ensure_account_registered(dst_id, mint_id);
                    self.stats.transfers += 1;
                    sink.on_transfer(
                        slot,
                        op.tx_index,
                        op.ix_order,
                        program,
                        mint_id,
                        src_id,
                        dst_id,
                        op.amount,
                    )?;
                }

                TokenOpKind::TransferChecked => {
                    if !self.is_handle_mint_tracked(op.mint, inline) {
                        continue;
                    }
                    let (Some(mint_id), Some(src_id), Some(dst_id)) = (
                        self.resolve_handle(op.mint, inline),
                        self.resolve_handle(op.account_a, inline),
                        self.resolve_handle(op.account_b, inline),
                    ) else {
                        continue;
                    };
                    if matches!(self.mode, TokenTrackingMode::AllMints) {
                        self.mark_mint_tracked(mint_id);
                        self.record_referenced(mint_id);
                    }
                    self.ensure_account_registered(src_id, mint_id);
                    self.ensure_account_registered(dst_id, mint_id);
                    self.stats.transfers += 1;
                    sink.on_transfer(
                        slot,
                        op.tx_index,
                        op.ix_order,
                        program,
                        mint_id,
                        src_id,
                        dst_id,
                        op.amount,
                    )?;
                }

                TokenOpKind::InitMint => {
                    let should_track = match self.mode {
                        TokenTrackingMode::CreatedMints | TokenTrackingMode::AllMints => true,
                        TokenTrackingMode::TargetMints => {
                            self.is_handle_mint_tracked(op.mint, inline)
                        }
                    };
                    if !should_track {
                        continue;
                    }
                    let Some(mint_id) = self.resolve_handle(op.mint, inline) else {
                        continue;
                    };
                    self.mark_mint_tracked(mint_id);
                    self.record_referenced(mint_id);
                    let mint_auth = self.resolve_handle(op.account_a, inline);
                    let freeze_auth = self.resolve_handle(op.account_b, inline);
                    if let Some(id) = mint_auth {
                        self.record_referenced(id);
                    }
                    if let Some(id) = freeze_auth {
                        self.record_referenced(id);
                    }
                    self.stats.mints_created += 1;
                    sink.on_mint_created(
                        slot,
                        op.tx_index,
                        program,
                        mint_id,
                        op.decimals().unwrap_or(0),
                        mint_auth,
                        freeze_auth,
                    )?;
                }

                TokenOpKind::InitAccount => {
                    if !self.is_handle_mint_tracked(op.mint, inline) {
                        if let Some((acct_id, _, _)) =
                            self.lookup_tracked_account(op.account_a, inline)
                        {
                            self.unregister_account(acct_id);
                        }
                        continue;
                    }
                    let (Some(mint_id), Some(acct_id)) = (
                        self.resolve_handle(op.mint, inline),
                        self.resolve_handle(op.account_a, inline),
                    ) else {
                        continue;
                    };
                    if matches!(self.mode, TokenTrackingMode::AllMints) {
                        self.mark_mint_tracked(mint_id);
                        self.record_referenced(mint_id);
                    }
                    let owner_id = self.resolve_handle(op.account_b, inline);
                    let generation = self.init_account_state(acct_id, mint_id);
                    if let Some(oid) = owner_id {
                        self.record_referenced(oid);
                    }
                    self.stats.accounts_created += 1;
                    sink.on_account_created(
                        slot,
                        op.tx_index,
                        program,
                        acct_id,
                        generation,
                        mint_id,
                        owner_id,
                    )?;
                }

                TokenOpKind::MintTo => {
                    if !self.is_handle_mint_tracked(op.mint, inline) {
                        continue;
                    }
                    let (Some(mint_id), Some(dst_id)) = (
                        self.resolve_handle(op.mint, inline),
                        self.resolve_handle(op.account_b, inline),
                    ) else {
                        continue;
                    };
                    if matches!(self.mode, TokenTrackingMode::AllMints) {
                        self.mark_mint_tracked(mint_id);
                        self.record_referenced(mint_id);
                    }
                    self.ensure_account_registered(dst_id, mint_id);
                    self.stats.mint_tos += 1;
                    sink.on_mint_to(
                        slot,
                        op.tx_index,
                        op.ix_order,
                        program,
                        mint_id,
                        dst_id,
                        op.amount,
                    )?;
                }

                TokenOpKind::Burn => {
                    if !self.is_handle_mint_tracked(op.mint, inline) {
                        continue;
                    }
                    let (Some(mint_id), Some(src_id)) = (
                        self.resolve_handle(op.mint, inline),
                        self.resolve_handle(op.account_a, inline),
                    ) else {
                        continue;
                    };
                    if matches!(self.mode, TokenTrackingMode::AllMints) {
                        self.mark_mint_tracked(mint_id);
                        self.record_referenced(mint_id);
                    }
                    self.ensure_account_registered(src_id, mint_id);
                    self.stats.burns += 1;
                    sink.on_burn(
                        slot,
                        op.tx_index,
                        op.ix_order,
                        program,
                        mint_id,
                        src_id,
                        op.amount,
                    )?;
                }

                TokenOpKind::CloseAccount => {
                    let Some((acct_id, _, generation)) =
                        self.lookup_tracked_account(op.account_a, inline)
                    else {
                        continue;
                    };
                    self.unregister_account(acct_id);
                    self.stats.accounts_closed += 1;
                    sink.on_account_closed(slot, op.tx_index, acct_id, generation)?;
                }

                TokenOpKind::SetAccountOwner => {
                    let Some((acct_id, _, generation)) =
                        self.lookup_tracked_account(op.account_a, inline)
                    else {
                        continue;
                    };
                    let Some(new_owner_id) = self.resolve_handle(op.account_b, inline) else {
                        continue;
                    };
                    self.record_referenced(new_owner_id);
                    self.stats.owner_changes += 1;
                    sink.on_account_owner_changed(
                        slot,
                        op.tx_index,
                        acct_id,
                        generation,
                        new_owner_id,
                    )?;
                }
            }
        }

        // Flush any trailing balance hints after the last op in the block.
        while hint_pos < hints.len() {
            let h = hints[hint_pos];
            hint_pos += 1;
            if self.is_handle_mint_tracked(h.mint, inline)
                && let (Some(acct_id), Some(mint_id)) = (
                    self.resolve_handle(h.token_account, inline),
                    self.resolve_handle(h.mint, inline),
                )
                && self.ensure_account_registered(acct_id, mint_id)
            {
                self.record_referenced(mint_id);
                self.stats.balance_seeds += 1;
            }
        }

        sink.on_block_complete(slot)
    }
}

// ---------------------------------------------------------------------------
// Fast batched `registry.bin` key resolution (sparse coalesced ranges or dense parallel)
// ---------------------------------------------------------------------------

/// Resolve a set of 1-based `registry.bin` IDs into `(id, [u8; 32])` pairs in
/// ascending ID order.
///
/// Coalesces nearby IDs within `gap_bytes` into contiguous range reads and
/// executes range fetches in parallel across `workers` threads so resolving
/// hundreds of thousands of matched keys over HTTPS takes a fraction of a second.
pub fn resolve_registry_ids_batched<S: RangeSource + Sync>(
    source: &S,
    registry_entries: u32,
    ids: &[u32],
    workers: usize,
) -> Result<Vec<(u32, [u8; 32])>, SourceError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut sorted = ids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    if let Some(&last) = sorted.last()
        && (last == 0 || last > registry_entries)
    {
        return Err(SourceError::Protocol(format!(
            "registry ID {last} outside 1..={registry_entries}"
        )));
    }

    // Coalesce sorted IDs into at most ~24 large range requests (up to 64 MiB
    // each) so sparse or dense epochs never burst hundreds of small GETs that
    // trigger object-store rate limits (HTTP 429).
    const INITIAL_SPAN_BYTES: u64 = 16 * 1024 * 1024;
    const INITIAL_GAP_KEYS: u32 = 16_384; // 512 KiB
    const MAX_COALESCED_SPAN_BYTES: u64 = 32 * 1024 * 1024;
    const TARGET_MAX_SPANS: usize = 36;

    struct SpanPlan {
        id_start_idx: usize,
        id_end_idx: usize,
        byte_offset: u64,
        byte_len: usize,
    }

    let mut spans = Vec::new();
    let mut i = 0usize;
    while i < sorted.len() {
        let first_id = sorted[i];
        let start_byte = u64::from(first_id - 1) * 32;
        let mut j = i + 1;
        while j < sorted.len() {
            let prev_id = sorted[j - 1];
            let next_id = sorted[j];
            let gap = next_id - prev_id;
            let end_byte = u64::from(next_id) * 32;
            if gap <= INITIAL_GAP_KEYS && (end_byte - start_byte) <= INITIAL_SPAN_BYTES {
                j += 1;
            } else {
                break;
            }
        }
        let last_id = sorted[j - 1];
        let byte_len = (u64::from(last_id) * 32 - start_byte) as usize;
        spans.push(SpanPlan {
            id_start_idx: i,
            id_end_idx: j,
            byte_offset: start_byte,
            byte_len,
        });
        i = j;
    }

    // Greedily merge the closest adjacent spans (within 64 MiB) until we are
    // within TARGET_MAX_SPANS total HTTP range GETs.
    while spans.len() > TARGET_MAX_SPANS {
        let mut best_pair: Option<(usize, u64)> = None;
        for idx in 0..spans.len() - 1 {
            let a = &spans[idx];
            let b = &spans[idx + 1];
            let merged_end = b.byte_offset + b.byte_len as u64;
            let merged_len = merged_end - a.byte_offset;
            if merged_len > MAX_COALESCED_SPAN_BYTES {
                continue;
            }
            let gap = b
                .byte_offset
                .saturating_sub(a.byte_offset + a.byte_len as u64);
            if best_pair.is_none_or(|(_, best_gap)| gap < best_gap) {
                best_pair = Some((idx, gap));
            }
        }
        let Some((idx, _)) = best_pair else {
            break;
        };
        let b = spans.remove(idx + 1);
        let a = &mut spans[idx];
        a.id_end_idx = b.id_end_idx;
        a.byte_len = ((b.byte_offset + b.byte_len as u64) - a.byte_offset) as usize;
    }

    let num_workers = workers.clamp(1, 32).min(spans.len());
    let next_span = std::sync::atomic::AtomicUsize::new(0);
    let results: Vec<std::sync::Mutex<Vec<(u32, [u8; 32])>>> = (0..spans.len())
        .map(|_| std::sync::Mutex::new(Vec::new()))
        .collect();

    std::thread::scope(|scope| -> Result<(), SourceError> {
        let mut handles = Vec::with_capacity(num_workers);
        for _ in 0..num_workers {
            let next_span = &next_span;
            let spans = &spans;
            let sorted = &sorted;
            let results = &results;
            handles.push(scope.spawn(move || -> Result<(), SourceError> {
                let mut buf = Vec::new();
                loop {
                    let idx = next_span.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if idx >= spans.len() {
                        break;
                    }
                    let span = &spans[idx];
                    source.read_range_into(
                        ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
                        span.byte_offset,
                        span.byte_len,
                        &mut buf,
                    )?;
                    if buf.len() != span.byte_len {
                        return Err(SourceError::Protocol(format!(
                            "short registry.bin read: got {}, expected {}",
                            buf.len(),
                            span.byte_len
                        )));
                    }
                    let mut local = Vec::with_capacity(span.id_end_idx - span.id_start_idx);
                    for &id in &sorted[span.id_start_idx..span.id_end_idx] {
                        let rel = (u64::from(id - 1) * 32 - span.byte_offset) as usize;
                        let key: [u8; 32] = buf[rel..rel + 32].try_into().unwrap();
                        local.push((id, key));
                    }
                    *results[idx].lock().unwrap() = local;
                }
                Ok(())
            }));
        }
        for h in handles {
            h.join()
                .map_err(|_| SourceError::Protocol("registry resolve worker panicked".into()))??;
        }
        Ok(())
    })?;

    let mut flat = Vec::with_capacity(sorted.len());
    for slot in results {
        flat.extend(slot.into_inner().unwrap());
    }
    Ok(flat)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct RecordedSink {
        mints: Vec<(u64, u32, TokenProgramKind, PubkeyId, u8)>,
        accounts: Vec<(u64, u32, PubkeyId, u32, PubkeyId, Option<PubkeyId>)>,
        closed: Vec<(u64, PubkeyId, u32)>,
        transfers: Vec<(u64, u32, PubkeyId, PubkeyId, PubkeyId, u64)>,
        mint_tos: Vec<(u64, u32, PubkeyId, PubkeyId, u64)>,
        burns: Vec<(u64, u32, PubkeyId, PubkeyId, u64)>,
    }

    impl TokenEventSink for RecordedSink {
        fn on_mint_created(
            &mut self,
            slot: u64,
            tx_index: u32,
            program: TokenProgramKind,
            mint_id: PubkeyId,
            decimals: u8,
            _mint_auth: Option<PubkeyId>,
            _freeze_auth: Option<PubkeyId>,
        ) -> Result<(), SourceError> {
            self.mints
                .push((slot, tx_index, program, mint_id, decimals));
            Ok(())
        }
        fn on_account_created(
            &mut self,
            slot: u64,
            tx_index: u32,
            _program: TokenProgramKind,
            account_id: PubkeyId,
            generation: u32,
            mint_id: PubkeyId,
            owner_id: Option<PubkeyId>,
        ) -> Result<(), SourceError> {
            self.accounts
                .push((slot, tx_index, account_id, generation, mint_id, owner_id));
            Ok(())
        }
        fn on_account_closed(
            &mut self,
            slot: u64,
            _tx_index: u32,
            account_id: PubkeyId,
            generation: u32,
        ) -> Result<(), SourceError> {
            self.closed.push((slot, account_id, generation));
            Ok(())
        }
        fn on_account_owner_changed(
            &mut self,
            _slot: u64,
            _tx_index: u32,
            _account_id: PubkeyId,
            _generation: u32,
            _new_owner_id: PubkeyId,
        ) -> Result<(), SourceError> {
            Ok(())
        }
        fn on_transfer(
            &mut self,
            slot: u64,
            tx_index: u32,
            _ix_order: u16,
            _program: TokenProgramKind,
            mint_id: PubkeyId,
            src_id: PubkeyId,
            dst_id: PubkeyId,
            amount: u64,
        ) -> Result<(), SourceError> {
            self.transfers
                .push((slot, tx_index, mint_id, src_id, dst_id, amount));
            Ok(())
        }
        fn on_mint_to(
            &mut self,
            slot: u64,
            tx_index: u32,
            _ix_order: u16,
            _program: TokenProgramKind,
            mint_id: PubkeyId,
            dst_id: PubkeyId,
            amount: u64,
        ) -> Result<(), SourceError> {
            self.mint_tos
                .push((slot, tx_index, mint_id, dst_id, amount));
            Ok(())
        }
        fn on_burn(
            &mut self,
            slot: u64,
            tx_index: u32,
            _ix_order: u16,
            _program: TokenProgramKind,
            mint_id: PubkeyId,
            src_id: PubkeyId,
            amount: u64,
        ) -> Result<(), SourceError> {
            self.burns.push((slot, tx_index, mint_id, src_id, amount));
            Ok(())
        }
    }

    #[test]
    fn created_mints_mode_tracks_only_new_mints_and_propagates_unchecked_transfers() {
        let mut tracker = TokenEventTracker::new(TokenTrackingMode::CreatedMints, 1000, &[]);
        let mut sink = RecordedSink::default();

        let flags = CompactTokenOp::pack_flags(TokenProgramKind::SplToken, false, Some(6));
        let block = BlockTokenOps {
            ops: vec![
                // Unrelated pre-existing mint (id=50) InitAccount & MintTo: MUST BE IGNORED.
                CompactTokenOp {
                    tx_index: 0,
                    ix_order: 0,
                    kind: TokenOpKind::InitAccount,
                    flags_and_decimals: flags,
                    mint: KeyHandle::from_registry_id(50),
                    account_a: KeyHandle::from_registry_id(51),
                    account_b: KeyHandle::from_registry_id(52),
                    extra: 0,
                    amount: 0,
                },
                CompactTokenOp {
                    tx_index: 0,
                    ix_order: 1,
                    kind: TokenOpKind::Transfer,
                    flags_and_decimals: flags,
                    mint: KeyHandle::NONE,
                    account_a: KeyHandle::from_registry_id(51),
                    account_b: KeyHandle::from_registry_id(53),
                    extra: 0,
                    amount: 999,
                },
                // New mint created (id=100)!
                CompactTokenOp {
                    tx_index: 1,
                    ix_order: 0,
                    kind: TokenOpKind::InitMint,
                    flags_and_decimals: flags,
                    mint: KeyHandle::from_registry_id(100),
                    account_a: KeyHandle::from_registry_id(101),
                    account_b: KeyHandle::NONE,
                    extra: 0,
                    amount: 0,
                },
                // Account 200 created for new mint 100.
                CompactTokenOp {
                    tx_index: 1,
                    ix_order: 1,
                    kind: TokenOpKind::InitAccount,
                    flags_and_decimals: flags,
                    mint: KeyHandle::from_registry_id(100),
                    account_a: KeyHandle::from_registry_id(200),
                    account_b: KeyHandle::from_registry_id(201),
                    extra: 0,
                    amount: 0,
                },
                // MintTo 1_000_000 -> account 200.
                CompactTokenOp {
                    tx_index: 2,
                    ix_order: 0,
                    kind: TokenOpKind::MintTo,
                    flags_and_decimals: flags,
                    mint: KeyHandle::from_registry_id(100),
                    account_a: KeyHandle::NONE,
                    account_b: KeyHandle::from_registry_id(200),
                    extra: 0,
                    amount: 1_000_000,
                },
                // Unchecked Transfer 200 -> 202 (propagates mint 100 to 202!).
                CompactTokenOp {
                    tx_index: 3,
                    ix_order: 0,
                    kind: TokenOpKind::Transfer,
                    flags_and_decimals: flags,
                    mint: KeyHandle::NONE,
                    account_a: KeyHandle::from_registry_id(200),
                    account_b: KeyHandle::from_registry_id(202),
                    extra: 0,
                    amount: 250_000,
                },
                // Second hop unchecked Transfer 202 -> 203 (tracked via propagation!).
                CompactTokenOp {
                    tx_index: 4,
                    ix_order: 0,
                    kind: TokenOpKind::Transfer,
                    flags_and_decimals: flags,
                    mint: KeyHandle::NONE,
                    account_a: KeyHandle::from_registry_id(202),
                    account_b: KeyHandle::from_registry_id(203),
                    extra: 0,
                    amount: 50_000,
                },
                // Burn from 203.
                CompactTokenOp {
                    tx_index: 5,
                    ix_order: 0,
                    kind: TokenOpKind::Burn,
                    flags_and_decimals: flags,
                    mint: KeyHandle::from_registry_id(100),
                    account_a: KeyHandle::from_registry_id(203),
                    account_b: KeyHandle::NONE,
                    extra: 0,
                    amount: 50_000,
                },
                // Close 203 -> subsequent unchecked transfer from 203 must NOT match.
                CompactTokenOp {
                    tx_index: 6,
                    ix_order: 0,
                    kind: TokenOpKind::CloseAccount,
                    flags_and_decimals: flags,
                    mint: KeyHandle::NONE,
                    account_a: KeyHandle::from_registry_id(203),
                    account_b: KeyHandle::from_registry_id(201),
                    extra: 0,
                    amount: 0,
                },
                CompactTokenOp {
                    tx_index: 7,
                    ix_order: 0,
                    kind: TokenOpKind::Transfer,
                    flags_and_decimals: flags,
                    mint: KeyHandle::NONE,
                    account_a: KeyHandle::from_registry_id(203),
                    account_b: KeyHandle::from_registry_id(999),
                    extra: 0,
                    amount: 1,
                },
            ],
            ..BlockTokenOps::default()
        };

        tracker.process_block(42, 8, &block, &mut sink).unwrap();

        assert_eq!(
            sink.mints,
            vec![(42, 1, TokenProgramKind::SplToken, 100, 6)]
        );
        assert_eq!(sink.accounts, vec![(42, 1, 200, 1, 100, Some(201))]);
        assert_eq!(sink.mint_tos, vec![(42, 2, 100, 200, 1_000_000)]);
        assert_eq!(
            sink.transfers,
            vec![
                (42, 3, 100, 200, 202, 250_000),
                (42, 4, 100, 202, 203, 50_000),
            ]
        );
        assert_eq!(sink.burns, vec![(42, 5, 100, 203, 50_000)]);
        assert_eq!(sink.closed, vec![(42, 203, 1)]);
        // Unrelated keys 50, 51, 52, 53, 999 must NOT be in referenced_registry_ids!
        for unused in [50, 51, 52, 53, 999] {
            assert!(!tracker.referenced_registry_ids().contains(&unused));
        }
    }

    #[test]
    fn token_2022_batch_and_fee_transfer_decode_zero_copy() {
        let matcher = TokenProgramMatcher::from_ids(Some(1), Some(2), vec![], false);
        let tx_accounts = [
            CompactPubkey::Id(10), // src
            CompactPubkey::Id(20), // mint
            CompactPubkey::Id(30), // dst
            CompactPubkey::Id(40), // auth
        ];
        // Build a Token-2022 Batch containing:
        // 1) InitializeMint2 (1 acct, 35 bytes)
        // 2) TransferCheckedWithFee (4 accts, 19 bytes)
        let mut init_mint = vec![20u8; 35];
        init_mint[1] = 9; // decimals
        init_mint[34] = 0; // no freeze auth
        let mut fee_tx = vec![0u8; 19];
        fee_tx[0] = 26;
        fee_tx[1] = 1;
        fee_tx[2..10].copy_from_slice(&500_u64.to_le_bytes());
        fee_tx[10] = 9;
        fee_tx[11..19].copy_from_slice(&5_u64.to_le_bytes());

        let mut batch = vec![255u8];
        batch.push(1);
        batch.push(init_mint.len() as u8);
        batch.extend_from_slice(&init_mint);
        batch.push(4);
        batch.push(fee_tx.len() as u8);
        batch.extend_from_slice(&fee_tx);

        let ix_accounts = [1u8, 0u8, 1u8, 2u8, 3u8]; // [mint] + [src, mint, dst, auth]
        let mut out = BlockTokenOps::default();
        let mut order = 0u16;
        decode_and_emit_token_ix(
            &matcher,
            TokenProgramKind::Token2022,
            false,
            7,
            &mut order,
            &tx_accounts,
            &ix_accounts,
            &batch,
            &mut out,
        );

        assert_eq!(out.unparsed_batch_errors, 0);
        assert_eq!(out.ops.len(), 2);
        assert_eq!(out.ops[0].kind, TokenOpKind::InitMint);
        assert_eq!(out.ops[0].mint, KeyHandle::from_registry_id(20));
        assert_eq!(out.ops[0].decimals(), Some(9));
        assert_eq!(out.ops[1].kind, TokenOpKind::TransferChecked);
        assert_eq!(out.ops[1].amount, 500);
        assert_eq!(out.ops[1].extra, 5);
        assert_eq!(out.ops[1].account_a, KeyHandle::from_registry_id(10));
        assert_eq!(out.ops[1].account_b, KeyHandle::from_registry_id(30));
    }
}
