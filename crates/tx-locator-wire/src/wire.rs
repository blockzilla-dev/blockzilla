//! Canonical finalized transaction locators (`TxLocator`) and columnar `wincode` LEB128
//! wire/storage types for `getTransactionsForAddress`, `getTransactions`, and `getMessageStatus`.
//!
//! See `docs/tx-locator-rpc-spec.md` for the full specification.

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use blockzilla_primitives::{bounded_wincode_leb128_config, wincode_leb128_config};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::HashMap, fmt, io, str::FromStr};
use wincode::{SchemaRead, SchemaWrite};

/// Canonical HTTP `Content-Type` / `Accept` media type for `wincode` LEB128 payloads.
pub const WINCODE_CONTENT_TYPE: &str = "application/vnd.blockzilla.wincode";

/// Maximum untrusted `wincode` RPC payload size (`16 MiB`).
pub const MAX_RPC_WINCODE_BYTES: usize = 16 * 1024 * 1024;

/// Format version for v1 `wincode` RPC structs.
pub const WIRE_VERSION_V1: u8 = 1;

// `AddressTxPageV1` bitflags
pub const FLAG_DESCENDING: u8 = 1 << 0;
pub const FLAG_HAS_MORE: u8 = 1 << 1;
pub const FLAG_HAS_STATUS_BITMAP: u8 = 1 << 2;
pub const FLAG_HAS_BLOCK_TIMES: u8 = 1 << 3;
pub const FLAG_HAS_RELATED_ACCOUNTS: u8 = 1 << 4;
const ALLOWED_PAGE_FLAGS: u8 = FLAG_DESCENDING
    | FLAG_HAS_MORE
    | FLAG_HAS_STATUS_BITMAP
    | FLAG_HAS_BLOCK_TIMES
    | FLAG_HAS_RELATED_ACCOUNTS;

// `GetTransactionsForAddressRequestV1` bitflags
pub const REQ_FLAG_DESCENDING: u8 = 1 << 0;
pub const REQ_FLAG_INCLUDE_STATUS_BITMAP: u8 = 1 << 1;
pub const REQ_FLAG_INCLUDE_BLOCK_TIMES: u8 = 1 << 2;

// `GetTransactionsRequestV1` bitflags
pub const TX_REQ_FLAG_BASE64_ENCODING: u8 = 1 << 0;
pub const TX_REQ_FLAG_SUPPORT_V0: u8 = 1 << 1;
pub const TX_REQ_FLAG_SUPPORT_V1: u8 = 1 << 2;
pub const TX_REQ_FLAG_SUPPORT_V2: u8 = 1 << 3;

// `GetTransactionStatusRequestV1` (alias `GetMessageStatusRequestV1`) bitflags
pub const MSG_STATUS_FLAG_INCLUDE_SIGNATURE: u8 = 1 << 0;
pub const MSG_STATUS_FLAG_SEARCH_HISTORY: u8 = 1 << 1;
pub const MSG_STATUS_FLAG_INCLUDE_VOTES: u8 = 1 << 2;
pub const TX_STATUS_FLAG_INCLUDE_SIGNATURE: u8 = MSG_STATUS_FLAG_INCLUDE_SIGNATURE;
pub const TX_STATUS_FLAG_SEARCH_HISTORY: u8 = MSG_STATUS_FLAG_SEARCH_HISTORY;
pub const TX_STATUS_FLAG_INCLUDE_VOTES: u8 = MSG_STATUS_FLAG_INCLUDE_VOTES;

/// First mainnet slot under Alpenglow (`epoch 1065`) where on-chain vote transactions ceased.
/// Any transaction with `slot >= ALPENGLOW_FIRST_SLOT` or `recent_slot >= ALPENGLOW_FIRST_SLOT`
/// cannot be a vote transaction, so vote shards can be skipped in O(1).
pub const ALPENGLOW_FIRST_SLOT: u64 = 1065 * 432_000;

// `GetTransactionStatusResponseV1::status` values
pub const MSG_STATUS_FOUND: u8 = 0;
pub const MSG_STATUS_NOT_FOUND: u8 = 1;
pub const MSG_STATUS_EXPIRED: u8 = 2;
pub const TX_STATUS_FOUND: u8 = MSG_STATUS_FOUND;
pub const TX_STATUS_NOT_FOUND: u8 = MSG_STATUS_NOT_FOUND;
pub const TX_STATUS_EXPIRED: u8 = MSG_STATUS_EXPIRED;

// `MessageOccurrenceV1::commitment` values
pub const COMMITMENT_PROCESSED: u8 = 0;
pub const COMMITMENT_CONFIRMED: u8 = 1;
pub const COMMITMENT_FINALIZED: u8 = 2;

// `MessageOccurrenceV1::err_flag` values (3-state so indexes without execution metadata never fabricate `err: false`)
pub const TX_ERR_OK: u8 = 0;
pub const TX_ERR_FAILED: u8 = 1;
pub const TX_ERR_UNKNOWN: u8 = 2;

// `SingleTxBundleV1` bitflags
pub const SINGLE_TX_FLAG_HAS_METADATA: u8 = 1 << 0;
pub const SINGLE_TX_FLAG_HAS_ERROR: u8 = 1 << 1;
pub const SINGLE_TX_FLAG_MESSAGE_V0: u8 = 1 << 2;
pub const SINGLE_TX_FLAG_MESSAGE_V1: u8 = 1 << 3;
pub const SINGLE_TX_FLAG_META_SCHEMA_LEGACY: u8 = 1 << 4;

// Non-archive `recentBlockhash` rolling window constants
pub const RECENT_BLOCKHASH_WINDOW: usize = 300;
pub const SOLANA_VALID_BLOCKHASH_AGE: usize = 150;

// `RelatedAccountV1::relation_kind` values
pub const RELATION_GENERIC: u8 = 0;
pub const RELATION_SPL_TOKEN_ATA: u8 = 1;
pub const RELATION_TOKEN_2022_ATA: u8 = 2;
pub const RELATION_PDA_SEED: u8 = 3;
pub const RELATION_STAKE_AUTHORITY: u8 = 4;
pub const RELATION_NONCE_OR_MULTISIG: u8 = 5;

pub type Pubkey32 = [u8; 32];

pub fn parse_pubkey_bs58(s: &str) -> Result<Pubkey32, String> {
    let mut out = [0u8; 32];
    five8::decode_32(s.trim(), &mut out).map_err(|e| format!("invalid base58 pubkey: {e:?}"))?;
    Ok(out)
}

#[inline]
pub fn write_pubkey_bs58(pk: &Pubkey32, out: &mut Vec<u8>) {
    let mut buf = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
    let len = five8::encode_32(pk, &mut buf) as usize;
    out.extend_from_slice(&buf[..len]);
}

pub fn format_pubkey_bs58(pk: &Pubkey32) -> String {
    let mut buf = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
    let len = five8::encode_32(pk, &mut buf) as usize;
    // SAFETY: `five8` emits strictly ASCII Base58 characters.
    std::str::from_utf8(&buf[..len])
        .expect("five8 alphabet is ASCII")
        .to_owned()
}

pub fn relation_kind_name(kind: u8) -> &'static str {
    match kind {
        RELATION_SPL_TOKEN_ATA => "spl-token-ata",
        RELATION_TOKEN_2022_ATA => "token-2022-ata",
        RELATION_PDA_SEED => "pda-seed",
        RELATION_STAKE_AUTHORITY => "stake-authority",
        RELATION_NONCE_OR_MULTISIG => "nonce-or-multisig",
        _ => "generic",
    }
}

/// Canonical 64-bit packed finalized transaction locator:
/// - `bits [63..24]` (40 bits): `slot` (`0 ..= 1,099,511,627,775`)
/// - `bits [23..0]`  (24 bits): `tx_index` (`0 ..= 16,777,215`)
///
/// Natural unsigned `u64` ordering equals exact canonical ledger execution order.
#[repr(transparent)]
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct TxLocator(pub u64);

impl TxLocator {
    pub const SLOT_BITS: u32 = 40;
    pub const TX_INDEX_BITS: u32 = 24;
    pub const SLOT_MAX: u64 = (1u64 << Self::SLOT_BITS) - 1;
    pub const TX_INDEX_MAX: u32 = (1u32 << Self::TX_INDEX_BITS) - 1;
    const TX_INDEX_MASK: u64 = (1u64 << Self::TX_INDEX_BITS) - 1;

    #[inline]
    pub const fn try_new(slot: u64, tx_index: u32) -> Option<Self> {
        if slot <= Self::SLOT_MAX && tx_index <= Self::TX_INDEX_MAX {
            Some(Self((slot << Self::TX_INDEX_BITS) | (tx_index as u64)))
        } else {
            None
        }
    }

    #[inline]
    pub const fn slot(self) -> u64 {
        self.0 >> Self::TX_INDEX_BITS
    }

    #[inline]
    pub const fn tx_index(self) -> u32 {
        (self.0 & Self::TX_INDEX_MASK) as u32
    }

    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Inclusive upper-bound locator for the last possible transaction in `slot`.
    #[inline]
    pub const fn slot_end(slot: u64) -> Option<Self> {
        Self::try_new(slot, Self::TX_INDEX_MAX)
    }

    /// Inclusive lower-bound locator for the first transaction in `slot`.
    #[inline]
    pub const fn slot_start(slot: u64) -> Option<Self> {
        Self::try_new(slot, 0)
    }
}

impl fmt::Display for TxLocator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.slot(), self.tx_index())
    }
}

impl FromStr for TxLocator {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_tx_locator(s)
    }
}

/// Parses canonical `"<slot>.<tx_index>"` (or `"<slot>:<tx_index>"`).
pub fn parse_tx_locator(s: &str) -> Result<TxLocator, String> {
    let trimmed = s.trim();
    let sep = trimmed
        .find('.')
        .or_else(|| trimmed.find(':'))
        .ok_or_else(|| format!("invalid tx locator '{trimmed}': expected '<slot>.<tx_index>'"))?;
    let (slot_str, idx_str) = (&trimmed[..sep], &trimmed[sep + 1..]);
    if slot_str.is_empty() || idx_str.is_empty() {
        return Err(format!(
            "invalid tx locator '{trimmed}': expected '<slot>.<tx_index>'"
        ));
    }
    let slot = slot_str
        .parse::<u64>()
        .map_err(|e| format!("invalid locator slot '{slot_str}': {e}"))?;
    let tx_index = idx_str
        .parse::<u32>()
        .map_err(|e| format!("invalid locator tx_index '{idx_str}': {e}"))?;
    TxLocator::try_new(slot, tx_index).ok_or_else(|| {
        format!(
            "tx locator out of range: slot={slot} (max {}), tx_index={tx_index} (max {})",
            TxLocator::SLOT_MAX,
            TxLocator::TX_INDEX_MAX
        )
    })
}

/// Decoded slot tag from `AddressTxPageV1::slot_tags`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotTag {
    /// Single tx in slot at `tx_index`.
    Single(u32),
    /// Dense slot summary (`count >= 2`, offsets omitted).
    Summary(u32),
    /// Multi-tx slot with `count >= 2` delta-encoded offsets in `inline_offset_deltas`.
    Inline(u32),
}

impl SlotTag {
    #[inline(always)]
    pub fn encode(self) -> Result<u32, String> {
        match self {
            SlotTag::Single(tx_index) => {
                if tx_index > TxLocator::TX_INDEX_MAX {
                    return Err(format!("tx_index {tx_index} exceeds TX_INDEX_MAX"));
                }
                Ok(tx_index << 1)
            }
            SlotTag::Summary(count) => {
                if count < 2 || count > TxLocator::TX_INDEX_MAX + 1 {
                    return Err(format!("summary count {count} out of range"));
                }
                Ok(((count - 2) << 2) | 1)
            }
            SlotTag::Inline(count) => {
                if count < 2 || count > TxLocator::TX_INDEX_MAX + 1 {
                    return Err(format!("inline count {count} out of range"));
                }
                Ok(((count - 2) << 2) | 3)
            }
        }
    }

    #[inline(always)]
    pub fn decode(raw: u32) -> Result<Self, String> {
        if raw & 1 == 0 {
            let tx_index = raw >> 1;
            if tx_index > TxLocator::TX_INDEX_MAX {
                return Err(format!("decoded tx_index {tx_index} exceeds TX_INDEX_MAX"));
            }
            Ok(SlotTag::Single(tx_index))
        } else {
            let count = (raw >> 2)
                .checked_add(2)
                .ok_or_else(|| "slot tag count overflow".to_owned())?;
            if count > TxLocator::TX_INDEX_MAX + 1 {
                return Err(format!("decoded slot count {count} exceeds block limit"));
            }
            if raw & 2 == 0 {
                Ok(SlotTag::Summary(count))
            } else {
                Ok(SlotTag::Inline(count))
            }
        }
    }
}

/// Decoded per-emitted-tx account membership tag from `AddressTxPageV1::tx_account_refs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxAccountRefTag {
    /// Touches exactly one account `{idx}` (`0` = base wallet, `1..=N` = PDA).
    Single(u32),
    /// Touches `{0, pda_idx}` (`pda_idx >= 1`).
    WalletAndPda(u32),
    /// Touches `count >= 2` accounts stored as strictly-ascending `delta-1` indices
    /// in `tx_multi_account_deltas`.
    Multi(u32),
}

impl TxAccountRefTag {
    #[inline(always)]
    pub fn encode(self) -> Result<u32, String> {
        match self {
            TxAccountRefTag::Single(idx) => idx
                .checked_shl(1)
                .filter(|&v| (v >> 1) == idx)
                .ok_or_else(|| format!("account_idx {idx} overflow")),
            TxAccountRefTag::WalletAndPda(pda_idx) => {
                if pda_idx == 0 {
                    return Err("WalletAndPda requires pda_idx >= 1".to_owned());
                }
                let shifted = (pda_idx - 1)
                    .checked_shl(2)
                    .filter(|&v| (v >> 2) == pda_idx - 1)
                    .ok_or_else(|| format!("pda_idx {pda_idx} overflow"))?;
                Ok(shifted | 1)
            }
            TxAccountRefTag::Multi(count) => {
                if count < 2 {
                    return Err("Multi requires count >= 2".to_owned());
                }
                let shifted = (count - 2)
                    .checked_shl(2)
                    .filter(|&v| (v >> 2) == count - 2)
                    .ok_or_else(|| format!("multi account count {count} overflow"))?;
                Ok(shifted | 3)
            }
        }
    }

    #[inline(always)]
    pub fn decode(raw: u32) -> Result<Self, String> {
        if raw & 1 == 0 {
            Ok(TxAccountRefTag::Single(raw >> 1))
        } else if raw & 2 == 0 {
            let pda_idx = (raw >> 2)
                .checked_add(1)
                .ok_or_else(|| "WalletAndPda index overflow".to_owned())?;
            Ok(TxAccountRefTag::WalletAndPda(pda_idx))
        } else {
            let count = (raw >> 2)
                .checked_add(2)
                .ok_or_else(|| "Multi account count overflow".to_owned())?;
            Ok(TxAccountRefTag::Multi(count))
        }
    }
}

/// One PDA / ATA / derived account referenced on an `AddressTxPageV1`.
/// Implicit `account_idx = 0` is the queried base wallet; `related_accounts[k]` is `k + 1`.
#[derive(Debug, Clone, PartialEq, Eq, SchemaWrite, SchemaRead)]
pub struct RelatedAccountV1 {
    pub address: Pubkey32,
    pub owner_program_idx: u32,
    pub relation_kind: u8,
}

/// Columnar, delta-varint `wincode` LEB128 page for `getTransactionsForAddress`.
#[derive(Debug, Clone, PartialEq, Eq, SchemaWrite, SchemaRead)]
pub struct AddressTxPageV1 {
    pub version: u8,
    pub flags: u8,
    pub programs: Vec<Pubkey32>,
    pub related_accounts: Vec<RelatedAccountV1>,
    pub base_slot: u64,
    pub slot_deltas_minus_1: Vec<u64>,
    pub slot_tags: Vec<u32>,
    pub inline_offset_deltas: Vec<u32>,
    pub tx_account_refs: Vec<u32>,
    pub tx_multi_account_deltas: Vec<u32>,
    pub tx_status_bitmap: Vec<u8>,
    pub block_time_deltas: Vec<i64>,
    pub next_cursor: u64,
}

/// PDA inclusion scope for `getTransactionsForAddress`.
#[derive(Debug, Clone, PartialEq, Eq, SchemaWrite, SchemaRead)]
pub enum PdaScopeV1 {
    None,
    All,
    ByPrograms(Vec<Pubkey32>),
    ExplicitAccounts(Vec<Pubkey32>),
}

/// Binary `wincode` request for `getTransactionsForAddress`.
#[derive(Debug, Clone, PartialEq, Eq, SchemaWrite, SchemaRead)]
pub struct GetTransactionsForAddressRequestV1 {
    pub version: u8,
    pub flags: u8,
    pub pubkey: Pubkey32,
    pub pda_scope: PdaScopeV1,
    pub cursor: u64,
    pub until_cursor: u64,
    pub max_slots: u32,
    pub max_inline_offsets: u32,
}

/// Delta-encoded batched `getTransactions` request (sorted unique locators).
#[derive(Debug, Clone, PartialEq, Eq, SchemaWrite, SchemaRead)]
pub struct GetTransactionsRequestV1 {
    pub version: u8,
    pub flags: u8,
    pub base_slot: u64,
    pub slot_deltas_minus_1: Vec<u64>,
    pub slot_tags: Vec<u32>,
    pub inline_offset_deltas: Vec<u32>,
}

/// Scope hint for `getTransactionStatus` / `getMessageStatus`.
#[derive(Debug, Clone, PartialEq, Eq, SchemaWrite, SchemaRead)]
pub enum MessageStatusHintV1 {
    None,
    Slot(u64),
    SlotRange {
        start_slot: u64,
        span: u64,
    },
    RecentBlockhash([u8; 32]),
    /// Slot linked to the transaction's `recent_blockhash` (e.g. `context.slot` returned by
    /// `getLatestBlockhash`). Directly time-ordered: enables O(1) expiry & tip-ring checks
    /// without maintaining a 32-byte `blockhash -> slot` lookup table.
    RecentSlot(u64),
}

/// Binary `wincode` request for `getMessageStatus`.
#[derive(Debug, Clone, PartialEq, Eq, SchemaWrite, SchemaRead)]
pub struct GetMessageStatusRequestV1 {
    pub version: u8,
    pub flags: u8,
    pub message_hash: [u8; 32],
    pub hint: MessageStatusHintV1,
}

#[derive(Debug, Clone, PartialEq, Eq, SchemaWrite, SchemaRead)]
pub struct MessageOccurrenceV1 {
    pub locator: u64,
    pub commitment: u8,
    pub err_flag: u8,
    pub signature: Option<[u8; 64]>,
}

#[derive(Debug, Clone, PartialEq, Eq, SchemaWrite, SchemaRead)]
pub struct GetMessageStatusResponseV1 {
    pub version: u8,
    pub status: u8,
    pub context_slot: u64,
    pub occurrences: Vec<MessageOccurrenceV1>,
}

/// sRFC 19 aligned aliases for `getTransactionStatus` wire structs (wire-identical to V1).
pub type TransactionStatusHintV1 = MessageStatusHintV1;
pub type GetTransactionStatusRequestV1 = GetMessageStatusRequestV1;
pub type TransactionOccurrenceV1 = MessageOccurrenceV1;
pub type GetTransactionStatusResponseV1 = GetMessageStatusResponseV1;

#[derive(Debug, SchemaWrite)]
struct BorrowedMessageStatusResponseV1<'a> {
    version: u8,
    status: u8,
    context_slot: u64,
    occurrences: &'a [MessageOccurrenceV1],
}

/// Encode a [`GetMessageStatusResponseV1`] wire payload directly from a borrowed slice of
/// occurrences (e.g. a stack-inline `SmallVec`), producing byte-identical Wincode V1 output
/// without allocating an intermediate `Vec<MessageOccurrenceV1>`.
#[inline]
pub fn encode_message_status_response_slice(
    version: u8,
    status: u8,
    context_slot: u64,
    occurrences: &[MessageOccurrenceV1],
) -> io::Result<Vec<u8>> {
    let borrowed = BorrowedMessageStatusResponseV1 {
        version,
        status,
        context_slot,
        occurrences,
    };
    encode_wincode(&borrowed)
}

impl GetMessageStatusResponseV1 {
    /// True when this status response is permanently final and safe for immutable edge caching:
    /// either definitively expired or all returned occurrences are `COMMITMENT_FINALIZED`.
    #[inline]
    pub fn is_immutable(&self) -> bool {
        self.status == MSG_STATUS_EXPIRED
            || (!self.occurrences.is_empty()
                && self
                    .occurrences
                    .iter()
                    .all(|o| o.commitment == COMMITMENT_FINALIZED))
    }

    pub fn to_wincode_bytes(&self) -> io::Result<Vec<u8>> {
        encode_wincode(self)
    }

    pub fn from_wincode_bytes(bytes: &[u8]) -> io::Result<Self> {
        decode_wincode_bounded(bytes)
    }
}

/// First-class binary Wincode single-transaction payload (`GET /v1/block/:slot/:txIndex.bin`).
///
/// Carries canonical Solana wire message bytes + signatures (ready for direct Ed25519 verify or
/// sRFC #19 `BLAKE3("solana-tx-message-v1" || wire_message)` hashing) alongside the raw Compact V2
/// metadata slice and ONLY the pubkeys referenced inside that single transaction's metadata.
#[derive(Debug, Clone, PartialEq, Eq, SchemaWrite, SchemaRead)]
pub struct SingleTxBundleV1 {
    pub version: u8,
    pub flags: u8,
    pub slot: u64,
    pub block_time: Option<i64>,
    pub tx_index: u32,
    pub signatures: Vec<u8>,
    pub wire_message: Vec<u8>,
    pub metadata_bytes: Vec<u8>,
    pub metadata_pubkeys: Vec<(u32, Pubkey32)>,
}

impl SingleTxBundleV1 {
    pub fn to_wincode_bytes(&self) -> io::Result<Vec<u8>> {
        encode_wincode(self)
    }

    pub fn from_wincode_bytes(bytes: &[u8]) -> io::Result<Self> {
        decode_wincode_bounded(bytes)
    }
}

/// Result of checking a `recentBlockhash` against a rolling in-RAM 300-block window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecentBlockhashCheck {
    /// Blockhash is within Solana's active 150-block confirmation window (still valid).
    Valid { slot: u64, tip_slot: u64 },
    /// Blockhash is older than 150 rooted/finalized blocks (definitively expired for non-nonce txs).
    Expired {
        slot: Option<u64>,
        last_valid_slot: Option<u64>,
        tip_slot: u64,
    },
    /// Ring does not yet have >= 150 blocks loaded; caller must fail open (not expired).
    Unknown,
}

/// Compact (~12 KiB) rolling 300-blockhash window (`GET /v1/recent-blockhashes.bin`) enabling
/// O(1) RAM-only `recentBlockhash` validity checks for non-archive confirmation optimization.
#[derive(Debug, Clone, PartialEq, Eq, Default, SchemaWrite, SchemaRead)]
pub struct RecentBlockhashesV1 {
    pub version: u8,
    pub tip_slot: u64,
    /// Ascending `(slot, blockhash)` entries covering up to the latest `RECENT_BLOCKHASH_WINDOW`
    /// non-skipped blocks.
    pub entries: Vec<(u64, [u8; 32])>,
}

impl RecentBlockhashesV1 {
    pub fn new(tip_slot: u64, entries: Vec<(u64, [u8; 32])>) -> Self {
        Self {
            version: WIRE_VERSION_V1,
            tip_slot,
            entries,
        }
    }

    /// Check whether `blockhash` is valid or expired in L1-resident O(window) reverse scan (< 50 ns).
    pub fn check_blockhash(&self, blockhash: &[u8; 32]) -> RecentBlockhashCheck {
        let len = self.entries.len();
        if len == 0 {
            return RecentBlockhashCheck::Unknown;
        }
        let target_head = u64::from_ne_bytes(blockhash[0..8].try_into().unwrap());
        // Scan newest-first checking 8-byte prefix in a single register before full 32B compare.
        for (rev_age, &(slot, ref bh)) in self.entries.iter().rev().enumerate() {
            let head = u64::from_ne_bytes(bh[0..8].try_into().unwrap());
            if head == target_head && bh == blockhash {
                if rev_age < SOLANA_VALID_BLOCKHASH_AGE {
                    return RecentBlockhashCheck::Valid {
                        slot,
                        tip_slot: self.tip_slot,
                    };
                }
                let idx = len - 1 - rev_age;
                let last_valid_slot = self
                    .entries
                    .get(idx + SOLANA_VALID_BLOCKHASH_AGE)
                    .map(|&(s, _)| s);
                return RecentBlockhashCheck::Expired {
                    slot: Some(slot),
                    last_valid_slot,
                    tip_slot: self.tip_slot,
                };
            }
        }
        if len >= SOLANA_VALID_BLOCKHASH_AGE {
            RecentBlockhashCheck::Expired {
                slot: None,
                last_valid_slot: None,
                tip_slot: self.tip_slot,
            }
        } else {
            RecentBlockhashCheck::Unknown
        }
    }

    /// Oldest non-expired block slot in this window (`entries[len - 150].0`) once at least
    /// `SOLANA_VALID_BLOCKHASH_AGE` (150) non-skipped blocks are loaded.
    #[inline]
    pub fn oldest_valid_slot(&self) -> Option<u64> {
        let len = self.entries.len();
        if len >= SOLANA_VALID_BLOCKHASH_AGE {
            Some(self.entries[len - SOLANA_VALID_BLOCKHASH_AGE].0)
        } else {
            None
        }
    }

    /// Check whether a `recent_slot` (the slot linked to a transaction's `recent_blockhash`) is
    /// still inside Solana's active 150-non-skipped-block confirmation window or definitively
    /// expired. Runs in O(1) integer comparison with zero 32-byte blockhash table lookup.
    pub fn check_recent_slot(&self, recent_slot: u64) -> RecentBlockhashCheck {
        let len = self.entries.len();
        if len == 0 {
            return RecentBlockhashCheck::Unknown;
        }
        if let Some(valid_floor_slot) = self.oldest_valid_slot() {
            if recent_slot >= valid_floor_slot {
                return RecentBlockhashCheck::Valid {
                    slot: recent_slot,
                    tip_slot: self.tip_slot,
                };
            }
            // Definitively expired (< 150th-most-recent non-skipped block). If `recent_slot` is
            // still within the extended 300-block window, compute exact `last_valid_slot` via
            // branchless lower-bound search (compiles to `csel`/`cmov`).
            let last_valid_slot = if recent_slot >= self.entries[0].0 {
                let mut base = 0usize;
                let mut size = len;
                while size > 1 {
                    let half = size >> 1;
                    let mid = base + half;
                    base = if self.entries[mid].0 <= recent_slot {
                        mid
                    } else {
                        base
                    };
                    size -= half;
                }
                self.entries
                    .get(base + SOLANA_VALID_BLOCKHASH_AGE)
                    .map(|&(s, _)| s)
            } else {
                None
            };
            return RecentBlockhashCheck::Expired {
                slot: Some(recent_slot),
                last_valid_slot,
                tip_slot: self.tip_slot,
            };
        }
        // Under-filled ring (< 150 blocks loaded): a slot >= oldest loaded entry is known valid;
        // anything older must fail open (`Unknown`).
        if recent_slot >= self.entries[0].0 {
            RecentBlockhashCheck::Valid {
                slot: recent_slot,
                tip_slot: self.tip_slot,
            }
        } else {
            RecentBlockhashCheck::Unknown
        }
    }

    pub fn to_wincode_bytes(&self) -> io::Result<Vec<u8>> {
        encode_wincode(self)
    }

    pub fn from_wincode_bytes(bytes: &[u8]) -> io::Result<Self> {
        decode_wincode_bounded(bytes)
    }
}

/// Serialize any v1 `wincode` wire struct using canonical minimal LEB128.
pub fn encode_wincode<T>(value: &T) -> io::Result<Vec<u8>>
where
    T: wincode::SchemaWrite<blockzilla_primitives::WincodeLeb128Config, Src = T>,
{
    wincode::config::serialize(value, wincode_leb128_config())
        .map_err(|e| io::Error::other(format!("wincode serialize failed: {e}")))
}

/// Serialize any v1 `wincode` wire struct into a reusable byte buffer (cleared first).
pub fn encode_wincode_into<T>(value: &T, out: &mut Vec<u8>) -> io::Result<()>
where
    T: wincode::SchemaWrite<blockzilla_primitives::WincodeLeb128Config, Src = T>,
{
    out.clear();
    wincode::config::serialize_into(out, value, wincode_leb128_config())
        .map_err(|e| io::Error::other(format!("wincode serialize failed: {e}")))
}

/// Deserialize any v1 `wincode` wire struct with strict minimal LEB128 and allocation cap.
pub fn decode_wincode_bounded<T>(bytes: &[u8]) -> io::Result<T>
where
    T: for<'de> wincode::SchemaRead<
            'de,
            blockzilla_primitives::BoundedWincodeLeb128Config<MAX_RPC_WINCODE_BYTES>,
            Dst = T,
        >,
{
    if bytes.len() > MAX_RPC_WINCODE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "wincode payload {} bytes exceeds max {}",
                bytes.len(),
                MAX_RPC_WINCODE_BYTES
            ),
        ));
    }
    wincode::config::deserialize_exact(
        bytes,
        bounded_wincode_leb128_config::<MAX_RPC_WINCODE_BYTES>(),
    )
    .map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("wincode decode failed: {e}"),
        )
    })
}

/// Decoded single transaction inside a decoded `AddressTxPageV1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedTxEntry {
    pub locator: TxLocator,
    pub err: Option<bool>,
    pub account_indices: Vec<u32>,
}

/// Decoded slot entry from `AddressTxPageV1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedSlotHits {
    Single(DecodedTxEntry),
    Inline(Vec<DecodedTxEntry>),
    Summary { count: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedSlotEntry {
    pub slot: u64,
    pub block_time: Option<i64>,
    pub hits: DecodedSlotHits,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedAddressTxPage {
    pub descending: bool,
    pub has_more: bool,
    pub programs: Vec<Pubkey32>,
    pub related_accounts: Vec<RelatedAccountV1>,
    pub slots: Vec<DecodedSlotEntry>,
    pub next_cursor: Option<TxLocator>,
}

#[inline]
pub(crate) fn predicted_block_time_delta_secs(signed_slot_delta: i64) -> i64 {
    signed_slot_delta.saturating_mul(400) / 1000
}

impl AddressTxPageV1 {
    pub fn empty(descending: bool) -> Self {
        Self {
            version: WIRE_VERSION_V1,
            flags: if descending { FLAG_DESCENDING } else { 0 },
            programs: Vec::new(),
            related_accounts: Vec::new(),
            base_slot: 0,
            slot_deltas_minus_1: Vec::new(),
            slot_tags: Vec::new(),
            inline_offset_deltas: Vec::new(),
            tx_account_refs: Vec::new(),
            tx_multi_account_deltas: Vec::new(),
            tx_status_bitmap: Vec::new(),
            block_time_deltas: Vec::new(),
            next_cursor: 0,
        }
    }

    pub fn to_wincode_bytes(&self) -> io::Result<Vec<u8>> {
        self.validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        encode_wincode(self)
    }

    pub fn to_wincode_bytes_into(&self, out: &mut Vec<u8>) -> io::Result<()> {
        self.validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        encode_wincode_into(self, out)
    }

    pub fn from_wincode_bytes(bytes: &[u8]) -> io::Result<Self> {
        let page: Self = decode_wincode_bounded(bytes)?;
        page.validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(page)
    }

    /// Zero-allocation fail-closed validation of all structural & semantic invariants.
    pub fn validate(&self) -> Result<(), String> {
        if self.version != WIRE_VERSION_V1 {
            return Err(format!(
                "unsupported AddressTxPageV1 version {}",
                self.version
            ));
        }
        if (self.flags & !ALLOWED_PAGE_FLAGS) != 0 {
            return Err(format!(
                "reserved AddressTxPageV1 flags set: 0x{:02x}",
                self.flags
            ));
        }

        let descending = (self.flags & FLAG_DESCENDING) != 0;
        let has_more = (self.flags & FLAG_HAS_MORE) != 0;
        let has_status = (self.flags & FLAG_HAS_STATUS_BITMAP) != 0;
        let has_block_times = (self.flags & FLAG_HAS_BLOCK_TIMES) != 0;
        let has_related = (self.flags & FLAG_HAS_RELATED_ACCOUNTS) != 0;

        if !has_more && self.next_cursor != 0 {
            return Err("next_cursor must be 0 when FLAG_HAS_MORE is unset".to_owned());
        }
        if has_more {
            let loc = TxLocator(self.next_cursor);
            if TxLocator::try_new(loc.slot(), loc.tx_index()).is_none() {
                return Err("next_cursor out of TxLocator range".to_owned());
            }
        }

        if !has_related {
            if !self.programs.is_empty()
                || !self.related_accounts.is_empty()
                || !self.tx_account_refs.is_empty()
                || !self.tx_multi_account_deltas.is_empty()
            {
                return Err(
                    "related-account fields must be empty when FLAG_HAS_RELATED_ACCOUNTS is unset"
                        .to_owned(),
                );
            }
        } else {
            for ra in &self.related_accounts {
                if (ra.owner_program_idx as usize) >= self.programs.len() {
                    return Err(format!(
                        "related account owner_program_idx {} out of bounds (programs.len={})",
                        ra.owner_program_idx,
                        self.programs.len()
                    ));
                }
            }
        }

        if self.slot_tags.is_empty() {
            if self.base_slot != 0
                || !self.slot_deltas_minus_1.is_empty()
                || !self.inline_offset_deltas.is_empty()
                || !self.programs.is_empty()
                || !self.related_accounts.is_empty()
                || !self.tx_account_refs.is_empty()
                || !self.tx_multi_account_deltas.is_empty()
                || !self.tx_status_bitmap.is_empty()
                || !self.block_time_deltas.is_empty()
            {
                return Err("non-empty auxiliary columns on empty AddressTxPageV1".to_owned());
            }
            return Ok(());
        }

        if self.base_slot > TxLocator::SLOT_MAX {
            return Err(format!("base_slot {} exceeds SLOT_MAX", self.base_slot));
        }
        if self.slot_deltas_minus_1.len() != self.slot_tags.len() - 1 {
            return Err(format!(
                "slot_deltas_minus_1 len {} != slot_tags len - 1 ({})",
                self.slot_deltas_minus_1.len(),
                self.slot_tags.len() - 1
            ));
        }
        if has_block_times {
            if self.block_time_deltas.len() != self.slot_tags.len() {
                return Err(format!(
                    "block_time_deltas len {} != slot_tags len {}",
                    self.block_time_deltas.len(),
                    self.slot_tags.len()
                ));
            }
        } else if !self.block_time_deltas.is_empty() {
            return Err(
                "block_time_deltas must be empty when FLAG_HAS_BLOCK_TIMES is unset".to_owned(),
            );
        }

        let max_account_idx = self.related_accounts.len() as u32;
        let mut cur_slot = self.base_slot;
        let mut cur_block_time = 0i64;
        let mut inline_pos = 0usize;
        let mut tx_pos = 0usize;
        let mut multi_pos = 0usize;

        for (slot_i, &raw_tag) in self.slot_tags.iter().enumerate() {
            let signed_slot_delta: i64 = if slot_i == 0 {
                0
            } else {
                let step = self.slot_deltas_minus_1[slot_i - 1]
                    .checked_add(1)
                    .ok_or_else(|| "slot delta overflow".to_owned())?;
                if descending {
                    cur_slot = cur_slot
                        .checked_sub(step)
                        .ok_or_else(|| "descending slot underflow".to_owned())?;
                    -i64::try_from(step).map_err(|_| "slot delta exceeds i64".to_owned())?
                } else {
                    cur_slot = cur_slot
                        .checked_add(step)
                        .ok_or_else(|| "ascending slot overflow".to_owned())?;
                    if cur_slot > TxLocator::SLOT_MAX {
                        return Err(format!("reconstructed slot {cur_slot} exceeds SLOT_MAX"));
                    }
                    i64::try_from(step).map_err(|_| "slot delta exceeds i64".to_owned())?
                }
            };

            if has_block_times {
                if slot_i == 0 {
                    cur_block_time = self.block_time_deltas[0];
                } else {
                    let predicted = predicted_block_time_delta_secs(signed_slot_delta);
                    cur_block_time = cur_block_time
                        .checked_add(predicted)
                        .and_then(|v| v.checked_add(self.block_time_deltas[slot_i]))
                        .ok_or_else(|| "block_time reconstruction overflow".to_owned())?;
                }
            }

            match SlotTag::decode(raw_tag)? {
                SlotTag::Single(tx_index) => {
                    if TxLocator::try_new(cur_slot, tx_index).is_none() {
                        return Err("Single locator out of range".to_owned());
                    }
                    tx_pos += 1;
                }
                SlotTag::Summary(_) => {}
                SlotTag::Inline(count) => {
                    let count_usize = count as usize;
                    if inline_pos + count_usize > self.inline_offset_deltas.len() {
                        return Err("inline_offset_deltas truncated".to_owned());
                    }
                    let first_off = self.inline_offset_deltas[inline_pos];
                    if first_off > TxLocator::TX_INDEX_MAX {
                        return Err(format!("inline tx_index {first_off} exceeds TX_INDEX_MAX"));
                    }
                    let mut prev_off = first_off;
                    for &d in &self.inline_offset_deltas[inline_pos + 1..inline_pos + count_usize] {
                        let next = prev_off
                            .checked_add(d)
                            .and_then(|v| v.checked_add(1))
                            .ok_or_else(|| "inline offset delta overflow".to_owned())?;
                        if next > TxLocator::TX_INDEX_MAX {
                            return Err(format!("inline tx_index {next} exceeds TX_INDEX_MAX"));
                        }
                        prev_off = next;
                    }
                    inline_pos += count_usize;
                    tx_pos += count_usize;
                }
            }
        }

        if inline_pos != self.inline_offset_deltas.len() {
            return Err(format!(
                "trailing inline_offset_deltas: consumed {inline_pos}, len {}",
                self.inline_offset_deltas.len()
            ));
        }

        if has_related {
            if self.tx_account_refs.len() != tx_pos {
                return Err(format!(
                    "tx_account_refs len {} != emitted_tx_count {tx_pos}",
                    self.tx_account_refs.len()
                ));
            }
            for &raw_ref in &self.tx_account_refs {
                match TxAccountRefTag::decode(raw_ref)? {
                    TxAccountRefTag::Single(idx) => {
                        if idx > max_account_idx {
                            return Err(format!(
                                "tx_account_refs Single idx {idx} > max {max_account_idx}"
                            ));
                        }
                    }
                    TxAccountRefTag::WalletAndPda(pda_idx) => {
                        if pda_idx > max_account_idx {
                            return Err(format!(
                                "tx_account_refs WalletAndPda idx {pda_idx} > max {max_account_idx}"
                            ));
                        }
                    }
                    TxAccountRefTag::Multi(count) => {
                        let count_usize = count as usize;
                        if multi_pos + count_usize > self.tx_multi_account_deltas.len() {
                            return Err("tx_multi_account_deltas truncated".to_owned());
                        }
                        let first = self.tx_multi_account_deltas[multi_pos];
                        if first > max_account_idx {
                            return Err(format!(
                                "tx_multi_account_deltas idx {first} > max {max_account_idx}"
                            ));
                        }
                        let mut prev = first;
                        for &d in
                            &self.tx_multi_account_deltas[multi_pos + 1..multi_pos + count_usize]
                        {
                            let next = prev
                                .checked_add(d)
                                .and_then(|v| v.checked_add(1))
                                .ok_or_else(|| "tx_multi_account_deltas overflow".to_owned())?;
                            if next > max_account_idx {
                                return Err(format!(
                                    "tx_multi_account_deltas idx {next} > max {max_account_idx}"
                                ));
                            }
                            prev = next;
                        }
                        multi_pos += count_usize;
                    }
                }
            }
            if multi_pos != self.tx_multi_account_deltas.len() {
                return Err(format!(
                    "trailing tx_multi_account_deltas: consumed {multi_pos}, len {}",
                    self.tx_multi_account_deltas.len()
                ));
            }
        }

        if has_status {
            let expected_bytes = tx_pos.div_ceil(8);
            if self.tx_status_bitmap.len() != expected_bytes {
                return Err(format!(
                    "tx_status_bitmap len {} != expected {expected_bytes}",
                    self.tx_status_bitmap.len()
                ));
            }
            let rem_bits = tx_pos % 8;
            if rem_bits != 0 {
                let last = self.tx_status_bitmap[expected_bytes - 1];
                let unused_mask = !((1u8 << rem_bits) - 1);
                if (last & unused_mask) != 0 {
                    return Err("tx_status_bitmap has non-zero trailing padding bits".to_owned());
                }
            }
        } else if !self.tx_status_bitmap.is_empty() {
            return Err(
                "tx_status_bitmap must be empty when FLAG_HAS_STATUS_BITMAP is unset".to_owned(),
            );
        }

        Ok(())
    }

    /// Direct zero-intermediate decode of a single-account `AddressTxPageV1` (e.g. a `BZAX01`
    /// skip block without `Summary` slots) straight into caller's reusable posting buffer.
    pub fn decode_postings_into(
        &self,
        out: &mut Vec<crate::bzax_range::AccountTxPosting>,
    ) -> Result<(), String> {
        self.validate()?;
        if self.slot_tags.is_empty() {
            return Ok(());
        }
        let descending = (self.flags & FLAG_DESCENDING) != 0;
        let has_status = (self.flags & FLAG_HAS_STATUS_BITMAP) != 0;
        let has_block_times = (self.flags & FLAG_HAS_BLOCK_TIMES) != 0;

        let mut cur_slot = self.base_slot;
        let mut cur_block_time = 0i64;
        let mut inline_pos = 0usize;
        let mut tx_pos = 0usize;

        for (slot_i, &raw_tag) in self.slot_tags.iter().enumerate() {
            let signed_slot_delta: i64 = if slot_i == 0 {
                0
            } else {
                let step = self.slot_deltas_minus_1[slot_i - 1] + 1;
                if descending {
                    cur_slot -= step;
                    -(step as i64)
                } else {
                    cur_slot += step;
                    step as i64
                }
            };
            let block_time = if has_block_times {
                if slot_i == 0 {
                    cur_block_time = self.block_time_deltas[0];
                } else {
                    cur_block_time = cur_block_time
                        + predicted_block_time_delta_secs(signed_slot_delta)
                        + self.block_time_deltas[slot_i];
                }
                Some(cur_block_time)
            } else {
                None
            };

            match SlotTag::decode(raw_tag)? {
                SlotTag::Single(tx_index) => {
                    let err = has_status
                        && ((self.tx_status_bitmap[tx_pos / 8] & (1u8 << (tx_pos % 8))) != 0);
                    tx_pos += 1;
                    out.push(crate::bzax_range::AccountTxPosting {
                        locator: TxLocator(
                            (cur_slot << TxLocator::TX_INDEX_BITS) | u64::from(tx_index),
                        ),
                        err,
                        block_time,
                    });
                }
                SlotTag::Inline(count) => {
                    let count_usize = count as usize;
                    let first_off = self.inline_offset_deltas[inline_pos];
                    let mut prev_off = first_off;
                    for j in 0..count_usize {
                        let tx_index = if j == 0 {
                            first_off
                        } else {
                            let next = prev_off + self.inline_offset_deltas[inline_pos + j] + 1;
                            prev_off = next;
                            next
                        };
                        let err = has_status
                            && ((self.tx_status_bitmap[tx_pos / 8] & (1u8 << (tx_pos % 8))) != 0);
                        tx_pos += 1;
                        out.push(crate::bzax_range::AccountTxPosting {
                            locator: TxLocator(
                                (cur_slot << TxLocator::TX_INDEX_BITS) | u64::from(tx_index),
                            ),
                            err,
                            block_time,
                        });
                    }
                    inline_pos += count_usize;
                }
                SlotTag::Summary { .. } => {
                    return Err("unexpected Summary block in BZAX01 shard".to_owned());
                }
            }
        }
        Ok(())
    }

    /// Build an ascending single-account `AddressTxPageV1` directly from strictly ascending
    /// `(TxLocator, err, block_time)` entries without allocating intermediate `BTreeMap`s or `PageTxInput`s.
    pub fn from_sorted_single_account_postings(
        entries: &[(TxLocator, bool, Option<i64>)],
        include_status_bitmap: bool,
        include_block_times: bool,
    ) -> Result<Self, String> {
        if entries.is_empty() {
            return Ok(Self::empty(false));
        }

        // First quick pass: count distinct slots so every Vec is allocated once at exact size.
        let mut slot_count = 1usize;
        let mut prev_s = entries[0].0.slot();
        for &(loc, _, _) in &entries[1..] {
            let s = loc.slot();
            if s != prev_s {
                slot_count += 1;
                prev_s = s;
            }
        }

        let base_slot = entries[0].0.slot();
        let mut slot_deltas_minus_1 = Vec::with_capacity(slot_count.saturating_sub(1));
        let mut slot_tags = Vec::with_capacity(slot_count);
        let mut inline_offset_deltas = Vec::with_capacity(entries.len().saturating_sub(slot_count));
        let mut tx_status_bitmap = if include_status_bitmap {
            vec![0u8; entries.len().div_ceil(8)]
        } else {
            Vec::new()
        };
        let mut block_time_deltas = if include_block_times {
            Vec::with_capacity(slot_count)
        } else {
            Vec::new()
        };

        let mut prev_slot = base_slot;
        let mut prev_bt = 0i64;
        let mut bit_idx = 0usize;
        let mut pos = 0usize;
        let mut slot_i = 0usize;

        while pos < entries.len() {
            let slot = entries[pos].0.slot();
            let mut end = pos + 1;
            let mut bt_opt = entries[pos].2;
            while end < entries.len() && entries[end].0.slot() == slot {
                if bt_opt.is_none() {
                    bt_opt = entries[end].2;
                }
                end += 1;
            }

            let signed_delta: i64 = if slot_i == 0 {
                0
            } else {
                let diff = slot
                    .checked_sub(prev_slot)
                    .filter(|&d| d > 0)
                    .ok_or_else(|| "postings must be strictly ascending by slot".to_owned())?;
                slot_deltas_minus_1.push(diff - 1);
                i64::try_from(diff).map_err(|_| "slot delta exceeds i64".to_owned())?
            };
            prev_slot = slot;

            if include_block_times {
                let bt = bt_opt.unwrap_or_else(|| {
                    if slot_i == 0 {
                        0
                    } else {
                        prev_bt.saturating_add(predicted_block_time_delta_secs(signed_delta))
                    }
                });
                if slot_i == 0 {
                    block_time_deltas.push(bt);
                } else {
                    block_time_deltas
                        .push((bt - prev_bt) - predicted_block_time_delta_secs(signed_delta));
                }
                prev_bt = bt;
            }

            let count = end - pos;
            if count == 1 {
                let (loc, err, _) = entries[pos];
                slot_tags.push(SlotTag::Single(loc.tx_index()).encode()?);
                if include_status_bitmap && err {
                    tx_status_bitmap[bit_idx / 8] |= 1u8 << (bit_idx % 8);
                }
                bit_idx += 1;
            } else {
                let count_u32 =
                    u32::try_from(count).map_err(|_| "slot tx count overflow".to_owned())?;
                slot_tags.push(SlotTag::Inline(count_u32).encode()?);
                let mut prev_off = 0u32;
                for (j, &(loc, err, _)) in entries[pos..end].iter().enumerate() {
                    let off = loc.tx_index();
                    if j == 0 {
                        inline_offset_deltas.push(off);
                    } else {
                        inline_offset_deltas.push(
                            off.checked_sub(prev_off)
                                .and_then(|d| d.checked_sub(1))
                                .ok_or_else(|| {
                                    "postings must be strictly ascending within slot".to_owned()
                                })?,
                        );
                    }
                    prev_off = off;
                    if include_status_bitmap && err {
                        tx_status_bitmap[bit_idx / 8] |= 1u8 << (bit_idx % 8);
                    }
                    bit_idx += 1;
                }
            }

            pos = end;
            slot_i += 1;
        }

        let mut flags = 0u8;
        if include_status_bitmap {
            flags |= FLAG_HAS_STATUS_BITMAP;
        }
        if include_block_times {
            flags |= FLAG_HAS_BLOCK_TIMES;
        }
        let page = Self {
            version: WIRE_VERSION_V1,
            flags,
            programs: Vec::new(),
            related_accounts: Vec::new(),
            base_slot,
            slot_deltas_minus_1,
            slot_tags,
            inline_offset_deltas,
            tx_account_refs: Vec::new(),
            tx_multi_account_deltas: Vec::new(),
            tx_status_bitmap,
            block_time_deltas,
            next_cursor: 0,
        };
        debug_assert!(page.validate().is_ok());
        Ok(page)
    }

    /// Fail-closed decode of the columnar `AddressTxPageV1` into structured slots & txs.
    pub fn decode_entries(&self) -> Result<DecodedAddressTxPage, String> {
        if self.version != WIRE_VERSION_V1 {
            return Err(format!(
                "unsupported AddressTxPageV1 version {}",
                self.version
            ));
        }
        if (self.flags & !ALLOWED_PAGE_FLAGS) != 0 {
            return Err(format!(
                "reserved AddressTxPageV1 flags set: 0x{:02x}",
                self.flags
            ));
        }

        let descending = (self.flags & FLAG_DESCENDING) != 0;
        let has_more = (self.flags & FLAG_HAS_MORE) != 0;
        let has_status = (self.flags & FLAG_HAS_STATUS_BITMAP) != 0;
        let has_block_times = (self.flags & FLAG_HAS_BLOCK_TIMES) != 0;
        let has_related = (self.flags & FLAG_HAS_RELATED_ACCOUNTS) != 0;

        if !has_more && self.next_cursor != 0 {
            return Err("next_cursor must be 0 when FLAG_HAS_MORE is unset".to_owned());
        }
        let next_cursor = if has_more {
            let loc = TxLocator(self.next_cursor);
            if TxLocator::try_new(loc.slot(), loc.tx_index()).is_none() {
                return Err("next_cursor out of TxLocator range".to_owned());
            }
            Some(loc)
        } else {
            None
        };

        if !has_related {
            if !self.programs.is_empty()
                || !self.related_accounts.is_empty()
                || !self.tx_account_refs.is_empty()
                || !self.tx_multi_account_deltas.is_empty()
            {
                return Err(
                    "related-account fields must be empty when FLAG_HAS_RELATED_ACCOUNTS is unset"
                        .to_owned(),
                );
            }
        } else {
            for ra in &self.related_accounts {
                if (ra.owner_program_idx as usize) >= self.programs.len() {
                    return Err(format!(
                        "related account owner_program_idx {} out of bounds (programs.len={})",
                        ra.owner_program_idx,
                        self.programs.len()
                    ));
                }
            }
        }

        if self.slot_tags.is_empty() {
            if self.base_slot != 0
                || !self.slot_deltas_minus_1.is_empty()
                || !self.inline_offset_deltas.is_empty()
                || !self.programs.is_empty()
                || !self.related_accounts.is_empty()
                || !self.tx_account_refs.is_empty()
                || !self.tx_multi_account_deltas.is_empty()
                || !self.tx_status_bitmap.is_empty()
                || !self.block_time_deltas.is_empty()
            {
                return Err("non-empty auxiliary columns on empty AddressTxPageV1".to_owned());
            }
            return Ok(DecodedAddressTxPage {
                descending,
                has_more,
                programs: Vec::new(),
                related_accounts: Vec::new(),
                slots: Vec::new(),
                next_cursor,
            });
        }

        if self.base_slot > TxLocator::SLOT_MAX {
            return Err(format!("base_slot {} exceeds SLOT_MAX", self.base_slot));
        }
        if self.slot_deltas_minus_1.len() != self.slot_tags.len() - 1 {
            return Err(format!(
                "slot_deltas_minus_1 len {} != slot_tags len - 1 ({})",
                self.slot_deltas_minus_1.len(),
                self.slot_tags.len() - 1
            ));
        }
        if has_block_times {
            if self.block_time_deltas.len() != self.slot_tags.len() {
                return Err(format!(
                    "block_time_deltas len {} != slot_tags len {}",
                    self.block_time_deltas.len(),
                    self.slot_tags.len()
                ));
            }
        } else if !self.block_time_deltas.is_empty() {
            return Err(
                "block_time_deltas must be empty when FLAG_HAS_BLOCK_TIMES is unset".to_owned(),
            );
        }

        let max_account_idx = self.related_accounts.len() as u32;
        let mut slots = Vec::with_capacity(self.slot_tags.len());
        let mut cur_slot = self.base_slot;
        let mut cur_block_time = 0i64;
        let mut inline_pos = 0usize;
        let mut tx_pos = 0usize;
        let mut multi_pos = 0usize;

        let decode_account_ref =
            |tx_idx_in_page: usize, multi_cursor: &mut usize| -> Result<Vec<u32>, String> {
                if !has_related {
                    return Ok(Vec::new());
                }
                let &raw_ref = self
                    .tx_account_refs
                    .get(tx_idx_in_page)
                    .ok_or_else(|| format!("tx_account_refs truncated at tx {tx_idx_in_page}"))?;
                match TxAccountRefTag::decode(raw_ref)? {
                    TxAccountRefTag::Single(idx) => {
                        if idx > max_account_idx {
                            return Err(format!(
                                "tx_account_refs Single idx {idx} > max {max_account_idx}"
                            ));
                        }
                        Ok(vec![idx])
                    }
                    TxAccountRefTag::WalletAndPda(pda_idx) => {
                        if pda_idx > max_account_idx {
                            return Err(format!(
                                "tx_account_refs WalletAndPda idx {pda_idx} > max {max_account_idx}"
                            ));
                        }
                        Ok(vec![0, pda_idx])
                    }
                    TxAccountRefTag::Multi(count) => {
                        let count_usize = count as usize;
                        if *multi_cursor + count_usize > self.tx_multi_account_deltas.len() {
                            return Err("tx_multi_account_deltas truncated".to_owned());
                        }
                        let mut out = Vec::with_capacity(count_usize);
                        let first = self.tx_multi_account_deltas[*multi_cursor];
                        if first > max_account_idx {
                            return Err(format!(
                                "tx_multi_account_deltas idx {first} > max {max_account_idx}"
                            ));
                        }
                        out.push(first);
                        let mut prev = first;
                        for d in &self.tx_multi_account_deltas
                            [*multi_cursor + 1..*multi_cursor + count_usize]
                        {
                            let next = prev
                                .checked_add(*d)
                                .and_then(|v| v.checked_add(1))
                                .ok_or_else(|| "tx_multi_account_deltas overflow".to_owned())?;
                            if next > max_account_idx {
                                return Err(format!(
                                    "tx_multi_account_deltas idx {next} > max {max_account_idx}"
                                ));
                            }
                            out.push(next);
                            prev = next;
                        }
                        *multi_cursor += count_usize;
                        Ok(out)
                    }
                }
            };

        let status_bit = |tx_idx_in_page: usize| -> Result<Option<bool>, String> {
            if !has_status {
                return Ok(None);
            }
            let byte = self
                .tx_status_bitmap
                .get(tx_idx_in_page / 8)
                .ok_or_else(|| "tx_status_bitmap truncated".to_owned())?;
            Ok(Some((byte & (1u8 << (tx_idx_in_page % 8))) != 0))
        };

        for (slot_i, &raw_tag) in self.slot_tags.iter().enumerate() {
            let signed_slot_delta: i64 = if slot_i == 0 {
                0
            } else {
                let step = self.slot_deltas_minus_1[slot_i - 1]
                    .checked_add(1)
                    .ok_or_else(|| "slot delta overflow".to_owned())?;
                if descending {
                    cur_slot = cur_slot
                        .checked_sub(step)
                        .ok_or_else(|| "descending slot underflow".to_owned())?;
                    -i64::try_from(step).map_err(|_| "slot delta exceeds i64".to_owned())?
                } else {
                    cur_slot = cur_slot
                        .checked_add(step)
                        .ok_or_else(|| "ascending slot overflow".to_owned())?;
                    if cur_slot > TxLocator::SLOT_MAX {
                        return Err(format!("reconstructed slot {cur_slot} exceeds SLOT_MAX"));
                    }
                    i64::try_from(step).map_err(|_| "slot delta exceeds i64".to_owned())?
                }
            };

            let block_time = if has_block_times {
                if slot_i == 0 {
                    cur_block_time = self.block_time_deltas[0];
                } else {
                    let predicted = predicted_block_time_delta_secs(signed_slot_delta);
                    cur_block_time = cur_block_time
                        .checked_add(predicted)
                        .and_then(|v| v.checked_add(self.block_time_deltas[slot_i]))
                        .ok_or_else(|| "block_time reconstruction overflow".to_owned())?;
                }
                Some(cur_block_time)
            } else {
                None
            };

            let tag = SlotTag::decode(raw_tag)?;
            let hits = match tag {
                SlotTag::Single(tx_index) => {
                    let loc = TxLocator::try_new(cur_slot, tx_index)
                        .ok_or_else(|| "Single locator out of range".to_owned())?;
                    let err = status_bit(tx_pos)?;
                    let account_indices = decode_account_ref(tx_pos, &mut multi_pos)?;
                    tx_pos += 1;
                    DecodedSlotHits::Single(DecodedTxEntry {
                        locator: loc,
                        err,
                        account_indices,
                    })
                }
                SlotTag::Summary(count) => DecodedSlotHits::Summary { count },
                SlotTag::Inline(count) => {
                    let count_usize = count as usize;
                    if inline_pos + count_usize > self.inline_offset_deltas.len() {
                        return Err("inline_offset_deltas truncated".to_owned());
                    }
                    let mut entries = Vec::with_capacity(count_usize);
                    let first_off = self.inline_offset_deltas[inline_pos];
                    if first_off > TxLocator::TX_INDEX_MAX {
                        return Err(format!("inline tx_index {first_off} exceeds TX_INDEX_MAX"));
                    }
                    let mut prev_off = first_off;
                    for j in 0..count_usize {
                        let tx_index = if j == 0 {
                            first_off
                        } else {
                            let d = self.inline_offset_deltas[inline_pos + j];
                            let next = prev_off
                                .checked_add(d)
                                .and_then(|v| v.checked_add(1))
                                .ok_or_else(|| "inline offset delta overflow".to_owned())?;
                            if next > TxLocator::TX_INDEX_MAX {
                                return Err(format!("inline tx_index {next} exceeds TX_INDEX_MAX"));
                            }
                            prev_off = next;
                            next
                        };
                        let loc = TxLocator::try_new(cur_slot, tx_index)
                            .ok_or_else(|| "Inline locator out of range".to_owned())?;
                        let err = status_bit(tx_pos)?;
                        let account_indices = decode_account_ref(tx_pos, &mut multi_pos)?;
                        tx_pos += 1;
                        entries.push(DecodedTxEntry {
                            locator: loc,
                            err,
                            account_indices,
                        });
                    }
                    inline_pos += count_usize;
                    DecodedSlotHits::Inline(entries)
                }
            };

            slots.push(DecodedSlotEntry {
                slot: cur_slot,
                block_time,
                hits,
            });
        }

        if inline_pos != self.inline_offset_deltas.len() {
            return Err(format!(
                "trailing inline_offset_deltas: consumed {inline_pos}, len {}",
                self.inline_offset_deltas.len()
            ));
        }
        if has_related {
            if self.tx_account_refs.len() != tx_pos {
                return Err(format!(
                    "tx_account_refs len {} != emitted_tx_count {tx_pos}",
                    self.tx_account_refs.len()
                ));
            }
            if multi_pos != self.tx_multi_account_deltas.len() {
                return Err(format!(
                    "trailing tx_multi_account_deltas: consumed {multi_pos}, len {}",
                    self.tx_multi_account_deltas.len()
                ));
            }
        }
        if has_status {
            let expected_bytes = tx_pos.div_ceil(8);
            if self.tx_status_bitmap.len() != expected_bytes {
                return Err(format!(
                    "tx_status_bitmap len {} != expected {expected_bytes}",
                    self.tx_status_bitmap.len()
                ));
            }
            let rem_bits = tx_pos % 8;
            if rem_bits != 0 {
                let last = self.tx_status_bitmap[expected_bytes - 1];
                let unused_mask = !((1u8 << rem_bits) - 1);
                if (last & unused_mask) != 0 {
                    return Err("tx_status_bitmap has non-zero trailing padding bits".to_owned());
                }
            }
        } else if !self.tx_status_bitmap.is_empty() {
            return Err(
                "tx_status_bitmap must be empty when FLAG_HAS_STATUS_BITMAP is unset".to_owned(),
            );
        }

        Ok(DecodedAddressTxPage {
            descending,
            has_more,
            programs: self.programs.clone(),
            related_accounts: self.related_accounts.clone(),
            slots,
            next_cursor,
        })
    }

    /// Render the canonical JSON compatibility representation (Spec Section 7) directly from
    /// columnar arrays with zero intermediate `DecodedAddressTxPage` allocation or cloning.
    pub fn to_json_value(&self) -> Result<Value, String> {
        self.validate()?;
        let descending = (self.flags & FLAG_DESCENDING) != 0;
        let has_more = (self.flags & FLAG_HAS_MORE) != 0;
        let has_status = (self.flags & FLAG_HAS_STATUS_BITMAP) != 0;
        let has_block_times = (self.flags & FLAG_HAS_BLOCK_TIMES) != 0;
        let has_related = (self.flags & FLAG_HAS_RELATED_ACCOUNTS) != 0;

        let mut obj = serde_json::Map::with_capacity(11);
        obj.insert("version".into(), Value::from(self.version));
        obj.insert(
            "direction".into(),
            Value::String(if descending { "desc" } else { "asc" }.to_owned()),
        );
        if has_related {
            let mut programs_json = Vec::with_capacity(self.programs.len());
            for p in &self.programs {
                programs_json.push(Value::String(format_pubkey_bs58(p)));
            }
            let mut related_json = Vec::with_capacity(self.related_accounts.len());
            for ra in &self.related_accounts {
                let mut rm = serde_json::Map::with_capacity(3);
                rm.insert(
                    "address".into(),
                    Value::String(format_pubkey_bs58(&ra.address)),
                );
                rm.insert("programIdx".into(), Value::from(ra.owner_program_idx));
                rm.insert(
                    "kind".into(),
                    Value::String(relation_kind_name(ra.relation_kind).to_owned()),
                );
                related_json.push(Value::Object(rm));
            }
            obj.insert("programs".into(), Value::Array(programs_json));
            obj.insert("relatedAccounts".into(), Value::Array(related_json));
        }

        obj.insert("baseSlot".into(), Value::from(self.base_slot));
        let mut slots_json = Vec::with_capacity(self.slot_tags.len());
        let mut tx_accounts_json = if has_related {
            Vec::with_capacity(self.tx_account_refs.len())
        } else {
            Vec::new()
        };
        let mut block_times_json = if has_block_times {
            Vec::with_capacity(self.slot_tags.len())
        } else {
            Vec::new()
        };

        let mut cur_block_time = 0i64;
        let mut inline_pos = 0usize;
        let mut tx_pos = 0usize;
        let mut multi_pos = 0usize;

        let push_tx_acct = |raw_ref: u32,
                            multi_cursor: &mut usize,
                            multi_deltas: &[u32],
                            out: &mut Vec<Value>|
         -> Result<(), String> {
            match TxAccountRefTag::decode(raw_ref)? {
                TxAccountRefTag::Single(idx) => out.push(Value::from(idx)),
                TxAccountRefTag::WalletAndPda(pda_idx) => {
                    out.push(Value::Array(vec![Value::from(0u32), Value::from(pda_idx)]));
                }
                TxAccountRefTag::Multi(count) => {
                    let count_usize = count as usize;
                    let mut arr = Vec::with_capacity(count_usize);
                    let mut prev = multi_deltas[*multi_cursor];
                    arr.push(Value::from(prev));
                    for &d in &multi_deltas[*multi_cursor + 1..*multi_cursor + count_usize] {
                        prev = prev + d + 1;
                        arr.push(Value::from(prev));
                    }
                    *multi_cursor += count_usize;
                    out.push(Value::Array(arr));
                }
            }
            Ok(())
        };

        for (slot_i, &raw_tag) in self.slot_tags.iter().enumerate() {
            let delta = if slot_i == 0 {
                0u64
            } else {
                self.slot_deltas_minus_1[slot_i - 1] + 1
            };
            if has_block_times {
                if slot_i == 0 {
                    cur_block_time = self.block_time_deltas[0];
                } else {
                    let signed_delta = if descending {
                        -(delta as i64)
                    } else {
                        delta as i64
                    };
                    cur_block_time = cur_block_time
                        + predicted_block_time_delta_secs(signed_delta)
                        + self.block_time_deltas[slot_i];
                }
                block_times_json.push(Value::from(cur_block_time));
            }
            match SlotTag::decode(raw_tag)? {
                SlotTag::Single(tx_index) => {
                    slots_json.push(Value::Array(vec![
                        Value::from(delta),
                        Value::from(tx_index),
                    ]));
                    if has_related {
                        push_tx_acct(
                            self.tx_account_refs[tx_pos],
                            &mut multi_pos,
                            &self.tx_multi_account_deltas,
                            &mut tx_accounts_json,
                        )?;
                    }
                    tx_pos += 1;
                }
                SlotTag::Inline(count) => {
                    let count_usize = count as usize;
                    let mut deltas = Vec::with_capacity(count_usize);
                    for j in 0..count_usize {
                        let raw_d = self.inline_offset_deltas[inline_pos + j];
                        deltas.push(Value::from(if j == 0 { raw_d } else { raw_d + 1 }));
                        if has_related {
                            push_tx_acct(
                                self.tx_account_refs[tx_pos],
                                &mut multi_pos,
                                &self.tx_multi_account_deltas,
                                &mut tx_accounts_json,
                            )?;
                        }
                        tx_pos += 1;
                    }
                    inline_pos += count_usize;
                    slots_json.push(Value::Array(vec![Value::from(delta), Value::Array(deltas)]));
                }
                SlotTag::Summary(count) => {
                    let mut sm = serde_json::Map::with_capacity(1);
                    sm.insert("count".into(), Value::from(count));
                    slots_json.push(Value::Array(vec![Value::from(delta), Value::Object(sm)]));
                }
            }
        }

        obj.insert("slots".into(), Value::Array(slots_json));
        if has_related {
            obj.insert("txAccounts".into(), Value::Array(tx_accounts_json));
        }
        if has_status {
            obj.insert(
                "statusBitmapB64".into(),
                Value::String(BASE64.encode(&self.tx_status_bitmap)),
            );
        }
        if has_block_times {
            obj.insert("blockTimes".into(), Value::Array(block_times_json));
        }
        obj.insert("hasMore".into(), Value::Bool(has_more));
        obj.insert(
            "nextCursor".into(),
            if has_more {
                Value::String(TxLocator(self.next_cursor).to_string())
            } else {
                Value::Null
            },
        );
        Ok(Value::Object(obj))
    }

    /// Zero-AST direct JSON byte serializer (Spec Section 7): validates fail-closed and writes
    /// canonical JSON bytes straight into `out` (cleared first) using `itoa` + stack `five8`
    /// buffers — **zero `serde_json::Value` / `Map` / `String` allocations**.
    pub fn write_json_bytes(&self, out: &mut Vec<u8>) -> Result<(), String> {
        self.validate()?;
        let descending = (self.flags & FLAG_DESCENDING) != 0;
        let has_more = (self.flags & FLAG_HAS_MORE) != 0;
        let has_status = (self.flags & FLAG_HAS_STATUS_BITMAP) != 0;
        let has_block_times = (self.flags & FLAG_HAS_BLOCK_TIMES) != 0;
        let has_related = (self.flags & FLAG_HAS_RELATED_ACCOUNTS) != 0;

        let est = 128
            + self.programs.len() * 48
            + self.related_accounts.len() * 96
            + self.slot_tags.len() * 14
            + self.inline_offset_deltas.len() * 5
            + self.tx_account_refs.len() * 6
            + self.tx_multi_account_deltas.len() * 3
            + self.tx_status_bitmap.len() * 2
            + self.block_time_deltas.len() * 12;
        out.clear();
        out.reserve(est);

        let mut ibuf = itoa::Buffer::new();
        out.extend_from_slice(b"{\"version\":");
        out.extend_from_slice(ibuf.format(self.version).as_bytes());
        out.extend_from_slice(if descending {
            b",\"direction\":\"desc\""
        } else {
            b",\"direction\":\"asc\""
        });

        if has_related {
            out.extend_from_slice(b",\"programs\":[");
            for (i, p) in self.programs.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.push(b'"');
                write_pubkey_bs58(p, out);
                out.push(b'"');
            }
            out.extend_from_slice(b"],\"relatedAccounts\":[");
            for (i, ra) in self.related_accounts.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(b"{\"address\":\"");
                write_pubkey_bs58(&ra.address, out);
                out.extend_from_slice(b"\",\"programIdx\":");
                out.extend_from_slice(ibuf.format(ra.owner_program_idx).as_bytes());
                out.extend_from_slice(b",\"kind\":\"");
                out.extend_from_slice(relation_kind_name(ra.relation_kind).as_bytes());
                out.extend_from_slice(b"\"}");
            }
            out.push(b']');
        }

        out.extend_from_slice(b",\"baseSlot\":");
        out.extend_from_slice(ibuf.format(self.base_slot).as_bytes());

        // Column 1: slots
        out.extend_from_slice(b",\"slots\":[");
        let mut inline_pos = 0usize;
        for (slot_i, &raw_tag) in self.slot_tags.iter().enumerate() {
            if slot_i > 0 {
                out.push(b',');
            }
            let delta = if slot_i == 0 {
                0u64
            } else {
                self.slot_deltas_minus_1[slot_i - 1] + 1
            };
            out.push(b'[');
            out.extend_from_slice(ibuf.format(delta).as_bytes());
            out.push(b',');
            match SlotTag::decode(raw_tag)? {
                SlotTag::Single(tx_index) => {
                    out.extend_from_slice(ibuf.format(tx_index).as_bytes());
                }
                SlotTag::Inline(count) => {
                    let count_usize = count as usize;
                    out.push(b'[');
                    for j in 0..count_usize {
                        if j > 0 {
                            out.push(b',');
                        }
                        let raw_d = self.inline_offset_deltas[inline_pos + j];
                        out.extend_from_slice(
                            ibuf.format(if j == 0 { raw_d } else { raw_d + 1 })
                                .as_bytes(),
                        );
                    }
                    inline_pos += count_usize;
                    out.push(b']');
                }
                SlotTag::Summary(count) => {
                    out.extend_from_slice(b"{\"count\":");
                    out.extend_from_slice(ibuf.format(count).as_bytes());
                    out.push(b'}');
                }
            }
            out.push(b']');
        }
        out.push(b']');

        // Column 2: txAccounts (already in exact emitted-tx order!)
        if has_related {
            out.extend_from_slice(b",\"txAccounts\":[");
            let mut multi_pos = 0usize;
            for (tx_i, &raw_ref) in self.tx_account_refs.iter().enumerate() {
                if tx_i > 0 {
                    out.push(b',');
                }
                match TxAccountRefTag::decode(raw_ref)? {
                    TxAccountRefTag::Single(idx) => {
                        out.extend_from_slice(ibuf.format(idx).as_bytes());
                    }
                    TxAccountRefTag::WalletAndPda(pda_idx) => {
                        out.extend_from_slice(b"[0,");
                        out.extend_from_slice(ibuf.format(pda_idx).as_bytes());
                        out.push(b']');
                    }
                    TxAccountRefTag::Multi(count) => {
                        let count_usize = count as usize;
                        out.push(b'[');
                        let mut prev = self.tx_multi_account_deltas[multi_pos];
                        out.extend_from_slice(ibuf.format(prev).as_bytes());
                        for &d in
                            &self.tx_multi_account_deltas[multi_pos + 1..multi_pos + count_usize]
                        {
                            out.push(b',');
                            prev = prev + d + 1;
                            out.extend_from_slice(ibuf.format(prev).as_bytes());
                        }
                        multi_pos += count_usize;
                        out.push(b']');
                    }
                }
            }
            out.push(b']');
        }

        // Column 3: statusBitmapB64
        if has_status {
            out.extend_from_slice(b",\"statusBitmapB64\":\"");
            let b64_len = base64::encoded_len(self.tx_status_bitmap.len(), true).unwrap_or(0);
            let start = out.len();
            out.resize(start + b64_len, 0);
            let written = BASE64
                .encode_slice(&self.tx_status_bitmap, &mut out[start..])
                .map_err(|e| format!("base64 encode error: {e}"))?;
            out.truncate(start + written);
            out.push(b'"');
        }

        // Column 4: blockTimes
        if has_block_times {
            out.extend_from_slice(b",\"blockTimes\":[");
            let mut cur_bt = 0i64;
            for (slot_i, &bt_delta) in self.block_time_deltas.iter().enumerate() {
                if slot_i > 0 {
                    out.push(b',');
                    let step = self.slot_deltas_minus_1[slot_i - 1] + 1;
                    let signed_delta = if descending {
                        -(step as i64)
                    } else {
                        step as i64
                    };
                    cur_bt = cur_bt + predicted_block_time_delta_secs(signed_delta) + bt_delta;
                } else {
                    cur_bt = bt_delta;
                }
                out.extend_from_slice(ibuf.format(cur_bt).as_bytes());
            }
            out.push(b']');
        }

        out.extend_from_slice(if has_more {
            b",\"hasMore\":true,\"nextCursor\":\""
        } else {
            b",\"hasMore\":false,\"nextCursor\":null}"
        });
        if has_more {
            let loc = TxLocator(self.next_cursor);
            out.extend_from_slice(ibuf.format(loc.slot()).as_bytes());
            out.push(b'.');
            out.extend_from_slice(ibuf.format(loc.tx_index()).as_bytes());
            out.extend_from_slice(b"\"}");
        }
        Ok(())
    }

    /// Allocate a single exact-sized JSON byte buffer with zero intermediate `serde_json::Value` AST.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        self.write_json_bytes(&mut out)?;
        Ok(out)
    }

    /// Zero-allocation streaming visitor over every slot & emitted transaction in the page.
    ///
    /// Passes borrowed `&[u32]` `account_indices` slices directly from the stack for `Single` and
    /// `WalletAndPda` (reusing one tiny scratch `Vec<u32>` only if a `Multi` tx with >= 3 accounts
    /// appears). Eliminates all per-slot / per-tx `Vec` allocations of [`Self::decode_entries`].
    pub fn visit_entries<F>(&self, mut on_event: F) -> Result<(), String>
    where
        F: FnMut(VisitedPageEvent<'_>),
    {
        self.validate()?;
        if self.slot_tags.is_empty() {
            return Ok(());
        }
        let descending = (self.flags & FLAG_DESCENDING) != 0;
        let has_status = (self.flags & FLAG_HAS_STATUS_BITMAP) != 0;
        let has_block_times = (self.flags & FLAG_HAS_BLOCK_TIMES) != 0;
        let has_related = (self.flags & FLAG_HAS_RELATED_ACCOUNTS) != 0;

        let mut cur_slot = self.base_slot;
        let mut cur_bt = 0i64;
        let mut inline_pos = 0usize;
        let mut tx_pos = 0usize;
        let mut multi_pos = 0usize;
        let mut multi_scratch: Vec<u32> = Vec::new();

        macro_rules! emit_tx {
            ($slot:expr, $tx_index:expr, $bt:expr) => {{
                let loc = TxLocator(($slot << TxLocator::TX_INDEX_BITS) | u64::from($tx_index));
                let err = if has_status {
                    Some((self.tx_status_bitmap[tx_pos / 8] & (1u8 << (tx_pos % 8))) != 0)
                } else {
                    None
                };
                if !has_related {
                    on_event(VisitedPageEvent::Tx {
                        locator: loc,
                        block_time: $bt,
                        err,
                        account_indices: &[],
                    });
                } else {
                    match TxAccountRefTag::decode(self.tx_account_refs[tx_pos])? {
                        TxAccountRefTag::Single(idx) => {
                            let arr = [idx];
                            on_event(VisitedPageEvent::Tx {
                                locator: loc,
                                block_time: $bt,
                                err,
                                account_indices: &arr,
                            });
                        }
                        TxAccountRefTag::WalletAndPda(pda_idx) => {
                            let arr = [0u32, pda_idx];
                            on_event(VisitedPageEvent::Tx {
                                locator: loc,
                                block_time: $bt,
                                err,
                                account_indices: &arr,
                            });
                        }
                        TxAccountRefTag::Multi(count) => {
                            let count_usize = count as usize;
                            multi_scratch.clear();
                            let mut prev = self.tx_multi_account_deltas[multi_pos];
                            multi_scratch.push(prev);
                            for &d in &self.tx_multi_account_deltas
                                [multi_pos + 1..multi_pos + count_usize]
                            {
                                prev = prev + d + 1;
                                multi_scratch.push(prev);
                            }
                            multi_pos += count_usize;
                            on_event(VisitedPageEvent::Tx {
                                locator: loc,
                                block_time: $bt,
                                err,
                                account_indices: &multi_scratch,
                            });
                        }
                    }
                }
                tx_pos += 1;
            }};
        }

        for (slot_i, &raw_tag) in self.slot_tags.iter().enumerate() {
            let signed_slot_delta: i64 = if slot_i == 0 {
                0
            } else {
                let step = self.slot_deltas_minus_1[slot_i - 1] + 1;
                if descending {
                    cur_slot -= step;
                    -(step as i64)
                } else {
                    cur_slot += step;
                    step as i64
                }
            };
            let bt = if has_block_times {
                if slot_i == 0 {
                    cur_bt = self.block_time_deltas[0];
                } else {
                    cur_bt = cur_bt
                        + predicted_block_time_delta_secs(signed_slot_delta)
                        + self.block_time_deltas[slot_i];
                }
                Some(cur_bt)
            } else {
                None
            };

            match SlotTag::decode(raw_tag)? {
                SlotTag::Single(tx_index) => emit_tx!(cur_slot, tx_index, bt),
                SlotTag::Inline(count) => {
                    let count_usize = count as usize;
                    let first_off = self.inline_offset_deltas[inline_pos];
                    let mut prev_off = first_off;
                    for j in 0..count_usize {
                        let tx_index = if j == 0 {
                            first_off
                        } else {
                            let next = prev_off + self.inline_offset_deltas[inline_pos + j] + 1;
                            prev_off = next;
                            next
                        };
                        emit_tx!(cur_slot, tx_index, bt);
                    }
                    inline_pos += count_usize;
                }
                SlotTag::Summary(count) => {
                    on_event(VisitedPageEvent::SummarySlot {
                        slot: cur_slot,
                        block_time: bt,
                        tx_count: count,
                    });
                }
            }
        }
        Ok(())
    }
}

/// Zero-allocation event yielded by [`AddressTxPageV1::visit_entries`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VisitedPageEvent<'a> {
    Tx {
        locator: TxLocator,
        block_time: Option<i64>,
        err: Option<bool>,
        account_indices: &'a [u32],
    },
    SummarySlot {
        slot: u64,
        block_time: Option<i64>,
        tx_count: u32,
    },
}

/// Metadata describing a related account passed into [`AddressTxPageBuilder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelatedAccountMeta {
    pub address: Pubkey32,
    pub owner_program: Pubkey32,
    pub relation_kind: u8,
}

/// Raw transaction input item for [`AddressTxPageBuilder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageTxInput {
    pub locator: TxLocator,
    pub err: bool,
    pub block_time: Option<i64>,
    /// Set of touched accounts (`None` = base wallet; `Some(meta)` = related PDA/ATA).
    pub touched_base: bool,
    pub touched_related: Vec<RelatedAccountMeta>,
}

/// Canonical builder for [`AddressTxPageV1`]: groups by slot, applies `max_inline_offsets`,
/// frequency-sorts `related_accounts` so hottest PDAs get `account_idx = 1, 2, ...`,
/// encodes bit-tagged `slot_tags`, `tx_account_refs`, status bitmap, and `block_time_deltas`.
pub struct AddressTxPageBuilder {
    pub descending: bool,
    pub max_inline_offsets: u32,
    pub include_status_bitmap: bool,
    pub include_block_times: bool,
    pub include_related_accounts: bool,
    pub has_more: bool,
    pub next_cursor: Option<TxLocator>,
}

impl Default for AddressTxPageBuilder {
    fn default() -> Self {
        Self {
            descending: true,
            max_inline_offsets: 8,
            include_status_bitmap: true,
            include_block_times: false,
            include_related_accounts: false,
            has_more: false,
            next_cursor: None,
        }
    }
}

impl AddressTxPageBuilder {
    pub fn build(&self, txs: &[PageTxInput]) -> Result<AddressTxPageV1, String> {
        if txs.is_empty() {
            let mut empty = AddressTxPageV1::empty(self.descending);
            if self.has_more {
                empty.flags |= FLAG_HAS_MORE;
                empty.next_cursor = self
                    .next_cursor
                    .ok_or_else(|| "has_more=true requires next_cursor".to_owned())?
                    .raw();
            }
            return Ok(empty);
        }

        // Flat index sort by canonical `TxLocator` (ascending) — zero nested `BTreeMap`s and zero
        // `RelatedAccountMeta` / `PageTxInput` cloning!
        let mut order: Vec<usize> = (0..txs.len()).collect();
        if !txs.windows(2).all(|w| w[0].locator <= w[1].locator) {
            order.sort_unstable_by_key(|&i| txs[i].locator);
        }

        // Group runs of duplicate locators into deduplicated tx spans and group those into slot spans.
        #[derive(Clone, Copy)]
        struct TxGroup {
            tx_index: u32,
            err: bool,
            touched_base: bool,
            ord_start: u32,
            ord_end: u32,
        }
        #[derive(Clone, Copy)]
        struct SlotGroup {
            slot: u64,
            block_time: Option<i64>,
            tx_start: u32,
            tx_end: u32,
        }

        let mut tx_groups: Vec<TxGroup> = Vec::with_capacity(order.len());
        let mut slot_groups: Vec<SlotGroup> = Vec::with_capacity(order.len().min(1024));

        let mut pos = 0usize;
        while pos < order.len() {
            let slot = txs[order[pos]].locator.slot();
            let tx_start = tx_groups.len() as u32;
            let mut slot_bt: Option<i64> = None;

            while pos < order.len() && txs[order[pos]].locator.slot() == slot {
                let loc = txs[order[pos]].locator;
                let ord_start = pos as u32;
                let mut err = false;
                let mut touched_base = false;
                while pos < order.len() && txs[order[pos]].locator == loc {
                    let item = &txs[order[pos]];
                    if slot_bt.is_none() {
                        slot_bt = item.block_time;
                    }
                    err |= item.err;
                    touched_base |= item.touched_base;
                    pos += 1;
                }
                tx_groups.push(TxGroup {
                    tx_index: loc.tx_index(),
                    err,
                    touched_base,
                    ord_start,
                    ord_end: pos as u32,
                });
            }

            slot_groups.push(SlotGroup {
                slot,
                block_time: slot_bt,
                tx_start,
                tx_end: tx_groups.len() as u32,
            });
        }

        if self.descending {
            slot_groups.reverse();
        }

        // Pass 1: count related-account frequency across emitted (non-Summary) slots so the
        // hottest PDAs receive the lowest 1-byte `account_idx = 1, 2, 3...`.
        let mut programs: Vec<Pubkey32> = Vec::new();
        let mut related_accounts: Vec<RelatedAccountV1> = Vec::new();
        let mut related_idx_map: HashMap<Pubkey32, u32> = HashMap::new();
        let mut emitted_txs = 0usize;
        let mut inline_total = 0usize;

        if self.include_related_accounts {
            let mut freq: HashMap<Pubkey32, (u64, RelatedAccountMeta)> = HashMap::new();
            let mut dedup_pks: Vec<Pubkey32> = Vec::with_capacity(8);
            for sg in &slot_groups {
                let count = sg.tx_end - sg.tx_start;
                if count >= 2 && count > self.max_inline_offsets {
                    continue;
                }
                emitted_txs += count as usize;
                if count >= 2 {
                    inline_total += count as usize;
                }
                for tg in &tx_groups[sg.tx_start as usize..sg.tx_end as usize] {
                    let span = &order[tg.ord_start as usize..tg.ord_end as usize];
                    if span.len() == 1 {
                        let rels = &txs[span[0]].touched_related;
                        for (ri, &rel) in rels.iter().enumerate() {
                            if !rels[..ri].iter().any(|r| r.address == rel.address) {
                                let e = freq.entry(rel.address).or_insert((0, rel));
                                e.0 += 1;
                            }
                        }
                    } else {
                        dedup_pks.clear();
                        for &idx in span {
                            for &rel in &txs[idx].touched_related {
                                if !dedup_pks.contains(&rel.address) {
                                    dedup_pks.push(rel.address);
                                    let e = freq.entry(rel.address).or_insert((0, rel));
                                    e.0 += 1;
                                }
                            }
                        }
                    }
                }
            }
            let mut ranked: Vec<(u64, RelatedAccountMeta)> = freq.into_values().collect();
            ranked
                .sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.address.cmp(&b.1.address)));
            let mut program_map: HashMap<Pubkey32, u32> = HashMap::with_capacity(8);
            related_accounts.reserve(ranked.len());
            related_idx_map.reserve(ranked.len());
            for (_, meta) in ranked {
                let prog_idx = if let Some(&existing) = program_map.get(&meta.owner_program) {
                    existing
                } else {
                    let id = u32::try_from(programs.len())
                        .map_err(|_| "too many distinct programs".to_owned())?;
                    programs.push(meta.owner_program);
                    program_map.insert(meta.owner_program, id);
                    id
                };
                let acct_idx = u32::try_from(related_accounts.len() + 1)
                    .map_err(|_| "too many distinct related accounts".to_owned())?;
                related_accounts.push(RelatedAccountV1 {
                    address: meta.address,
                    owner_program_idx: prog_idx,
                    relation_kind: meta.relation_kind,
                });
                related_idx_map.insert(meta.address, acct_idx);
            }
        } else {
            for sg in &slot_groups {
                let count = sg.tx_end - sg.tx_start;
                if count == 1 {
                    emitted_txs += 1;
                } else if count <= self.max_inline_offsets {
                    emitted_txs += count as usize;
                    inline_total += count as usize;
                }
            }
        }

        let base_slot = slot_groups[0].slot;
        let mut slot_deltas_minus_1 = Vec::with_capacity(slot_groups.len().saturating_sub(1));
        let mut slot_tags = Vec::with_capacity(slot_groups.len());
        let mut inline_offset_deltas = Vec::with_capacity(inline_total);
        let mut tx_account_refs = if self.include_related_accounts {
            Vec::with_capacity(emitted_txs)
        } else {
            Vec::new()
        };
        let mut tx_multi_account_deltas = Vec::new();
        let mut tx_status_bitmap = if self.include_status_bitmap {
            vec![0u8; emitted_txs.div_ceil(8)]
        } else {
            Vec::new()
        };
        let mut block_time_deltas = if self.include_block_times {
            Vec::with_capacity(slot_groups.len())
        } else {
            Vec::new()
        };

        let mut prev_slot = base_slot;
        let mut prev_block_time = 0i64;
        let mut bit_idx = 0usize;
        let mut idxs_scratch: Vec<u32> = Vec::with_capacity(8);

        let mut push_account_ref =
            |tg: &TxGroup, refs: &mut Vec<u32>, multi: &mut Vec<u32>| -> Result<(), String> {
                let span = &order[tg.ord_start as usize..tg.ord_end as usize];
                if span.len() == 1 {
                    let rels = &txs[span[0]].touched_related;
                    if rels.is_empty() {
                        refs.push(TxAccountRefTag::Single(0).encode()?);
                        return Ok(());
                    }
                    if rels.len() == 1 {
                        if let Some(&id) = related_idx_map.get(&rels[0].address) {
                            if tg.touched_base {
                                refs.push(TxAccountRefTag::WalletAndPda(id).encode()?);
                            } else {
                                refs.push(TxAccountRefTag::Single(id).encode()?);
                            }
                        } else {
                            refs.push(TxAccountRefTag::Single(0).encode()?);
                        }
                        return Ok(());
                    }
                }
                idxs_scratch.clear();
                if tg.touched_base {
                    idxs_scratch.push(0u32);
                }
                for &idx in span {
                    for r in &txs[idx].touched_related {
                        if let Some(&id) = related_idx_map.get(&r.address) {
                            idxs_scratch.push(id);
                        }
                    }
                }
                idxs_scratch.sort_unstable();
                idxs_scratch.dedup();
                if idxs_scratch.is_empty() {
                    idxs_scratch.push(0);
                }
                match idxs_scratch.as_slice() {
                    [only] => refs.push(TxAccountRefTag::Single(*only).encode()?),
                    [0, pda] => refs.push(TxAccountRefTag::WalletAndPda(*pda).encode()?),
                    many => {
                        refs.push(
                            TxAccountRefTag::Multi(
                                u32::try_from(many.len())
                                    .map_err(|_| "too many accounts in tx".to_owned())?,
                            )
                            .encode()?,
                        );
                        multi.push(many[0]);
                        for win in many.windows(2) {
                            multi.push(win[1] - win[0] - 1);
                        }
                    }
                }
                Ok(())
            };

        for (i, sg) in slot_groups.iter().enumerate() {
            let slot = sg.slot;
            let signed_slot_delta: i64 = if i == 0 {
                0
            } else {
                let diff = if self.descending {
                    prev_slot - slot
                } else {
                    slot - prev_slot
                };
                slot_deltas_minus_1.push(diff - 1);
                if self.descending {
                    -i64::try_from(diff).map_err(|_| "slot delta exceeds i64".to_owned())?
                } else {
                    i64::try_from(diff).map_err(|_| "slot delta exceeds i64".to_owned())?
                }
            };
            prev_slot = slot;

            if self.include_block_times {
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
                    let predicted = predicted_block_time_delta_secs(signed_slot_delta);
                    block_time_deltas.push((bt - prev_block_time) - predicted);
                }
                prev_block_time = bt;
            }

            let slice = &tx_groups[sg.tx_start as usize..sg.tx_end as usize];
            let count =
                u32::try_from(slice.len()).map_err(|_| "slot tx count overflow".to_owned())?;
            if count == 1 {
                let tg = &slice[0];
                slot_tags.push(SlotTag::Single(tg.tx_index).encode()?);
                if self.include_status_bitmap && tg.err {
                    tx_status_bitmap[bit_idx / 8] |= 1u8 << (bit_idx % 8);
                }
                bit_idx += 1;
                if self.include_related_accounts {
                    push_account_ref(tg, &mut tx_account_refs, &mut tx_multi_account_deltas)?;
                }
            } else if count > self.max_inline_offsets {
                slot_tags.push(SlotTag::Summary(count).encode()?);
            } else {
                slot_tags.push(SlotTag::Inline(count).encode()?);
                let mut prev_off = 0u32;
                for (j, tg) in slice.iter().enumerate() {
                    if j == 0 {
                        inline_offset_deltas.push(tg.tx_index);
                    } else {
                        inline_offset_deltas.push(tg.tx_index - prev_off - 1);
                    }
                    prev_off = tg.tx_index;
                    if self.include_status_bitmap && tg.err {
                        tx_status_bitmap[bit_idx / 8] |= 1u8 << (bit_idx % 8);
                    }
                    bit_idx += 1;
                    if self.include_related_accounts {
                        push_account_ref(tg, &mut tx_account_refs, &mut tx_multi_account_deltas)?;
                    }
                }
            }
        }

        let mut flags = 0u8;
        if self.descending {
            flags |= FLAG_DESCENDING;
        }
        if self.has_more {
            flags |= FLAG_HAS_MORE;
        }
        if self.include_status_bitmap {
            flags |= FLAG_HAS_STATUS_BITMAP;
        }
        if self.include_block_times {
            flags |= FLAG_HAS_BLOCK_TIMES;
        }
        if self.include_related_accounts {
            flags |= FLAG_HAS_RELATED_ACCOUNTS;
        }
        let next_cursor = if self.has_more {
            self.next_cursor
                .ok_or_else(|| "has_more=true requires next_cursor".to_owned())?
                .raw()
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
        page.validate()?;
        Ok(page)
    }
}

impl GetTransactionsRequestV1 {
    /// Encode a batch of finalized `TxLocator`s into canonical ascending delta-encoded form.
    /// Zero `BTreeMap`s; zero copy/sort when `locators` is already strictly ascending.
    pub fn from_locators(locators: &[TxLocator], flags: u8) -> Result<Self, String> {
        if locators.is_empty() {
            return Ok(Self {
                version: WIRE_VERSION_V1,
                flags,
                base_slot: 0,
                slot_deltas_minus_1: Vec::new(),
                slot_tags: Vec::new(),
                inline_offset_deltas: Vec::new(),
            });
        }

        let mut strictly_sorted = true;
        let mut prev_raw = 0u64;
        for (i, &loc) in locators.iter().enumerate() {
            if TxLocator::try_new(loc.slot(), loc.tx_index()).is_none() {
                return Err(format!("invalid locator {loc}"));
            }
            if i > 0 && loc.raw() <= prev_raw {
                strictly_sorted = false;
            }
            prev_raw = loc.raw();
        }

        let owned: Vec<TxLocator>;
        let sorted: &[TxLocator] = if strictly_sorted {
            locators
        } else {
            let mut v = locators.to_vec();
            v.sort_unstable();
            v.dedup();
            owned = v;
            &owned
        };

        // Pre-count unique slots and inline entries for exact-size Vec allocation (zero reallocs!).
        let mut unique_slots = 1usize;
        let mut inline_entries = 0usize;
        let mut run_len = 1usize;
        let mut run_slot = sorted[0].slot();
        for &loc in &sorted[1..] {
            let s = loc.slot();
            if s == run_slot {
                run_len += 1;
            } else {
                if run_len >= 2 {
                    inline_entries += run_len;
                }
                unique_slots += 1;
                run_slot = s;
                run_len = 1;
            }
        }
        if run_len >= 2 {
            inline_entries += run_len;
        }

        let first_slot = sorted[0].slot();
        let mut slot_deltas_minus_1 = Vec::with_capacity(unique_slots.saturating_sub(1));
        let mut slot_tags = Vec::with_capacity(unique_slots);
        let mut inline_offset_deltas = Vec::with_capacity(inline_entries);

        let mut prev_slot = first_slot;
        let mut pos = 0usize;
        let mut first = true;
        while pos < sorted.len() {
            let slot = sorted[pos].slot();
            let mut end = pos + 1;
            while end < sorted.len() && sorted[end].slot() == slot {
                end += 1;
            }
            if !first {
                slot_deltas_minus_1.push(slot - prev_slot - 1);
            }
            first = false;
            prev_slot = slot;

            let count = end - pos;
            if count == 1 {
                slot_tags.push(SlotTag::Single(sorted[pos].tx_index()).encode()?);
            } else {
                let count_u32 =
                    u32::try_from(count).map_err(|_| "slot tx batch too large".to_owned())?;
                slot_tags.push(SlotTag::Inline(count_u32).encode()?);
                let first_idx = sorted[pos].tx_index();
                inline_offset_deltas.push(first_idx);
                let mut prev_idx = first_idx;
                for &loc in &sorted[pos + 1..end] {
                    let idx = loc.tx_index();
                    inline_offset_deltas.push(idx - prev_idx - 1);
                    prev_idx = idx;
                }
            }
            pos = end;
        }

        Ok(Self {
            version: WIRE_VERSION_V1,
            flags,
            base_slot: first_slot,
            slot_deltas_minus_1,
            slot_tags,
            inline_offset_deltas,
        })
    }

    /// Fail-closed decode of delta-encoded locators (strictly ascending, no Summary tags).
    pub fn decode_locators(&self, max_total_locators: usize) -> Result<Vec<TxLocator>, String> {
        if self.version != WIRE_VERSION_V1 {
            return Err(format!(
                "unsupported GetTransactionsRequestV1 version {}",
                self.version
            ));
        }
        if self.slot_tags.is_empty() {
            if self.base_slot != 0
                || !self.slot_deltas_minus_1.is_empty()
                || !self.inline_offset_deltas.is_empty()
            {
                return Err("non-empty fields on empty GetTransactionsRequestV1".to_owned());
            }
            return Ok(Vec::new());
        }
        if self.base_slot > TxLocator::SLOT_MAX {
            return Err("base_slot exceeds SLOT_MAX".to_owned());
        }
        if self.slot_deltas_minus_1.len() != self.slot_tags.len() - 1 {
            return Err("slot_deltas_minus_1 length mismatch".to_owned());
        }

        // Exact capacity pre-check (eliminates all Vec reallocations while enforcing max_total_locators).
        let mut total_count = 0usize;
        for &raw_tag in &self.slot_tags {
            match SlotTag::decode(raw_tag)? {
                SlotTag::Single(_) => total_count += 1,
                SlotTag::Inline(c) => total_count += c as usize,
                SlotTag::Summary(_) => {
                    return Err("Summary tag is not valid in GetTransactionsRequestV1".to_owned());
                }
            }
            if total_count > max_total_locators {
                return Err(format!("batch exceeds max {max_total_locators} locators"));
            }
        }

        let mut out = Vec::with_capacity(total_count);
        let mut cur_slot = self.base_slot;
        let mut inline_pos = 0usize;

        for (i, &raw_tag) in self.slot_tags.iter().enumerate() {
            if i > 0 {
                let step = self.slot_deltas_minus_1[i - 1]
                    .checked_add(1)
                    .ok_or_else(|| "slot delta overflow".to_owned())?;
                cur_slot = cur_slot
                    .checked_add(step)
                    .ok_or_else(|| "slot overflow".to_owned())?;
                if cur_slot > TxLocator::SLOT_MAX {
                    return Err("reconstructed slot exceeds SLOT_MAX".to_owned());
                }
            }
            match SlotTag::decode(raw_tag)? {
                SlotTag::Single(tx_index) => {
                    out.push(
                        TxLocator::try_new(cur_slot, tx_index)
                            .ok_or_else(|| "locator out of range".to_owned())?,
                    );
                }
                SlotTag::Summary(_) => unreachable!(),
                SlotTag::Inline(count) => {
                    let count_usize = count as usize;
                    if inline_pos + count_usize > self.inline_offset_deltas.len() {
                        return Err("inline_offset_deltas truncated".to_owned());
                    }
                    let first = self.inline_offset_deltas[inline_pos];
                    if first > TxLocator::TX_INDEX_MAX {
                        return Err("tx_index exceeds TX_INDEX_MAX".to_owned());
                    }
                    out.push(
                        TxLocator::try_new(cur_slot, first)
                            .ok_or_else(|| "locator out of range".to_owned())?,
                    );
                    let mut prev = first;
                    for &d in &self.inline_offset_deltas[inline_pos + 1..inline_pos + count_usize] {
                        let next = prev
                            .checked_add(d)
                            .and_then(|v| v.checked_add(1))
                            .ok_or_else(|| "inline offset overflow".to_owned())?;
                        if next > TxLocator::TX_INDEX_MAX {
                            return Err("tx_index exceeds TX_INDEX_MAX".to_owned());
                        }
                        out.push(
                            TxLocator::try_new(cur_slot, next)
                                .ok_or_else(|| "locator out of range".to_owned())?,
                        );
                        prev = next;
                    }
                    inline_pos += count_usize;
                }
            }
        }
        if inline_pos != self.inline_offset_deltas.len() {
            return Err("trailing inline_offset_deltas in GetTransactionsRequestV1".to_owned());
        }
        Ok(out)
    }

    pub fn to_wincode_bytes(&self) -> io::Result<Vec<u8>> {
        encode_wincode(self)
    }

    pub fn from_wincode_bytes(bytes: &[u8]) -> io::Result<Self> {
        decode_wincode_bounded(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn mk_pk(seed: u8) -> Pubkey32 {
        let mut p = [0u8; 32];
        p[0] = seed;
        p[31] = seed.wrapping_mul(17).wrapping_add(3);
        p
    }

    #[test]
    fn tx_locator_bit_packing_ordering_and_parsing() {
        // Epoch 1009 mega-block tx_index (exceeds u16::MAX)
        let mega = TxLocator::try_new(435_956_939, 68_230).unwrap();
        assert_eq!(mega.slot(), 435_956_939);
        assert_eq!(mega.tx_index(), 68_230);
        assert_eq!(mega.to_string(), "435956939.68230");
        assert_eq!(parse_tx_locator("435956939.68230").unwrap(), mega);
        assert_eq!(parse_tx_locator("435956939:68230").unwrap(), mega);

        // Extremes
        let zero = TxLocator::try_new(0, 0).unwrap();
        let max = TxLocator::try_new(TxLocator::SLOT_MAX, TxLocator::TX_INDEX_MAX).unwrap();
        assert_eq!(zero.slot(), 0);
        assert_eq!(zero.tx_index(), 0);
        assert_eq!(max.slot(), TxLocator::SLOT_MAX);
        assert_eq!(max.tx_index(), TxLocator::TX_INDEX_MAX);
        assert!(zero < mega && mega < max);

        // Overflow rejected
        assert!(TxLocator::try_new(TxLocator::SLOT_MAX + 1, 0).is_none());
        assert!(TxLocator::try_new(100, TxLocator::TX_INDEX_MAX + 1).is_none());
        assert!(parse_tx_locator("100").is_err());
        assert!(parse_tx_locator("100.").is_err());
        assert!(parse_tx_locator(".5").is_err());
    }

    #[test]
    fn address_page_roundtrip_with_pdas_mega_blocks_and_summary() {
        let prog_token = mk_pk(1);
        let prog_defi = mk_pk(2);
        let ata_usdc = RelatedAccountMeta {
            address: mk_pk(10),
            owner_program: prog_token,
            relation_kind: RELATION_SPL_TOKEN_ATA,
        };
        let ata_bonk = RelatedAccountMeta {
            address: mk_pk(11),
            owner_program: prog_token,
            relation_kind: RELATION_SPL_TOKEN_ATA,
        };
        let obligation = RelatedAccountMeta {
            address: mk_pk(12),
            owner_program: prog_defi,
            relation_kind: RELATION_PDA_SEED,
        };

        let mut inputs = vec![
            // Slot 481_772_000: single tx touching only USDC ATA (inbound transfer!)
            PageTxInput {
                locator: TxLocator::try_new(481_772_000, 113).unwrap(),
                err: false,
                block_time: Some(1_797_330_000),
                touched_base: false,
                touched_related: vec![ata_usdc.clone()],
            },
            // Slot 481_771_995: 3 txs (inline): wallet+USDC, swap {wallet, USDC, BONK, obligation}, mega-block offset 68_230
            PageTxInput {
                locator: TxLocator::try_new(481_771_995, 12).unwrap(),
                err: false,
                block_time: Some(1_797_329_998),
                touched_base: true,
                touched_related: vec![ata_usdc.clone()],
            },
            PageTxInput {
                locator: TxLocator::try_new(481_771_995, 19).unwrap(),
                err: true,
                block_time: Some(1_797_329_998),
                touched_base: true,
                touched_related: vec![ata_usdc.clone(), ata_bonk.clone(), obligation.clone()],
            },
            PageTxInput {
                locator: TxLocator::try_new(481_771_995, 68_230).unwrap(),
                err: false,
                block_time: Some(1_797_329_998),
                touched_base: true,
                touched_related: Vec::new(),
            },
        ];
        // Slot 481_771_993: 10 txs (> max_inline_offsets=4) -> Summary!
        for off in 0..10u32 {
            inputs.push(PageTxInput {
                locator: TxLocator::try_new(481_771_993, off * 3).unwrap(),
                err: false,
                block_time: Some(1_797_329_997),
                touched_base: true,
                touched_related: vec![ata_usdc.clone()],
            });
        }

        let cursor = TxLocator::try_new(481_771_993, 0).unwrap();
        let builder = AddressTxPageBuilder {
            descending: true,
            max_inline_offsets: 4,
            include_status_bitmap: true,
            include_block_times: true,
            include_related_accounts: true,
            has_more: true,
            next_cursor: Some(cursor),
        };
        let page = builder.build(&inputs).unwrap();

        // Frequency sorting: ata_usdc appeared 3x in emitted slots, ata_bonk & obligation 1x each.
        assert_eq!(page.related_accounts[0].address, ata_usdc.address);
        assert_eq!(page.related_accounts.len(), 3);
        assert_eq!(page.programs.len(), 2);

        let wire = page.to_wincode_bytes().unwrap();
        let decoded_page = AddressTxPageV1::from_wincode_bytes(&wire).unwrap();
        assert_eq!(decoded_page, page);

        let decoded = decoded_page.decode_entries().unwrap();
        assert!(decoded.descending);
        assert!(decoded.has_more);
        assert_eq!(decoded.next_cursor, Some(cursor));
        assert_eq!(decoded.slots.len(), 3);
        assert_eq!(decoded.slots[0].slot, 481_772_000);
        assert_eq!(decoded.slots[0].block_time, Some(1_797_330_000));
        assert_eq!(decoded.slots[1].slot, 481_771_995);
        assert_eq!(decoded.slots[1].block_time, Some(1_797_329_998));
        assert_eq!(decoded.slots[2].slot, 481_771_993);
        assert_eq!(decoded.slots[2].block_time, Some(1_797_329_997));

        match &decoded.slots[0].hits {
            DecodedSlotHits::Single(tx) => {
                assert_eq!(tx.locator.tx_index(), 113);
                assert_eq!(tx.err, Some(false));
                assert_eq!(tx.account_indices, vec![1]); // ata_usdc alone
            }
            other => panic!("expected Single, got {other:?}"),
        }
        match &decoded.slots[1].hits {
            DecodedSlotHits::Inline(txs) => {
                assert_eq!(txs.len(), 3);
                assert_eq!(txs[0].account_indices, vec![0, 1]); // wallet + ata_usdc
                assert_eq!(txs[1].err, Some(true));
                assert_eq!(txs[1].account_indices, vec![0, 1, 2, 3]); // 4 accounts!
                assert_eq!(txs[2].locator.tx_index(), 68_230);
                assert_eq!(txs[2].account_indices, vec![0]); // wallet alone
            }
            other => panic!("expected Inline, got {other:?}"),
        }
        assert_eq!(
            decoded.slots[2].hits,
            DecodedSlotHits::Summary { count: 10 }
        );

        // JSON compatibility rendering
        let j = page.to_json_value().unwrap();
        assert_eq!(j["direction"], "desc");
        assert_eq!(j["baseSlot"], 481_772_000u64);
        assert_eq!(j["slots"][0], json!([0, 113]));
        assert_eq!(j["slots"][1], json!([5, [12, 7, 68_211]]));
        assert_eq!(j["slots"][2], json!([2, { "count": 10 }]));
        assert_eq!(j["txAccounts"][0], json!(1));
        assert_eq!(j["txAccounts"][1], json!([0, 1]));
        assert_eq!(j["txAccounts"][2], json!([0, 1, 2, 3]));
        assert_eq!(j["txAccounts"][3], json!(0));
        assert_eq!(j["nextCursor"], "481771993.0");
    }

    #[test]
    fn address_page_handles_over_64_pdas_and_achieves_spec_wire_density() {
        let prog = mk_pk(9);
        // 100 distinct PDAs (> 64-bit bitmask ceiling!)
        let pdas: Vec<RelatedAccountMeta> = (0..100u8)
            .map(|i| {
                let mut addr = [0u8; 32];
                addr[0] = 0xAA;
                addr[1] = i;
                RelatedAccountMeta {
                    address: addr,
                    owner_program: prog,
                    relation_kind: RELATION_SPL_TOKEN_ATA,
                }
            })
            .collect();

        // 2,000 txs for a sparse wallet (1 tx every ~216,000 slots) with PDAs
        let mut sparse = Vec::with_capacity(2_000);
        for i in 0..2_000u64 {
            let slot = 10_000_000 + i * 216_000;
            let pda = &pdas[(i as usize) % 100];
            sparse.push(PageTxInput {
                locator: TxLocator::try_new(slot, ((i * 37) % 4_000) as u32).unwrap(),
                err: (i % 13) == 0,
                block_time: None,
                touched_base: (i % 3) != 0,
                touched_related: vec![pda.clone()],
            });
        }
        let page = AddressTxPageBuilder {
            descending: true,
            max_inline_offsets: 8,
            include_status_bitmap: true,
            include_block_times: false,
            include_related_accounts: true,
            has_more: false,
            next_cursor: None,
        }
        .build(&sparse)
        .unwrap();
        assert_eq!(page.related_accounts.len(), 100);
        let wire = page.to_wincode_bytes().unwrap();
        // 100 PDAs header = ~3.4 KB; 2,000 sparse txs @ ~6.2 B/tx = ~12.4 KB -> < 18 KB total
        let body_per_tx = (wire.len() - 100 * 34) as f64 / 2_000.0;
        assert!(
            body_per_tx < 7.0,
            "expected < 7.0 B/tx for sparse wallet + 100 PDAs, got {body_per_tx:.2} B/tx"
        );
        let decoded = AddressTxPageV1::from_wincode_bytes(&wire)
            .unwrap()
            .decode_entries()
            .unwrap();
        assert_eq!(decoded.slots.len(), 2_000);

        // Hot DEX pool: 100 slots × 100 txs/slot = 10,000 txs
        let mut hot = Vec::with_capacity(10_000);
        for s in 0..100u64 {
            for j in 0..100u32 {
                hot.push(PageTxInput {
                    locator: TxLocator::try_new(480_000_000 + s, j * 5).unwrap(),
                    err: false,
                    block_time: None,
                    touched_base: true,
                    touched_related: Vec::new(),
                });
            }
        }
        let hot_inline = AddressTxPageBuilder {
            descending: true,
            max_inline_offsets: 200,
            include_status_bitmap: true,
            include_block_times: false,
            include_related_accounts: false,
            has_more: false,
            next_cursor: None,
        }
        .build(&hot)
        .unwrap();
        let hot_inline_bytes = hot_inline.to_wincode_bytes().unwrap();
        let inline_bpt = hot_inline_bytes.len() as f64 / 10_000.0;
        assert!(
            inline_bpt < 1.5,
            "expected < 1.5 B/tx for hot inline pool, got {inline_bpt:.2} B/tx"
        );

        let hot_summary = AddressTxPageBuilder {
            descending: true,
            max_inline_offsets: 8,
            include_status_bitmap: true,
            include_block_times: false,
            include_related_accounts: false,
            has_more: false,
            next_cursor: None,
        }
        .build(&hot)
        .unwrap();
        let hot_summary_bytes = hot_summary.to_wincode_bytes().unwrap();
        let summary_bpt = hot_summary_bytes.len() as f64 / 10_000.0;
        assert!(
            summary_bpt < 0.05,
            "expected < 0.05 B/tx for hot summary pool, got {summary_bpt:.4} B/tx"
        );
    }

    #[test]
    fn fail_closed_validation_rejects_corrupt_pages_and_non_minimal_leb128() {
        let mut page = AddressTxPageBuilder::default()
            .build(&[PageTxInput {
                locator: TxLocator::try_new(1000, 5).unwrap(),
                err: false,
                block_time: None,
                touched_base: true,
                touched_related: Vec::new(),
            }])
            .unwrap();

        // Non-zero trailing padding bit in tx_status_bitmap must fail.
        page.tx_status_bitmap[0] = 0b0000_0010;
        assert!(page.validate().is_err());
        page.tx_status_bitmap[0] = 0;
        assert!(page.validate().is_ok());

        // Reserved flag bit must fail.
        page.flags |= 0x80;
        assert!(page.validate().is_err());
        page.flags &= !0x80;

        // Out-of-bounds program index must fail.
        page.flags |= FLAG_HAS_RELATED_ACCOUNTS;
        page.related_accounts.push(RelatedAccountV1 {
            address: mk_pk(1),
            owner_program_idx: 0,
            relation_kind: 0,
        });
        page.tx_account_refs.push(0);
        assert!(page.validate().is_err());

        // Non-minimal LEB128 bytes must be rejected by decode_wincode_bounded.
        let bad_u64 = [0x80u8, 0x00u8];
        assert!(decode_wincode_bounded::<u64>(&bad_u64).is_err());
    }

    #[test]
    fn get_transactions_request_and_message_status_roundtrip() {
        let locs = vec![
            TxLocator::try_new(481_772_005, 42).unwrap(),
            TxLocator::try_new(481_772_000, 10).unwrap(),
            TxLocator::try_new(481_772_005, 7).unwrap(),
            TxLocator::try_new(481_772_005, 7).unwrap(), // duplicate deduplicated
        ];
        let req = GetTransactionsRequestV1::from_locators(&locs, TX_REQ_FLAG_SUPPORT_V0).unwrap();
        let bytes = req.to_wincode_bytes().unwrap();
        let decoded = GetTransactionsRequestV1::from_wincode_bytes(&bytes)
            .unwrap()
            .decode_locators(100)
            .unwrap();
        assert_eq!(
            decoded,
            vec![
                TxLocator::try_new(481_772_000, 10).unwrap(),
                TxLocator::try_new(481_772_005, 7).unwrap(),
                TxLocator::try_new(481_772_005, 42).unwrap(),
            ]
        );

        let msg_req = GetMessageStatusRequestV1 {
            version: WIRE_VERSION_V1,
            flags: MSG_STATUS_FLAG_INCLUDE_SIGNATURE,
            message_hash: [0xAB; 32],
            hint: MessageStatusHintV1::RecentBlockhash([0xCD; 32]),
        };
        let msg_bytes = encode_wincode(&msg_req).unwrap();
        assert_eq!(msg_bytes.len(), 1 + 1 + 32 + 1 + 32); // 67 B exact!
        assert_eq!(
            decode_wincode_bounded::<GetMessageStatusRequestV1>(&msg_bytes).unwrap(),
            msg_req
        );

        let unscoped = GetMessageStatusRequestV1 {
            version: WIRE_VERSION_V1,
            flags: MSG_STATUS_FLAG_SEARCH_HISTORY,
            message_hash: [0x11; 32],
            hint: MessageStatusHintV1::None,
        };
        assert_eq!(encode_wincode(&unscoped).unwrap().len(), 35); // 35 B exact!
    }

    #[test]
    fn address_page_to_json_bytes_and_visit_entries_match_exact() {
        let prog_token = mk_pk(1);
        let prog_defi = mk_pk(2);
        let ata = RelatedAccountMeta {
            address: mk_pk(10),
            owner_program: prog_token,
            relation_kind: RELATION_SPL_TOKEN_ATA,
        };
        let pda_a = RelatedAccountMeta {
            address: mk_pk(11),
            owner_program: prog_defi,
            relation_kind: RELATION_PDA_SEED,
        };
        let pda_b = RelatedAccountMeta {
            address: mk_pk(12),
            owner_program: prog_defi,
            relation_kind: RELATION_PDA_SEED,
        };

        let mut inputs = vec![
            PageTxInput {
                locator: TxLocator::try_new(500_000, 7).unwrap(),
                err: false,
                block_time: Some(1_760_000_100),
                touched_base: false,
                touched_related: vec![ata],
            },
            PageTxInput {
                locator: TxLocator::try_new(499_995, 2).unwrap(),
                err: true,
                block_time: Some(1_760_000_098),
                touched_base: true,
                touched_related: vec![ata],
            },
            PageTxInput {
                locator: TxLocator::try_new(499_995, 19).unwrap(),
                err: false,
                block_time: Some(1_760_000_098),
                touched_base: true,
                touched_related: vec![ata, pda_a, pda_b],
            },
        ];
        // Dense summary slot (10 txs > max_inline_offsets=4)
        for i in 0..10u32 {
            inputs.push(PageTxInput {
                locator: TxLocator::try_new(499_990, i * 3).unwrap(),
                err: false,
                block_time: Some(1_760_000_096),
                touched_base: true,
                touched_related: Vec::new(),
            });
        }

        let page = AddressTxPageBuilder {
            descending: true,
            max_inline_offsets: 4,
            include_status_bitmap: true,
            include_block_times: true,
            include_related_accounts: true,
            has_more: true,
            next_cursor: TxLocator::try_new(499_990, 0),
        }
        .build(&inputs)
        .unwrap();

        let json_val = page.to_json_value().unwrap();
        let json_bytes = page.to_json_bytes().unwrap();
        let parsed_from_bytes: Value = serde_json::from_slice(&json_bytes).unwrap();
        assert_eq!(parsed_from_bytes, json_val);

        // Verify visit_entries matches decode_entries 1:1
        let decoded = page.decode_entries().unwrap();
        let mut expected_txs = Vec::new();
        let mut expected_summaries = Vec::new();
        for s in &decoded.slots {
            match &s.hits {
                DecodedSlotHits::Single(t) => {
                    expected_txs.push((t.locator, s.block_time, t.err, t.account_indices.clone()));
                }
                DecodedSlotHits::Inline(ts) => {
                    for t in ts {
                        expected_txs.push((
                            t.locator,
                            s.block_time,
                            t.err,
                            t.account_indices.clone(),
                        ));
                    }
                }
                DecodedSlotHits::Summary { count } => {
                    expected_summaries.push((s.slot, s.block_time, *count));
                }
            }
        }
        let mut got_txs = Vec::new();
        let mut got_summaries = Vec::new();
        page.visit_entries(|ev| match ev {
            VisitedPageEvent::Tx {
                locator,
                block_time,
                err,
                account_indices,
            } => got_txs.push((locator, block_time, err, account_indices.to_vec())),
            VisitedPageEvent::SummarySlot {
                slot,
                block_time,
                tx_count,
            } => got_summaries.push((slot, block_time, tx_count)),
        })
        .unwrap();
        assert_eq!(got_txs, expected_txs);
        assert_eq!(got_summaries, expected_summaries);
    }

    #[test]
    fn single_tx_bundle_and_recent_blockhash_ring_roundtrip_and_expiry() {
        let bundle = SingleTxBundleV1 {
            version: WIRE_VERSION_V1,
            flags: SINGLE_TX_FLAG_HAS_METADATA | SINGLE_TX_FLAG_MESSAGE_V0,
            slot: 474_768_002,
            block_time: Some(1_795_829_274),
            tx_index: 1,
            signatures: vec![0x42; 64],
            wire_message: vec![0x80, 1, 0, 1, 1, 2, 3],
            metadata_bytes: vec![0xaa, 0xbb, 0xcc],
            metadata_pubkeys: vec![(7, mk_pk(7))],
        };
        let encoded = bundle.to_wincode_bytes().unwrap();
        let decoded = SingleTxBundleV1::from_wincode_bytes(&encoded).unwrap();
        assert_eq!(decoded, bundle);

        // Build a 200-block rolling window (slots 1000..1200, skipping every 3rd slot -> slot = 1000 + i*2)
        let entries: Vec<(u64, [u8; 32])> = (0u64..200)
            .map(|i| {
                let mut bh = [0u8; 32];
                bh[0..8].copy_from_slice(&i.to_le_bytes());
                (1000 + i * 2, bh)
            })
            .collect();
        let tip = entries.last().unwrap().0;
        let ring = RecentBlockhashesV1::new(tip, entries.clone());
        let ring_bytes = ring.to_wincode_bytes().unwrap();
        assert!(ring_bytes.len() < 8_000);
        let ring2 = RecentBlockhashesV1::from_wincode_bytes(&ring_bytes).unwrap();
        assert_eq!(ring2, ring);

        // Newest block (age 0) and age 149 are valid; age 150 is expired with exact last_valid_slot.
        assert_eq!(
            ring2.check_blockhash(&entries[199].1),
            RecentBlockhashCheck::Valid {
                slot: entries[199].0,
                tip_slot: tip
            }
        );
        assert_eq!(
            ring2.check_blockhash(&entries[50].1),
            RecentBlockhashCheck::Valid {
                slot: entries[50].0,
                tip_slot: tip
            }
        );
        assert_eq!(
            ring2.check_blockhash(&entries[49].1),
            RecentBlockhashCheck::Expired {
                slot: Some(entries[49].0),
                last_valid_slot: Some(entries[199].0),
                tip_slot: tip
            }
        );
        // Unknown ancient blockhash not in 200-block window -> definitively Expired.
        assert_eq!(
            ring2.check_blockhash(&[0xff; 32]),
            RecentBlockhashCheck::Expired {
                slot: None,
                last_valid_slot: None,
                tip_slot: tip
            }
        );
        // Empty ring fails open -> Unknown.
        assert_eq!(
            RecentBlockhashesV1::default().check_blockhash(&[0xff; 32]),
            RecentBlockhashCheck::Unknown
        );

        // `check_recent_slot`: O(1) skipped-slot-exact expiry checks matching `check_blockhash`.
        assert_eq!(ring2.oldest_valid_slot(), Some(entries[50].0));
        assert_eq!(
            ring2.check_recent_slot(entries[199].0),
            RecentBlockhashCheck::Valid {
                slot: entries[199].0,
                tip_slot: tip
            }
        );
        // Slightly ahead of cached tip (e.g. 1.5s edge cache skew) still reports Valid.
        assert_eq!(
            ring2.check_recent_slot(tip + 4),
            RecentBlockhashCheck::Valid {
                slot: tip + 4,
                tip_slot: tip
            }
        );
        assert_eq!(
            ring2.check_recent_slot(entries[50].0),
            RecentBlockhashCheck::Valid {
                slot: entries[50].0,
                tip_slot: tip
            }
        );
        assert_eq!(
            ring2.check_recent_slot(entries[49].0),
            RecentBlockhashCheck::Expired {
                slot: Some(entries[49].0),
                last_valid_slot: Some(entries[199].0),
                tip_slot: tip
            }
        );
        assert_eq!(
            ring2.check_recent_slot(10),
            RecentBlockhashCheck::Expired {
                slot: Some(10),
                last_valid_slot: None,
                tip_slot: tip
            }
        );
        // Under-filled ring fails open for older slots, returns Valid for loaded tip slots.
        let small_ring = RecentBlockhashesV1::new(entries[199].0, entries[180..].to_vec());
        assert_eq!(small_ring.oldest_valid_slot(), None);
        assert_eq!(
            small_ring.check_recent_slot(entries[190].0),
            RecentBlockhashCheck::Valid {
                slot: entries[190].0,
                tip_slot: tip
            }
        );
        assert_eq!(
            small_ring.check_recent_slot(entries[10].0),
            RecentBlockhashCheck::Unknown
        );

        // `MessageStatusHintV1::RecentSlot` + `TX_STATUS_FLAG_INCLUDE_VOTES` Wincode roundtrip.
        let status_req = GetTransactionStatusRequestV1 {
            version: WIRE_VERSION_V1,
            flags: TX_STATUS_FLAG_SEARCH_HISTORY | TX_STATUS_FLAG_INCLUDE_VOTES,
            message_hash: [0x5a; 32],
            hint: MessageStatusHintV1::RecentSlot(entries[199].0),
        };
        let enc_req = encode_wincode(&status_req).unwrap();
        let dec_req: GetTransactionStatusRequestV1 = decode_wincode_bounded(&enc_req).unwrap();
        assert_eq!(dec_req, status_req);
    }

    #[test]
    fn encode_message_status_response_slice_is_byte_identical_to_owned_wincode() {
        let occs = vec![
            MessageOccurrenceV1 {
                locator: TxLocator::try_new(430_000_012, 42).unwrap().raw(),
                commitment: COMMITMENT_FINALIZED,
                err_flag: TX_ERR_OK,
                signature: None,
            },
            MessageOccurrenceV1 {
                locator: TxLocator::try_new(430_000_013, 7).unwrap().raw(),
                commitment: COMMITMENT_CONFIRMED,
                err_flag: TX_ERR_FAILED,
                signature: Some([0x77u8; 64]),
            },
        ];
        let owned = GetMessageStatusResponseV1 {
            version: WIRE_VERSION_V1,
            status: MSG_STATUS_FOUND,
            context_slot: 430_000_099,
            occurrences: occs.clone(),
        };
        let owned_bytes = owned.to_wincode_bytes().unwrap();
        let slice_bytes = encode_message_status_response_slice(
            WIRE_VERSION_V1,
            MSG_STATUS_FOUND,
            430_000_099,
            &occs,
        )
        .unwrap();
        assert_eq!(slice_bytes, owned_bytes);
        assert_eq!(
            GetMessageStatusResponseV1::from_wincode_bytes(&slice_bytes).unwrap(),
            owned
        );
    }
}
