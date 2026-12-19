//! `wasm32`-clean binary layout, header/anchor parsing, skip-block selection, and PDA decoding
//! for per-epoch scalable address indexes (`BZAX02`) and compact wallet→PDA indexes (`BZPD01`).
//!
//! Designed for **O(1) single-Range-GET lookups** on both local NVMe (`pread`) and Cloudflare
//! Workers (`R2` byte ranges):
//! - `accounts.idx` (`BZAX02AI`): 64 B header + 512 KiB 16-bit prefix anchor table + sorted
//!   56 B account records → ~23 KB single Range GET for a 26.7M-account epoch.
//! - `postings.bin` (`BZAX02PS`): concatenated delta-varint `AddressTxPageV1` single-account
//!   chunks (`FLAG_HAS_STATUS_BITMAP`, no redundant block times).
//! - `skips.bin` (`BZAX02SK`): 24 B skip-block descriptors for hot accounts (`> 1` chunk).
//! - `block_times.bin` (`BZAX02BT`): dense `432_000 × i64` per-slot timestamps (~3.45 MB/epoch).
//! - `pda_programs.bin` / `pda_wallets.idx` / `pda_links.bin` (`BZPD01`): compact prefix-anchored
//!   wallet→program PDA index (48 B/wallet, 48 B/link) usable both per-epoch and globally.

use crate::{
    AddressTxPageV1, FLAG_HAS_STATUS_BITMAP, Pubkey32, RELATION_GENERIC, RELATION_PDA_SEED,
    RELATION_SPL_TOKEN_ATA, RELATION_TOKEN_2022_ATA, RegisteredPda, ShardSkipBlock, TxLocator,
    WIRE_VERSION_V1,
};
use serde::{Deserialize, Serialize};
use std::io;

// ---------------------------------------------------------------------------
// BZAX02 (Per-Epoch Prefix-Anchored Address Index)
// ---------------------------------------------------------------------------

pub const BZAX02_ACCOUNTS_MAGIC: &[u8; 8] = b"BZAX02AI";
pub const BZAX02_POSTINGS_MAGIC: &[u8; 8] = b"BZAX02PS";
pub const BZAX02_SKIPS_MAGIC: &[u8; 8] = b"BZAX02SK";
pub const BZAX02_BLOCK_TIMES_MAGIC: &[u8; 8] = b"BZAX02BT";
pub const BZAX02_VERSION: u32 = 2;

pub const BZAX02_FLAG_VOTES_EXCLUDED: u32 = 1 << 0;
pub const BZAX02_FLAG_HAS_BLOCK_TIMES: u32 = 1 << 1;
pub const BZAX02_FLAG_HAS_SKIP_TABLE: u32 = 1 << 2;
pub const BZAX02_FLAG_HAS_PDA_INDEX: u32 = 1 << 3;

pub const BZAX02_PREFIX_TABLE_LEN: usize = 65_537;
pub const BZAX02_ACCOUNTS_FIXED_HEADER_BYTES: usize = 64;
pub const BZAX02_ACCOUNTS_PREFIX_TABLE_BYTES: usize = BZAX02_PREFIX_TABLE_LEN * 8;
pub const BZAX02_ACCOUNTS_HEADER_BYTES: usize =
    BZAX02_ACCOUNTS_FIXED_HEADER_BYTES + BZAX02_ACCOUNTS_PREFIX_TABLE_BYTES;
pub const BZAX02_ACCOUNT_RECORD_BYTES: usize = 56;
pub const BZAX02_POSTINGS_HEADER_BYTES: usize = 16;
pub const BZAX02_SKIPS_HEADER_BYTES: usize = 16;
pub const BZAX02_SKIP_RECORD_BYTES: usize = 24;
pub const BZAX02_BLOCK_TIMES_HEADER_BYTES: usize = 32;

/// Maximum distinct slots packed into a single `BZAX02` posting chunk.
pub const BZAX02_DEFAULT_CHUNK_SLOTS: usize = 256;
/// Maximum transactions packed into a single `BZAX02` posting chunk before flushing on slot boundary.
pub const BZAX02_DEFAULT_CHUNK_MAX_TXS: usize = 32_768;

pub const BZAX02_MULTI_SKIP_BIT: u32 = 1 << 31;
pub const BZAX02_SLOT_REL_MASK: u32 = !BZAX02_MULTI_SKIP_BIT;

pub const BZAX02_ACCOUNTS_FILE: &str = "accounts.idx";
pub const BZAX02_POSTINGS_FILE: &str = "postings.bin";
pub const BZAX02_SKIPS_FILE: &str = "skips.bin";
pub const BZAX02_BLOCK_TIMES_FILE: &str = "block_times.bin";
pub const BZAX02_META_FILE: &str = "meta.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bzax02AccountsHeader {
    pub version: u32,
    pub flags: u32,
    pub epoch: u64,
    pub epoch_first_slot: u64,
    pub first_slot: u64,
    pub last_slot: u64,
    pub account_count: u64,
    pub total_postings: u64,
}

impl Bzax02AccountsHeader {
    pub fn encode(&self) -> [u8; BZAX02_ACCOUNTS_FIXED_HEADER_BYTES] {
        let mut out = [0u8; BZAX02_ACCOUNTS_FIXED_HEADER_BYTES];
        out[0..8].copy_from_slice(BZAX02_ACCOUNTS_MAGIC);
        out[8..12].copy_from_slice(&self.version.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..24].copy_from_slice(&self.epoch.to_le_bytes());
        out[24..32].copy_from_slice(&self.epoch_first_slot.to_le_bytes());
        out[32..40].copy_from_slice(&self.first_slot.to_le_bytes());
        out[40..48].copy_from_slice(&self.last_slot.to_le_bytes());
        out[48..56].copy_from_slice(&self.account_count.to_le_bytes());
        out[56..64].copy_from_slice(&self.total_postings.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < BZAX02_ACCOUNTS_FIXED_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated BZAX02 accounts.idx header",
            ));
        }
        if &bytes[0..8] != BZAX02_ACCOUNTS_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid BZAX02 accounts.idx magic",
            ));
        }
        let version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        if version != BZAX02_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported BZAX02 accounts.idx version {version}"),
            ));
        }
        Ok(Self {
            version,
            flags: u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
            epoch: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            epoch_first_slot: u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
            first_slot: u64::from_le_bytes(bytes[32..40].try_into().unwrap()),
            last_slot: u64::from_le_bytes(bytes[40..48].try_into().unwrap()),
            account_count: u64::from_le_bytes(bytes[48..56].try_into().unwrap()),
            total_postings: u64::from_le_bytes(bytes[56..64].try_into().unwrap()),
        })
    }

    #[inline]
    pub fn votes_excluded(&self) -> bool {
        (self.flags & BZAX02_FLAG_VOTES_EXCLUDED) != 0
    }
}

/// Fixed 56-byte account directory row in `accounts.idx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bzax02AccountRecord {
    pub pubkey: Pubkey32,
    /// Byte offset into `postings.bin` (when `!is_multi_skip`) or `skips.bin` (when `is_multi_skip`).
    pub data_offset: u64,
    /// Byte length of the inline `AddressTxPageV1` chunk or of the skip-block array in `skips.bin`.
    pub data_len: u32,
    /// Total postings for this account in this epoch (saturating at `u32::MAX`).
    pub tx_count: u32,
    /// Relative first slot (`first_slot - epoch_first_slot`).
    pub first_slot_rel: u32,
    /// Relative last slot (`last_slot - epoch_first_slot`).
    pub last_slot_rel: u32,
    /// `false` => 1 chunk directly in `postings.bin`; `true` => skip array in `skips.bin`.
    pub is_multi_skip: bool,
}

impl Bzax02AccountRecord {
    #[inline]
    pub fn encode_into(&self, out: &mut [u8; BZAX02_ACCOUNT_RECORD_BYTES]) {
        out[0..32].copy_from_slice(&self.pubkey);
        out[32..40].copy_from_slice(&self.data_offset.to_le_bytes());
        out[40..44].copy_from_slice(&self.data_len.to_le_bytes());
        out[44..48].copy_from_slice(&self.tx_count.to_le_bytes());
        out[48..52].copy_from_slice(&self.first_slot_rel.to_le_bytes());
        let packed_last = (self.last_slot_rel & BZAX02_SLOT_REL_MASK)
            | if self.is_multi_skip {
                BZAX02_MULTI_SKIP_BIT
            } else {
                0
            };
        out[52..56].copy_from_slice(&packed_last.to_le_bytes());
    }

    #[inline]
    pub fn decode(bytes: &[u8]) -> Self {
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(&bytes[0..32]);
        let packed_last = u32::from_le_bytes(bytes[52..56].try_into().unwrap());
        Self {
            pubkey,
            data_offset: u64::from_le_bytes(bytes[32..40].try_into().unwrap()),
            data_len: u32::from_le_bytes(bytes[40..44].try_into().unwrap()),
            tx_count: u32::from_le_bytes(bytes[44..48].try_into().unwrap()),
            first_slot_rel: u32::from_le_bytes(bytes[48..52].try_into().unwrap()),
            last_slot_rel: packed_last & BZAX02_SLOT_REL_MASK,
            is_multi_skip: (packed_last & BZAX02_MULTI_SKIP_BIT) != 0,
        }
    }

    #[inline]
    pub fn first_slot(&self, epoch_first_slot: u64) -> u64 {
        epoch_first_slot + u64::from(self.first_slot_rel)
    }

    #[inline]
    pub fn last_slot(&self, epoch_first_slot: u64) -> u64 {
        epoch_first_slot + u64::from(self.last_slot_rel)
    }

    /// Convert a single-chunk inline record directly into a [`ShardSkipBlock`].
    #[inline]
    pub fn as_single_skip_block(&self, epoch_first_slot: u64) -> ShardSkipBlock {
        ShardSkipBlock {
            first_slot: self.first_slot(epoch_first_slot),
            last_slot: self.last_slot(epoch_first_slot),
            byte_offset: self.data_offset,
            byte_len: self.data_len,
            tx_count: self.tx_count,
        }
    }
}

/// Fixed 24-byte skip-block descriptor stored in `skips.bin` for hot accounts (`> 1` chunk).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bzax02SkipBlock {
    pub first_slot_rel: u32,
    pub last_slot_rel: u32,
    pub byte_offset: u64,
    pub byte_len: u32,
    pub tx_count: u32,
}

impl Bzax02SkipBlock {
    #[inline]
    pub fn encode_into(&self, out: &mut [u8; BZAX02_SKIP_RECORD_BYTES]) {
        out[0..4].copy_from_slice(&self.first_slot_rel.to_le_bytes());
        out[4..8].copy_from_slice(&self.last_slot_rel.to_le_bytes());
        out[8..16].copy_from_slice(&self.byte_offset.to_le_bytes());
        out[16..20].copy_from_slice(&self.byte_len.to_le_bytes());
        out[20..24].copy_from_slice(&self.tx_count.to_le_bytes());
    }

    #[inline]
    pub fn decode(bytes: &[u8]) -> Self {
        Self {
            first_slot_rel: u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
            last_slot_rel: u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
            byte_offset: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            byte_len: u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
            tx_count: u32::from_le_bytes(bytes[20..24].try_into().unwrap()),
        }
    }

    #[inline]
    pub fn to_shard_skip_block(&self, epoch_first_slot: u64) -> ShardSkipBlock {
        ShardSkipBlock {
            first_slot: epoch_first_slot + u64::from(self.first_slot_rel),
            last_slot: epoch_first_slot + u64::from(self.last_slot_rel),
            byte_offset: self.byte_offset,
            byte_len: self.byte_len,
            tx_count: self.tx_count,
        }
    }
}

/// Decode an entire skip-block byte slice fetched from `skips.bin` into [`ShardSkipBlock`]s.
pub fn decode_bzax02_skip_blocks(
    bytes: &[u8],
    epoch_first_slot: u64,
) -> io::Result<Vec<ShardSkipBlock>> {
    if bytes.len() % BZAX02_SKIP_RECORD_BYTES != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "BZAX02 skip slice length {} is not a multiple of {BZAX02_SKIP_RECORD_BYTES}",
                bytes.len()
            ),
        ));
    }
    let count = bytes.len() / BZAX02_SKIP_RECORD_BYTES;
    let mut out = Vec::with_capacity(count);
    for chunk in bytes.chunks_exact(BZAX02_SKIP_RECORD_BYTES) {
        out.push(Bzax02SkipBlock::decode(chunk).to_shard_skip_block(epoch_first_slot));
    }
    Ok(out)
}

/// Parse the 65,537-entry 16-bit prefix anchor table (used by both `accounts.idx` and `pda_wallets.idx`).
pub fn decode_prefix_table_16(bytes: &[u8], expected_total: u64) -> io::Result<Vec<u64>> {
    if bytes.len() < BZAX02_ACCOUNTS_PREFIX_TABLE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated 16-bit prefix table",
        ));
    }
    let mut table = Vec::with_capacity(BZAX02_PREFIX_TABLE_LEN);
    let mut prev = 0u64;
    for chunk in bytes[..BZAX02_ACCOUNTS_PREFIX_TABLE_BYTES].chunks_exact(8) {
        let v = u64::from_le_bytes(chunk.try_into().unwrap());
        if v < prev {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "non-monotonic 16-bit prefix table",
            ));
        }
        table.push(v);
        prev = v;
    }
    if table[BZAX02_PREFIX_TABLE_LEN - 1] != expected_total {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "prefix table tail {} != record count {}",
                table[BZAX02_PREFIX_TABLE_LEN - 1],
                expected_total
            ),
        ));
    }
    Ok(table)
}

#[inline]
pub fn pubkey_prefix_16(pubkey: &Pubkey32) -> usize {
    usize::from(u16::from_be_bytes([pubkey[0], pubkey[1]]))
}

/// Compute the exact byte range `[start, end)` inside `accounts.idx` for `pubkey`'s 16-bit bucket.
#[inline]
pub fn bzax02_account_bucket_byte_range(prefix: &[u64], pubkey: &Pubkey32) -> Option<(u64, u64)> {
    let p = pubkey_prefix_16(pubkey);
    let lo = prefix[p];
    let hi = prefix[p + 1];
    if lo >= hi {
        return None;
    }
    let base = BZAX02_ACCOUNTS_HEADER_BYTES as u64;
    let rec = BZAX02_ACCOUNT_RECORD_BYTES as u64;
    Some((base + lo * rec, base + hi * rec))
}

/// Binary-search a fetched 16-bit bucket byte slice from `accounts.idx` for `pubkey`.
#[inline]
pub fn search_bzax02_account_bucket(
    bucket_bytes: &[u8],
    pubkey: &Pubkey32,
) -> Option<Bzax02AccountRecord> {
    let count = bucket_bytes.len() / BZAX02_ACCOUNT_RECORD_BYTES;
    if count == 0 {
        return None;
    }
    let mut lo = 0usize;
    let mut hi = count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let off = mid * BZAX02_ACCOUNT_RECORD_BYTES;
        let key = &bucket_bytes[off..off + 32];
        match key.cmp(pubkey.as_slice()) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => {
                return Some(Bzax02AccountRecord::decode(
                    &bucket_bytes[off..off + BZAX02_ACCOUNT_RECORD_BYTES],
                ));
            }
        }
    }
    None
}

/// Parse a `block_times.bin` (`BZAX02BT`) file into `(epoch_first_slot, Vec<i64>)`.
pub fn decode_bzax02_block_times(bytes: &[u8]) -> io::Result<(u64, Vec<i64>)> {
    if bytes.len() < BZAX02_BLOCK_TIMES_HEADER_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated BZAX02 block_times.bin header",
        ));
    }
    if &bytes[0..8] != BZAX02_BLOCK_TIMES_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid BZAX02 block_times.bin magic",
        ));
    }
    let version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if version != BZAX02_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported BZAX02 block_times.bin version {version}"),
        ));
    }
    let slot_count = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
    let epoch_first_slot = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let expected = BZAX02_BLOCK_TIMES_HEADER_BYTES + slot_count * 8;
    if bytes.len() < expected {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!(
                "block_times.bin truncated: got {} bytes, expected {expected}",
                bytes.len()
            ),
        ));
    }
    let mut times = Vec::with_capacity(slot_count);
    for chunk in bytes[BZAX02_BLOCK_TIMES_HEADER_BYTES..expected].chunks_exact(8) {
        times.push(i64::from_le_bytes(chunk.try_into().unwrap()));
    }
    Ok((epoch_first_slot, times))
}

pub fn encode_bzax02_block_times_header(epoch_first_slot: u64, slot_count: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(BZAX02_BLOCK_TIMES_MAGIC);
    out[8..12].copy_from_slice(&BZAX02_VERSION.to_le_bytes());
    out[12..16].copy_from_slice(&slot_count.to_le_bytes());
    out[16..24].copy_from_slice(&epoch_first_slot.to_le_bytes());
    out
}

pub fn encode_bzax02_postings_header() -> [u8; BZAX02_POSTINGS_HEADER_BYTES] {
    let mut out = [0u8; BZAX02_POSTINGS_HEADER_BYTES];
    out[0..8].copy_from_slice(BZAX02_POSTINGS_MAGIC);
    out[8..12].copy_from_slice(&BZAX02_VERSION.to_le_bytes());
    out
}

pub fn encode_bzax02_skips_header() -> [u8; BZAX02_SKIPS_HEADER_BYTES] {
    let mut out = [0u8; BZAX02_SKIPS_HEADER_BYTES];
    out[0..8].copy_from_slice(BZAX02_SKIPS_MAGIC);
    out[8..12].copy_from_slice(&BZAX02_VERSION.to_le_bytes());
    out
}

/// Metadata written to `epoch-<E>/meta.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Bzax02EpochMeta {
    pub schema: String,
    pub epoch: u64,
    pub epoch_first_slot: u64,
    pub first_slot: u64,
    pub last_slot: u64,
    pub blocks: u64,
    pub transactions: u64,
    pub accounts: u64,
    pub multi_skip_accounts: u64,
    pub total_postings: u64,
    pub total_chunks: u64,
    pub votes_excluded: bool,
    pub has_pda_index: bool,
    pub accounts_idx_bytes: u64,
    pub postings_bin_bytes: u64,
    pub skips_bin_bytes: u64,
    pub block_times_bin_bytes: u64,
    #[serde(default)]
    pub pda_wallets: u64,
    #[serde(default)]
    pub pda_links: u64,
    #[serde(default)]
    pub pda_programs: u32,
}

pub const BZAX02_META_SCHEMA: &str = "blockzilla-address-epoch-v2";

// ---------------------------------------------------------------------------
// BZPD01 (Compact Prefix-Anchored Wallet -> Program PDA Index)
// ---------------------------------------------------------------------------

pub const BZPD01_PROGRAMS_MAGIC: &[u8; 8] = b"BZPD01PR";
pub const BZPD01_WALLETS_MAGIC: &[u8; 8] = b"BZPD01WI";
pub const BZPD01_LINKS_MAGIC: &[u8; 8] = b"BZPD01LK";
pub const BZPD01_VERSION: u32 = 1;

pub const BZPD01_PROGRAMS_FILE: &str = "pda_programs.bin";
pub const BZPD01_WALLETS_FILE: &str = "pda_wallets.idx";
pub const BZPD01_LINKS_FILE: &str = "pda_links.bin";
pub const BZPD01_META_FILE: &str = "pda_meta.json";

pub const BZPD01_PROGRAMS_HEADER_BYTES: usize = 16;
pub const BZPD01_WALLETS_FIXED_HEADER_BYTES: usize = 64;
pub const BZPD01_WALLETS_HEADER_BYTES: usize =
    BZPD01_WALLETS_FIXED_HEADER_BYTES + BZAX02_ACCOUNTS_PREFIX_TABLE_BYTES;
pub const BZPD01_WALLET_RECORD_BYTES: usize = 48;
pub const BZPD01_LINKS_HEADER_BYTES: usize = 16;
pub const BZPD01_LINK_RECORD_BYTES: usize = 48;

/// SPL Token program pubkey (`TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`).
pub const SPL_TOKEN_PROGRAM_BYTES: Pubkey32 = [
    6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172, 28, 180, 133, 237,
    95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169,
];

/// SPL Token-2022 program pubkey (`TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`).
pub const TOKEN_2022_PROGRAM_BYTES: Pubkey32 = [
    6, 221, 246, 225, 238, 117, 143, 222, 24, 66, 93, 188, 228, 108, 205, 218, 182, 26, 252, 77,
    131, 185, 13, 39, 254, 189, 249, 40, 216, 161, 139, 252,
];

/// Map `FWPDAE01` `(kind, owner_program)` into `tx-locator-wire` `RELATION_*` constant.
#[inline]
pub fn classify_fwpda_relation_kind(fwpda_kind: u8, owner_program: Option<&Pubkey32>) -> u8 {
    match fwpda_kind {
        1 | 2 => {
            if let Some(prog) = owner_program {
                if *prog == TOKEN_2022_PROGRAM_BYTES {
                    return RELATION_TOKEN_2022_ATA;
                }
                if *prog == SPL_TOKEN_PROGRAM_BYTES {
                    return RELATION_SPL_TOKEN_ATA;
                }
            }
            if fwpda_kind == 1 {
                RELATION_SPL_TOKEN_ATA
            } else {
                RELATION_GENERIC
            }
        }
        3 => RELATION_PDA_SEED,
        _ => RELATION_GENERIC,
    }
}

/// Priority score matching `blockzilla-wallet-index` `pda_fact_priority`.
#[inline]
pub const fn pda_evidence_priority(evidence_basis: u8) -> u8 {
    match evidence_basis {
        1 => 5, // VerifiedAtaSeedsAndInstruction
        3 => 4, // VerifiedCreateAccountWithSeed
        2 => 3, // VerifiedAtaSeedsAndTokenBalance
        4 => 2, // RecordedTokenOwner
        5 => 1, // OffCurveCreateAccountWithSigner
        _ => 0,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bzpd01WalletsHeader {
    pub version: u32,
    pub program_count: u32,
    pub wallet_count: u64,
    pub link_count: u64,
    pub first_epoch: u64,
    pub last_epoch: u64,
}

impl Bzpd01WalletsHeader {
    pub fn encode(&self) -> [u8; BZPD01_WALLETS_FIXED_HEADER_BYTES] {
        let mut out = [0u8; BZPD01_WALLETS_FIXED_HEADER_BYTES];
        out[0..8].copy_from_slice(BZPD01_WALLETS_MAGIC);
        out[8..12].copy_from_slice(&self.version.to_le_bytes());
        out[12..16].copy_from_slice(&self.program_count.to_le_bytes());
        out[16..24].copy_from_slice(&self.wallet_count.to_le_bytes());
        out[24..32].copy_from_slice(&self.link_count.to_le_bytes());
        out[32..40].copy_from_slice(&self.first_epoch.to_le_bytes());
        out[40..48].copy_from_slice(&self.last_epoch.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < BZPD01_WALLETS_FIXED_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated BZPD01 pda_wallets.idx header",
            ));
        }
        if &bytes[0..8] != BZPD01_WALLETS_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid BZPD01 pda_wallets.idx magic",
            ));
        }
        let version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        if version != BZPD01_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported BZPD01 version {version}"),
            ));
        }
        Ok(Self {
            version,
            program_count: u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
            wallet_count: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            link_count: u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
            first_epoch: u64::from_le_bytes(bytes[32..40].try_into().unwrap()),
            last_epoch: u64::from_le_bytes(bytes[40..48].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bzpd01WalletRecord {
    pub wallet: Pubkey32,
    pub links_offset: u64,
    pub links_count: u32,
    pub flags: u32,
}

impl Bzpd01WalletRecord {
    #[inline]
    pub fn encode_into(&self, out: &mut [u8; BZPD01_WALLET_RECORD_BYTES]) {
        out[0..32].copy_from_slice(&self.wallet);
        out[32..40].copy_from_slice(&self.links_offset.to_le_bytes());
        out[40..44].copy_from_slice(&self.links_count.to_le_bytes());
        out[44..48].copy_from_slice(&self.flags.to_le_bytes());
    }

    #[inline]
    pub fn decode(bytes: &[u8]) -> Self {
        let mut wallet = [0u8; 32];
        wallet.copy_from_slice(&bytes[0..32]);
        Self {
            wallet,
            links_offset: u64::from_le_bytes(bytes[32..40].try_into().unwrap()),
            links_count: u32::from_le_bytes(bytes[40..44].try_into().unwrap()),
            flags: u32::from_le_bytes(bytes[44..48].try_into().unwrap()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bzpd01LinkRecord {
    pub pda: Pubkey32,
    /// 1-based index into `pda_programs.bin` (`0` = unknown/none).
    pub owner_program_idx: u32,
    pub relation_kind: u8,
    pub confidence: u8,
    pub evidence_basis: u8,
    pub flags: u8,
    pub first_slot: u64,
}

impl Bzpd01LinkRecord {
    #[inline]
    pub fn encode_into(&self, out: &mut [u8; BZPD01_LINK_RECORD_BYTES]) {
        out[0..32].copy_from_slice(&self.pda);
        out[32..36].copy_from_slice(&self.owner_program_idx.to_le_bytes());
        out[36] = self.relation_kind;
        out[37] = self.confidence;
        out[38] = self.evidence_basis;
        out[39] = self.flags;
        out[40..48].copy_from_slice(&self.first_slot.to_le_bytes());
    }

    #[inline]
    pub fn decode(bytes: &[u8]) -> Self {
        let mut pda = [0u8; 32];
        pda.copy_from_slice(&bytes[0..32]);
        Self {
            pda,
            owner_program_idx: u32::from_le_bytes(bytes[32..36].try_into().unwrap()),
            relation_kind: bytes[36],
            confidence: bytes[37],
            evidence_basis: bytes[38],
            flags: bytes[39],
            first_slot: u64::from_le_bytes(bytes[40..48].try_into().unwrap()),
        }
    }

    #[inline]
    pub fn to_registered_pda(&self, wallet: Pubkey32, programs: &[Pubkey32]) -> RegisteredPda {
        let owner_program = if self.owner_program_idx == 0 {
            [0u8; 32]
        } else {
            programs
                .get((self.owner_program_idx - 1) as usize)
                .copied()
                .unwrap_or([0u8; 32])
        };
        RegisteredPda {
            wallet,
            pda: self.pda,
            owner_program,
            relation_kind: self.relation_kind,
            first_slot: self.first_slot,
            last_slot: u64::MAX,
        }
    }
}

pub fn decode_bzpd01_programs(bytes: &[u8]) -> io::Result<Vec<Pubkey32>> {
    if bytes.len() < BZPD01_PROGRAMS_HEADER_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated BZPD01 pda_programs.bin header",
        ));
    }
    if &bytes[0..8] != BZPD01_PROGRAMS_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid BZPD01 pda_programs.bin magic",
        ));
    }
    let version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if version != BZPD01_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported BZPD01 pda_programs.bin version {version}"),
        ));
    }
    let count = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
    let expected = BZPD01_PROGRAMS_HEADER_BYTES + count * 32;
    if bytes.len() < expected {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated BZPD01 pda_programs.bin payload",
        ));
    }
    let mut out = Vec::with_capacity(count);
    for chunk in bytes[BZPD01_PROGRAMS_HEADER_BYTES..expected].chunks_exact(32) {
        out.push(chunk.try_into().unwrap());
    }
    Ok(out)
}

pub fn encode_bzpd01_programs(programs: &[Pubkey32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(BZPD01_PROGRAMS_HEADER_BYTES + programs.len() * 32);
    out.extend_from_slice(BZPD01_PROGRAMS_MAGIC);
    out.extend_from_slice(&BZPD01_VERSION.to_le_bytes());
    out.extend_from_slice(&(programs.len() as u32).to_le_bytes());
    for p in programs {
        out.extend_from_slice(p);
    }
    out
}

pub fn encode_bzpd01_links_header() -> [u8; BZPD01_LINKS_HEADER_BYTES] {
    let mut out = [0u8; BZPD01_LINKS_HEADER_BYTES];
    out[0..8].copy_from_slice(BZPD01_LINKS_MAGIC);
    out[8..12].copy_from_slice(&BZPD01_VERSION.to_le_bytes());
    out
}

#[inline]
pub fn bzpd01_wallet_bucket_byte_range(prefix: &[u64], wallet: &Pubkey32) -> Option<(u64, u64)> {
    let p = pubkey_prefix_16(wallet);
    let lo = prefix[p];
    let hi = prefix[p + 1];
    if lo >= hi {
        return None;
    }
    let base = BZPD01_WALLETS_HEADER_BYTES as u64;
    let rec = BZPD01_WALLET_RECORD_BYTES as u64;
    Some((base + lo * rec, base + hi * rec))
}

#[inline]
pub fn search_bzpd01_wallet_bucket(
    bucket_bytes: &[u8],
    wallet: &Pubkey32,
) -> Option<Bzpd01WalletRecord> {
    let count = bucket_bytes.len() / BZPD01_WALLET_RECORD_BYTES;
    if count == 0 {
        return None;
    }
    let mut lo = 0usize;
    let mut hi = count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let off = mid * BZPD01_WALLET_RECORD_BYTES;
        let key = &bucket_bytes[off..off + 32];
        match key.cmp(wallet.as_slice()) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => {
                return Some(Bzpd01WalletRecord::decode(
                    &bucket_bytes[off..off + BZPD01_WALLET_RECORD_BYTES],
                ));
            }
        }
    }
    None
}

pub fn decode_bzpd01_links(
    wallet: Pubkey32,
    bytes: &[u8],
    programs: &[Pubkey32],
) -> io::Result<Vec<RegisteredPda>> {
    if bytes.len() % BZPD01_LINK_RECORD_BYTES != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "BZPD01 link slice length not a multiple of 48",
        ));
    }
    let count = bytes.len() / BZPD01_LINK_RECORD_BYTES;
    let mut out = Vec::with_capacity(count);
    for chunk in bytes.chunks_exact(BZPD01_LINK_RECORD_BYTES) {
        out.push(Bzpd01LinkRecord::decode(chunk).to_registered_pda(wallet, programs));
    }
    Ok(out)
}

/// Pack `(slot_rel, tx_index, err)` into one canonical ascending `u64`:
/// - `bits [63..32]`: `slot_rel` (`slot - epoch_first_slot`)
/// - `bits [31..1]`:  `tx_index` (`0 ..= TX_INDEX_MAX`)
/// - `bit  [0]`:      `err` (`1` = failed, `0` = ok)
#[inline(always)]
pub const fn pack_bzax02_loc(slot_rel: u32, tx_index: u32, err: bool) -> u64 {
    ((slot_rel as u64) << 32) | ((tx_index as u64) << 1) | (err as u64)
}

#[inline(always)]
pub const fn unpack_bzax02_slot_rel(packed_loc: u64) -> u32 {
    (packed_loc >> 32) as u32
}

#[inline(always)]
pub const fn unpack_bzax02_tx_index(packed_loc: u64) -> u32 {
    ((packed_loc >> 1) & 0x7fff_ffff) as u32
}

#[inline(always)]
pub const fn unpack_bzax02_err(packed_loc: u64) -> bool {
    (packed_loc & 1) != 0
}

#[inline(always)]
fn push_uleb128_u64(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline(always)]
fn push_uleb128_u32(out: &mut Vec<u8>, mut v: u32) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Reusable zero-allocation scratch buffers for direct LEB128 `BZAX02` chunk encoding.
/// Allocate once per worker thread; zero heap allocations across millions of chunks.
#[derive(Debug, Default)]
pub struct Bzax02ChunkEncoderScratch {
    slot_deltas_bytes: Vec<u8>,
    slot_tags_bytes: Vec<u8>,
    inline_deltas_bytes: Vec<u8>,
    status_bitmap: Vec<u8>,
}

impl Bzax02ChunkEncoderScratch {
    pub fn with_default_capacity() -> Self {
        Self {
            slot_deltas_bytes: Vec::with_capacity(512),
            slot_tags_bytes: Vec::with_capacity(1024),
            inline_deltas_bytes: Vec::with_capacity(4096),
            status_bitmap: Vec::with_capacity(512),
        }
    }
}

/// Directly append a canonical `wincode` LEB128 single-account `AddressTxPageV1` chunk
/// (`FLAG_HAS_STATUS_BITMAP`, ascending, no block times, no related accounts) from strictly
/// ascending `packed_locs` straight onto `out_buf` with **zero per-chunk heap allocations**
/// and **zero intermediate copies**. Returns the exact number of bytes appended.
pub fn encode_bzax02_packed_chunk_append(
    epoch_first_slot: u64,
    packed_locs: &[u64],
    scratch: &mut Bzax02ChunkEncoderScratch,
    out_buf: &mut Vec<u8>,
) -> io::Result<u32> {
    let n = packed_locs.len();
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot encode empty BZAX02 posting chunk",
        ));
    }
    let start_len = out_buf.len();

    // Fast path for single-posting accounts (~60% of all accounts in an epoch!):
    // zero scratch touches, ~12 bytes written directly onto `out_buf`.
    if n == 1 {
        let p = packed_locs[0];
        let base_slot = epoch_first_slot + u64::from(unpack_bzax02_slot_rel(p));
        let tx_index = unpack_bzax02_tx_index(p);
        if tx_index > TxLocator::TX_INDEX_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tx_index exceeds TX_INDEX_MAX",
            ));
        }
        out_buf.reserve(24);
        out_buf.extend_from_slice(&[WIRE_VERSION_V1, FLAG_HAS_STATUS_BITMAP, 0, 0]);
        push_uleb128_u64(out_buf, base_slot);
        out_buf.push(0); // slot_deltas_minus_1 len = 0
        out_buf.push(1); // slot_tags len = 1
        push_uleb128_u32(out_buf, tx_index << 1); // SlotTag::Single(tx_index)
        out_buf.extend_from_slice(&[
            0, // inline_offset_deltas len = 0
            0, // tx_account_refs len = 0
            0, // tx_multi_account_deltas len = 0
            1, // tx_status_bitmap len = 1
            (p & 1) as u8,
            0, // block_time_deltas len = 0
            0, // next_cursor = 0
        ]);
        return Ok((out_buf.len() - start_len) as u32);
    }

    scratch.slot_deltas_bytes.clear();
    scratch.slot_tags_bytes.clear();
    scratch.inline_deltas_bytes.clear();
    let bitmap_len = n.div_ceil(8);
    scratch.status_bitmap.clear();
    scratch.status_bitmap.resize(bitmap_len, 0);

    let first_p = packed_locs[0];
    let first_slot_rel = unpack_bzax02_slot_rel(first_p);
    let base_slot = epoch_first_slot + u64::from(first_slot_rel);
    let mut prev_slot_rel = first_slot_rel;
    let mut slot_count = 0usize;
    let mut inline_count = 0usize;
    let mut bit_idx = 0usize;
    let mut pos = 0usize;

    while pos < n {
        let p0 = packed_locs[pos];
        let slot_rel = unpack_bzax02_slot_rel(p0);
        let mut end = pos + 1;
        while end < n && unpack_bzax02_slot_rel(packed_locs[end]) == slot_rel {
            end += 1;
        }

        if slot_count > 0 {
            if slot_rel <= prev_slot_rel {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "BZAX02 postings must be strictly ascending by slot",
                ));
            }
            push_uleb128_u64(
                &mut scratch.slot_deltas_bytes,
                u64::from(slot_rel - prev_slot_rel - 1),
            );
        }
        prev_slot_rel = slot_rel;
        slot_count += 1;

        let count = end - pos;
        if count == 1 {
            let tx_index = unpack_bzax02_tx_index(p0);
            if tx_index > TxLocator::TX_INDEX_MAX {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "tx_index exceeds TX_INDEX_MAX",
                ));
            }
            push_uleb128_u32(&mut scratch.slot_tags_bytes, tx_index << 1);
            if unpack_bzax02_err(p0) {
                scratch.status_bitmap[bit_idx >> 3] |= 1u8 << (bit_idx & 7);
            }
            bit_idx += 1;
        } else {
            let count_u32 = u32::try_from(count)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "slot count overflow"))?;
            if count_u32 > TxLocator::TX_INDEX_MAX + 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "slot tx count exceeds block limit",
                ));
            }
            // SlotTag::Inline(count) = ((count - 2) << 2) | 3
            push_uleb128_u32(&mut scratch.slot_tags_bytes, ((count_u32 - 2) << 2) | 3);
            let mut prev_off = 0u32;
            for (j, &p) in packed_locs[pos..end].iter().enumerate() {
                let off = unpack_bzax02_tx_index(p);
                if off > TxLocator::TX_INDEX_MAX {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "inline tx_index exceeds TX_INDEX_MAX",
                    ));
                }
                if j == 0 {
                    push_uleb128_u32(&mut scratch.inline_deltas_bytes, off);
                } else {
                    if off <= prev_off {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "BZAX02 postings must be strictly ascending within slot",
                        ));
                    }
                    push_uleb128_u32(&mut scratch.inline_deltas_bytes, off - prev_off - 1);
                }
                prev_off = off;
                if unpack_bzax02_err(p) {
                    scratch.status_bitmap[bit_idx >> 3] |= 1u8 << (bit_idx & 7);
                }
                bit_idx += 1;
            }
            inline_count += count;
        }

        pos = end;
    }

    let est_bytes = 32
        + scratch.slot_deltas_bytes.len()
        + scratch.slot_tags_bytes.len()
        + scratch.inline_deltas_bytes.len()
        + scratch.status_bitmap.len();
    out_buf.reserve(est_bytes);

    out_buf.extend_from_slice(&[WIRE_VERSION_V1, FLAG_HAS_STATUS_BITMAP, 0, 0]);
    push_uleb128_u64(out_buf, base_slot);
    push_uleb128_u64(out_buf, (slot_count - 1) as u64);
    out_buf.extend_from_slice(&scratch.slot_deltas_bytes);
    push_uleb128_u64(out_buf, slot_count as u64);
    out_buf.extend_from_slice(&scratch.slot_tags_bytes);
    push_uleb128_u64(out_buf, inline_count as u64);
    out_buf.extend_from_slice(&scratch.inline_deltas_bytes);
    out_buf.extend_from_slice(&[0, 0]); // tx_account_refs = [], tx_multi_account_deltas = []
    push_uleb128_u64(out_buf, scratch.status_bitmap.len() as u64);
    out_buf.extend_from_slice(&scratch.status_bitmap);
    out_buf.extend_from_slice(&[0, 0]); // block_time_deltas = [], next_cursor = 0

    let written = out_buf.len() - start_len;
    u32::try_from(written).map_err(|_| io::Error::other("BZAX02 chunk exceeds u32::MAX bytes"))
}

/// Helper to encode a single chunk of sorted `(TxLocator, err)` postings into a `BZAX02`
/// `AddressTxPageV1` wincode blob (status bitmap enabled, no duplicate block times).
pub fn encode_bzax02_posting_chunk_into(
    entries: &[(crate::TxLocator, bool)],
    out_buf: &mut Vec<u8>,
) -> io::Result<()> {
    let tmp: Vec<(crate::TxLocator, bool, Option<i64>)> =
        entries.iter().map(|&(loc, err)| (loc, err, None)).collect();
    let page = AddressTxPageV1::from_sorted_single_account_postings(&tmp, true, false)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    page.to_wincode_bytes_into(out_buf)
}

/// Zero-allocation variant that reuses caller's `entries_buf` (`(TxLocator, bool, Option<i64>)`).
pub fn encode_bzax02_posting_chunk_reusing(
    entries: &[(crate::TxLocator, bool, Option<i64>)],
    out_buf: &mut Vec<u8>,
) -> io::Result<()> {
    let page = AddressTxPageV1::from_sorted_single_account_postings(entries, true, false)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    page.to_wincode_bytes_into(out_buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spl_token_program_constants_match_bs58() {
        assert_eq!(
            crate::format_pubkey_bs58(&SPL_TOKEN_PROGRAM_BYTES),
            "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
        );
        assert_eq!(
            crate::format_pubkey_bs58(&TOKEN_2022_PROGRAM_BYTES),
            "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
        );
    }

    #[test]
    fn account_and_skip_record_roundtrip() {
        let rec = Bzax02AccountRecord {
            pubkey: [0xAB; 32],
            data_offset: 123_456_789,
            data_len: 4_096,
            tx_count: 99,
            first_slot_rel: 12,
            last_slot_rel: 431_999,
            is_multi_skip: true,
        };
        let mut buf = [0u8; BZAX02_ACCOUNT_RECORD_BYTES];
        rec.encode_into(&mut buf);
        assert_eq!(Bzax02AccountRecord::decode(&buf), rec);

        let skip = Bzax02SkipBlock {
            first_slot_rel: 100,
            last_slot_rel: 355,
            byte_offset: 987_654_321,
            byte_len: 1_234,
            tx_count: 512,
        };
        let mut sbuf = [0u8; BZAX02_SKIP_RECORD_BYTES];
        skip.encode_into(&mut sbuf);
        assert_eq!(Bzax02SkipBlock::decode(&sbuf), skip);
    }

    #[test]
    fn pda_record_roundtrip_and_classification() {
        let link = Bzpd01LinkRecord {
            pda: [7u8; 32],
            owner_program_idx: 2,
            relation_kind: RELATION_TOKEN_2022_ATA,
            confidence: 1,
            evidence_basis: 1,
            flags: 1,
            first_slot: 476_064_123,
        };
        let mut buf = [0u8; BZPD01_LINK_RECORD_BYTES];
        link.encode_into(&mut buf);
        assert_eq!(Bzpd01LinkRecord::decode(&buf), link);

        assert_eq!(
            classify_fwpda_relation_kind(1, Some(&SPL_TOKEN_PROGRAM_BYTES)),
            RELATION_SPL_TOKEN_ATA
        );
        assert_eq!(
            classify_fwpda_relation_kind(2, Some(&TOKEN_2022_PROGRAM_BYTES)),
            RELATION_TOKEN_2022_ATA
        );
        assert_eq!(classify_fwpda_relation_kind(3, None), RELATION_PDA_SEED);
    }

    #[test]
    fn direct_leb128_chunk_encoder_is_byte_identical_to_wincode() {
        let base = 476_064_000u64;
        let mut scratch = Bzax02ChunkEncoderScratch::with_default_capacity();
        let cases: Vec<Vec<(u32, u32, bool)>> = vec![
            // Single posting (ok and err)
            vec![(0, 0, false)],
            vec![(431_999, 68_229, true)],
            // Multi-slot singles + multi-tx inline slots + large tx_index deltas
            vec![
                (5, 0, false),
                (5, 1, true),
                (5, 500, false),
                (6, 12, true),
                (200, 3, false),
                (200, 4, false),
                (200, 10_000, true),
                (200, 68_229, true),
                (400_000, 1, false),
            ],
            // Exactly 8 and 9 postings (bitmap boundary test)
            (0..8u32).map(|i| (i * 3, i * 17, i % 2 == 1)).collect(),
            (0..9u32).map(|i| (10, i * 250, i == 8 || i == 0)).collect(),
        ];

        for case in cases {
            let packed: Vec<u64> = case
                .iter()
                .map(|&(sr, ti, err)| pack_bzax02_loc(sr, ti, err))
                .collect();
            let reference_entries: Vec<(TxLocator, bool, Option<i64>)> = case
                .iter()
                .map(|&(sr, ti, err)| {
                    (
                        TxLocator::try_new(base + u64::from(sr), ti).unwrap(),
                        err,
                        None,
                    )
                })
                .collect();

            let mut ref_bytes = Vec::new();
            encode_bzax02_posting_chunk_reusing(&reference_entries, &mut ref_bytes).unwrap();

            let mut fast_bytes = Vec::new();
            let written =
                encode_bzax02_packed_chunk_append(base, &packed, &mut scratch, &mut fast_bytes)
                    .unwrap();
            assert_eq!(written as usize, fast_bytes.len());
            assert_eq!(
                fast_bytes,
                ref_bytes,
                "mismatch for case len={}",
                case.len()
            );

            // Also verify round-trip decoding via `decode_bzax_skip_block`!
            let decoded =
                crate::decode_bzax_skip_block(&fast_bytes, Some(case.len() as u32)).unwrap();
            assert_eq!(decoded.len(), case.len());
            for (got, &(sr, ti, err)) in decoded.iter().zip(case.iter()) {
                assert_eq!(got.locator.slot(), base + u64::from(sr));
                assert_eq!(got.locator.tx_index(), ti);
                assert_eq!(got.err, err);
            }
        }
    }
}
