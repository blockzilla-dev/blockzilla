//! Optional dense slot lookup for a pinned Compact V2 archive generation.
//!
//! This derived index references only durable archive objects. It does not
//! require the old block-access blob. Integers use fixed little-endian bytes.
use blockzilla_archive_v2::{
    ARCHIVE_V2_HOT_INDEX_HEADER_LEN, ARCHIVE_V2_HOT_INDEX_ROW_LEN,
    ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO, ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN,
    ARCHIVE_V3_BLOCKHASH_REGISTRY_MAX_TAIL_ROWS, ARCHIVE_V3_REWARD_COUNT_DEFERRED,
    ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN, ArchiveV2HotBlockIndexRow,
    ArchiveV3BlockhashRegistryHeader, ArchiveV3Frame0Context,
};

pub const SLOT_INDEX_FILE: &str = "archive-v2-slot-offsets.v1.index";
/// Canonical V3 dense slot offsets filename (`BZSLOF2!` 48 B/slot or `BZSLOF3!` 32 B/slot).
pub const SLOT_INDEX_V2_FILE: &str = "slot_offsets.bin";
pub const SLOT_INDEX_HEADER_LEN: usize = 128;
pub const SLOT_INDEX_ROW_LEN: usize = 128;
pub const SLOT_INDEX_MAGIC: &[u8; 8] = b"BZSLOF1!";
pub const SLOT_INDEX_VERSION: u16 = 1;
/// Compact V2 dense slot index (`48 B/slot`, `19.78 MiB/epoch`): eliminates duplicated
/// `slot` (derived from `first_slot + idx`), `parent_slot` (prior non-zero dense row or
/// header `prev_last_slot`), and `blockhash`/`previous_blockhash` (read as 64 contiguous B
/// from `BZBHR001` `blockhash_registry.bin`), and embeds exact `frame0_compressed_len`.
pub const SLOT_INDEX_V2_MAGIC: &[u8; 8] = b"BZSLOF2!";
pub const SLOT_INDEX_V2_VERSION: u16 = 2;
pub const SLOT_INDEX_V2_ROW_LEN: usize = 48;
/// Definitive Alpenglow-ready V3 dense slot index (`128 B` header + `32 B/slot`, `13.18 MiB` at `432k` slots;
/// 2 rows per 64 B CPU cacheline, 128 rows per 4 KiB OS page, 2,048 rows per 64 KiB Edge page, 0 split rows):
/// - Pairs with trailing inline signatures in `blocks.zstd` (`[F0..F3][raw_sigs]`),
/// - Stores `offset_and_id` (42-bit offset up to `4 TiB` + 22-bit `block_id` up to `4,194,303`),
///   signed `block_time_delta: i32` (`i32::MIN` = `None`, ±68 years around `header.base_block_time`),
///   explicit `f0_len`/`f1_len`/`f2_len`/`f3_len: u32` (zero forward scan / zero page-boundary 2nd RTT!),
///   and `sig_count_and_flags` (24-bit `signature_count` + 2-bit `rewards_kind` + 6-bit `row_flags`),
/// - Mirrors `blockhash_tail_count`, `vote_hash_row_len`, and `zstd_level` in header so cold Workers
///   skip `BZBHR001` and `BZVHR002` header probe RTTs completely.
pub const SLOT_INDEX_V3_MAGIC: &[u8; 8] = b"BZSLOF3!";
pub const SLOT_INDEX_V3_VERSION: u16 = 3;
pub const SLOT_INDEX_V4_VERSION: u16 = 4;
pub const SLOT_INDEX_V3_ROW_LEN: usize = 32;
pub const SLOT_INDEX_V4_ROW_LEN: usize = 40;
pub const SLOT_INDEX_FLAG_CANONICAL_V3: u16 = 1 << 0;
pub const SLOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD: u16 = 1 << 1;
pub const SLOT_INDEX_FLAG_INLINE_SIGNATURES: u16 = 1 << 2;
pub const SLOT_INDEX_FLAG_FRAME0_V4: u16 = 1 << 3;
/// Signals `BZBHR001` `boundary_id_zero` (`blockhash_id = block_id + 1`, `previous_blockhash_id = block_id`).
pub const SLOT_INDEX_FLAG_BOUNDARY_ID_ZERO: u16 = 1 << 4;
/// Signals `first-seen + Top-65,536` `registry.bin` ordering (`0` = `usage-sorted`).
pub const SLOT_INDEX_FLAG_FIRST_SEEN_REGISTRY: u16 = 1 << 5;
/// Signals `zilla-runtime` replay-backfilled transaction metadata.
pub const SLOT_INDEX_FLAG_HAS_REPLAY_BACKFILLED_METADATA: u16 = 1 << 6;
/// Signals power-of-two `4 GiB` (`2^32`) single-part block shards (`blocks-000.zstd ..`):
/// inside each `SlotIndexRowV3`'s 42-bit `compressed_offset`, low 32 bits (`bytes[0..4]`) are
/// the byte-aligned intra-shard `u32` offset (`0..4 GiB - 1`) and high 10 bits (`>> 32`, starting
/// at byte 4) are `shard_id: u16` (`0..1023`, up to `4 TiB`/epoch). Each shard is strictly
/// `<= 4,294,967,295 B` (`< 4 GiB < 5 GiB` R2 single-part PUT ceiling -> 0 multipart parts!).
pub const SLOT_INDEX_FLAG_SHARDED_BLOCKS: u16 = 1 << 7;
/// Signals `BZV3 v5` Frame 0 (`slot` + reward-only account split) and V5 Frames 1..3 (`O1` + `O3`).
pub const SLOT_INDEX_FLAG_FRAME0_V5: u16 = 1 << 8;
/// Advisory header flag bits (`bits 12..16`) ignored by readers for forward compatibility (`I11`).
pub const SLOT_INDEX_ADVISORY_FLAGS_MASK: u16 = 0xF000;
/// `BZSLOF3! v4` header flags (`version == 4`, `row_len == 40`).
pub const SLOT_INDEX_V4_FLAG_FIRST_SEEN_REGISTRY: u16 = 1 << 0;
pub const SLOT_INDEX_V4_FLAG_HAS_REPLAY_BACKFILLED_METADATA: u16 = 1 << 1;
pub const SLOT_INDEX_V4_FLAG_VARIABLE_SIG_BYTES: u16 = 1 << 2;
pub const SLOT_INDEX_V4_KNOWN_FLAGS: u16 = SLOT_INDEX_V4_FLAG_FIRST_SEEN_REGISTRY
    | SLOT_INDEX_V4_FLAG_HAS_REPLAY_BACKFILLED_METADATA
    | SLOT_INDEX_V4_FLAG_VARIABLE_SIG_BYTES;
pub const SLOT_INDEX_V4_MAX_F0_LEN: u32 = (1u32 << 24) - 1;
pub const SLOT_INDEX_V4_ROW_FLAG_HAS_VOTE_LANE: u8 = 1 << 0;
pub const SLOT_INDEX_V4_ROW_FLAG_HAS_CONSENSUS_META: u8 = 1 << 1;
pub const SLOT_INDEX_V4_ROW_FLAG_INCOMPLETE_METADATA: u8 = 1 << 2;
pub const SLOT_INDEX_V4_KNOWN_ROW_FLAGS: u8 = SLOT_INDEX_V4_ROW_FLAG_HAS_VOTE_LANE
    | SLOT_INDEX_V4_ROW_FLAG_HAS_CONSENSUS_META
    | SLOT_INDEX_V4_ROW_FLAG_INCOMPLETE_METADATA;
pub const SLOT_INDEX_V4_SLOT_PRODUCED_BIT: u32 = 1u32 << 31;
pub const SLOT_INDEX_KNOWN_FLAGS: u16 =
    SLOT_INDEX_FLAG_CANONICAL_V3 | SLOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD;
pub const SLOT_INDEX_V3_KNOWN_FLAGS: u16 = SLOT_INDEX_FLAG_CANONICAL_V3
    | SLOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD
    | SLOT_INDEX_FLAG_INLINE_SIGNATURES
    | SLOT_INDEX_FLAG_FRAME0_V4
    | SLOT_INDEX_FLAG_BOUNDARY_ID_ZERO
    | SLOT_INDEX_FLAG_FIRST_SEEN_REGISTRY
    | SLOT_INDEX_FLAG_HAS_REPLAY_BACKFILLED_METADATA
    | SLOT_INDEX_FLAG_SHARDED_BLOCKS
    | SLOT_INDEX_FLAG_FRAME0_V5;
pub const MAX_SLOT_COUNT: u64 = 432_000;
/// Alpenglow-safe `BZSLOF3!` slot/block ceiling (`(1 << 22) - 1 = 4,194,303` slots/epoch).
pub const MAX_SLOT_COUNT_V3: u64 = (1 << 22) - 1;
pub const SLOT_INDEX_V3_MAX_OFFSET: u64 = (1u64 << 42) - 1;
pub const SLOT_INDEX_V3_SHARD_OFFSET_BITS: u32 = 32;
pub const SLOT_INDEX_V3_SHARD_OFFSET_MASK: u64 = (1u64 << SLOT_INDEX_V3_SHARD_OFFSET_BITS) - 1;
pub const SLOT_INDEX_V3_MAX_SHARDS: u16 = 1024;
/// Exact `< 4 GiB` single-part shard ceiling (`u32::MAX` = `4,294,967,295 B`), power-of-two aligned
/// to `2^32` and safely below Cloudflare R2's `5 GiB` single-part non-multipart object limit.
pub const SLOT_INDEX_V3_SHARD_MAX_BYTES: u64 = u32::MAX as u64;
pub const SLOT_INDEX_V3_MAX_BLOCK_ID: u32 = (1u32 << 22) - 1;
pub const SLOT_INDEX_V3_MAX_SIG_COUNT: u32 = (1u32 << 24) - 1;
pub const SLOT_INDEX_V3_REWARDS_NONE: u8 = 0;
pub const SLOT_INDEX_V3_REWARDS_EMPTY: u8 = 1;
pub const SLOT_INDEX_V3_REWARDS_NONEMPTY: u8 = 2;
pub const SLOT_INDEX_V3_ROW_FLAG_ALPENGLOW_MARKERS: u8 = 1 << 0;
/// Set when any tx in the block has incomplete metadata/CPI (`I6`); Frame-0 filters must not skip.
pub const SLOT_INDEX_V3_ROW_FLAG_INCOMPLETE_METADATA: u8 = 1 << 1;
pub const SLOT_INDEX_V3_KNOWN_ROW_FLAGS: u8 =
    SLOT_INDEX_V3_ROW_FLAG_ALPENGLOW_MARKERS | SLOT_INDEX_V3_ROW_FLAG_INCOMPLETE_METADATA;
/// Sentinel `block_time_delta` encoding `None` (`-2,147,483,648`).
pub const SLOT_INDEX_V3_BLOCK_TIME_NONE: i32 = i32::MIN;
pub const MAX_BLOCK_BYTES: u64 = 96 * 1024 * 1024;
pub const MAX_COMPRESSED_BLOCK_BYTES: u64 = 96 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotIndexHeader {
    pub epoch: u64,
    pub first_slot: u64,
    pub slot_count: u64,
    pub blocks_bytes: u64,
    pub signatures_bytes: u64,
    pub registry_bytes: u64,
    pub blockhash_registry_bytes: u64,
    pub source_index_bytes: u64,
    pub source_index_sha256: [u8; 32],
    pub block_count: u64,
}

impl SlotIndexHeader {
    pub fn validate(&self) -> Result<(), String> {
        if self.slot_count == 0 || self.slot_count > MAX_SLOT_COUNT {
            return Err("slot index has an invalid slot count".into());
        }
        self.first_slot
            .checked_add(self.slot_count - 1)
            .ok_or("slot index slot range overflows")?;
        if self.block_count == 0 || self.block_count > self.slot_count {
            return Err("slot index has an invalid block count".into());
        }
        let expected = self
            .block_count
            .checked_mul(ARCHIVE_V2_HOT_INDEX_ROW_LEN as u64)
            .and_then(|n| n.checked_add(ARCHIVE_V2_HOT_INDEX_HEADER_LEN as u64))
            .ok_or("source index length overflows")?;
        if expected != self.source_index_bytes {
            return Err("slot index source index length differs from block count".into());
        }
        if !self.signatures_bytes.is_multiple_of(64)
            || !self.registry_bytes.is_multiple_of(32)
            || !self.blockhash_registry_bytes.is_multiple_of(32)
        {
            return Err("slot index source object has an invalid record length".into());
        }
        let hashes = self.blockhash_registry_bytes / 32;
        let max_hashes = self.block_count
            + 1
            + u64::from(blockzilla_archive_v2::ARCHIVE_V3_BLOCKHASH_REGISTRY_MAX_TAIL_ROWS);
        if hashes < self.block_count || hashes > max_hashes {
            return Err("slot index blockhash count differs from block count".into());
        }
        Ok(())
    }

    pub fn file_len(&self) -> Result<u64, String> {
        self.validate()?;
        self.slot_count
            .checked_mul(SLOT_INDEX_ROW_LEN as u64)
            .and_then(|n| n.checked_add(SLOT_INDEX_HEADER_LEN as u64))
            .ok_or_else(|| "slot index file length overflows".into())
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SlotIndexRow {
    pub hot: ArchiveV2HotBlockIndexRow,
    pub parent_slot: u64,
    pub blockhash: [u8; 32],
    pub previous_blockhash: [u8; 32],
}

pub fn encode_header(header: &SlotIndexHeader) -> Result<[u8; SLOT_INDEX_HEADER_LEN], String> {
    header.validate()?;
    let mut out = [0; SLOT_INDEX_HEADER_LEN];
    out[..8].copy_from_slice(SLOT_INDEX_MAGIC);
    out[8..10].copy_from_slice(&SLOT_INDEX_VERSION.to_le_bytes());
    out[10..12].copy_from_slice(&(SLOT_INDEX_HEADER_LEN as u16).to_le_bytes());
    out[12..14].copy_from_slice(&(SLOT_INDEX_ROW_LEN as u16).to_le_bytes());
    for (offset, value) in [
        (16, header.epoch),
        (24, header.first_slot),
        (32, header.slot_count),
        (40, header.blocks_bytes),
        (48, header.signatures_bytes),
        (56, header.registry_bytes),
        (64, header.blockhash_registry_bytes),
        (72, header.source_index_bytes),
        (112, header.block_count),
    ] {
        out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    out[80..112].copy_from_slice(&header.source_index_sha256);
    Ok(out)
}

pub fn parse_header(bytes: &[u8]) -> Result<SlotIndexHeader, String> {
    if bytes.len() != SLOT_INDEX_HEADER_LEN {
        return Err("slot index header length differs".into());
    }
    if &bytes[..8] != SLOT_INDEX_MAGIC
        || u16_at(bytes, 8) != SLOT_INDEX_VERSION
        || u16_at(bytes, 10) != SLOT_INDEX_HEADER_LEN as u16
        || u16_at(bytes, 12) != SLOT_INDEX_ROW_LEN as u16
    {
        return Err("unsupported slot index header".into());
    }
    if bytes[14..16]
        .iter()
        .chain(&bytes[120..128])
        .any(|b| *b != 0)
    {
        return Err("slot index header has nonzero reserved bytes".into());
    }
    let header = SlotIndexHeader {
        epoch: u64_at(bytes, 16),
        first_slot: u64_at(bytes, 24),
        slot_count: u64_at(bytes, 32),
        blocks_bytes: u64_at(bytes, 40),
        signatures_bytes: u64_at(bytes, 48),
        registry_bytes: u64_at(bytes, 56),
        blockhash_registry_bytes: u64_at(bytes, 64),
        source_index_bytes: u64_at(bytes, 72),
        source_index_sha256: bytes[80..112].try_into().unwrap(),
        block_count: u64_at(bytes, 112),
    };
    header.validate()?;
    Ok(header)
}

pub fn row_offset(header: &SlotIndexHeader, slot: u64) -> Result<u64, String> {
    let index = slot
        .checked_sub(header.first_slot)
        .filter(|n| *n < header.slot_count)
        .ok_or("requested slot is outside the slot index")?;
    index
        .checked_mul(SLOT_INDEX_ROW_LEN as u64)
        .and_then(|n| n.checked_add(SLOT_INDEX_HEADER_LEN as u64))
        .ok_or_else(|| "slot index row offset overflows".into())
}

pub fn encode_row(row: &SlotIndexRow) -> [u8; SLOT_INDEX_ROW_LEN] {
    let mut bytes = [0; SLOT_INDEX_ROW_LEN];
    let hot = &row.hot;
    bytes[0..4].copy_from_slice(&hot.block_id.to_le_bytes());
    bytes[4..12].copy_from_slice(&hot.slot.to_le_bytes());
    bytes[12..20].copy_from_slice(&hot.compressed_offset.to_le_bytes());
    bytes[20..24].copy_from_slice(&hot.compressed_len.to_le_bytes());
    bytes[24..28].copy_from_slice(&hot.uncompressed_len.to_le_bytes());
    bytes[28..32].copy_from_slice(&hot.tx_count.to_le_bytes());
    bytes[32..40].copy_from_slice(&hot.first_tx_ordinal.to_le_bytes());
    bytes[40..48].copy_from_slice(&hot.first_signature_ordinal.to_le_bytes());
    bytes[48..52].copy_from_slice(&hot.signature_count.to_le_bytes());
    bytes[52..60].copy_from_slice(&row.parent_slot.to_le_bytes());
    bytes[60..92].copy_from_slice(&row.blockhash);
    bytes[92..124].copy_from_slice(&row.previous_blockhash);
    bytes
}

pub fn parse_row(bytes: &[u8]) -> Result<Option<SlotIndexRow>, String> {
    if bytes.len() != SLOT_INDEX_ROW_LEN {
        return Err("slot index row length differs".into());
    }
    if u32_at(bytes, 20) == 0 {
        return if bytes.iter().all(|b| *b == 0) {
            Ok(None)
        } else {
            Err("absent slot index row is not zero".into())
        };
    }
    if bytes[124..128].iter().any(|b| *b != 0) {
        return Err("slot index row has nonzero reserved bytes".into());
    }
    Ok(Some(SlotIndexRow {
        hot: ArchiveV2HotBlockIndexRow {
            block_id: u32_at(bytes, 0),
            slot: u64_at(bytes, 4),
            compressed_offset: u64_at(bytes, 12),
            compressed_len: u32_at(bytes, 20),
            uncompressed_len: u32_at(bytes, 24),
            tx_count: u32_at(bytes, 28),
            first_tx_ordinal: u64_at(bytes, 32),
            first_signature_ordinal: u64_at(bytes, 40),
            signature_count: u32_at(bytes, 48),
        },
        parent_slot: u64_at(bytes, 52),
        blockhash: bytes[60..92].try_into().unwrap(),
        previous_blockhash: bytes[92..124].try_into().unwrap(),
    }))
}

pub fn validate_row(header: &SlotIndexHeader, slot: u64, row: &SlotIndexRow) -> Result<(), String> {
    row_offset(header, slot)?;
    let hot = &row.hot;
    if hot.slot != slot || u64::from(hot.block_id) >= header.block_count {
        return Err("slot index row identity differs".into());
    }
    if (slot == 0 && row.parent_slot != 0) || (slot != 0 && row.parent_slot >= slot) {
        return Err("slot index row has an invalid parent slot".into());
    }
    if hot.compressed_len == 0
        || hot.uncompressed_len == 0
        || u64::from(hot.compressed_len) > MAX_COMPRESSED_BLOCK_BYTES
        || u64::from(hot.uncompressed_len) > MAX_BLOCK_BYTES
    {
        return Err("slot index row exceeds the block byte limit".into());
    }
    if hot
        .compressed_offset
        .checked_add(u64::from(hot.compressed_len))
        .is_none_or(|end| end > header.blocks_bytes)
    {
        return Err("slot index row exceeds the blocks object".into());
    }
    if hot
        .first_signature_ordinal
        .checked_add(u64::from(hot.signature_count))
        .and_then(|end| end.checked_mul(64))
        .is_none_or(|end| end > header.signatures_bytes)
    {
        return Err("slot index row exceeds the signatures object".into());
    }
    Ok(())
}

/// Compact `BZSLOF2!` header (`128 B`), replacing both `archive-v2-blocks.index` and
/// `archive-v2-meta.wincode` for V3 epochs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotIndexHeaderV2 {
    pub flags: u16,
    pub epoch: u64,
    pub first_slot: u64,
    pub slot_count: u64,
    pub blocks_bytes: u64,
    pub signatures_bytes: u64,
    pub registry_bytes: u64,
    pub blockhash_registry_bytes: u64,
    /// Exact parent slot of `block_id == 0` (`0` for epoch 0).
    pub prev_last_slot: u64,
    pub block_count: u64,
}

impl SlotIndexHeaderV2 {
    #[inline]
    pub const fn canonical_v3(&self) -> bool {
        (self.flags & SLOT_INDEX_FLAG_CANONICAL_V3) != 0
    }

    #[inline]
    pub const fn compact_hot_payload(&self) -> bool {
        (self.flags & SLOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD) != 0
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.flags & !SLOT_INDEX_KNOWN_FLAGS != 0 {
            return Err(format!("slot index v2 has unknown flags {:#x}", self.flags));
        }
        if self.slot_count == 0 || self.slot_count > MAX_SLOT_COUNT {
            return Err("slot index v2 has an invalid slot count".into());
        }
        self.first_slot
            .checked_add(self.slot_count - 1)
            .ok_or("slot index v2 slot range overflows")?;
        if self.block_count == 0 || self.block_count > self.slot_count {
            return Err("slot index v2 has an invalid block count".into());
        }
        if self.epoch == 0 {
            if self.prev_last_slot != 0 {
                return Err("epoch 0 slot index v2 cannot have prev_last_slot".into());
            }
        } else if self.prev_last_slot != 0
            && (self.prev_last_slot >= self.first_slot
                || self.prev_last_slot < self.first_slot.saturating_sub(MAX_SLOT_COUNT))
        {
            return Err("slot index v2 prev_last_slot outside previous epoch".into());
        }
        if !self.signatures_bytes.is_multiple_of(64)
            || !self.registry_bytes.is_multiple_of(32)
            || !self.blockhash_registry_bytes.is_multiple_of(32)
        {
            return Err("slot index v2 source object has an invalid record length".into());
        }
        let hashes = self.blockhash_registry_bytes / 32;
        let max_hashes = self.block_count
            + 1
            + u64::from(blockzilla_archive_v2::ARCHIVE_V3_BLOCKHASH_REGISTRY_MAX_TAIL_ROWS);
        if hashes < self.block_count || hashes > max_hashes {
            return Err("slot index v2 blockhash count differs from block count".into());
        }
        Ok(())
    }

    pub fn file_len(&self) -> Result<u64, String> {
        self.validate()?;
        self.slot_count
            .checked_mul(SLOT_INDEX_V2_ROW_LEN as u64)
            .and_then(|n| n.checked_add(SLOT_INDEX_HEADER_LEN as u64))
            .ok_or_else(|| "slot index v2 file length overflows".into())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotIndexRowV2 {
    pub hot: ArchiveV2HotBlockIndexRow,
    pub frame0_compressed_len: u32,
}

/// Definitive Alpenglow-ready `BZSLOF3!` header (`128 B` = 2 CPU cachelines), paired with
/// `32 B/slot` rows and trailing inline signatures inside `blocks.zstd` (`[F0..F3][raw_sigs]`).
///
/// Cacheline 0 (`[0..64)`) holds 100% of hot lookup state; Cacheline 1 (`[64..128)`) holds
/// `base_block_time`, mirrored `BZBHR001`/`BZVHR002` geometry (eliminating cold header-probe RTTs),
/// `zstd_level`, and `52 B` reserved zero headroom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotIndexHeaderV3 {
    /// Wire header version: `3` (`32 B` row, `BZV3 v4/v5`) or `4` (`40 B` row, `BZV3 v6+`).
    pub version: u16,
    pub flags: u16,
    pub epoch: u32,
    pub slot_count: u32,
    pub first_slot: u64,
    pub block_count: u32,
    pub registry_pubkey_count: u32,
    pub blocks_bytes: u64,
    /// `0` for epoch 0; else `prev_last_slot = first_slot - prev_last_slot_delta`.
    pub prev_last_slot_delta: u32,
    /// First `block_id` carrying `Some(block_height)` (`u32::MAX` if all `None`; `0` on modern epochs).
    pub first_block_height_block_id: u32,
    /// Block height of `first_block_height_block_id` (`0` when `first_block_height_block_id == u32::MAX`).
    pub first_block_height: u64,
    /// Anchor Unix timestamp in seconds for `row.block_time_delta: i32` (`0` if all `None`).
    pub base_block_time: i64,
    /// Mirrored `BZBHR001` `tail_count` (`0..=300`), enabling 0-RTT Wave-2 blockhash window prefetches.
    pub blockhash_tail_count: u16,
    /// `vote_hash_registry.bin` stride: `0` = file omitted, `32` = bank-only `BZVHR002`,
    /// `64` = dual `BZVHR002`.
    pub vote_hash_row_len: u8,
    /// Zstd compression level (`3`, `6`, or `-1`).
    pub zstd_level: i8,
    /// Number of `<= 4 GiB` single-part block shards (`0` = monolithic `blocks.zstd`;
    /// `1..=1024` = sharded `blocks-000.zstd .. blocks-{shard_count-1:03}.zstd`).
    pub shard_count: u16,
    /// `I4` 16-byte conversion build ID shared across `slot_offsets.bin`, `frame0.zstd`,
    /// and `vote_hash_registry.bin` (bytes `[78..94]`; all-zero in legacy pre-`I4` epochs).
    pub build_id: [u8; 16],
    /// `I4` first 8 bytes of SHA-256(`registry.bin`) (bytes `[94..102]`).
    pub registry_sha256_prefix: [u8; 8],
    /// `I4` first 8 bytes of SHA-256(`blockhash_registry.bin`) (bytes `[102..110]`).
    pub blockhash_registry_sha256_prefix: [u8; 8],
    /// `I4` first 8 bytes of SHA-256(`vote_hash_registry.bin`) (bytes `[110..118]`; zero if omitted).
    pub vote_hash_registry_sha256_prefix: [u8; 8],
    /// `BZSLOF3! v4` (`byte 118`): block Frame 0 version (`6` for `BZV3 v6`; `0` on `version == 3`).
    pub block_version: u8,
    /// `BZSLOF3! v4` (`byte 119`): bitmask of physical span sections stored in `blocks*.zstd`.
    pub stored_frames_mask: u8,
}

impl SlotIndexHeaderV3 {
    #[inline]
    pub const fn is_v4(&self) -> bool {
        self.version == SLOT_INDEX_V4_VERSION
    }

    #[inline]
    pub const fn row_len(&self) -> usize {
        if self.is_v4() {
            SLOT_INDEX_V4_ROW_LEN
        } else {
            SLOT_INDEX_V3_ROW_LEN
        }
    }

    #[inline]
    pub const fn canonical_v3(&self) -> bool {
        self.is_v4() || (self.flags & SLOT_INDEX_FLAG_CANONICAL_V3) != 0
    }

    #[inline]
    pub const fn compact_hot_payload(&self) -> bool {
        self.is_v4() || (self.flags & SLOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD) != 0
    }

    #[inline]
    pub const fn inline_signatures(&self) -> bool {
        if self.is_v4() {
            (self.stored_frames_mask & blockzilla_archive_v2::ARCHIVE_V3_STORED_MAIN_SIGS) != 0
        } else {
            (self.flags & SLOT_INDEX_FLAG_INLINE_SIGNATURES) != 0
        }
    }

    #[inline]
    pub const fn sharded_blocks(&self) -> bool {
        if self.is_v4() {
            self.shard_count > 0
        } else {
            (self.flags & SLOT_INDEX_FLAG_SHARDED_BLOCKS) != 0
        }
    }

    #[inline]
    pub const fn frame0_v4(&self) -> bool {
        !self.is_v4() && (self.flags & SLOT_INDEX_FLAG_FRAME0_V4) != 0
    }

    #[inline]
    pub const fn frame0_v5(&self) -> bool {
        !self.is_v4() && (self.flags & SLOT_INDEX_FLAG_FRAME0_V5) != 0
    }

    #[inline]
    pub const fn frame0_v6(&self) -> bool {
        self.is_v4() && self.block_version == 6
    }

    #[inline]
    pub const fn variable_sig_bytes(&self) -> bool {
        self.is_v4() && (self.flags & SLOT_INDEX_V4_FLAG_VARIABLE_SIG_BYTES) != 0
    }

    #[inline]
    pub const fn hash_prefix(&self) -> u32 {
        if self.is_v4() || (self.flags & SLOT_INDEX_FLAG_BOUNDARY_ID_ZERO) != 0 {
            1
        } else {
            0
        }
    }

    #[inline]
    pub const fn first_seen_registry(&self) -> bool {
        if self.is_v4() {
            (self.flags & SLOT_INDEX_V4_FLAG_FIRST_SEEN_REGISTRY) != 0
        } else {
            (self.flags & SLOT_INDEX_FLAG_FIRST_SEEN_REGISTRY) != 0
        }
    }

    #[inline]
    pub const fn prev_last_slot(&self) -> u64 {
        if self.epoch == 0 || self.prev_last_slot_delta == 0 {
            0
        } else {
            self.first_slot - self.prev_last_slot_delta as u64
        }
    }

    #[inline]
    pub const fn has_replay_backfilled_metadata(&self) -> bool {
        if self.is_v4() {
            (self.flags & SLOT_INDEX_V4_FLAG_HAS_REPLAY_BACKFILLED_METADATA) != 0
        } else {
            (self.flags & SLOT_INDEX_FLAG_HAS_REPLAY_BACKFILLED_METADATA) != 0
        }
    }

    #[inline]
    pub const fn registry_bytes(&self) -> u64 {
        (self.registry_pubkey_count as u64) * 32
    }

    #[inline]
    pub const fn blockhash_registry_bytes(&self) -> u64 {
        ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN as u64
            + (self.blockhash_tail_count as u64 + self.block_count as u64) * 32
    }

    #[inline]
    pub const fn vote_hash_registry_bytes(&self) -> u64 {
        match self.vote_hash_row_len {
            0 => 0,
            32 | 64 => {
                ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN as u64
                    + (self.block_count as u64) * (self.vote_hash_row_len as u64)
            }
            65 => (self.block_count as u64) * 65,
            _ => 0,
        }
    }

    /// Reconstruct the exact `BZBHR001` `blockhash_registry.bin` header without an extra R2 RTT.
    #[inline]
    pub const fn bzbhr001_header(&self) -> ArchiveV3BlockhashRegistryHeader {
        ArchiveV3BlockhashRegistryHeader {
            epoch: self.epoch as u64,
            tail_count: self.blockhash_tail_count,
            flags: if self.hash_prefix() == 1 {
                ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO
            } else {
                0
            },
            prev_last_slot: self.prev_last_slot(),
        }
    }

    #[inline]
    pub const fn block_height_for(&self, block_id: u32) -> Option<u64> {
        if self.first_block_height_block_id == u32::MAX
            || block_id < self.first_block_height_block_id
        {
            None
        } else {
            Some(self.first_block_height + (block_id - self.first_block_height_block_id) as u64)
        }
    }

    #[inline]
    pub const fn block_time_for(&self, delta: i32) -> Option<i64> {
        if delta == SLOT_INDEX_V3_BLOCK_TIME_NONE {
            None
        } else {
            Some(self.base_block_time + delta as i64)
        }
    }

    #[inline]
    pub fn encode_block_time_delta(&self, block_time: Option<i64>) -> Result<i32, String> {
        match block_time {
            None => Ok(SLOT_INDEX_V3_BLOCK_TIME_NONE),
            Some(ts) => {
                let diff = ts
                    .checked_sub(self.base_block_time)
                    .ok_or("slot index v3 block_time delta overflows i64")?;
                let delta = i32::try_from(diff)
                    .map_err(|_| "slot index v3 block_time delta exceeds i32 (±68 years)")?;
                if delta == SLOT_INDEX_V3_BLOCK_TIME_NONE {
                    return Err(
                        "slot index v3 block_time delta collides with i32::MIN sentinel".into(),
                    );
                }
                Ok(delta)
            }
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        let incompatible_flags = self.flags & !SLOT_INDEX_ADVISORY_FLAGS_MASK;
        if self.version == SLOT_INDEX_V4_VERSION {
            if incompatible_flags & !SLOT_INDEX_V4_KNOWN_FLAGS != 0 {
                return Err(format!("slot index v4 has unknown flags {:#x}", self.flags));
            }
            if self.block_version != 6 {
                return Err(format!(
                    "slot index v4 has unsupported block_version {} (expected 6)",
                    self.block_version
                ));
            }
            if self.variable_sig_bytes() {
                return Err(
                    "slot index v4 block_version 6 forbids VARIABLE_SIG_BYTES (reserved for PQ v7)"
                        .into(),
                );
            }
            if (self.stored_frames_mask & !blockzilla_archive_v2::ARCHIVE_V3_STORED_FRAMES_FULL)
                != 0
            {
                return Err(format!(
                    "slot index v4 has unknown stored_frames_mask {:#x}",
                    self.stored_frames_mask
                ));
            }
            if (self.stored_frames_mask & blockzilla_archive_v2::ARCHIVE_V3_STORED_FRAME_1B) != 0
                && (self.stored_frames_mask & blockzilla_archive_v2::ARCHIVE_V3_STORED_FRAME_1A)
                    == 0
            {
                return Err("slot index v4 stored_frames_mask with F1b requires F1a".into());
            }
            if self.shard_count > SLOT_INDEX_V3_MAX_SHARDS {
                return Err(format!(
                    "slot index v4 shard_count {} exceeds {}",
                    self.shard_count, SLOT_INDEX_V3_MAX_SHARDS
                ));
            }
            if self.stored_frames_mask == 0 {
                if self.blocks_bytes != 0 || self.shard_count != 0 {
                    return Err(
                        "slot index v4 with stored_frames_mask == 0 requires blocks_bytes == 0 and shard_count == 0"
                            .into(),
                    );
                }
            } else if self.blocks_bytes > SLOT_INDEX_V3_MAX_OFFSET {
                return Err("slot index v4 blocks_bytes exceeds 42-bit offset limit".into());
            }
        } else if self.version == SLOT_INDEX_V3_VERSION {
            if incompatible_flags & !SLOT_INDEX_V3_KNOWN_FLAGS != 0 {
                return Err(format!("slot index v3 has unknown flags {:#x}", self.flags));
            }
            if !self.canonical_v3() || !self.compact_hot_payload() || !self.inline_signatures() {
                return Err(
                    "slot index v3 requires CANONICAL_V3, COMPACT_HOT_PAYLOAD, and INLINE_SIGNATURES"
                        .into(),
                );
            }
            if self.frame0_v4() == self.frame0_v5() {
                return Err("slot index v3 requires exactly one of FRAME0_V4 or FRAME0_V5".into());
            }
            if self.blocks_bytes == 0 || self.blocks_bytes > SLOT_INDEX_V3_MAX_OFFSET {
                return Err("slot index v3 blocks_bytes exceeds 42-bit offset limit".into());
            }
            if self.sharded_blocks() {
                if self.shard_count == 0 || self.shard_count > SLOT_INDEX_V3_MAX_SHARDS {
                    return Err(format!(
                        "slot index v3 sharded_blocks requires 1..={} shards, got {}",
                        SLOT_INDEX_V3_MAX_SHARDS, self.shard_count
                    ));
                }
            } else if self.shard_count != 0 {
                return Err("slot index v3 non-sharded header must have shard_count == 0".into());
            }
        } else {
            return Err(format!("slot index unsupported version {}", self.version));
        }
        if self.slot_count == 0 || u64::from(self.slot_count) > MAX_SLOT_COUNT_V3 {
            return Err("slot index v3 has an invalid slot count".into());
        }
        self.first_slot
            .checked_add(u64::from(self.slot_count) - 1)
            .ok_or("slot index v3 slot range overflows")?;
        if self.block_count == 0 || self.block_count > self.slot_count {
            return Err("slot index v3 has an invalid block count".into());
        }
        if self.first_block_height_block_id == u32::MAX {
            if self.first_block_height != 0 {
                return Err(
                    "slot index v3 with absent block_height must have first_block_height == 0"
                        .into(),
                );
            }
        } else if self.first_block_height_block_id >= self.block_count {
            return Err("slot index v3 first_block_height_block_id out of bounds".into());
        }
        if self.epoch == 0 {
            if self.prev_last_slot_delta != 0 {
                return Err("epoch 0 slot index v3 cannot have prev_last_slot_delta".into());
            }
        } else if self.prev_last_slot_delta == 0 {
            return Err("non-zero epoch slot index v3 must have prev_last_slot_delta > 0".into());
        } else if u64::from(self.prev_last_slot_delta) > self.first_slot
            || u64::from(self.prev_last_slot_delta) > MAX_SLOT_COUNT_V3
        {
            return Err("slot index v3 prev_last_slot_delta outside previous epoch".into());
        }
        if self.blockhash_tail_count > ARCHIVE_V3_BLOCKHASH_REGISTRY_MAX_TAIL_ROWS {
            return Err("slot index v3 blockhash_tail_count exceeds 300".into());
        }
        if self.hash_prefix() == 1 && self.blockhash_tail_count == 0 {
            return Err("slot index v3 BOUNDARY_ID_ZERO requires blockhash_tail_count >= 1".into());
        }
        if self.vote_hash_row_len == 0 && self.vote_hash_registry_sha256_prefix != [0u8; 8] {
            return Err(
                "slot index v3 omitted vote_hash_registry.bin must have zero vote_hash_registry_sha256_prefix"
                    .into(),
            );
        }
        // `D4`: Definitive V3 `BZSLOF3!` only permits `BZVHR002` (0 = omitted, 32 = bank-only, 64 = dual).
        if !matches!(self.vote_hash_row_len, 0 | 32 | 64) {
            return Err(format!(
                "slot index v3 invalid vote_hash_row_len {} (expected 0, 32, or 64)",
                self.vote_hash_row_len
            ));
        }
        if !blockzilla_archive_v2::is_valid_archive_v3_zstd_level(i32::from(self.zstd_level)) {
            return Err(format!(
                "slot index v3 invalid zstd_level {} (expected -1, 3, or 6)",
                self.zstd_level
            ));
        }
        Ok(())
    }

    pub fn file_len(&self) -> Result<u64, String> {
        self.validate()?;
        u64::from(self.slot_count)
            .checked_mul(self.row_len() as u64)
            .and_then(|n| n.checked_add(SLOT_INDEX_HEADER_LEN as u64))
            .ok_or_else(|| "slot index v3 file length overflows".into())
    }
}

/// Fixed 32-byte row in `BZSLOF3!` `slot_offsets.bin` (100% self-contained O(1) decode).
///
/// Layout (all little-endian, naturally aligned, 2 rows per 64 B CPU cacheline, 0 split rows):
/// - `[0..8]` `offset_and_id`: bits `0..42` = `compressed_offset` (`4 TiB`), bits `42..64` = `block_id` (`4.19M`).
/// - `[8..12]` `block_time_delta: i32` (`i32::MIN` = `None`; else `header.base_block_time + delta`).
/// - `[12..16]` `f0_len: u32` (`0` = all-zero skipped-slot canary; all 32 B MUST be zero!).
/// - `[16..20]` `f1_len: u32`.
/// - `[20..24]` `f2_len: u32`.
/// - `[24..28]` `f3_len: u32` (explicit — zero forward scan & zero page-boundary 2nd RTT!).
/// - `[28..32]` `sig_count_and_flags`: bits `0..24` = `signature_count` (`16.7M`),
///   bits `24..26` = `rewards_kind` (`0=None, 1=Some([]), 2=Some(rows)`),
///   bit `26` = `has_alpenglow_markers`, bits `27..31` = reserved zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotIndexRowV3 {
    pub block_id: u32,
    pub compressed_offset: u64,
    pub block_time_delta: i32,
    pub f0_len: u32,
    pub f1_len: u32,
    pub f2_len: u32,
    pub f3_len: u32,
    pub signature_count: u32,
    pub rewards_kind: u8,
    pub row_flags: u8,
    /// `BZSLOF3! v4` (`BZV3 v6+`) explicit Main-Lane Frame 1a compressed length (`0` on v3).
    pub f1a_len: u32,
    /// `BZSLOF3! v4` (`BZV3 v6+`) explicit Main-Lane Frame 1b compressed length (`0` on v3).
    pub f1b_len: u32,
    /// `BZSLOF3! v4` (`BZV3 v6+`) explicit Consensus Frame `C` total byte length (`[C_zstd][raw_vote_sigs]`, `0` on v3).
    pub c_len: u32,
}

impl SlotIndexRowV3 {
    #[inline]
    pub const fn block_time_opt(&self, header: &SlotIndexHeaderV3) -> Option<i64> {
        header.block_time_for(self.block_time_delta)
    }

    #[inline]
    pub const fn has_rewards_envelope(&self) -> bool {
        self.rewards_kind != SLOT_INDEX_V3_REWARDS_NONE
    }

    #[inline]
    pub const fn reward_count_for_frame0(&self) -> u32 {
        if self.rewards_kind == SLOT_INDEX_V3_REWARDS_NONEMPTY {
            ARCHIVE_V3_REWARD_COUNT_DEFERRED
        } else {
            0
        }
    }

    #[inline]
    pub const fn has_alpenglow_markers(&self) -> bool {
        (self.row_flags & SLOT_INDEX_V3_ROW_FLAG_ALPENGLOW_MARKERS) != 0
    }

    #[inline]
    pub const fn has_incomplete_metadata(&self) -> bool {
        (self.row_flags & SLOT_INDEX_V3_ROW_FLAG_INCOMPLETE_METADATA) != 0
    }

    #[inline]
    pub const fn has_vote_lane_v4(&self) -> bool {
        (self.row_flags & SLOT_INDEX_V4_ROW_FLAG_HAS_VOTE_LANE) != 0
    }

    #[inline]
    pub const fn has_consensus_meta_v4(&self) -> bool {
        (self.row_flags & SLOT_INDEX_V4_ROW_FLAG_HAS_CONSENSUS_META) != 0
    }

    #[inline]
    pub const fn has_incomplete_metadata_for(&self, header: &SlotIndexHeaderV3) -> bool {
        if header.is_v4() {
            (self.row_flags & SLOT_INDEX_V4_ROW_FLAG_INCOMPLETE_METADATA) != 0
        } else {
            self.has_incomplete_metadata()
        }
    }

    #[inline]
    pub const fn signature_bytes(&self) -> u64 {
        (self.signature_count as u64) * 64
    }

    #[inline]
    pub const fn main_sigs_bytes_for(&self, header: &SlotIndexHeaderV3) -> u64 {
        if header.is_v4() && header.variable_sig_bytes() {
            self.signature_count as u64
        } else {
            (self.signature_count as u64) * 64
        }
    }

    #[inline]
    pub const fn slot_stored_lens(&self) -> [u32; 3] {
        [self.f1_len, self.f2_len, self.f3_len]
    }

    /// Exact `[0 .. f0 + f1a)` byte prefix for `BZV3 v6` two-stage account filtering.
    #[inline]
    pub const fn f0_f1a_len(&self) -> u64 {
        (self.f0_len as u64) + (self.f1a_len as u64)
    }

    /// Exact `[0 .. f0 + f1a + f2)` byte prefix for `BZV3 v6` 1-GET `mode=state` reads.
    #[inline]
    pub const fn f0_f1a_f2_len(&self) -> u64 {
        (self.f0_len as u64) + (self.f1a_len as u64) + (self.f2_len as u64)
    }

    /// Exact byte span of `[F0][F1a][F2][F1b][F3]` (v4) or `[F0][F1][F2][F3]` (v3).
    pub fn frames_len_for(&self, header: &SlotIndexHeaderV3) -> Result<u32, String> {
        let total = if header.is_v4() {
            u64::from(self.f0_len)
                .checked_add(u64::from(self.f1a_len))
                .and_then(|n| n.checked_add(u64::from(self.f2_len)))
                .and_then(|n| n.checked_add(u64::from(self.f1b_len)))
                .and_then(|n| n.checked_add(u64::from(self.f3_len)))
        } else {
            u64::from(self.f0_len)
                .checked_add(u64::from(self.f1_len))
                .and_then(|n| n.checked_add(u64::from(self.f2_len)))
                .and_then(|n| n.checked_add(u64::from(self.f3_len)))
        }
        .ok_or("slot index v3 frames_len overflows")?;
        u32::try_from(total).map_err(|_| "slot index v3 frames_len overflows u32".into())
    }

    /// Exact byte span of Main Lane + Main Signatures (`votes=false` 1-GET prefix on `v4`).
    pub fn main_end_for(&self, header: &SlotIndexHeaderV3) -> Result<u32, String> {
        let total = u64::from(self.frames_len_for(header)?)
            .checked_add(self.main_sigs_bytes_for(header))
            .ok_or("slot index v4 main_end overflows")?;
        u32::try_from(total).map_err(|_| "slot index v4 main_end overflows u32".into())
    }

    /// Intra-span `(offset, len)` of Consensus Frame `C` (`[C_zstd][raw_vote_sigs]`) on `v4`.
    pub fn consensus_c_range_for(&self, header: &SlotIndexHeaderV3) -> Result<(u64, u32), String> {
        let off = u64::from(self.main_end_for(header)?);
        Ok((off, self.c_len))
    }

    /// Exact compressed byte span of `[Frame 0..=3]` (v3).
    pub fn frames_len(&self) -> Result<u32, String> {
        let total = u64::from(self.f0_len)
            .checked_add(u64::from(self.f1_len))
            .and_then(|n| n.checked_add(u64::from(self.f2_len)))
            .and_then(|n| n.checked_add(u64::from(self.f3_len)))
            .ok_or("slot index v3 frames_len overflows")?;
        u32::try_from(total).map_err(|_| "slot index v3 frames_len overflows u32".into())
    }

    /// Total byte span in `blocks*.zstd` for either v3 (`[F0..F3][raw_sigs]`) or
    /// v4 (`[F0][F1a][F2][F1b][F3][main_raw_sigs][C]`).
    pub fn compressed_len_for(&self, header: &SlotIndexHeaderV3) -> Result<u32, String> {
        let total = if header.is_v4() {
            u64::from(self.main_end_for(header)?)
                .checked_add(u64::from(self.c_len))
                .filter(|&n| {
                    if header.stored_frames_mask == 0 {
                        n == 0
                    } else {
                        n <= MAX_COMPRESSED_BLOCK_BYTES
                    }
                })
        } else {
            u64::from(self.frames_len()?)
                .checked_add(self.signature_bytes())
                .filter(|&n| n > 0 && n <= MAX_COMPRESSED_BLOCK_BYTES)
        }
        .ok_or("slot index v3/v4 block span exceeds bounds")?;
        u32::try_from(total).map_err(|_| "slot index v3/v4 compressed_len overflows u32".into())
    }

    /// Total byte span in `blocks.zstd` (`[F0][F1][F2][F3][raw_sigs]`, v3).
    pub fn compressed_len(&self) -> Result<u32, String> {
        let total = u64::from(self.frames_len()?)
            .checked_add(self.signature_bytes())
            .filter(|&n| n > 0 && n <= MAX_COMPRESSED_BLOCK_BYTES)
            .ok_or("slot index v3 block span exceeds bounds")?;
        u32::try_from(total).map_err(|_| "slot index v3 compressed_len overflows u32".into())
    }

    /// Construct the external `V6BlockContext` for decoding `BZV3 v6` blocks from `BZSLOF3! v4`.
    pub fn to_v6_block_context(
        &self,
        header: &SlotIndexHeaderV3,
        slot: u64,
        parent_slot: u64,
    ) -> Result<blockzilla_archive_v2::V6BlockContext, String> {
        let blockhash_id = self
            .block_id
            .checked_add(header.hash_prefix())
            .ok_or("slot index v4 blockhash_id overflows")?;
        let previous_blockhash_id = blockhash_id.saturating_sub(1);
        Ok(blockzilla_archive_v2::V6BlockContext {
            slot,
            parent_slot,
            blockhash_id,
            previous_blockhash_id,
            block_time: self.block_time_opt(header),
            block_height: header.block_height_for(self.block_id),
            rewards_kind: self.rewards_kind,
            has_vote_lane: self.has_vote_lane_v4(),
            has_consensus_meta: self.has_consensus_meta_v4(),
        })
    }

    /// Construct the external `ArchiveV3Frame0Context` needed to decode stripped `BZV3 v4` Frame 0.
    pub fn to_frame0_context(
        &self,
        header: &SlotIndexHeaderV3,
        slot: u64,
        parent_slot: u64,
    ) -> Result<ArchiveV3Frame0Context, String> {
        let blockhash_id = self
            .block_id
            .checked_add(header.hash_prefix())
            .ok_or("slot index v3 blockhash_id overflows")?;
        let previous_blockhash_id = blockhash_id.saturating_sub(1);
        Ok(ArchiveV3Frame0Context {
            slot,
            parent_slot,
            blockhash_id,
            previous_blockhash_id,
            block_time: self.block_time_opt(header),
            block_height: header.block_height_for(self.block_id),
            reward_count: self.reward_count_for_frame0(),
            has_rewards_envelope: self.has_rewards_envelope(),
            slot_stored_lens: self.slot_stored_lens(),
        })
    }

    /// Pack `(shard_id, shard_offset)` into the 42-bit `compressed_offset` field:
    /// low 32 bits (`bytes[0..4]`) = `shard_offset`, high 10 bits (`>> 32`) = `shard_id`.
    #[inline]
    pub fn pack_sharded_offset(shard_id: u16, shard_offset: u32) -> Result<u64, String> {
        if shard_id >= SLOT_INDEX_V3_MAX_SHARDS {
            return Err(format!(
                "slot index v3 shard_id {shard_id} exceeds {}",
                SLOT_INDEX_V3_MAX_SHARDS - 1
            ));
        }
        Ok((u64::from(shard_id) << SLOT_INDEX_V3_SHARD_OFFSET_BITS) | u64::from(shard_offset))
    }

    /// Shard ID when `header.sharded_blocks()` is set (`None` for monolithic `blocks.zstd`).
    #[inline]
    pub const fn shard_id(&self, header: &SlotIndexHeaderV3) -> Option<u16> {
        if header.sharded_blocks() {
            Some((self.compressed_offset >> SLOT_INDEX_V3_SHARD_OFFSET_BITS) as u16)
        } else {
            None
        }
    }

    /// True intra-file byte offset inside `blocks.zstd` or `blocks-{shard:03}.zstd`.
    #[inline]
    pub const fn byte_offset(&self, header: &SlotIndexHeaderV3) -> u64 {
        if header.sharded_blocks() {
            self.compressed_offset & SLOT_INDEX_V3_SHARD_OFFSET_MASK
        } else {
            self.compressed_offset
        }
    }

    /// Project into `ArchiveV2HotBlockIndexRow` for shared Worker/Resolver code paths.
    /// Uses `byte_offset(header)` so `hot.compressed_offset` is always the true intra-file offset.
    pub fn to_hot_row_for_header(
        &self,
        header: &SlotIndexHeaderV3,
        slot: u64,
        tx_count: u32,
    ) -> Result<ArchiveV2HotBlockIndexRow, String> {
        Ok(ArchiveV2HotBlockIndexRow {
            block_id: self.block_id,
            slot,
            compressed_offset: self.byte_offset(header),
            compressed_len: self.compressed_len_for(header)?,
            uncompressed_len: 0,
            tx_count,
            first_tx_ordinal: 0,
            first_signature_ordinal: 0,
            signature_count: self.signature_count,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnySlotIndexHeader {
    V1(SlotIndexHeader),
    V2(SlotIndexHeaderV2),
    V3(SlotIndexHeaderV3),
}

impl AnySlotIndexHeader {
    #[inline]
    pub fn epoch(&self) -> u64 {
        match self {
            Self::V1(h) => h.epoch,
            Self::V2(h) => h.epoch,
            Self::V3(h) => u64::from(h.epoch),
        }
    }
    #[inline]
    pub fn first_slot(&self) -> u64 {
        match self {
            Self::V1(h) => h.first_slot,
            Self::V2(h) => h.first_slot,
            Self::V3(h) => h.first_slot,
        }
    }
    #[inline]
    pub fn slot_count(&self) -> u64 {
        match self {
            Self::V1(h) => h.slot_count,
            Self::V2(h) => h.slot_count,
            Self::V3(h) => u64::from(h.slot_count),
        }
    }
    #[inline]
    pub fn block_count(&self) -> u64 {
        match self {
            Self::V1(h) => h.block_count,
            Self::V2(h) => h.block_count,
            Self::V3(h) => u64::from(h.block_count),
        }
    }
    #[inline]
    pub fn blocks_bytes(&self) -> u64 {
        match self {
            Self::V1(h) => h.blocks_bytes,
            Self::V2(h) => h.blocks_bytes,
            Self::V3(h) => h.blocks_bytes,
        }
    }
    #[inline]
    pub fn signatures_bytes(&self) -> u64 {
        match self {
            Self::V1(h) => h.signatures_bytes,
            Self::V2(h) => h.signatures_bytes,
            Self::V3(_) => 0,
        }
    }
    #[inline]
    pub fn registry_bytes(&self) -> u64 {
        match self {
            Self::V1(h) => h.registry_bytes,
            Self::V2(h) => h.registry_bytes,
            Self::V3(h) => h.registry_bytes(),
        }
    }
    #[inline]
    pub fn blockhash_registry_bytes(&self) -> u64 {
        match self {
            Self::V1(h) => h.blockhash_registry_bytes,
            Self::V2(h) => h.blockhash_registry_bytes,
            Self::V3(h) => h.blockhash_registry_bytes(),
        }
    }
    #[inline]
    pub fn row_len(&self) -> usize {
        match self {
            Self::V1(_) => SLOT_INDEX_ROW_LEN,
            Self::V2(_) => SLOT_INDEX_V2_ROW_LEN,
            Self::V3(h) => h.row_len(),
        }
    }
    #[inline]
    pub fn inline_signatures(&self) -> bool {
        matches!(self, Self::V3(h) if h.inline_signatures())
    }
    pub fn file_len(&self) -> Result<u64, String> {
        match self {
            Self::V1(h) => h.file_len(),
            Self::V2(h) => h.file_len(),
            Self::V3(h) => h.file_len(),
        }
    }
}

pub fn encode_header_v2(header: &SlotIndexHeaderV2) -> Result<[u8; SLOT_INDEX_HEADER_LEN], String> {
    header.validate()?;
    let mut out = [0u8; SLOT_INDEX_HEADER_LEN];
    out[..8].copy_from_slice(SLOT_INDEX_V2_MAGIC);
    out[8..10].copy_from_slice(&SLOT_INDEX_V2_VERSION.to_le_bytes());
    out[10..12].copy_from_slice(&(SLOT_INDEX_HEADER_LEN as u16).to_le_bytes());
    out[12..14].copy_from_slice(&(SLOT_INDEX_V2_ROW_LEN as u16).to_le_bytes());
    out[14..16].copy_from_slice(&header.flags.to_le_bytes());
    for (offset, value) in [
        (16, header.epoch),
        (24, header.first_slot),
        (32, header.slot_count),
        (40, header.blocks_bytes),
        (48, header.signatures_bytes),
        (56, header.registry_bytes),
        (64, header.blockhash_registry_bytes),
        (72, header.prev_last_slot),
        (112, header.block_count),
    ] {
        out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    Ok(out)
}

pub fn parse_header_v2(bytes: &[u8]) -> Result<SlotIndexHeaderV2, String> {
    if bytes.len() != SLOT_INDEX_HEADER_LEN {
        return Err("slot index v2 header length differs".into());
    }
    if &bytes[..8] != SLOT_INDEX_V2_MAGIC
        || u16_at(bytes, 8) != SLOT_INDEX_V2_VERSION
        || u16_at(bytes, 10) != SLOT_INDEX_HEADER_LEN as u16
        || u16_at(bytes, 12) != SLOT_INDEX_V2_ROW_LEN as u16
    {
        return Err("unsupported slot index v2 header".into());
    }
    if bytes[80..112]
        .iter()
        .chain(&bytes[120..128])
        .any(|b| *b != 0)
    {
        return Err("slot index v2 header has nonzero reserved bytes".into());
    }
    let header = SlotIndexHeaderV2 {
        flags: u16_at(bytes, 14),
        epoch: u64_at(bytes, 16),
        first_slot: u64_at(bytes, 24),
        slot_count: u64_at(bytes, 32),
        blocks_bytes: u64_at(bytes, 40),
        signatures_bytes: u64_at(bytes, 48),
        registry_bytes: u64_at(bytes, 56),
        blockhash_registry_bytes: u64_at(bytes, 64),
        prev_last_slot: u64_at(bytes, 72),
        block_count: u64_at(bytes, 112),
    };
    header.validate()?;
    Ok(header)
}

pub fn parse_any_header(bytes: &[u8]) -> Result<AnySlotIndexHeader, String> {
    if bytes.len() != SLOT_INDEX_HEADER_LEN {
        return Err("slot index header length differs".into());
    }
    if &bytes[..8] == SLOT_INDEX_V3_MAGIC {
        parse_header_v3(bytes).map(AnySlotIndexHeader::V3)
    } else if &bytes[..8] == SLOT_INDEX_V2_MAGIC {
        parse_header_v2(bytes).map(AnySlotIndexHeader::V2)
    } else {
        parse_header(bytes).map(AnySlotIndexHeader::V1)
    }
}

pub fn encode_header_v3(header: &SlotIndexHeaderV3) -> Result<[u8; SLOT_INDEX_HEADER_LEN], String> {
    header.validate()?;
    let mut out = [0u8; SLOT_INDEX_HEADER_LEN];
    // Cacheline 0 [0..64): naturally aligned hot lookup fields
    out[0..8].copy_from_slice(SLOT_INDEX_V3_MAGIC);
    out[8..10].copy_from_slice(&header.version.to_le_bytes());
    out[10..12].copy_from_slice(&(SLOT_INDEX_HEADER_LEN as u16).to_le_bytes());
    out[12..14].copy_from_slice(&(header.row_len() as u16).to_le_bytes());
    out[14..16].copy_from_slice(&header.flags.to_le_bytes());
    out[16..20].copy_from_slice(&header.epoch.to_le_bytes());
    out[20..24].copy_from_slice(&header.slot_count.to_le_bytes());
    out[24..32].copy_from_slice(&header.first_slot.to_le_bytes());
    out[32..36].copy_from_slice(&header.block_count.to_le_bytes());
    out[36..40].copy_from_slice(&header.registry_pubkey_count.to_le_bytes());
    out[40..48].copy_from_slice(&header.blocks_bytes.to_le_bytes());
    out[48..52].copy_from_slice(&header.prev_last_slot_delta.to_le_bytes());
    out[52..56].copy_from_slice(&header.first_block_height_block_id.to_le_bytes());
    out[56..64].copy_from_slice(&header.first_block_height.to_le_bytes());
    // Cacheline 1 [64..128): base_block_time + aux geometry + shard_count + I4 build_id & digests + v4 bytes
    out[64..72].copy_from_slice(&header.base_block_time.to_le_bytes());
    out[72..74].copy_from_slice(&header.blockhash_tail_count.to_le_bytes());
    out[74] = header.vote_hash_row_len;
    out[75] = header.zstd_level as u8;
    out[76..78].copy_from_slice(&header.shard_count.to_le_bytes());
    out[78..94].copy_from_slice(&header.build_id);
    out[94..102].copy_from_slice(&header.registry_sha256_prefix);
    out[102..110].copy_from_slice(&header.blockhash_registry_sha256_prefix);
    out[110..118].copy_from_slice(&header.vote_hash_registry_sha256_prefix);
    if header.is_v4() {
        out[118] = header.block_version;
        out[119] = header.stored_frames_mask;
    }
    Ok(out)
}

pub fn parse_header_v3(bytes: &[u8]) -> Result<SlotIndexHeaderV3, String> {
    if bytes.len() != SLOT_INDEX_HEADER_LEN {
        return Err("slot index v3 header length differs".into());
    }
    if &bytes[..8] != SLOT_INDEX_V3_MAGIC || u16_at(bytes, 10) != SLOT_INDEX_HEADER_LEN as u16 {
        return Err("unsupported slot index v3 header".into());
    }
    let version = u16_at(bytes, 8);
    let row_len = u16_at(bytes, 12);
    let (block_version, stored_frames_mask) = match version {
        SLOT_INDEX_V3_VERSION => {
            if row_len != SLOT_INDEX_V3_ROW_LEN as u16 {
                return Err("unsupported slot index v3 row_len".into());
            }
            if bytes[118..SLOT_INDEX_HEADER_LEN].iter().any(|&b| b != 0) {
                return Err("slot index v3 header reserved bytes [118..128) must be zero".into());
            }
            (0u8, blockzilla_archive_v2::ARCHIVE_V3_STORED_FRAMES_FULL)
        }
        SLOT_INDEX_V4_VERSION => {
            if row_len != SLOT_INDEX_V4_ROW_LEN as u16 {
                return Err("unsupported slot index v4 row_len".into());
            }
            if bytes[120..SLOT_INDEX_HEADER_LEN].iter().any(|&b| b != 0) {
                return Err("slot index v4 header reserved bytes [120..128) must be zero".into());
            }
            (bytes[118], bytes[119])
        }
        _ => return Err(format!("unsupported slot index version {version}")),
    };
    let header = SlotIndexHeaderV3 {
        version,
        flags: u16_at(bytes, 14),
        epoch: u32_at(bytes, 16),
        slot_count: u32_at(bytes, 20),
        first_slot: u64_at(bytes, 24),
        block_count: u32_at(bytes, 32),
        registry_pubkey_count: u32_at(bytes, 36),
        blocks_bytes: u64_at(bytes, 40),
        prev_last_slot_delta: u32_at(bytes, 48),
        first_block_height_block_id: u32_at(bytes, 52),
        first_block_height: u64_at(bytes, 56),
        base_block_time: i64_at(bytes, 64),
        blockhash_tail_count: u16_at(bytes, 72),
        vote_hash_row_len: bytes[74],
        zstd_level: bytes[75] as i8,
        shard_count: u16_at(bytes, 76),
        build_id: bytes[78..94].try_into().unwrap(),
        registry_sha256_prefix: bytes[94..102].try_into().unwrap(),
        blockhash_registry_sha256_prefix: bytes[102..110].try_into().unwrap(),
        vote_hash_registry_sha256_prefix: bytes[110..118].try_into().unwrap(),
        block_version,
        stored_frames_mask,
    };
    header.validate()?;
    Ok(header)
}

pub fn row_offset_v3(header: &SlotIndexHeaderV3, slot: u64) -> Result<u64, String> {
    let index = slot
        .checked_sub(header.first_slot)
        .filter(|n| *n < u64::from(header.slot_count))
        .ok_or("requested slot is outside the slot index v3")?;
    index
        .checked_mul(header.row_len() as u64)
        .and_then(|n| n.checked_add(SLOT_INDEX_HEADER_LEN as u64))
        .ok_or_else(|| "slot index v3 row offset overflows".into())
}

/// Fast O(1) produced-slot check on a raw row slice (`32 B` for v3, `40 B` for v4).
#[inline]
pub fn row_is_produced_for_header(header: &SlotIndexHeaderV3, raw: &[u8]) -> bool {
    if header.is_v4() {
        (u32_at(raw, 12) & SLOT_INDEX_V4_SLOT_PRODUCED_BIT) != 0
    } else {
        raw[12..16] != [0u8; 4]
    }
}

pub fn encode_row_v4(row: &SlotIndexRowV3) -> Result<[u8; SLOT_INDEX_V4_ROW_LEN], String> {
    if row.compressed_offset > SLOT_INDEX_V3_MAX_OFFSET {
        return Err("slot index v4 compressed_offset exceeds 42 bits".into());
    }
    if row.block_id > SLOT_INDEX_V3_MAX_BLOCK_ID {
        return Err("slot index v4 block_id exceeds 22 bits".into());
    }
    if row.f0_len > SLOT_INDEX_V4_MAX_F0_LEN {
        return Err("slot index v4 f0_len exceeds 24 bits".into());
    }
    if row.rewards_kind > SLOT_INDEX_V3_REWARDS_NONEMPTY {
        return Err(format!(
            "slot index v4 invalid rewards_kind {}",
            row.rewards_kind
        ));
    }
    if (row.row_flags & !SLOT_INDEX_V4_KNOWN_ROW_FLAGS) != 0 {
        return Err(format!(
            "slot index v4 unknown row_flags {:#x}",
            row.row_flags
        ));
    }
    let offset_and_id = row.compressed_offset | (u64::from(row.block_id) << 42);
    let f0_len_and_flags = row.f0_len
        | (u32::from(row.rewards_kind) << 24)
        | (u32::from(row.row_flags) << 26)
        | SLOT_INDEX_V4_SLOT_PRODUCED_BIT;
    let mut bytes = [0u8; SLOT_INDEX_V4_ROW_LEN];
    bytes[0..8].copy_from_slice(&offset_and_id.to_le_bytes());
    bytes[8..12].copy_from_slice(&row.block_time_delta.to_le_bytes());
    bytes[12..16].copy_from_slice(&f0_len_and_flags.to_le_bytes());
    bytes[16..20].copy_from_slice(&row.f1a_len.to_le_bytes());
    bytes[20..24].copy_from_slice(&row.f2_len.to_le_bytes());
    bytes[24..28].copy_from_slice(&row.f1b_len.to_le_bytes());
    bytes[28..32].copy_from_slice(&row.f3_len.to_le_bytes());
    bytes[32..36].copy_from_slice(&row.c_len.to_le_bytes());
    bytes[36..40].copy_from_slice(&row.signature_count.to_le_bytes());
    Ok(bytes)
}

#[inline]
pub fn parse_row_v4(bytes: &[u8]) -> Result<Option<SlotIndexRowV3>, String> {
    if bytes.len() != SLOT_INDEX_V4_ROW_LEN {
        return Err("slot index v4 row length differs".into());
    }
    let f0_len_and_flags = u32_at(bytes, 12);
    if (f0_len_and_flags & SLOT_INDEX_V4_SLOT_PRODUCED_BIT) == 0 {
        return if bytes.iter().all(|b| *b == 0) {
            Ok(None)
        } else {
            Err("absent slot index v4 row is not zero".into())
        };
    }
    let offset_and_id = u64_at(bytes, 0);
    let compressed_offset = offset_and_id & SLOT_INDEX_V3_MAX_OFFSET;
    let block_id = (offset_and_id >> 42) as u32;
    let block_time_delta = i32_at(bytes, 8);
    let f0_len = f0_len_and_flags & SLOT_INDEX_V4_MAX_F0_LEN;
    let rewards_kind = ((f0_len_and_flags >> 24) & 0x03) as u8;
    if rewards_kind > SLOT_INDEX_V3_REWARDS_NONEMPTY {
        return Err(format!("slot index v4 invalid rewards_kind {rewards_kind}"));
    }
    let row_flags = ((f0_len_and_flags >> 26) & 0x1F) as u8;
    if (row_flags & !SLOT_INDEX_V4_KNOWN_ROW_FLAGS) != 0 {
        return Err(format!("slot index v4 unknown row_flags {row_flags:#x}"));
    }
    let f1a_len = u32_at(bytes, 16);
    let f2_len = u32_at(bytes, 20);
    let f1b_len = u32_at(bytes, 24);
    let f3_len = u32_at(bytes, 28);
    let c_len = u32_at(bytes, 32);
    let main_sig_units = u32_at(bytes, 36);
    Ok(Some(SlotIndexRowV3 {
        block_id,
        compressed_offset,
        block_time_delta,
        f0_len,
        f1_len: f1a_len.saturating_add(f1b_len),
        f2_len,
        f3_len,
        signature_count: main_sig_units,
        rewards_kind,
        row_flags,
        f1a_len,
        f1b_len,
        c_len,
    }))
}

#[inline]
pub fn parse_row_v3_for_header(
    header: &SlotIndexHeaderV3,
    bytes: &[u8],
) -> Result<Option<SlotIndexRowV3>, String> {
    if header.is_v4() {
        parse_row_v4(bytes)
    } else {
        parse_row_v3(bytes)
    }
}

pub fn encode_row_v3(row: &SlotIndexRowV3) -> Result<[u8; SLOT_INDEX_V3_ROW_LEN], String> {
    if row.compressed_offset > SLOT_INDEX_V3_MAX_OFFSET {
        return Err("slot index v3 compressed_offset exceeds 42 bits".into());
    }
    if row.block_id > SLOT_INDEX_V3_MAX_BLOCK_ID {
        return Err("slot index v3 block_id exceeds 22 bits".into());
    }
    if row.f0_len == 0 {
        return Err("slot index v3 produced row f0_len cannot be zero".into());
    }
    if row.signature_count > SLOT_INDEX_V3_MAX_SIG_COUNT {
        return Err("slot index v3 signature_count exceeds 24 bits".into());
    }
    if row.rewards_kind > SLOT_INDEX_V3_REWARDS_NONEMPTY {
        return Err(format!(
            "slot index v3 invalid rewards_kind {}",
            row.rewards_kind
        ));
    }
    if (row.row_flags & !SLOT_INDEX_V3_KNOWN_ROW_FLAGS) != 0 {
        return Err(format!(
            "slot index v3 unknown row_flags {:#x}",
            row.row_flags
        ));
    }
    let offset_and_id = row.compressed_offset | (u64::from(row.block_id) << 42);
    let sig_count_and_flags = row.signature_count
        | (u32::from(row.rewards_kind) << 24)
        | (u32::from(row.row_flags) << 26);
    let mut bytes = [0u8; SLOT_INDEX_V3_ROW_LEN];
    bytes[0..8].copy_from_slice(&offset_and_id.to_le_bytes());
    bytes[8..12].copy_from_slice(&row.block_time_delta.to_le_bytes());
    bytes[12..16].copy_from_slice(&row.f0_len.to_le_bytes());
    bytes[16..20].copy_from_slice(&row.f1_len.to_le_bytes());
    bytes[20..24].copy_from_slice(&row.f2_len.to_le_bytes());
    bytes[24..28].copy_from_slice(&row.f3_len.to_le_bytes());
    bytes[28..32].copy_from_slice(&sig_count_and_flags.to_le_bytes());
    Ok(bytes)
}

#[inline]
pub fn parse_row_v3(bytes: &[u8]) -> Result<Option<SlotIndexRowV3>, String> {
    if bytes.len() != SLOT_INDEX_V3_ROW_LEN {
        return Err("slot index v3 row length differs".into());
    }
    let f0_len = u32_at(bytes, 12);
    if f0_len == 0 {
        return if bytes.iter().all(|b| *b == 0) {
            Ok(None)
        } else {
            Err("absent slot index v3 row is not zero".into())
        };
    }
    let offset_and_id = u64_at(bytes, 0);
    let compressed_offset = offset_and_id & SLOT_INDEX_V3_MAX_OFFSET;
    let block_id = (offset_and_id >> 42) as u32;
    let block_time_delta = i32_at(bytes, 8);
    let f1_len = u32_at(bytes, 16);
    let f2_len = u32_at(bytes, 20);
    let f3_len = u32_at(bytes, 24);
    let sig_count_and_flags = u32_at(bytes, 28);
    let signature_count = sig_count_and_flags & SLOT_INDEX_V3_MAX_SIG_COUNT;
    let rewards_kind = ((sig_count_and_flags >> 24) & 0x03) as u8;
    if rewards_kind > SLOT_INDEX_V3_REWARDS_NONEMPTY {
        return Err(format!("slot index v3 invalid rewards_kind {rewards_kind}"));
    }
    let row_flags = (sig_count_and_flags >> 26) as u8;
    if (row_flags & !SLOT_INDEX_V3_KNOWN_ROW_FLAGS) != 0 {
        return Err(format!("slot index v3 unknown row_flags {row_flags:#x}"));
    }
    Ok(Some(SlotIndexRowV3 {
        block_id,
        compressed_offset,
        block_time_delta,
        f0_len,
        f1_len,
        f2_len,
        f3_len,
        signature_count,
        rewards_kind,
        row_flags,
        f1a_len: 0,
        f1b_len: 0,
        c_len: 0,
    }))
}

pub fn validate_row_v3(
    header: &SlotIndexHeaderV3,
    slot: u64,
    row: &SlotIndexRowV3,
) -> Result<(), String> {
    row_offset_v3(header, slot)?;
    if row.block_id >= header.block_count {
        return Err("slot index v3 row block_id out of bounds".into());
    }
    if header.is_v4() {
        let mask = header.stored_frames_mask;
        if (mask & blockzilla_archive_v2::ARCHIVE_V3_STORED_FRAME_0) == 0 && row.f0_len != 0 {
            return Err("slot index v4 row has f0_len > 0 with F0 absent from mask".into());
        }
        if (mask & blockzilla_archive_v2::ARCHIVE_V3_STORED_FRAME_1A) == 0 && row.f1a_len != 0 {
            return Err("slot index v4 row has f1a_len > 0 with F1a absent from mask".into());
        }
        if (mask & blockzilla_archive_v2::ARCHIVE_V3_STORED_FRAME_2) == 0 && row.f2_len != 0 {
            return Err("slot index v4 row has f2_len > 0 with F2 absent from mask".into());
        }
        if (mask & blockzilla_archive_v2::ARCHIVE_V3_STORED_FRAME_1B) == 0 && row.f1b_len != 0 {
            return Err("slot index v4 row has f1b_len > 0 with F1b absent from mask".into());
        }
        if (mask & blockzilla_archive_v2::ARCHIVE_V3_STORED_FRAME_3) == 0 && row.f3_len != 0 {
            return Err("slot index v4 row has f3_len > 0 with F3 absent from mask".into());
        }
        if (mask & blockzilla_archive_v2::ARCHIVE_V3_STORED_MAIN_SIGS) == 0
            && row.signature_count != 0
        {
            return Err(
                "slot index v4 row has main_sig_units > 0 with MAIN_SIGS absent from mask".into(),
            );
        }
        if (mask & blockzilla_archive_v2::ARCHIVE_V3_STORED_FRAME_C) == 0 && row.c_len != 0 {
            return Err("slot index v4 row has c_len > 0 with C absent from mask".into());
        }
        if (mask & blockzilla_archive_v2::ARCHIVE_V3_STORED_FRAME_0) != 0 && row.f0_len == 0 {
            return Err("slot index v4 row with F0 stored requires f0_len > 0".into());
        }
        if (mask & blockzilla_archive_v2::ARCHIVE_V3_STORED_FRAME_C) != 0 {
            let needs_c = row.has_vote_lane_v4() || row.has_consensus_meta_v4();
            if needs_c && row.c_len == 0 {
                return Err(
                    "slot index v4 row sets HAS_VOTE_LANE/HAS_CONSENSUS_META with c_len == 0"
                        .into(),
                );
            }
            if !needs_c && row.c_len != 0 {
                return Err(
                    "slot index v4 row has c_len > 0 without HAS_VOTE_LANE/HAS_CONSENSUS_META"
                        .into(),
                );
            }
        }
    }
    if row.main_sigs_bytes_for(header) > 32 * 1024 * 1024 {
        return Err("slot index v3 signature window exceeds 32 MiB limit".into());
    }
    let comp_len = row.compressed_len_for(header)?;
    if let Some(shard_id) = row.shard_id(header) {
        if shard_id >= header.shard_count {
            return Err("slot index v3 row shard_id out of bounds".into());
        }
        let off = row.byte_offset(header);
        if off
            .checked_add(u64::from(comp_len))
            .is_none_or(|end| end > SLOT_INDEX_V3_SHARD_MAX_BYTES)
        {
            return Err("slot index v3 sharded row exceeds 4 GiB shard ceiling".into());
        }
    } else if row
        .compressed_offset
        .checked_add(u64::from(comp_len))
        .is_none_or(|end| end > header.blocks_bytes)
    {
        return Err("slot index v3 row exceeds blocks_bytes".into());
    }
    Ok(())
}

pub fn row_offset_v2(header: &SlotIndexHeaderV2, slot: u64) -> Result<u64, String> {
    let index = slot
        .checked_sub(header.first_slot)
        .filter(|n| *n < header.slot_count)
        .ok_or("requested slot is outside the slot index v2")?;
    index
        .checked_mul(SLOT_INDEX_V2_ROW_LEN as u64)
        .and_then(|n| n.checked_add(SLOT_INDEX_HEADER_LEN as u64))
        .ok_or_else(|| "slot index v2 row offset overflows".into())
}

pub fn encode_row_v2(row: &SlotIndexRowV2) -> [u8; SLOT_INDEX_V2_ROW_LEN] {
    let mut bytes = [0u8; SLOT_INDEX_V2_ROW_LEN];
    let hot = &row.hot;
    bytes[0..4].copy_from_slice(&hot.block_id.to_le_bytes());
    bytes[4..12].copy_from_slice(&hot.compressed_offset.to_le_bytes());
    bytes[12..16].copy_from_slice(&hot.compressed_len.to_le_bytes());
    bytes[16..20].copy_from_slice(&hot.uncompressed_len.to_le_bytes());
    bytes[20..24].copy_from_slice(&hot.tx_count.to_le_bytes());
    bytes[24..32].copy_from_slice(&hot.first_tx_ordinal.to_le_bytes());
    bytes[32..40].copy_from_slice(&hot.first_signature_ordinal.to_le_bytes());
    bytes[40..44].copy_from_slice(&hot.signature_count.to_le_bytes());
    bytes[44..48].copy_from_slice(&row.frame0_compressed_len.to_le_bytes());
    bytes
}

#[inline]
pub fn parse_row_v2(bytes: &[u8], slot: u64) -> Result<Option<SlotIndexRowV2>, String> {
    if bytes.len() != SLOT_INDEX_V2_ROW_LEN {
        return Err("slot index v2 row length differs".into());
    }
    let compressed_len = u32_at(bytes, 12);
    if compressed_len == 0 {
        return if bytes.iter().all(|b| *b == 0) {
            Ok(None)
        } else {
            Err("absent slot index v2 row is not zero".into())
        };
    }
    Ok(Some(SlotIndexRowV2 {
        hot: ArchiveV2HotBlockIndexRow {
            block_id: u32_at(bytes, 0),
            slot,
            compressed_offset: u64_at(bytes, 4),
            compressed_len,
            uncompressed_len: u32_at(bytes, 16),
            tx_count: u32_at(bytes, 20),
            first_tx_ordinal: u64_at(bytes, 24),
            first_signature_ordinal: u64_at(bytes, 32),
            signature_count: u32_at(bytes, 40),
        },
        frame0_compressed_len: u32_at(bytes, 44),
    }))
}

pub fn validate_row_v2(
    header: &SlotIndexHeaderV2,
    slot: u64,
    row: &SlotIndexRowV2,
) -> Result<(), String> {
    row_offset_v2(header, slot)?;
    let hot = &row.hot;
    if hot.slot != slot || u64::from(hot.block_id) >= header.block_count {
        return Err("slot index v2 row identity differs".into());
    }
    if hot.compressed_len == 0
        || hot.uncompressed_len == 0
        || u64::from(hot.compressed_len) > MAX_COMPRESSED_BLOCK_BYTES
        || u64::from(hot.uncompressed_len) > MAX_BLOCK_BYTES
    {
        return Err("slot index v2 row exceeds the block byte limit".into());
    }
    if row.frame0_compressed_len > hot.compressed_len {
        return Err("slot index v2 frame0_compressed_len exceeds compressed_len".into());
    }
    if hot
        .compressed_offset
        .checked_add(u64::from(hot.compressed_len))
        .is_none_or(|end| end > header.blocks_bytes)
    {
        return Err("slot index v2 row exceeds the blocks object".into());
    }
    if hot
        .first_signature_ordinal
        .checked_add(u64::from(hot.signature_count))
        .and_then(|end| end.checked_mul(64))
        .is_none_or(|end| end > header.signatures_bytes)
    {
        return Err("slot index v2 row exceeds the signatures object".into());
    }
    Ok(())
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}
fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}
fn i32_at(bytes: &[u8], offset: usize) -> i32 {
    i32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}
fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}
fn i64_at(bytes: &[u8], offset: usize) -> i64 {
    i64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> SlotIndexHeader {
        SlotIndexHeader {
            epoch: 1,
            first_slot: 432_000,
            slot_count: 432_000,
            blocks_bytes: 1000,
            signatures_bytes: 128,
            registry_bytes: 32,
            blockhash_registry_bytes: 64,
            source_index_bytes: 88,
            source_index_sha256: [7; 32],
            block_count: 1,
        }
    }
    fn row() -> SlotIndexRow {
        SlotIndexRow {
            hot: ArchiveV2HotBlockIndexRow {
                block_id: 0,
                slot: 432_010,
                compressed_offset: 50,
                compressed_len: 100,
                uncompressed_len: 200,
                tx_count: 1,
                first_tx_ordinal: 0,
                first_signature_ordinal: 0,
                signature_count: 2,
            },
            parent_slot: 431_999,
            blockhash: [4; 32],
            previous_blockhash: [5; 32],
        }
    }
    #[test]
    fn header_round_trip_and_fixed_geometry() {
        let h = header();
        assert_eq!(parse_header(&encode_header(&h).unwrap()).unwrap(), h);
        assert_eq!(h.file_len().unwrap(), 128 + 432_000 * 128);
        assert_eq!(row_offset(&h, 432_010).unwrap(), 128 + 10 * 128);
        assert!(row_offset(&h, 431_999).is_err());
        assert!(row_offset(&h, 864_000).is_err());
    }
    #[test]
    fn rejects_bad_header_and_truncation() {
        let original = encode_header(&header()).unwrap();
        for n in [0, 8, 12, 14, 120] {
            let mut bytes = original;
            bytes[n] ^= 1;
            assert!(parse_header(&bytes).is_err(), "offset {n}");
        }
        for n in 0..SLOT_INDEX_HEADER_LEN {
            assert!(parse_header(&original[..n]).is_err());
        }
        let mut h = header();
        h.first_slot = u64::MAX;
        assert!(encode_header(&h).is_err());
    }
    #[test]
    fn row_round_trip_keeps_parent_across_epoch_boundary() {
        let r = row();
        let decoded = parse_row(&encode_row(&r)).unwrap().unwrap();
        validate_row(&header(), r.hot.slot, &decoded).unwrap();
        assert_eq!(decoded.parent_slot, 431_999);
        assert_eq!(decoded.blockhash, [4; 32]);
        assert_eq!(decoded.previous_blockhash, [5; 32]);
        assert_eq!(
            decoded.hot.first_signature_ordinal,
            r.hot.first_signature_ordinal
        );
    }
    #[test]
    fn absent_rows_are_unambiguous() {
        assert!(parse_row(&[0; SLOT_INDEX_ROW_LEN]).unwrap().is_none());
        let mut bad = [0; SLOT_INDEX_ROW_LEN];
        bad[4] = 1;
        assert!(parse_row(&bad).is_err());
        let encoded = encode_row(&row());
        for n in 0..SLOT_INDEX_ROW_LEN {
            assert!(parse_row(&encoded[..n]).is_err());
        }
    }
    #[test]
    fn rejects_wrong_identity_overflow_and_object_bounds() {
        let h = header();
        let mut r = row();
        assert!(validate_row(&h, r.hot.slot + 1, &r).is_err());
        r.hot.compressed_offset = u64::MAX;
        assert!(validate_row(&h, r.hot.slot, &r).is_err());
        r = row();
        r.hot.first_signature_ordinal = u64::MAX;
        assert!(validate_row(&h, r.hot.slot, &r).is_err());
        r = row();
        r.parent_slot = r.hot.slot;
        assert!(validate_row(&h, r.hot.slot, &r).is_err());
        let mut bytes = encode_row(&row());
        bytes[127] = 1;
        assert!(parse_row(&bytes).is_err());
    }

    #[test]
    fn compact_v2_48b_header_row_and_canary_roundtrip() {
        let h = SlotIndexHeaderV2 {
            flags: SLOT_INDEX_FLAG_CANONICAL_V3 | SLOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD,
            epoch: 100,
            first_slot: 43_200_000,
            slot_count: 432_000,
            blocks_bytes: 2_000_000_000,
            signatures_bytes: 64 * 100,
            registry_bytes: 32 * 50,
            blockhash_registry_bytes: 32 * (1 + 300 + 2),
            prev_last_slot: 43_199_999,
            block_count: 2,
        };
        let encoded_hdr = encode_header_v2(&h).unwrap();
        assert_eq!(parse_header_v2(&encoded_hdr).unwrap(), h);
        assert_eq!(
            parse_any_header(&encoded_hdr).unwrap(),
            AnySlotIndexHeader::V2(h.clone())
        );
        assert_eq!(h.file_len().unwrap(), 128 + 432_000 * 48);
        assert!(h.canonical_v3() && h.compact_hot_payload());
        assert_eq!(row_offset_v2(&h, 43_200_010).unwrap(), 128 + 10 * 48);

        let r = SlotIndexRowV2 {
            hot: ArchiveV2HotBlockIndexRow {
                block_id: 1,
                slot: 43_200_010,
                compressed_offset: 500,
                compressed_len: 4_000,
                uncompressed_len: 20_000,
                tx_count: 25,
                first_tx_ordinal: 100,
                first_signature_ordinal: 10,
                signature_count: 30,
            },
            frame0_compressed_len: 612,
        };
        let enc_r = encode_row_v2(&r);
        let dec_r = parse_row_v2(&enc_r, 43_200_010).unwrap().unwrap();
        assert_eq!(dec_r, r);
        validate_row_v2(&h, 43_200_010, &dec_r).unwrap();

        // All-zero skipped slot canary
        assert!(parse_row_v2(&[0u8; 48], 43_200_011).unwrap().is_none());
        let mut corrupt = [0u8; 48];
        corrupt[0] = 1;
        assert!(parse_row_v2(&corrupt, 43_200_011).is_err());
    }

    #[test]
    fn compact_v3_32b_header_row_alpenglow_and_canary_roundtrip() {
        let h = SlotIndexHeaderV3 {
            version: SLOT_INDEX_V3_VERSION,
            flags: SLOT_INDEX_FLAG_CANONICAL_V3
                | SLOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD
                | SLOT_INDEX_FLAG_INLINE_SIGNATURES
                | SLOT_INDEX_FLAG_FRAME0_V4
                | SLOT_INDEX_FLAG_BOUNDARY_ID_ZERO
                | SLOT_INDEX_FLAG_FIRST_SEEN_REGISTRY,
            epoch: 1121,
            slot_count: 1_500_000, // Alpenglow > 432k slots/epoch!
            first_slot: 484_272_000,
            block_count: 1_450_000,
            registry_pubkey_count: 50,
            blocks_bytes: 3_000_000_000_000, // ~3 TiB (> 32-bit, fits in 42 bits)
            prev_last_slot_delta: 1,
            first_block_height_block_id: 0,
            first_block_height: 453_212_375,
            base_block_time: 1_797_800_000,
            blockhash_tail_count: 300,
            vote_hash_row_len: 0,
            zstd_level: 3,
            shard_count: 0,
            build_id: [0u8; 16],
            registry_sha256_prefix: [0u8; 8],
            blockhash_registry_sha256_prefix: [0u8; 8],
            vote_hash_registry_sha256_prefix: [0u8; 8],
            block_version: 0,
            stored_frames_mask: blockzilla_archive_v2::ARCHIVE_V3_STORED_FRAMES_FULL,
        };
        let encoded_hdr = encode_header_v3(&h).unwrap();
        assert_eq!(parse_header_v3(&encoded_hdr).unwrap(), h);
        assert_eq!(
            parse_any_header(&encoded_hdr).unwrap(),
            AnySlotIndexHeader::V3(h.clone())
        );
        assert_eq!(h.file_len().unwrap(), 128 + 1_500_000 * 32);
        assert!(
            h.inline_signatures()
                && h.frame0_v4()
                && h.hash_prefix() == 1
                && h.first_seen_registry()
        );
        assert_eq!(h.prev_last_slot(), 484_271_999);
        assert_eq!(h.registry_bytes(), 32 * 50);
        assert_eq!(h.blockhash_registry_bytes(), 32 * (1 + 300 + 1_450_000));
        assert_eq!(h.vote_hash_registry_bytes(), 0);
        assert_eq!(h.bzbhr001_header().tail_count, 300);
        assert_eq!(h.block_height_for(1_200_000), Some(453_212_375 + 1_200_000));
        assert_eq!(row_offset_v3(&h, 484_272_010).unwrap(), 128 + 10 * 32);

        let r = SlotIndexRowV3 {
            block_id: 1_200_000,
            compressed_offset: 2_500_000_000_123,
            block_time_delta: h.encode_block_time_delta(Some(1_797_878_580)).unwrap(),
            f0_len: 1_234,
            f1_len: 5_678,
            f2_len: 9_012,
            f3_len: 4_321,
            signature_count: 1_500,
            rewards_kind: SLOT_INDEX_V3_REWARDS_NONEMPTY,
            row_flags: SLOT_INDEX_V3_ROW_FLAG_ALPENGLOW_MARKERS,
            f1a_len: 0,
            f1b_len: 0,
            c_len: 0,
        };
        let enc_r = encode_row_v3(&r).unwrap();
        let dec_r = parse_row_v3(&enc_r).unwrap().unwrap();
        assert_eq!(dec_r, r);
        assert!(dec_r.has_rewards_envelope());
        assert!(dec_r.has_alpenglow_markers());
        assert_eq!(dec_r.block_time_opt(&h), Some(1_797_878_580));
        assert_eq!(
            dec_r.reward_count_for_frame0(),
            ARCHIVE_V3_REWARD_COUNT_DEFERRED
        );

        validate_row_v3(&h, 484_272_010, &dec_r).unwrap();
        assert_eq!(dec_r.frames_len().unwrap(), 1_234 + 5_678 + 9_012 + 4_321);
        assert_eq!(
            dec_r.compressed_len().unwrap(),
            1_234 + 5_678 + 9_012 + 4_321 + 1_500 * 64
        );
        assert_eq!(dec_r.slot_stored_lens(), [5_678, 9_012, 4_321]);
        let ctx = dec_r
            .to_frame0_context(&h, 484_272_010, 484_272_009)
            .unwrap();
        assert_eq!(ctx.blockhash_id, 1_200_001);
        assert_eq!(ctx.previous_blockhash_id, 1_200_000);
        assert_eq!(ctx.block_height, Some(453_212_375 + 1_200_000));

        // Negative clock skew & absent block_time (i32::MIN => None)
        let mut r_neg = r;
        r_neg.block_time_delta = h.encode_block_time_delta(Some(1_797_799_995)).unwrap();
        assert_eq!(r_neg.block_time_delta, -5);
        assert_eq!(
            parse_row_v3(&encode_row_v3(&r_neg).unwrap())
                .unwrap()
                .unwrap()
                .block_time_opt(&h),
            Some(1_797_799_995)
        );
        let mut r_none = r;
        r_none.block_time_delta = SLOT_INDEX_V3_BLOCK_TIME_NONE;
        r_none.rewards_kind = SLOT_INDEX_V3_REWARDS_EMPTY;
        r_none.row_flags = 0;
        let dec_none = parse_row_v3(&encode_row_v3(&r_none).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(dec_none.block_time_opt(&h), None);
        assert!(dec_none.has_rewards_envelope());
        assert_eq!(dec_none.reward_count_for_frame0(), 0);
        assert!(!dec_none.has_alpenglow_markers());

        // All-zero skipped slot canary
        assert!(parse_row_v3(&[0u8; 32]).unwrap().is_none());
        let mut corrupt = [0u8; 32];
        corrupt[0] = 1;
        assert!(parse_row_v3(&corrupt).is_err());

        // Power-of-two 4 GiB (2^32) sharded BZSLOF3! header & row roundtrip
        let sh = SlotIndexHeaderV3 {
            version: SLOT_INDEX_V3_VERSION,
            flags: SLOT_INDEX_FLAG_CANONICAL_V3
                | SLOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD
                | SLOT_INDEX_FLAG_INLINE_SIGNATURES
                | SLOT_INDEX_FLAG_FRAME0_V4
                | SLOT_INDEX_FLAG_BOUNDARY_ID_ZERO
                | SLOT_INDEX_FLAG_SHARDED_BLOCKS,
            epoch: 800,
            slot_count: 432_000,
            first_slot: 345_600_000,
            block_count: 430_000,
            registry_pubkey_count: 1000,
            blocks_bytes: 106_878_734_188,
            prev_last_slot_delta: 1,
            first_block_height_block_id: 0,
            first_block_height: 323_810_930,
            base_block_time: 1_749_449_639,
            blockhash_tail_count: 300,
            vote_hash_row_len: 64,
            zstd_level: 3,
            shard_count: 25,
            build_id: [0u8; 16],
            registry_sha256_prefix: [0u8; 8],
            blockhash_registry_sha256_prefix: [0u8; 8],
            vote_hash_registry_sha256_prefix: [0u8; 8],
            block_version: 0,
            stored_frames_mask: blockzilla_archive_v2::ARCHIVE_V3_STORED_FRAMES_FULL,
        };
        let enc_sh = encode_header_v3(&sh).unwrap();
        let dec_sh = parse_header_v3(&enc_sh).unwrap();
        assert_eq!(dec_sh, sh);
        assert!(dec_sh.sharded_blocks());
        let mut sr = r;
        sr.block_id = 123_456;
        sr.compressed_offset = SlotIndexRowV3::pack_sharded_offset(24, 3_500_000_000).unwrap();
        let enc_sr = encode_row_v3(&sr).unwrap();
        // Low 4 bytes are exact LE u32 shard_offset; byte 4 is shard_id (24)!
        assert_eq!(
            u32::from_le_bytes(enc_sr[0..4].try_into().unwrap()),
            3_500_000_000
        );
        assert_eq!(enc_sr[4], 24);
        let dec_sr = parse_row_v3(&enc_sr).unwrap().unwrap();
        assert_eq!(dec_sr.shard_id(&dec_sh), Some(24));
        assert_eq!(dec_sr.byte_offset(&dec_sh), 3_500_000_000);
        validate_row_v3(&dec_sh, 345_700_000, &dec_sr).unwrap();
        let hot = dec_sr
            .to_hot_row_for_header(&dec_sh, 345_700_000, 10)
            .unwrap();
        assert_eq!(hot.compressed_offset, 3_500_000_000);
    }

    #[test]
    fn x11_x15_parse_header_v3_enforces_strict_zstd_level_reserved_zero_and_vote_prefix() {
        let base = SlotIndexHeaderV3 {
            version: SLOT_INDEX_V3_VERSION,
            flags: SLOT_INDEX_FLAG_CANONICAL_V3
                | SLOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD
                | SLOT_INDEX_FLAG_INLINE_SIGNATURES
                | SLOT_INDEX_FLAG_FRAME0_V4
                | SLOT_INDEX_FLAG_BOUNDARY_ID_ZERO
                | SLOT_INDEX_FLAG_FIRST_SEEN_REGISTRY,
            epoch: 800,
            slot_count: 432_000,
            first_slot: 345_600_000,
            block_count: 430_000,
            registry_pubkey_count: 1000,
            blocks_bytes: 1_000_000,
            prev_last_slot_delta: 1,
            first_block_height_block_id: 0,
            first_block_height: 323_810_930,
            base_block_time: 1_749_449_639,
            blockhash_tail_count: 300,
            vote_hash_row_len: 0,
            zstd_level: 6,
            shard_count: 0,
            build_id: [1u8; 16],
            registry_sha256_prefix: [2u8; 8],
            blockhash_registry_sha256_prefix: [3u8; 8],
            vote_hash_registry_sha256_prefix: [0u8; 8],
            block_version: 0,
            stored_frames_mask: blockzilla_archive_v2::ARCHIVE_V3_STORED_FRAMES_FULL,
        };
        let encoded = encode_header_v3(&base).unwrap();
        assert_eq!(parse_header_v3(&encoded).unwrap(), base);

        // X11: zstd levels outside {-1, 3, 6} must be rejected.
        for bad_lvl in [0i8, 1, 5, 19, -7] {
            let mut h = base.clone();
            h.zstd_level = bad_lvl;
            assert!(
                h.validate().is_err(),
                "accepted invalid zstd_level={bad_lvl}"
            );
            let mut raw = encoded;
            raw[75] = bad_lvl as u8;
            assert!(parse_header_v3(&raw).is_err());
        }
        // Valid levels {-1, 3, 6} are accepted.
        for ok_lvl in [-1i8, 3, 6] {
            let mut h = base.clone();
            h.zstd_level = ok_lvl;
            assert!(h.validate().is_ok(), "rejected valid zstd_level={ok_lvl}");
        }

        // X11: non-zero reserved bytes [118..128) must be rejected.
        for off in 118..SLOT_INDEX_HEADER_LEN {
            let mut raw = encoded;
            raw[off] = 0x01;
            assert!(
                parse_header_v3(&raw).is_err(),
                "accepted non-zero reserved byte at {off}"
            );
        }

        // X15: vote_hash_row_len == 0 with non-zero vote_hash_registry_sha256_prefix must fail.
        let mut bad_vote = base;
        bad_vote.vote_hash_registry_sha256_prefix = [9u8; 8];
        assert!(bad_vote.validate().is_err());
    }

    #[test]
    fn bzslof3_v4_40b_header_and_row_roundtrip() {
        let h = SlotIndexHeaderV3 {
            version: SLOT_INDEX_V4_VERSION,
            flags: SLOT_INDEX_V4_FLAG_FIRST_SEEN_REGISTRY,
            epoch: 800,
            slot_count: 432_000,
            first_slot: 345_600_000,
            block_count: 430_000,
            registry_pubkey_count: 1000,
            blocks_bytes: 106_878_734_188,
            prev_last_slot_delta: 1,
            first_block_height_block_id: 0,
            first_block_height: 323_810_930,
            base_block_time: 1_749_449_639,
            blockhash_tail_count: 300,
            vote_hash_row_len: 64,
            zstd_level: 6,
            shard_count: 25,
            build_id: [7u8; 16],
            registry_sha256_prefix: [1u8; 8],
            blockhash_registry_sha256_prefix: [2u8; 8],
            vote_hash_registry_sha256_prefix: [3u8; 8],
            block_version: 6,
            stored_frames_mask: blockzilla_archive_v2::ARCHIVE_V3_STORED_FRAMES_FULL,
        };
        let enc_h = encode_header_v3(&h).unwrap();
        let dec_h = parse_header_v3(&enc_h).unwrap();
        assert_eq!(dec_h, h);
        assert!(dec_h.is_v4() && dec_h.frame0_v6() && dec_h.sharded_blocks());
        assert_eq!(dec_h.row_len(), SLOT_INDEX_V4_ROW_LEN);
        assert_eq!(dec_h.file_len().unwrap(), 128 + 432_000 * 40);
        assert_eq!(row_offset_v3(&dec_h, 345_600_010).unwrap(), 128 + 10 * 40);

        let r = SlotIndexRowV3 {
            block_id: 42,
            compressed_offset: SlotIndexRowV3::pack_sharded_offset(3, 123_456).unwrap(),
            block_time_delta: 15,
            f0_len: 900,
            f1_len: 1_500 + 2_500,
            f2_len: 1_200,
            f3_len: 3_000,
            signature_count: 10,
            rewards_kind: SLOT_INDEX_V3_REWARDS_EMPTY,
            row_flags: SLOT_INDEX_V4_ROW_FLAG_HAS_VOTE_LANE
                | SLOT_INDEX_V4_ROW_FLAG_HAS_CONSENSUS_META,
            f1a_len: 1_500,
            f1b_len: 2_500,
            c_len: 4_400,
        };
        let enc_r = encode_row_v4(&r).unwrap();
        assert!(row_is_produced_for_header(&dec_h, &enc_r));
        assert!(!row_is_produced_for_header(&dec_h, &[0u8; 40]));
        let dec_r = parse_row_v3_for_header(&dec_h, &enc_r).unwrap().unwrap();
        assert_eq!(dec_r, r);
        validate_row_v3(&dec_h, 345_600_010, &dec_r).unwrap();
        assert_eq!(dec_r.f0_f1a_len(), 2_400);
        assert_eq!(dec_r.f0_f1a_f2_len(), 3_600);
        assert_eq!(dec_r.frames_len_for(&dec_h).unwrap(), 9_100);
        assert_eq!(dec_r.main_end_for(&dec_h).unwrap(), 9_100 + 640);
        assert_eq!(dec_r.consensus_c_range_for(&dec_h).unwrap(), (9_740, 4_400));
        assert_eq!(dec_r.compressed_len_for(&dec_h).unwrap(), 9_740 + 4_400);
        assert!(parse_row_v4(&[0u8; 40]).unwrap().is_none());
        let mut corrupt = [0u8; 40];
        corrupt[0] = 1;
        assert!(parse_row_v4(&corrupt).is_err());
    }
}
