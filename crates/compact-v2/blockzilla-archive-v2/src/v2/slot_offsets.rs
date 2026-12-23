//! Definitive Alpenglow-ready V3 dense slot offsets index (`BZSLOF3!`, `slot_offsets.bin`).
//!
//! Fixed `128 B` header (2 CPU cachelines) + `slot_count × 32 B` rows (`13.18 MiB` at `432,000` slots;
//! 2 rows/cacheline, 128 rows/4 KiB page, 2,048 rows/64 KiB Edge page, 0 split rows):
//! - Replaces `archive-v2-blocks.index`, `archive-v2-meta.wincode`, `blockhash_index_v3.bin`,
//!   `skipped_slots.bin`, and `block-time-gaps.bin`.
//! - Pairs with `blocks.zstd` (`[F0 v4][F1][F2][F3][raw_sigs]`) — eliminating `signatures.bin`!
//! - Naturally aligned little-endian integers throughout; all reserved bytes fail closed if non-zero.

use crate::{
    ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO, ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN,
    ARCHIVE_V3_BLOCKHASH_REGISTRY_MAX_TAIL_ROWS, ARCHIVE_V3_REWARD_COUNT_DEFERRED,
    ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN, ArchiveV2HotBlockIndexRow,
    ArchiveV3BlockhashRegistryHeader, ArchiveV3Frame0Context,
};

/// Canonical Definitive V3 monolithic block store filename (`[F0 v4][F1][F2][F3][raw_sigs]`).
pub const ARCHIVE_V3_BLOCKS_FILE: &str = "blocks.zstd";
/// Canonical Definitive V3 dense slot offsets index filename (`BZSLOF3!`).
pub const ARCHIVE_V3_SLOT_OFFSETS_FILE: &str = "slot_offsets.bin";

/// Canonical filename for a `4 GiB` (`2^32`) single-part Definitive V3 block shard (`blocks-000.zstd ..`).
#[inline]
pub fn archive_v3_blocks_shard_file_name(shard_id: u16) -> String {
    format!("blocks-{shard_id:03}.zstd")
}

/// Parse a canonical `blocks-NNN.zstd` shard filename strictly, returning its shard ID (`0..1024`).
/// Rejects malformed padding (e.g. `blocks-01.zstd`, `blocks-0000.zstd`) and out-of-range IDs.
pub fn parse_archive_v3_blocks_shard_file_name(name: &str) -> Option<u16> {
    let middle = name.strip_prefix("blocks-")?.strip_suffix(".zstd")?;
    if middle.len() < 3 || !middle.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let id = middle.parse::<u16>().ok()?;
    if id >= ARCHIVE_V3_SLOT_OFFSETS_MAX_SHARDS {
        return None;
    }
    if archive_v3_blocks_shard_file_name(id) != name {
        return None;
    }
    Some(id)
}

/// Static zero-allocation names for the first 64 `4 GiB` Definitive V3 block shards
/// (`blocks-000.zstd .. blocks-063.zstd`, covering up to 256 GiB per epoch).
const ARCHIVE_V3_BLOCKS_SHARD_NAMES: [&str; 64] = [
    "blocks-000.zstd",
    "blocks-001.zstd",
    "blocks-002.zstd",
    "blocks-003.zstd",
    "blocks-004.zstd",
    "blocks-005.zstd",
    "blocks-006.zstd",
    "blocks-007.zstd",
    "blocks-008.zstd",
    "blocks-009.zstd",
    "blocks-010.zstd",
    "blocks-011.zstd",
    "blocks-012.zstd",
    "blocks-013.zstd",
    "blocks-014.zstd",
    "blocks-015.zstd",
    "blocks-016.zstd",
    "blocks-017.zstd",
    "blocks-018.zstd",
    "blocks-019.zstd",
    "blocks-020.zstd",
    "blocks-021.zstd",
    "blocks-022.zstd",
    "blocks-023.zstd",
    "blocks-024.zstd",
    "blocks-025.zstd",
    "blocks-026.zstd",
    "blocks-027.zstd",
    "blocks-028.zstd",
    "blocks-029.zstd",
    "blocks-030.zstd",
    "blocks-031.zstd",
    "blocks-032.zstd",
    "blocks-033.zstd",
    "blocks-034.zstd",
    "blocks-035.zstd",
    "blocks-036.zstd",
    "blocks-037.zstd",
    "blocks-038.zstd",
    "blocks-039.zstd",
    "blocks-040.zstd",
    "blocks-041.zstd",
    "blocks-042.zstd",
    "blocks-043.zstd",
    "blocks-044.zstd",
    "blocks-045.zstd",
    "blocks-046.zstd",
    "blocks-047.zstd",
    "blocks-048.zstd",
    "blocks-049.zstd",
    "blocks-050.zstd",
    "blocks-051.zstd",
    "blocks-052.zstd",
    "blocks-053.zstd",
    "blocks-054.zstd",
    "blocks-055.zstd",
    "blocks-056.zstd",
    "blocks-057.zstd",
    "blocks-058.zstd",
    "blocks-059.zstd",
    "blocks-060.zstd",
    "blocks-061.zstd",
    "blocks-062.zstd",
    "blocks-063.zstd",
];

/// Resolve the Definitive V3 block store filename (`blocks-NNN.zstd` when sharded, else `blocks.zstd`).
#[inline(always)]
pub fn archive_v3_blocks_file_name(shard_id: Option<u16>) -> std::borrow::Cow<'static, str> {
    match shard_id {
        Some(id) if (id as usize) < ARCHIVE_V3_BLOCKS_SHARD_NAMES.len() => {
            std::borrow::Cow::Borrowed(ARCHIVE_V3_BLOCKS_SHARD_NAMES[id as usize])
        }
        Some(id) => std::borrow::Cow::Owned(archive_v3_blocks_shard_file_name(id)),
        None => std::borrow::Cow::Borrowed(ARCHIVE_V3_BLOCKS_FILE),
    }
}

pub const ARCHIVE_V3_SLOT_OFFSETS_MAGIC: [u8; 8] = *b"BZSLOF3!";
pub const ARCHIVE_V3_SLOT_OFFSETS_VERSION: u16 = 3;
pub const ARCHIVE_V3_SLOT_OFFSETS_VERSION_V4: u16 = 4;
pub const ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN: usize = 128;
pub const ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN: usize = 32;
pub const ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN_V4: usize = 40;

pub const ARCHIVE_V3_SLOT_OFFSETS_FLAG_CANONICAL_V3: u16 = 1 << 0;
pub const ARCHIVE_V3_SLOT_OFFSETS_FLAG_COMPACT_HOT_PAYLOAD: u16 = 1 << 1;
pub const ARCHIVE_V3_SLOT_OFFSETS_FLAG_INLINE_SIGNATURES: u16 = 1 << 2;
pub const ARCHIVE_V3_SLOT_OFFSETS_FLAG_FRAME0_V4: u16 = 1 << 3;
pub const ARCHIVE_V3_SLOT_OFFSETS_FLAG_BOUNDARY_ID_ZERO: u16 = 1 << 4;
pub const ARCHIVE_V3_SLOT_OFFSETS_FLAG_FIRST_SEEN_REGISTRY: u16 = 1 << 5;
pub const ARCHIVE_V3_SLOT_OFFSETS_FLAG_HAS_REPLAY_BACKFILLED_METADATA: u16 = 1 << 6;
/// Signals power-of-two `4 GiB` (`2^32`) single-part block shards (`blocks-000.zstd ..`):
/// inside each row's 42-bit `compressed_offset`, low 32 bits (`bytes[0..4]`) are the intra-shard
/// byte offset (`0..=u32::MAX`) and high 10 bits (`>> 32`) are `shard_id: u16` (`0..1024`).
/// Each shard is strictly `<= 4,294,967,295 B` (`< 4 GiB < 5 GiB` R2 single-part PUT ceiling).
pub const ARCHIVE_V3_SLOT_OFFSETS_FLAG_SHARDED_BLOCKS: u16 = 1 << 7;
/// Signals `BZV3 v5` Frame 0 (`slot` + reward-only account split) and V5 Frame 1/2/3 (`O1` + `O3`).
pub const ARCHIVE_V3_SLOT_OFFSETS_FLAG_FRAME0_V5: u16 = 1 << 8;
/// Advisory header flag bits (`bits 12..16`) that readers MUST ignore if unrecognized so harmless
/// metadata bits can be added in the future without breaking existing readers (`I11`).
pub const ARCHIVE_V3_SLOT_OFFSETS_ADVISORY_FLAGS_MASK: u16 = 0xF000;
pub const ARCHIVE_V3_SLOT_OFFSETS_KNOWN_FLAGS: u16 = ARCHIVE_V3_SLOT_OFFSETS_FLAG_CANONICAL_V3
    | ARCHIVE_V3_SLOT_OFFSETS_FLAG_COMPACT_HOT_PAYLOAD
    | ARCHIVE_V3_SLOT_OFFSETS_FLAG_INLINE_SIGNATURES
    | ARCHIVE_V3_SLOT_OFFSETS_FLAG_FRAME0_V4
    | ARCHIVE_V3_SLOT_OFFSETS_FLAG_BOUNDARY_ID_ZERO
    | ARCHIVE_V3_SLOT_OFFSETS_FLAG_FIRST_SEEN_REGISTRY
    | ARCHIVE_V3_SLOT_OFFSETS_FLAG_HAS_REPLAY_BACKFILLED_METADATA
    | ARCHIVE_V3_SLOT_OFFSETS_FLAG_SHARDED_BLOCKS
    | ARCHIVE_V3_SLOT_OFFSETS_FLAG_FRAME0_V5;

/// `BZSLOF3! v4` header flags (`version == 4`, `row_len == 40`):
/// Canonical V3, `BOUNDARY_ID_ZERO`, and `block_version` (`byte 118`) are unconditional,
/// and sharding is derived directly from `shard_count > 0`.
pub const ARCHIVE_V3_SLOT_OFFSETS_V4_FLAG_FIRST_SEEN_REGISTRY: u16 = 1 << 0;
pub const ARCHIVE_V3_SLOT_OFFSETS_V4_FLAG_HAS_REPLAY_BACKFILLED_METADATA: u16 = 1 << 1;
/// Future SIMD-0759 Post-Quantum `TypedSignatures` mode (`0` in `block_version == 6`):
/// when set, `row.main_sig_units` stores exact `main_sigs_bytes` instead of `sig_count` (`× 64 B`).
pub const ARCHIVE_V3_SLOT_OFFSETS_V4_FLAG_VARIABLE_SIG_BYTES: u16 = 1 << 2;
pub const ARCHIVE_V3_SLOT_OFFSETS_V4_KNOWN_FLAGS: u16 =
    ARCHIVE_V3_SLOT_OFFSETS_V4_FLAG_FIRST_SEEN_REGISTRY
        | ARCHIVE_V3_SLOT_OFFSETS_V4_FLAG_HAS_REPLAY_BACKFILLED_METADATA
        | ARCHIVE_V3_SLOT_OFFSETS_V4_FLAG_VARIABLE_SIG_BYTES;

/// `BZSLOF3! v4` header `stored_frames_mask` (`byte 119`): declares which of the 7 physical
/// span components are stored in `blocks*.zstd` (`bit 7` reserved `0`).
pub const ARCHIVE_V3_STORED_FRAME_0: u8 = 1 << 0;
pub const ARCHIVE_V3_STORED_FRAME_1A: u8 = 1 << 1;
pub const ARCHIVE_V3_STORED_FRAME_2: u8 = 1 << 2;
pub const ARCHIVE_V3_STORED_FRAME_1B: u8 = 1 << 3;
pub const ARCHIVE_V3_STORED_FRAME_3: u8 = 1 << 4;
pub const ARCHIVE_V3_STORED_MAIN_SIGS: u8 = 1 << 5;
pub const ARCHIVE_V3_STORED_FRAME_C: u8 = 1 << 6;
pub const ARCHIVE_V3_STORED_FRAMES_FULL: u8 = ARCHIVE_V3_STORED_FRAME_0
    | ARCHIVE_V3_STORED_FRAME_1A
    | ARCHIVE_V3_STORED_FRAME_2
    | ARCHIVE_V3_STORED_FRAME_1B
    | ARCHIVE_V3_STORED_FRAME_3
    | ARCHIVE_V3_STORED_MAIN_SIGS
    | ARCHIVE_V3_STORED_FRAME_C;

/// Maximum `f0_len` in `BZSLOF3! v4` (`u24` = `16,777,215 B` = `16 MiB`).
pub const ARCHIVE_V3_SLOT_OFFSETS_V4_MAX_F0_LEN: u32 = (1u32 << 24) - 1;
/// `BZSLOF3! v4` row flag bits (packed in `f0_len_and_flags` bits `26..=31`):
/// - `bit 26` (`1 << 0` in `row_flags`): `HAS_VOTE_LANE`
/// - `bit 27` (`1 << 1` in `row_flags`): `HAS_CONSENSUS_META` (`consensus_block_id` or `block_markers`)
/// - `bit 28` (`1 << 2` in `row_flags`): `INCOMPLETE_METADATA` (`I6`/`G3`/`G4`)
/// - `bits 29..=30`: reserved `0`
/// - `bit 31`: `SLOT_PRODUCED` (always `1` on produced v4 rows; `0` => all 40 B MUST be `0x00`)
pub const ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_FLAG_HAS_VOTE_LANE: u8 = 1 << 0;
pub const ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_FLAG_HAS_CONSENSUS_META: u8 = 1 << 1;
pub const ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_FLAG_INCOMPLETE_METADATA: u8 = 1 << 2;
pub const ARCHIVE_V3_SLOT_OFFSETS_V4_KNOWN_ROW_FLAGS: u8 =
    ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_FLAG_HAS_VOTE_LANE
        | ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_FLAG_HAS_CONSENSUS_META
        | ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_FLAG_INCOMPLETE_METADATA;
pub const ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_SLOT_PRODUCED_BIT: u32 = 1u32 << 31;

/// Alpenglow-safe `BZSLOF3!` slot/block ceiling (`(1 << 22) - 1 = 4,194,303`).
pub const ARCHIVE_V3_SLOT_OFFSETS_MAX_SLOT_COUNT: u64 = (1 << 22) - 1;
pub const ARCHIVE_V3_SLOT_OFFSETS_MAX_OFFSET: u64 = (1u64 << 42) - 1;
pub const ARCHIVE_V3_SLOT_OFFSETS_SHARD_OFFSET_BITS: u32 = 32;
pub const ARCHIVE_V3_SLOT_OFFSETS_SHARD_OFFSET_MASK: u64 =
    (1u64 << ARCHIVE_V3_SLOT_OFFSETS_SHARD_OFFSET_BITS) - 1;
pub const ARCHIVE_V3_SLOT_OFFSETS_MAX_SHARDS: u16 = 1024;
/// Exact `< 4 GiB` single-part shard ceiling (`u32::MAX` = `4,294,967,295 B`), safely below
/// Cloudflare R2's `5 GiB` single-part PUT limit.
pub const ARCHIVE_V3_SLOT_OFFSETS_SHARD_MAX_BYTES: u64 = u32::MAX as u64;
pub const ARCHIVE_V3_SLOT_OFFSETS_MAX_BLOCK_ID: u32 = (1u32 << 22) - 1;
pub const ARCHIVE_V3_SLOT_OFFSETS_MAX_SIG_COUNT: u32 = (1u32 << 24) - 1;

pub const ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE: u8 = 0;
pub const ARCHIVE_V3_SLOT_OFFSETS_REWARDS_EMPTY: u8 = 1;
pub const ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY: u8 = 2;

pub const ARCHIVE_V3_SLOT_OFFSETS_ROW_FLAG_ALPENGLOW_MARKERS: u8 = 1 << 0;
/// Set when any transaction in the block lacks complete metadata or CPI recording
/// (missing `HAS_METADATA`, `TX_RAW_FALLBACK`, `METADATA_RAW_FALLBACK`, `inner_instructions.is_none()`,
/// or known incomplete-metadata epochs such as mainnet epoch 157). Readers running Frame-0
/// filters MUST NOT skip this row at Frame 0.
pub const ARCHIVE_V3_SLOT_OFFSETS_ROW_FLAG_INCOMPLETE_METADATA: u8 = 1 << 1;
pub const ARCHIVE_V3_SLOT_OFFSETS_KNOWN_ROW_FLAGS: u8 =
    ARCHIVE_V3_SLOT_OFFSETS_ROW_FLAG_ALPENGLOW_MARKERS
        | ARCHIVE_V3_SLOT_OFFSETS_ROW_FLAG_INCOMPLETE_METADATA;

/// Sentinel `block_time_delta` encoding `None` (`-2,147,483,648`).
pub const ARCHIVE_V3_SLOT_OFFSETS_BLOCK_TIME_NONE: i32 = i32::MIN;
/// Supports epoch-650-class 1.3M+ reward blocks and 100M CU blocks safely (`I8`/`I11`).
pub const ARCHIVE_V3_SLOT_OFFSETS_MAX_COMPRESSED_BLOCK_BYTES: u64 = 96 * 1024 * 1024;
/// Supports up to `524,288` signatures per block (comfortably above 100M CU theoretical max ~134k, `I11`).
pub const ARCHIVE_V3_SLOT_OFFSETS_MAX_SIGNATURE_BYTES: u64 = 32 * 1024 * 1024;

/// Definitive Alpenglow-ready `BZSLOF3!` header (`128 B` = 2 CPU cachelines).
/// Supports both `version = 3` (`32 B` row, `BZV3 v4/v5`) and `version = 4` (`40 B` row, `BZV3 v6+`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveV3SlotOffsetsHeader {
    /// Wire header version: `3` (`32 B` row) or `4` (`40 B` row, `BZV3 v6+`).
    /// Defaults to `3` when constructed via `..ArchiveV3SlotOffsetsHeader::default_v3()`.
    pub version: u16,
    pub flags: u16,
    pub epoch: u32,
    pub slot_count: u32,
    pub first_slot: u64,
    pub block_count: u32,
    pub registry_pubkey_count: u32,
    pub blocks_bytes: u64,
    /// `0` for epoch 0; else `prev_last_slot = first_slot - prev_last_slot_delta` (strictly `> 0`).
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
    /// Number of `4 GiB` single-part block shards (`0` = monolithic `blocks.zstd`;
    /// `1..=1024` = sharded `blocks-000.zstd .. blocks-{shard_count-1:03}.zstd`).
    pub shard_count: u16,
    /// `I4` 16-byte conversion build identifier (all-zero on pre-I4 files), mirrored in `frame0.zstd`
    /// and `vote_hash_registry.bin` to prevent cross-conversion file mixing.
    pub build_id: [u8; 16],
    /// `I4` first 8 bytes of `SHA-256(registry.bin)` (all-zero on pre-I4 files).
    pub registry_sha256_prefix: [u8; 8],
    /// `I4` first 8 bytes of `SHA-256(blockhash_registry.bin)` (all-zero on pre-I4 files).
    pub blockhash_registry_sha256_prefix: [u8; 8],
    /// `I4` first 8 bytes of `SHA-256(vote_hash_registry.bin)` (all-zero when omitted or pre-I4).
    pub vote_hash_registry_sha256_prefix: [u8; 8],
    /// `BZSLOF3! v4` (`byte 118`): block Frame 0 version (`6` for `BZV3 v6`, future `7` for PQ;
    /// `0` on `version == 3`, where `frame0_v4()`/`frame0_v5()` select `4` or `5`).
    pub block_version: u8,
    /// `BZSLOF3! v4` (`byte 119`): bitmask of physical span sections stored in `blocks*.zstd`
    /// (`ARCHIVE_V3_STORED_FRAMES_FULL = 0x7F` on full canonical archives & `version == 3`).
    pub stored_frames_mask: u8,
}

impl ArchiveV3SlotOffsetsHeader {
    #[inline]
    pub const fn is_v4(&self) -> bool {
        self.version == ARCHIVE_V3_SLOT_OFFSETS_VERSION_V4
    }

    #[inline]
    pub const fn row_len(&self) -> usize {
        if self.is_v4() {
            ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN_V4
        } else {
            ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN
        }
    }

    #[inline]
    pub const fn canonical_v3(&self) -> bool {
        self.is_v4() || (self.flags & ARCHIVE_V3_SLOT_OFFSETS_FLAG_CANONICAL_V3) != 0
    }

    #[inline]
    pub const fn compact_hot_payload(&self) -> bool {
        self.is_v4() || (self.flags & ARCHIVE_V3_SLOT_OFFSETS_FLAG_COMPACT_HOT_PAYLOAD) != 0
    }

    #[inline]
    pub const fn inline_signatures(&self) -> bool {
        if self.is_v4() {
            (self.stored_frames_mask & ARCHIVE_V3_STORED_MAIN_SIGS) != 0
        } else {
            (self.flags & ARCHIVE_V3_SLOT_OFFSETS_FLAG_INLINE_SIGNATURES) != 0
        }
    }

    #[inline]
    pub const fn sharded_blocks(&self) -> bool {
        if self.is_v4() {
            self.shard_count > 0
        } else {
            (self.flags & ARCHIVE_V3_SLOT_OFFSETS_FLAG_SHARDED_BLOCKS) != 0
        }
    }

    #[inline]
    pub const fn frame0_v4(&self) -> bool {
        !self.is_v4() && (self.flags & ARCHIVE_V3_SLOT_OFFSETS_FLAG_FRAME0_V4) != 0
    }

    #[inline]
    pub const fn frame0_v5(&self) -> bool {
        !self.is_v4() && (self.flags & ARCHIVE_V3_SLOT_OFFSETS_FLAG_FRAME0_V5) != 0
    }

    #[inline]
    pub const fn frame0_v6(&self) -> bool {
        self.is_v4() && self.block_version == 6
    }

    #[inline]
    pub const fn variable_sig_bytes(&self) -> bool {
        self.is_v4() && (self.flags & ARCHIVE_V3_SLOT_OFFSETS_V4_FLAG_VARIABLE_SIG_BYTES) != 0
    }

    #[inline]
    pub const fn has_build_id(&self) -> bool {
        let mut i = 0;
        while i < 16 {
            if self.build_id[i] != 0 {
                return true;
            }
            i += 1;
        }
        false
    }

    #[inline]
    pub const fn hash_prefix(&self) -> u32 {
        if self.is_v4() || (self.flags & ARCHIVE_V3_SLOT_OFFSETS_FLAG_BOUNDARY_ID_ZERO) != 0 {
            1
        } else {
            0
        }
    }

    #[inline]
    pub const fn first_seen_registry(&self) -> bool {
        if self.is_v4() {
            (self.flags & ARCHIVE_V3_SLOT_OFFSETS_V4_FLAG_FIRST_SEEN_REGISTRY) != 0
        } else {
            (self.flags & ARCHIVE_V3_SLOT_OFFSETS_FLAG_FIRST_SEEN_REGISTRY) != 0
        }
    }

    #[inline]
    pub const fn has_replay_backfilled_metadata(&self) -> bool {
        if self.is_v4() {
            (self.flags & ARCHIVE_V3_SLOT_OFFSETS_V4_FLAG_HAS_REPLAY_BACKFILLED_METADATA) != 0
        } else {
            (self.flags & ARCHIVE_V3_SLOT_OFFSETS_FLAG_HAS_REPLAY_BACKFILLED_METADATA) != 0
        }
    }

    #[inline]
    pub const fn effective_stored_frames_mask(&self) -> u8 {
        if self.is_v4() {
            self.stored_frames_mask
        } else {
            ARCHIVE_V3_STORED_FRAMES_FULL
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
        if delta == ARCHIVE_V3_SLOT_OFFSETS_BLOCK_TIME_NONE {
            None
        } else {
            Some(self.base_block_time + delta as i64)
        }
    }

    #[inline]
    pub fn encode_block_time_delta(&self, block_time: Option<i64>) -> Result<i32, String> {
        match block_time {
            None => Ok(ARCHIVE_V3_SLOT_OFFSETS_BLOCK_TIME_NONE),
            Some(ts) => {
                let diff = ts
                    .checked_sub(self.base_block_time)
                    .ok_or("BZSLOF3! block_time delta overflows i64")?;
                let delta = i32::try_from(diff)
                    .map_err(|_| "BZSLOF3! block_time delta exceeds i32 (±68 years)")?;
                if delta == ARCHIVE_V3_SLOT_OFFSETS_BLOCK_TIME_NONE {
                    return Err("BZSLOF3! block_time delta collides with i32::MIN sentinel".into());
                }
                Ok(delta)
            }
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        let incompatible_flags = self.flags & !ARCHIVE_V3_SLOT_OFFSETS_ADVISORY_FLAGS_MASK;
        if self.version == ARCHIVE_V3_SLOT_OFFSETS_VERSION_V4 {
            if incompatible_flags & !ARCHIVE_V3_SLOT_OFFSETS_V4_KNOWN_FLAGS != 0 {
                return Err(format!(
                    "BZSLOF3! v4 header has unknown flags {:#x}",
                    self.flags
                ));
            }
            if self.block_version != 6 {
                return Err(format!(
                    "BZSLOF3! v4 header has unsupported block_version {} (expected 6)",
                    self.block_version
                ));
            }
            if self.variable_sig_bytes() {
                return Err(
                    "BZSLOF3! v4 block_version 6 forbids VARIABLE_SIG_BYTES (reserved for PQ v7)"
                        .into(),
                );
            }
            if (self.stored_frames_mask & !ARCHIVE_V3_STORED_FRAMES_FULL) != 0 {
                return Err(format!(
                    "BZSLOF3! v4 header has unknown stored_frames_mask bits {:#x}",
                    self.stored_frames_mask
                ));
            }
            if (self.stored_frames_mask & ARCHIVE_V3_STORED_FRAME_1B) != 0
                && (self.stored_frames_mask & ARCHIVE_V3_STORED_FRAME_1A) == 0
            {
                return Err("BZSLOF3! v4 stored_frames_mask with F1b requires F1a".into());
            }
            if self.shard_count > ARCHIVE_V3_SLOT_OFFSETS_MAX_SHARDS {
                return Err(format!(
                    "BZSLOF3! v4 shard_count {} exceeds {}",
                    self.shard_count, ARCHIVE_V3_SLOT_OFFSETS_MAX_SHARDS
                ));
            }
            if self.stored_frames_mask == 0 {
                if self.blocks_bytes != 0 || self.shard_count != 0 {
                    return Err(
                        "BZSLOF3! v4 with stored_frames_mask == 0 requires blocks_bytes == 0 and shard_count == 0"
                            .into(),
                    );
                }
            } else if self.blocks_bytes > ARCHIVE_V3_SLOT_OFFSETS_MAX_OFFSET {
                return Err("BZSLOF3! v4 blocks_bytes exceeds 42-bit offset limit".into());
            }
        } else if self.version == ARCHIVE_V3_SLOT_OFFSETS_VERSION {
            if incompatible_flags & !ARCHIVE_V3_SLOT_OFFSETS_KNOWN_FLAGS != 0 {
                return Err(format!(
                    "BZSLOF3! header has unknown flags {:#x}",
                    self.flags
                ));
            }
            if self.frame0_v4() && self.frame0_v5() {
                return Err("BZSLOF3! header cannot set both FRAME0_V4 and FRAME0_V5".into());
            }
            if !self.inline_signatures() {
                return Err("BZSLOF3! requires INLINE_SIGNATURES flag".into());
            }
            if self.blocks_bytes == 0 || self.blocks_bytes > ARCHIVE_V3_SLOT_OFFSETS_MAX_OFFSET {
                return Err("BZSLOF3! blocks_bytes exceeds 42-bit offset limit".into());
            }
            if self.sharded_blocks() {
                if self.shard_count == 0 || self.shard_count > ARCHIVE_V3_SLOT_OFFSETS_MAX_SHARDS {
                    return Err(format!(
                        "BZSLOF3! sharded_blocks requires 1..={} shards, got {}",
                        ARCHIVE_V3_SLOT_OFFSETS_MAX_SHARDS, self.shard_count
                    ));
                }
            } else if self.shard_count != 0 {
                return Err("BZSLOF3! non-sharded header must have shard_count == 0".into());
            }
        } else {
            return Err(format!("BZSLOF3! unsupported version {}", self.version));
        }
        if self.slot_count == 0
            || u64::from(self.slot_count) > ARCHIVE_V3_SLOT_OFFSETS_MAX_SLOT_COUNT
        {
            return Err("BZSLOF3! header has invalid slot_count".into());
        }
        self.first_slot
            .checked_add(u64::from(self.slot_count) - 1)
            .ok_or("BZSLOF3! slot range overflows u64")?;
        if self.block_count == 0 || self.block_count > self.slot_count {
            return Err("BZSLOF3! header has invalid block_count".into());
        }
        if self.first_block_height_block_id == u32::MAX {
            if self.first_block_height != 0 {
                return Err(
                    "BZSLOF3! with absent block_height must set first_block_height == 0".into(),
                );
            }
        } else if self.first_block_height_block_id >= self.block_count {
            return Err("BZSLOF3! first_block_height_block_id out of bounds".into());
        }
        if self.epoch == 0 {
            if self.prev_last_slot_delta != 0 {
                return Err("epoch 0 BZSLOF3! cannot have prev_last_slot_delta".into());
            }
        } else {
            if self.prev_last_slot_delta == 0 {
                return Err("BZSLOF3! epoch > 0 requires non-zero prev_last_slot_delta".into());
            }
            if u64::from(self.prev_last_slot_delta) > self.first_slot
                || u64::from(self.prev_last_slot_delta) > ARCHIVE_V3_SLOT_OFFSETS_MAX_SLOT_COUNT
            {
                return Err("BZSLOF3! prev_last_slot_delta outside previous epoch".into());
            }
        }
        if self.vote_hash_row_len == 0 && self.vote_hash_registry_sha256_prefix != [0u8; 8] {
            return Err(
                "BZSLOF3! omitted vote_hash_registry.bin must have zero vote_hash_registry_sha256_prefix"
                    .into(),
            );
        }
        if self.blockhash_tail_count > ARCHIVE_V3_BLOCKHASH_REGISTRY_MAX_TAIL_ROWS {
            return Err("BZSLOF3! blockhash_tail_count exceeds 300".into());
        }
        if self.hash_prefix() == 1 && self.blockhash_tail_count == 0 {
            return Err("BZSLOF3! BOUNDARY_ID_ZERO requires blockhash_tail_count >= 1".into());
        }
        // `D4`: Definitive V3 `BZSLOF3!` only permits `BZVHR002` (0 = omitted, 32 = bank-only, 64 = dual).
        if !matches!(self.vote_hash_row_len, 0 | 32 | 64) {
            return Err(format!(
                "BZSLOF3! invalid vote_hash_row_len {} (expected 0, 32, or 64)",
                self.vote_hash_row_len
            ));
        }
        if !matches!(self.zstd_level, -1 | 3 | 6) {
            return Err(format!("BZSLOF3! invalid zstd_level {}", self.zstd_level));
        }
        Ok(())
    }

    pub fn file_len(&self) -> Result<u64, String> {
        self.validate()?;
        u64::from(self.slot_count)
            .checked_mul(self.row_len() as u64)
            .and_then(|n| n.checked_add(ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN as u64))
            .ok_or_else(|| "BZSLOF3! file length overflows".into())
    }
}

/// Dense row in `BZSLOF3!` `slot_offsets.bin` (`32 B` on `v3`, `40 B` on `v4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveV3SlotOffsetsRow {
    pub block_id: u32,
    pub compressed_offset: u64,
    pub block_time_delta: i32,
    pub f0_len: u32,
    /// On `v3`: combined `F1` (`F1a+F1b`) length. On `v4`: `f1a_len + f1b_len`.
    pub f1_len: u32,
    /// On `v4`: explicit `F1a` length (`0` on `v3`).
    pub f1a_len: u32,
    /// On `v4`: explicit `F1b` length (`0` on `v3`).
    pub f1b_len: u32,
    pub f2_len: u32,
    pub f3_len: u32,
    /// On `v4`: dedicated Consensus Frame `C` length (`C_zstd + raw_vote_sigs`; `0` on `v3`).
    pub c_len: u32,
    /// On `v3`: total block signature count. On `v4`: `main_sig_units` (main-lane signature
    /// count when `!VARIABLE_SIG_BYTES`, or exact main signature bytes when `VARIABLE_SIG_BYTES`).
    pub signature_count: u32,
    pub rewards_kind: u8,
    pub row_flags: u8,
}

impl ArchiveV3SlotOffsetsRow {
    #[inline]
    pub const fn block_time_opt(&self, header: &ArchiveV3SlotOffsetsHeader) -> Option<i64> {
        header.block_time_for(self.block_time_delta)
    }

    #[inline]
    pub const fn has_rewards_envelope(&self) -> bool {
        self.rewards_kind != ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE
    }

    #[inline]
    pub const fn reward_count_for_frame0(&self) -> u32 {
        if self.rewards_kind == ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY {
            ARCHIVE_V3_REWARD_COUNT_DEFERRED
        } else {
            0
        }
    }

    #[inline]
    pub const fn has_alpenglow_markers(&self) -> bool {
        (self.row_flags & ARCHIVE_V3_SLOT_OFFSETS_ROW_FLAG_ALPENGLOW_MARKERS) != 0
    }

    #[inline]
    pub const fn has_incomplete_metadata(&self) -> bool {
        (self.row_flags & ARCHIVE_V3_SLOT_OFFSETS_ROW_FLAG_INCOMPLETE_METADATA) != 0
    }

    #[inline]
    pub const fn has_vote_lane_v4(&self) -> bool {
        (self.row_flags & ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_FLAG_HAS_VOTE_LANE) != 0
    }

    #[inline]
    pub const fn has_consensus_meta_v4(&self) -> bool {
        (self.row_flags & ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_FLAG_HAS_CONSENSUS_META) != 0
    }

    #[inline]
    pub const fn has_incomplete_metadata_for(&self, header: &ArchiveV3SlotOffsetsHeader) -> bool {
        if header.is_v4() {
            (self.row_flags & ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_FLAG_INCOMPLETE_METADATA) != 0
        } else {
            self.has_incomplete_metadata()
        }
    }

    #[inline]
    pub const fn has_alpenglow_for(&self, header: &ArchiveV3SlotOffsetsHeader) -> bool {
        if header.is_v4() {
            self.has_consensus_meta_v4()
        } else {
            self.has_alpenglow_markers()
        }
    }

    #[inline]
    pub const fn signature_bytes(&self) -> u64 {
        (self.signature_count as u64) * 64
    }

    #[inline]
    pub const fn main_sigs_bytes_for(&self, header: &ArchiveV3SlotOffsetsHeader) -> u64 {
        if header.is_v4() {
            if (header.stored_frames_mask & ARCHIVE_V3_STORED_MAIN_SIGS) == 0 {
                0
            } else if header.variable_sig_bytes() {
                self.signature_count as u64
            } else {
                (self.signature_count as u64) * 64
            }
        } else {
            self.signature_bytes()
        }
    }

    #[inline]
    pub const fn slot_stored_lens(&self) -> [u32; 3] {
        [self.f1_len, self.f2_len, self.f3_len]
    }

    #[inline]
    pub const fn f0_range(&self) -> (u32, u32) {
        (0, self.f0_len)
    }

    #[inline]
    pub fn f1a_offset(&self) -> u32 {
        self.f0_len
    }

    #[inline]
    pub fn f2_offset_v4(&self) -> Result<u32, String> {
        self.f0_f1a_len()
    }

    #[inline]
    pub fn f1b_offset_v4(&self) -> Result<u32, String> {
        self.f0_f1a_f2_len()
    }

    #[inline]
    pub fn f3_offset_v4(&self) -> Result<u32, String> {
        self.f0_f1a_f2_len()?
            .checked_add(self.f1b_len)
            .ok_or_else(|| "BZSLOF3! f3_offset_v4 overflows u32".into())
    }

    /// Relative `(offset, len)` of Frame `C` (`[C_zstd][raw_vote_sigs]`) inside a `v4` block span.
    #[inline]
    pub fn consensus_c_range_for(
        &self,
        header: &ArchiveV3SlotOffsetsHeader,
    ) -> Result<(u32, u32), String> {
        Ok((self.main_end_for(header)?, self.c_len))
    }

    #[inline]
    pub fn f0_f1a_len(&self) -> Result<u32, String> {
        self.f0_len
            .checked_add(self.f1a_len)
            .ok_or_else(|| "BZSLOF3! f0_f1a_len overflows u32".into())
    }

    #[inline]
    pub fn f0_f1a_f2_len(&self) -> Result<u32, String> {
        self.f0_len
            .checked_add(self.f1a_len)
            .and_then(|n| n.checked_add(self.f2_len))
            .ok_or_else(|| "BZSLOF3! f0_f1a_f2_len overflows u32".into())
    }

    pub fn frames_len(&self) -> Result<u32, String> {
        let f1_total = if self.f1a_len != 0 || self.f1b_len != 0 {
            u64::from(self.f1a_len) + u64::from(self.f1b_len)
        } else {
            u64::from(self.f1_len)
        };
        let total = u64::from(self.f0_len)
            .checked_add(f1_total)
            .and_then(|n| n.checked_add(u64::from(self.f2_len)))
            .and_then(|n| n.checked_add(u64::from(self.f3_len)))
            .ok_or("BZSLOF3! frames_len overflows")?;
        u32::try_from(total).map_err(|_| "BZSLOF3! frames_len overflows u32".into())
    }

    /// Byte length of `[F0][F1a][F2][F1b][F3][main_raw_sigs]` (the 1-GET `votes=false` prefix on `v4`).
    pub fn main_end_for(&self, header: &ArchiveV3SlotOffsetsHeader) -> Result<u32, String> {
        let total = u64::from(self.frames_len()?)
            .checked_add(self.main_sigs_bytes_for(header))
            .ok_or("BZSLOF3! main_end overflows")?;
        u32::try_from(total).map_err(|_| "BZSLOF3! main_end overflows u32".into())
    }

    pub fn compressed_len(&self) -> Result<u32, String> {
        let total = u64::from(self.frames_len()?)
            .checked_add(self.signature_bytes())
            .and_then(|n| n.checked_add(u64::from(self.c_len)))
            .filter(|&n| n > 0 && n <= ARCHIVE_V3_SLOT_OFFSETS_MAX_COMPRESSED_BLOCK_BYTES)
            .ok_or("BZSLOF3! block span exceeds bounds")?;
        u32::try_from(total).map_err(|_| "BZSLOF3! compressed_len overflows u32".into())
    }

    pub fn compressed_len_for(&self, header: &ArchiveV3SlotOffsetsHeader) -> Result<u32, String> {
        if !header.is_v4() {
            return self.compressed_len();
        }
        let total = u64::from(self.main_end_for(header)?)
            .checked_add(u64::from(self.c_len))
            .ok_or("BZSLOF3! v4 block span overflows")?;
        if total > ARCHIVE_V3_SLOT_OFFSETS_MAX_COMPRESSED_BLOCK_BYTES {
            return Err("BZSLOF3! v4 block span exceeds 96 MiB limit".into());
        }
        if total == 0 && (header.stored_frames_mask & ARCHIVE_V3_STORED_FRAME_0) != 0 {
            return Err("BZSLOF3! v4 produced row has zero span despite STORED_FRAME_0".into());
        }
        u32::try_from(total).map_err(|_| "BZSLOF3! v4 compressed_len overflows u32".into())
    }

    pub fn to_frame0_context(
        &self,
        header: &ArchiveV3SlotOffsetsHeader,
        slot: u64,
        parent_slot: u64,
    ) -> Result<ArchiveV3Frame0Context, String> {
        let blockhash_id = self
            .block_id
            .checked_add(header.hash_prefix())
            .ok_or("BZSLOF3! blockhash_id overflows")?;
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
    /// low 32 bits = `shard_offset`, high 10 bits = `shard_id`.
    #[inline]
    pub fn pack_sharded_offset(shard_id: u16, shard_offset: u32) -> Result<u64, String> {
        if shard_id >= ARCHIVE_V3_SLOT_OFFSETS_MAX_SHARDS {
            return Err(format!(
                "BZSLOF3! shard_id {shard_id} exceeds {}",
                ARCHIVE_V3_SLOT_OFFSETS_MAX_SHARDS - 1
            ));
        }
        Ok(
            (u64::from(shard_id) << ARCHIVE_V3_SLOT_OFFSETS_SHARD_OFFSET_BITS)
                | u64::from(shard_offset),
        )
    }

    /// Shard ID when `header.sharded_blocks()` is set (`None` for monolithic `blocks.zstd`).
    #[inline]
    pub const fn shard_id(&self, header: &ArchiveV3SlotOffsetsHeader) -> Option<u16> {
        if header.sharded_blocks() {
            Some((self.compressed_offset >> ARCHIVE_V3_SLOT_OFFSETS_SHARD_OFFSET_BITS) as u16)
        } else {
            None
        }
    }

    /// True intra-file byte offset inside `blocks.zstd` or `blocks-{shard:03}.zstd`.
    #[inline]
    pub const fn byte_offset(&self, header: &ArchiveV3SlotOffsetsHeader) -> u64 {
        if header.sharded_blocks() {
            self.compressed_offset & ARCHIVE_V3_SLOT_OFFSETS_SHARD_OFFSET_MASK
        } else {
            self.compressed_offset
        }
    }

    /// Project into `ArchiveV2HotBlockIndexRow` using `byte_offset(header)` (always true intra-file offset).
    pub fn to_hot_row_for_header(
        &self,
        header: &ArchiveV3SlotOffsetsHeader,
        slot: u64,
        tx_count: u32,
        first_tx_ordinal: u64,
        first_signature_ordinal: u64,
    ) -> Result<ArchiveV2HotBlockIndexRow, String> {
        Ok(ArchiveV2HotBlockIndexRow {
            block_id: self.block_id,
            slot,
            compressed_offset: self.byte_offset(header),
            compressed_len: self.compressed_len_for(header)?,
            uncompressed_len: 0,
            tx_count,
            first_tx_ordinal,
            first_signature_ordinal,
            signature_count: self.signature_count,
        })
    }
}

#[inline]
pub fn is_slot_offsets_v3(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && bytes[..8] == ARCHIVE_V3_SLOT_OFFSETS_MAGIC
}

pub fn encode_slot_offsets_v3_header(
    header: &ArchiveV3SlotOffsetsHeader,
) -> Result<[u8; ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN], String> {
    header.validate()?;
    let mut out = [0u8; ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN];
    // Cacheline 0 [0..64)
    out[0..8].copy_from_slice(&ARCHIVE_V3_SLOT_OFFSETS_MAGIC);
    out[8..10].copy_from_slice(&header.version.to_le_bytes());
    out[10..12].copy_from_slice(&(ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN as u16).to_le_bytes());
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
    // Cacheline 1 [64..128): base_block_time + aux geometry + shard_count + I4 build_id & digests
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
        // bytes [120..128] remain reserved zero (future PQ pubkey registry SHA-256 prefix)
    }
    Ok(out)
}

pub fn decode_slot_offsets_v3_header(bytes: &[u8]) -> Result<ArchiveV3SlotOffsetsHeader, String> {
    if bytes.len() < ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN {
        return Err("BZSLOF3! header is truncated".into());
    }
    if bytes[..8] != ARCHIVE_V3_SLOT_OFFSETS_MAGIC
        || u16_at(bytes, 10) != ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN as u16
    {
        return Err("unsupported BZSLOF3! header".into());
    }
    let version = u16_at(bytes, 8);
    let row_len = u16_at(bytes, 12);
    let (block_version, stored_frames_mask) = match version {
        ARCHIVE_V3_SLOT_OFFSETS_VERSION => {
            if row_len != ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN as u16 {
                return Err("unsupported BZSLOF3! v3 row_len".into());
            }
            if bytes[118..128].iter().any(|&b| b != 0) {
                return Err("BZSLOF3! header has nonzero reserved bytes".into());
            }
            (0u8, ARCHIVE_V3_STORED_FRAMES_FULL)
        }
        ARCHIVE_V3_SLOT_OFFSETS_VERSION_V4 => {
            if row_len != ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN_V4 as u16 {
                return Err(format!(
                    "unsupported BZSLOF3! v4 row_len {row_len} (expected 40)"
                ));
            }
            if bytes[120..128].iter().any(|&b| b != 0) {
                return Err("BZSLOF3! v4 header has nonzero reserved bytes [120..128]".into());
            }
            (bytes[118], bytes[119])
        }
        _ => return Err(format!("unsupported BZSLOF3! header version {version}")),
    };
    let header = ArchiveV3SlotOffsetsHeader {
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

#[inline]
pub fn slot_offsets_v3_row_offset(
    header: &ArchiveV3SlotOffsetsHeader,
    slot: u64,
) -> Result<u64, String> {
    let index = slot
        .checked_sub(header.first_slot)
        .filter(|&n| n < u64::from(header.slot_count))
        .ok_or("requested slot is outside BZSLOF3! range")?;
    index
        .checked_mul(header.row_len() as u64)
        .and_then(|n| n.checked_add(ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN as u64))
        .ok_or_else(|| "BZSLOF3! row offset overflows".into())
}

pub fn encode_slot_offsets_v4_row(
    row: &ArchiveV3SlotOffsetsRow,
) -> Result<[u8; ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN_V4], String> {
    if row.compressed_offset > ARCHIVE_V3_SLOT_OFFSETS_MAX_OFFSET {
        return Err("BZSLOF3! v4 compressed_offset exceeds 42 bits".into());
    }
    if row.block_id > ARCHIVE_V3_SLOT_OFFSETS_MAX_BLOCK_ID {
        return Err("BZSLOF3! v4 block_id exceeds 22 bits".into());
    }
    if row.f0_len > ARCHIVE_V3_SLOT_OFFSETS_V4_MAX_F0_LEN {
        return Err("BZSLOF3! v4 f0_len exceeds 24 bits (16 MiB)".into());
    }
    if row.rewards_kind > ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY {
        return Err(format!(
            "BZSLOF3! v4 invalid rewards_kind {}",
            row.rewards_kind
        ));
    }
    if (row.row_flags & !ARCHIVE_V3_SLOT_OFFSETS_V4_KNOWN_ROW_FLAGS) != 0 {
        return Err(format!(
            "BZSLOF3! v4 unknown row_flags {:#x}",
            row.row_flags
        ));
    }
    let offset_and_id = row.compressed_offset | (u64::from(row.block_id) << 42);
    let f0_len_and_flags = row.f0_len
        | (u32::from(row.rewards_kind) << 24)
        | (u32::from(row.row_flags) << 26)
        | ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_SLOT_PRODUCED_BIT;
    let mut bytes = [0u8; ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN_V4];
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
pub fn decode_slot_offsets_v4_row(bytes: &[u8]) -> Result<Option<ArchiveV3SlotOffsetsRow>, String> {
    if bytes.len() != ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN_V4 {
        return Err("BZSLOF3! v4 row length differs".into());
    }
    let f0_len_and_flags = u32_at(bytes, 12);
    if (f0_len_and_flags & ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_SLOT_PRODUCED_BIT) == 0 {
        return if bytes.iter().all(|&b| b == 0) {
            Ok(None)
        } else {
            Err("absent BZSLOF3! v4 row is not all zeros".into())
        };
    }
    let offset_and_id = u64_at(bytes, 0);
    let compressed_offset = offset_and_id & ARCHIVE_V3_SLOT_OFFSETS_MAX_OFFSET;
    let block_id = (offset_and_id >> 42) as u32;
    let block_time_delta = i32_at(bytes, 8);
    let f0_len = f0_len_and_flags & ARCHIVE_V3_SLOT_OFFSETS_V4_MAX_F0_LEN;
    let rewards_kind = ((f0_len_and_flags >> 24) & 0x03) as u8;
    if rewards_kind > ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY {
        return Err(format!("BZSLOF3! v4 invalid rewards_kind {rewards_kind}"));
    }
    let row_flags = ((f0_len_and_flags >> 26) & 0x1F) as u8;
    if (row_flags & !ARCHIVE_V3_SLOT_OFFSETS_V4_KNOWN_ROW_FLAGS) != 0 {
        return Err(format!("BZSLOF3! v4 unknown row_flags {row_flags:#x}"));
    }
    let f1a_len = u32_at(bytes, 16);
    let f2_len = u32_at(bytes, 20);
    let f1b_len = u32_at(bytes, 24);
    let f3_len = u32_at(bytes, 28);
    let c_len = u32_at(bytes, 32);
    let main_sig_units = u32_at(bytes, 36);
    let f1_len = f1a_len
        .checked_add(f1b_len)
        .ok_or("BZSLOF3! v4 f1a_len + f1b_len overflows u32")?;
    Ok(Some(ArchiveV3SlotOffsetsRow {
        block_id,
        compressed_offset,
        block_time_delta,
        f0_len,
        f1_len,
        f1a_len,
        f1b_len,
        f2_len,
        f3_len,
        c_len,
        signature_count: main_sig_units,
        rewards_kind,
        row_flags,
    }))
}

#[inline]
pub fn decode_slot_offsets_row_for_header(
    header: &ArchiveV3SlotOffsetsHeader,
    bytes: &[u8],
) -> Result<Option<ArchiveV3SlotOffsetsRow>, String> {
    if header.is_v4() {
        decode_slot_offsets_v4_row(bytes)
    } else {
        decode_slot_offsets_v3_row(bytes)
    }
}

pub fn encode_slot_offsets_v3_row(
    row: &ArchiveV3SlotOffsetsRow,
) -> Result<[u8; ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN], String> {
    if row.compressed_offset > ARCHIVE_V3_SLOT_OFFSETS_MAX_OFFSET {
        return Err("BZSLOF3! compressed_offset exceeds 42 bits".into());
    }
    if row.block_id > ARCHIVE_V3_SLOT_OFFSETS_MAX_BLOCK_ID {
        return Err("BZSLOF3! block_id exceeds 22 bits".into());
    }
    if row.f0_len == 0 {
        return Err("BZSLOF3! produced row f0_len cannot be zero".into());
    }
    if row.signature_count > ARCHIVE_V3_SLOT_OFFSETS_MAX_SIG_COUNT {
        return Err("BZSLOF3! signature_count exceeds 24 bits".into());
    }
    if row.rewards_kind > ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY {
        return Err(format!(
            "BZSLOF3! invalid rewards_kind {}",
            row.rewards_kind
        ));
    }
    if (row.row_flags & !ARCHIVE_V3_SLOT_OFFSETS_KNOWN_ROW_FLAGS) != 0 {
        return Err(format!("BZSLOF3! unknown row_flags {:#x}", row.row_flags));
    }
    let offset_and_id = row.compressed_offset | (u64::from(row.block_id) << 42);
    let sig_count_and_flags = row.signature_count
        | (u32::from(row.rewards_kind) << 24)
        | (u32::from(row.row_flags) << 26);
    let mut bytes = [0u8; ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN];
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
pub fn decode_slot_offsets_v3_row(bytes: &[u8]) -> Result<Option<ArchiveV3SlotOffsetsRow>, String> {
    if bytes.len() != ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN {
        return Err("BZSLOF3! row length differs".into());
    }
    let f0_len = u32_at(bytes, 12);
    if f0_len == 0 {
        return if bytes.iter().all(|&b| b == 0) {
            Ok(None)
        } else {
            Err("absent BZSLOF3! row is not all zeros".into())
        };
    }
    let offset_and_id = u64_at(bytes, 0);
    let compressed_offset = offset_and_id & ARCHIVE_V3_SLOT_OFFSETS_MAX_OFFSET;
    let block_id = (offset_and_id >> 42) as u32;
    let block_time_delta = i32_at(bytes, 8);
    let f1_len = u32_at(bytes, 16);
    let f2_len = u32_at(bytes, 20);
    let f3_len = u32_at(bytes, 24);
    let sig_count_and_flags = u32_at(bytes, 28);
    let signature_count = sig_count_and_flags & ARCHIVE_V3_SLOT_OFFSETS_MAX_SIG_COUNT;
    let rewards_kind = ((sig_count_and_flags >> 24) & 0x03) as u8;
    if rewards_kind > ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY {
        return Err(format!("BZSLOF3! invalid rewards_kind {rewards_kind}"));
    }
    let row_flags = (sig_count_and_flags >> 26) as u8;
    if (row_flags & !ARCHIVE_V3_SLOT_OFFSETS_KNOWN_ROW_FLAGS) != 0 {
        return Err(format!("BZSLOF3! unknown row_flags {row_flags:#x}"));
    }
    Ok(Some(ArchiveV3SlotOffsetsRow {
        block_id,
        compressed_offset,
        block_time_delta,
        f0_len,
        f1_len,
        f1a_len: 0,
        f1b_len: 0,
        f2_len,
        f3_len,
        c_len: 0,
        signature_count,
        rewards_kind,
        row_flags,
    }))
}

pub fn validate_slot_offsets_v3_row(
    header: &ArchiveV3SlotOffsetsHeader,
    slot: u64,
    row: &ArchiveV3SlotOffsetsRow,
) -> Result<(), String> {
    slot_offsets_v3_row_offset(header, slot)?;
    if row.block_id >= header.block_count {
        return Err("BZSLOF3! row block_id out of bounds".into());
    }
    if header.is_v4() {
        let mask = header.stored_frames_mask;
        if ((mask & ARCHIVE_V3_STORED_FRAME_0) != 0) != (row.f0_len > 0) {
            return Err("BZSLOF3! v4 f0_len disagrees with stored_frames_mask".into());
        }
        if (mask & ARCHIVE_V3_STORED_FRAME_1A) == 0 && row.f1a_len != 0 {
            return Err("BZSLOF3! v4 f1a_len nonzero with STORED_FRAME_1A clear".into());
        }
        if (mask & ARCHIVE_V3_STORED_FRAME_2) == 0 && row.f2_len != 0 {
            return Err("BZSLOF3! v4 f2_len nonzero with STORED_FRAME_2 clear".into());
        }
        if (mask & ARCHIVE_V3_STORED_FRAME_1B) == 0 && row.f1b_len != 0 {
            return Err("BZSLOF3! v4 f1b_len nonzero with STORED_FRAME_1B clear".into());
        }
        if (mask & ARCHIVE_V3_STORED_FRAME_3) == 0 && row.f3_len != 0 {
            return Err("BZSLOF3! v4 f3_len nonzero with STORED_FRAME_3 clear".into());
        }
        if (mask & ARCHIVE_V3_STORED_MAIN_SIGS) == 0 && row.signature_count != 0 {
            return Err("BZSLOF3! v4 main_sig_units nonzero with STORED_MAIN_SIGS clear".into());
        }
        if (mask & ARCHIVE_V3_STORED_FRAME_C) == 0 {
            if row.c_len != 0 {
                return Err("BZSLOF3! v4 c_len nonzero with STORED_FRAME_C clear".into());
            }
        } else {
            let needs_c = row.has_vote_lane_v4() || row.has_consensus_meta_v4();
            if (row.c_len > 0) != needs_c {
                return Err(
                    "BZSLOF3! v4 c_len presence disagrees with HAS_VOTE_LANE | HAS_CONSENSUS_META"
                        .into(),
                );
            }
            if (mask & ARCHIVE_V3_STORED_FRAME_0) == 0 && row.has_vote_lane_v4() {
                return Err(
                    "BZSLOF3! v4 consensus-only archive without Frame 0 cannot carry TowerBFT vote lane"
                        .into(),
                );
            }
        }
        if row.main_sigs_bytes_for(header) > ARCHIVE_V3_SLOT_OFFSETS_MAX_SIGNATURE_BYTES {
            return Err("BZSLOF3! v4 main signature window exceeds 32 MiB limit".into());
        }
    } else if row.signature_bytes() > ARCHIVE_V3_SLOT_OFFSETS_MAX_SIGNATURE_BYTES {
        return Err("BZSLOF3! signature window exceeds 32 MiB limit".into());
    }
    let comp_len = row.compressed_len_for(header)?;
    if let Some(shard_id) = row.shard_id(header) {
        if shard_id >= header.shard_count {
            return Err("BZSLOF3! row shard_id out of bounds".into());
        }
        let off = row.byte_offset(header);
        if off
            .checked_add(u64::from(comp_len))
            .is_none_or(|end| end > ARCHIVE_V3_SLOT_OFFSETS_SHARD_MAX_BYTES)
        {
            return Err("BZSLOF3! sharded row exceeds 4 GiB shard ceiling".into());
        }
    } else if row
        .compressed_offset
        .checked_add(u64::from(comp_len))
        .is_none_or(|end| end > header.blocks_bytes)
    {
        return Err("BZSLOF3! row exceeds blocks_bytes".into());
    }
    Ok(())
}

/// Derive exact per-shard byte lengths for a validated `BZSLOF3!` index.
/// Returns `Vec::new()` when `!header.sharded_blocks()`, else `len == header.shard_count`.
pub fn slot_offsets_v3_shard_lengths(
    header: &ArchiveV3SlotOffsetsHeader,
    entries: &[ArchiveV3SlotOffsetsEntry],
) -> Result<Vec<u64>, String> {
    if !header.sharded_blocks() {
        return Ok(Vec::new());
    }
    let mut lengths = vec![0u64; usize::from(header.shard_count)];
    let mut cur_shard = 0u16;
    let mut cur_offset = 0u64;
    let mut total_bytes = 0u64;
    for entry in entries {
        let sid = entry
            .row
            .shard_id(header)
            .ok_or("BZSLOF3! sharded row missing shard_id")?;
        let off = entry.row.byte_offset(header);
        let comp_len = u64::from(entry.row.compressed_len_for(header)?);
        if sid != cur_shard {
            if sid != cur_shard + 1 || cur_offset == 0 || off != 0 {
                return Err(format!(
                    "BZSLOF3! shard transition discontinuity at slot {} (prev shard {cur_shard} len {cur_offset}, next shard {sid} off {off})",
                    entry.slot
                ));
            }
            lengths[usize::from(cur_shard)] = cur_offset;
            cur_shard = sid;
            cur_offset = 0;
        }
        if off != cur_offset {
            return Err(format!(
                "BZSLOF3! intra-shard offset discontinuity at slot {} (shard {sid}: {off} != {cur_offset})",
                entry.slot
            ));
        }
        cur_offset = cur_offset
            .checked_add(comp_len)
            .filter(|&end| end <= ARCHIVE_V3_SLOT_OFFSETS_SHARD_MAX_BYTES)
            .ok_or("BZSLOF3! shard offset exceeds 4 GiB ceiling")?;
        total_bytes = total_bytes
            .checked_add(comp_len)
            .ok_or("BZSLOF3! total sharded bytes overflow")?;
    }
    if cur_shard + 1 != header.shard_count || cur_offset == 0 {
        return Err(format!(
            "BZSLOF3! final shard {} disagrees with header shard_count {}",
            cur_shard + 1,
            header.shard_count
        ));
    }
    lengths[usize::from(cur_shard)] = cur_offset;
    if total_bytes != header.blocks_bytes {
        return Err(format!(
            "BZSLOF3! total sharded bytes {total_bytes} != header blocks_bytes {}",
            header.blocks_bytes
        ));
    }
    Ok(lengths)
}

/// One produced block entry parsed from a full `BZSLOF3!` `slot_offsets.bin` scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveV3SlotOffsetsEntry {
    pub slot: u64,
    pub parent_slot: u64,
    pub row: ArchiveV3SlotOffsetsRow,
}

/// Parse and exhaustively validate an entire `BZSLOF3!` `slot_offsets.bin` file in one linear pass.
///
/// Enforces exact file length, all-zero skipped-slot canaries, strictly sequential `block_id`,
/// strict byte contiguity (monolithic or per-shard `blocks-000.zstd ..`), `last.end == header.blocks_bytes`,
/// and derives exact `parent_slot` for every produced block.
pub fn parse_slot_offsets_v3_file(
    bytes: &[u8],
) -> Result<(ArchiveV3SlotOffsetsHeader, Vec<ArchiveV3SlotOffsetsEntry>), String> {
    let header = decode_slot_offsets_v3_header(bytes)?;
    let expected_len = header.file_len()?;
    if bytes.len() as u64 != expected_len {
        return Err(format!(
            "BZSLOF3! file length {} != expected {expected_len}",
            bytes.len()
        ));
    }
    let mut entries = Vec::with_capacity(header.block_count as usize);
    let mut expected_block_id = 0u32;
    let mut expected_offset = 0u64;
    let mut cur_shard = 0u16;
    let mut total_bytes = 0u64;
    let mut prev_produced_slot = header.prev_last_slot();

    let body = &bytes[ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN..];
    for (idx, chunk) in body.chunks_exact(header.row_len()).enumerate() {
        let Some(row) = decode_slot_offsets_row_for_header(&header, chunk)? else {
            continue;
        };
        let slot = header.first_slot + idx as u64;
        validate_slot_offsets_v3_row(&header, slot, &row)?;
        if row.block_id != expected_block_id {
            return Err(format!(
                "BZSLOF3! slot {slot} block_id {} != expected {expected_block_id}",
                row.block_id
            ));
        }
        let comp_len = u64::from(row.compressed_len_for(&header)?);
        if let Some(sid) = row.shard_id(&header) {
            let off = row.byte_offset(&header);
            if sid != cur_shard {
                if sid != cur_shard + 1 || expected_offset == 0 || off != 0 {
                    return Err(format!(
                        "BZSLOF3! slot {slot} shard transition discontinuity (prev shard {cur_shard} len {expected_offset}, next shard {sid} off {off})"
                    ));
                }
                cur_shard = sid;
                expected_offset = 0;
            }
            if off != expected_offset {
                return Err(format!(
                    "BZSLOF3! slot {slot} shard {sid} offset {off} != expected {expected_offset}"
                ));
            }
            expected_offset = expected_offset
                .checked_add(comp_len)
                .filter(|&end| end <= ARCHIVE_V3_SLOT_OFFSETS_SHARD_MAX_BYTES)
                .ok_or("BZSLOF3! intra-shard offset exceeds 4 GiB ceiling")?;
            total_bytes = total_bytes
                .checked_add(comp_len)
                .ok_or("BZSLOF3! total sharded blocks_bytes overflow")?;
        } else {
            if row.compressed_offset != expected_offset {
                return Err(format!(
                    "BZSLOF3! slot {slot} compressed_offset {} != expected {expected_offset}",
                    row.compressed_offset
                ));
            }
            expected_offset = expected_offset
                .checked_add(comp_len)
                .ok_or("BZSLOF3! compressed_offset overflow")?;
            total_bytes = expected_offset;
        }
        let parent_slot = if expected_block_id == 0 {
            if header.epoch == 0 {
                0
            } else {
                header.prev_last_slot()
            }
        } else {
            prev_produced_slot
        };
        expected_block_id += 1;
        prev_produced_slot = slot;
        entries.push(ArchiveV3SlotOffsetsEntry {
            slot,
            parent_slot,
            row,
        });
    }

    if expected_block_id != header.block_count {
        return Err(format!(
            "BZSLOF3! produced block count {expected_block_id} != header {}",
            header.block_count
        ));
    }
    if header.sharded_blocks() && (cur_shard + 1 != header.shard_count || expected_offset == 0) {
        return Err(format!(
            "BZSLOF3! final shard {} disagrees with header shard_count {}",
            cur_shard + 1,
            header.shard_count
        ));
    }
    if total_bytes != header.blocks_bytes {
        return Err(format!(
            "BZSLOF3! final compressed bytes {total_bytes} != header blocks_bytes {}",
            header.blocks_bytes
        ));
    }
    Ok((header, entries))
}

#[inline]
fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}
#[inline]
fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}
#[inline]
fn i32_at(bytes: &[u8], offset: usize) -> i32 {
    i32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}
#[inline]
fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}
#[inline]
fn i64_at(bytes: &[u8], offset: usize) -> i64 {
    i64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bzslof3_header_row_and_full_file_roundtrip() {
        let hdr = ArchiveV3SlotOffsetsHeader {
            version: ARCHIVE_V3_SLOT_OFFSETS_VERSION,
            flags: ARCHIVE_V3_SLOT_OFFSETS_FLAG_CANONICAL_V3
                | ARCHIVE_V3_SLOT_OFFSETS_FLAG_COMPACT_HOT_PAYLOAD
                | ARCHIVE_V3_SLOT_OFFSETS_FLAG_INLINE_SIGNATURES
                | ARCHIVE_V3_SLOT_OFFSETS_FLAG_FRAME0_V4
                | ARCHIVE_V3_SLOT_OFFSETS_FLAG_BOUNDARY_ID_ZERO
                | ARCHIVE_V3_SLOT_OFFSETS_FLAG_FIRST_SEEN_REGISTRY,
            epoch: 100,
            slot_count: 64,
            first_slot: 6400,
            block_count: 2,
            registry_pubkey_count: 50,
            blocks_bytes: (100 + 200 + 300 + 400 + 2 * 64) + (110 + 210 + 310 + 410 + 3 * 64),
            prev_last_slot_delta: 2,
            first_block_height_block_id: 0,
            first_block_height: 5000,
            base_block_time: 1_700_000_000,
            blockhash_tail_count: 150,
            vote_hash_row_len: 32,
            zstd_level: 6,
            shard_count: 0,
            build_id: [0x11; 16],
            registry_sha256_prefix: [0x22; 8],
            blockhash_registry_sha256_prefix: [0x33; 8],
            vote_hash_registry_sha256_prefix: [0x44; 8],
            block_version: 0,
            stored_frames_mask: ARCHIVE_V3_STORED_FRAMES_FULL,
        };
        let enc_hdr = encode_slot_offsets_v3_header(&hdr).unwrap();
        assert!(is_slot_offsets_v3(&enc_hdr));
        assert_eq!(decode_slot_offsets_v3_header(&enc_hdr).unwrap(), hdr);
        assert_eq!(hdr.prev_last_slot(), 6398);
        assert_eq!(hdr.registry_bytes(), 50 * 32);
        assert_eq!(hdr.blockhash_registry_bytes(), 32 + 152 * 32);
        assert_eq!(hdr.vote_hash_registry_bytes(), 64 + 2 * 32);

        let r0 = ArchiveV3SlotOffsetsRow {
            block_id: 0,
            compressed_offset: 0,
            block_time_delta: 0,
            f0_len: 100,
            f1_len: 200,
            f1a_len: 0,
            f1b_len: 0,
            f2_len: 300,
            f3_len: 400,
            c_len: 0,
            signature_count: 2,
            rewards_kind: ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY,
            row_flags: ARCHIVE_V3_SLOT_OFFSETS_ROW_FLAG_ALPENGLOW_MARKERS,
        };
        let c0 = r0.compressed_len().unwrap();
        let r1 = ArchiveV3SlotOffsetsRow {
            block_id: 1,
            compressed_offset: u64::from(c0),
            block_time_delta: hdr.encode_block_time_delta(Some(1_699_999_995)).unwrap(),
            f0_len: 110,
            f1_len: 210,
            f1a_len: 0,
            f1b_len: 0,
            f2_len: 310,
            f3_len: 410,
            c_len: 0,
            signature_count: 3,
            rewards_kind: ARCHIVE_V3_SLOT_OFFSETS_REWARDS_EMPTY,
            row_flags: 0,
        };

        let mut file = vec![0u8; hdr.file_len().unwrap() as usize];
        file[..ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN].copy_from_slice(&enc_hdr);
        let p0 = slot_offsets_v3_row_offset(&hdr, 6400).unwrap() as usize;
        let p1 = slot_offsets_v3_row_offset(&hdr, 6403).unwrap() as usize;
        file[p0..p0 + ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN]
            .copy_from_slice(&encode_slot_offsets_v3_row(&r0).unwrap());
        file[p1..p1 + ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN]
            .copy_from_slice(&encode_slot_offsets_v3_row(&r1).unwrap());

        let (dec_hdr, entries) = parse_slot_offsets_v3_file(&file).unwrap();
        assert_eq!(dec_hdr, hdr);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].slot, 6400);
        assert_eq!(entries[0].parent_slot, 6398);
        assert_eq!(entries[0].row, r0);
        assert_eq!(entries[1].slot, 6403);
        assert_eq!(entries[1].parent_slot, 6400);
        assert_eq!(entries[1].row, r1);
        assert_eq!(entries[1].row.block_time_opt(&dec_hdr), Some(1_699_999_995));
        assert_eq!(
            entries[0]
                .row
                .to_frame0_context(&dec_hdr, 6400, 6398)
                .unwrap()
                .block_height,
            Some(5000)
        );
        assert_eq!(
            entries[1]
                .row
                .to_frame0_context(&dec_hdr, 6403, 6400)
                .unwrap()
                .block_height,
            Some(5001)
        );

        // Corrupt skipped-slot canary must fail closed
        let mut bad = file.clone();
        bad[ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN + ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN] = 1;
        assert!(parse_slot_offsets_v3_file(&bad).is_err());
    }

    #[test]
    fn bzslof3_sharded_4gib_roundtrip_and_invariants() {
        assert_eq!(archive_v3_blocks_shard_file_name(0), "blocks-000.zstd");
        assert_eq!(archive_v3_blocks_shard_file_name(25), "blocks-025.zstd");
        assert_eq!(archive_v3_blocks_shard_file_name(1023), "blocks-1023.zstd");
        assert_eq!(
            parse_archive_v3_blocks_shard_file_name("blocks-000.zstd"),
            Some(0)
        );
        assert_eq!(
            parse_archive_v3_blocks_shard_file_name("blocks-025.zstd"),
            Some(25)
        );
        assert_eq!(
            parse_archive_v3_blocks_shard_file_name("blocks-1023.zstd"),
            Some(1023)
        );
        assert_eq!(
            parse_archive_v3_blocks_shard_file_name("blocks-1024.zstd"),
            None
        );
        assert_eq!(
            parse_archive_v3_blocks_shard_file_name("blocks-01.zstd"),
            None
        );
        assert_eq!(
            parse_archive_v3_blocks_shard_file_name("blocks-0000.zstd"),
            None
        );
        assert_eq!(parse_archive_v3_blocks_shard_file_name("blocks.zstd"), None);

        let r0 = ArchiveV3SlotOffsetsRow {
            block_id: 0,
            compressed_offset: ArchiveV3SlotOffsetsRow::pack_sharded_offset(0, 0).unwrap(),
            block_time_delta: 0,
            f0_len: 100,
            f1_len: 200,
            f1a_len: 0,
            f1b_len: 0,
            f2_len: 300,
            f3_len: 400,
            c_len: 0,
            signature_count: 2,
            rewards_kind: ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE,
            row_flags: 0,
        };
        let c0 = r0.compressed_len().unwrap();
        let r1 = ArchiveV3SlotOffsetsRow {
            block_id: 1,
            compressed_offset: ArchiveV3SlotOffsetsRow::pack_sharded_offset(1, 0).unwrap(),
            block_time_delta: 1,
            f0_len: 120,
            f1_len: 220,
            f1a_len: 0,
            f1b_len: 0,
            f2_len: 320,
            f3_len: 420,
            c_len: 0,
            signature_count: 3,
            rewards_kind: ARCHIVE_V3_SLOT_OFFSETS_REWARDS_EMPTY,
            row_flags: ARCHIVE_V3_SLOT_OFFSETS_ROW_FLAG_ALPENGLOW_MARKERS,
        };
        let c1 = r1.compressed_len().unwrap();
        let r2 = ArchiveV3SlotOffsetsRow {
            block_id: 2,
            compressed_offset: ArchiveV3SlotOffsetsRow::pack_sharded_offset(1, c1).unwrap(),
            block_time_delta: 2,
            f0_len: 80,
            f1_len: 90,
            f1a_len: 0,
            f1b_len: 0,
            f2_len: 100,
            f3_len: 110,
            c_len: 0,
            signature_count: 1,
            rewards_kind: ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE,
            row_flags: 0,
        };
        let c2 = r2.compressed_len().unwrap();

        let hdr = ArchiveV3SlotOffsetsHeader {
            version: ARCHIVE_V3_SLOT_OFFSETS_VERSION,
            flags: ARCHIVE_V3_SLOT_OFFSETS_FLAG_CANONICAL_V3
                | ARCHIVE_V3_SLOT_OFFSETS_FLAG_COMPACT_HOT_PAYLOAD
                | ARCHIVE_V3_SLOT_OFFSETS_FLAG_INLINE_SIGNATURES
                | ARCHIVE_V3_SLOT_OFFSETS_FLAG_FRAME0_V4
                | ARCHIVE_V3_SLOT_OFFSETS_FLAG_BOUNDARY_ID_ZERO
                | ARCHIVE_V3_SLOT_OFFSETS_FLAG_FIRST_SEEN_REGISTRY
                | ARCHIVE_V3_SLOT_OFFSETS_FLAG_SHARDED_BLOCKS,
            epoch: 813,
            slot_count: 16,
            first_slot: 813 * 16,
            block_count: 3,
            registry_pubkey_count: 10,
            blocks_bytes: u64::from(c0) + u64::from(c1) + u64::from(c2),
            prev_last_slot_delta: 1,
            first_block_height_block_id: 0,
            first_block_height: 1000,
            base_block_time: 1_700_000_000,
            blockhash_tail_count: 1,
            vote_hash_row_len: 0,
            zstd_level: 6,
            shard_count: 2,
            build_id: [0x55; 16],
            registry_sha256_prefix: [0x66; 8],
            blockhash_registry_sha256_prefix: [0x77; 8],
            vote_hash_registry_sha256_prefix: [0u8; 8],
            block_version: 0,
            stored_frames_mask: ARCHIVE_V3_STORED_FRAMES_FULL,
        };
        let enc_hdr = encode_slot_offsets_v3_header(&hdr).unwrap();
        assert_eq!(decode_slot_offsets_v3_header(&enc_hdr).unwrap(), hdr);

        let mut file = vec![0u8; hdr.file_len().unwrap() as usize];
        file[..ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN].copy_from_slice(&enc_hdr);
        for (idx, row) in [(0u64, r0), (2u64, r1), (3u64, r2)] {
            let p = slot_offsets_v3_row_offset(&hdr, hdr.first_slot + idx).unwrap() as usize;
            file[p..p + ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN]
                .copy_from_slice(&encode_slot_offsets_v3_row(&row).unwrap());
        }
        let (dec_hdr, entries) = parse_slot_offsets_v3_file(&file).unwrap();
        assert!(dec_hdr.sharded_blocks());
        assert_eq!(dec_hdr.shard_count, 2);
        assert_eq!(entries[0].row.shard_id(&dec_hdr), Some(0));
        assert_eq!(entries[0].row.byte_offset(&dec_hdr), 0);
        assert_eq!(entries[1].row.shard_id(&dec_hdr), Some(1));
        assert_eq!(entries[1].row.byte_offset(&dec_hdr), 0);
        assert_eq!(entries[2].row.shard_id(&dec_hdr), Some(1));
        assert_eq!(entries[2].row.byte_offset(&dec_hdr), u64::from(c1));
        assert_eq!(
            slot_offsets_v3_shard_lengths(&dec_hdr, &entries).unwrap(),
            vec![u64::from(c0), u64::from(c1) + u64::from(c2)]
        );

        // Non-zero shard_count without SHARDED_BLOCKS flag must fail
        let mut bad_hdr = hdr.clone();
        bad_hdr.flags &= !ARCHIVE_V3_SLOT_OFFSETS_FLAG_SHARDED_BLOCKS;
        assert!(bad_hdr.validate().is_err());

        // Shard skip (0 -> 2) must fail
        let mut gap_file = file.clone();
        let mut bad_r1 = r1;
        bad_r1.compressed_offset = ArchiveV3SlotOffsetsRow::pack_sharded_offset(2, 0).unwrap();
        let p1 = slot_offsets_v3_row_offset(&hdr, hdr.first_slot + 2).unwrap() as usize;
        gap_file[p1..p1 + ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN]
            .copy_from_slice(&encode_slot_offsets_v3_row(&bad_r1).unwrap());
        assert!(parse_slot_offsets_v3_file(&gap_file).is_err());
    }

    #[test]
    fn bzslof3_v4_full_consensus_only_and_fail_closed() {
        // 1. Full sharded v4 archive with TowerBFT vote lane, hybrid block, and pure Alpenglow block.
        let r0 = ArchiveV3SlotOffsetsRow {
            block_id: 0,
            compressed_offset: ArchiveV3SlotOffsetsRow::pack_sharded_offset(0, 0).unwrap(),
            block_time_delta: 0,
            f0_len: 120,
            f1_len: 300,
            f1a_len: 90,
            f1b_len: 210,
            f2_len: 150,
            f3_len: 80,
            c_len: 500, // TowerBFT vote lane
            signature_count: 4,
            rewards_kind: ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY,
            row_flags: ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_FLAG_HAS_VOTE_LANE,
        };
        let r1 = ArchiveV3SlotOffsetsRow {
            block_id: 1,
            compressed_offset: ArchiveV3SlotOffsetsRow::pack_sharded_offset(
                0,
                120 + 90 + 150 + 210 + 80 + 4 * 64 + 500,
            )
            .unwrap(),
            block_time_delta: 1,
            f0_len: 110,
            f1_len: 250,
            f1a_len: 70,
            f1b_len: 180,
            f2_len: 140,
            f3_len: 0,
            c_len: 640, // Hybrid: votes + Alpenglow markers
            signature_count: 2,
            rewards_kind: ARCHIVE_V3_SLOT_OFFSETS_REWARDS_EMPTY,
            row_flags: ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_FLAG_HAS_VOTE_LANE
                | ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_FLAG_HAS_CONSENSUS_META
                | ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_FLAG_INCOMPLETE_METADATA,
        };
        let span0: u32 = 120 + 90 + 150 + 210 + 80 + 4 * 64 + 500;
        let span1: u32 = 110 + 70 + 140 + 180 + 2 * 64 + 640;
        let r2 = ArchiveV3SlotOffsetsRow {
            block_id: 2,
            compressed_offset: ArchiveV3SlotOffsetsRow::pack_sharded_offset(1, 0).unwrap(),
            block_time_delta: 2,
            f0_len: 95,
            f1_len: 0,
            f1a_len: 0,
            f1b_len: 0,
            f2_len: 22_000_000, // > 16 MiB (epoch-650 1.3M rewards class!)
            f3_len: 0,
            c_len: 0, // Epoch 1065..1091 block: 0 votes, 0 markers
            signature_count: 0,
            rewards_kind: ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY,
            row_flags: 0,
        };
        let span2: u32 = 95 + 22_000_000;

        let hdr = ArchiveV3SlotOffsetsHeader {
            version: ARCHIVE_V3_SLOT_OFFSETS_VERSION_V4,
            flags: ARCHIVE_V3_SLOT_OFFSETS_V4_FLAG_FIRST_SEEN_REGISTRY,
            epoch: 1064,
            slot_count: 16,
            first_slot: 1064 * 16,
            block_count: 3,
            registry_pubkey_count: 42,
            blocks_bytes: u64::from(span0) + u64::from(span1) + u64::from(span2),
            prev_last_slot_delta: 1,
            first_block_height_block_id: 0,
            first_block_height: 9000,
            base_block_time: 1_750_000_000,
            blockhash_tail_count: 1,
            vote_hash_row_len: 64,
            zstd_level: 6,
            shard_count: 2,
            build_id: [0xAA; 16],
            registry_sha256_prefix: [0xBB; 8],
            blockhash_registry_sha256_prefix: [0xCC; 8],
            vote_hash_registry_sha256_prefix: [0xDD; 8],
            block_version: 6,
            stored_frames_mask: ARCHIVE_V3_STORED_FRAMES_FULL,
        };
        let enc_hdr = encode_slot_offsets_v3_header(&hdr).unwrap();
        assert_eq!(decode_slot_offsets_v3_header(&enc_hdr).unwrap(), hdr);
        assert!(hdr.is_v4());
        assert!(hdr.frame0_v6());
        assert_eq!(hdr.row_len(), 40);

        let mut file = vec![0u8; hdr.file_len().unwrap() as usize];
        file[..ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN].copy_from_slice(&enc_hdr);
        for (idx, row) in [(0u64, r0), (2u64, r1), (5u64, r2)] {
            let p = slot_offsets_v3_row_offset(&hdr, hdr.first_slot + idx).unwrap() as usize;
            file[p..p + ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN_V4]
                .copy_from_slice(&encode_slot_offsets_v4_row(&row).unwrap());
        }
        let (dec_hdr, entries) = parse_slot_offsets_v3_file(&file).unwrap();
        assert_eq!(dec_hdr, hdr);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].row, r0);
        assert_eq!(entries[1].row, r1);
        assert_eq!(entries[2].row, r2);
        assert_eq!(entries[0].row.f0_f1a_len().unwrap(), 210);
        assert_eq!(entries[0].row.f0_f1a_f2_len().unwrap(), 360);
        assert_eq!(entries[0].row.main_end_for(&dec_hdr).unwrap(), span0 - 500);
        assert_eq!(
            entries[0].row.consensus_c_range_for(&dec_hdr).unwrap(),
            (span0 - 500, 500)
        );
        assert!(entries[1].row.has_incomplete_metadata_for(&dec_hdr));
        assert!(entries[1].row.has_alpenglow_for(&dec_hdr));

        // 2. Consensus-only Alpenglow archive (f0_len == 0, only STORED_FRAME_C set, SLOT_PRODUCED bit 31)
        let cr0 = ArchiveV3SlotOffsetsRow {
            block_id: 0,
            compressed_offset: 0,
            block_time_delta: 0,
            f0_len: 0,
            f1_len: 0,
            f1a_len: 0,
            f1b_len: 0,
            f2_len: 0,
            f3_len: 0,
            c_len: 540,
            signature_count: 0,
            rewards_kind: ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE,
            row_flags: ARCHIVE_V3_SLOT_OFFSETS_ROW_V4_FLAG_HAS_CONSENSUS_META,
        };
        let chdr = ArchiveV3SlotOffsetsHeader {
            version: ARCHIVE_V3_SLOT_OFFSETS_VERSION_V4,
            flags: 0,
            epoch: 1100,
            slot_count: 4,
            first_slot: 1100 * 4,
            block_count: 1,
            registry_pubkey_count: 0,
            blocks_bytes: 540,
            prev_last_slot_delta: 1,
            first_block_height_block_id: 0,
            first_block_height: 100,
            base_block_time: 1_760_000_000,
            blockhash_tail_count: 1,
            vote_hash_row_len: 0,
            zstd_level: 6,
            shard_count: 0,
            build_id: [0u8; 16],
            registry_sha256_prefix: [0u8; 8],
            blockhash_registry_sha256_prefix: [0u8; 8],
            vote_hash_registry_sha256_prefix: [0u8; 8],
            block_version: 6,
            stored_frames_mask: ARCHIVE_V3_STORED_FRAME_C,
        };
        let mut cfile = vec![0u8; chdr.file_len().unwrap() as usize];
        cfile[..ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN]
            .copy_from_slice(&encode_slot_offsets_v3_header(&chdr).unwrap());
        cfile[ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN
            ..ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN + ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN_V4]
            .copy_from_slice(&encode_slot_offsets_v4_row(&cr0).unwrap());
        let (dec_chdr, centries) = parse_slot_offsets_v3_file(&cfile).unwrap();
        assert_eq!(dec_chdr, chdr);
        assert_eq!(centries.len(), 1);
        assert_eq!(centries[0].row, cr0);

        // 3. Fail-closed checks: PQ flag on block_version 6, unknown block_version 7, reserved bytes [120..128]
        let mut bad_pq = hdr.clone();
        bad_pq.flags |= ARCHIVE_V3_SLOT_OFFSETS_V4_FLAG_VARIABLE_SIG_BYTES;
        assert!(bad_pq.validate().is_err());

        let mut bad_bv = hdr.clone();
        bad_bv.block_version = 7;
        assert!(bad_bv.validate().is_err());

        let mut bad_res = encode_slot_offsets_v3_header(&hdr).unwrap();
        bad_res[120] = 1;
        assert!(decode_slot_offsets_v3_header(&bad_res).is_err());

        // Corrupt skipped-slot canary (bit 31 == 0 but non-zero payload)
        let mut bad_skip = file.clone();
        bad_skip[ARCHIVE_V3_SLOT_OFFSETS_HEADER_LEN + ARCHIVE_V3_SLOT_OFFSETS_ROW_LEN_V4] = 0x55;
        assert!(parse_slot_offsets_v3_file(&bad_skip).is_err());
    }
}
