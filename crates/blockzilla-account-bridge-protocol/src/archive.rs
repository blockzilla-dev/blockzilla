//! Archive-grade finalized ledger bridge types and deterministic binary payload codec.
//!
//! These additive v1 operations allow a sidecar to drain finalized rooted blocks,
//! skip/fork proofs, and ancestor blockhash tails from the validator's live
//! `Blockstore` over the private Unix socket without opening a second RocksDB.

use crate::{
    Error, MAX_BLOCK_TRANSACTIONS, MAX_LEGACY_TRANSACTION_BYTES, MAX_TRANSACTION_BYTES, Result,
    V1_TRANSACTION_PREFIX, key, required_option,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

pub const MAX_SLOT_STATES_RANGE: u64 = 4_096;
pub const MAX_ANCESTOR_BLOCKHASHES: u32 = 300;
pub const MAX_ARCHIVE_MARKERS: usize = 64;
pub const MAX_ARCHIVE_MARKER_BYTES: usize = 64 * 1024;
pub const MAX_ARCHIVE_ENTRIES: usize = 256 * 1024;
pub const MAX_ARCHIVE_SHREDDING: usize = 256 * 1024;
pub const MAX_ARCHIVE_REWARDS_PROTO_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_ARCHIVE_TX_STATUS_PROTO_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_ARCHIVE_PAYLOAD_UNCOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_ARCHIVE_PAYLOAD_COMPRESSED_BYTES: usize = 16 * 1024 * 1024;

pub const ARCHIVE_PAYLOAD_MAGIC: [u8; 8] = *b"BZARC01!";
pub const ARCHIVE_PAYLOAD_VERSION: u16 = 1;

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_canonical_base64(value: &str, max_decoded: usize, field: &'static str) -> Result<usize> {
    if value.len() > max_decoded.div_ceil(3) * 4 {
        return Err(Error::Invalid(field));
    }
    let decoded = STANDARD.decode(value).map_err(|_| Error::Invalid(field))?;
    if decoded.len() > max_decoded || STANDARD.encode(&decoded) != value {
        return Err(Error::Invalid(field));
    }
    Ok(decoded.len())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerStatus {
    pub lowest_slot: u64,
    pub lowest_cleanup_slot: u64,
    pub max_root: u64,
    #[serde(deserialize_with = "required_option")]
    pub highest_slot: Option<u64>,
}

impl LedgerStatus {
    pub fn validate(&self) -> Result<()> {
        if let Some(highest) = self.highest_slot
            && highest < self.max_root
        {
            return Err(Error::Invalid("ledger status"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotStateCode {
    RootedFull,
    RootedIncomplete,
    NonRoot,
    Absent,
    Pruned,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotStates {
    pub start_slot: u64,
    pub end_slot: u64,
    pub states: Vec<SlotStateCode>,
}

impl SlotStates {
    pub fn validate(&self) -> Result<()> {
        if self.end_slot < self.start_slot {
            return Err(Error::Invalid("slot state range"));
        }
        let expected = self
            .end_slot
            .checked_sub(self.start_slot)
            .and_then(|d| d.checked_add(1))
            .ok_or(Error::Invalid("slot state range"))?;
        if expected > MAX_SLOT_STATES_RANGE || self.states.len() as u64 != expected {
            return Err(Error::Invalid("slot states length"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SlotChainRelation {
    JumpsOver { next_root: u64 },
    DescendsFrom { next_root: u64 },
    NextRootIncomplete { next_root: u64 },
}

impl SlotChainRelation {
    fn validate_for_slot(&self, slot: u64) -> Result<()> {
        let next_root = match *self {
            Self::JumpsOver { next_root }
            | Self::DescendsFrom { next_root }
            | Self::NextRootIncomplete { next_root } => next_root,
        };
        if next_root <= slot {
            return Err(Error::Invalid("slot chain relation"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotInspection {
    pub slot: u64,
    pub state: SlotStateCode,
    #[serde(deserialize_with = "required_option")]
    pub parent_slot: Option<u64>,
    #[serde(deserialize_with = "required_option")]
    pub blockhash: Option<String>,
    #[serde(deserialize_with = "required_option")]
    pub markers_base64: Option<Vec<String>>,
    #[serde(deserialize_with = "required_option")]
    pub chain_relation: Option<SlotChainRelation>,
}

impl SlotInspection {
    pub fn validate(&self) -> Result<()> {
        if let Some(parent) = self.parent_slot
            && (parent > self.slot || (self.slot != 0 && parent == self.slot))
        {
            return Err(Error::Invalid("slot inspection parent"));
        }
        if let Some(hash) = &self.blockhash
            && !key(hash)
        {
            return Err(Error::Invalid("slot inspection blockhash"));
        }
        if let Some(markers) = &self.markers_base64 {
            if markers.len() > MAX_ARCHIVE_MARKERS {
                return Err(Error::Invalid("slot inspection marker count"));
            }
            for marker in markers {
                validate_canonical_base64(
                    marker,
                    MAX_ARCHIVE_MARKER_BYTES,
                    "slot inspection marker base64",
                )?;
            }
        }
        if let Some(relation) = &self.chain_relation {
            relation.validate_for_slot(self.slot)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotBlockhash {
    pub slot: u64,
    pub blockhash: String,
}

impl SlotBlockhash {
    pub fn validate(&self) -> Result<()> {
        if !key(&self.blockhash) {
            return Err(Error::Invalid("ancestor blockhash"));
        }
        Ok(())
    }
}

/// Wire envelope for one complete rooted archive block.
///
/// `payload_zstd_base64` carries a zstd-compressed [`ArchiveBlockPayloadV1`].
/// `payload_sha256` commits to the uncompressed canonical payload bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveBlockEnvelope {
    pub slot: u64,
    pub parent_slot: u64,
    pub blockhash: String,
    pub previous_blockhash: String,
    pub consensus_block_id: String,
    pub payload_uncompressed_len: u32,
    pub payload_sha256: String,
    pub payload_zstd_base64: String,
}

impl ArchiveBlockEnvelope {
    pub fn validate(&self) -> Result<()> {
        if !key(&self.blockhash)
            || !key(&self.previous_blockhash)
            || !key(&self.consensus_block_id)
            || self.parent_slot > self.slot
            || (self.slot != 0 && self.parent_slot == self.slot)
            || self.payload_uncompressed_len == 0
            || self.payload_uncompressed_len as usize > MAX_ARCHIVE_PAYLOAD_UNCOMPRESSED_BYTES
            || !is_sha256_hex(&self.payload_sha256)
            || self.payload_zstd_base64.is_empty()
        {
            return Err(Error::Invalid("archive block envelope"));
        }
        let decoded = validate_canonical_base64(
            &self.payload_zstd_base64,
            MAX_ARCHIVE_PAYLOAD_COMPRESSED_BYTES,
            "archive block payload base64",
        )?;
        if decoded == 0 {
            return Err(Error::Invalid("archive block payload base64"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveEntry {
    pub num_hashes: u64,
    pub hash: [u8; 32],
    pub tx_count: u32,
    pub signature_count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveShredGroup {
    pub entry_end_idx: i64,
    pub shred_end_idx: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveTransaction {
    /// Raw Agave wincode `VersionedTransaction` bytes (legacy, V0, or V1).
    pub wire_bytes: Vec<u8>,
    /// Raw Agave protobuf `TransactionStatusMeta` bytes from `transaction_status_cf`.
    pub status_proto: Vec<u8>,
}

/// Complete binary payload for one rooted block, preserving all archive fields
/// (entries, shredding, block markers, consensus block ID, wire transactions,
/// and raw protobuf execution metadata and rewards).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveBlockPayloadV1 {
    pub slot: u64,
    pub parent_slot: u64,
    pub blockhash: [u8; 32],
    pub previous_blockhash: [u8; 32],
    pub consensus_block_id: [u8; 32],
    pub block_time: Option<i64>,
    pub block_height: Option<u64>,
    /// Raw Agave protobuf `Rewards` bytes from `rewards_cf`.
    pub rewards_proto: Vec<u8>,
    /// Raw Agave wincode `VersionedBlockMarker` bytes in shred order.
    pub markers: Vec<Vec<u8>>,
    pub entries: Vec<ArchiveEntry>,
    pub shredding: Vec<ArchiveShredGroup>,
    pub transactions: Vec<ArchiveTransaction>,
}

impl ArchiveBlockPayloadV1 {
    pub fn validate(&self) -> Result<()> {
        if self.parent_slot > self.slot || (self.slot != 0 && self.parent_slot == self.slot) {
            return Err(Error::Invalid("archive payload parent slot"));
        }
        if self.rewards_proto.len() > MAX_ARCHIVE_REWARDS_PROTO_BYTES {
            return Err(Error::Invalid("archive payload rewards size"));
        }
        if self.markers.len() > MAX_ARCHIVE_MARKERS {
            return Err(Error::Invalid("archive payload marker count"));
        }
        for marker in &self.markers {
            if marker.is_empty() || marker.len() > MAX_ARCHIVE_MARKER_BYTES {
                return Err(Error::Invalid("archive payload marker size"));
            }
        }
        if self.entries.len() > MAX_ARCHIVE_ENTRIES {
            return Err(Error::Invalid("archive payload entry count"));
        }
        if self.shredding.len() > MAX_ARCHIVE_SHREDDING {
            return Err(Error::Invalid("archive payload shredding count"));
        }
        if self.transactions.len() > MAX_BLOCK_TRANSACTIONS {
            return Err(Error::Invalid("archive payload transaction count"));
        }
        let mut entry_tx_total = 0u64;
        for entry in &self.entries {
            entry_tx_total = entry_tx_total
                .checked_add(u64::from(entry.tx_count))
                .ok_or(Error::Invalid("archive payload entry tx overflow"))?;
        }
        if entry_tx_total != self.transactions.len() as u64 {
            return Err(Error::Invalid("archive payload entry tx mismatch"));
        }
        for tx in &self.transactions {
            let tx_limit = if tx.wire_bytes.first() == Some(&V1_TRANSACTION_PREFIX) {
                MAX_TRANSACTION_BYTES
            } else {
                MAX_LEGACY_TRANSACTION_BYTES
            };
            if tx.wire_bytes.is_empty()
                || tx.wire_bytes.len() > tx_limit
                || tx.status_proto.len() > MAX_ARCHIVE_TX_STATUS_PROTO_BYTES
            {
                return Err(Error::Invalid("archive payload transaction bounds"));
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(
            128 + self.rewards_proto.len()
                + self.entries.len() * 48
                + self.shredding.len() * 16
                + self.transactions.len() * 256,
        );
        out.extend_from_slice(&ARCHIVE_PAYLOAD_MAGIC);
        out.extend_from_slice(&ARCHIVE_PAYLOAD_VERSION.to_le_bytes());
        out.extend_from_slice(&self.slot.to_le_bytes());
        out.extend_from_slice(&self.parent_slot.to_le_bytes());
        out.extend_from_slice(&self.blockhash);
        out.extend_from_slice(&self.previous_blockhash);
        out.extend_from_slice(&self.consensus_block_id);
        let mut flags = 0u8;
        if self.block_time.is_some() {
            flags |= 1 << 0;
        }
        if self.block_height.is_some() {
            flags |= 1 << 1;
        }
        out.push(flags);
        if let Some(block_time) = self.block_time {
            out.extend_from_slice(&block_time.to_le_bytes());
        }
        if let Some(block_height) = self.block_height {
            out.extend_from_slice(&block_height.to_le_bytes());
        }
        push_bytes(&mut out, &self.rewards_proto)?;
        push_len(&mut out, self.markers.len())?;
        for marker in &self.markers {
            push_bytes(&mut out, marker)?;
        }
        push_len(&mut out, self.entries.len())?;
        for entry in &self.entries {
            out.extend_from_slice(&entry.num_hashes.to_le_bytes());
            out.extend_from_slice(&entry.hash);
            out.extend_from_slice(&entry.tx_count.to_le_bytes());
            out.extend_from_slice(&entry.signature_count.to_le_bytes());
        }
        push_len(&mut out, self.shredding.len())?;
        for group in &self.shredding {
            out.extend_from_slice(&group.entry_end_idx.to_le_bytes());
            out.extend_from_slice(&group.shred_end_idx.to_le_bytes());
        }
        push_len(&mut out, self.transactions.len())?;
        for tx in &self.transactions {
            push_bytes(&mut out, &tx.wire_bytes)?;
            push_bytes(&mut out, &tx.status_proto)?;
        }
        if out.len() > MAX_ARCHIVE_PAYLOAD_UNCOMPRESSED_BYTES {
            return Err(Error::FrameTooLarge {
                bytes: out.len(),
                limit: MAX_ARCHIVE_PAYLOAD_UNCOMPRESSED_BYTES,
            });
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_ARCHIVE_PAYLOAD_UNCOMPRESSED_BYTES {
            return Err(Error::FrameTooLarge {
                bytes: bytes.len(),
                limit: MAX_ARCHIVE_PAYLOAD_UNCOMPRESSED_BYTES,
            });
        }
        let mut cursor = SliceCursor::new(bytes);
        let magic = cursor.read_array::<8>()?;
        if magic != ARCHIVE_PAYLOAD_MAGIC {
            return Err(Error::Invalid("archive payload magic"));
        }
        let version = cursor.read_u16()?;
        if version != ARCHIVE_PAYLOAD_VERSION {
            return Err(Error::Invalid("archive payload version"));
        }
        let slot = cursor.read_u64()?;
        let parent_slot = cursor.read_u64()?;
        let blockhash = cursor.read_array::<32>()?;
        let previous_blockhash = cursor.read_array::<32>()?;
        let consensus_block_id = cursor.read_array::<32>()?;
        let flags = cursor.read_u8()?;
        if flags & !0b11 != 0 {
            return Err(Error::Invalid("archive payload flags"));
        }
        let block_time = if flags & (1 << 0) != 0 {
            Some(cursor.read_i64()?)
        } else {
            None
        };
        let block_height = if flags & (1 << 1) != 0 {
            Some(cursor.read_u64()?)
        } else {
            None
        };
        let rewards_proto = cursor.read_vec(MAX_ARCHIVE_REWARDS_PROTO_BYTES)?;
        let marker_count = cursor.read_count(MAX_ARCHIVE_MARKERS)?;
        let mut markers = Vec::with_capacity(marker_count);
        for _ in 0..marker_count {
            markers.push(cursor.read_vec(MAX_ARCHIVE_MARKER_BYTES)?);
        }
        let entry_count = cursor.read_count(MAX_ARCHIVE_ENTRIES)?;
        if entry_count.saturating_mul(48) > cursor.remaining() {
            return Err(Error::Invalid("archive payload truncated entries"));
        }
        let mut entries = Vec::with_capacity(entry_count);
        for _ in 0..entry_count {
            entries.push(ArchiveEntry {
                num_hashes: cursor.read_u64()?,
                hash: cursor.read_array::<32>()?,
                tx_count: cursor.read_u32()?,
                signature_count: cursor.read_u32()?,
            });
        }
        let shredding_count = cursor.read_count(MAX_ARCHIVE_SHREDDING)?;
        if shredding_count.saturating_mul(16) > cursor.remaining() {
            return Err(Error::Invalid("archive payload truncated shredding"));
        }
        let mut shredding = Vec::with_capacity(shredding_count);
        for _ in 0..shredding_count {
            shredding.push(ArchiveShredGroup {
                entry_end_idx: cursor.read_i64()?,
                shred_end_idx: cursor.read_i64()?,
            });
        }
        let tx_count = cursor.read_count(MAX_BLOCK_TRANSACTIONS)?;
        if tx_count.saturating_mul(8) > cursor.remaining() {
            return Err(Error::Invalid("archive payload truncated transactions"));
        }
        let mut transactions = Vec::with_capacity(tx_count);
        for _ in 0..tx_count {
            let wire_bytes = cursor.read_vec(MAX_TRANSACTION_BYTES)?;
            let status_proto = cursor.read_vec(MAX_ARCHIVE_TX_STATUS_PROTO_BYTES)?;
            transactions.push(ArchiveTransaction {
                wire_bytes,
                status_proto,
            });
        }
        if cursor.remaining() != 0 {
            return Err(Error::Invalid("archive payload trailing bytes"));
        }
        let payload = Self {
            slot,
            parent_slot,
            blockhash,
            previous_blockhash,
            consensus_block_id,
            block_time,
            block_height,
            rewards_proto,
            markers,
            entries,
            shredding,
            transactions,
        };
        payload.validate()?;
        Ok(payload)
    }

    pub fn validate_against_envelope(&self, envelope: &ArchiveBlockEnvelope) -> Result<()> {
        if self.slot != envelope.slot
            || self.parent_slot != envelope.parent_slot
            || bs58::encode(self.blockhash).into_string() != envelope.blockhash
            || bs58::encode(self.previous_blockhash).into_string() != envelope.previous_blockhash
            || bs58::encode(self.consensus_block_id).into_string() != envelope.consensus_block_id
        {
            return Err(Error::BlockMismatch);
        }
        Ok(())
    }
}

fn push_len(out: &mut Vec<u8>, len: usize) -> Result<()> {
    let len = u32::try_from(len).map_err(|_| Error::Invalid("archive payload length"))?;
    out.extend_from_slice(&len.to_le_bytes());
    Ok(())
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    push_len(out, bytes.len())?;
    out.extend_from_slice(bytes);
    Ok(())
}

struct SliceCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> SliceCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.offset)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(Error::Invalid("archive payload truncated"))?;
        if end > self.bytes.len() {
            return Err(Error::Invalid("archive payload truncated"));
        }
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let slice = self.read_slice(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_array::<1>()?[0])
    }

    fn read_u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.read_array::<2>()?))
    }

    fn read_u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.read_array::<8>()?))
    }

    fn read_i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.read_array::<8>()?))
    }

    fn read_count(&mut self, max: usize) -> Result<usize> {
        let count = self.read_u32()? as usize;
        if count > max {
            return Err(Error::Invalid("archive payload count exceeds limit"));
        }
        Ok(count)
    }

    fn read_vec(&mut self, max: usize) -> Result<Vec<u8>> {
        let len = self.read_count(max)?;
        Ok(self.read_slice(len)?.to_vec())
    }
}
