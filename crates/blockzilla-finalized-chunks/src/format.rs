use std::collections::HashMap;
use std::io::{Read, Write};

use anyhow::{Context, Result, bail, ensure};
use blockzilla_archive_v2::{
    ARCHIVE_V2_BLOCK_INDEX_FILE, ARCHIVE_V2_BLOCKHASH_INDEX_V3_FILE,
    ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE, ARCHIVE_V2_BLOCKS_FILE, ARCHIVE_V2_META_FILE,
    ARCHIVE_V2_POH_FILE, ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE, ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE, ARCHIVE_V2_SHREDDING_FILE, ARCHIVE_V2_SIGNATURES_FILE,
    ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
};
use blockzilla_compact::{CompactPohEntry, CompactShredding};
use blockzilla_primitives::wincode_leb128_config;
use serde::{Deserialize, Serialize};
use wincode::{SchemaRead, SchemaWrite};

pub const SLOTS_PER_EPOCH: u64 = 432_000;
pub const DEFAULT_CHUNK_SLOTS: u64 = 4_096;

pub const CHUNK_BUNDLES_FILE: &str = "chunk.bundles.bin";
pub const CHUNK_INDEX_FILE: &str = "chunk.index.bin";
pub const CHUNK_EXTRAS_FILE: &str = "chunk.extras.zst";
pub const CHUNK_COUNTS_FILE: &str = "chunk.counts.zst";
pub const CHUNK_MANIFEST_FILE: &str = "chunk.manifest.json";

pub const CHUNK_INDEX_MAGIC: [u8; 8] = *b"BZCHK01!";
pub const CHUNK_INDEX_VERSION: u16 = 1;
pub const CHUNK_INDEX_HEADER_LEN: usize = 163;
pub const CHUNK_INDEX_ROW_LEN: usize = 151;
pub const MAX_CHUNK_SLOTS: u64 = 65_536;

pub const CHUNK_EXTRAS_MAGIC: [u8; 8] = *b"BZEXT01!";
pub const CHUNK_COUNTS_MAGIC: [u8; 8] = *b"BZCNT01!";
pub const DEGRADED_SOURCE_RPC_ONLY: &str = "rpc_only_no_alpenglow";
pub const DEGRADED_SOURCE_SHREDS_PLUS_RPC: &str = "shreds_plus_rpc";
const MAX_EXTRAS_RECORD_BYTES: usize = 32 * 1024 * 1024;
const MAX_PUBKEY_COUNTS: usize = 50_000_000;

pub const EPOCH_ARCHIVE_FILES: [&str; 13] = [
    ARCHIVE_V2_BLOCKS_FILE,
    ARCHIVE_V2_SIGNATURES_FILE,
    ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
    ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
    ARCHIVE_V2_POH_FILE,
    ARCHIVE_V2_SHREDDING_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE,
    ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
    ARCHIVE_V2_BLOCK_INDEX_FILE,
    ARCHIVE_V2_BLOCKHASH_INDEX_V3_FILE,
    ARCHIVE_V2_META_FILE,
];

pub fn epoch_for_slot(slot: u64) -> u64 {
    slot / SLOTS_PER_EPOCH
}

pub fn epoch_slot_range(epoch: u64) -> Result<(u64, u64)> {
    let start_slot = epoch
        .checked_mul(SLOTS_PER_EPOCH)
        .context("epoch start overflows")?;
    let end_slot = start_slot
        .checked_add(SLOTS_PER_EPOCH - 1)
        .context("epoch end overflows")?;
    Ok((start_slot, end_slot))
}

/// Compute the inclusive end slot of the canonical epoch-relative chunk window
/// containing `start_slot`, never crossing the epoch boundary.
///
/// Starts aligned to `epoch_start + k * chunk_slots` produce full `chunk_slots`
/// windows. If a node restarts mid-chunk (e.g. `epoch_start + 500`), only the
/// partial remainder `[500..=chunk_slots-1]` is shorter, and every subsequent
/// chunk snaps back onto the exact deterministic epoch grid across all nodes
/// and CAR backfill shards.
pub fn chunk_window_end(start_slot: u64, chunk_slots: u64) -> Result<u64> {
    ensure!(
        (1..=MAX_CHUNK_SLOTS).contains(&chunk_slots),
        "chunk_slots {chunk_slots} is outside 1..={MAX_CHUNK_SLOTS}"
    );
    let (epoch_start, epoch_end) = epoch_slot_range(epoch_for_slot(start_slot))?;
    let offset = start_slot - epoch_start;
    let next_grid_idx = (offset / chunk_slots)
        .checked_add(1)
        .context("chunk grid index overflows")?;
    let next_grid_start = next_grid_idx
        .checked_mul(chunk_slots)
        .and_then(|span| epoch_start.checked_add(span))
        .context("chunk end overflows")?;
    Ok(next_grid_start.saturating_sub(1).min(epoch_end))
}

pub fn chunk_dir_name(start_slot: u64, end_slot: u64) -> String {
    format!("chunk-{start_slot:012}-{end_slot:012}")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ChunkSlotKind {
    ProducedBlock = 1,
    ProvenSkip = 2,
    AbandonedFork = 3,
}

impl ChunkSlotKind {
    fn from_u8(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::ProducedBlock),
            2 => Ok(Self::ProvenSkip),
            3 => Ok(Self::AbandonedFork),
            other => bail!("invalid chunk slot kind {other}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkSlotEntry {
    pub kind: ChunkSlotKind,
    pub bundle_offset: u64,
    pub bundle_len: u32,
    pub bundle_sha256: [u8; 32],
    pub parent_slot: u64,
    pub blockhash: [u8; 32],
    pub previous_blockhash: [u8; 32],
    pub compressed_len: u32,
    pub uncompressed_len: u32,
    pub tx_count: u32,
    pub signature_count: u32,
    pub block_time: Option<i64>,
    pub block_height: Option<u64>,
}

impl ChunkSlotEntry {
    pub fn skipped(kind: ChunkSlotKind) -> Self {
        debug_assert!(matches!(
            kind,
            ChunkSlotKind::ProvenSkip | ChunkSlotKind::AbandonedFork
        ));
        Self {
            kind,
            bundle_offset: 0,
            bundle_len: 0,
            bundle_sha256: [0; 32],
            parent_slot: 0,
            blockhash: [0; 32],
            previous_blockhash: [0; 32],
            compressed_len: 0,
            uncompressed_len: 0,
            tx_count: 0,
            signature_count: 0,
            block_time: None,
            block_height: None,
        }
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let start = out.len();
        out.push(self.kind as u8);
        out.extend_from_slice(&self.bundle_offset.to_le_bytes());
        out.extend_from_slice(&self.bundle_len.to_le_bytes());
        out.extend_from_slice(&self.bundle_sha256);
        out.extend_from_slice(&self.parent_slot.to_le_bytes());
        out.extend_from_slice(&self.blockhash);
        out.extend_from_slice(&self.previous_blockhash);
        out.extend_from_slice(&self.compressed_len.to_le_bytes());
        out.extend_from_slice(&self.uncompressed_len.to_le_bytes());
        out.extend_from_slice(&self.tx_count.to_le_bytes());
        out.extend_from_slice(&self.signature_count.to_le_bytes());
        match self.block_time {
            Some(v) => {
                out.push(1);
                out.extend_from_slice(&v.to_le_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&0i64.to_le_bytes());
            }
        }
        match self.block_height {
            Some(v) => {
                out.push(1);
                out.extend_from_slice(&v.to_le_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&0u64.to_le_bytes());
            }
        }
        debug_assert_eq!(out.len() - start, CHUNK_INDEX_ROW_LEN);
    }

    pub fn decode(row: &[u8]) -> Result<Self> {
        ensure!(row.len() == CHUNK_INDEX_ROW_LEN, "invalid chunk index row length");
        let kind = ChunkSlotKind::from_u8(row[0])?;
        let bundle_offset = u64::from_le_bytes(row[1..9].try_into().unwrap());
        let bundle_len = u32::from_le_bytes(row[9..13].try_into().unwrap());
        let bundle_sha256: [u8; 32] = row[13..45].try_into().unwrap();
        let parent_slot = u64::from_le_bytes(row[45..53].try_into().unwrap());
        let blockhash: [u8; 32] = row[53..85].try_into().unwrap();
        let previous_blockhash: [u8; 32] = row[85..117].try_into().unwrap();
        let compressed_len = u32::from_le_bytes(row[117..121].try_into().unwrap());
        let uncompressed_len = u32::from_le_bytes(row[121..125].try_into().unwrap());
        let tx_count = u32::from_le_bytes(row[125..129].try_into().unwrap());
        let signature_count = u32::from_le_bytes(row[129..133].try_into().unwrap());
        let block_time = match row[133] {
            0 => None,
            1 => Some(i64::from_le_bytes(row[134..142].try_into().unwrap())),
            other => bail!("invalid block_time flag {other}"),
        };
        let block_height = match row[142] {
            0 => None,
            1 => Some(u64::from_le_bytes(row[143..151].try_into().unwrap())),
            other => bail!("invalid block_height flag {other}"),
        };
        if kind != ChunkSlotKind::ProducedBlock {
            ensure!(
                bundle_offset == 0 && bundle_len == 0 && tx_count == 0,
                "non-block chunk row has nonzero bundle fields"
            );
        }
        Ok(Self {
            kind,
            bundle_offset,
            bundle_len,
            bundle_sha256,
            parent_slot,
            blockhash,
            previous_blockhash,
            compressed_len,
            uncompressed_len,
            tx_count,
            signature_count,
            block_time,
            block_height,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkIndexV1 {
    pub epoch: u64,
    pub start_slot: u64,
    pub end_slot: u64,
    pub bundles_len: u64,
    pub bundles_sha256: [u8; 32],
    pub first_block_slot: Option<u64>,
    pub last_block_slot: Option<u64>,
    pub first_parent_slot: Option<u64>,
    pub boundary_previous_blockhash: Option<[u8; 32]>,
    pub last_blockhash: Option<[u8; 32]>,
    pub entries: Vec<ChunkSlotEntry>,
}

impl ChunkIndexV1 {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.end_slot >= self.start_slot,
            "chunk end slot {} is before start slot {}",
            self.end_slot,
            self.start_slot
        );
        ensure!(
            epoch_for_slot(self.start_slot) == self.epoch
                && epoch_for_slot(self.end_slot) == self.epoch,
            "chunk range {}..={} does not belong to epoch {}",
            self.start_slot,
            self.end_slot,
            self.epoch
        );
        let slot_count = self.end_slot - self.start_slot + 1;
        ensure!(
            slot_count <= MAX_CHUNK_SLOTS && self.entries.len() as u64 == slot_count,
            "chunk index slot count mismatch"
        );
        let mut cursor = 0u64;
        let mut first_slot = None;
        let mut last_slot = None;
        let mut first_parent = None;
        let mut first_prev_hash = None;
        let mut last_hash = None;
        for (idx, entry) in self.entries.iter().enumerate() {
            let slot = self.start_slot + idx as u64;
            if entry.kind == ChunkSlotKind::ProducedBlock {
                ensure!(
                    entry.bundle_offset == cursor && entry.bundle_len > 0,
                    "chunk bundle layout is not contiguous at slot {slot}"
                );
                ensure!(
                    entry.parent_slot < slot,
                    "chunk slot {slot} parent {} is not earlier",
                    entry.parent_slot
                );
                if let Some(prev) = last_slot {
                    ensure!(
                        entry.parent_slot == prev
                            && Some(entry.previous_blockhash) == last_hash,
                        "chunk parent chain breaks at slot {slot}"
                    );
                } else {
                    first_slot = Some(slot);
                    first_parent = Some(entry.parent_slot);
                    first_prev_hash = Some(entry.previous_blockhash);
                }
                last_slot = Some(slot);
                last_hash = Some(entry.blockhash);
                cursor = cursor
                    .checked_add(u64::from(entry.bundle_len))
                    .context("chunk bundle length overflows")?;
            }
        }
        ensure!(
            cursor == self.bundles_len,
            "chunk bundles_len {} does not match sum of frame lengths {cursor}",
            self.bundles_len
        );
        ensure!(
            self.first_block_slot == first_slot
                && self.last_block_slot == last_slot
                && self.first_parent_slot == first_parent
                && self.boundary_previous_blockhash == first_prev_hash
                && self.last_blockhash == last_hash,
            "chunk index summary fields disagree with slot entries"
        );
        Ok(())
    }

    pub fn lookup_slot(&self, slot: u64) -> Option<&ChunkSlotEntry> {
        if slot < self.start_slot || slot > self.end_slot {
            return None;
        }
        self.entries.get((slot - self.start_slot) as usize)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out =
            Vec::with_capacity(CHUNK_INDEX_HEADER_LEN + self.entries.len() * CHUNK_INDEX_ROW_LEN);
        out.extend_from_slice(&CHUNK_INDEX_MAGIC);
        out.extend_from_slice(&CHUNK_INDEX_VERSION.to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.start_slot.to_le_bytes());
        out.extend_from_slice(&self.end_slot.to_le_bytes());
        out.extend_from_slice(&self.bundles_len.to_le_bytes());
        out.extend_from_slice(&self.bundles_sha256);
        let has_blocks = u8::from(self.first_block_slot.is_some());
        out.push(has_blocks);
        out.extend_from_slice(&self.first_block_slot.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&self.last_block_slot.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&self.first_parent_slot.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&self.boundary_previous_blockhash.unwrap_or([0; 32]));
        out.extend_from_slice(&self.last_blockhash.unwrap_or([0; 32]));
        debug_assert_eq!(out.len(), CHUNK_INDEX_HEADER_LEN);
        for entry in &self.entries {
            entry.encode_into(&mut out);
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() >= CHUNK_INDEX_HEADER_LEN,
            "chunk index shorter than header"
        );
        ensure!(
            &bytes[0..8] == &CHUNK_INDEX_MAGIC,
            "invalid chunk index magic"
        );
        let version = u16::from_le_bytes(bytes[8..10].try_into().unwrap());
        ensure!(
            version == CHUNK_INDEX_VERSION,
            "unsupported chunk index version {version}"
        );
        let epoch = u64::from_le_bytes(bytes[10..18].try_into().unwrap());
        let start_slot = u64::from_le_bytes(bytes[18..26].try_into().unwrap());
        let end_slot = u64::from_le_bytes(bytes[26..34].try_into().unwrap());
        let bundles_len = u64::from_le_bytes(bytes[34..42].try_into().unwrap());
        let bundles_sha256: [u8; 32] = bytes[42..74].try_into().unwrap();
        let flags = bytes[74];
        ensure!(flags <= 1, "invalid chunk index flags {flags}");
        let has_blocks = flags == 1;
        let first_block_slot = has_blocks.then(|| u64::from_le_bytes(bytes[75..83].try_into().unwrap()));
        let last_block_slot = has_blocks.then(|| u64::from_le_bytes(bytes[83..91].try_into().unwrap()));
        let first_parent_slot = has_blocks.then(|| u64::from_le_bytes(bytes[91..99].try_into().unwrap()));
        let boundary_previous_blockhash = has_blocks.then(|| bytes[99..131].try_into().unwrap());
        let last_blockhash = has_blocks.then(|| bytes[131..163].try_into().unwrap());
        // Check header padding bytes 163..169 are zero? Wait: let's check exact offset!
        // 8 + 2 + 8 + 8 + 8 + 8 + 32 + 1 + 8 + 8 + 8 + 32 + 32 = 163!
        let count = end_slot
            .checked_sub(start_slot)
            .and_then(|d| d.checked_add(1))
            .context("chunk slot range overflows")?;
        ensure!(count <= MAX_CHUNK_SLOTS, "chunk slot range exceeds limit");
        let expected_len = CHUNK_INDEX_HEADER_LEN
            .checked_add((count as usize).checked_mul(CHUNK_INDEX_ROW_LEN).context("index size overflow")?)
            .context("index size overflow")?;
        ensure!(
            bytes.len() == expected_len,
            "chunk index byte length {} does not match expected {expected_len}",
            bytes.len()
        );
        let mut entries = Vec::with_capacity(count as usize);
        let mut offset = CHUNK_INDEX_HEADER_LEN;
        for _ in 0..count {
            entries.push(ChunkSlotEntry::decode(
                &bytes[offset..offset + CHUNK_INDEX_ROW_LEN],
            )?);
            offset += CHUNK_INDEX_ROW_LEN;
        }
        let index = Self {
            epoch,
            start_slot,
            end_slot,
            bundles_len,
            bundles_sha256,
            first_block_slot,
            last_block_slot,
            first_parent_slot,
            boundary_previous_blockhash,
            last_blockhash,
            entries,
        };
        index.validate()?;
        Ok(index)
    }

    /// Lookup one slot directly from raw `chunk.index.bin` bytes in O(1) time
    /// without decoding every row.
    pub fn lookup_in_bytes(bytes: &[u8], slot: u64) -> Result<Option<(u64, ChunkSlotEntry)>> {
        ensure!(
            bytes.len() >= CHUNK_INDEX_HEADER_LEN
                && &bytes[0..8] == &CHUNK_INDEX_MAGIC
                && u16::from_le_bytes(bytes[8..10].try_into().unwrap()) == CHUNK_INDEX_VERSION,
            "invalid chunk index header"
        );
        let epoch = u64::from_le_bytes(bytes[10..18].try_into().unwrap());
        let start_slot = u64::from_le_bytes(bytes[18..26].try_into().unwrap());
        let end_slot = u64::from_le_bytes(bytes[26..34].try_into().unwrap());
        if slot < start_slot || slot > end_slot {
            return Ok(None);
        }
        let idx = usize::try_from(slot - start_slot).context("slot offset overflows usize")?;
        let offset = CHUNK_INDEX_HEADER_LEN
            .checked_add(idx.checked_mul(CHUNK_INDEX_ROW_LEN).context("row offset overflow")?)
            .context("row offset overflow")?;
        let end = offset
            .checked_add(CHUNK_INDEX_ROW_LEN)
            .context("row end overflow")?;
        ensure!(end <= bytes.len(), "chunk index truncated at slot {slot}");
        let entry = ChunkSlotEntry::decode(&bytes[offset..end])?;
        Ok(Some((epoch, entry)))
    }
}

/// Per-block PoH and shredding sidecar written to `chunk.extras.zst`.
#[derive(Clone, Debug, SchemaRead, SchemaWrite)]
pub struct ChunkExtrasRecord {
    pub slot: u64,
    pub poh: Vec<CompactPohEntry>,
    pub shredding: Vec<CompactShredding>,
}

pub fn write_extras_header(writer: &mut impl Write) -> Result<()> {
    writer
        .write_all(&CHUNK_EXTRAS_MAGIC)
        .context("write chunk extras magic")
}

pub fn write_extras_record(writer: &mut impl Write, record: &ChunkExtrasRecord) -> Result<()> {
    let bytes = wincode::config::serialize(record, wincode_leb128_config())
        .context("serialize chunk extras record")?;
    ensure!(
        bytes.len() <= MAX_EXTRAS_RECORD_BYTES,
        "chunk extras record exceeds limit"
    );
    let len = u32::try_from(bytes.len()).context("chunk extras length exceeds u32")?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(&bytes)?;
    Ok(())
}

pub struct ChunkExtrasReader<R: Read> {
    inner: R,
    header_checked: bool,
}

impl<R: Read> ChunkExtrasReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            header_checked: false,
        }
    }

    pub fn next_record(&mut self) -> Result<Option<ChunkExtrasRecord>> {
        if !self.header_checked {
            let mut magic = [0u8; 8];
            self.inner
                .read_exact(&mut magic)
                .context("read chunk extras magic")?;
            ensure!(magic == CHUNK_EXTRAS_MAGIC, "invalid chunk extras magic");
            self.header_checked = true;
        }
        let mut len_buf = [0u8; 4];
        match self.inner.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(err) => return Err(err).context("read chunk extras record length"),
        }
        let len = u32::from_le_bytes(len_buf) as usize;
        ensure!(
            len <= MAX_EXTRAS_RECORD_BYTES,
            "chunk extras record length {len} exceeds limit"
        );
        let mut buf = vec![0u8; len];
        self.inner
            .read_exact(&mut buf)
            .context("read chunk extras record body")?;
        let record: ChunkExtrasRecord = wincode::config::deserialize(&buf, wincode_leb128_config())
            .context("deserialize chunk extras record")?;
        Ok(Some(record))
    }
}

pub fn write_pubkey_counts_zstd(counts: &HashMap<[u8; 32], u32>, zstd_level: i32) -> Result<Vec<u8>> {
    let mut items: Vec<([u8; 32], u32)> = counts.iter().map(|(k, v)| (*k, *v)).collect();
    items.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let count = u32::try_from(items.len()).context("pubkey count exceeds u32")?;
    let mut raw = Vec::with_capacity(12 + items.len() * 36);
    raw.extend_from_slice(&CHUNK_COUNTS_MAGIC);
    raw.extend_from_slice(&count.to_le_bytes());
    for (key, freq) in items {
        raw.extend_from_slice(&key);
        raw.extend_from_slice(&freq.to_le_bytes());
    }
    zstd::bulk::compress(&raw, zstd_level).context("compress chunk pubkey counts")
}

pub fn merge_pubkey_counts_zstd(
    compressed: &[u8],
    totals: &mut HashMap<[u8; 32], u32>,
) -> Result<usize> {
    let mut decoder = zstd::stream::read::Decoder::new(compressed)
        .context("open zstd decoder for chunk pubkey counts")?;
    let mut magic = [0u8; 8];
    decoder
        .read_exact(&mut magic)
        .context("read chunk counts magic")?;
    ensure!(magic == CHUNK_COUNTS_MAGIC, "invalid chunk counts magic");
    let mut count_buf = [0u8; 4];
    decoder
        .read_exact(&mut count_buf)
        .context("read chunk counts len")?;
    let count = u32::from_le_bytes(count_buf) as usize;
    ensure!(count <= MAX_PUBKEY_COUNTS, "chunk counts exceeds limit");
    let mut row = [0u8; 36];
    for _ in 0..count {
        decoder
            .read_exact(&mut row)
            .context("read chunk counts entry")?;
        let key: [u8; 32] = row[0..32].try_into().unwrap();
        let freq = u32::from_le_bytes(row[32..36].try_into().unwrap());
        let entry = totals.entry(key).or_insert(0);
        *entry = entry.saturating_add(freq);
    }
    let mut trailing = [0u8; 1];
    ensure!(
        decoder.read(&mut trailing)? == 0,
        "trailing bytes in chunk pubkey counts"
    );
    Ok(count)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TailBlockhash {
    pub slot: u64,
    pub blockhash: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkObjectMeta {
    pub path: String,
    pub length: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkObjects {
    pub bundles: ChunkObjectMeta,
    pub index: ChunkObjectMeta,
    pub extras: ChunkObjectMeta,
    pub counts: ChunkObjectMeta,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkManifestV1 {
    pub version: u16,
    pub epoch: u64,
    pub start_slot: u64,
    pub end_slot: u64,
    pub block_count: u64,
    pub skip_count: u64,
    pub fork_count: u64,
    pub first_block_slot: Option<u64>,
    pub last_block_slot: Option<u64>,
    pub first_parent_slot: Option<u64>,
    pub boundary_previous_blockhash: Option<String>,
    pub last_blockhash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_tail: Option<Vec<TailBlockhash>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub degraded_source: Option<String>,
    pub objects: ChunkObjects,
}

impl ChunkManifestV1 {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == 1, "unsupported chunk manifest version");
        ensure!(self.end_slot >= self.start_slot, "invalid chunk slot range");
        ensure!(
            epoch_for_slot(self.start_slot) == self.epoch
                && epoch_for_slot(self.end_slot) == self.epoch,
            "chunk manifest crosses epoch boundary"
        );
        let expected_slots = self.end_slot - self.start_slot + 1;
        ensure!(
            self.block_count + self.skip_count + self.fork_count == expected_slots,
            "chunk manifest slot counts do not sum to window length"
        );
        if self.block_count == 0 {
            ensure!(
                self.first_block_slot.is_none()
                    && self.last_block_slot.is_none()
                    && self.first_parent_slot.is_none()
                    && self.boundary_previous_blockhash.is_none()
                    && self.last_blockhash.is_none(),
                "empty chunk manifest has block boundary metadata"
            );
        } else {
            ensure!(
                self.first_block_slot.is_some()
                    && self.last_block_slot.is_some()
                    && self.first_parent_slot.is_some()
                    && self.boundary_previous_blockhash.is_some()
                    && self.last_blockhash.is_some(),
                "non-empty chunk manifest is missing boundary metadata"
            );
        }
        Ok(())
    }
}
