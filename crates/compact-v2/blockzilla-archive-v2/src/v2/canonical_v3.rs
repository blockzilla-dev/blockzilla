//! Self-describing Canonical Compact V3 sidecar headers, codecs, and file contracts.
//!
//! Eliminates headerless `poh.wincode`, `shredding.wincode`, and `prev_blockhash_tail.bin`
//! format ambiguities and enforces strict minimal `Leb128` framing across all V3 sidecars.

use std::io::{Read, Seek, SeekFrom, Write};

use anyhow::{Context, Result, ensure};
use blockzilla_primitives::{WincodeLeb128FramedReader, WincodeLeb128FramedWriter};

use crate::{ARCHIVE_V2_SKIPPED_SLOTS_FILE, CAR_SLOT_META_FILE};

use super::{
    ARCHIVE_V2_BLOCK_INDEX_FILE, ARCHIVE_V2_BLOCKHASH_INDEX_V3_FILE,
    ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE, ARCHIVE_V2_BLOCKS_FILE, ARCHIVE_V2_GENESIS_BIN_FILE,
    ARCHIVE_V2_META_FILE, ARCHIVE_V2_POH_FILE, ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE, ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE, ARCHIVE_V2_SHREDDING_FILE, ARCHIVE_V2_SIGNATURES_FILE,
    ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE, BLOCK_TIME_GAP_FILE, WincodeArchiveV2PohRecord,
    WincodeArchiveV2ShreddingRecord,
};

// ---------------------------------------------------------------------------
// poh.wincode V3 (`BZPOH001`)
// ---------------------------------------------------------------------------

pub const ARCHIVE_V3_POH_MAGIC: [u8; 8] = *b"BZPOH001";
pub const ARCHIVE_V3_POH_VERSION: u16 = 1;
pub const ARCHIVE_V3_POH_HEADER_LEN: usize = 40;
pub const ARCHIVE_V3_POH_FLAG_EXACT_SIGNATURE_COUNTS: u32 = 1 << 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveV3PohHeader {
    pub version: u16,
    pub header_len: u16,
    pub flags: u32,
    pub epoch: u64,
    pub block_count: u64,
    pub entry_count: u64,
}

#[inline]
pub fn is_poh_v3_header(prefix: &[u8]) -> bool {
    prefix.len() >= 8 && prefix[..8] == ARCHIVE_V3_POH_MAGIC
}

pub fn encode_poh_v3_header(header: &ArchiveV3PohHeader) -> [u8; ARCHIVE_V3_POH_HEADER_LEN] {
    let mut out = [0u8; ARCHIVE_V3_POH_HEADER_LEN];
    out[0..8].copy_from_slice(&ARCHIVE_V3_POH_MAGIC);
    out[8..10].copy_from_slice(&header.version.to_le_bytes());
    out[10..12].copy_from_slice(&header.header_len.to_le_bytes());
    out[12..16].copy_from_slice(&header.flags.to_le_bytes());
    out[16..24].copy_from_slice(&header.epoch.to_le_bytes());
    out[24..32].copy_from_slice(&header.block_count.to_le_bytes());
    out[32..40].copy_from_slice(&header.entry_count.to_le_bytes());
    out
}

pub fn decode_poh_v3_header(bytes: &[u8]) -> Result<ArchiveV3PohHeader> {
    ensure!(
        bytes.len() >= ARCHIVE_V3_POH_HEADER_LEN,
        "truncated PoH V3 header ({} bytes)",
        bytes.len()
    );
    ensure!(bytes[..8] == ARCHIVE_V3_POH_MAGIC, "invalid PoH V3 magic");
    let version = u16::from_le_bytes(bytes[8..10].try_into().unwrap());
    ensure!(
        version == ARCHIVE_V3_POH_VERSION,
        "unsupported PoH V3 version {version}"
    );
    let header_len = u16::from_le_bytes(bytes[10..12].try_into().unwrap());
    ensure!(
        usize::from(header_len) == ARCHIVE_V3_POH_HEADER_LEN,
        "invalid PoH V3 header length {header_len}"
    );
    let flags = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    ensure!(
        flags == ARCHIVE_V3_POH_FLAG_EXACT_SIGNATURE_COUNTS,
        "unsupported PoH V3 header flags {flags:#x}"
    );
    let epoch = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let block_count = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
    let entry_count = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
    ensure!(
        block_count != u64::MAX && entry_count != u64::MAX,
        "uncommitted PoH V3 header"
    );
    Ok(ArchiveV3PohHeader {
        version,
        header_len,
        flags,
        epoch,
        block_count,
        entry_count,
    })
}

pub struct ArchiveV3PohWriter<W: Write + Seek> {
    framed: WincodeLeb128FramedWriter<W>,
    epoch: u64,
    block_count: u64,
    entry_count: u64,
    last_slot: Option<u64>,
    scratch: Vec<u8>,
}

impl<W: Write + Seek> ArchiveV3PohWriter<W> {
    pub fn create(mut writer: W, epoch: u64) -> Result<Self> {
        let placeholder = encode_poh_v3_header(&ArchiveV3PohHeader {
            version: ARCHIVE_V3_POH_VERSION,
            header_len: ARCHIVE_V3_POH_HEADER_LEN as u16,
            flags: ARCHIVE_V3_POH_FLAG_EXACT_SIGNATURE_COUNTS,
            epoch,
            block_count: u64::MAX,
            entry_count: u64::MAX,
        });
        writer
            .write_all(&placeholder)
            .context("write PoH V3 header placeholder")?;
        Ok(Self {
            framed: WincodeLeb128FramedWriter::new(writer),
            epoch,
            block_count: 0,
            entry_count: 0,
            last_slot: None,
            scratch: Vec::with_capacity(64 * 1024),
        })
    }

    pub fn write_record(&mut self, record: &WincodeArchiveV2PohRecord) -> Result<()> {
        ensure!(
            u64::from(record.block_id) == self.block_count,
            "PoH V3 block_id {} does not match expected {}",
            record.block_id,
            self.block_count
        );
        if let Some(prev) = self.last_slot {
            ensure!(
                record.slot > prev,
                "PoH V3 slot {} is not strictly after {}",
                record.slot,
                prev
            );
        }
        self.entry_count = self
            .entry_count
            .checked_add(record.entries.len() as u64)
            .context("PoH V3 entry_count overflow")?;
        self.framed
            .write_with_scratch(record, &mut self.scratch)
            .context("write PoH V3 record")?;
        self.block_count += 1;
        self.last_slot = Some(record.slot);
        Ok(())
    }

    pub fn finish(mut self) -> Result<(W, ArchiveV3PohHeader)> {
        self.framed.flush().context("flush PoH V3 records")?;
        let mut inner = self.framed.into_inner();
        let header = ArchiveV3PohHeader {
            version: ARCHIVE_V3_POH_VERSION,
            header_len: ARCHIVE_V3_POH_HEADER_LEN as u16,
            flags: ARCHIVE_V3_POH_FLAG_EXACT_SIGNATURE_COUNTS,
            epoch: self.epoch,
            block_count: self.block_count,
            entry_count: self.entry_count,
        };
        inner
            .seek(SeekFrom::Start(0))
            .context("seek PoH V3 header")?;
        inner
            .write_all(&encode_poh_v3_header(&header))
            .context("commit PoH V3 header")?;
        inner.flush().context("flush PoH V3 header")?;
        Ok((inner, header))
    }
}

pub struct ArchiveV3PohReader<R: Read> {
    header: ArchiveV3PohHeader,
    framed: WincodeLeb128FramedReader<R>,
    read_blocks: u64,
    read_entries: u64,
    last_slot: Option<u64>,
}

impl<R: Read> ArchiveV3PohReader<R> {
    pub fn open(mut reader: R) -> Result<Self> {
        let mut hdr = [0u8; ARCHIVE_V3_POH_HEADER_LEN];
        reader.read_exact(&mut hdr).context("read PoH V3 header")?;
        let header = decode_poh_v3_header(&hdr)?;
        Ok(Self {
            header,
            framed: WincodeLeb128FramedReader::new(reader),
            read_blocks: 0,
            read_entries: 0,
            last_slot: None,
        })
    }

    pub fn header(&self) -> ArchiveV3PohHeader {
        self.header
    }

    pub fn read_record(&mut self) -> Result<Option<WincodeArchiveV2PohRecord>> {
        let Some((_, record)) = self.framed.read::<WincodeArchiveV2PohRecord>()? else {
            ensure!(
                self.read_blocks == self.header.block_count,
                "PoH V3 truncated after {} blocks, header declares {}",
                self.read_blocks,
                self.header.block_count
            );
            ensure!(
                self.read_entries == self.header.entry_count,
                "PoH V3 read {} entries, header declares {}",
                self.read_entries,
                self.header.entry_count
            );
            return Ok(None);
        };
        ensure!(
            self.read_blocks < self.header.block_count,
            "PoH V3 has extra trailing records beyond block_count {}",
            self.header.block_count
        );
        ensure!(
            u64::from(record.block_id) == self.read_blocks,
            "PoH V3 record block_id {} != expected {}",
            record.block_id,
            self.read_blocks
        );
        if let Some(prev) = self.last_slot {
            ensure!(
                record.slot > prev,
                "PoH V3 slot {} is not strictly after {}",
                record.slot,
                prev
            );
        }
        self.read_blocks += 1;
        self.read_entries = self
            .read_entries
            .checked_add(record.entries.len() as u64)
            .context("PoH V3 entry_count overflow")?;
        self.last_slot = Some(record.slot);
        Ok(Some(record))
    }
}

// ---------------------------------------------------------------------------
// shredding.wincode V3 (`BZSHR001`)
// ---------------------------------------------------------------------------

pub const ARCHIVE_V3_SHREDDING_MAGIC: [u8; 8] = *b"BZSHR001";
pub const ARCHIVE_V3_SHREDDING_VERSION: u16 = 1;
pub const ARCHIVE_V3_SHREDDING_HEADER_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveV3ShreddingHeader {
    pub version: u16,
    pub header_len: u16,
    pub flags: u32,
    pub epoch: u64,
    pub block_count: u64,
}

#[inline]
pub fn is_shredding_v3_header(prefix: &[u8]) -> bool {
    prefix.len() >= 8 && prefix[..8] == ARCHIVE_V3_SHREDDING_MAGIC
}

pub fn encode_shredding_v3_header(
    header: &ArchiveV3ShreddingHeader,
) -> [u8; ARCHIVE_V3_SHREDDING_HEADER_LEN] {
    let mut out = [0u8; ARCHIVE_V3_SHREDDING_HEADER_LEN];
    out[0..8].copy_from_slice(&ARCHIVE_V3_SHREDDING_MAGIC);
    out[8..10].copy_from_slice(&header.version.to_le_bytes());
    out[10..12].copy_from_slice(&header.header_len.to_le_bytes());
    out[12..16].copy_from_slice(&header.flags.to_le_bytes());
    out[16..24].copy_from_slice(&header.epoch.to_le_bytes());
    out[24..32].copy_from_slice(&header.block_count.to_le_bytes());
    out
}

pub fn decode_shredding_v3_header(bytes: &[u8]) -> Result<ArchiveV3ShreddingHeader> {
    ensure!(
        bytes.len() >= ARCHIVE_V3_SHREDDING_HEADER_LEN,
        "truncated shredding V3 header ({} bytes)",
        bytes.len()
    );
    ensure!(
        bytes[..8] == ARCHIVE_V3_SHREDDING_MAGIC,
        "invalid shredding V3 magic"
    );
    let version = u16::from_le_bytes(bytes[8..10].try_into().unwrap());
    ensure!(
        version == ARCHIVE_V3_SHREDDING_VERSION,
        "unsupported shredding V3 version {version}"
    );
    let header_len = u16::from_le_bytes(bytes[10..12].try_into().unwrap());
    ensure!(
        usize::from(header_len) == ARCHIVE_V3_SHREDDING_HEADER_LEN,
        "invalid shredding V3 header length {header_len}"
    );
    let flags = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    ensure!(flags == 0, "unsupported shredding V3 flags {flags:#x}");
    let epoch = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let block_count = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
    ensure!(block_count != u64::MAX, "uncommitted shredding V3 header");
    Ok(ArchiveV3ShreddingHeader {
        version,
        header_len,
        flags,
        epoch,
        block_count,
    })
}

pub struct ArchiveV3ShreddingWriter<W: Write + Seek> {
    framed: WincodeLeb128FramedWriter<W>,
    epoch: u64,
    block_count: u64,
    last_slot: Option<u64>,
    scratch: Vec<u8>,
}

impl<W: Write + Seek> ArchiveV3ShreddingWriter<W> {
    pub fn create(mut writer: W, epoch: u64) -> Result<Self> {
        let placeholder = encode_shredding_v3_header(&ArchiveV3ShreddingHeader {
            version: ARCHIVE_V3_SHREDDING_VERSION,
            header_len: ARCHIVE_V3_SHREDDING_HEADER_LEN as u16,
            flags: 0,
            epoch,
            block_count: u64::MAX,
        });
        writer
            .write_all(&placeholder)
            .context("write shredding V3 header placeholder")?;
        Ok(Self {
            framed: WincodeLeb128FramedWriter::new(writer),
            epoch,
            block_count: 0,
            last_slot: None,
            scratch: Vec::with_capacity(4096),
        })
    }

    pub fn write_record(&mut self, record: &WincodeArchiveV2ShreddingRecord) -> Result<()> {
        ensure!(
            u64::from(record.block_id) == self.block_count,
            "shredding V3 block_id {} != expected {}",
            record.block_id,
            self.block_count
        );
        if let Some(prev) = self.last_slot {
            ensure!(
                record.slot > prev,
                "shredding V3 slot {} is not strictly after {}",
                record.slot,
                prev
            );
        }
        self.framed
            .write_with_scratch(record, &mut self.scratch)
            .context("write shredding V3 record")?;
        self.block_count += 1;
        self.last_slot = Some(record.slot);
        Ok(())
    }

    pub fn finish(mut self) -> Result<(W, ArchiveV3ShreddingHeader)> {
        self.framed.flush().context("flush shredding V3 records")?;
        let mut inner = self.framed.into_inner();
        let header = ArchiveV3ShreddingHeader {
            version: ARCHIVE_V3_SHREDDING_VERSION,
            header_len: ARCHIVE_V3_SHREDDING_HEADER_LEN as u16,
            flags: 0,
            epoch: self.epoch,
            block_count: self.block_count,
        };
        inner
            .seek(SeekFrom::Start(0))
            .context("seek shredding V3 header")?;
        inner
            .write_all(&encode_shredding_v3_header(&header))
            .context("commit shredding V3 header")?;
        inner.flush().context("flush shredding V3 header")?;
        Ok((inner, header))
    }
}

pub struct ArchiveV3ShreddingReader<R: Read> {
    header: ArchiveV3ShreddingHeader,
    framed: WincodeLeb128FramedReader<R>,
    read_blocks: u64,
    last_slot: Option<u64>,
}

impl<R: Read> ArchiveV3ShreddingReader<R> {
    pub fn open(mut reader: R) -> Result<Self> {
        let mut hdr = [0u8; ARCHIVE_V3_SHREDDING_HEADER_LEN];
        reader
            .read_exact(&mut hdr)
            .context("read shredding V3 header")?;
        let header = decode_shredding_v3_header(&hdr)?;
        Ok(Self {
            header,
            framed: WincodeLeb128FramedReader::new(reader),
            read_blocks: 0,
            last_slot: None,
        })
    }

    pub fn header(&self) -> ArchiveV3ShreddingHeader {
        self.header
    }

    pub fn read_record(&mut self) -> Result<Option<WincodeArchiveV2ShreddingRecord>> {
        let Some((_, record)) = self.framed.read::<WincodeArchiveV2ShreddingRecord>()? else {
            ensure!(
                self.read_blocks == self.header.block_count,
                "shredding V3 truncated after {} blocks, header declares {}",
                self.read_blocks,
                self.header.block_count
            );
            return Ok(None);
        };
        ensure!(
            self.read_blocks < self.header.block_count,
            "shredding V3 has extra trailing records beyond block_count {}",
            self.header.block_count
        );
        ensure!(
            u64::from(record.block_id) == self.read_blocks,
            "shredding V3 block_id {} != expected {}",
            record.block_id,
            self.read_blocks
        );
        if let Some(prev) = self.last_slot {
            ensure!(
                record.slot > prev,
                "shredding V3 slot {} is not strictly after {}",
                record.slot,
                prev
            );
        }
        self.read_blocks += 1;
        self.last_slot = Some(record.slot);
        Ok(Some(record))
    }
}

// ---------------------------------------------------------------------------
// prev_blockhash_tail.bin V3 (`BZPHT001`)
// ---------------------------------------------------------------------------

pub const ARCHIVE_V3_PREV_BLOCKHASH_TAIL_MAGIC: [u8; 8] = *b"BZPHT001";
pub const ARCHIVE_V3_PREV_BLOCKHASH_TAIL_VERSION: u16 = 1;
pub const ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN: usize = 24;
pub const ARCHIVE_V3_PREV_BLOCKHASH_TAIL_ROW_LEN: usize = 40;
pub const ARCHIVE_V3_PREV_BLOCKHASH_TAIL_MAX_ROWS: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveV3PrevBlockhashTailEntry {
    pub hash: [u8; 32],
    pub slot: u64,
}

#[inline]
pub fn is_prev_blockhash_tail_v3(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && bytes[..8] == ARCHIVE_V3_PREV_BLOCKHASH_TAIL_MAGIC
}

pub fn encode_prev_blockhash_tail_v3(
    epoch: u64,
    entries: &[ArchiveV3PrevBlockhashTailEntry],
    slots_per_epoch: u64,
) -> Result<Vec<u8>> {
    ensure!(epoch >= 1, "epoch 0 cannot have prev_blockhash_tail.bin");
    ensure!(slots_per_epoch > 0, "slots_per_epoch must be positive");
    ensure!(
        !entries.is_empty() && entries.len() <= ARCHIVE_V3_PREV_BLOCKHASH_TAIL_MAX_ROWS,
        "prev_blockhash_tail V3 row count {} must be in 1..={}",
        entries.len(),
        ARCHIVE_V3_PREV_BLOCKHASH_TAIL_MAX_ROWS
    );
    let prev_start = (epoch - 1)
        .checked_mul(slots_per_epoch)
        .context("prev epoch start overflow")?;
    let epoch_start = epoch
        .checked_mul(slots_per_epoch)
        .context("epoch start overflow")?;
    let mut prev_slot = None;
    for e in entries {
        ensure!(
            (prev_start..epoch_start).contains(&e.slot),
            "prev_blockhash_tail V3 slot {} outside prev epoch {} ({prev_start}..{epoch_start})",
            e.slot,
            epoch - 1
        );
        if let Some(p) = prev_slot {
            ensure!(
                e.slot > p,
                "prev_blockhash_tail V3 slots must strictly increase ({p} then {})",
                e.slot
            );
        }
        prev_slot = Some(e.slot);
    }

    let mut out = Vec::with_capacity(
        ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN
            + entries.len() * ARCHIVE_V3_PREV_BLOCKHASH_TAIL_ROW_LEN,
    );
    out.extend_from_slice(&ARCHIVE_V3_PREV_BLOCKHASH_TAIL_MAGIC);
    out.extend_from_slice(&ARCHIVE_V3_PREV_BLOCKHASH_TAIL_VERSION.to_le_bytes());
    out.extend_from_slice(&(ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    out.extend_from_slice(&epoch.to_le_bytes());
    for e in entries {
        out.extend_from_slice(&e.hash);
        out.extend_from_slice(&e.slot.to_le_bytes());
    }
    Ok(out)
}

pub fn decode_prev_blockhash_tail_v3(
    bytes: &[u8],
    expected_epoch: u64,
    slots_per_epoch: u64,
) -> Result<Vec<ArchiveV3PrevBlockhashTailEntry>> {
    ensure!(
        expected_epoch >= 1,
        "epoch 0 cannot have prev_blockhash_tail.bin"
    );
    ensure!(slots_per_epoch > 0, "slots_per_epoch must be positive");
    ensure!(
        bytes.len() >= ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN,
        "truncated prev_blockhash_tail V3 header"
    );
    ensure!(
        bytes[..8] == ARCHIVE_V3_PREV_BLOCKHASH_TAIL_MAGIC,
        "invalid prev_blockhash_tail V3 magic"
    );
    let version = u16::from_le_bytes(bytes[8..10].try_into().unwrap());
    ensure!(
        version == ARCHIVE_V3_PREV_BLOCKHASH_TAIL_VERSION,
        "unsupported prev_blockhash_tail V3 version {version}"
    );
    let header_len = u16::from_le_bytes(bytes[10..12].try_into().unwrap());
    ensure!(
        usize::from(header_len) == ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN,
        "invalid prev_blockhash_tail V3 header_len {header_len}"
    );
    let row_count = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
    let epoch = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    ensure!(
        epoch == expected_epoch,
        "prev_blockhash_tail V3 epoch {epoch} != expected {expected_epoch}"
    );
    ensure!(
        (1..=ARCHIVE_V3_PREV_BLOCKHASH_TAIL_MAX_ROWS).contains(&row_count),
        "prev_blockhash_tail V3 row_count {row_count} out of range 1..={}",
        ARCHIVE_V3_PREV_BLOCKHASH_TAIL_MAX_ROWS
    );
    let expected_len = ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN
        + row_count * ARCHIVE_V3_PREV_BLOCKHASH_TAIL_ROW_LEN;
    ensure!(
        bytes.len() == expected_len,
        "prev_blockhash_tail V3 length {} != expected {expected_len}",
        bytes.len()
    );
    let prev_start = (expected_epoch - 1)
        .checked_mul(slots_per_epoch)
        .context("prev epoch start overflow")?;
    let epoch_start = expected_epoch
        .checked_mul(slots_per_epoch)
        .context("epoch start overflow")?;

    let mut entries = Vec::with_capacity(row_count);
    let mut prev_slot = None;
    for chunk in bytes[ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN..]
        .chunks_exact(ARCHIVE_V3_PREV_BLOCKHASH_TAIL_ROW_LEN)
    {
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&chunk[0..32]);
        let slot = u64::from_le_bytes(chunk[32..40].try_into().unwrap());
        ensure!(
            (prev_start..epoch_start).contains(&slot),
            "prev_blockhash_tail V3 slot {slot} outside prev epoch {prev_start}..{epoch_start}"
        );
        if let Some(p) = prev_slot {
            ensure!(slot > p, "prev_blockhash_tail V3 slots not ascending");
        }
        prev_slot = Some(slot);
        entries.push(ArchiveV3PrevBlockhashTailEntry { hash, slot });
    }
    Ok(entries)
}

// ---------------------------------------------------------------------------
// Unified Merged V3 `blockhash_registry.bin` (`BZBHR001`)
// ---------------------------------------------------------------------------

/// Magic bytes for a self-describing merged V3 `blockhash_registry.bin`
/// (`32 B` header + `tail_count` previous-epoch hashes + `block_count` current-epoch hashes).
pub const ARCHIVE_V3_BLOCKHASH_REGISTRY_MAGIC: [u8; 8] = *b"BZBHR001";
pub const ARCHIVE_V3_BLOCKHASH_REGISTRY_VERSION: u16 = 1;
pub const ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN: usize = 32;
pub const ARCHIVE_V3_BLOCKHASH_REGISTRY_MAX_TAIL_ROWS: u16 = 300;
/// Flag bit 0: `id == 0` aliases `tail[tail_count - 1]` (last block of `epoch - 1`) and
/// `block_id == k` has `blockhash_id == k + 1` (boundary-shifted V3 block IDs, zero duplicate hash).
pub const ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO: u32 = 1 << 0;
pub const ARCHIVE_V3_BLOCKHASH_REGISTRY_KNOWN_FLAGS: u32 =
    ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveV3BlockhashRegistryHeader {
    pub epoch: u64,
    pub tail_count: u16,
    pub flags: u32,
    pub prev_last_slot: u64,
}

impl ArchiveV3BlockhashRegistryHeader {
    #[inline]
    pub const fn has_boundary_id_zero(&self) -> bool {
        (self.flags & ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO) != 0
    }

    #[inline]
    pub fn expected_file_bytes(&self, block_count: u64) -> Option<u64> {
        u64::from(self.tail_count)
            .checked_add(block_count)?
            .checked_mul(32)?
            .checked_add(ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN as u64)
    }

    #[inline]
    pub fn block_count_from_file_bytes(&self, file_bytes: u64) -> std::result::Result<u64, String> {
        if file_bytes < ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN as u64
            || !file_bytes.is_multiple_of(32)
        {
            return Err(
                "merged BZBHR001 blockhash_registry.bin length is not 32-byte aligned".into(),
            );
        }
        let body_records = (file_bytes - ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN as u64) / 32;
        body_records
            .checked_sub(u64::from(self.tail_count))
            .ok_or_else(|| "merged BZBHR001 blockhash_registry.bin shorter than tail_count".into())
    }

    /// Map a signed Compact V2/V3 blockhash ID (`< 0` previous epoch tail, `>= 0` current epoch)
    /// to its 0-based 32-byte record index in the contiguous body `[tail..., epoch_blocks...]`.
    #[inline]
    pub fn record_index_for_id(
        &self,
        id: i32,
        block_count: u64,
    ) -> std::result::Result<u64, String> {
        if id < 0 {
            if self.epoch == 0 {
                return Err(format!(
                    "epoch 0 merged BZBHR001 has no negative blockhash IDs (got {id})"
                ));
            }
            let tail = i64::from(self.tail_count);
            let idx = tail + i64::from(id);
            if idx < 0 || idx >= tail {
                return Err(format!(
                    "negative blockhash ID {id} outside merged BZBHR001 tail of {} records",
                    self.tail_count
                ));
            }
            return Ok(idx as u64);
        }
        let id_u64 = id as u64;
        if self.has_boundary_id_zero() {
            if self.tail_count == 0 {
                return Err("boundary-shifted BZBHR001 header requires tail_count >= 1".into());
            }
            if id_u64 > block_count {
                return Err(format!(
                    "blockhash ID {id} exceeds merged BZBHR001 block_count {block_count}"
                ));
            }
            Ok(u64::from(self.tail_count - 1) + id_u64)
        } else {
            if id_u64 >= block_count {
                return Err(format!(
                    "blockhash ID {id} exceeds merged BZBHR001 block_count {block_count}"
                ));
            }
            Ok(u64::from(self.tail_count) + id_u64)
        }
    }

    /// 32-byte physical record index inside the file (`1 + body_index`, skipping the 32 B header).
    #[inline]
    pub fn physical_record_index_for_id(
        &self,
        id: i32,
        block_count: u64,
    ) -> std::result::Result<u64, String> {
        self.record_index_for_id(id, block_count)?
            .checked_add(1)
            .ok_or_else(|| "merged BZBHR001 physical record index overflows".into())
    }

    /// Exact byte offset inside `blockhash_registry.bin` for signed blockhash `id`.
    #[inline]
    pub fn byte_offset_for_id(
        &self,
        id: i32,
        block_count: u64,
    ) -> std::result::Result<u64, String> {
        self.physical_record_index_for_id(id, block_count)?
            .checked_mul(32)
            .ok_or_else(|| "merged BZBHR001 byte offset overflows".into())
    }

    /// Byte offset of `tail[tail_count - 1]` (last blockhash of `epoch - 1`).
    #[inline]
    pub const fn prev_last_hash_byte_offset(&self) -> Option<u64> {
        if self.tail_count == 0 {
            None
        } else {
            Some(
                ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN as u64 + (self.tail_count as u64 - 1) * 32,
            )
        }
    }

    /// Single contiguous `(byte_offset, byte_len, first_body_record)` range covering
    /// `[cur_body_idx - lookback_blocks ..= cur_body_idx]` for 1-GET speculative Wave 2 prefetch.
    pub fn window_byte_range_for_block(
        &self,
        block_ordinal: u32,
        block_count: u64,
        lookback_blocks: u64,
    ) -> std::result::Result<(u64, usize, u64), String> {
        if u64::from(block_ordinal) >= block_count {
            return Err("block ordinal exceeds merged BZBHR001 block_count".into());
        }
        let cur_body = u64::from(self.tail_count) + u64::from(block_ordinal);
        let first_body = cur_body.saturating_sub(lookback_blocks);
        let count = (cur_body - first_body) + 1;
        let byte_offset = (first_body + 1)
            .checked_mul(32)
            .ok_or_else(|| "merged BZBHR001 window byte offset overflows".to_string())?;
        let byte_len = usize::try_from(
            count
                .checked_mul(32)
                .ok_or_else(|| "merged BZBHR001 window byte length overflows".to_string())?,
        )
        .map_err(|_| "merged BZBHR001 window byte length exceeds usize".to_string())?;
        Ok((byte_offset, byte_len, first_body))
    }
}

#[inline]
pub fn is_merged_blockhash_registry_v3(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && bytes[..8] == ARCHIVE_V3_BLOCKHASH_REGISTRY_MAGIC
}

pub fn encode_merged_blockhash_registry_header_v3(
    header: &ArchiveV3BlockhashRegistryHeader,
    slots_per_epoch: u64,
) -> Result<[u8; ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN]> {
    ensure!(slots_per_epoch > 0, "slots_per_epoch must be positive");
    ensure!(
        header.flags & !ARCHIVE_V3_BLOCKHASH_REGISTRY_KNOWN_FLAGS == 0,
        "unknown BZBHR001 flags {:#x}",
        header.flags
    );
    ensure!(
        header.tail_count <= ARCHIVE_V3_BLOCKHASH_REGISTRY_MAX_TAIL_ROWS,
        "BZBHR001 tail_count {} exceeds max {}",
        header.tail_count,
        ARCHIVE_V3_BLOCKHASH_REGISTRY_MAX_TAIL_ROWS
    );
    if header.epoch == 0 {
        ensure!(
            header.prev_last_slot == 0,
            "epoch 0 BZBHR001 requires prev_last_slot == 0"
        );
        if header.has_boundary_id_zero() {
            ensure!(
                header.tail_count == 1,
                "epoch 0 boundary-shifted BZBHR001 requires tail_count == 1 (genesis_hash)"
            );
        } else {
            ensure!(
                header.tail_count == 0,
                "epoch 0 unshifted BZBHR001 requires tail_count == 0"
            );
        }
    } else {
        ensure!(
            header.tail_count >= 1,
            "epoch {} BZBHR001 requires tail_count >= 1",
            header.epoch
        );
        let prev_start = (header.epoch - 1)
            .checked_mul(slots_per_epoch)
            .context("BZBHR001 prev epoch start overflow")?;
        let epoch_start = header
            .epoch
            .checked_mul(slots_per_epoch)
            .context("BZBHR001 epoch start overflow")?;
        ensure!(
            (prev_start..epoch_start).contains(&header.prev_last_slot),
            "BZBHR001 prev_last_slot {} outside previous epoch {} ({prev_start}..{epoch_start})",
            header.prev_last_slot,
            header.epoch - 1
        );
    }

    let mut out = [0u8; ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN];
    out[0..8].copy_from_slice(&ARCHIVE_V3_BLOCKHASH_REGISTRY_MAGIC);
    out[8..10].copy_from_slice(&ARCHIVE_V3_BLOCKHASH_REGISTRY_VERSION.to_le_bytes());
    out[10..12].copy_from_slice(&header.tail_count.to_le_bytes());
    out[12..16].copy_from_slice(&header.flags.to_le_bytes());
    out[16..24].copy_from_slice(&header.epoch.to_le_bytes());
    out[24..32].copy_from_slice(&header.prev_last_slot.to_le_bytes());
    Ok(out)
}

pub fn decode_merged_blockhash_registry_header_v3(
    bytes: &[u8],
    expected_epoch: Option<u64>,
    slots_per_epoch: u64,
) -> Result<ArchiveV3BlockhashRegistryHeader> {
    ensure!(slots_per_epoch > 0, "slots_per_epoch must be positive");
    ensure!(
        bytes.len() >= ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN,
        "truncated BZBHR001 header"
    );
    ensure!(
        bytes[..8] == ARCHIVE_V3_BLOCKHASH_REGISTRY_MAGIC,
        "invalid BZBHR001 magic"
    );
    let version = u16::from_le_bytes(bytes[8..10].try_into().unwrap());
    ensure!(
        version == ARCHIVE_V3_BLOCKHASH_REGISTRY_VERSION,
        "unsupported BZBHR001 version {version}"
    );
    let tail_count = u16::from_le_bytes(bytes[10..12].try_into().unwrap());
    let flags = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    let epoch = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let prev_last_slot = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
    if let Some(exp) = expected_epoch {
        ensure!(epoch == exp, "BZBHR001 epoch {epoch} != expected {exp}");
    }
    let header = ArchiveV3BlockhashRegistryHeader {
        epoch,
        tail_count,
        flags,
        prev_last_slot,
    };
    let _ = encode_merged_blockhash_registry_header_v3(&header, slots_per_epoch)?;
    Ok(header)
}

pub fn encode_merged_blockhash_registry_v3(
    header: &ArchiveV3BlockhashRegistryHeader,
    tail_hashes: &[[u8; 32]],
    epoch_hashes: &[[u8; 32]],
    slots_per_epoch: u64,
) -> Result<Vec<u8>> {
    ensure!(
        tail_hashes.len() == usize::from(header.tail_count),
        "BZBHR001 tail_hashes len {} != header.tail_count {}",
        tail_hashes.len(),
        header.tail_count
    );
    ensure!(
        !epoch_hashes.is_empty(),
        "BZBHR001 epoch_hashes cannot be empty"
    );
    let hdr_bytes = encode_merged_blockhash_registry_header_v3(header, slots_per_epoch)?;
    let mut out = Vec::with_capacity(
        ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN + (tail_hashes.len() + epoch_hashes.len()) * 32,
    );
    out.extend_from_slice(&hdr_bytes);
    for h in tail_hashes {
        out.extend_from_slice(h);
    }
    for h in epoch_hashes {
        out.extend_from_slice(h);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Cacheline-Aligned V3 `vote_hash_registry.bin` (`BZVHR002`)
// ---------------------------------------------------------------------------

/// Magic bytes for cacheline-aligned Definitive V3 `vote_hash_registry.bin`
/// (`64 B` header + `block_count × {32, 64} B` rows; `[0; 32]` = absent).
pub const ARCHIVE_V3_VOTE_HASH_REGISTRY_MAGIC: [u8; 8] = *b"BZVHR002";
pub const ARCHIVE_V3_VOTE_HASH_REGISTRY_VERSION: u16 = 2;
pub const ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN: usize = 64;
pub const ARCHIVE_V3_VOTE_HASH_ROW_LEN_BANK_ONLY: u16 = 32;
pub const ARCHIVE_V3_VOTE_HASH_ROW_LEN_DUAL: u16 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveV3VoteHashRegistryHeader {
    pub epoch: u32,
    pub block_count: u32,
    /// `32` (`bank_hash` only) or `64` (`[bank_hash, block_id_hash]`).
    pub row_len: u16,
    /// `I4` 16-byte build identifier matching `slot_offsets.bin` (all-zero on pre-I4 files).
    pub build_id: [u8; 16],
}

impl ArchiveV3VoteHashRegistryHeader {
    #[inline]
    pub const fn expected_file_bytes(&self) -> Option<u64> {
        let Some(body) = (self.block_count as u64).checked_mul(self.row_len as u64) else {
            return None;
        };
        body.checked_add(ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN as u64)
    }

    #[inline]
    pub fn byte_offset_for_block(&self, block_id: u32) -> std::result::Result<u64, String> {
        if block_id >= self.block_count {
            return Err(format!(
                "BZVHR002 block_id {block_id} exceeds block_count {}",
                self.block_count
            ));
        }
        (u64::from(block_id))
            .checked_mul(u64::from(self.row_len))
            .and_then(|n| n.checked_add(ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN as u64))
            .ok_or_else(|| "BZVHR002 byte offset overflows".to_string())
    }
}

#[inline]
pub fn is_vote_hash_registry_v2(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && bytes[..8] == ARCHIVE_V3_VOTE_HASH_REGISTRY_MAGIC
}

pub fn encode_vote_hash_registry_header_v2(
    header: &ArchiveV3VoteHashRegistryHeader,
) -> Result<[u8; ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN]> {
    ensure!(
        header.row_len == ARCHIVE_V3_VOTE_HASH_ROW_LEN_BANK_ONLY
            || header.row_len == ARCHIVE_V3_VOTE_HASH_ROW_LEN_DUAL,
        "BZVHR002 row_len {} must be 32 or 64",
        header.row_len
    );
    ensure!(
        header.block_count > 0,
        "BZVHR002 block_count must be positive"
    );
    let mut out = [0u8; ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN];
    out[0..8].copy_from_slice(&ARCHIVE_V3_VOTE_HASH_REGISTRY_MAGIC);
    out[8..10].copy_from_slice(&ARCHIVE_V3_VOTE_HASH_REGISTRY_VERSION.to_le_bytes());
    out[10..12].copy_from_slice(&(ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN as u16).to_le_bytes());
    out[12..14].copy_from_slice(&header.row_len.to_le_bytes());
    // [14..16] flags = 0
    out[16..20].copy_from_slice(&header.epoch.to_le_bytes());
    out[20..24].copy_from_slice(&header.block_count.to_le_bytes());
    out[24..40].copy_from_slice(&header.build_id);
    // [40..64] reserved zero
    Ok(out)
}

pub fn decode_vote_hash_registry_header_v2(
    bytes: &[u8],
    expected_epoch: Option<u32>,
) -> Result<ArchiveV3VoteHashRegistryHeader> {
    ensure!(
        bytes.len() >= ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN,
        "truncated BZVHR002 header"
    );
    ensure!(
        bytes[..8] == ARCHIVE_V3_VOTE_HASH_REGISTRY_MAGIC,
        "invalid BZVHR002 magic"
    );
    let version = u16::from_le_bytes(bytes[8..10].try_into().unwrap());
    let header_len = u16::from_le_bytes(bytes[10..12].try_into().unwrap());
    let row_len = u16::from_le_bytes(bytes[12..14].try_into().unwrap());
    let flags = u16::from_le_bytes(bytes[14..16].try_into().unwrap());
    ensure!(
        version == ARCHIVE_V3_VOTE_HASH_REGISTRY_VERSION
            && usize::from(header_len) == ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN
            && flags == 0,
        "unsupported BZVHR002 version/header_len/flags"
    );
    ensure!(
        bytes[40..64].iter().all(|&b| b == 0),
        "BZVHR002 header has nonzero reserved bytes"
    );
    let epoch = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
    let block_count = u32::from_le_bytes(bytes[20..24].try_into().unwrap());
    let build_id: [u8; 16] = bytes[24..40].try_into().unwrap();
    if let Some(exp) = expected_epoch {
        ensure!(epoch == exp, "BZVHR002 epoch {epoch} != expected {exp}");
    }
    let header = ArchiveV3VoteHashRegistryHeader {
        epoch,
        block_count,
        row_len,
        build_id,
    };
    let _ = encode_vote_hash_registry_header_v2(&header)?;
    Ok(header)
}

#[inline]
pub fn decode_vote_hash_row_v2(
    row_bytes: &[u8],
    row_len: u16,
) -> std::result::Result<(Option<[u8; 32]>, Option<[u8; 32]>), String> {
    if row_bytes.len() != usize::from(row_len) {
        return Err(format!(
            "BZVHR002 row length {} != expected {row_len}",
            row_bytes.len()
        ));
    }
    let bank: [u8; 32] = row_bytes[0..32].try_into().unwrap();
    let bank_opt = if bank == [0u8; 32] { None } else { Some(bank) };
    match row_len {
        ARCHIVE_V3_VOTE_HASH_ROW_LEN_BANK_ONLY => Ok((bank_opt, None)),
        ARCHIVE_V3_VOTE_HASH_ROW_LEN_DUAL => {
            let bid: [u8; 32] = row_bytes[32..64].try_into().unwrap();
            let bid_opt = if bid == [0u8; 32] { None } else { Some(bid) };
            Ok((bank_opt, bid_opt))
        }
        other => Err(format!("BZVHR002 unsupported row_len {other}")),
    }
}

pub fn encode_vote_hash_row_v2(
    bank_hash: Option<[u8; 32]>,
    block_id_hash: Option<[u8; 32]>,
    row_len: u16,
    out: &mut Vec<u8>,
) -> std::result::Result<(), String> {
    if bank_hash == Some([0u8; 32]) || block_id_hash == Some([0u8; 32]) {
        return Err(
            "BZVHR002 cannot encode a present all-zero hash (collides with absent sentinel)".into(),
        );
    }
    match row_len {
        ARCHIVE_V3_VOTE_HASH_ROW_LEN_BANK_ONLY => {
            if block_id_hash.is_some() {
                return Err("BZVHR002 32-byte bank-only row cannot store block_id_hash".into());
            }
            out.extend_from_slice(&bank_hash.unwrap_or([0u8; 32]));
            Ok(())
        }
        ARCHIVE_V3_VOTE_HASH_ROW_LEN_DUAL => {
            out.extend_from_slice(&bank_hash.unwrap_or([0u8; 32]));
            out.extend_from_slice(&block_id_hash.unwrap_or([0u8; 32]));
            Ok(())
        }
        other => Err(format!("BZVHR002 unsupported row_len {other}")),
    }
}

// ---------------------------------------------------------------------------
// Canonical V3 Directory File Contracts
// ---------------------------------------------------------------------------

pub const ARCHIVE_V3_COMMON_REQUIRED_FILES: [&str; 14] = [
    ARCHIVE_V2_BLOCKS_FILE,
    ARCHIVE_V2_BLOCK_INDEX_FILE,
    ARCHIVE_V2_META_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE,
    ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
    ARCHIVE_V2_BLOCKHASH_INDEX_V3_FILE,
    BLOCK_TIME_GAP_FILE,
    ARCHIVE_V2_SKIPPED_SLOTS_FILE,
    ARCHIVE_V2_SIGNATURES_FILE,
    ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
    ARCHIVE_V2_POH_FILE,
    ARCHIVE_V2_SHREDDING_FILE,
];

pub const ARCHIVE_V3_ALLOWED_OPTIONAL_FILES: [&str; 1] = [CAR_SLOT_META_FILE];

/// Non-block serving files required in every Definitive V3 (`schema_version = 3`) epoch
/// (paired with either monolithic `blocks.zstd` OR sharded `blocks-000.zstd ..`).
pub const ARCHIVE_V3_DEFINITIVE_SERVING_NON_BLOCK_REQUIRED_FILES: [&str; 3] = [
    crate::ARCHIVE_V3_SLOT_OFFSETS_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
    ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
];

/// Core serving files required in every monolithic Definitive V3 (`schema_version = 3`) epoch.
pub const ARCHIVE_V3_DEFINITIVE_SERVING_REQUIRED_FILES: [&str; 4] = [
    crate::ARCHIVE_V3_BLOCKS_FILE,
    crate::ARCHIVE_V3_SLOT_OFFSETS_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
    ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
];

/// Non-block NAS archival files required in every Definitive V3 epoch (excluding conditional
/// `vote_hash_registry.bin` when `vote_hash_row_len == 0` and epoch-0 `genesis.bin`).
pub const ARCHIVE_V3_DEFINITIVE_NAS_NON_BLOCK_REQUIRED_FILES: [&str; 7] = [
    crate::ARCHIVE_V3_SLOT_OFFSETS_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
    ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE,
    ARCHIVE_V2_POH_FILE,
    ARCHIVE_V2_SHREDDING_FILE,
];

/// Full NAS archival files required in every monolithic Definitive V3 epoch (excluding conditional
/// `vote_hash_registry.bin` when `vote_hash_row_len == 0` and epoch-0 `genesis.bin`).
pub const ARCHIVE_V3_DEFINITIVE_NAS_REQUIRED_FILES: [&str; 8] = [
    crate::ARCHIVE_V3_BLOCKS_FILE,
    crate::ARCHIVE_V3_SLOT_OFFSETS_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
    ARCHIVE_V2_BLOCKHASH_REGISTRY_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_COUNTS_FILE,
    ARCHIVE_V2_PUBKEY_REGISTRY_INDEX_FILE,
    ARCHIVE_V2_POH_FILE,
    ARCHIVE_V2_SHREDDING_FILE,
];

/// Optional files permitted in a Definitive V3 epoch directory and `generation.json`.
pub const ARCHIVE_V3_DEFINITIVE_OPTIONAL_FILES: [&str; 3] = [
    ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE,
    crate::FRAME0_SIDECAR_DATA,
    CAR_SLOT_META_FILE,
];

/// Returns the exact required files for a monolithic Definitive V3 NAS archival epoch directory
/// (does not include `generation.json` itself).
pub fn definitive_v3_nas_required_files(epoch: u64, has_vote_hashes: bool) -> Vec<&'static str> {
    let mut files = Vec::with_capacity(
        ARCHIVE_V3_DEFINITIVE_NAS_REQUIRED_FILES.len()
            + usize::from(has_vote_hashes)
            + usize::from(epoch == 0),
    );
    files.extend_from_slice(&ARCHIVE_V3_DEFINITIVE_NAS_REQUIRED_FILES);
    if has_vote_hashes {
        files.push(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE);
    }
    if epoch == 0 {
        files.push(ARCHIVE_V2_GENESIS_BIN_FILE);
    }
    files
}

/// Returns the exact required files for a Definitive V3 NAS archival epoch directory,
/// supporting both monolithic (`shard_count == 0` -> `blocks.zstd`) and `4 GiB` sharded
/// (`shard_count > 0` -> `blocks-000.zstd .. blocks-{shard_count-1:03}.zstd`).
pub fn definitive_v3_nas_required_files_for_shards(
    epoch: u64,
    has_vote_hashes: bool,
    shard_count: u16,
) -> Vec<String> {
    let block_files = if shard_count == 0 {
        1
    } else {
        usize::from(shard_count)
    };
    let mut files = Vec::with_capacity(
        block_files
            + ARCHIVE_V3_DEFINITIVE_NAS_NON_BLOCK_REQUIRED_FILES.len()
            + usize::from(has_vote_hashes)
            + usize::from(epoch == 0),
    );
    if shard_count == 0 {
        files.push(crate::ARCHIVE_V3_BLOCKS_FILE.to_owned());
    } else {
        for sid in 0..shard_count {
            files.push(crate::archive_v3_blocks_shard_file_name(sid));
        }
    }
    for &f in &ARCHIVE_V3_DEFINITIVE_NAS_NON_BLOCK_REQUIRED_FILES {
        files.push(f.to_owned());
    }
    if has_vote_hashes {
        files.push(ARCHIVE_V2_VOTE_HASH_REGISTRY_FILE.to_owned());
    }
    if epoch == 0 {
        files.push(ARCHIVE_V2_GENESIS_BIN_FILE.to_owned());
    }
    files
}

/// Returns whether `name` is permitted inside a Definitive V3 (`schema_version = 3`) epoch directory
/// or `generation.json` manifest. Permits monolithic `blocks.zstd` or `blocks-NNN.zstd` shards
/// (mutual exclusivity against `slot_offsets.bin` `shard_count` is enforced at manifest/header validation).
/// Forbids all 8 eliminated legacy files and all `*.marker` files.
pub fn is_definitive_v3_allowed_file(epoch: u64, name: &str) -> bool {
    if name.ends_with(".marker") {
        return false;
    }
    if epoch > 0 && name == ARCHIVE_V2_GENESIS_BIN_FILE {
        return false;
    }
    ARCHIVE_V3_DEFINITIVE_NAS_REQUIRED_FILES.contains(&name)
        || ARCHIVE_V3_DEFINITIVE_OPTIONAL_FILES.contains(&name)
        || crate::parse_archive_v3_blocks_shard_file_name(name).is_some()
        || (epoch == 0 && name == ARCHIVE_V2_GENESIS_BIN_FILE)
}

/// Returns the exact required payload/sidecar files for Canonical V3 `epoch`:
/// - `epoch == 0`: 15 files (14 common + `genesis.bin`)
/// - `epoch >= 1`: 14 files (14 common; predecessor tail is merged into `BZBHR001` `blockhash_registry.bin`)
/// (Does not include `archive-v2-generation.json` itself.)
pub fn canonical_v3_required_files(epoch: u64) -> Vec<&'static str> {
    let mut files =
        Vec::with_capacity(ARCHIVE_V3_COMMON_REQUIRED_FILES.len() + usize::from(epoch == 0));
    files.extend_from_slice(&ARCHIVE_V3_COMMON_REQUIRED_FILES);
    if epoch == 0 {
        files.push(ARCHIVE_V2_GENESIS_BIN_FILE);
    }
    files
}

/// Returns whether `name` is permitted inside `files[]` of a Canonical V3 `archive-v2-generation.json`.
pub fn is_canonical_v3_allowed_file(epoch: u64, name: &str) -> bool {
    if name.ends_with(".marker") || name == ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE {
        return false;
    }
    if epoch > 0 && name == ARCHIVE_V2_GENESIS_BIN_FILE {
        return false;
    }
    ARCHIVE_V3_COMMON_REQUIRED_FILES.contains(&name)
        || (epoch == 0 && name == ARCHIVE_V2_GENESIS_BIN_FILE)
        || ARCHIVE_V3_ALLOWED_OPTIONAL_FILES.contains(&name)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use blockzilla_compact::{CompactPohEntry, CompactShredding};

    use super::*;

    #[test]
    fn poh_v3_roundtrip_and_validation() {
        let mut cursor = Cursor::new(Vec::new());
        let mut w = ArchiveV3PohWriter::create(&mut cursor, 9).unwrap();
        w.write_record(&WincodeArchiveV2PohRecord {
            block_id: 0,
            slot: 3_888_000,
            entries: vec![CompactPohEntry {
                num_hashes: 10,
                hash: [1; 32],
                tx_count: 1,
                signature_count: 2,
            }],
        })
        .unwrap();
        w.write_record(&WincodeArchiveV2PohRecord {
            block_id: 1,
            slot: 3_888_001,
            entries: vec![
                CompactPohEntry {
                    num_hashes: 5,
                    hash: [2; 32],
                    tx_count: 0,
                    signature_count: 0,
                },
                CompactPohEntry {
                    num_hashes: 7,
                    hash: [3; 32],
                    tx_count: 2,
                    signature_count: 4,
                },
            ],
        })
        .unwrap();
        let (_, hdr) = w.finish().unwrap();
        assert_eq!(hdr.epoch, 9);
        assert_eq!(hdr.block_count, 2);
        assert_eq!(hdr.entry_count, 3);

        let bytes = cursor.into_inner();
        assert!(is_poh_v3_header(&bytes));
        let mut r = ArchiveV3PohReader::open(Cursor::new(&bytes)).unwrap();
        assert_eq!(r.header(), hdr);
        assert_eq!(r.read_record().unwrap().unwrap().entries.len(), 1);
        assert_eq!(r.read_record().unwrap().unwrap().entries.len(), 2);
        assert!(r.read_record().unwrap().is_none());

        // Bad magic
        let mut bad = bytes.clone();
        bad[0] = b'X';
        assert!(ArchiveV3PohReader::open(Cursor::new(&bad)).is_err());

        // Trailing garbage
        let mut trailing = bytes.clone();
        trailing.extend_from_slice(&[1, 0]);
        let mut r2 = ArchiveV3PohReader::open(Cursor::new(&trailing)).unwrap();
        assert!(r2.read_record().unwrap().is_some());
        assert!(r2.read_record().unwrap().is_some());
        assert!(r2.read_record().is_err());

        // Truncated
        let truncated = &bytes[..bytes.len() - 5];
        let mut r3 = ArchiveV3PohReader::open(Cursor::new(truncated)).unwrap();
        let _ = r3.read_record().unwrap();
        assert!(r3.read_record().is_err());
    }

    #[test]
    fn shredding_v3_roundtrip_and_validation() {
        let mut cursor = Cursor::new(Vec::new());
        let mut w = ArchiveV3ShreddingWriter::create(&mut cursor, 4).unwrap();
        w.write_record(&WincodeArchiveV2ShreddingRecord {
            block_id: 0,
            slot: 1_728_000,
            shredding: vec![CompactShredding {
                entry_end_idx: 1,
                shred_end_idx: 2,
            }],
        })
        .unwrap();
        let (_, hdr) = w.finish().unwrap();
        assert_eq!(hdr.block_count, 1);

        let bytes = cursor.into_inner();
        assert!(is_shredding_v3_header(&bytes));
        let mut r = ArchiveV3ShreddingReader::open(Cursor::new(&bytes)).unwrap();
        assert_eq!(r.header(), hdr);
        assert_eq!(r.read_record().unwrap().unwrap().shredding.len(), 1);
        assert!(r.read_record().unwrap().is_none());
    }

    #[test]
    fn prev_blockhash_tail_v3_roundtrip_and_rejection() {
        let entries = vec![
            ArchiveV3PrevBlockhashTailEntry {
                hash: [0xaa; 32],
                slot: 431_998,
            },
            ArchiveV3PrevBlockhashTailEntry {
                hash: [0xbb; 32],
                slot: 431_999,
            },
        ];
        let encoded = encode_prev_blockhash_tail_v3(1, &entries, 432_000).unwrap();
        assert!(is_prev_blockhash_tail_v3(&encoded));
        let decoded = decode_prev_blockhash_tail_v3(&encoded, 1, 432_000).unwrap();
        assert_eq!(decoded, entries);

        // Wrong epoch
        assert!(decode_prev_blockhash_tail_v3(&encoded, 2, 432_000).is_err());
        // Epoch 0 forbidden
        assert!(encode_prev_blockhash_tail_v3(0, &entries, 432_000).is_err());
        // Non-ascending slots
        let bad = vec![entries[1], entries[0]];
        assert!(encode_prev_blockhash_tail_v3(1, &bad, 432_000).is_err());
    }

    #[test]
    fn canonical_file_contracts_enforce_epoch0_vs_later() {
        let e0 = canonical_v3_required_files(0);
        assert_eq!(e0.len(), 15);
        assert!(e0.contains(&ARCHIVE_V2_GENESIS_BIN_FILE));
        assert!(!e0.contains(&ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE));

        let e1 = canonical_v3_required_files(1);
        assert_eq!(e1.len(), 14);
        assert!(!e1.contains(&ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE));
        assert!(!e1.contains(&ARCHIVE_V2_GENESIS_BIN_FILE));

        assert!(!is_canonical_v3_allowed_file(
            1,
            ARCHIVE_V2_PREV_BLOCKHASH_TAIL_FILE
        ));
        assert!(!is_canonical_v3_allowed_file(
            1,
            "archive-v2-message-schema-current-v1.marker"
        ));
        assert!(is_canonical_v3_allowed_file(1, CAR_SLOT_META_FILE));
    }

    #[test]
    fn merged_blockhash_registry_v3_roundtrip_and_indexing() {
        let tail = vec![[0x11; 32], [0x22; 32], [0x33; 32]];
        let epoch_hashes = vec![[0xaa; 32], [0xbb; 32]];
        let hdr = ArchiveV3BlockhashRegistryHeader {
            epoch: 100,
            tail_count: 3,
            flags: ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO,
            prev_last_slot: 100 * 432_000 - 1,
        };
        let encoded =
            encode_merged_blockhash_registry_v3(&hdr, &tail, &epoch_hashes, 432_000).unwrap();
        assert!(is_merged_blockhash_registry_v3(&encoded));
        assert_eq!(encoded.len(), 32 + 5 * 32);
        let decoded =
            decode_merged_blockhash_registry_header_v3(&encoded, Some(100), 432_000).unwrap();
        assert_eq!(decoded, hdr);
        assert_eq!(
            decoded
                .block_count_from_file_bytes(encoded.len() as u64)
                .unwrap(),
            2
        );

        // Negative IDs (-3..-1) map to tail[0..3]; id 0 aliases tail[2]; id 1..=2 map to epoch_hashes[0..2].
        let at = |id: i32| -> [u8; 32] {
            let off = decoded.byte_offset_for_id(id, 2).unwrap() as usize;
            encoded[off..off + 32].try_into().unwrap()
        };
        assert_eq!(at(-3), [0x11; 32]);
        assert_eq!(at(-2), [0x22; 32]);
        assert_eq!(at(-1), [0x33; 32]);
        assert_eq!(at(0), [0x33; 32]);
        assert_eq!(at(1), [0xaa; 32]);
        assert_eq!(at(2), [0xbb; 32]);
        assert!(decoded.byte_offset_for_id(-4, 2).is_err());
        assert!(decoded.byte_offset_for_id(3, 2).is_err());

        // Window prefetch for block 0 covers full tail + block 0 in 1 contiguous slice!
        let (off, len, first_body) = decoded.window_byte_range_for_block(0, 2, 151).unwrap();
        assert_eq!((off, len, first_body), (32, 4 * 32, 0));
        assert_eq!(&encoded[off as usize..off as usize + 32], &[0x11; 32]);
        assert_eq!(
            &encoded[off as usize + 3 * 32..off as usize + 4 * 32],
            &[0xaa; 32]
        );

        // Direct 0-based (no boundary shift, epoch 0)
        let hdr0 = ArchiveV3BlockhashRegistryHeader {
            epoch: 0,
            tail_count: 0,
            flags: 0,
            prev_last_slot: 0,
        };
        let enc0 = encode_merged_blockhash_registry_v3(&hdr0, &[], &epoch_hashes, 432_000).unwrap();
        let dec0 = decode_merged_blockhash_registry_header_v3(&enc0, Some(0), 432_000).unwrap();
        assert_eq!(dec0.byte_offset_for_id(0, 2).unwrap(), 32);
        assert_eq!(dec0.byte_offset_for_id(1, 2).unwrap(), 64);
        assert!(dec0.byte_offset_for_id(-1, 2).is_err());
        assert!(dec0.byte_offset_for_id(2, 2).is_err());

        // Canonical V3 boundary-shifted epoch 0 (id 0 = genesis_hash, id 1..=N = blocks, id < 0 forbidden)
        let genesis_hash = [0x99; 32];
        let hdr0_canon = ArchiveV3BlockhashRegistryHeader {
            epoch: 0,
            tail_count: 1,
            flags: ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO,
            prev_last_slot: 0,
        };
        let enc0_c = encode_merged_blockhash_registry_v3(
            &hdr0_canon,
            &[genesis_hash],
            &epoch_hashes,
            432_000,
        )
        .unwrap();
        let dec0_c = decode_merged_blockhash_registry_header_v3(&enc0_c, Some(0), 432_000).unwrap();
        assert_eq!(dec0_c.expected_file_bytes(2), Some(32 + 3 * 32));
        assert_eq!(dec0_c.byte_offset_for_id(0, 2).unwrap(), 32);
        assert_eq!(&enc0_c[32..64], &genesis_hash);
        assert_eq!(dec0_c.byte_offset_for_id(1, 2).unwrap(), 64);
        assert_eq!(&enc0_c[64..96], &[0xaa; 32]);
        assert_eq!(dec0_c.byte_offset_for_id(2, 2).unwrap(), 96);
        assert_eq!(&enc0_c[96..128], &[0xbb; 32]);
        assert!(dec0_c.byte_offset_for_id(-1, 2).is_err());
        assert!(dec0_c.byte_offset_for_id(3, 2).is_err());
    }

    #[test]
    fn vote_hash_registry_v2_cacheline_aligned_roundtrip() {
        let hdr32 = ArchiveV3VoteHashRegistryHeader {
            epoch: 500,
            block_count: 2,
            row_len: ARCHIVE_V3_VOTE_HASH_ROW_LEN_BANK_ONLY,
            build_id: [0x42; 16],
        };
        let mut buf32 = encode_vote_hash_registry_header_v2(&hdr32)
            .unwrap()
            .to_vec();
        encode_vote_hash_row_v2(Some([0x11; 32]), None, 32, &mut buf32).unwrap();
        encode_vote_hash_row_v2(None, None, 32, &mut buf32).unwrap();
        assert_eq!(buf32.len() as u64, hdr32.expected_file_bytes().unwrap());
        assert!(is_vote_hash_registry_v2(&buf32));
        let dec32 = decode_vote_hash_registry_header_v2(&buf32, Some(500)).unwrap();
        assert_eq!(dec32, hdr32);
        let o0 = dec32.byte_offset_for_block(0).unwrap() as usize;
        let o1 = dec32.byte_offset_for_block(1).unwrap() as usize;
        assert_eq!((o0, o1), (64, 96));
        assert_eq!(
            decode_vote_hash_row_v2(&buf32[o0..o0 + 32], 32).unwrap(),
            (Some([0x11; 32]), None)
        );
        assert_eq!(
            decode_vote_hash_row_v2(&buf32[o1..o1 + 32], 32).unwrap(),
            (None, None)
        );

        let hdr64 = ArchiveV3VoteHashRegistryHeader {
            epoch: 800,
            block_count: 1,
            row_len: ARCHIVE_V3_VOTE_HASH_ROW_LEN_DUAL,
            build_id: [0x77; 16],
        };
        let mut buf64 = encode_vote_hash_registry_header_v2(&hdr64)
            .unwrap()
            .to_vec();
        encode_vote_hash_row_v2(Some([0xaa; 32]), Some([0xbb; 32]), 64, &mut buf64).unwrap();
        assert_eq!(buf64.len() as u64, hdr64.expected_file_bytes().unwrap());
        let dec64 = decode_vote_hash_registry_header_v2(&buf64, Some(800)).unwrap();
        assert_eq!(dec64, hdr64);
        assert_eq!(
            decode_vote_hash_row_v2(&buf64[64..128], 64).unwrap(),
            (Some([0xaa; 32]), Some([0xbb; 32]))
        );
        // Reject present all-zero hash or block_id in 32B mode
        let mut tmp = Vec::new();
        assert!(encode_vote_hash_row_v2(Some([0; 32]), None, 32, &mut tmp).is_err());
        assert!(encode_vote_hash_row_v2(None, Some([1; 32]), 32, &mut tmp).is_err());
    }
}
