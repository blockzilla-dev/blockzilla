//! `BZID01` clean bidirectional `(slot, tx_index) <-> (signature_64B, message_hash_32B)` dataset format.

use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
use tx_index::{MessageHash32, MessageHashAlgo, Signature64};

pub const ID_MAP_MAGIC: &[u8; 8] = b"BZID01\0\0";
pub const ID_MAP_FORMAT_VERSION: u16 = 1;
pub const ID_MAP_HEADER_LEN: usize = 256;
pub const ID_MAP_RECORD_BYTES: usize = 96; // 64B signature + 32B message_hash
pub const ID_MAP_SLOT_ENTRY_BYTES: usize = 24;

pub const HASH_SIDECAR_MAGIC: &[u8; 8] = b"BZMH01\0\0";
pub const HASH_SIDECAR_FORMAT_VERSION: u16 = 1;
pub const HASH_SIDECAR_RECORD_BYTES: usize = 32; // 32B message_hash paired with signatures.bin

const PAGE_BYTES: usize = 4096;
const IO_CHUNK: usize = 64 * 1024;
const STREAM_WRITE_BUF_BYTES: usize = 4 * 1024 * 1024;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdMapRecord {
    pub slot: u32,
    pub tx_index: u16,
    pub signature: Signature64,
    pub message_hash: MessageHash32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdMapSlotEntry {
    pub slot: u64,
    pub first_tx_ordinal: u64,
    pub tx_count: u32,
    pub flags: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdMapMeta {
    pub epoch: u64,
    #[serde(default)]
    pub hash_algo: MessageHashAlgo,
    pub first_slot: u64,
    pub last_slot: u64,
    pub block_count: u64,
    pub tx_count: u64,
    pub slot_table_offset: u64,
    pub records_offset: u64,
    pub file_bytes: u64,
}

struct TempCleanup(PathBuf);
impl Drop for TempCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Streaming atomic writer for `BZID01` identity datasets.
///
/// Blocks MUST be pushed in strictly ascending `slot` order.
pub struct IdMapWriter {
    target_path: PathBuf,
    temp: TempCleanup,
    writer: BufWriter<File>,
    epoch: u64,
    hash_algo: MessageHashAlgo,
    slots: Vec<IdMapSlotEntry>,
    records_hasher: blake3::Hasher,
    tx_count: u64,
    last_slot: Option<u64>,
    /// When `Some`, the temp file already has `[0..records_offset]` reserved so records write in
    /// one pass and `finish()` seeks back to 0 to write the header and slot directory without copying.
    preallocated_records_offset: Option<u64>,
}

impl IdMapWriter {
    pub fn create(path: impl AsRef<Path>, epoch: u64) -> io::Result<Self> {
        Self::create_with_algo(path, epoch, MessageHashAlgo::Blake3)
    }

    pub fn create_with_algo(
        path: impl AsRef<Path>,
        epoch: u64,
        hash_algo: MessageHashAlgo,
    ) -> io::Result<Self> {
        let target_path = path.as_ref().to_path_buf();
        if let Some(parent) = target_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let (temp_path, file) = create_temp_sibling(&target_path)?;
        Ok(Self {
            target_path,
            temp: TempCleanup(temp_path),
            writer: BufWriter::with_capacity(IO_CHUNK, file),
            epoch,
            hash_algo,
            slots: Vec::new(),
            records_hasher: blake3::Hasher::new(),
            tx_count: 0,
            last_slot: None,
            preallocated_records_offset: None,
        })
    }

    /// Create a single-pass writer that pre-reserves header + `expected_blocks` slot directory so
    /// tens of gigabytes of 96-byte records are written only once with zero post-finish copy.
    pub fn create_with_block_count(
        path: impl AsRef<Path>,
        epoch: u64,
        expected_blocks: usize,
    ) -> io::Result<Self> {
        Self::create_with_block_count_and_algo(
            path,
            epoch,
            expected_blocks,
            MessageHashAlgo::Blake3,
        )
    }

    pub fn create_with_block_count_and_algo(
        path: impl AsRef<Path>,
        epoch: u64,
        expected_blocks: usize,
        hash_algo: MessageHashAlgo,
    ) -> io::Result<Self> {
        let target_path = path.as_ref().to_path_buf();
        if let Some(parent) = target_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let (temp_path, mut file) = create_temp_sibling(&target_path)?;
        let slot_table_bytes = (expected_blocks as u64) * (ID_MAP_SLOT_ENTRY_BYTES as u64);
        let raw_end = (ID_MAP_HEADER_LEN as u64) + slot_table_bytes;
        let records_offset = (raw_end + PAGE_BYTES as u64 - 1) & !(PAGE_BYTES as u64 - 1);
        file.seek(SeekFrom::Start(records_offset))?;
        Ok(Self {
            target_path,
            temp: TempCleanup(temp_path),
            writer: BufWriter::with_capacity(STREAM_WRITE_BUF_BYTES, file),
            epoch,
            hash_algo,
            slots: Vec::with_capacity(expected_blocks),
            records_hasher: blake3::Hasher::new(),
            tx_count: 0,
            last_slot: None,
            preallocated_records_offset: Some(records_offset),
        })
    }

    pub fn push_block(
        &mut self,
        slot: u64,
        entries: &[(Signature64, MessageHash32)],
    ) -> io::Result<()> {
        if let Some(prev) = self.last_slot
            && slot <= prev
        {
            return Err(invalid(
                "BZID01 blocks must be in strictly ascending slot order",
            ));
        }
        let tx_count = u32::try_from(entries.len())
            .map_err(|_| invalid("block transaction count exceeds u32::MAX"))?;
        self.slots.push(IdMapSlotEntry {
            slot,
            first_tx_ordinal: self.tx_count,
            tx_count,
            flags: 0,
        });
        for &(sig, msg_hash) in entries {
            self.writer.write_all(&sig)?;
            self.writer.write_all(&msg_hash)?;
            self.records_hasher.update(&sig);
            self.records_hasher.update(&msg_hash);
        }
        self.tx_count += u64::from(tx_count);
        self.last_slot = Some(slot);
        Ok(())
    }

    /// Push an entire block's packed `tx_count * 96` `[sig(64B), msg_hash(32B)]` slice in one write.
    pub fn push_block_packed_96(
        &mut self,
        slot: u64,
        tx_count: u32,
        packed_96: &[u8],
    ) -> io::Result<()> {
        if let Some(prev) = self.last_slot
            && slot <= prev
        {
            return Err(invalid(
                "BZID01 blocks must be in strictly ascending slot order",
            ));
        }
        if packed_96.len() != (tx_count as usize) * ID_MAP_RECORD_BYTES {
            return Err(invalid(
                "packed_96 slice length does not match tx_count * 96",
            ));
        }
        self.slots.push(IdMapSlotEntry {
            slot,
            first_tx_ordinal: self.tx_count,
            tx_count,
            flags: 0,
        });
        self.writer.write_all(packed_96)?;
        self.records_hasher.update(packed_96);
        self.tx_count += u64::from(tx_count);
        self.last_slot = Some(slot);
        Ok(())
    }

    /// Finish writing records, serialize header + slot directory atomically, and rename to target.
    pub fn finish(mut self, sync: bool) -> io::Result<IdMapMeta> {
        self.writer.flush()?;
        let mut temp_file = self.writer.into_inner().map_err(|e| e.into_error())?;

        let block_count = self.slots.len() as u64;
        let slot_table_offset = ID_MAP_HEADER_LEN as u64;
        let slot_table_bytes = block_count * (ID_MAP_SLOT_ENTRY_BYTES as u64);
        let raw_end = slot_table_offset + slot_table_bytes;
        let computed_records_offset = (raw_end + PAGE_BYTES as u64 - 1) & !(PAGE_BYTES as u64 - 1);

        let mut slot_buf = Vec::with_capacity(slot_table_bytes as usize);
        for s in &self.slots {
            slot_buf.extend_from_slice(&s.slot.to_le_bytes());
            slot_buf.extend_from_slice(&s.first_tx_ordinal.to_le_bytes());
            slot_buf.extend_from_slice(&s.tx_count.to_le_bytes());
            slot_buf.extend_from_slice(&s.flags.to_le_bytes());
        }
        let slot_table_hash = *blake3::hash(&slot_buf).as_bytes();
        let records_hash = *self.records_hasher.finalize().as_bytes();

        let first_slot = self.slots.first().map_or(0, |s| s.slot);
        let last_slot = self.slots.last().map_or(0, |s| s.slot);

        let single_pass_fits = self
            .preallocated_records_offset
            .is_some_and(|pre_off| raw_end <= pre_off);
        let records_offset = if single_pass_fits {
            self.preallocated_records_offset.unwrap()
        } else {
            computed_records_offset
        };

        let header = build_header_256(
            ID_MAP_MAGIC,
            ID_MAP_FORMAT_VERSION,
            ID_MAP_RECORD_BYTES as u16,
            self.epoch,
            self.hash_algo,
            first_slot,
            last_slot,
            block_count,
            self.tx_count,
            slot_table_offset,
            records_offset,
            &slot_table_hash,
            &records_hash,
        );

        if single_pass_fits {
            let pad_len = (records_offset - raw_end) as usize;
            temp_file.seek(SeekFrom::Start(0))?;
            {
                let mut head_writer = BufWriter::with_capacity(IO_CHUNK, &mut temp_file);
                head_writer.write_all(&header)?;
                head_writer.write_all(&slot_buf)?;
                write_zero_pad(&mut head_writer, pad_len)?;
                head_writer.flush()?;
            }
            if sync {
                temp_file.sync_all()?;
            }
            drop(temp_file);
            fs::rename(&self.temp.0, &self.target_path)?;
        } else {
            let src_offset = self.preallocated_records_offset.unwrap_or(0);
            drop(temp_file);
            let pad_len = (records_offset - raw_end) as usize;
            let (final_tmp, out_file) = create_temp_sibling(&self.target_path)?;
            {
                let mut out = BufWriter::with_capacity(STREAM_WRITE_BUF_BYTES, out_file);
                out.write_all(&header)?;
                out.write_all(&slot_buf)?;
                write_zero_pad(&mut out, pad_len)?;
                let mut rec_file = File::open(&self.temp.0)?;
                if src_offset > 0 {
                    rec_file.seek(SeekFrom::Start(src_offset))?;
                }
                let mut rec_in = BufReader::with_capacity(STREAM_WRITE_BUF_BYTES, rec_file);
                io::copy(&mut rec_in, &mut out)?;
                out.flush()?;
                if sync {
                    out.get_ref().sync_all()?;
                }
            }
            let _ = fs::remove_file(&self.temp.0);
            fs::rename(&final_tmp, &self.target_path)?;
        }

        let file_bytes = records_offset + self.tx_count * (ID_MAP_RECORD_BYTES as u64);
        Ok(IdMapMeta {
            epoch: self.epoch,
            hash_algo: self.hash_algo,
            first_slot,
            last_slot,
            block_count,
            tx_count: self.tx_count,
            slot_table_offset,
            records_offset,
            file_bytes,
        })
    }
}

/// Compact single-pass writer for `BZMH01` (`32 B/tx` `message_hash` sidecar paired with `signatures.bin`).
pub struct HashSidecarWriter {
    target_path: PathBuf,
    temp: TempCleanup,
    writer: BufWriter<File>,
    epoch: u64,
    hash_algo: MessageHashAlgo,
    slots: Vec<IdMapSlotEntry>,
    records_hasher: blake3::Hasher,
    tx_count: u64,
    last_slot: Option<u64>,
    preallocated_records_offset: u64,
}

impl HashSidecarWriter {
    pub fn create_with_block_count(
        path: impl AsRef<Path>,
        epoch: u64,
        expected_blocks: usize,
    ) -> io::Result<Self> {
        Self::create_with_block_count_and_algo(
            path,
            epoch,
            expected_blocks,
            MessageHashAlgo::Blake3,
        )
    }

    pub fn create_with_block_count_and_algo(
        path: impl AsRef<Path>,
        epoch: u64,
        expected_blocks: usize,
        hash_algo: MessageHashAlgo,
    ) -> io::Result<Self> {
        let target_path = path.as_ref().to_path_buf();
        if let Some(parent) = target_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let (temp_path, mut file) = create_temp_sibling(&target_path)?;
        let slot_table_bytes = (expected_blocks as u64) * (ID_MAP_SLOT_ENTRY_BYTES as u64);
        let raw_end = (ID_MAP_HEADER_LEN as u64) + slot_table_bytes;
        let records_offset = (raw_end + PAGE_BYTES as u64 - 1) & !(PAGE_BYTES as u64 - 1);
        file.seek(SeekFrom::Start(records_offset))?;
        Ok(Self {
            target_path,
            temp: TempCleanup(temp_path),
            writer: BufWriter::with_capacity(STREAM_WRITE_BUF_BYTES, file),
            epoch,
            hash_algo,
            slots: Vec::with_capacity(expected_blocks),
            records_hasher: blake3::Hasher::new(),
            tx_count: 0,
            last_slot: None,
            preallocated_records_offset: records_offset,
        })
    }

    pub fn push_block_packed_32(
        &mut self,
        slot: u64,
        tx_count: u32,
        packed_32: &[u8],
    ) -> io::Result<()> {
        if let Some(prev) = self.last_slot
            && slot <= prev
        {
            return Err(invalid(
                "BZMH01 blocks must be in strictly ascending slot order",
            ));
        }
        if packed_32.len() != (tx_count as usize) * HASH_SIDECAR_RECORD_BYTES {
            return Err(invalid(
                "packed_32 slice length does not match tx_count * 32",
            ));
        }
        self.slots.push(IdMapSlotEntry {
            slot,
            first_tx_ordinal: self.tx_count,
            tx_count,
            flags: 0,
        });
        self.writer.write_all(packed_32)?;
        self.records_hasher.update(packed_32);
        self.tx_count += u64::from(tx_count);
        self.last_slot = Some(slot);
        Ok(())
    }

    pub fn finish(mut self, sync: bool) -> io::Result<IdMapMeta> {
        self.writer.flush()?;
        let mut temp_file = self.writer.into_inner().map_err(|e| e.into_error())?;

        let block_count = self.slots.len() as u64;
        let slot_table_offset = ID_MAP_HEADER_LEN as u64;
        let slot_table_bytes = block_count * (ID_MAP_SLOT_ENTRY_BYTES as u64);
        let raw_end = slot_table_offset + slot_table_bytes;

        let mut slot_buf = Vec::with_capacity(slot_table_bytes as usize);
        for s in &self.slots {
            slot_buf.extend_from_slice(&s.slot.to_le_bytes());
            slot_buf.extend_from_slice(&s.first_tx_ordinal.to_le_bytes());
            slot_buf.extend_from_slice(&s.tx_count.to_le_bytes());
            slot_buf.extend_from_slice(&s.flags.to_le_bytes());
        }
        let slot_table_hash = *blake3::hash(&slot_buf).as_bytes();
        let records_hash = *self.records_hasher.finalize().as_bytes();
        let first_slot = self.slots.first().map_or(0, |s| s.slot);
        let last_slot = self.slots.last().map_or(0, |s| s.slot);

        let fits = raw_end <= self.preallocated_records_offset;
        let records_offset = if fits {
            self.preallocated_records_offset
        } else {
            (raw_end + PAGE_BYTES as u64 - 1) & !(PAGE_BYTES as u64 - 1)
        };
        let header = build_header_256(
            HASH_SIDECAR_MAGIC,
            HASH_SIDECAR_FORMAT_VERSION,
            HASH_SIDECAR_RECORD_BYTES as u16,
            self.epoch,
            self.hash_algo,
            first_slot,
            last_slot,
            block_count,
            self.tx_count,
            slot_table_offset,
            records_offset,
            &slot_table_hash,
            &records_hash,
        );

        let pad_len = (records_offset - raw_end) as usize;
        if fits {
            temp_file.seek(SeekFrom::Start(0))?;
            {
                let mut head_writer = BufWriter::with_capacity(IO_CHUNK, &mut temp_file);
                head_writer.write_all(&header)?;
                head_writer.write_all(&slot_buf)?;
                write_zero_pad(&mut head_writer, pad_len)?;
                head_writer.flush()?;
            }
            if sync {
                temp_file.sync_all()?;
            }
            drop(temp_file);
            fs::rename(&self.temp.0, &self.target_path)?;
        } else {
            drop(temp_file);
            let (final_tmp, out_file) = create_temp_sibling(&self.target_path)?;
            {
                let mut out = BufWriter::with_capacity(STREAM_WRITE_BUF_BYTES, out_file);
                out.write_all(&header)?;
                out.write_all(&slot_buf)?;
                write_zero_pad(&mut out, pad_len)?;
                let mut rec_file = File::open(&self.temp.0)?;
                rec_file.seek(SeekFrom::Start(self.preallocated_records_offset))?;
                let mut rec_in = BufReader::with_capacity(STREAM_WRITE_BUF_BYTES, rec_file);
                io::copy(&mut rec_in, &mut out)?;
                out.flush()?;
                if sync {
                    out.get_ref().sync_all()?;
                }
            }
            let _ = fs::remove_file(&self.temp.0);
            fs::rename(&final_tmp, &self.target_path)?;
        }

        let file_bytes = records_offset + self.tx_count * (HASH_SIDECAR_RECORD_BYTES as u64);
        Ok(IdMapMeta {
            epoch: self.epoch,
            hash_algo: self.hash_algo,
            first_slot,
            last_slot,
            block_count,
            tx_count: self.tx_count,
            slot_table_offset,
            records_offset,
            file_bytes,
        })
    }
}

/// Reader for an immutable `BZMH01` (`32 B/tx` `message_hash`) sidecar dataset.
pub struct HashSidecarReader {
    path: PathBuf,
    file: File,
    meta: IdMapMeta,
    slots: Vec<IdMapSlotEntry>,
}

impl HashSidecarReader {
    pub fn open(path: impl AsRef<Path>, verify_records: bool) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = File::open(&path)?;
        let file_len = file.metadata()?.len();
        if file_len < ID_MAP_HEADER_LEN as u64 {
            return Err(invalid("BZMH01 file shorter than 256-byte header"));
        }
        let mut header = [0u8; ID_MAP_HEADER_LEN];
        read_exact_at(&file, &mut header, 0)?;

        if &header[0..8] != HASH_SIDECAR_MAGIC {
            return Err(invalid("invalid BZMH01 magic"));
        }
        if u16::from_le_bytes(header[8..10].try_into().unwrap()) != HASH_SIDECAR_FORMAT_VERSION {
            return Err(invalid("unsupported BZMH01 version"));
        }
        if u16::from_le_bytes(header[10..12].try_into().unwrap()) as usize != ID_MAP_HEADER_LEN {
            return Err(invalid("invalid BZMH01 header_len"));
        }
        if u16::from_le_bytes(header[12..14].try_into().unwrap()) as usize
            != HASH_SIDECAR_RECORD_BYTES
        {
            return Err(invalid("invalid BZMH01 record_bytes"));
        }
        if u16::from_le_bytes(header[14..16].try_into().unwrap()) as usize
            != ID_MAP_SLOT_ENTRY_BYTES
        {
            return Err(invalid("invalid BZMH01 slot_entry_bytes"));
        }
        if *blake3::hash(&header[..224]).as_bytes() != header[224..256] {
            return Err(invalid("BZMH01 header BLAKE3 mismatch"));
        }

        let epoch = u64::from_le_bytes(header[16..24].try_into().unwrap());
        let first_slot = u64::from_le_bytes(header[24..32].try_into().unwrap());
        let last_slot = u64::from_le_bytes(header[32..40].try_into().unwrap());
        let block_count = u64::from_le_bytes(header[40..48].try_into().unwrap());
        let tx_count = u64::from_le_bytes(header[48..56].try_into().unwrap());
        let slot_table_offset = u64::from_le_bytes(header[56..64].try_into().unwrap());
        let records_offset = u64::from_le_bytes(header[64..72].try_into().unwrap());

        let slot_bytes = (block_count as usize)
            .checked_mul(ID_MAP_SLOT_ENTRY_BYTES)
            .ok_or_else(|| invalid("slot directory size overflow"))?;
        let expected_len = records_offset
            .checked_add(tx_count * (HASH_SIDECAR_RECORD_BYTES as u64))
            .ok_or_else(|| invalid("BZMH01 file length overflow"))?;
        if slot_table_offset != ID_MAP_HEADER_LEN as u64
            || !records_offset.is_multiple_of(PAGE_BYTES as u64)
            || file_len != expected_len
        {
            return Err(invalid("corrupt BZMH01 geometry"));
        }

        let mut slot_buf = vec![0u8; slot_bytes];
        read_exact_at(&file, &mut slot_buf, slot_table_offset)?;
        if *blake3::hash(&slot_buf).as_bytes() != header[72..104] {
            return Err(invalid("BZMH01 slot directory BLAKE3 mismatch"));
        }

        let mut slots = Vec::with_capacity(block_count as usize);
        for chunk in slot_buf.chunks_exact(ID_MAP_SLOT_ENTRY_BYTES) {
            slots.push(IdMapSlotEntry {
                slot: u64::from_le_bytes(chunk[0..8].try_into().unwrap()),
                first_tx_ordinal: u64::from_le_bytes(chunk[8..16].try_into().unwrap()),
                tx_count: u32::from_le_bytes(chunk[16..20].try_into().unwrap()),
                flags: u32::from_le_bytes(chunk[20..24].try_into().unwrap()),
            });
        }

        if verify_records {
            let mut hasher = blake3::Hasher::new();
            let mut chunk = [0u8; IO_CHUNK];
            let mut remaining = tx_count * (HASH_SIDECAR_RECORD_BYTES as u64);
            let mut offset = records_offset;
            while remaining > 0 {
                let take = remaining.min(IO_CHUNK as u64) as usize;
                read_exact_at(&file, &mut chunk[..take], offset)?;
                hasher.update(&chunk[..take]);
                remaining -= take as u64;
                offset += take as u64;
            }
            if hasher.finalize().as_bytes()[..] != header[104..136] {
                return Err(invalid("BZMH01 records BLAKE3 mismatch"));
            }
        }

        let hash_algo = MessageHashAlgo::from_u8(header[136])
            .ok_or_else(|| invalid("unsupported BZMH01 hash_algo code"))?;

        Ok(Self {
            path,
            file,
            meta: IdMapMeta {
                epoch,
                hash_algo,
                first_slot,
                last_slot,
                block_count,
                tx_count,
                slot_table_offset,
                records_offset,
                file_bytes: file_len,
            },
            slots,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn meta(&self) -> IdMapMeta {
        self.meta
    }

    /// O(log B) slot lookup + 1 positioned 32-byte `pread` -> `MessageHash32`.
    pub fn get_at(&self, slot: u32, slot_offset: u16) -> io::Result<Option<MessageHash32>> {
        let Ok(idx) = self
            .slots
            .binary_search_by_key(&u64::from(slot), |s| s.slot)
        else {
            return Ok(None);
        };
        let entry = self.slots[idx];
        if u32::from(slot_offset) >= entry.tx_count {
            return Ok(None);
        }
        let ordinal = entry.first_tx_ordinal + u64::from(slot_offset);
        let offset = self.meta.records_offset + ordinal * (HASH_SIDECAR_RECORD_BYTES as u64);
        let mut buf = [0u8; HASH_SIDECAR_RECORD_BYTES];
        read_exact_at(&self.file, &mut buf, offset)?;
        Ok(Some(buf))
    }
}

#[allow(clippy::too_many_arguments)]
fn build_header_256(
    magic: &[u8; 8],
    version: u16,
    record_bytes: u16,
    epoch: u64,
    hash_algo: MessageHashAlgo,
    first_slot: u64,
    last_slot: u64,
    block_count: u64,
    tx_count: u64,
    slot_table_offset: u64,
    records_offset: u64,
    slot_table_hash: &[u8; 32],
    records_hash: &[u8; 32],
) -> [u8; ID_MAP_HEADER_LEN] {
    let mut header = [0u8; ID_MAP_HEADER_LEN];
    header[0..8].copy_from_slice(magic);
    header[8..10].copy_from_slice(&version.to_le_bytes());
    header[10..12].copy_from_slice(&(ID_MAP_HEADER_LEN as u16).to_le_bytes());
    header[12..14].copy_from_slice(&record_bytes.to_le_bytes());
    header[14..16].copy_from_slice(&(ID_MAP_SLOT_ENTRY_BYTES as u16).to_le_bytes());
    header[16..24].copy_from_slice(&epoch.to_le_bytes());
    header[24..32].copy_from_slice(&first_slot.to_le_bytes());
    header[32..40].copy_from_slice(&last_slot.to_le_bytes());
    header[40..48].copy_from_slice(&block_count.to_le_bytes());
    header[48..56].copy_from_slice(&tx_count.to_le_bytes());
    header[56..64].copy_from_slice(&slot_table_offset.to_le_bytes());
    header[64..72].copy_from_slice(&records_offset.to_le_bytes());
    header[72..104].copy_from_slice(slot_table_hash);
    header[104..136].copy_from_slice(records_hash);
    header[136] = hash_algo.to_u8();
    let header_hash = *blake3::hash(&header[..224]).as_bytes();
    header[224..256].copy_from_slice(&header_hash);
    header
}

fn write_zero_pad<W: Write>(writer: &mut W, mut pad_len: usize) -> io::Result<()> {
    let zeroes = [0u8; PAGE_BYTES];
    while pad_len > 0 {
        let take = pad_len.min(PAGE_BYTES);
        writer.write_all(&zeroes[..take])?;
        pad_len -= take;
    }
    Ok(())
}

/// Reader for an immutable `BZID01` identity dataset.
///
/// Keeps ONLY the 24 B/block slot directory in RAM; 96-byte `(signature, message_hash)` records
/// stay on SSD and are served via single `pread` calls.
pub struct IdMapReader {
    path: PathBuf,
    file: File,
    meta: IdMapMeta,
    slots: Vec<IdMapSlotEntry>,
}

impl IdMapReader {
    pub fn open(path: impl AsRef<Path>, verify_records: bool) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = File::open(&path)?;
        let file_len = file.metadata()?.len();
        if file_len < ID_MAP_HEADER_LEN as u64 {
            return Err(invalid("BZID01 file shorter than 256-byte header"));
        }
        let mut header = [0u8; ID_MAP_HEADER_LEN];
        read_exact_at(&file, &mut header, 0)?;

        if &header[0..8] != ID_MAP_MAGIC {
            return Err(invalid("invalid BZID01 magic"));
        }
        if u16::from_le_bytes(header[8..10].try_into().unwrap()) != ID_MAP_FORMAT_VERSION {
            return Err(invalid("unsupported BZID01 version"));
        }
        if u16::from_le_bytes(header[10..12].try_into().unwrap()) as usize != ID_MAP_HEADER_LEN {
            return Err(invalid("invalid BZID01 header_len"));
        }
        if u16::from_le_bytes(header[12..14].try_into().unwrap()) as usize != ID_MAP_RECORD_BYTES {
            return Err(invalid("invalid BZID01 record_bytes"));
        }
        if u16::from_le_bytes(header[14..16].try_into().unwrap()) as usize
            != ID_MAP_SLOT_ENTRY_BYTES
        {
            return Err(invalid("invalid BZID01 slot_entry_bytes"));
        }
        if *blake3::hash(&header[..224]).as_bytes() != header[224..256] {
            return Err(invalid("BZID01 header BLAKE3 mismatch"));
        }

        let epoch = u64::from_le_bytes(header[16..24].try_into().unwrap());
        let first_slot = u64::from_le_bytes(header[24..32].try_into().unwrap());
        let last_slot = u64::from_le_bytes(header[32..40].try_into().unwrap());
        let block_count = u64::from_le_bytes(header[40..48].try_into().unwrap());
        let tx_count = u64::from_le_bytes(header[48..56].try_into().unwrap());
        let slot_table_offset = u64::from_le_bytes(header[56..64].try_into().unwrap());
        let records_offset = u64::from_le_bytes(header[64..72].try_into().unwrap());

        let slot_bytes = (block_count as usize)
            .checked_mul(ID_MAP_SLOT_ENTRY_BYTES)
            .ok_or_else(|| invalid("slot directory size overflow"))?;
        let expected_len = records_offset
            .checked_add(tx_count * (ID_MAP_RECORD_BYTES as u64))
            .ok_or_else(|| invalid("BZID01 file length overflow"))?;
        if slot_table_offset != ID_MAP_HEADER_LEN as u64
            || !records_offset.is_multiple_of(PAGE_BYTES as u64)
            || file_len != expected_len
        {
            return Err(invalid("corrupt BZID01 geometry"));
        }

        let mut slot_buf = vec![0u8; slot_bytes];
        read_exact_at(&file, &mut slot_buf, slot_table_offset)?;
        if *blake3::hash(&slot_buf).as_bytes() != header[72..104] {
            return Err(invalid("BZID01 slot directory BLAKE3 mismatch"));
        }

        let mut slots = Vec::with_capacity(block_count as usize);
        for chunk in slot_buf.chunks_exact(ID_MAP_SLOT_ENTRY_BYTES) {
            slots.push(IdMapSlotEntry {
                slot: u64::from_le_bytes(chunk[0..8].try_into().unwrap()),
                first_tx_ordinal: u64::from_le_bytes(chunk[8..16].try_into().unwrap()),
                tx_count: u32::from_le_bytes(chunk[16..20].try_into().unwrap()),
                flags: u32::from_le_bytes(chunk[20..24].try_into().unwrap()),
            });
        }

        if verify_records {
            let mut hasher = blake3::Hasher::new();
            let mut chunk = [0u8; IO_CHUNK];
            let mut remaining = tx_count * (ID_MAP_RECORD_BYTES as u64);
            let mut offset = records_offset;
            while remaining > 0 {
                let take = remaining.min(IO_CHUNK as u64) as usize;
                read_exact_at(&file, &mut chunk[..take], offset)?;
                hasher.update(&chunk[..take]);
                remaining -= take as u64;
                offset += take as u64;
            }
            if hasher.finalize().as_bytes()[..] != header[104..136] {
                return Err(invalid("BZID01 records BLAKE3 mismatch"));
            }
        }

        let hash_algo = MessageHashAlgo::from_u8(header[136])
            .ok_or_else(|| invalid("unsupported BZID01 hash_algo code"))?;

        Ok(Self {
            path,
            file,
            meta: IdMapMeta {
                epoch,
                hash_algo,
                first_slot,
                last_slot,
                block_count,
                tx_count,
                slot_table_offset,
                records_offset,
                file_bytes: file_len,
            },
            slots,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn meta(&self) -> IdMapMeta {
        self.meta
    }

    pub fn slots(&self) -> &[IdMapSlotEntry] {
        &self.slots
    }

    /// O(log B) slot lookup + 1 positioned 96-byte `pread` -> `(Signature64, MessageHash32)`.
    pub fn get_at(
        &self,
        slot: u32,
        tx_index: u16,
    ) -> io::Result<Option<(Signature64, MessageHash32)>> {
        let Ok(idx) = self
            .slots
            .binary_search_by_key(&u64::from(slot), |s| s.slot)
        else {
            return Ok(None);
        };
        let entry = self.slots[idx];
        if u32::from(tx_index) >= entry.tx_count {
            return Ok(None);
        }
        let ordinal = entry.first_tx_ordinal + u64::from(tx_index);
        let offset = self.meta.records_offset + ordinal * (ID_MAP_RECORD_BYTES as u64);
        let mut buf = [0u8; ID_MAP_RECORD_BYTES];
        read_exact_at(&self.file, &mut buf, offset)?;
        let mut sig = [0u8; 64];
        let mut msg = [0u8; 32];
        sig.copy_from_slice(&buf[0..64]);
        msg.copy_from_slice(&buf[64..96]);
        Ok(Some((sig, msg)))
    }

    pub fn resolve_signature_for_message_hash(
        &self,
        slot: u32,
        tx_index: u16,
        expected_msg_hash: &MessageHash32,
    ) -> io::Result<Option<Signature64>> {
        let Some((sig, msg)) = self.get_at(slot, tx_index)? else {
            return Ok(None);
        };
        if &msg == expected_msg_hash {
            Ok(Some(sig))
        } else {
            Ok(None)
        }
    }

    pub fn resolve_message_hash_for_signature(
        &self,
        slot: u32,
        tx_index: u16,
        expected_sig: &Signature64,
    ) -> io::Result<Option<MessageHash32>> {
        let Some((sig, msg)) = self.get_at(slot, tx_index)? else {
            return Ok(None);
        };
        if &sig == expected_sig {
            Ok(Some(msg))
        } else {
            Ok(None)
        }
    }

    /// Stream every record sequentially via [`IdMapReader::records`] iterator.
    pub fn stream_records(
        &self,
        mut visitor: impl FnMut(IdMapRecord) -> io::Result<()>,
    ) -> io::Result<()> {
        for rec in self.records()? {
            visitor(rec?)?;
        }
        Ok(())
    }

    /// Return a streaming, chunk-buffered iterator over every `(slot, tx_index, signature, message_hash)` record.
    pub fn records(&self) -> io::Result<IdMapRecordIter> {
        let mut f = File::open(&self.path)?;
        f.seek(SeekFrom::Start(self.meta.records_offset))?;
        let chunk_cap = (IO_CHUNK / ID_MAP_RECORD_BYTES) * ID_MAP_RECORD_BYTES;
        Ok(IdMapRecordIter {
            reader: BufReader::with_capacity(chunk_cap, f),
            slots: self.slots.clone(),
            slot_idx: 0,
            tx_in_slot: 0,
        })
    }
}

/// Chunk-buffered streaming iterator yielding [`IdMapRecord`] items in ascending `(slot, tx_index)` order.
pub struct IdMapRecordIter {
    reader: BufReader<File>,
    slots: Vec<IdMapSlotEntry>,
    slot_idx: usize,
    tx_in_slot: u32,
}

impl Iterator for IdMapRecordIter {
    type Item = io::Result<IdMapRecord>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.slot_idx < self.slots.len()
            && self.tx_in_slot >= self.slots[self.slot_idx].tx_count
        {
            self.slot_idx += 1;
            self.tx_in_slot = 0;
        }
        if self.slot_idx >= self.slots.len() {
            return None;
        }
        let s = self.slots[self.slot_idx];
        let slot_u32 = match u32::try_from(s.slot) {
            Ok(v) => v,
            Err(_) => return Some(Err(invalid("slot exceeds u32::MAX during record iter"))),
        };
        let tx_index = match u16::try_from(self.tx_in_slot) {
            Ok(v) => v,
            Err(_) => return Some(Err(invalid("tx_index exceeds u16::MAX"))),
        };
        self.tx_in_slot += 1;

        let mut buf = [0u8; ID_MAP_RECORD_BYTES];
        if let Err(err) = self.reader.read_exact(&mut buf) {
            self.slot_idx = self.slots.len();
            return Some(Err(err));
        }
        let mut sig = [0u8; 64];
        let mut msg = [0u8; 32];
        sig.copy_from_slice(&buf[0..64]);
        msg.copy_from_slice(&buf[64..96]);
        Some(Ok(IdMapRecord {
            slot: slot_u32,
            tx_index,
            signature: sig,
            message_hash: msg,
        }))
    }
}

/// Multi-file catalog of `BZID01` identity maps routed by `(slot, tx_index)`.
#[derive(Default)]
pub struct IdMapCatalog {
    readers: Vec<IdMapReader>,
}

impl IdMapCatalog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, reader: IdMapReader) {
        self.readers.push(reader);
        self.readers.sort_by_key(|r| r.meta().first_slot);
    }

    pub fn len(&self) -> usize {
        self.readers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.readers.is_empty()
    }

    pub fn total_txs(&self) -> u64 {
        self.readers.iter().map(|r| r.meta().tx_count).sum()
    }

    pub fn hash_algo(&self) -> Option<MessageHashAlgo> {
        self.readers.first().map(|r| r.meta().hash_algo)
    }

    pub fn resolve_signature_for_message_hash(
        &self,
        slot: u32,
        tx_index: u16,
        expected_msg_hash: &MessageHash32,
    ) -> io::Result<Option<Signature64>> {
        let slot64 = u64::from(slot);
        for reader in &self.readers {
            let meta = reader.meta();
            if slot64 < meta.first_slot || slot64 > meta.last_slot {
                continue;
            }
            if let Some(sig) =
                reader.resolve_signature_for_message_hash(slot, tx_index, expected_msg_hash)?
            {
                return Ok(Some(sig));
            }
        }
        Ok(None)
    }

    pub fn resolve_message_hash_for_signature(
        &self,
        slot: u32,
        tx_index: u16,
        expected_sig: &Signature64,
    ) -> io::Result<Option<MessageHash32>> {
        let slot64 = u64::from(slot);
        for reader in &self.readers {
            let meta = reader.meta();
            if slot64 < meta.first_slot || slot64 > meta.last_slot {
                continue;
            }
            if let Some(msg) =
                reader.resolve_message_hash_for_signature(slot, tx_index, expected_sig)?
            {
                return Ok(Some(msg));
            }
        }
        Ok(None)
    }
}

pub fn export_jsonl(reader: &IdMapReader, mut writer: impl Write) -> io::Result<u64> {
    let mut written = 0u64;
    let mut sig_buf = [0u8; five8::BASE58_ENCODED_64_MAX_LEN];
    let mut mh_buf = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
    for rec in reader.records()? {
        let rec = rec?;
        let sig_len = five8::encode_64(&rec.signature, &mut sig_buf) as usize;
        let mh_len = five8::encode_32(&rec.message_hash, &mut mh_buf) as usize;
        let sig_str = std::str::from_utf8(&sig_buf[..sig_len]).expect("base58 is ASCII");
        let mh_str = std::str::from_utf8(&mh_buf[..mh_len]).expect("base58 is ASCII");
        writeln!(
            writer,
            "{{\"slot\":{},\"tx_index\":{},\"signature\":\"{}\",\"message_hash\":\"{}\"}}",
            rec.slot, rec.tx_index, sig_str, mh_str
        )?;
        written += 1;
    }
    writer.flush()?;
    Ok(written)
}

pub fn export_csv(reader: &IdMapReader, mut writer: impl Write) -> io::Result<u64> {
    writeln!(writer, "slot,tx_index,signature,message_hash")?;
    let mut written = 0u64;
    let mut sig_buf = [0u8; five8::BASE58_ENCODED_64_MAX_LEN];
    let mut mh_buf = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
    for rec in reader.records()? {
        let rec = rec?;
        let sig_len = five8::encode_64(&rec.signature, &mut sig_buf) as usize;
        let mh_len = five8::encode_32(&rec.message_hash, &mut mh_buf) as usize;
        let sig_str = std::str::from_utf8(&sig_buf[..sig_len]).expect("base58 is ASCII");
        let mh_str = std::str::from_utf8(&mh_buf[..mh_len]).expect("base58 is ASCII");
        writeln!(
            writer,
            "{},{},{},{}",
            rec.slot, rec.tx_index, sig_str, mh_str
        )?;
        written += 1;
    }
    writer.flush()?;
    Ok(written)
}

fn create_temp_sibling(target: &Path) -> io::Result<(PathBuf, File)> {
    let name = target
        .file_name()
        .ok_or_else(|| invalid("target path has no file name"))?;
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    for _ in 0..100 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(
            ".{}.tmp-{}-{}",
            name.to_string_lossy(),
            std::process::id(),
            seq
        ));
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => return Ok((path, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not create temp file",
    ))
}

#[cfg(unix)]
fn read_exact_at(file: &File, bytes: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(bytes, offset)
}

#[cfg(windows)]
fn read_exact_at(file: &File, mut bytes: &mut [u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !bytes.is_empty() {
        let n = file.seek_read(bytes, offset)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF in BZID01 read",
            ));
        }
        offset += n as u64;
        bytes = &mut bytes[n..];
    }
    Ok(())
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_pass_id_map_and_hash_sidecar_roundtrip() {
        let dir = std::env::temp_dir().join(format!("bz-format-sp-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let id_path = dir.join("test.bzid");
        let mh_path = dir.join("test.bzmh");

        let s0 = [0x11u8; 64];
        let h0 = [0x22u8; 32];
        let s1 = [0x33u8; 64];
        let h1 = [0x44u8; 32];

        let mut id_w = IdMapWriter::create_with_block_count(&id_path, 900, 2).unwrap();
        let mut packed_96 = Vec::new();
        packed_96.extend_from_slice(&s0);
        packed_96.extend_from_slice(&h0);
        id_w.push_block_packed_96(100, 1, &packed_96).unwrap();
        packed_96.clear();
        packed_96.extend_from_slice(&s1);
        packed_96.extend_from_slice(&h1);
        id_w.push_block_packed_96(101, 1, &packed_96).unwrap();
        let meta_id = id_w.finish(false).unwrap();
        assert_eq!(meta_id.block_count, 2);
        assert_eq!(meta_id.tx_count, 2);

        let id_r = IdMapReader::open(&id_path, true).unwrap();
        assert_eq!(id_r.get_at(100, 0).unwrap(), Some((s0, h0)));
        assert_eq!(id_r.get_at(101, 0).unwrap(), Some((s1, h1)));

        let mut mh_w = HashSidecarWriter::create_with_block_count(&mh_path, 900, 2).unwrap();
        mh_w.push_block_packed_32(100, 1, &h0).unwrap();
        mh_w.push_block_packed_32(101, 1, &h1).unwrap();
        let meta_mh = mh_w.finish(false).unwrap();
        assert_eq!(meta_mh.tx_count, 2);

        let mh_r = HashSidecarReader::open(&mh_path, true).unwrap();
        assert_eq!(mh_r.get_at(100, 0).unwrap(), Some(h0));
        assert_eq!(mh_r.get_at(101, 0).unwrap(), Some(h1));

        let _ = fs::remove_dir_all(&dir);
    }
}
