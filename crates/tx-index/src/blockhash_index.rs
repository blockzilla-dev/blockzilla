//! Compact 2-tier sorted interpolation index (`BZBH01`) mapping Solana `blockhash -> (slot, last_valid_slot)`.
//!
//! Enables O(1) (`< 50 µs`) `recentBlockhash` resolution and exact `MAX_PROCESSING_AGE = 150`
//! finalized-block expiry proofs in `getTransactionStatus` / `getMessageStatus`, accounting for
//! real skipped slots across all archived mainnet history.

use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    fs::{self, File},
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    sync::{
        RwLock,
        atomic::{AtomicU64, Ordering},
    },
};
use tx_locator_wire::{
    RECENT_BLOCKHASH_WINDOW, RecentBlockhashCheck, RecentBlockhashesV1, WIRE_VERSION_V1,
};

pub const BZBH01_MAGIC: &[u8; 8] = b"BZBH01\0\0";
pub const BZBH01_VERSION: u16 = 1;
pub const BZBH01_HEADER_LEN: usize = 64;
pub const BZBH01_PAGE_BYTES: usize = 4096;
/// Standard Solana transaction lifetime in finalized blocks (`MAX_PROCESSING_AGE`).
pub const SOLANA_MAX_PROCESSING_AGE_BLOCKS: u64 = 150;
pub const BZBH01_DEFAULT_ANCHOR_BITS: u8 = 20;
const SPILL_PARTITIONS: usize = 256;
const SPILL_RECORD_BYTES: usize = 44; // 32B blockhash + 8B slot + 4B expiry_slot_delta

/// One finalized blockhash record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockhashLocation {
    /// Slot where this blockhash was produced.
    pub slot: u64,
    /// Exact slot of the finalized block `max_processing_age_blocks` (`150`) blocks later,
    /// or `None` if this blockhash is still within the live active window near the tip.
    pub last_valid_slot: Option<u64>,
    /// Highest finalized slot known to the catalog at query time.
    pub tip_finalized_slot: u64,
    /// `true` iff `last_valid_slot` is known and `tip_finalized_slot >= last_valid_slot`
    /// (definitive proof that a non-nonce transaction signed with this blockhash has expired).
    pub expired: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockhashIndexMeta {
    pub format_version: u16,
    pub anchor_bits: u8,
    pub strip_bytes: u8,
    pub record_bytes: u32,
    pub entries: u64,
    pub records_offset: u64,
    pub min_slot: u64,
    pub tip_finalized_slot: u64,
    pub max_processing_age_blocks: u64,
    pub file_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockhashIndexStats {
    pub persistent: Option<BlockhashIndexMeta>,
    pub overlay_entries: usize,
    pub tip_finalized_slot: u64,
}

#[inline]
fn top_bits(hash: &[u8; 32], bits: u8) -> usize {
    debug_assert!((8..=24).contains(&bits));
    let w = ((hash[0] as u32) << 16) | ((hash[1] as u32) << 8) | (hash[2] as u32);
    (w >> (24 - bits)) as usize
}

#[inline]
fn strip_bytes_for_anchor_bits(anchor_bits: u8) -> u8 {
    if anchor_bits >= 16 { 2 } else { 1 }
}

/// Low-RAM external-bucketed builder for a single immutable `BZBH01` file (`< 200 MB` RAM for 460M+ blocks).
///
/// Feed finalized blocks in strictly ascending chronological slot order via [`push_block`].
/// Automatically tracks a `max_processing_age_blocks + 1` sliding window so every block gets
/// its exact `last_valid_slot` accounting for real skipped slots across epoch boundaries.
pub struct Bzbh01Builder {
    out_path: PathBuf,
    spill_dir: PathBuf,
    anchor_bits: u8,
    max_processing_age_blocks: usize,
    window: VecDeque<([u8; 32], u64)>,
    writers: Vec<BufWriter<File>>,
    counts: [u64; SPILL_PARTITIONS],
    total_pushed: u64,
    min_slot: Option<u64>,
    max_slot: u64,
    finished: bool,
}

impl Bzbh01Builder {
    pub fn create(
        out_path: impl AsRef<Path>,
        spill_dir: impl AsRef<Path>,
        anchor_bits: u8,
    ) -> io::Result<Self> {
        Self::create_with_age(
            out_path,
            spill_dir,
            anchor_bits,
            SOLANA_MAX_PROCESSING_AGE_BLOCKS as usize,
        )
    }

    pub fn create_with_age(
        out_path: impl AsRef<Path>,
        spill_dir: impl AsRef<Path>,
        anchor_bits: u8,
        max_processing_age_blocks: usize,
    ) -> io::Result<Self> {
        if !(8..=24).contains(&anchor_bits) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("anchor_bits {anchor_bits} must be in 8..=24"),
            ));
        }
        let out_path = out_path.as_ref().to_path_buf();
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let spill_dir = spill_dir.as_ref().to_path_buf();
        fs::create_dir_all(&spill_dir)?;

        let mut writers = Vec::with_capacity(SPILL_PARTITIONS);
        for p in 0..SPILL_PARTITIONS {
            let part_path = spill_dir.join(format!("bh-part-{p:03}.tmp"));
            let file = File::create(&part_path)?;
            writers.push(BufWriter::with_capacity(32 * 1024, file));
        }

        Ok(Self {
            out_path,
            spill_dir,
            anchor_bits,
            max_processing_age_blocks,
            window: VecDeque::with_capacity(max_processing_age_blocks + 2),
            writers,
            counts: [0u64; SPILL_PARTITIONS],
            total_pushed: 0,
            min_slot: None,
            max_slot: 0,
            finished: false,
        })
    }

    /// Push one finalized block in ascending chronological slot order.
    pub fn push_block(&mut self, slot: u64, blockhash: [u8; 32]) -> io::Result<()> {
        if self.total_pushed > 0 && slot < self.max_slot {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "BZBH01 builder requires ascending slots: got {slot} after {}",
                    self.max_slot
                ),
            ));
        }
        if self.min_slot.is_none() {
            self.min_slot = Some(slot);
        }
        self.max_slot = slot;
        self.total_pushed += 1;

        self.window.push_back((blockhash, slot));
        if self.window.len() > self.max_processing_age_blocks {
            let (old_bh, old_slot) = self.window.pop_front().unwrap();
            let delta = slot.saturating_sub(old_slot).clamp(1, u32::MAX as u64) as u32;
            self.spill_record(&old_bh, old_slot, delta)?;
        }
        Ok(())
    }

    #[inline]
    fn spill_record(
        &mut self,
        blockhash: &[u8; 32],
        slot: u64,
        expiry_delta: u32,
    ) -> io::Result<()> {
        let p = blockhash[0] as usize;
        let mut rec = [0u8; SPILL_RECORD_BYTES];
        rec[0..32].copy_from_slice(blockhash);
        rec[32..40].copy_from_slice(&slot.to_le_bytes());
        rec[40..44].copy_from_slice(&expiry_delta.to_le_bytes());
        self.writers[p].write_all(&rec)?;
        self.counts[p] += 1;
        Ok(())
    }

    /// Flush remaining tip blocks (marked with `expiry_delta = 0`, still active), sort each
    /// 256-way bucket sequentially in RAM, and emit the single immutable `BZBH01` index file.
    pub fn finish(mut self, sync: bool) -> io::Result<BlockhashIndexMeta> {
        while let Some((bh, slot)) = self.window.pop_front() {
            self.spill_record(&bh, slot, 0)?;
        }
        for w in &mut self.writers {
            w.flush()?;
        }
        self.writers.clear();

        let strip_bytes = strip_bytes_for_anchor_bits(self.anchor_bits);
        let tail_len = 32usize - (strip_bytes as usize);
        let record_bytes = tail_len + 8 + 4;
        let num_anchors = 1usize << self.anchor_bits;
        let anchors_bytes = ((num_anchors + 1) * 8) as u64;
        let raw_end = (BZBH01_HEADER_LEN as u64) + anchors_bytes;
        let records_offset =
            (raw_end + (BZBH01_PAGE_BYTES as u64) - 1) & !((BZBH01_PAGE_BYTES as u64) - 1);

        let tmp_out = self.out_path.with_extension("bzbh01.tmp");
        let mut out_file = File::create(&tmp_out)?;
        // Reserve header + anchor table + page padding up front.
        out_file.seek(SeekFrom::Start(records_offset))?;

        let mut anchors = vec![0u64; num_anchors + 1];
        let mut out_writer = BufWriter::with_capacity(4 << 20, out_file);
        let mut total_written = 0u64;
        let mut cur_bucket = 0usize;

        let mut part_records: Vec<([u8; 32], u64, u32)> = Vec::new();
        let mut rec_buf = [0u8; 44];

        for p in 0..SPILL_PARTITIONS {
            let part_path = self.spill_dir.join(format!("bh-part-{p:03}.tmp"));
            let count = self.counts[p] as usize;
            if count > 0 {
                part_records.clear();
                part_records.reserve(count.saturating_sub(part_records.capacity()));
                {
                    let f = File::open(&part_path)?;
                    let mut r = BufReader::with_capacity(1 << 20, f);
                    for _ in 0..count {
                        r.read_exact(&mut rec_buf)?;
                        let mut bh = [0u8; 32];
                        bh.copy_from_slice(&rec_buf[0..32]);
                        let slot = u64::from_le_bytes(rec_buf[32..40].try_into().unwrap());
                        let delta = u32::from_le_bytes(rec_buf[40..44].try_into().unwrap());
                        part_records.push((bh, slot, delta));
                    }
                }
                part_records.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                // Deduplicate exact identical (blockhash, slot) if any
                part_records.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);

                for &(bh, slot, delta) in &part_records {
                    let b = top_bits(&bh, self.anchor_bits);
                    while cur_bucket <= b {
                        anchors[cur_bucket] = total_written;
                        cur_bucket += 1;
                    }
                    out_writer.write_all(&bh[strip_bytes as usize..32])?;
                    out_writer.write_all(&slot.to_le_bytes())?;
                    out_writer.write_all(&delta.to_le_bytes())?;
                    total_written += 1;
                }
            }
            let _ = fs::remove_file(&part_path);
        }
        while cur_bucket <= num_anchors {
            anchors[cur_bucket] = total_written;
            cur_bucket += 1;
        }
        out_writer.flush()?;
        let mut out_file = out_writer.into_inner().map_err(|e| e.into_error())?;

        let min_slot = self.min_slot.unwrap_or(0);
        let tip_slot = self.max_slot;
        let file_bytes = records_offset + total_written * (record_bytes as u64);

        let mut header = [0u8; BZBH01_HEADER_LEN];
        header[0..8].copy_from_slice(BZBH01_MAGIC);
        header[8..10].copy_from_slice(&BZBH01_VERSION.to_le_bytes());
        header[10] = self.anchor_bits;
        header[11] = strip_bytes;
        header[12..16].copy_from_slice(&(record_bytes as u32).to_le_bytes());
        header[16..24].copy_from_slice(&total_written.to_le_bytes());
        header[24..32].copy_from_slice(&records_offset.to_le_bytes());
        header[32..40].copy_from_slice(&min_slot.to_le_bytes());
        header[40..48].copy_from_slice(&tip_slot.to_le_bytes());
        header[48..56].copy_from_slice(&(self.max_processing_age_blocks as u64).to_le_bytes());

        out_file.seek(SeekFrom::Start(0))?;
        out_file.write_all(&header)?;
        let mut anchor_bytes_buf = Vec::with_capacity(anchors.len() * 8);
        for &a in &anchors {
            anchor_bytes_buf.extend_from_slice(&a.to_le_bytes());
        }
        out_file.write_all(&anchor_bytes_buf)?;
        if sync {
            out_file.sync_all()?;
        }
        drop(out_file);

        fs::rename(&tmp_out, &self.out_path)?;
        let _ = fs::remove_dir(&self.spill_dir);
        self.finished = true;

        Ok(BlockhashIndexMeta {
            format_version: BZBH01_VERSION,
            anchor_bits: self.anchor_bits,
            strip_bytes,
            record_bytes: record_bytes as u32,
            entries: total_written,
            records_offset,
            min_slot,
            tip_finalized_slot: tip_slot,
            max_processing_age_blocks: self.max_processing_age_blocks as u64,
            file_bytes,
        })
    }
}

impl Drop for Bzbh01Builder {
    fn drop(&mut self) {
        if !self.finished {
            self.writers.clear();
            for p in 0..SPILL_PARTITIONS {
                let _ = fs::remove_file(self.spill_dir.join(format!("bh-part-{p:03}.tmp")));
            }
        }
    }
}

/// Lock-free concurrent `pread` reader for an immutable `BZBH01` file.
pub struct BlockhashIndexReader {
    file: File,
    meta: BlockhashIndexMeta,
    anchors: Vec<u64>,
}

impl BlockhashIndexReader {
    /// Open either a `.bzbh01` file directly or a directory containing `blockhashes.bzbh01`.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let p = path.as_ref();
        let file_path = if p.is_dir() {
            p.join("blockhashes.bzbh01")
        } else {
            p.to_path_buf()
        };
        let file = File::open(&file_path)?;
        let file_bytes = file.metadata()?.len();
        if file_bytes < BZBH01_HEADER_LEN as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} truncated BZBH01 header", file_path.display()),
            ));
        }
        let mut header = [0u8; BZBH01_HEADER_LEN];
        file.read_exact_at(&mut header, 0)?;
        if &header[0..8] != BZBH01_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} invalid BZBH01 magic", file_path.display()),
            ));
        }
        let format_version = u16::from_le_bytes(header[8..10].try_into().unwrap());
        if format_version != BZBH01_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported BZBH01 version {format_version}"),
            ));
        }
        let anchor_bits = header[10];
        let strip_bytes = header[11];
        let record_bytes = u32::from_le_bytes(header[12..16].try_into().unwrap());
        let entries = u64::from_le_bytes(header[16..24].try_into().unwrap());
        let records_offset = u64::from_le_bytes(header[24..32].try_into().unwrap());
        let min_slot = u64::from_le_bytes(header[32..40].try_into().unwrap());
        let tip_finalized_slot = u64::from_le_bytes(header[40..48].try_into().unwrap());
        let max_processing_age_blocks = u64::from_le_bytes(header[48..56].try_into().unwrap());

        if !(8..=24).contains(&anchor_bits) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid BZBH01 anchor_bits {anchor_bits}"),
            ));
        }
        let expected_rec = (32u32.saturating_sub(u32::from(strip_bytes))) + 8 + 4;
        if record_bytes != expected_rec {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("BZBH01 record_bytes {record_bytes} != expected {expected_rec}"),
            ));
        }
        let expected_file_bytes = records_offset
            .checked_add(entries.saturating_mul(u64::from(record_bytes)))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "file size overflow"))?;
        if file_bytes != expected_file_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{} length {file_bytes} != expected {expected_file_bytes}",
                    file_path.display()
                ),
            ));
        }

        let num_anchors = (1usize << anchor_bits) + 1;
        let mut raw_anchors = vec![0u8; num_anchors * 8];
        file.read_exact_at(&mut raw_anchors, BZBH01_HEADER_LEN as u64)?;
        let mut anchors = Vec::with_capacity(num_anchors);
        for chunk in raw_anchors.chunks_exact(8) {
            anchors.push(u64::from_le_bytes(chunk.try_into().unwrap()));
        }

        Ok(Self {
            file,
            meta: BlockhashIndexMeta {
                format_version,
                anchor_bits,
                strip_bytes,
                record_bytes,
                entries,
                records_offset,
                min_slot,
                tip_finalized_slot,
                max_processing_age_blocks,
                file_bytes,
            },
            anchors,
        })
    }

    pub fn meta(&self) -> &BlockhashIndexMeta {
        &self.meta
    }

    /// Look up one `blockhash` in a single `pread` (for normal buckets) + binary search.
    pub fn lookup(&self, blockhash: &[u8; 32]) -> io::Result<Option<(u64, Option<u64>)>> {
        if self.meta.entries == 0 {
            return Ok(None);
        }
        let b = top_bits(blockhash, self.meta.anchor_bits);
        let lo = self.anchors[b];
        let hi = self.anchors[b + 1];
        if lo >= hi {
            return Ok(None);
        }
        let strip = self.meta.strip_bytes as usize;
        let tail_len = 32 - strip;
        let rec_bytes = self.meta.record_bytes as usize;
        let target_tail = &blockhash[strip..32];

        let count = (hi - lo) as usize;
        // Fast single-pread path for buckets <= 4096 entries (~172 KB max; avg ~18 KB at 20-bit anchors)
        if count <= 4096 {
            let mut buf = vec![0u8; count * rec_bytes];
            let byte_off = self.meta.records_offset + lo * (rec_bytes as u64);
            self.file.read_exact_at(&mut buf, byte_off)?;
            let mut left = 0usize;
            let mut right = count;
            while left < right {
                let mid = left + (right - left) / 2;
                let off = mid * rec_bytes;
                let rec_tail = &buf[off..off + tail_len];
                match rec_tail.cmp(target_tail) {
                    std::cmp::Ordering::Less => left = mid + 1,
                    std::cmp::Ordering::Greater => right = mid,
                    std::cmp::Ordering::Equal => {
                        let slot = u64::from_le_bytes(
                            buf[off + tail_len..off + tail_len + 8].try_into().unwrap(),
                        );
                        let delta = u32::from_le_bytes(
                            buf[off + tail_len + 8..off + tail_len + 12]
                                .try_into()
                                .unwrap(),
                        );
                        let last_valid = if delta == 0 {
                            None
                        } else {
                            Some(slot.saturating_add(u64::from(delta)))
                        };
                        return Ok(Some((slot, last_valid)));
                    }
                }
            }
            return Ok(None);
        }

        // Fallback binary search via small preads for huge buckets (e.g. small anchor_bits)
        let mut left = lo;
        let mut right = hi;
        let mut rec = [0u8; 44];
        while left < right {
            let mid = left + (right - left) / 2;
            let byte_off = self.meta.records_offset + mid * (rec_bytes as u64);
            self.file.read_exact_at(&mut rec[..rec_bytes], byte_off)?;
            match rec[..tail_len].cmp(target_tail) {
                std::cmp::Ordering::Less => left = mid + 1,
                std::cmp::Ordering::Greater => right = mid,
                std::cmp::Ordering::Equal => {
                    let slot = u64::from_le_bytes(rec[tail_len..tail_len + 8].try_into().unwrap());
                    let delta =
                        u32::from_le_bytes(rec[tail_len + 8..tail_len + 12].try_into().unwrap());
                    let last_valid = if delta == 0 {
                        None
                    } else {
                        Some(slot.saturating_add(u64::from(delta)))
                    };
                    return Ok(Some((slot, last_valid)));
                }
            }
        }
        Ok(None)
    }
}

/// Combined persistent `BZBH01` + live in-memory overlay catalog for `recentBlockhash` lookup & expiry.
pub struct BlockhashCatalog {
    persistent: Option<BlockhashIndexReader>,
    overlay: RwLock<HashMap<[u8; 32], (u64, Option<u64>)>>,
    tip_finalized_slot: AtomicU64,
    max_processing_age_blocks: u64,
}

impl Default for BlockhashCatalog {
    fn default() -> Self {
        Self::new(None)
    }
}

impl BlockhashCatalog {
    pub fn new(persistent: Option<BlockhashIndexReader>) -> Self {
        let tip = persistent
            .as_ref()
            .map(|r| r.meta().tip_finalized_slot)
            .unwrap_or(0);
        let age = persistent
            .as_ref()
            .map(|r| r.meta().max_processing_age_blocks)
            .unwrap_or(SOLANA_MAX_PROCESSING_AGE_BLOCKS);
        Self {
            persistent,
            overlay: RwLock::new(HashMap::new()),
            tip_finalized_slot: AtomicU64::new(tip),
            max_processing_age_blocks: age,
        }
    }

    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        Ok(Self::new(Some(BlockhashIndexReader::open(path)?)))
    }

    pub fn tip_finalized_slot(&self) -> u64 {
        self.tip_finalized_slot.load(Ordering::Relaxed)
    }

    pub fn update_tip_finalized_slot(&self, slot: u64) {
        self.tip_finalized_slot.fetch_max(slot, Ordering::Relaxed);
    }

    /// Insert one `(blockhash, slot, last_valid_slot)` into the in-memory overlay.
    pub fn insert_overlay(&self, blockhash: [u8; 32], slot: u64, last_valid_slot: Option<u64>) {
        if let Ok(mut guard) = self.overlay.write() {
            guard.insert(blockhash, (slot, last_valid_slot));
        }
        self.update_tip_finalized_slot(slot);
        if let Some(lv) = last_valid_slot {
            self.update_tip_finalized_slot(lv);
        }
    }

    /// Insert a chronological slice of `(slot, blockhash)` blocks into the overlay,
    /// computing exact `max_processing_age_blocks`-block expiry slots automatically.
    pub fn insert_chronological_blocks(&self, blocks: &[(u64, [u8; 32])]) {
        if blocks.is_empty() {
            return;
        }
        let age = self.max_processing_age_blocks as usize;
        let Ok(mut guard) = self.overlay.write() else {
            return;
        };
        for (i, &(slot, bh)) in blocks.iter().enumerate() {
            let last_valid = blocks.get(i + age).map(|&(s, _)| s);
            guard.insert(bh, (slot, last_valid));
        }
        if let Some(&(last_slot, _)) = blocks.last() {
            self.update_tip_finalized_slot(last_slot);
        }
    }

    pub fn lookup(&self, blockhash: &[u8; 32]) -> io::Result<Option<BlockhashLocation>> {
        let tip = self.tip_finalized_slot();
        if let Ok(guard) = self.overlay.read()
            && let Some(&(slot, last_valid_slot)) = guard.get(blockhash)
        {
            let expired = last_valid_slot.is_some_and(|lv| tip >= lv);
            return Ok(Some(BlockhashLocation {
                slot,
                last_valid_slot,
                tip_finalized_slot: tip,
                expired,
            }));
        }
        if let Some(ref reader) = self.persistent
            && let Some((slot, last_valid_slot)) = reader.lookup(blockhash)?
        {
            let expired = last_valid_slot.is_some_and(|lv| tip >= lv);
            return Ok(Some(BlockhashLocation {
                slot,
                last_valid_slot,
                tip_finalized_slot: tip,
                expired,
            }));
        }
        Ok(None)
    }

    pub fn stats(&self) -> BlockhashIndexStats {
        let overlay_entries = self.overlay.read().map(|g| g.len()).unwrap_or(0);
        BlockhashIndexStats {
            persistent: self.persistent.as_ref().map(|r| r.meta().clone()),
            overlay_entries,
            tip_finalized_slot: self.tip_finalized_slot(),
        }
    }
}

/// Compact (~12 KiB) lock-guarded rolling in-RAM window of the latest `RECENT_BLOCKHASH_WINDOW`
/// (default 300) non-skipped blockhashes for zero-disk-I/O `recentBlockhash` validity/expiry checks.
pub struct RecentBlockhashRing {
    inner: RwLock<RecentBlockhashesV1>,
    max_entries: usize,
}

impl Default for RecentBlockhashRing {
    fn default() -> Self {
        Self::new(RECENT_BLOCKHASH_WINDOW)
    }
}

impl RecentBlockhashRing {
    pub fn new(max_entries: usize) -> Self {
        Self {
            inner: RwLock::new(RecentBlockhashesV1 {
                version: WIRE_VERSION_V1,
                tip_slot: 0,
                entries: Vec::new(),
            }),
            max_entries: max_entries.max(1),
        }
    }

    pub fn replace_sorted(&self, mut entries: Vec<(u64, [u8; 32])>) {
        entries.sort_unstable_by_key(|&(slot, _)| slot);
        entries.dedup_by_key(|(slot, _)| *slot);
        if entries.len() > self.max_entries {
            let drop_n = entries.len() - self.max_entries;
            entries.drain(..drop_n);
        }
        let tip_slot = entries.last().map(|&(s, _)| s).unwrap_or(0);
        if let Ok(mut guard) = self.inner.write() {
            guard.version = WIRE_VERSION_V1;
            guard.tip_slot = tip_slot;
            guard.entries = entries;
        }
    }

    pub fn push_block(&self, slot: u64, blockhash: [u8; 32]) {
        if let Ok(mut guard) = self.inner.write() {
            match guard.entries.last_mut() {
                Some((last_slot, last_bh)) if *last_slot == slot => {
                    *last_bh = blockhash;
                }
                Some((last_slot, _)) if slot < *last_slot => {
                    match guard.entries.binary_search_by_key(&slot, |&(s, _)| s) {
                        Ok(idx) => guard.entries[idx].1 = blockhash,
                        Err(idx) => guard.entries.insert(idx, (slot, blockhash)),
                    }
                }
                _ => {
                    guard.entries.push((slot, blockhash));
                }
            }
            if guard.entries.len() > self.max_entries {
                let drop_n = guard.entries.len() - self.max_entries;
                guard.entries.drain(..drop_n);
            }
            guard.tip_slot = guard.entries.last().map(|&(s, _)| s).unwrap_or(0);
        }
    }

    #[inline]
    pub fn check_blockhash(&self, blockhash: &[u8; 32]) -> RecentBlockhashCheck {
        self.inner
            .read()
            .map(|g| g.check_blockhash(blockhash))
            .unwrap_or(RecentBlockhashCheck::Unknown)
    }

    pub fn snapshot(&self) -> RecentBlockhashesV1 {
        self.inner
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| RecentBlockhashesV1::new(0, Vec::new()))
    }

    #[inline]
    pub fn tip_slot(&self) -> u64 {
        self.inner.read().map(|g| g.tip_slot).unwrap_or(0)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.inner.read().map(|g| g.entries.len()).unwrap_or(0)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn bzbh01_builds_queries_and_computes_exact_skipped_slot_expiry() {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("bzbh01-test-{}-{n}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let out_file = dir.join("blockhashes.bzbh01");
        let spill = dir.join("spill");

        // Simulate 400 finalized blocks with occasional skipped slots (slot = i * 2 for odd i).
        let mut blocks = Vec::new();
        let mut slot = 1_000u64;
        for i in 0u64..400 {
            if i % 7 == 0 {
                slot += 3; // skipped slots
            } else {
                slot += 1;
            }
            let bh = *blake3::hash(&slot.to_le_bytes()).as_bytes();
            blocks.push((slot, bh));
        }

        let mut builder = Bzbh01Builder::create(&out_file, &spill, 10).unwrap();
        for &(s, bh) in &blocks {
            builder.push_block(s, bh).unwrap();
        }
        let meta = builder.finish(false).unwrap();
        assert_eq!(meta.entries, 400);
        assert_eq!(meta.min_slot, blocks[0].0);
        assert_eq!(meta.tip_finalized_slot, blocks[399].0);

        let catalog = BlockhashCatalog::open(&out_file).unwrap();
        // Block 0 must have exact last_valid_slot = blocks[150].0 and expired == true
        let loc0 = catalog.lookup(&blocks[0].1).unwrap().unwrap();
        assert_eq!(loc0.slot, blocks[0].0);
        assert_eq!(loc0.last_valid_slot, Some(blocks[150].0));
        assert!(loc0.expired);

        // Block 249 has exact last_valid_slot = blocks[399].0 (tip) -> expired == true
        let loc249 = catalog.lookup(&blocks[249].1).unwrap().unwrap();
        assert_eq!(loc249.slot, blocks[249].0);
        assert_eq!(loc249.last_valid_slot, Some(blocks[399].0));
        assert!(loc249.expired);

        // Block 250 is within 150 blocks of tip (blocks[399]) -> last_valid_slot == None, expired == false
        let loc250 = catalog.lookup(&blocks[250].1).unwrap().unwrap();
        assert_eq!(loc250.slot, blocks[250].0);
        assert_eq!(loc250.last_valid_slot, None);
        assert!(!loc250.expired);

        // Unknown blockhash returns None
        assert!(catalog.lookup(&[0xeeu8; 32]).unwrap().is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
