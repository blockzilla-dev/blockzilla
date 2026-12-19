//! `BZTX01` binary file format, adaptive 4/8 KiB interpolation lookup, and streaming k-way merge.

use crate::bloom::BlockedBloomFilter;
use crate::key::{IndexEntry, IndexKeyKind, TxLocation};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

pub const SORTED_MAGIC: &[u8; 8] = b"BZTX01\0\0";
pub const SORTED_FORMAT_VERSION: u16 = 1;
pub const SORTED_HEADER_LEN: usize = 256;
pub const SORTED_RECORD_BYTES: usize = 10;
pub const PAGE_BYTES: usize = 4096;

const IO_CHUNK: usize = 64 * 1024;
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[inline]
pub(crate) fn partition_of(key64: u64, partition_bits: u8) -> usize {
    if partition_bits == 0 {
        0
    } else {
        (key64 >> (64 - partition_bits)) as usize
    }
}

#[inline]
pub(crate) fn global_anchor_of(key64: u64, anchor_bits: u8) -> usize {
    if anchor_bits == 0 {
        0
    } else {
        (key64 >> (64 - anchor_bits)) as usize
    }
}

#[inline]
pub(crate) fn local_anchor_of(key64: u64, partition_bits: u8, local_anchor_bits: u8) -> usize {
    if local_anchor_bits == 0 {
        0
    } else {
        ((key64 << partition_bits) >> (64 - local_anchor_bits)) as usize
    }
}

#[inline]
pub(crate) fn suffix32_of(key64: u64, anchor_bits: u8) -> u32 {
    ((key64 << anchor_bits) >> 32) as u32
}

#[inline]
pub(crate) fn bloom_key(key64: u64, anchor_bits: u8) -> u64 {
    let anchor = global_anchor_of(key64, anchor_bits) as u64;
    let suffix = u64::from(suffix32_of(key64, anchor_bits));
    (anchor << 32) | suffix
}

#[inline]
fn bloom_key_from_parts(global_anchor: usize, suffix32: u32) -> u64 {
    ((global_anchor as u64) << 32) | u64::from(suffix32)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct MergeRecord {
    pub local_anchor: u32,
    pub suffix32: u32,
    pub slot: u32,
    pub tx_index: u16,
}

impl MergeRecord {
    #[inline]
    pub fn encode(self) -> [u8; SORTED_RECORD_BYTES] {
        let mut out = [0u8; SORTED_RECORD_BYTES];
        out[0..4].copy_from_slice(&self.suffix32.to_le_bytes());
        out[4..8].copy_from_slice(&self.slot.to_le_bytes());
        out[8..10].copy_from_slice(&self.tx_index.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(local_anchor: u32, bytes: &[u8]) -> Self {
        Self {
            local_anchor,
            suffix32: u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
            slot: u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
            tx_index: u16::from_le_bytes(bytes[8..10].try_into().unwrap()),
        }
    }

    #[inline]
    pub fn location(self) -> TxLocation {
        TxLocation {
            slot: self.slot,
            tx_index: self.tx_index,
        }
    }
}

pub(crate) struct SortedFile {
    pub path: PathBuf,
    pub file: File,
    pub entries: u64,
    pub local_anchor_bits: u8,
    pub local_anchors: usize,
    pub residuals: Box<[i32]>,
    pub records_offset: u64,
    pub file_bytes: u64,
}

impl SortedFile {
    #[inline]
    pub fn anchor_offset(&self, anchor: usize) -> u64 {
        let expected = ((u128::from(anchor as u64) * u128::from(self.entries))
            >> self.local_anchor_bits) as i64;
        (expected + i64::from(self.residuals[anchor])) as u64
    }

    pub fn resident_anchor_bytes(&self) -> usize {
        std::mem::size_of_val(&*self.residuals)
    }
}

#[derive(Default)]
pub(crate) struct LookupCounters {
    pub ssd_reads: AtomicU64,
    pub adaptive_8k_reads: AtomicU64,
    pub extra_boundary_reads: AtomicU64,
    pub l1_bloom_skips: AtomicU64,
    pub l0_hits: AtomicU64,
    pub l1_hits: AtomicU64,
    pub l2_hits: AtomicU64,
    pub misses: AtomicU64,
}

#[inline]
fn suffix_from_buf(buf: &[u8], win_start: u64, rec_idx: u64) -> u32 {
    let off = (rec_idx * SORTED_RECORD_BYTES as u64 - win_start) as usize;
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

#[inline]
fn loc_from_buf(buf: &[u8], win_start: u64, rec_idx: u64) -> TxLocation {
    let off = (rec_idx * SORTED_RECORD_BYTES as u64 - win_start) as usize;
    TxLocation {
        slot: u32::from_le_bytes(buf[off + 4..off + 8].try_into().unwrap()),
        tx_index: u16::from_le_bytes(buf[off + 8..off + 10].try_into().unwrap()),
    }
}

fn choose_window_around_record(
    rec_idx: u64,
    total_bytes: u64,
    adaptive_8k_margin: usize,
) -> (u64, u64, bool) {
    let byte_pos = rec_idx * SORTED_RECORD_BYTES as u64;
    let page = byte_pos / PAGE_BYTES as u64;
    let in_page = (byte_pos % PAGE_BYTES as u64) as usize;

    if in_page + SORTED_RECORD_BYTES > PAGE_BYTES && ((page + 1) * PAGE_BYTES as u64) < total_bytes
    {
        return (
            page * PAGE_BYTES as u64,
            ((page + 2) * PAGE_BYTES as u64).min(total_bytes),
            true,
        );
    }

    if adaptive_8k_margin > 0 {
        if in_page < adaptive_8k_margin && page > 0 {
            return (
                (page - 1) * PAGE_BYTES as u64,
                ((page + 1) * PAGE_BYTES as u64).min(total_bytes),
                true,
            );
        }
        if in_page + adaptive_8k_margin >= PAGE_BYTES
            && ((page + 1) * PAGE_BYTES as u64) < total_bytes
        {
            return (
                page * PAGE_BYTES as u64,
                ((page + 2) * PAGE_BYTES as u64).min(total_bytes),
                true,
            );
        }
    }

    (
        page * PAGE_BYTES as u64,
        ((page + 1) * PAGE_BYTES as u64).min(total_bytes),
        false,
    )
}

pub(crate) fn lookup_first_in_file(
    sf: &SortedFile,
    local_anchor: usize,
    suffix32: u32,
    adaptive_8k_margin: usize,
    counters: &LookupCounters,
) -> io::Result<Option<TxLocation>> {
    let start = sf.anchor_offset(local_anchor);
    let end = sf.anchor_offset(local_anchor + 1);
    if start >= end {
        return Ok(None);
    }

    let total_bytes = sf.entries * SORTED_RECORD_BYTES as u64;
    let span = end - start;
    let pred = (start + (((u128::from(span) * u128::from(suffix32)) >> 32) as u64)).min(end - 1);

    let mut lo_bound = start;
    let mut hi_bound = end;
    let mut target_rec = pred;
    let mut is_first = true;
    let mut buf = [0u8; PAGE_BYTES * 2];

    loop {
        let margin = if is_first { adaptive_8k_margin } else { 0 };
        let (win_start, win_end, used_8k) =
            choose_window_around_record(target_rec, total_bytes, margin);
        let read_len = (win_end - win_start) as usize;
        read_exact_at(
            &sf.file,
            &mut buf[..read_len],
            sf.records_offset + win_start,
        )?;
        counters.ssd_reads.fetch_add(1, Ordering::Relaxed);
        if is_first {
            if used_8k {
                counters.adaptive_8k_reads.fetch_add(1, Ordering::Relaxed);
            }
            is_first = false;
        } else {
            counters
                .extra_boundary_reads
                .fetch_add(1, Ordering::Relaxed);
        }

        let rec_lo = win_start.div_ceil(SORTED_RECORD_BYTES as u64).max(lo_bound);
        let rec_hi = (win_end / SORTED_RECORD_BYTES as u64).min(hi_bound);
        if rec_lo >= rec_hi {
            return Ok(None);
        }

        let first_suf = suffix_from_buf(&buf, win_start, rec_lo);
        if suffix32 < first_suf {
            if rec_lo <= lo_bound {
                return Ok(None);
            }
            hi_bound = rec_lo;
            target_rec = if hi_bound - lo_bound <= 400 {
                hi_bound - 1
            } else {
                lo_bound + (hi_bound - lo_bound) / 2
            };
            continue;
        }

        let last_suf = suffix_from_buf(&buf, win_start, rec_hi - 1);
        if suffix32 > last_suf {
            if rec_hi >= hi_bound {
                return Ok(None);
            }
            lo_bound = rec_hi;
            target_rec = if hi_bound - lo_bound <= 400 {
                lo_bound
            } else {
                lo_bound + (hi_bound - lo_bound) / 2
            };
            continue;
        }

        let mut l = rec_lo;
        let mut r = rec_hi;
        while l < r {
            let mid = l + (r - l) / 2;
            if suffix_from_buf(&buf, win_start, mid) < suffix32 {
                l = mid + 1;
            } else {
                r = mid;
            }
        }
        if l < rec_hi && suffix_from_buf(&buf, win_start, l) == suffix32 {
            return Ok(Some(loc_from_buf(&buf, win_start, l)));
        }
        return Ok(None);
    }
}

pub(crate) fn lookup_all_in_file(
    sf: &SortedFile,
    local_anchor: usize,
    suffix32: u32,
    adaptive_8k_margin: usize,
    counters: &LookupCounters,
    out: &mut Vec<TxLocation>,
) -> io::Result<()> {
    let start = sf.anchor_offset(local_anchor);
    let end = sf.anchor_offset(local_anchor + 1);
    if start >= end {
        return Ok(());
    }

    let total_bytes = sf.entries * SORTED_RECORD_BYTES as u64;
    let span = end - start;
    let pred = (start + (((u128::from(span) * u128::from(suffix32)) >> 32) as u64)).min(end - 1);

    let mut lo_bound = start;
    let mut hi_bound = end;
    let mut target_rec = pred;
    let mut is_first = true;
    let mut buf = [0u8; PAGE_BYTES * 2];

    loop {
        let margin = if is_first { adaptive_8k_margin } else { 0 };
        let (win_start, win_end, used_8k) =
            choose_window_around_record(target_rec, total_bytes, margin);
        let read_len = (win_end - win_start) as usize;
        read_exact_at(
            &sf.file,
            &mut buf[..read_len],
            sf.records_offset + win_start,
        )?;
        counters.ssd_reads.fetch_add(1, Ordering::Relaxed);
        if is_first {
            if used_8k {
                counters.adaptive_8k_reads.fetch_add(1, Ordering::Relaxed);
            }
            is_first = false;
        } else {
            counters
                .extra_boundary_reads
                .fetch_add(1, Ordering::Relaxed);
        }

        let rec_lo = win_start.div_ceil(SORTED_RECORD_BYTES as u64).max(lo_bound);
        let rec_hi = (win_end / SORTED_RECORD_BYTES as u64).min(hi_bound);
        if rec_lo >= rec_hi {
            return Ok(());
        }

        let first_suf = suffix_from_buf(&buf, win_start, rec_lo);
        if suffix32 < first_suf {
            if rec_lo <= lo_bound {
                return Ok(());
            }
            hi_bound = rec_lo;
            target_rec = if hi_bound - lo_bound <= 400 {
                hi_bound - 1
            } else {
                lo_bound + (hi_bound - lo_bound) / 2
            };
            continue;
        }

        let last_suf = suffix_from_buf(&buf, win_start, rec_hi - 1);
        if suffix32 > last_suf {
            if rec_hi >= hi_bound {
                return Ok(());
            }
            lo_bound = rec_hi;
            target_rec = if hi_bound - lo_bound <= 400 {
                lo_bound
            } else {
                lo_bound + (hi_bound - lo_bound) / 2
            };
            continue;
        }

        let mut l = rec_lo;
        let mut r = rec_hi;
        while l < r {
            let mid = l + (r - l) / 2;
            if suffix_from_buf(&buf, win_start, mid) < suffix32 {
                l = mid + 1;
            } else {
                r = mid;
            }
        }
        if l >= rec_hi || suffix_from_buf(&buf, win_start, l) != suffix32 {
            return Ok(());
        }

        let mut idx = l;
        while idx < rec_hi && suffix_from_buf(&buf, win_start, idx) == suffix32 {
            out.push(loc_from_buf(&buf, win_start, idx));
            idx += 1;
        }

        if l == rec_lo && rec_lo > start {
            let mut cursor = rec_lo;
            while cursor > start {
                cursor -= 1;
                let mut rec = [0u8; SORTED_RECORD_BYTES];
                read_exact_at(
                    &sf.file,
                    &mut rec,
                    sf.records_offset + cursor * SORTED_RECORD_BYTES as u64,
                )?;
                counters.ssd_reads.fetch_add(1, Ordering::Relaxed);
                counters
                    .extra_boundary_reads
                    .fetch_add(1, Ordering::Relaxed);
                let parsed = MergeRecord::decode(local_anchor as u32, &rec);
                if parsed.suffix32 != suffix32 {
                    break;
                }
                out.push(parsed.location());
            }
        }

        if idx == rec_hi && rec_hi < end {
            let mut cursor = rec_hi;
            while cursor < end {
                let mut rec = [0u8; SORTED_RECORD_BYTES];
                read_exact_at(
                    &sf.file,
                    &mut rec,
                    sf.records_offset + cursor * SORTED_RECORD_BYTES as u64,
                )?;
                counters.ssd_reads.fetch_add(1, Ordering::Relaxed);
                counters
                    .extra_boundary_reads
                    .fetch_add(1, Ordering::Relaxed);
                let parsed = MergeRecord::decode(local_anchor as u32, &rec);
                if parsed.suffix32 != suffix32 {
                    break;
                }
                out.push(parsed.location());
                cursor += 1;
            }
        }
        return Ok(());
    }
}

fn compute_residuals(counts: &[u64], local_anchor_bits: u8) -> io::Result<(u64, Vec<i32>)> {
    let entries: u64 = counts.iter().sum();
    let mut residuals = Vec::with_capacity(counts.len() + 1);
    let mut actual = 0u64;
    residuals.push(0i32);
    for (k, &c) in counts.iter().enumerate() {
        actual += c;
        let expected =
            ((u128::from((k + 1) as u64) * u128::from(entries)) >> local_anchor_bits) as i64;
        let diff = (actual as i64) - expected;
        let res = i32::try_from(diff).map_err(|_| invalid("anchor residual exceeds i32 range"))?;
        residuals.push(res);
    }
    Ok((entries, residuals))
}

#[allow(clippy::too_many_arguments)]
fn build_sorted_header(
    key_kind: IndexKeyKind,
    partition_bits: u8,
    anchor_bits: u8,
    partition_id: u32,
    generation: u64,
    entries: u64,
    local_anchors: usize,
    residuals: &[i32],
    records_hash: [u8; 32],
) -> ([u8; SORTED_HEADER_LEN], Vec<u8>, u64) {
    let anchors_bytes = (residuals.len() * 4) as u64;
    let raw_end = (SORTED_HEADER_LEN as u64) + anchors_bytes;
    let records_offset = (raw_end + PAGE_BYTES as u64 - 1) & !(PAGE_BYTES as u64 - 1);
    let records_bytes = entries * (SORTED_RECORD_BYTES as u64);

    let mut anchors_buf = Vec::with_capacity(anchors_bytes as usize);
    for &r in residuals {
        anchors_buf.extend_from_slice(&r.to_le_bytes());
    }
    let anchors_hash = *blake3::hash(&anchors_buf).as_bytes();

    let mut header = [0u8; SORTED_HEADER_LEN];
    header[0..8].copy_from_slice(SORTED_MAGIC);
    header[8..10].copy_from_slice(&SORTED_FORMAT_VERSION.to_le_bytes());
    header[10..12].copy_from_slice(&(SORTED_HEADER_LEN as u16).to_le_bytes());
    header[12] = partition_bits;
    header[13] = anchor_bits;
    header[14] = key_kind as u8;
    header[15] = SORTED_RECORD_BYTES as u8;
    header[16..20].copy_from_slice(&partition_id.to_le_bytes());
    header[24..32].copy_from_slice(&entries.to_le_bytes());
    header[32..40].copy_from_slice(&(local_anchors as u64).to_le_bytes());
    header[40..48].copy_from_slice(&(SORTED_HEADER_LEN as u64).to_le_bytes());
    header[48..56].copy_from_slice(&anchors_bytes.to_le_bytes());
    header[56..64].copy_from_slice(&records_offset.to_le_bytes());
    header[64..72].copy_from_slice(&records_bytes.to_le_bytes());
    header[72..80].copy_from_slice(&generation.to_le_bytes());
    header[80..112].copy_from_slice(&anchors_hash);
    header[112..144].copy_from_slice(&records_hash);
    let header_hash = *blake3::hash(&header[..224]).as_bytes();
    header[224..256].copy_from_slice(&header_hash);

    (header, anchors_buf, records_offset)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn write_sorted_file_from_entries(
    path: &Path,
    key_kind: IndexKeyKind,
    anchor_bits: u8,
    generation: u64,
    bloom_bits_per_key: usize,
    sorted_entries: &[IndexEntry],
    sync: bool,
) -> io::Result<(SortedFile, BlockedBloomFilter)> {
    let local_anchors = 1usize << anchor_bits;
    let anchors_bytes = ((local_anchors + 1) * 4) as u64;
    let raw_end = (SORTED_HEADER_LEN as u64) + anchors_bytes;
    let records_offset = (raw_end + PAGE_BYTES as u64 - 1) & !(PAGE_BYTES as u64 - 1);

    let (temp, mut file) = TempSibling::create(path)?;
    file.seek(SeekFrom::Start(records_offset))?;

    let mut counts = vec![0u64; local_anchors];
    let mut bloom = BlockedBloomFilter::new(sorted_entries.len(), bloom_bits_per_key);
    let mut rec_hasher = blake3::Hasher::new();
    let mut rec_buf = [0u8; IO_CHUNK];
    let mut cursor = 0usize;

    let mut writer = BufWriter::with_capacity(IO_CHUNK, file);
    for &e in sorted_entries {
        let anchor = global_anchor_of(e.key64, anchor_bits);
        let suffix32 = suffix32_of(e.key64, anchor_bits);
        counts[anchor] += 1;
        bloom.insert(bloom_key_from_parts(anchor, suffix32));
        if cursor + SORTED_RECORD_BYTES > IO_CHUNK {
            rec_hasher.update(&rec_buf[..cursor]);
            writer.write_all(&rec_buf[..cursor])?;
            cursor = 0;
        }
        rec_buf[cursor..cursor + 4].copy_from_slice(&suffix32.to_le_bytes());
        rec_buf[cursor + 4..cursor + 8].copy_from_slice(&e.slot.to_le_bytes());
        rec_buf[cursor + 8..cursor + 10].copy_from_slice(&e.tx_index.to_le_bytes());
        cursor += SORTED_RECORD_BYTES;
    }
    if cursor > 0 {
        rec_hasher.update(&rec_buf[..cursor]);
        writer.write_all(&rec_buf[..cursor])?;
    }
    writer.flush()?;
    let mut inner = writer.into_inner().map_err(|e| e.into_error())?;

    let (entries, residuals) = compute_residuals(&counts, anchor_bits)?;
    let records_hash = *rec_hasher.finalize().as_bytes();
    let (header, anchors_buf, _) = build_sorted_header(
        key_kind,
        0,
        anchor_bits,
        0,
        generation,
        entries,
        local_anchors,
        &residuals,
        records_hash,
    );
    let pad_len = (records_offset as usize) - (SORTED_HEADER_LEN + anchors_buf.len());
    inner.seek(SeekFrom::Start(0))?;
    inner.write_all(&header)?;
    inner.write_all(&anchors_buf)?;
    if pad_len > 0 {
        let zeroes = [0u8; PAGE_BYTES];
        let mut left = pad_len;
        while left > 0 {
            let take = left.min(PAGE_BYTES);
            inner.write_all(&zeroes[..take])?;
            left -= take;
        }
    }
    inner.flush()?;
    if sync {
        inner.sync_all()?;
    }
    drop(inner);
    fs::rename(&temp.path, path)?;
    std::mem::forget(temp);

    let file_bytes = records_offset + entries * (SORTED_RECORD_BYTES as u64);
    let opened = File::open(path)?;
    Ok((
        SortedFile {
            path: path.to_path_buf(),
            file: opened,
            entries,
            local_anchor_bits: anchor_bits,
            local_anchors,
            residuals: residuals.into_boxed_slice(),
            records_offset,
            file_bytes,
        },
        bloom,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn write_sorted_file_from_slice(
    path: &Path,
    key_kind: IndexKeyKind,
    partition_bits: u8,
    anchor_bits: u8,
    partition_id: u32,
    generation: u64,
    counts: &[u64],
    records: &[MergeRecord],
    sync: bool,
) -> io::Result<SortedFile> {
    let local_bits = anchor_bits - partition_bits;
    let local_anchors = 1usize << local_bits;
    let (entries, residuals) = compute_residuals(counts, local_bits)?;

    let mut rec_hasher = blake3::Hasher::new();
    let mut rec_buf = [0u8; IO_CHUNK];
    let chunk_cap = IO_CHUNK / SORTED_RECORD_BYTES;
    for chunk in records.chunks(chunk_cap) {
        let mut cursor = 0usize;
        for &r in chunk {
            rec_buf[cursor..cursor + SORTED_RECORD_BYTES].copy_from_slice(&r.encode());
            cursor += SORTED_RECORD_BYTES;
        }
        rec_hasher.update(&rec_buf[..cursor]);
    }
    let records_hash = *rec_hasher.finalize().as_bytes();

    let (header, anchors_buf, records_offset) = build_sorted_header(
        key_kind,
        partition_bits,
        anchor_bits,
        partition_id,
        generation,
        entries,
        local_anchors,
        &residuals,
        records_hash,
    );
    let pad_len = (records_offset as usize) - (SORTED_HEADER_LEN + anchors_buf.len());
    let file_bytes = records_offset + entries * (SORTED_RECORD_BYTES as u64);

    let (temp, file) = TempSibling::create(path)?;
    {
        let mut writer = BufWriter::with_capacity(IO_CHUNK, file);
        writer.write_all(&header)?;
        writer.write_all(&anchors_buf)?;
        if pad_len > 0 {
            let zeroes = [0u8; PAGE_BYTES];
            let mut left = pad_len;
            while left > 0 {
                let take = left.min(PAGE_BYTES);
                writer.write_all(&zeroes[..take])?;
                left -= take;
            }
        }
        for chunk in records.chunks(chunk_cap) {
            let mut cursor = 0usize;
            for &r in chunk {
                rec_buf[cursor..cursor + SORTED_RECORD_BYTES].copy_from_slice(&r.encode());
                cursor += SORTED_RECORD_BYTES;
            }
            writer.write_all(&rec_buf[..cursor])?;
        }
        writer.flush()?;
        if sync {
            writer.get_ref().sync_all()?;
        }
    }
    fs::rename(&temp.path, path)?;
    std::mem::forget(temp);

    let opened = File::open(path)?;
    Ok(SortedFile {
        path: path.to_path_buf(),
        file: opened,
        entries,
        local_anchor_bits: local_bits,
        local_anchors,
        residuals: residuals.into_boxed_slice(),
        records_offset,
        file_bytes,
    })
}

pub(crate) struct MergeSource {
    file: File,
    buf: Vec<u8>,
    pos: usize,
    filled: usize,
    local_anchors: usize,
    anchor_end_offsets: Vec<u64>,
    current_anchor: usize,
    cursor_idx: u64,
    end_idx: u64,
    head: Option<MergeRecord>,
}

impl MergeSource {
    pub fn new_l1(sf: &SortedFile, g_start: usize, g_end: usize) -> io::Result<Option<Self>> {
        let start_rec = sf.anchor_offset(g_start);
        let end_rec = sf.anchor_offset(g_end);
        if start_rec >= end_rec {
            return Ok(None);
        }
        let local_anchors = g_end - g_start;
        let mut anchor_end_offsets = Vec::with_capacity(local_anchors);
        for g in (g_start + 1)..=g_end {
            anchor_end_offsets.push(sf.anchor_offset(g));
        }
        let mut f = File::open(&sf.path)?;
        f.seek(SeekFrom::Start(
            sf.records_offset + start_rec * (SORTED_RECORD_BYTES as u64),
        ))?;
        let chunk_cap = (IO_CHUNK / SORTED_RECORD_BYTES) * SORTED_RECORD_BYTES;
        let mut src = Self {
            file: f,
            buf: vec![0u8; chunk_cap],
            pos: 0,
            filled: 0,
            local_anchors,
            anchor_end_offsets,
            current_anchor: 0,
            cursor_idx: start_rec,
            end_idx: end_rec,
            head: None,
        };
        src.advance()?;
        Ok(Some(src))
    }

    pub fn new_l2(part: &SortedFile) -> io::Result<Self> {
        let local_anchors = part.local_anchors;
        let mut anchor_end_offsets = Vec::with_capacity(local_anchors);
        for a in 1..=local_anchors {
            anchor_end_offsets.push(part.anchor_offset(a));
        }
        let mut f = File::open(&part.path)?;
        f.seek(SeekFrom::Start(part.records_offset))?;
        let chunk_cap = (IO_CHUNK / SORTED_RECORD_BYTES) * SORTED_RECORD_BYTES;
        let mut src = Self {
            file: f,
            buf: vec![0u8; chunk_cap],
            pos: 0,
            filled: 0,
            local_anchors,
            anchor_end_offsets,
            current_anchor: 0,
            cursor_idx: 0,
            end_idx: part.entries,
            head: None,
        };
        src.advance()?;
        Ok(src)
    }

    #[inline(always)]
    fn advance(&mut self) -> io::Result<()> {
        if self.cursor_idx >= self.end_idx {
            self.head = None;
            return Ok(());
        }
        while self.current_anchor < self.local_anchors
            && self.cursor_idx >= self.anchor_end_offsets[self.current_anchor]
        {
            self.current_anchor += 1;
        }
        if self.pos + SORTED_RECORD_BYTES > self.filled {
            let remaining_bytes =
                ((self.end_idx - self.cursor_idx) * SORTED_RECORD_BYTES as u64) as usize;
            let to_read = remaining_bytes.min(self.buf.len());
            self.file.read_exact(&mut self.buf[..to_read])?;
            self.pos = 0;
            self.filled = to_read;
        }
        let rec_slice = &self.buf[self.pos..self.pos + SORTED_RECORD_BYTES];
        self.pos += SORTED_RECORD_BYTES;
        self.head = Some(MergeRecord::decode(self.current_anchor as u32, rec_slice));
        self.cursor_idx += 1;
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn stream_merge_to_sorted_file(
    path: &Path,
    key_kind: IndexKeyKind,
    partition_bits: u8,
    anchor_bits: u8,
    partition_id: u32,
    generation: u64,
    local_anchors: usize,
    sources: &mut [MergeSource],
    sync: bool,
) -> io::Result<SortedFile> {
    let local_bits = anchor_bits - partition_bits;
    let anchors_bytes = ((local_anchors + 1) * 4) as u64;
    let raw_end = (SORTED_HEADER_LEN as u64) + anchors_bytes;
    let records_offset = (raw_end + PAGE_BYTES as u64 - 1) & !(PAGE_BYTES as u64 - 1);

    let (temp, file) = TempSibling::create(path)?;
    let mut counts = vec![0u64; local_anchors];
    let mut rec_hasher = blake3::Hasher::new();

    {
        let mut writer = BufWriter::with_capacity(IO_CHUNK, file);
        let zeroes = [0u8; PAGE_BYTES];
        let mut left = records_offset as usize;
        while left > 0 {
            let take = left.min(PAGE_BYTES);
            writer.write_all(&zeroes[..take])?;
            left -= take;
        }

        let mut out_buf = [0u8; IO_CHUNK];
        let mut out_cursor = 0usize;
        let mut last_emitted: Option<MergeRecord> = None;
        loop {
            let mut best_idx: Option<usize> = None;
            let mut best_rec: Option<MergeRecord> = None;
            for (idx, src) in sources.iter().enumerate() {
                if let Some(rec) = src.head {
                    match best_rec {
                        None => {
                            best_idx = Some(idx);
                            best_rec = Some(rec);
                        }
                        Some(cur) if rec < cur => {
                            best_idx = Some(idx);
                            best_rec = Some(rec);
                        }
                        _ => {}
                    }
                }
            }
            let Some(winner_idx) = best_idx else {
                break;
            };
            let rec = best_rec.unwrap();
            sources[winner_idx].advance()?;

            if last_emitted == Some(rec) {
                continue;
            }
            last_emitted = Some(rec);
            counts[rec.local_anchor as usize] += 1;
            if out_cursor + SORTED_RECORD_BYTES > IO_CHUNK {
                rec_hasher.update(&out_buf[..out_cursor]);
                writer.write_all(&out_buf[..out_cursor])?;
                out_cursor = 0;
            }
            out_buf[out_cursor..out_cursor + SORTED_RECORD_BYTES].copy_from_slice(&rec.encode());
            out_cursor += SORTED_RECORD_BYTES;
        }
        if out_cursor > 0 {
            rec_hasher.update(&out_buf[..out_cursor]);
            writer.write_all(&out_buf[..out_cursor])?;
        }

        let (entries, residuals) = compute_residuals(&counts, local_bits)?;
        let records_hash = *rec_hasher.finalize().as_bytes();
        let (header, anchors_buf, _) = build_sorted_header(
            key_kind,
            partition_bits,
            anchor_bits,
            partition_id,
            generation,
            entries,
            local_anchors,
            &residuals,
            records_hash,
        );

        writer.flush()?;
        let mut inner = writer.into_inner().map_err(|e| e.into_error())?;
        inner.seek(SeekFrom::Start(0))?;
        inner.write_all(&header)?;
        inner.write_all(&anchors_buf)?;
        inner.flush()?;
        if sync {
            inner.sync_all()?;
        }

        drop(inner);
        fs::rename(&temp.path, path)?;
        std::mem::forget(temp);

        let file_bytes = records_offset + entries * (SORTED_RECORD_BYTES as u64);
        let opened = File::open(path)?;
        Ok(SortedFile {
            path: path.to_path_buf(),
            file: opened,
            entries,
            local_anchor_bits: local_bits,
            local_anchors,
            residuals: residuals.into_boxed_slice(),
            records_offset,
            file_bytes,
        })
    }
}

pub(crate) fn load_sorted_file(
    path: &Path,
    expected_key_kind: IndexKeyKind,
    expected_partition_bits: u8,
    expected_anchor_bits: u8,
    expected_partition_id: u32,
    verify_records: bool,
) -> io::Result<SortedFile> {
    let file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < SORTED_HEADER_LEN as u64 {
        return Err(invalid("sorted shard file shorter than 256-byte header"));
    }
    let mut header = [0u8; SORTED_HEADER_LEN];
    read_exact_at(&file, &mut header, 0)?;

    if &header[0..8] != SORTED_MAGIC {
        return Err(invalid("invalid sorted shard magic"));
    }
    if u16::from_le_bytes(header[8..10].try_into().unwrap()) != SORTED_FORMAT_VERSION {
        return Err(invalid("unsupported sorted shard format version"));
    }
    if u16::from_le_bytes(header[10..12].try_into().unwrap()) as usize != SORTED_HEADER_LEN {
        return Err(invalid("invalid sorted shard header len"));
    }
    if header[12] != expected_partition_bits || header[13] != expected_anchor_bits {
        return Err(invalid("sorted shard partition/anchor bits mismatch"));
    }
    if IndexKeyKind::from_u8(header[14]) != Some(expected_key_kind) {
        return Err(invalid("sorted shard key_kind mismatch"));
    }
    if usize::from(header[15]) != SORTED_RECORD_BYTES {
        return Err(invalid("sorted shard record width mismatch"));
    }
    if u32::from_le_bytes(header[16..20].try_into().unwrap()) != expected_partition_id {
        return Err(invalid("sorted shard partition_id mismatch"));
    }
    if *blake3::hash(&header[..224]).as_bytes() != header[224..256] {
        return Err(invalid("sorted shard header BLAKE3 mismatch"));
    }

    let entries = u64::from_le_bytes(header[24..32].try_into().unwrap());
    let local_anchors = u64::from_le_bytes(header[32..40].try_into().unwrap()) as usize;
    let anchors_offset = u64::from_le_bytes(header[40..48].try_into().unwrap());
    let anchors_bytes = u64::from_le_bytes(header[48..56].try_into().unwrap());
    let records_offset = u64::from_le_bytes(header[56..64].try_into().unwrap());
    let records_bytes = u64::from_le_bytes(header[64..72].try_into().unwrap());

    let local_bits = expected_anchor_bits - expected_partition_bits;
    if local_anchors != (1usize << local_bits) {
        return Err(invalid("local_anchors mismatch"));
    }
    if anchors_offset != SORTED_HEADER_LEN as u64
        || anchors_bytes != ((local_anchors + 1) * 4) as u64
        || !records_offset.is_multiple_of(PAGE_BYTES as u64)
        || entries * (SORTED_RECORD_BYTES as u64) != records_bytes
        || file_len != records_offset + records_bytes
    {
        return Err(invalid("corrupt sorted shard geometry"));
    }

    let mut anchors_buf = vec![0u8; anchors_bytes as usize];
    read_exact_at(&file, &mut anchors_buf, anchors_offset)?;
    if *blake3::hash(&anchors_buf).as_bytes() != header[80..112] {
        return Err(invalid("sorted shard anchors BLAKE3 mismatch"));
    }
    let mut residuals = Vec::with_capacity(local_anchors + 1);
    for chunk in anchors_buf.chunks_exact(4) {
        residuals.push(i32::from_le_bytes(chunk.try_into().unwrap()));
    }

    if verify_records {
        let mut hasher = blake3::Hasher::new();
        let mut chunk = [0u8; IO_CHUNK];
        let mut remaining = records_bytes;
        let mut offset = records_offset;
        while remaining > 0 {
            let take = remaining.min(IO_CHUNK as u64) as usize;
            read_exact_at(&file, &mut chunk[..take], offset)?;
            hasher.update(&chunk[..take]);
            remaining -= take as u64;
            offset += take as u64;
        }
        if hasher.finalize().as_bytes()[..] != header[112..144] {
            return Err(invalid("sorted shard records BLAKE3 mismatch"));
        }
    }

    Ok(SortedFile {
        path: path.to_path_buf(),
        file,
        entries,
        local_anchor_bits: local_bits,
        local_anchors,
        residuals: residuals.into_boxed_slice(),
        records_offset,
        file_bytes: file_len,
    })
}

pub(crate) fn rebuild_l1_bloom(
    sf: &SortedFile,
    bits_per_key: usize,
) -> io::Result<BlockedBloomFilter> {
    let mut bloom = BlockedBloomFilter::new(sf.entries as usize, bits_per_key);
    let mut f = File::open(&sf.path)?;
    f.seek(SeekFrom::Start(sf.records_offset))?;
    let mut reader = BufReader::with_capacity(IO_CHUNK, f);
    let mut buf = [0u8; SORTED_RECORD_BYTES];
    let mut prev_end = 0u64;
    for anchor in 0..sf.local_anchors {
        let end = sf.anchor_offset(anchor + 1);
        for _ in prev_end..end {
            reader.read_exact(&mut buf)?;
            let suffix = u32::from_le_bytes(buf[0..4].try_into().unwrap());
            bloom.insert(bloom_key_from_parts(anchor, suffix));
        }
        prev_end = end;
    }
    Ok(bloom)
}

pub(crate) struct TempSibling {
    pub path: PathBuf,
}

impl TempSibling {
    pub fn create(target: &Path) -> io::Result<(Self, File)> {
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
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => return Ok((Self { path }, file)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not create temp file",
        ))
    }
}

impl Drop for TempSibling {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(unix)]
pub(crate) fn read_exact_at(file: &File, bytes: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(bytes, offset)
}

#[cfg(windows)]
pub(crate) fn read_exact_at(file: &File, mut bytes: &mut [u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !bytes.is_empty() {
        let n = file.seek_read(bytes, offset)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF in sorted shard read",
            ));
        }
        offset += n as u64;
        bytes = &mut bytes[n..];
    }
    Ok(())
}

pub(crate) fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}
