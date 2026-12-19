//! 2-Tier Prefix-Anchored Sorted Interpolation Index (`SortedTxIndex`).

use crate::bloom::BlockedBloomFilter;
use crate::format::{
    LookupCounters, MergeRecord, MergeSource, SortedFile, TempSibling, bloom_key, global_anchor_of,
    invalid, load_sorted_file, local_anchor_of, lookup_all_in_file, lookup_first_in_file,
    partition_of, rebuild_l1_bloom, stream_merge_to_sorted_file, suffix32_of,
    write_sorted_file_from_entries, write_sorted_file_from_slice,
};
use crate::key::{
    IndexEntry, IndexKeyKind, MessageHash32, Signature64, TxLocation, msg_key64, sig_key64,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::Ordering,
};

const WAL_ENTRY_BYTES: usize = 8 + 4 + 2;
const META_FILE: &str = "meta.json";
const WAL_FILE: &str = "wal.bin";
const L1_DIR: &str = "l1";
const L2_DIR: &str = "l2";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxIndexConfig {
    pub key_kind: IndexKeyKind,
    pub partition_bits: u8,
    pub anchor_bits: u8,
    pub max_l0_entries: usize,
    pub max_l1_runs: usize,
    pub bloom_bits_per_key: usize,
    pub adaptive_8k_margin: usize,
    pub sync_writes: bool,
    #[serde(default)]
    pub bulk_no_wal: bool,
}

impl TxIndexConfig {
    pub fn for_signatures(anchor_bits: u8) -> Self {
        Self {
            key_kind: IndexKeyKind::Signature,
            partition_bits: 8.min(anchor_bits),
            anchor_bits,
            max_l0_entries: 65_536,
            max_l1_runs: 4,
            bloom_bits_per_key: 12,
            adaptive_8k_margin: 1024,
            sync_writes: false,
            bulk_no_wal: false,
        }
    }

    pub fn for_message_hashes(anchor_bits: u8) -> Self {
        Self {
            key_kind: IndexKeyKind::MessageHash,
            partition_bits: 8.min(anchor_bits),
            anchor_bits,
            max_l0_entries: 65_536,
            max_l1_runs: 4,
            bloom_bits_per_key: 12,
            adaptive_8k_margin: 1024,
            sync_writes: false,
            bulk_no_wal: false,
        }
    }

    pub fn num_partitions(self) -> usize {
        1usize << self.partition_bits
    }

    pub fn local_anchor_bits(self) -> u8 {
        self.anchor_bits - self.partition_bits
    }

    pub fn validate(self) -> Result<(), TxIndexError> {
        if self.partition_bits > 8 {
            return Err(TxIndexError::InvalidConfig(
                "partition_bits must be <= 8".into(),
            ));
        }
        if self.anchor_bits > 32 || self.anchor_bits < self.partition_bits {
            return Err(TxIndexError::InvalidConfig(
                "anchor_bits must satisfy partition_bits <= anchor_bits <= 32".into(),
            ));
        }
        if self.max_l0_entries == 0 || self.max_l1_runs == 0 || self.bloom_bits_per_key == 0 {
            return Err(TxIndexError::InvalidConfig(
                "max_l0_entries, max_l1_runs, and bloom_bits_per_key must be >= 1".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum TxIndexError {
    InvalidConfig(String),
    Io(io::Error),
    Codec(String),
}

impl fmt::Display for TxIndexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid index config: {msg}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Codec(msg) => write!(f, "format/codec error: {msg}"),
        }
    }
}

impl std::error::Error for TxIndexError {}

impl From<io::Error> for TxIndexError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TxIndexStats {
    pub key_kind: IndexKeyKind,
    pub partition_bits: u8,
    pub anchor_bits: u8,
    pub num_partitions: usize,
    pub l0_entries: u64,
    pub l1_runs: usize,
    pub l1_entries: u64,
    pub l2_entries: u64,
    pub total_entries: u64,
    pub l2_anchor_ram_bytes: usize,
    pub l1_anchor_ram_bytes: usize,
    pub l1_bloom_ram_bytes: usize,
    pub total_ram_bytes: usize,
    pub resident_bits_per_key: f64,
    pub ssd_file_bytes: u64,
    pub l1_flushes: u64,
    pub l2_compactions: u64,
    pub ssd_reads: u64,
    pub adaptive_8k_reads: u64,
    pub extra_boundary_reads: u64,
    pub l1_bloom_skips: u64,
    pub l0_hits: u64,
    pub l1_hits: u64,
    pub l2_hits: u64,
    pub misses: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct TxIndexMeta {
    format_version: u32,
    config: TxIndexConfig,
    next_l1_run_id: u64,
    l1_run_ids: Vec<u64>,
    l2_generations: Vec<u64>,
}

struct L1Run {
    id: u64,
    file: SortedFile,
    bloom: BlockedBloomFilter,
}

enum L0Locations {
    One(TxLocation),
    Many(Vec<TxLocation>),
}

impl L0Locations {
    #[inline(always)]
    fn push_unique(&mut self, loc: TxLocation) -> bool {
        match self {
            Self::One(existing) => {
                if *existing == loc {
                    return false;
                }
                let prev = *existing;
                *self = Self::Many(vec![prev, loc]);
                true
            }
            Self::Many(vec) => {
                if vec.contains(&loc) {
                    return false;
                }
                vec.push(loc);
                true
            }
        }
    }

    #[inline(always)]
    fn first(&self) -> Option<&TxLocation> {
        match self {
            Self::One(loc) => Some(loc),
            Self::Many(vec) => vec.first(),
        }
    }

    #[inline(always)]
    fn extend_into(&self, out: &mut Vec<TxLocation>) {
        match self {
            Self::One(loc) => out.push(*loc),
            Self::Many(vec) => out.extend_from_slice(vec),
        }
    }
}

pub struct SortedTxIndex {
    dir: PathBuf,
    config: TxIndexConfig,
    l0: HashMap<u64, L0Locations>,
    l0_bulk: Vec<IndexEntry>,
    l0_count: usize,
    wal: File,
    l1_runs: Vec<L1Run>,
    l2_parts: Vec<Option<SortedFile>>,
    next_l1_run_id: u64,
    l2_generations: Vec<u64>,
    l1_flushes: u64,
    l2_compactions: u64,
    counters: LookupCounters,
}

impl SortedTxIndex {
    pub fn create(dir: impl AsRef<Path>, config: TxIndexConfig) -> Result<Self, TxIndexError> {
        config.validate()?;
        let dir = dir.as_ref().to_path_buf();
        if dir.exists() {
            if fs::read_dir(&dir)?.next().is_some() {
                return Err(TxIndexError::InvalidConfig(format!(
                    "target directory {} is not empty",
                    dir.display()
                )));
            }
        } else {
            fs::create_dir_all(&dir)?;
        }
        fs::create_dir_all(dir.join(L1_DIR))?;
        fs::create_dir_all(dir.join(L2_DIR))?;

        let num_parts = config.num_partitions();
        let meta = TxIndexMeta {
            format_version: 1,
            config,
            next_l1_run_id: 1,
            l1_run_ids: Vec::new(),
            l2_generations: vec![0; num_parts],
        };
        write_meta_atomic(&dir.join(META_FILE), &meta, config.sync_writes)?;
        let wal = reset_wal(&dir.join(WAL_FILE), config.sync_writes)?;

        let mut l2_parts = Vec::with_capacity(num_parts);
        for _ in 0..num_parts {
            l2_parts.push(None);
        }

        Ok(Self {
            dir,
            config,
            l0: HashMap::new(),
            l0_bulk: if config.bulk_no_wal {
                Vec::with_capacity(config.max_l0_entries)
            } else {
                Vec::new()
            },
            l0_count: 0,
            wal,
            l1_runs: Vec::new(),
            l2_parts,
            next_l1_run_id: 1,
            l2_generations: vec![0; num_parts],
            l1_flushes: 0,
            l2_compactions: 0,
            counters: LookupCounters::default(),
        })
    }

    pub fn open(dir: impl AsRef<Path>, verify_records: bool) -> Result<Self, TxIndexError> {
        let dir = dir.as_ref().to_path_buf();
        let meta_bytes = fs::read(dir.join(META_FILE))?;
        let meta: TxIndexMeta = serde_json::from_slice(&meta_bytes)
            .map_err(|e| TxIndexError::Codec(format!("parse {}: {e}", META_FILE)))?;
        if meta.format_version != 1 {
            return Err(TxIndexError::Codec(format!(
                "unsupported format_version {}",
                meta.format_version
            )));
        }
        meta.config.validate()?;
        let num_parts = meta.config.num_partitions();
        if meta.l2_generations.len() != num_parts {
            return Err(TxIndexError::Codec("l2_generations length mismatch".into()));
        }

        let mut l2_parts = Vec::with_capacity(num_parts);
        let l2_dir = dir.join(L2_DIR);
        for p in 0..num_parts {
            let path = l2_path(&l2_dir, p);
            if path.exists() {
                let sf = load_sorted_file(
                    &path,
                    meta.config.key_kind,
                    meta.config.partition_bits,
                    meta.config.anchor_bits,
                    p as u32,
                    verify_records,
                )?;
                l2_parts.push(Some(sf));
            } else {
                l2_parts.push(None);
            }
        }

        let mut l1_runs = Vec::with_capacity(meta.l1_run_ids.len());
        let l1_dir = dir.join(L1_DIR);
        for &run_id in &meta.l1_run_ids {
            let path = l1_path(&l1_dir, run_id);
            let sf = load_sorted_file(
                &path,
                meta.config.key_kind,
                0,
                meta.config.anchor_bits,
                0,
                verify_records,
            )?;
            let bloom = rebuild_l1_bloom(&sf, meta.config.bloom_bits_per_key)?;
            l1_runs.push(L1Run {
                id: run_id,
                file: sf,
                bloom,
            });
        }

        let wal_path = dir.join(WAL_FILE);
        let wal_entries = read_wal(&wal_path)?;
        let mut l0: HashMap<u64, L0Locations> = HashMap::new();
        let mut l0_count = 0usize;
        for (key64, loc) in wal_entries {
            match l0.entry(key64) {
                std::collections::hash_map::Entry::Vacant(v) => {
                    v.insert(L0Locations::One(loc));
                    l0_count += 1;
                }
                std::collections::hash_map::Entry::Occupied(mut o) => {
                    if o.get_mut().push_unique(loc) {
                        l0_count += 1;
                    }
                }
            }
        }
        let wal = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&wal_path)?;

        Ok(Self {
            dir,
            config: meta.config,
            l0,
            l0_bulk: if meta.config.bulk_no_wal {
                Vec::with_capacity(meta.config.max_l0_entries)
            } else {
                Vec::new()
            },
            l0_count,
            wal,
            l1_runs,
            l2_parts,
            next_l1_run_id: meta.next_l1_run_id,
            l2_generations: meta.l2_generations,
            l1_flushes: 0,
            l2_compactions: 0,
            counters: LookupCounters::default(),
        })
    }

    pub fn open_or_create(
        dir: impl AsRef<Path>,
        default_config: TxIndexConfig,
        verify_records: bool,
    ) -> Result<Self, TxIndexError> {
        if dir.as_ref().join(META_FILE).exists() {
            Self::open(dir, verify_records)
        } else {
            Self::create(dir, default_config)
        }
    }

    pub fn config(&self) -> TxIndexConfig {
        self.config
    }

    pub fn insert(&mut self, entry: IndexEntry) -> Result<(), TxIndexError> {
        self.insert_batch(std::slice::from_ref(&entry))
    }

    pub fn insert_signature(
        &mut self,
        signature: &Signature64,
        slot: u32,
        tx_index: u16,
    ) -> Result<(), TxIndexError> {
        self.insert(IndexEntry::from_signature(signature, slot, tx_index))
    }

    pub fn insert_message_hash(
        &mut self,
        message_hash: &MessageHash32,
        slot: u32,
        tx_index: u16,
    ) -> Result<(), TxIndexError> {
        self.insert(IndexEntry::from_message_hash(message_hash, slot, tx_index))
    }

    pub fn insert_batch(&mut self, entries: &[IndexEntry]) -> Result<(), TxIndexError> {
        if entries.is_empty() {
            return Ok(());
        }
        if self.config.bulk_no_wal {
            self.l0_bulk.extend_from_slice(entries);
            self.l0_count = self.l0_bulk.len();
        } else {
            let mut wal_batch = Vec::with_capacity(entries.len());
            for entry in entries {
                let loc = entry.location();
                let inserted = match self.l0.entry(entry.key64) {
                    std::collections::hash_map::Entry::Vacant(v) => {
                        v.insert(L0Locations::One(loc));
                        true
                    }
                    std::collections::hash_map::Entry::Occupied(mut o) => {
                        o.get_mut().push_unique(loc)
                    }
                };
                if inserted {
                    self.l0_count += 1;
                    wal_batch.push((entry.key64, loc));
                }
            }
            if !wal_batch.is_empty() {
                append_wal_batch(&mut self.wal, &wal_batch, self.config.sync_writes)?;
            }
        }
        if self.l0_count >= self.config.max_l0_entries {
            self.flush_l0()?;
        }
        if self.l1_runs.len() >= self.config.max_l1_runs {
            self.compact_l1_to_l2()?;
        }
        Ok(())
    }

    pub fn flush_l0(&mut self) -> Result<bool, TxIndexError> {
        if self.l0_count == 0 {
            return Ok(false);
        }
        let anchor_bits = self.config.anchor_bits;
        if self.config.bulk_no_wal && !self.l0_bulk.is_empty() {
            self.l0_bulk.sort_unstable_by(|a, b| {
                let ka = (
                    global_anchor_of(a.key64, anchor_bits),
                    suffix32_of(a.key64, anchor_bits),
                    a.slot,
                    a.tx_index,
                );
                let kb = (
                    global_anchor_of(b.key64, anchor_bits),
                    suffix32_of(b.key64, anchor_bits),
                    b.slot,
                    b.tx_index,
                );
                ka.cmp(&kb)
            });
            self.l0_bulk.dedup_by(|a, b| {
                global_anchor_of(a.key64, anchor_bits) == global_anchor_of(b.key64, anchor_bits)
                    && suffix32_of(a.key64, anchor_bits) == suffix32_of(b.key64, anchor_bits)
                    && a.slot == b.slot
                    && a.tx_index == b.tx_index
            });
            let run_id = self.next_l1_run_id;
            self.next_l1_run_id += 1;
            let run_path = l1_path(&self.dir.join(L1_DIR), run_id);
            let (sf, bloom) = write_sorted_file_from_entries(
                &run_path,
                self.config.key_kind,
                anchor_bits,
                run_id,
                self.config.bloom_bits_per_key,
                &self.l0_bulk,
                self.config.sync_writes,
            )?;
            self.l0_bulk.clear();
            self.l0_count = 0;
            self.l1_runs.push(L1Run {
                id: run_id,
                file: sf,
                bloom,
            });
            self.persist_meta()?;
            self.l1_flushes += 1;
            return Ok(true);
        }

        let mut rows: Vec<(usize, u32, u32, u16, u64)> = Vec::with_capacity(self.l0_count);
        for (key64, locs) in self.l0.drain() {
            let anchor = global_anchor_of(key64, anchor_bits);
            let suffix = suffix32_of(key64, anchor_bits);
            let bkey = bloom_key(key64, anchor_bits);
            match locs {
                L0Locations::One(loc) => rows.push((anchor, suffix, loc.slot, loc.tx_index, bkey)),
                L0Locations::Many(vec) => {
                    for loc in vec {
                        rows.push((anchor, suffix, loc.slot, loc.tx_index, bkey));
                    }
                }
            }
        }
        self.l0_count = 0;
        rows.sort_unstable_by(|a, b| (a.0, a.1, a.2, a.3).cmp(&(b.0, b.1, b.2, b.3)));

        let num_anchors = 1usize << anchor_bits;
        let mut counts = vec![0u64; num_anchors];
        let mut bloom = BlockedBloomFilter::new(rows.len(), self.config.bloom_bits_per_key);
        let mut merge_records = Vec::with_capacity(rows.len());
        for (anchor, suffix, slot, tx_index, bkey) in rows {
            counts[anchor] += 1;
            bloom.insert(bkey);
            merge_records.push(MergeRecord {
                local_anchor: anchor as u32,
                suffix32: suffix,
                slot,
                tx_index,
            });
        }

        let run_id = self.next_l1_run_id;
        self.next_l1_run_id += 1;
        let run_path = l1_path(&self.dir.join(L1_DIR), run_id);
        let sf = write_sorted_file_from_slice(
            &run_path,
            self.config.key_kind,
            0,
            anchor_bits,
            0,
            run_id,
            &counts,
            &merge_records,
            self.config.sync_writes,
        )?;
        self.l1_runs.push(L1Run {
            id: run_id,
            file: sf,
            bloom,
        });
        self.persist_meta()?;
        self.wal = reset_wal(&self.dir.join(WAL_FILE), self.config.sync_writes)?;
        self.l1_flushes += 1;
        Ok(true)
    }

    pub fn compact(&mut self) -> Result<(), TxIndexError> {
        self.flush_l0()?;
        self.compact_l1_to_l2()?;
        Ok(())
    }

    pub fn compact_l1_to_l2(&mut self) -> Result<(), TxIndexError> {
        if self.l1_runs.is_empty() {
            return Ok(());
        }
        let p_bits = self.config.partition_bits;
        let a_bits = self.config.anchor_bits;
        let local_bits = self.config.local_anchor_bits();
        let num_parts = self.config.num_partitions();
        let local_anchors = 1usize << local_bits;
        let l2_dir = self.dir.join(L2_DIR);
        let key_kind = self.config.key_kind;
        let sync_writes = self.config.sync_writes;

        let active_parts: Vec<usize> = (0..num_parts)
            .filter(|&p| {
                let g_start = p * local_anchors;
                let g_end = g_start + local_anchors;
                self.l1_runs
                    .iter()
                    .any(|r| r.file.anchor_offset(g_end) > r.file.anchor_offset(g_start))
            })
            .collect();

        if !active_parts.is_empty() {
            let worker_count = std::thread::available_parallelism()
                .map(usize::from)
                .unwrap_or(4)
                .clamp(1, 8)
                .min(active_parts.len());
            let next_part_idx = std::sync::atomic::AtomicUsize::new(0);
            let l1_runs = &self.l1_runs;
            let l2_parts = &self.l2_parts;
            let l2_generations = &self.l2_generations;
            let l2_dir_ref = &l2_dir;

            let results = std::thread::scope(
                |scope| -> Result<Vec<(usize, SortedFile, u64)>, TxIndexError> {
                    let mut handles = Vec::with_capacity(worker_count);
                    for _ in 0..worker_count {
                        handles.push(scope.spawn(
                            || -> Result<Vec<(usize, SortedFile, u64)>, TxIndexError> {
                                let mut out = Vec::new();
                                loop {
                                    let idx = next_part_idx.fetch_add(1, Ordering::Relaxed);
                                    let Some(&p) = active_parts.get(idx) else {
                                        break;
                                    };
                                    let g_start = p * local_anchors;
                                    let g_end = g_start + local_anchors;
                                    let mut sources: Vec<MergeSource> =
                                        Vec::with_capacity(l1_runs.len() + 1);
                                    for run in l1_runs {
                                        if let Some(src) =
                                            MergeSource::new_l1(&run.file, g_start, g_end)?
                                        {
                                            sources.push(src);
                                        }
                                    }
                                    if let Some(existing_l2) = &l2_parts[p]
                                        && existing_l2.entries > 0
                                    {
                                        sources.push(MergeSource::new_l2(existing_l2)?);
                                    }
                                    let next_gen = l2_generations[p] + 1;
                                    let part_path = l2_path(l2_dir_ref, p);
                                    let new_sf = stream_merge_to_sorted_file(
                                        &part_path,
                                        key_kind,
                                        p_bits,
                                        a_bits,
                                        p as u32,
                                        next_gen,
                                        local_anchors,
                                        &mut sources,
                                        sync_writes,
                                    )?;
                                    out.push((p, new_sf, next_gen));
                                }
                                Ok(out)
                            },
                        ));
                    }
                    let mut merged = Vec::with_capacity(active_parts.len());
                    for h in handles {
                        let chunk = h.join().map_err(|_| {
                            TxIndexError::Codec("L2 compaction worker panicked".into())
                        })??;
                        merged.extend(chunk);
                    }
                    Ok(merged)
                },
            )?;

            for (p, new_sf, next_gen) in results {
                self.l2_parts[p] = Some(new_sf);
                self.l2_generations[p] = next_gen;
            }
        }

        let old_runs = std::mem::take(&mut self.l1_runs);
        self.persist_meta()?;
        for run in old_runs {
            let path = run.file.path.clone();
            drop(run);
            let _ = fs::remove_file(path);
        }
        self.l2_compactions += 1;
        Ok(())
    }

    #[inline]
    pub fn locate_signature(&self, sig: &Signature64) -> Result<Option<TxLocation>, TxIndexError> {
        self.locate_key64(sig_key64(sig))
    }

    pub fn locate_signature_candidates(
        &self,
        sig: &Signature64,
    ) -> Result<Vec<TxLocation>, TxIndexError> {
        self.locate_key64_candidates(sig_key64(sig))
    }

    #[inline]
    pub fn locate_message_hash(
        &self,
        hash: &MessageHash32,
    ) -> Result<Option<TxLocation>, TxIndexError> {
        self.locate_key64(msg_key64(hash))
    }

    pub fn locate_message_hash_candidates(
        &self,
        hash: &MessageHash32,
    ) -> Result<Vec<TxLocation>, TxIndexError> {
        self.locate_key64_candidates(msg_key64(hash))
    }

    #[inline]
    pub fn locate_key64(&self, key64: u64) -> Result<Option<TxLocation>, TxIndexError> {
        if !self.l0.is_empty()
            && let Some(locs) = self.l0.get(&key64)
            && let Some(&first) = locs.first()
        {
            self.counters.l0_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(Some(first));
        }

        let bkey = bloom_key(key64, self.config.anchor_bits);
        let g_anchor = global_anchor_of(key64, self.config.anchor_bits);
        let suffix = suffix32_of(key64, self.config.anchor_bits);

        for run in self.l1_runs.iter().rev() {
            if !run.bloom.may_contain(bkey) {
                self.counters.l1_bloom_skips.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if let Some(first) = lookup_first_in_file(
                &run.file,
                g_anchor,
                suffix,
                self.config.adaptive_8k_margin,
                &self.counters,
            )? {
                self.counters.l1_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(Some(first));
            }
        }

        let p = partition_of(key64, self.config.partition_bits);
        if let Some(part) = &self.l2_parts[p] {
            let l_anchor = local_anchor_of(
                key64,
                self.config.partition_bits,
                self.config.local_anchor_bits(),
            );
            if let Some(first) = lookup_first_in_file(
                part,
                l_anchor,
                suffix,
                self.config.adaptive_8k_margin,
                &self.counters,
            )? {
                self.counters.l2_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(Some(first));
            }
        }

        self.counters.misses.fetch_add(1, Ordering::Relaxed);
        Ok(None)
    }

    pub fn locate_key64_candidates(&self, key64: u64) -> Result<Vec<TxLocation>, TxIndexError> {
        let mut out = Vec::new();
        if !self.l0.is_empty()
            && let Some(locs) = self.l0.get(&key64)
        {
            locs.extend_into(&mut out);
        }
        if !self.l0_bulk.is_empty() {
            for e in &self.l0_bulk {
                if e.key64 == key64 {
                    out.push(e.location());
                }
            }
        }

        let bkey = bloom_key(key64, self.config.anchor_bits);
        let g_anchor = global_anchor_of(key64, self.config.anchor_bits);
        let suffix = suffix32_of(key64, self.config.anchor_bits);

        for run in self.l1_runs.iter().rev() {
            if !run.bloom.may_contain(bkey) {
                self.counters.l1_bloom_skips.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            lookup_all_in_file(
                &run.file,
                g_anchor,
                suffix,
                self.config.adaptive_8k_margin,
                &self.counters,
                &mut out,
            )?;
        }

        let p = partition_of(key64, self.config.partition_bits);
        if let Some(part) = &self.l2_parts[p] {
            let l_anchor = local_anchor_of(
                key64,
                self.config.partition_bits,
                self.config.local_anchor_bits(),
            );
            lookup_all_in_file(
                part,
                l_anchor,
                suffix,
                self.config.adaptive_8k_margin,
                &self.counters,
                &mut out,
            )?;
        }

        if out.len() > 1 {
            out.sort_unstable_by_key(|l| (l.slot, l.tx_index));
            out.dedup();
        }
        Ok(out)
    }

    pub fn stats(&self) -> TxIndexStats {
        let l1_entries: u64 = self.l1_runs.iter().map(|r| r.file.entries).sum();
        let l2_entries: u64 = self
            .l2_parts
            .iter()
            .filter_map(|p| p.as_ref().map(|f| f.entries))
            .sum();
        let total_entries = self.l0_count as u64 + l1_entries + l2_entries;
        let l2_anchor_ram_bytes: usize = self
            .l2_parts
            .iter()
            .filter_map(|p| p.as_ref().map(SortedFile::resident_anchor_bytes))
            .sum();
        let l1_anchor_ram_bytes: usize = self
            .l1_runs
            .iter()
            .map(|r| r.file.resident_anchor_bytes())
            .sum();
        let l1_bloom_ram_bytes: usize = self.l1_runs.iter().map(|r| r.bloom.heap_bytes()).sum();
        let total_ram_bytes = l2_anchor_ram_bytes + l1_anchor_ram_bytes + l1_bloom_ram_bytes;
        let ssd_file_bytes: u64 = self.l1_runs.iter().map(|r| r.file.file_bytes).sum::<u64>()
            + self
                .l2_parts
                .iter()
                .filter_map(|p| p.as_ref().map(|f| f.file_bytes))
                .sum::<u64>();
        let bits = if total_entries > 0 {
            (total_ram_bytes as f64 * 8.0) / (total_entries as f64)
        } else {
            0.0
        };
        TxIndexStats {
            key_kind: self.config.key_kind,
            partition_bits: self.config.partition_bits,
            anchor_bits: self.config.anchor_bits,
            num_partitions: self.config.num_partitions(),
            l0_entries: self.l0_count as u64,
            l1_runs: self.l1_runs.len(),
            l1_entries,
            l2_entries,
            total_entries,
            l2_anchor_ram_bytes,
            l1_anchor_ram_bytes,
            l1_bloom_ram_bytes,
            total_ram_bytes,
            resident_bits_per_key: bits,
            ssd_file_bytes,
            l1_flushes: self.l1_flushes,
            l2_compactions: self.l2_compactions,
            ssd_reads: self.counters.ssd_reads.load(Ordering::Relaxed),
            adaptive_8k_reads: self.counters.adaptive_8k_reads.load(Ordering::Relaxed),
            extra_boundary_reads: self.counters.extra_boundary_reads.load(Ordering::Relaxed),
            l1_bloom_skips: self.counters.l1_bloom_skips.load(Ordering::Relaxed),
            l0_hits: self.counters.l0_hits.load(Ordering::Relaxed),
            l1_hits: self.counters.l1_hits.load(Ordering::Relaxed),
            l2_hits: self.counters.l2_hits.load(Ordering::Relaxed),
            misses: self.counters.misses.load(Ordering::Relaxed),
        }
    }

    fn persist_meta(&self) -> io::Result<()> {
        let meta = TxIndexMeta {
            format_version: 1,
            config: self.config,
            next_l1_run_id: self.next_l1_run_id,
            l1_run_ids: self.l1_runs.iter().map(|r| r.id).collect(),
            l2_generations: self.l2_generations.clone(),
        };
        write_meta_atomic(&self.dir.join(META_FILE), &meta, self.config.sync_writes)
    }
}

fn append_wal_batch(file: &mut File, entries: &[(u64, TxLocation)], sync: bool) -> io::Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let count = u32::try_from(entries.len()).map_err(|_| invalid("WAL batch exceeds u32::MAX"))?;
    let mut hasher = blake3::Hasher::new();
    let count_bytes = count.to_le_bytes();
    hasher.update(&count_bytes);

    let mut payload = Vec::with_capacity(4 + entries.len() * WAL_ENTRY_BYTES + 32);
    payload.extend_from_slice(&count_bytes);
    for &(key64, loc) in entries {
        let mut rec = [0u8; WAL_ENTRY_BYTES];
        rec[0..8].copy_from_slice(&key64.to_le_bytes());
        rec[8..12].copy_from_slice(&loc.slot.to_le_bytes());
        rec[12..14].copy_from_slice(&loc.tx_index.to_le_bytes());
        hasher.update(&rec);
        payload.extend_from_slice(&rec);
    }
    payload.extend_from_slice(hasher.finalize().as_bytes());
    file.write_all(&payload)?;
    if sync {
        file.sync_data()?;
    }
    Ok(())
}

fn read_wal(path: &Path) -> io::Result<Vec<(u64, TxLocation)>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let mut data = Vec::new();
    File::open(path)?.read_to_end(&mut data)?;
    let mut cursor = 0usize;
    let mut out = Vec::new();
    while cursor + 4 <= data.len() {
        let count = u32::from_le_bytes(data[cursor..cursor + 4].try_into().unwrap()) as usize;
        let Some(body_bytes) = count.checked_mul(WAL_ENTRY_BYTES) else {
            break;
        };
        let Some(frame_end) = cursor
            .checked_add(4)
            .and_then(|v| v.checked_add(body_bytes))
            .and_then(|v| v.checked_add(32))
            .filter(|&end| end <= data.len())
        else {
            break;
        };
        let checksum_start = frame_end - 32;
        if blake3::hash(&data[cursor..checksum_start]).as_bytes()
            != &data[checksum_start..frame_end]
        {
            break;
        }
        for rec in data[cursor + 4..checksum_start].chunks_exact(WAL_ENTRY_BYTES) {
            let key64 = u64::from_le_bytes(rec[0..8].try_into().unwrap());
            let slot = u32::from_le_bytes(rec[8..12].try_into().unwrap());
            let tx_index = u16::from_le_bytes(rec[12..14].try_into().unwrap());
            out.push((key64, TxLocation { slot, tx_index }));
        }
        cursor = frame_end;
    }
    Ok(out)
}

fn reset_wal(path: &Path, sync: bool) -> io::Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)?;
    if sync {
        file.sync_all()?;
    }
    Ok(file)
}

fn l1_path(l1_dir: &Path, run_id: u64) -> PathBuf {
    l1_dir.join(format!("run_{run_id:06}.bztx"))
}

fn l2_path(l2_dir: &Path, part_id: usize) -> PathBuf {
    l2_dir.join(format!("part_{part_id:03}.bztx"))
}

fn write_meta_atomic(path: &Path, meta: &TxIndexMeta, sync: bool) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(meta)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let (temp, mut file) = TempSibling::create(path)?;
    file.write_all(&bytes)?;
    file.flush()?;
    if sync {
        file.sync_all()?;
    }
    drop(file);
    fs::rename(&temp.path, path)?;
    std::mem::forget(temp);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::solana_message_hash;
    use std::sync::atomic::AtomicU64;

    static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "blockzilla-txindex-test-{}-{}",
                std::process::id(),
                seq
            ));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn fake_sig(id: u64) -> Signature64 {
        let mut sig = [0u8; 64];
        sig[0..32].copy_from_slice(&solana_message_hash(&id.to_le_bytes()));
        sig[32..64].copy_from_slice(&solana_message_hash(&(id + 1_000_000_000).to_le_bytes()));
        sig
    }

    #[test]
    fn signature_and_message_hash_indexes_compact_and_reopen() {
        let sig_dir = TempDir::new();
        let mut sig_cfg = TxIndexConfig::for_signatures(10);
        sig_cfg.partition_bits = 6;
        sig_cfg.max_l0_entries = 800;
        sig_cfg.max_l1_runs = 3;

        let msg_dir = TempDir::new();
        let mut msg_cfg = TxIndexConfig::for_message_hashes(10);
        msg_cfg.partition_bits = 6;
        msg_cfg.max_l0_entries = 800;
        msg_cfg.max_l1_runs = 3;

        let mut sig_idx = SortedTxIndex::create(&sig_dir.0, sig_cfg).unwrap();
        let mut msg_idx = SortedTxIndex::create(&msg_dir.0, msg_cfg).unwrap();

        let n = 10_000u64;
        let sigs: Vec<(Signature64, MessageHash32, u32, u16)> = (0..n)
            .map(|id| {
                (
                    fake_sig(id),
                    solana_message_hash(&id.to_le_bytes()),
                    355_000_000 + (id / 500) as u32,
                    (id % 500) as u16,
                )
            })
            .collect();

        for chunk in sigs.chunks(250) {
            let sig_entries: Vec<_> = chunk
                .iter()
                .map(|(s, _, slot, tx)| IndexEntry::from_signature(s, *slot, *tx))
                .collect();
            let msg_entries: Vec<_> = chunk
                .iter()
                .map(|(_, m, slot, tx)| IndexEntry::from_message_hash(m, *slot, *tx))
                .collect();
            sig_idx.insert_batch(&sig_entries).unwrap();
            msg_idx.insert_batch(&msg_entries).unwrap();
        }
        drop(sig_idx);
        drop(msg_idx);

        let mut sig_reopen = SortedTxIndex::open(&sig_dir.0, true).unwrap();
        let mut msg_reopen = SortedTxIndex::open(&msg_dir.0, true).unwrap();
        sig_reopen.compact().unwrap();
        msg_reopen.compact().unwrap();

        let st_before = sig_reopen.stats();
        for (sig, msg, slot, tx) in &sigs {
            let expected = TxLocation {
                slot: *slot,
                tx_index: *tx,
            };
            assert!(
                sig_reopen
                    .locate_signature_candidates(sig)
                    .unwrap()
                    .contains(&expected)
            );
            assert!(
                msg_reopen
                    .locate_message_hash_candidates(msg)
                    .unwrap()
                    .contains(&expected)
            );
        }
        let st_after = sig_reopen.stats();
        assert_eq!(
            st_after.extra_boundary_reads - st_before.extra_boundary_reads,
            0
        );
    }

    #[test]
    fn bulk_no_wal_insert_flush_compact_and_lookup() {
        let dir = TempDir::new();
        let mut cfg = TxIndexConfig::for_message_hashes(10);
        cfg.partition_bits = 4;
        cfg.max_l0_entries = 600;
        cfg.max_l1_runs = 2;
        cfg.bulk_no_wal = true;

        let mut idx = SortedTxIndex::create(&dir.0, cfg).unwrap();
        let rows: Vec<(MessageHash32, u32, u16)> = (0..3_000u64)
            .map(|i| {
                (
                    solana_message_hash(&i.to_le_bytes()),
                    400_000_000 + (i / 100) as u32,
                    (i % 100) as u16,
                )
            })
            .collect();

        // Include duplicate re-inserts to exercise in-place dedup and multi-L1 compaction.
        for chunk in rows.chunks(250) {
            let entries: Vec<_> = chunk
                .iter()
                .map(|(h, slot, tx)| IndexEntry::from_message_hash(h, *slot, *tx))
                .collect();
            idx.insert_batch(&entries).unwrap();
        }
        let dup_entries: Vec<_> = rows[..100]
            .iter()
            .map(|(h, slot, tx)| IndexEntry::from_message_hash(h, *slot, *tx))
            .collect();
        idx.insert_batch(&dup_entries).unwrap();

        idx.compact().unwrap();
        drop(idx);

        let reopened = SortedTxIndex::open(&dir.0, true).unwrap();
        for (h, slot, tx) in &rows {
            let found = reopened.locate_message_hash_candidates(h).unwrap();
            assert_eq!(
                found,
                vec![TxLocation {
                    slot: *slot,
                    tx_index: *tx,
                }]
            );
        }
    }
}
