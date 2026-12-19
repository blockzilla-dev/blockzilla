//! Full-hash (`32B` lossless `message_hash`) 2-stage partitioned index (`BZTX02`).
//!
//! Stage 1 appends one sorted `BZRN02` run per epoch into 256 top-byte partition files
//! (`stage1/part-000.runs .. part-255.runs`) with crash-safe checkpoint truncation.
//! Stage 2 stream-merges one partition at a time into `l2/part-000.bztx .. part-255.bztx`,
//! stripping the top `strip_bytes` (`1..=3`) implied by `(partition, local_anchor)` so
//! 26-bit anchors yield `39 B/tx` records on disk with lossless 256-bit reconstruction.

use crate::format::{LookupCounters, PAGE_BYTES, TempSibling, invalid, read_exact_at};
use crate::key::{
    FullMsgEntry, FullTxLocation, MessageHash32, MessageHashAlgo, Signature64,
    format_message_hash_bs58,
};
use serde::{Deserialize, Serialize};
use std::{
    cmp::{Ordering as CmpOrdering, Reverse},
    collections::{BinaryHeap, HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{self, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::SystemTime,
};

pub const DEFAULT_SIG_FD_CACHE: usize = 256;

pub const FULL_SORTED_MAGIC: &[u8; 8] = b"BZTX02\0\0";
pub const FULL_RUN_MAGIC: &[u8; 8] = b"BZRN02\0\0";
pub const FULL_SORTED_FORMAT_VERSION: u16 = 1;
pub const FULL_HEADER_LEN: usize = 256;
pub const FULL_RUN_HEADER_LEN: usize = 24;
pub const FULL_NUM_PARTITIONS: usize = 256;
pub const STAGE1_RECORD_BYTES: usize = 41; // [hash[1..32] (31B), slot (4B), tx_index (2B), sig_ordinal (4B)]

const IO_CHUNK: usize = 64 * 1024;
const STREAM_WRITE_BUF_BYTES: usize = 4 * 1024 * 1024;
const STAGE2_READ_BUDGET_BYTES: usize = 128 * 1024 * 1024;
const ADAPTIVE_8K_MARGIN: usize = 1024;
const STAGE1_DIR: &str = "stage1";
const STAGE1_CHECKPOINT: &str = "checkpoint.json";
const L2_DIR: &str = "l2";
const META_FILE: &str = "meta.json";
pub const DUPLICATES_FILE: &str = "duplicate_message_hashes.jsonl";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DuplicateMsgHashGroup {
    pub message_hash: String,
    pub count: usize,
    pub locations: Vec<FullTxLocation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stage1Checkpoint {
    #[serde(default)]
    hash_algo: MessageHashAlgo,
    completed_epochs: Vec<u64>,
    part_committed_bytes: Vec<u64>,
    part_run_counts: Vec<u32>,
    total_entries: u64,
}

impl Default for Stage1Checkpoint {
    fn default() -> Self {
        Self {
            hash_algo: MessageHashAlgo::Blake3,
            completed_epochs: Vec::new(),
            part_committed_bytes: vec![0u64; FULL_NUM_PARTITIONS],
            part_run_counts: vec![0u32; FULL_NUM_PARTITIONS],
            total_entries: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullMsgEpochCommit {
    pub epoch: u64,
    pub entries_written: u64,
    pub bytes_written: u64,
    pub spilled: bool,
    #[serde(default)]
    pub commit_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullMsgIndexMeta {
    pub format_version: u16,
    #[serde(default)]
    pub hash_algo: MessageHashAlgo,
    pub partition_bits: u8,
    pub anchor_bits: u8,
    pub strip_bytes: u8,
    pub record_bytes: u8,
    pub total_entries: u64,
    pub total_file_bytes: u64,
    #[serde(default)]
    pub unique_message_hashes: u64,
    #[serde(default)]
    pub duplicate_message_hash_groups: u64,
    #[serde(default)]
    pub duplicate_message_hash_entries: u64,
    #[serde(default)]
    pub max_locations_per_message_hash: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullMsgIndexStats {
    #[serde(default)]
    pub hash_algo: MessageHashAlgo,
    pub total_entries: u64,
    pub total_file_bytes: u64,
    pub resident_anchor_bytes: usize,
    pub anchor_bits: u8,
    pub strip_bytes: u8,
    pub record_bytes: u8,
    pub ssd_reads: u64,
    pub single_read_hits: u64,
    pub extra_boundary_reads: u64,
    pub hits: u64,
    pub misses: u64,
}

#[inline]
pub fn stage1_layout_for_anchor_bits(anchor_bits: u8) -> io::Result<(u8, usize, usize)> {
    if anchor_bits < 8 || anchor_bits > 28 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "BZTX02 anchor_bits must be in 8..=28",
        ));
    }
    let strip = if anchor_bits >= 24 {
        3u8
    } else if anchor_bits >= 16 {
        2u8
    } else {
        1u8
    };
    let suffix_len = 32 - (strip as usize);
    let record_bytes = suffix_len + 10;
    Ok((strip, suffix_len, record_bytes))
}

#[inline]
fn pack_stage1_record(entry: &FullMsgEntry) -> [u8; STAGE1_RECORD_BYTES] {
    let mut rec = [0u8; STAGE1_RECORD_BYTES];
    rec[0..31].copy_from_slice(&entry.message_hash[1..32]);
    // Big-endian location tail sorts duplicate message_hashes chronologically by (slot, tx_index, sig_ordinal).
    rec[31..35].copy_from_slice(&entry.slot.to_be_bytes());
    rec[35..37].copy_from_slice(&entry.tx_index.to_be_bytes());
    rec[37..41].copy_from_slice(&entry.sig_ordinal.to_be_bytes());
    rec
}

#[inline]
fn decode_loc_from_tail(tail10: &[u8]) -> FullTxLocation {
    FullTxLocation {
        slot: u32::from_be_bytes(tail10[0..4].try_into().unwrap()),
        tx_index: u16::from_be_bytes(tail10[4..6].try_into().unwrap()),
        sig_ordinal: u32::from_be_bytes(tail10[6..10].try_into().unwrap()),
    }
}

#[inline]
fn local_anchor_from_stage1(rec: &[u8; STAGE1_RECORD_BYTES], local_anchor_bits: u8) -> usize {
    if local_anchor_bits == 0 {
        0
    } else {
        let top = u32::from_be_bytes([rec[0], rec[1], rec[2], rec[3]]);
        (top >> (32 - local_anchor_bits)) as usize
    }
}

#[inline]
fn reconstruct_message_hash(
    partition: u8,
    local_anchor: usize,
    anchor_bits: u8,
    strip_bytes: usize,
    rec_suffix: &[u8],
) -> MessageHash32 {
    let local_bits = anchor_bits - 8;
    let global_anchor = (u32::from(partition) << local_bits) | (local_anchor as u32);
    let top_be = (global_anchor << (32 - anchor_bits)).to_be_bytes();
    let mut hash = [0u8; 32];
    hash[..strip_bytes].copy_from_slice(&top_be[..strip_bytes]);
    hash[strip_bytes..32].copy_from_slice(rec_suffix);
    hash
}

#[inline]
fn stage1_part_path(stage1_dir: &Path, partition: usize) -> PathBuf {
    stage1_dir.join(format!("part-{partition:03}.runs"))
}

#[inline]
fn l2_part_path(l2_dir: &Path, partition: usize) -> PathBuf {
    l2_dir.join(format!("part-{partition:03}.bztx"))
}

fn write_atomic_bytes(path: &Path, bytes: &[u8], sync: bool) -> io::Result<()> {
    let (temp, mut file) = TempSibling::create(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    if sync {
        file.sync_all()?;
    }
    drop(file);
    fs::rename(&temp.path, path)?;
    std::mem::forget(temp);
    Ok(())
}

fn build_run_header(record_count: u64, epoch: u64) -> [u8; FULL_RUN_HEADER_LEN] {
    let mut hdr = [0u8; FULL_RUN_HEADER_LEN];
    hdr[0..8].copy_from_slice(FULL_RUN_MAGIC);
    hdr[8..16].copy_from_slice(&record_count.to_le_bytes());
    hdr[16..24].copy_from_slice(&epoch.to_le_bytes());
    hdr
}

fn write_run_bytes(
    file: &mut File,
    epoch: u64,
    sorted_dedup_records: &[[u8; STAGE1_RECORD_BYTES]],
) -> io::Result<u64> {
    let hdr = build_run_header(sorted_dedup_records.len() as u64, epoch);
    file.write_all(&hdr)?;
    let byte_len = sorted_dedup_records.len() * STAGE1_RECORD_BYTES;
    if byte_len > 0 {
        let raw = unsafe {
            std::slice::from_raw_parts(sorted_dedup_records.as_ptr() as *const u8, byte_len)
        };
        file.write_all(raw)?;
    }
    Ok((FULL_RUN_HEADER_LEN + byte_len) as u64)
}

#[inline]
fn write_stage1_record_slice(
    writer: &mut BufWriter<File>,
    slice: &[[u8; STAGE1_RECORD_BYTES]],
) -> io::Result<()> {
    let byte_len = slice.len() * STAGE1_RECORD_BYTES;
    if byte_len > 0 {
        let raw = unsafe { std::slice::from_raw_parts(slice.as_ptr() as *const u8, byte_len) };
        writer.write_all(raw)?;
    }
    Ok(())
}

fn sort_non_empty_buckets_parallel(buckets: &mut [Vec<[u8; STAGE1_RECORD_BYTES]>]) {
    let active: Vec<usize> = buckets
        .iter()
        .enumerate()
        .filter_map(|(idx, b)| (!b.is_empty()).then_some(idx))
        .collect();
    if active.is_empty() {
        return;
    }
    let workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .clamp(1, 8)
        .min(active.len());

    if workers <= 1 {
        for idx in active {
            buckets[idx].sort_unstable();
            buckets[idx].dedup();
        }
        return;
    }

    let mut owned: Vec<(usize, Vec<[u8; STAGE1_RECORD_BYTES]>)> = active
        .iter()
        .map(|&p| (p, std::mem::take(&mut buckets[p])))
        .collect();
    let chunk_size = owned.len().div_ceil(workers);
    std::thread::scope(|scope| {
        for slice in owned.chunks_mut(chunk_size) {
            scope.spawn(move || {
                for (_, vec) in slice {
                    vec.sort_unstable();
                    vec.dedup();
                }
            });
        }
    });
    for (p, vec) in owned {
        buckets[p] = vec;
    }
}

struct Stage1CommitState {
    stage1_dir: PathBuf,
    sync_writes: bool,
    checkpoint: Stage1Checkpoint,
}

enum PendingCommitPayload {
    InMemory(Vec<Vec<[u8; STAGE1_RECORD_BYTES]>>),
    Spilled {
        spill_dir: PathBuf,
        spill_counts: Vec<u32>,
    },
}

fn execute_stage1_epoch_commit(
    mut state: Stage1CommitState,
    epoch: u64,
    payload: PendingCommitPayload,
    max_merge_workers: usize,
) -> io::Result<(Stage1CommitState, FullMsgEpochCommit)> {
    let t0 = std::time::Instant::now();
    let mut epoch_entries = 0u64;
    let mut epoch_bytes = 0u64;
    let had_spills: bool;

    match payload {
        PendingCommitPayload::InMemory(mut mem_buckets) => {
            had_spills = false;
            sort_non_empty_buckets_parallel(&mut mem_buckets);
            for (p, bucket) in mem_buckets.iter().enumerate() {
                if bucket.is_empty() {
                    continue;
                }
                let part_path = stage1_part_path(&state.stage1_dir, p);
                let mut file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&part_path)?;
                let written = write_run_bytes(&mut file, epoch, bucket)?;
                if state.sync_writes {
                    file.sync_all()?;
                }
                state.checkpoint.part_committed_bytes[p] += written;
                state.checkpoint.part_run_counts[p] += 1;
                epoch_entries += bucket.len() as u64;
                epoch_bytes += written;
            }
        }
        PendingCommitPayload::Spilled {
            spill_dir,
            spill_counts,
        } => {
            had_spills = true;
            let active_parts: Vec<usize> = spill_counts
                .iter()
                .enumerate()
                .filter_map(|(p, &c)| (c > 0).then_some(p))
                .collect();
            let next_idx = AtomicUsize::new(0);
            let workers = std::thread::available_parallelism()
                .map(usize::from)
                .unwrap_or(2)
                .clamp(1, max_merge_workers.max(1))
                .min(active_parts.len().max(1));
            let stage1_dir = &state.stage1_dir;
            let sync_writes = state.sync_writes;

            let outcomes = std::thread::scope(|scope| -> io::Result<Vec<(usize, u64, u64)>> {
                let mut handles = Vec::with_capacity(workers);
                for _ in 0..workers {
                    handles.push(scope.spawn(|| -> io::Result<Vec<(usize, u64, u64)>> {
                        let mut local = Vec::new();
                        loop {
                            let i = next_idx.fetch_add(1, Ordering::Relaxed);
                            let Some(&p) = active_parts.get(i) else {
                                break;
                            };
                            let tmp_path = spill_dir.join(format!("part-{p:03}.tmp"));
                            let part_path = stage1_part_path(stage1_dir, p);
                            let (cnt, written) = merge_spill_file_into_stage1(
                                &tmp_path,
                                &part_path,
                                epoch,
                                sync_writes,
                            )?;
                            local.push((p, cnt, written));
                        }
                        Ok(local)
                    }));
                }
                let mut all = Vec::new();
                for h in handles {
                    let part = h
                        .join()
                        .map_err(|_| io::Error::other("epoch spill merge panicked"))??;
                    all.extend(part);
                }
                Ok(all)
            })?;

            for (p, cnt, written) in outcomes {
                state.checkpoint.part_committed_bytes[p] += written;
                state.checkpoint.part_run_counts[p] += 1;
                epoch_entries += cnt;
                epoch_bytes += written;
            }
            if spill_dir.exists() {
                fs::remove_dir_all(&spill_dir)?;
            }
        }
    }

    if !state.checkpoint.completed_epochs.contains(&epoch) {
        state.checkpoint.completed_epochs.push(epoch);
    }
    state.checkpoint.total_entries += epoch_entries;

    let cp_bytes = serde_json::to_vec_pretty(&state.checkpoint)
        .map_err(|e| io::Error::other(format!("serialize stage1 checkpoint: {e}")))?;
    write_atomic_bytes(
        &state.stage1_dir.join(STAGE1_CHECKPOINT),
        &cp_bytes,
        state.sync_writes,
    )?;

    let commit_ms = t0.elapsed().as_secs_f64() * 1000.0;
    Ok((
        state,
        FullMsgEpochCommit {
            epoch,
            entries_written: epoch_entries,
            bytes_written: epoch_bytes,
            spilled: had_spills,
            commit_ms,
        },
    ))
}

/// Independent per-epoch Stage 1 bucket collector and NVMe spiller (`Send`), enabling multiple
/// epochs to decode, hash, and spill concurrently while commits to `stage1/part-XXX.runs` stay
/// strictly serialized through [`FullMsgStage1Writer::submit_prepared_epoch`].
pub struct FullMsgEpochSpiller {
    epoch: u64,
    hash_algo: MessageHashAlgo,
    max_buffer_entries: usize,
    spill_dir: PathBuf,
    spill_counts: Vec<u32>,
    buckets: Vec<Vec<[u8; STAGE1_RECORD_BYTES]>>,
    buffered_entries: usize,
}

/// Completed per-epoch Stage 1 payload ready to be committed into `stage1/part-XXX.runs`.
pub struct FullMsgPreparedEpoch {
    epoch: u64,
    hash_algo: MessageHashAlgo,
    payload: PendingCommitPayload,
}

impl FullMsgPreparedEpoch {
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn hash_algo(&self) -> MessageHashAlgo {
        self.hash_algo
    }
}

impl FullMsgEpochSpiller {
    pub fn new(
        spill_base_dir: &Path,
        epoch: u64,
        max_buffer_entries: usize,
        hash_algo: MessageHashAlgo,
    ) -> io::Result<Self> {
        if max_buffer_entries == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_buffer_entries must be >= 1",
            ));
        }
        let spill_dir = spill_base_dir.join(format!("tmp-epoch-{epoch}"));
        if spill_dir.exists() {
            fs::remove_dir_all(&spill_dir)?;
        }
        Ok(Self {
            epoch,
            hash_algo,
            max_buffer_entries,
            spill_dir,
            spill_counts: vec![0u32; FULL_NUM_PARTITIONS],
            buckets: (0..FULL_NUM_PARTITIONS).map(|_| Vec::new()).collect(),
            buffered_entries: 0,
        })
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn hash_algo(&self) -> MessageHashAlgo {
        self.hash_algo
    }

    pub fn push_batch(&mut self, entries: &[FullMsgEntry]) -> io::Result<()> {
        for entry in entries {
            let p = usize::from(entry.message_hash[0]);
            self.buckets[p].push(pack_stage1_record(entry));
        }
        self.buffered_entries += entries.len();
        if self.buffered_entries >= self.max_buffer_entries {
            self.spill_buckets()?;
        }
        Ok(())
    }

    fn spill_buckets(&mut self) -> io::Result<()> {
        if self.buffered_entries == 0 {
            return Ok(());
        }
        fs::create_dir_all(&self.spill_dir)?;
        sort_non_empty_buckets_parallel(&mut self.buckets);
        for (p, bucket) in self.buckets.iter_mut().enumerate() {
            if bucket.is_empty() {
                continue;
            }
            let tmp_path = self.spill_dir.join(format!("part-{p:03}.tmp"));
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&tmp_path)?;
            write_run_bytes(&mut file, self.epoch, bucket)?;
            self.spill_counts[p] += 1;
            bucket.clear();
        }
        self.buffered_entries = 0;
        Ok(())
    }

    /// Flush any remaining in-memory entries (spilling if prior spills exist) and release working
    /// buffers, returning an owned payload ready for [`FullMsgStage1Writer::submit_prepared_epoch`].
    pub fn finish_payload(mut self) -> io::Result<FullMsgPreparedEpoch> {
        let had_spills = self.spill_counts.iter().any(|&c| c > 0);
        let payload = if had_spills {
            if self.buffered_entries > 0 {
                self.spill_buckets()?;
            }
            PendingCommitPayload::Spilled {
                spill_dir: self.spill_dir,
                spill_counts: self.spill_counts,
            }
        } else {
            if self.spill_dir.exists() {
                let _ = fs::remove_dir_all(&self.spill_dir);
            }
            PendingCommitPayload::InMemory(self.buckets)
        };
        Ok(FullMsgPreparedEpoch {
            epoch: self.epoch,
            hash_algo: self.hash_algo,
            payload,
        })
    }
}

/// Crash-safe Stage 1 writer accumulating per-epoch sorted `BZRN02` runs across 256 partitions.
///
/// Supports both synchronous (`finish_epoch`) and depth-1 overlapped asynchronous commits
/// (`submit_epoch_commit` + `wait_pending_commit`) so Epoch `N` flushes NVMe spills to Stage 1
/// while Epoch `N+1` decodes and hashes on CPU.
pub struct FullMsgStage1Writer {
    hash_algo: MessageHashAlgo,
    spill_base_dir: PathBuf,
    max_buffer_entries: usize,
    commit_state: Option<Stage1CommitState>,
    pending_commit:
        Option<std::thread::JoinHandle<io::Result<(Stage1CommitState, FullMsgEpochCommit)>>>,
    completed_set: HashSet<u64>,
    completed_epochs_cache: Vec<u64>,
    last_committed_bytes: u64,
    buckets: Vec<Vec<[u8; STAGE1_RECORD_BYTES]>>,
    buffered_entries: usize,
    active_epoch: Option<u64>,
    epoch_spill_dir: Option<PathBuf>,
    epoch_spill_counts: Vec<u32>,
}

impl Drop for FullMsgStage1Writer {
    fn drop(&mut self) {
        if let Some(handle) = self.pending_commit.take() {
            let _ = handle.join();
        }
    }
}

impl FullMsgStage1Writer {
    pub fn open_or_create(
        root: impl AsRef<Path>,
        spill_dir: Option<PathBuf>,
        max_buffer_entries: usize,
        sync_writes: bool,
    ) -> io::Result<Self> {
        Self::open_or_create_with_algo(
            root,
            spill_dir,
            max_buffer_entries,
            sync_writes,
            MessageHashAlgo::Blake3,
        )
    }

    pub fn open_or_create_with_algo(
        root: impl AsRef<Path>,
        spill_dir: Option<PathBuf>,
        max_buffer_entries: usize,
        sync_writes: bool,
        hash_algo: MessageHashAlgo,
    ) -> io::Result<Self> {
        if max_buffer_entries == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_buffer_entries must be >= 1",
            ));
        }
        let root = root.as_ref();
        let stage1_dir = root.join(STAGE1_DIR);
        fs::create_dir_all(&stage1_dir)?;
        let spill_base_dir = match spill_dir {
            Some(dir) => {
                fs::create_dir_all(&dir)?;
                dir
            }
            None => stage1_dir.clone(),
        };

        let cp_path = stage1_dir.join(STAGE1_CHECKPOINT);
        let checkpoint: Stage1Checkpoint = if cp_path.exists() {
            let bytes = fs::read(&cp_path)?;
            let parsed: Stage1Checkpoint = serde_json::from_slice(&bytes)
                .map_err(|e| invalid(&format!("corrupt stage1 checkpoint.json: {e}")))?;
            if parsed.part_committed_bytes.len() != FULL_NUM_PARTITIONS
                || parsed.part_run_counts.len() != FULL_NUM_PARTITIONS
            {
                return Err(invalid(
                    "stage1 checkpoint partition vector length mismatch",
                ));
            }
            if parsed.hash_algo != hash_algo {
                return Err(invalid(&format!(
                    "stage1 checkpoint hash_algo mismatch: existing directory uses '{}', requested '{}'",
                    parsed.hash_algo, hash_algo
                )));
            }
            parsed
        } else {
            Stage1Checkpoint {
                hash_algo,
                ..Stage1Checkpoint::default()
            }
        };

        // Recover cleanly from any crash mid-epoch by truncating every .runs file back to
        // its last committed checkpoint boundary.
        for (p, &committed) in checkpoint.part_committed_bytes.iter().enumerate() {
            let part_path = stage1_part_path(&stage1_dir, p);
            if part_path.exists() {
                let len = fs::metadata(&part_path)?.len();
                if len != committed {
                    if len < committed {
                        return Err(invalid(&format!(
                            "stage1 part-{p:03}.runs truncated below checkpoint ({len} < {committed})"
                        )));
                    }
                    let f = OpenOptions::new().write(true).open(&part_path)?;
                    f.set_len(committed)?;
                }
            } else if committed > 0 {
                return Err(invalid(&format!(
                    "stage1 part-{p:03}.runs missing with committed bytes {committed}"
                )));
            }
        }

        let completed_set: HashSet<u64> = checkpoint.completed_epochs.iter().copied().collect();
        let completed_epochs_cache = checkpoint.completed_epochs.clone();
        let last_committed_bytes = checkpoint.part_committed_bytes.iter().sum();
        let buckets = (0..FULL_NUM_PARTITIONS).map(|_| Vec::new()).collect();

        Ok(Self {
            hash_algo,
            spill_base_dir,
            max_buffer_entries,
            commit_state: Some(Stage1CommitState {
                stage1_dir,
                sync_writes,
                checkpoint,
            }),
            pending_commit: None,
            completed_set,
            completed_epochs_cache,
            last_committed_bytes,
            buckets,
            buffered_entries: 0,
            active_epoch: None,
            epoch_spill_dir: None,
            epoch_spill_counts: vec![0u32; FULL_NUM_PARTITIONS],
        })
    }

    pub fn hash_algo(&self) -> MessageHashAlgo {
        self.hash_algo
    }

    pub fn is_epoch_completed(&self, epoch: u64) -> bool {
        self.completed_set.contains(&epoch)
    }

    pub fn completed_epochs(&self) -> &[u64] {
        &self.completed_epochs_cache
    }

    pub fn total_committed_bytes(&self) -> u64 {
        self.last_committed_bytes
    }

    pub fn begin_epoch(&mut self, epoch: u64) -> io::Result<()> {
        for b in &mut self.buckets {
            b.clear();
        }
        self.buffered_entries = 0;
        self.epoch_spill_counts.fill(0);
        let spill_dir = self.spill_base_dir.join(format!("tmp-epoch-{epoch}"));
        if spill_dir.exists() {
            fs::remove_dir_all(&spill_dir)?;
        }
        self.epoch_spill_dir = Some(spill_dir);
        self.active_epoch = Some(epoch);
        Ok(())
    }

    pub fn push_batch(&mut self, entries: &[FullMsgEntry]) -> io::Result<()> {
        if self.active_epoch.is_none() {
            return Err(invalid("push_batch called without begin_epoch"));
        }
        for entry in entries {
            let p = usize::from(entry.message_hash[0]);
            self.buckets[p].push(pack_stage1_record(entry));
        }
        self.buffered_entries += entries.len();
        if self.buffered_entries >= self.max_buffer_entries {
            self.spill_buckets_to_epoch_tmp()?;
        }
        Ok(())
    }

    fn spill_buckets_to_epoch_tmp(&mut self) -> io::Result<()> {
        if self.buffered_entries == 0 {
            return Ok(());
        }
        let epoch = self
            .active_epoch
            .ok_or_else(|| invalid("spill called without active epoch"))?;
        let spill_dir = self
            .epoch_spill_dir
            .as_ref()
            .ok_or_else(|| invalid("missing epoch_spill_dir"))?
            .clone();
        fs::create_dir_all(&spill_dir)?;

        sort_non_empty_buckets_parallel(&mut self.buckets);
        for (p, bucket) in self.buckets.iter_mut().enumerate() {
            if bucket.is_empty() {
                continue;
            }
            let tmp_path = spill_dir.join(format!("part-{p:03}.tmp"));
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&tmp_path)?;
            write_run_bytes(&mut file, epoch, bucket)?;
            self.epoch_spill_counts[p] += 1;
            bucket.clear();
        }
        self.buffered_entries = 0;
        Ok(())
    }

    /// Wait for any in-flight background epoch commit to finish cleanly.
    pub fn wait_pending_commit(&mut self) -> io::Result<Option<FullMsgEpochCommit>> {
        let Some(handle) = self.pending_commit.take() else {
            return Ok(None);
        };
        let (state, commit) = handle
            .join()
            .map_err(|_| io::Error::other("stage1 background commit thread panicked"))??;
        self.completed_set.insert(commit.epoch);
        if !self.completed_epochs_cache.contains(&commit.epoch) {
            self.completed_epochs_cache.push(commit.epoch);
        }
        self.last_committed_bytes = state.checkpoint.part_committed_bytes.iter().sum();
        self.commit_state = Some(state);
        Ok(Some(commit))
    }

    /// Enqueue `epoch` to commit asynchronously on a background thread (waiting for at most one
    /// prior in-flight epoch commit for depth-1 backpressure) and return the previously completed
    /// commit receipt if one was in flight.
    pub fn submit_epoch_commit(&mut self, epoch: u64) -> io::Result<Option<FullMsgEpochCommit>> {
        if self.active_epoch != Some(epoch) {
            return Err(invalid(
                "submit_epoch_commit epoch mismatch with begin_epoch",
            ));
        }
        let had_spills = self.epoch_spill_counts.iter().any(|&c| c > 0);
        let payload = if had_spills {
            if self.buffered_entries > 0 {
                self.spill_buckets_to_epoch_tmp()?;
            }
            let sd = self
                .epoch_spill_dir
                .take()
                .ok_or_else(|| invalid("missing spill dir on multi-spill commit"))?;
            let counts = std::mem::replace(
                &mut self.epoch_spill_counts,
                vec![0u32; FULL_NUM_PARTITIONS],
            );
            PendingCommitPayload::Spilled {
                spill_dir: sd,
                spill_counts: counts,
            }
        } else {
            if let Some(ref sd) = self.epoch_spill_dir.take()
                && sd.exists()
            {
                let _ = fs::remove_dir_all(sd);
            }
            let empty_buckets = (0..FULL_NUM_PARTITIONS).map(|_| Vec::new()).collect();
            let mem_buckets = std::mem::replace(&mut self.buckets, empty_buckets);
            self.epoch_spill_counts.fill(0);
            PendingCommitPayload::InMemory(mem_buckets)
        };

        self.buffered_entries = 0;
        self.active_epoch = None;

        let prev_commit = self.wait_pending_commit()?;
        let state = self
            .commit_state
            .take()
            .ok_or_else(|| invalid("missing Stage1CommitState after wait_pending_commit"))?;
        let handle = std::thread::Builder::new()
            .name(format!("stage1-commit-{epoch}"))
            .spawn(move || execute_stage1_epoch_commit(state, epoch, payload, 4))?;
        self.pending_commit = Some(handle);
        Ok(prev_commit)
    }

    pub fn spill_base_dir(&self) -> &Path {
        &self.spill_base_dir
    }

    /// Create an independent per-epoch [`FullMsgEpochSpiller`] backed by `spill_base_dir/tmp-epoch-{epoch}`.
    pub fn start_epoch_spiller(
        &self,
        epoch: u64,
        max_buffer_entries: usize,
    ) -> io::Result<FullMsgEpochSpiller> {
        FullMsgEpochSpiller::new(
            &self.spill_base_dir,
            epoch,
            max_buffer_entries,
            self.hash_algo,
        )
    }

    /// Enqueue a prepared epoch (produced by [`FullMsgEpochSpiller::finish_payload`]) for
    /// background commit, waiting on at most one prior in-flight commit for backpressure.
    pub fn submit_prepared_epoch(
        &mut self,
        prepared: FullMsgPreparedEpoch,
    ) -> io::Result<Option<FullMsgEpochCommit>> {
        if prepared.hash_algo != self.hash_algo {
            return Err(invalid(&format!(
                "prepared epoch {} hash_algo '{}' does not match stage1 writer '{}'",
                prepared.epoch, prepared.hash_algo, self.hash_algo
            )));
        }
        let prev_commit = self.wait_pending_commit()?;
        let state = self
            .commit_state
            .take()
            .ok_or_else(|| invalid("missing Stage1CommitState after wait_pending_commit"))?;
        let epoch = prepared.epoch;
        let payload = prepared.payload;
        let handle = std::thread::Builder::new()
            .name(format!("stage1-commit-{epoch}"))
            .spawn(move || execute_stage1_epoch_commit(state, epoch, payload, 4))?;
        self.pending_commit = Some(handle);
        Ok(prev_commit)
    }

    pub fn finish_epoch(&mut self, epoch: u64) -> io::Result<FullMsgEpochCommit> {
        let _ = self.submit_epoch_commit(epoch)?;
        self.wait_pending_commit()?
            .ok_or_else(|| invalid("missing Stage1 commit result after finish_epoch"))
    }
}

struct RunDescriptor {
    data_offset: u64,
    record_count: u64,
}

fn scan_run_descriptors(path: &Path) -> io::Result<Vec<RunDescriptor>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file_len = fs::metadata(path)?.len();
    let mut file = File::open(path)?;
    let mut runs = Vec::new();
    let mut off = 0u64;
    let mut hdr = [0u8; FULL_RUN_HEADER_LEN];
    while off < file_len {
        if off + FULL_RUN_HEADER_LEN as u64 > file_len {
            return Err(invalid("truncated BZRN02 run header"));
        }
        file.seek(SeekFrom::Start(off))?;
        file.read_exact(&mut hdr)?;
        if &hdr[0..8] != FULL_RUN_MAGIC {
            return Err(invalid("invalid BZRN02 run magic"));
        }
        let record_count = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        let data_offset = off + FULL_RUN_HEADER_LEN as u64;
        let data_bytes = record_count
            .checked_mul(STAGE1_RECORD_BYTES as u64)
            .ok_or_else(|| invalid("BZRN02 run size overflow"))?;
        if data_offset + data_bytes > file_len {
            return Err(invalid("truncated BZRN02 run payload"));
        }
        if record_count > 0 {
            runs.push(RunDescriptor {
                data_offset,
                record_count,
            });
        }
        off = data_offset + data_bytes;
    }
    Ok(runs)
}

struct Stage1RunCursor<'a> {
    file: &'a File,
    offset: u64,
    remaining_records: u64,
    buf: Vec<u8>,
    pos: usize,
    filled: usize,
}

impl<'a> Stage1RunCursor<'a> {
    fn open(file: &'a File, desc: &RunDescriptor, buf_bytes: usize) -> io::Result<Self> {
        let aligned_cap = (buf_bytes / STAGE1_RECORD_BYTES).max(1) * STAGE1_RECORD_BYTES;
        let mut cursor = Self {
            file,
            offset: desc.data_offset,
            remaining_records: desc.record_count,
            buf: vec![0u8; aligned_cap],
            pos: 0,
            filled: 0,
        };
        cursor.refill()?;
        Ok(cursor)
    }

    fn refill(&mut self) -> io::Result<()> {
        if self.remaining_records == 0 {
            self.pos = 0;
            self.filled = 0;
            return Ok(());
        }
        let max_bytes = (self.remaining_records * STAGE1_RECORD_BYTES as u64)
            .min(self.buf.len() as u64) as usize;
        read_exact_at(self.file, &mut self.buf[..max_bytes], self.offset)?;
        self.offset += max_bytes as u64;
        self.pos = 0;
        self.filled = max_bytes;
        Ok(())
    }

    #[inline]
    fn current(&self) -> Option<[u8; STAGE1_RECORD_BYTES]> {
        if self.pos + STAGE1_RECORD_BYTES <= self.filled {
            let mut rec = [0u8; STAGE1_RECORD_BYTES];
            rec.copy_from_slice(&self.buf[self.pos..self.pos + STAGE1_RECORD_BYTES]);
            Some(rec)
        } else {
            None
        }
    }

    #[inline]
    fn advance(&mut self) -> io::Result<Option<[u8; STAGE1_RECORD_BYTES]>> {
        self.pos += STAGE1_RECORD_BYTES;
        self.remaining_records -= 1;
        if self.pos + STAGE1_RECORD_BYTES > self.filled && self.remaining_records > 0 {
            self.refill()?;
        }
        Ok(self.current())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct HeapEntry {
    rec: [u8; STAGE1_RECORD_BYTES],
    run_idx: usize,
}

impl Ord for HeapEntry {
    #[inline]
    fn cmp(&self, other: &Self) -> CmpOrdering {
        self.rec
            .cmp(&other.rec)
            .then_with(|| self.run_idx.cmp(&other.run_idx))
    }
}

impl PartialOrd for HeapEntry {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

fn kway_merge_stage1_runs<F>(run_path: &Path, runs: &[RunDescriptor], mut emit: F) -> io::Result<()>
where
    F: FnMut(&[u8; STAGE1_RECORD_BYTES]) -> io::Result<()>,
{
    if runs.is_empty() {
        return Ok(());
    }
    let shared_file = File::open(run_path)?;
    let buf_bytes = (STAGE2_READ_BUDGET_BYTES / runs.len().max(1)).clamp(32 * 1024, 1024 * 1024);

    if runs.len() == 1 {
        let mut cursor = Stage1RunCursor::open(&shared_file, &runs[0], buf_bytes)?;
        let mut last: Option<[u8; STAGE1_RECORD_BYTES]> = None;
        let mut cur = cursor.current();
        while let Some(rec) = cur {
            if last.as_ref() != Some(&rec) {
                emit(&rec)?;
                last = Some(rec);
            }
            cur = cursor.advance()?;
        }
        return Ok(());
    }

    let mut cursors = Vec::with_capacity(runs.len());
    let mut heap = BinaryHeap::with_capacity(runs.len());
    for (idx, desc) in runs.iter().enumerate() {
        let cursor = Stage1RunCursor::open(&shared_file, desc, buf_bytes)?;
        if let Some(rec) = cursor.current() {
            heap.push(Reverse(HeapEntry { rec, run_idx: idx }));
        }
        cursors.push(cursor);
    }

    let mut last: Option<[u8; STAGE1_RECORD_BYTES]> = None;
    while let Some(Reverse(HeapEntry { rec, run_idx })) = heap.pop() {
        if let Some(next_rec) = cursors[run_idx].advance()? {
            heap.push(Reverse(HeapEntry {
                rec: next_rec,
                run_idx,
            }));
        }
        if last.as_ref() != Some(&rec) {
            emit(&rec)?;
            last = Some(rec);
        }
    }
    Ok(())
}

fn merge_spill_file_into_stage1(
    spill_path: &Path,
    stage1_part_path: &Path,
    epoch: u64,
    sync: bool,
) -> io::Result<(u64, u64)> {
    let runs = scan_run_descriptors(spill_path)?;
    if runs.is_empty() {
        return Ok((0, 0));
    }
    let mut out_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(stage1_part_path)?;
    let start_off = out_file.seek(SeekFrom::End(0))?;
    out_file.write_all(&build_run_header(0, epoch))?;

    let mut count = 0u64;
    let mut writer = BufWriter::with_capacity(STREAM_WRITE_BUF_BYTES, out_file);
    let mut batch: Vec<[u8; STAGE1_RECORD_BYTES]> = Vec::with_capacity(4096);
    kway_merge_stage1_runs(spill_path, &runs, |rec| {
        batch.push(*rec);
        count += 1;
        if batch.len() >= 4096 {
            write_stage1_record_slice(&mut writer, &batch)?;
            batch.clear();
        }
        Ok(())
    })?;
    if !batch.is_empty() {
        write_stage1_record_slice(&mut writer, &batch)?;
        batch.clear();
    }
    writer.flush()?;
    let mut inner = writer.into_inner().map_err(|e| e.into_error())?;
    inner.seek(SeekFrom::Start(start_off))?;
    inner.write_all(&build_run_header(count, epoch))?;
    inner.flush()?;
    if sync {
        inner.sync_all()?;
    }
    let total_written = (FULL_RUN_HEADER_LEN as u64) + count * (STAGE1_RECORD_BYTES as u64);
    Ok((count, total_written))
}

#[allow(clippy::too_many_arguments)]
fn build_bztx02_header(
    hash_algo: MessageHashAlgo,
    anchor_bits: u8,
    strip_bytes: u8,
    record_bytes: u8,
    partition_id: u32,
    entries: u64,
    local_anchors: usize,
    records_offset: u64,
    anchors_hash: &[u8; 32],
    records_hash: &[u8; 32],
) -> [u8; FULL_HEADER_LEN] {
    let anchors_bytes = ((local_anchors + 1) * 8) as u64;
    let records_bytes = entries * u64::from(record_bytes);
    let mut hdr = [0u8; FULL_HEADER_LEN];
    hdr[0..8].copy_from_slice(FULL_SORTED_MAGIC);
    hdr[8..10].copy_from_slice(&FULL_SORTED_FORMAT_VERSION.to_le_bytes());
    hdr[10..12].copy_from_slice(&(FULL_HEADER_LEN as u16).to_le_bytes());
    hdr[12] = 8u8;
    hdr[13] = anchor_bits;
    hdr[14] = strip_bytes;
    hdr[15] = record_bytes;
    hdr[16..20].copy_from_slice(&partition_id.to_le_bytes());
    hdr[20] = hash_algo.to_u8();
    hdr[24..32].copy_from_slice(&entries.to_le_bytes());
    hdr[32..40].copy_from_slice(&(local_anchors as u64).to_le_bytes());
    hdr[40..48].copy_from_slice(&(FULL_HEADER_LEN as u64).to_le_bytes());
    hdr[48..56].copy_from_slice(&anchors_bytes.to_le_bytes());
    hdr[56..64].copy_from_slice(&records_offset.to_le_bytes());
    hdr[64..72].copy_from_slice(&records_bytes.to_le_bytes());
    hdr[80..112].copy_from_slice(anchors_hash);
    hdr[112..144].copy_from_slice(records_hash);
    let hdr_hash = *blake3::hash(&hdr[..224]).as_bytes();
    hdr[224..256].copy_from_slice(&hdr_hash);
    hdr
}

struct PartitionFinalizeStats {
    entries: u64,
    file_bytes: u64,
    unique_hashes: u64,
    dup_groups: u64,
    dup_entries: u64,
    max_locs: u32,
}

fn part_dups_tmp_path(l2_part_path: &Path, partition: usize) -> PathBuf {
    l2_part_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!("part-{partition:03}.dups.jsonl"))
}

fn flush_dup_group(
    dups_writer: &mut Option<BufWriter<File>>,
    dups_path: &Path,
    partition: usize,
    tail31: &[u8; 31],
    locs: &[FullTxLocation],
    unique_hashes: &mut u64,
    dup_groups: &mut u64,
    dup_entries: &mut u64,
    max_locs: &mut u32,
) -> io::Result<()> {
    *unique_hashes += 1;
    let n = locs.len();
    if n > *max_locs as usize {
        *max_locs = n as u32;
    }
    if n > 1 {
        *dup_groups += 1;
        *dup_entries += (n - 1) as u64;
        if dups_writer.is_none() {
            let f = File::create(dups_path)?;
            *dups_writer = Some(BufWriter::with_capacity(64 * 1024, f));
        }
        let mut msg_hash = [0u8; 32];
        msg_hash[0] = partition as u8;
        msg_hash[1..32].copy_from_slice(tail31);
        let group = DuplicateMsgHashGroup {
            message_hash: format_message_hash_bs58(&msg_hash),
            count: n,
            locations: locs.to_vec(),
        };
        let w = dups_writer.as_mut().unwrap();
        serde_json::to_writer(&mut *w, &group)
            .map_err(|e| io::Error::other(format!("serialize duplicate group: {e}")))?;
        w.write_all(b"\n")?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn finalize_single_partition(
    stage1_part_path: &Path,
    l2_part_path: &Path,
    spill_dir: Option<&Path>,
    partition: usize,
    hash_algo: MessageHashAlgo,
    anchor_bits: u8,
    strip_bytes: u8,
    record_bytes: usize,
    keep_stage1: bool,
    sync_writes: bool,
) -> io::Result<PartitionFinalizeStats> {
    // Resume check: if final L2 partition already exists and Stage 1 was already removed,
    // read its verified header counts instead of overwriting.
    if l2_part_path.exists() && (!stage1_part_path.exists() || keep_stage1) {
        if !stage1_part_path.exists() {
            let shard = load_full_partition_file(
                l2_part_path,
                partition as u32,
                anchor_bits,
                hash_algo,
                false,
            )?;
            return Ok(PartitionFinalizeStats {
                entries: shard.entries,
                file_bytes: shard.file_bytes,
                unique_hashes: shard.entries,
                dup_groups: 0,
                dup_entries: 0,
                max_locs: if shard.entries > 0 { 1 } else { 0 },
            });
        }
    }

    let local_bits = anchor_bits - 8;
    let local_anchors = 1usize << local_bits;
    let anchors_bytes = ((local_anchors + 1) * 8) as u64;
    let raw_end = (FULL_HEADER_LEN as u64) + anchors_bytes;
    let records_offset = (raw_end + PAGE_BYTES as u64 - 1) & !(PAGE_BYTES as u64 - 1);

    let runs = scan_run_descriptors(stage1_part_path)?;

    // Optional NVMe copy when merging multiple runs to avoid random HDD seeks.
    struct CopyGuard(Option<PathBuf>);
    impl Drop for CopyGuard {
        fn drop(&mut self) {
            if let Some(ref p) = self.0 {
                let _ = fs::remove_file(p);
            }
        }
    }
    let mut _copy_guard = CopyGuard(None);
    let merge_src_path: &Path = if runs.len() > 1
        && let Some(sd) = spill_dir
        && sd != stage1_part_path.parent().unwrap_or(sd)
    {
        fs::create_dir_all(sd)?;
        let staged = sd.join(format!(
            "merge-part-{partition:03}.{}.runs",
            std::process::id()
        ));
        fs::copy(stage1_part_path, &staged)?;
        _copy_guard.0 = Some(staged);
        _copy_guard.0.as_deref().unwrap()
    } else {
        stage1_part_path
    };

    let (temp, mut file) = TempSibling::create(l2_part_path)?;
    file.seek(SeekFrom::Start(records_offset))?;

    let dups_path = part_dups_tmp_path(l2_part_path, partition);
    if dups_path.exists() {
        let _ = fs::remove_file(&dups_path);
    }
    let mut dups_writer: Option<BufWriter<File>> = None;
    let mut cur_hash_tail: Option<[u8; 31]> = None;
    let mut cur_locs: Vec<FullTxLocation> = Vec::with_capacity(4);
    let mut unique_hashes = 0u64;
    let mut dup_groups = 0u64;
    let mut dup_entries = 0u64;
    let mut max_locs = 0u32;

    let mut writer = BufWriter::with_capacity(STREAM_WRITE_BUF_BYTES, file);
    let mut counts = vec![0u64; local_anchors];
    let mut rec_hasher = blake3::Hasher::new();
    let mut batch_buf = Vec::with_capacity(IO_CHUNK);
    let slice_start = usize::from(strip_bytes) - 1;

    kway_merge_stage1_runs(merge_src_path, &runs, |rec| {
        let tail31: &[u8; 31] = rec[0..31].try_into().unwrap();
        let loc = decode_loc_from_tail(&rec[31..41]);
        match &cur_hash_tail {
            Some(prev) if prev == tail31 => {
                cur_locs.push(loc);
            }
            Some(prev) => {
                flush_dup_group(
                    &mut dups_writer,
                    &dups_path,
                    partition,
                    prev,
                    &cur_locs,
                    &mut unique_hashes,
                    &mut dup_groups,
                    &mut dup_entries,
                    &mut max_locs,
                )?;
                cur_hash_tail = Some(*tail31);
                cur_locs.clear();
                cur_locs.push(loc);
            }
            None => {
                cur_hash_tail = Some(*tail31);
                cur_locs.clear();
                cur_locs.push(loc);
            }
        }

        let local_anchor = local_anchor_from_stage1(rec, local_bits);
        counts[local_anchor] += 1;
        let out_rec = &rec[slice_start..STAGE1_RECORD_BYTES];
        batch_buf.extend_from_slice(out_rec);
        if batch_buf.len() >= IO_CHUNK {
            rec_hasher.update(&batch_buf);
            writer.write_all(&batch_buf)?;
            batch_buf.clear();
        }
        Ok(())
    })?;

    if let Some(prev) = cur_hash_tail.take() {
        flush_dup_group(
            &mut dups_writer,
            &dups_path,
            partition,
            &prev,
            &cur_locs,
            &mut unique_hashes,
            &mut dup_groups,
            &mut dup_entries,
            &mut max_locs,
        )?;
    }
    if let Some(mut w) = dups_writer {
        w.flush()?;
    }

    if !batch_buf.is_empty() {
        rec_hasher.update(&batch_buf);
        writer.write_all(&batch_buf)?;
        batch_buf.clear();
    }
    writer.flush()?;
    let mut inner = writer.into_inner().map_err(|e| e.into_error())?;

    let mut prefix_ends = Vec::with_capacity(local_anchors + 1);
    let mut acc = 0u64;
    prefix_ends.push(0u64);
    for &c in &counts {
        acc += c;
        prefix_ends.push(acc);
    }
    let mut anchors_buf = Vec::with_capacity(anchors_bytes as usize);
    for end in prefix_ends {
        anchors_buf.extend_from_slice(&end.to_le_bytes());
    }
    let anchors_hash = *blake3::hash(&anchors_buf).as_bytes();
    let records_hash = *rec_hasher.finalize().as_bytes();
    let header = build_bztx02_header(
        hash_algo,
        anchor_bits,
        strip_bytes,
        record_bytes as u8,
        partition as u32,
        acc,
        local_anchors,
        records_offset,
        &anchors_hash,
        &records_hash,
    );

    let pad_len = (records_offset - raw_end) as usize;
    inner.seek(SeekFrom::Start(0))?;
    {
        let mut hw = BufWriter::with_capacity(IO_CHUNK, &mut inner);
        hw.write_all(&header)?;
        hw.write_all(&anchors_buf)?;
        let zeroes = [0u8; PAGE_BYTES];
        let mut left = pad_len;
        while left > 0 {
            let take = left.min(PAGE_BYTES);
            hw.write_all(&zeroes[..take])?;
            left -= take;
        }
        hw.flush()?;
    }
    if sync_writes {
        inner.sync_all()?;
    }
    drop(inner);
    fs::rename(&temp.path, l2_part_path)?;
    std::mem::forget(temp);

    if !keep_stage1 && stage1_part_path.exists() {
        let _ = fs::remove_file(stage1_part_path);
    }

    let file_bytes = records_offset + acc * (record_bytes as u64);
    Ok(PartitionFinalizeStats {
        entries: acc,
        file_bytes,
        unique_hashes,
        dup_groups,
        dup_entries,
        max_locs,
    })
}

/// Finalize Stage 1 `.runs` files into partitioned `BZTX02` `l2/part-XXX.bztx` shards,
/// auto-detecting `hash_algo` from `stage1/checkpoint.json` (defaulting to `Blake3` if absent).
pub fn finalize_full_msg_index(
    root: impl AsRef<Path>,
    spill_dir: Option<&Path>,
    anchor_bits: u8,
    workers: usize,
    keep_stage1: bool,
    sync_writes: bool,
) -> io::Result<FullMsgIndexMeta> {
    finalize_full_msg_index_with_algo(
        root,
        spill_dir,
        anchor_bits,
        workers,
        keep_stage1,
        sync_writes,
        None,
    )
}

/// Finalize Stage 1 `.runs` files into partitioned `BZTX02` `l2/part-XXX.bztx` shards,
/// optionally validating an explicit `expected_hash_algo` against `stage1/checkpoint.json`.
pub fn finalize_full_msg_index_with_algo(
    root: impl AsRef<Path>,
    spill_dir: Option<&Path>,
    anchor_bits: u8,
    workers: usize,
    keep_stage1: bool,
    sync_writes: bool,
    expected_hash_algo: Option<MessageHashAlgo>,
) -> io::Result<FullMsgIndexMeta> {
    let root = root.as_ref();
    let (strip_bytes, _, record_bytes) = stage1_layout_for_anchor_bits(anchor_bits)?;
    let stage1_dir = root.join(STAGE1_DIR);
    let cp_path = stage1_dir.join(STAGE1_CHECKPOINT);
    let hash_algo = if cp_path.exists() {
        let bytes = fs::read(&cp_path)?;
        let cp: Stage1Checkpoint = serde_json::from_slice(&bytes)
            .map_err(|e| invalid(&format!("corrupt stage1 checkpoint.json: {e}")))?;
        if let Some(exp) = expected_hash_algo
            && cp.hash_algo != exp
        {
            return Err(invalid(&format!(
                "BZTX02 finalize hash_algo mismatch: stage1 checkpoint uses '{}', requested '{}'",
                cp.hash_algo, exp
            )));
        }
        cp.hash_algo
    } else {
        expected_hash_algo.unwrap_or(MessageHashAlgo::Blake3)
    };
    let l2_dir = root.join(L2_DIR);
    fs::create_dir_all(&l2_dir)?;

    let worker_count = workers.clamp(1, 8);
    let next_part = AtomicUsize::new(0);
    let part_stats = std::thread::scope(
        |scope| -> io::Result<Vec<(usize, PartitionFinalizeStats)>> {
            let mut handles = Vec::with_capacity(worker_count);
            for _ in 0..worker_count {
                handles.push(scope.spawn(
                    || -> io::Result<Vec<(usize, PartitionFinalizeStats)>> {
                        let mut local = Vec::new();
                        loop {
                            let p = next_part.fetch_add(1, Ordering::Relaxed);
                            if p >= FULL_NUM_PARTITIONS {
                                break;
                            }
                            let s_path = stage1_part_path(&stage1_dir, p);
                            let l_path = l2_part_path(&l2_dir, p);
                            let st = finalize_single_partition(
                                &s_path,
                                &l_path,
                                spill_dir,
                                p,
                                hash_algo,
                                anchor_bits,
                                strip_bytes,
                                record_bytes,
                                keep_stage1,
                                sync_writes,
                            )?;
                            local.push((p, st));
                        }
                        Ok(local)
                    },
                ));
            }
            let mut all = Vec::with_capacity(FULL_NUM_PARTITIONS);
            for h in handles {
                let v = h
                    .join()
                    .map_err(|_| io::Error::other("BZTX02 finalize worker panicked"))??;
                all.extend(v);
            }
            Ok(all)
        },
    )?;

    let mut total_entries = 0u64;
    let mut total_file_bytes = 0u64;
    let mut unique_message_hashes = 0u64;
    let mut duplicate_message_hash_groups = 0u64;
    let mut duplicate_message_hash_entries = 0u64;
    let mut max_locations_per_message_hash = 0u32;
    for (_, st) in part_stats {
        total_entries += st.entries;
        total_file_bytes += st.file_bytes;
        unique_message_hashes += st.unique_hashes;
        duplicate_message_hash_groups += st.dup_groups;
        duplicate_message_hash_entries += st.dup_entries;
        max_locations_per_message_hash = max_locations_per_message_hash.max(st.max_locs);
    }

    let dups_out_path = root.join(DUPLICATES_FILE);
    let (dups_temp, mut dups_file) = TempSibling::create(&dups_out_path)?;
    for p in 0..FULL_NUM_PARTITIONS {
        let tmp_p = l2_dir.join(format!("part-{p:03}.dups.jsonl"));
        if tmp_p.exists() {
            let mut src = File::open(&tmp_p)?;
            io::copy(&mut src, &mut dups_file)?;
            drop(src);
            fs::remove_file(&tmp_p)?;
        }
    }
    dups_file.flush()?;
    if sync_writes {
        dups_file.sync_all()?;
    }
    drop(dups_file);
    fs::rename(&dups_temp.path, &dups_out_path)?;
    std::mem::forget(dups_temp);

    let meta = FullMsgIndexMeta {
        format_version: FULL_SORTED_FORMAT_VERSION,
        hash_algo,
        partition_bits: 8,
        anchor_bits,
        strip_bytes,
        record_bytes: record_bytes as u8,
        total_entries,
        total_file_bytes,
        unique_message_hashes,
        duplicate_message_hash_groups,
        duplicate_message_hash_entries,
        max_locations_per_message_hash,
    };
    let meta_bytes = serde_json::to_vec_pretty(&meta)
        .map_err(|e| io::Error::other(format!("serialize meta.json: {e}")))?;
    write_atomic_bytes(&root.join(META_FILE), &meta_bytes, sync_writes)?;
    Ok(meta)
}

struct FullPartitionShard {
    partition_id: u8,
    path: PathBuf,
    file: Option<Arc<File>>,
    entries: u64,
    anchor_bits: u8,
    local_anchor_bits: u8,
    strip_bytes: usize,
    suffix_len: usize,
    record_bytes: usize,
    local_anchors: usize,
    anchor_ends: Box<[u64]>,
    records_offset: u64,
    file_bytes: u64,
}

#[derive(Default)]
struct ShardFdPoolInner {
    clock: u64,
    entries: HashMap<u8, (Arc<File>, u64)>,
}

struct ShardFdPool {
    max_open_fds: usize,
    inner: Mutex<ShardFdPoolInner>,
}

impl ShardFdPool {
    fn new(max_open_fds: usize) -> Self {
        Self {
            max_open_fds: max_open_fds.max(1),
            inner: Mutex::new(ShardFdPoolInner::default()),
        }
    }

    fn get_or_open(&self, partition_id: u8, path: &Path) -> io::Result<Arc<File>> {
        {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| io::Error::other("ShardFdPool mutex poisoned"))?;
            let ts = guard.clock.wrapping_add(1);
            guard.clock = ts;
            if let Some((f, used)) = guard.entries.get_mut(&partition_id) {
                *used = ts;
                return Ok(Arc::clone(f));
            }
        }
        let opened = Arc::new(File::open(path)?);
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("ShardFdPool mutex poisoned"))?;
        let ts = guard.clock.wrapping_add(1);
        guard.clock = ts;
        if let Some((existing, used)) = guard.entries.get_mut(&partition_id) {
            *used = ts;
            return Ok(Arc::clone(existing));
        }
        if guard.entries.len() >= self.max_open_fds
            && let Some(evict_id) = guard
                .entries
                .iter()
                .min_by_key(|&(_, &(_, u))| u)
                .map(|(&k, _)| k)
        {
            guard.entries.remove(&evict_id);
        }
        guard
            .entries
            .insert(partition_id, (Arc::clone(&opened), ts));
        Ok(opened)
    }
}

fn load_full_partition_file(
    path: &Path,
    expected_partition: u32,
    expected_anchor_bits: u8,
    expected_hash_algo: MessageHashAlgo,
    keep_open: bool,
) -> io::Result<FullPartitionShard> {
    let file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < FULL_HEADER_LEN as u64 {
        return Err(invalid("BZTX02 shard shorter than 256-byte header"));
    }
    let mut hdr = [0u8; FULL_HEADER_LEN];
    read_exact_at(&file, &mut hdr, 0)?;

    if &hdr[0..8] != FULL_SORTED_MAGIC {
        return Err(invalid("invalid BZTX02 magic"));
    }
    if u16::from_le_bytes(hdr[8..10].try_into().unwrap()) != FULL_SORTED_FORMAT_VERSION {
        return Err(invalid("unsupported BZTX02 format version"));
    }
    if u16::from_le_bytes(hdr[10..12].try_into().unwrap()) as usize != FULL_HEADER_LEN {
        return Err(invalid("invalid BZTX02 header len"));
    }
    if hdr[12] != 8 || hdr[13] != expected_anchor_bits {
        return Err(invalid("BZTX02 partition/anchor bits mismatch"));
    }
    let (exp_strip, exp_suffix, exp_rec_bytes) =
        stage1_layout_for_anchor_bits(expected_anchor_bits)?;
    if hdr[14] != exp_strip || usize::from(hdr[15]) != exp_rec_bytes {
        return Err(invalid("BZTX02 strip/record width mismatch"));
    }
    if u32::from_le_bytes(hdr[16..20].try_into().unwrap()) != expected_partition {
        return Err(invalid("BZTX02 partition_id mismatch"));
    }
    let shard_algo = MessageHashAlgo::from_u8(hdr[20])
        .ok_or_else(|| invalid("unsupported BZTX02 hash_algo code"))?;
    if shard_algo != expected_hash_algo {
        return Err(invalid(&format!(
            "BZTX02 shard hash_algo mismatch: shard uses '{}', meta.json declares '{}'",
            shard_algo, expected_hash_algo
        )));
    }
    if *blake3::hash(&hdr[..224]).as_bytes() != hdr[224..256] {
        return Err(invalid("BZTX02 header BLAKE3 mismatch"));
    }

    let entries = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
    let local_anchors = u64::from_le_bytes(hdr[32..40].try_into().unwrap()) as usize;
    let anchors_offset = u64::from_le_bytes(hdr[40..48].try_into().unwrap());
    let anchors_bytes = u64::from_le_bytes(hdr[48..56].try_into().unwrap());
    let records_offset = u64::from_le_bytes(hdr[56..64].try_into().unwrap());
    let records_bytes = u64::from_le_bytes(hdr[64..72].try_into().unwrap());

    let local_bits = expected_anchor_bits - 8;
    if local_anchors != (1usize << local_bits)
        || anchors_offset != FULL_HEADER_LEN as u64
        || anchors_bytes != ((local_anchors + 1) * 8) as u64
        || !records_offset.is_multiple_of(PAGE_BYTES as u64)
        || entries * (exp_rec_bytes as u64) != records_bytes
        || file_len != records_offset + records_bytes
    {
        return Err(invalid("corrupt BZTX02 geometry"));
    }

    let mut anchors_buf = vec![0u8; anchors_bytes as usize];
    read_exact_at(&file, &mut anchors_buf, anchors_offset)?;
    if *blake3::hash(&anchors_buf).as_bytes() != hdr[80..112] {
        return Err(invalid("BZTX02 anchors BLAKE3 mismatch"));
    }
    let mut anchor_ends = Vec::with_capacity(local_anchors + 1);
    for chunk in anchors_buf.chunks_exact(8) {
        anchor_ends.push(u64::from_le_bytes(chunk.try_into().unwrap()));
    }
    if anchor_ends[0] != 0 || anchor_ends[local_anchors] != entries {
        return Err(invalid("BZTX02 anchor endpoints mismatch"));
    }

    Ok(FullPartitionShard {
        partition_id: expected_partition as u8,
        path: path.to_path_buf(),
        file: if keep_open {
            Some(Arc::new(file))
        } else {
            None
        },
        entries,
        anchor_bits: expected_anchor_bits,
        local_anchor_bits: local_bits,
        strip_bytes: usize::from(exp_strip),
        suffix_len: exp_suffix,
        record_bytes: exp_rec_bytes,
        local_anchors,
        anchor_ends: anchor_ends.into_boxed_slice(),
        records_offset,
        file_bytes: file_len,
    })
}

/// Reader & lossless iterator over a finalized 256-partition `BZTX02` full-hash index.
pub struct FullMsgIndexReader {
    meta: FullMsgIndexMeta,
    shards: Vec<FullPartitionShard>,
    fd_pool: Option<ShardFdPool>,
    counters: LookupCounters,
}

impl FullMsgIndexReader {
    pub fn open(root: impl AsRef<Path>) -> io::Result<Self> {
        Self::open_with_max_open_fds(root, FULL_NUM_PARTITIONS)
    }

    /// Open a finalized `BZTX02` index keeping at most `max_open_fds` partition file descriptors
    /// open simultaneously (256 = eager lock-free FDs; `< 256` = bounded LRU partition FD pool).
    pub fn open_with_max_open_fds(root: impl AsRef<Path>, max_open_fds: usize) -> io::Result<Self> {
        let root = root.as_ref();
        let meta_bytes = fs::read(root.join(META_FILE))?;
        let meta: FullMsgIndexMeta = serde_json::from_slice(&meta_bytes)
            .map_err(|e| invalid(&format!("corrupt BZTX02 meta.json: {e}")))?;
        let keep_open = max_open_fds >= FULL_NUM_PARTITIONS;
        let l2_dir = root.join(L2_DIR);
        let mut shards = Vec::with_capacity(FULL_NUM_PARTITIONS);
        for p in 0..FULL_NUM_PARTITIONS {
            shards.push(load_full_partition_file(
                &l2_dir.join(format!("part-{p:03}.bztx")),
                p as u32,
                meta.anchor_bits,
                meta.hash_algo,
                keep_open,
            )?);
        }
        Ok(Self {
            meta,
            shards,
            fd_pool: if keep_open {
                None
            } else {
                Some(ShardFdPool::new(max_open_fds))
            },
            counters: LookupCounters::default(),
        })
    }

    fn shard_file(&self, shard: &FullPartitionShard) -> io::Result<Arc<File>> {
        if let Some(ref f) = shard.file {
            return Ok(Arc::clone(f));
        }
        if let Some(ref pool) = self.fd_pool {
            return pool.get_or_open(shard.partition_id, &shard.path);
        }
        Ok(Arc::new(File::open(&shard.path)?))
    }

    pub fn meta(&self) -> &FullMsgIndexMeta {
        &self.meta
    }

    pub fn stats(&self) -> FullMsgIndexStats {
        let resident_anchor_bytes = self
            .shards
            .iter()
            .map(|s| std::mem::size_of_val(&*s.anchor_ends))
            .sum();
        let ssd_reads = self.counters.ssd_reads.load(Ordering::Relaxed);
        let extra = self.counters.extra_boundary_reads.load(Ordering::Relaxed);
        let hits = self.counters.l2_hits.load(Ordering::Relaxed);
        let misses = self.counters.misses.load(Ordering::Relaxed);
        let total_queries = hits + misses;
        let single_read_hits = total_queries.saturating_sub(extra);
        FullMsgIndexStats {
            hash_algo: self.meta.hash_algo,
            total_entries: self.meta.total_entries,
            total_file_bytes: self.meta.total_file_bytes,
            resident_anchor_bytes,
            anchor_bits: self.meta.anchor_bits,
            strip_bytes: self.meta.strip_bytes,
            record_bytes: self.meta.record_bytes,
            ssd_reads,
            single_read_hits,
            extra_boundary_reads: extra,
            hits,
            misses,
        }
    }

    pub fn locate_exact(&self, message_hash: &MessageHash32) -> io::Result<Vec<FullTxLocation>> {
        let mut out = Vec::new();
        self.locate_exact_into(message_hash, &mut out)?;
        Ok(out)
    }

    pub fn locate_exact_into(
        &self,
        message_hash: &MessageHash32,
        out: &mut Vec<FullTxLocation>,
    ) -> io::Result<()> {
        let start_len = out.len();
        let part = usize::from(message_hash[0]);
        let shard = &self.shards[part];
        let local_anchor = local_anchor_of_hash(message_hash, shard.local_anchor_bits);
        let start = shard.anchor_ends[local_anchor];
        let end = shard.anchor_ends[local_anchor + 1];
        if start >= end {
            self.counters.misses.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }

        let shard_file = self.shard_file(shard)?;
        let target_suffix = &message_hash[shard.strip_bytes..32];
        let frac64 = frac64_after_anchor(message_hash, shard.anchor_bits);
        let span = end - start;
        let mut target_rec =
            (start + (((u128::from(span) * u128::from(frac64)) >> 64) as u64)).min(end - 1);
        let total_bytes = shard.entries * shard.record_bytes as u64;
        let mut lo_bound = start;
        let mut hi_bound = end;
        let mut is_first = true;
        let mut buf = [0u8; PAGE_BYTES * 2];

        loop {
            let margin = if is_first { ADAPTIVE_8K_MARGIN } else { 0 };
            let (win_start, win_end) =
                choose_window_for_width(target_rec, shard.record_bytes, total_bytes, margin);
            let read_len = (win_end - win_start) as usize;
            read_exact_at(
                &shard_file,
                &mut buf[..read_len],
                shard.records_offset + win_start,
            )?;
            self.counters.ssd_reads.fetch_add(1, Ordering::Relaxed);
            if is_first {
                is_first = false;
            } else {
                self.counters
                    .extra_boundary_reads
                    .fetch_add(1, Ordering::Relaxed);
            }

            let rec_lo = win_start.div_ceil(shard.record_bytes as u64).max(lo_bound);
            let rec_hi = (win_end / shard.record_bytes as u64).min(hi_bound);
            if rec_lo >= rec_hi {
                self.counters.misses.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }

            let first_suf = rec_suffix_slice(
                &buf,
                win_start,
                shard.record_bytes,
                shard.suffix_len,
                rec_lo,
            );
            if target_suffix < first_suf {
                if rec_lo <= lo_bound {
                    self.counters.misses.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
                hi_bound = rec_lo;
                target_rec = if hi_bound - lo_bound <= 160 {
                    hi_bound - 1
                } else {
                    lo_bound + (hi_bound - lo_bound) / 2
                };
                continue;
            }

            let last_suf = rec_suffix_slice(
                &buf,
                win_start,
                shard.record_bytes,
                shard.suffix_len,
                rec_hi - 1,
            );
            if target_suffix > last_suf {
                if rec_hi >= hi_bound {
                    self.counters.misses.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
                lo_bound = rec_hi;
                target_rec = if hi_bound - lo_bound <= 160 {
                    lo_bound
                } else {
                    lo_bound + (hi_bound - lo_bound) / 2
                };
                continue;
            }

            // Lower bound inside [rec_lo, rec_hi)
            let mut l = rec_lo;
            let mut r = rec_hi;
            while l < r {
                let mid = l + (r - l) / 2;
                let suf =
                    rec_suffix_slice(&buf, win_start, shard.record_bytes, shard.suffix_len, mid);
                if suf < target_suffix {
                    l = mid + 1;
                } else {
                    r = mid;
                }
            }

            let mut cur = l;
            while cur < rec_hi
                && rec_suffix_slice(&buf, win_start, shard.record_bytes, shard.suffix_len, cur)
                    == target_suffix
            {
                out.push(rec_loc_from_buf(
                    &buf,
                    win_start,
                    shard.record_bytes,
                    shard.suffix_len,
                    cur,
                ));
                cur += 1;
            }

            if out.len() == start_len {
                self.counters.misses.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }

            // Rarely a match spans across the left/right page boundary; scan adjacent records if needed.
            if l == rec_lo && l > lo_bound {
                let mut left_cur = l;
                while left_cur > lo_bound {
                    let prev_idx = left_cur - 1;
                    let mut rec_raw = [0u8; STAGE1_RECORD_BYTES];
                    read_exact_at(
                        &shard_file,
                        &mut rec_raw[..shard.record_bytes],
                        shard.records_offset + prev_idx * shard.record_bytes as u64,
                    )?;
                    self.counters.ssd_reads.fetch_add(1, Ordering::Relaxed);
                    self.counters
                        .extra_boundary_reads
                        .fetch_add(1, Ordering::Relaxed);
                    if &rec_raw[..shard.suffix_len] == target_suffix {
                        out.insert(
                            start_len,
                            decode_loc_from_tail(&rec_raw[shard.suffix_len..shard.record_bytes]),
                        );
                        left_cur = prev_idx;
                    } else {
                        break;
                    }
                }
            }
            if cur == rec_hi && cur < hi_bound {
                let mut right_cur = cur;
                while right_cur < hi_bound {
                    let mut rec_raw = [0u8; STAGE1_RECORD_BYTES];
                    read_exact_at(
                        &shard_file,
                        &mut rec_raw[..shard.record_bytes],
                        shard.records_offset + right_cur * shard.record_bytes as u64,
                    )?;
                    self.counters.ssd_reads.fetch_add(1, Ordering::Relaxed);
                    self.counters
                        .extra_boundary_reads
                        .fetch_add(1, Ordering::Relaxed);
                    if &rec_raw[..shard.suffix_len] == target_suffix {
                        out.push(decode_loc_from_tail(
                            &rec_raw[shard.suffix_len..shard.record_bytes],
                        ));
                        right_cur += 1;
                    } else {
                        break;
                    }
                }
            }

            self.counters.l2_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
    }

    pub fn locate_first(&self, message_hash: &MessageHash32) -> io::Result<Option<FullTxLocation>> {
        Ok(self.locate_exact(message_hash)?.into_iter().next())
    }

    pub fn get_signatures_from_archive(
        &self,
        archive_root: impl AsRef<Path>,
        message_hash: &MessageHash32,
    ) -> io::Result<Vec<(FullTxLocation, Signature64)>> {
        let locs = self.locate_exact(message_hash)?;
        if locs.is_empty() {
            return Ok(Vec::new());
        }
        let root = archive_root.as_ref();
        let mut files: HashMap<u64, File> = HashMap::new();
        let mut out = Vec::with_capacity(locs.len());
        for loc in locs {
            let epoch = loc.epoch();
            let f = if let Some(existing) = files.get(&epoch) {
                existing
            } else {
                let sig_path = root.join(format!("epoch-{epoch}")).join("signatures.bin");
                files.insert(epoch, File::open(sig_path)?);
                files.get(&epoch).unwrap()
            };
            let mut sig = [0u8; 64];
            read_exact_at(f, &mut sig, loc.sig_byte_offset())?;
            out.push((loc, sig));
        }
        Ok(out)
    }

    pub fn get_signature_from_archive(
        &self,
        archive_root: impl AsRef<Path>,
        message_hash: &MessageHash32,
    ) -> io::Result<Option<(FullTxLocation, Signature64)>> {
        Ok(self
            .get_signatures_from_archive(archive_root, message_hash)?
            .into_iter()
            .next())
    }

    pub fn get_signatures_with_pool(
        &self,
        pool: &SignatureArchivePool,
        message_hash: &MessageHash32,
    ) -> io::Result<Vec<(FullTxLocation, Signature64)>> {
        let locs = self.locate_exact(message_hash)?;
        if locs.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(locs.len());
        for loc in locs {
            let sig = pool.read_signature(loc)?;
            out.push((loc, sig));
        }
        Ok(out)
    }

    pub fn get_signatures_batch_with_pool(
        &self,
        pool: &SignatureArchivePool,
        hashes: &[MessageHash32],
    ) -> io::Result<Vec<Vec<(FullTxLocation, Signature64)>>> {
        let mut results = vec![Vec::new(); hashes.len()];
        if hashes.is_empty() {
            return Ok(results);
        }
        let mut pending: Vec<(usize, FullTxLocation)> = Vec::with_capacity(hashes.len());
        for (req_idx, hash) in hashes.iter().enumerate() {
            for loc in self.locate_exact(hash)? {
                pending.push((req_idx, loc));
            }
        }
        if pending.is_empty() {
            return Ok(results);
        }
        pending.sort_unstable_by_key(|&(_, loc)| (loc.epoch(), loc.sig_ordinal));
        for (req_idx, loc) in pending {
            let sig = pool.read_signature(loc)?;
            results[req_idx].push((loc, sig));
        }
        for group in &mut results {
            if group.len() > 1 {
                group.sort_unstable_by_key(|&(loc, _)| (loc.slot, loc.tx_index, loc.sig_ordinal));
            }
        }
        Ok(results)
    }

    pub fn partition_entries(&self, partition: u8) -> u64 {
        self.shards[usize::from(partition)].entries
    }

    pub fn iter_partition(&self, partition: u8) -> io::Result<FullMsgPartitionIter> {
        let shard = &self.shards[usize::from(partition)];
        FullMsgPartitionIter::open(shard)
    }

    pub fn iter_all(&self) -> io::Result<FullMsgAllIter<'_>> {
        let first = if !self.shards.is_empty() {
            Some(self.iter_partition(0)?)
        } else {
            None
        };
        Ok(FullMsgAllIter {
            reader: self,
            next_partition: 1,
            current: first,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureArchivePoolStats {
    pub max_open_files: usize,
    pub open_files: usize,
    pub sig_reads: u64,
    pub fd_hits: u64,
    pub fd_misses: u64,
    pub fd_evictions: u64,
}

pub const SHRED_CHUNK_SLOTS: u32 = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SignatureSourceMode {
    /// Epoch-global `sig_ordinal` resolved via `<archive_root>/epoch-{epoch}/signatures.bin`.
    ArchiveEpoch,
    /// Chunk-local `sig_ordinal` resolved via `<shred_root>/epoch-{epoch}/chunk-{start:012}-{end:012}/signatures.bin`.
    ShredChunk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SigFileKey {
    ArchiveEpoch(u64),
    ShredChunk(u64, u32),
}

#[derive(Default)]
struct SigPoolInner {
    clock: u64,
    entries: HashMap<SigFileKey, (Arc<File>, u64)>,
}

/// Bounded LRU-cached pool of per-epoch and per-shred-chunk `signatures.bin` file descriptors.
pub struct SignatureArchivePool {
    archive_root: PathBuf,
    shred_root: Option<PathBuf>,
    max_open_files: usize,
    inner: Mutex<SigPoolInner>,
    sig_reads: AtomicU64,
    fd_hits: AtomicU64,
    fd_misses: AtomicU64,
    fd_evictions: AtomicU64,
}

impl SignatureArchivePool {
    pub fn new(archive_root: impl AsRef<Path>, max_open_files: usize) -> Self {
        Self {
            archive_root: archive_root.as_ref().to_path_buf(),
            shred_root: None,
            max_open_files: max_open_files.max(1),
            inner: Mutex::new(SigPoolInner::default()),
            sig_reads: AtomicU64::new(0),
            fd_hits: AtomicU64::new(0),
            fd_misses: AtomicU64::new(0),
            fd_evictions: AtomicU64::new(0),
        }
    }

    pub fn new_with_shred_root(
        archive_root: impl AsRef<Path>,
        shred_root: Option<PathBuf>,
        max_open_files: usize,
    ) -> Self {
        Self {
            archive_root: archive_root.as_ref().to_path_buf(),
            shred_root,
            max_open_files: max_open_files.max(1),
            inner: Mutex::new(SigPoolInner::default()),
            sig_reads: AtomicU64::new(0),
            fd_hits: AtomicU64::new(0),
            fd_misses: AtomicU64::new(0),
            fd_evictions: AtomicU64::new(0),
        }
    }

    pub fn archive_root(&self) -> &Path {
        &self.archive_root
    }

    pub fn shred_root(&self) -> Option<&Path> {
        self.shred_root.as_deref()
    }

    pub fn stats(&self) -> SignatureArchivePoolStats {
        let open_files = self.inner.lock().map(|g| g.entries.len()).unwrap_or(0);
        SignatureArchivePoolStats {
            max_open_files: self.max_open_files,
            open_files,
            sig_reads: self.sig_reads.load(Ordering::Relaxed),
            fd_hits: self.fd_hits.load(Ordering::Relaxed),
            fd_misses: self.fd_misses.load(Ordering::Relaxed),
            fd_evictions: self.fd_evictions.load(Ordering::Relaxed),
        }
    }

    fn path_for_key(&self, key: SigFileKey) -> io::Result<PathBuf> {
        match key {
            SigFileKey::ArchiveEpoch(epoch) => Ok(self
                .archive_root
                .join(format!("epoch-{epoch}"))
                .join("signatures.bin")),
            SigFileKey::ShredChunk(epoch, chunk_start) => {
                let shred_root = self.shred_root.as_ref().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        "shred_root not configured for ShredChunk signature lookup",
                    )
                })?;
                let chunk_end = chunk_start + (SHRED_CHUNK_SLOTS - 1);
                Ok(shred_root
                    .join(format!("epoch-{epoch}"))
                    .join(format!("chunk-{chunk_start:012}-{chunk_end:012}"))
                    .join("signatures.bin"))
            }
        }
    }

    fn get_file_for_key(&self, key: SigFileKey) -> io::Result<Arc<File>> {
        {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| io::Error::other("SignatureArchivePool mutex poisoned"))?;
            let next_ts = guard.clock.wrapping_add(1);
            guard.clock = next_ts;
            if let Some((file, last_used)) = guard.entries.get_mut(&key) {
                *last_used = next_ts;
                let cloned = Arc::clone(file);
                drop(guard);
                self.fd_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(cloned);
            }
        }

        let path = self.path_for_key(key)?;
        let opened = Arc::new(File::open(&path)?);

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("SignatureArchivePool mutex poisoned"))?;
        let next_ts = guard.clock.wrapping_add(1);
        guard.clock = next_ts;
        if let Some((existing, last_used)) = guard.entries.get_mut(&key) {
            *last_used = next_ts;
            let cloned = Arc::clone(existing);
            drop(guard);
            self.fd_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(cloned);
        }
        if guard.entries.len() >= self.max_open_files
            && let Some(evict_key) = guard
                .entries
                .iter()
                .min_by_key(|&(_, &(_, ts))| ts)
                .map(|(&k, _)| k)
        {
            guard.entries.remove(&evict_key);
            self.fd_evictions.fetch_add(1, Ordering::Relaxed);
        }
        guard.entries.insert(key, (Arc::clone(&opened), next_ts));
        drop(guard);
        self.fd_misses.fetch_add(1, Ordering::Relaxed);
        Ok(opened)
    }

    pub fn read_signature(&self, loc: FullTxLocation) -> io::Result<Signature64> {
        self.read_signature_in_mode(loc, SignatureSourceMode::ArchiveEpoch)
    }

    pub fn read_signature_in_mode(
        &self,
        loc: FullTxLocation,
        mode: SignatureSourceMode,
    ) -> io::Result<Signature64> {
        let key = match mode {
            SignatureSourceMode::ArchiveEpoch => SigFileKey::ArchiveEpoch(loc.epoch()),
            SignatureSourceMode::ShredChunk => {
                let chunk_start = (loc.slot / SHRED_CHUNK_SLOTS) * SHRED_CHUNK_SLOTS;
                SigFileKey::ShredChunk(loc.epoch(), chunk_start)
            }
        };
        let file = self.get_file_for_key(key)?;
        let mut sig = [0u8; 64];
        read_exact_at(&file, &mut sig, loc.sig_byte_offset())?;
        self.sig_reads.fetch_add(1, Ordering::Relaxed);
        Ok(sig)
    }
}

struct CatalogSlotState {
    loaded_mtime: Option<SystemTime>,
    reader: Option<Arc<FullMsgIndexReader>>,
}

struct CatalogSource {
    root: PathBuf,
    meta_path: PathBuf,
    source_mode: SignatureSourceMode,
    max_open_fds: usize,
    hot_reload: bool,
    expected_hash_algo: Option<MessageHashAlgo>,
    state: RwLock<CatalogSlotState>,
}

impl CatalogSource {
    fn open(
        root: PathBuf,
        source_mode: SignatureSourceMode,
        max_open_fds: usize,
        hot_reload: bool,
        allow_missing: bool,
        expected_hash_algo: Option<MessageHashAlgo>,
    ) -> io::Result<Self> {
        let meta_path = root.join(META_FILE);
        let (loaded_mtime, reader) = if meta_path.exists() {
            let mtime = fs::metadata(&meta_path)
                .ok()
                .and_then(|m| m.modified().ok());
            let r = FullMsgIndexReader::open_with_max_open_fds(&root, max_open_fds)?;
            if let Some(exp) = expected_hash_algo
                && r.meta().hash_algo != exp
            {
                return Err(invalid(&format!(
                    "BZTX02 catalog hash_algo mismatch for {}: index uses '{}', catalog requires '{}'",
                    root.display(),
                    r.meta().hash_algo,
                    exp
                )));
            }
            (mtime, Some(Arc::new(r)))
        } else if allow_missing {
            (None, None)
        } else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("BZTX02 index missing meta.json at {}", meta_path.display()),
            ));
        };
        Ok(Self {
            root,
            meta_path,
            source_mode,
            max_open_fds,
            hot_reload,
            expected_hash_algo,
            state: RwLock::new(CatalogSlotState {
                loaded_mtime,
                reader,
            }),
        })
    }

    fn current_reader(&self) -> io::Result<Option<Arc<FullMsgIndexReader>>> {
        if self.hot_reload {
            let cur_mtime = fs::metadata(&self.meta_path)
                .ok()
                .and_then(|m| m.modified().ok());
            let needs_reload = {
                let g = self
                    .state
                    .read()
                    .map_err(|_| io::Error::other("CatalogSource lock poisoned"))?;
                cur_mtime != g.loaded_mtime
            };
            if needs_reload {
                let next_reader = if cur_mtime.is_some() {
                    match FullMsgIndexReader::open_with_max_open_fds(&self.root, self.max_open_fds)
                    {
                        Ok(r) => {
                            if let Some(exp) = self.expected_hash_algo
                                && r.meta().hash_algo != exp
                            {
                                return Err(invalid(&format!(
                                    "BZTX02 hot-reload hash_algo mismatch for {}: index uses '{}', catalog requires '{}'",
                                    self.root.display(),
                                    r.meta().hash_algo,
                                    exp
                                )));
                            }
                            Some(Arc::new(r))
                        }
                        // Avoid failing a query mid-rename; keep previous snapshot if any.
                        Err(_) => {
                            let g = self
                                .state
                                .read()
                                .map_err(|_| io::Error::other("CatalogSource lock poisoned"))?;
                            return Ok(g.reader.clone());
                        }
                    }
                } else {
                    None
                };
                let mut g = self
                    .state
                    .write()
                    .map_err(|_| io::Error::other("CatalogSource lock poisoned"))?;
                g.loaded_mtime = cur_mtime;
                g.reader = next_reader;
                return Ok(g.reader.clone());
            }
        }
        let g = self
            .state
            .read()
            .map_err(|_| io::Error::other("CatalogSource lock poisoned"))?;
        Ok(g.reader.clone())
    }
}

/// Multi-index `BZTX02` catalog uniting frozen base, rolling `1100+` delta, and live chunk indexes
/// with bounded FD budgets and lock-free `meta.json` hot-reload.
pub struct FullMsgIndexCatalog {
    expected_hash_algo: Option<MessageHashAlgo>,
    sources: Vec<CatalogSource>,
}

impl FullMsgIndexCatalog {
    pub fn new() -> Self {
        Self {
            expected_hash_algo: None,
            sources: Vec::new(),
        }
    }

    pub fn with_expected_hash_algo(hash_algo: MessageHashAlgo) -> Self {
        Self {
            expected_hash_algo: Some(hash_algo),
            sources: Vec::new(),
        }
    }

    pub fn from_single(root: impl AsRef<Path>) -> io::Result<Self> {
        let mut cat = Self::new();
        cat.add_index(
            root.as_ref().to_path_buf(),
            SignatureSourceMode::ArchiveEpoch,
            FULL_NUM_PARTITIONS,
            false,
            false,
        )?;
        Ok(cat)
    }

    pub fn add_index(
        &mut self,
        root: PathBuf,
        source_mode: SignatureSourceMode,
        max_open_fds: usize,
        hot_reload: bool,
        allow_missing: bool,
    ) -> io::Result<()> {
        let src = CatalogSource::open(
            root,
            source_mode,
            max_open_fds,
            hot_reload,
            allow_missing,
            self.expected_hash_algo,
        )?;
        if self.expected_hash_algo.is_none()
            && let Some(reader) = src.current_reader()?
        {
            let algo = reader.meta().hash_algo;
            self.expected_hash_algo = Some(algo);
            for prev in &mut self.sources {
                prev.expected_hash_algo = Some(algo);
            }
        }
        let mut src = src;
        if src.expected_hash_algo.is_none() {
            src.expected_hash_algo = self.expected_hash_algo;
        }
        self.sources.push(src);
        Ok(())
    }

    pub fn hash_algo(&self) -> Option<MessageHashAlgo> {
        if let Some(algo) = self.expected_hash_algo {
            return Some(algo);
        }
        for src in &self.sources {
            if let Ok(Some(reader)) = src.current_reader() {
                return Some(reader.meta().hash_algo);
            }
        }
        None
    }

    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }

    pub fn locate_exact_with_source(
        &self,
        message_hash: &MessageHash32,
    ) -> io::Result<Vec<(FullTxLocation, SignatureSourceMode)>> {
        let mut out: Vec<(FullTxLocation, SignatureSourceMode)> = Vec::new();
        let mut scratch: Vec<FullTxLocation> = Vec::new();
        for src in &self.sources {
            if let Some(reader) = src.current_reader()? {
                scratch.clear();
                reader.locate_exact_into(message_hash, &mut scratch)?;
                for &loc in &scratch {
                    // Prefer ArchiveEpoch over ShredChunk if the same (slot, tx_index) exists in both during handoff.
                    if let Some(pos) = out.iter().position(|&(existing, _)| {
                        existing.slot == loc.slot && existing.tx_index == loc.tx_index
                    }) {
                        if out[pos].1 == SignatureSourceMode::ShredChunk
                            && src.source_mode == SignatureSourceMode::ArchiveEpoch
                        {
                            out[pos] = (loc, src.source_mode);
                        }
                    } else {
                        out.push((loc, src.source_mode));
                    }
                }
            }
        }
        if out.len() > 1 {
            out.sort_unstable_by_key(|&(loc, _)| (loc.slot, loc.tx_index, loc.sig_ordinal));
        }
        Ok(out)
    }

    pub fn locate_exact(&self, message_hash: &MessageHash32) -> io::Result<Vec<FullTxLocation>> {
        Ok(self
            .locate_exact_with_source(message_hash)?
            .into_iter()
            .map(|(loc, _)| loc)
            .collect())
    }

    /// Locate `message_hash` ONLY in live/recent (`ShredChunk`) sources, never touching historical
    /// multi-TB `ArchiveEpoch` indexes.
    pub fn locate_exact_recent_with_source(
        &self,
        message_hash: &MessageHash32,
    ) -> io::Result<Vec<(FullTxLocation, SignatureSourceMode)>> {
        let mut out: Vec<(FullTxLocation, SignatureSourceMode)> = Vec::new();
        let mut scratch: Vec<FullTxLocation> = Vec::new();
        for src in &self.sources {
            if src.source_mode != SignatureSourceMode::ShredChunk {
                continue;
            }
            if let Some(reader) = src.current_reader()? {
                scratch.clear();
                reader.locate_exact_into(message_hash, &mut scratch)?;
                for &loc in &scratch {
                    if !out.iter().any(|&(existing, _)| {
                        existing.slot == loc.slot && existing.tx_index == loc.tx_index
                    }) {
                        out.push((loc, src.source_mode));
                    }
                }
            }
        }
        if out.len() > 1 {
            out.sort_unstable_by_key(|&(loc, _)| (loc.slot, loc.tx_index, loc.sig_ordinal));
        }
        Ok(out)
    }

    pub fn locate_exact_recent(
        &self,
        message_hash: &MessageHash32,
    ) -> io::Result<Vec<FullTxLocation>> {
        Ok(self
            .locate_exact_recent_with_source(message_hash)?
            .into_iter()
            .map(|(loc, _)| loc)
            .collect())
    }

    pub fn get_signatures_recent_with_pool(
        &self,
        pool: &SignatureArchivePool,
        message_hash: &MessageHash32,
    ) -> io::Result<Vec<(FullTxLocation, Signature64)>> {
        let locs = self.locate_exact_recent_with_source(message_hash)?;
        if locs.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(locs.len());
        for (loc, mode) in locs {
            let sig = pool.read_signature_in_mode(loc, mode)?;
            out.push((loc, sig));
        }
        Ok(out)
    }

    pub fn get_signatures_with_pool(
        &self,
        pool: &SignatureArchivePool,
        message_hash: &MessageHash32,
    ) -> io::Result<Vec<(FullTxLocation, Signature64)>> {
        let locs = self.locate_exact_with_source(message_hash)?;
        if locs.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(locs.len());
        for (loc, mode) in locs {
            let sig = pool.read_signature_in_mode(loc, mode)?;
            out.push((loc, sig));
        }
        Ok(out)
    }

    pub fn get_signatures_batch_with_pool(
        &self,
        pool: &SignatureArchivePool,
        hashes: &[MessageHash32],
    ) -> io::Result<Vec<Vec<(FullTxLocation, Signature64)>>> {
        let mut results = vec![Vec::new(); hashes.len()];
        if hashes.is_empty() {
            return Ok(results);
        }
        let mut pending: Vec<(usize, FullTxLocation, SignatureSourceMode)> =
            Vec::with_capacity(hashes.len());
        for (req_idx, hash) in hashes.iter().enumerate() {
            for (loc, mode) in self.locate_exact_with_source(hash)? {
                pending.push((req_idx, loc, mode));
            }
        }
        if pending.is_empty() {
            return Ok(results);
        }
        pending.sort_unstable_by_key(|&(_, loc, mode)| {
            (
                mode,
                loc.epoch(),
                loc.slot / SHRED_CHUNK_SLOTS,
                loc.sig_ordinal,
            )
        });
        for (req_idx, loc, mode) in pending {
            let sig = pool.read_signature_in_mode(loc, mode)?;
            results[req_idx].push((loc, sig));
        }
        for group in &mut results {
            if group.len() > 1 {
                group.sort_unstable_by_key(|&(loc, _)| (loc.slot, loc.tx_index, loc.sig_ordinal));
            }
        }
        Ok(results)
    }

    pub fn stats_summary(&self) -> Vec<FullMsgIndexStats> {
        let mut out = Vec::new();
        for src in &self.sources {
            if let Ok(Some(reader)) = src.current_reader() {
                out.push(reader.stats());
            }
        }
        out
    }
}

impl Default for FullMsgIndexCatalog {
    fn default() -> Self {
        Self::new()
    }
}

/// Zero-allocation buffered sequential iterator over one finalized `BZTX02` partition.
pub struct FullMsgPartitionIter {
    file: File,
    partition_id: u8,
    anchor_bits: u8,
    strip_bytes: usize,
    suffix_len: usize,
    record_bytes: usize,
    entries: u64,
    next_offset: u64,
    cursor_idx: u64,
    local_anchors: usize,
    anchor_ends: Vec<u64>,
    current_anchor: usize,
    buf: Vec<u8>,
    pos: usize,
    filled: usize,
}

impl FullMsgPartitionIter {
    fn open(shard: &FullPartitionShard) -> io::Result<Self> {
        let file = File::open(&shard.path)?;
        let buf_cap = (IO_CHUNK / shard.record_bytes).max(1) * shard.record_bytes;
        Ok(Self {
            file,
            partition_id: shard.partition_id,
            anchor_bits: shard.anchor_bits,
            strip_bytes: shard.strip_bytes,
            suffix_len: shard.suffix_len,
            record_bytes: shard.record_bytes,
            entries: shard.entries,
            next_offset: shard.records_offset,
            cursor_idx: 0,
            local_anchors: shard.local_anchors,
            anchor_ends: shard.anchor_ends.to_vec(),
            current_anchor: 0,
            buf: vec![0u8; buf_cap],
            pos: 0,
            filled: 0,
        })
    }
}

impl Iterator for FullMsgPartitionIter {
    type Item = io::Result<FullMsgEntry>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.cursor_idx >= self.entries {
            return None;
        }
        while self.current_anchor < self.local_anchors
            && self.cursor_idx >= self.anchor_ends[self.current_anchor + 1]
        {
            self.current_anchor += 1;
        }
        if self.pos + self.record_bytes > self.filled {
            let rem = ((self.entries - self.cursor_idx) * self.record_bytes as u64)
                .min(self.buf.len() as u64) as usize;
            if let Err(err) = read_exact_at(&self.file, &mut self.buf[..rem], self.next_offset) {
                self.cursor_idx = self.entries;
                return Some(Err(err));
            }
            self.next_offset += rem as u64;
            self.pos = 0;
            self.filled = rem;
        }
        let rec = &self.buf[self.pos..self.pos + self.record_bytes];
        self.pos += self.record_bytes;
        self.cursor_idx += 1;
        let message_hash = reconstruct_message_hash(
            self.partition_id,
            self.current_anchor,
            self.anchor_bits,
            self.strip_bytes,
            &rec[..self.suffix_len],
        );
        let loc = decode_loc_from_tail(&rec[self.suffix_len..self.record_bytes]);
        Some(Ok(FullMsgEntry {
            message_hash,
            slot: loc.slot,
            tx_index: loc.tx_index,
            sig_ordinal: loc.sig_ordinal,
        }))
    }
}

pub struct FullMsgAllIter<'a> {
    reader: &'a FullMsgIndexReader,
    next_partition: usize,
    current: Option<FullMsgPartitionIter>,
}

impl Iterator for FullMsgAllIter<'_> {
    type Item = io::Result<FullMsgEntry>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(ref mut it) = self.current
                && let Some(item) = it.next()
            {
                return Some(item);
            }
            if self.next_partition >= FULL_NUM_PARTITIONS {
                return None;
            }
            let p = self.next_partition as u8;
            self.next_partition += 1;
            match self.reader.iter_partition(p) {
                Ok(it) => self.current = Some(it),
                Err(e) => {
                    self.next_partition = FULL_NUM_PARTITIONS;
                    return Some(Err(e));
                }
            }
        }
    }
}

#[inline]
fn local_anchor_of_hash(hash: &MessageHash32, local_anchor_bits: u8) -> usize {
    if local_anchor_bits == 0 {
        0
    } else {
        let top = u32::from_be_bytes([hash[1], hash[2], hash[3], hash[4]]);
        (top >> (32 - local_anchor_bits)) as usize
    }
}

#[inline]
fn frac64_after_anchor(hash: &MessageHash32, anchor_bits: u8) -> u64 {
    let byte_idx = usize::from(anchor_bits / 8);
    let bit_shift = u32::from(anchor_bits % 8);
    let hi64 = u64::from_be_bytes(hash[byte_idx..byte_idx + 8].try_into().unwrap());
    if bit_shift == 0 {
        hi64
    } else {
        let lo8 = u64::from(hash[byte_idx + 8]);
        (hi64 << bit_shift) | (lo8 >> (8 - bit_shift))
    }
}

#[inline]
fn rec_suffix_slice<'a>(
    buf: &'a [u8],
    win_start: u64,
    record_bytes: usize,
    suffix_len: usize,
    rec_idx: u64,
) -> &'a [u8] {
    let off = (rec_idx * record_bytes as u64 - win_start) as usize;
    &buf[off..off + suffix_len]
}

#[inline]
fn rec_loc_from_buf(
    buf: &[u8],
    win_start: u64,
    record_bytes: usize,
    suffix_len: usize,
    rec_idx: u64,
) -> FullTxLocation {
    let off = (rec_idx * record_bytes as u64 - win_start) as usize;
    decode_loc_from_tail(&buf[off + suffix_len..off + record_bytes])
}

fn choose_window_for_width(
    rec_idx: u64,
    record_bytes: usize,
    total_bytes: u64,
    margin: usize,
) -> (u64, u64) {
    let byte_pos = rec_idx * record_bytes as u64;
    let page = byte_pos / PAGE_BYTES as u64;
    let in_page = (byte_pos % PAGE_BYTES as u64) as usize;

    if in_page + record_bytes > PAGE_BYTES && ((page + 1) * PAGE_BYTES as u64) < total_bytes {
        return (
            page * PAGE_BYTES as u64,
            ((page + 2) * PAGE_BYTES as u64).min(total_bytes),
        );
    }
    if margin > 0 {
        if in_page < margin && page > 0 {
            return (
                (page - 1) * PAGE_BYTES as u64,
                ((page + 1) * PAGE_BYTES as u64).min(total_bytes),
            );
        }
        if in_page + margin >= PAGE_BYTES && ((page + 1) * PAGE_BYTES as u64) < total_bytes {
            return (
                page * PAGE_BYTES as u64,
                ((page + 2) * PAGE_BYTES as u64).min(total_bytes),
            );
        }
    }
    (
        page * PAGE_BYTES as u64,
        ((page + 1) * PAGE_BYTES as u64).min(total_bytes),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::solana_message_hash;
    use std::collections::BTreeSet;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicUsize = AtomicUsize::new(0);
            let s = SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "tx-full-hash-test-{tag}-{}-{s}",
                std::process::id()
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

    fn build_sample_entries(count: u64, base_epoch: u64) -> Vec<FullMsgEntry> {
        (0..count)
            .map(|i| FullMsgEntry {
                message_hash: solana_message_hash(&(base_epoch * 1_000_000 + i).to_le_bytes()),
                slot: (base_epoch as u32) * 432_000 + (i / 100) as u32,
                tx_index: (i % 100) as u16,
                sig_ordinal: i as u32,
            })
            .collect()
    }

    #[test]
    fn stage1_spills_crash_truncation_finalize_lookup_and_lossless_iter() {
        for anchor_bits in [12u8, 24u8] {
            let root = TempDir::new(if anchor_bits == 12 { "ab12" } else { "ab24" });
            let spill = TempDir::new("spill");

            let mut w =
                FullMsgStage1Writer::open_or_create(&root.0, Some(spill.0.clone()), 1_000, false)
                    .unwrap();

            let e0 = build_sample_entries(4_000, 0);
            w.begin_epoch(0).unwrap();
            for c in e0.chunks(450) {
                w.push_batch(c).unwrap();
            }
            // Push duplicate entries inside same epoch to test dedup.
            w.push_batch(&e0[..50]).unwrap();
            let c0 = w.finish_epoch(0).unwrap();
            assert!(c0.spilled);
            assert_eq!(c0.entries_written, 4_000);

            let e1 = build_sample_entries(4_000, 1);
            w.begin_epoch(1).unwrap();
            for c in e1.chunks(333) {
                w.push_batch(c).unwrap();
            }
            let c1 = w.finish_epoch(1).unwrap();
            assert!(c1.spilled);
            assert_eq!(c1.entries_written, 4_000);

            let e2 = build_sample_entries(4_000, 2);
            w.begin_epoch(2).unwrap();
            for c in e2.chunks(512) {
                w.push_batch(c).unwrap();
            }
            let c2 = w.finish_epoch(2).unwrap();
            assert!(c2.spilled);
            assert_eq!(c2.entries_written, 4_000);
            drop(w);

            // Simulate a crash mid-epoch: append trailing garbage to part-000.runs without
            // advancing checkpoint.json, then re-open and verify clean truncation recovery.
            let p0 = stage1_part_path(&root.0.join(STAGE1_DIR), 0);
            let committed_len = fs::metadata(&p0).unwrap().len();
            {
                let mut f = OpenOptions::new().append(true).open(&p0).unwrap();
                f.write_all(b"CRASH_GARBAGE_TRAILING_BYTES_1234567890")
                    .unwrap();
            }
            assert!(fs::metadata(&p0).unwrap().len() > committed_len);

            let w_reopen =
                FullMsgStage1Writer::open_or_create(&root.0, Some(spill.0.clone()), 1_000, false)
                    .unwrap();
            assert_eq!(fs::metadata(&p0).unwrap().len(), committed_len);
            assert!(w_reopen.is_epoch_completed(0));
            assert!(w_reopen.is_epoch_completed(1));
            assert!(w_reopen.is_epoch_completed(2));
            assert!(!w_reopen.is_epoch_completed(3));
            drop(w_reopen);

            let meta =
                finalize_full_msg_index(&root.0, Some(&spill.0), anchor_bits, 4, false, false)
                    .unwrap();
            assert_eq!(meta.total_entries, 12_000);
            assert_eq!(meta.record_bytes, if anchor_bits == 12 { 41 } else { 39 });

            let reader = FullMsgIndexReader::open(&root.0).unwrap();
            let mut expected_set = BTreeSet::new();
            for entry in e0.iter().chain(e1.iter()).chain(e2.iter()) {
                expected_set.insert((
                    entry.message_hash,
                    entry.slot,
                    entry.tx_index,
                    entry.sig_ordinal,
                ));
                let found = reader.locate_exact(&entry.message_hash).unwrap();
                assert_eq!(found, vec![entry.location()]);
            }

            // Verify missing keys return empty.
            for m in 0..50u64 {
                let miss = solana_message_hash(&(999_000_000 + m).to_le_bytes());
                assert!(reader.locate_exact(&miss).unwrap().is_empty());
            }

            // Verify lossless full-32B message_hash reconstruction via iter_all().
            let mut iter_set = BTreeSet::new();
            for item in reader.iter_all().unwrap() {
                let entry = item.unwrap();
                iter_set.insert((
                    entry.message_hash,
                    entry.slot,
                    entry.tx_index,
                    entry.sig_ordinal,
                ));
            }
            assert_eq!(iter_set, expected_set);
        }
    }

    #[test]
    fn duplicate_message_hashes_preserved_chronologically_and_audited() {
        let root = TempDir::new("dups-idx");
        let spill = TempDir::new("dups-spill");
        let archive = TempDir::new("dups-arch");

        let shared_hash = solana_message_hash(b"duplicate-solana-message-v1");
        let unique_a = solana_message_hash(b"unique-msg-a");
        let unique_b = solana_message_hash(b"unique-msg-b");

        // Deliberately push out-of-order across epoch-0 and epoch-2 so sorting must order chronologically.
        let loc_late = FullTxLocation {
            slot: 900_000, // epoch 2
            tx_index: 5,
            sig_ordinal: 50,
        };
        let loc_early = FullTxLocation {
            slot: 100, // epoch 0
            tx_index: 2,
            sig_ordinal: 10,
        };
        let loc_mid = FullTxLocation {
            slot: 100, // epoch 0
            tx_index: 9,
            sig_ordinal: 19,
        };

        let mut w =
            FullMsgStage1Writer::open_or_create(&root.0, Some(spill.0.clone()), 10_000, false)
                .unwrap();
        w.begin_epoch(2).unwrap();
        w.push_batch(&[FullMsgEntry {
            message_hash: shared_hash,
            slot: loc_late.slot,
            tx_index: loc_late.tx_index,
            sig_ordinal: loc_late.sig_ordinal,
        }])
        .unwrap();
        w.push_batch(&[FullMsgEntry {
            message_hash: unique_a,
            slot: 900_001,
            tx_index: 0,
            sig_ordinal: 60,
        }])
        .unwrap();
        w.finish_epoch(2).unwrap();

        w.begin_epoch(0).unwrap();
        w.push_batch(&[
            FullMsgEntry {
                message_hash: loc_mid_hash(shared_hash),
                slot: loc_mid.slot,
                tx_index: loc_mid.tx_index,
                sig_ordinal: loc_mid.sig_ordinal,
            },
            FullMsgEntry {
                message_hash: unique_b,
                slot: 101,
                tx_index: 0,
                sig_ordinal: 30,
            },
            FullMsgEntry {
                message_hash: shared_hash,
                slot: loc_early.slot,
                tx_index: loc_early.tx_index,
                sig_ordinal: loc_early.sig_ordinal,
            },
        ])
        .unwrap();
        w.finish_epoch(0).unwrap();
        drop(w);

        let meta = finalize_full_msg_index(&root.0, Some(&spill.0), 24, 4, false, false).unwrap();
        assert_eq!(meta.total_entries, 5);
        assert_eq!(meta.unique_message_hashes, 3);
        assert_eq!(meta.duplicate_message_hash_groups, 1);
        assert_eq!(meta.duplicate_message_hash_entries, 2);
        assert_eq!(meta.max_locations_per_message_hash, 3);

        let reader = FullMsgIndexReader::open(&root.0).unwrap();
        let found = reader.locate_exact(&shared_hash).unwrap();
        assert_eq!(found, vec![loc_early, loc_mid, loc_late]);

        // Verify duplicate_message_hashes.jsonl content.
        let dups_raw = fs::read_to_string(root.0.join(DUPLICATES_FILE)).unwrap();
        let lines: Vec<_> = dups_raw.lines().collect();
        assert_eq!(lines.len(), 1);
        let parsed: DuplicateMsgHashGroup = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(parsed.message_hash, format_message_hash_bs58(&shared_hash));
        assert_eq!(parsed.count, 3);
        assert_eq!(parsed.locations, vec![loc_early, loc_mid, loc_late]);

        // Verify get_signatures_from_archive returns all 3 distinct 64B signatures in chronological order.
        fs::create_dir_all(archive.0.join("epoch-0")).unwrap();
        fs::create_dir_all(archive.0.join("epoch-2")).unwrap();
        let mut ep0 = vec![0u8; 64 * 64];
        let sig_early = [0x11u8; 64];
        let sig_mid = [0x22u8; 64];
        let sig_late = [0x33u8; 64];
        ep0[loc_early.sig_byte_offset() as usize..loc_early.sig_byte_offset() as usize + 64]
            .copy_from_slice(&sig_early);
        ep0[loc_mid.sig_byte_offset() as usize..loc_mid.sig_byte_offset() as usize + 64]
            .copy_from_slice(&sig_mid);
        fs::write(archive.0.join("epoch-0/signatures.bin"), &ep0).unwrap();
        let mut ep2 = vec![0u8; 64 * 64];
        ep2[loc_late.sig_byte_offset() as usize..loc_late.sig_byte_offset() as usize + 64]
            .copy_from_slice(&sig_late);
        fs::write(archive.0.join("epoch-2/signatures.bin"), &ep2).unwrap();

        let matches = reader
            .get_signatures_from_archive(&archive.0, &shared_hash)
            .unwrap();
        assert_eq!(
            matches,
            vec![
                (loc_early, sig_early),
                (loc_mid, sig_mid),
                (loc_late, sig_late)
            ]
        );
    }

    #[inline]
    fn loc_mid_hash(h: MessageHash32) -> MessageHash32 {
        h
    }

    #[test]
    fn kway_merge_handles_over_1024_runs_with_single_fd() {
        let root = TempDir::new("bztx02-many-runs-root");
        let spill = TempDir::new("bztx02-many-runs-spill");

        let mut w =
            FullMsgStage1Writer::open_or_create(&root.0, Some(spill.0.clone()), 10_000, false)
                .unwrap();

        let mut expected = Vec::with_capacity(2400);
        for ep in 0u64..1200 {
            w.begin_epoch(ep).unwrap();
            let mut batch = Vec::with_capacity(2);
            for j in 0u32..2 {
                let mut h = [0u8; 32];
                h[0] = 0; // All records land in partition 0 -> 1,200 runs in part-000.runs.
                h[1..9].copy_from_slice(&ep.to_be_bytes());
                h[9..13].copy_from_slice(&j.to_be_bytes());
                let slot = u32::try_from(ep * 10 + u64::from(j)).unwrap();
                let tx_index = u16::try_from(j).unwrap();
                let sig_ordinal = j * 3;
                batch.push(FullMsgEntry {
                    message_hash: h,
                    slot,
                    tx_index,
                    sig_ordinal,
                });
                expected.push((
                    h,
                    FullTxLocation {
                        slot,
                        tx_index,
                        sig_ordinal,
                    },
                ));
            }
            w.push_batch(&batch).unwrap();
            w.finish_epoch(ep).unwrap();
        }
        drop(w);

        let meta = finalize_full_msg_index(&root.0, Some(&spill.0), 16, 2, false, false).unwrap();
        assert_eq!(meta.total_entries, 2400);
        assert_eq!(meta.unique_message_hashes, 2400);

        let reader = FullMsgIndexReader::open(&root.0).unwrap();
        for (h, loc) in [expected[0], expected[1234], expected[2399]] {
            assert_eq!(reader.locate_exact(&h).unwrap(), vec![loc]);
        }
    }

    #[test]
    fn signature_archive_pool_lru_eviction_and_batch_lookup() {
        let root = TempDir::new("bztx02-pool-root");
        let spill = TempDir::new("bztx02-pool-spill");
        let archive = TempDir::new("bztx02-pool-archive");

        let h_multi = solana_message_hash(b"pool-dup-msg");
        let h_ep2 = solana_message_hash(b"pool-ep2-msg");
        let h_ep3 = solana_message_hash(b"pool-ep3-msg");
        let h_miss = solana_message_hash(b"pool-miss-msg");
        let sig_ep0 = [0x11u8; 64];
        let sig_ep1 = [0x22u8; 64];
        let sig_ep2 = [0x33u8; 64];
        let sig_ep2_b = [0x55u8; 64];
        let sig_ep3 = [0x44u8; 64];

        let mut w =
            FullMsgStage1Writer::open_or_create(&root.0, Some(spill.0.clone()), 10_000, false)
                .unwrap();
        for (ep, entries) in [
            (
                0u64,
                vec![FullMsgEntry {
                    message_hash: h_multi,
                    slot: 10,
                    tx_index: 1,
                    sig_ordinal: 2,
                }],
            ),
            (
                1u64,
                vec![FullMsgEntry {
                    message_hash: h_multi,
                    slot: 432_010,
                    tx_index: 1,
                    sig_ordinal: 4,
                }],
            ),
            (
                2u64,
                vec![
                    FullMsgEntry {
                        message_hash: h_multi,
                        slot: 864_010,
                        tx_index: 1,
                        sig_ordinal: 6,
                    },
                    FullMsgEntry {
                        message_hash: h_ep2,
                        slot: 864_012,
                        tx_index: 2,
                        sig_ordinal: 10,
                    },
                ],
            ),
            (
                3u64,
                vec![FullMsgEntry {
                    message_hash: h_ep3,
                    slot: 1_296_010,
                    tx_index: 1,
                    sig_ordinal: 8,
                }],
            ),
        ] {
            w.begin_epoch(ep).unwrap();
            w.push_batch(&entries).unwrap();
            w.finish_epoch(ep).unwrap();
        }
        drop(w);
        finalize_full_msg_index(&root.0, Some(&spill.0), 16, 2, false, false).unwrap();

        for (ep, items) in [
            (0u64, vec![(2u32, sig_ep0)]),
            (1u64, vec![(4u32, sig_ep1)]),
            (2u64, vec![(6u32, sig_ep2), (10u32, sig_ep2_b)]),
            (3u64, vec![(8u32, sig_ep3)]),
        ] {
            let dir = archive.0.join(format!("epoch-{ep}"));
            fs::create_dir_all(&dir).unwrap();
            let mut bytes = vec![0u8; 16 * 64];
            for (ord, sig) in items {
                bytes[ord as usize * 64..(ord as usize + 1) * 64].copy_from_slice(&sig);
            }
            fs::write(dir.join("signatures.bin"), bytes).unwrap();
        }

        let reader = FullMsgIndexReader::open(&root.0).unwrap();
        let pool = SignatureArchivePool::new(&archive.0, 2);

        let batch = reader
            .get_signatures_batch_with_pool(&pool, &[h_ep3, h_miss, h_ep2, h_multi])
            .unwrap();
        assert_eq!(batch.len(), 4);
        assert_eq!(
            batch[0],
            vec![(
                FullTxLocation {
                    slot: 1_296_010,
                    tx_index: 1,
                    sig_ordinal: 8
                },
                sig_ep3
            )]
        );
        assert!(batch[1].is_empty());
        assert_eq!(
            batch[2],
            vec![(
                FullTxLocation {
                    slot: 864_012,
                    tx_index: 2,
                    sig_ordinal: 10
                },
                sig_ep2_b
            )]
        );
        assert_eq!(
            batch[3],
            vec![
                (
                    FullTxLocation {
                        slot: 10,
                        tx_index: 1,
                        sig_ordinal: 2
                    },
                    sig_ep0
                ),
                (
                    FullTxLocation {
                        slot: 432_010,
                        tx_index: 1,
                        sig_ordinal: 4
                    },
                    sig_ep1
                ),
                (
                    FullTxLocation {
                        slot: 864_010,
                        tx_index: 1,
                        sig_ordinal: 6
                    },
                    sig_ep2
                ),
            ]
        );

        let single = reader.get_signatures_with_pool(&pool, &h_multi).unwrap();
        assert_eq!(single, batch[3]);

        let st = pool.stats();
        assert_eq!(st.max_open_files, 2);
        assert_eq!(st.open_files, 2);
        assert_eq!(st.sig_reads, 8);
        assert!(st.fd_evictions >= 2);
        assert!(st.fd_hits > 0);
    }

    #[test]
    fn stage1_pipelined_async_commit_and_resume_parity() {
        let root = TempDir::new("bztx02-pipe-root");
        let spill = TempDir::new("bztx02-pipe-spill");

        let mut all_expected = Vec::new();
        {
            let mut w =
                FullMsgStage1Writer::open_or_create(&root.0, Some(spill.0.clone()), 500, false)
                    .unwrap();

            let mut prev_commits = Vec::new();
            for ep in 0u64..6 {
                w.begin_epoch(ep).unwrap();
                let count = if ep % 2 == 0 { 150usize } else { 1_300usize };
                let mut batch = Vec::with_capacity(count);
                for i in 0..count {
                    let mut input = Vec::with_capacity(16);
                    input.extend_from_slice(&ep.to_le_bytes());
                    input.extend_from_slice(&(i as u64).to_le_bytes());
                    let h = solana_message_hash(&input);
                    let entry = FullMsgEntry {
                        message_hash: h,
                        slot: (ep as u32) * 10_000 + (i as u32),
                        tx_index: (i % 64) as u16,
                        sig_ordinal: i as u32,
                    };
                    all_expected.push(entry);
                    batch.push(entry);
                }
                w.push_batch(&batch).unwrap();
                if let Some(c) = w.submit_epoch_commit(ep).unwrap() {
                    prev_commits.push(c);
                }
            }
            if let Some(last) = w.wait_pending_commit().unwrap() {
                prev_commits.push(last);
            }
            assert_eq!(prev_commits.len(), 6);
            assert!(w.is_epoch_completed(5));
            assert_eq!(w.completed_epochs().len(), 6);
            assert_eq!(prev_commits[0].spilled, false);
            assert_eq!(prev_commits[1].spilled, true);
        }

        // Reopen as --resume would do and verify all 6 epochs are recorded.
        let reopened =
            FullMsgStage1Writer::open_or_create(&root.0, Some(spill.0.clone()), 500, false)
                .unwrap();
        assert_eq!(reopened.completed_epochs().len(), 6);
        for ep in 0u64..6 {
            assert!(reopened.is_epoch_completed(ep));
        }
        drop(reopened);

        let meta = finalize_full_msg_index(&root.0, Some(&spill.0), 16, 2, false, false).unwrap();
        assert_eq!(meta.total_entries, all_expected.len() as u64);

        let reader = FullMsgIndexReader::open(&root.0).unwrap();
        for entry in all_expected.iter().step_by(37) {
            assert_eq!(
                reader.locate_exact(&entry.message_hash).unwrap(),
                vec![entry.location()]
            );
        }
    }

    #[test]
    fn catalog_bounded_fds_shred_chunk_signatures_and_hot_reload() {
        let base_dir = TempDir::new("cat-base");
        let live_dir = TempDir::new("cat-live");
        let archive_dir = TempDir::new("cat-archive");
        let shred_dir = TempDir::new("cat-shred");

        let h_base = solana_message_hash(b"catalog-base-tx");
        let h_live = solana_message_hash(b"catalog-live-tx");
        let sig_base = [0x41u8; 64];
        let sig_live = [0x99u8; 64];

        // Epoch 100 in archive_dir
        let ep100_dir = archive_dir.0.join("epoch-100");
        fs::create_dir_all(&ep100_dir).unwrap();
        fs::write(ep100_dir.join("signatures.bin"), &sig_base).unwrap();

        // Epoch 1114 live chunk covering slot 481_248_005 -> chunk-000481248000-000481248127
        let chunk_dir = shred_dir
            .0
            .join("epoch-1114")
            .join("chunk-000481248000-000481248127");
        fs::create_dir_all(&chunk_dir).unwrap();
        let mut chunk_sigs = vec![0u8; 64 * 3];
        chunk_sigs[64 * 2..64 * 3].copy_from_slice(&sig_live);
        fs::write(chunk_dir.join("signatures.bin"), &chunk_sigs).unwrap();

        // Build base BZTX02
        {
            let mut w = FullMsgStage1Writer::open_or_create(&base_dir.0, None, 100, false).unwrap();
            w.begin_epoch(100).unwrap();
            w.push_batch(&[FullMsgEntry {
                message_hash: h_base,
                slot: 100 * 432_000 + 7,
                tx_index: 0,
                sig_ordinal: 0,
            }])
            .unwrap();
            w.finish_epoch(100).unwrap();
        }
        finalize_full_msg_index(&base_dir.0, None, 12, 1, false, false).unwrap();

        // Open catalog with base (bounded to 4 FDs!) + missing live dir (allow_missing + hot_reload)
        let mut catalog = FullMsgIndexCatalog::new();
        catalog
            .add_index(
                base_dir.0.clone(),
                SignatureSourceMode::ArchiveEpoch,
                4,
                false,
                false,
            )
            .unwrap();
        catalog
            .add_index(
                live_dir.0.clone(),
                SignatureSourceMode::ShredChunk,
                4,
                true,
                true,
            )
            .unwrap();

        let pool =
            SignatureArchivePool::new_with_shred_root(&archive_dir.0, Some(shred_dir.0.clone()), 4);
        assert_eq!(
            catalog.get_signatures_with_pool(&pool, &h_base).unwrap(),
            vec![(
                FullTxLocation {
                    slot: 100 * 432_000 + 7,
                    tx_index: 0,
                    sig_ordinal: 0
                },
                sig_base
            )]
        );
        assert!(
            catalog
                .get_signatures_with_pool(&pool, &h_live)
                .unwrap()
                .is_empty()
        );

        // Now materialize live BZTX02 and verify automatic hot-reload + ShredChunk sig resolution!
        {
            let mut w = FullMsgStage1Writer::open_or_create(&live_dir.0, None, 100, false).unwrap();
            w.begin_epoch(1114).unwrap();
            w.push_batch(&[FullMsgEntry {
                message_hash: h_live,
                slot: 481_248_005,
                tx_index: 2,
                sig_ordinal: 2,
            }])
            .unwrap();
            w.finish_epoch(1114).unwrap();
        }
        finalize_full_msg_index(&live_dir.0, None, 12, 1, false, false).unwrap();

        let got_live = catalog.get_signatures_with_pool(&pool, &h_live).unwrap();
        assert_eq!(
            got_live,
            vec![(
                FullTxLocation {
                    slot: 481_248_005,
                    tx_index: 2,
                    sig_ordinal: 2
                },
                sig_live
            )]
        );
    }

    #[test]
    fn bztx02_sha256_hash_algo_tagged_and_enforced_fail_closed() {
        use crate::key::sha256_message_hash;

        let sha_dir = TempDir::new("bztx02-sha256-tag");
        let b3_dir = TempDir::new("bztx02-blake3-tag");
        let h_sha = sha256_message_hash(b"sha256-tx-payload");
        let h_b3 = solana_message_hash(b"blake3-tx-payload");

        {
            let mut w = FullMsgStage1Writer::open_or_create_with_algo(
                &sha_dir.0,
                None,
                100,
                false,
                MessageHashAlgo::Sha256,
            )
            .unwrap();
            assert_eq!(w.hash_algo(), MessageHashAlgo::Sha256);
            w.begin_epoch(10).unwrap();
            w.push_batch(&[FullMsgEntry {
                message_hash: h_sha,
                slot: 4_320_005,
                tx_index: 7,
                sig_ordinal: 12,
            }])
            .unwrap();
            w.finish_epoch(10).unwrap();
        }

        // Reopening a SHA-256 Stage 1 directory as BLAKE3 must fail closed.
        assert!(
            FullMsgStage1Writer::open_or_create_with_algo(
                &sha_dir.0,
                None,
                100,
                false,
                MessageHashAlgo::Blake3,
            )
            .is_err()
        );

        // Finalizing with mismatched explicit algo must fail closed.
        assert!(
            finalize_full_msg_index_with_algo(
                &sha_dir.0,
                None,
                12,
                1,
                true,
                false,
                Some(MessageHashAlgo::Blake3),
            )
            .is_err()
        );

        // Auto-detect from stage1 checkpoint finalizes as Sha256 and writes hdr[20] == 1.
        let meta = finalize_full_msg_index(&sha_dir.0, None, 12, 1, false, false).unwrap();
        assert_eq!(meta.hash_algo, MessageHashAlgo::Sha256);
        let part_bytes = fs::read(sha_dir.0.join(L2_DIR).join("part-000.bztx")).unwrap();
        assert_eq!(part_bytes[20], MessageHashAlgo::Sha256.to_u8());

        let reader = FullMsgIndexReader::open(&sha_dir.0).unwrap();
        assert_eq!(reader.meta().hash_algo, MessageHashAlgo::Sha256);
        assert_eq!(reader.stats().hash_algo, MessageHashAlgo::Sha256);
        assert_eq!(
            reader.locate_exact(&h_sha).unwrap(),
            vec![FullTxLocation {
                slot: 4_320_005,
                tx_index: 7,
                sig_ordinal: 12,
            }]
        );

        // Build a BLAKE3 index and confirm legacy meta.json (without hash_algo) still loads as Blake3.
        {
            let mut w = FullMsgStage1Writer::open_or_create(&b3_dir.0, None, 100, false).unwrap();
            w.begin_epoch(11).unwrap();
            w.push_batch(&[FullMsgEntry {
                message_hash: h_b3,
                slot: 4_752_001,
                tx_index: 1,
                sig_ordinal: 3,
            }])
            .unwrap();
            w.finish_epoch(11).unwrap();
        }
        finalize_full_msg_index(&b3_dir.0, None, 12, 1, false, false).unwrap();
        let meta_path = b3_dir.0.join(META_FILE);
        let mut legacy_val: serde_json::Value =
            serde_json::from_slice(&fs::read(&meta_path).unwrap()).unwrap();
        legacy_val.as_object_mut().unwrap().remove("hash_algo");
        fs::write(&meta_path, serde_json::to_vec_pretty(&legacy_val).unwrap()).unwrap();
        let b3_reader = FullMsgIndexReader::open(&b3_dir.0).unwrap();
        assert_eq!(b3_reader.meta().hash_algo, MessageHashAlgo::Blake3);

        // Mixing SHA-256 and BLAKE3 indexes in one catalog must fail closed.
        let mut cat = FullMsgIndexCatalog::from_single(&sha_dir.0).unwrap();
        assert_eq!(cat.hash_algo(), Some(MessageHashAlgo::Sha256));
        assert!(
            cat.add_index(
                b3_dir.0.clone(),
                SignatureSourceMode::ArchiveEpoch,
                16,
                false,
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn concurrent_epoch_spillers_commit_and_finalize_losslessly() {
        use crate::key::sha256_message_hash;

        let root = TempDir::new("bztx02-concurrent-spillers");
        let spill = TempDir::new("bztx02-concurrent-spillers-tmp");
        let mut writer = FullMsgStage1Writer::open_or_create_with_algo(
            &root.0,
            Some(spill.0.clone()),
            1_000,
            false,
            MessageHashAlgo::Sha256,
        )
        .unwrap();

        let epochs = [10u64, 11, 12];
        let mut spillers: Vec<FullMsgEpochSpiller> = epochs
            .iter()
            .map(|&ep| writer.start_epoch_spiller(ep, 400).unwrap())
            .collect();

        // Spill all 3 epochs concurrently across threads (forcing multi-spill per epoch).
        let prepared: Vec<(Vec<FullMsgEntry>, FullMsgPreparedEpoch)> = std::thread::scope(|s| {
            let mut handles = Vec::new();
            for spiller in spillers.drain(..) {
                handles.push(s.spawn(move || {
                    let ep = spiller.epoch();
                    let mut sp = spiller;
                    let mut entries = Vec::with_capacity(1_250);
                    for i in 0u32..1_250 {
                        let mut input = [0u8; 16];
                        input[..8].copy_from_slice(&ep.to_le_bytes());
                        input[8..12].copy_from_slice(&i.to_le_bytes());
                        entries.push(FullMsgEntry {
                            message_hash: sha256_message_hash(&input),
                            slot: (ep as u32) * 432_000 + (i / 10),
                            tx_index: (i % 10) as u16,
                            sig_ordinal: i,
                        });
                    }
                    for chunk in entries.chunks(173) {
                        sp.push_batch(chunk).unwrap();
                    }
                    let prep = sp.finish_payload().unwrap();
                    (entries, prep)
                }));
            }
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        // Submit out of order (12, 10, 11) via overlapped async commits.
        let mut all_entries = Vec::new();
        let mut prep_by_idx: Vec<Option<(Vec<FullMsgEntry>, FullMsgPreparedEpoch)>> =
            prepared.into_iter().map(Some).collect();
        for idx in [2usize, 0, 1] {
            let (entries, prep) = prep_by_idx[idx].take().unwrap();
            all_entries.extend(entries);
            let _ = writer.submit_prepared_epoch(prep).unwrap();
        }
        let _ = writer.wait_pending_commit().unwrap();
        assert!(writer.is_epoch_completed(10));
        assert!(writer.is_epoch_completed(11));
        assert!(writer.is_epoch_completed(12));
        drop(writer);

        let meta = finalize_full_msg_index_with_algo(
            &root.0,
            Some(&spill.0),
            12,
            2,
            false,
            false,
            Some(MessageHashAlgo::Sha256),
        )
        .unwrap();
        assert_eq!(meta.hash_algo, MessageHashAlgo::Sha256);
        assert_eq!(meta.total_entries, all_entries.len() as u64);

        let reader = FullMsgIndexReader::open(&root.0).unwrap();
        for e in &all_entries {
            assert_eq!(
                reader.locate_exact(&e.message_hash).unwrap(),
                vec![e.location()]
            );
        }
    }
}
