//! Cold-start ordered Compact V2 epoch firehose over HTTPS.
//!
//! Downloads and validates `archive-v2-blocks.index` directly into memory using
//! the reader's canonical index validator, partitions `archive-v2-blocks.zstd`
//! across long-lived ETag-pinned HTTP `206` range streams ([`HttpRangeStream`]),
//! yields frame-aligned sub-batches incrementally with continuous straggler
//! work-stealing and exact-offset tail hedging, runs a caller-supplied
//! per-block projection across worker threads, and delivers projected blocks in
//! strict global ascending slot order.

use std::{
    cmp::Ordering as CmpOrdering,
    collections::BinaryHeap,
    fmt,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread,
    time::{Duration, Instant},
};

use blockzilla_archive_v2::{
    ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD, ArchiveV2HotBlockBlob, ArchiveV2HotBlockHeader,
    ArchiveV2HotBlockIndexRow, ArchiveV3Frame0Header, BorrowedArchiveV2HotBlockBlobWithoutRewards,
    V3DecodeScratch, decode_v3_concat_uncompressed_with_scratch, decode_v3_frame0,
    decode_v3_frames_to_hot_block_with_scratch,
    deserialize_archive_v2_hot_block_blob_borrowed_current_without_rewards,
};
use blockzilla_model::BlockCounts;

use crate::{
    BorrowedDecodedTxRowIter, CompactV2MessageSchema, CompactV2MetadataSchema,
    HttpObjectPathLayout, HttpRangeSource, HttpRangeSourceOptions, HttpRequestSigner, OpenOptions,
    RangeSource, SourceError,
    count_projection::{CountMetadata, count_transaction},
    manifest::{BLOCK_INDEX_FILE, BLOCKS_FILE, REGISTRY_FILE},
    reader::parse_and_validate_index,
};

/// Public Solana Foundation Compact V2 archive object base URL.
///
/// Append `/epoch-<N>` for flat epoch object directories.
pub const DEFAULT_FOUNDATION_ARCHIVE_BASE: &str =
    "https://pub-97348740d6ef467aa2f1b4b62daa98dc.r2.dev/compact-v2/blockzilla-20261004";

const MAINNET_SLOTS_PER_EPOCH: u64 = 432_000;

/// How deeply each block is decoded by [`run_epoch_firehose`] / [`stream_epoch_firehose`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirehoseDecodeLevel {
    /// Decompress zstd, parse the wincode block blob, and decode every
    /// transaction's Legacy/V0 message, typed metadata, top-level instructions,
    /// and inner CPI instructions (all 4 frames on Canonical V3).
    Full,
    /// On 4-frame Canonical V3, decompress and decode Frames 0 + 1 + 2 (Ledger + State),
    /// skipping Frame 3 (CPI + Logs, ~41% of compressed bytes). Falls back to full block on V2.
    State,
    /// On 4-frame Canonical V3, decompress and decode Frames 0 + 1 (Ledger only),
    /// skipping Frames 2 + 3 (~60% of compressed bytes). Falls back to full block on V2.
    Ledger,
    /// Decompress zstd (Frames 0 + 1 only on 4-frame Canonical V3), parse the block blob,
    /// and iterate every transaction row without decoding inner message/metadata lanes.
    Block,
}

/// Configuration for [`stream_epoch_firehose`] and [`run_epoch_firehose`].
#[derive(Clone)]
pub struct FirehoseConfig {
    pub epoch: u64,
    pub epoch_url: String,
    pub object_path_layout: HttpObjectPathLayout,
    pub allow_insecure_http: bool,
    /// Optional request signer (for example [`crate::S3SigV4Signer`]) for
    /// private S3-compatible buckets. Redacted in `Debug`.
    pub signer: Option<Arc<dyn HttpRequestSigner>>,
    pub net_workers: usize,
    pub decode_workers: usize,
    pub segment_bytes: usize,
    pub sub_batch_bytes: usize,
    pub decode_level: FirehoseDecodeLevel,
    /// Zero-based first block row to stream.
    pub first_block: u32,
    pub max_blocks: Option<u32>,
    pub progress_interval: Duration,
}

impl fmt::Debug for FirehoseConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FirehoseConfig")
            .field("epoch", &self.epoch)
            .field("epoch_url", &self.epoch_url)
            .field("object_path_layout", &self.object_path_layout)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("signer", &self.signer.as_ref().map(|_| "<redacted>"))
            .field("net_workers", &self.net_workers)
            .field("decode_workers", &self.decode_workers)
            .field("segment_bytes", &self.segment_bytes)
            .field("sub_batch_bytes", &self.sub_batch_bytes)
            .field("decode_level", &self.decode_level)
            .field("first_block", &self.first_block)
            .field("max_blocks", &self.max_blocks)
            .field("progress_interval", &self.progress_interval)
            .finish()
    }
}

impl FirehoseConfig {
    /// Build a high-throughput default configuration targeting the public
    /// Foundation Compact V2 archive for `epoch`.
    pub fn foundation_epoch(epoch: u64) -> Self {
        let cpus = thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(16);
        Self {
            epoch,
            epoch_url: format!("{DEFAULT_FOUNDATION_ARCHIVE_BASE}/epoch-{epoch}"),
            object_path_layout: HttpObjectPathLayout::FlatObjects,
            allow_insecure_http: false,
            signer: None,
            net_workers: (cpus * 2).clamp(32, 320),
            decode_workers: (cpus * 3 / 4).clamp(4, 96),
            segment_bytes: 280 * 1024 * 1024,
            sub_batch_bytes: 8 * 1024 * 1024,
            decode_level: FirehoseDecodeLevel::Full,
            first_block: 0,
            max_blocks: None,
            progress_interval: Duration::from_millis(100),
        }
    }

    /// Validate bounds before opening remote connections.
    pub fn validate(&self) -> Result<(), SourceError> {
        if self.epoch_url.trim().is_empty() {
            return Err(SourceError::Protocol(
                "firehose epoch URL must not be empty".into(),
            ));
        }
        if self.net_workers == 0 || self.net_workers > 512 {
            return Err(SourceError::Protocol(format!(
                "firehose net_workers {} must be in 1..=512",
                self.net_workers
            )));
        }
        if self.decode_workers == 0 || self.decode_workers > 256 {
            return Err(SourceError::Protocol(format!(
                "firehose decode_workers {} must be in 1..=256",
                self.decode_workers
            )));
        }
        if self.sub_batch_bytes < 64 * 1024 || self.sub_batch_bytes > 64 * 1024 * 1024 {
            return Err(SourceError::Protocol(format!(
                "firehose sub_batch_bytes {} must be in 64 KiB..=64 MiB",
                self.sub_batch_bytes
            )));
        }
        if self.segment_bytes < self.sub_batch_bytes || self.segment_bytes > 1024 * 1024 * 1024 {
            return Err(SourceError::Protocol(format!(
                "firehose segment_bytes {} must be >= sub_batch_bytes and <= 1 GiB",
                self.segment_bytes
            )));
        }
        if let Some(0) = self.max_blocks {
            return Err(SourceError::Protocol(
                "firehose max_blocks must be greater than zero".into(),
            ));
        }
        Ok(())
    }
}

/// Verified metadata emitted once the remote block index finishes loading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirehoseIndexInfo {
    pub blocks: u64,
    pub transactions: u64,
    pub compressed_bytes: u64,
    pub elapsed: Duration,
}

/// Decoded Compact V2 or 4-Frame Canonical V3 block payload passed inside [`FirehoseBorrowedBlock`].
pub enum FirehoseBlockPayload<'a> {
    V2Borrowed(BorrowedArchiveV2HotBlockBlobWithoutRewards<'a>),
    V3Compact {
        frame0: Box<ArchiveV3Frame0Header>,
        block: ArchiveV2HotBlockBlob,
    },
}

impl FirehoseBlockPayload<'_> {
    #[inline]
    pub fn header(&self) -> &ArchiveV2HotBlockHeader {
        match self {
            Self::V2Borrowed(b) => &b.header,
            Self::V3Compact { block, .. } => &block.header,
        }
    }

    #[inline]
    pub fn tx_rows(&self) -> BorrowedDecodedTxRowIter<'_> {
        match self {
            Self::V2Borrowed(b) => BorrowedDecodedTxRowIter::Current(b.tx_rows()),
            Self::V3Compact { block, .. } => {
                BorrowedDecodedTxRowIter::OwnedFallback(block.tx_rows.iter().copied())
            }
        }
    }

    #[inline]
    pub fn message_bytes(&self) -> &[u8] {
        match self {
            Self::V2Borrowed(b) => b.message_bytes,
            Self::V3Compact { block, .. } => &block.message_bytes,
        }
    }

    #[inline]
    pub fn metadata_bytes(&self) -> &[u8] {
        match self {
            Self::V2Borrowed(b) => b.metadata_bytes,
            Self::V3Compact { block, .. } => &block.metadata_bytes,
        }
    }

    #[inline]
    pub fn v3_frame0(&self) -> Option<&ArchiveV3Frame0Header> {
        match self {
            Self::V2Borrowed(_) => None,
            Self::V3Compact { frame0, .. } => Some(frame0),
        }
    }
}

/// Borrowed Compact V2 / Canonical V3 block passed to a parallel projector in [`stream_epoch_firehose`].
///
/// The underlying decompression buffer is reused by the decode worker once the
/// projector returns; extract any owned data into `T` inside [`FirehoseProjectedBlock`].
pub struct FirehoseBorrowedBlock<'a> {
    pub block_ordinal: u32,
    pub row: &'a ArchiveV2HotBlockIndexRow,
    pub block: FirehoseBlockPayload<'a>,
    pub registry_entries: u32,
}

/// Verified per-block projection delivered in strict global ascending slot order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirehoseProjectedBlock<T> {
    pub block_ordinal: u32,
    pub slot: u64,
    pub transactions: u64,
    pub instructions: u64,
    pub inner_instructions: u64,
    pub decoded_bytes: u64,
    pub checksum: u64,
    pub value: T,
}

/// Verified per-block summary delivered by [`run_epoch_firehose`].
pub type FirehoseBlockSummary = FirehoseProjectedBlock<()>;

/// Live progress snapshot reported periodically during a firehose run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirehoseProgress {
    pub elapsed: Duration,
    pub total_blocks: u64,
    pub ordered_blocks: u64,
    pub ordered_transactions: u64,
    pub ordered_instructions: u64,
    pub decoded_blocks: u64,
    pub decoded_transactions: u64,
    pub ordered_decoded_bytes: u64,
    pub wire_bytes: u64,
    pub active_streams: usize,
    pub hedges: u64,
    pub retries: u64,
    pub is_final: bool,
}

/// Completed cold-start firehose summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirehoseReport {
    pub epoch: u64,
    pub epoch_url: String,
    pub index: FirehoseIndexInfo,
    pub total_elapsed: Duration,
    pub stream_elapsed: Duration,
    pub blocks: u64,
    pub transactions: u64,
    pub instructions: u64,
    pub inner_instructions: u64,
    pub compressed_bytes: u64,
    pub decoded_bytes: u64,
    pub wire_bytes: u64,
    pub stream_wire_bytes: u64,
    pub get_requests: u64,
    pub hedges: u64,
    pub retries: u64,
    pub checksum: u64,
}

fn download_index_parallel(
    http: &HttpRangeSource,
    index_bytes_len: usize,
) -> Result<Vec<u8>, SourceError> {
    let mut buf = vec![0u8; index_bytes_len];
    let chunks = 12usize.min((index_bytes_len / (1 << 20)).max(1));
    let chunk_size = index_bytes_len.div_ceil(chunks);
    thread::scope(|scope| -> Result<(), SourceError> {
        let mut handles = Vec::with_capacity(chunks);
        let mut rest = buf.as_mut_slice();
        let mut offset = 0u64;
        while !rest.is_empty() {
            let take = chunk_size.min(rest.len());
            let (slice, next) = rest.split_at_mut(take);
            rest = next;
            let cur_offset = offset;
            offset += take as u64;
            handles.push(scope.spawn(move || -> Result<(), SourceError> {
                let winner = Arc::new(AtomicBool::new(false));
                let cancel_a = Arc::new(AtomicBool::new(false));
                let cancel_b = Arc::new(AtomicBool::new(false));
                let (tx, rx) = sync_channel::<Result<Vec<u8>, SourceError>>(2);

                let http_a = http.clone();
                let tx_a = tx.clone();
                let w_a = Arc::clone(&winner);
                let ca = Arc::clone(&cancel_a);
                let cb = Arc::clone(&cancel_b);
                thread::spawn(move || {
                    let mut out = Vec::with_capacity(take);
                    let res = http_a
                        .read_range_into_cancellable(
                            BLOCK_INDEX_FILE,
                            cur_offset,
                            take,
                            &mut out,
                            &ca,
                        )
                        .map(|()| out);
                    if res.is_ok() && !w_a.swap(true, Ordering::AcqRel) {
                        cb.store(true, Ordering::Release);
                    }
                    let _ = tx_a.send(res);
                });

                match rx.recv_timeout(Duration::from_millis(250)) {
                    Ok(Ok(bytes)) => {
                        cancel_b.store(true, Ordering::Release);
                        slice.copy_from_slice(&bytes);
                        Ok(())
                    }
                    Ok(Err(_first_err)) => {
                        let mut out = Vec::with_capacity(take);
                        http.read_range_into(BLOCK_INDEX_FILE, cur_offset, take, &mut out)?;
                        slice.copy_from_slice(&out);
                        Ok(())
                    }
                    Err(_) => {
                        let http_b = http.clone();
                        let tx_b = tx.clone();
                        let w_b = Arc::clone(&winner);
                        let ca = Arc::clone(&cancel_a);
                        let cb = Arc::clone(&cancel_b);
                        thread::spawn(move || {
                            let mut out = Vec::with_capacity(take);
                            let res = http_b
                                .read_range_into_cancellable(
                                    BLOCK_INDEX_FILE,
                                    cur_offset,
                                    take,
                                    &mut out,
                                    &cb,
                                )
                                .map(|()| out);
                            if res.is_ok() && !w_b.swap(true, Ordering::AcqRel) {
                                ca.store(true, Ordering::Release);
                            }
                            let _ = tx_b.send(res);
                        });
                        drop(tx);
                        let mut last_err = None;
                        while let Ok(res) = rx.recv() {
                            match res {
                                Ok(bytes) => {
                                    cancel_a.store(true, Ordering::Release);
                                    cancel_b.store(true, Ordering::Release);
                                    slice.copy_from_slice(&bytes);
                                    return Ok(());
                                }
                                Err(e) => last_err = Some(e),
                            }
                        }
                        Err(last_err.unwrap_or_else(|| {
                            SourceError::Protocol("index chunk download failed".into())
                        }))
                    }
                }
            }));
        }
        for h in handles {
            h.join()
                .map_err(|_| SourceError::Protocol("index download worker panicked".into()))??;
        }
        Ok(())
    })?;
    Ok(buf)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SubBatchPlan {
    row_start: usize,
    row_end: usize,
    offset: u64,
    len: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SegmentPlan {
    sub_start: usize,
    sub_end: usize,
}

fn build_plans(
    rows: &[ArchiveV2HotBlockIndexRow],
    sub_batch_bytes: usize,
    segment_bytes: usize,
) -> (Vec<SubBatchPlan>, Vec<SegmentPlan>) {
    let mut subs = Vec::new();
    let mut start = 0usize;
    while start < rows.len() {
        let first_offset = rows[start].compressed_offset;
        let mut end = start;
        let mut len = 0usize;
        while end < rows.len() {
            let next_len = len + rows[end].compressed_len as usize;
            if end > start && next_len > sub_batch_bytes {
                break;
            }
            len = next_len;
            end += 1;
        }
        subs.push(SubBatchPlan {
            row_start: start,
            row_end: end,
            offset: first_offset,
            len,
        });
        start = end;
    }

    let mut segments = Vec::new();
    let mut s_start = 0usize;
    while s_start < subs.len() {
        // Ramp up early segment sizes so ordered delivery starts immediately
        // without waiting 10+ seconds on one 280 MiB head segment.
        let target_seg_bytes = match segments.len() {
            0..4 => segment_bytes.min(32 * 1024 * 1024),
            4..8 => segment_bytes.min(64 * 1024 * 1024),
            8..16 => segment_bytes.min(128 * 1024 * 1024),
            _ => segment_bytes,
        };
        let mut s_end = s_start;
        let mut seg_len = 0usize;
        while s_end < subs.len() {
            let next_len = seg_len + subs[s_end].len;
            if s_end > s_start && next_len > target_seg_bytes {
                break;
            }
            seg_len = next_len;
            s_end += 1;
        }
        segments.push(SegmentPlan {
            sub_start: s_start,
            sub_end: s_end,
        });
        s_start = s_end;
    }
    (subs, segments)
}

struct SegmentState {
    claimed: bool,
    next_sub: usize,
    sub_start: usize,
    sub_end: usize,
    owner_gen: u64,
    active_streams: Vec<(u64, Arc<AtomicBool>)>,
    last_progress: Instant,
    hedges_on_current_sub: u32,
}

struct CoordinatorState {
    segments: Vec<SegmentState>,
    next_unclaimed: usize,
    completed_subs: usize,
    total_subs: usize,
    recent_sub_ms: [u64; 64],
    recent_len: usize,
    recent_pos: usize,
    error: Option<String>,
}

impl CoordinatorState {
    fn record_sub_ms(&mut self, d: Duration) {
        let ms = d.as_millis().min(u64::MAX as u128) as u64;
        self.recent_sub_ms[self.recent_pos] = ms;
        self.recent_pos = (self.recent_pos + 1) % self.recent_sub_ms.len();
        if self.recent_len < self.recent_sub_ms.len() {
            self.recent_len += 1;
        }
    }

    fn median_sub_ms(&self) -> Option<u64> {
        if self.recent_len < 16 {
            return None;
        }
        let mut sample = [0u64; 64];
        sample[..self.recent_len].copy_from_slice(&self.recent_sub_ms[..self.recent_len]);
        sample[..self.recent_len].sort_unstable();
        Some(sample[self.recent_len / 2])
    }

    fn cancel_all(&mut self) {
        for seg in &mut self.segments {
            for (_, flag) in seg.active_streams.drain(..) {
                flag.store(true, Ordering::Release);
            }
        }
    }

    fn pick_work(
        &mut self,
        now: Instant,
        ordered_frontier_sub: usize,
    ) -> Option<(usize, usize, usize, u64, Arc<AtomicBool>, bool)> {
        if self.error.is_some() || self.completed_subs >= self.total_subs {
            return None;
        }
        // 0. Prioritize hedging the exact segment blocking ordered delivery so
        // head-of-line stalls never block ordered consumers or bloat RSS.
        for (idx, seg) in self.segments.iter_mut().enumerate() {
            if seg.claimed
                && seg.next_sub <= ordered_frontier_sub
                && ordered_frontier_sub < seg.sub_end
                && seg.next_sub < seg.sub_end
                && seg.hedges_on_current_sub < 6
            {
                let thresh = if seg.next_sub == seg.sub_start {
                    550u64
                } else {
                    280u64
                };
                let elapsed_ms =
                    now.saturating_duration_since(seg.last_progress).as_millis() as u64;
                if elapsed_ms >= thresh {
                    seg.owner_gen += 1;
                    let stream_gen = seg.owner_gen;
                    let flag = Arc::new(AtomicBool::new(false));
                    seg.active_streams.push((stream_gen, Arc::clone(&flag)));
                    seg.last_progress = now;
                    seg.hedges_on_current_sub += 1;
                    return Some((idx, seg.next_sub, seg.sub_end, stream_gen, flag, true));
                }
                break;
            }
        }
        // 1. Claim any unclaimed segment next.
        while self.next_unclaimed < self.segments.len() {
            let idx = self.next_unclaimed;
            self.next_unclaimed += 1;
            let seg = &mut self.segments[idx];
            if !seg.claimed && seg.next_sub < seg.sub_end {
                seg.claimed = true;
                seg.owner_gen += 1;
                let stream_gen = seg.owner_gen;
                let flag = Arc::new(AtomicBool::new(false));
                seg.active_streams.push((stream_gen, Arc::clone(&flag)));
                seg.last_progress = now;
                seg.hedges_on_current_sub = 0;
                return Some((idx, seg.next_sub, seg.sub_end, stream_gen, flag, false));
            }
        }
        // 2. Immediately resume any incomplete segment that lost its stream.
        for (idx, seg) in self.segments.iter_mut().enumerate() {
            if seg.next_sub < seg.sub_end && seg.active_streams.is_empty() {
                seg.owner_gen += 1;
                let stream_gen = seg.owner_gen;
                let flag = Arc::new(AtomicBool::new(false));
                seg.active_streams.push((stream_gen, Arc::clone(&flag)));
                seg.last_progress = now;
                seg.hedges_on_current_sub = 0;
                return Some((idx, seg.next_sub, seg.sub_end, stream_gen, flag, false));
            }
        }
        // 3. Continuous work-stealing on the longest remaining segment.
        let remaining_segs = self
            .segments
            .iter()
            .filter(|s| s.next_sub < s.sub_end)
            .count();
        let min_split_subs = if remaining_segs <= 48 { 2 } else { 4 };
        if self.segments.len() < 700 && self.completed_subs >= 64 {
            let split_target = self
                .segments
                .iter()
                .enumerate()
                .filter(|(_, s)| {
                    let started_or_slow = s.next_sub > s.sub_start
                        || now.saturating_duration_since(s.last_progress)
                            >= Duration::from_millis(1_500);
                    s.sub_end.saturating_sub(s.next_sub) >= min_split_subs && started_or_slow
                })
                .max_by_key(|(_, s)| {
                    let rem = s.sub_end - s.next_sub;
                    let frontier_bonus =
                        if s.next_sub <= ordered_frontier_sub && ordered_frontier_sub < s.sub_end {
                            20
                        } else {
                            0
                        };
                    rem + frontier_bonus
                })
                .map(|(idx, _)| idx);
            if let Some(idx) = split_target {
                let (mid, old_end) = {
                    let seg = &mut self.segments[idx];
                    let mid = seg.next_sub + (seg.sub_end - seg.next_sub) / 2;
                    let old_end = seg.sub_end;
                    seg.sub_end = mid;
                    (mid, old_end)
                };
                let new_idx = self.segments.len();
                let flag = Arc::new(AtomicBool::new(false));
                self.segments.push(SegmentState {
                    claimed: true,
                    next_sub: mid,
                    sub_start: mid,
                    sub_end: old_end,
                    owner_gen: 1,
                    active_streams: vec![(1, Arc::clone(&flag))],
                    last_progress: now,
                    hedges_on_current_sub: 0,
                });
                self.next_unclaimed = self.segments.len();
                return Some((new_idx, mid, old_end, 1, flag, false));
            }
        }
        // 4. Exact-offset tail hedging for stalling or final-chunk stragglers.
        let med = self.median_sub_ms().unwrap_or(240);
        let (max_hedges, ttfb_thresh_ms, stream_thresh_ms) = if remaining_segs <= 8 {
            (12u32, 550u64, 240u64)
        } else if remaining_segs <= 24 {
            (8u32, 750u64, 320u64)
        } else if remaining_segs <= 48 {
            (5u32, 950u64, 400u64)
        } else {
            (
                3u32,
                med.saturating_mul(5).clamp(1_300, 3_000),
                med.saturating_mul(3).clamp(550, 1_500),
            )
        };
        for (idx, seg) in self.segments.iter_mut().enumerate() {
            if seg.next_sub >= seg.sub_end || seg.hedges_on_current_sub >= max_hedges {
                continue;
            }
            let thresh = if seg.next_sub == seg.sub_start {
                ttfb_thresh_ms
            } else {
                stream_thresh_ms
            };
            let elapsed_ms = now.saturating_duration_since(seg.last_progress).as_millis() as u64;
            if elapsed_ms >= thresh {
                seg.owner_gen += 1;
                let stream_gen = seg.owner_gen;
                let flag = Arc::new(AtomicBool::new(false));
                seg.active_streams.push((stream_gen, Arc::clone(&flag)));
                seg.last_progress = now;
                seg.hedges_on_current_sub += 1;
                return Some((idx, seg.next_sub, seg.sub_end, stream_gen, flag, true));
            }
        }
        None
    }

    /// Dedicated frontier hedge picker: checks ONLY the segment currently
    /// blocking `ordered_frontier_sub` so slow early TCP connections are hedged
    /// immediately even while all primary net workers are busy on later segments.
    fn pick_frontier_hedge(
        &mut self,
        now: Instant,
        ordered_frontier_sub: usize,
    ) -> Option<(usize, usize, usize, u64, Arc<AtomicBool>, bool)> {
        if self.error.is_some() || self.completed_subs >= self.total_subs {
            return None;
        }
        for (idx, seg) in self.segments.iter_mut().enumerate() {
            if seg.next_sub <= ordered_frontier_sub
                && ordered_frontier_sub < seg.sub_end
                && seg.next_sub < seg.sub_end
            {
                if !seg.claimed || seg.active_streams.is_empty() {
                    seg.claimed = true;
                    seg.owner_gen += 1;
                    let stream_gen = seg.owner_gen;
                    let flag = Arc::new(AtomicBool::new(false));
                    seg.active_streams.push((stream_gen, Arc::clone(&flag)));
                    seg.last_progress = now;
                    seg.hedges_on_current_sub = 0;
                    return Some((idx, seg.next_sub, seg.sub_end, stream_gen, flag, false));
                }
                if seg.hedges_on_current_sub < 8 {
                    let thresh = if seg.next_sub == seg.sub_start {
                        450u64
                    } else {
                        350u64
                    };
                    let elapsed_ms =
                        now.saturating_duration_since(seg.last_progress).as_millis() as u64;
                    if elapsed_ms >= thresh {
                        seg.owner_gen += 1;
                        let stream_gen = seg.owner_gen;
                        let flag = Arc::new(AtomicBool::new(false));
                        seg.active_streams.push((stream_gen, Arc::clone(&flag)));
                        seg.last_progress = now;
                        seg.hedges_on_current_sub += 1;
                        return Some((idx, seg.next_sub, seg.sub_end, stream_gen, flag, true));
                    }
                }
                break;
            }
        }
        None
    }
}

struct DecodeQueueItem {
    sub_id: usize,
    buf: Vec<u8>,
}

impl PartialEq for DecodeQueueItem {
    fn eq(&self, other: &Self) -> bool {
        self.sub_id == other.sub_id
    }
}

impl Eq for DecodeQueueItem {}

impl PartialOrd for DecodeQueueItem {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl Ord for DecodeQueueItem {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        // Reverse order so BinaryHeap pops the lowest sub_id first.
        other.sub_id.cmp(&self.sub_id)
    }
}

struct PriorityDecodeQueueInner {
    heap: BinaryHeap<DecodeQueueItem>,
    open_producers: usize,
    closed: bool,
}

/// Bounded min-heap decode queue ordered by ascending `sub_id` so decode
/// workers always prioritize chunks closest to the ordered consumer frontier.
struct PriorityDecodeQueue {
    inner: Mutex<PriorityDecodeQueueInner>,
    not_empty: Condvar,
    not_full: Condvar,
    cap: usize,
}

impl PriorityDecodeQueue {
    fn new(cap: usize, open_producers: usize) -> Self {
        Self {
            inner: Mutex::new(PriorityDecodeQueueInner {
                heap: BinaryHeap::with_capacity(cap.min(1024)),
                open_producers,
                closed: false,
            }),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
            cap: cap.max(1),
        }
    }

    fn push(
        &self,
        sub_id: usize,
        buf: Vec<u8>,
        frontier_sub: &AtomicUsize,
        cancelled: &AtomicBool,
    ) -> bool {
        let mut g = self.inner.lock().unwrap();
        loop {
            if g.closed || cancelled.load(Ordering::Acquire) {
                return false;
            }
            let frontier = frontier_sub.load(Ordering::Relaxed);
            let is_near_frontier = sub_id <= frontier.saturating_add(64);
            let effective_cap = if is_near_frontier {
                self.cap.saturating_add(128)
            } else {
                self.cap
            };
            if g.heap.len() < effective_cap {
                g.heap.push(DecodeQueueItem { sub_id, buf });
                self.not_empty.notify_one();
                return true;
            }
            g = self.not_full.wait(g).unwrap();
        }
    }

    fn pop(&self, cancelled: &AtomicBool) -> Option<(usize, Vec<u8>)> {
        let mut g = self.inner.lock().unwrap();
        loop {
            if cancelled.load(Ordering::Acquire) {
                return None;
            }
            if let Some(item) = g.heap.pop() {
                self.not_full.notify_one();
                return Some((item.sub_id, item.buf));
            }
            if g.closed || g.open_producers == 0 {
                return None;
            }
            g = self.not_empty.wait(g).unwrap();
        }
    }

    fn finish_producer(&self) {
        let mut g = self.inner.lock().unwrap();
        g.open_producers = g.open_producers.saturating_sub(1);
        if g.open_producers == 0 {
            self.not_empty.notify_all();
        }
    }

    fn close(&self) {
        let mut g = self.inner.lock().unwrap();
        g.closed = true;
        self.not_empty.notify_all();
        self.not_full.notify_all();
    }
}

struct OrderedSubSlots<T> {
    slots: Vec<Mutex<Option<Vec<FirehoseProjectedBlock<T>>>>>,
    ready_notify: (Mutex<usize>, Condvar),
}

impl<T> OrderedSubSlots<T> {
    fn new(total_subs: usize) -> Self {
        Self {
            slots: (0..total_subs).map(|_| Mutex::new(None)).collect(),
            ready_notify: (Mutex::new(0), Condvar::new()),
        }
    }

    fn publish(&self, sub_id: usize, blocks: Vec<FirehoseProjectedBlock<T>>) {
        *self.slots[sub_id].lock().unwrap() = Some(blocks);
        let mut count = self.ready_notify.0.lock().unwrap();
        *count += 1;
        self.ready_notify.1.notify_one();
    }

    fn take_ordered(
        &self,
        sub_id: usize,
        cancelled: &AtomicBool,
    ) -> Option<Vec<FirehoseProjectedBlock<T>>> {
        loop {
            if let Some(blocks) = self.slots[sub_id].lock().unwrap().take() {
                return Some(blocks);
            }
            if cancelled.load(Ordering::Acquire) {
                return None;
            }
            let guard = self.ready_notify.0.lock().unwrap();
            if let Some(blocks) = self.slots[sub_id].lock().unwrap().take() {
                return Some(blocks);
            }
            if cancelled.load(Ordering::Acquire) {
                return None;
            }
            let _ = self
                .ready_notify
                .1
                .wait_timeout(guard, Duration::from_millis(20))
                .unwrap();
        }
    }
}

fn lane_slice(lane: &[u8], offset: u32, len: u32) -> Result<&[u8], SourceError> {
    let start = offset as usize;
    let end = start
        .checked_add(len as usize)
        .ok_or_else(|| SourceError::Protocol("lane slice overflow".into()))?;
    lane.get(start..end).ok_or_else(|| {
        SourceError::Protocol(format!(
            "lane slice {start}..{end} out of bounds {}",
            lane.len()
        ))
    })
}

/// Default per-block projector used by [`run_epoch_firehose`].
pub fn project_block_summary(
    borrowed: &FirehoseBorrowedBlock<'_>,
    decode_level: FirehoseDecodeLevel,
) -> Result<FirehoseBlockSummary, SourceError> {
    let row = borrowed.row;
    let msg_lane = borrowed.block.message_bytes();
    let meta_lane = borrowed.block.metadata_bytes();
    let mut blk_txs = 0u64;
    let mut blk_ixs = 0u64;
    let mut blk_inner = 0u64;
    let mut chk = 0u64;

    match decode_level {
        FirehoseDecodeLevel::Full | FirehoseDecodeLevel::State | FirehoseDecodeLevel::Ledger => {
            let mut counts = BlockCounts::default();
            for tx_row in borrowed.block.tx_rows() {
                let msg = lane_slice(msg_lane, tx_row.message_offset, tx_row.message_len)?;
                let meta = lane_slice(meta_lane, tx_row.metadata_offset, tx_row.metadata_len)?;
                let count_meta = if matches!(decode_level, FirehoseDecodeLevel::Ledger)
                    && borrowed.block.v3_frame0().is_some()
                {
                    CountMetadata::Unavailable
                } else {
                    CountMetadata::Full(meta)
                };
                count_transaction(
                    &mut counts,
                    tx_row.flags,
                    usize::from(tx_row.signature_count),
                    msg,
                    count_meta,
                    CompactV2MessageSchema::Current,
                    CompactV2MetadataSchema::CurrentTypedError,
                    borrowed.registry_entries,
                )
                .map_err(|e| SourceError::Protocol(format!("slot {} tx decode: {e}", row.slot)))?;
            }
            blk_txs = counts.transactions;
            blk_ixs = counts.instructions;
            blk_inner = counts.recorded_inner_instructions;
            chk = blk_txs ^ (blk_ixs << 17) ^ row.slot;
        }
        FirehoseDecodeLevel::Block => {
            for tx_row in borrowed.block.tx_rows() {
                blk_txs += 1;
                chk = chk
                    .wrapping_add(u64::from(tx_row.flags))
                    .wrapping_add(u64::from(tx_row.message_len))
                    .wrapping_add(u64::from(tx_row.metadata_len));
            }
        }
    }

    Ok(FirehoseBlockSummary {
        block_ordinal: borrowed.block_ordinal,
        slot: row.slot,
        transactions: blk_txs,
        instructions: blk_ixs,
        inner_instructions: blk_inner,
        decoded_bytes: u64::from(row.uncompressed_len),
        checksum: chk,
        value: (),
    })
}

/// Stream a Compact V2 epoch over HTTPS with a caller-supplied parallel block
/// projector `project_block`, delivering projected results in strict global
/// ascending slot order (`slot > prev_slot`).
///
/// The returned `total_elapsed` starts before the first remote metadata request
/// and includes downloading and validating `archive-v2-blocks.index`.
pub fn stream_epoch_firehose<T, FIndex, FProgress, FProject, FBlock>(
    config: &FirehoseConfig,
    mut on_index: FIndex,
    on_progress: FProgress,
    project_block: FProject,
    on_block: FBlock,
) -> Result<FirehoseReport, SourceError>
where
    T: Send,
    FIndex: FnMut(&FirehoseIndexInfo),
    FProgress: Fn(&FirehoseProgress) + Send + Sync,
    FProject: Fn(&FirehoseBorrowedBlock<'_>) -> Result<FirehoseProjectedBlock<T>, SourceError>
        + Send
        + Sync,
    FBlock: FnMut(FirehoseProjectedBlock<T>) -> Result<(), SourceError>,
{
    stream_epoch_firehose_with_worker_state(
        config,
        |_http, _registry_entries, index| {
            on_index(index);
            Ok(())
        },
        on_progress,
        |_worker_id, _setup| (),
        |_state, _setup, borrowed| project_block(borrowed),
        on_block,
        |_http, _setup| Ok(()),
    )
}

/// Stream a Compact V2 epoch over HTTPS with shared setup state (initialized
/// with direct access to the pooled [`HttpRangeSource`] and `registry_entries`),
/// reusable per-decode-worker scratch state `W`, ordered block delivery, and a
/// post-stream `on_finish` hook on the same pooled [`HttpRangeSource`].
#[allow(clippy::too_many_arguments)]
pub fn stream_epoch_firehose_with_worker_state<
    Setup,
    W,
    T,
    FSetup,
    FProgress,
    FInitWorker,
    FProject,
    FBlock,
    FFinish,
>(
    config: &FirehoseConfig,
    mut on_setup: FSetup,
    on_progress: FProgress,
    init_worker: FInitWorker,
    project_block: FProject,
    mut on_block: FBlock,
    mut on_finish: FFinish,
) -> Result<FirehoseReport, SourceError>
where
    Setup: Send + Sync,
    T: Send,
    FSetup: FnMut(&HttpRangeSource, u32, &FirehoseIndexInfo) -> Result<Setup, SourceError>,
    FProgress: Fn(&FirehoseProgress) + Send + Sync,
    FInitWorker: Fn(usize, &Setup) -> W + Send + Sync,
    FProject: Fn(
            &mut W,
            &Setup,
            &FirehoseBorrowedBlock<'_>,
        ) -> Result<FirehoseProjectedBlock<T>, SourceError>
        + Send
        + Sync,
    FBlock: FnMut(FirehoseProjectedBlock<T>) -> Result<(), SourceError>,
    FFinish: FnMut(&HttpRangeSource, &Setup) -> Result<(), SourceError>,
{
    config.validate()?;
    let t0 = Instant::now();

    let http_options = HttpRangeSourceOptions {
        allow_insecure_http: config.allow_insecure_http,
        object_path_layout: config.object_path_layout,
        ..HttpRangeSourceOptions::default()
    };
    let http = match &config.signer {
        Some(signer) => HttpRangeSource::with_signer(
            &config.epoch_url,
            config.epoch,
            Arc::clone(signer),
            http_options,
        )?,
        None => HttpRangeSource::with_options(&config.epoch_url, config.epoch, None, http_options)?,
    };

    // Phase 1: Overlap blocks/registry HEADs with full in-RAM parallel download of block index.
    let (index_raw, blocks_id, registry_id) = thread::scope(|scope| -> Result<_, SourceError> {
        let h_blk = scope.spawn(|| http.strong_identity(BLOCKS_FILE));
        let h_reg = scope.spawn(|| http.strong_identity(REGISTRY_FILE));
        let index_id = http.strong_identity(BLOCK_INDEX_FILE)?;
        let raw = download_index_parallel(&http, index_id.length as usize)?;
        let blk = h_blk
            .join()
            .map_err(|_| SourceError::Protocol("blocks HEAD worker panicked".into()))??;
        let reg = h_reg
            .join()
            .map_err(|_| SourceError::Protocol("registry HEAD worker panicked".into()))??;
        Ok((raw, blk, reg))
    })?;

    if registry_id.length % 32 != 0 {
        return Err(SourceError::Protocol(
            "registry.bin length is not a multiple of 32 bytes".into(),
        ));
    }
    let registry_entries = u32::try_from(registry_id.length / 32)
        .map_err(|_| SourceError::Protocol("registry entry count overflows u32".into()))?;
    let epoch_first_slot = config
        .epoch
        .checked_mul(MAINNET_SLOTS_PER_EPOCH)
        .ok_or_else(|| SourceError::Protocol("epoch first slot overflows u64".into()))?;
    let (index, _total_signatures, _format_version) = parse_and_validate_index(
        &index_raw,
        blocks_id.length,
        config.epoch,
        MAINNET_SLOTS_PER_EPOCH,
        epoch_first_slot,
        &OpenOptions::default(),
    )
    .map_err(|e| SourceError::Protocol(format!("invalid block index: {e}")))?;
    let compact_hot_payload = (index.flags & ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD) != 0;
    let decode_level = config.decode_level;

    let first_block_ordinal = config.first_block;
    let start_row = first_block_ordinal as usize;
    if start_row > index.rows.len() || (start_row == index.rows.len() && start_row > 0) {
        return Err(SourceError::Protocol(format!(
            "first_block {} is outside 0..{}",
            config.first_block,
            index.rows.len()
        )));
    }
    let end_row = match config.max_blocks {
        Some(limit) => start_row
            .saturating_add(limit as usize)
            .min(index.rows.len()),
        None => index.rows.len(),
    };
    let selected_rows = &index.rows[start_row..end_row];

    let total_blocks = selected_rows.len() as u64;
    let total_txs_expected: u64 = selected_rows.iter().map(|r| u64::from(r.tx_count)).sum();
    let total_compressed: u64 = selected_rows
        .iter()
        .map(|r| u64::from(r.compressed_len))
        .sum();
    let index_info = FirehoseIndexInfo {
        blocks: total_blocks,
        transactions: total_txs_expected,
        compressed_bytes: total_compressed,
        elapsed: t0.elapsed(),
    };
    let setup = on_setup(&http, registry_entries, &index_info)?;

    if selected_rows.is_empty() {
        on_finish(&http, &setup)?;
        let total_elapsed = t0.elapsed();
        let io_final = http.stats();
        return Ok(FirehoseReport {
            epoch: config.epoch,
            epoch_url: config.epoch_url.clone(),
            index: index_info,
            total_elapsed,
            stream_elapsed: Duration::ZERO,
            blocks: 0,
            transactions: 0,
            instructions: 0,
            inner_instructions: 0,
            compressed_bytes: 0,
            decoded_bytes: 0,
            wire_bytes: io_final.returned_body_bytes,
            stream_wire_bytes: 0,
            get_requests: io_final.get_requests,
            hedges: 0,
            retries: http.retry_stats().total(),
            checksum: 0,
        });
    }

    // Respect caller segment_bytes on large epochs so spare workers can steal &
    // hedge stragglers; auto-shrink on small epochs (<16 GiB).
    let auto_seg = if total_compressed < 16 * 1024 * 1024 * 1024 {
        ((total_compressed / config.net_workers.max(1) as u64) as usize)
            .clamp(32 * 1024 * 1024, config.segment_bytes)
    } else {
        config.segment_bytes.max(32 * 1024 * 1024)
    };
    let (subs, segments) = build_plans(selected_rows, config.sub_batch_bytes, auto_seg);
    let total_subs = subs.len();
    // Always keep at least 4 workers (bounded by config.net_workers) so small
    // bounded runs (e.g. --max-blocks 5) still have spare workers to hedge a
    // slow/throttled R2 edge stream immediately.
    let active_net_workers = config.net_workers.min(total_subs.max(4));

    let seg_states: Vec<SegmentState> = segments
        .iter()
        .map(|s| SegmentState {
            claimed: false,
            next_sub: s.sub_start,
            sub_start: s.sub_start,
            sub_end: s.sub_end,
            owner_gen: 0,
            active_streams: Vec::new(),
            last_progress: Instant::now(),
            hedges_on_current_sub: 0,
        })
        .collect();

    let coord = Mutex::new(CoordinatorState {
        segments: seg_states,
        next_unclaimed: 0,
        completed_subs: 0,
        total_subs,
        recent_sub_ms: [0; 64],
        recent_len: 0,
        recent_pos: 0,
        error: None,
    });

    let ordered_slots = OrderedSubSlots::<T>::new(total_subs);
    let global_cancelled = AtomicBool::new(false);
    let active_http_streams = AtomicUsize::new(0);
    let hedges_triggered = AtomicU64::new(0);
    let ordered_frontier_sub = AtomicUsize::new(0);
    let decoded_blocks = AtomicU64::new(0);
    let decoded_txs = AtomicU64::new(0);
    let decoded_ixs = AtomicU64::new(0);
    let ordered_blocks = AtomicU64::new(0);
    let ordered_txs = AtomicU64::new(0);
    let ordered_ixs = AtomicU64::new(0);
    let ordered_inner_ixs = AtomicU64::new(0);
    let ordered_decoded_bytes = AtomicU64::new(0);
    let ordered_checksum = AtomicU64::new(0);
    let finished = AtomicBool::new(false);

    let max_sub_bytes = subs
        .iter()
        .map(|s| s.len)
        .max()
        .unwrap_or(config.sub_batch_bytes);
    let queue_cap = 512usize.min(total_subs.max(1));
    let frontier_hedgers = if active_net_workers >= 16 { 6usize } else { 0 };
    let decode_queue = PriorityDecodeQueue::new(queue_cap, active_net_workers + frontier_hedgers);
    let (free_tx, free_rx): (SyncSender<Vec<u8>>, Receiver<Vec<u8>>) = sync_channel(queue_cap);
    let free_rx = Mutex::new(free_rx);

    let stream_start = Instant::now();
    let io_before_stream = http.stats();

    let rows_ref = selected_rows;
    let subs_ref = &subs;
    let coord_ref = &coord;
    let decode_queue_ref = &decode_queue;
    let ordered_ref = &ordered_slots;
    let http_ref = &http;
    let setup_ref = &setup;
    let progress_interval = config.progress_interval;
    let on_progress_ref = &on_progress;
    let init_worker_ref = &init_worker;
    let project_block_ref = &project_block;

    let run_result: Result<(Duration, Duration), SourceError> = thread::scope(|scope| {
        // 1. Live telemetry thread.
        let progress_handle = {
            let finished = &finished;
            let ordered_blocks = &ordered_blocks;
            let ordered_txs = &ordered_txs;
            let ordered_ixs = &ordered_ixs;
            let ordered_decoded_bytes = &ordered_decoded_bytes;
            let decoded_blocks = &decoded_blocks;
            let decoded_txs = &decoded_txs;
            let active_http_streams = &active_http_streams;
            let hedges_triggered = &hedges_triggered;
            scope.spawn(move || {
                let emit = |is_final: bool| {
                    let st = http_ref.stats();
                    let snap = FirehoseProgress {
                        elapsed: t0.elapsed(),
                        total_blocks,
                        ordered_blocks: ordered_blocks.load(Ordering::Relaxed),
                        ordered_transactions: ordered_txs.load(Ordering::Relaxed),
                        ordered_instructions: ordered_ixs.load(Ordering::Relaxed),
                        decoded_blocks: decoded_blocks.load(Ordering::Relaxed),
                        decoded_transactions: decoded_txs.load(Ordering::Relaxed),
                        ordered_decoded_bytes: ordered_decoded_bytes.load(Ordering::Relaxed),
                        wire_bytes: st.returned_body_bytes,
                        active_streams: if is_final {
                            0
                        } else {
                            active_http_streams.load(Ordering::Relaxed)
                        },
                        hedges: hedges_triggered.load(Ordering::Relaxed),
                        retries: http_ref.retry_stats().total(),
                        is_final,
                    };
                    on_progress_ref(&snap);
                };
                if !progress_interval.is_zero() {
                    while !finished.load(Ordering::Acquire) {
                        thread::sleep(progress_interval);
                        if finished.load(Ordering::Acquire) {
                            break;
                        }
                        emit(false);
                    }
                    if ordered_blocks.load(Ordering::Relaxed) == total_blocks {
                        emit(true);
                    }
                }
            })
        };

        // 2. Decode and parallel projection worker pool (min-heap priority by sub_id).
        let mut decode_handles = Vec::with_capacity(config.decode_workers);
        for w in 0..config.decode_workers {
            let free_tx = free_tx.clone();
            let global_cancelled = &global_cancelled;
            let decoded_blocks = &decoded_blocks;
            let decoded_txs = &decoded_txs;
            let decoded_ixs = &decoded_ixs;
            decode_handles.push(
                thread::Builder::new()
                    .name(format!("firehose-dec-{w}"))
                    .spawn_scoped(scope, move || -> Result<(), SourceError> {
                        let mut decompressor = zstd::bulk::Decompressor::new()
                            .map_err(|e| SourceError::Protocol(format!("zstd decompressor: {e}")))?;
                        let mut decompressed: Vec<u8> = Vec::with_capacity(8 * 1024 * 1024);
                        let mut v3_f0_buf: Vec<u8> = Vec::new();
                        let mut v3_f1_buf: Vec<u8> = Vec::new();
                        let mut v3_f2_buf: Vec<u8> = Vec::new();
                        let mut v3_scratch = V3DecodeScratch::default();
                        let mut worker_state = init_worker_ref(w, setup_ref);
                        while let Some((sub_id, compressed_buf)) =
                            decode_queue_ref.pop(global_cancelled)
                        {
                            if global_cancelled.load(Ordering::Acquire) {
                                break;
                            }
                            let sub = subs_ref[sub_id];
                            let mut out = Vec::with_capacity(sub.row_end - sub.row_start);
                            let mut sub_txs = 0u64;
                            let mut sub_ixs = 0u64;
                            for (offset_in_sub, row) in
                                rows_ref[sub.row_start..sub.row_end].iter().enumerate()
                            {
                                let block_ordinal =
                                    first_block_ordinal + (sub.row_start + offset_in_sub) as u32;
                                let rel = (row.compressed_offset - sub.offset) as usize;
                                let frame = &compressed_buf[rel..rel + row.compressed_len as usize];
                                let unc_len = row.uncompressed_len as usize;
                                let payload = if compact_hot_payload {
                                    let f0_zlen = zstd::zstd_safe::find_frame_compressed_size(frame)
                                        .map_err(|code| {
                                            SourceError::Protocol(format!(
                                                "slot {} V3 frame0 zstd: {}",
                                                row.slot,
                                                zstd::zstd_safe::get_error_name(code)
                                            ))
                                        })?;
                                    match decode_level {
                                        FirehoseDecodeLevel::Full => {
                                            if decompressed.len() < unc_len {
                                                decompressed.resize(unc_len, 0);
                                            }
                                            let actual = decompressor
                                                .decompress_to_buffer(frame, &mut decompressed[..unc_len])
                                                .map_err(|e| {
                                                    SourceError::Protocol(format!(
                                                        "slot {} V3 zstd: {e}",
                                                        row.slot
                                                    ))
                                                })?;
                                            if actual != unc_len {
                                                return Err(SourceError::Protocol(format!(
                                                    "slot {} zstd len {} != expected {}",
                                                    row.slot, actual, unc_len
                                                )));
                                            }
                                            let (f0, mut block) =
                                                decode_v3_concat_uncompressed_with_scratch(
                                                    &decompressed[..unc_len],
                                                    true,
                                                    true,
                                                    &mut v3_scratch,
                                                )
                                                .map_err(|e| {
                                                    SourceError::Protocol(format!(
                                                        "slot {} V3 decode: {e}",
                                                        row.slot
                                                    ))
                                                })?;
                                            let expected_zlen = f0_zlen
                                                + f0.slot_stored_lens[0] as usize
                                                + f0.slot_stored_lens[1] as usize
                                                + f0.slot_stored_lens[2] as usize;
                                            if expected_zlen != frame.len() {
                                                return Err(SourceError::Protocol(format!(
                                                    "slot {} V3 slot_stored_lens sum {} != {}",
                                                    row.slot,
                                                    expected_zlen,
                                                    frame.len()
                                                )));
                                            }
                                            block.header.rewards = None;
                                            FirehoseBlockPayload::V3Compact {
                                                frame0: Box::new(f0),
                                                block,
                                            }
                                        }
                                        FirehoseDecodeLevel::State
                                        | FirehoseDecodeLevel::Ledger
                                        | FirehoseDecodeLevel::Block => {
                                            let include_state =
                                                matches!(decode_level, FirehoseDecodeLevel::State);
                                            let f0_cap = unc_len.min(16 * 1024 * 1024);
                                            if v3_f0_buf.len() < f0_cap {
                                                v3_f0_buf.resize(f0_cap, 0);
                                            }
                                            let f0_raw_len = decompressor
                                                .decompress_to_buffer(
                                                    &frame[..f0_zlen],
                                                    &mut v3_f0_buf[..f0_cap],
                                                )
                                                .map_err(|e| {
                                                    SourceError::Protocol(format!(
                                                        "slot {} V3 frame0 decomp: {e}",
                                                        row.slot
                                                    ))
                                                })?;
                                            let f0 = decode_v3_frame0(&v3_f0_buf[..f0_raw_len])
                                                .map_err(|e| {
                                                    SourceError::Protocol(format!(
                                                        "slot {} V3 frame0 decode: {e}",
                                                        row.slot
                                                    ))
                                                })?;
                                            let o1 = f0_zlen;
                                            let o2 = o1 + f0.slot_stored_lens[0] as usize;
                                            let o3 = o2 + f0.slot_stored_lens[1] as usize;
                                            let end = o3 + f0.slot_stored_lens[2] as usize;
                                            if end != frame.len() {
                                                return Err(SourceError::Protocol(format!(
                                                    "slot {} V3 slot_stored_lens sum {} != {}",
                                                    row.slot,
                                                    end,
                                                    frame.len()
                                                )));
                                            }
                                            if v3_f1_buf.len() < unc_len {
                                                v3_f1_buf.resize(unc_len, 0);
                                            }
                                            let f1_raw_len = decompressor
                                                .decompress_to_buffer(
                                                    &frame[o1..o2],
                                                    &mut v3_f1_buf[..unc_len],
                                                )
                                                .map_err(|e| {
                                                    SourceError::Protocol(format!(
                                                        "slot {} V3 frame1 decomp: {e}",
                                                        row.slot
                                                    ))
                                                })?;
                                            let f2_slice = if include_state {
                                                if v3_f2_buf.len() < unc_len {
                                                    v3_f2_buf.resize(unc_len, 0);
                                                }
                                                let f2_raw_len = decompressor
                                                    .decompress_to_buffer(
                                                        &frame[o2..o3],
                                                        &mut v3_f2_buf[..unc_len],
                                                    )
                                                    .map_err(|e| {
                                                        SourceError::Protocol(format!(
                                                            "slot {} V3 frame2 decomp: {e}",
                                                            row.slot
                                                        ))
                                                    })?;
                                                Some(&v3_f2_buf[..f2_raw_len])
                                            } else {
                                                None
                                            };
                                            let mut block =
                                                decode_v3_frames_to_hot_block_with_scratch(
                                                    &f0,
                                                    &v3_f1_buf[..f1_raw_len],
                                                    f2_slice,
                                                    None,
                                                    &mut v3_scratch,
                                                )
                                                .map_err(|e| {
                                                    SourceError::Protocol(format!(
                                                        "slot {} V3 selective decode: {e}",
                                                        row.slot
                                                    ))
                                                })?;
                                            block.header.rewards = None;
                                            FirehoseBlockPayload::V3Compact {
                                                frame0: Box::new(f0),
                                                block,
                                            }
                                        }
                                    }
                                } else {
                                    if decompressed.len() < unc_len {
                                        decompressed.resize(unc_len, 0);
                                    }
                                    let actual = decompressor
                                        .decompress_to_buffer(frame, &mut decompressed[..unc_len])
                                        .map_err(|e| {
                                            SourceError::Protocol(format!(
                                                "slot {} zstd: {e}",
                                                row.slot
                                            ))
                                        })?;
                                    if actual != unc_len {
                                        return Err(SourceError::Protocol(format!(
                                            "slot {} zstd len {} != expected {}",
                                            row.slot, actual, unc_len
                                        )));
                                    }
                                    let block =
                                        deserialize_archive_v2_hot_block_blob_borrowed_current_without_rewards(
                                            &decompressed[..unc_len],
                                        )
                                        .map_err(|e| {
                                            SourceError::Protocol(format!(
                                                "slot {} wincode: {e}",
                                                row.slot
                                            ))
                                        })?;
                                    FirehoseBlockPayload::V2Borrowed(block)
                                };
                                if payload.header().slot != row.slot {
                                    return Err(SourceError::Protocol(format!(
                                        "slot mismatch {} != {}",
                                        payload.header().slot,
                                        row.slot
                                    )));
                                }
                                let borrowed = FirehoseBorrowedBlock {
                                    block_ordinal,
                                    row,
                                    block: payload,
                                    registry_entries,
                                };
                                let projected =
                                    project_block_ref(&mut worker_state, setup_ref, &borrowed)?;
                                if projected.slot != row.slot {
                                    return Err(SourceError::Protocol(format!(
                                        "projected slot {} != index slot {}",
                                        projected.slot, row.slot
                                    )));
                                }
                                if projected.transactions != u64::from(row.tx_count) {
                                    return Err(SourceError::Protocol(format!(
                                        "slot {} tx_count {} != index {}",
                                        row.slot, projected.transactions, row.tx_count
                                    )));
                                }
                                sub_txs += projected.transactions;
                                sub_ixs += projected.instructions;
                                out.push(projected);
                            }
                            let _ = free_tx.try_send(compressed_buf);
                            decoded_blocks.fetch_add(out.len() as u64, Ordering::Relaxed);
                            decoded_txs.fetch_add(sub_txs, Ordering::Relaxed);
                            decoded_ixs.fetch_add(sub_ixs, Ordering::Relaxed);
                            ordered_ref.publish(sub_id, out);
                        }
                        Ok(())
                    })
                    .map_err(|e| SourceError::Protocol(format!("spawn decode worker: {e}")))?,
            );
        }
        drop(free_tx);

        // 3. Streaming HTTP range workers + dedicated frontier hedgers.
        let mut net_handles = Vec::with_capacity(active_net_workers + frontier_hedgers);
        for w in 0..(active_net_workers + frontier_hedgers) {
            let is_frontier_hedger = w >= active_net_workers;
            let free_rx = &free_rx;
            let global_cancelled = &global_cancelled;
            let active_http_streams = &active_http_streams;
            let hedges_triggered = &hedges_triggered;
            let ordered_frontier_sub = &ordered_frontier_sub;
            let thread_name = if is_frontier_hedger {
                format!("firehose-hedge-{}", w - active_net_workers)
            } else {
                format!("firehose-net-{w}")
            };
            net_handles.push(
                thread::Builder::new()
                    .name(thread_name)
                    .spawn_scoped(scope, move || -> Result<(), String> {
                        loop {
                            if global_cancelled.load(Ordering::Acquire) {
                                break;
                            }
                            let work = {
                                let mut c = coord_ref.lock().unwrap();
                                if c.error.is_some() || c.completed_subs >= c.total_subs {
                                    break;
                                }
                                let frontier = ordered_frontier_sub.load(Ordering::Relaxed);
                                if is_frontier_hedger {
                                    c.pick_frontier_hedge(Instant::now(), frontier)
                                } else {
                                    c.pick_work(Instant::now(), frontier)
                                }
                            };
                            let Some((
                                seg_idx,
                                start_sub,
                                planned_end_sub,
                                my_gen,
                                my_cancel,
                                is_hedge,
                            )) = work
                            else {
                                thread::sleep(Duration::from_millis(if is_frontier_hedger {
                                    40
                                } else {
                                    15
                                }));
                                continue;
                            };
                            if is_hedge {
                                hedges_triggered.fetch_add(1, Ordering::Relaxed);
                            }
                            let req_offset = subs_ref[start_sub].offset;
                            let last_sub = subs_ref[planned_end_sub - 1];
                            let req_end = last_sub.offset + last_sub.len as u64;
                            let req_len = (req_end - req_offset) as usize;

                            active_http_streams.fetch_add(1, Ordering::Relaxed);
                            let open_res = http_ref.open_range_stream_cancellable(
                                BLOCKS_FILE,
                                req_offset,
                                req_len,
                                Some(&my_cancel),
                            );
                            let mut stream = match open_res {
                                Ok(s) => s,
                                Err(err) => {
                                    active_http_streams.fetch_sub(1, Ordering::Relaxed);
                                    if my_cancel.load(Ordering::Acquire)
                                        || global_cancelled.load(Ordering::Acquire)
                                    {
                                        continue;
                                    }
                                    let mut c = coord_ref.lock().unwrap();
                                    let seg = &mut c.segments[seg_idx];
                                    seg.active_streams.retain(|(g, _)| *g != my_gen);
                                    if seg.active_streams.is_empty()
                                        && seg.next_sub < seg.sub_end
                                        && matches!(
                                            err,
                                            SourceError::Protocol(_)
                                                | SourceError::NotFound(_)
                                                | SourceError::OutOfBounds { .. }
                                        )
                                    {
                                        c.error = Some(err.to_string());
                                        c.cancel_all();
                                        global_cancelled.store(true, Ordering::Release);
                                        decode_queue_ref.close();
                                        break;
                                    }
                                    continue;
                                }
                            };

                            for sub_id in start_sub..planned_end_sub {
                                if my_cancel.load(Ordering::Acquire)
                                    || global_cancelled.load(Ordering::Acquire)
                                {
                                    break;
                                }
                                {
                                    let c = coord_ref.lock().unwrap();
                                    if sub_id >= c.segments[seg_idx].sub_end {
                                        break;
                                    }
                                }
                                let sub_len = subs_ref[sub_id].len;
                                let mut buf = free_rx
                                    .lock()
                                    .unwrap()
                                    .try_recv()
                                    .unwrap_or_else(|_| Vec::with_capacity(max_sub_bytes));
                                let sub_t0 = Instant::now();
                                if stream
                                    .read_chunk_into_vec(sub_len, &mut buf, Some(&my_cancel))
                                    .is_err()
                                {
                                    break;
                                }
                                let sub_dt = sub_t0.elapsed();
                                let (won, seg_done) = {
                                    let mut c = coord_ref.lock().unwrap();
                                    let seg = &mut c.segments[seg_idx];
                                    if sub_id < seg.next_sub || sub_id >= seg.sub_end {
                                        (false, sub_id >= seg.sub_end)
                                    } else if sub_id == seg.next_sub {
                                        seg.next_sub += 1;
                                        seg.last_progress = Instant::now();
                                        seg.hedges_on_current_sub = 0;
                                        seg.active_streams.retain(|(g, flag)| {
                                            if *g < my_gen {
                                                flag.store(true, Ordering::Release);
                                                false
                                            } else {
                                                true
                                            }
                                        });
                                        let done = seg.next_sub >= seg.sub_end;
                                        if done {
                                            for (_, flag) in seg.active_streams.drain(..) {
                                                flag.store(true, Ordering::Release);
                                            }
                                        }
                                        c.completed_subs += 1;
                                        if sub_id > start_sub {
                                            c.record_sub_ms(sub_dt);
                                        }
                                        (true, done)
                                    } else {
                                        (false, false)
                                    }
                                };
                                if !won {
                                    break;
                                }
                                if !decode_queue_ref.push(
                                    sub_id,
                                    buf,
                                    ordered_frontier_sub,
                                    global_cancelled,
                                ) {
                                    break;
                                }
                                if seg_done {
                                    break;
                                }
                            }

                            {
                                let mut c = coord_ref.lock().unwrap();
                                c.segments[seg_idx]
                                    .active_streams
                                    .retain(|(g, _)| *g != my_gen);
                            }
                            active_http_streams.fetch_sub(1, Ordering::Relaxed);
                        }
                        decode_queue_ref.finish_producer();
                        Ok(())
                    })
                    .map_err(|e| SourceError::Protocol(format!("spawn net worker: {e}")))?,
            );
        }

        // 4. Strict global block-order consumer on current thread.
        let mut prev_slot: Option<u64> = None;
        let mut consume_err: Option<SourceError> = None;
        for sub_id in 0..total_subs {
            let Some(blocks) = ordered_ref.take_ordered(sub_id, &global_cancelled) else {
                break;
            };
            let block_count = blocks.len() as u64;
            let mut batch_txs = 0u64;
            let mut batch_ixs = 0u64;
            let mut batch_inner = 0u64;
            let mut batch_dec = 0u64;
            let mut batch_chk = 0u64;
            for b in blocks {
                if let Some(prev) = prev_slot
                    && b.slot <= prev
                {
                    consume_err = Some(SourceError::Protocol(format!(
                        "out-of-order slot {} after {}",
                        b.slot, prev
                    )));
                    global_cancelled.store(true, Ordering::Release);
                    coord_ref.lock().unwrap().cancel_all();
                    decode_queue_ref.close();
                    break;
                }
                prev_slot = Some(b.slot);
                batch_txs += b.transactions;
                batch_ixs += b.instructions;
                batch_inner += b.inner_instructions;
                batch_dec += b.decoded_bytes;
                batch_chk ^= b.checksum;
                if let Err(err) = on_block(b) {
                    consume_err = Some(err);
                    global_cancelled.store(true, Ordering::Release);
                    coord_ref.lock().unwrap().cancel_all();
                    decode_queue_ref.close();
                    break;
                }
            }
            if consume_err.is_some() {
                break;
            }
            ordered_blocks.fetch_add(block_count, Ordering::Relaxed);
            ordered_txs.fetch_add(batch_txs, Ordering::Relaxed);
            ordered_ixs.fetch_add(batch_ixs, Ordering::Relaxed);
            ordered_inner_ixs.fetch_add(batch_inner, Ordering::Relaxed);
            ordered_decoded_bytes.fetch_add(batch_dec, Ordering::Relaxed);
            ordered_checksum.fetch_xor(batch_chk, Ordering::Relaxed);
            ordered_frontier_sub.store(sub_id + 1, Ordering::Relaxed);
        }

        let delivery_total_elapsed = t0.elapsed();
        let delivery_stream_elapsed = stream_start.elapsed();
        coord_ref.lock().unwrap().cancel_all();
        decode_queue_ref.close();
        finished.store(true, Ordering::Release);
        let _ = progress_handle.join();

        let mut first_err = consume_err.or_else(|| {
            coord_ref
                .lock()
                .unwrap()
                .error
                .clone()
                .map(SourceError::Protocol)
        });
        for h in net_handles {
            match h.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) if first_err.is_none() => first_err = Some(SourceError::Protocol(e)),
                Err(_) if first_err.is_none() => {
                    first_err = Some(SourceError::Protocol("net worker panicked".into()))
                }
                _ => {}
            }
        }
        for h in decode_handles {
            match h.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) if first_err.is_none() => first_err = Some(e),
                Err(_) if first_err.is_none() => {
                    first_err = Some(SourceError::Protocol("decode worker panicked".into()))
                }
                _ => {}
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok((delivery_total_elapsed, delivery_stream_elapsed)),
        }
    });

    let (total_elapsed, stream_elapsed) = run_result?;
    let final_blocks = ordered_blocks.load(Ordering::Relaxed);
    let final_txs = ordered_txs.load(Ordering::Relaxed);
    if final_blocks != total_blocks {
        return Err(SourceError::Protocol(format!(
            "incomplete ordered delivery: {} != {}",
            final_blocks, total_blocks
        )));
    }
    if final_txs != total_txs_expected {
        return Err(SourceError::Protocol(format!(
            "transaction count mismatch: {} != {}",
            final_txs, total_txs_expected
        )));
    }
    on_finish(&http, &setup)?;

    let io_final = http.stats();
    let wire_bytes = io_final.returned_body_bytes;
    let stream_wire_bytes = wire_bytes.saturating_sub(io_before_stream.returned_body_bytes);

    Ok(FirehoseReport {
        epoch: config.epoch,
        epoch_url: config.epoch_url.clone(),
        index: index_info,
        total_elapsed,
        stream_elapsed,
        blocks: final_blocks,
        transactions: final_txs,
        instructions: ordered_ixs.load(Ordering::Relaxed),
        inner_instructions: ordered_inner_ixs.load(Ordering::Relaxed),
        compressed_bytes: total_compressed,
        decoded_bytes: ordered_decoded_bytes.load(Ordering::Relaxed),
        wire_bytes,
        stream_wire_bytes,
        get_requests: io_final.get_requests,
        hedges: hedges_triggered.load(Ordering::Relaxed),
        retries: http.retry_stats().total(),
        checksum: ordered_checksum.load(Ordering::Relaxed),
    })
}

/// Run a cold-start ordered HTTPS firehose over a Compact V2 epoch, producing
/// verified per-block counts via [`project_block_summary`].
pub fn run_epoch_firehose<FIndex, FProgress, FBlock>(
    config: &FirehoseConfig,
    on_index: FIndex,
    on_progress: FProgress,
    mut on_block: FBlock,
) -> Result<FirehoseReport, SourceError>
where
    FIndex: FnMut(&FirehoseIndexInfo),
    FProgress: Fn(&FirehoseProgress) + Send + Sync,
    FBlock: FnMut(&FirehoseBlockSummary) -> Result<(), SourceError>,
{
    let decode_level = config.decode_level;
    stream_epoch_firehose(
        config,
        on_index,
        on_progress,
        move |borrowed| project_block_summary(borrowed, decode_level),
        move |summary| on_block(&summary),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use blockzilla_archive_v2::{ARCHIVE_V2_HOT_INDEX_MAGIC, ARCHIVE_V2_HOT_INDEX_VERSION};

    #[test]
    fn foundation_config_validates_and_rejects_zero_limits() {
        let mut cfg = FirehoseConfig::foundation_epoch(800);
        cfg.validate().unwrap();
        assert!(cfg.epoch_url.ends_with("/epoch-800"));

        cfg.net_workers = 0;
        assert!(cfg.validate().is_err());

        let mut cfg = FirehoseConfig::foundation_epoch(800);
        cfg.max_blocks = Some(0);
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn build_plans_packs_frame_aligned_sub_batches_and_segments() {
        let rows: Vec<ArchiveV2HotBlockIndexRow> = (0..10u64)
            .map(|i| ArchiveV2HotBlockIndexRow {
                block_id: i as u32,
                slot: 1000 + i,
                compressed_offset: i * 100,
                compressed_len: 100,
                uncompressed_len: 300,
                tx_count: 5,
                first_tx_ordinal: i * 5,
                first_signature_ordinal: i * 5,
                signature_count: 5,
            })
            .collect();
        let (subs, segs) = build_plans(&rows, 250, 500);
        assert_eq!(subs.len(), 5);
        assert_eq!(
            subs[0],
            SubBatchPlan {
                row_start: 0,
                row_end: 2,
                offset: 0,
                len: 200
            }
        );
        assert_eq!(
            subs[4],
            SubBatchPlan {
                row_start: 8,
                row_end: 10,
                offset: 800,
                len: 200
            }
        );
        assert_eq!(segs.len(), 3);
        assert_eq!(
            segs[0],
            SegmentPlan {
                sub_start: 0,
                sub_end: 2
            }
        );
        assert_eq!(
            segs[1],
            SegmentPlan {
                sub_start: 2,
                sub_end: 4
            }
        );
        assert_eq!(
            segs[2],
            SegmentPlan {
                sub_start: 4,
                sub_end: 5
            }
        );
    }

    #[test]
    fn shared_index_validator_checks_magic_slot_order_and_ordinals() {
        let mut raw = Vec::new();
        raw.extend_from_slice(ARCHIVE_V2_HOT_INDEX_MAGIC);
        raw.extend_from_slice(&ARCHIVE_V2_HOT_INDEX_VERSION.to_le_bytes());
        raw.extend_from_slice(&0u16.to_le_bytes());
        raw.extend_from_slice(&2u64.to_le_bytes());
        raw.extend_from_slice(&350u64.to_le_bytes());
        raw.extend_from_slice(&1i32.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
        for (idx, (off, len)) in [(0u64, 150u32), (150u64, 200u32)].into_iter().enumerate() {
            raw.extend_from_slice(&(idx as u32).to_le_bytes());
            raw.extend_from_slice(&(500 + idx as u64).to_le_bytes());
            raw.extend_from_slice(&off.to_le_bytes());
            raw.extend_from_slice(&len.to_le_bytes());
            raw.extend_from_slice(&400u32.to_le_bytes());
            raw.extend_from_slice(&3u32.to_le_bytes());
            raw.extend_from_slice(&(idx as u64 * 3).to_le_bytes());
            raw.extend_from_slice(&(idx as u64 * 3).to_le_bytes());
            raw.extend_from_slice(&3u32.to_le_bytes());
        }
        let (parsed, total_sigs, _format_version) = parse_and_validate_index(
            &raw,
            350,
            0,
            MAINNET_SLOTS_PER_EPOCH,
            0,
            &OpenOptions::default(),
        )
        .unwrap();
        assert_eq!(parsed.rows.len(), 2);
        assert_eq!(parsed.blob_file_bytes, 350);
        assert_eq!(total_sigs, 6);

        raw[0] = b'X';
        assert!(
            parse_and_validate_index(
                &raw,
                350,
                0,
                MAINNET_SLOTS_PER_EPOCH,
                0,
                &OpenOptions::default()
            )
            .is_err()
        );
    }
}
