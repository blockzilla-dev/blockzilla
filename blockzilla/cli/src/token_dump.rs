//! High-throughput parallel token-balance JSON Lines exporter.
//!
//! Preserves exact byte-for-byte JSON Lines parity with `TokenSink` while
//! moving token-balance projection, dictionary-cached `five8` base58 encoding,
//! and JSON formatting onto the parallel decode workers. Transactions without
//! `ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES` still enforce completeness flags and
//! signature-offset accounting without walking unrelated log or CPI planes.

use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{self, BufWriter, Write},
    ops::Range,
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow};
use blockzilla_archive_v2::{
    ARCHIVE_V2_PUBKEY_REGISTRY_FILE, ARCHIVE_V2_SIGNATURES_FILE, ARCHIVE_V2_TX_FLAG_HAS_ERROR,
    ARCHIVE_V2_TX_FLAG_HAS_INNER_IX, ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES,
    ARCHIVE_V2_TX_FLAG_HAS_METADATA, ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES,
    ARCHIVE_V2_TX_FLAG_MESSAGE_V0, ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK,
    ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK,
};
use blockzilla_compact::CompactTokenBalance;
use blockzilla_compact_v2_reader::{
    ArchiveReader, ArchiveReaderSourceKind, BorrowedDecodedBlock, CompactPubkey,
    CompactV2MessageProjector, CompactV2MetadataProjectionLimits, CompactV2MetadataProjector,
    MAX_ORDERED_PARALLEL_COMPRESSED_BUFFERS, NetworkInputConfig, OrderedParallelBlockConfig,
    OrderedParallelBlockStats, ProjectedCompactV2MessageVersion, ProjectedCompactV2TokenBalances,
    RangeSource,
    archive::{ArchiveInstructionSource, CompactV2ArchiveReaderVisitor, ScanRequest},
};
use blockzilla_model::TokenBalanceSide;
use blockzilla_primitives::PubkeyResolver;
use clap::Args;
use sha2::{Digest, Sha256};

use crate::stream::{self, ArchiveSourceArgs, ScanArgs};

const SIGNATURE_BYTES: usize = 64;
const OUTPUT_BUFFER_BYTES: usize = 4 << 20;
const SMALL_STREAM_FLUSH_LIMIT: u64 = 64;
const KEY_B58_CACHE_SLOTS: usize = 4_096;
const QUOTED_B58_32_MAX_LEN: usize = five8::BASE58_ENCODED_32_MAX_LEN + 2;
const QUOTED_B58_64_MAX_LEN: usize = five8::BASE58_ENCODED_64_MAX_LEN + 2;
const REGISTRY_KEYS_PER_PAGE: usize = 2_048;
const REGISTRY_RECENT_PAGES: usize = 16;
const REGISTRY_SHARED_SLOTS: usize = 1_024;
const REGISTRY_READ_CHUNK_BYTES: usize = 8 << 20;
const DENSE_REGISTRY_MIN_TRANSACTIONS: u64 = 250_000;
const DENSE_REGISTRY_MINT_MIN_TRANSACTIONS: u64 = 2_000_000;
const MAX_DENSE_REGISTRY_BYTES: u64 = 1024 * 1024 * 1024;
const SIGNATURE_WINDOW_BYTES_NETWORK: usize = 4 << 20;
const SIGNATURE_WINDOW_BYTES_LOCAL: usize = 4 << 20;
const MAX_CACHED_SIGNATURE_WINDOWS: usize = 24;
const SIGNATURE_PREFETCH_WORKERS_NETWORK: usize = 8;
const SIGNATURE_PREFETCH_WORKERS_LOCAL: usize = 4;
const MAX_RECYCLED_BUFFERS_PER_WORKER: usize = 16;
const MAX_RECYCLED_BUFFER_CAPACITY: usize = 4 << 20;

#[derive(Args, Debug)]
pub(crate) struct TokenDumpArgs {
    #[command(flatten)]
    pub source: ArchiveSourceArgs,
    #[command(flatten)]
    pub scan: ScanArgs,
    /// Select one base58 mint. Unknown mint identities remain visible as null.
    #[arg(long, value_parser = parse_mint)]
    pub mint: Option<[u8; 32]>,
    /// Optional output file path. Omit to write JSON Lines to stdout.
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// Format and validate every row without writing output bytes.
    #[arg(long, conflicts_with = "output")]
    pub benchmark_only: bool,
    /// Print detailed throughput and I/O statistics to stderr on completion.
    #[arg(long)]
    pub stats: bool,
}

fn parse_mint(value: &str) -> Result<[u8; 32], String> {
    let mut mint = [0; 32];
    five8::decode_32(value, &mut mint).map_err(|error| match error {
        five8::DecodeError::InvalidChar(_) => format!("Invalid base58 mint: {error}"),
        _ => "A mint must decode to exactly 32 bytes".into(),
    })?;
    Ok(mint)
}

#[derive(Clone, Copy)]
struct MintSelector {
    raw: [u8; 32],
    registry_id: Option<u32>,
    quoted_b58: [u8; QUOTED_B58_32_MAX_LEN],
    quoted_len: u8,
}

#[inline]
fn encode_quoted_32(raw: &[u8; 32], out: &mut [u8; QUOTED_B58_32_MAX_LEN]) -> usize {
    out[0] = b'"';
    let dst: &mut [u8; five8::BASE58_ENCODED_32_MAX_LEN] = (&mut out
        [1..1 + five8::BASE58_ENCODED_32_MAX_LEN])
        .try_into()
        .expect("exact 44-byte slice");
    let len = usize::from(five8::encode_32(raw, dst));
    out[1 + len] = b'"';
    len + 2
}

#[inline]
fn encode_quoted_64(raw: &[u8; 64], out: &mut [u8; QUOTED_B58_64_MAX_LEN]) -> usize {
    out[0] = b'"';
    let dst: &mut [u8; five8::BASE58_ENCODED_64_MAX_LEN] = (&mut out
        [1..1 + five8::BASE58_ENCODED_64_MAX_LEN])
        .try_into()
        .expect("exact 88-byte slice");
    let len = usize::from(five8::encode_64(raw, dst));
    out[1 + len] = b'"';
    len + 2
}

impl MintSelector {
    fn new(raw: [u8; 32], registry_id: Option<u32>) -> Self {
        let mut quoted_b58 = [0u8; QUOTED_B58_32_MAX_LEN];
        let total_len = encode_quoted_32(&raw, &mut quoted_b58);
        Self {
            raw,
            registry_id,
            quoted_b58,
            quoted_len: total_len as u8,
        }
    }

    #[inline]
    fn matches(&self, mint: Option<CompactPubkey>) -> bool {
        match mint {
            // Rows with an unknown (`null`) mint stay in `--mint` output.
            None => true,
            Some(CompactPubkey::Id(id)) => self.registry_id == Some(id),
            Some(CompactPubkey::Raw(bytes)) => bytes == self.raw,
        }
    }

    #[inline]
    fn quoted_bytes(&self) -> &[u8] {
        &self.quoted_b58[..usize::from(self.quoted_len)]
    }
}

#[derive(Clone, Copy)]
struct KeyB58Slot {
    id: u32,
    len: u8,
    quoted: [u8; QUOTED_B58_32_MAX_LEN],
}

impl Default for KeyB58Slot {
    fn default() -> Self {
        Self {
            id: 0,
            len: 0,
            quoted: [0u8; QUOTED_B58_32_MAX_LEN],
        }
    }
}

struct KeyB58Cache {
    slots: Box<[KeyB58Slot; KEY_B58_CACHE_SLOTS]>,
}

impl KeyB58Cache {
    fn new() -> Self {
        let vec = vec![KeyB58Slot::default(); KEY_B58_CACHE_SLOTS];
        let slots = vec
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!("exact KEY_B58_CACHE_SLOTS length"));
        Self { slots }
    }

    #[inline]
    fn write_quoted_key(
        &mut self,
        out: &mut Vec<u8>,
        resolver: &dyn PubkeyResolver,
        key: Option<CompactPubkey>,
    ) -> Result<()> {
        let Some(key) = key else {
            out.extend_from_slice(b"null");
            return Ok(());
        };
        match key {
            CompactPubkey::Id(id) => {
                let idx = (id as usize).wrapping_mul(0x9E37_79B9) & (KEY_B58_CACHE_SLOTS - 1);
                let slot = &mut self.slots[idx];
                if slot.id == id && slot.len != 0 {
                    out.extend_from_slice(&slot.quoted[..usize::from(slot.len)]);
                    return Ok(());
                }
                let raw = resolver
                    .resolve_pubkey(id)
                    .ok_or_else(|| anyhow!("pubkey registry ID {id} is out of bounds"))?;
                let mut quoted = [0u8; QUOTED_B58_32_MAX_LEN];
                let total_len = encode_quoted_32(&raw, &mut quoted);
                *slot = KeyB58Slot {
                    id,
                    len: total_len as u8,
                    quoted,
                };
                out.extend_from_slice(&quoted[..total_len]);
                Ok(())
            }
            CompactPubkey::Raw(raw) => {
                let mut quoted = [0u8; QUOTED_B58_32_MAX_LEN];
                let total_len = encode_quoted_32(&raw, &mut quoted);
                out.extend_from_slice(&quoted[..total_len]);
                Ok(())
            }
        }
    }
}

struct DensePubkeyTable {
    bytes: Vec<u8>,
    entries: u32,
}

impl DensePubkeyTable {
    fn try_load_parallel<S: RangeSource + Sync>(
        reader: &ArchiveReader<S>,
        workers: usize,
    ) -> Result<Option<Arc<Self>>> {
        let size = reader.required_file_size(ARCHIVE_V2_PUBKEY_REGISTRY_FILE)?;
        if size > MAX_DENSE_REGISTRY_BYTES {
            return Ok(None);
        }
        let size_usize = usize::try_from(size).context("registry.bin exceeds address space")?;
        anyhow::ensure!(
            size_usize % 32 == 0,
            "registry.bin size {size_usize} is not a multiple of 32"
        );
        let mut bytes = vec![0u8; size_usize];
        if size_usize > 0 {
            let total_chunks = size_usize.div_ceil(REGISTRY_READ_CHUNK_BYTES);
            let pool_size = workers.clamp(1, 8).min(total_chunks);
            let chunks: Mutex<std::iter::Enumerate<std::slice::ChunksMut<'_, u8>>> =
                Mutex::new(bytes.chunks_mut(REGISTRY_READ_CHUNK_BYTES).enumerate());
            thread::scope(|scope| -> Result<()> {
                let mut handles = Vec::with_capacity(pool_size);
                for _ in 0..pool_size {
                    handles.push(scope.spawn(|| -> Result<()> {
                        loop {
                            let next = {
                                let mut guard = chunks.lock().expect("registry chunk mutex");
                                guard.next()
                            };
                            let Some((chunk_idx, dst)) = next else {
                                return Ok(());
                            };
                            let offset = (chunk_idx * REGISTRY_READ_CHUNK_BYTES) as u64;
                            reader.source().read_range_into_slice(
                                ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
                                offset,
                                dst,
                            )?;
                        }
                    }));
                }
                for handle in handles {
                    handle
                        .join()
                        .map_err(|_| anyhow!("registry reader worker panicked"))??;
                }
                Ok(())
            })?;
        }
        Ok(Some(Arc::new(Self {
            bytes,
            entries: reader.registry_entries(),
        })))
    }
}

impl PubkeyResolver for DensePubkeyTable {
    #[inline]
    fn resolve_pubkey(&self, id: u32) -> Option<[u8; 32]> {
        if id == 0 || id > self.entries {
            return None;
        }
        let start = ((id - 1) as usize) * 32;
        self.bytes
            .get(start..start + 32)
            .map(|slice| slice.try_into().expect("32-byte slice"))
    }
}

struct RegistryPage {
    number: usize,
    bytes: Vec<u8>,
}

struct SharedRegistryPageTable {
    entries: u32,
    slots: Box<[Mutex<Option<Arc<RegistryPage>>>]>,
}

impl SharedRegistryPageTable {
    fn new(entries: u32) -> Arc<Self> {
        let total_pages = (entries as usize).div_ceil(REGISTRY_KEYS_PER_PAGE).max(1);
        let slot_count = total_pages.min(REGISTRY_SHARED_SLOTS);
        let slots = (0..slot_count).map(|_| Mutex::new(None)).collect();
        Arc::new(Self { entries, slots })
    }

    fn load_page<S: RangeSource>(
        &self,
        reader: &ArchiveReader<S>,
        number: usize,
    ) -> Option<Arc<RegistryPage>> {
        let mut slot = self.slots[number % self.slots.len()].lock().ok()?;
        if let Some(existing) = slot.as_ref().filter(|page| page.number == number) {
            return Some(Arc::clone(existing));
        }
        let first_key = number * REGISTRY_KEYS_PER_PAGE;
        let total_entries = self.entries as usize;
        if first_key >= total_entries {
            return None;
        }
        let key_count = (total_entries - first_key).min(REGISTRY_KEYS_PER_PAGE);
        let mut bytes = vec![0u8; key_count * 32];
        let offset = (first_key * 32) as u64;
        let never = AtomicBool::new(false);
        reader
            .source()
            .read_range_into_slice_cancellable(
                ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
                offset,
                &mut bytes,
                &never,
            )
            .ok()?;
        let page = Arc::new(RegistryPage { number, bytes });
        *slot = Some(Arc::clone(&page));
        Some(page)
    }
}

struct SparseWorkerResolver<'a, S: RangeSource> {
    reader: &'a ArchiveReader<S>,
    shared: Arc<SharedRegistryPageTable>,
    recent: std::cell::RefCell<[Option<Arc<RegistryPage>>; REGISTRY_RECENT_PAGES]>,
}

impl<'a, S: RangeSource> SparseWorkerResolver<'a, S> {
    fn new(reader: &'a ArchiveReader<S>, shared: Arc<SharedRegistryPageTable>) -> Self {
        Self {
            reader,
            shared,
            recent: std::cell::RefCell::new(Default::default()),
        }
    }
}

impl<S: RangeSource> PubkeyResolver for SparseWorkerResolver<'_, S> {
    #[inline]
    fn resolve_pubkey(&self, id: u32) -> Option<[u8; 32]> {
        if id == 0 || id > self.shared.entries {
            return None;
        }
        let key_idx = (id - 1) as usize;
        let page_num = key_idx / REGISTRY_KEYS_PER_PAGE;
        let in_page_offset = (key_idx % REGISTRY_KEYS_PER_PAGE) * 32;
        let slot_idx = page_num % REGISTRY_RECENT_PAGES;
        {
            let recent = self.recent.borrow();
            if let Some(page) = recent[slot_idx].as_ref().filter(|p| p.number == page_num) {
                return page
                    .bytes
                    .get(in_page_offset..in_page_offset + 32)
                    .map(|s| s.try_into().expect("32-byte slice"));
            }
        }
        let page = self.shared.load_page(self.reader, page_num)?;
        let out: [u8; 32] = page
            .bytes
            .get(in_page_offset..in_page_offset + 32)?
            .try_into()
            .expect("32-byte slice");
        self.recent.borrow_mut()[slot_idx] = Some(page);
        Some(out)
    }
}

fn is_network_reader<S: RangeSource>(reader: &ArchiveReader<S>) -> bool {
    !matches!(
        reader.source_kind(),
        ArchiveReaderSourceKind::OperatorTrusted
    )
}

fn read_range_hedged<S: RangeSource>(
    source: &S,
    is_network: bool,
    object: &str,
    offset: u64,
    length: usize,
) -> std::result::Result<Vec<u8>, blockzilla_compact_v2_reader::SourceError> {
    if !is_network || length == 0 {
        let mut out = Vec::with_capacity(length);
        source.read_range_into(object, offset, length, &mut out)?;
        return Ok(out);
    }
    let hedge_delay = Duration::from_millis(if length <= (1 << 20) { 900 } else { 1_800 });
    let cancels = [
        AtomicBool::new(false),
        AtomicBool::new(false),
        AtomicBool::new(false),
    ];
    let winner = AtomicBool::new(false);
    let cancels_ref = &cancels;
    let winner_ref = &winner;

    thread::scope(|scope| {
        let (tx, rx) = mpsc::sync_channel::<
            std::result::Result<Vec<u8>, blockzilla_compact_v2_reader::SourceError>,
        >(3);
        let spawn_attempt = |idx: usize| {
            let tx_i = tx.clone();
            scope.spawn(move || {
                let mut buf = Vec::with_capacity(length);
                let res = source
                    .read_range_into_cancellable(
                        object,
                        offset,
                        length,
                        &mut buf,
                        &cancels_ref[idx],
                    )
                    .map(|()| buf);
                if res.is_ok() && !winner_ref.swap(true, Ordering::AcqRel) {
                    for (j, flag) in cancels_ref.iter().enumerate() {
                        if j != idx {
                            flag.store(true, Ordering::Release);
                        }
                    }
                }
                let _ = tx_i.send(res);
            });
        };

        spawn_attempt(0);
        let mut spawned = 1usize;
        let mut last_err = None;
        loop {
            let recv_res = if spawned < 3 {
                rx.recv_timeout(hedge_delay)
            } else {
                rx.recv().map_err(|_| mpsc::RecvTimeoutError::Disconnected)
            };
            match recv_res {
                Ok(Ok(bytes)) => {
                    for flag in cancels_ref {
                        flag.store(true, Ordering::Release);
                    }
                    return Ok(bytes);
                }
                Ok(Err(err)) => {
                    last_err = Some(err);
                    if spawned < 3 {
                        spawn_attempt(spawned);
                        spawned += 1;
                        if spawned == 3 {
                            drop(tx);
                            break;
                        }
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    spawn_attempt(spawned);
                    spawned += 1;
                    if spawned == 3 {
                        drop(tx);
                        break;
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        while let Ok(res) = rx.recv() {
            match res {
                Ok(bytes) => {
                    for flag in cancels_ref {
                        flag.store(true, Ordering::Release);
                    }
                    return Ok(bytes);
                }
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            blockzilla_compact_v2_reader::SourceError::Protocol(format!(
                "hedged range read failed for {object}"
            ))
        }))
    })
}

struct SignatureWindowCache<'a, S: RangeSource> {
    source: &'a S,
    is_network: bool,
    window_bytes: usize,
    base_offset: u64,
    end_offset: u64,
    total_windows: u64,
    next_prefetch_window: AtomicU64,
    eager_prefetch: AtomicBool,
    consecutive_hits: AtomicU64,
    stopped: AtomicBool,
    state: Mutex<SignatureCacheState>,
    ready: Condvar,
}

#[derive(Default)]
struct SignatureCacheState {
    windows: HashMap<u64, Arc<Vec<u8>>>,
    inflight: HashSet<u64>,
    consumed_window: u64,
}

impl<'a, S: RangeSource> SignatureWindowCache<'a, S> {
    fn new(
        source: &'a S,
        is_network: bool,
        eager_prefetch: bool,
        base_offset: u64,
        end_offset: u64,
    ) -> Self {
        let window_bytes = if is_network {
            SIGNATURE_WINDOW_BYTES_NETWORK
        } else {
            SIGNATURE_WINDOW_BYTES_LOCAL
        };
        let span = end_offset.saturating_sub(base_offset);
        let total_windows = span.div_ceil(window_bytes as u64);
        Self {
            source,
            is_network,
            window_bytes,
            base_offset,
            end_offset,
            total_windows,
            next_prefetch_window: AtomicU64::new(0),
            eager_prefetch: AtomicBool::new(eager_prefetch),
            consecutive_hits: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
            state: Mutex::new(SignatureCacheState::default()),
            ready: Condvar::new(),
        }
    }

    fn window_bounds(&self, window_index: u64) -> (u64, usize) {
        let start = self
            .base_offset
            .saturating_add(window_index.saturating_mul(self.window_bytes as u64));
        let end = start
            .saturating_add(self.window_bytes as u64)
            .min(self.end_offset);
        let len = usize::try_from(end.saturating_sub(start)).expect("bounded window");
        (start, len)
    }

    fn prefetch_loop(&self) {
        let max_ahead = (MAX_CACHED_SIGNATURE_WINDOWS as u64)
            .saturating_sub(2)
            .max(1);
        loop {
            if self.stopped.load(Ordering::Relaxed) {
                return;
            }
            if !self.eager_prefetch.load(Ordering::Acquire) {
                let mut guard = self.state.lock().expect("signature cache mutex");
                while !self.stopped.load(Ordering::Relaxed)
                    && !self.eager_prefetch.load(Ordering::Acquire)
                {
                    guard = self.ready.wait(guard).expect("signature cache condvar");
                }
                if self.stopped.load(Ordering::Relaxed) {
                    return;
                }
            }
            let window_index = self.next_prefetch_window.fetch_add(1, Ordering::Relaxed);
            if window_index >= self.total_windows {
                return;
            }
            {
                let mut guard = self.state.lock().expect("signature cache mutex");
                while !self.stopped.load(Ordering::Relaxed)
                    && window_index >= guard.consumed_window.saturating_add(max_ahead)
                {
                    guard = self.ready.wait(guard).expect("signature cache condvar");
                }
                if self.stopped.load(Ordering::Relaxed) {
                    return;
                }
            }
            let (window_start, window_len) = self.window_bounds(window_index);
            if window_len == 0 {
                return;
            }
            if self
                .get_or_load_window(window_index, window_start, window_len)
                .is_err()
            {
                return;
            }
        }
    }

    fn release_windows_before(&self, consumed_byte_offset: u64) {
        if consumed_byte_offset <= self.base_offset {
            return;
        }
        let consumed_window =
            (consumed_byte_offset - self.base_offset) / (self.window_bytes as u64);
        let mut guard = self.state.lock().expect("signature cache mutex");
        if consumed_window > guard.consumed_window {
            let prev = guard.consumed_window;
            guard.consumed_window = consumed_window;
            for idx in prev..consumed_window {
                guard.windows.remove(&idx);
            }
            self.ready.notify_all();
        }
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        let _guard = self.state.lock().expect("signature cache mutex");
        self.ready.notify_all();
    }

    fn read_signature_at(
        &self,
        signature_ordinal: u64,
    ) -> std::result::Result<[u8; SIGNATURE_BYTES], blockzilla_compact_v2_reader::SourceError> {
        let offset = signature_ordinal * (SIGNATURE_BYTES as u64);
        // For sparse single-mint queries on local files before eager prefetch kicks in,
        // read the 64-byte signature directly without pulling a 4 MiB window.
        if !self.is_network && !self.eager_prefetch.load(Ordering::Relaxed) {
            let hits = self.consecutive_hits.fetch_add(1, Ordering::Relaxed) + 1;
            if hits >= 64 {
                let win = (offset - self.base_offset) / (self.window_bytes as u64);
                self.next_prefetch_window.fetch_max(win, Ordering::Relaxed);
                self.eager_prefetch.store(true, Ordering::Release);
                self.ready.notify_all();
            } else {
                let mut sig = [0u8; SIGNATURE_BYTES];
                self.source
                    .read_range_into_slice(ARCHIVE_V2_SIGNATURES_FILE, offset, &mut sig)?;
                return Ok(sig);
            }
        } else if self.is_network && !self.eager_prefetch.load(Ordering::Relaxed) {
            let hits = self.consecutive_hits.fetch_add(1, Ordering::Relaxed) + 1;
            if hits >= 8 {
                let win = (offset - self.base_offset) / (self.window_bytes as u64);
                self.next_prefetch_window.fetch_max(win, Ordering::Relaxed);
                self.eager_prefetch.store(true, Ordering::Release);
                self.ready.notify_all();
            }
        }

        let mut sig = [0u8; SIGNATURE_BYTES];
        let mut cursor = offset;
        let target_end = offset + (SIGNATURE_BYTES as u64);
        let mut written = 0usize;
        while cursor < target_end {
            let window_index = (cursor - self.base_offset) / (self.window_bytes as u64);
            let (window_start, window_len) = self.window_bounds(window_index);
            let window = self.get_or_load_window(window_index, window_start, window_len)?;
            let slice_start = usize::try_from(cursor - window_start).expect("within window");
            let take = (target_end - cursor).min((window.len() - slice_start) as u64) as usize;
            sig[written..written + take].copy_from_slice(&window[slice_start..slice_start + take]);
            written += take;
            cursor += take as u64;
        }
        Ok(sig)
    }

    fn get_or_load_window(
        &self,
        window_index: u64,
        window_start: u64,
        window_len: usize,
    ) -> std::result::Result<Arc<Vec<u8>>, blockzilla_compact_v2_reader::SourceError> {
        {
            let mut guard = self.state.lock().expect("signature cache mutex");
            loop {
                if let Some(existing) = guard.windows.get(&window_index) {
                    return Ok(Arc::clone(existing));
                }
                if !guard.inflight.contains(&window_index) {
                    guard.inflight.insert(window_index);
                    break;
                }
                guard = self.ready.wait(guard).expect("signature cache condvar");
            }
        }

        struct InflightGuard<'a, 'b, S: RangeSource> {
            cache: &'a SignatureWindowCache<'b, S>,
            window_index: u64,
            armed: bool,
        }
        impl<S: RangeSource> Drop for InflightGuard<'_, '_, S> {
            fn drop(&mut self) {
                if self.armed {
                    if let Ok(mut guard) = self.cache.state.lock() {
                        guard.inflight.remove(&self.window_index);
                    }
                    self.cache.ready.notify_all();
                }
            }
        }
        let mut inflight_guard = InflightGuard {
            cache: self,
            window_index,
            armed: true,
        };

        let read_res = read_range_hedged(
            self.source,
            self.is_network,
            ARCHIVE_V2_SIGNATURES_FILE,
            window_start,
            window_len,
        );
        let mut guard = self.state.lock().expect("signature cache mutex");
        guard.inflight.remove(&window_index);
        inflight_guard.armed = false;
        match read_res {
            Ok(bytes) => {
                let arc = Arc::new(bytes);
                if window_index >= guard.consumed_window {
                    if guard.windows.len() >= MAX_CACHED_SIGNATURE_WINDOWS * 2
                        && let Some(&oldest) = guard
                            .windows
                            .keys()
                            .filter(|&&k| k < guard.consumed_window)
                            .min()
                    {
                        guard.windows.remove(&oldest);
                    }
                    guard.windows.insert(window_index, Arc::clone(&arc));
                }
                self.ready.notify_all();
                Ok(arc)
            }
            Err(err) => {
                self.ready.notify_all();
                Err(err)
            }
        }
    }
}

#[derive(Debug)]
struct PipelineError(anyhow::Error);

impl From<blockzilla_compact_v2_reader::Error> for PipelineError {
    fn from(err: blockzilla_compact_v2_reader::Error) -> Self {
        Self(anyhow::Error::from(err))
    }
}

impl From<anyhow::Error> for PipelineError {
    fn from(err: anyhow::Error) -> Self {
        Self(err)
    }
}

impl From<io::Error> for PipelineError {
    fn from(err: io::Error) -> Self {
        Self(anyhow::Error::from(err))
    }
}

struct ProjectedTokenBlock {
    block_ordinal: u32,
    slot: u64,
    tx_count: u64,
    row_count: u64,
    jsonl_bytes: Vec<u8>,
    recycle: Arc<Mutex<Vec<Vec<u8>>>>,
}

struct WorkerState<'a, S: RangeSource> {
    sparse_resolver: SparseWorkerResolver<'a, S>,
    key_b58_cache: KeyB58Cache,
    token_balances: ProjectedCompactV2TokenBalances,
    block_prefix: Vec<u8>,
    tx_prefix: Vec<u8>,
    numbers: itoa::Buffer,
    recycle: Arc<Mutex<Vec<Vec<u8>>>>,
}

#[inline]
fn push_int(out: &mut Vec<u8>, numbers: &mut itoa::Buffer, value: impl itoa::Integer) {
    out.extend_from_slice(numbers.format(value).as_bytes());
}

#[inline]
fn lane_slice(lane: &[u8], offset: u32, len: u32) -> Result<&[u8]> {
    let start = offset as usize;
    let end = start
        .checked_add(len as usize)
        .ok_or_else(|| anyhow!("transaction lane slice overflow"))?;
    lane.get(start..end).ok_or_else(|| {
        anyhow!(
            "transaction lane slice {start}..{end} exceeds {}",
            lane.len()
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn project_token_block<'a, S: RangeSource>(
    reader: &'a ArchiveReader<S>,
    dense_registry: Option<&DensePubkeyTable>,
    sig_cache: &SignatureWindowCache<'a, S>,
    source_prefix: &[u8],
    mint_selector: Option<&MintSelector>,
    worker: &mut WorkerState<'a, S>,
    block: BorrowedDecodedBlock<'_>,
) -> std::result::Result<ProjectedTokenBlock, PipelineError> {
    let source_row = block.index_row;
    let slot = source_row.slot;
    let block_ordinal = source_row.block_id;
    let signatures_available = reader.signatures_available();
    let msg_projector =
        CompactV2MessageProjector::new(reader.message_schema(), reader.registry_entries());
    let meta_projector =
        CompactV2MetadataProjector::new(reader.metadata_schema(), reader.registry_entries());
    let resolver: &dyn PubkeyResolver = match dense_registry {
        Some(dense) => dense,
        None => &worker.sparse_resolver,
    };

    let mut jsonl_bytes = worker
        .recycle
        .lock()
        .expect("worker buffer recycle mutex")
        .pop()
        .unwrap_or_else(|| Vec::with_capacity(64 * 1024));
    jsonl_bytes.clear();

    let mut block_prefix_ready = false;
    let mut sig_offset_in_block = 0u64;
    let mut row_count = 0u64;
    let message_lane = block.message_bytes();
    let metadata_lane = block.metadata_bytes();

    for (expected_idx, row) in block.tx_rows().enumerate() {
        if row.tx_index as usize != expected_idx {
            return Err(anyhow!(
                "slot {slot} transaction order differs from block: got {}, expected {expected_idx}",
                row.tx_index
            )
            .into());
        }
        let tx_sig_ord = source_row.first_signature_ordinal + sig_offset_in_block;
        sig_offset_in_block += u64::from(row.signature_count);

        if row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK != 0
            && row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA == 0
        {
            return Err(anyhow!(
                "slot {slot} transaction {} has METADATA_RAW_FALLBACK without HAS_METADATA",
                row.tx_index
            )
            .into());
        }

        // Enforce strict completeness before emitting any row of this block.
        if row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK != 0
            || row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA == 0
            || row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK != 0
        {
            if row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA == 0
                && (row.flags
                    & (ARCHIVE_V2_TX_FLAG_HAS_ERROR
                        | ARCHIVE_V2_TX_FLAG_HAS_INNER_IX
                        | ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES))
                    != 0
            {
                return Err(anyhow!(
                    "slot {slot} transaction {} sets metadata flags without HAS_METADATA",
                    row.tx_index
                )
                .into());
            }
            return Err(anyhow!(
                "Incomplete token data at slot {slot}, transaction {}",
                row.tx_index
            )
            .into());
        }

        // Fast path: ~85-90% of Solana transactions (Votes, System transfers, ComputeBudget)
        // have zero recorded token balances. Completeness flags and signature counts were
        // already verified above.
        if row.flags & ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES == 0 {
            continue;
        }

        let msg_bytes = lane_slice(message_lane, row.message_offset, row.message_len)?;
        let message = msg_projector
            .count_message(msg_bytes)
            .map_err(|err| anyhow!("slot {slot} tx {} message decode: {err}", row.tx_index))?;
        let message_is_v0 = matches!(
            message.version(),
            ProjectedCompactV2MessageVersion::V0 { .. }
        );
        if message_is_v0 != (row.flags & ARCHIVE_V2_TX_FLAG_MESSAGE_V0 != 0) {
            return Err(anyhow!(
                "slot {slot} transaction {} message version differs from row flags",
                row.tx_index
            )
            .into());
        }
        if row.signature_count != message.header().num_required_signatures {
            return Err(anyhow!(
                "slot {slot} transaction {} has {} signature rows but requires {}",
                row.tx_index,
                row.signature_count,
                message.header().num_required_signatures
            )
            .into());
        }

        let meta_bytes = lane_slice(metadata_lane, row.metadata_offset, row.metadata_len)?;
        let limits = CompactV2MetadataProjectionLimits::for_message(&message);
        let summary = meta_projector
            .project_token_balances_and_status_reusing(
                meta_bytes,
                limits,
                &mut worker.token_balances,
                false,
            )
            .map_err(|err| anyhow!("slot {slot} tx {} metadata decode: {err}", row.tx_index))?;

        if (!summary.execution_status.is_success())
            != (row.flags & ARCHIVE_V2_TX_FLAG_HAS_ERROR != 0)
        {
            return Err(anyhow!(
                "slot {slot} transaction {} HAS_ERROR flag disagrees with metadata",
                row.tx_index
            )
            .into());
        }
        if summary.inner.is_some() != (row.flags & ARCHIVE_V2_TX_FLAG_HAS_INNER_IX != 0) {
            return Err(anyhow!(
                "slot {slot} transaction {} HAS_INNER_IX flag disagrees with metadata",
                row.tx_index
            )
            .into());
        }
        if (message.expected_loaded_addresses() != 0)
            != (row.flags & ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES != 0)
        {
            return Err(anyhow!(
                "slot {slot} transaction {} HAS_LOADED_ADDRESSES flag disagrees with message",
                row.tx_index
            )
            .into());
        }

        // Quick scan before touching signatures.bin or formatting prefixes.
        let has_match = match mint_selector {
            None => !worker.token_balances.pre.is_empty() || !worker.token_balances.post.is_empty(),
            Some(sel) => worker
                .token_balances
                .pre
                .iter()
                .chain(worker.token_balances.post.iter())
                .any(|b| sel.matches(b.mint)),
        };
        if !has_match {
            continue;
        }

        if !block_prefix_ready {
            worker.block_prefix.clear();
            worker.block_prefix.extend_from_slice(source_prefix);
            push_int(&mut worker.block_prefix, &mut worker.numbers, block_ordinal);
            worker.block_prefix.extend_from_slice(b",\"slot\":");
            push_int(&mut worker.block_prefix, &mut worker.numbers, slot);
            worker.block_prefix.extend_from_slice(b",\"tx_index\":");
            block_prefix_ready = true;
        }

        // Build per-transaction prefix once (including base58 primary signature).
        worker.tx_prefix.clear();
        worker.tx_prefix.extend_from_slice(&worker.block_prefix);
        push_int(&mut worker.tx_prefix, &mut worker.numbers, row.tx_index);
        worker.tx_prefix.extend_from_slice(b",\"signature\":");
        if signatures_available && row.signature_count > 0 {
            let sig = sig_cache
                .read_signature_at(tx_sig_ord)
                .map_err(|err| anyhow!("read signature at ordinal {tx_sig_ord}: {err}"))?;
            let mut sig_quoted = [0u8; QUOTED_B58_64_MAX_LEN];
            let total_len = encode_quoted_64(&sig, &mut sig_quoted);
            worker.tx_prefix.extend_from_slice(&sig_quoted[..total_len]);
        } else {
            worker.tx_prefix.extend_from_slice(b"null");
        }
        if summary.execution_status.is_success() {
            worker
                .tx_prefix
                .extend_from_slice(b",\"execution_status\":\"succeeded\",\"side\":\"");
        } else {
            worker
                .tx_prefix
                .extend_from_slice(b",\"execution_status\":\"failed\",\"side\":\"");
        }

        for (side_suffix, balances) in [
            (
                &b"pre\",\"balance_index\":"[..],
                worker.token_balances.pre.as_slice(),
            ),
            (
                &b"post\",\"balance_index\":"[..],
                worker.token_balances.post.as_slice(),
            ),
        ] {
            for (balance_idx, balance) in balances.iter().enumerate() {
                if let Some(sel) = mint_selector
                    && !sel.matches(balance.mint)
                {
                    continue;
                }
                let balance_index =
                    u32::try_from(balance_idx).context("token balance index exceeds u32")?;
                append_balance_row(
                    &mut jsonl_bytes,
                    &worker.tx_prefix,
                    side_suffix,
                    balance_index,
                    balance,
                    mint_selector,
                    resolver,
                    &mut worker.key_b58_cache,
                    &mut worker.numbers,
                )?;
                row_count += 1;
            }
        }
    }

    if sig_offset_in_block != u64::from(source_row.signature_count) {
        return Err(anyhow!(
            "slot {slot} rows consume {sig_offset_in_block} of {} block signatures",
            source_row.signature_count
        )
        .into());
    }

    Ok(ProjectedTokenBlock {
        block_ordinal,
        slot,
        tx_count: u64::from(source_row.tx_count),
        row_count,
        jsonl_bytes,
        recycle: Arc::clone(&worker.recycle),
    })
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn append_balance_row(
    out: &mut Vec<u8>,
    tx_prefix: &[u8],
    side_suffix: &[u8],
    balance_index: u32,
    balance: &CompactTokenBalance,
    mint_selector: Option<&MintSelector>,
    resolver: &dyn PubkeyResolver,
    key_cache: &mut KeyB58Cache,
    numbers: &mut itoa::Buffer,
) -> Result<()> {
    out.extend_from_slice(tx_prefix);
    out.extend_from_slice(side_suffix);
    push_int(out, numbers, balance_index);
    out.extend_from_slice(b",\"account_index\":");
    push_int(out, numbers, balance.account_index);
    out.extend_from_slice(b",\"mint\":");
    match (mint_selector, balance.mint) {
        (_, None) => out.extend_from_slice(b"null"),
        (Some(sel), Some(_)) => out.extend_from_slice(sel.quoted_bytes()),
        (None, key) => key_cache.write_quoted_key(out, resolver, key)?,
    }
    out.extend_from_slice(b",\"owner\":");
    key_cache.write_quoted_key(out, resolver, balance.owner)?;
    out.extend_from_slice(b",\"token_program\":");
    key_cache.write_quoted_key(out, resolver, balance.program_id)?;
    out.extend_from_slice(b",\"amount\":\"");
    push_int(out, numbers, balance.amount);
    out.extend_from_slice(b"\",\"decimals\":");
    push_int(out, numbers, balance.decimals);
    out.extend_from_slice(b"}\n");
    Ok(())
}

struct TokenDumpVisitor<'a> {
    args: &'a TokenDumpArgs,
    request: &'a ScanRequest,
    source_id: &'a str,
    first_epoch_slot: u64,
    slots_per_epoch: u64,
    started: Instant,
}

impl CompactV2ArchiveReaderVisitor for TokenDumpVisitor<'_> {
    type Output = Result<()>;

    fn visit<S: RangeSource + Sync>(self, reader: &ArchiveReader<S>) -> Self::Output {
        run_with_reader(
            reader,
            self.args,
            self.request,
            self.source_id,
            self.first_epoch_slot,
            self.slots_per_epoch,
            self.started,
        )
    }
}

fn scan_key_slice_for_mint(bytes: &[u8], base_id: u32, target: &[u8; 32]) -> Option<u32> {
    let target_head = u64::from_ne_bytes(target[..8].try_into().expect("8-byte prefix"));
    for (i, chunk) in bytes.chunks_exact(32).enumerate() {
        let head = u64::from_ne_bytes(chunk[..8].try_into().expect("8-byte prefix"));
        if head == target_head && chunk == target {
            return base_id.checked_add(u32::try_from(i).ok()?);
        }
    }
    None
}

/// Resolve a target mint's 1-based `registry.bin` ID from the local/cached
/// `registry.bin` without issuing remote `registry_index.bin` HTTP requests.
fn find_mint_registry_id<S: RangeSource + Sync>(
    reader: &ArchiveReader<S>,
    dense_registry: Option<&DensePubkeyTable>,
    mint_raw: &[u8; 32],
    workers: usize,
) -> Result<Option<u32>> {
    let total_entries = reader.registry_entries() as usize;
    if total_entries == 0 {
        return Ok(None);
    }
    if let Some(dense) = dense_registry {
        return Ok(scan_key_slice_for_mint(&dense.bytes, 1, mint_raw));
    }

    let total_bytes = total_entries
        .checked_mul(32)
        .context("registry byte length overflow")?;

    // Stage 1: Compact V2 orders registry.bin by descending frequency, so popular
    // mints (USDC, WSOL, USDT, major SPL tokens) sit in the first 8,192 keys (256 KiB).
    let hot_bytes = total_bytes.min(256 * 1024);
    let mut hot_buf = vec![0u8; hot_bytes];
    reader
        .source()
        .read_range_into_slice(ARCHIVE_V2_PUBKEY_REGISTRY_FILE, 0, &mut hot_buf)?;
    if let Some(id) = scan_key_slice_for_mint(&hot_buf, 1, mint_raw) {
        return Ok(Some(id));
    }
    if hot_bytes >= total_bytes {
        return Ok(None);
    }

    // Stage 2: Parallel 8 MiB local/cached pread scan over the remaining tail.
    let remaining_bytes = total_bytes - hot_bytes;
    let chunk_bytes = REGISTRY_READ_CHUNK_BYTES;
    let total_chunks = remaining_bytes.div_ceil(chunk_bytes);
    let pool_size = workers.clamp(1, 8).min(total_chunks);
    let next_chunk = AtomicU64::new(0);
    let found_id = AtomicU64::new(0);

    thread::scope(|scope| -> Result<()> {
        let mut handles = Vec::with_capacity(pool_size);
        for _ in 0..pool_size {
            handles.push(scope.spawn(|| -> Result<()> {
                let mut buf = vec![0u8; chunk_bytes];
                loop {
                    if found_id.load(Ordering::Relaxed) != 0 {
                        return Ok(());
                    }
                    let idx = next_chunk.fetch_add(1, Ordering::Relaxed) as usize;
                    let rel_offset = idx.saturating_mul(chunk_bytes);
                    if rel_offset >= remaining_bytes {
                        return Ok(());
                    }
                    let len = (remaining_bytes - rel_offset).min(chunk_bytes);
                    let abs_offset = (hot_bytes + rel_offset) as u64;
                    reader.source().read_range_into_slice(
                        ARCHIVE_V2_PUBKEY_REGISTRY_FILE,
                        abs_offset,
                        &mut buf[..len],
                    )?;
                    let base_id = u32::try_from((hot_bytes + rel_offset) / 32 + 1)
                        .context("registry base ID overflow")?;
                    if let Some(id) = scan_key_slice_for_mint(&buf[..len], base_id, mint_raw) {
                        found_id.store(u64::from(id), Ordering::Relaxed);
                        return Ok(());
                    }
                }
            }));
        }
        for handle in handles {
            handle
                .join()
                .map_err(|_| anyhow!("mint registry scan worker panicked"))??;
        }
        Ok(())
    })?;

    let raw_id = found_id.load(Ordering::Relaxed);
    Ok((raw_id != 0).then_some(raw_id as u32))
}
fn build_source_prefix(source_id: &str, epoch: u64) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(128);
    prefix.extend_from_slice(b"{\"source_id\":");
    serde_json::to_writer(&mut prefix, source_id).expect("source_id serializes");
    prefix.extend_from_slice(b",\"epoch\":");
    prefix.extend_from_slice(itoa::Buffer::new().format(epoch).as_bytes());
    prefix.extend_from_slice(b",\"block_ordinal\":");
    prefix
}

fn run_with_reader<S: RangeSource + Sync>(
    reader: &ArchiveReader<S>,
    args: &TokenDumpArgs,
    request: &ScanRequest,
    source_id: &str,
    first_epoch_slot: u64,
    slots_per_epoch: u64,
    started: Instant,
) -> Result<()> {
    let total_rows = reader.index().rows.len();
    let (start, end) = match request.range {
        Some(range) => {
            let s = range.first_block as usize;
            let e = s
                .checked_add(range.block_count.get() as usize)
                .ok_or_else(|| anyhow!("requested block range overflows usize"))?;
            anyhow::ensure!(
                e <= total_rows,
                "requested block range exceeds archive index"
            );
            (s, e)
        }
        None => (0, total_rows),
    };
    let block_range: Range<usize> = start..end;
    let expected_blocks = (end - start) as u64;
    let expected_txs: u64 = reader.index().rows[block_range.clone()]
        .iter()
        .map(|r| u64::from(r.tx_count))
        .sum();
    let is_full_epoch = start == 0 && end == total_rows && !block_range.is_empty();
    let decode_workers = args.scan.resolved_threads();

    // Preload dense registry when scanning large slices so worker cache misses
    // resolve via lock-free O(1) slice indexing without touching disk or locks.
    let dense_min = if args.mint.is_some() {
        DENSE_REGISTRY_MINT_MIN_TRANSACTIONS
    } else {
        DENSE_REGISTRY_MIN_TRANSACTIONS
    };
    let dense_registry = if is_full_epoch || expected_txs >= dense_min {
        DensePubkeyTable::try_load_parallel(reader, decode_workers)?
    } else {
        None
    };

    let mint_selector = if let Some(mint_raw) = args.mint {
        let registry_id =
            find_mint_registry_id(reader, dense_registry.as_deref(), &mint_raw, decode_workers)?;
        Some(MintSelector::new(mint_raw, registry_id))
    } else {
        None
    };

    let shared_pages = SharedRegistryPageTable::new(reader.registry_entries());
    let (sig_start_byte, sig_end_byte) = if block_range.is_empty() || !reader.signatures_available()
    {
        (0u64, 0u64)
    } else {
        let first = &reader.index().rows[start];
        let last = &reader.index().rows[end - 1];
        let s = first
            .first_signature_ordinal
            .checked_mul(SIGNATURE_BYTES as u64)
            .context("first signature byte offset overflow")?;
        let e = last
            .first_signature_ordinal
            .checked_add(u64::from(last.signature_count))
            .and_then(|ord| ord.checked_mul(SIGNATURE_BYTES as u64))
            .context("end signature byte offset overflow")?;
        (s, e)
    };

    let is_net = is_network_reader(reader);
    let eager_sig_prefetch = args.mint.is_none() && sig_end_byte > sig_start_byte;
    let sig_cache = SignatureWindowCache::new(
        reader.source(),
        is_net,
        eager_sig_prefetch,
        sig_start_byte,
        sig_end_byte,
    );

    let mut parallel_config = OrderedParallelBlockConfig {
        decode_workers,
        compressed_buffer_count: if is_net {
            MAX_ORDERED_PARALLEL_COMPRESSED_BUFFERS
        } else {
            decode_workers.clamp(2, 8)
        },
        max_blocks_per_batch: 128,
        uncompressed_batch_budget_bytes: 64 * 1024 * 1024,
        retained_decompressed_bytes_per_worker: (32 * 1024 * 1024).min(
            blockzilla_compact_v2_reader::MAX_ORDERED_PARALLEL_RETAINED_DECOMPRESSED_BYTES
                / decode_workers.max(1),
        ),
        discard_rewards: true,
        ..OrderedParallelBlockConfig::default()
    };
    if is_net {
        let net_workers = args.scan.resolved_cached_net_workers();
        let range_bytes = if is_full_epoch { 16 << 20 } else { 8 << 20 };
        let max_buffer_bytes = (net_workers * range_bytes).clamp(
            range_bytes,
            blockzilla_compact_v2_reader::MAX_NETWORK_INPUT_BUFFER_BYTES,
        );
        parallel_config.network_input = Some(NetworkInputConfig {
            workers: net_workers,
            range_bytes,
            max_buffer_bytes,
        });
    } else if args.scan.read_concurrency > 1 {
        parallel_config.network_input = Some(NetworkInputConfig {
            workers: usize::from(args.scan.read_concurrency),
            ..NetworkInputConfig::default()
        });
    }

    let source_prefix = build_source_prefix(source_id, reader.epoch());
    let last_epoch_slot = first_epoch_slot
        .checked_add(slots_per_epoch.saturating_sub(1))
        .context("epoch slot range overflow")?;

    let mut file_writer: Option<BufWriter<File>> = if let Some(path) = &args.output {
        let file = File::create(path)
            .with_context(|| format!("Cannot create output file {}", path.display()))?;
        Some(BufWriter::with_capacity(8 << 20, file))
    } else {
        None
    };
    let stdout_handle = io::stdout();
    let mut stdout_writer = if !args.benchmark_only && file_writer.is_none() {
        Some(BufWriter::with_capacity(
            OUTPUT_BUFFER_BYTES,
            stdout_handle.lock(),
        ))
    } else {
        None
    };

    let flush_each_block = expected_blocks <= SMALL_STREAM_FLUSH_LIMIT;
    let setup_elapsed = started.elapsed();
    let scan_started = Instant::now();
    let mut last_report = Instant::now();
    let mut blocks_done = 0u64;
    let mut txs_done = 0u64;
    let mut rows_written = 0u64;
    let mut jsonl_bytes_total = 0u64;
    let mut expected_ordinal = u32::try_from(start).context("start block exceeds u32")?;
    let mut previous_slot: Option<u64> = None;

    let stats: OrderedParallelBlockStats = thread::scope(
        |scope| -> Result<OrderedParallelBlockStats> {
            let sig_workers = if sig_end_byte > sig_start_byte {
                let target = if is_net {
                    SIGNATURE_PREFETCH_WORKERS_NETWORK
                } else if args.scan.read_concurrency > 1 || args.mint.is_none() {
                    SIGNATURE_PREFETCH_WORKERS_LOCAL
                } else {
                    1
                };
                target.min(sig_cache.total_windows as usize)
            } else {
                0
            };
            let mut sig_handles = Vec::with_capacity(sig_workers);
            for _ in 0..sig_workers {
                sig_handles.push(scope.spawn(|| sig_cache.prefetch_loop()));
            }

            let scan_res = reader
            .process_borrowed_blocks_parallel_ordered::<_, _, PipelineError, _, _, _>(
                block_range.clone(),
                parallel_config,
                |_| {
                    Ok(WorkerState {
                        sparse_resolver: SparseWorkerResolver::new(
                            reader,
                            Arc::clone(&shared_pages),
                        ),
                        key_b58_cache: KeyB58Cache::new(),
                        token_balances: ProjectedCompactV2TokenBalances::default(),
                        block_prefix: Vec::with_capacity(192),
                        tx_prefix: Vec::with_capacity(320),
                        numbers: itoa::Buffer::new(),
                        recycle: Arc::new(Mutex::new(Vec::with_capacity(
                            MAX_RECYCLED_BUFFERS_PER_WORKER,
                        ))),
                    })
                },
                |worker, _seq, block| {
                    project_token_block(
                        reader,
                        dense_registry.as_deref(),
                        &sig_cache,
                        &source_prefix,
                        mint_selector.as_ref(),
                        worker,
                        block,
                    )
                },
                |_seq, mut projected| {
                    if projected.block_ordinal != expected_ordinal {
                        return Err(anyhow!(
                            "block ordinal is {}, expected {expected_ordinal}",
                            projected.block_ordinal
                        )
                        .into());
                    }
                    expected_ordinal = expected_ordinal
                        .checked_add(1)
                        .context("block ordinal overflow")?;
                    if projected.slot < first_epoch_slot || projected.slot > last_epoch_slot {
                        return Err(anyhow!(
                            "block slot {} is outside epoch slots {first_epoch_slot}..={last_epoch_slot}",
                            projected.slot
                        )
                        .into());
                    }
                    if let Some(prev) = previous_slot
                        && projected.slot <= prev
                    {
                        return Err(anyhow!(
                            "block slot {} is not after previous slot {prev}",
                            projected.slot
                        )
                        .into());
                    }
                    previous_slot = Some(projected.slot);

                    if let Some(index_row) =
                        reader.index().rows.get(projected.block_ordinal as usize)
                    {
                        let end_sig_byte = index_row
                            .first_signature_ordinal
                            .saturating_add(u64::from(index_row.signature_count))
                            .saturating_mul(SIGNATURE_BYTES as u64);
                        sig_cache.release_windows_before(end_sig_byte);
                    }

                    if !projected.jsonl_bytes.is_empty() {
                        if let Some(w) = &mut file_writer {
                            w.write_all(&projected.jsonl_bytes)?;
                            if flush_each_block {
                                w.flush()?;
                            }
                        } else if let Some(w) = &mut stdout_writer {
                            w.write_all(&projected.jsonl_bytes)?;
                            if flush_each_block {
                                w.flush()?;
                            }
                        }
                    }

                    blocks_done += 1;
                    txs_done += projected.tx_count;
                    rows_written += projected.row_count;
                    jsonl_bytes_total += projected.jsonl_bytes.len() as u64;

                    let buf = std::mem::take(&mut projected.jsonl_bytes);
                    if buf.capacity() <= MAX_RECYCLED_BUFFER_CAPACITY
                        && let Ok(mut pool) = projected.recycle.lock()
                        && pool.len() < MAX_RECYCLED_BUFFERS_PER_WORKER
                    {
                        pool.push(buf);
                    }

                    if last_report.elapsed().as_secs() >= 3 {
                        let elapsed = scan_started.elapsed().as_secs_f64().max(1e-9);
                        eprintln!(
                            "Read {blocks_done}/{expected_blocks} blocks, wrote {rows_written} token balance rows ({:.0} tx/s, {:.0} rows/s)",
                            txs_done as f64 / elapsed,
                            rows_written as f64 / elapsed,
                        );
                        last_report = Instant::now();
                    }
                    Ok(())
                },
            )
            .map_err(|err| err.0);

            sig_cache.stop();
            for handle in sig_handles {
                let _ = handle.join();
            }
            scan_res
        },
    )?;

    if let Some(w) = &mut file_writer {
        w.flush().context("flush token dump output file")?;
    }
    if let Some(w) = &mut stdout_writer {
        w.flush().context("flush token dump stdout")?;
    }

    anyhow::ensure!(
        blocks_done == expected_blocks,
        "Token dump block counts differ: got {blocks_done}, expected {expected_blocks}"
    );

    let scan_elapsed = scan_started.elapsed();
    let total_elapsed = started.elapsed();
    if args.stats || args.benchmark_only {
        let scan_secs = scan_elapsed.as_secs_f64().max(1e-9);
        let mib = jsonl_bytes_total as f64 / (1024.0 * 1024.0);
        eprintln!(
            "Token dump stats: setup={:.2}s scan={:.2}s total={:.2}s workers={} blocks={} txs={} ({:.0} tx/s) rows={} ({:.0} rows/s) jsonl={:.2} MiB ({:.1} MiB/s) compressed_in={:.2} MiB",
            setup_elapsed.as_secs_f64(),
            scan_secs,
            total_elapsed.as_secs_f64(),
            decode_workers,
            blocks_done,
            txs_done,
            txs_done as f64 / scan_secs,
            rows_written,
            rows_written as f64 / scan_secs,
            mib,
            mib / scan_secs,
            stats.compressed_bytes as f64 / (1024.0 * 1024.0),
        );
    }
    eprintln!(
        "Token dump complete: {} blocks, {} balance rows in {:.2}s",
        blocks_done,
        rows_written,
        total_elapsed.as_secs_f64(),
    );
    Ok(())
}

pub(crate) fn run(args: TokenDumpArgs) -> Result<()> {
    let started = Instant::now();
    let archive =
        stream::open_with_read_concurrency(&args.source, usize::from(args.scan.read_concurrency))?;
    let request = stream::request(&archive, &args.scan)?
        .without_instructions()
        .without_required_signers();
    let request = match args.mint {
        Some(mint) => request.with_token_balances_for([mint]),
        None => request.with_token_balances(),
    };
    let source_bytes = serde_json::to_vec(archive.identity())?;
    let source_id = Sha256::digest(&source_bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    if args.benchmark_only {
        eprintln!("Source ID: {source_id}\nBenchmarking token balance projection...");
    } else if let Some(path) = &args.output {
        eprintln!(
            "Source ID: {source_id}\nWriting recorded token balances to {}...",
            path.display()
        );
    } else {
        eprintln!("Source ID: {source_id}\nWriting recorded token balances to stdout...");
    }

    archive
        .visit_reader(TokenDumpVisitor {
            args: &args,
            request: &request,
            source_id: &source_id,
            first_epoch_slot: archive.identity().first_slot,
            slots_per_epoch: archive.identity().slots_per_epoch,
            started,
        })
        .context("Token dump stopped; output can contain an incomplete prefix")?;
    archive.verify_local_unchanged()?;
    Ok(())
}

/// Reference row writer retained for unit-test parity verification.
#[cfg(test)]
struct TokenSink<W> {
    output: W,
    source_prefix: Vec<u8>,
    numbers: itoa::Buffer,
    rows: u64,
    blocks: u64,
}

#[cfg(test)]
impl<W: Write> TokenSink<W> {
    fn new(output: W, source_id: &str) -> Self {
        let mut source_prefix = b"{\"source_id\":".to_vec();
        serde_json::to_writer(&mut source_prefix, source_id).expect("a string serializes");
        source_prefix.extend_from_slice(b",\"epoch\":");
        Self {
            output,
            source_prefix,
            numbers: itoa::Buffer::new(),
            rows: 0,
            blocks: 0,
        }
    }

    fn number(&mut self, value: impl itoa::Integer) -> io::Result<()> {
        let text = self.numbers.format(value);
        self.output.write_all(text.as_bytes())
    }

    fn signature(&mut self, signature: Option<&[u8; 64]>) -> io::Result<()> {
        let Some(signature) = signature else {
            return self.output.write_all(b"null");
        };
        let mut text = [0u8; five8::BASE58_ENCODED_64_MAX_LEN];
        let length = usize::from(five8::encode_64(signature, &mut text));
        self.output.write_all(b"\"")?;
        self.output.write_all(&text[..length])?;
        self.output.write_all(b"\"")
    }

    fn key(&mut self, key: Option<&[u8; 32]>) -> io::Result<()> {
        let Some(key) = key else {
            return self.output.write_all(b"null");
        };
        let mut text = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
        let length = usize::from(five8::encode_32(key, &mut text));
        self.output.write_all(b"\"")?;
        self.output.write_all(&text[..length])?;
        self.output.write_all(b"\"")
    }

    #[allow(clippy::too_many_arguments)]
    fn row(
        &mut self,
        epoch: u64,
        block_ordinal: u32,
        slot: u64,
        tx_index: u32,
        signature: Option<&[u8; 64]>,
        status: &'static [u8],
        balance: &blockzilla_model::RecordedTokenBalance,
    ) -> io::Result<()> {
        self.output.write_all(&self.source_prefix)?;
        self.number(epoch)?;
        self.output.write_all(b",\"block_ordinal\":")?;
        self.number(block_ordinal)?;
        self.output.write_all(b",\"slot\":")?;
        self.number(slot)?;
        self.output.write_all(b",\"tx_index\":")?;
        self.number(tx_index)?;
        self.output.write_all(b",\"signature\":")?;
        self.signature(signature)?;
        self.output.write_all(b",\"execution_status\":\"")?;
        self.output.write_all(status)?;
        self.output.write_all(match balance.side {
            TokenBalanceSide::Pre => b"\",\"side\":\"pre\",\"balance_index\":",
            TokenBalanceSide::Post => b"\",\"side\":\"post\",\"balance_index\":",
        })?;
        self.number(balance.balance_index)?;
        self.output.write_all(b",\"account_index\":")?;
        self.number(balance.account_index)?;
        self.output.write_all(b",\"mint\":")?;
        self.key(balance.mint.as_ref())?;
        self.output.write_all(b",\"owner\":")?;
        self.key(balance.owner.as_ref())?;
        self.output.write_all(b",\"token_program\":")?;
        self.key(balance.token_program.as_ref())?;
        self.output.write_all(b",\"amount\":\"")?;
        self.number(balance.amount)?;
        self.output.write_all(b"\",\"decimals\":")?;
        self.number(balance.decimals)?;
        self.output.write_all(b"}\n")
    }
}

#[cfg(test)]
impl<W: Write> blockzilla_compact_v2_reader::archive::BlockSink for TokenSink<W> {
    fn visit_block(
        &mut self,
        block: blockzilla_compact_v2_reader::archive::BlockView<'_>,
    ) -> blockzilla_compact_v2_reader::archive::QueryResult<()> {
        use blockzilla_compact_v2_reader::archive::QueryError;
        use blockzilla_model::{ExecutionStatus, TokenBalanceCoverage};

        for tx in block.transaction_views() {
            if matches!(tx.header.status, ExecutionStatus::Unknown(_))
                || tx.token_balance_coverage != TokenBalanceCoverage::Complete
            {
                return Err(QueryError::sink(io::Error::other(format!(
                    "Incomplete token data at slot {}, transaction {}",
                    block.header.slot, tx.header.tx_index,
                ))));
            }
        }
        for tx in block.transaction_views() {
            let status: &'static [u8] = match tx.header.status {
                ExecutionStatus::Succeeded => b"succeeded",
                ExecutionStatus::Failed => b"failed",
                ExecutionStatus::Unknown(_) => unreachable!("checked above"),
            };
            for balance in tx.token_balances {
                self.row(
                    block.header.epoch,
                    block.header.block_ordinal,
                    block.header.slot,
                    tx.header.tx_index,
                    tx.primary_signature,
                    status,
                    balance,
                )
                .map_err(QueryError::sink)?;
                self.rows += 1;
            }
        }
        self.output.flush().map_err(QueryError::sink)?;
        self.blocks += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blockzilla_compact_v2_reader::archive::{BlockSink, BlockView};
    use blockzilla_model::{
        BlockHeader, CanonicalTransaction, CoverageReason, CpiCoverage, ExecutionStatus,
        InstructionCoverage, RecordedTokenBalance, TokenBalanceCoverage, TransactionHeader,
    };

    fn transaction() -> CanonicalTransaction {
        CanonicalTransaction {
            header: TransactionHeader {
                tx_index: 0,
                status: ExecutionStatus::Failed,
                failed_outer_instruction_index: None,
                instruction_coverage: InstructionCoverage::Unknown(
                    CoverageReason::ProjectionNotRequested,
                ),
                cpi_coverage: CpiCoverage::NotRecorded,
            },
            primary_signature: Some([5; 64]),
            required_signers: Vec::new(),
            instructions: Vec::new(),
            token_balance_coverage: TokenBalanceCoverage::Complete,
            token_balances: vec![RecordedTokenBalance {
                side: TokenBalanceSide::Post,
                balance_index: 9,
                account_index: 4,
                mint: None,
                owner: Some([1; 32]),
                token_program: None,
                amount: u64::MAX,
                decimals: 9,
            }],
        }
    }

    fn sink() -> TokenSink<Vec<u8>> {
        TokenSink::new(Vec::new(), "source-test")
    }

    #[derive(serde::Serialize)]
    struct TokenRow<'a> {
        source_id: &'a str,
        epoch: u64,
        block_ordinal: u32,
        slot: u64,
        tx_index: u32,
        signature: Option<String>,
        execution_status: &'static str,
        side: TokenBalanceSide,
        balance_index: u32,
        account_index: u32,
        mint: Option<String>,
        owner: Option<String>,
        token_program: Option<String>,
        amount: String,
        decimals: u8,
    }

    struct MapResolver {
        keys: Vec<[u8; 32]>,
    }

    impl PubkeyResolver for MapResolver {
        fn resolve_pubkey(&self, id: u32) -> Option<[u8; 32]> {
            if id == 0 {
                return None;
            }
            self.keys.get((id - 1) as usize).copied()
        }
    }

    #[test]
    fn fast_parallel_formatter_matches_reference_sink_and_serde_byte_for_byte() {
        let make_key = |seed: u64| {
            let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            let mut key = [0u8; 32];
            for byte in &mut key {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = state as u8;
            }
            key[..(seed % 4) as usize].fill(0);
            key
        };
        let encode_32 = |key: [u8; 32]| {
            let mut out = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
            let len = five8::encode_32(&key, &mut out) as usize;
            String::from_utf8(out[..len].to_vec()).unwrap()
        };
        let encode_64 = |sig: [u8; 64]| {
            let mut out = [0u8; five8::BASE58_ENCODED_64_MAX_LEN];
            let len = five8::encode_64(&sig, &mut out) as usize;
            String::from_utf8(out[..len].to_vec()).unwrap()
        };

        let mut dict = Vec::new();
        for i in 1..=64u64 {
            dict.push(make_key(i * 17));
        }
        let resolver = MapResolver { keys: dict.clone() };

        for source_id in ["source-test", "a\"b\\c\u{1}"] {
            let epoch = 900u64;
            let source_prefix = build_source_prefix(source_id, epoch);
            let mut key_cache = KeyB58Cache::new();
            let mut numbers = itoa::Buffer::new();
            let mut fast_out = Vec::new();
            let mut sink = TokenSink::new(Vec::new(), source_id);
            let mut serde_expected = Vec::new();

            for index in 0..300u64 {
                let is_pre = index % 2 == 0;
                let balance_index = [0, 9, u32::MAX][index as usize % 3];
                let account_index = [0, 4, u32::MAX][index as usize % 3];
                let mint_id = ((index % 64) + 1) as u32;
                let owner_id = (((index + 13) % 64) + 1) as u32;
                let (mint_compact, mint_resolved) = match index % 5 {
                    0 => (None, None),
                    1 => {
                        let raw = make_key(index + 5000);
                        (Some(CompactPubkey::Raw(raw)), Some(raw))
                    }
                    _ => (
                        Some(CompactPubkey::Id(mint_id)),
                        Some(dict[(mint_id - 1) as usize]),
                    ),
                };
                let (owner_compact, owner_resolved) = if index % 3 == 0 {
                    (None, None)
                } else {
                    (
                        Some(CompactPubkey::Id(owner_id)),
                        Some(dict[(owner_id - 1) as usize]),
                    )
                };
                let (prog_compact, prog_resolved) = if index % 7 == 0 {
                    (None, None)
                } else {
                    (Some(CompactPubkey::Raw([0; 32])), Some([0; 32]))
                };
                let amount = [0, 1, u64::MAX, 123_456_789][index as usize % 4];
                let decimals = [0, 6, 9, u8::MAX][index as usize % 4];
                let signature = (index % 4 != 0).then(|| {
                    let mut sig = [0u8; 64];
                    sig[..32].copy_from_slice(&make_key(index));
                    sig[32..].copy_from_slice(&make_key(index + 7));
                    sig
                });
                let (status_bytes, status_text, is_ok) = if index % 3 == 0 {
                    (&b"failed"[..], "failed", false)
                } else {
                    (&b"succeeded"[..], "succeeded", true)
                };
                let ordinal = index as u32;
                let slot = index * 7;
                let tx_index = index as u32;

                let recorded = RecordedTokenBalance {
                    side: if is_pre {
                        TokenBalanceSide::Pre
                    } else {
                        TokenBalanceSide::Post
                    },
                    balance_index,
                    account_index,
                    mint: mint_resolved,
                    owner: owner_resolved,
                    token_program: prog_resolved,
                    amount,
                    decimals,
                };
                serde_json::to_writer(
                    &mut serde_expected,
                    &TokenRow {
                        source_id,
                        epoch,
                        block_ordinal: ordinal,
                        slot,
                        tx_index,
                        signature: signature.map(encode_64),
                        execution_status: status_text,
                        side: recorded.side,
                        balance_index,
                        account_index,
                        mint: mint_resolved.map(encode_32),
                        owner: owner_resolved.map(encode_32),
                        token_program: prog_resolved.map(encode_32),
                        amount: amount.to_string(),
                        decimals,
                    },
                )
                .unwrap();
                serde_expected.push(b'\n');

                sink.row(
                    epoch,
                    ordinal,
                    slot,
                    tx_index,
                    signature.as_ref(),
                    status_bytes,
                    &recorded,
                )
                .unwrap();

                // Fast parallel formatter path:
                let mut tx_prefix = Vec::new();
                tx_prefix.extend_from_slice(&source_prefix);
                push_int(&mut tx_prefix, &mut numbers, ordinal);
                tx_prefix.extend_from_slice(b",\"slot\":");
                push_int(&mut tx_prefix, &mut numbers, slot);
                tx_prefix.extend_from_slice(b",\"tx_index\":");
                push_int(&mut tx_prefix, &mut numbers, tx_index);
                tx_prefix.extend_from_slice(b",\"signature\":");
                if let Some(sig) = &signature {
                    let mut sq = [0u8; QUOTED_B58_64_MAX_LEN];
                    let sl = encode_quoted_64(sig, &mut sq);
                    tx_prefix.extend_from_slice(&sq[..sl]);
                } else {
                    tx_prefix.extend_from_slice(b"null");
                }
                if is_ok {
                    tx_prefix.extend_from_slice(b",\"execution_status\":\"succeeded\",\"side\":\"");
                } else {
                    tx_prefix.extend_from_slice(b",\"execution_status\":\"failed\",\"side\":\"");
                }
                let side_suffix = if is_pre {
                    &b"pre\",\"balance_index\":"[..]
                } else {
                    &b"post\",\"balance_index\":"[..]
                };
                let compact_balance = CompactTokenBalance {
                    account_index,
                    mint: mint_compact,
                    owner: owner_compact,
                    program_id: prog_compact,
                    amount,
                    decimals,
                };
                let sel = mint_resolved.map(|m| MintSelector::new(m, Some(mint_id)));
                append_balance_row(
                    &mut fast_out,
                    &tx_prefix,
                    side_suffix,
                    balance_index,
                    &compact_balance,
                    if index % 2 == 0 { sel.as_ref() } else { None },
                    &resolver,
                    &mut key_cache,
                    &mut numbers,
                )
                .unwrap();
            }

            assert_eq!(sink.output, serde_expected);
            assert_eq!(
                String::from_utf8(fast_out).unwrap(),
                String::from_utf8(serde_expected).unwrap()
            );
        }
    }

    fn header() -> BlockHeader {
        BlockHeader {
            epoch: 900,
            block_ordinal: 7,
            slot: 388_800_010,
        }
    }

    #[test]
    fn dump_keeps_exact_amount_source_coordinates_failed_status_and_unknown_keys() {
        let mut sink = sink();
        sink.visit_block(BlockView {
            counts: None,
            header: header(),
            transactions: &[transaction()],
        })
        .unwrap();
        let row: serde_json::Value = serde_json::from_slice(&sink.output).unwrap();
        assert_eq!(row["amount"], u64::MAX.to_string());
        assert_eq!(row["mint"], serde_json::Value::Null);
        let mut expected_sig = [0u8; five8::BASE58_ENCODED_64_MAX_LEN];
        let expected_sig_len = five8::encode_64(&[5; 64], &mut expected_sig) as usize;
        assert_eq!(
            row["signature"],
            std::str::from_utf8(&expected_sig[..expected_sig_len]).unwrap()
        );
        assert_eq!(row["execution_status"], "failed");
        assert_eq!(row["balance_index"], 9);
        assert_eq!(row["account_index"], 4);
        assert_eq!(row["source_id"], "source-test");
        assert_eq!(sink.rows, 1);
    }

    #[test]
    fn incomplete_block_is_rejected_before_its_first_output_row() {
        let first = transaction();
        let mut second = transaction();
        second.header.tx_index = 1;
        second.token_balance_coverage =
            TokenBalanceCoverage::Unknown(CoverageReason::MetadataAbsent);
        let mut sink = sink();
        assert!(
            sink.visit_block(BlockView {
                counts: None,
                header: header(),
                transactions: &[first, second]
            })
            .is_err()
        );
        assert!(sink.output.is_empty());
        assert_eq!(sink.blocks, 0);
    }

    #[test]
    fn mint_parser_requires_exact_public_key_length() {
        assert!(parse_mint("bad!").is_err());
        assert!(parse_mint("1").is_err());
        assert!(parse_mint(&"1".repeat(33)).is_err());
        let mut max_key = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
        let max_key_len = five8::encode_32(&[255; 32], &mut max_key) as usize;
        assert_eq!(
            parse_mint(std::str::from_utf8(&max_key[..max_key_len]).unwrap()).unwrap(),
            [255; 32]
        );
        assert_eq!(
            parse_mint("11111111111111111111111111111111").unwrap(),
            [0; 32]
        );
    }
}
