//! Immutable, local ID tables with source-bound remote block descriptors.
use crate::{
    Frame0Payload, Frame0Read, Resolved, ResolvedV3, ResolvedV3Wire,
    direct::{decompress_zstd_bounded, decompress_zstd_framed_into_tls, decompress_zstd_into_tls},
    slot_refs::{
        MAX_SLOT_REFS_FRAME_BYTES, SLOT_REFS_DATA, SLOT_REFS_INDEX, SLOT_REFS_INDEX_HEADER_LEN,
        SLOT_REFS_INDEX_ROW_LEN, decode_frame, decode_index_header, decode_index_row,
        index_row_offset,
    },
};
use anyhow::{Context, Result, anyhow, ensure};
use blockzilla_archive_v2::{
    ARCHIVE_V2_HOT_INDEX_HEADER_LEN, ARCHIVE_V2_HOT_INDEX_MAGIC, ARCHIVE_V2_HOT_INDEX_ROW_LEN,
    ARCHIVE_V2_HOT_INDEX_VERSION, ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN,
    ARCHIVE_V3_HOT_INDEX_KNOWN_FLAGS, ARCHIVE_V3_HOT_INDEX_VERSION,
    ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN, ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN,
    ArchiveV2HotBlockIndexRow, ArchiveV3BlockhashRegistryHeader, ArchiveV3Frame0Context,
    ArchiveV3Frame0Header, ArchiveV3Frame0V6, ArchiveV3VoteHashRegistryHeader, FRAME0_SIDECAR_DATA,
    FRAME0_SIDECAR_INDEX, FRAME0_SIDECAR_INDEX_HEADER_LEN, FRAME0_SIDECAR_INDEX_ROW_LEN,
    FRAME0_SIDECAR_V3_HEADER_LEN, decode_frame0_index_header, decode_frame0_index_row,
    decode_frame0_v2_header, decode_frame0_v3_header, decode_merged_blockhash_registry_header_v3,
    decode_prev_blockhash_tail_v3, decode_v3_frame0_with_context, decode_v6_frame0_into,
    decode_vote_hash_registry_header_v2, decode_vote_hash_row_v2, frame0_index_row_offset,
    frame0_v2_data_offset, frame0_v3_data_offset, frame0_v3_expected_file_len,
    frame0_v3_offset_entry_pos, is_frame0_v2, is_frame0_v3, is_merged_blockhash_registry_v3,
    is_prev_blockhash_tail_v3, is_valid_archive_v3_zstd_level, is_vote_hash_registry_v2,
    read_archive_v2_hot_block_index_file,
};
use blockzilla_get_block::{
    foundation_protocol::{PendingLocatorV1, ResolveRequestV1},
    slot_index::{
        AnySlotIndexHeader, SLOT_INDEX_FILE, SLOT_INDEX_HEADER_LEN, SLOT_INDEX_V2_FILE,
        SLOT_INDEX_V2_ROW_LEN, SLOT_INDEX_V3_REWARDS_NONE, SLOT_INDEX_V4_ROW_LEN,
        SlotIndexHeaderV2, SlotIndexHeaderV3, SlotIndexRowV3, parse_any_header, parse_row_v2,
        parse_row_v3_for_header, row_is_produced_for_header, row_offset_v2, row_offset_v3,
        validate_row_v2, validate_row_v3,
    },
    slot_references::{self, MAX_FAMILY_IDS, MAX_TRANSACTIONS, TailSchema},
    slot_resolution::{LocatorV1, MAX_RESOLUTION_BYTES, NamedSourceObject, SourceObjectIdentity},
    v3_resolution::{
        AnyV3SlotResolution, V3_BLOCKS_SHORT_NAME, V3SlotResolutionV1, V3SlotResolutionV2,
        compute_v3_refs_sha256, compute_v6_refs_sha256_from_frame0_ex,
    },
};
use blockzilla_registry::registry::FileBackedKeyIndex;
use rustc_hash::FxHashMap;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    cell::{RefCell, UnsafeCell},
    collections::{BTreeMap, VecDeque},
    fs::{self, File, Metadata},
    io::{self, Read},
    os::unix::{
        fs::{FileExt, MetadataExt},
        io::AsRawFd,
    },
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, OnceLock, RwLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::Instant,
};

#[inline]
fn monotonic_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

#[cfg(not(test))]
const FILE_CHECK_INTERVAL_MS: u64 = 2_000;
#[cfg(test)]
const FILE_CHECK_INTERVAL_MS: u64 = 0;

pub(crate) const SLOTS: u64 = 432_000;
const HOT_INDEX_STRIDE: usize = 256;
const MAX_CATALOG_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EPOCHS: usize = 4096;
/// Leading bytes of `registry.bin` cached per active epoch (`65,536` pubkeys = `2 MiB`).
pub const REGISTRY_PREFIX_BYTES: usize = 65_536 * 32;
/// Default total RAM budget for the bounded LRU registry prefix cache in CLI mode (`128 MiB` = 64 hot epochs).
pub const DEFAULT_REGISTRY_PREFIX_CACHE_MIB: usize = 128;
/// Default persistent I/O worker threads for batched cold `pread`s.
pub const DEFAULT_IO_THREADS: usize = 16;
/// Minimum cold ranges in one table batch before waking background I/O workers.
const PARALLEL_BATCH_MIN_RANGES: usize = 4;

thread_local! {
    static RESOLVE_SCRATCH: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(64 * 1024));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupVerify {
    /// Hash every local file and validate every hot-index row at startup.
    Sha256,
    /// Pin read-only file stamps/lengths and sparse hot-index anchors without
    /// reading ~450 GB of historical registries into the OS page cache.
    Metadata,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatalogOptions {
    pub verify: StartupVerify,
    /// Total RAM budget in bytes for caching each active epoch's leading `2 MiB` of `registry.bin` (`0` = disabled).
    pub registry_prefix_cache_bytes: usize,
    /// Number of persistent I/O worker threads for batched cold `pread`s (`0` = serial inline).
    pub io_threads: usize,
    /// Map immutable local tables read-only with `MADV_RANDOM` for zero-syscall resolution (default: `true`).
    pub use_mmap: bool,
}

impl Default for CatalogOptions {
    fn default() -> Self {
        Self {
            verify: StartupVerify::Sha256,
            registry_prefix_cache_bytes: 0,
            io_threads: DEFAULT_IO_THREADS,
            use_mmap: true,
        }
    }
}
const BLOCKS: &str = "archive-v2-blocks.zstd";
const BLOCKS_V3: &str = V3_BLOCKS_SHORT_NAME;
const SIGNATURES: &str = "signatures.bin";
const INDEX: &str = "archive-v2-blocks.index";
const SLOT_INDEX: &str = SLOT_INDEX_FILE;
const SLOT_INDEX_V2: &str = SLOT_INDEX_V2_FILE;
const KEYS: &str = "registry.bin";
const MPHF: &str = "registry.mphf";
const HASHES: &str = "blockhash_registry.bin";
const VOTES: &str = "vote_hash_registry.bin";
const TAIL: &str = "prev_blockhash_tail.bin";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u16,
    source_prefix: String,
    generation: String,
    epochs: Vec<EpochManifest>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EpochManifest {
    epoch: u64,
    message_schema: u8,
    metadata_schema: u8,
    tail_schema: TailSchema,
    objects: Vec<ObjectManifest>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObjectManifest {
    name: String,
    identity: SourceObjectIdentity,
    relative_path: Option<String>,
    sha256: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct Stamp {
    dev: u64,
    ino: u64,
    bytes: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
    mode: u32,
}

impl Stamp {
    fn read(meta: &Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            bytes: meta.len(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
            mode: meta.mode(),
        }
    }
}

struct ReadOnlyMmap {
    ptr: *mut libc::c_void,
    len: usize,
}

// SAFETY: The mapping is read-only (`PROT_READ`, `MAP_PRIVATE`) over an immutable local
// index file validated via `Stamp`; callers only borrow `&[u8]` views and `munmap` runs
// exclusively on unique ownership inside `Drop`.
unsafe impl Send for ReadOnlyMmap {}
unsafe impl Sync for ReadOnlyMmap {}

impl ReadOnlyMmap {
    fn map(file: &File, len: u64) -> Option<Self> {
        if len == 0 {
            return None;
        }
        let len = usize::try_from(len).ok()?;
        // SAFETY: `file` is a valid open descriptor of at least `len` bytes; creating a
        // private read-only mapping does not mutate file contents or alias mutable Rust data.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return None;
        }
        // Advisory hint: disable sequential kernel readahead for random table lookups.
        unsafe {
            let _ = libc::madvise(ptr, len, libc::MADV_RANDOM);
        }
        Some(Self { ptr, len })
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        // SAFETY: `self.ptr` was returned by `libc::mmap` for `self.len` bytes and stays
        // valid and immutable until `Drop`.
        unsafe { std::slice::from_raw_parts(self.ptr.cast::<u8>(), self.len) }
    }

    /// Fault all mapped pages into the OS page cache and process page tables so random
    /// pubkey/frame0 lookups never incur NVMe major (or minor) page faults on the hot path.
    /// Linux caps a single `MADV_WILLNEED` call to `bdi->io_pages` (~256 KiB), so we issue
    /// `MADV_WILLNEED` in 2 MiB windows and touch one byte per 4 KiB page.
    fn willneed(&self) -> usize {
        self.willneed_prefix(self.len)
    }

    /// Fault only the leading `max_bytes` of the mapping (rounded up to 4 KiB page boundary)
    /// into the OS page cache and process page tables (`I8`: keeps `--prewarm-mmap` bounded
    /// to hot indices/prefixes instead of faulting >2 TB of cold registries and Frame-0 bodies).
    fn willneed_prefix(&self, max_bytes: usize) -> usize {
        self.willneed_range(0, max_bytes)
    }

    /// Fault `[start .. (start + max_bytes).min(len))` sequentially into OS page cache.
    /// Temporarily switches from `MADV_RANDOM` -> `MADV_SEQUENTIAL` so Linux readahead streams
    /// at full NVMe bandwidth (~1.3 GB/s vs ~75 MB/s under `MADV_RANDOM`), then restores `MADV_RANDOM`.
    fn willneed_range(&self, start: usize, max_bytes: usize) -> usize {
        const WINDOW: usize = 4 * 1024 * 1024;
        const PAGE: usize = 4096;
        let begin = start.min(self.len);
        let limit = begin.saturating_add(max_bytes).min(self.len);
        if begin >= limit {
            return 0;
        }
        let base = self.ptr.cast::<u8>();
        let range_len = limit - begin;
        unsafe {
            let _ = libc::madvise(base.add(begin).cast(), range_len, libc::MADV_SEQUENTIAL);
        }
        let mut win = begin;
        while win < limit {
            let chunk = (limit - win).min(WINDOW);
            // SAFETY: `win + chunk <= self.len` inside the live read-only mapping.
            unsafe {
                let _ = libc::madvise(base.add(win).cast(), chunk, libc::MADV_WILLNEED);
                let mut off = win;
                let end = win + chunk;
                while off < end {
                    std::hint::black_box(std::ptr::read_volatile(base.add(off)));
                    off += PAGE;
                }
            }
            win += chunk;
        }
        unsafe {
            let _ = libc::madvise(base.add(begin).cast(), range_len, libc::MADV_RANDOM);
        }
        range_len
    }

    /// Load `file[0..len)` sequentially into a private anonymous mapping advised with
    /// `MADV_HUGEPAGE` (2 MiB Transparent Huge Pages on Linux), flip it hardware read-only
    /// via `mprotect(PROT_READ)`, and best-effort `mlock` it so neither `kswapd` page-cache
    /// churn nor 4 KiB dTLB misses can ever touch the hot resolution path.
    fn from_file_hugepages(file: &File, len: u64) -> Option<(Self, bool)> {
        if len == 0 {
            return None;
        }
        let len = usize::try_from(len).ok()?;
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return None;
        }
        #[cfg(target_os = "linux")]
        unsafe {
            let _ = libc::madvise(ptr, len, libc::MADV_HUGEPAGE);
        }
        // Populate sequentially in 4 MiB chunks so Linux allocates 2 MiB THP folios directly.
        let dst = unsafe { std::slice::from_raw_parts_mut(ptr.cast::<u8>(), len) };
        let mut off = 0usize;
        const CHUNK: usize = 4 * 1024 * 1024;
        while off < len {
            let n = (len - off).min(CHUNK);
            if file
                .read_exact_at(&mut dst[off..off + n], off as u64)
                .is_err()
            {
                unsafe {
                    let _ = libc::munmap(ptr, len);
                }
                return None;
            }
            off += n;
        }
        unsafe {
            if libc::mprotect(ptr, len, libc::PROT_READ) != 0 {
                let _ = libc::munmap(ptr, len);
                return None;
            }
        }
        let locked = unsafe { libc::mlock(ptr, len) == 0 };
        Some((Self { ptr, len }, locked))
    }
}

impl Drop for ReadOnlyMmap {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` and `self.len` came from a successful `libc::mmap` call.
        unsafe {
            let _ = libc::munmap(self.ptr, self.len);
        }
    }
}

struct PinnedFile {
    file: Arc<File>,
    stamp: Stamp,
    mmap: Option<ReadOnlyMmap>,
    ram: OnceLock<ReadOnlyMmap>,
}

impl PinnedFile {
    fn open(
        root: &Path,
        relative: &str,
        expected: &SourceObjectIdentity,
        sha: &str,
        verify: StartupVerify,
        use_mmap: bool,
    ) -> Result<Self> {
        let path = checked_path(root, relative)?;
        ensure!(valid_digest(sha), "invalid local object SHA256");
        let file = File::open(&path).with_context(|| format!("open local index {relative}"))?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.len() == expected.length,
            "local index type or length differs"
        );
        ensure!(meta.mode() & 0o222 == 0, "local index must be read-only");
        let stamp = Stamp::read(&meta);
        if verify == StartupVerify::Sha256 {
            let mut digest = Sha256::new();
            let mut buffer = vec![0u8; 1024 * 1024];
            let mut offset = 0u64;
            while offset < expected.length {
                let length = usize::try_from((expected.length - offset).min(buffer.len() as u64))?;
                file.read_exact_at(&mut buffer[..length], offset)?;
                digest.update(&buffer[..length]);
                offset += length as u64;
            }
            ensure!(
                hex::encode(digest.finalize()) == sha,
                "local index SHA256 differs"
            );
            ensure!(
                stamp == Stamp::read(&file.metadata()?),
                "local index changed during startup verification"
            );
        }
        let mmap = if use_mmap {
            ReadOnlyMmap::map(&file, stamp.bytes)
        } else {
            None
        };
        Ok(Self {
            file: Arc::new(file),
            stamp,
            mmap,
            ram: OnceLock::new(),
        })
    }

    fn open_mirror(root: &Path, relative: &str, use_mmap: bool) -> Result<Self> {
        let path = checked_path(root, relative)?;
        let file = File::open(&path).with_context(|| format!("open mirror index {relative}"))?;
        let meta = file.metadata()?;
        ensure!(meta.is_file(), "mirror index must be a regular file");
        let stamp = Stamp::read(&meta);
        let mmap = if use_mmap {
            ReadOnlyMmap::map(&file, stamp.bytes)
        } else {
            None
        };
        Ok(Self {
            file: Arc::new(file),
            stamp,
            mmap,
            ram: OnceLock::new(),
        })
    }

    fn check(&self) -> Result<()> {
        ensure!(
            self.stamp == Stamp::read(&self.file.metadata()?),
            "admitted local index changed"
        );
        Ok(())
    }

    /// Pin the entire file into 2 MiB HugePage-backed anonymous read-only RAM (+ best-effort `mlock`).
    /// Returns `(pinned_bytes, mlocked_bytes)`.
    fn pin_ram(&self) -> (u64, u64) {
        if self.stamp.bytes == 0 {
            return (0, 0);
        }
        if self.ram.get().is_some() {
            return (self.stamp.bytes, 0);
        }
        let Some((map, locked)) = ReadOnlyMmap::from_file_hugepages(&self.file, self.stamp.bytes)
        else {
            return (0, 0);
        };
        let bytes = self.stamp.bytes;
        if self.ram.set(map).is_ok() {
            (bytes, if locked { bytes } else { 0 })
        } else {
            (bytes, 0)
        }
    }

    #[inline]
    fn is_ram_pinned(&self) -> bool {
        self.stamp.bytes == 0 || self.ram.get().is_some()
    }

    #[inline]
    fn prewarm_mmap(&self) -> usize {
        self.mmap.as_ref().map_or(0, ReadOnlyMmap::willneed)
    }

    #[inline]
    fn prewarm_mmap_prefix(&self, max_bytes: usize) -> usize {
        self.mmap
            .as_ref()
            .map_or(0, |m| m.willneed_prefix(max_bytes))
    }

    #[inline]
    fn prewarm_mmap_range(&self, start: usize, max_bytes: usize) -> usize {
        self.mmap
            .as_ref()
            .map_or(0, |m| m.willneed_range(start, max_bytes))
    }

    #[inline]
    fn as_slice(&self) -> Option<&[u8]> {
        if self.stamp.bytes == 0 {
            Some(&[])
        } else {
            self.ram
                .get()
                .or(self.mmap.as_ref())
                .map(ReadOnlyMmap::as_slice)
        }
    }

    #[inline]
    fn slice(&self, offset: u64, length: usize) -> Result<Option<&[u8]>> {
        let end = offset
            .checked_add(length as u64)
            .filter(|&end| end <= self.stamp.bytes)
            .context("local index range exceeds its pinned length")?;
        if length == 0 {
            return Ok(Some(&[]));
        }
        let Some(map) = self.ram.get().or(self.mmap.as_ref()) else {
            return Ok(None);
        };
        let start = usize::try_from(offset).context("mmap slice start overflows")?;
        let end = usize::try_from(end).context("mmap slice end overflows")?;
        Ok(Some(&map.as_slice()[start..end]))
    }

    fn read(
        &self,
        offset: u64,
        length: usize,
        calls: &mut u64,
        bytes: &mut u64,
    ) -> Result<Vec<u8>> {
        let mut data = Vec::with_capacity(length);
        self.read_into(offset, length, &mut data, calls, bytes)?;
        Ok(data)
    }

    fn read_into(
        &self,
        offset: u64,
        length: usize,
        data: &mut Vec<u8>,
        calls: &mut u64,
        bytes: &mut u64,
    ) -> Result<()> {
        if let Some(slice) = self.slice(offset, length)? {
            data.clear();
            data.extend_from_slice(slice);
            *bytes = bytes
                .checked_add(length as u64)
                .context("pread byte count overflows")?;
            return Ok(());
        }
        ensure!(
            offset
                .checked_add(length as u64)
                .is_some_and(|end| end <= self.stamp.bytes),
            "local index range exceeds its pinned length"
        );
        data.resize(length, 0);
        let mut at = 0;
        while at < length {
            *calls = calls.checked_add(1).context("pread call count overflows")?;
            match self.file.read_at(&mut data[at..length], offset + at as u64) {
                Ok(0) => return Err(anyhow!("short pinned local index read")),
                Ok(count) => {
                    at += count;
                    *bytes = bytes
                        .checked_add(count as u64)
                        .context("pread byte count overflows")?;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn checked_path(root: &Path, relative: &str) -> Result<PathBuf> {
    ensure!(
        !relative.is_empty() && relative.len() <= 1024,
        "invalid local index path"
    );
    let mut out = root.to_owned();
    for part in Path::new(relative).components() {
        let Component::Normal(part) = part else {
            return Err(anyhow!("local index path escapes the mirror"));
        };
        out.push(part);
        ensure!(
            !fs::symlink_metadata(&out)?.file_type().is_symlink(),
            "local index symlink is not allowed"
        );
    }
    ensure!(
        out.starts_with(root) && out.canonicalize()? == out,
        "local index path escapes the mirror"
    );
    Ok(out)
}

/// Epoch slot index: legacy sparse stride (`BZV2HIX1`), `BZSLOF2!` (`48 B/slot`), or
/// Definitive V3 `BZSLOF3!` (`32 B/slot`, inline signatures, Alpenglow-ready).
enum HotIndexKind {
    Sparse {
        stride_slots: Box<[u64]>,
    },
    DenseV2 {
        header: SlotIndexHeaderV2,
    },
    DenseV3 {
        header: SlotIndexHeaderV3,
        /// Per-shard exact byte lengths for sharded `BZSLOF3!` epochs (`blocks-000.zstd ..`).
        shard_lengths: Option<Box<[u64]>>,
    },
}

struct HotIndex {
    row_count: u32,
    first_slot: u64,
    last_slot: u64,
    kind: HotIndexKind,
}

fn decode_hot_index_row(raw: &[u8; ARCHIVE_V2_HOT_INDEX_ROW_LEN]) -> ArchiveV2HotBlockIndexRow {
    ArchiveV2HotBlockIndexRow {
        block_id: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
        slot: u64::from_le_bytes(raw[4..12].try_into().unwrap()),
        compressed_offset: u64::from_le_bytes(raw[12..20].try_into().unwrap()),
        compressed_len: u32::from_le_bytes(raw[20..24].try_into().unwrap()),
        uncompressed_len: u32::from_le_bytes(raw[24..28].try_into().unwrap()),
        tx_count: u32::from_le_bytes(raw[28..32].try_into().unwrap()),
        first_tx_ordinal: u64::from_le_bytes(raw[32..40].try_into().unwrap()),
        first_signature_ordinal: u64::from_le_bytes(raw[40..48].try_into().unwrap()),
        signature_count: u32::from_le_bytes(raw[48..52].try_into().unwrap()),
    }
}

fn encode_hot_index_row(row: &ArchiveV2HotBlockIndexRow) -> [u8; ARCHIVE_V2_HOT_INDEX_ROW_LEN] {
    let mut out = [0u8; ARCHIVE_V2_HOT_INDEX_ROW_LEN];
    out[0..4].copy_from_slice(&row.block_id.to_le_bytes());
    out[4..12].copy_from_slice(&row.slot.to_le_bytes());
    out[12..20].copy_from_slice(&row.compressed_offset.to_le_bytes());
    out[20..24].copy_from_slice(&row.compressed_len.to_le_bytes());
    out[24..28].copy_from_slice(&row.uncompressed_len.to_le_bytes());
    out[28..32].copy_from_slice(&row.tx_count.to_le_bytes());
    out[32..40].copy_from_slice(&row.first_tx_ordinal.to_le_bytes());
    out[40..48].copy_from_slice(&row.first_signature_ordinal.to_le_bytes());
    out[48..52].copy_from_slice(&row.signature_count.to_le_bytes());
    out
}

impl HotIndex {
    fn is_canonical_v3(&self) -> bool {
        match &self.kind {
            HotIndexKind::DenseV2 { header } => header.canonical_v3(),
            HotIndexKind::DenseV3 { header, .. } => header.canonical_v3(),
            HotIndexKind::Sparse { .. } => false,
        }
    }

    fn is_inline_signatures(&self) -> bool {
        matches!(&self.kind, HotIndexKind::DenseV3 { header, .. } if header.inline_signatures())
    }

    fn dense_v3_header(&self) -> Option<&SlotIndexHeaderV3> {
        match &self.kind {
            HotIndexKind::DenseV3 { header, .. } => Some(header),
            _ => None,
        }
    }

    fn shard_length(&self, shard_id: u16) -> Option<u64> {
        match &self.kind {
            HotIndexKind::DenseV3 {
                shard_lengths: Some(lens),
                ..
            } => lens.get(usize::from(shard_id)).copied(),
            _ => None,
        }
    }

    fn row_offset(ordinal: usize) -> Result<u64> {
        (ordinal as u64)
            .checked_mul(ARCHIVE_V2_HOT_INDEX_ROW_LEN as u64)
            .and_then(|off| off.checked_add(ARCHIVE_V2_HOT_INDEX_HEADER_LEN as u64))
            .context("hot index byte offset overflows")
    }

    fn read_dense_v2_row(
        file: &PinnedFile,
        header: &SlotIndexHeaderV2,
        slot: u64,
    ) -> Result<Option<ArchiveV2HotBlockIndexRow>> {
        let offset = row_offset_v2(header, slot).map_err(|e| anyhow!(e))?;
        let parsed = if let Some(raw) = file.slice(offset, SLOT_INDEX_V2_ROW_LEN)? {
            parse_row_v2(raw, slot).map_err(|e| anyhow!(e))?
        } else {
            let mut raw = [0u8; SLOT_INDEX_V2_ROW_LEN];
            file.file.read_exact_at(&mut raw, offset)?;
            parse_row_v2(&raw, slot).map_err(|e| anyhow!(e))?
        };
        let Some(row) = parsed else {
            return Ok(None);
        };
        validate_row_v2(header, slot, &row).map_err(|e| anyhow!(e))?;
        Ok(Some(row.hot))
    }

    fn read_dense_v3_row_raw(
        file: &PinnedFile,
        header: &SlotIndexHeaderV3,
        slot: u64,
    ) -> Result<Option<SlotIndexRowV3>> {
        let offset = row_offset_v3(header, slot).map_err(|e| anyhow!(e))?;
        let row_len = header.row_len();
        let parsed = if let Some(raw) = file.slice(offset, row_len)? {
            parse_row_v3_for_header(header, raw).map_err(|e| anyhow!(e))?
        } else {
            let mut raw = [0u8; SLOT_INDEX_V4_ROW_LEN];
            file.file.read_exact_at(&mut raw[..row_len], offset)?;
            parse_row_v3_for_header(header, &raw[..row_len]).map_err(|e| anyhow!(e))?
        };
        let Some(row) = parsed else {
            return Ok(None);
        };
        validate_row_v3(header, slot, &row).map_err(|e| anyhow!(e))?;
        Ok(Some(row))
    }

    fn read_dense_v3_row(
        file: &PinnedFile,
        header: &SlotIndexHeaderV3,
        slot: u64,
    ) -> Result<Option<ArchiveV2HotBlockIndexRow>> {
        let Some(row) = Self::read_dense_v3_row_raw(file, header, slot)? else {
            return Ok(None);
        };
        row.to_hot_row_for_header(header, slot, 0)
            .map(Some)
            .map_err(|e| anyhow!(e))
    }

    #[cfg(test)]
    fn read_row(&self, file: &PinnedFile, ordinal: usize) -> Result<ArchiveV2HotBlockIndexRow> {
        ensure!(ordinal < self.row_count as usize, "catalog ordinal missing");
        match &self.kind {
            HotIndexKind::Sparse { .. } => self.read_row_sparse(file, ordinal),
            HotIndexKind::DenseV2 { header } => {
                for slot in self.first_slot..=self.last_slot {
                    if let Some(row) = Self::read_dense_v2_row(file, header, slot)?
                        && row.block_id as usize == ordinal
                    {
                        return Ok(row);
                    }
                }
                Err(anyhow!("dense v2 ordinal {ordinal} missing"))
            }
            HotIndexKind::DenseV3 { header, .. } => {
                for slot in self.first_slot..=self.last_slot {
                    if let Some(row) = Self::read_dense_v3_row(file, header, slot)?
                        && row.block_id as usize == ordinal
                    {
                        return Ok(row);
                    }
                }
                Err(anyhow!("dense v3 ordinal {ordinal} missing"))
            }
        }
    }

    fn read_row_sparse(
        &self,
        file: &PinnedFile,
        ordinal: usize,
    ) -> Result<ArchiveV2HotBlockIndexRow> {
        ensure!(ordinal < self.row_count as usize, "catalog ordinal missing");
        let offset = Self::row_offset(ordinal)?;
        let row = if let Some(raw) = file.slice(offset, ARCHIVE_V2_HOT_INDEX_ROW_LEN)? {
            decode_hot_index_row(raw.try_into().unwrap())
        } else {
            let mut raw = [0u8; ARCHIVE_V2_HOT_INDEX_ROW_LEN];
            file.file.read_exact_at(&mut raw, offset)?;
            decode_hot_index_row(&raw)
        };
        ensure!(
            row.block_id as usize == ordinal,
            "hot index ordinal differs"
        );
        Ok(row)
    }

    fn read_with_prev_sparse(
        &self,
        file: &PinnedFile,
        ordinal: usize,
    ) -> Result<(Option<ArchiveV2HotBlockIndexRow>, ArchiveV2HotBlockIndexRow)> {
        ensure!(ordinal < self.row_count as usize, "catalog ordinal missing");
        if ordinal == 0 {
            return Ok((None, self.read_row_sparse(file, 0)?));
        }
        let offset = Self::row_offset(ordinal - 1)?;
        let (prev, curr) =
            if let Some(raw) = file.slice(offset, ARCHIVE_V2_HOT_INDEX_ROW_LEN * 2)? {
                (
                    decode_hot_index_row(raw[..ARCHIVE_V2_HOT_INDEX_ROW_LEN].try_into().unwrap()),
                    decode_hot_index_row(raw[ARCHIVE_V2_HOT_INDEX_ROW_LEN..].try_into().unwrap()),
                )
            } else {
                let mut raw = [0u8; ARCHIVE_V2_HOT_INDEX_ROW_LEN * 2];
                file.file.read_exact_at(&mut raw, offset)?;
                (
                    decode_hot_index_row(raw[..ARCHIVE_V2_HOT_INDEX_ROW_LEN].try_into().unwrap()),
                    decode_hot_index_row(raw[ARCHIVE_V2_HOT_INDEX_ROW_LEN..].try_into().unwrap()),
                )
            };
        ensure!(
            prev.block_id as usize == ordinal - 1
                && curr.block_id as usize == ordinal
                && prev.slot < curr.slot,
            "hot index pair order differs"
        );
        Ok((Some(prev), curr))
    }

    fn search_window(
        window: &[u8],
        start_ord: usize,
        count: usize,
        slot: u64,
    ) -> Result<Option<ArchiveV2HotBlockIndexRow>> {
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let off = mid * ARCHIVE_V2_HOT_INDEX_ROW_LEN;
            let mid_slot = u64::from_le_bytes(window[off + 4..off + 12].try_into().unwrap());
            match mid_slot.cmp(&slot) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => {
                    let raw: &[u8; ARCHIVE_V2_HOT_INDEX_ROW_LEN] = window
                        [off..off + ARCHIVE_V2_HOT_INDEX_ROW_LEN]
                        .try_into()
                        .unwrap();
                    let row = decode_hot_index_row(raw);
                    ensure!(
                        row.block_id as usize == start_ord + mid,
                        "hot index ordinal differs"
                    );
                    return Ok(Some(row));
                }
            }
        }
        Ok(None)
    }

    fn find_by_slot(
        &self,
        file: &PinnedFile,
        slot: u64,
    ) -> Result<Option<ArchiveV2HotBlockIndexRow>> {
        if slot < self.first_slot || slot > self.last_slot {
            return Ok(None);
        }
        match &self.kind {
            HotIndexKind::DenseV2 { header } => Self::read_dense_v2_row(file, header, slot),
            HotIndexKind::DenseV3 { header, .. } => Self::read_dense_v3_row(file, header, slot),
            HotIndexKind::Sparse { stride_slots } => {
                let bucket = match stride_slots.binary_search(&slot) {
                    Ok(b) => b,
                    Err(0) => return Ok(None),
                    Err(b) => b - 1,
                };
                let start_ord = bucket * HOT_INDEX_STRIDE;
                let end_ord = ((bucket + 1) * HOT_INDEX_STRIDE).min(self.row_count as usize);
                let count = end_ord - start_ord;
                let byte_len = count * ARCHIVE_V2_HOT_INDEX_ROW_LEN;
                let offset = Self::row_offset(start_ord)?;
                if let Some(window) = file.slice(offset, byte_len)? {
                    return Self::search_window(window, start_ord, count, slot);
                }
                let mut window = [0u8; HOT_INDEX_STRIDE * ARCHIVE_V2_HOT_INDEX_ROW_LEN];
                file.file.read_exact_at(&mut window[..byte_len], offset)?;
                Self::search_window(&window[..byte_len], start_ord, count, slot)
            }
        }
    }

    /// Look up `slot` and its immediately preceding produced block (if `block_id > 0`).
    /// On `BZSLOF2!`, reads the 48 B row at `slot` and walks backward over all-zero skipped-slot
    /// canaries (1 step / 48 B in the same cacheline on >95% of blocks).
    fn find_with_prev_by_slot(
        &self,
        file: &PinnedFile,
        slot: u64,
    ) -> Result<Option<(Option<ArchiveV2HotBlockIndexRow>, ArchiveV2HotBlockIndexRow)>> {
        if slot < self.first_slot || slot > self.last_slot {
            return Ok(None);
        }
        match &self.kind {
            HotIndexKind::Sparse { .. } => {
                let Some(row) = self.find_by_slot(file, slot)? else {
                    return Ok(None);
                };
                let ordinal = usize::try_from(row.block_id)?;
                self.read_with_prev_sparse(file, ordinal).map(Some)
            }
            HotIndexKind::DenseV2 { header } => {
                let Some(row) = Self::read_dense_v2_row(file, header, slot)? else {
                    return Ok(None);
                };
                if row.block_id == 0 {
                    return Ok(Some((None, row)));
                }
                let mut probe = slot;
                while probe > self.first_slot {
                    probe -= 1;
                    if let Some(prev) = Self::read_dense_v2_row(file, header, probe)? {
                        ensure!(
                            prev.block_id + 1 == row.block_id && prev.slot < row.slot,
                            "dense v2 pair order differs"
                        );
                        return Ok(Some((Some(prev), row)));
                    }
                }
                Err(anyhow!(
                    "dense v2 missing previous produced slot before {slot}"
                ))
            }
            HotIndexKind::DenseV3 { header, .. } => {
                let Some(row) = Self::read_dense_v3_row(file, header, slot)? else {
                    return Ok(None);
                };
                if row.block_id == 0 {
                    return Ok(Some((None, row)));
                }
                let mut probe = slot;
                while probe > self.first_slot {
                    probe -= 1;
                    if let Some(prev) = Self::read_dense_v3_row(file, header, probe)? {
                        ensure!(
                            prev.block_id + 1 == row.block_id && prev.slot < row.slot,
                            "dense v3 pair order differs"
                        );
                        return Ok(Some((Some(prev), row)));
                    }
                }
                Err(anyhow!(
                    "dense v3 missing previous produced slot before {slot}"
                ))
            }
        }
    }

    fn read_page_for_slot(
        &self,
        file: &PinnedFile,
        slot: u64,
        out: &mut Vec<u8>,
    ) -> Result<(u32, u32)> {
        if slot < self.first_slot || slot > self.last_slot {
            return Ok((0, 0));
        }
        match &self.kind {
            HotIndexKind::Sparse { stride_slots } => {
                let bucket = match stride_slots.binary_search(&slot) {
                    Ok(b) => b,
                    Err(0) => return Ok((0, 0)),
                    Err(b) => b - 1,
                };
                let start_ord = bucket * HOT_INDEX_STRIDE;
                let end_ord = ((bucket + 1) * HOT_INDEX_STRIDE).min(self.row_count as usize);
                let count = end_ord - start_ord;
                let byte_len = count * ARCHIVE_V2_HOT_INDEX_ROW_LEN;
                let offset = Self::row_offset(start_ord)?;
                out.reserve(byte_len);
                if let Some(window) = file.slice(offset, byte_len)? {
                    out.extend_from_slice(window);
                } else {
                    let start = out.len();
                    out.resize(start + byte_len, 0);
                    file.file.read_exact_at(&mut out[start..], offset)?;
                }
                Ok((start_ord as u32, count as u32))
            }
            HotIndexKind::DenseV2 { header } => {
                let slot_ord = slot - header.first_slot;
                let page_slot_start =
                    (slot_ord / HOT_INDEX_STRIDE as u64) * HOT_INDEX_STRIDE as u64;
                let page_slot_count =
                    (HOT_INDEX_STRIDE as u64).min(header.slot_count - page_slot_start) as usize;
                let byte_len = page_slot_count * SLOT_INDEX_V2_ROW_LEN;
                let offset =
                    SLOT_INDEX_HEADER_LEN as u64 + page_slot_start * SLOT_INDEX_V2_ROW_LEN as u64;
                let mut stack_buf = [0u8; HOT_INDEX_STRIDE * SLOT_INDEX_V2_ROW_LEN];
                let window: &[u8] = if let Some(slice) = file.slice(offset, byte_len)? {
                    slice
                } else {
                    file.file
                        .read_exact_at(&mut stack_buf[..byte_len], offset)?;
                    &stack_buf[..byte_len]
                };
                out.reserve(page_slot_count * ARCHIVE_V2_HOT_INDEX_ROW_LEN);
                let mut first_block_id: Option<u32> = None;
                let mut emitted = 0u32;
                let base_slot = header.first_slot + page_slot_start;
                for i in 0..page_slot_count {
                    let cur_slot = base_slot + i as u64;
                    let raw = &window[i * SLOT_INDEX_V2_ROW_LEN..(i + 1) * SLOT_INDEX_V2_ROW_LEN];
                    let Some(row) = parse_row_v2(raw, cur_slot).map_err(|e| anyhow!(e))? else {
                        continue;
                    };
                    validate_row_v2(header, cur_slot, &row).map_err(|e| anyhow!(e))?;
                    let start_id = *first_block_id.get_or_insert(row.hot.block_id);
                    ensure!(
                        row.hot.block_id == start_id + emitted,
                        "dense v2 page block_id discontinuity at slot {cur_slot}"
                    );
                    out.extend_from_slice(&encode_hot_index_row(&row.hot));
                    emitted += 1;
                }
                Ok((first_block_id.unwrap_or(0), emitted))
            }
            HotIndexKind::DenseV3 { header, .. } => {
                let row_len = header.row_len();
                let slot_ord = slot - header.first_slot;
                let page_slot_start =
                    (slot_ord / HOT_INDEX_STRIDE as u64) * HOT_INDEX_STRIDE as u64;
                let page_slot_count = (HOT_INDEX_STRIDE as u64)
                    .min(u64::from(header.slot_count) - page_slot_start)
                    as usize;
                let byte_len = page_slot_count * row_len;
                let offset = SLOT_INDEX_HEADER_LEN as u64 + page_slot_start * row_len as u64;
                let mut stack_buf = [0u8; HOT_INDEX_STRIDE * SLOT_INDEX_V4_ROW_LEN];
                let window: &[u8] = if let Some(slice) = file.slice(offset, byte_len)? {
                    slice
                } else {
                    file.file
                        .read_exact_at(&mut stack_buf[..byte_len], offset)?;
                    &stack_buf[..byte_len]
                };
                out.reserve(page_slot_count * ARCHIVE_V2_HOT_INDEX_ROW_LEN);
                let mut first_block_id: Option<u32> = None;
                let mut emitted = 0u32;
                let base_slot = header.first_slot + page_slot_start;
                for i in 0..page_slot_count {
                    let cur_slot = base_slot + i as u64;
                    let raw = &window[i * row_len..(i + 1) * row_len];
                    let Some(row) = parse_row_v3_for_header(header, raw).map_err(|e| anyhow!(e))?
                    else {
                        continue;
                    };
                    validate_row_v3(header, cur_slot, &row).map_err(|e| anyhow!(e))?;
                    let hot = row
                        .to_hot_row_for_header(header, cur_slot, 0)
                        .map_err(|e| anyhow!(e))?;
                    let start_id = *first_block_id.get_or_insert(hot.block_id);
                    ensure!(
                        hot.block_id == start_id + emitted,
                        "dense v3 page block_id discontinuity at slot {cur_slot}"
                    );
                    out.extend_from_slice(&encode_hot_index_row(&hot));
                    emitted += 1;
                }
                Ok((first_block_id.unwrap_or(0), emitted))
            }
        }
    }
}

struct SlotRefsSidecar {
    index: PinnedFile,
    data: PinnedFile,
    row_count: u32,
}

impl SlotRefsSidecar {
    fn open_optional(
        root: &Path,
        epoch_num: u64,
        expected_rows: u32,
        use_mmap: bool,
    ) -> Result<Option<Self>> {
        let ep_dir = root.join(format!("epoch-{epoch_num}"));
        if !ep_dir.join(SLOT_REFS_INDEX).is_file() || !ep_dir.join(SLOT_REFS_DATA).is_file() {
            return Ok(None);
        }
        let index = PinnedFile::open_mirror(
            root,
            &format!("epoch-{epoch_num}/{SLOT_REFS_INDEX}"),
            use_mmap,
        )?;
        let data = PinnedFile::open_mirror(
            root,
            &format!("epoch-{epoch_num}/{SLOT_REFS_DATA}"),
            use_mmap,
        )?;
        let mut hdr_buf = [0u8; SLOT_REFS_INDEX_HEADER_LEN];
        if let Some(slice) = index.slice(0, SLOT_REFS_INDEX_HEADER_LEN)? {
            hdr_buf.copy_from_slice(slice);
        } else {
            index.file.read_exact_at(&mut hdr_buf, 0)?;
        }
        let header = decode_index_header(&hdr_buf)?;
        ensure!(
            header.row_count == expected_rows,
            "slot-refs.index row_count {} != hot index row_count {expected_rows}",
            header.row_count
        );
        let expected_index_len = (SLOT_REFS_INDEX_HEADER_LEN as u64)
            .checked_add(u64::from(header.row_count) * SLOT_REFS_INDEX_ROW_LEN as u64)
            .context("slot-refs.index length overflows")?;
        ensure!(
            index.stamp.bytes == expected_index_len,
            "slot-refs.index byte length {} != expected {expected_index_len}",
            index.stamp.bytes
        );
        ensure!(
            header.data_bytes == data.stamp.bytes,
            "slot-refs.zstd byte length {} != header {}",
            data.stamp.bytes,
            header.data_bytes
        );
        Ok(Some(Self {
            index,
            data,
            row_count: header.row_count,
        }))
    }

    fn check(&self) -> Result<()> {
        self.index.check()?;
        self.data.check()?;
        Ok(())
    }

    fn read_references(
        &self,
        ordinal: usize,
        slot: u64,
    ) -> Result<Option<slot_references::SlotReferences>> {
        ensure!(
            ordinal < self.row_count as usize,
            "slot-refs ordinal out of bounds"
        );
        let row_off = index_row_offset(ordinal)?;
        let row = if let Some(raw) = self.index.slice(row_off, SLOT_REFS_INDEX_ROW_LEN)? {
            decode_index_row(raw)
        } else {
            let mut raw = [0u8; SLOT_REFS_INDEX_ROW_LEN];
            self.index.file.read_exact_at(&mut raw, row_off)?;
            decode_index_row(&raw)
        };
        if row.compressed_len == 0 && row.uncompressed_len == 0 {
            return Ok(None);
        }
        let comp_len = row.compressed_len as usize;
        let uncomp_len = row.uncompressed_len as usize;
        ensure!(
            uncomp_len <= MAX_SLOT_REFS_FRAME_BYTES,
            "slot-refs frame exceeds max uncompressed bound"
        );
        if let Some(comp) = self.data.slice(row.offset, comp_len)? {
            decompress_zstd_into_tls(comp, uncomp_len, |decompressed| {
                decode_frame(slot, decompressed)
            })
            .context("decompress slot-refs frame")
            .map(Some)
        } else {
            let mut comp = vec![0u8; comp_len];
            self.data.file.read_exact_at(&mut comp, row.offset)?;
            let decompressed =
                decompress_zstd_bounded(&comp, uncomp_len).context("decompress slot-refs frame")?;
            ensure!(
                decompressed.len() == uncomp_len,
                "slot-refs decompressed length differs from index row"
            );
            decode_frame(slot, &decompressed).map(Some)
        }
    }
}

enum Frame0SidecarLayout {
    /// Legacy two-file `BZF001` (`frame0.index` + `frame0.zstd`).
    V1(PinnedFile),
    /// Unified `BZF002` (`24 B` header + `row_count × 16 B` rows + Zstd payloads).
    V2 { data_start: u64 },
    /// Definitive V3 `BZF003` (`64 B` header + `(row_count + 1) × 8 B` `f0_offsets` + Frame 0 v4 Zstd payloads).
    V3,
}

struct Frame0Sidecar {
    layout: Frame0SidecarLayout,
    data: PinnedFile,
    row_count: u32,
}

impl Frame0Sidecar {
    fn open_optional(
        root: &Path,
        epoch_num: u64,
        expected_rows: u32,
        expected_build_id: Option<[u8; 16]>,
        use_mmap: bool,
    ) -> Result<Option<Self>> {
        let ep_dir = root.join(format!("epoch-{epoch_num}"));
        if !ep_dir.join(FRAME0_SIDECAR_DATA).is_file() {
            return Ok(None);
        }
        let data = PinnedFile::open_mirror(
            root,
            &format!("epoch-{epoch_num}/{FRAME0_SIDECAR_DATA}"),
            use_mmap,
        )?;
        if data.stamp.bytes >= FRAME0_SIDECAR_V3_HEADER_LEN as u64 {
            let mut hdr_buf = [0u8; FRAME0_SIDECAR_V3_HEADER_LEN];
            if let Some(slice) = data.slice(0, FRAME0_SIDECAR_V3_HEADER_LEN)? {
                hdr_buf.copy_from_slice(slice);
            } else {
                data.file.read_exact_at(&mut hdr_buf, 0)?;
            }
            if is_frame0_v3(&hdr_buf) {
                let header = decode_frame0_v3_header(&hdr_buf).map_err(|e| anyhow!(e))?;
                ensure!(
                    u64::from(header.epoch) == epoch_num,
                    "BZF003 frame0.zstd epoch {} != expected {epoch_num}",
                    header.epoch
                );
                ensure!(
                    header.row_count == expected_rows,
                    "BZF003 frame0.zstd row_count {} != hot index row_count {expected_rows}",
                    header.row_count
                );
                if let Some(expected_bid) = expected_build_id
                    && expected_bid != [0u8; 16]
                    && header.build_id != expected_bid
                {
                    anyhow::bail!(
                        "BZF003 frame0.zstd build_id differs from slot_offsets.bin build_id"
                    );
                }
                let expected_total =
                    frame0_v3_expected_file_len(header.row_count, header.data_bytes)
                        .map_err(|e| anyhow!(e))?;
                ensure!(
                    data.stamp.bytes == expected_total,
                    "BZF003 frame0.zstd byte length {} != expected {expected_total}",
                    data.stamp.bytes
                );
                return Ok(Some(Self {
                    layout: Frame0SidecarLayout::V3,
                    data,
                    row_count: header.row_count,
                }));
            }
        }
        if data.stamp.bytes >= FRAME0_SIDECAR_INDEX_HEADER_LEN as u64 {
            let mut hdr_buf = [0u8; FRAME0_SIDECAR_INDEX_HEADER_LEN];
            if let Some(slice) = data.slice(0, FRAME0_SIDECAR_INDEX_HEADER_LEN)? {
                hdr_buf.copy_from_slice(slice);
            } else {
                data.file.read_exact_at(&mut hdr_buf, 0)?;
            }
            if is_frame0_v2(&hdr_buf) {
                let header = decode_frame0_v2_header(&hdr_buf).map_err(|e| anyhow!(e))?;
                ensure!(
                    header.row_count == expected_rows,
                    "BZF002 frame0.zstd row_count {} != hot index row_count {expected_rows}",
                    header.row_count
                );
                let data_start = frame0_v2_data_offset(header.row_count).map_err(|e| anyhow!(e))?;
                let expected_total = data_start
                    .checked_add(header.data_bytes)
                    .context("BZF002 frame0.zstd length overflows")?;
                ensure!(
                    data.stamp.bytes == expected_total,
                    "BZF002 frame0.zstd byte length {} != expected {expected_total}",
                    data.stamp.bytes
                );
                return Ok(Some(Self {
                    layout: Frame0SidecarLayout::V2 { data_start },
                    data,
                    row_count: header.row_count,
                }));
            }
        }
        if !ep_dir.join(FRAME0_SIDECAR_INDEX).is_file() {
            return Ok(None);
        }
        let index = PinnedFile::open_mirror(
            root,
            &format!("epoch-{epoch_num}/{FRAME0_SIDECAR_INDEX}"),
            use_mmap,
        )?;
        let mut hdr_buf = [0u8; FRAME0_SIDECAR_INDEX_HEADER_LEN];
        if let Some(slice) = index.slice(0, FRAME0_SIDECAR_INDEX_HEADER_LEN)? {
            hdr_buf.copy_from_slice(slice);
        } else {
            index.file.read_exact_at(&mut hdr_buf, 0)?;
        }
        let header = decode_frame0_index_header(&hdr_buf).map_err(|e| anyhow!(e))?;
        ensure!(
            header.row_count == expected_rows,
            "frame0.index row_count {} != hot index row_count {expected_rows}",
            header.row_count
        );
        let expected_index_len = (FRAME0_SIDECAR_INDEX_HEADER_LEN as u64)
            .checked_add(u64::from(header.row_count) * FRAME0_SIDECAR_INDEX_ROW_LEN as u64)
            .context("frame0.index length overflows")?;
        ensure!(
            index.stamp.bytes == expected_index_len,
            "frame0.index byte length {} != expected {expected_index_len}",
            index.stamp.bytes
        );
        ensure!(
            header.data_bytes == data.stamp.bytes,
            "frame0.zstd byte length {} != header {}",
            data.stamp.bytes,
            header.data_bytes
        );
        Ok(Some(Self {
            layout: Frame0SidecarLayout::V1(index),
            data,
            row_count: header.row_count,
        }))
    }

    fn check(&self) -> Result<()> {
        if let Frame0SidecarLayout::V1(index) = &self.layout {
            index.check()?;
        }
        self.data.check()?;
        Ok(())
    }

    fn read_frame0(
        &self,
        ordinal: usize,
        slot: u64,
        ctx: Option<ArchiveV3Frame0Context>,
    ) -> Result<Option<(ArchiveV3Frame0Header, usize)>> {
        ensure!(
            ordinal < self.row_count as usize,
            "frame0 ordinal out of bounds"
        );
        match &self.layout {
            Frame0SidecarLayout::V3 => {
                let pos = frame0_v3_offset_entry_pos(ordinal).map_err(|e| anyhow!(e))?;
                let (off, next_off) = if let Some(raw) = self.data.slice(pos, 16)? {
                    (
                        u64::from_le_bytes(raw[0..8].try_into().unwrap()),
                        u64::from_le_bytes(raw[8..16].try_into().unwrap()),
                    )
                } else {
                    let mut raw = [0u8; 16];
                    self.data.file.read_exact_at(&mut raw, pos)?;
                    (
                        u64::from_le_bytes(raw[0..8].try_into().unwrap()),
                        u64::from_le_bytes(raw[8..16].try_into().unwrap()),
                    )
                };
                if next_off == off {
                    return Ok(None);
                }
                let data_start = frame0_v3_data_offset(self.row_count).map_err(|e| anyhow!(e))?;
                ensure!(
                    off >= data_start && next_off > off && next_off <= self.data.stamp.bytes,
                    "BZF003 frame0 offset range [{off}..{next_off}) out of bounds"
                );
                let comp_len = usize::try_from(next_off - off)?;
                let (f0, uncomp_len) = if let Some(comp) = self.data.slice(off, comp_len)? {
                    decompress_zstd_framed_into_tls(
                        comp,
                        MAX_SLOT_REFS_FRAME_BYTES,
                        |decompressed, ulen| {
                            let h = decode_v3_frame0_with_context(decompressed, ctx)
                                .map_err(|e| anyhow!("decode frame0 v4 slot {slot}: {e}"))?;
                            Ok((h, ulen))
                        },
                    )
                    .context("decompress BZF003 frame0 frame")?
                } else {
                    let mut comp = vec![0u8; comp_len];
                    self.data.file.read_exact_at(&mut comp, off)?;
                    let expected = zstd::bulk::Decompressor::upper_bound(&comp)
                        .context("BZF003 frame0 zstd frame missing content size header")?;
                    ensure!(
                        expected <= MAX_SLOT_REFS_FRAME_BYTES,
                        "BZF003 frame0 frame exceeds max uncompressed bound"
                    );
                    let decompressed = decompress_zstd_bounded(&comp, expected)
                        .context("decompress BZF003 frame0 frame")?;
                    let h = decode_v3_frame0_with_context(&decompressed, ctx)
                        .map_err(|e| anyhow!("decode frame0 v4 slot {slot}: {e}"))?;
                    (h, decompressed.len())
                };
                ensure!(
                    f0.slot == slot,
                    "frame0 slot {} != requested slot {slot}",
                    f0.slot
                );
                Ok(Some((f0, uncomp_len)))
            }
            Frame0SidecarLayout::V1(idx_file) => {
                self.read_frame0_v12(idx_file, 0, ordinal, slot, ctx)
            }
            Frame0SidecarLayout::V2 { data_start } => {
                self.read_frame0_v12(&self.data, *data_start, ordinal, slot, ctx)
            }
        }
    }

    fn read_frame0_v12(
        &self,
        idx_file: &PinnedFile,
        data_start: u64,
        ordinal: usize,
        slot: u64,
        ctx: Option<ArchiveV3Frame0Context>,
    ) -> Result<Option<(ArchiveV3Frame0Header, usize)>> {
        let row_off = frame0_index_row_offset(ordinal).map_err(|e| anyhow!(e))?;
        let row = if let Some(raw) = idx_file.slice(row_off, FRAME0_SIDECAR_INDEX_ROW_LEN)? {
            decode_frame0_index_row(raw)
        } else {
            let mut raw = [0u8; FRAME0_SIDECAR_INDEX_ROW_LEN];
            idx_file.file.read_exact_at(&mut raw, row_off)?;
            decode_frame0_index_row(&raw)
        };
        if row.compressed_len == 0 && row.uncompressed_len == 0 {
            return Ok(None);
        }
        let comp_len = row.compressed_len as usize;
        let uncomp_len = row.uncompressed_len as usize;
        ensure!(
            uncomp_len <= MAX_SLOT_REFS_FRAME_BYTES,
            "frame0 frame exceeds max uncompressed bound"
        );
        let payload_off = data_start
            .checked_add(row.offset)
            .context("frame0 payload offset overflows")?;
        let f0 = if let Some(comp) = self.data.slice(payload_off, comp_len)? {
            decompress_zstd_into_tls(comp, uncomp_len, |decompressed| {
                decode_v3_frame0_with_context(decompressed, ctx)
                    .map_err(|e| anyhow!("decode frame0 slot {slot}: {e}"))
            })
            .context("decompress frame0 frame")?
        } else {
            let mut comp = vec![0u8; comp_len];
            self.data.file.read_exact_at(&mut comp, payload_off)?;
            let decompressed =
                decompress_zstd_bounded(&comp, uncomp_len).context("decompress frame0 frame")?;
            ensure!(
                decompressed.len() == uncomp_len,
                "frame0 decompressed length differs from index row"
            );
            decode_v3_frame0_with_context(&decompressed, ctx)
                .map_err(|e| anyhow!("decode frame0 slot {slot}: {e}"))?
        };
        ensure!(
            f0.slot == slot,
            "frame0 slot {} != requested slot {slot}",
            f0.slot
        );
        Ok(Some((f0, uncomp_len)))
    }

    fn read_frame0_v6(
        &self,
        ordinal: usize,
        slot: u64,
    ) -> Result<Option<(ArchiveV3Frame0V6, usize)>> {
        let mut f0 = ArchiveV3Frame0V6::default();
        let Some(ulen) = self.read_frame0_v6_into(ordinal, slot, &mut f0)? else {
            return Ok(None);
        };
        Ok(Some((f0, ulen)))
    }

    fn read_frame0_v6_into(
        &self,
        ordinal: usize,
        slot: u64,
        out: &mut ArchiveV3Frame0V6,
    ) -> Result<Option<usize>> {
        ensure!(
            ordinal < self.row_count as usize,
            "frame0 ordinal out of bounds"
        );
        let Frame0SidecarLayout::V3 = &self.layout else {
            return Err(anyhow!("BZV3 v6 frame0 requires BZF003 sidecar layout"));
        };
        let pos = frame0_v3_offset_entry_pos(ordinal).map_err(|e| anyhow!(e))?;
        let (off, next_off) = if let Some(raw) = self.data.slice(pos, 16)? {
            (
                u64::from_le_bytes(raw[0..8].try_into().unwrap()),
                u64::from_le_bytes(raw[8..16].try_into().unwrap()),
            )
        } else {
            let mut raw = [0u8; 16];
            self.data.file.read_exact_at(&mut raw, pos)?;
            (
                u64::from_le_bytes(raw[0..8].try_into().unwrap()),
                u64::from_le_bytes(raw[8..16].try_into().unwrap()),
            )
        };
        if next_off == off {
            return Ok(None);
        }
        let data_start = frame0_v3_data_offset(self.row_count).map_err(|e| anyhow!(e))?;
        ensure!(
            off >= data_start && next_off > off && next_off <= self.data.stamp.bytes,
            "BZF003 frame0 v6 offset range [{off}..{next_off}) out of bounds"
        );
        let comp_len = usize::try_from(next_off - off)?;
        let uncomp_len = if let Some(comp) = self.data.slice(off, comp_len)? {
            decompress_zstd_framed_into_tls(
                comp,
                MAX_SLOT_REFS_FRAME_BYTES,
                |decompressed, ulen| {
                    decode_v6_frame0_into(decompressed, Some(slot), out)
                        .map_err(|e| anyhow!("decode frame0 v6 slot {slot}: {e}"))?;
                    Ok(ulen)
                },
            )
            .context("decompress BZF003 frame0 v6 frame")?
        } else {
            let mut comp = vec![0u8; comp_len];
            self.data.file.read_exact_at(&mut comp, off)?;
            let expected = zstd::bulk::Decompressor::upper_bound(&comp)
                .context("BZF003 frame0 v6 zstd frame missing content size header")?;
            ensure!(
                expected <= MAX_SLOT_REFS_FRAME_BYTES,
                "BZF003 frame0 v6 frame exceeds max uncompressed bound"
            );
            let decompressed = decompress_zstd_bounded(&comp, expected)
                .context("decompress BZF003 frame0 v6 frame")?;
            decode_v6_frame0_into(&decompressed, Some(slot), out)
                .map_err(|e| anyhow!("decode frame0 v6 slot {slot}: {e}"))?;
            decompressed.len()
        };
        ensure!(
            out.slot == slot,
            "frame0 v6 slot {} != requested slot {slot}",
            out.slot
        );
        Ok(Some(uncomp_len))
    }
}

struct Epoch {
    epoch: u64,
    message_schema: u8,
    metadata_schema: u8,
    tail_schema: TailSchema,
    identities: Vec<NamedSourceObject>,
    files: BTreeMap<String, PinnedFile>,
    blocks_name: &'static str,
    index_name: &'static str,
    index: HotIndex,
    frame0: Option<Frame0Sidecar>,
    slot_refs: Option<SlotRefsSidecar>,
    pubkey_index: Option<FileBackedKeyIndex>,
    hash_prefix: u32,
    merged_blockhashes: Option<ArchiveV3BlockhashRegistryHeader>,
    vote_hash_v2: Option<ArchiveV3VoteHashRegistryHeader>,
    first_parent: Option<(u64, [u8; 32])>,
    tables_mapped: bool,
    last_checked_ms: AtomicU64,
}

impl Epoch {
    fn compute_tables_mapped(files: &BTreeMap<String, PinnedFile>) -> bool {
        [KEYS, HASHES]
            .into_iter()
            .all(|name| files.get(name).is_some_and(|f| f.as_slice().is_some()))
            && files.get(VOTES).is_none_or(|f| f.as_slice().is_some())
            && files.get(TAIL).is_none_or(|f| f.as_slice().is_some())
    }

    /// Build `ArchiveV3Frame0Context`, exact `f0_len`, optional shard ID, and `incomplete_metadata`
    /// flag (`X13`) for `BZSLOF3!` epochs (`None` for V1/V2).
    fn v3_frame0_context_for_slot(
        &self,
        slot: u64,
        prev_row: Option<ArchiveV2HotBlockIndexRow>,
    ) -> Result<Option<(ArchiveV3Frame0Context, u32, Option<u16>, bool)>> {
        let Some(header) = self.index.dense_v3_header() else {
            return Ok(None);
        };
        let Some(v3_row) = HotIndex::read_dense_v3_row_raw(self.index_pinned()?, header, slot)?
        else {
            return Ok(None);
        };
        let parent_slot = match prev_row {
            Some(prev) => prev.slot,
            None => header.prev_last_slot(),
        };
        let ctx = v3_row
            .to_frame0_context(header, slot, parent_slot)
            .map_err(|e| anyhow!(e))?;
        Ok(Some((
            ctx,
            v3_row.f0_len,
            v3_row.shard_id(header),
            v3_row.has_incomplete_metadata(),
        )))
    }

    fn identity(&self, name: &str) -> Result<&SourceObjectIdentity> {
        self.identities
            .iter()
            .find(|o| o.name == name)
            .map(|o| &o.identity)
            .with_context(|| format!("missing source identity {name}"))
    }

    fn index_pinned(&self) -> Result<&PinnedFile> {
        self.files
            .get(self.index_name)
            .context("hot index is not local")
    }

    #[inline]
    fn tables_mapped(&self) -> bool {
        self.tables_mapped
    }

    #[cfg(test)]
    fn read_row(&self, ordinal: usize) -> Result<ArchiveV2HotBlockIndexRow> {
        self.index.read_row(self.index_pinned()?, ordinal)
    }

    fn check_files(&self) -> Result<()> {
        for file in self.files.values() {
            file.check()?;
        }
        if let Some(f0) = &self.frame0 {
            f0.check()?;
        }
        if let Some(sr) = &self.slot_refs {
            sr.check()?;
        }
        self.last_checked_ms
            .store(monotonic_ms(), Ordering::Relaxed);
        Ok(())
    }

    /// Re-verify immutable file stamps at most once per `FILE_CHECK_INTERVAL_MS` on the hot
    /// path, eliminating 14 kernel `fstat()` syscalls per request while retaining live tamper checks.
    /// Uses an atomic CAS so only one thread per interval runs `fstat()`, preventing a thundering
    /// herd across blocking worker threads under high concurrency.
    #[inline]
    fn check_files_throttled(&self) -> Result<()> {
        if FILE_CHECK_INTERVAL_MS > 0 {
            let now = monotonic_ms();
            let prev = self.last_checked_ms.load(Ordering::Relaxed);
            if now.saturating_sub(prev) < FILE_CHECK_INTERVAL_MS {
                return Ok(());
            }
            if self
                .last_checked_ms
                .compare_exchange(prev, now, Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
            {
                return Ok(());
            }
            if let Err(err) = self.check_files() {
                self.last_checked_ms.store(prev, Ordering::Release);
                return Err(err);
            }
            return Ok(());
        }
        self.check_files()
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_tables_with_refs(
        &self,
        source_prefix: &str,
        generation: &str,
        pending: PendingLocatorV1,
        prev_row: Option<ArchiveV2HotBlockIndexRow>,
        row: ArchiveV2HotBlockIndexRow,
        refs: &slot_references::SlotReferences,
        prefix_cache: Option<&RegistryPrefixCache>,
        io_pool: Option<&IoPool>,
    ) -> Result<(LocatorV1, slot_references::ResolvedTables, u64, u64)> {
        let ordinal = usize::try_from(pending.hot.block_id)?;
        let current_id = row
            .block_id
            .checked_add(self.hash_prefix)
            .context("header hash ID overflows")?;
        let previous_id = current_id.saturating_sub(1);
        ensure!(
            refs.blockhash_id == current_id && refs.previous_blockhash_id == previous_id,
            "header hash IDs differ from the admitted block ordinal"
        );
        if let Some(prev) = prev_row {
            ensure!(
                refs.parent_slot == prev.slot,
                "parent slot differs from the prior archived block"
            );
        } else if let Some((parent_slot, _)) = self.first_parent {
            ensure!(
                refs.parent_slot == parent_slot,
                "first parent slot differs from the pinned predecessor tail"
            );
        }
        self.check_files_throttled()?;
        let mut pread_calls = 0u64;
        let mut pread_bytes = 0u64;
        let tables = if self.tables_mapped() {
            let (resolved, logical_bytes) = slot_references::resolve_from_slices(
                refs,
                &row,
                &self.identities,
                self.tail_schema,
                |name| {
                    self.files
                        .get(name)
                        .and_then(PinnedFile::as_slice)
                        .ok_or_else(|| "requested table is not locally admitted".to_string())
                },
            )
            .map_err(|e| anyhow!(e))?;
            pread_bytes = logical_bytes;
            resolved
        } else {
            let registry_prefix = if let Some(cache) = prefix_cache {
                if let Some(hit) = cache.get(self.epoch) {
                    Some(hit)
                } else if let Some(keys_file) = self.files.get(KEYS) {
                    let prefix_len =
                        usize::try_from(keys_file.stamp.bytes.min(REGISTRY_PREFIX_BYTES as u64))
                            .context("registry prefix length overflows")?;
                    let prefix_len = prefix_len - (prefix_len % 32);
                    if prefix_len > 0 {
                        let loaded = Arc::new(keys_file.read(
                            0,
                            prefix_len,
                            &mut pread_calls,
                            &mut pread_bytes,
                        )?);
                        cache.insert(self.epoch, Arc::clone(&loaded));
                        Some(loaded)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };
            RESOLVE_SCRATCH
                .with(|cell| {
                    let mut scratch = cell.borrow_mut();
                    let mut reader = EpochTableReader {
                        epoch: self,
                        registry_prefix,
                        io_pool,
                        pread_calls: &mut pread_calls,
                        pread_bytes: &mut pread_bytes,
                    };
                    slot_references::resolve_with_reader(
                        refs,
                        &row,
                        &self.identities,
                        self.tail_schema,
                        &mut scratch,
                        &mut reader,
                    )
                })
                .map_err(|e| anyhow!(e))?
        };
        if ordinal == 0
            && let Some((_, expected)) = self.first_parent
        {
            ensure!(
                tables.previous_blockhash == expected,
                "first parent hash differs from the pinned predecessor tail"
            );
        }
        let locator = LocatorV1 {
            version: 1,
            source_prefix: source_prefix.to_owned(),
            generation: generation.to_owned(),
            epoch: self.epoch,
            hot: pending.hot,
            parent_slot: refs.parent_slot,
            blockhash: tables.blockhash,
            previous_blockhash: tables.previous_blockhash,
            message_schema: self.message_schema,
            metadata_schema: self.metadata_schema,
            blocks: pending.blocks,
            signatures: pending.signatures,
        };
        Ok((locator, tables, pread_calls, pread_bytes))
    }

    /// V3-native direct resolution into flat packed `[u8; 32]` pubkeys (zero intermediate
    /// `Vec<ArchiveV2BlockAccessPubkey>` allocation/copy on the mmap hot path).
    #[allow(clippy::too_many_arguments)]
    fn resolve_tables_v3_flat_with_refs(
        &self,
        source_prefix: &str,
        generation: &str,
        pending: PendingLocatorV1,
        prev_row: Option<ArchiveV2HotBlockIndexRow>,
        row: ArchiveV2HotBlockIndexRow,
        refs: &slot_references::SlotReferences,
        refs_already_validated: bool,
        prefix_cache: Option<&RegistryPrefixCache>,
        io_pool: Option<&IoPool>,
    ) -> Result<(LocatorV1, slot_references::FlatResolvedTables, u64, u64)> {
        if !self.tables_mapped() {
            let (locator, tables, calls, bytes) = self.resolve_tables_with_refs(
                source_prefix,
                generation,
                pending,
                prev_row,
                row,
                refs,
                prefix_cache,
                io_pool,
            )?;
            let flat = slot_references::FlatResolvedTables {
                blockhash: tables.blockhash,
                previous_blockhash: tables.previous_blockhash,
                pubkeys: tables.pubkeys.into_iter().map(|e| e.pubkey).collect(),
                blockhashes: tables.blockhashes,
                vote_hashes: tables.vote_hashes,
            };
            return Ok((locator, flat, calls, bytes));
        }
        let ordinal = usize::try_from(pending.hot.block_id)?;
        let current_id = row
            .block_id
            .checked_add(self.hash_prefix)
            .context("header hash ID overflows")?;
        let previous_id = current_id.saturating_sub(1);
        ensure!(
            refs.blockhash_id == current_id && refs.previous_blockhash_id == previous_id,
            "header hash IDs differ from the admitted block ordinal"
        );
        if let Some(prev) = prev_row {
            ensure!(
                refs.parent_slot == prev.slot,
                "parent slot differs from the prior archived block"
            );
        } else if let Some((parent_slot, _)) = self.first_parent {
            ensure!(
                refs.parent_slot == parent_slot,
                "first parent slot differs from the pinned predecessor tail"
            );
        }
        self.check_files_throttled()?;
        let (tables, logical_bytes) = slot_references::resolve_from_slices_v3_flat(
            refs,
            &row,
            &self.identities,
            self.tail_schema,
            refs_already_validated,
            |name| {
                self.files
                    .get(name)
                    .and_then(PinnedFile::as_slice)
                    .ok_or_else(|| "requested table is not locally admitted".to_string())
            },
        )
        .map_err(|e| anyhow!(e))?;
        if ordinal == 0
            && let Some((_, expected)) = self.first_parent
        {
            ensure!(
                tables.previous_blockhash == expected,
                "first parent hash differs from the pinned predecessor tail"
            );
        }
        let locator = LocatorV1 {
            version: 1,
            source_prefix: source_prefix.to_owned(),
            generation: generation.to_owned(),
            epoch: self.epoch,
            hot: pending.hot,
            parent_slot: refs.parent_slot,
            blockhash: tables.blockhash,
            previous_blockhash: tables.previous_blockhash,
            message_schema: self.message_schema,
            metadata_schema: self.metadata_schema,
            blocks: pending.blocks,
            signatures: pending.signatures,
        };
        Ok((locator, tables, 0, logical_bytes))
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_with_refs(
        &self,
        source_prefix: &str,
        generation: &str,
        pending: PendingLocatorV1,
        prev_row: Option<ArchiveV2HotBlockIndexRow>,
        row: ArchiveV2HotBlockIndexRow,
        refs: &slot_references::SlotReferences,
        prefix_cache: Option<&RegistryPrefixCache>,
        io_pool: Option<&IoPool>,
    ) -> Result<Resolved> {
        let (locator, tables, pread_calls, pread_bytes) = self.resolve_tables_with_refs(
            source_prefix,
            generation,
            pending,
            prev_row,
            row,
            refs,
            prefix_cache,
            io_pool,
        )?;
        let resolution = tables
            .into_resolution(refs, locator, self.identities.clone())
            .map_err(|e| anyhow!(e))?;
        Ok(Resolved {
            resolution,
            pread_calls,
            pread_bytes,
        })
    }

    fn pending(
        &self,
        prefix: &str,
        generation: &str,
        row: ArchiveV2HotBlockIndexRow,
    ) -> Result<PendingLocatorV1> {
        let shard_id = self
            .index
            .dense_v3_header()
            .filter(|h| h.sharded_blocks())
            .and_then(|h| {
                HotIndex::read_dense_v3_row_raw(self.index_pinned().ok()?, h, row.slot)
                    .ok()
                    .flatten()
                    .and_then(|r| r.shard_id(h))
            });
        self.pending_for_shard(prefix, generation, row, shard_id)
    }

    fn pending_for_shard(
        &self,
        prefix: &str,
        generation: &str,
        row: ArchiveV2HotBlockIndexRow,
        shard_id: Option<u16>,
    ) -> Result<PendingLocatorV1> {
        let signatures = if self.index.is_inline_signatures() {
            SourceObjectIdentity {
                length: 0,
                etag: SourceObjectIdentity::ANY_ETAG.to_owned(),
            }
        } else {
            self.identity(SIGNATURES)?.clone()
        };
        let blocks = if let Some(id) = shard_id {
            let shard_len = self
                .index
                .shard_length(id)
                .with_context(|| format!("missing BZSLOF3! shard {id} length"))?;
            SourceObjectIdentity {
                length: shard_len,
                etag: SourceObjectIdentity::ANY_ETAG.to_owned(),
            }
        } else {
            self.identity(self.blocks_name)?.clone()
        };
        Ok(PendingLocatorV1 {
            version: 1,
            source_prefix: prefix.into(),
            generation: generation.into(),
            epoch: self.epoch,
            hot: row.into(),
            message_schema: self.message_schema,
            metadata_schema: self.metadata_schema,
            blocks,
            signatures,
        })
    }
}

struct PrefixEntry {
    bytes: Arc<Vec<u8>>,
    tick: u64,
}

struct PrefixLruState {
    limit_bytes: usize,
    used_bytes: usize,
    tick: u64,
    entries: FxHashMap<u64, PrefixEntry>,
    age: BTreeMap<u64, u64>,
}

struct RegistryPrefixCache {
    state: Mutex<PrefixLruState>,
}

impl RegistryPrefixCache {
    fn new(limit_bytes: usize) -> Self {
        Self {
            state: Mutex::new(PrefixLruState {
                limit_bytes,
                used_bytes: 0,
                tick: 0,
                entries: FxHashMap::default(),
                age: BTreeMap::new(),
            }),
        }
    }

    fn get(&self, epoch: u64) -> Option<Arc<Vec<u8>>> {
        let mut guard = self.state.lock().expect("prefix cache lock poisoned");
        if guard.limit_bytes == 0 {
            return None;
        }
        let next_tick = guard.tick.wrapping_add(1);
        let (old_tick, bytes) = {
            let entry = guard.entries.get_mut(&epoch)?;
            let old = entry.tick;
            entry.tick = next_tick;
            (old, entry.bytes.clone())
        };
        guard.tick = next_tick;
        guard.age.remove(&old_tick);
        guard.age.insert(next_tick, epoch);
        Some(bytes)
    }

    fn insert(&self, epoch: u64, bytes: Arc<Vec<u8>>) {
        let charge = bytes.len();
        let mut guard = self.state.lock().expect("prefix cache lock poisoned");
        if guard.limit_bytes == 0 || charge == 0 || charge > guard.limit_bytes {
            return;
        }
        if let Some(old) = guard.entries.remove(&epoch) {
            guard.age.remove(&old.tick);
            guard.used_bytes -= old.bytes.len();
        }
        while guard.used_bytes + charge > guard.limit_bytes {
            let Some((_, oldest_epoch)) = guard.age.pop_first() else {
                break;
            };
            if let Some(old) = guard.entries.remove(&oldest_epoch) {
                guard.used_bytes -= old.bytes.len();
            }
        }
        guard.tick = guard.tick.wrapping_add(1);
        let tick = guard.tick;
        guard.age.insert(tick, epoch);
        guard.entries.insert(epoch, PrefixEntry { bytes, tick });
        guard.used_bytes += charge;
    }
}

struct BatchJob {
    file: Arc<File>,
    stamp_bytes: u64,
    ranges: Vec<(u64, usize, usize)>, // (file_offset, byte_len, dst_offset)
    out: UnsafeCell<Vec<u8>>,
    next: AtomicUsize,
    done: AtomicUsize,
    failed: AtomicBool,
    pread_calls: AtomicU64,
    pread_bytes: AtomicU64,
    first_err: Mutex<Option<String>>,
    done_mu: Mutex<bool>,
    done_cv: Condvar,
}

// SAFETY: Every range index `0..ranges.len()` is claimed by at most one thread via
// `next.fetch_add(1, Ordering::Relaxed)`. All `(dst_offset..dst_offset + byte_len)` slices
// inside `out` are constructed monotonically and verified strictly disjoint within `out.len()`.
// The owning caller blocks on `done_cv` until `done == ranges.len()` (Acquire/Release) before
// taking `out`, guaranteeing zero concurrent aliasing.
unsafe impl Sync for BatchJob {}

impl BatchJob {
    fn run_some(&self) {
        let total = self.ranges.len();
        loop {
            let idx = self.next.fetch_add(1, Ordering::Relaxed);
            if idx >= total {
                break;
            }
            if !self.failed.load(Ordering::Relaxed) {
                let (offset, length, dst_off) = self.ranges[idx];
                if offset
                    .checked_add(length as u64)
                    .is_none_or(|end| end > self.stamp_bytes)
                {
                    self.record_err("local index range exceeds its pinned length".to_string());
                } else {
                    // SAFETY: `idx` is uniquely owned by this thread and `dst_off..dst_off+length`
                    // is disjoint from every other range in `self.ranges`.
                    let dst = unsafe {
                        let base = (*self.out.get()).as_mut_ptr();
                        std::slice::from_raw_parts_mut(base.add(dst_off), length)
                    };
                    let mut at = 0usize;
                    let mut local_calls = 0u64;
                    let mut local_bytes = 0u64;
                    while at < length {
                        local_calls += 1;
                        match self.file.read_at(&mut dst[at..length], offset + at as u64) {
                            Ok(0) => {
                                self.record_err("short pinned local index read".to_string());
                                break;
                            }
                            Ok(count) => {
                                at += count;
                                local_bytes += count as u64;
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) => {
                                self.record_err(e.to_string());
                                break;
                            }
                        }
                    }
                    self.pread_calls.fetch_add(local_calls, Ordering::Relaxed);
                    self.pread_bytes.fetch_add(local_bytes, Ordering::Relaxed);
                }
            }
            let finished = self.done.fetch_add(1, Ordering::AcqRel) + 1;
            if finished == total {
                let mut done_flag = self.done_mu.lock().expect("batch job done lock poisoned");
                *done_flag = true;
                self.done_cv.notify_one();
                break;
            }
        }
    }

    fn record_err(&self, msg: String) {
        self.failed.store(true, Ordering::Relaxed);
        let mut guard = self.first_err.lock().expect("batch job err lock poisoned");
        if guard.is_none() {
            *guard = Some(msg);
        }
    }
}

struct IoQueue {
    jobs: VecDeque<Arc<BatchJob>>,
    shutdown: bool,
}

struct IoPool {
    shared: Arc<(Mutex<IoQueue>, Condvar)>,
    workers: Vec<JoinHandle<()>>,
}

impl IoPool {
    fn new(threads: usize) -> Self {
        let shared = Arc::new((
            Mutex::new(IoQueue {
                jobs: VecDeque::new(),
                shutdown: false,
            }),
            Condvar::new(),
        ));
        let mut workers = Vec::with_capacity(threads);
        for i in 0..threads {
            let shared_cl = Arc::clone(&shared);
            let handle = thread::Builder::new()
                .name(format!("resolver-io-{i}"))
                .spawn(move || {
                    let (mu, cv) = &*shared_cl;
                    loop {
                        let job = {
                            let mut q = mu.lock().expect("io pool lock poisoned");
                            loop {
                                while let Some(front) = q.jobs.front() {
                                    if front.next.load(Ordering::Relaxed) >= front.ranges.len() {
                                        q.jobs.pop_front();
                                    } else {
                                        break;
                                    }
                                }
                                if let Some(front) = q.jobs.front() {
                                    break Some(Arc::clone(front));
                                }
                                if q.shutdown {
                                    break None;
                                }
                                q = cv.wait(q).expect("io pool condvar poisoned");
                            }
                        };
                        let Some(job) = job else {
                            break;
                        };
                        job.run_some();
                    }
                })
                .expect("spawn resolver io worker");
            workers.push(handle);
        }
        Self { shared, workers }
    }

    fn read_batch(
        &self,
        pinned: &PinnedFile,
        ranges: &[(u64, usize)],
        out: &mut Vec<u8>,
        pread_calls: &mut u64,
        pread_bytes: &mut u64,
    ) -> Result<(), String> {
        let mut total_bytes = 0usize;
        let mut packed = Vec::with_capacity(ranges.len());
        for &(offset, length) in ranges {
            if offset
                .checked_add(length as u64)
                .is_none_or(|end| end > pinned.stamp.bytes)
            {
                return Err("local index range exceeds its pinned length".to_string());
            }
            let dst_off = total_bytes;
            total_bytes = total_bytes
                .checked_add(length)
                .ok_or_else(|| "batch read length overflows".to_string())?;
            packed.push((offset, length, dst_off));
        }
        if packed.is_empty() {
            out.clear();
            return Ok(());
        }
        let mut buf = std::mem::take(out);
        buf.resize(total_bytes, 0);
        let job = Arc::new(BatchJob {
            file: Arc::clone(&pinned.file),
            stamp_bytes: pinned.stamp.bytes,
            ranges: packed,
            out: UnsafeCell::new(buf),
            next: AtomicUsize::new(0),
            done: AtomicUsize::new(0),
            failed: AtomicBool::new(false),
            pread_calls: AtomicU64::new(0),
            pread_bytes: AtomicU64::new(0),
            first_err: Mutex::new(None),
            done_mu: Mutex::new(false),
            done_cv: Condvar::new(),
        });
        {
            let (mu, cv) = &*self.shared;
            let mut q = mu.lock().expect("io pool lock poisoned");
            q.jobs.push_back(Arc::clone(&job));
            cv.notify_all();
        }
        // Calling thread also participates so progress is guaranteed under saturation.
        job.run_some();
        {
            let mut done = job.done_mu.lock().expect("batch job done lock poisoned");
            while !*done {
                done = job.done_cv.wait(done).expect("batch job condvar poisoned");
            }
        }
        *pread_calls = pread_calls
            .checked_add(job.pread_calls.load(Ordering::Relaxed))
            .ok_or_else(|| "pread call count overflows".to_string())?;
        *pread_bytes = pread_bytes
            .checked_add(job.pread_bytes.load(Ordering::Relaxed))
            .ok_or_else(|| "pread byte count overflows".to_string())?;
        // SAFETY: `done == ranges.len()` (Acquire/Release) ensures no worker accesses `job.out`.
        *out = unsafe { std::mem::take(&mut *job.out.get()) };
        if let Some(err) = job.first_err.lock().expect("batch job err lock").take() {
            return Err(err);
        }
        Ok(())
    }
}

impl Drop for IoPool {
    fn drop(&mut self) {
        {
            let (mu, cv) = &*self.shared;
            let mut q = mu.lock().expect("io pool lock poisoned");
            q.shutdown = true;
            cv.notify_all();
        }
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

struct EpochTableReader<'a> {
    epoch: &'a Epoch,
    registry_prefix: Option<Arc<Vec<u8>>>,
    io_pool: Option<&'a IoPool>,
    pread_calls: &'a mut u64,
    pread_bytes: &'a mut u64,
}

impl slot_references::TableRangeReader for EpochTableReader<'_> {
    fn cached_prefix(&self, name: &str) -> Option<&[u8]> {
        if name == KEYS {
            self.registry_prefix.as_deref().map(Vec::as_slice)
        } else {
            None
        }
    }

    fn read_into(
        &mut self,
        name: &str,
        offset: u64,
        length: usize,
        buf: &mut Vec<u8>,
    ) -> Result<(), String> {
        self.epoch
            .files
            .get(name)
            .ok_or_else(|| "requested table is not locally admitted".to_string())?
            .read_into(offset, length, buf, self.pread_calls, self.pread_bytes)
            .map_err(|e| e.to_string())
    }

    fn read_batch(
        &mut self,
        name: &str,
        ranges: &[(u64, usize)],
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        let pinned = self
            .epoch
            .files
            .get(name)
            .ok_or_else(|| "requested table is not locally admitted".to_string())?;
        if let Some(pool) = self.io_pool
            && ranges.len() >= PARALLEL_BATCH_MIN_RANGES
        {
            return pool.read_batch(pinned, ranges, out, self.pread_calls, self.pread_bytes);
        }
        let total = ranges
            .iter()
            .try_fold(0usize, |acc, &(_, len)| acc.checked_add(len))
            .ok_or_else(|| "batch read length overflows".to_string())?;
        out.clear();
        if out.capacity() < total {
            out.reserve(total);
        }
        let mut tmp = Vec::new();
        for &(offset, length) in ranges {
            pinned
                .read_into(offset, length, &mut tmp, self.pread_calls, self.pread_bytes)
                .map_err(|e| e.to_string())?;
            out.extend_from_slice(&tmp);
        }
        Ok(())
    }
}

pub struct Catalog {
    source_prefix: String,
    generation: String,
    epochs: RwLock<BTreeMap<u64, Arc<Epoch>>>,
    dynamic_mirror_root: Option<PathBuf>,
    prefix_cache: Option<RegistryPrefixCache>,
    io_pool: Option<IoPool>,
    use_mmap: bool,
}

impl Catalog {
    pub fn load(mirror_root: &Path, catalog_path: &Path) -> Result<Self> {
        Self::load_with_verification(mirror_root, catalog_path, StartupVerify::Sha256)
    }

    pub fn load_with_verification(
        mirror_root: &Path,
        catalog_path: &Path,
        verify: StartupVerify,
    ) -> Result<Self> {
        Self::load_with_options(
            mirror_root,
            catalog_path,
            CatalogOptions {
                verify,
                ..CatalogOptions::default()
            },
        )
    }

    pub fn load_with_options(
        mirror_root: &Path,
        catalog_path: &Path,
        options: CatalogOptions,
    ) -> Result<Self> {
        ensure!(
            fs::symlink_metadata(mirror_root)?.is_dir(),
            "mirror root must be a real directory"
        );
        let root = mirror_root.canonicalize()?;
        ensure!(
            !fs::symlink_metadata(catalog_path)?.file_type().is_symlink(),
            "catalog symlink is not allowed"
        );
        let mut raw = Vec::new();
        File::open(catalog_path)?
            .take(MAX_CATALOG_BYTES + 1)
            .read_to_end(&mut raw)?;
        ensure!(
            raw.len() as u64 <= MAX_CATALOG_BYTES,
            "catalog exceeds its byte bound"
        );
        let manifest: Manifest = serde_json::from_slice(&raw)?;
        ensure!(
            manifest.version == 1
                && !manifest.epochs.is_empty()
                && manifest.epochs.len() <= MAX_EPOCHS,
            "catalog version or epoch count is invalid"
        );
        let prefix_cache = (options.registry_prefix_cache_bytes > 0)
            .then(|| RegistryPrefixCache::new(options.registry_prefix_cache_bytes));
        let io_pool =
            (!options.use_mmap && options.io_threads > 0).then(|| IoPool::new(options.io_threads));
        let mut map = BTreeMap::new();
        for spec in manifest.epochs {
            let epoch = load_epoch(
                &root,
                spec,
                &manifest.source_prefix,
                &manifest.generation,
                options.verify,
                options.use_mmap,
            )?;
            ensure!(
                map.insert(epoch.epoch, Arc::new(epoch)).is_none(),
                "duplicate catalog epoch"
            );
        }
        Ok(Self {
            source_prefix: manifest.source_prefix,
            generation: manifest.generation,
            epochs: RwLock::new(map),
            dynamic_mirror_root: None,
            prefix_cache,
            io_pool,
            use_mmap: options.use_mmap,
        })
    }

    /// Zero-catalog mirror mode: scan `mirror_root` for `epoch-<N>` directories
    /// containing Compact V2 or Canonical V3 index/registry tables (plus optional
    /// `registry.mphf` and `BZSR01` `slot-refs.{index,zstd}`) and auto-discover newly
    /// added epochs on demand without any `catalog.json` or remote bucket ETags.
    pub fn load_from_mirror_dir(
        mirror_root: &Path,
        source_prefix: String,
        generation: String,
    ) -> Result<Self> {
        ensure!(
            fs::symlink_metadata(mirror_root)?.is_dir(),
            "mirror root must be a real directory"
        );
        ensure!(
            !source_prefix.is_empty() && !generation.is_empty(),
            "source_prefix and generation must be non-empty"
        );
        let root = mirror_root.canonicalize()?;
        let mut candidate_epochs = Vec::new();
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(rest) = name.strip_prefix("epoch-") else {
                continue;
            };
            let Ok(ep) = rest.parse::<u64>() else {
                continue;
            };
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                candidate_epochs.push(ep);
            }
        }
        candidate_epochs.sort_unstable();
        let mut map = BTreeMap::new();
        for ep in candidate_epochs {
            if map.len() >= MAX_EPOCHS {
                break;
            }
            match load_epoch_from_mirror_dir(&root, ep, &source_prefix, &generation, true) {
                Ok(Some(epoch)) => {
                    map.insert(ep, Arc::new(epoch));
                }
                Ok(None) => {}
                Err(err) => {
                    eprintln!("skipping incomplete mirror epoch-{ep}: {err:#}");
                }
            }
        }
        Ok(Self {
            source_prefix,
            generation,
            epochs: RwLock::new(map),
            dynamic_mirror_root: Some(root),
            prefix_cache: None,
            io_pool: None,
            use_mmap: true,
        })
    }

    pub fn epoch_count(&self) -> usize {
        self.epochs.read().map(|m| m.len()).unwrap_or(0)
    }

    /// Issue bounded `MADV_WILLNEED` for hot resolver metadata across loaded epochs (`I8`).
    pub fn prewarm_mmap(&self) -> u64 {
        self.prewarm_mmap_with_budget(None)
    }

    /// Issue `MADV_WILLNEED` for hot resolver metadata across loaded epochs (`I8`), and when
    /// `budget_bytes` is `Some(max_bytes)`, additionally fault `frame0.zstd` bodies first and
    /// then `registry.bin` tails (newest epochs first) up to `max_bytes` so random cold slots
    /// stay 100% RAM-resident with zero NVMe page faults while remaining OOM-safe at 1,100+ epochs.
    pub fn prewarm_mmap_with_budget(&self, budget_bytes: Option<u64>) -> u64 {
        const REGISTRY_HOT_PREFIX_BYTES: usize = 65_536 * 32;
        let mut epochs: Vec<_> = self
            .epochs
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        // Newest epochs first so a finite RAM budget always prioritizes the hottest recent epochs.
        epochs.sort_unstable_by(|a, b| b.epoch.cmp(&a.epoch));
        let mut total = 0u64;
        // Pass 1: Hot metadata & index tables across all epochs.
        for epoch in &epochs {
            for (name, file) in &epoch.files {
                let bytes = if name == KEYS {
                    file.prewarm_mmap_prefix(REGISTRY_HOT_PREFIX_BYTES)
                } else if name == MPHF {
                    0
                } else {
                    file.prewarm_mmap()
                };
                total = total.saturating_add(bytes as u64);
            }
            if let Some(f0) = &epoch.frame0 {
                match &f0.layout {
                    Frame0SidecarLayout::V3 => {
                        if let Ok(table_end) = frame0_v3_data_offset(f0.row_count) {
                            total = total.saturating_add(
                                f0.data.prewarm_mmap_prefix(table_end as usize) as u64,
                            );
                        }
                    }
                    Frame0SidecarLayout::V2 { data_start } => {
                        total = total.saturating_add(
                            f0.data.prewarm_mmap_prefix(*data_start as usize) as u64,
                        );
                    }
                    Frame0SidecarLayout::V1(idx) => {
                        total = total.saturating_add(idx.prewarm_mmap() as u64);
                    }
                }
            }
            if let Some(sr) = &epoch.slot_refs {
                total = total.saturating_add(sr.index.prewarm_mmap() as u64);
            }
        }

        // Pass 2 (optional RAM budget): fault `frame0.zstd` bodies first, then `registry.bin` tails.
        let Some(max_bytes) = budget_bytes else {
            return total;
        };
        for epoch in &epochs {
            if total >= max_bytes {
                return total;
            }
            if let Some(f0) = &epoch.frame0 {
                let start = match &f0.layout {
                    Frame0SidecarLayout::V3 => frame0_v3_data_offset(f0.row_count)
                        .ok()
                        .and_then(|v| usize::try_from(v).ok())
                        .unwrap_or(0),
                    Frame0SidecarLayout::V2 { data_start } => {
                        usize::try_from(*data_start).unwrap_or(0)
                    }
                    Frame0SidecarLayout::V1(_) => 0,
                };
                let rem = usize::try_from(max_bytes - total).unwrap_or(usize::MAX);
                let warmed = f0.data.prewarm_mmap_range(start, rem);
                total = total.saturating_add(warmed as u64);
            }
        }
        for epoch in &epochs {
            if total >= max_bytes {
                return total;
            }
            if let Some(keys) = epoch.files.get(KEYS) {
                let rem = usize::try_from(max_bytes - total).unwrap_or(usize::MAX);
                let warmed = keys.prewarm_mmap_range(REGISTRY_HOT_PREFIX_BYTES, rem);
                total = total.saturating_add(warmed as u64);
            }
        }
        total
    }

    /// Pin hot epoch files (newest epochs first, bounded by `budget_bytes`) into 2 MiB
    /// HugePage-backed anonymous read-only RAM (`MADV_HUGEPAGE` + best-effort `mlock`).
    /// Eliminates both `kswapd` page-cache eviction (0 major faults) and 4 KiB dTLB misses.
    /// Returns `(total_pinned_bytes, total_mlocked_bytes)`.
    pub fn pin_ram_with_budget(&self, budget_bytes: u64) -> (u64, u64) {
        let mut epochs: Vec<_> = self
            .epochs
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        epochs.sort_unstable_by(|a, b| b.epoch.cmp(&a.epoch));
        let mut total_pinned = 0u64;
        let mut total_locked = 0u64;
        let mut try_pin = |file: &PinnedFile| {
            let need = file.stamp.bytes;
            if need == 0 || total_pinned.saturating_add(need) > budget_bytes {
                return;
            }
            let (p, l) = file.pin_ram();
            total_pinned = total_pinned.saturating_add(p);
            total_locked = total_locked.saturating_add(l);
        };
        // Pass 1: Small index & hash tables across all loaded epochs.
        for epoch in &epochs {
            for (name, file) in &epoch.files {
                if name != KEYS && name != MPHF {
                    try_pin(file);
                }
            }
            if let Some(f0) = &epoch.frame0
                && let Frame0SidecarLayout::V1(idx) = &f0.layout
            {
                try_pin(idx);
            }
            if let Some(sr) = &epoch.slot_refs {
                try_pin(&sr.index);
            }
        }
        // Pass 2: Full `registry.bin` + `frame0.zstd` (newest epochs first).
        for epoch in &epochs {
            if let Some(keys) = epoch.files.get(KEYS) {
                try_pin(keys);
            }
            if let Some(f0) = &epoch.frame0 {
                try_pin(&f0.data);
            }
        }
        // Pass 3: Optional `registry.mphf` reverse tables if budget remains.
        for epoch in &epochs {
            if let Some(mphf) = epoch.files.get(MPHF) {
                try_pin(mphf);
            }
        }
        (total_pinned, total_locked)
    }

    /// True when the slot's epoch has its index, `frame0.zstd`, and resolution tables pinned
    /// in HugePage RAM (0 disk I/O guaranteed, safe for inline pure-RAM execution).
    #[inline]
    pub fn is_v3_slot_ram_pinned(&self, slot: u64) -> bool {
        let Ok(guard) = self.epochs.read() else {
            return false;
        };
        let Some(epoch) = guard.get(&(slot / SLOTS)) else {
            return false;
        };
        let Some(f0) = &epoch.frame0 else {
            return false;
        };
        if !f0.data.is_ram_pinned() {
            return false;
        }
        if !epoch
            .files
            .get(epoch.index_name)
            .is_some_and(PinnedFile::is_ram_pinned)
        {
            return false;
        }
        if !epoch.files.get(KEYS).is_some_and(PinnedFile::is_ram_pinned)
            || !epoch
                .files
                .get(HASHES)
                .is_some_and(PinnedFile::is_ram_pinned)
        {
            return false;
        }
        epoch.files.get(VOTES).is_none_or(PinnedFile::is_ram_pinned)
    }

    pub fn source_prefix(&self) -> &str {
        &self.source_prefix
    }
    pub fn generation(&self) -> &str {
        &self.generation
    }

    fn get_epoch(&self, epoch_num: u64) -> Result<Option<Arc<Epoch>>> {
        {
            let guard = self
                .epochs
                .read()
                .map_err(|_| anyhow!("catalog lock poisoned"))?;
            if let Some(ep) = guard.get(&epoch_num) {
                return Ok(Some(Arc::clone(ep)));
            }
        }
        let Some(root) = self.dynamic_mirror_root.as_deref() else {
            return Ok(None);
        };
        let Some(loaded) = load_epoch_from_mirror_dir(
            root,
            epoch_num,
            &self.source_prefix,
            &self.generation,
            self.use_mmap,
        )?
        else {
            return Ok(None);
        };
        let arc = Arc::new(loaded);
        let mut guard = self
            .epochs
            .write()
            .map_err(|_| anyhow!("catalog lock poisoned"))?;
        if let Some(existing) = guard.get(&epoch_num) {
            return Ok(Some(Arc::clone(existing)));
        }
        if guard.len() < MAX_EPOCHS {
            guard.insert(epoch_num, Arc::clone(&arc));
        }
        Ok(Some(arc))
    }

    pub fn has_epoch(&self, epoch: u64) -> bool {
        self.get_epoch(epoch).ok().flatten().is_some()
    }

    pub fn has_pubkey_index(&self, epoch: u64) -> bool {
        self.get_epoch(epoch)
            .ok()
            .flatten()
            .is_some_and(|ep| ep.pubkey_index.is_some())
    }

    /// Exact O(1) pubkey -> 1-based epoch registry ID lookup using `FileBackedKeyIndex`
    /// (`registry.mphf`) plus exact 32-byte key verification against `registry.bin` (0% FP/FN).
    pub fn lookup_pubkey_id(&self, epoch_num: u64, key: &[u8; 32]) -> Result<Option<u32>> {
        let Some(epoch) = self.get_epoch(epoch_num)? else {
            return Ok(None);
        };
        let Some(pubkey_index) = epoch.pubkey_index.as_ref() else {
            return Ok(None);
        };
        let Some(id) = pubkey_index.lookup(key)? else {
            return Ok(None);
        };
        let offset = u64::from(id - 1)
            .checked_mul(32)
            .context("registry verify offset overflows")?;
        let keys_file = epoch
            .files
            .get(KEYS)
            .context("pubkey registry table missing")?;
        if let Some(slice) = keys_file.slice(offset, 32)? {
            return Ok((slice == key).then_some(id));
        }
        if let Some(cache) = &self.prefix_cache
            && let Some(prefix) = cache.get(epoch_num)
            && let Some(end) = usize::try_from(offset).ok().and_then(|o| o.checked_add(32))
            && end <= prefix.len()
        {
            return Ok((&prefix[end - 32..end] == key).then_some(id));
        }
        let mut actual = [0u8; 32];
        keys_file.file.read_exact_at(&mut actual, offset)?;
        Ok((&actual == key).then_some(id))
    }

    /// Sparse stride lookup via zero-syscall `mmap` binary search (fallback: single <=13.3 KiB `pread`).
    pub fn pending(&self, slot: u64) -> Result<Option<PendingLocatorV1>> {
        let Some(epoch) = self.get_epoch(slot / SLOTS)? else {
            return Ok(None);
        };
        let Some(row) = epoch.index.find_by_slot(epoch.index_pinned()?, slot)? else {
            return Ok(None);
        };
        let pending = epoch.pending(&self.source_prefix, &self.generation, row)?;
        pending
            .validate_with_options(
                &self.source_prefix,
                &self.generation,
                slot,
                epoch.index.is_inline_signatures(),
            )
            .map_err(|e| anyhow!(e))?;
        Ok(Some(pending))
    }

    /// One pinned 32-byte read. No hot frame or signature data is read.
    pub fn archived_blockhash(&self, slot: u64) -> Result<Option<[u8; 32]>> {
        let Some(pending) = self.pending(slot)? else {
            return Ok(None);
        };
        let epoch = self
            .get_epoch(pending.epoch)?
            .context("catalog epoch missing")?;
        let id = u64::from(pending.hot.block_id)
            .checked_add(u64::from(epoch.hash_prefix))
            .context("block hash offset overflows")?;
        let file = epoch
            .files
            .get(HASHES)
            .context("block hash table missing")?;
        file.check()?;
        let byte_off = if let Some(hdr) = epoch.merged_blockhashes {
            let id_i32 = i32::try_from(id).context("block hash ID exceeds i32")?;
            hdr.byte_offset_for_id(id_i32, u64::from(epoch.index.row_count))
                .map_err(|e| anyhow!(e))?
        } else {
            id.checked_mul(32).context("block hash offset overflows")?
        };
        let out: [u8; 32] = if let Some(slice) = file.slice(byte_off, 32)? {
            slice.try_into().expect("checked hash width")
        } else {
            let (mut calls, mut bytes) = (0, 0);
            file.read(byte_off, 32, &mut calls, &mut bytes)?
                .try_into()
                .expect("checked hash width")
        };
        file.check()?;
        Ok(Some(out))
    }

    pub fn has_slot_refs(&self, slot: u64) -> bool {
        self.get_epoch(slot / SLOTS)
            .ok()
            .flatten()
            .is_some_and(|ep| ep.frame0.is_some() || ep.slot_refs.is_some())
    }

    pub fn has_frame0(&self, slot: u64) -> bool {
        self.get_epoch(slot / SLOTS)
            .ok()
            .flatten()
            .is_some_and(|ep| ep.frame0.is_some())
    }

    /// Zero-R2 read of V3 Frame 0 + archived `blockhash` & `previous_blockhash` from `mmap`ped
    /// `frame0.zstd` (`BZF003`/`BZF002`/`BZF001`) and `blockhash_registry.bin`.
    pub fn read_frame0_direct(&self, slot: u64) -> Result<Option<Frame0Read>> {
        let Some(epoch) = self.get_epoch(slot / SLOTS)? else {
            return Ok(None);
        };
        let Some(sidecar) = &epoch.frame0 else {
            return Ok(None);
        };
        let Some((prev_row, mut row)) = epoch
            .index
            .find_with_prev_by_slot(epoch.index_pinned()?, slot)?
        else {
            return Ok(None);
        };
        if let Some(header) = epoch.index.dense_v3_header()
            && header.frame0_v6()
        {
            let Some(v3_row) =
                HotIndex::read_dense_v3_row_raw(epoch.index_pinned()?, header, slot)?
            else {
                return Ok(None);
            };
            let parent_slot = prev_row.map_or_else(|| header.prev_last_slot(), |p| p.slot);
            let ctx = v3_row
                .to_v6_block_context(header, slot, parent_slot)
                .map_err(|e| anyhow!(e))?;
            let ordinal = usize::try_from(v3_row.block_id)?;
            let Some((f0, uncomp_len)) = sidecar.read_frame0_v6(ordinal, slot)? else {
                return Ok(None);
            };
            ensure!(
                f0.has_vote_lane() == v3_row.has_vote_lane_v4()
                    && f0.main_sig_total() == v3_row.signature_count,
                "BZSLOF3! v4 row disagrees with BZV3 v6 Frame 0 at slot {slot}"
            );
            let hashes_file = epoch
                .files
                .get(HASHES)
                .context("block hash table missing")?;
            let block_count = u64::from(epoch.index.row_count);
            let read_hash_id = |id: u32| -> Result<[u8; 32]> {
                let byte_off = if let Some(hdr) = epoch.merged_blockhashes {
                    let id_i32 = i32::try_from(id).context("blockhash ID exceeds i32")?;
                    hdr.byte_offset_for_id(id_i32, block_count)
                        .map_err(|e| anyhow!(e))?
                } else {
                    u64::from(id)
                        .checked_mul(32)
                        .context("block hash offset overflows")?
                };
                if let Some(slice) = hashes_file.slice(byte_off, 32)? {
                    Ok(slice.try_into().expect("checked 32B hash"))
                } else {
                    let (mut calls, mut bytes) = (0, 0);
                    Ok(hashes_file
                        .read(byte_off, 32, &mut calls, &mut bytes)?
                        .try_into()
                        .expect("checked 32B hash"))
                }
            };
            let blockhash = read_hash_id(ctx.blockhash_id)?;
            let previous_blockhash = if slot == 0 {
                [0u8; 32]
            } else {
                read_hash_id(ctx.previous_blockhash_id)?
            };
            let frames_len = v3_row.frames_len_for(header).map_err(|e| anyhow!(e))?;
            let inline_signatures_offset = v3_row
                .byte_offset(header)
                .checked_add(u64::from(frames_len))
                .context("v6 inline signatures offset overflow")?;
            let vote_sig_count = f0.vote_sig_total();
            return Ok(Some(Frame0Read {
                payload: Frame0Payload::V6 {
                    frame0: f0,
                    ctx,
                    f1a_len: v3_row.f1a_len,
                    f2_len: v3_row.f2_len,
                    f1b_len: v3_row.f1b_len,
                    f3_len: v3_row.f3_len,
                    c_len: v3_row.c_len,
                    vote_sig_count,
                    incomplete_metadata: v3_row.has_incomplete_metadata_for(header),
                },
                compressed_len: row.compressed_len,
                uncompressed_len: 0,
                frame0_compressed_len: v3_row.f0_len,
                frame0_uncompressed_len: uncomp_len,
                blockhash,
                previous_blockhash,
                first_signature_ordinal: 0,
                signature_count: v3_row.signature_count.saturating_add(vote_sig_count),
                inline_signatures_offset: Some(inline_signatures_offset),
                blocks_short_name: epoch.blocks_name == BLOCKS_V3,
                shard_id: v3_row.shard_id(header),
            }));
        }
        let v3_ctx = epoch.v3_frame0_context_for_slot(slot, prev_row)?;
        let shard_id = v3_ctx.and_then(|(_, _, sid, _)| sid);
        let ordinal = usize::try_from(row.block_id)?;
        let Some((f0, uncomp_len)) =
            sidecar.read_frame0(ordinal, slot, v3_ctx.map(|(ctx, _, _, _)| ctx))?
        else {
            return Ok(None);
        };
        if epoch.index.is_inline_signatures() {
            row.tx_count = f0.tx_count;
        }
        let sig_bytes = if epoch.index.is_inline_signatures() {
            u64::from(row.signature_count)
                .checked_mul(64)
                .context("V3 inline signature bytes overflow")?
        } else {
            0
        };
        let frames_123 = u64::from(f0.slot_stored_lens[0])
            .checked_add(u64::from(f0.slot_stored_lens[1]))
            .and_then(|n| n.checked_add(u64::from(f0.slot_stored_lens[2])))
            .and_then(|n| n.checked_add(sig_bytes))
            .context("V3 frame lengths overflow")?;
        ensure!(
            frames_123 < u64::from(row.compressed_len),
            "V3 frame lengths exceed compressed block length"
        );
        let frame0_compressed_len = u32::try_from(u64::from(row.compressed_len) - frames_123)?;
        if let Some((_, expected_f0_len, _, _)) = v3_ctx {
            ensure!(
                frame0_compressed_len == expected_f0_len,
                "BZSLOF3! f0_len {expected_f0_len} differs from derived {frame0_compressed_len}"
            );
        }

        let hashes_file = epoch
            .files
            .get(HASHES)
            .context("block hash table missing")?;
        let block_count = u64::from(epoch.index.row_count);
        let read_hash_id = |id: u32| -> Result<[u8; 32]> {
            let byte_off = if let Some(hdr) = epoch.merged_blockhashes {
                let id_i32 = i32::try_from(id).context("blockhash ID exceeds i32")?;
                hdr.byte_offset_for_id(id_i32, block_count)
                    .map_err(|e| anyhow!(e))?
            } else {
                u64::from(id)
                    .checked_mul(32)
                    .context("block hash offset overflows")?
            };
            if let Some(slice) = hashes_file.slice(byte_off, 32)? {
                Ok(slice.try_into().expect("checked 32B hash"))
            } else {
                let (mut calls, mut bytes) = (0, 0);
                Ok(hashes_file
                    .read(byte_off, 32, &mut calls, &mut bytes)?
                    .try_into()
                    .expect("checked 32B hash"))
            }
        };
        let blockhash = read_hash_id(f0.blockhash_id)?;
        let previous_blockhash = if slot == 0 {
            [0u8; 32]
        } else if f0.blockhash_id == 0 && f0.previous_blockhash_id == 0 {
            epoch
                .first_parent
                .map(|(_, h)| h)
                .context("missing first_parent tail hash")?
        } else {
            read_hash_id(f0.previous_blockhash_id)?
        };

        let inline_signatures_offset = if epoch.index.is_inline_signatures() {
            let frames_len = u64::from(row.compressed_len)
                .checked_sub(sig_bytes)
                .context("V3 inline signatures frames_len underflow")?;
            Some(
                row.compressed_offset
                    .checked_add(frames_len)
                    .context("V3 inline signatures offset overflow")?,
            )
        } else {
            None
        };

        Ok(Some(Frame0Read {
            payload: Frame0Payload::Legacy(f0),
            compressed_len: row.compressed_len,
            uncompressed_len: row.uncompressed_len,
            frame0_compressed_len,
            frame0_uncompressed_len: uncomp_len,
            blockhash,
            previous_blockhash,
            first_signature_ordinal: row.first_signature_ordinal,
            signature_count: row.signature_count,
            inline_signatures_offset,
            blocks_short_name: epoch.blocks_name == BLOCKS_V3,
            shard_id,
        }))
    }

    /// Resolve a slot directly from the epoch's `BZF002`/`BZF001` `frame0` sidecar (preferred on V3)
    /// or `BZSR01` `slot-refs` sidecar + `mmap` registries, returning a complete `SlotResolutionV1`.
    pub fn resolve_slot_direct(&self, slot: u64) -> Result<Option<Resolved>> {
        let Some(epoch) = self.get_epoch(slot / SLOTS)? else {
            return Ok(None);
        };
        if epoch.index.is_inline_signatures()
            || (epoch.frame0.is_none() && epoch.slot_refs.is_none())
        {
            return Ok(None);
        }
        let Some((prev_row, row)) = epoch
            .index
            .find_with_prev_by_slot(epoch.index_pinned()?, slot)?
        else {
            return Ok(None);
        };
        let pending = epoch.pending(&self.source_prefix, &self.generation, row)?;
        pending
            .validate_with_options(
                &self.source_prefix,
                &self.generation,
                slot,
                epoch.index.is_inline_signatures(),
            )
            .map_err(|e| anyhow!(e))?;
        let ordinal = usize::try_from(pending.hot.block_id)?;
        let refs = if let Some(sidecar) = &epoch.frame0 {
            let Some((f0, _)) = sidecar.read_frame0(ordinal, slot, None)? else {
                return Ok(None);
            };
            let total_pubkey_ids = f0.block_pubkey_ids.len() + f0.reward_only_pubkey_ids.len();
            if total_pubkey_ids > MAX_FAMILY_IDS || f0.tx_count as usize > MAX_TRANSACTIONS {
                return Ok(None);
            }
            slot_references::collect_v3_frame0_only(&f0, &row, None)
                .map_err(|e| anyhow!("collect_v3_frame0_only slot {slot}: {e}"))?
        } else if let Some(sidecar) = &epoch.slot_refs {
            let Some(refs) = sidecar.read_references(ordinal, slot)? else {
                return Ok(None);
            };
            refs
        } else {
            return Ok(None);
        };
        epoch
            .resolve_with_refs(
                &self.source_prefix,
                &self.generation,
                pending,
                prev_row,
                row,
                &refs,
                self.prefix_cache.as_ref(),
                self.io_pool.as_ref(),
            )
            .map(Some)
    }

    /// Resolve a V3 slot directly into packed `BZV3RES1` (v3/v4/v5) or `BZV3RES2` (v4/v6)
    /// from `mmap`ped `frame0.zstd`.
    pub fn resolve_v3_slot_direct(&self, slot: u64) -> Result<Option<ResolvedV3>> {
        self.resolve_v3_slot_direct_with_options(slot, true, true)
    }

    pub fn resolve_v3_slot_direct_with_options(
        &self,
        slot: u64,
        include_votes: bool,
        include_rewards: bool,
    ) -> Result<Option<ResolvedV3>> {
        self.resolve_v3_slot_direct_with_options_ex(slot, include_votes, include_rewards, false)
    }

    /// Single-buffer zero-copy `BZV3RES2` wire encoder for `GET /v1/block/{slot}`:
    /// - Reuses thread-local `ArchiveV3Frame0V6` scratch (0 per-request `Vec<u32>` allocations),
    /// - Pre-validates sorted pubkey ID bounds ONCE per slice (eliminating 9,000 per-key branches),
    /// - Uses x86_64 `_mm_prefetch(_MM_HINT_T0)` at `idx + 8` and `idx + 16` into `registry.bin`,
    /// - Writes `[pubkeys][blockhashes][vote_hashes]` straight into the final wire `Vec<u8>`
    ///   without intermediate `Vec<[u8; 32]>` allocations, memcpys, or `kernel_init_pages`.
    pub fn resolve_v3_slot_direct_wire_ex(
        &self,
        slot: u64,
        include_votes: bool,
        include_rewards: bool,
        consensus_only: bool,
    ) -> Result<Option<ResolvedV3Wire>> {
        self.resolve_v3_slot_direct_wire_with_prefix(
            slot,
            include_votes,
            include_rewards,
            consensus_only,
            0,
        )
    }

    pub fn resolve_v3_slot_direct_wire_with_prefix(
        &self,
        slot: u64,
        include_votes: bool,
        include_rewards: bool,
        consensus_only: bool,
        prefix_limit: u32,
    ) -> Result<Option<ResolvedV3Wire>> {
        thread_local! {
            static TLS_V6_F0: RefCell<ArchiveV3Frame0V6> = RefCell::new(ArchiveV3Frame0V6::default());
        }
        let Some(epoch) = self.get_epoch(slot / SLOTS)? else {
            return Ok(None);
        };
        let Some(sidecar) = &epoch.frame0 else {
            return Ok(None);
        };
        let Some(header) = epoch.index.dense_v3_header() else {
            let Some(resolved) = self.resolve_v3_slot_direct_with_options_ex(
                slot,
                include_votes,
                include_rewards,
                consensus_only,
            )?
            else {
                return Ok(None);
            };
            let locator_bytes = resolved
                .resolution
                .locator()
                .wincode_bytes()
                .map_err(|e| anyhow!(e))?;
            let body = match &resolved.resolution {
                AnyV3SlotResolution::V1(r) => r
                    .encode_with_locator_bytes(&locator_bytes)
                    .map_err(|e| anyhow!(e))?,
                AnyV3SlotResolution::V2(r) => r
                    .encode_with_locator_bytes(&locator_bytes)
                    .map_err(|e| anyhow!(e))?,
            };
            return Ok(Some(ResolvedV3Wire {
                body,
                locator_bytes,
                pread_calls: resolved.pread_calls,
                pread_bytes: resolved.pread_bytes,
                prefix_limit: 0,
            }));
        };
        if !header.frame0_v6() {
            let Some(resolved) = self.resolve_v3_slot_direct_with_options_ex(
                slot,
                include_votes,
                include_rewards,
                consensus_only,
            )?
            else {
                return Ok(None);
            };
            let locator_bytes = resolved
                .resolution
                .locator()
                .wincode_bytes()
                .map_err(|e| anyhow!(e))?;
            let body = match &resolved.resolution {
                AnyV3SlotResolution::V1(r) => r
                    .encode_with_locator_bytes(&locator_bytes)
                    .map_err(|e| anyhow!(e))?,
                AnyV3SlotResolution::V2(r) => r
                    .encode_with_locator_bytes(&locator_bytes)
                    .map_err(|e| anyhow!(e))?,
            };
            return Ok(Some(ResolvedV3Wire {
                body,
                locator_bytes,
                pread_calls: resolved.pread_calls,
                pread_bytes: resolved.pread_bytes,
                prefix_limit: 0,
            }));
        }
        let Some((prev_row, mut row)) = epoch
            .index
            .find_with_prev_by_slot(epoch.index_pinned()?, slot)?
        else {
            return Ok(None);
        };
        let Some(v3_row) = HotIndex::read_dense_v3_row_raw(epoch.index_pinned()?, header, slot)?
        else {
            return Ok(None);
        };
        let parent_slot = prev_row.map_or_else(|| header.prev_last_slot(), |p| p.slot);
        let ctx = v3_row
            .to_v6_block_context(header, slot, parent_slot)
            .map_err(|e| anyhow!(e))?;
        let ordinal = usize::try_from(v3_row.block_id)?;

        TLS_V6_F0.with(|cell| {
            let mut f0 = cell.borrow_mut();
            let Some(_) = sidecar.read_frame0_v6_into(ordinal, slot, &mut f0)? else {
                return Ok(None);
            };
            ensure!(
                f0.has_vote_lane() == v3_row.has_vote_lane_v4()
                    && f0.main_sig_total() == v3_row.signature_count,
                "BZSLOF3! v4 row disagrees with BZV3 v6 Frame 0 at slot {slot}"
            );
            let eff_include_votes = include_votes && f0.has_vote_lane();
            let eff_include_rewards = !consensus_only && include_rewards;
            let eff_include_vote_pubkeys = !consensus_only
                && (eff_include_votes
                    || (eff_include_rewards
                        && f0.has_vote_lane()
                        && v3_row.rewards_kind != SLOT_INDEX_V3_REWARDS_NONE
                        && !f0.vote_only_pubkey_ids.is_empty()));
            let eff_prefix_limit = if consensus_only { 0 } else { prefix_limit };
            fn cold_slice(ids: &[u32], limit: u32) -> &[u32] {
                if limit == 0 {
                    ids
                } else {
                    let split = ids.partition_point(|&id| id <= limit);
                    &ids[split..]
                }
            }
            let main_cold = if consensus_only {
                &[][..]
            } else {
                cold_slice(&f0.main_pubkey_ids, eff_prefix_limit)
            };
            let vote_cold = if eff_include_vote_pubkeys {
                cold_slice(&f0.vote_only_pubkey_ids, eff_prefix_limit)
            } else {
                &[][..]
            };
            let rew_cold = if eff_include_rewards {
                cold_slice(&f0.reward_only_pubkey_ids, eff_prefix_limit)
            } else {
                &[][..]
            };
            let total_pubkey_ids = main_cold.len() + vote_cold.len() + rew_cold.len();
            if total_pubkey_ids > MAX_FAMILY_IDS
                || f0.total_tx_count() as usize > MAX_TRANSACTIONS
                || total_pubkey_ids
                    .saturating_mul(32)
                    .saturating_add(1024 * 1024)
                    > MAX_RESOLUTION_BYTES
            {
                return Ok(None);
            }
            row.tx_count = f0.total_tx_count();
            let shard_id = v3_row.shard_id(header);
            let pending =
                epoch.pending_for_shard(&self.source_prefix, &self.generation, row, shard_id)?;
            pending
                .validate_with_options(&self.source_prefix, &self.generation, slot, true)
                .map_err(|e| anyhow!(e))?;

            epoch.check_files_throttled()?;
            let mut pread_calls = 0u64;
            let mut pread_bytes = 0u64;

            let hashes_file = epoch
                .files
                .get(HASHES)
                .context("block hash table missing")?;
            let block_count = u64::from(epoch.index.row_count);
            let read_bh = |id: i32, calls: &mut u64, bytes: &mut u64| -> Result<[u8; 32]> {
                let byte_off = if let Some(hdr) = epoch.merged_blockhashes {
                    hdr.byte_offset_for_id(id, block_count)
                        .map_err(|e| anyhow!(e))?
                } else {
                    u64::try_from(id)
                        .context("negative blockhash ID without merged BZBHR001")?
                        .checked_mul(32)
                        .context("blockhash offset overflow")?
                };
                if let Some(slice) = hashes_file.slice(byte_off, 32)? {
                    *bytes += 32;
                    Ok(slice.try_into().expect("checked 32B blockhash"))
                } else {
                    let rec = hashes_file.read(byte_off, 32, calls, bytes)?;
                    Ok(rec.try_into().expect("checked 32B blockhash"))
                }
            };
            let blockhash = read_bh(
                i32::try_from(ctx.blockhash_id)?,
                &mut pread_calls,
                &mut pread_bytes,
            )?;
            let previous_blockhash = if slot == 0 {
                [0u8; 32]
            } else {
                read_bh(
                    i32::try_from(ctx.previous_blockhash_id)?,
                    &mut pread_calls,
                    &mut pread_bytes,
                )?
            };
            if ordinal == 0
                && let Some((_, expected)) = epoch.first_parent
            {
                ensure!(
                    previous_blockhash == expected,
                    "v6 first parent hash differs from pinned predecessor tail"
                );
            }

            let locator = LocatorV1 {
                version: 1,
                source_prefix: self.source_prefix.clone(),
                generation: self.generation.clone(),
                epoch: epoch.epoch,
                hot: pending.hot,
                parent_slot,
                blockhash,
                previous_blockhash,
                message_schema: epoch.message_schema,
                metadata_schema: epoch.metadata_schema,
                blocks: pending.blocks,
                signatures: pending.signatures,
            };
            let locator_bytes = locator.wincode_bytes().map_err(|e| anyhow!(e))?;
            let refs_sha256 =
                blockzilla_get_block::v3_resolution::compute_v6_refs_sha256_from_frame0_with_prefix(
                    &f0,
                    &ctx,
                    eff_include_votes,
                    eff_include_vote_pubkeys,
                    eff_include_rewards,
                    consensus_only,
                    eff_prefix_limit,
                );
            let bh_count = if consensus_only {
                0
            } else {
                f0.block_blockhash_ids.len()
            };
            let vh_count = if eff_include_votes {
                f0.count_vote_hashes()
            } else {
                0
            };

            let mut out = Vec::new();
            let expected_total = V3SlotResolutionV2::write_wire_header_into(
                &mut out,
                &locator_bytes,
                locator.hot.compressed_len,
                v3_row.f0_len,
                v3_row.f1a_len,
                v3_row.f2_len,
                v3_row.f1b_len,
                v3_row.f3_len,
                v3_row.c_len,
                v3_row.signature_count,
                f0.vote_sig_total(),
                v3_row.rewards_kind,
                v3_row.row_flags,
                shard_id,
                epoch.blocks_name == BLOCKS_V3,
                eff_include_votes,
                eff_include_vote_pubkeys,
                eff_include_rewards,
                consensus_only,
                ctx.block_time,
                ctx.block_height,
                &refs_sha256,
                total_pubkey_ids,
                bh_count,
                vh_count,
            )
            .map_err(|e| anyhow!(e))?;

            // 1. Pubkeys straight into `out` (zero intermediate Vec + O(1) bounds check + `_mm_prefetch`!).
            out.extend_from_slice(&(total_pubkey_ids as u32).to_le_bytes());
            if !consensus_only && total_pubkey_ids > 0 {
                let keys_file = epoch
                    .files
                    .get(KEYS)
                    .context("pubkey registry table missing")?;
                let id_slices: [&[u32]; 3] = [main_cold, vote_cold, rew_cold];
                if let Some(keys_slice) = keys_file.as_slice() {
                    let key_len = keys_slice.len();
                    let keys_ptr = keys_slice.as_ptr();
                    for ids in id_slices {
                        let n = ids.len();
                        if n == 0 {
                            continue;
                        }
                        // `decode_v6_frame0_into` guarantees `ids` is strictly ascending.
                        let first = ids[0];
                        let last = ids[n - 1];
                        ensure!(first >= 1, "v6 pubkey ID zero");
                        let max_end = (last as usize)
                            .checked_mul(32)
                            .filter(|&e| e <= key_len)
                            .ok_or_else(|| anyhow!("v6 pubkey ID {last} exceeds registry.bin"))?;
                        let _ = max_end;
                        let write_bytes = n * 32;
                        let old_len = out.len();
                        debug_assert!(out.capacity() >= old_len + write_bytes);
                        // SAFETY: `out` was pre-reserved for `expected_total`; every `id` satisfies
                        // `1 <= id <= last` and `last * 32 <= key_len`.
                        unsafe {
                            let mut dst = out.as_mut_ptr().add(old_len);
                            for idx in 0..n {
                                #[cfg(target_arch = "x86_64")]
                                {
                                    if idx + 8 < n {
                                        let a8 = (*ids.get_unchecked(idx + 8) as usize - 1) * 32;
                                        core::arch::x86_64::_mm_prefetch(
                                            keys_ptr.add(a8) as *const i8,
                                            core::arch::x86_64::_MM_HINT_T0,
                                        );
                                    }
                                    if idx + 16 < n {
                                        let a16 = (*ids.get_unchecked(idx + 16) as usize - 1) * 32;
                                        core::arch::x86_64::_mm_prefetch(
                                            keys_ptr.add(a16) as *const i8,
                                            core::arch::x86_64::_MM_HINT_T0,
                                        );
                                    }
                                }
                                let id = *ids.get_unchecked(idx) as usize;
                                core::ptr::copy_nonoverlapping(
                                    keys_ptr.add((id - 1) * 32),
                                    dst,
                                    32,
                                );
                                dst = dst.add(32);
                            }
                            out.set_len(old_len + write_bytes);
                        }
                        pread_bytes += write_bytes as u64;
                    }
                } else {
                    for ids in id_slices {
                        for &id in ids {
                            let off = u64::from(id)
                                .checked_sub(1)
                                .and_then(|n| n.checked_mul(32))
                                .context("v6 pubkey ID zero or overflow")?;
                            let rec =
                                keys_file.read(off, 32, &mut pread_calls, &mut pread_bytes)?;
                            out.extend_from_slice(&rec);
                        }
                    }
                }
            }

            // 2. Blockhashes straight into `out`.
            out.extend_from_slice(&(bh_count as u32).to_le_bytes());
            if !consensus_only {
                for &id in &f0.block_blockhash_ids {
                    let bh = read_bh(id, &mut pread_calls, &mut pread_bytes)?;
                    out.extend_from_slice(&bh);
                }
            }

            // 3. Vote hashes straight into `out` (0 reads when `!eff_include_votes`).
            out.extend_from_slice(&(vh_count as u32).to_le_bytes());
            if eff_include_votes && !f0.block_vote_refs.is_empty() {
                let votes_file = epoch
                    .files
                    .get(VOTES)
                    .context("vote_hash_registry.bin missing for v6 vote lane")?;
                let vh = epoch
                    .vote_hash_v2
                    .context("v6 requires BZVHR002 vote_hash_registry.bin")?;
                let row_len = usize::from(vh.row_len);
                for vref in &f0.block_vote_refs {
                    let off = vh
                        .byte_offset_for_block(vref.block_id)
                        .map_err(|e| anyhow!(e))?;
                    let (bank, bid) = if let Some(raw) = votes_file.slice(off, row_len)? {
                        pread_bytes += row_len as u64;
                        decode_vote_hash_row_v2(raw, vh.row_len).map_err(|e| anyhow!(e))?
                    } else {
                        let raw =
                            votes_file.read(off, row_len, &mut pread_calls, &mut pread_bytes)?;
                        decode_vote_hash_row_v2(&raw, vh.row_len).map_err(|e| anyhow!(e))?
                    };
                    if (vref.presence_mask & 1) != 0 {
                        out.extend_from_slice(
                            &bank.context("v6 BZVHR002 missing bank_hash referenced by Frame 0")?,
                        );
                    }
                    if (vref.presence_mask & 2) != 0 {
                        out.extend_from_slice(
                            &bid.context(
                                "v6 BZVHR002 missing block_id_hash referenced by Frame 0",
                            )?,
                        );
                    }
                }
            }

            ensure!(
                out.len() == expected_total,
                "BZV3RES2 direct wire length {} != expected {expected_total}",
                out.len()
            );
            Ok(Some(ResolvedV3Wire {
                body: out,
                locator_bytes,
                pread_calls,
                pread_bytes,
                prefix_limit: eff_prefix_limit,
            }))
        })
    }

    /// Resolve `1..=64` consecutive slots within a single `BZV3 v6` epoch and `blocks-NNN.zstd`
    /// shard into a single `BZR2` batch wire payload so the Worker can serve `/v3/range/:start/:count.bin`
    /// using 1 `bz-2` RTT + 1 contiguous R2 range GET!
    pub fn resolve_v3_slot_range_wire(
        &self,
        start_slot: u64,
        count: u32,
        include_votes: bool,
        include_rewards: bool,
        consensus_only: bool,
        prefix_limit: u32,
    ) -> Result<Option<crate::ResolvedV3RangeWire>> {
        use blockzilla_get_block::v3_resolution::{
            V3_RANGE_MAX_COUNT, V3_RANGE_MAX_R2_BYTES, V3_RANGE_MAX_RES_BYTES,
            V3_RANGE_RESOLUTION_MAGIC,
        };
        let count = count.clamp(1, V3_RANGE_MAX_COUNT);
        let epoch_num = start_slot / SLOTS;
        let Some(epoch) = self.get_epoch(epoch_num)? else {
            return Ok(None);
        };
        if epoch.frame0.is_none() {
            return Ok(None);
        }
        let Some(header) = epoch.index.dense_v3_header() else {
            return Ok(None);
        };
        if !header.frame0_v6() {
            return Ok(None);
        }
        let epoch_end_slot = (epoch_num + 1).saturating_mul(SLOTS);
        let end_slot = start_slot
            .saturating_add(u64::from(count))
            .min(epoch_end_slot);

        let mut out = Vec::with_capacity(64 * 1024);
        out.extend_from_slice(V3_RANGE_RESOLUTION_MAGIC);
        out.extend_from_slice(&0u64.to_le_bytes()); // backpatched next_slot
        out.extend_from_slice(&0u32.to_le_bytes()); // backpatched entry_count

        let mut next_slot = start_slot;
        let mut entry_count = 0u32;
        let mut first_shard: Option<Option<u16>> = None;
        let mut span_start: Option<u64> = None;
        let mut total_calls = 0u64;
        let mut total_bytes = 0u64;
        let eff_prefix = if consensus_only { 0 } else { prefix_limit };

        let index_pinned = epoch.index_pinned()?;
        for slot in start_slot..end_slot {
            let Some(v3_row) = HotIndex::read_dense_v3_row_raw(index_pinned, header, slot)? else {
                // Skipped slot — advances `next_slot` without adding an entry.
                next_slot = slot + 1;
                continue;
            };
            let shard_id = v3_row.shard_id(header);
            if let Some(expected_shard) = first_shard
                && expected_shard != shard_id
            {
                // Crossed a `blocks-NNN.zstd` shard boundary — stop cleanly so R2 stays 1 GET.
                next_slot = slot;
                break;
            }
            let slot_off = v3_row.byte_offset(header);
            let slot_len = u64::from(v3_row.compressed_len_for(header).map_err(|e| anyhow!(e))?);
            let slot_end = slot_off.saturating_add(slot_len);
            if let Some(s) = span_start
                && slot_end.saturating_sub(s) > V3_RANGE_MAX_R2_BYTES
                && entry_count > 0
            {
                next_slot = slot;
                break;
            }
            let Some(wire) = self.resolve_v3_slot_direct_wire_with_prefix(
                slot,
                include_votes,
                include_rewards,
                consensus_only,
                eff_prefix,
            )?
            else {
                // Oversized sentinel slot: stop before it if we already have entries, else skip.
                if entry_count > 0 {
                    next_slot = slot;
                    break;
                }
                return Ok(None);
            };
            if out.len() + 12 + wire.body.len() > V3_RANGE_MAX_RES_BYTES && entry_count > 0 {
                next_slot = slot;
                break;
            }
            if first_shard.is_none() {
                first_shard = Some(shard_id);
                span_start = Some(slot_off);
            }
            out.extend_from_slice(&slot.to_le_bytes());
            out.extend_from_slice(&(wire.body.len() as u32).to_le_bytes());
            out.extend_from_slice(&wire.body);
            entry_count += 1;
            next_slot = slot + 1;
            total_calls += wire.pread_calls;
            total_bytes += wire.pread_bytes;
        }
        out[8..16].copy_from_slice(&next_slot.to_le_bytes());
        out[16..20].copy_from_slice(&entry_count.to_le_bytes());
        Ok(Some(crate::ResolvedV3RangeWire {
            body: out,
            next_slot,
            entry_count,
            pread_calls: total_calls,
            pread_bytes: total_bytes,
            prefix_limit: eff_prefix,
        }))
    }

    pub fn resolve_v3_slot_direct_with_options_ex(
        &self,
        slot: u64,
        include_votes: bool,
        include_rewards: bool,
        consensus_only: bool,
    ) -> Result<Option<ResolvedV3>> {
        let Some(epoch) = self.get_epoch(slot / SLOTS)? else {
            return Ok(None);
        };
        let Some(sidecar) = &epoch.frame0 else {
            return Ok(None);
        };
        let Some((prev_row, mut row)) = epoch
            .index
            .find_with_prev_by_slot(epoch.index_pinned()?, slot)?
        else {
            return Ok(None);
        };
        if let Some(header) = epoch.index.dense_v3_header()
            && header.frame0_v6()
        {
            let Some(v3_row) =
                HotIndex::read_dense_v3_row_raw(epoch.index_pinned()?, header, slot)?
            else {
                return Ok(None);
            };
            let parent_slot = prev_row.map_or_else(|| header.prev_last_slot(), |p| p.slot);
            let ctx = v3_row
                .to_v6_block_context(header, slot, parent_slot)
                .map_err(|e| anyhow!(e))?;
            let ordinal = usize::try_from(v3_row.block_id)?;
            let Some((f0, _)) = sidecar.read_frame0_v6(ordinal, slot)? else {
                return Ok(None);
            };
            ensure!(
                f0.has_vote_lane() == v3_row.has_vote_lane_v4()
                    && f0.main_sig_total() == v3_row.signature_count,
                "BZSLOF3! v4 row disagrees with BZV3 v6 Frame 0 at slot {slot}"
            );
            let eff_include_votes = include_votes && f0.has_vote_lane();
            let eff_include_rewards = !consensus_only && include_rewards;
            // On TowerBFT blocks with rewards, a leader's fee reward recipient can live in `[7b]`
            // (`vote_only_pubkey_ids`). Include `[7b]` pubkeys when `rewards=true` even if
            // `votes=false` (while still skipping Frame C, vote sigs, and vote_hash_registry.bin!).
            let eff_include_vote_pubkeys = !consensus_only
                && (eff_include_votes
                    || (eff_include_rewards
                        && f0.has_vote_lane()
                        && v3_row.rewards_kind != SLOT_INDEX_V3_REWARDS_NONE
                        && !f0.vote_only_pubkey_ids.is_empty()));
            let total_pubkey_ids = if consensus_only {
                0
            } else {
                f0.main_pubkey_ids.len()
                    + if eff_include_vote_pubkeys {
                        f0.vote_only_pubkey_ids.len()
                    } else {
                        0
                    }
                    + if eff_include_rewards {
                        f0.reward_only_pubkey_ids.len()
                    } else {
                        0
                    }
            };
            if total_pubkey_ids > MAX_FAMILY_IDS
                || f0.total_tx_count() as usize > MAX_TRANSACTIONS
                || total_pubkey_ids
                    .saturating_mul(32)
                    .saturating_add(1024 * 1024)
                    > MAX_RESOLUTION_BYTES
            {
                return Ok(None);
            }
            row.tx_count = f0.total_tx_count();
            let shard_id = v3_row.shard_id(header);
            let pending =
                epoch.pending_for_shard(&self.source_prefix, &self.generation, row, shard_id)?;
            pending
                .validate_with_options(&self.source_prefix, &self.generation, slot, true)
                .map_err(|e| anyhow!(e))?;

            epoch.check_files_throttled()?;
            let mut pread_calls = 0u64;
            let mut pread_bytes = 0u64;

            // Gather flat pubkeys in exact BZV3 v6 local-ID order: [7a][7b?][7c?] (0 reads on `consensus_only`!).
            let mut pubkeys: Vec<[u8; 32]> = Vec::with_capacity(total_pubkey_ids);
            if !consensus_only && total_pubkey_ids > 0 {
                let keys_file = epoch
                    .files
                    .get(KEYS)
                    .context("pubkey registry table missing")?;
                let id_slices: [&[u32]; 3] = [
                    &f0.main_pubkey_ids,
                    if eff_include_vote_pubkeys {
                        &f0.vote_only_pubkey_ids
                    } else {
                        &[]
                    },
                    if eff_include_rewards {
                        &f0.reward_only_pubkey_ids
                    } else {
                        &[]
                    },
                ];
                if let Some(keys_slice) = keys_file.as_slice() {
                    for ids in id_slices {
                        for &id in ids {
                            let off = usize::try_from(id)?
                                .checked_sub(1)
                                .and_then(|n| n.checked_mul(32))
                                .context("v6 pubkey ID zero or overflow")?;
                            let rec = keys_slice
                                .get(off..off + 32)
                                .ok_or_else(|| anyhow!("v6 pubkey ID {id} exceeds registry.bin"))?;
                            pubkeys.push(rec.try_into().unwrap());
                            pread_bytes += 32;
                        }
                    }
                } else {
                    for ids in id_slices {
                        for &id in ids {
                            let off = u64::from(id)
                                .checked_sub(1)
                                .and_then(|n| n.checked_mul(32))
                                .context("v6 pubkey ID zero or overflow")?;
                            let rec =
                                keys_file.read(off, 32, &mut pread_calls, &mut pread_bytes)?;
                            pubkeys.push(rec.try_into().expect("checked 32B pubkey"));
                        }
                    }
                }
            }

            // Gather blockhash, previous_blockhash, and flat blockhashes (skipped on `consensus_only`).
            let hashes_file = epoch
                .files
                .get(HASHES)
                .context("block hash table missing")?;
            let block_count = u64::from(epoch.index.row_count);
            let read_bh = |id: i32, calls: &mut u64, bytes: &mut u64| -> Result<[u8; 32]> {
                let byte_off = if let Some(hdr) = epoch.merged_blockhashes {
                    hdr.byte_offset_for_id(id, block_count)
                        .map_err(|e| anyhow!(e))?
                } else {
                    u64::try_from(id)
                        .context("negative blockhash ID without merged BZBHR001")?
                        .checked_mul(32)
                        .context("blockhash offset overflow")?
                };
                if let Some(slice) = hashes_file.slice(byte_off, 32)? {
                    *bytes += 32;
                    Ok(slice.try_into().expect("checked 32B blockhash"))
                } else {
                    let rec = hashes_file.read(byte_off, 32, calls, bytes)?;
                    Ok(rec.try_into().expect("checked 32B blockhash"))
                }
            };
            let blockhash = read_bh(
                i32::try_from(ctx.blockhash_id)?,
                &mut pread_calls,
                &mut pread_bytes,
            )?;
            let previous_blockhash = if slot == 0 {
                [0u8; 32]
            } else {
                read_bh(
                    i32::try_from(ctx.previous_blockhash_id)?,
                    &mut pread_calls,
                    &mut pread_bytes,
                )?
            };
            if ordinal == 0
                && let Some((_, expected)) = epoch.first_parent
            {
                ensure!(
                    previous_blockhash == expected,
                    "v6 first parent hash differs from pinned predecessor tail"
                );
            }
            let mut blockhashes = Vec::new();
            if !consensus_only {
                blockhashes.reserve(f0.block_blockhash_ids.len());
                for &id in &f0.block_blockhash_ids {
                    blockhashes.push(read_bh(id, &mut pread_calls, &mut pread_bytes)?);
                }
            }

            // Gather flat vote hashes ONLY when `eff_include_votes` is true (0 reads on `votes=false`!).
            let mut vote_hashes = Vec::new();
            if eff_include_votes && !f0.block_vote_refs.is_empty() {
                let votes_file = epoch
                    .files
                    .get(VOTES)
                    .context("vote_hash_registry.bin missing for v6 vote lane")?;
                let vh = epoch
                    .vote_hash_v2
                    .context("v6 requires BZVHR002 vote_hash_registry.bin")?;
                let row_len = usize::from(vh.row_len);
                vote_hashes.reserve(f0.count_vote_hashes());
                for vref in &f0.block_vote_refs {
                    let off = vh
                        .byte_offset_for_block(vref.block_id)
                        .map_err(|e| anyhow!(e))?;
                    let (bank, bid) = if let Some(raw) = votes_file.slice(off, row_len)? {
                        pread_bytes += row_len as u64;
                        decode_vote_hash_row_v2(raw, vh.row_len).map_err(|e| anyhow!(e))?
                    } else {
                        let raw =
                            votes_file.read(off, row_len, &mut pread_calls, &mut pread_bytes)?;
                        decode_vote_hash_row_v2(&raw, vh.row_len).map_err(|e| anyhow!(e))?
                    };
                    if (vref.presence_mask & 1) != 0 {
                        vote_hashes.push(
                            bank.context("v6 BZVHR002 missing bank_hash referenced by Frame 0")?,
                        );
                    }
                    if (vref.presence_mask & 2) != 0 {
                        vote_hashes.push(
                            bid.context("v6 BZVHR002 missing block_id_hash referenced by Frame 0")?,
                        );
                    }
                }
            }

            let locator = LocatorV1 {
                version: 1,
                source_prefix: self.source_prefix.clone(),
                generation: self.generation.clone(),
                epoch: epoch.epoch,
                hot: pending.hot,
                parent_slot,
                blockhash,
                previous_blockhash,
                message_schema: epoch.message_schema,
                metadata_schema: epoch.metadata_schema,
                blocks: pending.blocks,
                signatures: pending.signatures,
            };
            let refs_sha256 = compute_v6_refs_sha256_from_frame0_ex(
                &f0,
                &ctx,
                eff_include_votes,
                eff_include_vote_pubkeys,
                eff_include_rewards,
                consensus_only,
            );
            let v3_res_v2 = V3SlotResolutionV2 {
                locator,
                f0_len: v3_row.f0_len,
                f1a_len: v3_row.f1a_len,
                f2_len: v3_row.f2_len,
                f1b_len: v3_row.f1b_len,
                f3_len: v3_row.f3_len,
                c_len: v3_row.c_len,
                rewards_kind: v3_row.rewards_kind,
                row_flags: v3_row.row_flags,
                main_sig_units: v3_row.signature_count,
                vote_sig_count: f0.vote_sig_total(),
                shard_id,
                blocks_short_name: epoch.blocks_name == BLOCKS_V3,
                include_votes: eff_include_votes,
                include_vote_pubkeys: eff_include_vote_pubkeys,
                include_rewards: eff_include_rewards,
                consensus_only,
                block_time: ctx.block_time,
                block_height: ctx.block_height,
                refs_sha256,
                pubkeys,
                blockhashes,
                vote_hashes,
            };
            return Ok(Some(ResolvedV3 {
                resolution: AnyV3SlotResolution::V2(v3_res_v2),
                pread_calls,
                pread_bytes,
            }));
        }
        let inline_signatures = epoch.index.is_inline_signatures();
        let v3_ctx = epoch.v3_frame0_context_for_slot(slot, prev_row)?;
        let shard_id = v3_ctx.and_then(|(_, _, sid, _)| sid);
        let incomplete_metadata = v3_ctx.is_some_and(|(_, _, _, inc)| inc);
        let ordinal = usize::try_from(row.block_id)?;
        let Some((f0, _)) = sidecar.read_frame0(ordinal, slot, v3_ctx.map(|(ctx, _, _, _)| ctx))?
        else {
            return Ok(None);
        };
        if inline_signatures {
            row.tx_count = f0.tx_count;
        }
        let pending =
            epoch.pending_for_shard(&self.source_prefix, &self.generation, row, shard_id)?;
        pending
            .validate_with_options(
                &self.source_prefix,
                &self.generation,
                slot,
                inline_signatures,
            )
            .map_err(|e| anyhow!(e))?;
        let total_pubkey_ids = f0.block_pubkey_ids.len() + f0.reward_only_pubkey_ids.len();
        if total_pubkey_ids > MAX_FAMILY_IDS
            || f0.tx_count as usize > MAX_TRANSACTIONS
            || total_pubkey_ids
                .saturating_mul(32)
                .saturating_add(1024 * 1024)
                > MAX_RESOLUTION_BYTES
        {
            return Ok(None);
        }
        let sig_bytes = if inline_signatures {
            u64::from(row.signature_count)
                .checked_mul(64)
                .context("V3 inline signature bytes overflow")?
        } else {
            0
        };
        let frames_123 = u64::from(f0.slot_stored_lens[0])
            .checked_add(u64::from(f0.slot_stored_lens[1]))
            .and_then(|n| n.checked_add(u64::from(f0.slot_stored_lens[2])))
            .and_then(|n| n.checked_add(sig_bytes))
            .context("V3 frame lengths overflow")?;
        ensure!(
            frames_123 < u64::from(row.compressed_len),
            "V3 frame lengths exceed compressed block length"
        );
        let frame0_compressed_len = u32::try_from(u64::from(row.compressed_len) - frames_123)?;
        if let Some((_, expected_f0_len, _, _)) = v3_ctx {
            ensure!(
                frame0_compressed_len == expected_f0_len,
                "BZSLOF3! f0_len {expected_f0_len} differs from derived {frame0_compressed_len}"
            );
        }
        let refs = slot_references::collect_v3_frame0_only(&f0, &row, None)
            .map_err(|e| anyhow!("collect_v3_frame0_only slot {slot}: {e}"))?;
        let refs_sha256 = compute_v3_refs_sha256(&refs);
        let (locator, tables, pread_calls, pread_bytes) = epoch.resolve_tables_v3_flat_with_refs(
            &self.source_prefix,
            &self.generation,
            pending,
            prev_row,
            row,
            &refs,
            true,
            self.prefix_cache.as_ref(),
            self.io_pool.as_ref(),
        )?;
        let v3_res = V3SlotResolutionV1 {
            locator,
            frame0_compressed_len,
            slot_stored_lens: f0.slot_stored_lens,
            has_rewards_envelope: f0.has_rewards_envelope,
            inline_signatures,
            blocks_short_name: epoch.blocks_name == BLOCKS_V3,
            shard_id,
            incomplete_metadata,
            block_time: f0.block_time,
            block_height: f0.block_height,
            reward_count: f0.reward_count,
            refs_sha256,
            signature_counts: refs.signature_counts,
            pubkeys: tables.pubkeys,
            blockhashes: tables.blockhashes,
            vote_hashes: tables.vote_hashes,
        };
        Ok(Some(ResolvedV3 {
            resolution: AnyV3SlotResolution::V1(v3_res),
            pread_calls,
            pread_bytes,
        }))
    }

    /// Zero-syscall, zero-JSON batch lookup of arbitrary `(pubkey_ids, blockhash_ids, vote_ids)`
    /// directly from the epoch's `mmap`ped registries (`registry.bin`, `blockhash_registry.bin`,
    /// `prev_blockhash_tail.bin`, `vote_hash_registry.bin`) into a raw binary `BZIR` response.
    pub fn resolve_ids_batch(
        &self,
        epoch_num: u64,
        pubkey_ids: &[u32],
        blockhash_ids: &[i32],
        vote_ids: &[u32],
    ) -> Result<Option<Vec<u8>>> {
        let Some(epoch) = self.get_epoch(epoch_num)? else {
            return Ok(None);
        };
        if !epoch.tables_mapped() {
            return Ok(None);
        }
        epoch.check_files_throttled()?;

        let total_bytes = 8usize
            .checked_add(pubkey_ids.len().saturating_mul(32))
            .and_then(|n| n.checked_add(blockhash_ids.len().saturating_mul(32)))
            .and_then(|n| n.checked_add(vote_ids.len().saturating_mul(65)))
            .context("resolve_ids_batch response size overflow")?;
        let mut out = Vec::with_capacity(total_bytes);
        out.extend_from_slice(b"BZIR\x01\x00\x00\x00");

        if !pubkey_ids.is_empty() {
            let keys = epoch
                .files
                .get(KEYS)
                .and_then(PinnedFile::as_slice)
                .context("registry.bin is not mapped")?;
            let key_len = keys.len();
            #[cfg(target_arch = "x86_64")]
            let keys_ptr = keys.as_ptr();
            for (idx, &id) in pubkey_ids.iter().enumerate() {
                #[cfg(target_arch = "x86_64")]
                if let Some(&ahead) = pubkey_ids.get(idx + 8)
                    && ahead > 0
                {
                    let p_off = ((ahead as usize) - 1).saturating_mul(32);
                    if p_off + 32 <= key_len {
                        unsafe {
                            core::arch::x86_64::_mm_prefetch(
                                keys_ptr.add(p_off) as *const i8,
                                core::arch::x86_64::_MM_HINT_T0,
                            );
                        }
                    }
                }
                let _ = idx;
                let off = usize::try_from(id)?
                    .checked_sub(1)
                    .and_then(|n| n.checked_mul(32))
                    .context("pubkey ID zero or offset overflow")?;
                let rec = keys
                    .get(off..off + 32)
                    .ok_or_else(|| anyhow!("pubkey ID {id} exceeds registry.bin ({key_len} B)"))?;
                out.extend_from_slice(rec);
            }
        }

        if !blockhash_ids.is_empty() {
            let hashes = epoch
                .files
                .get(HASHES)
                .and_then(PinnedFile::as_slice)
                .context("blockhash_registry.bin is not mapped")?;
            if let Some(hdr) = epoch.merged_blockhashes {
                let block_count = u64::from(epoch.index.row_count);
                for &id in blockhash_ids {
                    let off = hdr
                        .byte_offset_for_id(id, block_count)
                        .map_err(|e| anyhow!(e))? as usize;
                    let rec = hashes
                        .get(off..off + 32)
                        .ok_or_else(|| anyhow!("blockhash ID {id} exceeds merged BZBHR001"))?;
                    out.extend_from_slice(rec);
                }
            } else {
                let needs_tail = blockhash_ids.iter().any(|&id| id < 0);
                let tail_hashes: Vec<[u8; 32]> = if needs_tail {
                    let raw_tail = epoch
                        .files
                        .get(TAIL)
                        .and_then(PinnedFile::as_slice)
                        .context("prev_blockhash_tail.bin is not mapped")?;
                    if is_prev_blockhash_tail_v3(raw_tail) {
                        decode_prev_blockhash_tail_v3(raw_tail, epoch_num, SLOTS)
                            .map_err(|e| anyhow!("invalid BZPHT001 tail: {e}"))?
                            .into_iter()
                            .map(|e| e.hash)
                            .collect()
                    } else {
                        let width = match epoch.tail_schema {
                            TailSchema::HashOnly32 => 32usize,
                            TailSchema::HashAndSlot40 => 40usize,
                        };
                        ensure!(
                            !raw_tail.is_empty() && raw_tail.len().is_multiple_of(width),
                            "invalid prev_blockhash_tail.bin length"
                        );
                        raw_tail
                            .chunks_exact(width)
                            .map(|c| c[..32].try_into().unwrap())
                            .collect()
                    }
                } else {
                    Vec::new()
                };
                for &id in blockhash_ids {
                    if id >= 0 {
                        let off = (id as usize)
                            .checked_mul(32)
                            .context("blockhash offset overflow")?;
                        let rec = hashes.get(off..off + 32).ok_or_else(|| {
                            anyhow!("blockhash ID {id} exceeds blockhash_registry.bin")
                        })?;
                        out.extend_from_slice(rec);
                    } else {
                        let ord = (tail_hashes.len() as i64)
                            .checked_add(i64::from(id))
                            .filter(|&n| n >= 0)
                            .ok_or_else(|| anyhow!("negative blockhash ID {id} exceeds tail"))?
                            as usize;
                        let rec = tail_hashes
                            .get(ord)
                            .ok_or_else(|| anyhow!("negative blockhash ID {id} exceeds tail"))?;
                        out.extend_from_slice(rec);
                    }
                }
            }
        }

        if !vote_ids.is_empty() {
            let votes = epoch
                .files
                .get(VOTES)
                .and_then(PinnedFile::as_slice)
                .context("vote_hash_registry.bin is not mapped")?;
            if let Some(vh) = epoch.vote_hash_v2 {
                let row_len = usize::from(vh.row_len);
                for &id in vote_ids {
                    let off = vh.byte_offset_for_block(id).map_err(|e| anyhow!(e))? as usize;
                    let raw = votes
                        .get(off..off + row_len)
                        .ok_or_else(|| anyhow!("vote ID {id} exceeds BZVHR002"))?;
                    let (bank, bid) =
                        decode_vote_hash_row_v2(raw, vh.row_len).map_err(|e| anyhow!(e))?;
                    let mask = u8::from(bank.is_some()) | (u8::from(bid.is_some()) << 1);
                    out.push(mask);
                    out.extend_from_slice(&bank.unwrap_or([0u8; 32]));
                    out.extend_from_slice(&bid.unwrap_or([0u8; 32]));
                }
            } else {
                for &id in vote_ids {
                    let off = (id as usize)
                        .checked_mul(65)
                        .context("vote hash offset overflow")?;
                    let rec = votes
                        .get(off..off + 65)
                        .ok_or_else(|| anyhow!("vote ID {id} exceeds vote_hash_registry.bin"))?;
                    out.extend_from_slice(rec);
                }
            }
        }

        Ok(Some(out))
    }

    /// Zero-syscall read of the hot-index page covering `slot` straight from `mmap`:
    /// - `BZIP` v2 (`32 B` hdr + `128 B` `SlotIndexHeaderV3` + `<= 512 × 32 B` rows) for `BZSLOF3!`
    /// - `BZIP` v1 (`32 B` hdr + `<= 256 × 52 B` rows) for legacy sparse / `BZSLOF2!`.
    pub fn read_index_page(&self, slot: u64) -> Result<Option<Vec<u8>>> {
        let Some(epoch) = self.get_epoch(slot / SLOTS)? else {
            return Ok(None);
        };
        epoch.check_files_throttled()?;
        let blocks_bytes = epoch
            .identities
            .iter()
            .find(|obj| obj.name == epoch.blocks_name)
            .map(|obj| obj.identity.length)
            .context("blocks object identity missing")?;
        if let Some(header) = epoch.index.dense_v3_header() {
            const V3_PAGE_SLOTS: u64 = 1024;
            let row_len = header.row_len();
            let file = epoch.index_pinned()?;
            let Some(ordinal) = slot
                .checked_sub(header.first_slot)
                .filter(|&ord| ord < u64::from(header.slot_count))
            else {
                return Ok(None);
            };
            let page_start = (ordinal / V3_PAGE_SLOTS) * V3_PAGE_SLOTS;
            let page_slots = V3_PAGE_SLOTS.min(u64::from(header.slot_count) - page_start);
            let mut prev_produced_slot = header.prev_last_slot();
            if page_start > 0 {
                let mut cur = page_start;
                while cur > 0 {
                    cur -= 1;
                    let off =
                        row_offset_v3(header, header.first_slot + cur).map_err(|e| anyhow!(e))?;
                    let mut raw = [0u8; SLOT_INDEX_V4_ROW_LEN];
                    if let Some(slice) = file.slice(off, row_len)? {
                        raw[..row_len].copy_from_slice(slice);
                    } else {
                        file.file.read_exact_at(&mut raw[..row_len], off)?;
                    }
                    if row_is_produced_for_header(header, &raw[..row_len]) {
                        prev_produced_slot = header.first_slot + cur;
                        break;
                    }
                }
            }
            let page_byte_len = (page_slots as usize) * row_len;
            let page_file_off = SLOT_INDEX_HEADER_LEN as u64 + page_start * row_len as u64;
            let mut out = Vec::with_capacity(32 + SLOT_INDEX_HEADER_LEN + page_byte_len);
            let flags =
                1u8 | (1u8 << 1) | (1u8 << 2) | (u8::from(epoch.blocks_name == BLOCKS_V3) << 3);
            out.extend_from_slice(b"BZIP");
            out.push(2);
            out.push(epoch.message_schema);
            out.push(epoch.metadata_schema);
            out.push(flags);
            out.extend_from_slice(&prev_produced_slot.to_le_bytes());
            out.extend_from_slice(&blocks_bytes.to_le_bytes());
            out.extend_from_slice(&(page_start as u32).to_le_bytes());
            out.extend_from_slice(&(page_slots as u32).to_le_bytes());
            if let Some(hdr_slice) = file.slice(0, SLOT_INDEX_HEADER_LEN)? {
                out.extend_from_slice(hdr_slice);
            } else {
                let mut hdr_buf = [0u8; SLOT_INDEX_HEADER_LEN];
                file.file.read_exact_at(&mut hdr_buf, 0)?;
                out.extend_from_slice(&hdr_buf);
            }
            if let Some(rows_slice) = file.slice(page_file_off, page_byte_len)? {
                out.extend_from_slice(rows_slice);
            } else {
                let start = out.len();
                out.resize(start + page_byte_len, 0);
                file.file.read_exact_at(&mut out[start..], page_file_off)?;
            }
            return Ok(Some(out));
        }
        let mut out = Vec::with_capacity(32 + HOT_INDEX_STRIDE * ARCHIVE_V2_HOT_INDEX_ROW_LEN);
        out.resize(32, 0);
        let (page_start, page_rows) =
            epoch
                .index
                .read_page_for_slot(epoch.index_pinned()?, slot, &mut out)?;
        let flags = u8::from(page_rows > 0)
            | (u8::from(epoch.frame0.is_some() || epoch.index.is_canonical_v3()) << 1)
            | (u8::from(epoch.index.is_inline_signatures()) << 2)
            | (u8::from(epoch.blocks_name == BLOCKS_V3) << 3);
        out[0..4].copy_from_slice(b"BZIP");
        out[4] = 1;
        out[5] = epoch.message_schema;
        out[6] = epoch.metadata_schema;
        out[7] = flags;
        out[8..16].copy_from_slice(&u64::from(epoch.index.row_count).to_le_bytes());
        out[16..24].copy_from_slice(&blocks_bytes.to_le_bytes());
        out[24..28].copy_from_slice(&page_start.to_le_bytes());
        out[28..32].copy_from_slice(&page_rows.to_le_bytes());
        Ok(Some(out))
    }

    pub fn resolve(&self, request: &ResolveRequestV1) -> Result<Resolved> {
        let slot = request.source.hot.slot;
        request
            .validate(&self.source_prefix, &self.generation, slot)
            .map_err(|e| anyhow!(e))?;
        let pending = self
            .pending(slot)?
            .context("slot is outside the admitted catalog")?;
        ensure!(
            request.source == pending,
            "request source differs from the admitted catalog"
        );
        let epoch = self
            .get_epoch(pending.epoch)?
            .context("catalog epoch missing")?;
        let Some((prev_row, row)) = epoch
            .index
            .find_with_prev_by_slot(epoch.index_pinned()?, slot)?
        else {
            return Err(anyhow!("slot is missing from the admitted index"));
        };
        ensure!(
            row.block_id == pending.hot.block_id,
            "hot index ordinal differs"
        );
        epoch.resolve_with_refs(
            &self.source_prefix,
            &self.generation,
            pending,
            prev_row,
            row,
            &request.references,
            self.prefix_cache.as_ref(),
            self.io_pool.as_ref(),
        )
    }
}

fn load_hot_index(
    file: &File,
    first_slot: u64,
    last_slot: u64,
    blocks_identity: &SourceObjectIdentity,
    signatures_identity: &SourceObjectIdentity,
    source_prefix: &str,
    generation: &str,
    epoch_num: u64,
    message_schema: u8,
    metadata_schema: u8,
    verify: StartupVerify,
) -> Result<HotIndex> {
    if verify == StartupVerify::Sha256 {
        let mut hdr = [0u8; 10];
        file.read_exact_at(&mut hdr, 0)?;
        let version = u16::from_le_bytes(hdr[8..10].try_into().unwrap());
        let index = read_archive_v2_hot_block_index_file(file.try_clone()?, Path::new(INDEX))?;
        let allowed_flags = if version == ARCHIVE_V3_HOT_INDEX_VERSION {
            ensure!(
                is_valid_archive_v3_zstd_level(index.level),
                "Canonical V3 hot index requires zstd level 3, 6, or -1, got {}",
                index.level
            );
            ARCHIVE_V3_HOT_INDEX_KNOWN_FLAGS
        } else {
            0
        };
        ensure!(
            index.flags & !allowed_flags == 0
                && !index.rows.is_empty()
                && index.rows.len() <= SLOTS as usize,
            "catalog requires bounded independent-zstd blocks"
        );
        ensure!(
            index.blob_file_bytes == blocks_identity.length,
            "hot index payload length differs"
        );
        let (mut offset, mut tx, mut signatures) = (0u64, 0u64, 0u64);
        let mut prior_slot = None;
        let mut stride_slots = Vec::with_capacity(index.rows.len().div_ceil(HOT_INDEX_STRIDE));
        for (at, row) in index.rows.iter().enumerate() {
            if at % HOT_INDEX_STRIDE == 0 {
                stride_slots.push(row.slot);
            }
            ensure!(
                row.block_id as usize == at
                    && (first_slot..=last_slot).contains(&row.slot)
                    && prior_slot.is_none_or(|value| value < row.slot),
                "hot index ordinal/slot order differs"
            );
            ensure!(
                row.compressed_offset == offset
                    && row.first_tx_ordinal == tx
                    && row.first_signature_ordinal == signatures,
                "hot index offsets or ordinals are discontinuous"
            );
            let pending = PendingLocatorV1 {
                version: 1,
                source_prefix: source_prefix.into(),
                generation: generation.into(),
                epoch: epoch_num,
                hot: (*row).into(),
                message_schema,
                metadata_schema,
                blocks: blocks_identity.clone(),
                signatures: signatures_identity.clone(),
            };
            pending
                .validate_source_geometry(source_prefix, generation, row.slot)
                .map_err(|e| anyhow!(e))?;
            offset = offset
                .checked_add(u64::from(row.compressed_len))
                .context("hot range overflows")?;
            tx = tx
                .checked_add(u64::from(row.tx_count))
                .context("transaction ordinal overflows")?;
            signatures = signatures
                .checked_add(u64::from(row.signature_count))
                .context("signature ordinal overflows")?;
            prior_slot = Some(row.slot);
        }
        ensure!(
            offset == blocks_identity.length
                && signatures.checked_mul(64) == Some(signatures_identity.length),
            "hot or signature total differs from source identity"
        );
        return Ok(HotIndex {
            row_count: u32::try_from(index.rows.len())?,
            first_slot: index.rows[0].slot,
            last_slot: index.rows.last().unwrap().slot,
            kind: HotIndexKind::Sparse {
                stride_slots: stride_slots.into_boxed_slice(),
            },
        });
    }

    let actual_len = file.metadata()?.len();
    let mut header = [0u8; ARCHIVE_V2_HOT_INDEX_HEADER_LEN];
    file.read_exact_at(&mut header, 0)?;
    let version = u16::from_le_bytes(header[8..10].try_into().unwrap());
    let level = i32::from_le_bytes(header[28..32].try_into().unwrap());
    ensure!(
        &header[..8] == ARCHIVE_V2_HOT_INDEX_MAGIC
            && (version == ARCHIVE_V2_HOT_INDEX_VERSION || version == ARCHIVE_V3_HOT_INDEX_VERSION)
            && header[10..12] == [0, 0],
        "invalid Archive V2 hot-block index header"
    );
    let row_count = u64::from_le_bytes(header[12..20].try_into().unwrap());
    let blob_file_bytes = u64::from_le_bytes(header[20..28].try_into().unwrap());
    let flags = u32::from_le_bytes(header[32..36].try_into().unwrap());
    let allowed_flags = if version == ARCHIVE_V3_HOT_INDEX_VERSION {
        ensure!(
            is_valid_archive_v3_zstd_level(level),
            "Canonical V3 hot index requires zstd level 3, 6, or -1, got {level}"
        );
        ARCHIVE_V3_HOT_INDEX_KNOWN_FLAGS
    } else {
        0
    };
    ensure!(
        flags & !allowed_flags == 0 && row_count > 0 && row_count <= SLOTS,
        "catalog requires bounded independent-zstd blocks"
    );
    ensure!(
        blob_file_bytes == blocks_identity.length,
        "hot index payload length differs"
    );
    let expected_len = (ARCHIVE_V2_HOT_INDEX_HEADER_LEN as u64)
        .checked_add(row_count * ARCHIVE_V2_HOT_INDEX_ROW_LEN as u64)
        .context("hot index length overflows")?;
    ensure!(actual_len == expected_len, "hot index size differs");

    let row_count_usize = row_count as usize;
    let stride_len = row_count_usize.div_ceil(HOT_INDEX_STRIDE);
    let mut stride_slots = Vec::with_capacity(stride_len);
    let mut raw = [0u8; ARCHIVE_V2_HOT_INDEX_ROW_LEN];
    let mut prior_slot = None;
    let mut idx_first_slot = 0u64;
    for b in 0..stride_len {
        let ord = b * HOT_INDEX_STRIDE;
        file.read_exact_at(&mut raw, HotIndex::row_offset(ord)?)?;
        let row = decode_hot_index_row(&raw);
        ensure!(
            row.block_id as usize == ord
                && (first_slot..=last_slot).contains(&row.slot)
                && prior_slot.is_none_or(|v| v < row.slot),
            "hot index stride ordinal/slot order differs"
        );
        if b == 0 {
            ensure!(
                row.compressed_offset == 0
                    && row.first_tx_ordinal == 0
                    && row.first_signature_ordinal == 0,
                "first hot index row offsets must start at zero"
            );
            idx_first_slot = row.slot;
        }
        prior_slot = Some(row.slot);
        stride_slots.push(row.slot);
    }
    file.read_exact_at(&mut raw, HotIndex::row_offset(row_count_usize - 1)?)?;
    let last_row = decode_hot_index_row(&raw);
    ensure!(
        last_row.block_id as usize == row_count_usize - 1
            && (first_slot..=last_slot).contains(&last_row.slot)
            && last_row.slot >= *stride_slots.last().unwrap(),
        "last hot index row order differs"
    );
    let total_compressed = last_row
        .compressed_offset
        .checked_add(u64::from(last_row.compressed_len))
        .context("hot range overflows")?;
    let total_sigs = last_row
        .first_signature_ordinal
        .checked_add(u64::from(last_row.signature_count))
        .and_then(|s| s.checked_mul(64))
        .context("signature range overflows")?;
    ensure!(
        total_compressed == blocks_identity.length && total_sigs == signatures_identity.length,
        "hot or signature total differs from source identity"
    );
    Ok(HotIndex {
        row_count: row_count as u32,
        first_slot: idx_first_slot,
        last_slot: last_row.slot,
        kind: HotIndexKind::Sparse {
            stride_slots: stride_slots.into_boxed_slice(),
        },
    })
}

#[allow(clippy::too_many_arguments)]
fn load_dense_index(
    file: &PinnedFile,
    first_slot: u64,
    last_slot: u64,
    blocks_identity: &SourceObjectIdentity,
    signatures_identity: Option<&SourceObjectIdentity>,
    keys_identity: &SourceObjectIdentity,
    hashes_identity: &SourceObjectIdentity,
    votes_bytes: u64,
    epoch_num: u64,
    verify: StartupVerify,
) -> Result<HotIndex> {
    ensure!(
        file.stamp.bytes >= SLOT_INDEX_HEADER_LEN as u64,
        "slot_offsets.bin is truncated"
    );
    let mut hdr_buf = [0u8; SLOT_INDEX_HEADER_LEN];
    if let Some(slice) = file.slice(0, SLOT_INDEX_HEADER_LEN)? {
        hdr_buf.copy_from_slice(slice);
    } else {
        file.file.read_exact_at(&mut hdr_buf, 0)?;
    }
    match parse_any_header(&hdr_buf).map_err(|e| anyhow!(e))? {
        AnySlotIndexHeader::V2(header) => {
            let sig_id =
                signatures_identity.context("BZSLOF2! requires signatures.bin identity")?;
            load_dense_v2_index_with_header(
                file,
                header,
                first_slot,
                last_slot,
                blocks_identity,
                sig_id,
                keys_identity,
                hashes_identity,
                epoch_num,
                verify,
            )
        }
        AnySlotIndexHeader::V3(header) => load_dense_v3_index_with_header(
            file,
            header,
            first_slot,
            last_slot,
            blocks_identity,
            keys_identity,
            hashes_identity,
            votes_bytes,
            epoch_num,
            verify,
        ),
        AnySlotIndexHeader::V1(_) => Err(anyhow!("unsupported BZSLOF1! local catalog index")),
    }
}

#[allow(clippy::too_many_arguments)]
fn load_dense_v2_index_with_header(
    file: &PinnedFile,
    header: SlotIndexHeaderV2,
    first_slot: u64,
    last_slot: u64,
    blocks_identity: &SourceObjectIdentity,
    signatures_identity: &SourceObjectIdentity,
    keys_identity: &SourceObjectIdentity,
    hashes_identity: &SourceObjectIdentity,
    epoch_num: u64,
    verify: StartupVerify,
) -> Result<HotIndex> {
    let expected_len = header.file_len().map_err(|e| anyhow!(e))?;
    ensure!(
        file.stamp.bytes == expected_len,
        "BZSLOF2! byte length {} != expected {expected_len}",
        file.stamp.bytes
    );
    ensure!(
        header.epoch == epoch_num
            && header.first_slot == first_slot
            && header.slot_count == SLOTS
            && header.blocks_bytes == blocks_identity.length
            && header.signatures_bytes == signatures_identity.length
            && header.registry_bytes == keys_identity.length
            && header.blockhash_registry_bytes == hashes_identity.length,
        "BZSLOF2! header disagrees with epoch source identities"
    );

    if verify == StartupVerify::Sha256 {
        let mut idx_first_slot = None;
        let mut idx_last_slot = 0u64;
        let mut expected_block_id = 0u32;
        let mut offset = 0u64;
        let mut tx = 0u64;
        let mut sigs = 0u64;
        for slot in first_slot..=last_slot {
            let Some(row) = HotIndex::read_dense_v2_row(file, &header, slot)? else {
                continue;
            };
            ensure!(
                row.block_id == expected_block_id
                    && row.compressed_offset == offset
                    && row.first_tx_ordinal == tx
                    && row.first_signature_ordinal == sigs,
                "BZSLOF2! discontinuity at slot {slot}"
            );
            if idx_first_slot.is_none() {
                idx_first_slot = Some(slot);
            }
            idx_last_slot = slot;
            expected_block_id += 1;
            offset = offset
                .checked_add(u64::from(row.compressed_len))
                .context("BZSLOF2! compressed range overflows")?;
            tx = tx
                .checked_add(u64::from(row.tx_count))
                .context("BZSLOF2! tx ordinal overflows")?;
            sigs = sigs
                .checked_add(u64::from(row.signature_count))
                .context("BZSLOF2! signature ordinal overflows")?;
        }
        ensure!(
            u64::from(expected_block_id) == header.block_count
                && offset == blocks_identity.length
                && sigs.checked_mul(64) == Some(signatures_identity.length),
            "BZSLOF2! block/byte/signature totals differ from header"
        );
        return Ok(HotIndex {
            row_count: u32::try_from(header.block_count)?,
            first_slot: idx_first_slot.context("BZSLOF2! has no produced slots")?,
            last_slot: idx_last_slot,
            kind: HotIndexKind::DenseV2 { header },
        });
    }

    let mut idx_first_slot = None;
    for slot in first_slot..=last_slot {
        if let Some(row) = HotIndex::read_dense_v2_row(file, &header, slot)? {
            ensure!(
                row.block_id == 0
                    && row.compressed_offset == 0
                    && row.first_tx_ordinal == 0
                    && row.first_signature_ordinal == 0,
                "first BZSLOF2! row offsets must start at zero"
            );
            idx_first_slot = Some(slot);
            break;
        }
    }
    let idx_first_slot = idx_first_slot.context("BZSLOF2! has no produced slots")?;
    let mut idx_last_slot = None;
    for slot in (idx_first_slot..=last_slot).rev() {
        if let Some(last_row) = HotIndex::read_dense_v2_row(file, &header, slot)? {
            ensure!(
                u64::from(last_row.block_id) == header.block_count - 1,
                "last BZSLOF2! row block_id differs from header block_count"
            );
            let total_compressed = last_row
                .compressed_offset
                .checked_add(u64::from(last_row.compressed_len))
                .context("BZSLOF2! hot range overflows")?;
            let total_sigs = last_row
                .first_signature_ordinal
                .checked_add(u64::from(last_row.signature_count))
                .and_then(|s| s.checked_mul(64))
                .context("BZSLOF2! signature range overflows")?;
            ensure!(
                total_compressed == blocks_identity.length
                    && total_sigs == signatures_identity.length,
                "BZSLOF2! hot or signature total differs from source identity"
            );
            idx_last_slot = Some(slot);
            break;
        }
    }
    let idx_last_slot = idx_last_slot.context("BZSLOF2! missing last produced slot")?;
    Ok(HotIndex {
        row_count: u32::try_from(header.block_count)?,
        first_slot: idx_first_slot,
        last_slot: idx_last_slot,
        kind: HotIndexKind::DenseV2 { header },
    })
}

#[allow(clippy::too_many_arguments)]
fn load_dense_v3_index_with_header(
    file: &PinnedFile,
    header: SlotIndexHeaderV3,
    first_slot: u64,
    last_slot: u64,
    blocks_identity: &SourceObjectIdentity,
    keys_identity: &SourceObjectIdentity,
    hashes_identity: &SourceObjectIdentity,
    votes_bytes: u64,
    epoch_num: u64,
    verify: StartupVerify,
) -> Result<HotIndex> {
    let expected_len = header.file_len().map_err(|e| anyhow!(e))?;
    ensure!(
        file.stamp.bytes == expected_len,
        "BZSLOF3! byte length {} != expected {expected_len}",
        file.stamp.bytes
    );
    ensure!(
        u64::from(header.epoch) == epoch_num
            && header.first_slot == first_slot
            && u64::from(header.slot_count) == SLOTS
            && header.blocks_bytes == blocks_identity.length
            && header.registry_bytes() == keys_identity.length
            && header.blockhash_registry_bytes() == hashes_identity.length
            && header.vote_hash_registry_bytes() == votes_bytes,
        "BZSLOF3! header disagrees with epoch source identities"
    );

    if header.sharded_blocks() {
        // `O5`: Sequential read of sharded `slot_offsets.bin` instead of 432k
        // random-access row lookups under `MADV_RANDOM`.
        let row_len = header.row_len();
        let rows_len = usize::try_from(u64::from(header.slot_count) * row_len as u64)
            .context("BZSLOF3! rows byte length overflows")?;
        let mut owned_rows: Vec<u8> = Vec::new();
        let rows_bytes: &[u8] = if let Some(map) = file.mmap.as_ref() {
            unsafe {
                let _ = libc::madvise(map.ptr, map.len, libc::MADV_SEQUENTIAL);
            }
            &map.as_slice()[SLOT_INDEX_HEADER_LEN..SLOT_INDEX_HEADER_LEN + rows_len]
        } else {
            owned_rows.resize(rows_len, 0);
            file.file
                .read_exact_at(&mut owned_rows, SLOT_INDEX_HEADER_LEN as u64)?;
            &owned_rows
        };
        let mut idx_first_slot = None;
        let mut idx_last_slot = 0u64;
        let mut expected_block_id = 0u32;
        let mut shard_lengths = vec![0u64; usize::from(header.shard_count)];
        let mut cur_shard = 0u16;
        let mut cur_offset = 0u64;
        let mut total_bytes = 0u64;
        for (idx, chunk) in rows_bytes.chunks_exact(row_len).enumerate() {
            let slot = first_slot + idx as u64;
            let Some(v3_row) = parse_row_v3_for_header(&header, chunk).map_err(|e| anyhow!(e))?
            else {
                continue;
            };
            validate_row_v3(&header, slot, &v3_row).map_err(|e| anyhow!(e))?;
            let sid = v3_row
                .shard_id(&header)
                .context("sharded BZSLOF3! row missing shard_id")?;
            let off = v3_row.byte_offset(&header);
            let comp_len = u64::from(v3_row.compressed_len_for(&header).map_err(|e| anyhow!(e))?);
            ensure!(
                v3_row.block_id == expected_block_id,
                "BZSLOF3! sharded block_id discontinuity at slot {slot}"
            );
            if sid != cur_shard {
                ensure!(
                    sid == cur_shard + 1 && cur_offset > 0 && off == 0,
                    "BZSLOF3! shard transition discontinuity at slot {slot} (prev shard {cur_shard} len {cur_offset}, next shard {sid} off {off})"
                );
                shard_lengths[usize::from(cur_shard)] = cur_offset;
                cur_shard = sid;
                cur_offset = 0;
            }
            ensure!(
                off == cur_offset,
                "BZSLOF3! intra-shard offset discontinuity at slot {slot} (shard {sid}: {off} != {cur_offset})"
            );
            if idx_first_slot.is_none() {
                idx_first_slot = Some(slot);
            }
            idx_last_slot = slot;
            expected_block_id += 1;
            cur_offset = cur_offset
                .checked_add(comp_len)
                .context("BZSLOF3! shard offset overflows")?;
            total_bytes = total_bytes
                .checked_add(comp_len)
                .context("BZSLOF3! total bytes overflow")?;
        }
        if let Some(map) = file.mmap.as_ref() {
            unsafe {
                let _ = libc::madvise(map.ptr, map.len, libc::MADV_RANDOM);
            }
        }
        ensure!(
            cur_shard + 1 == header.shard_count && cur_offset > 0,
            "BZSLOF3! final shard {} disagrees with header shard_count {}",
            cur_shard + 1,
            header.shard_count
        );
        shard_lengths[usize::from(cur_shard)] = cur_offset;
        ensure!(
            expected_block_id == header.block_count && total_bytes == blocks_identity.length,
            "BZSLOF3! sharded block or byte totals differ from header"
        );
        return Ok(HotIndex {
            row_count: header.block_count,
            first_slot: idx_first_slot.context("BZSLOF3! has no produced slots")?,
            last_slot: idx_last_slot,
            kind: HotIndexKind::DenseV3 {
                header,
                shard_lengths: Some(shard_lengths.into_boxed_slice()),
            },
        });
    }

    if verify == StartupVerify::Sha256 {
        let mut idx_first_slot = None;
        let mut idx_last_slot = 0u64;
        let mut expected_block_id = 0u32;
        let mut offset = 0u64;
        for slot in first_slot..=last_slot {
            let Some(row) = HotIndex::read_dense_v3_row(file, &header, slot)? else {
                continue;
            };
            ensure!(
                row.block_id == expected_block_id && row.compressed_offset == offset,
                "BZSLOF3! discontinuity at slot {slot}"
            );
            if idx_first_slot.is_none() {
                idx_first_slot = Some(slot);
            }
            idx_last_slot = slot;
            expected_block_id += 1;
            offset = offset
                .checked_add(u64::from(row.compressed_len))
                .context("BZSLOF3! compressed range overflows")?;
        }
        ensure!(
            expected_block_id == header.block_count && offset == blocks_identity.length,
            "BZSLOF3! block or byte totals differ from header"
        );
        return Ok(HotIndex {
            row_count: header.block_count,
            first_slot: idx_first_slot.context("BZSLOF3! has no produced slots")?,
            last_slot: idx_last_slot,
            kind: HotIndexKind::DenseV3 {
                header,
                shard_lengths: None,
            },
        });
    }

    let mut idx_first_slot = None;
    for slot in first_slot..=last_slot {
        if let Some(row) = HotIndex::read_dense_v3_row(file, &header, slot)? {
            ensure!(
                row.block_id == 0 && row.compressed_offset == 0,
                "first BZSLOF3! row offsets must start at zero"
            );
            idx_first_slot = Some(slot);
            break;
        }
    }
    let idx_first_slot = idx_first_slot.context("BZSLOF3! has no produced slots")?;
    let mut idx_last_slot = None;
    for slot in (idx_first_slot..=last_slot).rev() {
        if let Some(last_row) = HotIndex::read_dense_v3_row(file, &header, slot)? {
            ensure!(
                last_row.block_id == header.block_count - 1,
                "last BZSLOF3! row block_id differs from header block_count"
            );
            let total_compressed = last_row
                .compressed_offset
                .checked_add(u64::from(last_row.compressed_len))
                .context("BZSLOF3! hot range overflows")?;
            ensure!(
                total_compressed == blocks_identity.length,
                "BZSLOF3! hot byte total differs from source identity"
            );
            idx_last_slot = Some(slot);
            break;
        }
    }
    let idx_last_slot = idx_last_slot.context("BZSLOF3! missing last produced slot")?;
    Ok(HotIndex {
        row_count: header.block_count,
        first_slot: idx_first_slot,
        last_slot: idx_last_slot,
        kind: HotIndexKind::DenseV3 {
            header,
            shard_lengths: None,
        },
    })
}

fn inspect_vote_hash_registry(
    votes_file: Option<&PinnedFile>,
    epoch_num: u64,
    row_count_u64: u64,
    allow_omitted: bool,
) -> Result<Option<ArchiveV3VoteHashRegistryHeader>> {
    let Some(votes_file) = votes_file else {
        ensure!(
            allow_omitted,
            "epoch-{epoch_num} missing required vote_hash_registry.bin"
        );
        return Ok(None);
    };
    let total_bytes = votes_file.stamp.bytes;
    if total_bytes >= ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN as u64 {
        let mut hdr_raw = [0u8; ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN];
        if let Some(s) = votes_file.slice(0, ARCHIVE_V3_VOTE_HASH_REGISTRY_HEADER_LEN)? {
            hdr_raw.copy_from_slice(s);
        } else {
            votes_file.file.read_exact_at(&mut hdr_raw, 0)?;
        }
        if is_vote_hash_registry_v2(&hdr_raw) {
            let hdr = decode_vote_hash_registry_header_v2(&hdr_raw, u32::try_from(epoch_num).ok())
                .with_context(|| format!("decode BZVHR002 header for epoch-{epoch_num}"))?;
            ensure!(
                u64::from(hdr.block_count) == row_count_u64,
                "BZVHR002 block_count {} != hot index row_count {row_count_u64}",
                hdr.block_count
            );
            let expected = hdr
                .expected_file_bytes()
                .context("BZVHR002 expected file bytes overflow")?;
            ensure!(
                total_bytes == expected,
                "BZVHR002 byte length {total_bytes} != expected {expected}"
            );
            return Ok(Some(hdr));
        }
    }
    ensure!(
        total_bytes.is_multiple_of(65),
        "legacy vote_hash_registry.bin length {total_bytes} is not a multiple of 65"
    );
    Ok(None)
}

fn inspect_blockhash_registry(
    hashes_file: &PinnedFile,
    epoch_num: u64,
    row_count_u64: u64,
) -> Result<(
    Option<ArchiveV3BlockhashRegistryHeader>,
    u32,
    Option<(u64, [u8; 32])>,
)> {
    let total_bytes = hashes_file.stamp.bytes;
    ensure!(
        total_bytes.is_multiple_of(32),
        "blockhash_registry.bin length {total_bytes} is not 32-byte aligned"
    );
    if total_bytes >= ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN as u64 {
        let (mut calls, mut bytes) = (0, 0);
        let hdr_raw =
            if let Some(s) = hashes_file.slice(0, ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN)? {
                s.to_vec()
            } else {
                hashes_file.read(
                    0,
                    ARCHIVE_V3_BLOCKHASH_REGISTRY_HEADER_LEN,
                    &mut calls,
                    &mut bytes,
                )?
            };
        if is_merged_blockhash_registry_v3(&hdr_raw) {
            let hdr = decode_merged_blockhash_registry_header_v3(&hdr_raw, Some(epoch_num), SLOTS)
                .with_context(|| format!("decode BZBHR001 header for epoch-{epoch_num}"))?;
            let expected = hdr
                .expected_file_bytes(row_count_u64)
                .context("BZBHR001 expected file bytes overflow")?;
            ensure!(
                total_bytes == expected,
                "BZBHR001 epoch-{epoch_num} blockhash_registry.bin bytes {total_bytes} != expected {expected} (tail_count={}, blocks={row_count_u64})",
                hdr.tail_count
            );
            let hash_prefix = u32::from(hdr.has_boundary_id_zero());
            let first_parent = if let Some(last_off) = hdr.prev_last_hash_byte_offset()
                && hdr.prev_last_slot != 0
            {
                let last_hash: [u8; 32] = if let Some(s) = hashes_file.slice(last_off, 32)? {
                    s.try_into().expect("checked 32B hash")
                } else {
                    hashes_file
                        .read(last_off, 32, &mut calls, &mut bytes)?
                        .try_into()
                        .expect("checked 32B hash")
                };
                Some((hdr.prev_last_slot, last_hash))
            } else {
                None
            };
            return Ok((Some(hdr), hash_prefix, first_parent));
        }
    }
    let hashes = total_bytes / 32;
    ensure!(
        hashes == row_count_u64 || hashes == row_count_u64 + 1,
        "blockhash registry count differs from block index"
    );
    let hash_prefix = u32::from(hashes == row_count_u64 + 1);
    Ok((None, hash_prefix, None))
}

fn load_epoch(
    root: &Path,
    spec: EpochManifest,
    source_prefix: &str,
    generation: &str,
    verify: StartupVerify,
    use_mmap: bool,
) -> Result<Epoch> {
    ensure!(
        spec.message_schema <= 1 && spec.metadata_schema <= 1,
        "unsupported catalog schemas"
    );
    ensure!(
        (2..=32).contains(&spec.objects.len()),
        "catalog source object count exceeds its bound"
    );
    let first_slot = spec
        .epoch
        .checked_mul(SLOTS)
        .context("catalog epoch overflows")?;
    let last_slot = first_slot
        .checked_add(SLOTS - 1)
        .context("catalog epoch end overflows")?;
    let mut files = BTreeMap::new();
    let mut identities = BTreeMap::new();
    for object in spec.objects {
        object.identity.validate().map_err(|e| anyhow!(e))?;
        let name = object.name;
        ensure!(
            !name.is_empty()
                && name.len() <= 128
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
            "source object name must be flat"
        );
        if name != MPHF {
            ensure!(
                identities
                    .insert(name.clone(), object.identity.clone())
                    .is_none(),
                "duplicate source object"
            );
        }
        match name.as_str() {
            BLOCKS | BLOCKS_V3 | SIGNATURES => ensure!(
                object.relative_path.is_none(),
                "hot and signature payloads must stay remote"
            ),
            INDEX
            | SLOT_INDEX_V2
            | SLOT_INDEX
            | KEYS
            | MPHF
            | HASHES
            | VOTES
            | TAIL
            | "archive-v2-meta.wincode"
            | "registry-first-seen.manifest"
            | "genesis.bin"
            | "archive-v2-message-schema-current-v1.marker"
            | "archive-v2-message-schema-may24-pre-unknown-fallbacks-v1.marker"
            | "archive-v2-metadata-schema-legacy-raw-error-v1.marker" => {
                let relative = object
                    .relative_path
                    .context("local table requires a relative path")?;
                ensure!(
                    relative == format!("epoch-{}/{name}", spec.epoch),
                    "local table path differs from its epoch/name"
                );
                let sha = object.sha256.context("local table requires SHA256")?;
                ensure!(
                    files
                        .insert(
                            name,
                            PinnedFile::open(
                                root,
                                &relative,
                                &object.identity,
                                &sha,
                                verify,
                                use_mmap,
                            )?,
                        )
                        .is_none(),
                    "duplicate local catalog file"
                );
            }
            _ => return Err(anyhow!("unsupported local catalog object")),
        }
    }
    let blocks_name: &'static str = if identities.contains_key(BLOCKS_V3) {
        BLOCKS_V3
    } else {
        BLOCKS
    };
    for name in [blocks_name, KEYS, HASHES] {
        ensure!(
            identities.contains_key(name),
            "catalog misses required source {name}"
        );
    }
    ensure!(
        identities[KEYS].length.is_multiple_of(32) && identities[HASHES].length.is_multiple_of(32),
        "fixed-width table length differs"
    );
    let votes_bytes = identities.get(VOTES).map_or(0, |id| id.length);
    let (index_name, index) = if let Some((dense_name, dense_file)) = files
        .get(SLOT_INDEX_V2)
        .map(|f| (SLOT_INDEX_V2, f))
        .or_else(|| files.get(SLOT_INDEX).map(|f| (SLOT_INDEX, f)))
    {
        let idx = load_dense_index(
            dense_file,
            first_slot,
            last_slot,
            &identities[blocks_name],
            identities.get(SIGNATURES),
            &identities[KEYS],
            &identities[HASHES],
            votes_bytes,
            spec.epoch,
            verify,
        )?;
        (dense_name, idx)
    } else {
        ensure!(
            identities.contains_key(SIGNATURES) && identities.contains_key(VOTES),
            "sparse catalog requires {SIGNATURES} and {VOTES}"
        );
        ensure!(
            identities.contains_key(INDEX),
            "catalog misses required source {INDEX} or {SLOT_INDEX}"
        );
        ensure!(
            identities[INDEX].length
                <= ARCHIVE_V2_HOT_INDEX_HEADER_LEN as u64
                    + SLOTS * ARCHIVE_V2_HOT_INDEX_ROW_LEN as u64,
            "hot index exceeds one epoch"
        );
        let index_file = files.get(INDEX).context("hot index is not local")?;
        let idx = load_hot_index(
            &index_file.file,
            first_slot,
            last_slot,
            &identities[blocks_name],
            &identities[SIGNATURES],
            source_prefix,
            generation,
            spec.epoch,
            spec.message_schema,
            spec.metadata_schema,
            verify,
        )?;
        (INDEX, idx)
    };
    let row_count_u64 = u64::from(index.row_count);
    let allow_omitted_votes = index
        .dense_v3_header()
        .is_some_and(|h| h.vote_hash_row_len == 0);
    let vote_hash_v2 = inspect_vote_hash_registry(
        files.get(VOTES),
        spec.epoch,
        row_count_u64,
        allow_omitted_votes,
    )?;
    let (merged_blockhashes, hash_prefix, mut first_parent) = inspect_blockhash_registry(
        files
            .get(HASHES)
            .context("missing blockhash_registry.bin")?,
        spec.epoch,
        row_count_u64,
    )?;
    if merged_blockhashes.is_none()
        && let Some(tail) = files.get(TAIL)
    {
        let width = match spec.tail_schema {
            TailSchema::HashOnly32 => 32,
            TailSchema::HashAndSlot40 => 40,
        };
        let is_v3_tail_len = spec.tail_schema == TailSchema::HashAndSlot40
            && tail.stamp.bytes >= (ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN as u64 + 40)
            && tail.stamp.bytes <= (ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN as u64 + 300 * 40)
            && (tail.stamp.bytes - ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN as u64)
                .is_multiple_of(40);
        ensure!(
            is_v3_tail_len
                || (tail.stamp.bytes <= 300 * width && tail.stamp.bytes.is_multiple_of(width)),
            "predecessor tail has invalid bounds"
        );
        if width == 40 && tail.stamp.bytes > 0 {
            let (mut calls, mut bytes) = (0, 0);
            let raw = tail.read(0, tail.stamp.bytes as usize, &mut calls, &mut bytes)?;
            if is_prev_blockhash_tail_v3(&raw) {
                let entries = decode_prev_blockhash_tail_v3(&raw, spec.epoch, SLOTS)
                    .map_err(|e| anyhow!("invalid BZPHT001 predecessor tail: {e}"))?;
                if let Some(entry) = entries.last() {
                    first_parent = Some((entry.slot, entry.hash));
                }
            } else {
                ensure!(!is_v3_tail_len, "predecessor tail has invalid bounds");
                let mut previous = None;
                for record in raw.chunks_exact(40) {
                    let slot = u64::from_le_bytes(record[32..40].try_into()?);
                    ensure!(
                        slot < first_slot
                            && slot >= first_slot.saturating_sub(SLOTS)
                            && previous.is_none_or(|value| value < slot),
                        "predecessor tail slots differ from the previous epoch"
                    );
                    previous = Some(slot);
                    first_parent = Some((slot, record[..32].try_into()?));
                }
            }
        }
    }
    let pubkey_index = if let Some(mphf_pinned) = files.get(MPHF) {
        let idx = FileBackedKeyIndex::load_file(mphf_pinned.file.try_clone()?, Path::new(MPHF))
            .with_context(|| format!("load epoch-{} registry.mphf", spec.epoch))?;
        let expected_entries = usize::try_from(identities[KEYS].length / 32)
            .context("registry key count exceeds usize")?;
        ensure!(
            idx.len() == expected_entries,
            "epoch-{} registry.mphf entries ({}) differ from registry.bin ({expected_entries})",
            spec.epoch,
            idx.len()
        );
        Some(idx)
    } else {
        None
    };
    let expected_build_id = index
        .dense_v3_header()
        .map(|h| h.build_id)
        .filter(|b| *b != [0u8; 16]);
    if let (Some(expected_bid), Some(vh)) = (expected_build_id, vote_hash_v2.as_ref()) {
        ensure!(
            vh.build_id == expected_bid,
            "epoch-{} BZVHR002 vote_hash_registry.bin build_id differs from slot_offsets.bin",
            spec.epoch
        );
    }
    let frame0 = match Frame0Sidecar::open_optional(
        root,
        spec.epoch,
        index.row_count,
        expected_build_id,
        use_mmap,
    ) {
        Ok(f0) => f0,
        Err(err) => {
            eprintln!(
                "ignoring invalid frame0 sidecar for epoch-{}: {err:#}",
                spec.epoch
            );
            None
        }
    };
    let slot_refs =
        match SlotRefsSidecar::open_optional(root, spec.epoch, index.row_count, use_mmap) {
            Ok(sr) => sr,
            Err(err) => {
                eprintln!(
                    "ignoring invalid slot-refs sidecar for epoch-{}: {err:#}",
                    spec.epoch
                );
                None
            }
        };
    let tables_mapped = Epoch::compute_tables_mapped(&files);
    let epoch = Epoch {
        epoch: spec.epoch,
        message_schema: spec.message_schema,
        metadata_schema: spec.metadata_schema,
        tail_schema: spec.tail_schema,
        identities: identities
            .into_iter()
            .map(|(name, identity)| NamedSourceObject { name, identity })
            .collect(),
        files,
        blocks_name,
        index_name,
        index,
        frame0,
        slot_refs,
        pubkey_index,
        hash_prefix,
        merged_blockhashes,
        vote_hash_v2,
        first_parent,
        tables_mapped,
        last_checked_ms: AtomicU64::new(0),
    };
    epoch.check_files()?;
    Ok(epoch)
}

fn load_epoch_from_mirror_dir(
    root: &Path,
    epoch_num: u64,
    source_prefix: &str,
    generation: &str,
    use_mmap: bool,
) -> Result<Option<Epoch>> {
    let ep_dir = root.join(format!("epoch-{epoch_num}"));
    if !ep_dir.is_dir() {
        return Ok(None);
    }
    for req in [KEYS, HASHES] {
        if !ep_dir.join(req).is_file() {
            return Ok(None);
        }
    }
    let has_dense_v2 = ep_dir.join(SLOT_INDEX_V2).is_file();
    let has_dense_legacy = ep_dir.join(SLOT_INDEX).is_file();
    let has_sparse = ep_dir.join(INDEX).is_file();
    if !has_dense_v2 && !has_dense_legacy && !has_sparse {
        return Ok(None);
    }
    let first_slot = epoch_num
        .checked_mul(SLOTS)
        .context("mirror epoch overflows")?;
    let last_slot = first_slot
        .checked_add(SLOTS - 1)
        .context("mirror epoch end overflows")?;

    let mut files = BTreeMap::new();
    let mut identities = BTreeMap::new();
    let any_id = |length: u64| SourceObjectIdentity {
        etag: SourceObjectIdentity::ANY_ETAG.to_owned(),
        length,
    };

    for name in [KEYS, HASHES] {
        let rel = format!("epoch-{epoch_num}/{name}");
        let pinned = PinnedFile::open_mirror(root, &rel, use_mmap)?;
        identities.insert(name.to_owned(), any_id(pinned.stamp.bytes));
        files.insert(name.to_owned(), pinned);
    }
    if ep_dir.join(VOTES).is_file() {
        let rel = format!("epoch-{epoch_num}/{VOTES}");
        let pinned = PinnedFile::open_mirror(root, &rel, use_mmap)?;
        identities.insert(VOTES.to_owned(), any_id(pinned.stamp.bytes));
        files.insert(VOTES.to_owned(), pinned);
    }
    let index_name: &'static str = if has_dense_v2 {
        SLOT_INDEX_V2
    } else if has_dense_legacy {
        SLOT_INDEX
    } else {
        INDEX
    };
    {
        let rel = format!("epoch-{epoch_num}/{index_name}");
        let pinned = PinnedFile::open_mirror(root, &rel, use_mmap)?;
        identities.insert(index_name.to_owned(), any_id(pinned.stamp.bytes));
        files.insert(index_name.to_owned(), pinned);
    }
    for opt in [TAIL, "archive-v2-meta.wincode"] {
        if ep_dir.join(opt).is_file() {
            let rel = format!("epoch-{epoch_num}/{opt}");
            let pinned = PinnedFile::open_mirror(root, &rel, use_mmap)?;
            identities.insert(opt.to_owned(), any_id(pinned.stamp.bytes));
            files.insert(opt.to_owned(), pinned);
        }
    }
    if ep_dir.join(MPHF).is_file() {
        let rel = format!("epoch-{epoch_num}/{MPHF}");
        let pinned = PinnedFile::open_mirror(root, &rel, false)?;
        files.insert(MPHF.to_owned(), pinned);
    }

    ensure!(
        identities[KEYS].length.is_multiple_of(32) && identities[HASHES].length.is_multiple_of(32),
        "fixed-width table length differs"
    );

    let message_schema = if ep_dir
        .join("archive-v2-message-schema-may24-pre-unknown-fallbacks-v1.marker")
        .is_file()
    {
        1u8
    } else if ep_dir
        .join("archive-v2-message-schema-current-v1.marker")
        .is_file()
    {
        0u8
    } else if epoch_num <= 2 {
        1u8
    } else {
        0u8
    };
    let metadata_schema = if ep_dir
        .join("archive-v2-metadata-schema-legacy-raw-error-v1.marker")
        .is_file()
    {
        1u8
    } else {
        0u8
    };

    // Derive exact remote blocks & signatures byte lengths directly from the slot/hot index.
    let votes_bytes = identities.get(VOTES).map_or(0, |id| id.length);
    let mut blocks_name: &'static str = BLOCKS;
    let index = if index_name == SLOT_INDEX_V2 || index_name == SLOT_INDEX {
        let dense_file = files.get(index_name).context("slot index is not local")?;
        let mut hdr_buf = [0u8; SLOT_INDEX_HEADER_LEN];
        if let Some(slice) = dense_file.slice(0, SLOT_INDEX_HEADER_LEN)? {
            hdr_buf.copy_from_slice(slice);
        } else {
            dense_file.file.read_exact_at(&mut hdr_buf, 0)?;
        }
        match parse_any_header(&hdr_buf).map_err(|e| anyhow!(e))? {
            AnySlotIndexHeader::V2(header) => {
                identities.insert(BLOCKS.to_owned(), any_id(header.blocks_bytes));
                identities.insert(SIGNATURES.to_owned(), any_id(header.signatures_bytes));
                load_dense_v2_index_with_header(
                    dense_file,
                    header,
                    first_slot,
                    last_slot,
                    &identities[BLOCKS],
                    &identities[SIGNATURES],
                    &identities[KEYS],
                    &identities[HASHES],
                    epoch_num,
                    StartupVerify::Metadata,
                )?
            }
            AnySlotIndexHeader::V3(header) => {
                blocks_name = BLOCKS_V3;
                identities.insert(BLOCKS_V3.to_owned(), any_id(header.blocks_bytes));
                load_dense_v3_index_with_header(
                    dense_file,
                    header,
                    first_slot,
                    last_slot,
                    &identities[BLOCKS_V3],
                    &identities[KEYS],
                    &identities[HASHES],
                    votes_bytes,
                    epoch_num,
                    StartupVerify::Metadata,
                )?
            }
            AnySlotIndexHeader::V1(_) => {
                return Err(anyhow!("unsupported BZSLOF1! mirror slot index"));
            }
        }
    } else {
        ensure!(
            files.contains_key(VOTES),
            "mirror sparse epoch-{epoch_num} requires vote_hash_registry.bin"
        );
        let index_file = files.get(INDEX).context("hot index is not local")?;
        let mut header = [0u8; ARCHIVE_V2_HOT_INDEX_HEADER_LEN];
        index_file.file.read_exact_at(&mut header, 0)?;
        let version = u16::from_le_bytes(header[8..10].try_into().unwrap());
        let level = i32::from_le_bytes(header[28..32].try_into().unwrap());
        ensure!(
            &header[..8] == ARCHIVE_V2_HOT_INDEX_MAGIC
                && (version == ARCHIVE_V2_HOT_INDEX_VERSION
                    || version == ARCHIVE_V3_HOT_INDEX_VERSION)
                && header[10..12] == [0, 0],
            "invalid Archive V2/V3 hot-block index header"
        );
        if version == ARCHIVE_V3_HOT_INDEX_VERSION {
            ensure!(
                is_valid_archive_v3_zstd_level(level),
                "Canonical V3 hot index requires zstd level 3, 6, or -1, got {level}"
            );
        }
        let row_count = u64::from_le_bytes(header[12..20].try_into().unwrap());
        let blocks_bytes = u64::from_le_bytes(header[20..28].try_into().unwrap());
        ensure!(
            row_count > 0 && row_count <= SLOTS,
            "invalid hot index row count"
        );
        let mut last_raw = [0u8; ARCHIVE_V2_HOT_INDEX_ROW_LEN];
        index_file.file.read_exact_at(
            &mut last_raw,
            HotIndex::row_offset((row_count - 1) as usize)?,
        )?;
        let last_row = decode_hot_index_row(&last_raw);
        let signatures_bytes = last_row
            .first_signature_ordinal
            .checked_add(u64::from(last_row.signature_count))
            .and_then(|s| s.checked_mul(64))
            .context("signature byte length overflows")?;

        identities.insert(BLOCKS.to_owned(), any_id(blocks_bytes));
        identities.insert(SIGNATURES.to_owned(), any_id(signatures_bytes));
        load_hot_index(
            &index_file.file,
            first_slot,
            last_slot,
            &identities[BLOCKS],
            &identities[SIGNATURES],
            source_prefix,
            generation,
            epoch_num,
            message_schema,
            metadata_schema,
            StartupVerify::Metadata,
        )?
    };
    let row_count_u64 = u64::from(index.row_count);
    let allow_omitted_votes = index
        .dense_v3_header()
        .is_some_and(|h| h.vote_hash_row_len == 0);
    let vote_hash_v2 = inspect_vote_hash_registry(
        files.get(VOTES),
        epoch_num,
        row_count_u64,
        allow_omitted_votes,
    )?;
    let (merged_blockhashes, hash_prefix, mut first_parent) = inspect_blockhash_registry(
        files
            .get(HASHES)
            .context("missing blockhash_registry.bin")?,
        epoch_num,
        row_count_u64,
    )?;

    let mut tail_schema = TailSchema::HashAndSlot40;
    if merged_blockhashes.is_none()
        && let Some(tail) = files.get(TAIL)
    {
        let is_v3_tail_len = tail.stamp.bytes
            >= (ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN as u64 + 40)
            && tail.stamp.bytes <= (ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN as u64 + 300 * 40)
            && (tail.stamp.bytes - ARCHIVE_V3_PREV_BLOCKHASH_TAIL_HEADER_LEN as u64)
                .is_multiple_of(40);
        if !is_v3_tail_len
            && tail.stamp.bytes > 0
            && !tail.stamp.bytes.is_multiple_of(40)
            && tail.stamp.bytes.is_multiple_of(32)
        {
            tail_schema = TailSchema::HashOnly32;
        }
        let width = match tail_schema {
            TailSchema::HashOnly32 => 32,
            TailSchema::HashAndSlot40 => 40,
        };
        ensure!(
            is_v3_tail_len
                || (tail.stamp.bytes <= 300 * width && tail.stamp.bytes.is_multiple_of(width)),
            "predecessor tail has invalid bounds"
        );
        if width == 40 && tail.stamp.bytes > 0 {
            let (mut calls, mut bytes) = (0, 0);
            let raw = tail.read(0, tail.stamp.bytes as usize, &mut calls, &mut bytes)?;
            if is_prev_blockhash_tail_v3(&raw) {
                let entries = decode_prev_blockhash_tail_v3(&raw, epoch_num, SLOTS)
                    .map_err(|e| anyhow!("invalid BZPHT001 predecessor tail: {e}"))?;
                if let Some(entry) = entries.last() {
                    first_parent = Some((entry.slot, entry.hash));
                }
            } else {
                ensure!(!is_v3_tail_len, "predecessor tail has invalid bounds");
                let mut previous = None;
                for record in raw.chunks_exact(40) {
                    let slot = u64::from_le_bytes(record[32..40].try_into()?);
                    ensure!(
                        slot < first_slot
                            && slot >= first_slot.saturating_sub(SLOTS)
                            && previous.is_none_or(|value| value < slot),
                        "predecessor tail slots differ from the previous epoch"
                    );
                    previous = Some(slot);
                    first_parent = Some((slot, record[..32].try_into()?));
                }
            }
        }
    }

    let pubkey_index = if let Some(mphf_pinned) = files.get(MPHF) {
        let idx = FileBackedKeyIndex::load_file(mphf_pinned.file.try_clone()?, Path::new(MPHF))
            .with_context(|| format!("load epoch-{epoch_num} registry.mphf"))?;
        let expected_entries = usize::try_from(identities[KEYS].length / 32)
            .context("registry key count exceeds usize")?;
        ensure!(
            idx.len() == expected_entries,
            "epoch-{epoch_num} registry.mphf entries ({}) differ from registry.bin ({expected_entries})",
            idx.len()
        );
        Some(idx)
    } else {
        None
    };

    let expected_build_id = index
        .dense_v3_header()
        .map(|h| h.build_id)
        .filter(|b| *b != [0u8; 16]);
    if let (Some(expected_bid), Some(vh)) = (expected_build_id, vote_hash_v2.as_ref()) {
        ensure!(
            vh.build_id == expected_bid,
            "epoch-{epoch_num} BZVHR002 vote_hash_registry.bin build_id differs from slot_offsets.bin"
        );
    }
    let frame0 = match Frame0Sidecar::open_optional(
        root,
        epoch_num,
        index.row_count,
        expected_build_id,
        use_mmap,
    ) {
        Ok(f0) => f0,
        Err(err) => {
            eprintln!("ignoring invalid frame0 sidecar for epoch-{epoch_num}: {err:#}");
            None
        }
    };
    let slot_refs = match SlotRefsSidecar::open_optional(root, epoch_num, index.row_count, use_mmap)
    {
        Ok(sr) => sr,
        Err(err) => {
            eprintln!("ignoring invalid slot-refs sidecar for epoch-{epoch_num}: {err:#}");
            None
        }
    };

    let tables_mapped = Epoch::compute_tables_mapped(&files);
    let epoch = Epoch {
        epoch: epoch_num,
        message_schema,
        metadata_schema,
        tail_schema,
        identities: identities
            .into_iter()
            .map(|(name, identity)| NamedSourceObject { name, identity })
            .collect(),
        files,
        blocks_name,
        index_name,
        index,
        frame0,
        slot_refs,
        pubkey_index,
        hash_prefix,
        merged_blockhashes,
        vote_hash_v2,
        first_parent,
        tables_mapped,
        last_checked_ms: AtomicU64::new(0),
    };
    epoch.check_files()?;
    Ok(Some(epoch))
}

#[cfg(test)]
mod tests {
    use super::*;
    use blockzilla_archive_v2::write_archive_v2_hot_block_index;
    use blockzilla_get_block::slot_index::SLOT_INDEX_V3_ROW_LEN;
    use blockzilla_get_block::slot_references::SlotReferences;
    use serde_json::{Value, json};
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("epoch-1");
        fs::create_dir(&directory).unwrap();
        let rows = [
            ArchiveV2HotBlockIndexRow {
                block_id: 0,
                slot: SLOTS,
                compressed_offset: 0,
                compressed_len: 4,
                uncompressed_len: 40,
                tx_count: 1,
                first_tx_ordinal: 0,
                first_signature_ordinal: 0,
                signature_count: 1,
            },
            ArchiveV2HotBlockIndexRow {
                block_id: 1,
                slot: SLOTS + 2,
                compressed_offset: 4,
                compressed_len: 5,
                uncompressed_len: 50,
                tx_count: 1,
                first_tx_ordinal: 1,
                first_signature_ordinal: 1,
                signature_count: 1,
            },
        ];
        write_archive_v2_hot_block_index(&directory.join(INDEX), 9, 1, 0, &rows).unwrap();
        fs::write(directory.join(KEYS), [[1u8; 32], [2; 32]].concat()).unwrap();
        fs::write(
            directory.join(HASHES),
            [[9u8; 32], [10; 32], [11; 32]].concat(),
        )
        .unwrap();
        fs::write(directory.join(VOTES), [0u8; 130]).unwrap();
        let mut tail = [9u8; 32].to_vec();
        tail.extend_from_slice(&(SLOTS - 1).to_le_bytes());
        fs::write(directory.join(TAIL), tail).unwrap();
        fs::write(directory.join("archive-v2-meta.wincode"), [0u8; 64]).unwrap();
        let mut objects = Vec::new();
        for name in [INDEX, KEYS, HASHES, VOTES, TAIL, "archive-v2-meta.wincode"] {
            let path = directory.join(name);
            let bytes = fs::read(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
            objects.push(json!({"name":name,"identity":{"length":bytes.len(),"etag":format!("\"{name}\"")},
                "relative_path":format!("epoch-1/{name}"),"sha256":hex::encode(Sha256::digest(&bytes))}));
        }
        objects.push(json!({"name":BLOCKS,"identity":{"length":9,"etag":"\"blocks\""}}));
        objects.push(json!({"name":SIGNATURES,"identity":{"length":128,"etag":"\"signatures\""}}));
        let value = json!({"version":1,"source_prefix":"compact-v2/test","generation":"test-v1",
            "epochs":[{"epoch":1,"message_schema":0,"metadata_schema":0,"tail_schema":"hash_and_slot40","objects":objects}]});
        let path = temp.path().join("catalog.json");
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        (temp, path)
    }

    fn request(catalog: &Catalog, slot: u64) -> ResolveRequestV1 {
        let first = slot == SLOTS;
        ResolveRequestV1 {
            version: 1,
            source: catalog.pending(slot).unwrap().unwrap(),
            hot_sha256: "ab".repeat(32),
            references: SlotReferences {
                slot,
                parent_slot: if first { SLOTS - 1 } else { SLOTS },
                blockhash_id: if first { 1 } else { 2 },
                previous_blockhash_id: if first { 0 } else { 1 },
                signature_counts: vec![1],
                pubkeys: vec![1, 2],
                blockhashes: if first { vec![0, 1] } else { vec![1, 2] },
                votes: vec![],
            },
        }
    }

    #[test]
    fn resolves_only_local_id_windows_and_preserves_real_parent() {
        let (temp, path) = fixture();
        let catalog = Catalog::load(temp.path(), &path).unwrap();
        assert!(catalog.pending(SLOTS + 1).unwrap().is_none());
        assert!(catalog.pending(SLOTS * 2).unwrap().is_none());
        for slot in [SLOTS, SLOTS + 2] {
            let resolved = catalog.resolve(&request(&catalog, slot)).unwrap();
            let locator = &resolved.resolution.locator;
            assert_eq!(locator.blockhash, [if slot == SLOTS { 10 } else { 11 }; 32]);
            assert_eq!(
                locator.previous_blockhash,
                [if slot == SLOTS { 9 } else { 10 }; 32]
            );
            assert_eq!(resolved.pread_calls, 0);
            assert_eq!(resolved.pread_bytes, 128);
            assert_eq!(resolved.resolution.signature_counts, [1]);
        }
    }

    #[test]
    fn oversized_unselected_reward_row_does_not_reject_the_epoch() {
        for (compressed, decoded) in [(48 * 1024 * 1024 + 1, 40), (4, 64 * 1024 * 1024 + 1)] {
            let (temp, path) = fixture();
            let index_path = temp.path().join("epoch-1").join(INDEX);
            let mut index = read_archive_v2_hot_block_index_file(
                File::open(&index_path).unwrap(),
                Path::new(INDEX),
            )
            .unwrap();
            index.rows[0].compressed_len = compressed;
            index.rows[0].uncompressed_len = decoded;
            index.rows[1].compressed_offset = u64::from(compressed);
            let blob_bytes = u64::from(compressed) + u64::from(index.rows[1].compressed_len);
            fs::set_permissions(&index_path, fs::Permissions::from_mode(0o644)).unwrap();
            write_archive_v2_hot_block_index(&index_path, blob_bytes, 1, 0, &index.rows).unwrap();
            fs::set_permissions(&index_path, fs::Permissions::from_mode(0o444)).unwrap();
            let mut value: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            for object in value["epochs"][0]["objects"].as_array_mut().unwrap() {
                if object["name"] == INDEX {
                    object["sha256"] =
                        json!(hex::encode(Sha256::digest(fs::read(&index_path).unwrap())));
                } else if object["name"] == BLOCKS {
                    object["identity"]["length"] = json!(blob_bytes);
                }
            }
            fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
            let catalog = Catalog::load(temp.path(), &path).unwrap();
            let normal = request(&catalog, SLOTS + 2);
            assert!(catalog.resolve(&normal).is_ok());
            assert!(catalog.pending(SLOTS).is_err());
            let epoch = catalog.get_epoch(1).unwrap().unwrap();
            let oversized = epoch
                .pending(
                    catalog.source_prefix(),
                    catalog.generation(),
                    epoch.read_row(0).unwrap(),
                )
                .unwrap();
            assert!(
                oversized
                    .validate_source_geometry(catalog.source_prefix(), catalog.generation(), SLOTS)
                    .is_ok()
            );
            assert!(
                oversized
                    .validate(catalog.source_prefix(), catalog.generation(), SLOTS)
                    .is_err()
            );
            let mut selected = normal;
            selected.source = oversized;
            selected.references.slot = SLOTS;
            assert!(catalog.resolve(&selected).is_err());
        }
    }

    #[test]
    fn source_parent_and_hash_ordinal_mismatches_fail_before_resolution() {
        let (temp, path) = fixture();
        let catalog = Catalog::load(temp.path(), &path).unwrap();
        let mut bad = request(&catalog, SLOTS);
        bad.source.blocks.etag = "\"other\"".into();
        assert!(catalog.resolve(&bad).is_err());
        let mut bad = request(&catalog, SLOTS);
        bad.references.parent_slot -= 1;
        assert!(catalog.resolve(&bad).is_err());
        let mut bad = request(&catalog, SLOTS);
        bad.references.blockhash_id = 2;
        bad.references.blockhashes = vec![0, 2];
        assert!(catalog.resolve(&bad).is_err());
        let mut bad = request(&catalog, SLOTS + 2);
        bad.references.parent_slot = SLOTS - 1;
        assert!(catalog.resolve(&bad).is_err());
    }

    #[test]
    fn startup_rejects_sha_mutability_and_symlink_mismatches() {
        let (temp, path) = fixture();
        let mut value: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        value["epochs"][0]["objects"][0]["sha256"] = json!("00".repeat(32));
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(Catalog::load(temp.path(), &path).is_err());
        let (temp, path) = fixture();
        fs::set_permissions(
            temp.path().join("epoch-1").join(KEYS),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(Catalog::load(temp.path(), &path).is_err());
        let (temp, path) = fixture();
        let original = temp.path().join("epoch-1").join(KEYS);
        fs::rename(&original, temp.path().join("keys.bin")).unwrap();
        symlink(temp.path().join("keys.bin"), &original).unwrap();
        assert!(Catalog::load(temp.path(), &path).is_err());
    }

    #[test]
    fn pending_needs_no_files_but_resolve_rejects_post_startup_mutation() {
        let (temp, path) = fixture();
        let catalog = Catalog::load(temp.path(), &path).unwrap();
        let good = request(&catalog, SLOTS);
        let key_path = temp.path().join("epoch-1").join(KEYS);
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&key_path, [7u8; 64]).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o444)).unwrap();
        assert!(catalog.resolve(&good).is_err());
        fs::remove_dir_all(temp.path().join("epoch-1")).unwrap();
        assert_eq!(catalog.pending(SLOTS).unwrap(), Some(good.source));
    }

    #[test]
    fn metadata_startup_and_multi_stride_index_match_sha256_mode() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("epoch-1");
        fs::create_dir(&directory).unwrap();
        let count = 600usize;
        let mut rows = Vec::with_capacity(count);
        for i in 0..count {
            rows.push(ArchiveV2HotBlockIndexRow {
                block_id: i as u32,
                slot: SLOTS + (i as u64) * 3,
                compressed_offset: (i as u64) * 4,
                compressed_len: 4,
                uncompressed_len: 40,
                tx_count: 1,
                first_tx_ordinal: i as u64,
                first_signature_ordinal: i as u64,
                signature_count: 1,
            });
        }
        let blob_bytes = (count as u64) * 4;
        write_archive_v2_hot_block_index(&directory.join(INDEX), blob_bytes, 1, 0, &rows).unwrap();
        fs::write(directory.join(KEYS), [[1u8; 32], [2; 32]].concat()).unwrap();
        fs::write(directory.join(HASHES), vec![9u8; (count + 1) * 32]).unwrap();
        fs::write(directory.join(VOTES), [0u8; 130]).unwrap();
        let mut objects = Vec::new();
        for name in [INDEX, KEYS, HASHES, VOTES] {
            let p = directory.join(name);
            let bytes = fs::read(&p).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o444)).unwrap();
            objects.push(json!({"name":name,"identity":{"length":bytes.len(),"etag":format!("\"{name}\"")},
                "relative_path":format!("epoch-1/{name}"),"sha256":hex::encode(Sha256::digest(&bytes))}));
        }
        objects.push(json!({"name":BLOCKS,"identity":{"length":blob_bytes,"etag":"\"blocks\""}}));
        objects
            .push(json!({"name":SIGNATURES,"identity":{"length":(count * 64),"etag":"\"sigs\""}}));
        let manifest_path = temp.path().join("catalog.json");
        fs::write(
            &manifest_path,
            serde_json::to_vec(&json!({
                "version": 1,
                "source_prefix": "compact-v2/test",
                "generation": "test-v1",
                "epochs": [{"epoch": 1, "message_schema": 0, "metadata_schema": 0, "tail_schema": "hash_only32", "objects": objects}]
            }))
            .unwrap(),
        )
        .unwrap();

        let full = Catalog::load(temp.path(), &manifest_path).unwrap();
        let meta =
            Catalog::load_with_verification(temp.path(), &manifest_path, StartupVerify::Metadata)
                .unwrap();
        let HotIndexKind::Sparse { stride_slots } = &meta.get_epoch(1).unwrap().unwrap().index.kind
        else {
            panic!("expected sparse hot index");
        };
        assert_eq!(stride_slots.len(), 3);
        for probe in [
            SLOTS,
            SLOTS + 255 * 3,
            SLOTS + 256 * 3,
            SLOTS + 599 * 3,
            SLOTS + 1,
        ] {
            assert_eq!(full.pending(probe).unwrap(), meta.pending(probe).unwrap());
        }
    }

    #[test]
    fn prefix_cache_and_parallel_batched_reads_match_serial_and_reduce_preads() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("epoch-1");
        fs::create_dir(&directory).unwrap();
        let rows = [ArchiveV2HotBlockIndexRow {
            block_id: 0,
            slot: SLOTS,
            compressed_offset: 0,
            compressed_len: 4,
            uncompressed_len: 40,
            tx_count: 1,
            first_tx_ordinal: 0,
            first_signature_ordinal: 0,
            signature_count: 1,
        }];
        write_archive_v2_hot_block_index(&directory.join(INDEX), 4, 1, 0, &rows).unwrap();
        // Build a 100,000-key registry (> 2 MiB prefix of 65,536 keys!) with deterministic values
        let total_keys = 100_000u32;
        let mut reg_bytes = Vec::with_capacity((total_keys as usize) * 32);
        for id in 1..=total_keys {
            let mut pk = [0u8; 32];
            pk[0..4].copy_from_slice(&id.to_le_bytes());
            pk[28..32].copy_from_slice(&id.to_be_bytes());
            reg_bytes.extend_from_slice(&pk);
        }
        fs::write(directory.join(KEYS), &reg_bytes).unwrap();
        fs::write(directory.join(HASHES), [[9u8; 32], [10; 32]].concat()).unwrap();
        fs::write(directory.join(VOTES), [0u8; 65]).unwrap();
        let mut tail = [9u8; 32].to_vec();
        tail.extend_from_slice(&(SLOTS - 1).to_le_bytes());
        fs::write(directory.join(TAIL), tail).unwrap();
        let mut objects = Vec::new();
        for name in [INDEX, KEYS, HASHES, VOTES, TAIL] {
            let p = directory.join(name);
            let bytes = fs::read(&p).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o444)).unwrap();
            objects.push(json!({"name":name,"identity":{"length":bytes.len(),"etag":format!("\"{name}\"")},
                "relative_path":format!("epoch-1/{name}"),"sha256":hex::encode(Sha256::digest(&bytes))}));
        }
        objects.push(json!({"name":BLOCKS,"identity":{"length":4,"etag":"\"blocks\""}}));
        objects.push(json!({"name":SIGNATURES,"identity":{"length":64,"etag":"\"sigs\""}}));
        let manifest_path = temp.path().join("catalog.json");
        fs::write(
            &manifest_path,
            serde_json::to_vec(&json!({
                "version": 1,
                "source_prefix": "compact-v2/test",
                "generation": "test-v1",
                "epochs": [{"epoch": 1, "message_schema": 0, "metadata_schema": 0, "tail_schema": "hash_and_slot40", "objects": objects}]
            }))
            .unwrap(),
        )
        .unwrap();

        // Mix 40 hot keys inside <= 65,536 (widely spaced > 4 KiB apart!) and 60 scattered cold keys > 65,536
        let mut pubkeys = Vec::new();
        for i in 0..40u32 {
            pubkeys.push(1 + i * 1_500);
        }
        for i in 0..60u32 {
            pubkeys.push(65_537 + i * 500);
        }
        pubkeys.sort_unstable();

        let serial = Catalog::load_with_options(
            temp.path(),
            &manifest_path,
            CatalogOptions {
                verify: StartupVerify::Metadata,
                registry_prefix_cache_bytes: 0,
                io_threads: 0,
                use_mmap: false,
            },
        )
        .unwrap();
        let req = ResolveRequestV1 {
            version: 1,
            source: serial.pending(SLOTS).unwrap().unwrap(),
            hot_sha256: "ab".repeat(32),
            references: SlotReferences {
                slot: SLOTS,
                parent_slot: SLOTS - 1,
                blockhash_id: 1,
                previous_blockhash_id: 0,
                signature_counts: vec![1],
                pubkeys,
                blockhashes: vec![0, 1],
                votes: vec![],
            },
        };
        let baseline = serial.resolve(&req).unwrap();
        assert_eq!(baseline.pread_calls, 101); // 40 hot + 60 cold + 1 blockhash

        // Parallel I/O without prefix cache: exact same resolution & pread count
        let parallel = Catalog::load_with_options(
            temp.path(),
            &manifest_path,
            CatalogOptions {
                verify: StartupVerify::Metadata,
                registry_prefix_cache_bytes: 0,
                io_threads: 8,
                use_mmap: false,
            },
        )
        .unwrap();
        let par_res = parallel.resolve(&req).unwrap();
        assert_eq!(par_res.pread_calls, baseline.pread_calls);
        assert_eq!(par_res.pread_bytes, baseline.pread_bytes);
        assert_eq!(
            par_res.resolution.access_suffix(),
            baseline.resolution.access_suffix()
        );

        // Zero-syscall mmap mode: exact same resolution with 0 pread syscalls!
        let mapped = Catalog::load_with_options(
            temp.path(),
            &manifest_path,
            CatalogOptions {
                verify: StartupVerify::Metadata,
                registry_prefix_cache_bytes: 0,
                io_threads: 0,
                use_mmap: true,
            },
        )
        .unwrap();
        let mapped_res = mapped.resolve(&req).unwrap();
        assert_eq!(mapped_res.pread_calls, 0);
        assert_eq!(
            mapped_res.resolution.access_suffix(),
            baseline.resolution.access_suffix()
        );

        // Parallel I/O WITH 2 MiB prefix cache: first call warms prefix, second call skips all 40 hot preads!
        let cached = Arc::new(
            Catalog::load_with_options(
                temp.path(),
                &manifest_path,
                CatalogOptions {
                    verify: StartupVerify::Metadata,
                    registry_prefix_cache_bytes: 8 * 1024 * 1024,
                    io_threads: 8,
                    use_mmap: false,
                },
            )
            .unwrap(),
        );
        let warm1 = cached.resolve(&req).unwrap();
        assert_eq!(
            warm1.resolution.access_suffix(),
            baseline.resolution.access_suffix()
        );
        // 1 prefix load (2 MiB) + 60 cold preads + 1 blockhash = 62 (down from 101!)
        assert_eq!(warm1.pread_calls, 62);
        let warm2 = cached.resolve(&req).unwrap();
        assert_eq!(
            warm2.resolution.access_suffix(),
            baseline.resolution.access_suffix()
        );
        // Prefix hit in RAM: ONLY 60 cold preads + 1 blockhash = 61!
        assert_eq!(warm2.pread_calls, 61);

        // Hammer concurrently from 8 threads to verify multi-job IoPool thread safety
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let cat = Arc::clone(&cached);
                let r = req.clone();
                let exp = baseline.resolution.access_suffix().to_vec();
                thread::spawn(move || {
                    for _ in 0..10 {
                        let out = cat.resolve(&r).unwrap();
                        assert_eq!(out.pread_calls, 61);
                        assert_eq!(out.resolution.access_suffix(), exp.as_slice());
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    }

    #[test]
    fn v3_catalog_with_bzpht001_and_mphf_exact_lookup() {
        use blockzilla_archive_v2::{
            ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD, ArchiveV3PrevBlockhashTailEntry,
            encode_prev_blockhash_tail_v3, write_archive_v3_hot_block_index,
        };
        use blockzilla_registry::registry::KeyIndex;

        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("epoch-1");
        fs::create_dir(&directory).unwrap();
        let rows = [
            ArchiveV2HotBlockIndexRow {
                block_id: 0,
                slot: SLOTS,
                compressed_offset: 0,
                compressed_len: 4,
                uncompressed_len: 40,
                tx_count: 1,
                first_tx_ordinal: 0,
                first_signature_ordinal: 0,
                signature_count: 1,
            },
            ArchiveV2HotBlockIndexRow {
                block_id: 1,
                slot: SLOTS + 2,
                compressed_offset: 4,
                compressed_len: 5,
                uncompressed_len: 50,
                tx_count: 1,
                first_tx_ordinal: 1,
                first_signature_ordinal: 1,
                signature_count: 1,
            },
        ];
        write_archive_v3_hot_block_index(
            &directory.join(INDEX),
            9,
            6,
            ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD,
            &rows,
        )
        .unwrap();
        let keys: Vec<[u8; 32]> = (1u32..=128)
            .map(|i| {
                let mut k = [0u8; 32];
                k[0..4].copy_from_slice(&i.to_le_bytes());
                k[28..32].copy_from_slice(&(!i).to_le_bytes());
                k
            })
            .collect();
        let mut reg_bytes = Vec::with_capacity(keys.len() * 32);
        for k in &keys {
            reg_bytes.extend_from_slice(k);
        }
        fs::write(directory.join(KEYS), &reg_bytes).unwrap();
        KeyIndex::build_from_slice_low_memory(&keys)
            .write(&directory.join(MPHF))
            .unwrap();
        fs::write(
            directory.join(HASHES),
            [[9u8; 32], [10; 32], [11; 32]].concat(),
        )
        .unwrap();
        fs::write(directory.join(VOTES), [0u8; 130]).unwrap();
        let v3_tail = encode_prev_blockhash_tail_v3(
            1,
            &[
                ArchiveV3PrevBlockhashTailEntry {
                    hash: [8u8; 32],
                    slot: SLOTS - 2,
                },
                ArchiveV3PrevBlockhashTailEntry {
                    hash: [9u8; 32],
                    slot: SLOTS - 1,
                },
            ],
            SLOTS,
        )
        .unwrap();
        fs::write(directory.join(TAIL), &v3_tail).unwrap();
        fs::write(directory.join("archive-v2-meta.wincode"), [0u8; 64]).unwrap();

        let mut objects = Vec::new();
        for name in [
            INDEX,
            KEYS,
            MPHF,
            HASHES,
            VOTES,
            TAIL,
            "archive-v2-meta.wincode",
        ] {
            let path = directory.join(name);
            let bytes = fs::read(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
            objects.push(json!({
                "name": name,
                "identity": { "length": bytes.len(), "etag": format!("\"{name}\"") },
                "relative_path": format!("epoch-1/{name}"),
                "sha256": hex::encode(Sha256::digest(&bytes)),
            }));
        }
        objects.push(json!({"name": BLOCKS, "identity": {"length": 9, "etag": "\"blocks\""}}));
        objects.push(
            json!({"name": SIGNATURES, "identity": {"length": 128, "etag": "\"signatures\""}}),
        );
        let manifest_path = temp.path().join("catalog.json");
        fs::write(
            &manifest_path,
            serde_json::to_vec(&json!({
                "version": 1,
                "source_prefix": "compact-v3",
                "generation": "v3-test-v1",
                "epochs": [{
                    "epoch": 1,
                    "message_schema": 0,
                    "metadata_schema": 0,
                    "tail_schema": "hash_and_slot40",
                    "objects": objects,
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        for verify in [StartupVerify::Sha256, StartupVerify::Metadata] {
            let cat = Catalog::load_with_options(
                temp.path(),
                &manifest_path,
                CatalogOptions {
                    verify,
                    registry_prefix_cache_bytes: 1024 * 1024,
                    io_threads: 4,
                    use_mmap: true,
                },
            )
            .unwrap();
            assert!(cat.has_pubkey_index(1));
            assert!(!cat.has_pubkey_index(2));
            // Verify every single registered pubkey resolves to its exact 1-based ID
            for (idx, k) in keys.iter().enumerate() {
                assert_eq!(cat.lookup_pubkey_id(1, k).unwrap(), Some(idx as u32 + 1));
            }
            // Verify absent key returns None (0% FP)
            assert_eq!(cat.lookup_pubkey_id(1, &[0xeeu8; 32]).unwrap(), None);
            // Verify negative blockhash lookup through BZPHT001 works end-to-end
            let req = ResolveRequestV1 {
                version: 1,
                source: cat.pending(SLOTS).unwrap().unwrap(),
                hot_sha256: "cd".repeat(32),
                references: SlotReferences {
                    slot: SLOTS,
                    parent_slot: SLOTS - 1,
                    blockhash_id: 1,
                    previous_blockhash_id: 0,
                    signature_counts: vec![1],
                    pubkeys: vec![1, 128],
                    blockhashes: vec![-2, -1, 0, 1],
                    votes: vec![],
                },
            };
            let resolved = cat.resolve(&req).unwrap();
            assert_eq!(resolved.resolution.locator.blockhash, [10u8; 32]);
            assert_eq!(resolved.resolution.locator.previous_blockhash, [9u8; 32]);
            let encoded =
                blockzilla_get_block::slot_resolution::encode(&resolved.resolution).unwrap();
            let checked = blockzilla_get_block::slot_resolution::decode_checked(&encoded).unwrap();
            let access = checked.into_access(vec![0u8; 64]).unwrap();
            assert_eq!(access.blockhashes.len(), 4);
            assert_eq!(access.blockhashes[0].id, -2);
            assert_eq!(access.blockhashes[0].blockhash, [8u8; 32]);
            assert_eq!(access.blockhashes[1].id, -1);
            assert_eq!(access.blockhashes[1].blockhash, [9u8; 32]);
            assert_eq!(resolved.pread_calls, 0);
        }

        // Write BZSR01 slot-refs.{index,zstd} sidecar and test direct single-RTT resolution
        // under BOTH catalog.json mode AND zero-catalog load_from_mirror_dir mode!
        use crate::slot_refs::{
            SLOT_REFS_DATA, SLOT_REFS_INDEX, SlotRefsIndexRow, encode_frame, encode_index_header,
            encode_index_row,
        };
        let r0 = SlotReferences {
            slot: SLOTS,
            parent_slot: SLOTS - 1,
            blockhash_id: 1,
            previous_blockhash_id: 0,
            signature_counts: vec![1],
            pubkeys: vec![1, 128],
            blockhashes: vec![-2, -1, 0, 1],
            votes: vec![],
        };
        let r1 = SlotReferences {
            slot: SLOTS + 2,
            parent_slot: SLOTS,
            blockhash_id: 2,
            previous_blockhash_id: 1,
            signature_counts: vec![1],
            pubkeys: vec![2, 64],
            blockhashes: vec![1, 2],
            votes: vec![],
        };
        let mut sr_data = Vec::new();
        let mut sr_rows = Vec::new();
        let mut frame_buf = Vec::new();
        for refs in [&r0, &r1] {
            encode_frame(refs, &mut frame_buf).unwrap();
            let comp = zstd::bulk::compress(&frame_buf, 3).unwrap();
            sr_rows.push(SlotRefsIndexRow {
                offset: sr_data.len() as u64,
                compressed_len: comp.len() as u32,
                uncompressed_len: frame_buf.len() as u32,
            });
            sr_data.extend_from_slice(&comp);
        }
        let mut sr_idx = encode_index_header(2, sr_data.len() as u64).to_vec();
        for row in &sr_rows {
            sr_idx.extend_from_slice(&encode_index_row(*row));
        }
        fs::write(directory.join(SLOT_REFS_DATA), &sr_data).unwrap();
        fs::write(directory.join(SLOT_REFS_INDEX), &sr_idx).unwrap();

        for cat in [
            Catalog::load(temp.path(), &manifest_path).unwrap(),
            Catalog::load_from_mirror_dir(
                temp.path(),
                "compact-v3".to_owned(),
                "v3-test-v1".to_owned(),
            )
            .unwrap(),
        ] {
            assert!(cat.has_slot_refs(SLOTS));
            assert!(cat.has_pubkey_index(1));
            assert_eq!(cat.lookup_pubkey_id(1, &keys[127]).unwrap(), Some(128));
            assert!(cat.resolve_slot_direct(SLOTS + 1).unwrap().is_none());
            let direct = cat.resolve_slot_direct(SLOTS).unwrap().unwrap();
            assert_eq!(direct.pread_calls, 0);
            assert_eq!(direct.resolution.locator.blockhash, [10u8; 32]);
            assert_eq!(direct.resolution.locator.previous_blockhash, [9u8; 32]);
            let direct2 = cat.resolve_slot_direct(SLOTS + 2).unwrap().unwrap();
            assert_eq!(direct2.pread_calls, 0);
            assert_eq!(direct2.resolution.locator.blockhash, [11u8; 32]);
            assert_eq!(direct2.resolution.locator.previous_blockhash, [10u8; 32]);
        }
    }

    #[test]
    fn bzslof2_and_bzf002_minimal_v3_layout_roundtrips_without_legacy_files() {
        use blockzilla_archive_v2::{
            ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO, ArchiveV3BlockhashRegistryHeader,
            Frame0IndexRow, encode_frame0_index_row, encode_frame0_v2_header,
            encode_merged_blockhash_registry_v3,
        };
        use blockzilla_get_block::slot_index::{
            SLOT_INDEX_FLAG_CANONICAL_V3, SLOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD, SlotIndexRowV2,
            encode_header_v2, encode_row_v2,
        };

        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("epoch-1");
        fs::create_dir(&dir).unwrap();

        let keys: Vec<[u8; 32]> = (1u8..=4).map(|i| [i; 32]).collect();
        let keys_raw: Vec<u8> = keys.iter().flat_map(|k| *k).collect();
        fs::write(dir.join(KEYS), &keys_raw).unwrap();

        let bh_hdr = ArchiveV3BlockhashRegistryHeader {
            epoch: 1,
            tail_count: 2,
            flags: ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO,
            prev_last_slot: SLOTS - 1,
        };
        let bh_raw = encode_merged_blockhash_registry_v3(
            &bh_hdr,
            &[[8u8; 32], [9u8; 32]],
            &[[10u8; 32], [11u8; 32]],
            SLOTS,
        )
        .unwrap();
        fs::write(dir.join(HASHES), &bh_raw).unwrap();
        fs::write(dir.join(VOTES), [0u8; 130]).unwrap();

        // Build unified single-file BZF002 frame0.zstd (no frame0.index!).
        let f0_0 = ArchiveV3Frame0Header {
            format_version: 0,
            slot: SLOTS,
            parent_slot: SLOTS - 1,
            blockhash_id: 1,
            previous_blockhash_id: 0,
            block_time: Some(1_700_000_000),
            block_height: Some(100),
            tx_count: 1,
            frame1a_compressed_len: 0,
            reward_count: 0,
            has_rewards_envelope: false,
            slot_stored_lens: [2, 1, 1],
            block_pubkey_ids: vec![1, 2],
            block_pubkey_raws: vec![],
            reward_only_pubkey_ids: vec![],
            reward_only_pubkey_raws: vec![],
            block_program_ids: vec![],
            block_program_raws: vec![],
            block_blockhash_ids: vec![-2, -1, 0, 1],
            block_vote_refs: vec![],
            block_mints: vec![],
            signature_counts: vec![1],
        };
        let f0_1 = ArchiveV3Frame0Header {
            format_version: 0,
            slot: SLOTS + 2, // SLOTS + 1 is skipped!
            parent_slot: SLOTS,
            blockhash_id: 2,
            previous_blockhash_id: 1,
            block_time: Some(1_700_000_001),
            block_height: Some(101),
            tx_count: 1,
            frame1a_compressed_len: 0,
            reward_count: 0,
            has_rewards_envelope: false,
            slot_stored_lens: [3, 1, 1],
            block_pubkey_ids: vec![3, 4],
            block_pubkey_raws: vec![],
            reward_only_pubkey_ids: vec![],
            reward_only_pubkey_raws: vec![],
            block_program_ids: vec![],
            block_program_raws: vec![],
            block_blockhash_ids: vec![1, 2],
            block_vote_refs: vec![],
            block_mints: vec![],
            signature_counts: vec![1],
        };
        let mut f0_payloads = Vec::new();
        let mut f0_rows = Vec::new();
        for f0 in [&f0_0, &f0_1] {
            let mut raw = Vec::new();
            f0.encode_into(&mut raw).unwrap();
            let comp = zstd::bulk::compress(&raw, 3).unwrap();
            f0_rows.push(Frame0IndexRow {
                offset: f0_payloads.len() as u64,
                compressed_len: comp.len() as u32,
                uncompressed_len: raw.len() as u32,
            });
            f0_payloads.extend_from_slice(&comp);
        }
        let mut bzf002 = encode_frame0_v2_header(2, f0_payloads.len() as u64).to_vec();
        for r in &f0_rows {
            bzf002.extend_from_slice(&encode_frame0_index_row(*r));
        }
        bzf002.extend_from_slice(&f0_payloads);
        fs::write(dir.join(FRAME0_SIDECAR_DATA), &bzf002).unwrap();

        let r0_hot = ArchiveV2HotBlockIndexRow {
            block_id: 0,
            slot: SLOTS,
            compressed_offset: 0,
            compressed_len: f0_rows[0].compressed_len + 4,
            uncompressed_len: 40,
            tx_count: 1,
            first_tx_ordinal: 0,
            first_signature_ordinal: 0,
            signature_count: 1,
        };
        let r1_hot = ArchiveV2HotBlockIndexRow {
            block_id: 1,
            slot: SLOTS + 2,
            compressed_offset: u64::from(r0_hot.compressed_len),
            compressed_len: f0_rows[1].compressed_len + 5,
            uncompressed_len: 50,
            tx_count: 1,
            first_tx_ordinal: 1,
            first_signature_ordinal: 1,
            signature_count: 1,
        };
        let blocks_bytes = u64::from(r0_hot.compressed_len) + u64::from(r1_hot.compressed_len);
        let dense_hdr = SlotIndexHeaderV2 {
            flags: SLOT_INDEX_FLAG_CANONICAL_V3 | SLOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD,
            epoch: 1,
            first_slot: SLOTS,
            slot_count: SLOTS,
            blocks_bytes,
            signatures_bytes: 128,
            registry_bytes: keys_raw.len() as u64,
            blockhash_registry_bytes: bh_raw.len() as u64,
            prev_last_slot: SLOTS - 1,
            block_count: 2,
        };
        let mut dense_bytes = vec![0u8; dense_hdr.file_len().unwrap() as usize];
        dense_bytes[..SLOT_INDEX_HEADER_LEN]
            .copy_from_slice(&encode_header_v2(&dense_hdr).unwrap());
        let row0 = encode_row_v2(&SlotIndexRowV2 {
            hot: r0_hot,
            frame0_compressed_len: f0_rows[0].compressed_len,
        });
        let row1 = encode_row_v2(&SlotIndexRowV2 {
            hot: r1_hot,
            frame0_compressed_len: f0_rows[1].compressed_len,
        });
        dense_bytes[SLOT_INDEX_HEADER_LEN..SLOT_INDEX_HEADER_LEN + SLOT_INDEX_V2_ROW_LEN]
            .copy_from_slice(&row0);
        dense_bytes[SLOT_INDEX_HEADER_LEN + 2 * SLOT_INDEX_V2_ROW_LEN
            ..SLOT_INDEX_HEADER_LEN + 3 * SLOT_INDEX_V2_ROW_LEN]
            .copy_from_slice(&row1);
        fs::write(dir.join(SLOT_INDEX_V2), &dense_bytes).unwrap();

        // Notice: ZERO archive-v2-blocks.index, ZERO archive-v2-meta.wincode,
        // ZERO prev_blockhash_tail.bin, ZERO frame0.index!
        let mut objects = Vec::new();
        for name in [SLOT_INDEX_V2, KEYS, HASHES, VOTES] {
            let path = dir.join(name);
            let bytes = fs::read(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
            objects.push(json!({
                "name": name,
                "identity": {"length": bytes.len(), "etag": format!("\"{name}\"")},
                "relative_path": format!("epoch-1/{name}"),
                "sha256": hex::encode(Sha256::digest(&bytes)),
            }));
        }
        objects.push(
            json!({"name": BLOCKS, "identity": {"length": blocks_bytes, "etag": "\"blocks\""}}),
        );
        objects.push(json!({"name": SIGNATURES, "identity": {"length": 128, "etag": "\"sigs\""}}));
        let manifest_path = temp.path().join("catalog.json");
        fs::write(
            &manifest_path,
            serde_json::to_vec(&json!({
                "version": 1,
                "source_prefix": "compact-v3",
                "generation": "v3-minimal-v1",
                "epochs": [{
                    "epoch": 1,
                    "message_schema": 0,
                    "metadata_schema": 0,
                    "tail_schema": "hash_and_slot40",
                    "objects": objects,
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        for cat in [
            Catalog::load(temp.path(), &manifest_path).unwrap(),
            Catalog::load_from_mirror_dir(
                temp.path(),
                "compact-v3".to_owned(),
                "v3-minimal-v1".to_owned(),
            )
            .unwrap(),
        ] {
            assert!(cat.has_frame0(SLOTS));
            assert!(cat.pending(SLOTS + 1).unwrap().is_none());
            assert_eq!(cat.archived_blockhash(SLOTS).unwrap(), Some([10u8; 32]));
            assert_eq!(cat.archived_blockhash(SLOTS + 2).unwrap(), Some([11u8; 32]));

            // BZF002 direct read + BZSLOF2! boundary & skipped-slot parent resolution.
            let f0_read = cat.read_frame0_direct(SLOTS + 2).unwrap().unwrap();
            assert_eq!(f0_read.blockhash, [11u8; 32]);
            assert_eq!(f0_read.previous_blockhash, [10u8; 32]);
            assert_eq!(f0_read.frame0_compressed_len, f0_rows[1].compressed_len);

            let v3_0 = cat.resolve_v3_slot_direct(SLOTS).unwrap().unwrap();
            assert_eq!(v3_0.pread_calls, 0);
            assert_eq!(v3_0.resolution.locator().parent_slot, SLOTS - 1);
            assert_eq!(v3_0.resolution.locator().blockhash, [10u8; 32]);
            assert_eq!(v3_0.resolution.locator().previous_blockhash, [9u8; 32]);

            let v3_1 = cat.resolve_v3_slot_direct(SLOTS + 2).unwrap().unwrap();
            assert_eq!(v3_1.pread_calls, 0);
            assert_eq!(v3_1.resolution.locator().parent_slot, SLOTS);
            assert_eq!(v3_1.resolution.locator().blockhash, [11u8; 32]);
            assert_eq!(v3_1.resolution.locator().previous_blockhash, [10u8; 32]);

            // BZIP index page encodes the 2 non-zero 48B rows into 2 standard 52B wire rows.
            let bzip = cat.read_index_page(SLOTS).unwrap().unwrap();
            assert_eq!(&bzip[0..4], b"BZIP");
            assert_eq!(bzip[7], 0b11); // has_rows | canonical_v3
            assert_eq!(u32::from_le_bytes(bzip[24..28].try_into().unwrap()), 0);
            assert_eq!(u32::from_le_bytes(bzip[28..32].try_into().unwrap()), 2);
            assert_eq!(bzip.len(), 32 + 2 * ARCHIVE_V2_HOT_INDEX_ROW_LEN);
        }
    }

    #[test]
    fn definitive_v3_bzslof3_bzf003_bzvhr002_frame0_v4_end_to_end() {
        use blockzilla_archive_v2::{
            ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO, ARCHIVE_V3_REWARD_COUNT_DEFERRED,
            CompactBlockMint, CompactVoteRef, encode_frame0_v3_header,
            encode_merged_blockhash_registry_v3, encode_vote_hash_registry_header_v2,
            encode_vote_hash_row_v2,
        };
        use blockzilla_get_block::slot_index::{
            SLOT_INDEX_FLAG_BOUNDARY_ID_ZERO, SLOT_INDEX_FLAG_CANONICAL_V3,
            SLOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD, SLOT_INDEX_FLAG_FIRST_SEEN_REGISTRY,
            SLOT_INDEX_FLAG_FRAME0_V4, SLOT_INDEX_FLAG_INLINE_SIGNATURES,
            SLOT_INDEX_V3_REWARDS_NONE, SLOT_INDEX_V3_REWARDS_NONEMPTY,
            SLOT_INDEX_V3_ROW_FLAG_ALPENGLOW_MARKERS, encode_header_v3, encode_row_v3,
        };
        use blockzilla_primitives::CompactPubkey;

        for vote_row_len in [0u8, 32u8, 64u8] {
            let temp = tempfile::tempdir().unwrap();
            let dir = temp.path().join("epoch-1");
            fs::create_dir(&dir).unwrap();

            let mut keys = Vec::new();
            for i in 1u8..=4 {
                keys.extend_from_slice(&[i; 32]);
            }
            fs::write(dir.join(KEYS), &keys).unwrap();

            let bhr_hdr = ArchiveV3BlockhashRegistryHeader {
                epoch: 1,
                tail_count: 2,
                flags: ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO,
                prev_last_slot: SLOTS - 1,
            };
            let bhr_bytes = encode_merged_blockhash_registry_v3(
                &bhr_hdr,
                &[[8u8; 32], [9u8; 32]],
                &[[10u8; 32], [11u8; 32]],
                SLOTS,
            )
            .unwrap();
            fs::write(dir.join(HASHES), &bhr_bytes).unwrap();

            if vote_row_len != 0 {
                let vh_hdr = ArchiveV3VoteHashRegistryHeader {
                    epoch: 1,
                    block_count: 2,
                    row_len: u16::from(vote_row_len),
                    build_id: [0u8; 16],
                };
                let mut vh_buf = encode_vote_hash_registry_header_v2(&vh_hdr)
                    .unwrap()
                    .to_vec();
                encode_vote_hash_row_v2(
                    Some([0xaa; 32]),
                    if vote_row_len == 64 {
                        Some([0xbb; 32])
                    } else {
                        None
                    },
                    u16::from(vote_row_len),
                    &mut vh_buf,
                )
                .unwrap();
                encode_vote_hash_row_v2(None, None, u16::from(vote_row_len), &mut vh_buf).unwrap();
                fs::write(dir.join(VOTES), &vh_buf).unwrap();
            }

            let vote_refs_1 = match vote_row_len {
                0 => vec![],
                32 => vec![CompactVoteRef {
                    block_id: 0,
                    presence_mask: 1,
                }],
                64 => vec![CompactVoteRef {
                    block_id: 0,
                    presence_mask: 3,
                }],
                _ => unreachable!(),
            };
            let f0_0 = ArchiveV3Frame0Header {
                format_version: 0,
                slot: SLOTS,
                parent_slot: SLOTS - 1,
                blockhash_id: 1,
                previous_blockhash_id: 0,
                block_time: Some(1_700_000_000),
                block_height: Some(100),
                tx_count: 2,
                frame1a_compressed_len: 0,
                reward_count: ARCHIVE_V3_REWARD_COUNT_DEFERRED,
                has_rewards_envelope: true,
                slot_stored_lens: [20, 10, 15],
                block_pubkey_ids: vec![1, 2],
                block_pubkey_raws: vec![],
                reward_only_pubkey_ids: vec![],
                reward_only_pubkey_raws: vec![],
                block_program_ids: vec![2],
                block_program_raws: vec![],
                block_blockhash_ids: vec![-1, 0, 1],
                block_vote_refs: vec![],
                block_mints: vec![CompactBlockMint {
                    mint: CompactPubkey::Id(1),
                    program_id: Some(CompactPubkey::Id(2)),
                    decimals: 6,
                }],
                signature_counts: vec![1, 2],
            };
            let f0_1 = ArchiveV3Frame0Header {
                format_version: 0,
                slot: SLOTS + 2, // SLOTS + 1 skipped!
                parent_slot: SLOTS,
                blockhash_id: 2,
                previous_blockhash_id: 1,
                block_time: Some(1_699_999_998), // negative clock skew (-2s)!
                block_height: Some(101),
                tx_count: 1,
                frame1a_compressed_len: 0,
                reward_count: 0,
                has_rewards_envelope: false,
                slot_stored_lens: [30, 12, 18],
                block_pubkey_ids: vec![3, 4],
                block_pubkey_raws: vec![],
                reward_only_pubkey_ids: vec![],
                reward_only_pubkey_raws: vec![],
                block_program_ids: vec![4],
                block_program_raws: vec![],
                block_blockhash_ids: vec![1, 2],
                block_vote_refs: vote_refs_1,
                block_mints: vec![],
                signature_counts: vec![1],
            };

            // Build BZF003 frame0.zstd with Frame 0 v4 Zstd frames
            let mut f0_zst = Vec::new();
            for f0 in [&f0_0, &f0_1] {
                let raw = f0.encode_v4().unwrap();
                let comp = zstd::bulk::compress(&raw, 3).unwrap();
                f0_zst.push(comp);
            }
            let data_start = frame0_v3_data_offset(2).unwrap();
            let mut bzf3 = Vec::new();
            let data_bytes = (f0_zst[0].len() + f0_zst[1].len()) as u64;
            bzf3.extend_from_slice(&encode_frame0_v3_header(1, 2, data_bytes));
            let o0 = data_start;
            let o1 = o0 + f0_zst[0].len() as u64;
            let o2 = o1 + f0_zst[1].len() as u64;
            for o in [o0, o1, o2] {
                bzf3.extend_from_slice(&o.to_le_bytes());
            }
            bzf3.extend_from_slice(&f0_zst[0]);
            bzf3.extend_from_slice(&f0_zst[1]);
            fs::write(dir.join(FRAME0_SIDECAR_DATA), &bzf3).unwrap();

            // Build BZSLOF3! slot_offsets.bin (32 B/slot, inline signatures, 0 signatures.bin!)
            let c0 = f0_zst[0].len() as u32 + 20 + 10 + 15 + 3 * 64;
            let c1 = f0_zst[1].len() as u32 + 30 + 12 + 18 + 1 * 64;
            let blocks_bytes = u64::from(c0) + u64::from(c1);
            let hdr_v3 = SlotIndexHeaderV3 {
                version: blockzilla_get_block::slot_index::SLOT_INDEX_V3_VERSION,
                flags: SLOT_INDEX_FLAG_CANONICAL_V3
                    | SLOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD
                    | SLOT_INDEX_FLAG_INLINE_SIGNATURES
                    | SLOT_INDEX_FLAG_FRAME0_V4
                    | SLOT_INDEX_FLAG_BOUNDARY_ID_ZERO
                    | SLOT_INDEX_FLAG_FIRST_SEEN_REGISTRY,
                epoch: 1,
                slot_count: SLOTS as u32,
                first_slot: SLOTS,
                block_count: 2,
                registry_pubkey_count: 4,
                blocks_bytes,
                prev_last_slot_delta: 1,
                first_block_height_block_id: 0,
                first_block_height: 100,
                base_block_time: 1_700_000_000,
                blockhash_tail_count: 2,
                vote_hash_row_len: vote_row_len,
                zstd_level: 3,
                shard_count: 0,
                build_id: [0u8; 16],
                registry_sha256_prefix: [0u8; 8],
                blockhash_registry_sha256_prefix: [0u8; 8],
                vote_hash_registry_sha256_prefix: [0u8; 8],
                block_version: 0,
                stored_frames_mask: blockzilla_archive_v2::ARCHIVE_V3_STORED_FRAMES_FULL,
            };
            let mut dense = vec![0u8; hdr_v3.file_len().unwrap() as usize];
            dense[..SLOT_INDEX_HEADER_LEN].copy_from_slice(&encode_header_v3(&hdr_v3).unwrap());
            let r0 = SlotIndexRowV3 {
                block_id: 0,
                compressed_offset: 0,
                block_time_delta: 0,
                f0_len: f0_zst[0].len() as u32,
                f1_len: 20,
                f2_len: 10,
                f3_len: 15,
                signature_count: 3,
                rewards_kind: SLOT_INDEX_V3_REWARDS_NONEMPTY,
                row_flags: SLOT_INDEX_V3_ROW_FLAG_ALPENGLOW_MARKERS,
                f1a_len: 0,
                f1b_len: 0,
                c_len: 0,
            };
            let r1 = SlotIndexRowV3 {
                block_id: 1,
                compressed_offset: u64::from(c0),
                block_time_delta: -2,
                f0_len: f0_zst[1].len() as u32,
                f1_len: 30,
                f2_len: 12,
                f3_len: 18,
                signature_count: 1,
                rewards_kind: SLOT_INDEX_V3_REWARDS_NONE,
                row_flags: 0,
                f1a_len: 0,
                f1b_len: 0,
                c_len: 0,
            };
            let p0 = row_offset_v3(&hdr_v3, SLOTS).unwrap() as usize;
            let p1 = row_offset_v3(&hdr_v3, SLOTS + 2).unwrap() as usize;
            dense[p0..p0 + SLOT_INDEX_V3_ROW_LEN].copy_from_slice(&encode_row_v3(&r0).unwrap());
            dense[p1..p1 + SLOT_INDEX_V3_ROW_LEN].copy_from_slice(&encode_row_v3(&r1).unwrap());
            fs::write(dir.join(SLOT_INDEX_V2), &dense).unwrap();

            // Load purely from mirror directory (4 files when vote_row_len == 0, 5 when 32/64!)
            let cat = Catalog::load_from_mirror_dir(
                temp.path(),
                "compact-v3".to_owned(),
                "v3-definitive-test".to_owned(),
            )
            .unwrap();
            assert!(cat.has_frame0(SLOTS));
            assert!(cat.pending(SLOTS + 1).unwrap().is_none());

            let f0_read = cat.read_frame0_direct(SLOTS + 2).unwrap().unwrap();
            let mut expected_f0_1 = f0_1.clone();
            expected_f0_1.format_version = blockzilla_archive_v2::ARCHIVE_V3_FRAME0_VERSION_V4;
            let Frame0Payload::Legacy(f0_inner) = f0_read.payload else {
                panic!("expected legacy frame0");
            };
            assert_eq!(f0_inner, expected_f0_1);
            assert_eq!(f0_inner.block_time, Some(1_699_999_998));
            assert_eq!(f0_read.frame0_compressed_len, f0_zst[1].len() as u32);

            let v3_0 = cat.resolve_v3_slot_direct(SLOTS).unwrap().unwrap();
            assert_eq!(v3_0.pread_calls, 0);
            let AnyV3SlotResolution::V1(res0) = v3_0.resolution else {
                panic!("expected V1");
            };
            assert!(res0.inline_signatures);
            assert!(res0.blocks_short_name);
            assert_eq!(res0.blocks_file_name(), BLOCKS_V3);
            assert_eq!(res0.locator.hot.tx_count, 2);
            assert_eq!(res0.locator.signatures.length, 0);
            assert_eq!(res0.block_time, Some(1_700_000_000));
            assert_eq!(res0.block_height, Some(100));
            assert_eq!(res0.reward_count, ARCHIVE_V3_REWARD_COUNT_DEFERRED);
            // Roundtrip BZV3RES1 wire encode/decode & Frame 0 v4 commitment verify!
            let wire0 = res0.encode().unwrap();
            let dec0 = V3SlotResolutionV1::decode_checked(
                &wire0,
                "compact-v3",
                "v3-definitive-test",
                SLOTS,
            )
            .unwrap();
            dec0.verify_against_frame0(&f0_0, &f0_0.signature_counts)
                .unwrap();

            let v3_1 = cat.resolve_v3_slot_direct(SLOTS + 2).unwrap().unwrap();
            let AnyV3SlotResolution::V1(res1) = v3_1.resolution else {
                panic!("expected V1");
            };
            assert_eq!(res1.locator.parent_slot, SLOTS);
            assert_eq!(res1.block_time, Some(1_699_999_998));
            if vote_row_len == 0 {
                assert!(res1.vote_hashes.is_empty());
            } else {
                assert_eq!(res1.vote_hashes.len(), 1);
                assert_eq!(res1.vote_hashes[0].bank_hash, Some([0xaa; 32]));
                assert_eq!(
                    res1.vote_hashes[0].block_id_hash,
                    if vote_row_len == 64 {
                        Some([0xbb; 32])
                    } else {
                        None
                    }
                );
                // Verify POST /v1/resolve-ids converts BZVHR002 into wire 65B format!
                let bzir = cat.resolve_ids_batch(1, &[1], &[1], &[0]).unwrap().unwrap();
                assert_eq!(&bzir[0..4], b"BZIR");
                assert_eq!(bzir.len(), 8 + 32 + 32 + 65);
                let v_rec = &bzir[8 + 32 + 32..];
                assert_eq!(v_rec[0], if vote_row_len == 64 { 3 } else { 1 });
                assert_eq!(&v_rec[1..33], &[0xaa; 32]);
            }

            // BZIP index page sets bits 0..=3 (has_rows | canonical_v3 | inline_sigs | blocks_short_name)
            let bzip = cat.read_index_page(SLOTS).unwrap().unwrap();
            assert_eq!(bzip[7], 0b1111);

            // Also verify 4 GiB (2^32) sharded BZSLOF3! (`blocks-000.zstd` + `blocks-001.zstd`):
            let mut sh_hdr = hdr_v3.clone();
            sh_hdr.flags |= blockzilla_get_block::slot_index::SLOT_INDEX_FLAG_SHARDED_BLOCKS;
            sh_hdr.shard_count = 2;
            let mut sh_dense = vec![0u8; sh_hdr.file_len().unwrap() as usize];
            sh_dense[..SLOT_INDEX_HEADER_LEN].copy_from_slice(&encode_header_v3(&sh_hdr).unwrap());
            let mut sr0 = r0;
            sr0.compressed_offset = SlotIndexRowV3::pack_sharded_offset(0, 0).unwrap();
            let mut sr1 = r1;
            sr1.compressed_offset = SlotIndexRowV3::pack_sharded_offset(1, 0).unwrap();
            sh_dense[p0..p0 + SLOT_INDEX_V3_ROW_LEN].copy_from_slice(&encode_row_v3(&sr0).unwrap());
            sh_dense[p1..p1 + SLOT_INDEX_V3_ROW_LEN].copy_from_slice(&encode_row_v3(&sr1).unwrap());
            fs::write(dir.join(SLOT_INDEX_V2), &sh_dense).unwrap();
            let sh_cat = Catalog::load_from_mirror_dir(
                temp.path(),
                "compact-v3".to_owned(),
                "v3-sharded-test".to_owned(),
            )
            .unwrap();
            let sh_f0_1 = sh_cat.read_frame0_direct(SLOTS + 2).unwrap().unwrap();
            assert_eq!(sh_f0_1.shard_id, Some(1));
            assert_eq!(
                sh_f0_1.inline_signatures_offset,
                Some(u64::from(f0_zst[1].len() as u32 + 30 + 12 + 18))
            );
            let sh_v3_0 = sh_cat.resolve_v3_slot_direct(SLOTS).unwrap().unwrap();
            let AnyV3SlotResolution::V1(sh_res0) = sh_v3_0.resolution else {
                panic!("expected V1");
            };
            assert_eq!(sh_res0.shard_id, Some(0));
            assert_eq!(sh_res0.blocks_file_name(), "blocks-000.zstd");
            assert_eq!(sh_res0.locator.hot.compressed_offset, 0);
            assert_eq!(sh_res0.locator.blocks.length, u64::from(c0));
            let sh_v3_1 = sh_cat.resolve_v3_slot_direct(SLOTS + 2).unwrap().unwrap();
            let AnyV3SlotResolution::V1(sh_res1) = sh_v3_1.resolution else {
                panic!("expected V1");
            };
            assert_eq!(sh_res1.shard_id, Some(1));
            assert_eq!(sh_res1.blocks_file_name(), "blocks-001.zstd");
            assert_eq!(sh_res1.locator.hot.compressed_offset, 0);
            assert_eq!(sh_res1.locator.blocks.length, u64::from(c1));
            let sh_wire1 = sh_res1.encode().unwrap();
            let sh_dec1 = V3SlotResolutionV1::decode_checked(
                &sh_wire1,
                "compact-v3",
                "v3-sharded-test",
                SLOTS + 2,
            )
            .unwrap();
            assert_eq!(sh_dec1.shard_id, Some(1));
            assert_eq!(sh_dec1.blocks_file_name(), "blocks-001.zstd");
            sh_dec1
                .verify_against_frame0(&f0_1, &f0_1.signature_counts)
                .unwrap();
        }
    }

    #[test]
    fn definitive_v3_bzslof3_v4_bzv3_v6_bzv3res2_end_to_end() {
        use blockzilla_archive_v2::{
            ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO, ARCHIVE_V3_STORED_FRAMES_FULL,
            CompactVoteRef, F0_V6_FLAG_HAS_VOTE_LANE, encode_frame0_v3_header,
            encode_merged_blockhash_registry_v3, encode_v6_frame0,
            encode_vote_hash_registry_header_v2, encode_vote_hash_row_v2,
        };
        use blockzilla_get_block::slot_index::{
            SLOT_INDEX_V3_REWARDS_NONEMPTY, SLOT_INDEX_V4_FLAG_FIRST_SEEN_REGISTRY,
            SLOT_INDEX_V4_ROW_FLAG_HAS_VOTE_LANE, SLOT_INDEX_V4_ROW_LEN, SLOT_INDEX_V4_VERSION,
            encode_header_v3, encode_row_v4, row_offset_v3,
        };

        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("epoch-1");
        fs::create_dir_all(&dir).unwrap();

        let mut reg = Vec::new();
        for i in 1u8..=6 {
            reg.extend_from_slice(&[i; 32]);
        }
        fs::write(dir.join(KEYS), &reg).unwrap();

        let bzbhr_hdr = ArchiveV3BlockhashRegistryHeader {
            epoch: 1,
            tail_count: 2,
            flags: ARCHIVE_V3_BLOCKHASH_REGISTRY_FLAG_BOUNDARY_ID_ZERO,
            prev_last_slot: SLOTS - 1,
        };
        let bzbhr = encode_merged_blockhash_registry_v3(
            &bzbhr_hdr,
            &[[8u8; 32], [9u8; 32]],
            &[[10u8; 32]],
            SLOTS,
        )
        .unwrap();
        fs::write(dir.join(HASHES), &bzbhr).unwrap();

        let vh_hdr = ArchiveV3VoteHashRegistryHeader {
            epoch: 1,
            block_count: 1,
            row_len: 64,
            build_id: [0u8; 16],
        };
        let mut bzvhr = encode_vote_hash_registry_header_v2(&vh_hdr)
            .unwrap()
            .to_vec();
        encode_vote_hash_row_v2(Some([0xaa; 32]), Some([0xbb; 32]), 64, &mut bzvhr).unwrap();
        fs::write(dir.join(VOTES), &bzvhr).unwrap();

        let f0 = ArchiveV3Frame0V6 {
            slot: SLOTS,
            f0_flags: F0_V6_FLAG_HAS_VOTE_LANE,
            main_tx_count: 1,
            vote_tx_count: 1,
            max_main_id: 2,
            main_pubkey_ids: vec![1, 2],
            main_program_lids: vec![1],
            block_mints: vec![],
            max_vote_id: 4,
            vote_only_pubkey_ids: vec![3, 4],
            block_blockhash_ids: vec![0, 1],
            block_vote_refs: vec![CompactVoteRef {
                block_id: 0,
                presence_mask: 3,
            }],
            main_sig_counts: vec![2],
            vote_sig_counts: vec![1],
            vote_bitmap: vec![0b10],
            reward_only_pubkey_ids: vec![5, 6],
        };
        let f0_raw = encode_v6_frame0(&f0).unwrap();
        let f0_zst = zstd::bulk::compress(&f0_raw, 3).unwrap();
        let mut bzf3 = Vec::new();
        bzf3.extend_from_slice(&encode_frame0_v3_header(1, 1, f0_zst.len() as u64));
        let o0 = frame0_v3_data_offset(1).unwrap();
        let o1 = o0 + f0_zst.len() as u64;
        bzf3.extend_from_slice(&o0.to_le_bytes());
        bzf3.extend_from_slice(&o1.to_le_bytes());
        bzf3.extend_from_slice(&f0_zst);
        fs::write(dir.join(FRAME0_SIDECAR_DATA), &bzf3).unwrap();

        let span = f0_zst.len() as u32 + 20 + 15 + 30 + 25 + 2 * 64 + 100;
        let hdr = SlotIndexHeaderV3 {
            version: SLOT_INDEX_V4_VERSION,
            flags: SLOT_INDEX_V4_FLAG_FIRST_SEEN_REGISTRY,
            epoch: 1,
            slot_count: SLOTS as u32,
            first_slot: SLOTS,
            block_count: 1,
            registry_pubkey_count: 6,
            blocks_bytes: u64::from(span),
            prev_last_slot_delta: 1,
            first_block_height_block_id: 0,
            first_block_height: 100,
            base_block_time: 1_700_000_000,
            blockhash_tail_count: 2,
            vote_hash_row_len: 64,
            zstd_level: 3,
            shard_count: 1,
            build_id: [0u8; 16],
            registry_sha256_prefix: [0u8; 8],
            blockhash_registry_sha256_prefix: [0u8; 8],
            vote_hash_registry_sha256_prefix: [0u8; 8],
            block_version: 6,
            stored_frames_mask: ARCHIVE_V3_STORED_FRAMES_FULL,
        };
        let mut dense = vec![0u8; hdr.file_len().unwrap() as usize];
        dense[..SLOT_INDEX_HEADER_LEN].copy_from_slice(&encode_header_v3(&hdr).unwrap());
        let r0 = SlotIndexRowV3 {
            block_id: 0,
            compressed_offset: SlotIndexRowV3::pack_sharded_offset(0, 0).unwrap(),
            block_time_delta: 5,
            f0_len: f0_zst.len() as u32,
            f1_len: 50,
            f2_len: 15,
            f3_len: 25,
            signature_count: 2,
            rewards_kind: SLOT_INDEX_V3_REWARDS_NONEMPTY,
            row_flags: SLOT_INDEX_V4_ROW_FLAG_HAS_VOTE_LANE,
            f1a_len: 20,
            f1b_len: 30,
            c_len: 100,
        };
        let p0 = row_offset_v3(&hdr, SLOTS).unwrap() as usize;
        dense[p0..p0 + SLOT_INDEX_V4_ROW_LEN].copy_from_slice(&encode_row_v4(&r0).unwrap());
        fs::write(dir.join(SLOT_INDEX_V2), &dense).unwrap();

        let cat = Catalog::load_from_mirror_dir(
            temp.path(),
            "compact-v3".to_owned(),
            "v6-test".to_owned(),
        )
        .unwrap();
        let f0r = cat.read_frame0_direct(SLOTS).unwrap().unwrap();
        let Frame0Payload::V6 {
            frame0,
            vote_sig_count,
            ..
        } = f0r.payload
        else {
            panic!("expected V6 Frame0Payload");
        };
        assert_eq!(frame0, f0);
        assert_eq!(vote_sig_count, 1);

        // Full BZV3RES2 resolution: includes [7a][7b][7c] and vote hashes.
        let full = cat.resolve_v3_slot_direct(SLOTS).unwrap().unwrap();
        let AnyV3SlotResolution::V2(res_full) = full.resolution else {
            panic!("expected BZV3RES2");
        };
        assert_eq!(res_full.pubkeys.len(), 6);
        assert_eq!(res_full.vote_hashes.len(), 2);
        res_full.verify_against_frame0_v6(&f0).unwrap();
        let wire_full = res_full.encode().unwrap();
        let dec_full =
            V3SlotResolutionV2::decode_checked(&wire_full, "compact-v3", "v6-test", SLOTS).unwrap();
        assert_eq!(dec_full, res_full);

        // `votes=false, rewards=false` resolution: skips 7b, 7c, and vote_hash_registry.bin!
        let nv = cat
            .resolve_v3_slot_direct_with_options(SLOTS, false, false)
            .unwrap()
            .unwrap();
        let AnyV3SlotResolution::V2(res_nv) = nv.resolution else {
            panic!("expected BZV3RES2");
        };
        assert_eq!(res_nv.pubkeys, vec![[1u8; 32], [2u8; 32]]);
        assert!(res_nv.vote_hashes.is_empty());
        res_nv.verify_against_frame0_v6(&f0).unwrap();

        // Direct single-buffer wire encoder must be byte-for-byte identical across all modes
        // both before and after HugePage RAM pinning!
        for pass in 0..2 {
            if pass == 1 {
                let (pinned, _) = cat.pin_ram_with_budget(64 * 1024 * 1024);
                assert!(pinned > 0);
                assert!(cat.is_v3_slot_ram_pinned(SLOTS));
            }
            for (iv, ir, co) in [
                (true, true, false),
                (false, true, false),
                (false, false, false),
                (true, false, true),
            ] {
                let expected = cat
                    .resolve_v3_slot_direct_with_options_ex(SLOTS, iv, ir, co)
                    .unwrap()
                    .unwrap();
                let AnyV3SlotResolution::V2(res) = expected.resolution else {
                    panic!("expected BZV3RES2");
                };
                let expected_wire = res.encode().unwrap();
                let direct = cat
                    .resolve_v3_slot_direct_wire_ex(SLOTS, iv, ir, co)
                    .unwrap()
                    .unwrap();
                assert_eq!(direct.body, expected_wire);
                let raw =
                    blockzilla_get_block::v3_resolution::V3SlotResolutionV2Raw::decode_checked(
                        direct.body,
                        "compact-v3",
                        "v6-test",
                        SLOTS,
                    )
                    .unwrap();
                raw.verify_against_frame0_v6(&f0).unwrap();
                assert_eq!(raw.to_owned_v2(), res);
            }
        }

        // BZIP v2 page uses 40 B rows (`1024 * 40 = 40,960 B`)!
        let bzip = cat.read_index_page(SLOTS).unwrap().unwrap();
        assert_eq!(bzip[4], 2);
        assert_eq!(
            bzip.len(),
            32 + SLOT_INDEX_HEADER_LEN + 1024 * SLOT_INDEX_V4_ROW_LEN
        );
    }
}
