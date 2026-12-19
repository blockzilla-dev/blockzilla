//! Zero-copy memory-mapped `registry.bin` lookup, slice resolution trait, and Linux page-cache hints.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use memmap2::Mmap;

use crate::{Error, Result, hot_block::SlicePubkeyRegistry};

const MIN_WARM_BYTES: usize = 256 * 1024 * 1024;
const MAX_WARM_BYTES: usize = 3_584 * 1024 * 1024;
const WARM_HEADROOM_BYTES: usize = 768 * 1024 * 1024;
#[cfg(target_os = "linux")]
const PAGE_SIZE: u64 = 4096;
static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Zero-copy 1-based Compact V2 pubkey resolver returning direct 32-byte references.
pub trait PubkeySliceResolver {
    fn resolve_pubkey_ref(&self, id: u32) -> Option<&[u8; 32]>;
    fn registry_entries(&self) -> u32;
}

impl PubkeySliceResolver for SlicePubkeyRegistry<'_> {
    #[inline(always)]
    fn resolve_pubkey_ref(&self, id: u32) -> Option<&[u8; 32]> {
        self.get_ref(id)
    }

    #[inline(always)]
    fn registry_entries(&self) -> u32 {
        u32::try_from(self.len()).unwrap_or(u32::MAX)
    }
}

struct StagedMmapBacking {
    mmap: Option<Mmap>,
    file: File,
    path: PathBuf,
    len: u64,
}

impl Drop for StagedMmapBacking {
    fn drop(&mut self) {
        drop(self.mmap.take());
        advise_file_dontneed_range(&self.file, 0, self.len);
        let _ = fs::remove_file(&self.path);
    }
}

enum RegistryBacking {
    Empty,
    Mmap { mmap: Mmap, file: File, len: u64 },
    StagedMmap(StagedMmapBacking),
    Owned(Vec<u8>),
}

/// Read-only `registry.bin` accessor backed by an OS `mmap` (zero heap allocation, evictable).
pub struct MmapPubkeyRegistry {
    backing: RegistryBacking,
    entries: u32,
}

impl MmapPubkeyRegistry {
    /// Open `registry.bin`, verify its exact length matches `expected_entries * 32`, and map read-only.
    pub fn open(path: impl AsRef<Path>, expected_entries: u32) -> Result<Self> {
        let (registry, _) = Self::open_with_prewarm(path, expected_entries, false)?;
        Ok(registry)
    }

    /// Open `registry.bin` read-only and optionally pre-warm up to `MemAvailable - 768 MiB`
    /// (`[256 MiB, 3584 MiB]`) via sequential 2 MiB reads so large HDD-backed registries do not
    /// suffer random 4 KiB synchronous page faults across parallel workers.
    pub fn open_with_prewarm(
        path: impl AsRef<Path>,
        expected_entries: u32,
        prewarm: bool,
    ) -> Result<(Self, Duration)> {
        let path = path.as_ref();
        let file = File::open(path).map_err(|source| {
            Error::InvalidRegistry(format!("open {}: {source}", path.display()))
        })?;
        Self::open_from_file_with_prewarm(file, expected_entries, prewarm)
    }

    /// Map and optionally pre-warm an already-opened/pinned `registry.bin` handle.
    pub fn open_from_file_with_prewarm(
        file: File,
        expected_entries: u32,
        prewarm: bool,
    ) -> Result<(Self, Duration)> {
        Self::open_from_file_staged_with_prewarm(file, None, u64::MAX, expected_entries, prewarm)
    }

    /// Map an already-opened/pinned `registry.bin`, optionally staging files `>= stage_threshold_bytes`
    /// sequentially onto `stage_dir` (e.g. fast NVMe) so tail page faults never hit spinning HDDs.
    pub fn open_from_file_staged_with_prewarm(
        mut file: File,
        stage_dir: Option<&Path>,
        stage_threshold_bytes: u64,
        expected_entries: u32,
        prewarm: bool,
    ) -> Result<(Self, Duration)> {
        let file_len = file
            .metadata()
            .map_err(|source| Error::InvalidRegistry(format!("stat registry.bin: {source}")))?
            .len();
        let expected_bytes = u64::from(expected_entries) * 32;
        if file_len != expected_bytes {
            return Err(Error::InvalidRegistry(format!(
                "registry.bin has {file_len} bytes, expected {expected_bytes} for {expected_entries} entries"
            )));
        }
        if file_len == 0 {
            return Ok((
                Self {
                    backing: RegistryBacking::Empty,
                    entries: 0,
                },
                Duration::ZERO,
            ));
        }

        let warm_budget = compute_warm_budget_bytes();
        let warm_len = (file_len as usize).min(warm_budget);

        if let Some(dir) = stage_dir
            && file_len >= stage_threshold_bytes
        {
            fs::create_dir_all(dir).map_err(|source| {
                Error::InvalidRegistry(format!("create stage dir {}: {source}", dir.display()))
            })?;
            let (staged_path, mut staged_file) = create_staged_registry_file(dir)?;
            struct StageGuard(Option<PathBuf>);
            impl Drop for StageGuard {
                fn drop(&mut self) {
                    if let Some(ref p) = self.0 {
                        let _ = fs::remove_file(p);
                    }
                }
            }
            let mut guard = StageGuard(Some(staged_path.clone()));

            let t0 = Instant::now();
            advise_file_sequential(&file);
            let mut scratch = vec![0u8; 2 * 1024 * 1024];
            let mut copied = 0u64;
            while copied < file_len {
                let n = file.read(&mut scratch).map_err(|source| {
                    Error::InvalidRegistry(format!("read registry.bin for staging: {source}"))
                })?;
                if n == 0 {
                    break;
                }
                staged_file.write_all(&scratch[..n]).map_err(|source| {
                    Error::InvalidRegistry(format!("write staged registry: {source}"))
                })?;
                copied += n as u64;
            }
            if copied != file_len {
                return Err(Error::InvalidRegistry(format!(
                    "short read staging registry.bin: copied {copied} of {file_len} bytes"
                )));
            }
            staged_file.flush().map_err(|source| {
                Error::InvalidRegistry(format!("flush staged registry: {source}"))
            })?;
            advise_file_dontneed_range(&file, 0, file_len);
            let warm_duration = t0.elapsed();

            // SAFETY: staged file belongs exclusively to this process and matches `file_len`.
            let mmap = unsafe { Mmap::map(&staged_file) }.map_err(|source| {
                Error::InvalidRegistry(format!("mmap staged registry: {source}"))
            })?;
            advise_mmap_split(&mmap, warm_len);
            guard.0 = None;
            return Ok((
                Self {
                    backing: RegistryBacking::StagedMmap(StagedMmapBacking {
                        mmap: Some(mmap),
                        file: staged_file,
                        path: staged_path,
                        len: file_len,
                    }),
                    entries: expected_entries,
                },
                warm_duration,
            ));
        }

        let mut warm_duration = Duration::ZERO;
        if prewarm && warm_len > 0 {
            let t0 = Instant::now();
            advise_file_sequential(&file);
            let mut scratch = vec![0u8; 2 * 1024 * 1024];
            let mut remaining = warm_len;
            while remaining > 0 {
                let take = remaining.min(scratch.len());
                let n = file.read(&mut scratch[..take]).map_err(|source| {
                    Error::InvalidRegistry(format!("prewarm registry.bin: {source}"))
                })?;
                if n == 0 {
                    break;
                }
                remaining -= n;
            }
            warm_duration = t0.elapsed();
        }

        // SAFETY: `registry.bin` belongs to an immutable Archive V2 generation.
        let mmap = unsafe { Mmap::map(&file) }
            .map_err(|source| Error::InvalidRegistry(format!("mmap registry.bin: {source}")))?;
        advise_mmap_split(&mmap, warm_len);
        Ok((
            Self {
                backing: RegistryBacking::Mmap {
                    mmap,
                    file,
                    len: file_len,
                },
                entries: expected_entries,
            },
            warm_duration,
        ))
    }

    /// Best-effort eviction of cached `registry.bin` pages from the OS page cache once finished.
    pub fn drop_page_cache(&self) {
        match &self.backing {
            RegistryBacking::Mmap { file, len, .. } => advise_file_dontneed_range(file, 0, *len),
            RegistryBacking::StagedMmap(s) => advise_file_dontneed_range(&s.file, 0, s.len),
            RegistryBacking::Empty | RegistryBacking::Owned(_) => {}
        }
    }

    /// Construct an in-memory registry from owned 32-byte records (useful in tests/fixtures).
    pub fn from_bytes_owned(bytes: Vec<u8>) -> Result<Self> {
        if !bytes.len().is_multiple_of(32) {
            return Err(Error::InvalidRegistry(format!(
                "registry byte length {} is not a multiple of 32",
                bytes.len()
            )));
        }
        let entries = u32::try_from(bytes.len() / 32)
            .map_err(|_| Error::InvalidRegistry("registry entries exceed u32".into()))?;
        let backing = if bytes.is_empty() {
            RegistryBacking::Empty
        } else {
            RegistryBacking::Owned(bytes)
        };
        Ok(Self { backing, entries })
    }

    #[inline(always)]
    pub fn entries(&self) -> u32 {
        self.entries
    }

    #[inline(always)]
    pub fn as_slice(&self) -> &[u8] {
        match &self.backing {
            RegistryBacking::Empty => &[],
            RegistryBacking::Mmap { mmap, .. } => mmap.as_ref(),
            RegistryBacking::StagedMmap(s) => s.mmap.as_ref().map_or(&[], Mmap::as_ref),
            RegistryBacking::Owned(v) => v.as_slice(),
        }
    }

    /// Resolve a 1-based registry ID to its exact 32-byte public key reference with zero copying.
    #[inline(always)]
    pub fn resolve_id(&self, id: u32) -> Option<&[u8; 32]> {
        if id == 0 || id > self.entries {
            return None;
        }
        let start = (id as usize - 1) * 32;
        let slice = self.as_slice().get(start..start + 32)?;
        Some(slice.try_into().expect("checked 32-byte pubkey slice"))
    }
}

impl PubkeySliceResolver for MmapPubkeyRegistry {
    #[inline(always)]
    fn resolve_pubkey_ref(&self, id: u32) -> Option<&[u8; 32]> {
        self.resolve_id(id)
    }

    #[inline(always)]
    fn registry_entries(&self) -> u32 {
        self.entries
    }
}

fn create_staged_registry_file(dir: &Path) -> Result<(PathBuf, File)> {
    for _ in 0..64 {
        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!(
            ".bz-registry-stage-{}-{}.bin",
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
            Err(err) => {
                return Err(Error::InvalidRegistry(format!(
                    "create staged registry {}: {err}",
                    path.display()
                )));
            }
        }
    }
    Err(Error::InvalidRegistry(
        "exhausted attempts creating staged registry temp file".into(),
    ))
}

fn compute_warm_budget_bytes() -> usize {
    let mem_avail_bytes = linux_mem_available_bytes().unwrap_or(2048 * 1024 * 1024);
    mem_avail_bytes
        .saturating_sub(WARM_HEADROOM_BYTES)
        .clamp(MIN_WARM_BYTES, MAX_WARM_BYTES)
        & !4095usize
}

fn linux_mem_available_bytes() -> Option<usize> {
    #[cfg(target_os = "linux")]
    {
        let contents = std::fs::read_to_string("/proc/meminfo").ok()?;
        for line in contents.lines() {
            if let Some(rest) = line.strip_prefix("MemAvailable:") {
                let kib = rest.split_whitespace().next()?.parse::<u64>().ok()?;
                return usize::try_from(kib.saturating_mul(1024)).ok();
            }
        }
    }
    None
}

#[cfg(unix)]
fn advise_mmap_split(mmap: &Mmap, warm_len: usize) {
    let len = mmap.len();
    if len == 0 {
        return;
    }
    let warm_end = warm_len.min(len);
    if warm_end > 0 {
        unsafe {
            let _ = libc::madvise(
                mmap.as_ptr() as *mut libc::c_void,
                warm_end,
                libc::MADV_WILLNEED,
            );
        }
    }
    if warm_end < len {
        let tail_start = warm_end & !4095usize;
        let tail_len = len - tail_start;
        if tail_len > 0 {
            unsafe {
                let ptr = mmap.as_ptr().add(tail_start) as *mut libc::c_void;
                let _ = libc::madvise(ptr, tail_len, libc::MADV_RANDOM);
            }
        }
    }
}

#[cfg(not(unix))]
fn advise_mmap_split(_mmap: &Mmap, _warm_len: usize) {}

/// Hint the OS page cache to optimize read-ahead for sequential file scans.
#[cfg(target_os = "linux")]
pub fn advise_file_sequential(file: &File) {
    use std::os::fd::AsRawFd;
    unsafe {
        let _ = libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_SEQUENTIAL);
    }
}

#[cfg(not(target_os = "linux"))]
pub fn advise_file_sequential(_file: &File) {}

/// Best-effort eviction of a completed byte range from the Linux page cache.
#[cfg(target_os = "linux")]
pub fn advise_file_dontneed_range(file: &File, offset: u64, len: u64) {
    use std::os::fd::AsRawFd;
    if len == 0 {
        return;
    }
    let page_start = offset & !(PAGE_SIZE - 1);
    let Some(raw_end) = offset.checked_add(len) else {
        return;
    };
    let page_end = raw_end.div_ceil(PAGE_SIZE).saturating_mul(PAGE_SIZE);
    let aligned_len = page_end.saturating_sub(page_start);
    if aligned_len == 0 {
        return;
    }
    if let (Ok(off), Ok(sz)) = (
        libc::off_t::try_from(page_start),
        libc::off_t::try_from(aligned_len),
    ) {
        unsafe {
            let _ = libc::posix_fadvise(file.as_raw_fd(), off, sz, libc::POSIX_FADV_DONTNEED);
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn advise_file_dontneed_range(_file: &File, _offset: u64, _len: u64) {}

/// Ignore `io::Error` helper for read-only registry helpers (kept internal).
#[allow(dead_code)]
fn _ignore_io_err(_: io::Error) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mmap_registry_resolves_one_based_ids_zero_copy() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&[0x11; 32]);
        raw.extend_from_slice(&[0x22; 32]);

        let dir = std::env::temp_dir().join(format!("bz-sdk-mmap-reg-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("registry.bin");
        std::fs::write(&path, &raw).unwrap();

        let reg = MmapPubkeyRegistry::open(&path, 2).unwrap();
        assert_eq!(reg.entries(), 2);
        assert_eq!(reg.resolve_id(0), None);
        assert_eq!(reg.resolve_id(1), Some(&[0x11; 32]));
        assert_eq!(reg.resolve_id(2), Some(&[0x22; 32]));
        assert_eq!(reg.resolve_id(3), None);
        assert_eq!(reg.resolve_pubkey_ref(2), Some(&[0x22; 32]));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn staged_mmap_registry_resolves_drops_cache_and_cleans_up() {
        let mut raw = Vec::new();
        for i in 1u8..=8 {
            raw.extend_from_slice(&[i; 32]);
        }
        let dir =
            std::env::temp_dir().join(format!("bz-sdk-staged-reg-test-{}", std::process::id()));
        let stage_dir = dir.join("stage");
        std::fs::create_dir_all(&dir).unwrap();
        let src_path = dir.join("registry.bin");
        std::fs::write(&src_path, &raw).unwrap();

        let src_file = File::open(&src_path).unwrap();
        let (reg, _dur) = MmapPubkeyRegistry::open_from_file_staged_with_prewarm(
            src_file,
            Some(&stage_dir),
            64,
            8,
            true,
        )
        .unwrap();
        assert_eq!(reg.resolve_id(1), Some(&[1u8; 32]));
        assert_eq!(reg.resolve_id(8), Some(&[8u8; 32]));
        let staged_entries: Vec<_> = std::fs::read_dir(&stage_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(staged_entries.len(), 1);
        reg.drop_page_cache();
        drop(reg);
        let remaining: Vec<_> = std::fs::read_dir(&stage_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert!(remaining.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
