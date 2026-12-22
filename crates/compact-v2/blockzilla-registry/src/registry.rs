use anyhow::{Context, Result};
use blockzilla_primitives::{
    ASSOCIATED_TOKEN_PROGRAM_ID, COMPUTE_BUDGET_PROGRAM_ID, CompactPubkey, PubkeyCompactor,
    PubkeyResolver, SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID, TOKEN_2022_PROGRAM_ID,
    VOTE_PROGRAM_ID, decode_pubkey_base58,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
use memmap2::MmapOptions;
#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
use ph::fmph;
#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
use rayon::prelude::*;
#[cfg(any(target_arch = "wasm32", not(feature = "native-registry")))]
use std::collections::HashMap;
#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
use std::io::{Cursor, Seek, SeekFrom};
#[cfg(all(all(not(target_arch = "wasm32"), feature = "native-registry"), unix))]
use std::os::unix::fs::FileExt as _;
#[cfg(all(all(not(target_arch = "wasm32"), feature = "native-registry"), windows))]
use std::os::windows::fs::FileExt as _;
#[cfg(all(
    not(target_arch = "wasm32"),
    feature = "native-registry",
    target_has_atomic = "64"
))]
use std::sync::atomic::AtomicU64;
#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use std::{
    fs::File,
    io::{BufReader, BufWriter, Read, Write},
    path::Path,
};

#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
const KEY_INDEX_MAGIC: &[u8; 8] = b"BZKIDX1!";
#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
const KEY_INDEX_VERSION: u16 = 2;
/// Compact V3 `registry.mphf` version (`O8`): stores 1-byte membership tags (`tags: [u8; N]`)
/// instead of 8-byte `u64` tags, cutting file size by ~57% (`12.3 -> 5.3 B/key`).
/// Callers performing lookups for potentially absent keys MUST verify the candidate ID's
/// 32-byte key in `registry.bin` (false-positive rate of the 1-byte prefilter is 1/256).
#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
pub const KEY_INDEX_VERSION_V3: u16 = 3;
#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
const KEY_INDEX_HEADER_LEN: usize = 8 + 2 + 2 + 8;
const REGISTRY_IO_BUFFER_SIZE: usize = 8 << 20;

/// Maximum serialized MPHF tail retained by a range-backed registry lookup.
///
/// The epoch-900 tail is about 7.5 MB. This larger fixed guard keeps a remote
/// object from causing an unbounded allocation before its MPHF is decoded.
#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
pub const MAX_RANGE_KEY_INDEX_MPHF_BYTES: u64 = 128 << 20;

#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
enum KeyIndexTags {
    U64(Vec<u64>),
    U8(Vec<u8>),
}

pub struct KeyIndex {
    /// Minimal perfect hash over all pubkeys
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    mphf: fmph::GOFunction,

    /// mphf_index -> 1-based id
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    values: Vec<u32>,

    /// mphf_index -> stable key tag (8-byte v2 or 1-byte compact v3).
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    tags: KeyIndexTags,

    /// Key -> 1-based id fallback for wasm builds, where the native MPHF dependency is unavailable.
    #[cfg(any(target_arch = "wasm32", not(feature = "native-registry")))]
    ids: HashMap<[u8; 32], u32>,
}

/// Read-only registry lookup that keeps the large MPHF value/tag tables
/// file-backed. Only the compact [`fmph::GOFunction`] tail is decoded into
/// owned memory; a member lookup performs one positioned read for its
/// membership tag (8 bytes in v2, 1 byte in compact v3) and one for its `u32` value.
#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
pub struct FileBackedKeyIndex {
    file: File,
    mphf: fmph::GOFunction,
    len: usize,
    values_offset: u64,
    tags_offset: u64,
    tag_bytes: u8,
}

/// Result alias used by [`KeyIndexRangeSource`] so downstream crates need not depend on `anyhow`.
#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
pub type KeyIndexResult<T> = Result<T>;

/// Minimal immutable byte source used by [`RangeBackedKeyIndex`] and [`CompactMphfIndex`].
///
/// The archive SDK can implement this trait over an authenticated HTTP range
/// source without making `blockzilla-format` depend on one transport crate.
#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
pub trait KeyIndexRangeSource {
    /// Exact byte length of the bound `registry.mphf` object.
    fn object_len(&self) -> Result<u64>;

    /// Read exactly one bounded byte range from the same bound object.
    fn read_exact_range(&self, offset: u64, length: usize) -> Result<Vec<u8>>;

    /// Zero-allocation positioned read into a caller-provided slice.
    fn read_exact_range_into(&self, offset: u64, dst: &mut [u8]) -> Result<()> {
        let bytes = self.read_exact_range(offset, dst.len())?;
        anyhow::ensure!(
            bytes.len() == dst.len(),
            "registry range source returned {} bytes; expected {}",
            bytes.len(),
            dst.len()
        );
        dst.copy_from_slice(&bytes);
        Ok(())
    }
}

/// Source-independent compact MPHF header + `GOFunction` tail for O(1) pubkey-to-ID lookups.
///
/// Unlike [`RangeBackedKeyIndex<S>`], this struct does not own the byte source so an
/// `ArchiveReader<S>` can cache it inside a `OnceLock` without requiring `S: Clone`, then pass
/// `&source` on each lookup (2 tiny stack-allocated reads: 8-byte tag + 4-byte ID).
#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
pub struct CompactMphfIndex {
    mphf: fmph::GOFunction,
    len: usize,
    values_offset: u64,
    tags_offset: u64,
    tag_bytes: u8,
}

#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
impl std::fmt::Debug for CompactMphfIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompactMphfIndex")
            .field("len", &self.len)
            .field("values_offset", &self.values_offset)
            .field("tags_offset", &self.tags_offset)
            .field("tag_bytes", &self.tag_bytes)
            .finish()
    }
}

/// Read-only registry lookup over an immutable range source.
///
/// Only the compact MPHF tail is retained in memory. A member lookup reads one
/// tag (8 bytes in v2, 1 byte in compact v3) and one four-byte registry ID from the source.
#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
pub struct RangeBackedKeyIndex<S> {
    source: S,
    mphf: fmph::GOFunction,
    len: usize,
    values_offset: u64,
    tags_offset: u64,
    tag_bytes: u8,
}

#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
#[derive(Clone, Copy)]
struct KeyIndexLayout {
    len: usize,
    values_offset: u64,
    tags_offset: u64,
    mphf_offset: u64,
    file_len: u64,
    tag_bytes: u8,
}

#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
#[derive(Clone, Copy, PartialEq, Eq)]
struct GoFunctionLayout {
    level_count: usize,
    group_count: usize,
}

pub struct RawPubkeyCompactor;

impl PubkeyCompactor for RawPubkeyCompactor {
    #[inline]
    fn compact_str(&self, k: &str) -> Option<CompactPubkey> {
        let bytes = known_raw_pubkey(k).or_else(|| decode_pubkey_base58(k))?;
        Some(CompactPubkey::raw(bytes))
    }
}

#[inline]
fn known_raw_pubkey(k: &str) -> Option<[u8; 32]> {
    let bytes = match k {
        "11111111111111111111111111111111" => SYSTEM_PROGRAM_ID,
        "ComputeBudget111111111111111111111111111111" => COMPUTE_BUDGET_PROGRAM_ID,
        "Vote111111111111111111111111111111111111111" => VOTE_PROGRAM_ID,
        "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA" => SPL_TOKEN_PROGRAM_ID,
        "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL" => ASSOCIATED_TOKEN_PROGRAM_ID,
        "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb" => TOKEN_2022_PROGRAM_ID,
        _ => return None,
    };
    Some(bytes)
}

impl KeyIndex {
    /// Build index over keys in file order.
    ///
    /// All lookups are assumed to be members of the registry.
    pub fn build(keys_in_file_order: Vec<[u8; 32]>) -> Self {
        Self::build_from_slice(&keys_in_file_order)
    }

    /// Build index over keys in file order without requiring an owned clone.
    ///
    /// All lookups are assumed to be members of the registry.
    pub fn build_from_slice(keys_in_file_order: &[[u8; 32]]) -> Self {
        #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
        {
            // MPHF build
            let mphf: fmph::GOFunction = keys_in_file_order.into();
            Self::from_mphf_and_keys(mphf, keys_in_file_order)
        }

        #[cfg(any(target_arch = "wasm32", not(feature = "native-registry")))]
        {
            let ids = keys_in_file_order
                .iter()
                .copied()
                .enumerate()
                .map(|(i, key)| (key, i as u32 + 1))
                .collect();
            Self { ids }
        }
    }

    /// Build an index without caching one `u64` hash per key during MPHF
    /// construction. This is slower than [`Self::build_from_slice`], but avoids
    /// an 8-byte-per-key peak allocation and is intended for full-epoch
    /// registries that are already backed by immutable storage.
    pub fn build_from_slice_low_memory(keys_in_file_order: &[[u8; 32]]) -> Self {
        #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
        {
            let conf = fmph::GOBuildConf::with_ct(fmph::GOConf::default(), 0);
            let mphf = fmph::GOFunction::from_slice_with_conf(keys_in_file_order, conf);
            Self::from_mphf_and_keys(mphf, keys_in_file_order)
        }

        #[cfg(any(target_arch = "wasm32", not(feature = "native-registry")))]
        {
            Self::build_from_slice(keys_in_file_order)
        }
    }

    /// Build and self-verify an index directly from an immutable `registry.bin`
    /// file using a read-only memory map (0 extra heap bytes for the `32 B/key`
    /// key table) and parallel single-pass bijection verification.
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    pub fn build_from_registry_file_low_memory(path: &Path) -> Result<Self> {
        Self::build_from_registry_file_low_memory_with_threads(path, None)
    }

    /// Build and self-verify an index directly from an immutable `registry.bin`
    /// file, optionally pinning Rayon construction and parallel table
    /// population/bijection verification to `threads` worker threads.
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    pub fn build_from_registry_file_low_memory_with_threads(
        path: &Path,
        threads: Option<usize>,
    ) -> Result<Self> {
        Self::build_from_registry_file_inner(path, threads, false)
    }

    /// Build and self-verify a compact V3 (`O8`, 1-byte tag) index directly from an
    /// immutable `registry.bin` file. Saves 7 bytes/key of RAM during construction and
    /// ~57% on disk when written via [`Self::write_v3`] or [`Self::write`].
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    pub fn build_from_registry_file_low_memory_v3_with_threads(
        path: &Path,
        threads: Option<usize>,
    ) -> Result<Self> {
        Self::build_from_registry_file_inner(path, threads, true)
    }

    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    fn build_from_registry_file_inner(
        path: &Path,
        threads: Option<usize>,
        compact_v3: bool,
    ) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
        let file_len = file
            .metadata()
            .with_context(|| format!("stat {}", path.display()))?
            .len();
        anyhow::ensure!(
            file_len % 32 == 0,
            "registry file {} length {file_len} is not a multiple of 32",
            path.display()
        );
        if file_len == 0 {
            let mut empty = Self::build_from_slice_low_memory(&[]);
            if compact_v3 {
                empty.tags = KeyIndexTags::U8(Vec::new());
            }
            return Ok(empty);
        }
        // SAFETY: Caller passes an immutable `registry.bin` file (e.g. freshly
        // written in a private staging directory). The mapping is read-only.
        let mmap = unsafe { MmapOptions::new().map(&file) }
            .with_context(|| format!("mmap {}", path.display()))?;
        anyhow::ensure!(
            mmap.len() as u64 == file_len,
            "registry file {} length changed during mmap",
            path.display()
        );
        #[cfg(target_os = "linux")]
        let _ = mmap.advise(memmap2::Advice::HugePage);
        #[cfg(unix)]
        let _ = mmap.advise(memmap2::Advice::WillNeed);

        let n = mmap.len() / 32;
        // SAFETY: `[u8; 32]` has alignment 1 and size 32; `mmap.len() == n * 32`.
        let keys: &[[u8; 32]] =
            unsafe { std::slice::from_raw_parts(mmap.as_ptr().cast::<[u8; 32]>(), n) };
        let path_label = path.display().to_string();

        let build_inner = || -> Result<Self> {
            let prof = std::env::var_os("BZ_PROFILE").is_some_and(|v| !v.is_empty() && v != "0");
            let t0 = std::time::Instant::now();
            // Caching 8 B/key hashes during level construction avoids hashing
            // every key 17x per level. The temporary hash buffer is dropped at
            // the end of each level BEFORE `values` + `tags` are allocated, so
            // capping at DEFAULT_CACHE_THRESHOLD (128M = 1 GiB) never increases
            // peak memory above the output tables themselves while producing
            // bit-for-bit identical MPHF output.
            let conf = fmph::GOBuildConf::new(fmph::GOConf::default());
            let mphf = fmph::GOFunction::from_slice_with_conf(keys, conf);
            let t1 = std::time::Instant::now();
            let idx = if compact_v3 {
                Self::try_from_mphf_and_keys_verified_v3(mphf, keys, &path_label)?
            } else {
                Self::try_from_mphf_and_keys_verified(mphf, keys, &path_label)?
            };
            let t2 = std::time::Instant::now();
            if prof {
                eprintln!(
                    "[bz-profile] mphf_detail(n={n}, v3={compact_v3}, threads={}): fmph_build={:.2}s | populate_and_verify={:.2}s",
                    rayon::current_num_threads(),
                    (t1 - t0).as_secs_f64(),
                    (t2 - t1).as_secs_f64(),
                );
            }
            Ok(idx)
        };

        if let Some(num_threads) = threads {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(num_threads.max(1))
                .build()
                .context("build rayon pool for MPHF construction")?;
            pool.install(build_inner)
        } else {
            build_inner()
        }
    }

    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    fn from_mphf_and_keys(mphf: fmph::GOFunction, keys_in_file_order: &[[u8; 32]]) -> Self {
        Self::try_from_mphf_and_keys_verified(mphf, keys_in_file_order, "<slice>")
            .expect("MPHF bijection check failed for input key slice")
    }

    /// Populates `values` and `tags` while proving a 1-to-1 bijection in a
    /// single parallel pass: every key `i in 0..n` must map to `idx < n` and
    /// atomically transition `values[idx]` from `0` to `i + 1`. By the
    /// pigeonhole principle, zero collisions across `n` keys proves bijectivity
    /// onto `0..n` without a second lookup pass.
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    fn try_from_mphf_and_keys_verified(
        mphf: fmph::GOFunction,
        keys_in_file_order: &[[u8; 32]],
        path_label: &str,
    ) -> Result<Self> {
        let n = keys_in_file_order.len();
        anyhow::ensure!(
            n <= u32::MAX as usize,
            "registry key count {n} exceeds compact u32 ID range in {path_label}"
        );
        let mut values = vec![0u32; n];
        let mut tags = vec![0u64; n];

        #[cfg(target_has_atomic = "64")]
        if n >= 4096 && rayon::current_num_threads() > 1 {
            let values_atom = AtomicU32::from_mut_slice(&mut values);
            let tags_atom = AtomicU64::from_mut_slice(&mut tags);
            keys_in_file_order
                .par_iter()
                .enumerate()
                .try_for_each(|(i, k)| -> Result<()> {
                    let id = (i + 1) as u32;
                    let idx = mphf
                        .get(k)
                        .and_then(|v| usize::try_from(v).ok())
                        .filter(|&v| v < n)
                        .with_context(|| {
                            format!(
                                "MPHF bijection self-check failed at index {i} in {path_label}"
                            )
                        })?;
                    let prev = values_atom[idx].swap(id, Ordering::Relaxed);
                    anyhow::ensure!(
                        prev == 0,
                        "MPHF bijection self-check failed (duplicate slot {idx} for keys {prev} and {id}) in {path_label}"
                    );
                    tags_atom[idx].store(key_tag(k), Ordering::Relaxed);
                    Ok(())
                })?;
            return Ok(Self {
                mphf,
                values,
                tags: KeyIndexTags::U64(tags),
            });
        }

        for (i, k) in keys_in_file_order.iter().enumerate() {
            let id = (i + 1) as u32;
            let idx = mphf
                .get(k)
                .and_then(|v| usize::try_from(v).ok())
                .filter(|&v| v < n)
                .with_context(|| {
                    format!("MPHF bijection self-check failed at index {i} in {path_label}")
                })?;
            anyhow::ensure!(
                values[idx] == 0,
                "MPHF bijection self-check failed (duplicate slot {idx} for keys {} and {id}) in {path_label}",
                values[idx]
            );
            values[idx] = id;
            tags[idx] = key_tag(k);
        }

        Ok(Self {
            mphf,
            values,
            tags: KeyIndexTags::U64(tags),
        })
    }

    /// Compact V3 (`O8`) parallel bijection builder storing 1-byte tags.
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    fn try_from_mphf_and_keys_verified_v3(
        mphf: fmph::GOFunction,
        keys_in_file_order: &[[u8; 32]],
        path_label: &str,
    ) -> Result<Self> {
        let n = keys_in_file_order.len();
        anyhow::ensure!(
            n <= u32::MAX as usize,
            "registry key count {n} exceeds compact u32 ID range in {path_label}"
        );
        let mut values = vec![0u32; n];
        let mut tags = vec![0u8; n];

        if n >= 4096 && rayon::current_num_threads() > 1 {
            let values_atom = AtomicU32::from_mut_slice(&mut values);
            let tags_atom = AtomicU8::from_mut_slice(&mut tags);
            keys_in_file_order
                .par_iter()
                .enumerate()
                .try_for_each(|(i, k)| -> Result<()> {
                    let id = (i + 1) as u32;
                    let idx = mphf
                        .get(k)
                        .and_then(|v| usize::try_from(v).ok())
                        .filter(|&v| v < n)
                        .with_context(|| {
                            format!(
                                "MPHF bijection self-check failed at index {i} in {path_label}"
                            )
                        })?;
                    let prev = values_atom[idx].swap(id, Ordering::Relaxed);
                    anyhow::ensure!(
                        prev == 0,
                        "MPHF bijection self-check failed (duplicate slot {idx} for keys {prev} and {id}) in {path_label}"
                    );
                    tags_atom[idx].store(key_tag_u8(k), Ordering::Relaxed);
                    Ok(())
                })?;
            return Ok(Self {
                mphf,
                values,
                tags: KeyIndexTags::U8(tags),
            });
        }

        for (i, k) in keys_in_file_order.iter().enumerate() {
            let id = (i + 1) as u32;
            let idx = mphf
                .get(k)
                .and_then(|v| usize::try_from(v).ok())
                .filter(|&v| v < n)
                .with_context(|| {
                    format!("MPHF bijection self-check failed at index {i} in {path_label}")
                })?;
            anyhow::ensure!(
                values[idx] == 0,
                "MPHF bijection self-check failed (duplicate slot {idx} for keys {} and {id}) in {path_label}",
                values[idx]
            );
            values[idx] = id;
            tags[idx] = key_tag_u8(k);
        }

        Ok(Self {
            mphf,
            values,
            tags: KeyIndexTags::U8(tags),
        })
    }

    /// Tag width in bytes (`8` for v2, `1` for compact V3).
    #[inline]
    pub fn tag_bytes(&self) -> usize {
        #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
        {
            match &self.tags {
                KeyIndexTags::U64(_) => 8,
                KeyIndexTags::U8(_) => 1,
            }
        }
        #[cfg(any(target_arch = "wasm32", not(feature = "native-registry")))]
        {
            0
        }
    }

    /// True when backed by compact V3 1-byte tags (callers must verify candidate IDs against `registry.bin`).
    #[inline]
    pub fn is_compact_v3(&self) -> bool {
        self.tag_bytes() == 1
    }

    #[inline]
    pub fn len(&self) -> usize {
        #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
        {
            self.values.len()
        }

        #[cfg(any(target_arch = "wasm32", not(feature = "native-registry")))]
        {
            self.ids.len()
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Write the index preserving its native tag width (v2 8-byte tags for standard builds,
    /// compact v3 1-byte tags for v3 builds).
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    pub fn write(&self, path: &Path) -> Result<()> {
        match &self.tags {
            KeyIndexTags::U64(tags) => self.write_v2_inner(path, tags),
            KeyIndexTags::U8(_) => self.write_v3(path),
        }
    }

    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    fn write_v2_inner(&self, path: &Path, tags: &[u64]) -> Result<()> {
        let file = File::create(path).with_context(|| format!("create {}", path.display()))?;
        let mut writer = BufWriter::with_capacity(REGISTRY_IO_BUFFER_SIZE, file);
        writer.write_all(KEY_INDEX_MAGIC)?;
        writer.write_all(&KEY_INDEX_VERSION.to_le_bytes())?;
        writer.write_all(&(KEY_INDEX_HEADER_LEN as u16).to_le_bytes())?;
        writer.write_all(&(self.values.len() as u64).to_le_bytes())?;
        #[cfg(target_endian = "little")]
        {
            // SAFETY: `u32` and `u64` have no padding bytes and match
            // little-endian wire layout directly on little-endian targets.
            let values_bytes = unsafe {
                std::slice::from_raw_parts(
                    self.values.as_ptr().cast::<u8>(),
                    std::mem::size_of_val(self.values.as_slice()),
                )
            };
            writer.write_all(values_bytes)?;
            let tags_bytes = unsafe {
                std::slice::from_raw_parts(tags.as_ptr().cast::<u8>(), std::mem::size_of_val(tags))
            };
            writer.write_all(tags_bytes)?;
        }
        #[cfg(not(target_endian = "little"))]
        {
            for value in &self.values {
                writer.write_all(&value.to_le_bytes())?;
            }
            for tag in tags {
                writer.write_all(&tag.to_le_bytes())?;
            }
        }
        self.mphf
            .write(&mut writer)
            .context("write registry MPHF")?;
        writer
            .flush()
            .with_context(|| format!("flush {}", path.display()))?;
        Ok(())
    }

    /// Write compact V3 (`O8`, 1-byte membership tag) `registry.mphf` (~57% smaller than v2).
    /// Readers MUST verify candidate IDs against `registry.bin` for potentially absent keys.
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    pub fn write_v3(&self, path: &Path) -> Result<()> {
        let file = File::create(path).with_context(|| format!("create {}", path.display()))?;
        let mut writer = BufWriter::with_capacity(REGISTRY_IO_BUFFER_SIZE, file);
        writer.write_all(KEY_INDEX_MAGIC)?;
        writer.write_all(&KEY_INDEX_VERSION_V3.to_le_bytes())?;
        writer.write_all(&(KEY_INDEX_HEADER_LEN as u16).to_le_bytes())?;
        writer.write_all(&(self.values.len() as u64).to_le_bytes())?;
        #[cfg(target_endian = "little")]
        {
            let values_bytes = unsafe {
                std::slice::from_raw_parts(
                    self.values.as_ptr().cast::<u8>(),
                    std::mem::size_of_val(self.values.as_slice()),
                )
            };
            writer.write_all(values_bytes)?;
        }
        #[cfg(not(target_endian = "little"))]
        {
            for value in &self.values {
                writer.write_all(&value.to_le_bytes())?;
            }
        }
        match &self.tags {
            KeyIndexTags::U8(tags) => writer.write_all(tags)?,
            KeyIndexTags::U64(tags) => {
                let mut chunk = [0u8; 4096];
                for slice in tags.chunks(chunk.len()) {
                    for (dst, &src) in chunk.iter_mut().zip(slice.iter()) {
                        *dst = (src & 0xff) as u8;
                    }
                    writer.write_all(&chunk[..slice.len()])?;
                }
            }
        }
        self.mphf
            .write(&mut writer)
            .context("write registry MPHF")?;
        writer
            .flush()
            .with_context(|| format!("flush {}", path.display()))?;
        Ok(())
    }

    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    pub fn load(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
        Self::load_file(file, path)
    }

    /// Load and validate an index from one already pinned file descriptor.
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    pub fn load_file(file: File, path: &Path) -> Result<Self> {
        let layout = key_index_layout(&file, path)?;
        let mphf = load_preflighted_go_function(&file, layout, path)?;
        let mut reader = BufReader::with_capacity(REGISTRY_IO_BUFFER_SIZE, &file);
        reader.seek(SeekFrom::Start(layout.values_offset))?;

        let mut values = Vec::new();
        values
            .try_reserve_exact(layout.len)
            .context("reserve registry index value table")?;
        let seen_words = layout
            .len
            .checked_add(63)
            .context("registry index id-set length overflow")?
            / 64;
        let mut seen_ids = Vec::new();
        seen_ids
            .try_reserve_exact(seen_words)
            .context("reserve registry index id-set")?;
        seen_ids.resize(seen_words, 0u64);
        for _ in 0..layout.len {
            let id = read_u32_le(&mut reader)?;
            anyhow::ensure!(
                id != 0 && id as usize <= layout.len,
                "registry index id {id} is outside 1..={} in {}",
                layout.len,
                path.display()
            );
            let zero_based = id as usize - 1;
            let word = &mut seen_ids[zero_based / 64];
            let mask = 1u64 << (zero_based % 64);
            anyhow::ensure!(
                *word & mask == 0,
                "registry index contains duplicate id {id} in {}",
                path.display()
            );
            *word |= mask;
            values.push(id);
        }

        let tags = if layout.tag_bytes == 1 {
            let mut t = Vec::new();
            t.try_reserve_exact(layout.len)
                .context("reserve registry index v3 tag table")?;
            t.resize(layout.len, 0u8);
            reader.read_exact(&mut t)?;
            KeyIndexTags::U8(t)
        } else {
            let mut t = Vec::new();
            t.try_reserve_exact(layout.len)
                .context("reserve registry index tag table")?;
            for _ in 0..layout.len {
                t.push(read_u64_le(&mut reader)?);
            }
            KeyIndexTags::U64(t)
        };

        Ok(Self { mphf, values, tags })
    }

    /// Checked lookup. Returns None when `k` is not in the registry.
    ///
    /// NOTE: When [`Self::is_compact_v3`] is true (1-byte tags), a non-member key has a 1/256
    /// probability of returning a candidate ID; callers MUST verify against `registry.bin`.
    #[inline(always)]
    pub fn lookup(&self, k: &[u8; 32]) -> Option<u32> {
        #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
        {
            let idx = self.mphf.get(k)? as usize;
            let tag_ok = match &self.tags {
                KeyIndexTags::U64(tags) => tags.get(idx) == Some(&key_tag(k)),
                KeyIndexTags::U8(tags) => tags.get(idx) == Some(&key_tag_u8(k)),
            };
            if !tag_ok {
                return None;
            }
            let id = self.values[idx];
            (id != 0 && id as usize <= self.values.len()).then_some(id)
        }

        #[cfg(any(target_arch = "wasm32", not(feature = "native-registry")))]
        {
            self.ids.get(k).copied()
        }
    }

    /// Fast path: key MUST exist.
    #[inline(always)]
    pub fn lookup_unchecked(&self, k: &[u8; 32]) -> u32 {
        self.lookup(k).expect("registry key missing")
    }

    #[inline(always)]
    pub fn compact(&self, k: &[u8; 32]) -> CompactPubkey {
        self.lookup(k)
            .map(CompactPubkey::id)
            .unwrap_or_else(|| CompactPubkey::raw(*k))
    }

    /// Lookup from base58 string.
    pub fn lookup_str(&self, k: &str) -> Option<u32> {
        let bytes = decode_pubkey_base58(k)?;
        self.lookup(&bytes)
    }

    pub fn compact_str(&self, k: &str) -> Option<CompactPubkey> {
        let bytes = decode_pubkey_base58(k)?;
        Some(self.compact(&bytes))
    }
}

/// Result of proving that every `registry.bin` row has its exact one-based ID
/// in the retained `registry.mphf` generation.
#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistryIndexMappingValidation {
    pub entries: u32,
    pub registry_bytes: u64,
    pub registry_index_bytes: u64,
}

#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
impl FileBackedKeyIndex {
    pub fn validate_registry_file_order(
        &self,
        registry_file: &File,
        registry_path: &Path,
    ) -> Result<RegistryIndexMappingValidation> {
        let entries = u32::try_from(self.len).context("registry index length exceeds u32")?;
        let registry_bytes = registry_file
            .metadata()
            .with_context(|| format!("stat {}", registry_path.display()))?
            .len();
        let expected_registry_bytes = u64::from(entries)
            .checked_mul(32)
            .context("registry byte length overflow")?;
        anyhow::ensure!(
            registry_bytes == expected_registry_bytes,
            "registry.bin is {registry_bytes} bytes, expected {expected_registry_bytes} for {entries} registry.mphf entries"
        );

        let registry_index_bytes = self
            .file
            .metadata()
            .context("stat retained registry.mphf")?
            .len();
        // SAFETY: The map is read-only and refers to the retained descriptor
        // already used by this FileBackedKeyIndex. Publication and authority
        // callers keep the generation immutable and verify the retained file
        // identities before and after this admission scan.
        let tables = unsafe { MmapOptions::new().map(&self.file) }
            .context("map retained registry.mphf value and tag tables")?;
        #[cfg(target_os = "linux")]
        let _ = tables.advise(memmap2::Advice::HugePage);
        anyhow::ensure!(
            tables.len() as u64 == registry_index_bytes,
            "registry.mphf changed while its tables were mapped"
        );

        let values_start = usize::try_from(self.values_offset)
            .context("registry.mphf value table offset exceeds usize")?;
        let tags_start = usize::try_from(self.tags_offset)
            .context("registry.mphf tag table offset exceeds usize")?;
        let tag_stride = usize::from(self.tag_bytes);
        let tags_bytes = self
            .len
            .checked_mul(tag_stride)
            .context("registry.mphf tag table length overflow")?;
        let tags_end = tags_start
            .checked_add(tags_bytes)
            .context("registry.mphf tag table end overflow")?;
        anyhow::ensure!(
            values_start <= tags_start && tags_end <= tables.len(),
            "registry.mphf mapped tables are outside the retained file"
        );

        let mut reader = BufReader::with_capacity(REGISTRY_IO_BUFFER_SIZE, registry_file);
        reader
            .seek(SeekFrom::Start(0))
            .with_context(|| format!("rewind retained registry {}", registry_path.display()))?;
        let mut key = [0u8; 32];
        for id in 1..=entries {
            reader.read_exact(&mut key).with_context(|| {
                format!(
                    "read registry.bin key {id} from {}",
                    registry_path.display()
                )
            })?;
            let index = self
                .mphf
                .get(&key)
                .and_then(|index| usize::try_from(index).ok())
                .filter(|index| *index < self.len)
                .with_context(|| {
                    format!("registry.mphf has no in-range cell for registry.bin key {id}")
                })?;
            let value_offset = values_start
                .checked_add(
                    index
                        .checked_mul(4)
                        .context("registry.mphf value offset overflow")?,
                )
                .context("registry.mphf value offset overflow")?;
            let value_end = value_offset
                .checked_add(4)
                .context("registry.mphf value end overflow")?;
            let actual_id = u32::from_le_bytes(
                tables[value_offset..value_end]
                    .try_into()
                    .expect("validated registry.mphf value slice length"),
            );
            anyhow::ensure!(
                actual_id == id,
                "registry.mphf does not map registry.bin key {id} to its one-based position (got {actual_id}); the registry contains a duplicate key or the index belongs to different bytes"
            );

            let tag_offset = tags_start
                .checked_add(
                    index
                        .checked_mul(tag_stride)
                        .context("registry.mphf tag offset overflow")?,
                )
                .context("registry.mphf tag offset overflow")?;
            let tag_end = tag_offset
                .checked_add(tag_stride)
                .context("registry.mphf tag end overflow")?;
            if self.tag_bytes == 1 {
                anyhow::ensure!(
                    tables[tag_offset] == key_tag_u8(&key),
                    "registry.mphf v3 membership tag differs for registry.bin key {id}"
                );
            } else {
                let actual_tag = u64::from_le_bytes(
                    tables[tag_offset..tag_end]
                        .try_into()
                        .expect("validated registry.mphf tag slice length"),
                );
                anyhow::ensure!(
                    actual_tag == key_tag(&key),
                    "registry.mphf membership tag differs for registry.bin key {id}"
                );
            }
        }
        anyhow::ensure!(
            registry_file
                .metadata()
                .with_context(|| format!("restat {}", registry_path.display()))?
                .len()
                == registry_bytes
                && self
                    .file
                    .metadata()
                    .context("restat retained registry.mphf")?
                    .len()
                    == registry_index_bytes,
            "registry.bin or registry.mphf size changed during mapping validation"
        );

        Ok(RegistryIndexMappingValidation {
            entries,
            registry_bytes,
            registry_index_bytes,
        })
    }
    pub fn load(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
        Self::load_file(file, path)
    }

    /// Load from an already-open file handle.
    ///
    /// Callers that authenticate `registry.mphf` can hash and identify one
    /// retained handle, then pass that same file generation here without a
    /// path reopen (and its accompanying swap race).
    pub fn load_file(file: File, path: &Path) -> Result<Self> {
        let layout = key_index_layout(&file, path)?;
        let mphf = load_preflighted_go_function(&file, layout, path)?;
        Ok(Self {
            file,
            mphf,
            len: layout.len,
            values_offset: layout.values_offset,
            tags_offset: layout.tags_offset,
            tag_bytes: layout.tag_bytes,
        })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Tag width in bytes (`8` for v2, `1` for compact V3).
    #[inline]
    pub fn tag_bytes(&self) -> usize {
        usize::from(self.tag_bytes)
    }

    /// True when backed by compact V3 1-byte tags (callers must verify candidate IDs against `registry.bin`).
    #[inline]
    pub fn is_compact_v3(&self) -> bool {
        self.tag_bytes == 1
    }

    /// Exact O(1) lookup verified against `registry.bin` (0% false positives for both v2 and v3).
    pub fn lookup_verified(&self, registry_file: &File, key: &[u8; 32]) -> Result<Option<u32>> {
        let Some(id) = self.lookup(key)? else {
            return Ok(None);
        };
        let offset = u64::from(id - 1)
            .checked_mul(32)
            .context("registry verify offset overflow")?;
        let mut actual = [0u8; 32];
        read_exact_at(registry_file, &mut actual, offset)
            .context("read registry.bin key for verification")?;
        Ok((&actual == key).then_some(id))
    }

    #[inline(always)]
    pub fn lookup(&self, key: &[u8; 32]) -> Result<Option<u32>> {
        let Some(index) = self
            .mphf
            .get(key)
            .and_then(|index| usize::try_from(index).ok())
        else {
            return Ok(None);
        };
        if index >= self.len {
            return Ok(None);
        }
        let tag_offset = self
            .tags_offset
            .checked_add(
                (index as u64)
                    .checked_mul(u64::from(self.tag_bytes))
                    .context("registry tag offset overflow")?,
            )
            .context("registry tag offset overflow")?;
        if self.tag_bytes == 1 {
            let mut tag = [0u8; 1];
            read_exact_at(&self.file, &mut tag, tag_offset)
                .context("read registry index v3 tag")?;
            if tag[0] != key_tag_u8(key) {
                return Ok(None);
            }
        } else {
            let mut tag = [0u8; 8];
            read_exact_at(&self.file, &mut tag, tag_offset).context("read registry index tag")?;
            let tag = u64::from_le_bytes(tag);
            if tag != key_tag(key) {
                return Ok(None);
            }
        }
        let value_offset = self
            .values_offset
            .checked_add(
                (index as u64)
                    .checked_mul(4)
                    .context("registry value offset overflow")?,
            )
            .context("registry value offset overflow")?;
        let mut id = [0u8; 4];
        read_exact_at(&self.file, &mut id, value_offset).context("read registry index value")?;
        let id = u32::from_le_bytes(id);
        anyhow::ensure!(
            id != 0 && id as usize <= self.len,
            "registry index id {id} is outside 1..={}",
            self.len
        );
        Ok(Some(id))
    }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
impl<S: KeyIndexRangeSource> RangeBackedKeyIndex<S> {
    /// Open and validate one immutable `registry.mphf` object.
    pub fn load(source: S) -> Result<Self> {
        let file_len = source.object_len().context("read registry index length")?;
        anyhow::ensure!(
            file_len >= KEY_INDEX_HEADER_LEN as u64,
            "registry index is shorter than its header"
        );
        let header = source
            .read_exact_range(0, KEY_INDEX_HEADER_LEN)
            .context("read registry index header")?;
        anyhow::ensure!(
            header.len() == KEY_INDEX_HEADER_LEN,
            "registry index header source returned {} bytes; expected {KEY_INDEX_HEADER_LEN}",
            header.len()
        );
        let layout = decode_key_index_layout(file_len, &header, "range source")?;
        let tail_len_u64 = file_len
            .checked_sub(layout.mphf_offset)
            .context("registry index MPHF offset exceeds object length")?;
        anyhow::ensure!(
            tail_len_u64 <= MAX_RANGE_KEY_INDEX_MPHF_BYTES,
            "registry index MPHF tail has {tail_len_u64} bytes; range-reader limit is {MAX_RANGE_KEY_INDEX_MPHF_BYTES}"
        );
        let tail_len = usize::try_from(tail_len_u64)
            .context("registry index MPHF tail length exceeds usize")?;
        let tail = source
            .read_exact_range(layout.mphf_offset, tail_len)
            .context("read registry index MPHF tail")?;
        anyhow::ensure!(
            tail.len() == tail_len,
            "registry index MPHF source returned {} bytes; expected {tail_len}",
            tail.len()
        );

        let expected = preflight_go_function(tail.as_slice(), tail_len_u64, layout.len)
            .context("preflight registry MPHF")?;
        let mut cursor = Cursor::new(tail.as_slice());
        let mphf = fmph::GOFunction::read(&mut cursor).context("read registry MPHF")?;
        anyhow::ensure!(
            cursor.position() == tail_len_u64,
            "registry MPHF decoder did not consume the exact tail"
        );
        let decoded_group_count = mphf.level_sizes().iter().try_fold(0usize, |sum, groups| {
            sum.checked_add(*groups)
                .context("decoded registry MPHF group count overflow")
        })?;
        anyhow::ensure!(
            mphf.level_sizes().len() == expected.level_count
                && decoded_group_count == expected.group_count,
            "decoded registry MPHF geometry differs from its preflight"
        );

        Ok(Self {
            source,
            mphf,
            len: layout.len,
            values_offset: layout.values_offset,
            tags_offset: layout.tags_offset,
            tag_bytes: layout.tag_bytes,
        })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn tag_bytes(&self) -> usize {
        usize::from(self.tag_bytes)
    }

    #[inline]
    pub fn is_compact_v3(&self) -> bool {
        self.tag_bytes == 1
    }

    /// Checked lookup. A missing membership tag returns `None`.
    pub fn lookup(&self, key: &[u8; 32]) -> Result<Option<u32>> {
        let Some(index) = self
            .mphf
            .get(key)
            .and_then(|index| usize::try_from(index).ok())
        else {
            return Ok(None);
        };
        if index >= self.len {
            return Ok(None);
        }
        let tag_len = usize::from(self.tag_bytes);
        let tag_offset = self
            .tags_offset
            .checked_add(
                (index as u64)
                    .checked_mul(u64::from(self.tag_bytes))
                    .context("registry tag offset overflow")?,
            )
            .context("registry tag offset overflow")?;
        let tag = self
            .source
            .read_exact_range(tag_offset, tag_len)
            .context("read registry index tag")?;
        anyhow::ensure!(
            tag.len() == tag_len,
            "registry tag source returned {} bytes; expected {tag_len}",
            tag.len()
        );
        if self.tag_bytes == 1 {
            if tag[0] != key_tag_u8(key) {
                return Ok(None);
            }
        } else if u64::from_le_bytes(tag.as_slice().try_into().unwrap()) != key_tag(key) {
            return Ok(None);
        }

        let value_offset = self
            .values_offset
            .checked_add(
                (index as u64)
                    .checked_mul(4)
                    .context("registry value offset overflow")?,
            )
            .context("registry value offset overflow")?;
        let value = self
            .source
            .read_exact_range(value_offset, 4)
            .context("read registry index value")?;
        anyhow::ensure!(
            value.len() == 4,
            "registry value source returned {} bytes; expected 4",
            value.len()
        );
        let id = u32::from_le_bytes(value.as_slice().try_into().unwrap());
        anyhow::ensure!(
            id != 0 && id as usize <= self.len,
            "registry index id {id} is outside 1..={}",
            self.len
        );
        Ok(Some(id))
    }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
impl CompactMphfIndex {
    /// Load and validate only the 20-byte header and compact `GOFunction` MPHF tail from `source`.
    pub fn open(source: &impl KeyIndexRangeSource) -> Result<Self> {
        let file_len = source.object_len().context("query registry index length")?;
        anyhow::ensure!(
            file_len >= KEY_INDEX_HEADER_LEN as u64,
            "registry index is shorter than its header"
        );
        let mut header = [0u8; KEY_INDEX_HEADER_LEN];
        source
            .read_exact_range_into(0, &mut header)
            .context("read registry index header")?;
        let layout = decode_key_index_layout(file_len, &header, "range-backed registry.mphf")?;
        let tail_len_u64 = layout
            .file_len
            .checked_sub(layout.mphf_offset)
            .context("registry index MPHF offset exceeds object length")?;
        anyhow::ensure!(
            tail_len_u64 <= MAX_RANGE_KEY_INDEX_MPHF_BYTES,
            "registry index MPHF tail has {tail_len_u64} bytes; range-reader limit is {MAX_RANGE_KEY_INDEX_MPHF_BYTES}"
        );
        let tail_len = usize::try_from(tail_len_u64)
            .context("registry index MPHF tail length exceeds usize")?;
        let tail = source
            .read_exact_range(layout.mphf_offset, tail_len)
            .context("read registry index MPHF tail")?;
        anyhow::ensure!(
            tail.len() == tail_len,
            "registry index MPHF source returned {} bytes; expected {tail_len}",
            tail.len()
        );
        let expected = preflight_go_function(tail.as_slice(), tail_len_u64, layout.len)
            .context("preflight registry MPHF")?;
        let mut cursor = Cursor::new(tail.as_slice());
        let mphf = fmph::GOFunction::read(&mut cursor).context("read registry MPHF")?;
        anyhow::ensure!(
            cursor.position() == tail_len_u64,
            "registry MPHF decoder did not consume the exact tail"
        );
        let decoded_group_count = mphf.level_sizes().iter().try_fold(0usize, |sum, groups| {
            sum.checked_add(*groups)
                .context("decoded registry MPHF group count overflow")
        })?;
        anyhow::ensure!(
            mphf.level_sizes().len() == expected.level_count
                && decoded_group_count == expected.group_count,
            "decoded registry MPHF geometry differs from its preflight"
        );
        Ok(Self {
            mphf,
            len: layout.len,
            values_offset: layout.values_offset,
            tags_offset: layout.tags_offset,
            tag_bytes: layout.tag_bytes,
        })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn tag_bytes(&self) -> usize {
        usize::from(self.tag_bytes)
    }

    #[inline]
    pub fn is_compact_v3(&self) -> bool {
        self.tag_bytes == 1
    }

    /// Zero-allocation O(1) checked lookup using `source` (1× 1B/8B tag read + 1× 4B value read).
    pub fn lookup(&self, source: &impl KeyIndexRangeSource, key: &[u8; 32]) -> Result<Option<u32>> {
        let Some(index) = self
            .mphf
            .get(key)
            .and_then(|index| usize::try_from(index).ok())
        else {
            return Ok(None);
        };
        if index >= self.len {
            return Ok(None);
        }
        let tag_offset = self
            .tags_offset
            .checked_add(
                (index as u64)
                    .checked_mul(u64::from(self.tag_bytes))
                    .context("registry tag offset overflow")?,
            )
            .context("registry tag offset overflow")?;
        if self.tag_bytes == 1 {
            let mut tag_byte = [0u8; 1];
            source
                .read_exact_range_into(tag_offset, &mut tag_byte)
                .context("read registry index v3 tag")?;
            if tag_byte[0] != key_tag_u8(key) {
                return Ok(None);
            }
        } else {
            let mut tag_bytes = [0u8; 8];
            source
                .read_exact_range_into(tag_offset, &mut tag_bytes)
                .context("read registry index tag")?;
            if u64::from_le_bytes(tag_bytes) != key_tag(key) {
                return Ok(None);
            }
        }
        let value_offset = self
            .values_offset
            .checked_add(
                (index as u64)
                    .checked_mul(4)
                    .context("registry value offset overflow")?,
            )
            .context("registry value offset overflow")?;
        let mut val_bytes = [0u8; 4];
        source
            .read_exact_range_into(value_offset, &mut val_bytes)
            .context("read registry index value")?;
        let id = u32::from_le_bytes(val_bytes);
        anyhow::ensure!(
            id != 0 && id as usize <= self.len,
            "registry index id {id} is outside 1..={}",
            self.len
        );
        Ok(Some(id))
    }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
fn key_index_layout(file: &File, path: &Path) -> Result<KeyIndexLayout> {
    let file_len = file
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?
        .len();
    anyhow::ensure!(
        file_len >= KEY_INDEX_HEADER_LEN as u64,
        "registry index is shorter than its header in {}",
        path.display()
    );

    let mut header = [0u8; KEY_INDEX_HEADER_LEN];
    read_exact_at(file, &mut header, 0)
        .with_context(|| format!("read registry index header in {}", path.display()))?;
    decode_key_index_layout(file_len, &header, &path.display().to_string())
}

#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
fn decode_key_index_layout(
    file_len: u64,
    header: &[u8],
    source_label: &str,
) -> Result<KeyIndexLayout> {
    anyhow::ensure!(
        header.len() == KEY_INDEX_HEADER_LEN,
        "registry index header has {} bytes; expected {KEY_INDEX_HEADER_LEN} in {source_label}",
        header.len()
    );
    anyhow::ensure!(
        &header[..KEY_INDEX_MAGIC.len()] == KEY_INDEX_MAGIC,
        "invalid registry index magic in {source_label}"
    );

    let version = u16::from_le_bytes(header[8..10].try_into().unwrap());
    let tag_bytes: u8 = match version {
        KEY_INDEX_VERSION => 8,
        KEY_INDEX_VERSION_V3 => 1,
        _ => anyhow::bail!("unsupported registry index version {version} in {source_label}"),
    };
    let header_len = u16::from_le_bytes(header[10..12].try_into().unwrap()) as usize;
    anyhow::ensure!(
        header_len == KEY_INDEX_HEADER_LEN,
        "unsupported registry index header length {header_len} in {source_label}"
    );

    let len_u64 = u64::from_le_bytes(header[12..20].try_into().unwrap());
    anyhow::ensure!(
        len_u64 <= u32::MAX as u64,
        "registry index key count {len_u64} exceeds compact id range"
    );
    let len = usize::try_from(len_u64).context("registry index key count exceeds usize")?;
    let values_offset = header_len as u64;
    let values_bytes = len_u64
        .checked_mul(4)
        .context("registry index value table length overflow")?;
    let tags_offset = values_offset
        .checked_add(values_bytes)
        .context("registry index tag offset overflow")?;
    let tags_bytes = len_u64
        .checked_mul(u64::from(tag_bytes))
        .context("registry index tag table length overflow")?;
    let mphf_offset = tags_offset
        .checked_add(tags_bytes)
        .context("registry index MPHF offset overflow")?;
    anyhow::ensure!(
        mphf_offset <= file_len,
        "registry index tables exceed file length in {source_label}"
    );

    Ok(KeyIndexLayout {
        len,
        values_offset,
        tags_offset,
        mphf_offset,
        file_len,
        tag_bytes,
    })
}

#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
fn load_preflighted_go_function(
    file: &File,
    layout: KeyIndexLayout,
    path: &Path,
) -> Result<fmph::GOFunction> {
    let tail_len_u64 = layout
        .file_len
        .checked_sub(layout.mphf_offset)
        .context("registry index MPHF offset exceeds file length")?;

    // Validate directly from the bounded file region before trusting its
    // length for allocation. This makes a short valid tail followed by a huge
    // amount of junk fail without allocating the declared tail size.
    let expected = {
        let mut reader = BufReader::with_capacity(REGISTRY_IO_BUFFER_SIZE, file);
        reader.seek(SeekFrom::Start(layout.mphf_offset))?;
        preflight_go_function(&mut reader, tail_len_u64, layout.len)
            .with_context(|| format!("preflight registry MPHF in {}", path.display()))?
    };

    let tail_len =
        usize::try_from(tail_len_u64).context("registry index MPHF tail length exceeds usize")?;
    let mut tail = Vec::new();
    tail.try_reserve_exact(tail_len)
        .context("reserve registry index MPHF tail")?;
    tail.resize(tail_len, 0);
    read_exact_at(file, &mut tail, layout.mphf_offset)
        .with_context(|| format!("read registry MPHF in {}", path.display()))?;

    let copied = preflight_go_function(tail.as_slice(), tail_len_u64, layout.len)
        .with_context(|| format!("preflight copied registry MPHF in {}", path.display()))?;
    anyhow::ensure!(
        copied == expected,
        "registry MPHF changed while it was being loaded in {}",
        path.display()
    );
    let mut cursor = Cursor::new(tail.as_slice());
    let mphf = fmph::GOFunction::read(&mut cursor).context("read registry MPHF")?;
    anyhow::ensure!(
        cursor.position() == tail_len_u64,
        "registry MPHF decoder did not consume the exact tail in {}",
        path.display()
    );
    let decoded_group_count = mphf.level_sizes().iter().try_fold(0usize, |sum, groups| {
        sum.checked_add(*groups)
            .context("decoded registry MPHF group count overflow")
    })?;
    anyhow::ensure!(
        mphf.level_sizes().len() == expected.level_count
            && decoded_group_count == expected.group_count,
        "decoded registry MPHF geometry differs from its preflight in {}",
        path.display()
    );
    Ok(mphf)
}

#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
/// Validates the exact default `ph` 0.11.0 `GOFunction` wire layout before its
/// decoder sees any serialized allocation count or lookup geometry.
fn preflight_go_function(
    input: impl Read,
    serialized_len: u64,
    expected_keys: usize,
) -> Result<GoFunctionLayout> {
    let mut reader = TailReader::new(input, serialized_len);
    let group_bits = reader.read_u8().context("read MPHF group size")?;
    anyhow::ensure!(group_bits == 16, "registry MPHF group size must be 16 bits");

    let level_count = reader.read_vbyte_usize().context("read MPHF level count")?;
    anyhow::ensure!(
        level_count <= usize::try_from(reader.remaining()).unwrap_or(usize::MAX),
        "registry MPHF level count exceeds its remaining bytes"
    );
    anyhow::ensure!(
        (expected_keys == 0) == (level_count == 0),
        "registry MPHF must have no levels exactly when the key count is zero"
    );

    let mut group_count = 0usize;
    for _ in 0..level_count {
        let groups = reader.read_vbyte_usize().context("read MPHF level size")?;
        anyhow::ensure!(groups != 0, "registry MPHF levels must be non-empty");
        anyhow::ensure!(
            groups.is_multiple_of(4),
            "registry MPHF level group count must preserve 64-bit padding"
        );
        group_count = group_count
            .checked_add(groups)
            .context("registry MPHF group count overflow")?;
    }

    let array_bits = group_count
        .checked_mul(16)
        .context("registry MPHF array bit count overflow")?;
    let array_words = array_bits
        .checked_add(63)
        .context("registry MPHF array word count overflow")?
        / 64;
    let mut cardinality = 0usize;
    for _ in 0..array_words {
        cardinality = cardinality
            .checked_add(
                reader
                    .read_u64_le()
                    .context("read registry MPHF bit array")?
                    .count_ones() as usize,
            )
            .context("registry MPHF cardinality overflow")?;
    }
    anyhow::ensure!(
        cardinality == expected_keys,
        "registry MPHF cardinality {cardinality} does not match key count {expected_keys}"
    );

    let seed_bits = reader.read_u8().context("read MPHF seed size")?;
    anyhow::ensure!(seed_bits == 4, "registry MPHF seed size must be 4 bits");
    let seed_bits_total = group_count
        .checked_mul(4)
        .context("registry MPHF seed bit count overflow")?;
    let seed_words = seed_bits_total
        .checked_add(63)
        .context("registry MPHF seed word count overflow")?
        / 64;
    let seed_bytes = seed_words
        .checked_mul(8)
        .context("registry MPHF seed byte count overflow")?;
    reader
        .skip(seed_bytes as u64)
        .context("read registry MPHF seed array")?;
    anyhow::ensure!(reader.remaining() == 0, "registry MPHF has trailing bytes");

    Ok(GoFunctionLayout {
        level_count,
        group_count,
    })
}

#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
struct TailReader<R> {
    input: R,
    remaining: u64,
    position: u64,
}

#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
impl<R: Read> TailReader<R> {
    fn new(input: R, serialized_len: u64) -> Self {
        Self {
            input,
            remaining: serialized_len,
            position: 0,
        }
    }

    fn remaining(&self) -> u64 {
        self.remaining
    }

    fn read_u8(&mut self) -> Result<u8> {
        let mut byte = [0u8; 1];
        self.read_exact(&mut byte)?;
        Ok(byte[0])
    }

    fn read_u64_le(&mut self) -> Result<u64> {
        let mut bytes = [0u8; 8];
        self.read_exact(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn read_vbyte_usize(&mut self) -> Result<usize> {
        let mut value = 0u64;
        for index in 0..8u32 {
            let byte = self.read_u8()?;
            value |= u64::from(byte & 0x7f) << (index * 7);
            if byte < 0x80 {
                anyhow::ensure!(
                    index as usize + 1 == vbyte_len(value),
                    "registry MPHF uses a non-canonical variable-length integer"
                );
                return usize::try_from(value).context("registry MPHF integer exceeds usize");
            }
        }
        let byte = self.read_u8()?;
        value |= u64::from(byte) << 56;
        anyhow::ensure!(
            vbyte_len(value) == 9,
            "registry MPHF uses a non-canonical variable-length integer"
        );
        usize::try_from(value).context("registry MPHF integer exceeds usize")
    }

    fn skip(&mut self, mut byte_count: u64) -> Result<()> {
        let mut buffer = [0u8; 8192];
        while byte_count != 0 {
            let chunk_len = usize::try_from(byte_count.min(buffer.len() as u64)).unwrap();
            self.read_exact(&mut buffer[..chunk_len])?;
            byte_count -= chunk_len as u64;
        }
        Ok(())
    }

    fn read_exact(&mut self, bytes: &mut [u8]) -> Result<()> {
        let byte_count = bytes.len() as u64;
        anyhow::ensure!(
            byte_count <= self.remaining,
            "unexpected end of registry MPHF"
        );
        self.input
            .read_exact(bytes)
            .context("unexpected end of registry MPHF")?;
        self.remaining -= byte_count;
        self.position = self
            .position
            .checked_add(byte_count)
            .context("registry MPHF read offset overflow")?;
        Ok(())
    }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
fn vbyte_len(value: u64) -> usize {
    if value >= (1u64 << 56) {
        9
    } else {
        let significant_bits = (u64::BITS - value.leading_zeros()) as usize;
        significant_bits.div_ceil(7).max(1)
    }
}

#[cfg(all(all(not(target_arch = "wasm32"), feature = "native-registry"), unix))]
fn read_exact_at(file: &File, buffer: &mut [u8], offset: u64) -> std::io::Result<()> {
    file.read_exact_at(buffer, offset)
}

#[cfg(all(all(not(target_arch = "wasm32"), feature = "native-registry"), windows))]
fn read_exact_at(file: &File, mut buffer: &mut [u8], mut offset: u64) -> std::io::Result<()> {
    while !buffer.is_empty() {
        let read = file.seek_read(buffer, offset)?;
        if read == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        offset = offset
            .checked_add(read as u64)
            .ok_or(std::io::ErrorKind::InvalidInput)?;
        buffer = &mut buffer[read..];
    }
    Ok(())
}

#[cfg(all(
    all(not(target_arch = "wasm32"), feature = "native-registry"),
    not(any(unix, windows))
))]
fn read_exact_at(file: &File, buffer: &mut [u8], offset: u64) -> std::io::Result<()> {
    let mut cloned = file.try_clone()?;
    cloned.seek(SeekFrom::Start(offset))?;
    cloned.read_exact(buffer)
}

impl PubkeyCompactor for KeyIndex {
    #[inline]
    fn compact_str(&self, k: &str) -> Option<CompactPubkey> {
        KeyIndex::compact_str(self, k)
    }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
fn key_tag(key: &[u8; 32]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in key {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
#[inline(always)]
fn key_tag_u8(key: &[u8; 32]) -> u8 {
    (key_tag(key) & 0xff) as u8
}

#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
fn read_u32_le(reader: &mut impl Read) -> Result<u32> {
    let mut buf = [0u8; 4];
    reader.read_exact(&mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

#[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
fn read_u64_le(reader: &mut impl Read) -> Result<u64> {
    let mut buf = [0u8; 8];
    reader.read_exact(&mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

/// Owns keys in file order. Ids are 1-based (0 reserved).
#[derive(Debug, Clone)]
pub struct KeyStore {
    pub keys: Vec<[u8; 32]>,
}

impl KeyStore {
    #[inline]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// 1-based id -> key
    #[inline]
    pub fn get(&self, id: u32) -> Option<&[u8; 32]> {
        self.keys.get(id.checked_sub(1)? as usize)
    }

    /// Sequential load, no extra buffers.
    pub fn load(path: &Path) -> Result<Self> {
        let f = File::open(path).with_context(|| format!("Failed to open {}", path.display()))?;
        Self::load_file(f)
    }

    /// Sequential load from an already-open registry file.
    ///
    /// Callers that pin an archive object before decoding must use this entry
    /// point. It keeps the registry read on that same file identity instead of
    /// reopening its path after the archive reader has been admitted.
    pub fn load_file(f: File) -> Result<Self> {
        let len_bytes = f.metadata().context("stat registry")?.len() as usize;

        anyhow::ensure!(
            len_bytes.is_multiple_of(32),
            "invalid registry size {} (not multiple of 32)",
            len_bytes
        );

        let n = len_bytes / 32;
        let mut r = BufReader::with_capacity(REGISTRY_IO_BUFFER_SIZE, f);

        let mut keys = Vec::with_capacity(n);
        for _ in 0..n {
            let mut a = [0u8; 32];
            r.read_exact(&mut a).context("read pubkey")?;
            keys.push(a);
        }

        Ok(Self { keys })
    }
}

impl PubkeyResolver for KeyStore {
    #[inline]
    fn resolve_pubkey(&self, id: u32) -> Option<[u8; 32]> {
        self.get(id).copied()
    }
}

/// Write registry.bin (raw 32-byte pubkeys, no header)
pub fn write_registry(path: &Path, keys: &[[u8; 32]]) -> Result<()> {
    let f = File::create(path).with_context(|| format!("Failed to create {}", path.display()))?;
    let mut w = BufWriter::with_capacity(REGISTRY_IO_BUFFER_SIZE, f);
    w.write_all(keys.as_flattened()).context("write pubkeys")?;
    w.flush().context("flush registry")?;
    Ok(())
}

/// Write registry.bin from a streaming key source.
pub fn write_registry_iter<I>(path: &Path, keys: I) -> Result<()>
where
    I: IntoIterator<Item = [u8; 32]>,
{
    let f = File::create(path).with_context(|| format!("Failed to create {}", path.display()))?;
    let mut w = BufWriter::with_capacity(REGISTRY_IO_BUFFER_SIZE, f);

    for k in keys {
        w.write_all(&k).context("write pubkey")?;
    }

    w.flush().context("flush registry")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    #[derive(Clone)]
    struct MemoryRangeSource {
        bytes: Arc<Vec<u8>>,
        shorten_reads: bool,
    }

    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    impl MemoryRangeSource {
        fn exact(bytes: Vec<u8>) -> Self {
            Self {
                bytes: Arc::new(bytes),
                shorten_reads: false,
            }
        }
    }

    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    impl KeyIndexRangeSource for MemoryRangeSource {
        fn object_len(&self) -> Result<u64> {
            Ok(self.bytes.len() as u64)
        }

        fn read_exact_range(&self, offset: u64, length: usize) -> Result<Vec<u8>> {
            let start = usize::try_from(offset).context("test range offset exceeds usize")?;
            let end = start
                .checked_add(length)
                .context("test range end overflow")?;
            let mut bytes = self
                .bytes
                .get(start..end)
                .context("test range is outside source")?
                .to_vec();
            if self.shorten_reads && !bytes.is_empty() {
                bytes.pop();
            }
            Ok(bytes)
        }
    }

    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    fn temporary_index_path(label: &str) -> std::path::PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "blockzilla-key-index-{label}-{}-{unique}.mphf",
            std::process::id()
        ))
    }

    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    fn assert_native_loaders_reject(path: &Path) {
        assert!(KeyIndex::load(path).is_err());
        assert!(FileBackedKeyIndex::load(path).is_err());
    }

    #[test]
    fn lookup_ids_are_one_based_and_missing_keys_fall_back_to_raw() {
        let first = [0u8; 32];
        let second = [1u8; 32];
        let missing = [2u8; 32];
        let index = KeyIndex::build(vec![first, second]);

        assert_eq!(index.lookup(&first), Some(1));
        assert_eq!(index.lookup(&second), Some(2));
        assert_eq!(index.lookup(&missing), None);
        assert_eq!(index.compact(&missing), CompactPubkey::raw(missing));
    }

    #[test]
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    fn key_index_round_trips_to_sidecar() {
        let first = [0u8; 32];
        let second = [1u8; 32];
        let third = [2u8; 32];
        let missing = [3u8; 32];
        let index = KeyIndex::build(vec![first, second, third]);

        let path = temporary_index_path("round-trip");

        index.write(&path).unwrap();
        let loaded = KeyIndex::load(&path).unwrap();
        let file_backed = FileBackedKeyIndex::load(&path).unwrap();

        assert_eq!(loaded.len(), 3);
        assert_eq!(loaded.lookup(&first), Some(1));
        assert_eq!(loaded.lookup(&second), Some(2));
        assert_eq!(loaded.lookup(&third), Some(3));
        assert_eq!(loaded.lookup(&missing), None);
        assert_eq!(file_backed.len(), loaded.len());
        assert_eq!(file_backed.lookup(&first).unwrap(), Some(1));
        assert_eq!(file_backed.lookup(&second).unwrap(), Some(2));
        assert_eq!(file_backed.lookup(&third).unwrap(), Some(3));
        assert_eq!(file_backed.lookup(&missing).unwrap(), None);
        drop(file_backed);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    fn range_backed_key_index_reads_only_the_mphf_tail_and_lookup_rows() {
        let first = [4u8; 32];
        let second = [5u8; 32];
        let third = [6u8; 32];
        let missing = [7u8; 32];
        let path = temporary_index_path("range-backed");
        KeyIndex::build(vec![first, second, third])
            .write(&path)
            .unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let range_backed = RangeBackedKeyIndex::load(MemoryRangeSource::exact(bytes)).unwrap();

        assert_eq!(range_backed.len(), 3);
        assert_eq!(range_backed.lookup(&first).unwrap(), Some(1));
        assert_eq!(range_backed.lookup(&second).unwrap(), Some(2));
        assert_eq!(range_backed.lookup(&third).unwrap(), Some(3));
        assert_eq!(range_backed.lookup(&missing).unwrap(), None);

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    fn range_backed_key_index_rejects_short_source_reads() {
        let path = temporary_index_path("range-short-read");
        KeyIndex::build(vec![[9u8; 32]]).write(&path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let source = MemoryRangeSource {
            bytes: Arc::new(bytes),
            shorten_reads: true,
        };

        assert!(RangeBackedKeyIndex::load(source).is_err());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    #[cfg(all(all(not(target_arch = "wasm32"), feature = "native-registry"), unix))]
    fn file_backed_loader_uses_the_supplied_retained_generation() {
        let first = [7u8; 32];
        let second = [8u8; 32];
        let path = temporary_index_path("retained-handle");
        let old_path = path.with_extension("old.mphf");
        KeyIndex::build(vec![first, second]).write(&path).unwrap();
        let retained = File::open(&path).unwrap();

        std::fs::rename(&path, &old_path).unwrap();
        std::fs::write(&path, b"replacement").unwrap();

        let loaded = FileBackedKeyIndex::load_file(retained, &path).unwrap();
        assert_eq!(loaded.lookup(&first).unwrap(), Some(1));
        assert_eq!(loaded.lookup(&second).unwrap(), Some(2));

        drop(loaded);
        std::fs::remove_file(path).unwrap();
        std::fs::remove_file(old_path).unwrap();
    }

    #[test]
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    fn empty_key_index_round_trips_to_both_loaders() {
        let path = temporary_index_path("empty");
        KeyIndex::build(Vec::new()).write(&path).unwrap();

        let owned = KeyIndex::load(&path).unwrap();
        let file_backed = FileBackedKeyIndex::load(&path).unwrap();
        assert!(owned.is_empty());
        assert!(file_backed.is_empty());
        assert_eq!(file_backed.lookup(&[1; 32]).unwrap(), None);

        drop(file_backed);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    fn loaders_reject_truncation_tail_corruption_and_trailing_bytes() {
        let keys = vec![[11u8; 32], [22u8; 32], [33u8; 32]];
        let index = KeyIndex::build(keys);
        let path = temporary_index_path("corruption");
        index.write(&path).unwrap();
        let original = std::fs::read(&path).unwrap();
        let mphf_offset = KEY_INDEX_HEADER_LEN + index.len() * 12;

        for truncated_len in [
            0,
            KEY_INDEX_HEADER_LEN - 1,
            mphf_offset - 1,
            original.len() - 1,
        ] {
            std::fs::write(&path, &original[..truncated_len]).unwrap();
            assert_native_loaders_reject(&path);
        }

        let mut corrupted = original.clone();
        corrupted[mphf_offset] = 8;
        std::fs::write(&path, &corrupted).unwrap();
        assert_native_loaders_reject(&path);

        let mut corrupted = original.clone();
        corrupted[mphf_offset + 1] = 0xff;
        std::fs::write(&path, &corrupted).unwrap();
        assert_native_loaders_reject(&path);

        let tail_bytes = &original[mphf_offset..];
        let mut tail = TailReader::new(tail_bytes, tail_bytes.len() as u64);
        assert_eq!(tail.read_u8().unwrap(), 16);
        let level_count = tail.read_vbyte_usize().unwrap();
        let mut group_count = 0usize;
        for _ in 0..level_count {
            group_count += tail.read_vbyte_usize().unwrap();
        }
        let content_offset = mphf_offset + tail.position as usize;
        let content_bytes = group_count / 4 * 8;

        let mut corrupted = original.clone();
        corrupted[content_offset..content_offset + content_bytes].fill(0);
        std::fs::write(&path, &corrupted).unwrap();
        assert_native_loaders_reject(&path);

        let mut corrupted = original.clone();
        corrupted[content_offset + content_bytes] = 8;
        std::fs::write(&path, &corrupted).unwrap();
        assert_native_loaders_reject(&path);

        let mut corrupted = original.clone();
        corrupted.push(0);
        std::fs::write(&path, &corrupted).unwrap();
        assert_native_loaders_reject(&path);

        std::fs::write(&path, &original).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(original.len() as u64 + (4u64 << 30))
            .unwrap();
        assert_native_loaders_reject(&path);

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    fn invalid_value_ids_are_rejected_without_out_of_bounds_lookup() {
        let first = [41u8; 32];
        let keys = vec![first, [42u8; 32], [43u8; 32]];
        let index = KeyIndex::build(keys);
        let value_index = index.mphf.get_or_panic(&first) as usize;
        let path = temporary_index_path("invalid-id");
        index.write(&path).unwrap();
        let original = std::fs::read(&path).unwrap();
        let value_offset = KEY_INDEX_HEADER_LEN + value_index * 4;

        for invalid_id in [0, index.len() as u32 + 1] {
            let mut corrupted = original.clone();
            corrupted[value_offset..value_offset + 4].copy_from_slice(&invalid_id.to_le_bytes());
            std::fs::write(&path, corrupted).unwrap();

            assert!(KeyIndex::load(&path).is_err());
            let file_backed = FileBackedKeyIndex::load(&path).unwrap();
            assert!(file_backed.lookup(&first).is_err());
        }

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    fn file_backed_lookup_reports_post_load_truncation() {
        let first = [51u8; 32];
        let index = KeyIndex::build(vec![first, [52u8; 32]]);
        let path = temporary_index_path("post-load-truncate");
        index.write(&path).unwrap();
        let file_backed = FileBackedKeyIndex::load(&path).unwrap();

        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(KEY_INDEX_HEADER_LEN as u64)
            .unwrap();
        assert!(file_backed.lookup(&first).is_err());

        drop(file_backed);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    fn low_memory_key_index_is_deterministic_and_format_compatible() {
        let keys = (0u64..10_000)
            .map(|value| {
                let mut key = [0u8; 32];
                key[..8].copy_from_slice(&value.to_le_bytes());
                key[8..16].copy_from_slice(&value.wrapping_mul(17).to_be_bytes());
                key
            })
            .collect::<Vec<_>>();
        let default = KeyIndex::build_from_slice(&keys);
        let low_memory_a = KeyIndex::build_from_slice_low_memory(&keys);
        let low_memory_b = KeyIndex::build_from_slice_low_memory(&keys);

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "blockzilla-low-memory-key-index-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let default_path = root.join("default.mphf");
        let low_a_path = root.join("low-a.mphf");
        let low_b_path = root.join("low-b.mphf");
        default.write(&default_path).unwrap();
        low_memory_a.write(&low_a_path).unwrap();
        low_memory_b.write(&low_b_path).unwrap();

        let default_bytes = std::fs::read(&default_path).unwrap();
        let low_a_bytes = std::fs::read(&low_a_path).unwrap();
        let low_b_bytes = std::fs::read(&low_b_path).unwrap();
        assert_eq!(low_a_bytes, low_b_bytes);
        assert_eq!(low_a_bytes, default_bytes);

        let loaded = KeyIndex::load(&low_a_path).unwrap();
        let file_backed = FileBackedKeyIndex::load(&low_a_path).unwrap();
        for (index, key) in keys.iter().enumerate() {
            assert_eq!(loaded.lookup(key), Some(index as u32 + 1));
            assert_eq!(file_backed.lookup(key).unwrap(), Some(index as u32 + 1));
        }
        assert_eq!(loaded.lookup(&[0xff; 32]), None);
        assert_eq!(file_backed.lookup(&[0xff; 32]).unwrap(), None);

        // Verify file-backed parallel builder (n=10_000 > 4096 parallel cutoff)
        // produces bit-for-bit identical bytes across thread counts.
        let reg_bin_path = root.join("registry.bin");
        write_registry(&reg_bin_path, &keys).unwrap();
        let parallel_idx =
            KeyIndex::build_from_registry_file_low_memory_with_threads(&reg_bin_path, Some(4))
                .unwrap();
        let parallel_path = root.join("parallel.mphf");
        parallel_idx.write(&parallel_path).unwrap();
        assert_eq!(std::fs::read(&parallel_path).unwrap(), default_bytes);

        drop(file_backed);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[cfg(all(not(target_arch = "wasm32"), feature = "native-registry"))]
    fn compact_v3_one_byte_tag_roundtrip_size_and_verified_lookup() {
        let keys = (0u64..10_000)
            .map(|value| {
                let mut key = [0u8; 32];
                key[..8].copy_from_slice(&value.to_le_bytes());
                key[8..16].copy_from_slice(&value.wrapping_mul(31).to_be_bytes());
                key
            })
            .collect::<Vec<_>>();
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "blockzilla-compact-v3-mphf-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let reg_path = root.join("registry.bin");
        let v2_path = root.join("registry-v2.mphf");
        let v3_path = root.join("registry-v3.mphf");
        let v3_par_path = root.join("registry-v3-par.mphf");
        write_registry(&reg_path, &keys).unwrap();

        let v2 = KeyIndex::build_from_slice_low_memory(&keys);
        v2.write(&v2_path).unwrap();
        v2.write_v3(&v3_path).unwrap();

        let v3_par =
            KeyIndex::build_from_registry_file_low_memory_v3_with_threads(&reg_path, Some(4))
                .unwrap();
        assert!(v3_par.is_compact_v3());
        assert_eq!(v3_par.tag_bytes(), 1);
        v3_par.write(&v3_par_path).unwrap();

        let v2_bytes = std::fs::read(&v2_path).unwrap();
        let v3_bytes = std::fs::read(&v3_path).unwrap();
        let v3_par_bytes = std::fs::read(&v3_par_path).unwrap();
        assert_eq!(
            v3_bytes, v3_par_bytes,
            "v3 parallel build must be bit-identical"
        );
        // 10_000 * 7 bytes = 70_000 bytes saved exactly vs v2.
        assert_eq!(v2_bytes.len() - v3_bytes.len(), keys.len() * 7);

        let loaded = KeyIndex::load(&v3_path).unwrap();
        assert!(loaded.is_compact_v3());
        let file_backed = FileBackedKeyIndex::load(&v3_path).unwrap();
        assert!(file_backed.is_compact_v3());
        let range_backed =
            RangeBackedKeyIndex::load(MemoryRangeSource::exact(v3_bytes.clone())).unwrap();
        assert!(range_backed.is_compact_v3());
        let compact = CompactMphfIndex::open(&MemoryRangeSource::exact(v3_bytes.clone())).unwrap();
        assert!(compact.is_compact_v3());

        let reg_file = File::open(&reg_path).unwrap();
        let validation = file_backed
            .validate_registry_file_order(&reg_file, &reg_path)
            .unwrap();
        assert_eq!(validation.entries, keys.len() as u32);

        let mem_src = MemoryRangeSource::exact(v3_bytes);
        for (i, key) in keys.iter().enumerate() {
            let expected = Some(i as u32 + 1);
            assert_eq!(loaded.lookup(key), expected);
            assert_eq!(file_backed.lookup(key).unwrap(), expected);
            assert_eq!(
                file_backed.lookup_verified(&reg_file, key).unwrap(),
                expected
            );
            assert_eq!(range_backed.lookup(key).unwrap(), expected);
            assert_eq!(compact.lookup(&mem_src, key).unwrap(), expected);
        }

        // Probe 2,048 absent keys: raw 1-byte tag lookup will hit ~8 false positives (1/256),
        // while `lookup_verified` MUST reject 100% of them!
        let mut raw_fp = 0usize;
        for probe in 0u64..2_048 {
            let mut absent = [0xA5u8; 32];
            absent[..8].copy_from_slice(&probe.to_le_bytes());
            if file_backed.lookup(&absent).unwrap().is_some() {
                raw_fp += 1;
            }
            assert_eq!(
                file_backed.lookup_verified(&reg_file, &absent).unwrap(),
                None,
                "lookup_verified must reject 1-byte tag collision for absent key {probe}"
            );
        }
        assert!(
            raw_fp > 0,
            "2048 absent probes should exercise at least one 1/256 tag collision"
        );

        drop(file_backed);
        std::fs::remove_dir_all(root).unwrap();
    }
}
