//! Direct native request work, with elapsed and per-thread CPU measurements.
use anyhow::{Context, Result, ensure};
use axum::body::Bytes;
use blockzilla_archive_v2::{
    decode_v3_frame0, deserialize_archive_v2_hot_block_blob,
    deserialize_archive_v2_hot_block_blob_borrowed_current, is_v3_frame0,
};
use blockzilla_get_block::{
    foundation_protocol::{PendingLocatorV1, ResolveRequestV1},
    slot_references,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::time::Instant;
use subtle::ConstantTimeEq;

thread_local! {
    static ZSTD_DECOMPRESSOR: RefCell<Option<zstd::bulk::Decompressor<'static>>> =
        const { RefCell::new(None) };
    static ZSTD_SCRATCH_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

const MAX_RETAINED_ZSTD_BUF: usize = 512 * 1024;

/// Decompress a bounded Zstd frame reusing a per-thread `ZSTD_DCtx` (~128 KiB),
/// eliminating per-request context allocation and teardown on hot blocking threads.
pub(crate) fn decompress_zstd_bounded(src: &[u8], max_len: usize) -> std::io::Result<Vec<u8>> {
    ZSTD_DECOMPRESSOR.with(|cell| {
        let mut slot = cell.borrow_mut();
        let dctx = match slot.as_mut() {
            Some(d) => d,
            None => slot.insert(zstd::bulk::Decompressor::new()?),
        };
        dctx.decompress(src, max_len)
    })
}

/// Decompress a bounded Zstd frame into a reusable per-thread scratch buffer and pass the
/// decoded slice to `f`, eliminating per-request heap allocation on `FRAME0` and `SLOT_REFS`.
pub(crate) fn decompress_zstd_into_tls<T>(
    src: &[u8],
    exact_len: usize,
    f: impl FnOnce(&[u8]) -> Result<T>,
) -> Result<T> {
    ZSTD_SCRATCH_BUF.with(|buf_cell| {
        let mut buf = buf_cell.borrow_mut();
        buf.clear();
        if buf.capacity() < exact_len {
            buf.reserve(exact_len);
        }
        let written = ZSTD_DECOMPRESSOR.with(|cell| -> std::io::Result<usize> {
            let mut slot = cell.borrow_mut();
            let dctx = match slot.as_mut() {
                Some(d) => d,
                None => slot.insert(zstd::bulk::Decompressor::new()?),
            };
            // `decompress_to_buffer` writes directly into `buf`'s spare capacity and updates `len`.
            dctx.decompress_to_buffer(src, &mut *buf)
        })?;
        ensure!(
            written == exact_len && buf.len() == exact_len,
            "zstd decompressed length {written} differs from expected {exact_len}"
        );
        let result = f(&buf[..written]);
        if buf.capacity() > MAX_RETAINED_ZSTD_BUF {
            *buf = Vec::new();
        }
        result
    })
}

/// Decompress a bounded RFC 8878 Zstd frame whose exact `Frame_Content_Size` is carried inside
/// its Zstd header (used by `BZF003` `frame0.zstd` where `uncompressed_len` is omitted from the
/// sidecar offset table) into the reusable per-thread scratch buffer.
pub(crate) fn decompress_zstd_framed_into_tls<T>(
    src: &[u8],
    max_len: usize,
    f: impl FnOnce(&[u8], usize) -> Result<T>,
) -> Result<T> {
    let expected_len = zstd::bulk::Decompressor::upper_bound(src)
        .context("BZF003 frame0 zstd frame missing content size header")?;
    ensure!(
        expected_len <= max_len,
        "BZF003 frame0 decompressed size {expected_len} exceeds bound {max_len}"
    );
    ZSTD_SCRATCH_BUF.with(|buf_cell| {
        let mut buf = buf_cell.borrow_mut();
        buf.clear();
        if buf.capacity() < expected_len {
            buf.reserve(expected_len);
        }
        let written = ZSTD_DECOMPRESSOR.with(|cell| -> std::io::Result<usize> {
            let mut slot = cell.borrow_mut();
            let dctx = match slot.as_mut() {
                Some(d) => d,
                None => slot.insert(zstd::bulk::Decompressor::new()?),
            };
            dctx.decompress_to_buffer(src, &mut *buf)
        })?;
        ensure!(
            written == expected_len && buf.len() == expected_len,
            "BZF003 zstd decompressed length {written} differs from header {expected_len}"
        );
        let result = f(&buf[..written], written);
        if buf.capacity() > MAX_RETAINED_ZSTD_BUF {
            *buf = Vec::new();
        }
        result
    })
}

pub const HOT_REQUEST_TYPE: &str = "application/vnd.blockzilla.compact-v2-hot.zstd";
pub const MAX_HOT_BYTES: usize = 48 * 1024 * 1024;

#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct Stage {
    pub wall_ns: u64,
    pub cpu_ns: u64,
}

#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct Profile {
    pub request_sha: Stage,
    pub decompress: Stage,
    pub hot_decode: Stage,
    pub collect: Stage,
    pub table_resolve: Stage,
    pub encode: Stage,
    pub total: Stage,
}

pub struct Clock {
    wall: Instant,
    cpu_ns: u64,
}

fn thread_cpu_ns() -> Result<u64> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes one initialized timespec; the pointer is
    // valid, and the selected clock measures only the calling native thread.
    let status = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) };
    ensure!(
        status == 0 && time.tv_sec >= 0 && (0..1_000_000_000).contains(&time.tv_nsec),
        "native thread CPU clock is unavailable"
    );
    u64::try_from(time.tv_sec)?
        .checked_mul(1_000_000_000)
        .and_then(|n| n.checked_add(time.tv_nsec as u64))
        .context("thread CPU time overflows")
}

impl Clock {
    pub fn start() -> Result<Self> {
        Ok(Self {
            wall: Instant::now(),
            cpu_ns: thread_cpu_ns()?,
        })
    }
    pub fn finish(self) -> Result<Stage> {
        Ok(Stage {
            wall_ns: u64::try_from(self.wall.elapsed().as_nanos())?,
            cpu_ns: thread_cpu_ns()?
                .checked_sub(self.cpu_ns)
                .context("thread CPU clock moved backwards")?,
        })
    }
}

/// SHA verification and body ownership form one value, so raw collection does
/// not hash the same frame again or accept an unchecked request digest.
pub struct VerifiedBody {
    bytes: Bytes,
    sha256: String,
    profile: Stage,
}

impl VerifiedBody {
    pub fn new(bytes: Bytes, expected: Option<&str>) -> Result<Self> {
        let clock = Clock::start()?;
        let sha256 = hex::encode(Sha256::digest(&bytes));
        if let Some(expected) = expected {
            ensure!(
                expected.len() == 64
                    && expected
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "request SHA256 is not canonical"
            );
            ensure!(
                bool::from(sha256.as_bytes().ct_eq(expected.as_bytes())),
                "request SHA256 differs"
            );
        }
        Ok(Self {
            bytes,
            sha256,
            profile: clock.finish()?,
        })
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
    pub fn profile(&self) -> Stage {
        self.profile
    }
}

pub fn collect_hot(
    source: PendingLocatorV1,
    body: &VerifiedBody,
) -> Result<(ResolveRequestV1, Profile)> {
    source
        .validate(&source.source_prefix, &source.generation, source.hot.slot)
        .map_err(anyhow::Error::msg)?;
    ensure!(
        body.bytes().len() == source.hot.compressed_len as usize
            && body.bytes().len() <= MAX_HOT_BYTES,
        "compressed hot body length differs from pinned source row"
    );
    let mut profile = Profile {
        request_sha: body.profile(),
        ..Profile::default()
    };
    let clock = Clock::start()?;
    let f0_zlen = zstd::zstd_safe::find_frame_compressed_size(body.bytes())
        .map_err(|code| anyhow::anyhow!("invalid zstd frame header (code {code})"))?;
    ensure!(
        f0_zlen > 0 && f0_zlen <= body.bytes().len(),
        "compressed hot first zstd frame exceeds payload bounds"
    );
    let max_uncomp = source.hot.uncompressed_len as usize;
    let first_raw = decompress_zstd_bounded(&body.bytes()[..f0_zlen], max_uncomp)
        .context("decode bounded compressed hot frame")?;
    let references = if is_v3_frame0(&first_raw) {
        let f0 = decode_v3_frame0(&first_raw)
            .map_err(anyhow::Error::msg)
            .context("decode V3 Frame 0")?;
        ensure!(
            f0.slot == source.hot.slot && f0.tx_count == source.hot.tx_count,
            "V3 Frame 0 identity differs from pinned source row"
        );
        let f1_len = f0.slot_stored_lens[0] as usize;
        let f2_len = f0.slot_stored_lens[1] as usize;
        let f3_len = f0.slot_stored_lens[2] as usize;
        let total_zlen = f0_zlen
            .checked_add(f1_len)
            .and_then(|n| n.checked_add(f2_len))
            .and_then(|n| n.checked_add(f3_len))
            .context("V3 4-frame compressed length overflows")?;
        ensure!(
            total_zlen == body.bytes().len(),
            "V3 4-frame compressed length differs from pinned source row"
        );
        let f1_slice = &body.bytes()[f0_zlen..f0_zlen + f1_len];
        let f1_zlen = zstd::zstd_safe::find_frame_compressed_size(f1_slice)
            .map_err(|code| anyhow::anyhow!("invalid V3 Frame 1 zstd header (code {code})"))?;
        ensure!(
            f1_zlen == f1_len,
            "V3 Frame 1 has trailing compressed bytes"
        );
        // Legacy early-V3 (v2/v3) direct path (`B7`): skip Frames 2 and 3 completely; Frame 0
        // holds all sorted block pubkeys/blockhashes/votes (and v3 holds signature counts inline;
        // v2 falls back to Frame 1). Definitive V3 (v4/v5) uses `BZSLOF3!` + `frame0.zstd`.
        let f1_raw =
            decompress_zstd_bounded(f1_slice, max_uncomp).context("decode bounded V3 Frame 1")?;
        profile.decompress = clock.finish()?;
        let clock = Clock::start()?;
        profile.hot_decode = clock.finish()?;
        let clock = Clock::start()?;
        let refs =
            slot_references::collect_v3_frame0_and_frame1(&f0, &f1_raw, &source.hot.into(), None)
                .map_err(anyhow::Error::msg)
                .context("collect V3 Frame-0/Frame-1 references")?;
        profile.collect = clock.finish()?;
        refs
    } else {
        ensure!(
            f0_zlen == body.bytes().len(),
            "compressed hot payload contains bytes after its zstd frame"
        );
        ensure!(
            first_raw.len() == max_uncomp,
            "decompressed hot length differs from pinned source row"
        );
        profile.decompress = clock.finish()?;
        let clock = Clock::start()?;
        match deserialize_archive_v2_hot_block_blob_borrowed_current(&first_raw) {
            Ok(borrowed) => {
                profile.hot_decode = clock.finish()?;
                let clock = Clock::start()?;
                let refs = slot_references::collect_borrowed(
                    &borrowed,
                    &source.hot.into(),
                    source.message_schema,
                    source.metadata_schema,
                )
                .map_err(anyhow::Error::msg)
                .context("collect all typed references without raw fallback omission")?;
                profile.collect = clock.finish()?;
                refs
            }
            Err(_) => {
                let block = deserialize_archive_v2_hot_block_blob(&first_raw)
                    .context("decode complete stored hot block")?;
                profile.hot_decode = clock.finish()?;
                let clock = Clock::start()?;
                let refs = slot_references::collect(
                    &block,
                    &source.hot.into(),
                    source.message_schema,
                    source.metadata_schema,
                )
                .map_err(anyhow::Error::msg)
                .context("collect all typed references without raw fallback omission")?;
                profile.collect = clock.finish()?;
                refs
            }
        }
    };
    let request = ResolveRequestV1 {
        version: 1,
        source,
        hot_sha256: body.sha256().into(),
        references,
    };
    request
        .validate(
            &request.source.source_prefix,
            &request.source.generation,
            request.references.slot,
        )
        .map_err(anyhow::Error::msg)?;
    Ok((request, profile))
}
