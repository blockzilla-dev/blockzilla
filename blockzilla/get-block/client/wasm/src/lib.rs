//! Standalone WASM SIMD128 client decoder for Blockzilla `GET /v1/block/:slot.bin`.
//!
//! ABI convention matches `zillastream/relay/decoder`:
//! - `bz_alloc(len) -> ptr` / `bz_free(ptr, len)`
//! - Byte-returning functions pack `(ptr as u64) | ((len as u64) << 32)` and return `0` on error
//!   (call `bz_last_error()` to read the UTF-8 error message).

mod base58;
mod fast_base64;
mod json_writer;
mod render;

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::Read;

use blockzilla_archive_v2::{
    ARCHIVE_V3_REWARD_COUNT_DEFERRED, ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY,
    ArchiveV2BlockAccessBlob, ArchiveV2HotBlockBlob, ArchiveV2HotBlockHeader,
    ArchiveV3Frame0Header, ArchiveV3Frame0V6, BorrowedV3BlockResolveInfoV2,
    V3_BLOCK_RESOLVE_V2_FLAG_PREFIX_ELIDED_65K, V3_HOT_PREFIX_PUBKEY_LIMIT,
    V3_STORED_FRAMES_HEADER_LEN, V3_STORED_FRAMES_V2_HEADER_LEN, V3DecodeScratch, V3KeySource,
    V6BlockContext, V6DecodeScratch, V6F1aScanScratch, decode_v3_block_resolve_info_borrowed,
    decode_v3_block_resolve_info_v2_borrowed, decode_v3_concat_uncompressed_with_scratch,
    decode_v3_frame0, decode_v3_frame0_prefix, decode_v3_frame0_with_context,
    decode_v3_frames_to_hot_block_with_keys_and_scratch, decode_v3_stored_frames_header,
    decode_v3_stored_frames_header_ex, decode_v3_stored_frames_v2_header,
    decode_v6_frame_c_consensus_only, decode_v6_frame0, decode_v6_frames_selective_into,
    expand_v6_elided_pubkeys_raw, find_v6_f1a_matching_txs, find_v6_frame_c_matching_vote_txs,
    is_v3_block_resolve_info, is_v3_block_resolve_info_v2, is_v3_frame0, is_v3_stored_frames,
    is_v3_stored_frames_v2,
};
use blockzilla_primitives::{CompactPubkey, historical_source_wincode_leb128_config};
use render::{FilterOptions, OpenedBlock, V6DirectBlock};
use serde::Deserialize;

const MAX_DECODED_BLOCK_BYTES: usize = 96 * 1024 * 1024;
const MAX_RETAINED_ZSTD_BLOCK_BYTES: usize = 2 * 1024 * 1024;
const SLOTS_PER_EPOCH: u64 = 432_000;
const MAX_REGISTERED_EPOCH_PREFIXES: usize = 16;
const MAX_EPOCH_PREFIX_BYTES: usize = (V3_HOT_PREFIX_PUBKEY_LIMIT as usize) * 32;

thread_local! {
    static REUSABLE_ZSTD_DECODER: RefCell<Option<ruzstd::decoding::FrameDecoder>> =
        const { RefCell::new(None) };
    static REUSABLE_V3_SCRATCH: RefCell<Option<V3DecodeScratch>> = const { RefCell::new(None) };
    static REUSABLE_V6_SCRATCH: RefCell<Option<V6DecodeScratch>> = const { RefCell::new(None) };
    static LAST_ERROR: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static NEXT_HANDLE: RefCell<u32> = const { RefCell::new(1) };
    static OPEN_BLOCKS: RefCell<BTreeMap<u32, OpenedBlock>> = const { RefCell::new(BTreeMap::new()) };
    static EPOCH_PREFIX_DICTS: RefCell<BTreeMap<u64, Vec<u8>>> = const { RefCell::new(BTreeMap::new()) };
}

fn resolve_v6_pubkeys_cow<'a>(
    slot: u64,
    f0: &ArchiveV3Frame0V6,
    resolve: &BorrowedV3BlockResolveInfoV2<'a>,
) -> Result<Cow<'a, [u8]>, String> {
    if !resolve.is_prefix_elided_65k() {
        return Ok(Cow::Borrowed(resolve.pubkeys_raw));
    }
    let epoch = slot / SLOTS_PER_EPOCH;
    EPOCH_PREFIX_DICTS.with(|cell| {
        let map = cell.borrow();
        let prefix = map.get(&epoch).ok_or_else(|| {
            format!(
                "epoch {epoch} 65k prefix dictionary not registered (fetch /v3/epoch/{epoch}/prefix-65k.bin and call registerEpochPrefix)"
            )
        })?;
        expand_v6_elided_pubkeys_raw(
            f0,
            resolve.has_vote_pubkeys(),
            resolve.has_reward_pubkeys(),
            V3_HOT_PREFIX_PUBKEY_LIMIT,
            prefix,
            resolve.pubkeys_raw,
        )
        .map(Cow::Owned)
    })
}

fn set_error(msg: impl Into<String>) {
    LAST_ERROR.with(|cell| {
        *cell.borrow_mut() = msg.into().into_bytes();
    });
}

fn clear_error() {
    LAST_ERROR.with(|cell| cell.borrow_mut().clear());
}

fn pack_owned_bytes(mut bytes: Vec<u8>) -> u64 {
    bytes.shrink_to_fit();
    let len = bytes.len();
    let ptr = bytes.as_mut_ptr() as usize;
    std::mem::forget(bytes);
    (ptr as u64) | ((len as u64) << 32)
}

fn decode_one_zstd_frame_reusable(compressed: &[u8]) -> Result<(Vec<u8>, usize), String> {
    let mut frame_decoder = REUSABLE_ZSTD_DECODER
        .with(|cell| cell.borrow_mut().take())
        .unwrap_or_else(ruzstd::decoding::FrameDecoder::new);
    frame_decoder.set_max_window_size(MAX_DECODED_BLOCK_BYTES as u64);

    let mut cursor = compressed;
    frame_decoder
        .reset(&mut cursor)
        .map_err(|err| format!("zstd frame reset: {err}"))?;
    let content_size = usize::try_from(frame_decoder.content_size()).unwrap_or(0);
    if content_size > MAX_DECODED_BLOCK_BYTES {
        return Err(format!(
            "decoded zstd frame exceeds {MAX_DECODED_BLOCK_BYTES} bytes"
        ));
    }
    let hint = content_size.min(MAX_DECODED_BLOCK_BYTES);
    let mut out = Vec::with_capacity(if hint > 0 { hint } else { compressed.len() * 4 });
    frame_decoder
        .decode_blocks(&mut cursor, ruzstd::decoding::BlockDecodingStrategy::All)
        .map_err(|err| format!("zstd frame decode: {err}"))?;
    frame_decoder
        .collect_to_writer(&mut out)
        .map_err(|err| format!("zstd frame collect: {err}"))?;
    // `I1`: `ruzstd` reads the frame checksum without verifying it automatically; enforce equality!
    if let Some(expected) = frame_decoder.get_checksum_from_data()
        && frame_decoder.get_calculated_checksum() != Some(expected)
    {
        return Err("zstd frame checksum mismatch".into());
    }
    if out.len() > MAX_DECODED_BLOCK_BYTES {
        return Err(format!(
            "decoded zstd frame exceeds {MAX_DECODED_BLOCK_BYTES} bytes"
        ));
    }
    let consumed = compressed.len() - cursor.len();

    if out.len() <= MAX_RETAINED_ZSTD_BLOCK_BYTES {
        REUSABLE_ZSTD_DECODER.with(|cell| {
            *cell.borrow_mut() = Some(frame_decoder);
        });
    }
    Ok((out, consumed))
}

fn with_v3_scratch<T>(f: impl FnOnce(&mut V3DecodeScratch) -> T) -> T {
    let mut scratch = REUSABLE_V3_SCRATCH
        .with(|cell| cell.borrow_mut().take())
        .unwrap_or_default();
    let res = f(&mut scratch);
    REUSABLE_V3_SCRATCH.with(|cell| {
        *cell.borrow_mut() = Some(scratch);
    });
    res
}

pub(crate) fn with_v6_scratch<T>(f: impl FnOnce(&mut V6DecodeScratch) -> T) -> T {
    let mut scratch = REUSABLE_V6_SCRATCH
        .with(|cell| cell.borrow_mut().take())
        .unwrap_or_default();
    let res = f(&mut scratch);
    REUSABLE_V6_SCRATCH.with(|cell| {
        *cell.borrow_mut() = Some(scratch);
    });
    res
}

fn decode_zstd_reusable(compressed: &[u8]) -> Result<Vec<u8>, String> {
    let mut frame_decoder = REUSABLE_ZSTD_DECODER
        .with(|cell| cell.borrow_mut().take())
        .unwrap_or_else(ruzstd::decoding::FrameDecoder::new);
    frame_decoder.set_max_window_size(MAX_DECODED_BLOCK_BYTES as u64);

    let decoded = {
        let mut decoder =
            ruzstd::decoding::StreamingDecoder::new_with_decoder(compressed, &mut frame_decoder)
                .map_err(|err| format!("zstd init: {err}"))?;
        let content_size = usize::try_from(decoder.decoder.content_size()).unwrap_or(0);
        if content_size > MAX_DECODED_BLOCK_BYTES {
            return Err(format!(
                "decoded block exceeds {MAX_DECODED_BLOCK_BYTES} bytes"
            ));
        }
        let hint = content_size.min(MAX_DECODED_BLOCK_BYTES);
        let mut out = Vec::with_capacity(if hint > 0 {
            hint + 64
        } else {
            compressed.len() * 4
        });
        decoder
            .by_ref()
            .take((MAX_DECODED_BLOCK_BYTES + 1) as u64)
            .read_to_end(&mut out)
            .map_err(|err| format!("zstd read: {err}"))?;
        if out.len() > MAX_DECODED_BLOCK_BYTES {
            return Err(format!(
                "decoded block exceeds {MAX_DECODED_BLOCK_BYTES} bytes"
            ));
        }
        // `I1`: Verify zstd frame content checksum whenever present.
        if let Some(expected) = decoder.decoder.get_checksum_from_data()
            && decoder.decoder.get_calculated_checksum() != Some(expected)
        {
            return Err("zstd frame checksum mismatch".into());
        }
        out
    };

    if decoded.len() <= MAX_RETAINED_ZSTD_BLOCK_BYTES {
        REUSABLE_ZSTD_DECODER.with(|cell| {
            *cell.borrow_mut() = Some(frame_decoder);
        });
    }
    Ok(decoded)
}

#[unsafe(no_mangle)]
pub extern "C" fn bz_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

#[unsafe(no_mangle)]
pub extern "C" fn bz_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        unsafe {
            let _ = Vec::from_raw_parts(ptr, 0, len);
        }
    }
}

/// Register an immutable per-epoch 65k hot-prefix pubkey dictionary (`registry.bin[0..2 MiB]`)
/// for decoding `.bin?dict=65536` (`V3_BLOCK_RESOLVE_V2_FLAG_PREFIX_ELIDED_65K`) bundles.
/// Returns `1` on success, `0` on error (`bz_last_error`).
#[unsafe(no_mangle)]
pub extern "C" fn bz_register_epoch_prefix(epoch: u64, ptr: *const u8, len: usize) -> u32 {
    clear_error();
    if (len % 32) != 0 || len > MAX_EPOCH_PREFIX_BYTES {
        set_error(format!(
            "invalid epoch {epoch} prefix dictionary length {len} (must be <= {MAX_EPOCH_PREFIX_BYTES} and 32-byte aligned)"
        ));
        return 0;
    }
    let slice = if len == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(ptr, len) }
    };
    EPOCH_PREFIX_DICTS.with(|cell| {
        let mut map = cell.borrow_mut();
        if map.len() >= MAX_REGISTERED_EPOCH_PREFIXES && !map.contains_key(&epoch) {
            if let Some(&oldest) = map.keys().next() {
                map.remove(&oldest);
            }
        }
        map.insert(epoch, slice.to_vec());
    });
    1
}

/// Returns `1` if `epoch` has a registered 65k prefix dictionary, else `0`.
#[unsafe(no_mangle)]
pub extern "C" fn bz_has_epoch_prefix(epoch: u64) -> u32 {
    EPOCH_PREFIX_DICTS.with(|cell| u32::from(cell.borrow().contains_key(&epoch)))
}

/// Returns packed `(ptr, len)` pointing directly to the internal error buffer (do NOT `bz_free`).
#[unsafe(no_mangle)]
pub extern "C" fn bz_last_error() -> u64 {
    LAST_ERROR.with(|cell| {
        let err = cell.borrow();
        (err.as_ptr() as usize as u64) | ((err.len() as u64) << 32)
    })
}

/// Standalone reusable `ruzstd` decompression for browsers (caller frees returned buffer via `bz_free`).
#[unsafe(no_mangle)]
pub extern "C" fn bz_decompress_zstd(ptr: *const u8, len: usize) -> u64 {
    clear_error();
    let input = unsafe { std::slice::from_raw_parts(ptr, len) };
    match decode_zstd_reusable(input) {
        Ok(out) => pack_owned_bytes(out),
        Err(err) => {
            set_error(err);
            0
        }
    }
}

/// Open a `BlockzillaGetBlockBundleV1` payload (Compact V2 OR 4-Frame Canonical V3) into a
/// reusable in-WASM block handle.
///
/// `flags`:
/// - bit 0 (`1`): `hot_block` is zstd-compressed (WASM decompresses via reusable `ruzstd`)
/// - bit 1 (`2`): `block_access` is zstd-compressed (WASM decompresses via reusable `ruzstd`)
/// - bit 2 (`4`): `skip_state` — V3 Ledger-only mode (skips decompressing & decoding Frames 2 & 3)
/// - bit 3 (`8`): `skip_trace` — V3 Ledger+State mode (skips decompressing & decoding Frame 3)
///
/// Pass `flags = 0` when the host already decompressed payloads (e.g. Node `node:zlib` fast path).
/// Returns non-zero handle id on success, or `0` on error (`bz_last_error`).
#[unsafe(no_mangle)]
pub extern "C" fn bz_open_block(
    expected_slot: u64,
    hot_ptr: *const u8,
    hot_len: usize,
    flags: u32,
    access_ptr: *const u8,
    access_len: usize,
) -> u32 {
    clear_error();
    let hot_slice = unsafe { std::slice::from_raw_parts(hot_ptr, hot_len) };
    let access_slice = unsafe { std::slice::from_raw_parts(access_ptr, access_len) };
    let include_state = (flags & 4) == 0;
    let include_trace = include_state && (flags & 8) == 0;
    let include_votes = (flags & 16) == 0;
    let discard_rewards = (flags & 32) != 0;

    let access_decompressed;
    let access_raw = if (flags & 2) != 0 {
        match decode_zstd_reusable(access_slice) {
            Ok(bytes) => {
                access_decompressed = bytes;
                access_decompressed.as_slice()
            }
            Err(err) => {
                set_error(err);
                return 0;
            }
        }
    } else {
        access_slice
    };

    let hot_is_zstd = (flags & 1) != 0;
    let block_res = if is_v3_stored_frames_v2(hot_slice) {
        open_v6_stored_frames(
            expected_slot,
            hot_slice,
            hot_is_zstd,
            include_state,
            include_trace,
            include_votes,
            discard_rewards,
            access_raw,
        )
    } else if is_v3_stored_frames(hot_slice) {
        open_v3_stored_frames(
            expected_slot,
            hot_slice,
            hot_is_zstd,
            include_state,
            include_trace,
            access_raw,
        )
    } else if hot_is_zstd {
        // Decompress ONLY the first Zstd frame:
        // - For V2, that is the entire hot block.
        // - For 4-Frame V3, that is Frame 0 (~3 KB), enabling selective decompression of Frames 1..=3!
        match decode_one_zstd_frame_reusable(hot_slice) {
            Ok((f0_raw, f0_zlen)) => {
                if is_v3_frame0(&f0_raw) {
                    open_v3_zstd_frames(
                        expected_slot,
                        &f0_raw,
                        f0_zlen,
                        hot_slice,
                        include_state,
                        include_trace,
                        access_raw,
                    )
                } else {
                    OpenedBlock::from_raw(expected_slot, f0_raw, access_raw)
                }
            }
            Err(err) => Err(err),
        }
    } else if is_v3_frame0(hot_slice) {
        with_v3_scratch(|scratch| {
            let (f0, blob) = decode_v3_concat_uncompressed_with_scratch(
                hot_slice,
                include_state,
                include_trace,
                scratch,
            )?;
            let (access, _) = decode_v3_resolve_or_access(&f0, access_raw)?;
            OpenedBlock::from_hot_blob_with_access(expected_slot, hot_slice.len(), blob, access)
        })
    } else {
        OpenedBlock::from_raw(expected_slot, hot_slice.to_vec(), access_raw)
    };

    let block = match block_res {
        Ok(b) => b,
        Err(err) => {
            set_error(err);
            return 0;
        }
    };

    let handle = NEXT_HANDLE.with(|cell| {
        let mut next = cell.borrow_mut();
        let id = *next;
        *next = next.wrapping_add(1).max(1);
        id
    });
    OPEN_BLOCKS.with(|map| {
        map.borrow_mut().insert(handle, block);
    });
    handle
}

fn decode_and_sort_access(access_raw: &[u8]) -> Result<ArchiveV2BlockAccessBlob, String> {
    let mut access: ArchiveV2BlockAccessBlob =
        wincode::config::deserialize(access_raw, historical_source_wincode_leb128_config())
            .map_err(|err| format!("decode block access: {err}"))?;
    if !access.pubkeys.windows(2).all(|w| w[0].id <= w[1].id) {
        access.pubkeys.sort_unstable_by_key(|e| e.id);
    }
    if !access.blockhashes.windows(2).all(|w| w[0].id <= w[1].id) {
        access.blockhashes.sort_unstable_by_key(|e| e.id);
    }
    if !access
        .vote_hashes
        .windows(2)
        .all(|w| w[0].block_id <= w[1].block_id)
    {
        access.vote_hashes.sort_unstable_by_key(|e| e.block_id);
    }
    Ok(access)
}

fn decode_v3_resolve_or_access(
    f0: &ArchiveV3Frame0Header,
    access_raw: &[u8],
) -> Result<(ArchiveV2BlockAccessBlob, Option<Vec<[u8; 32]>>), String> {
    if is_v3_block_resolve_info(access_raw) {
        let resolve = decode_v3_block_resolve_info_borrowed(access_raw)?;
        let tx_pubkeys = if f0.is_v5() {
            Some(resolve.resolve_tx_pubkeys(f0)?)
        } else {
            None
        };
        let access = resolve.to_block_access_blob(f0)?;
        Ok((access, tx_pubkeys))
    } else {
        Ok((decode_and_sort_access(access_raw)?, None))
    }
}

fn decode_v3_frame1_reusable(
    f0: &ArchiveV3Frame0Header,
    f1_slice: &[u8],
) -> Result<Vec<u8>, String> {
    if !f0.is_v5() {
        let (f1_raw, consumed) = decode_one_zstd_frame_reusable(f1_slice)?;
        if consumed != f1_slice.len() {
            return Err("V3 Frame 1 zstd length mismatch".into());
        }
        return Ok(f1_raw);
    }
    let f1a_zlen = f0.frame1a_compressed_len as usize;
    if f1a_zlen == 0 || f1a_zlen >= f1_slice.len() {
        return Err(format!(
            "BZV3 v5 requires split Frame 1 (F1a + F1b); invalid frame1a_compressed_len {f1a_zlen} for f1_len {} (legacy single-frame v5 layout is unsupported)",
            f1_slice.len()
        ));
    }
    let (mut f1_raw, c1a) = decode_one_zstd_frame_reusable(&f1_slice[..f1a_zlen])?;
    if c1a != f1a_zlen {
        return Err("V3 v5 F1a zstd length mismatch".into());
    }
    let (f1b_raw, c1b) = decode_one_zstd_frame_reusable(&f1_slice[f1a_zlen..])?;
    if c1b != f1_slice.len() - f1a_zlen {
        return Err("V3 v5 F1b zstd length mismatch".into());
    }
    f1_raw.extend_from_slice(&f1b_raw);
    Ok(f1_raw)
}

fn open_v3_stored_frames(
    expected_slot: u64,
    hot_slice: &[u8],
    hot_is_zstd: bool,
    include_state: bool,
    include_trace: bool,
    access_raw: &[u8],
) -> Result<OpenedBlock, String> {
    let (ctx, [f0_len, f1_len, f2_len, f3_len]) = decode_v3_stored_frames_header(hot_slice)?;
    let frames = &hot_slice[V3_STORED_FRAMES_HEADER_LEN..];
    let o1 = f0_len as usize;
    let o2 = o1 + f1_len as usize;
    let o3 = o2 + f2_len as usize;
    let end = o3 + f3_len as usize;
    let f0_raw: Cow<'_, [u8]> = if hot_is_zstd {
        let (raw, f0_consumed) = decode_one_zstd_frame_reusable(&frames[..o1])?;
        if f0_consumed != o1 {
            return Err("BZV3FRM1 Frame 0 zstd length mismatch".into());
        }
        Cow::Owned(raw)
    } else {
        Cow::Borrowed(&frames[..o1])
    };
    let f0 = decode_v3_frame0_with_context(&f0_raw, Some(ctx))?;
    let f1_raw: Cow<'_, [u8]> = if hot_is_zstd {
        Cow::Owned(decode_v3_frame1_reusable(&f0, &frames[o1..o2])?)
    } else {
        Cow::Borrowed(&frames[o1..o2])
    };
    let f2_raw: Option<Cow<'_, [u8]>> = if include_state {
        if hot_is_zstd {
            Some(Cow::Owned(
                decode_one_zstd_frame_reusable(&frames[o2..o3])?.0,
            ))
        } else {
            Some(Cow::Borrowed(&frames[o2..o3]))
        }
    } else {
        None
    };
    let f3_raw: Option<Cow<'_, [u8]>> = if include_trace {
        if hot_is_zstd {
            Some(Cow::Owned(
                decode_one_zstd_frame_reusable(&frames[o3..end])?.0,
            ))
        } else {
            Some(Cow::Borrowed(&frames[o3..end]))
        }
    } else {
        None
    };
    let uncomp_len = f0_raw.len()
        + f1_raw.len()
        + f2_raw.as_ref().map_or(0, |b| b.len())
        + f3_raw.as_ref().map_or(0, |b| b.len());

    let (access, v5_tx_keys) = decode_v3_resolve_or_access(&f0, access_raw)?;
    let lookup = |pk: CompactPubkey| -> Result<[u8; 32], String> {
        match pk {
            CompactPubkey::Raw(k) => Ok(k),
            CompactPubkey::Id(id) => access
                .pubkeys
                .binary_search_by_key(&id, |e| e.id)
                .ok()
                .map(|i| access.pubkeys[i].pubkey)
                .ok_or_else(|| format!("missing V5 pubkey id {id}")),
        }
    };
    let key_source = if f0.is_v5() && f3_raw.is_some() {
        if let Some(tx_keys) = v5_tx_keys.as_deref() {
            Some(V3KeySource::Frame0Resolved(tx_keys))
        } else {
            Some(V3KeySource::Resolver(&lookup))
        }
    } else {
        None
    };
    let blob = with_v3_scratch(|scratch| {
        decode_v3_frames_to_hot_block_with_keys_and_scratch(
            &f0,
            &f1_raw,
            f2_raw.as_deref(),
            f3_raw.as_deref(),
            key_source,
            scratch,
        )
    })?;
    OpenedBlock::from_hot_blob_with_access(expected_slot, uncomp_len, blob, access)
}

#[allow(clippy::too_many_arguments)]
fn open_v6_stored_frames<'a>(
    expected_slot: u64,
    hot_slice: &'a [u8],
    hot_is_zstd: bool,
    include_state: bool,
    include_trace: bool,
    include_votes_req: bool,
    discard_rewards: bool,
    access_raw: &[u8],
) -> Result<OpenedBlock, String> {
    let hdr = decode_v3_stored_frames_v2_header(hot_slice)?;
    if hdr.slot != expected_slot {
        return Err(format!(
            "BZV3FRM2 slot {} differs from expected slot {expected_slot}",
            hdr.slot
        ));
    }
    if hdr.is_partial_state_only() {
        return Err(
            "BZV3FRM2 state-only bundle lacks F1b execution instructions for full open".into(),
        );
    }
    let frames = &hot_slice[V3_STORED_FRAMES_V2_HEADER_LEN..];
    if !is_v3_block_resolve_info_v2(access_raw) {
        return Err("BZV3FRM2 requires BZV3RSV2 resolve info".into());
    }
    let resolve = decode_v3_block_resolve_info_v2_borrowed(access_raw)?;

    let dec_slice = |s: &'a [u8], label: &str| -> Result<Cow<'a, [u8]>, String> {
        if s.is_empty() || !hot_is_zstd {
            return Ok(Cow::Borrowed(s));
        }
        let (raw, consumed) = decode_one_zstd_frame_reusable(s)?;
        if consumed != s.len() {
            return Err(format!("BZV3FRM2 {label} zstd length mismatch"));
        }
        Ok(Cow::Owned(raw))
    };

    // Consensus-only partial bundle: decode Alpenglow metadata directly without F0..F3!
    if hdr.is_partial_consensus_only() {
        let c_raw = if hdr.c_zstd_len > 0 {
            dec_slice(&frames[..hdr.c_zstd_len as usize], "C")?
        } else {
            Cow::Borrowed(&[][..])
        };
        let cm = if !c_raw.is_empty() {
            decode_v6_frame_c_consensus_only(&c_raw)?
        } else {
            blockzilla_archive_v2::V6ConsensusMeta::default()
        };
        let blob = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: hdr.slot,
                parent_slot: hdr.parent_slot,
                blockhash_id: 0,
                previous_blockhash_id: 0,
                block_time: hdr.block_time,
                block_height: hdr.block_height,
                rewards: None,
            },
            tx_count: 0,
            tx_rows: Vec::new(),
            message_bytes: Vec::new(),
            metadata_bytes: Vec::new(),
            consensus_block_id: cm.consensus_block_id,
            block_markers: cm.block_markers,
        };
        let access = ArchiveV2BlockAccessBlob {
            version: blockzilla_archive_v2::WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
            flags: 0,
            blockhash: resolve.blockhash,
            previous_blockhash: resolve.previous_blockhash,
            signature_counts: Vec::new(),
            signatures: Vec::new(),
            pubkeys: Vec::new(),
            blockhashes: Vec::new(),
            vote_hashes: Vec::new(),
        };
        return OpenedBlock::from_hot_blob_with_access(expected_slot, c_raw.len(), blob, access);
    }

    let o_f1a = hdr.f0_len as usize;
    let o_f2 = o_f1a + hdr.f1a_len as usize;
    let o_f1b = o_f2 + hdr.f2_len as usize;
    let o_f3 = o_f1b + hdr.f1b_len as usize;
    let o_c = o_f3 + hdr.f3_len as usize;
    let o_end = o_c + hdr.c_zstd_len as usize;

    let f0_raw = dec_slice(&frames[..o_f1a], "F0")?;
    let f0 = decode_v6_frame0(&f0_raw, Some(expected_slot))?;
    let expanded_pks_cow = resolve_v6_pubkeys_cow(hdr.slot, &f0, &resolve)?;
    let resolve = BorrowedV3BlockResolveInfoV2 {
        flags: resolve.flags & !V3_BLOCK_RESOLVE_V2_FLAG_PREFIX_ELIDED_65K,
        pubkey_count: expanded_pks_cow.len() / 32,
        pubkeys_raw: expanded_pks_cow.as_ref(),
        ..resolve
    };
    let eff_votes = include_votes_req && !hdr.is_partial_no_votes() && f0.has_vote_lane();
    let eff_discard_rewards = discard_rewards || !resolve.has_reward_pubkeys();

    let f1a_raw = dec_slice(&frames[o_f1a..o_f2], "F1a")?;
    let f2_raw = if include_state {
        Some(dec_slice(&frames[o_f2..o_f1b], "F2")?)
    } else {
        None
    };
    let f1b_raw = dec_slice(&frames[o_f1b..o_f3], "F1b")?;
    let f3_raw = if include_trace {
        Some(dec_slice(&frames[o_f3..o_c], "F3")?)
    } else {
        None
    };
    let c_raw = if (eff_votes || hdr.has_consensus_meta()) && hdr.c_zstd_len > 0 {
        Some(dec_slice(&frames[o_c..o_end], "C")?)
    } else {
        None
    };

    let uncomp_len = f0_raw.len()
        + f1a_raw.len()
        + f2_raw.as_ref().map_or(0, |b| b.len())
        + f1b_raw.len()
        + f3_raw.as_ref().map_or(0, |b| b.len())
        + c_raw.as_ref().map_or(0, |b| b.len());

    // Fast zero-materialization path when `include_state && include_trace` (`Full` or `NoVotes`):
    // skips building an intermediate `ArchiveV2HotBlockBlob`, sorting pubkeys, and interleaving
    // signatures upfront — `render_rpc_json` streams `V6DirectCursor` straight into JSON with O(1)
    // direct `packed_pubkeys[lid - 1]` lookups! (`render_tx_json` / `filter_txs_json` materialize lazily.)
    if include_state && include_trace {
        let k_main = f0.main_pubkey_ids.len();
        let k_vote = if resolve.has_vote_pubkeys() {
            f0.vote_only_pubkey_ids.len()
        } else {
            0
        };
        let k_rew = if resolve.has_reward_pubkeys() {
            f0.reward_only_pubkey_ids.len()
        } else {
            0
        };
        let expected_pks = k_main + k_vote + k_rew;
        if resolve.pubkey_count != expected_pks {
            return Err(format!(
                "BZV3RSV2 pubkey_count {} differs from Frame 0 expected {expected_pks}",
                resolve.pubkey_count
            ));
        }
        if eff_votes && !resolve.has_vote_pubkeys() && !f0.vote_only_pubkey_ids.is_empty() {
            return Err("BZV3RSV2 missing vote-only pubkeys for full decode".into());
        }
        if resolve.blockhash_count != f0.block_blockhash_ids.len() {
            return Err(format!(
                "BZV3RSV2 blockhash_count {} differs from Frame 0 {}",
                resolve.blockhash_count,
                f0.block_blockhash_ids.len()
            ));
        }
        let expected_vhs = if eff_votes { f0.count_vote_hashes() } else { 0 };
        if eff_votes && resolve.vote_hash_count != expected_vhs {
            return Err(format!(
                "BZV3RSV2 vote_hash_count {} differs from Frame 0 {expected_vhs}",
                resolve.vote_hash_count
            ));
        }
        let expected_main_sig_bytes = (f0.main_sig_total() as usize) * 64;
        if resolve.main_signatures.len() != expected_main_sig_bytes {
            return Err(format!(
                "BZV3RSV2 main_signatures len {} != expected {expected_main_sig_bytes}",
                resolve.main_signatures.len()
            ));
        }
        if eff_votes {
            let expected_vote_sig_bytes = (f0.vote_sig_total() as usize) * 64;
            if resolve.vote_signatures.len() != expected_vote_sig_bytes {
                return Err(format!(
                    "BZV3RSV2 vote_signatures len {} != expected {expected_vote_sig_bytes}",
                    resolve.vote_signatures.len()
                ));
            }
        }
        let packed_pubkeys: Vec<[u8; 32]> = resolve
            .pubkeys_raw
            .chunks_exact(32)
            .map(|c| c.try_into().unwrap())
            .collect();
        let mut blockhashes = Vec::with_capacity(f0.block_blockhash_ids.len());
        for (idx, &id) in f0.block_blockhash_ids.iter().enumerate() {
            blockhashes.push(blockzilla_archive_v2::ArchiveV2BlockAccessBlockhash {
                id,
                blockhash: resolve.blockhash_at(idx).unwrap(),
            });
        }
        let mut vote_hashes = Vec::new();
        if eff_votes {
            vote_hashes.reserve(f0.block_vote_refs.len());
            let mut vh_idx = 0usize;
            for vref in &f0.block_vote_refs {
                let bank_hash = if (vref.presence_mask & 1) != 0 {
                    let h = resolve.vote_hash_at(vh_idx).unwrap();
                    vh_idx += 1;
                    Some(h)
                } else {
                    None
                };
                let block_id_hash = if (vref.presence_mask & 2) != 0 {
                    let h = resolve.vote_hash_at(vh_idx).unwrap();
                    vh_idx += 1;
                    Some(h)
                } else {
                    None
                };
                vote_hashes.push(blockzilla_archive_v2::ArchiveV2BlockAccessVoteHash {
                    block_id: vref.block_id,
                    bank_hash,
                    block_id_hash,
                });
            }
        }
        let ctx = V6BlockContext::from_stored_frames_v2(&hdr);
        let v6_direct = V6DirectBlock {
            f0,
            ctx,
            f1a_raw: f1a_raw.into_owned(),
            f2_raw: f2_raw.map(Cow::into_owned),
            f1b_raw: f1b_raw.into_owned(),
            f3_raw: f3_raw.map(Cow::into_owned),
            c_raw: c_raw.map(Cow::into_owned),
            include_votes: eff_votes,
            has_vote_pubkeys: resolve.has_vote_pubkeys(),
            has_reward_pubkeys: resolve.has_reward_pubkeys(),
            discard_rewards: eff_discard_rewards,
            packed_pubkeys,
            main_signatures: resolve.main_signatures.to_vec(),
            vote_signatures: if eff_votes {
                resolve.vote_signatures.to_vec()
            } else {
                Vec::new()
            },
        };
        return OpenedBlock::from_v6_direct(
            expected_slot,
            uncomp_len,
            resolve.blockhash,
            resolve.previous_blockhash,
            blockhashes,
            vote_hashes,
            v6_direct,
        );
    }

    let tx_keys = resolve.resolve_tx_pubkeys_v6(&f0, eff_votes)?;
    let access = resolve.to_block_access_blob_v6(&f0, eff_votes)?;
    let ctx = V6BlockContext::from_stored_frames_v2(&hdr);
    let mut blob = ArchiveV2HotBlockBlob {
        header: ArchiveV2HotBlockHeader {
            slot: 0,
            parent_slot: 0,
            blockhash_id: 0,
            previous_blockhash_id: 0,
            block_time: None,
            block_height: None,
            rewards: None,
        },
        tx_count: 0,
        tx_rows: Vec::new(),
        message_bytes: Vec::new(),
        metadata_bytes: Vec::new(),
        consensus_block_id: None,
        block_markers: Vec::new(),
    };
    with_v6_scratch(|scratch| {
        decode_v6_frames_selective_into(
            &f0,
            ctx,
            &f1a_raw,
            f2_raw.as_deref(),
            &f1b_raw,
            f3_raw.as_deref(),
            c_raw.as_deref(),
            eff_votes,
            eff_discard_rewards,
            Some(V3KeySource::Frame0Resolved(&tx_keys)),
            scratch,
            &mut blob,
        )
    })?;
    OpenedBlock::from_hot_blob_with_access(expected_slot, uncomp_len, blob, access)
}

fn open_v3_zstd_frames(
    expected_slot: u64,
    f0_raw: &[u8],
    f0_zlen: usize,
    hot_slice: &[u8],
    include_state: bool,
    include_trace: bool,
    access_raw: &[u8],
) -> Result<OpenedBlock, String> {
    let f0 = decode_v3_frame0(f0_raw)?;
    let o1 = f0_zlen;
    let o2 = o1
        .checked_add(f0.slot_stored_lens[0] as usize)
        .ok_or("V3 Frame 1 offset overflow")?;
    let o3 = o2
        .checked_add(f0.slot_stored_lens[1] as usize)
        .ok_or("V3 Frame 2 offset overflow")?;
    let end = o3
        .checked_add(f0.slot_stored_lens[2] as usize)
        .ok_or("V3 Frame 3 offset overflow")?;
    if end > hot_slice.len() {
        return Err(format!(
            "V3 compressed frames ({end} B) exceed hot_block ({} B)",
            hot_slice.len()
        ));
    }

    let f1_raw = decode_v3_frame1_reusable(&f0, &hot_slice[o1..o2])?;
    let f2_raw = if include_state {
        Some(decode_one_zstd_frame_reusable(&hot_slice[o2..o3])?.0)
    } else {
        None
    };
    let f3_raw = if include_trace {
        Some(decode_one_zstd_frame_reusable(&hot_slice[o3..end])?.0)
    } else {
        None
    };
    let uncomp_len = f0_raw.len()
        + f1_raw.len()
        + f2_raw.as_ref().map_or(0, Vec::len)
        + f3_raw.as_ref().map_or(0, Vec::len);

    let (access, v5_tx_keys) = decode_v3_resolve_or_access(&f0, access_raw)?;
    let lookup = |pk: CompactPubkey| -> Result<[u8; 32], String> {
        match pk {
            CompactPubkey::Raw(k) => Ok(k),
            CompactPubkey::Id(id) => access
                .pubkeys
                .binary_search_by_key(&id, |e| e.id)
                .ok()
                .map(|i| access.pubkeys[i].pubkey)
                .ok_or_else(|| format!("missing V5 pubkey id {id}")),
        }
    };
    let key_source = if f0.is_v5() && f3_raw.is_some() {
        if let Some(tx_keys) = v5_tx_keys.as_deref() {
            Some(V3KeySource::Frame0Resolved(tx_keys))
        } else {
            Some(V3KeySource::Resolver(&lookup))
        }
    } else {
        None
    };
    let blob = with_v3_scratch(|scratch| {
        decode_v3_frames_to_hot_block_with_keys_and_scratch(
            &f0,
            &f1_raw,
            f2_raw.as_deref(),
            f3_raw.as_deref(),
            key_source,
            scratch,
        )
    })?;
    OpenedBlock::from_hot_blob_with_access(expected_slot, uncomp_len, blob, access)
}

/// Inspect ONLY Frame 0 of a hot block (`~3 KB`, `~0.04 ms`) without touching Frames 1..=3.
/// Returns UTF-8 JSON bytes describing the Frame 0 directory & exact compressed slot offsets,
/// or `{"isV3":false}` for V2 hot blocks.
#[unsafe(no_mangle)]
pub extern "C" fn bz_v3_inspect_frame0(
    hot_ptr: *const u8,
    hot_len: usize,
    hot_is_zstd: u32,
) -> u64 {
    clear_error();
    let hot_slice = unsafe { std::slice::from_raw_parts(hot_ptr, hot_len) };
    let res: Result<Vec<u8>, String> = (|| {
        if is_v3_stored_frames_v2(hot_slice) {
            let hdr = decode_v3_stored_frames_v2_header(hot_slice)?;
            let frames = &hot_slice[V3_STORED_FRAMES_V2_HEADER_LEN..];
            if hdr.f0_len == 0 {
                let bt = match hdr.block_time {
                    Some(v) => v.to_string(),
                    None => "null".to_string(),
                };
                let bh = match hdr.block_height {
                    Some(v) => v.to_string(),
                    None => "null".to_string(),
                };
                return Ok(format!(
                    "{{\"isV3\":true,\"blockVersion\":6,\"slot\":{},\"parentSlot\":{},\"blockTime\":{},\"blockHeight\":{},\"hasVoteLane\":{},\"hasConsensusMeta\":{},\"incompleteMetadata\":{},\"partialConsensusOnly\":true,\"frameCompressedBytes\":[0,0,0,0,0,{}]}}",
                    hdr.slot,
                    hdr.parent_slot,
                    bt,
                    bh,
                    hdr.has_vote_lane(),
                    hdr.has_consensus_meta(),
                    hdr.incomplete_metadata(),
                    hdr.c_zstd_len,
                ).into_bytes());
            }
            let (raw, consumed) = decode_one_zstd_frame_reusable(&frames[..hdr.f0_len as usize])?;
            if consumed != hdr.f0_len as usize {
                return Err("BZV3FRM2 Frame 0 zstd length mismatch".into());
            }
            let f0 = decode_v6_frame0(&raw, Some(hdr.slot))?;
            let bt = match hdr.block_time {
                Some(v) => v.to_string(),
                None => "null".to_string(),
            };
            let bh = match hdr.block_height {
                Some(v) => v.to_string(),
                None => "null".to_string(),
            };
            let rc = if hdr.rewards_kind == ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONEMPTY {
                "null".to_string()
            } else {
                "0".to_string()
            };
            return Ok(format!(
                "{{\"isV3\":true,\"blockVersion\":6,\"slot\":{},\"parentSlot\":{},\"blockTime\":{},\"blockHeight\":{},\"txCount\":{},\"mainTxCount\":{},\"voteTxCount\":{},\"hasVoteLane\":{},\"hasConsensusMeta\":{},\"rewardCount\":{},\"incompleteMetadata\":{},\"f0CompressedLen\":{},\"frameCompressedBytes\":[{},{},{},{},{},{}],\"pubkeyCount\":{},\"programCount\":{},\"mintCount\":{},\"blockhashCount\":{},\"voteRefCount\":{}}}",
                f0.slot,
                hdr.parent_slot,
                bt,
                bh,
                f0.total_tx_count(),
                f0.main_tx_count,
                f0.vote_tx_count,
                f0.has_vote_lane(),
                hdr.has_consensus_meta(),
                rc,
                hdr.incomplete_metadata(),
                consumed,
                hdr.f0_len,
                hdr.f1a_len,
                hdr.f2_len,
                hdr.f1b_len,
                hdr.f3_len,
                hdr.c_zstd_len,
                f0.all_pubkey_count(),
                f0.main_program_lids.len(),
                f0.block_mints.len(),
                f0.block_blockhash_ids.len(),
                f0.block_vote_refs.len(),
            ).into_bytes());
        }
        let (f0, f0_zlen, incomplete_metadata) = if is_v3_stored_frames(hot_slice) {
            let (ctx, [f0_zlen, _, _, _], incomplete) =
                decode_v3_stored_frames_header_ex(hot_slice)?;
            let frames = &hot_slice[V3_STORED_FRAMES_HEADER_LEN..];
            let (raw, consumed) = decode_one_zstd_frame_reusable(&frames[..f0_zlen as usize])?;
            if consumed != f0_zlen as usize {
                return Err("BZV3FRM1 Frame 0 zstd length mismatch".into());
            }
            (
                decode_v3_frame0_with_context(&raw, Some(ctx))?,
                consumed,
                incomplete,
            )
        } else {
            let (f0_raw_owned, f0_zlen) = if hot_is_zstd != 0 {
                let (raw, zlen) = decode_one_zstd_frame_reusable(hot_slice)?;
                (Some(raw), zlen)
            } else {
                (None, 0usize)
            };
            let f0_bytes = f0_raw_owned.as_deref().unwrap_or(hot_slice);
            if !is_v3_frame0(f0_bytes) {
                return Ok(b"{\"isV3\":false}".to_vec());
            }
            let mut cursor = f0_bytes;
            let f0 = if hot_is_zstd != 0 {
                decode_v3_frame0(f0_bytes)?
            } else {
                decode_v3_frame0_prefix(&mut cursor)?
            };
            (f0, f0_zlen, false)
        };
        let bt = match f0.block_time {
            Some(v) => v.to_string(),
            None => "null".to_string(),
        };
        let bh = match f0.block_height {
            Some(v) => v.to_string(),
            None => "null".to_string(),
        };
        // `X12`: `ARCHIVE_V3_REWARD_COUNT_DEFERRED` (`u32::MAX`) means exact count lives in Frame 2.
        let rc = if f0.reward_count == ARCHIVE_V3_REWARD_COUNT_DEFERRED {
            "null".to_string()
        } else {
            f0.reward_count.to_string()
        };
        let json = format!(
            "{{\"isV3\":true,\"slot\":{},\"parentSlot\":{},\"blockTime\":{},\"blockHeight\":{},\"txCount\":{},\"rewardCount\":{},\"incompleteMetadata\":{},\"f0CompressedLen\":{},\"slotStoredLens\":[{},{},{}],\"pubkeyCount\":{},\"programCount\":{},\"mintCount\":{},\"blockhashCount\":{},\"voteRefCount\":{}}}",
            f0.slot,
            f0.parent_slot,
            bt,
            bh,
            f0.tx_count,
            rc,
            incomplete_metadata,
            f0_zlen,
            f0.slot_stored_lens[0],
            f0.slot_stored_lens[1],
            f0.slot_stored_lens[2],
            f0.total_pubkey_count(),
            f0.block_program_ids.len() + f0.block_program_raws.len(),
            f0.block_mints.len(),
            f0.block_blockhash_ids.len(),
            f0.block_vote_refs.len(),
        );
        Ok(json.into_bytes())
    })();
    match res {
        Ok(bytes) => pack_owned_bytes(bytes),
        Err(err) => {
            set_error(err);
            0
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Frame0FilterOpts {
    #[serde(default)]
    accounts: Vec<String>,
    #[serde(default)]
    programs: Vec<String>,
    #[serde(default)]
    mints: Vec<String>,
}

/// 0%-false-positive block-level filter using ONLY V3 Frame 0 (`~3 KB`, `~0.04 ms`) + `block_access`.
///
/// Returns:
/// - `1`: block matches (or is V2 where Frame-0 filter is unavailable -> caller must open full block)
/// - `0`: guaranteed NO match on any requested account/program/mint (skip Frames 1..=3!)
/// - `-1`: error (`bz_last_error`)
#[unsafe(no_mangle)]
pub extern "C" fn bz_v3_match_frame0(
    hot_ptr: *const u8,
    hot_len: usize,
    flags: u32,
    access_ptr: *const u8,
    access_len: usize,
    opts_ptr: *const u8,
    opts_len: usize,
) -> i32 {
    clear_error();
    let hot_slice = unsafe { std::slice::from_raw_parts(hot_ptr, hot_len) };
    let access_slice = unsafe { std::slice::from_raw_parts(access_ptr, access_len) };
    let opts_slice = unsafe { std::slice::from_raw_parts(opts_ptr, opts_len) };

    let res: Result<bool, String> = (|| {
        let opts: Frame0FilterOpts = serde_json::from_slice(opts_slice)
            .map_err(|e| format!("invalid Frame-0 filter options JSON: {e}"))?;
        if opts.accounts.is_empty() && opts.programs.is_empty() && opts.mints.is_empty() {
            return Ok(true);
        }

        if is_v3_stored_frames_v2(hot_slice) {
            let hdr = decode_v3_stored_frames_v2_header(hot_slice)?;
            if hdr.incomplete_metadata() || hdr.f0_len == 0 {
                return Ok(true);
            }
            let frames = &hot_slice[V3_STORED_FRAMES_V2_HEADER_LEN..];
            let (raw, consumed) = decode_one_zstd_frame_reusable(&frames[..hdr.f0_len as usize])?;
            if consumed != hdr.f0_len as usize {
                return Err("BZV3FRM2 Frame 0 zstd length mismatch".into());
            }
            let f0 = decode_v6_frame0(&raw, Some(hdr.slot))?;
            let access_owned;
            let access_raw = if (flags & 2) != 0 {
                access_owned = decode_zstd_reusable(access_slice)?;
                access_owned.as_slice()
            } else {
                access_slice
            };
            if !is_v3_block_resolve_info_v2(access_raw) {
                return Err("BZV3FRM2 Frame-0 filter requires BZV3RSV2 resolve info".into());
            }
            let resolve = decode_v3_block_resolve_info_v2_borrowed(access_raw)?;
            let expanded_pks = resolve_v6_pubkeys_cow(hdr.slot, &f0, &resolve)?;
            let k_main = f0.main_pubkey_ids.len();
            let k_vote = if resolve.has_vote_pubkeys() {
                f0.vote_only_pubkey_ids.len()
            } else {
                0
            };
            let lookup_lid = |b58: &str| -> Result<(Option<u32>, [u8; 32]), String> {
                let mut raw_pk = [0u8; 32];
                five8::decode_32(b58, &mut raw_pk)
                    .map_err(|e| format!("invalid base58 pubkey {b58}: {e:?}"))?;
                let pos = expanded_pks
                    .as_ref()
                    .chunks_exact(32)
                    .position(|c| c == raw_pk)
                    .map(|idx| {
                        if idx < k_main {
                            (idx + 1) as u32
                        } else if idx < k_main + k_vote {
                            (idx + 1) as u32
                        } else {
                            (k_main + f0.vote_only_pubkey_ids.len() + (idx - k_main - k_vote) + 1)
                                as u32
                        }
                    });
                Ok((pos, raw_pk))
            };
            if !opts.accounts.is_empty() {
                let mut hit = false;
                for b58 in &opts.accounts {
                    let (lid_opt, _) = lookup_lid(b58)?;
                    if lid_opt.is_some() {
                        hit = true;
                        break;
                    }
                }
                if !hit {
                    return Ok(false);
                }
            }
            if !opts.programs.is_empty() {
                let mut hit = false;
                for b58 in &opts.programs {
                    let (lid_opt, raw_pk) = lookup_lid(b58)?;
                    if (f0.has_vote_lane() && raw_pk == blockzilla_primitives::VOTE_PROGRAM_ID)
                        || lid_opt
                            .is_some_and(|lid| f0.main_program_lids.binary_search(&lid).is_ok())
                    {
                        hit = true;
                        break;
                    }
                }
                if !hit {
                    return Ok(false);
                }
            }
            if !opts.mints.is_empty() {
                let mut hit = false;
                for b58 in &opts.mints {
                    let (lid_opt, _) = lookup_lid(b58)?;
                    if let Some(lid) = lid_opt
                        && f0
                            .block_mints
                            .iter()
                            .any(|m| m.mint == CompactPubkey::Id(lid))
                    {
                        hit = true;
                        break;
                    }
                }
                if !hit {
                    return Ok(false);
                }
            }
            return Ok(true);
        }

        let f0 = if is_v3_stored_frames(hot_slice) {
            let (ctx, [f0_zlen, _, _, _], incomplete) =
                decode_v3_stored_frames_header_ex(hot_slice)?;
            // `X13`: never skip a block marked with incomplete metadata/CPI at Frame 0.
            if incomplete {
                return Ok(true);
            }
            let frames = &hot_slice[V3_STORED_FRAMES_HEADER_LEN..];
            let (raw, consumed) = decode_one_zstd_frame_reusable(&frames[..f0_zlen as usize])?;
            if consumed != f0_zlen as usize {
                return Err("BZV3FRM1 Frame 0 zstd length mismatch".into());
            }
            decode_v3_frame0_with_context(&raw, Some(ctx))?
        } else {
            let f0_raw_owned = if (flags & 1) != 0 {
                Some(decode_one_zstd_frame_reusable(hot_slice)?.0)
            } else {
                None
            };
            let f0_bytes = f0_raw_owned.as_deref().unwrap_or(hot_slice);
            if !is_v3_frame0(f0_bytes) {
                return Ok(true); // V2 block: cannot skip via Frame 0
            }
            let mut cursor = f0_bytes;
            if (flags & 1) != 0 {
                decode_v3_frame0(f0_bytes)?
            } else {
                decode_v3_frame0_prefix(&mut cursor)?
            }
        };

        let access_owned;
        let access_raw = if (flags & 2) != 0 {
            access_owned = decode_zstd_reusable(access_slice)?;
            access_owned.as_slice()
        } else {
            access_slice
        };

        enum FilterKeys<'a> {
            V3Flat {
                ids: std::borrow::Cow<'a, [u32]>,
                pubkeys_raw: &'a [u8],
            },
            Legacy(ArchiveV2BlockAccessBlob),
        }
        let filter_keys = if is_v3_block_resolve_info(access_raw) {
            let resolve = decode_v3_block_resolve_info_borrowed(access_raw)?;
            let ids = if resolve.has_reward_pubkeys() {
                f0.all_pubkey_ids_sorted()
            } else {
                std::borrow::Cow::Borrowed(f0.block_pubkey_ids.as_slice())
            };
            if resolve.pubkey_count != ids.len() {
                return Err(format!(
                    "BZV3RSV1 pubkey count {} differs from Frame 0 expected {}",
                    resolve.pubkey_count,
                    ids.len()
                ));
            }
            FilterKeys::V3Flat {
                ids,
                pubkeys_raw: resolve.pubkeys_raw,
            }
        } else {
            let access: ArchiveV2BlockAccessBlob =
                wincode::config::deserialize(access_raw, historical_source_wincode_leb128_config())
                    .map_err(|e| format!("decode block access for Frame-0 filter: {e}"))?;
            FilterKeys::Legacy(access)
        };

        let lookup_pk = |b58: &str| -> Result<(Option<u32>, [u8; 32]), String> {
            let mut raw = [0u8; 32];
            five8::decode_32(b58, &mut raw)
                .map_err(|e| format!("invalid base58 pubkey {b58}: {e:?}"))?;
            let id = match &filter_keys {
                FilterKeys::V3Flat { ids, pubkeys_raw } => pubkeys_raw
                    .chunks_exact(32)
                    .position(|chunk| chunk == raw)
                    .and_then(|idx| ids.get(idx).copied()),
                FilterKeys::Legacy(access) => access
                    .pubkeys
                    .iter()
                    .find(|e| e.pubkey == raw)
                    .map(|e| e.id),
            };
            Ok((id, raw))
        };

        if !opts.accounts.is_empty() {
            let mut hit = false;
            for b58 in &opts.accounts {
                let (id_opt, raw) = lookup_pk(b58)?;
                if id_opt.is_some_and(|id| f0.contains_pubkey_id(id))
                    || f0.contains_pubkey_raw(&raw)
                {
                    hit = true;
                    break;
                }
            }
            if !hit {
                return Ok(false);
            }
        }
        if !opts.programs.is_empty() {
            let mut hit = false;
            for b58 in &opts.programs {
                let (id_opt, raw) = lookup_pk(b58)?;
                if id_opt.is_some_and(|id| f0.contains_program_id(id))
                    || f0.contains_program_raw(&raw)
                {
                    hit = true;
                    break;
                }
            }
            if !hit {
                return Ok(false);
            }
        }
        if !opts.mints.is_empty() {
            let mut hit = false;
            for b58 in &opts.mints {
                let (id_opt, raw) = lookup_pk(b58)?;
                if id_opt.is_some_and(|id| f0.contains_mint(CompactPubkey::Id(id)))
                    || f0.contains_mint(CompactPubkey::Raw(raw))
                {
                    hit = true;
                    break;
                }
            }
            if !hit {
                return Ok(false);
            }
        }
        Ok(true)
    })();

    match res {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(err) => {
            set_error(err);
            -1
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct V6AccountFindOpts {
    account: String,
    #[serde(default = "default_true")]
    include_votes: bool,
    #[serde(default)]
    exclude_failed: bool,
}

fn default_true() -> bool {
    true
}

fn find_v6_matching_txs_json(
    hot_slice: &[u8],
    flags: u32,
    access_slice: &[u8],
    opts_slice: &[u8],
) -> Result<Vec<u8>, String> {
    let opts: V6AccountFindOpts = serde_json::from_slice(opts_slice)
        .map_err(|e| format!("invalid V6 account find options JSON: {e}"))?;
    let mut target_pk = [0u8; 32];
    five8::decode_32(&opts.account, &mut target_pk)
        .map_err(|e| format!("invalid base58 account {}: {e:?}", opts.account))?;

    let hdr = decode_v3_stored_frames_v2_header(hot_slice)?;
    if hdr.f0_len == 0 {
        return Ok(b"{\"matched\":false,\"txIndices\":[]}".to_vec());
    }
    let frames = &hot_slice[V3_STORED_FRAMES_V2_HEADER_LEN..];
    let o_f1a = hdr.f0_len as usize;
    let o_f2 = o_f1a + hdr.f1a_len as usize;
    let o_c = o_f2 + hdr.f2_len as usize + hdr.f1b_len as usize + hdr.f3_len as usize;
    let o_end = o_c + hdr.c_zstd_len as usize;
    let hot_is_zstd = (flags & 1) != 0;

    let f0_raw: Cow<'_, [u8]> = if hot_is_zstd {
        let (raw, consumed) = decode_one_zstd_frame_reusable(&frames[..o_f1a])?;
        if consumed != o_f1a {
            return Err("BZV3FRM2 Frame 0 zstd length mismatch".into());
        }
        Cow::Owned(raw)
    } else {
        Cow::Borrowed(&frames[..o_f1a])
    };
    let f0 = decode_v6_frame0(&f0_raw, Some(hdr.slot))?;

    let access_owned;
    let access_raw = if (flags & 2) != 0 {
        access_owned = decode_zstd_reusable(access_slice)?;
        access_owned.as_slice()
    } else {
        access_slice
    };
    let resolve = decode_v3_block_resolve_info_v2_borrowed(access_raw)?;
    let expanded_pks = resolve_v6_pubkeys_cow(hdr.slot, &f0, &resolve)?;
    let k_main = f0.main_pubkey_ids.len();
    let k_vote = if resolve.has_vote_pubkeys() {
        f0.vote_only_pubkey_ids.len()
    } else {
        0
    };
    let Some(pos) = expanded_pks
        .as_ref()
        .chunks_exact(32)
        .position(|c| c == target_pk)
    else {
        return Ok(b"{\"matched\":false,\"txIndices\":[]}".to_vec());
    };
    let in_main = pos < k_main;
    let in_vote = !in_main && pos < k_main + k_vote;
    if !in_main && !(in_vote && opts.include_votes) {
        return Ok(b"{\"matched\":false,\"txIndices\":[]}".to_vec());
    }
    let target_lid = (pos + 1) as u32;
    let mut out_indices: Vec<u32> = Vec::new();
    let mut f1a_scratch = V6F1aScanScratch::default();
    if in_main && hdr.f1a_len > 0 {
        let f1a_raw: Cow<'_, [u8]> = if hot_is_zstd {
            let (raw, c1a) = decode_one_zstd_frame_reusable(&frames[o_f1a..o_f2])?;
            if c1a != hdr.f1a_len as usize {
                return Err("BZV3FRM2 F1a zstd length mismatch".into());
            }
            Cow::Owned(raw)
        } else {
            Cow::Borrowed(&frames[o_f1a..o_f2])
        };
        find_v6_f1a_matching_txs(
            &f0,
            &f1a_raw,
            &[target_lid],
            opts.exclude_failed,
            &mut f1a_scratch,
            &mut out_indices,
        )?;
    }
    if opts.include_votes && f0.has_vote_lane() && hdr.c_zstd_len > 0 {
        let c_raw: Cow<'_, [u8]> = if hot_is_zstd {
            let (raw, cc) = decode_one_zstd_frame_reusable(&frames[o_c..o_end])?;
            if cc != hdr.c_zstd_len as usize {
                return Err("BZV3FRM2 Frame C zstd length mismatch".into());
            }
            Cow::Owned(raw)
        } else {
            Cow::Borrowed(&frames[o_c..o_end])
        };
        let mut vote_matched = Vec::new();
        find_v6_frame_c_matching_vote_txs(
            &f0,
            &c_raw,
            &[target_lid],
            opts.exclude_failed,
            &mut vote_matched,
        )?;
        if !vote_matched.is_empty() {
            out_indices.extend_from_slice(&vote_matched);
            out_indices.sort_unstable();
        }
    }
    let mut json = String::with_capacity(32 + out_indices.len() * 6);
    json.push_str(if out_indices.is_empty() {
        "{\"matched\":false,\"txIndices\":["
    } else {
        "{\"matched\":true,\"txIndices\":["
    });
    for (i, idx) in out_indices.iter().enumerate() {
        if i > 0 {
            json.push(',');
        }
        json.push_str(&idx.to_string());
    }
    json.push_str("]}");
    Ok(json.into_bytes())
}

/// Two-Stage `BZV3 v6` Account Transaction Finder (`Stage 1: F0` -> `Stage 2: F1a` SoA + optional `C` vote lane).
/// Never decompresses `F1b`, `F2`, or `F3`! Returns UTF-8 JSON `{"matched":bool,"txIndices":[...]}`.
#[unsafe(no_mangle)]
pub extern "C" fn bz_v6_find_matching_txs(
    hot_ptr: *const u8,
    hot_len: usize,
    flags: u32,
    access_ptr: *const u8,
    access_len: usize,
    opts_ptr: *const u8,
    opts_len: usize,
) -> u64 {
    clear_error();
    let hot_slice = unsafe { std::slice::from_raw_parts(hot_ptr, hot_len) };
    let access_slice = unsafe { std::slice::from_raw_parts(access_ptr, access_len) };
    let opts_slice = unsafe { std::slice::from_raw_parts(opts_ptr, opts_len) };
    match find_v6_matching_txs_json(hot_slice, flags, access_slice, opts_slice) {
        Ok(bytes) => pack_owned_bytes(bytes),
        Err(err) => {
            set_error(err);
            0
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn bz_close_block(handle: u32) {
    OPEN_BLOCKS.with(|map| {
        map.borrow_mut().remove(&handle);
    });
}

/// Instant block header JSON (does not decode any transactions).
#[unsafe(no_mangle)]
pub extern "C" fn bz_block_header_json(handle: u32) -> u64 {
    clear_error();
    OPEN_BLOCKS.with(|map| {
        let map = map.borrow();
        let Some(block) = map.get(&handle) else {
            set_error("invalid block handle");
            return 0;
        };
        pack_owned_bytes(render::render_header_json(block))
    })
}

/// Render full Solana `getBlock` (`encoding: "base64"`) JSON.
/// `flags`: bit 0 = `include_rewards`, bit 1 = `rpc_envelope` (`{"jsonrpc":"2.0","result":...,"id":1}`).
#[unsafe(no_mangle)]
pub extern "C" fn bz_render_rpc_json(handle: u32, flags: u32) -> u64 {
    clear_error();
    let include_rewards = (flags & 1) != 0;
    let rpc_envelope = (flags & 2) != 0;
    OPEN_BLOCKS.with(|map| {
        let map = map.borrow();
        let Some(block) = map.get(&handle) else {
            set_error("invalid block handle");
            return 0;
        };
        match render::render_rpc_json(block, include_rewards, rpc_envelope) {
            Ok(bytes) => pack_owned_bytes(bytes),
            Err(err) => {
                set_error(err);
                0
            }
        }
    })
}

/// Lazy single-transaction decode (`flags`: bit 0 = `encoding_json`, bit 1 = `include_rewards`).
#[unsafe(no_mangle)]
pub extern "C" fn bz_render_tx_json(handle: u32, tx_index: u32, flags: u32) -> u64 {
    clear_error();
    let encoding_json = (flags & 1) != 0;
    let include_rewards = (flags & 2) != 0;
    OPEN_BLOCKS.with(|map| {
        let mut map = map.borrow_mut();
        let Some(block) = map.get_mut(&handle) else {
            set_error("invalid block handle");
            return 0;
        };
        if let Err(err) = block.ensure_materialized() {
            set_error(err);
            return 0;
        }
        match render::render_tx_json(block, tx_index as usize, encoding_json, include_rewards) {
            Ok(bytes) => pack_owned_bytes(bytes),
            Err(err) => {
                set_error(err);
                0
            }
        }
    })
}

/// Filter all transactions in-WASM using a JSON `FilterOptions` config and return only matches.
#[unsafe(no_mangle)]
pub extern "C" fn bz_filter_txs_json(handle: u32, opts_ptr: *const u8, opts_len: usize) -> u64 {
    clear_error();
    let opts_slice = unsafe { std::slice::from_raw_parts(opts_ptr, opts_len) };
    let options: FilterOptions = match serde_json::from_slice(opts_slice) {
        Ok(o) => o,
        Err(err) => {
            set_error(format!("invalid filter options JSON: {err}"));
            return 0;
        }
    };
    OPEN_BLOCKS.with(|map| {
        let mut map = map.borrow_mut();
        let Some(block) = map.get_mut(&handle) else {
            set_error("invalid block handle");
            return 0;
        };
        if let Err(err) = block.ensure_materialized() {
            set_error(err);
            return 0;
        }
        match render::filter_txs_json(block, &options) {
            Ok(bytes) => pack_owned_bytes(bytes),
            Err(err) => {
                set_error(err);
                0
            }
        }
    })
}

/// Decode a V3 unresolved single-transaction bundle (`BZV3TX01` + flat `V3TxResolveInfo`)
/// directly into canonical Solana `getTransaction` JSON bytes.
/// `flags`: bit 0 = `base64` encoding (else `json`), bit 1 = `include_rewards`.
#[unsafe(no_mangle)]
pub extern "C" fn bz_decode_v3_tx_json(
    bundle_ptr: *const u8,
    bundle_len: usize,
    flags: u32,
) -> u64 {
    clear_error();
    let slice = unsafe { std::slice::from_raw_parts(bundle_ptr, bundle_len) };
    let encoding_json = (flags & 1) == 0;
    let include_rewards = (flags & 2) != 0;
    match render::render_v3_tx_bundle_json(slice, encoding_json, include_rewards) {
        Ok(bytes) => pack_owned_bytes(bytes),
        Err(err) => {
            set_error(err);
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blockzilla_archive_v2::{
        ARCHIVE_V2_TX_FLAG_HAS_ERROR, ARCHIVE_V2_TX_FLAG_HAS_METADATA, ArchiveV2BlockAccessBlob,
        ArchiveV2BlockAccessBlockhash, ArchiveV2BlockAccessPubkey, ArchiveV2HotBlockBlob,
        ArchiveV2HotBlockHeader, ArchiveV2HotInstruction, ArchiveV2HotInstructionData,
        ArchiveV2HotLegacyMessage, ArchiveV2HotMessagePayload, ArchiveV2HotTxRow,
        ArchiveV2HotV0Message, ArchiveV2HotV1Message,
    };
    use blockzilla_compact::{
        CompactInnerInstruction, CompactInnerInstructions, CompactInstructionError,
        CompactMessageHeader, CompactMetaV1, CompactReward, CompactTokenBalance,
        CompactTransactionConfig, CompactTransactionError, OwnedCompactAddressTableLookup,
        OwnedCompactRecentBlockhash,
    };
    use blockzilla_primitives::{CompactPubkey, historical_source_wincode_leb128_config};

    fn synthetic_block() -> (Vec<u8>, Vec<u8>) {
        let payer = [1u8; 32];
        let program_a = [2u8; 32];
        let program_b = [3u8; 32];
        let alt_key = [4u8; 32];
        let loaded_w = [5u8; 32];
        let loaded_r = [6u8; 32];
        let bh = [7u8; 32];

        let legacy_msg = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(1), CompactPubkey::Id(2)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(1),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0],
                data: ArchiveV2HotInstructionData::Raw(vec![0xaa, 0xbb, 0xcc]),
            }],
        });
        let legacy_meta = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![1_000_000, 1],
            post_balances: vec![995_000, 1],
            inner_instructions: Some(vec![]),
            logs: None,
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(1_234),
            cost_units: Some(4_567),
        };

        let v0_msg = ArchiveV2HotMessagePayload::V0(ArchiveV2HotV0Message {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(1), CompactPubkey::Id(3)],
            recent_blockhash: OwnedCompactRecentBlockhash::Nonce(bh),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0, 2],
                data: ArchiveV2HotInstructionData::Raw(vec![1, 2, 3, 4]),
            }],
            address_table_lookups: vec![OwnedCompactAddressTableLookup {
                account_key: CompactPubkey::Id(4),
                writable_indexes: vec![0],
                readonly_indexes: vec![1],
            }],
        });
        let v0_meta = CompactMetaV1 {
            err: Some(CompactTransactionError::InstructionError(
                0,
                CompactInstructionError::Custom(42),
            )),
            fee: 10_000,
            pre_balances: vec![995_000, 1, 500, 100],
            post_balances: vec![985_000, 1, 500, 100],
            inner_instructions: Some(vec![CompactInnerInstructions {
                index: 0,
                instructions: vec![CompactInnerInstruction {
                    program_id_index: 3,
                    accounts: vec![0, 2],
                    data: vec![9, 8],
                    stack_height: Some(2),
                }],
            }]),
            logs: None,
            pre_token_balances: vec![CompactTokenBalance {
                account_index: 2,
                mint: Some(CompactPubkey::Id(5)),
                owner: Some(CompactPubkey::Id(1)),
                program_id: Some(CompactPubkey::Id(2)),
                amount: 100_000,
                decimals: 6,
            }],
            post_token_balances: vec![],
            rewards: vec![CompactReward {
                pubkey: CompactPubkey::Id(1),
                lamports: 250,
                post_balance: 985_250,
                reward_type: 1,
                commission: None,
                commission_bps: None,
            }],
            loaded_writable_addresses: vec![CompactPubkey::Id(5)],
            loaded_readonly_addresses: vec![CompactPubkey::Id(6)],
            return_data: None,
            compute_units_consumed: Some(9_999),
            cost_units: None,
        };

        let v1_msg = ArchiveV2HotMessagePayload::V1(ArchiveV2HotV1Message {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            config: CompactTransactionConfig {
                priority_fee: None,
                compute_unit_limit: None,
                loaded_accounts_data_size_limit: None,
                heap_size: None,
            },
            account_keys: vec![CompactPubkey::Id(1), CompactPubkey::Id(2)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(1),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0],
                data: ArchiveV2HotInstructionData::Raw(vec![0x42]),
            }],
        });

        let mut message_bytes = Vec::new();
        let mut metadata_bytes = Vec::new();
        let mut tx_rows = Vec::new();

        for (idx, (msg, meta, has_err)) in [
            (legacy_msg, Some(legacy_meta), false),
            (v0_msg, Some(v0_meta), true),
            (v1_msg, None, false),
        ]
        .into_iter()
        .enumerate()
        {
            let msg_off = message_bytes.len() as u32;
            let enc_msg =
                wincode::config::serialize(&msg, historical_source_wincode_leb128_config())
                    .unwrap();
            message_bytes.extend_from_slice(&enc_msg);
            let meta_off = metadata_bytes.len() as u32;
            let mut flags = 0u32;
            let meta_len = if let Some(m) = meta {
                flags |= ARCHIVE_V2_TX_FLAG_HAS_METADATA;
                if has_err {
                    flags |= ARCHIVE_V2_TX_FLAG_HAS_ERROR;
                }
                let enc_meta =
                    wincode::config::serialize(&m, historical_source_wincode_leb128_config())
                        .unwrap();
                metadata_bytes.extend_from_slice(&enc_meta);
                enc_meta.len() as u32
            } else {
                0
            };
            tx_rows.push(ArchiveV2HotTxRow {
                tx_index: idx as u32,
                flags,
                message_offset: msg_off,
                message_len: enc_msg.len() as u32,
                metadata_offset: meta_off,
                metadata_len: meta_len,
                signature_count: 1,
                reserved: [0; 3],
            });
        }

        let hot = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: 475_000_000,
                parent_slot: 474_999_999,
                blockhash_id: 1,
                previous_blockhash_id: 0,
                block_time: Some(1_760_000_000),
                block_height: Some(450_000_000),
                rewards: None,
            },
            tx_count: 3,
            tx_rows,
            message_bytes,
            metadata_bytes,
            consensus_block_id: None,
            block_markers: vec![],
        };
        let hot_bytes =
            wincode::config::serialize(&hot, historical_source_wincode_leb128_config()).unwrap();

        let access = ArchiveV2BlockAccessBlob {
            version: 1,
            flags: 0,
            blockhash: [11u8; 32],
            previous_blockhash: [10u8; 32],
            signature_counts: vec![1, 1, 1],
            signatures: [vec![0x11u8; 64], vec![0x22u8; 64], vec![0x33u8; 64]].concat(),
            pubkeys: vec![
                ArchiveV2BlockAccessPubkey {
                    id: 1,
                    pubkey: payer,
                },
                ArchiveV2BlockAccessPubkey {
                    id: 2,
                    pubkey: program_a,
                },
                ArchiveV2BlockAccessPubkey {
                    id: 3,
                    pubkey: program_b,
                },
                ArchiveV2BlockAccessPubkey {
                    id: 4,
                    pubkey: alt_key,
                },
                ArchiveV2BlockAccessPubkey {
                    id: 5,
                    pubkey: loaded_w,
                },
                ArchiveV2BlockAccessPubkey {
                    id: 6,
                    pubkey: loaded_r,
                },
            ],
            blockhashes: vec![ArchiveV2BlockAccessBlockhash {
                id: 1,
                blockhash: bh,
            }],
            vote_hashes: vec![],
        };
        let access_bytes =
            wincode::config::serialize(&access, historical_source_wincode_leb128_config()).unwrap();

        (hot_bytes, access_bytes)
    }

    #[test]
    fn roundtrip_header_rpc_lazy_and_filter() {
        let (hot, access) = synthetic_block();
        let block = OpenedBlock::from_raw(475_000_000, hot, &access).unwrap();

        let header: serde_json::Value =
            serde_json::from_slice(&render::render_header_json(&block)).unwrap();
        assert_eq!(header["slot"], 475_000_000);
        assert_eq!(header["parentSlot"], 474_999_999);
        assert_eq!(header["transactionCount"], 3);
        assert_eq!(header["signatureCount"], 3);

        // Full RPC JSON with envelope & rewards
        let rpc: serde_json::Value =
            serde_json::from_slice(&render::render_rpc_json(&block, true, true).unwrap()).unwrap();
        assert_eq!(rpc["jsonrpc"], "2.0");
        assert_eq!(rpc["id"], 1);
        assert_eq!(rpc["result"]["parentSlot"], 474_999_999);
        assert_eq!(rpc["result"]["transactions"].as_array().unwrap().len(), 3);
        assert_eq!(rpc["result"]["transactions"][0]["version"], "legacy");
        assert_eq!(rpc["result"]["transactions"][1]["version"], 0);
        assert_eq!(rpc["result"]["transactions"][2]["version"], 1);
        assert_eq!(rpc["result"]["transactions"][0]["transaction"][1], "base64");
        assert_eq!(
            rpc["result"]["transactions"][1]["meta"]["err"]["InstructionError"][1]["Custom"],
            42
        );
        assert_eq!(
            rpc["result"]["transactions"][1]["meta"]["preTokenBalances"][0]["uiTokenAmount"]["uiAmountString"],
            "0.1"
        );

        // Lazy single-tx decoded JSON
        let tx0: serde_json::Value =
            serde_json::from_slice(&render::render_tx_json(&block, 0, true, false).unwrap())
                .unwrap();
        assert_eq!(tx0["version"], "legacy");
        assert_eq!(
            tx0["transaction"]["message"]["accountKeys"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        // In-WASM filter: inner instruction program (`loaded_r` = [6u8; 32])
        let mut loaded_r_b58 = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
        let n = five8::encode_32(&[6u8; 32], &mut loaded_r_b58) as usize;
        let loaded_r_str = std::str::from_utf8(&loaded_r_b58[..n]).unwrap().to_string();
        let filtered: serde_json::Value = serde_json::from_slice(
            &render::filter_txs_json(
                &block,
                &FilterOptions {
                    programs: vec![loaded_r_str],
                    include_meta: true,
                    encoding: Some("json".to_string()),
                    ..Default::default()
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(filtered.as_array().unwrap().len(), 1);
        assert_eq!(filtered[0]["index"], 1);

        // Filter successfulOnly excludes tx 1 (has InstructionError)
        let ok_txs: serde_json::Value = serde_json::from_slice(
            &render::filter_txs_json(
                &block,
                &FilterOptions {
                    successful_only: true,
                    ..Default::default()
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(ok_txs.as_array().unwrap().len(), 2);
        assert_eq!(ok_txs[0]["index"], 0);
        assert_eq!(ok_txs[1]["index"], 2);
    }

    #[test]
    fn roundtrip_v3_tx_bundle_resolve_info_json_and_base64() {
        let (hot, access) = synthetic_block();
        let block = OpenedBlock::from_raw(475_000_000, hot, &access).unwrap();
        let row = &block.tx_rows[1]; // V0 tx with ALT + token balance + error
        let msg_slice = &block.message_bytes
            [row.message_offset as usize..(row.message_offset + row.message_len) as usize];
        let meta_slice = &block.metadata_bytes
            [row.metadata_offset as usize..(row.metadata_offset + row.metadata_len) as usize];

        struct FixtureLookup<'a>(&'a ArchiveV2BlockAccessBlob);
        impl blockzilla_archive_v2::V3TxResolveLookup for FixtureLookup<'_> {
            fn resolve_pubkey(&mut self, pk: CompactPubkey) -> Result<[u8; 32], String> {
                match pk {
                    CompactPubkey::Raw(b) => Ok(b),
                    CompactPubkey::Id(id) => self
                        .0
                        .pubkeys
                        .binary_search_by_key(&id, |e| e.id)
                        .map(|i| self.0.pubkeys[i].pubkey)
                        .map_err(|_| format!("missing pk {id}")),
                }
            }
            fn resolve_recent_blockhash_id(&mut self, id: i32) -> Result<[u8; 32], String> {
                self.0
                    .blockhashes
                    .binary_search_by_key(&id, |e| e.id)
                    .map(|i| self.0.blockhashes[i].blockhash)
                    .map_err(|_| format!("missing bh {id}"))
            }
            fn resolve_vote_hash_block_id(
                &self,
                _block_id: u32,
                _is_block_id_hash: bool,
                _collect: bool,
            ) -> Result<[u8; 32], String> {
                Err("unexpected vote hash".into())
            }
        }

        let mut lookup = FixtureLookup(&block.access);
        let v3_tx_wire = blockzilla_archive_v2::build_v3_tx_bundle_from_current_slices(
            475_000_000,
            Some(1_760_000_000),
            1,
            1,
            &[0x22u8; 64],
            msg_slice,
            Some(meta_slice),
            Some(&mut lookup),
        )
        .expect("build BZV3TX01");

        // Compare rendered JSON and Base64 directly against `render_tx_json` on the full block!
        let from_v3_json: serde_json::Value = serde_json::from_slice(
            &render::render_v3_tx_bundle_json(&v3_tx_wire, true, true).unwrap(),
        )
        .unwrap();
        let from_block_json: serde_json::Value =
            serde_json::from_slice(&render::render_tx_json(&block, 1, true, true).unwrap())
                .unwrap();
        assert_eq!(from_v3_json["slot"], 475_000_000);
        assert_eq!(from_v3_json["blockTime"], 1_760_000_000);
        assert_eq!(from_v3_json["transaction"], from_block_json["transaction"]);
        assert_eq!(from_v3_json["meta"], from_block_json["meta"]);
        assert_eq!(from_v3_json["version"], from_block_json["version"]);

        let from_v3_b64: serde_json::Value = serde_json::from_slice(
            &render::render_v3_tx_bundle_json(&v3_tx_wire, false, true).unwrap(),
        )
        .unwrap();
        let from_block_b64: serde_json::Value =
            serde_json::from_slice(&render::render_tx_json(&block, 1, false, true).unwrap())
                .unwrap();
        assert_eq!(from_v3_b64["transaction"], from_block_b64["transaction"]);
        assert_eq!(from_v3_b64["meta"], from_block_b64["meta"]);
    }

    #[test]
    fn roundtrip_bzv3frm2_bzv3rsv2_full_no_votes_inspect_and_two_stage_filter() {
        use blockzilla_archive_v2::{
            ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE, V3_BLOCK_RESOLVE_V2_FLAG_HAS_REWARD_PUBKEYS,
            V3_BLOCK_RESOLVE_V2_FLAG_HAS_VOTE_PUBKEYS, V3_STORED_FRAMES_V2_FLAG_HAS_VOTE_LANE,
            V3EncodeOptions, V3StoredFramesV2Header, V6EncodeScratch,
            encode_v3_block_resolve_info_v2_from_slices, encode_v3_stored_frames_v2_header,
            encode_v6_frames_from_hot_block_into_scratch, split_sigs_by_vote_bitmap,
        };
        let (hot_bytes, access_bytes) = synthetic_block();
        let mut hot: ArchiveV2HotBlockBlob =
            wincode::config::deserialize(&hot_bytes, historical_source_wincode_leb128_config())
                .unwrap();
        let access: ArchiveV2BlockAccessBlob =
            wincode::config::deserialize(&access_bytes, historical_source_wincode_leb128_config())
                .unwrap();
        // Add a simple consensus Vote tx (legacy, 1 sig, 1 ix, VOTE_PROGRAM_ID, TowerSync tag 14)
        // at tx_index 3 so the block has BOTH Main Lane (3 txs) AND Vote Lane (1 tx)!
        let vote_prog_id = 7u32;
        let vote_acct_id = 8u32;
        let mut vote_ix_data = Vec::new();
        vote_ix_data.extend_from_slice(&14u32.to_le_bytes()); // TowerSync discriminant
        vote_ix_data.extend_from_slice(&[0u8; 8]);
        let vote_msg = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![
                CompactPubkey::Id(vote_acct_id),
                CompactPubkey::Id(vote_prog_id),
            ],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(1),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0],
                data: ArchiveV2HotInstructionData::Raw(vote_ix_data),
            }],
        });
        let vote_meta = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: vec![500_000, 1],
            post_balances: vec![495_000, 1],
            inner_instructions: Some(vec![]),
            logs: None,
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: Some(2_100),
            cost_units: None,
        };
        let enc_vmsg =
            wincode::config::serialize(&vote_msg, historical_source_wincode_leb128_config())
                .unwrap();
        let enc_vmeta =
            wincode::config::serialize(&vote_meta, historical_source_wincode_leb128_config())
                .unwrap();
        let v_msg_off = hot.message_bytes.len() as u32;
        hot.message_bytes.extend_from_slice(&enc_vmsg);
        let v_meta_off = hot.metadata_bytes.len() as u32;
        hot.metadata_bytes.extend_from_slice(&enc_vmeta);
        hot.tx_rows.push(ArchiveV2HotTxRow {
            tx_index: 3,
            flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA,
            message_offset: v_msg_off,
            message_len: enc_vmsg.len() as u32,
            metadata_offset: v_meta_off,
            metadata_len: enc_vmeta.len() as u32,
            signature_count: 1,
            reserved: [0; 3],
        });
        hot.tx_count = 4;

        let mut all_pks = access.pubkeys.clone();
        all_pks.push(ArchiveV2BlockAccessPubkey {
            id: vote_prog_id,
            pubkey: blockzilla_primitives::VOTE_PROGRAM_ID,
        });
        all_pks.push(ArchiveV2BlockAccessPubkey {
            id: vote_acct_id,
            pubkey: [0x88; 32],
        });
        all_pks.sort_unstable_by_key(|p| p.id);
        let lookup_pk = |pk: CompactPubkey| -> Result<[u8; 32], String> {
            match pk {
                CompactPubkey::Raw(k) => Ok(k),
                CompactPubkey::Id(id) => all_pks
                    .binary_search_by_key(&id, |e| e.id)
                    .map(|i| all_pks[i].pubkey)
                    .map_err(|_| format!("missing pk {id}")),
            }
        };

        let mut enc_scratch = V6EncodeScratch::default();
        let summary = encode_v6_frames_from_hot_block_into_scratch(
            &hot,
            V3EncodeOptions {
                key_source: Some(V3KeySource::Resolver(&lookup_pk)),
                ..Default::default()
            },
            &mut enc_scratch,
        )
        .unwrap();
        assert_eq!(summary.main_tx_count, 3);
        assert_eq!(summary.vote_tx_count, 1);

        let f0_dec = decode_v6_frame0(&enc_scratch.frame0_bytes, Some(475_000_000)).unwrap();
        let all_sigs = [
            vec![0x11u8; 64],
            vec![0x22u8; 64],
            vec![0x33u8; 64],
            vec![0x44u8; 64],
        ]
        .concat();
        let mut main_sigs = Vec::new();
        let mut vote_sigs = Vec::new();
        split_sigs_by_vote_bitmap(&all_sigs, &f0_dec, &mut main_sigs, &mut vote_sigs).unwrap();

        let zstd_raw_frame = |payload: &[u8]| -> Vec<u8> {
            if payload.is_empty() {
                return Vec::new();
            }
            assert!(payload.len() <= 65535);
            let mut out = Vec::with_capacity(4 + 1 + 4 + 3 + payload.len());
            out.extend_from_slice(&0xFD2F_B528u32.to_le_bytes());
            out.push(0xA0); // FCS_Field_Size=2 (4-byte exact FCS) | Single_Segment=1
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            let bh = 1u32 | ((payload.len() as u32) << 3); // Last_Block=1, Raw, Block_Size=len
            out.extend_from_slice(&bh.to_le_bytes()[..3]);
            out.extend_from_slice(payload);
            out
        };

        let f0_z = zstd_raw_frame(&enc_scratch.frame0_bytes);
        let f1a_z = zstd_raw_frame(&enc_scratch.frame1a_bytes);
        let f2_z = zstd_raw_frame(&enc_scratch.frame2_bytes);
        let f1b_z = zstd_raw_frame(&enc_scratch.frame1b_bytes);
        let f3_z = zstd_raw_frame(&enc_scratch.frame3_bytes);
        let c_z = zstd_raw_frame(&enc_scratch.frame_c_bytes);

        let hdr = V3StoredFramesV2Header {
            slot: 475_000_000,
            parent_slot: 474_999_999,
            block_time: Some(1_760_000_000),
            block_height: Some(450_000_000),
            f0_len: f0_z.len() as u32,
            f1a_len: f1a_z.len() as u32,
            f2_len: f2_z.len() as u32,
            f1b_len: f1b_z.len() as u32,
            f3_len: f3_z.len() as u32,
            c_zstd_len: c_z.len() as u32,
            rewards_kind: ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE,
            flags: V3_STORED_FRAMES_V2_FLAG_HAS_VOTE_LANE,
        };
        let mut frm2 = encode_v3_stored_frames_v2_header(&hdr).unwrap().to_vec();
        for s in [&f0_z, &f1a_z, &f2_z, &f1b_z, &f3_z, &c_z] {
            frm2.extend_from_slice(s);
        }

        let mut flat_pks = Vec::new();
        for &id in f0_dec
            .main_pubkey_ids
            .iter()
            .chain(f0_dec.vote_only_pubkey_ids.iter())
            .chain(f0_dec.reward_only_pubkey_ids.iter())
        {
            flat_pks.push(lookup_pk(CompactPubkey::Id(id)).unwrap());
        }
        let flat_bhs =
            blockzilla_archive_v2::flatten_blockhashes_for_frame0_v6(&f0_dec, &access.blockhashes)
                .unwrap();
        let rsv2 = encode_v3_block_resolve_info_v2_from_slices(
            V3_BLOCK_RESOLVE_V2_FLAG_HAS_VOTE_PUBKEYS | V3_BLOCK_RESOLVE_V2_FLAG_HAS_REWARD_PUBKEYS,
            access.blockhash,
            access.previous_blockhash,
            &flat_pks,
            &flat_bhs,
            &[],
            &main_sigs,
            &vote_sigs,
        )
        .unwrap();

        // 1. Full open (Main + Vote lanes -> 4 txs) — BOTH compressed (ruzstd) AND pre-decompressed (node:zlib)!
        let mut opened_full =
            open_v6_stored_frames(475_000_000, &frm2, true, true, true, true, false, &rsv2)
                .unwrap();
        assert_eq!(opened_full.tx_count, 4);
        assert!(opened_full.v6_direct.is_some());

        let hdr_raw = V3StoredFramesV2Header {
            slot: 475_000_000,
            parent_slot: 474_999_999,
            block_time: Some(1_760_000_000),
            block_height: Some(450_000_000),
            f0_len: enc_scratch.frame0_bytes.len() as u32,
            f1a_len: enc_scratch.frame1a_bytes.len() as u32,
            f2_len: enc_scratch.frame2_bytes.len() as u32,
            f1b_len: enc_scratch.frame1b_bytes.len() as u32,
            f3_len: enc_scratch.frame3_bytes.len() as u32,
            c_zstd_len: enc_scratch.frame_c_bytes.len() as u32,
            rewards_kind: ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE,
            flags: V3_STORED_FRAMES_V2_FLAG_HAS_VOTE_LANE,
        };
        let mut frm2_raw = encode_v3_stored_frames_v2_header(&hdr_raw)
            .unwrap()
            .to_vec();
        for s in [
            &enc_scratch.frame0_bytes,
            &enc_scratch.frame1a_bytes,
            &enc_scratch.frame2_bytes,
            &enc_scratch.frame1b_bytes,
            &enc_scratch.frame3_bytes,
            &enc_scratch.frame_c_bytes,
        ] {
            frm2_raw.extend_from_slice(s);
        }
        let opened_full_raw = open_v6_stored_frames(
            475_000_000,
            &frm2_raw,
            false,
            true,
            true,
            true,
            false,
            &rsv2,
        )
        .unwrap();
        let direct_json = render::render_rpc_json(&opened_full, true, true).unwrap();
        assert_eq!(
            direct_json,
            render::render_rpc_json(&opened_full_raw, true, true).unwrap()
        );
        // Verify byte-for-byte parity between direct V6DirectCursor and lazy ensure_materialized()!
        opened_full.ensure_materialized().unwrap();
        assert_eq!(opened_full.tx_rows.len(), 4);
        assert_eq!(
            direct_json,
            render::render_rpc_json(&opened_full, true, true).unwrap()
        );

        // 2. `votes=false` open (Main Lane only -> 3 txs, 0 vote txs!)
        let mut opened_nv =
            open_v6_stored_frames(475_000_000, &frm2, true, true, true, false, false, &rsv2)
                .unwrap();
        assert_eq!(opened_nv.tx_count, 3);
        let nv_direct = render::render_rpc_json(&opened_nv, true, true).unwrap();
        opened_nv.ensure_materialized().unwrap();
        assert_eq!(opened_nv.tx_rows.len(), 3);
        assert_eq!(
            nv_direct,
            render::render_rpc_json(&opened_nv, true, true).unwrap()
        );

        // 2b. `?rewards=false` (`!has_reward_pubkeys`) opens cleanly even with `discard_rewards=false`.
        let rsv2_no_rew = encode_v3_block_resolve_info_v2_from_slices(
            V3_BLOCK_RESOLVE_V2_FLAG_HAS_VOTE_PUBKEYS,
            access.blockhash,
            access.previous_blockhash,
            &flat_pks,
            &flat_bhs,
            &[],
            &main_sigs,
            &vote_sigs,
        )
        .unwrap();
        let opened_no_rew = open_v6_stored_frames(
            475_000_000,
            &frm2,
            true,
            true,
            true,
            true,
            false,
            &rsv2_no_rew,
        )
        .unwrap();
        assert_eq!(opened_no_rew.tx_count, 4);
        assert!(opened_no_rew.header.rewards.is_none());

        // 2c. `StateOnly` partial bundle works with `find_v6_matching_txs_json` (both zstd & raw)
        let hdr_state = V3StoredFramesV2Header {
            slot: 475_000_000,
            parent_slot: 474_999_999,
            block_time: Some(1_760_000_000),
            block_height: Some(450_000_000),
            f0_len: f0_z.len() as u32,
            f1a_len: f1a_z.len() as u32,
            f2_len: f2_z.len() as u32,
            f1b_len: 0,
            f3_len: 0,
            c_zstd_len: 0,
            rewards_kind: ARCHIVE_V3_SLOT_OFFSETS_REWARDS_NONE,
            flags: V3_STORED_FRAMES_V2_FLAG_HAS_VOTE_LANE
                | blockzilla_archive_v2::V3_STORED_FRAMES_V2_FLAG_PARTIAL_STATE_ONLY,
        };
        let mut frm2_state = encode_v3_stored_frames_v2_header(&hdr_state)
            .unwrap()
            .to_vec();
        for s in [&f0_z, &f1a_z, &f2_z] {
            frm2_state.extend_from_slice(s);
        }
        assert!(
            open_v6_stored_frames(
                475_000_000,
                &frm2_state,
                true,
                true,
                true,
                true,
                false,
                &rsv2
            )
            .is_err()
        );

        // 3. `bz_v3_match_frame0` on `BZV3FRM2` + `BZV3RSV2`
        let mut b58_buf = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
        let n_v = five8::encode_32(&[0x88; 32], &mut b58_buf) as usize;
        let vote_acct_b58 = std::str::from_utf8(&b58_buf[..n_v]).unwrap().to_string();
        let n_m = five8::encode_32(&[5u8; 32], &mut b58_buf) as usize;
        let loaded_w_b58 = std::str::from_utf8(&b58_buf[..n_m]).unwrap().to_string();
        let opts_hit = format!("{{\"accounts\":[\"{loaded_w_b58}\"]}}");
        assert_eq!(
            bz_v3_match_frame0(
                frm2.as_ptr(),
                frm2.len(),
                1,
                rsv2.as_ptr(),
                rsv2.len(),
                opts_hit.as_ptr(),
                opts_hit.len(),
            ),
            1
        );

        // 4. Two-stage `find_v6_matching_txs_json` finds loaded writable key `[5; 32]` ONLY in tx 1
        //    and vote key `[0x88; 32]` ONLY in tx 3 (or [] when includeVotes=false)!
        let find_w = format!("{{\"account\":\"{loaded_w_b58}\",\"includeVotes\":true}}");
        let bytes_w = find_v6_matching_txs_json(&frm2, 1, &rsv2, find_w.as_bytes()).unwrap();
        let res_json: serde_json::Value = serde_json::from_slice(&bytes_w).unwrap();
        assert_eq!(res_json["matched"], true);
        assert_eq!(res_json["txIndices"], serde_json::json!([1]));

        let bytes_w_state =
            find_v6_matching_txs_json(&frm2_state, 1, &rsv2, find_w.as_bytes()).unwrap();
        assert_eq!(bytes_w_state, bytes_w);
        let bytes_w_raw =
            find_v6_matching_txs_json(&frm2_raw, 0, &rsv2, find_w.as_bytes()).unwrap();
        assert_eq!(bytes_w_raw, bytes_w);

        let find_v = format!("{{\"account\":\"{vote_acct_b58}\",\"includeVotes\":true}}");
        let bytes_v = find_v6_matching_txs_json(&frm2, 1, &rsv2, find_v.as_bytes()).unwrap();
        let res_v: serde_json::Value = serde_json::from_slice(&bytes_v).unwrap();
        assert_eq!(res_v["matched"], true);
        assert_eq!(res_v["txIndices"], serde_json::json!([3]));

        let find_v_nv = format!("{{\"account\":\"{vote_acct_b58}\",\"includeVotes\":false}}");
        let bytes_v_nv = find_v6_matching_txs_json(&frm2, 1, &rsv2, find_v_nv.as_bytes()).unwrap();
        let res_v_nv: serde_json::Value = serde_json::from_slice(&bytes_v_nv).unwrap();
        assert_eq!(res_v_nv["matched"], false);
        assert_eq!(res_v_nv["txIndices"], serde_json::json!([]));
    }
}
