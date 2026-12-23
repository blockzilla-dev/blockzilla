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

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::Read;

use blockzilla_archive_v2::{
    ARCHIVE_V3_REWARD_COUNT_DEFERRED, ArchiveV2BlockAccessBlob, ArchiveV3Frame0Header,
    V3_STORED_FRAMES_HEADER_LEN, V3DecodeScratch, V3KeySource,
    decode_v3_block_resolve_info_borrowed, decode_v3_concat_uncompressed_with_scratch,
    decode_v3_frame0, decode_v3_frame0_prefix, decode_v3_frame0_with_context,
    decode_v3_frames_to_hot_block_with_keys_and_scratch, decode_v3_stored_frames_header,
    decode_v3_stored_frames_header_ex, is_v3_block_resolve_info, is_v3_frame0, is_v3_stored_frames,
};
use blockzilla_primitives::{CompactPubkey, historical_source_wincode_leb128_config};
use render::{FilterOptions, OpenedBlock};
use serde::Deserialize;

const MAX_DECODED_BLOCK_BYTES: usize = 96 * 1024 * 1024;
const MAX_RETAINED_ZSTD_BLOCK_BYTES: usize = 2 * 1024 * 1024;

thread_local! {
    static REUSABLE_ZSTD_DECODER: RefCell<Option<ruzstd::decoding::FrameDecoder>> =
        const { RefCell::new(None) };
    static REUSABLE_V3_SCRATCH: RefCell<Option<V3DecodeScratch>> = const { RefCell::new(None) };
    static LAST_ERROR: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static NEXT_HANDLE: RefCell<u32> = const { RefCell::new(1) };
    static OPEN_BLOCKS: RefCell<BTreeMap<u32, OpenedBlock>> = const { RefCell::new(BTreeMap::new()) };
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

    let block_res = if is_v3_stored_frames(hot_slice) {
        open_v3_stored_frames(
            expected_slot,
            hot_slice,
            include_state,
            include_trace,
            access_raw,
        )
    } else if (flags & 1) != 0 {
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
    include_state: bool,
    include_trace: bool,
    access_raw: &[u8],
) -> Result<OpenedBlock, String> {
    let (ctx, [f0_zlen, f1_zlen, f2_zlen, f3_zlen]) = decode_v3_stored_frames_header(hot_slice)?;
    let frames = &hot_slice[V3_STORED_FRAMES_HEADER_LEN..];
    let o1 = f0_zlen as usize;
    let o2 = o1 + f1_zlen as usize;
    let o3 = o2 + f2_zlen as usize;
    let end = o3 + f3_zlen as usize;
    let (f0_raw, f0_consumed) = decode_one_zstd_frame_reusable(&frames[..o1])?;
    if f0_consumed != o1 {
        return Err("BZV3FRM1 Frame 0 zstd length mismatch".into());
    }
    let f0 = decode_v3_frame0_with_context(&f0_raw, Some(ctx))?;
    let f1_raw = decode_v3_frame1_reusable(&f0, &frames[o1..o2])?;
    let f2_raw = if include_state {
        Some(decode_one_zstd_frame_reusable(&frames[o2..o3])?.0)
    } else {
        None
    };
    let f3_raw = if include_trace {
        Some(decode_one_zstd_frame_reusable(&frames[o3..end])?.0)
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
        let map = map.borrow();
        let Some(block) = map.get(&handle) else {
            set_error("invalid block handle");
            return 0;
        };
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
        let map = map.borrow();
        let Some(block) = map.get(&handle) else {
            set_error("invalid block handle");
            return 0;
        };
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
}
