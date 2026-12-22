//! Zero-AST JSON byte writer supporting both single-buffer and bounded-chunk streaming modes,
//! with a request-local 256-slot Base58 pubkey quote cache.

use crate::{base58, fast_base64};
use serde::Serialize;
use std::io::Write;

/// Default flush threshold for streamed JSON responses (`getBlock` over Worker or Axum).
pub const JSON_STREAM_CHUNK_BYTES: usize = 128 * 1024;
/// Extra headroom reserved above `chunk_threshold` so writing the current record rarely reallocates.
pub const JSON_STREAM_CHUNK_HEADROOM: usize = 16 * 1024;

#[derive(Clone, Copy)]
struct EncodedJsonKey {
    key: [u8; 32],
    quoted: [u8; five8::BASE58_ENCODED_32_MAX_LEN + 2],
    len: u8,
}

const ENCODED_JSON_KEYS: usize = 256;
const EMPTY_ENCODED_JSON_KEY: EncodedJsonKey = EncodedJsonKey {
    key: [0; 32],
    quoted: [0; five8::BASE58_ENCODED_32_MAX_LEN + 2],
    len: 0,
};

/// 256-byte L1 lookup table: non-zero iff byte requires JSON string escaping (`< 0x20`, `"`, `\`).
const JSON_ESCAPE_LUT: [u8; 256] = {
    let mut lut = [0u8; 256];
    let mut i = 0usize;
    while i < 0x20 {
        lut[i] = 1;
        i += 1;
    }
    lut[b'"' as usize] = 1;
    lut[b'\\' as usize] = 1;
    lut
};

/// 1 KiB L1 lookup table for branchless `u8` ASCII formatting (`[digits; 3], len`).
const U8_DEC_LUT: [([u8; 3], u8); 256] = {
    let mut lut = [([0u8; 3], 0u8); 256];
    let mut i = 0usize;
    while i < 256 {
        if i >= 100 {
            lut[i] = (
                [
                    b'0' + (i / 100) as u8,
                    b'0' + ((i / 10) % 10) as u8,
                    b'0' + (i % 10) as u8,
                ],
                3,
            );
        } else if i >= 10 {
            lut[i] = ([b'0' + (i / 10) as u8, b'0' + (i % 10) as u8, 0], 2);
        } else {
            lut[i] = ([b'0' + i as u8, 0, 0], 1);
        }
        i += 1;
    }
    lut
};

/// High-throughput JSON byte builder with an optional streaming chunk threshold and lazy
/// 256-entry direct-mapped Base58 pubkey quote cache.
pub struct JsonByteWriter {
    buf: Vec<u8>,
    total_len: usize,
    max_capacity: usize,
    chunk_threshold: usize,
    streaming: bool,
    use_key_cache: bool,
    // One bounded request-local table; allocated lazily on first `base58_32` write when enabled.
    encoded_keys: Vec<EncodedJsonKey>,
}

/// SIMD-accelerated scan returning the byte offset of the first byte in `bytes` that requires
/// JSON escaping (`< 0x20`, `"` or `\`), or `bytes.len()` if the entire slice is clean.
/// Uses 16B WASM `simd128`, 32B x86_64 `AVX2`, or 16B AArch64 `NEON` fast paths.
#[inline]
fn find_next_json_escape(bytes: &[u8]) -> usize {
    let len = bytes.len();
    let mut i = 0usize;

    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    {
        use core::arch::wasm32::{
            u8x16_bitmask, u8x16_eq, u8x16_lt, u8x16_splat, v128, v128_load, v128_or,
        };
        let ctrl = u8x16_splat(0x20);
        let quote = u8x16_splat(b'"');
        let slash = u8x16_splat(b'\\');
        let ptr = bytes.as_ptr();
        while i + 16 <= len {
            // SAFETY: `i + 16 <= bytes.len()`; WASM `v128_load` supports unaligned loads.
            let v = unsafe { v128_load(ptr.add(i).cast::<v128>()) };
            let needs = v128_or(
                v128_or(u8x16_lt(v, ctrl), u8x16_eq(v, quote)),
                u8x16_eq(v, slash),
            );
            let mask = u8x16_bitmask(needs);
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 16;
        }
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        use core::arch::x86_64::{
            __m256i, _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_min_epu8, _mm256_movemask_epi8,
            _mm256_or_si256, _mm256_set1_epi8,
        };
        // SAFETY: `avx2` target feature is statically enabled via `cfg`.
        unsafe {
            let ctrl_max = _mm256_set1_epi8(0x1f);
            let quote = _mm256_set1_epi8(b'"' as i8);
            let slash = _mm256_set1_epi8(b'\\' as i8);
            let ptr = bytes.as_ptr();
            while i + 32 <= len {
                let v = _mm256_loadu_si256(ptr.add(i).cast::<__m256i>());
                // Unsigned `v <= 0x1f` iff `min_epu8(v, 0x1f) == v`.
                let lt_ctrl = _mm256_cmpeq_epi8(_mm256_min_epu8(v, ctrl_max), v);
                let eq_quote = _mm256_cmpeq_epi8(v, quote);
                let eq_slash = _mm256_cmpeq_epi8(v, slash);
                let needs = _mm256_or_si256(_mm256_or_si256(lt_ctrl, eq_quote), eq_slash);
                let mask = _mm256_movemask_epi8(needs) as u32;
                if mask != 0 {
                    return i + mask.trailing_zeros() as usize;
                }
                i += 32;
            }
        }
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::{vceqq_u8, vcltq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8};
        // SAFETY: NEON is mandatory on AArch64; `i + 16 <= len`.
        unsafe {
            let ctrl = vdupq_n_u8(0x20);
            let quote = vdupq_n_u8(b'"');
            let slash = vdupq_n_u8(b'\\');
            let ptr = bytes.as_ptr();
            while i + 16 <= len {
                let v = vld1q_u8(ptr.add(i));
                let needs = vorrq_u8(
                    vorrq_u8(vcltq_u8(v, ctrl), vceqq_u8(v, quote)),
                    vceqq_u8(v, slash),
                );
                if vmaxvq_u8(needs) != 0 {
                    break;
                }
                i += 16;
            }
        }
    }

    while i < len {
        if JSON_ESCAPE_LUT[bytes[i] as usize] != 0 {
            return i;
        }
        i += 1;
    }
    len
}

impl JsonByteWriter {
    /// Create a buffered writer that accumulates into a single `Vec<u8>`, with the 256-slot
    /// Base58 pubkey cache enabled (ideal for full blocks and multi-tx batches).
    #[inline]
    pub fn with_capacity(capacity: usize) -> Self {
        let buf = Vec::with_capacity(capacity);
        let max_capacity = buf.capacity();
        Self {
            buf,
            total_len: 0,
            max_capacity,
            chunk_threshold: usize::MAX,
            streaming: false,
            use_key_cache: true,
            encoded_keys: Vec::new(),
        }
    }

    /// Create a buffered writer WITHOUT the 20.48 KiB 256-slot Base58 pubkey table
    /// (ideal for single-transaction, header, or signature-only responses).
    #[inline]
    pub fn with_capacity_unindexed(capacity: usize) -> Self {
        let buf = Vec::with_capacity(capacity);
        let max_capacity = buf.capacity();
        Self {
            buf,
            total_len: 0,
            max_capacity,
            chunk_threshold: usize::MAX,
            streaming: false,
            use_key_cache: false,
            encoded_keys: Vec::new(),
        }
    }

    /// Create a chunked streaming writer that targets `threshold`-byte chunks (min 1 KiB).
    /// Callers flush at record boundaries via [`Self::should_flush`] + [`Self::take_chunk`],
    /// and drain the remainder with [`Self::take_final_chunk`].
    #[inline]
    pub fn streaming(threshold: usize) -> Self {
        let threshold = threshold.max(1024);
        let initial_cap = threshold.saturating_add(JSON_STREAM_CHUNK_HEADROOM);
        let buf = Vec::with_capacity(initial_cap);
        let max_capacity = buf.capacity();
        Self {
            buf,
            total_len: 0,
            max_capacity,
            chunk_threshold: threshold,
            streaming: true,
            use_key_cache: true,
            encoded_keys: Vec::new(),
        }
    }

    /// Consume the writer and return the accumulated buffer (buffered mode) or remaining bytes.
    #[inline]
    pub fn into_inner(self) -> Vec<u8> {
        self.buf
    }

    /// Reset the pending buffer while retaining allocated capacity and the Base58 pubkey cache.
    #[inline]
    pub fn clear_buffer(&mut self) {
        self.buf.clear();
        self.total_len = 0;
    }

    /// Borrow currently buffered bytes (buffered mode or current unflushed chunk).
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.as_slice()
    }

    /// Total bytes emitted across all chunks (plus current pending buffer).
    #[inline]
    pub fn len(&self) -> usize {
        self.total_len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    /// Number of unflushed bytes currently held in the active buffer.
    #[inline]
    pub fn pending_bytes(&self) -> usize {
        self.buf.len()
    }

    /// Peak buffer capacity observed across the lifetime of this writer.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.max_capacity.max(self.buf.capacity())
    }

    /// Number of allocated slots in the lazy Base58 pubkey quote cache (`0` until first hit).
    #[inline]
    pub fn key_cache_entries(&self) -> usize {
        self.encoded_keys.len()
    }

    /// Byte footprint of one key-cache slot (for bounded-memory unit tests).
    #[inline]
    pub const fn key_cache_entry_bytes() -> usize {
        std::mem::size_of::<EncodedJsonKey>()
    }

    #[inline]
    pub fn is_streaming(&self) -> bool {
        self.streaming
    }

    /// Returns `true` when in streaming mode and the pending chunk reached the flush threshold.
    #[inline]
    pub fn should_flush(&self) -> bool {
        self.streaming && self.buf.len() >= self.chunk_threshold
    }

    /// Take the current pending chunk and immediately pre-allocate a fresh chunk buffer
    /// for subsequent streaming writes. Returns `None` if nothing is pending.
    #[inline]
    pub fn take_chunk(&mut self) -> Option<Vec<u8>> {
        if self.buf.is_empty() {
            return None;
        }
        let next_cap = if self.streaming {
            self.chunk_threshold
                .saturating_add(JSON_STREAM_CHUNK_HEADROOM)
        } else {
            0
        };
        let chunk = std::mem::replace(&mut self.buf, Vec::with_capacity(next_cap));
        self.max_capacity = self
            .max_capacity
            .max(chunk.capacity())
            .max(self.buf.capacity());
        Some(chunk)
    }

    /// Drain the final pending chunk without allocating a replacement chunk buffer.
    #[inline]
    pub fn take_final_chunk(&mut self) -> Option<Vec<u8>> {
        if self.buf.is_empty() {
            return None;
        }
        let chunk = std::mem::take(&mut self.buf);
        self.max_capacity = self.max_capacity.max(chunk.capacity());
        Some(chunk)
    }

    /// Snapshot current buffer cursor for local rollback (within the current unflushed chunk).
    #[inline]
    pub fn mark(&self) -> (usize, usize) {
        (self.buf.len(), self.total_len)
    }

    /// Roll back writes made since [`Self::mark`] within the current unflushed chunk.
    #[inline]
    pub fn rollback(&mut self, (buf_len, total_len): (usize, usize)) {
        self.buf.truncate(buf_len);
        self.total_len = total_len;
    }

    #[inline(always)]
    pub fn raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
        self.total_len = self.total_len.saturating_add(bytes.len());
    }

    #[inline(always)]
    pub fn with_buf(&mut self, f: impl FnOnce(&mut Vec<u8>)) {
        let before = self.buf.len();
        f(&mut self.buf);
        let added = self.buf.len().saturating_sub(before);
        self.total_len = self.total_len.saturating_add(added);
    }

    #[inline]
    pub fn write_json_escaped_inner(&mut self, value: &str) {
        let bytes = value.as_bytes();
        let mut start = 0usize;
        while start < bytes.len() {
            let rel = find_next_json_escape(&bytes[start..]);
            let i = start + rel;
            if rel > 0 {
                self.raw(&bytes[start..i]);
            }
            if i == bytes.len() {
                break;
            }
            match bytes[i] {
                b'"' => self.raw(b"\\\""),
                b'\\' => self.raw(b"\\\\"),
                0x08 => self.raw(b"\\b"),
                0x0c => self.raw(b"\\f"),
                b'\n' => self.raw(b"\\n"),
                b'\r' => self.raw(b"\\r"),
                b'\t' => self.raw(b"\\t"),
                other => {
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    let esc = [
                        b'\\',
                        b'u',
                        b'0',
                        b'0',
                        HEX[(other >> 4) as usize],
                        HEX[(other & 0x0f) as usize],
                    ];
                    self.raw(&esc);
                }
            }
            start = i + 1;
        }
    }

    #[inline]
    pub fn fast_json_str(&mut self, value: &str) {
        self.raw(b"\"");
        self.write_json_escaped_inner(value);
        self.raw(b"\"");
    }

    #[inline]
    pub fn hex_u32(&mut self, mut value: u32) {
        if value == 0 {
            self.raw(b"0");
            return;
        }
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut buf = [0u8; 8];
        let mut pos = 8usize;
        while value != 0 {
            pos -= 1;
            buf[pos] = HEX[(value & 0x0f) as usize];
            value >>= 4;
        }
        self.raw(&buf[pos..]);
    }

    #[inline]
    pub fn base64_bytes(&mut self, input: &[u8]) -> Result<(), String> {
        let written = fast_base64::encode_into_vec(input, &mut self.buf)?;
        self.total_len = self.total_len.saturating_add(written);
        Ok(())
    }

    #[inline]
    pub fn json<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), String> {
        serde_json::to_writer(&mut *self, value).map_err(|err| err.to_string())
    }

    #[inline(always)]
    pub fn u64(&mut self, value: u64) {
        let mut buffer = itoa::Buffer::new();
        self.raw(buffer.format(value).as_bytes());
    }

    #[inline(always)]
    pub fn i64(&mut self, value: i64) {
        let mut buffer = itoa::Buffer::new();
        self.raw(buffer.format(value).as_bytes());
    }

    #[inline(always)]
    pub fn option_i64(&mut self, value: Option<i64>) {
        if let Some(value) = value {
            self.i64(value);
        } else {
            self.raw(b"null");
        }
    }

    #[inline(always)]
    pub fn option_u64(&mut self, value: Option<u64>) {
        if let Some(value) = value {
            self.u64(value);
        } else {
            self.raw(b"null");
        }
    }

    #[inline(always)]
    pub fn option_u8(&mut self, value: Option<u8>) {
        if let Some(value) = value {
            self.u64(u64::from(value));
        } else {
            self.raw(b"null");
        }
    }

    /// Write a JSON-quoted 32-byte Base58 string using the 256-slot direct-mapped cache
    /// when enabled, or directly on the stack in unindexed mode.
    #[inline]
    pub fn base58_32(&mut self, bytes: &[u8; 32]) {
        if !self.use_key_cache {
            let mut quoted = [0u8; five8::BASE58_ENCODED_32_MAX_LEN + 2];
            let slice = base58::encode_quoted_32(bytes, &mut quoted);
            self.buf.extend_from_slice(slice);
            self.total_len = self.total_len.saturating_add(slice.len());
            return;
        }
        if self.encoded_keys.is_empty() {
            self.encoded_keys
                .resize(ENCODED_JSON_KEYS, EMPTY_ENCODED_JSON_KEY);
        }
        // Public keys are uniformly distributed. A collision affects only hit rate:
        // every lookup compares all 32 bytes before reuse.
        let hash = u32::from_le_bytes(bytes[..4].try_into().expect("four bytes"))
            ^ u32::from_le_bytes(bytes[12..16].try_into().expect("four bytes"))
            ^ u32::from_le_bytes(bytes[28..].try_into().expect("four bytes"));
        let index = (hash.wrapping_mul(0x9e37_79b1) >> 24) as usize;
        let entry = &mut self.encoded_keys[index];
        if entry.len == 0 || entry.key != *bytes {
            let output: &mut [u8; five8::BASE58_ENCODED_32_MAX_LEN] = (&mut entry.quoted
                [1..five8::BASE58_ENCODED_32_MAX_LEN + 1])
                .try_into()
                .expect("fixed Base58 buffer");
            let len = five8::encode_32(bytes, output) as usize;
            entry.key = *bytes;
            entry.quoted[0] = b'"';
            entry.quoted[len + 1] = b'"';
            entry.len = (len + 2) as u8;
        }
        let quoted = &entry.quoted[..entry.len as usize];
        self.buf.extend_from_slice(quoted);
        self.total_len = self.total_len.saturating_add(quoted.len());
    }

    /// Write a JSON-quoted 64-byte Base58 signature directly via SIMD `five8`.
    #[inline]
    pub fn base58_64(&mut self, bytes: &[u8; 64]) {
        let mut quoted = [b'"'; five8::BASE58_ENCODED_64_MAX_LEN + 2];
        let output: &mut [u8; five8::BASE58_ENCODED_64_MAX_LEN] = (&mut quoted
            [1..five8::BASE58_ENCODED_64_MAX_LEN + 1])
            .try_into()
            .expect("fixed Base58 buffer");
        let len = five8::encode_64(bytes, output) as usize;
        quoted[len + 1] = b'"';
        self.raw(&quoted[..len + 2]);
    }

    /// Write JSON-quoted Base58 for arbitrary byte slices (dispatches 1..=64B through `five8`).
    #[inline]
    pub fn quoted_base58_bytes(&mut self, bytes: &[u8]) {
        let n = bytes.len();
        match n {
            0 => self.raw(b"\"\""),
            1..=31 => {
                let pad = 32 - n;
                let mut padded = [0u8; 32];
                padded[pad..].copy_from_slice(bytes);
                let mut quoted = [b'"'; five8::BASE58_ENCODED_32_MAX_LEN + 2];
                let output: &mut [u8; five8::BASE58_ENCODED_32_MAX_LEN] = (&mut quoted
                    [1..five8::BASE58_ENCODED_32_MAX_LEN + 1])
                    .try_into()
                    .expect("fixed Base58 buffer");
                let len = five8::encode_32(&padded, output) as usize;
                quoted[pad] = b'"';
                quoted[len + 1] = b'"';
                self.raw(&quoted[pad..len + 2]);
            }
            32 => self.base58_32(bytes.try_into().expect("checked 32-byte base58 input")),
            33..=63 => {
                let pad = 64 - n;
                let mut padded = [0u8; 64];
                padded[pad..].copy_from_slice(bytes);
                let mut quoted = [b'"'; five8::BASE58_ENCODED_64_MAX_LEN + 2];
                let output: &mut [u8; five8::BASE58_ENCODED_64_MAX_LEN] = (&mut quoted
                    [1..five8::BASE58_ENCODED_64_MAX_LEN + 1])
                    .try_into()
                    .expect("fixed Base58 buffer");
                let len = five8::encode_64(&padded, output) as usize;
                quoted[pad] = b'"';
                quoted[len + 1] = b'"';
                self.raw(&quoted[pad..len + 2]);
            }
            64 => self.base58_64(bytes.try_into().expect("checked 64-byte base58 input")),
            _ => {
                self.with_buf(|buf| {
                    buf.push(b'"');
                    base58::encode_into(bytes, |chunk| buf.extend_from_slice(chunk));
                    buf.push(b'"');
                });
            }
        }
    }

    #[inline]
    pub fn quoted_ui_amount(&mut self, digits: &[u8], decimals: u8) {
        self.with_buf(|buf| {
            buf.push(b'"');
            if decimals == 0 || digits == b"0" {
                buf.extend_from_slice(digits);
            } else if digits.len() > usize::from(decimals) {
                let split = digits.len() - usize::from(decimals);
                buf.extend_from_slice(&digits[..split]);
                let mut end = digits.len();
                while end > split && digits[end - 1] == b'0' {
                    end -= 1;
                }
                if end > split {
                    buf.push(b'.');
                    buf.extend_from_slice(&digits[split..end]);
                }
            } else {
                // u8 decimals cap the fractional field at 255 digits.
                let mut output = [b'0'; 257];
                output[1] = b'.';
                let start = 2 + usize::from(decimals) - digits.len();
                output[start..start + digits.len()].copy_from_slice(digits);
                let mut end = start + digits.len();
                while output[end - 1] == b'0' {
                    end -= 1;
                }
                buf.extend_from_slice(&output[..end]);
            }
            buf.push(b'"');
        });
    }

    #[inline]
    pub fn u8_array(&mut self, values: &[u8]) {
        if values.is_empty() {
            self.raw(b"[]");
            return;
        }
        // Worst-case size: '[' + N * (',' + 3 digits) + ']' = 4*N + 1 <= 4*N + 4 (for 3B fixed copy).
        let max_bytes = values.len() * 4 + 4;
        self.buf.reserve(max_bytes);
        let start = self.buf.len();
        // SAFETY: We reserved `values.len() * 4 + 4` bytes of spare capacity above `start`.
        // Each element writes at most 1 comma + 3 digits (max 4 bytes), plus '[' and ']',
        // with at least 2 bytes of trailing slack for the unconditional 3-byte LUT copy.
        let written = unsafe {
            let base = self.buf.as_mut_ptr().add(start);
            let mut ptr = base;
            *ptr = b'[';
            ptr = ptr.add(1);
            let (&first, rest) = values.split_first().unwrap_unchecked();
            let (digits, len) = *U8_DEC_LUT.get_unchecked(first as usize);
            std::ptr::copy_nonoverlapping(digits.as_ptr(), ptr, 3);
            ptr = ptr.add(len as usize);
            for &v in rest {
                *ptr = b',';
                ptr = ptr.add(1);
                let (digits, len) = *U8_DEC_LUT.get_unchecked(v as usize);
                std::ptr::copy_nonoverlapping(digits.as_ptr(), ptr, 3);
                ptr = ptr.add(len as usize);
            }
            *ptr = b']';
            ptr = ptr.add(1);
            ptr.offset_from(base) as usize
        };
        // SAFETY: `written <= max_bytes` bytes starting at `start` are now initialized.
        unsafe {
            self.buf.set_len(start + written);
        }
        self.total_len = self.total_len.saturating_add(written);
    }

    #[inline]
    pub fn u64_array(&mut self, values: &[u64]) {
        if values.is_empty() {
            self.raw(b"[]");
            return;
        }
        self.with_buf(|buf| {
            buf.reserve(values.len() * 21 + 2);
            buf.push(b'[');
            let mut it = itoa::Buffer::new();
            for (index, &value) in values.iter().enumerate() {
                if index > 0 {
                    buf.push(b',');
                }
                buf.extend_from_slice(it.format(value).as_bytes());
            }
            buf.push(b']');
        });
    }
}

impl Write for JsonByteWriter {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.raw(buf);
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u8_array_lut_matches_exact_decimal_for_all_256_values() {
        let all: Vec<u8> = (0u8..=255).collect();
        let mut w = JsonByteWriter::with_capacity_unindexed(1024);
        w.u8_array(&all);
        let expected = format!(
            "[{}]",
            all.iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        assert_eq!(w.as_bytes(), expected.as_bytes());
        assert_eq!(w.len(), expected.len());
    }

    #[test]
    fn unindexed_and_cached_base58_32_and_json_escape_are_byte_identical() {
        let mut cached = JsonByteWriter::with_capacity(256);
        let mut unindexed = JsonByteWriter::with_capacity_unindexed(256);
        for i in 0u8..32 {
            let mut key = [i.wrapping_mul(37); 32];
            key[0] = i;
            key[31] = i ^ 0x5a;
            cached.base58_32(&key);
            unindexed.base58_32(&key);
        }
        assert_eq!(cached.as_bytes(), unindexed.as_bytes());
        assert_eq!(unindexed.key_cache_entries(), 0);
        assert_eq!(cached.key_cache_entries(), ENCODED_JSON_KEYS);

        let tricky = "Program log: \"quote\" \\ slash \n\r\t\x00\x08\x0c\x1f clean";
        let mut w = JsonByteWriter::with_capacity_unindexed(128);
        w.fast_json_str(tricky);
        let expected = serde_json::to_string(tricky).unwrap();
        assert_eq!(std::str::from_utf8(w.as_bytes()).unwrap(), expected);
    }

    #[test]
    fn simd_json_escape_matches_serde_across_all_bytes_and_vector_alignments() {
        // Test every ASCII + multi-byte UTF-8 character across every lane alignment 0..=40.
        let mut special_chars: Vec<char> = (0u8..=0x7f).map(char::from).collect();
        special_chars.extend(['é', '€', '🚀', '中']);
        for pos in 0..=40 {
            for &ch in &special_chars {
                let mut s = "a".repeat(pos);
                s.push(ch);
                s.push_str(&"z".repeat(40));
                let mut w = JsonByteWriter::with_capacity_unindexed(128);
                w.fast_json_str(&s);
                let expected = serde_json::to_string(&s).unwrap();
                assert_eq!(
                    std::str::from_utf8(w.as_bytes()).unwrap(),
                    expected,
                    "mismatch at pos={pos} ch={ch:?}"
                );
            }
        }
    }
}
