//! Fast buffered JSON byte writer matching `blockzilla-get-block` byte-for-byte.

use std::io::Write;

use serde::Serialize;

use crate::{base58, fast_base64};

const ENCODED_JSON_KEYS: usize = 256;

/// Lookup table marking bytes that require JSON string escaping (`< 0x20`, `"` or `\`).
const JSON_ESCAPE_LUT: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0usize;
    while i < 0x20 {
        t[i] = 1;
        i += 1;
    }
    t[b'"' as usize] = 1;
    t[b'\\' as usize] = 1;
    t
};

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

#[derive(Clone, Copy)]
struct EncodedJsonKey {
    key: [u8; 32],
    quoted: [u8; five8::BASE58_ENCODED_32_MAX_LEN + 2],
    len: u8,
}

const EMPTY_ENCODED_JSON_KEY: EncodedJsonKey = EncodedJsonKey {
    key: [0; 32],
    quoted: [0; five8::BASE58_ENCODED_32_MAX_LEN + 2],
    len: 0,
};

pub(crate) struct JsonByteWriter {
    pub(crate) buf: Vec<u8>,
    encoded_keys: Vec<EncodedJsonKey>,
}

impl JsonByteWriter {
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
            encoded_keys: Vec::new(),
        }
    }

    pub(crate) fn into_inner(self) -> Vec<u8> {
        self.buf
    }

    #[inline(always)]
    pub(crate) fn mark(&self) -> usize {
        self.buf.len()
    }

    #[inline(always)]
    pub(crate) fn rollback(&mut self, mark: usize) {
        self.buf.truncate(mark);
    }

    #[inline(always)]
    pub(crate) fn raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    #[inline(always)]
    pub(crate) fn u64(&mut self, value: u64) {
        let mut buffer = itoa::Buffer::new();
        self.buf.extend_from_slice(buffer.format(value).as_bytes());
    }

    #[inline(always)]
    pub(crate) fn i64(&mut self, value: i64) {
        let mut buffer = itoa::Buffer::new();
        self.buf.extend_from_slice(buffer.format(value).as_bytes());
    }

    #[inline(always)]
    pub(crate) fn option_i64(&mut self, value: Option<i64>) {
        if let Some(v) = value {
            self.i64(v);
        } else {
            self.raw(b"null");
        }
    }

    #[inline(always)]
    pub(crate) fn option_u64(&mut self, value: Option<u64>) {
        if let Some(v) = value {
            self.u64(v);
        } else {
            self.raw(b"null");
        }
    }

    #[inline(always)]
    pub(crate) fn option_u8(&mut self, value: Option<u8>) {
        if let Some(v) = value {
            self.u64(u64::from(v));
        } else {
            self.raw(b"null");
        }
    }

    #[inline(always)]
    pub(crate) fn base64_bytes(&mut self, input: &[u8]) -> Result<(), String> {
        fast_base64::encode_into_vec(input, &mut self.buf)?;
        Ok(())
    }

    #[inline]
    pub(crate) fn json<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), String> {
        serde_json::to_writer(&mut *self, value).map_err(|err| err.to_string())
    }

    #[inline]
    pub(crate) fn hex_u32(&mut self, value: u32) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut tmp = [0u8; 8];
        let mut v = value;
        let mut i = 8usize;
        loop {
            i -= 1;
            tmp[i] = HEX[(v & 0xf) as usize];
            v >>= 4;
            if v == 0 {
                break;
            }
        }
        self.buf.extend_from_slice(&tmp[i..]);
    }

    #[inline]
    pub(crate) fn fast_json_str(&mut self, s: &str) {
        self.buf.push(b'"');
        self.write_json_escaped_inner(s);
        self.buf.push(b'"');
    }

    #[inline]
    pub(crate) fn write_json_escaped_inner(&mut self, s: &str) {
        let bytes = s.as_bytes();
        self.buf.reserve(bytes.len());
        let mut start = 0usize;
        while start < bytes.len() {
            let rel = find_next_json_escape(&bytes[start..]);
            let i = start + rel;
            if rel > 0 {
                self.buf.extend_from_slice(&bytes[start..i]);
            }
            if i == bytes.len() {
                break;
            }
            match bytes[i] {
                b'"' => self.buf.extend_from_slice(b"\\\""),
                b'\\' => self.buf.extend_from_slice(b"\\\\"),
                0x08 => self.buf.extend_from_slice(b"\\b"),
                0x0c => self.buf.extend_from_slice(b"\\f"),
                b'\n' => self.buf.extend_from_slice(b"\\n"),
                b'\r' => self.buf.extend_from_slice(b"\\r"),
                b'\t' => self.buf.extend_from_slice(b"\\t"),
                c => {
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    self.buf.extend_from_slice(&[
                        b'\\',
                        b'u',
                        b'0',
                        b'0',
                        HEX[(c >> 4) as usize],
                        HEX[(c & 0x0f) as usize],
                    ]);
                }
            }
            start = i + 1;
        }
    }

    pub(crate) fn base58_32(&mut self, bytes: &[u8; 32]) {
        if self.encoded_keys.is_empty() {
            self.encoded_keys
                .resize(ENCODED_JSON_KEYS, EMPTY_ENCODED_JSON_KEY);
        }
        let hash = u32::from_le_bytes(bytes[..4].try_into().unwrap())
            ^ u32::from_le_bytes(bytes[12..16].try_into().unwrap())
            ^ u32::from_le_bytes(bytes[28..].try_into().unwrap());
        let index = (hash.wrapping_mul(0x9e37_79b1) >> 24) as usize;
        let entry = &mut self.encoded_keys[index];
        if entry.len == 0 || entry.key != *bytes {
            let output: &mut [u8; five8::BASE58_ENCODED_32_MAX_LEN] = (&mut entry.quoted
                [1..five8::BASE58_ENCODED_32_MAX_LEN + 1])
                .try_into()
                .unwrap();
            let len = five8::encode_32(bytes, output) as usize;
            entry.key = *bytes;
            entry.quoted[0] = b'"';
            entry.quoted[len + 1] = b'"';
            entry.len = (len + 2) as u8;
        }
        self.buf
            .extend_from_slice(&entry.quoted[..entry.len as usize]);
    }

    pub(crate) fn base58_64(&mut self, bytes: &[u8; 64]) {
        let mut quoted = [b'"'; five8::BASE58_ENCODED_64_MAX_LEN + 2];
        let output: &mut [u8; five8::BASE58_ENCODED_64_MAX_LEN] = (&mut quoted
            [1..five8::BASE58_ENCODED_64_MAX_LEN + 1])
            .try_into()
            .unwrap();
        let len = five8::encode_64(bytes, output) as usize;
        quoted[len + 1] = b'"';
        self.buf.extend_from_slice(&quoted[..len + 2]);
    }

    pub(crate) fn quoted_base58_bytes(&mut self, bytes: &[u8]) {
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
                    .unwrap();
                let len = five8::encode_32(&padded, output) as usize;
                quoted[pad] = b'"';
                quoted[len + 1] = b'"';
                self.buf.extend_from_slice(&quoted[pad..len + 2]);
            }
            32 => self.base58_32(bytes.try_into().unwrap()),
            33..=63 => {
                let pad = 64 - n;
                let mut padded = [0u8; 64];
                padded[pad..].copy_from_slice(bytes);
                let mut quoted = [b'"'; five8::BASE58_ENCODED_64_MAX_LEN + 2];
                let output: &mut [u8; five8::BASE58_ENCODED_64_MAX_LEN] = (&mut quoted
                    [1..five8::BASE58_ENCODED_64_MAX_LEN + 1])
                    .try_into()
                    .unwrap();
                let len = five8::encode_64(&padded, output) as usize;
                quoted[pad] = b'"';
                quoted[len + 1] = b'"';
                self.buf.extend_from_slice(&quoted[pad..len + 2]);
            }
            64 => self.base58_64(bytes.try_into().unwrap()),
            _ => {
                self.buf.push(b'"');
                base58::encode_into(bytes, |chunk| self.buf.extend_from_slice(chunk));
                self.buf.push(b'"');
            }
        }
    }

    pub(crate) fn quoted_ui_amount(&mut self, digits: &[u8], decimals: u8) {
        self.buf.push(b'"');
        if decimals == 0 || digits == b"0" {
            self.buf.extend_from_slice(digits);
        } else if digits.len() > usize::from(decimals) {
            let split = digits.len() - usize::from(decimals);
            self.buf.extend_from_slice(&digits[..split]);
            let mut end = digits.len();
            while end > split && digits[end - 1] == b'0' {
                end -= 1;
            }
            if end > split {
                self.buf.push(b'.');
                self.buf.extend_from_slice(&digits[split..end]);
            }
        } else {
            let mut output = [b'0'; 257];
            output[1] = b'.';
            let start = 2 + usize::from(decimals) - digits.len();
            output[start..start + digits.len()].copy_from_slice(digits);
            let mut end = start + digits.len();
            while output[end - 1] == b'0' {
                end -= 1;
            }
            self.buf.extend_from_slice(&output[..end]);
        }
        self.buf.push(b'"');
    }

    #[inline]
    pub(crate) fn u8_array(&mut self, values: &[u8]) {
        if values.is_empty() {
            self.raw(b"[]");
            return;
        }
        self.buf.reserve(values.len() * 4 + 2);
        self.buf.push(b'[');
        for (index, &v) in values.iter().enumerate() {
            if index > 0 {
                self.buf.push(b',');
            }
            if v >= 100 {
                self.buf.push(b'0' + v / 100);
                let rem = v % 100;
                self.buf.push(b'0' + rem / 10);
                self.buf.push(b'0' + rem % 10);
            } else if v >= 10 {
                self.buf.push(b'0' + v / 10);
                self.buf.push(b'0' + v % 10);
            } else {
                self.buf.push(b'0' + v);
            }
        }
        self.buf.push(b']');
    }

    #[inline]
    pub(crate) fn u64_array(&mut self, values: &[u64]) {
        if values.is_empty() {
            self.raw(b"[]");
            return;
        }
        self.buf.reserve(values.len() * 21 + 2);
        self.buf.push(b'[');
        let mut it = itoa::Buffer::new();
        for (index, &value) in values.iter().enumerate() {
            if index > 0 {
                self.buf.push(b',');
            }
            self.buf.extend_from_slice(it.format(value).as_bytes());
        }
        self.buf.push(b']');
    }
}

impl Write for JsonByteWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
