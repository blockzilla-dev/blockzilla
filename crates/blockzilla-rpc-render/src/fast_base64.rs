//! Zero-dependency standard Base64 encoder with AArch64 NEON, x86_64 SSSE3, and WASM SIMD128 fast paths.
//!
//! Writes directly into `Vec<u8>` spare capacity without zero-initializing the output region
//! first, matching `base64::engine::general_purpose::STANDARD` byte-for-byte.

use core::mem::MaybeUninit;

const ENCODE_TABLE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Append standard padded Base64 of `input` directly onto `out`, returning bytes written.
#[inline]
pub fn encode_into_vec(input: &[u8], out: &mut Vec<u8>) -> Result<usize, String> {
    if input.is_empty() {
        return Ok(0);
    }
    let encoded_len = base64::encoded_len(input.len(), true)
        .ok_or_else(|| "Base64 output length overflow".to_string())?;
    out.reserve(encoded_len);
    let start = out.len();
    let dst = &mut out.spare_capacity_mut()[..encoded_len];
    let written = encode_to_uninit(input, dst);
    debug_assert_eq!(written, encoded_len);
    // SAFETY: `encode_to_uninit` initializes every byte in `dst[..written]`.
    unsafe {
        out.set_len(start + written);
    }
    Ok(written)
}

#[inline]
fn encode_to_uninit(input: &[u8], dst: &mut [MaybeUninit<u8>]) -> usize {
    #[allow(unused_mut)]
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;

    #[cfg(target_arch = "aarch64")]
    {
        if input.len() >= 48 {
            // SAFETY: NEON is mandatory on AArch64; `dst` has at least `encoded_len` bytes.
            unsafe {
                let (consumed, written) = encode_neon_chunks(input, dst.as_mut_ptr().cast::<u8>());
                in_pos = consumed;
                out_pos = written;
            }
        }
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    {
        if input.len() >= 16 {
            // SAFETY: `ssse3` target feature is enabled; `dst` has at least `encoded_len` bytes.
            unsafe {
                let (consumed, written) =
                    encode_x86_ssse3_chunks(input, dst.as_mut_ptr().cast::<u8>());
                in_pos = consumed;
                out_pos = written;
            }
        }
    }

    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    {
        if input.len() >= 16 {
            // SAFETY: `simd128` target feature is enabled; `dst` has at least `encoded_len` bytes.
            unsafe {
                let (consumed, written) =
                    encode_wasm_simd128_chunks(input, dst.as_mut_ptr().cast::<u8>());
                in_pos = consumed;
                out_pos = written;
            }
        }
    }

    let mut out_ptr = dst.as_mut_ptr().cast::<u8>();
    // SAFETY: `out_pos` + remaining encoded length == `encoded_len == dst.len()`.
    unsafe {
        out_ptr = out_ptr.add(out_pos);
        let tail = &input[in_pos..];
        let mut chunks = tail.chunks_exact(3);
        for chunk in &mut chunks {
            let b0 = usize::from(chunk[0]);
            let b1 = usize::from(chunk[1]);
            let b2 = usize::from(chunk[2]);
            *out_ptr = *ENCODE_TABLE.get_unchecked(b0 >> 2);
            *out_ptr.add(1) = *ENCODE_TABLE.get_unchecked(((b0 & 0x03) << 4) | (b1 >> 4));
            *out_ptr.add(2) = *ENCODE_TABLE.get_unchecked(((b1 & 0x0f) << 2) | (b2 >> 6));
            *out_ptr.add(3) = *ENCODE_TABLE.get_unchecked(b2 & 0x3f);
            out_ptr = out_ptr.add(4);
            out_pos += 4;
        }

        let rem = chunks.remainder();
        match rem.len() {
            0 => {}
            1 => {
                let b0 = usize::from(rem[0]);
                *out_ptr = *ENCODE_TABLE.get_unchecked(b0 >> 2);
                *out_ptr.add(1) = *ENCODE_TABLE.get_unchecked((b0 & 0x03) << 4);
                *out_ptr.add(2) = b'=';
                *out_ptr.add(3) = b'=';
                out_pos += 4;
            }
            2 => {
                let b0 = usize::from(rem[0]);
                let b1 = usize::from(rem[1]);
                *out_ptr = *ENCODE_TABLE.get_unchecked(b0 >> 2);
                *out_ptr.add(1) = *ENCODE_TABLE.get_unchecked(((b0 & 0x03) << 4) | (b1 >> 4));
                *out_ptr.add(2) = *ENCODE_TABLE.get_unchecked((b1 & 0x0f) << 2);
                *out_ptr.add(3) = b'=';
                out_pos += 4;
            }
            _ => unreachable!(),
        }
    }

    out_pos
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn encode_neon_chunks(input: &[u8], mut dst: *mut u8) -> (usize, usize) {
    use core::arch::aarch64::{
        uint8x16x4_t, vandq_u8, vdupq_n_u8, vld1q_u8, vld3q_u8, vorrq_u8, vqtbl4q_u8, vshlq_n_u8,
        vshrq_n_u8, vst4q_u8,
    };

    let tbl = unsafe {
        uint8x16x4_t(
            vld1q_u8(ENCODE_TABLE.as_ptr()),
            vld1q_u8(ENCODE_TABLE.as_ptr().add(16)),
            vld1q_u8(ENCODE_TABLE.as_ptr().add(32)),
            vld1q_u8(ENCODE_TABLE.as_ptr().add(48)),
        )
    };
    let mask3f = unsafe { vdupq_n_u8(0x3f) };

    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    let mut src = input.as_ptr();

    while in_pos + 48 <= input.len() {
        unsafe {
            let v = vld3q_u8(src);
            let idx0 = vshrq_n_u8::<2>(v.0);
            let idx1 = vandq_u8(vorrq_u8(vshlq_n_u8::<4>(v.0), vshrq_n_u8::<4>(v.1)), mask3f);
            let idx2 = vandq_u8(vorrq_u8(vshlq_n_u8::<2>(v.1), vshrq_n_u8::<6>(v.2)), mask3f);
            let idx3 = vandq_u8(v.2, mask3f);

            let out = uint8x16x4_t(
                vqtbl4q_u8(tbl, idx0),
                vqtbl4q_u8(tbl, idx1),
                vqtbl4q_u8(tbl, idx2),
                vqtbl4q_u8(tbl, idx3),
            );
            vst4q_u8(dst, out);
            src = src.add(48);
            dst = dst.add(64);
        }
        in_pos += 48;
        out_pos += 64;
    }

    (in_pos, out_pos)
}

#[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
#[inline]
unsafe fn encode_x86_ssse3_chunks(input: &[u8], mut dst: *mut u8) -> (usize, usize) {
    use core::arch::x86_64::{
        __m128i, _mm_add_epi8, _mm_and_si128, _mm_cmplt_epi8, _mm_loadu_si128, _mm_or_si128,
        _mm_set1_epi8, _mm_set1_epi32, _mm_setr_epi8, _mm_shuffle_epi8, _mm_slli_epi32,
        _mm_srli_epi32, _mm_storeu_si128, _mm_subs_epu8,
    };

    let (shuffle, mask0, mask1, mask2, mask3, v51, v26, v13, offsets) = unsafe {
        (
            _mm_setr_epi8(1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10),
            _mm_set1_epi32(0x0000_fc00_u32 as i32),
            _mm_set1_epi32(0x0000_03f0_u32 as i32),
            _mm_set1_epi32(0x0fc0_0000_u32 as i32),
            _mm_set1_epi32(0x003f_0000_u32 as i32),
            _mm_set1_epi8(51),
            _mm_set1_epi8(26),
            _mm_set1_epi8(13),
            // Exact same LUT offsets as the WASM SIMD128 path (valid for sextets 0..=63, all < 128).
            _mm_setr_epi8(
                71, -4, -4, -4, -4, -4, -4, -4, -4, -4, -4, -19, -16, 65, 0, 0,
            ),
        )
    };

    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    let mut src = input.as_ptr();

    while in_pos + 16 <= input.len() {
        unsafe {
            let v = _mm_loadu_si128(src.cast::<__m128i>());
            let x = _mm_shuffle_epi8(v, shuffle);
            let t0 = _mm_srli_epi32::<10>(_mm_and_si128(x, mask0));
            let t1 = _mm_slli_epi32::<4>(_mm_and_si128(x, mask1));
            let t2 = _mm_srli_epi32::<6>(_mm_and_si128(x, mask2));
            let t3 = _mm_slli_epi32::<8>(_mm_and_si128(x, mask3));
            let indices = _mm_or_si128(_mm_or_si128(t0, t1), _mm_or_si128(t2, t3));

            let lut_base = _mm_subs_epu8(indices, v51);
            // Signed compare is identical to unsigned compare because all sextets are in 0..=63.
            let less26 = _mm_cmplt_epi8(indices, v26);
            let lut_idx = _mm_or_si128(lut_base, _mm_and_si128(less26, v13));
            let ascii = _mm_add_epi8(indices, _mm_shuffle_epi8(offsets, lut_idx));

            _mm_storeu_si128(dst.cast::<__m128i>(), ascii);
            src = src.add(12);
            dst = dst.add(16);
        }
        in_pos += 12;
        out_pos += 16;
    }

    (in_pos, out_pos)
}

#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
#[inline]
unsafe fn encode_wasm_simd128_chunks(input: &[u8], mut dst: *mut u8) -> (usize, usize) {
    use core::arch::wasm32::{
        i8x16_add, i8x16_swizzle, u8x16, u8x16_lt, u8x16_splat, u8x16_sub_sat, u32x4_shl,
        u32x4_shr, u32x4_splat, v128, v128_and, v128_load, v128_or, v128_store,
    };

    // Rearrange 4 × 3-byte groups `(b0, b1, b2)` into `[b1, b0, b2, b1]` per 32-bit lane.
    let shuffle = u8x16(1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10);
    let mask0 = u32x4_splat(0x0000_fc00);
    let mask1 = u32x4_splat(0x0000_03f0);
    let mask2 = u32x4_splat(0x0fc0_0000);
    let mask3 = u32x4_splat(0x003f_0000);

    let v51 = u8x16_splat(51);
    let v26 = u8x16_splat(26);
    let v13 = u8x16_splat(13);
    // Offset table indexed by `lut_idx`:
    //   0 => 71 ('a' - 26)
    //   1..=10 => -4 (252, '0' - 52)
    //   11 => -19 (237, '+' - 62)
    //   12 => -16 (240, '/' - 63)
    //   13 => 65 ('A' - 0)
    let offsets = u8x16(
        71, 252, 252, 252, 252, 252, 252, 252, 252, 252, 252, 237, 240, 65, 0, 0,
    );

    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    let mut src = input.as_ptr();

    // Load 16 bytes per iteration while advancing by 12 bytes, so require 16 readable bytes.
    while in_pos + 16 <= input.len() {
        unsafe {
            let v = v128_load(src.cast::<v128>());
            let x = i8x16_swizzle(v, shuffle);
            let t0 = u32x4_shr(v128_and(x, mask0), 10);
            let t1 = u32x4_shl(v128_and(x, mask1), 4);
            let t2 = u32x4_shr(v128_and(x, mask2), 6);
            let t3 = u32x4_shl(v128_and(x, mask3), 8);
            let indices = v128_or(v128_or(t0, t1), v128_or(t2, t3));

            let lut_base = u8x16_sub_sat(indices, v51);
            let less26 = u8x16_lt(indices, v26);
            let lut_idx = v128_or(lut_base, v128_and(less26, v13));
            let ascii = i8x16_add(indices, i8x16_swizzle(offsets, lut_idx));

            v128_store(dst.cast::<v128>(), ascii);
            src = src.add(12);
            dst = dst.add(16);
        }
        in_pos += 12;
        out_pos += 16;
    }

    (in_pos, out_pos)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    #[test]
    fn fast_base64_matches_standard_for_all_lengths_and_byte_values() {
        let mut buf = Vec::new();
        for len in 0usize..=300 {
            let input: Vec<u8> = (0usize..len)
                .map(|i| ((i.wrapping_mul(131).wrapping_add(17)) & 0xff) as u8)
                .collect();
            buf.clear();
            buf.extend_from_slice(b"prefix:");
            let written = encode_into_vec(&input, &mut buf).unwrap();
            let expected = STANDARD.encode(&input);
            assert_eq!(written, expected.len(), "len={len}");
            assert_eq!(&buf[7..], expected.as_bytes(), "len={len}");
        }

        // Verify all 256 byte values in sequence across multiple SIMD chunks.
        let all_bytes: Vec<u8> = (0u8..=255).collect();
        buf.clear();
        encode_into_vec(&all_bytes, &mut buf).unwrap();
        assert_eq!(buf, STANDARD.encode(&all_bytes).into_bytes());
    }

    #[test]
    fn simd_offset_lut_formula_is_exact_for_all_64_sextets() {
        const OFFSETS: [u8; 16] = [
            71, 252, 252, 252, 252, 252, 252, 252, 252, 252, 252, 237, 240, 65, 0, 0,
        ];
        for idx in 0u8..64 {
            let lut_base = idx.saturating_sub(51);
            let less26 = if idx < 26 { 0xffu8 } else { 0u8 };
            let lut_idx = lut_base | (less26 & 13);
            let ascii = idx.wrapping_add(OFFSETS[usize::from(lut_idx)]);
            assert_eq!(ascii, ENCODE_TABLE[usize::from(idx)], "idx={idx}");
        }
    }
}
