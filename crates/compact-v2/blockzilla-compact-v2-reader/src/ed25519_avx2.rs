//! x86_64 AVX2 4-way Ed25519 point decompression and zero-alloc Pippenger MSM.
//!
//! Replaces serial 64-bit `FieldElement51::pow2k` decompression of `R_i` with 4-lane parallel
//! `Fe2625x4` `sqrt_ratio_i` + parallel cofactor checks, and runs Pippenger multiscalar
//! multiplication with caller-owned scratch buffers (`Avx2MsmScratch`) and bit-width-bounded
//! radix-`2^w` digit loops (halving work for 64-bit / 128-bit `z_i` coefficients).

#![cfg(target_arch = "x86_64")]
#![allow(non_snake_case, unused_unsafe)]

use core::arch::x86_64::*;
use std::cmp::Ordering;
use std::sync::OnceLock;

use curve25519_dalek::{constants::ED25519_BASEPOINT_COMPRESSED, scalar::Scalar};

const A_LANES: i32 = 0b0000_0101;
const B_LANES: i32 = 0b0000_1010;
const C_LANES: i32 = 0b0101_0000;
const D_LANES: i32 = 0b1010_0000;
const D_LANES64: i32 = 0b11_00_00_00;

const LOW_25: u64 = (1 << 25) - 1;
const LOW_26: u64 = (1 << 26) - 1;
const LOW_51: u64 = (1 << 51) - 1;

const EDWARDS_D_LIMBS: [u64; 5] = [
    929_955_233_495_203,
    466_365_720_129_213,
    1_662_059_464_998_953,
    2_033_849_074_728_123,
    1_442_794_654_840_575,
];

const SQRT_M1_LIMBS: [u64; 5] = [
    1_718_705_420_411_056,
    234_908_883_556_509,
    2_233_514_472_574_048,
    2_117_202_627_021_982,
    765_476_049_583_133,
];

const P_TIMES_2_LO: [u32; 8] = [
    67108845 << 1,
    67108845 << 1,
    33554431 << 1,
    33554431 << 1,
    67108845 << 1,
    67108845 << 1,
    33554431 << 1,
    33554431 << 1,
];
const P_TIMES_2_HI: [u32; 8] = [
    67108863 << 1,
    67108863 << 1,
    33554431 << 1,
    33554431 << 1,
    67108863 << 1,
    67108863 << 1,
    33554431 << 1,
    33554431 << 1,
];
const P_TIMES_16_LO: [u32; 8] = [
    67108845 << 4,
    67108845 << 4,
    33554431 << 4,
    33554431 << 4,
    67108845 << 4,
    67108845 << 4,
    33554431 << 4,
    33554431 << 4,
];
const P_TIMES_16_HI: [u32; 8] = [
    67108863 << 4,
    67108863 << 4,
    33554431 << 4,
    33554431 << 4,
    67108863 << 4,
    67108863 << 4,
    33554431 << 4,
    33554431 << 4,
];

#[derive(Copy, Clone)]
enum Lanes {
    C,
    D,
    AD,
    AB,
    AC,
    BC,
}

#[derive(Copy, Clone)]
enum Shuffle {
    AAAA,
    BBBB,
    CACA,
    DBBD,
    ADDA,
    CBCB,
    ABAB,
    BADC,
    BACD,
    ABDC,
}

#[inline(always)]
unsafe fn v_splat_u32(v: [u32; 8]) -> __m256i {
    unsafe { _mm256_loadu_si256(v.as_ptr() as *const __m256i) }
}

#[inline(always)]
unsafe fn unpack_pair(src: __m256i) -> (__m256i, __m256i) {
    unsafe {
        let zero = _mm256_setzero_si256();
        (
            _mm256_unpacklo_epi32(src, zero),
            _mm256_unpackhi_epi32(src, zero),
        )
    }
}

#[inline(always)]
unsafe fn repack_pair(x: __m256i, y: __m256i) -> __m256i {
    unsafe {
        let xs = _mm256_shuffle_epi32(x, 0b11_01_10_00);
        let ys = _mm256_shuffle_epi32(y, 0b10_00_11_01);
        _mm256_blend_epi32(xs, ys, 0b1100_1100)
    }
}

#[derive(Copy, Clone)]
#[repr(transparent)]
struct Fe2625x4([__m256i; 5]);

impl Fe2625x4 {
    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn from_4_limbs(x0: &[u64; 5], x1: &[u64; 5], x2: &[u64; 5], x3: &[u64; 5]) -> Self {
        let mut buf = [unsafe { _mm256_setzero_si256() }; 5];
        for i in 0..5 {
            let arr = [
                (x0[i] & LOW_26) as u32,
                (x1[i] & LOW_26) as u32,
                (x0[i] >> 26) as u32,
                (x1[i] >> 26) as u32,
                (x2[i] & LOW_26) as u32,
                (x3[i] & LOW_26) as u32,
                (x2[i] >> 26) as u32,
                (x3[i] >> 26) as u32,
            ];
            buf[i] = unsafe { v_splat_u32(arr) };
        }
        unsafe { Self(buf).reduce() }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn splat_limbs(x: &[u64; 5]) -> Self {
        unsafe { Self::from_4_limbs(x, x, x, x) }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn one() -> Self {
        unsafe { Self::splat_limbs(&[1, 0, 0, 0, 0]) }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn from_4_bytes(bytes: [&[u8; 32]; 4]) -> Self {
        let l0 = fe51_from_bytes(bytes[0]);
        let l1 = fe51_from_bytes(bytes[1]);
        let l2 = fe51_from_bytes(bytes[2]);
        let l3 = fe51_from_bytes(bytes[3]);
        unsafe { Self::from_4_limbs(&l0, &l1, &l2, &l3) }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn split(&self) -> [[u64; 5]; 4] {
        let mut out = [[0u64; 5]; 4];
        for i in 0..5 {
            let mut lanes = [0u32; 8];
            unsafe {
                _mm256_storeu_si256(lanes.as_mut_ptr() as *mut __m256i, self.0[i]);
            }
            out[0][i] = (lanes[0] as u64) + ((lanes[2] as u64) << 26);
            out[1][i] = (lanes[1] as u64) + ((lanes[3] as u64) << 26);
            out[2][i] = (lanes[4] as u64) + ((lanes[6] as u64) << 26);
            out[3][i] = (lanes[5] as u64) + ((lanes[7] as u64) << 26);
        }
        out
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn to_4_bytes(&self) -> [[u8; 32]; 4] {
        let limbs = unsafe { self.split() };
        [
            fe51_to_bytes(limbs[0]),
            fe51_to_bytes(limbs[1]),
            fe51_to_bytes(limbs[2]),
            fe51_to_bytes(limbs[3]),
        ]
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn add(&self, rhs: &Self) -> Self {
        unsafe {
            Self([
                _mm256_add_epi32(self.0[0], rhs.0[0]),
                _mm256_add_epi32(self.0[1], rhs.0[1]),
                _mm256_add_epi32(self.0[2], rhs.0[2]),
                _mm256_add_epi32(self.0[3], rhs.0[3]),
                _mm256_add_epi32(self.0[4], rhs.0[4]),
            ])
        }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn negate_lazy(&self) -> Self {
        unsafe {
            let plo = v_splat_u32(P_TIMES_2_LO);
            let phi = v_splat_u32(P_TIMES_2_HI);
            Self([
                _mm256_sub_epi32(plo, self.0[0]),
                _mm256_sub_epi32(phi, self.0[1]),
                _mm256_sub_epi32(phi, self.0[2]),
                _mm256_sub_epi32(phi, self.0[3]),
                _mm256_sub_epi32(phi, self.0[4]),
            ])
        }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn neg_reduce(&self) -> Self {
        unsafe {
            let plo = v_splat_u32(P_TIMES_16_LO);
            let phi = v_splat_u32(P_TIMES_16_HI);
            Self([
                _mm256_sub_epi32(plo, self.0[0]),
                _mm256_sub_epi32(phi, self.0[1]),
                _mm256_sub_epi32(phi, self.0[2]),
                _mm256_sub_epi32(phi, self.0[3]),
                _mm256_sub_epi32(phi, self.0[4]),
            ])
            .reduce()
        }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn shuffle(&self, control: Shuffle) -> Self {
        #[inline(always)]
        unsafe fn sh(x: __m256i, c: [i32; 8]) -> __m256i {
            unsafe {
                let cv = _mm256_loadu_si256(c.as_ptr() as *const __m256i);
                _mm256_permutevar8x32_epi32(x, cv)
            }
        }
        let c = match control {
            Shuffle::AAAA => [0, 0, 2, 2, 0, 0, 2, 2],
            Shuffle::BBBB => [1, 1, 3, 3, 1, 1, 3, 3],
            Shuffle::CACA => [4, 0, 6, 2, 4, 0, 6, 2],
            Shuffle::DBBD => [5, 1, 7, 3, 1, 5, 3, 7],
            Shuffle::ADDA => [0, 5, 2, 7, 5, 0, 7, 2],
            Shuffle::CBCB => [4, 1, 6, 3, 4, 1, 6, 3],
            Shuffle::ABAB => [0, 1, 2, 3, 0, 1, 2, 3],
            Shuffle::BADC => [1, 0, 3, 2, 5, 4, 7, 6],
            Shuffle::BACD => [1, 0, 3, 2, 4, 5, 6, 7],
            Shuffle::ABDC => [0, 1, 2, 3, 5, 4, 7, 6],
        };
        unsafe {
            Self([
                sh(self.0[0], c),
                sh(self.0[1], c),
                sh(self.0[2], c),
                sh(self.0[3], c),
                sh(self.0[4], c),
            ])
        }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn blend(&self, other: Self, control: Lanes) -> Self {
        macro_rules! bl {
            ($imm:expr) => {
                unsafe {
                    Self([
                        _mm256_blend_epi32(self.0[0], other.0[0], $imm),
                        _mm256_blend_epi32(self.0[1], other.0[1], $imm),
                        _mm256_blend_epi32(self.0[2], other.0[2], $imm),
                        _mm256_blend_epi32(self.0[3], other.0[3], $imm),
                        _mm256_blend_epi32(self.0[4], other.0[4], $imm),
                    ])
                }
            };
        }
        match control {
            Lanes::C => bl!(C_LANES),
            Lanes::D => bl!(D_LANES),
            Lanes::AD => bl!(A_LANES | D_LANES),
            Lanes::AB => bl!(A_LANES | B_LANES),
            Lanes::AC => bl!(A_LANES | C_LANES),
            Lanes::BC => bl!(B_LANES | C_LANES),
        }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn blend_lane_mask(&self, other: Self, lanes_mask: [bool; 4]) -> Self {
        let m = [
            if lanes_mask[0] { -1i32 } else { 0 },
            if lanes_mask[1] { -1i32 } else { 0 },
            if lanes_mask[0] { -1i32 } else { 0 },
            if lanes_mask[1] { -1i32 } else { 0 },
            if lanes_mask[2] { -1i32 } else { 0 },
            if lanes_mask[3] { -1i32 } else { 0 },
            if lanes_mask[2] { -1i32 } else { 0 },
            if lanes_mask[3] { -1i32 } else { 0 },
        ];
        unsafe {
            let mv = _mm256_loadu_si256(m.as_ptr() as *const __m256i);
            Self([
                _mm256_blendv_epi8(self.0[0], other.0[0], mv),
                _mm256_blendv_epi8(self.0[1], other.0[1], mv),
                _mm256_blendv_epi8(self.0[2], other.0[2], mv),
                _mm256_blendv_epi8(self.0[3], other.0[3], mv),
                _mm256_blendv_epi8(self.0[4], other.0[4], mv),
            ])
        }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn diff_sum(&self) -> Self {
        unsafe {
            let tmp1 = self.shuffle(Shuffle::BADC);
            let tmp2 = self.blend(self.negate_lazy(), Lanes::AC);
            tmp1.add(&tmp2)
        }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn reduce(&self) -> Self {
        unsafe {
            let shifts = v_splat_u32([26, 26, 25, 25, 26, 26, 25, 25]);
            let masks = v_splat_u32([
                (1 << 26) - 1,
                (1 << 26) - 1,
                (1 << 25) - 1,
                (1 << 25) - 1,
                (1 << 26) - 1,
                (1 << 26) - 1,
                (1 << 25) - 1,
                (1 << 25) - 1,
            ]);
            let zero = _mm256_setzero_si256();
            let x19 = _mm256_set1_epi64x(19);

            #[inline(always)]
            unsafe fn rot_c(v: __m256i, shifts: __m256i) -> __m256i {
                unsafe {
                    let c = _mm256_srlv_epi32(v, shifts);
                    _mm256_shuffle_epi32(c, 0b01_00_11_10)
                }
            }
            #[inline(always)]
            unsafe fn comb(lo: __m256i, hi: __m256i) -> __m256i {
                unsafe { _mm256_blend_epi32(lo, hi, 0b11_00_11_00) }
            }

            let mut v = self.0;
            let c10 = rot_c(v[0], shifts);
            v[0] = _mm256_add_epi32(_mm256_and_si256(v[0], masks), comb(zero, c10));
            let c32 = rot_c(v[1], shifts);
            v[1] = _mm256_add_epi32(_mm256_and_si256(v[1], masks), comb(c10, c32));
            let c54 = rot_c(v[2], shifts);
            v[2] = _mm256_add_epi32(_mm256_and_si256(v[2], masks), comb(c32, c54));
            let c76 = rot_c(v[3], shifts);
            v[3] = _mm256_add_epi32(_mm256_and_si256(v[3], masks), comb(c54, c76));
            let c98 = rot_c(v[4], shifts);
            v[4] = _mm256_add_epi32(_mm256_and_si256(v[4], masks), comb(c76, c98));

            let c9_spread = _mm256_shuffle_epi32(c98, 0b11_01_10_00);
            let c9_19_spread = _mm256_mul_epu32(c9_spread, x19);
            let c9_19 = _mm256_shuffle_epi32(c9_19_spread, 0b11_01_10_00);
            v[0] = _mm256_add_epi32(v[0], c9_19);
            Self(v)
        }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn reduce64(mut z: [__m256i; 10]) -> Self {
        unsafe {
            let low25 = _mm256_set1_epi64x(LOW_25 as i64);
            let low26 = _mm256_set1_epi64x(LOW_26 as i64);
            let x19 = _mm256_set1_epi64x(19);

            macro_rules! carry {
                ($i:expr) => {
                    if $i % 2 == 0 {
                        z[$i + 1] = _mm256_add_epi64(z[$i + 1], _mm256_srli_epi64(z[$i], 26));
                        z[$i] = _mm256_and_si256(z[$i], low26);
                    } else {
                        z[$i + 1] = _mm256_add_epi64(z[$i + 1], _mm256_srli_epi64(z[$i], 25));
                        z[$i] = _mm256_and_si256(z[$i], low25);
                    }
                };
            }

            carry!(0);
            carry!(1);
            carry!(4);
            carry!(1);
            carry!(5);
            carry!(2);
            carry!(6);
            carry!(3);
            carry!(7);
            carry!(4);
            carry!(8);

            let c = _mm256_srli_epi64(z[9], 25);
            z[9] = _mm256_and_si256(z[9], low25);
            let mut c0 = _mm256_and_si256(c, low26);
            let mut c1 = _mm256_srli_epi64(c, 26);
            c0 = _mm256_mul_epu32(c0, x19);
            c1 = _mm256_mul_epu32(c1, x19);
            z[0] = _mm256_add_epi64(z[0], c0);
            z[1] = _mm256_add_epi64(z[1], c1);
            carry!(0);
            carry!(1);

            Self([
                repack_pair(z[0], z[1]),
                repack_pair(z[2], z[3]),
                repack_pair(z[4], z[5]),
                repack_pair(z[6], z[7]),
                repack_pair(z[8], z[9]),
            ])
        }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn mul_small_consts(&self, scalars: (u32, u32, u32, u32)) -> Self {
        unsafe {
            let consts = v_splat_u32([scalars.0, 0, scalars.1, 0, scalars.2, 0, scalars.3, 0]);
            let (b0, b1) = unpack_pair(self.0[0]);
            let (b2, b3) = unpack_pair(self.0[1]);
            let (b4, b5) = unpack_pair(self.0[2]);
            let (b6, b7) = unpack_pair(self.0[3]);
            let (b8, b9) = unpack_pair(self.0[4]);
            Self::reduce64([
                _mm256_mul_epu32(b0, consts),
                _mm256_mul_epu32(b1, consts),
                _mm256_mul_epu32(b2, consts),
                _mm256_mul_epu32(b3, consts),
                _mm256_mul_epu32(b4, consts),
                _mm256_mul_epu32(b5, consts),
                _mm256_mul_epu32(b6, consts),
                _mm256_mul_epu32(b7, consts),
                _mm256_mul_epu32(b8, consts),
                _mm256_mul_epu32(b9, consts),
            ])
        }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn mul(&self, rhs: &Self) -> Self {
        unsafe {
            let (x0, x1) = unpack_pair(self.0[0]);
            let (x2, x3) = unpack_pair(self.0[1]);
            let (x4, x5) = unpack_pair(self.0[2]);
            let (x6, x7) = unpack_pair(self.0[3]);
            let (x8, x9) = unpack_pair(self.0[4]);

            let (y0, y1) = unpack_pair(rhs.0[0]);
            let (y2, y3) = unpack_pair(rhs.0[1]);
            let (y4, y5) = unpack_pair(rhs.0[2]);
            let (y6, y7) = unpack_pair(rhs.0[3]);
            let (y8, y9) = unpack_pair(rhs.0[4]);

            let v19 = _mm256_set1_epi64x(19);
            let y1_19 = _mm256_mul_epu32(v19, y1);
            let y2_19 = _mm256_mul_epu32(v19, y2);
            let y3_19 = _mm256_mul_epu32(v19, y3);
            let y4_19 = _mm256_mul_epu32(v19, y4);
            let y5_19 = _mm256_mul_epu32(v19, y5);
            let y6_19 = _mm256_mul_epu32(v19, y6);
            let y7_19 = _mm256_mul_epu32(v19, y7);
            let y8_19 = _mm256_mul_epu32(v19, y8);
            let y9_19 = _mm256_mul_epu32(v19, y9);

            let x1_2 = _mm256_add_epi32(x1, x1);
            let x3_2 = _mm256_add_epi32(x3, x3);
            let x5_2 = _mm256_add_epi32(x5, x5);
            let x7_2 = _mm256_add_epi32(x7, x7);
            let x9_2 = _mm256_add_epi32(x9, x9);

            macro_rules! sum10 {
                ($a0:expr,$b0:expr,$a1:expr,$b1:expr,$a2:expr,$b2:expr,$a3:expr,$b3:expr,$a4:expr,$b4:expr,
                 $a5:expr,$b5:expr,$a6:expr,$b6:expr,$a7:expr,$b7:expr,$a8:expr,$b8:expr,$a9:expr,$b9:expr) => {{
                    let p0 = _mm256_mul_epu32($a0, $b0);
                    let p1 = _mm256_mul_epu32($a1, $b1);
                    let p2 = _mm256_mul_epu32($a2, $b2);
                    let p3 = _mm256_mul_epu32($a3, $b3);
                    let p4 = _mm256_mul_epu32($a4, $b4);
                    let p5 = _mm256_mul_epu32($a5, $b5);
                    let p6 = _mm256_mul_epu32($a6, $b6);
                    let p7 = _mm256_mul_epu32($a7, $b7);
                    let p8 = _mm256_mul_epu32($a8, $b8);
                    let p9 = _mm256_mul_epu32($a9, $b9);
                    let s01 = _mm256_add_epi64(p0, p1);
                    let s23 = _mm256_add_epi64(p2, p3);
                    let s45 = _mm256_add_epi64(p4, p5);
                    let s67 = _mm256_add_epi64(p6, p7);
                    let s89 = _mm256_add_epi64(p8, p9);
                    let s03 = _mm256_add_epi64(s01, s23);
                    let s47 = _mm256_add_epi64(s45, s67);
                    _mm256_add_epi64(_mm256_add_epi64(s03, s47), s89)
                }};
            }

            let z0 = sum10!(
                x0, y0, x1_2, y9_19, x2, y8_19, x3_2, y7_19, x4, y6_19, x5_2, y5_19, x6, y4_19,
                x7_2, y3_19, x8, y2_19, x9_2, y1_19
            );
            let z1 = sum10!(
                x0, y1, x1, y0, x2, y9_19, x3, y8_19, x4, y7_19, x5, y6_19, x6, y5_19, x7, y4_19,
                x8, y3_19, x9, y2_19
            );
            let z2 = sum10!(
                x0, y2, x1_2, y1, x2, y0, x3_2, y9_19, x4, y8_19, x5_2, y7_19, x6, y6_19, x7_2,
                y5_19, x8, y4_19, x9_2, y3_19
            );
            let z3 = sum10!(
                x0, y3, x1, y2, x2, y1, x3, y0, x4, y9_19, x5, y8_19, x6, y7_19, x7, y6_19, x8,
                y5_19, x9, y4_19
            );
            let z4 = sum10!(
                x0, y4, x1_2, y3, x2, y2, x3_2, y1, x4, y0, x5_2, y9_19, x6, y8_19, x7_2, y7_19,
                x8, y6_19, x9_2, y5_19
            );
            let z5 = sum10!(
                x0, y5, x1, y4, x2, y3, x3, y2, x4, y1, x5, y0, x6, y9_19, x7, y8_19, x8, y7_19,
                x9, y6_19
            );
            let z6 = sum10!(
                x0, y6, x1_2, y5, x2, y4, x3_2, y3, x4, y2, x5_2, y1, x6, y0, x7_2, y9_19, x8,
                y8_19, x9_2, y7_19
            );
            let z7 = sum10!(
                x0, y7, x1, y6, x2, y5, x3, y4, x4, y3, x5, y2, x6, y1, x7, y0, x8, y9_19, x9,
                y8_19
            );
            let z8 = sum10!(
                x0, y8, x1_2, y7, x2, y6, x3_2, y5, x4, y4, x5_2, y3, x6, y2, x7_2, y1, x8, y0,
                x9_2, y9_19
            );
            let z9 = sum10!(
                x0, y9, x1, y8, x2, y7, x3, y6, x4, y5, x5, y4, x6, y3, x7, y2, x8, y1, x9, y0
            );

            Self::reduce64([z0, z1, z2, z3, z4, z5, z6, z7, z8, z9])
        }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn square_inner(&self, negate_d: bool) -> Self {
        unsafe {
            let v19 = _mm256_set1_epi64x(19);
            let (x0, x1) = unpack_pair(self.0[0]);
            let (x2, x3) = unpack_pair(self.0[1]);
            let (x4, x5) = unpack_pair(self.0[2]);
            let (x6, x7) = unpack_pair(self.0[3]);
            let (x8, x9) = unpack_pair(self.0[4]);

            let x0_2 = _mm256_slli_epi64(x0, 1);
            let x1_2 = _mm256_slli_epi64(x1, 1);
            let x2_2 = _mm256_slli_epi64(x2, 1);
            let x3_2 = _mm256_slli_epi64(x3, 1);
            let x4_2 = _mm256_slli_epi64(x4, 1);
            let x5_2 = _mm256_slli_epi64(x5, 1);
            let x6_2 = _mm256_slli_epi64(x6, 1);
            let x7_2 = _mm256_slli_epi64(x7, 1);

            let x5_19 = _mm256_mul_epu32(v19, x5);
            let x6_19 = _mm256_mul_epu32(v19, x6);
            let x7_19 = _mm256_mul_epu32(v19, x7);
            let x8_19 = _mm256_mul_epu32(v19, x8);
            let x9_19 = _mm256_mul_epu32(v19, x9);

            macro_rules! m {
                ($a:expr, $b:expr) => {
                    _mm256_mul_epu32($a, $b)
                };
            }
            macro_rules! add {
                ($a:expr, $b:expr) => {
                    _mm256_add_epi64($a, $b)
                };
            }
            macro_rules! shl1 {
                ($a:expr) => {
                    _mm256_slli_epi64($a, 1)
                };
            }

            let mut z0 = add!(
                add!(m!(x0, x0), add!(m!(x2_2, x8_19), m!(x4_2, x6_19))),
                shl1!(add!(add!(m!(x1_2, x9_19), m!(x3_2, x7_19)), m!(x5, x5_19)))
            );
            let mut z1 = add!(
                add!(m!(x0_2, x1), add!(m!(x3_2, x8_19), m!(x5_2, x6_19))),
                shl1!(add!(m!(x2, x9_19), m!(x4, x7_19)))
            );
            let mut z2 = add!(
                add!(
                    add!(m!(x0_2, x2), m!(x1_2, x1)),
                    add!(m!(x4_2, x8_19), m!(x6, x6_19))
                ),
                shl1!(add!(m!(x3_2, x9_19), m!(x5_2, x7_19)))
            );
            let mut z3 = add!(
                add!(m!(x0_2, x3), add!(m!(x1_2, x2), m!(x5_2, x8_19))),
                shl1!(add!(m!(x4, x9_19), m!(x6, x7_19)))
            );
            let mut z4 = add!(
                add!(
                    add!(m!(x0_2, x4), m!(x1_2, x3_2)),
                    add!(m!(x2, x2), m!(x6_2, x8_19))
                ),
                shl1!(add!(m!(x5_2, x9_19), m!(x7, x7_19)))
            );
            let mut z5 = add!(
                add!(
                    add!(m!(x0_2, x5), m!(x1_2, x4)),
                    add!(m!(x2_2, x3), m!(x7_2, x8_19))
                ),
                shl1!(m!(x6, x9_19))
            );
            let mut z6 = add!(
                add!(
                    add!(m!(x0_2, x6), m!(x1_2, x5_2)),
                    add!(add!(m!(x2_2, x4), m!(x3_2, x3)), m!(x8, x8_19))
                ),
                shl1!(m!(x7_2, x9_19))
            );
            let mut z7 = add!(
                add!(
                    add!(m!(x0_2, x7), m!(x1_2, x6)),
                    add!(m!(x2_2, x5), m!(x3_2, x4))
                ),
                shl1!(m!(x8, x9_19))
            );
            let mut z8 = add!(
                add!(
                    add!(m!(x0_2, x8), m!(x1_2, x7_2)),
                    add!(add!(m!(x2_2, x6), m!(x3_2, x5_2)), m!(x4, x4))
                ),
                shl1!(m!(x9, x9_19))
            );
            let mut z9 = add!(
                add!(
                    add!(m!(x0_2, x9), m!(x1_2, x8)),
                    add!(m!(x2_2, x7), m!(x3_2, x6))
                ),
                m!(x4_2, x5)
            );

            if negate_d {
                let low_p37 = _mm256_set1_epi64x(0x3ff_ffed_u64.wrapping_shl(37) as i64);
                let even_p37 = _mm256_set1_epi64x(0x3ff_ffff_u64.wrapping_shl(37) as i64);
                let odd_p37 = _mm256_set1_epi64x(0x1ff_ffff_u64.wrapping_shl(37) as i64);
                macro_rules! neg_d {
                    ($z:expr, $p:expr) => {
                        _mm256_blend_epi32($z, _mm256_sub_epi64($p, $z), D_LANES64)
                    };
                }
                z0 = neg_d!(z0, low_p37);
                z1 = neg_d!(z1, odd_p37);
                z2 = neg_d!(z2, even_p37);
                z3 = neg_d!(z3, odd_p37);
                z4 = neg_d!(z4, even_p37);
                z5 = neg_d!(z5, odd_p37);
                z6 = neg_d!(z6, even_p37);
                z7 = neg_d!(z7, odd_p37);
                z8 = neg_d!(z8, even_p37);
                z9 = neg_d!(z9, odd_p37);
            }

            Self::reduce64([z0, z1, z2, z3, z4, z5, z6, z7, z8, z9])
        }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn square(&self) -> Self {
        unsafe { self.square_inner(false) }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn square_and_negate_D(&self) -> Self {
        unsafe { self.square_inner(true) }
    }

    #[target_feature(enable = "avx2")]
    unsafe fn pow2k(&self, k: u32) -> Self {
        let mut r = *self;
        for _ in 0..k {
            r = unsafe { r.square() };
        }
        r
    }

    #[target_feature(enable = "avx2")]
    unsafe fn pow_p58(&self) -> Self {
        unsafe {
            let t0 = self.square();
            let t1 = t0.square().square();
            let t2 = self.mul(&t1);
            let t3 = t0.mul(&t2);
            let t4 = t3.square();
            let t5 = t2.mul(&t4);
            let t6 = t5.pow2k(5);
            let t7 = t6.mul(&t5);
            let t8 = t7.pow2k(10);
            let t9 = t8.mul(&t7);
            let t10 = t9.pow2k(20);
            let t11 = t10.mul(&t9);
            let t12 = t11.pow2k(10);
            let t13 = t12.mul(&t7);
            let t14 = t13.pow2k(50);
            let t15 = t14.mul(&t13);
            let t16 = t15.pow2k(100);
            let t17 = t16.mul(&t15);
            let t18 = t17.pow2k(50);
            let t19 = t18.mul(&t13);
            let t20 = t19.pow2k(2);
            self.mul(&t20)
        }
    }
}

#[derive(Copy, Clone)]
pub struct Avx2ExtendedPoint(Fe2625x4);

#[derive(Copy, Clone)]
pub struct Avx2CachedPoint(Fe2625x4);

impl Avx2ExtendedPoint {
    #[target_feature(enable = "avx2")]
    #[inline]
    pub unsafe fn identity() -> Self {
        unsafe {
            Self(Fe2625x4([
                v_splat_u32([0, 1, 0, 0, 1, 0, 0, 0]),
                _mm256_setzero_si256(),
                _mm256_setzero_si256(),
                _mm256_setzero_si256(),
                _mm256_setzero_si256(),
            ]))
        }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    pub unsafe fn double(&self) -> Self {
        unsafe {
            let mut tmp0 = self.0.shuffle(Shuffle::ABAB);
            let mut tmp1 = tmp0.shuffle(Shuffle::BADC);
            tmp0 = self.0.blend(tmp0.add(&tmp1), Lanes::D);
            tmp1 = tmp0.square_and_negate_D();

            let zero = Fe2625x4([_mm256_setzero_si256(); 5]);
            let s1 = tmp1.shuffle(Shuffle::AAAA);
            let s2 = tmp1.shuffle(Shuffle::BBBB);

            tmp0 = zero.blend(tmp1.add(&tmp1), Lanes::C);
            tmp0 = tmp0.blend(tmp1, Lanes::D);
            tmp0 = tmp0.add(&s1);
            tmp0 = tmp0.add(&zero.blend(s2, Lanes::AD));
            tmp0 = tmp0.add(&zero.blend(s2.negate_lazy(), Lanes::BC));

            tmp1 = tmp0.shuffle(Shuffle::DBBD);
            tmp0 = tmp0.shuffle(Shuffle::CACA);
            Self(tmp0.mul(&tmp1))
        }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    pub unsafe fn mul_by_pow_2(&self, k: u32) -> Self {
        let mut t = *self;
        for _ in 0..k {
            t = unsafe { t.double() };
        }
        t
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    pub unsafe fn add_cached(&self, other: &Avx2CachedPoint) -> Self {
        unsafe {
            let mut tmp = self.0;
            tmp = tmp.blend(tmp.diff_sum(), Lanes::AB);
            tmp = tmp.mul(&other.0);
            tmp = tmp.shuffle(Shuffle::ABDC);
            tmp = tmp.diff_sum();
            let t0 = tmp.shuffle(Shuffle::ADDA);
            let t1 = tmp.shuffle(Shuffle::CBCB);
            Self(t0.mul(&t1))
        }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    pub unsafe fn sub_cached(&self, other: &Avx2CachedPoint) -> Self {
        unsafe {
            let swapped = other.0.shuffle(Shuffle::BACD);
            let neg = Avx2CachedPoint(swapped.blend(swapped.negate_lazy(), Lanes::D));
            self.add_cached(&neg)
        }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    pub unsafe fn to_cached(&self) -> Avx2CachedPoint {
        unsafe {
            let mut x = self.0;
            x = x.blend(x.diff_sum(), Lanes::AB);
            x = x.mul_small_consts((121666, 121666, 2 * 121666, 2 * 121665));
            Avx2CachedPoint(x.blend(x.neg_reduce(), Lanes::D))
        }
    }

    #[target_feature(enable = "avx2")]
    pub unsafe fn is_identity(&self) -> bool {
        let lanes = unsafe { self.0.to_4_bytes() };
        // Projective (X : Y : Z : T) is (0 : 1 : 1 : 0) iff X == 0 (mod p) && Y == Z (mod p).
        lanes[0] == [0u8; 32] && lanes[1] == lanes[2] && lanes[2] != [0u8; 32]
    }
}

/// Decompress 4 Ed25519 points in parallel with AVX2 (`sqrt_ratio_i` across 4 lanes) and
/// reject non-curve points or small-order torsion points via parallel 4-lane 8P doubling.
#[target_feature(enable = "avx2")]
pub unsafe fn decompress_4_non_weak_avx2(r_bytes: [&[u8; 32]; 4]) -> Option<[Avx2CachedPoint; 4]> {
    unsafe {
        let y = Fe2625x4::from_4_bytes(r_bytes);
        let z = Fe2625x4::one();
        let d = Fe2625x4::splat_limbs(&EDWARDS_D_LIMBS);
        let sqrt_m1 = Fe2625x4::splat_limbs(&SQRT_M1_LIMBS);

        let yy = y.square();
        let u = yy.add(&z.negate_lazy()).reduce();
        let v = yy.mul(&d).add(&z).reduce();

        let v2 = v.square();
        let v3 = v2.mul(&v);
        let v6 = v3.square();
        let v7 = v6.mul(&v);

        let uv3 = u.mul(&v3);
        let uv7 = u.mul(&v7);
        let mut r = uv3.mul(&uv7.pow_p58());
        let check = v.mul(&r.square());

        let neg_u = u.neg_reduce();

        let check_b = check.to_4_bytes();
        let u_b = u.to_4_bytes();
        let neg_u_b = neg_u.to_4_bytes();

        let mut flip_sqrt = [false; 4];
        for k in 0..4 {
            if check_b[k] == u_b[k] {
                flip_sqrt[k] = false;
            } else if check_b[k] == neg_u_b[k] {
                flip_sqrt[k] = true;
            } else {
                return None;
            }
        }

        let r_i = r.mul(&sqrt_m1);
        r = r.blend_lane_mask(r_i, flip_sqrt);

        let r_b = r.to_4_bytes();
        let mut negate_x = [false; 4];
        for k in 0..4 {
            let r_neg = (r_b[k][0] & 1) != 0;
            let sign_bit = (r_bytes[k][31] >> 7) != 0;
            negate_x[k] = r_neg ^ sign_bit;
        }
        let neg_r = r.neg_reduce();
        let x = r.blend_lane_mask(neg_r, negate_x);
        let t = x.mul(&y);

        // Parallel 4-lane cofactor-clear check (`8 * P == 0`): 3 vector doublings cover all 4 points.
        let mut dx = x;
        let mut dy = y;
        let mut dz = z;
        for _ in 0..3 {
            let s1 = dx.square();
            let s2 = dy.square();
            let s3 = dz.square();
            let s4 = dx.add(&dy).square();
            let s5 = s1.add(&s2);
            let s6 = s1.add(&s2.negate_lazy()).reduce();
            let s8 = s6.add(&s3).add(&s3).reduce();
            let s9 = s5.add(&s4.negate_lazy()).reduce();
            dx = s8.mul(&s9);
            dy = s5.mul(&s6);
            dz = s8.mul(&s6);
        }
        let dx8_b = dx.to_4_bytes();
        let dy8_b = dy.to_4_bytes();
        let dz8_b = dz.to_4_bytes();
        for k in 0..4 {
            if dx8_b[k] == [0u8; 32] && dy8_b[k] == dz8_b[k] && dz8_b[k] != [0u8; 32] {
                return None;
            }
        }

        // Transpose (X, Y, Z, T) lanes into 4 cached points.
        let xs = x.split();
        let ys = y.split();
        let zs = z.split();
        let ts = t.split();

        let p0 =
            Avx2ExtendedPoint(Fe2625x4::from_4_limbs(&xs[0], &ys[0], &zs[0], &ts[0])).to_cached();
        let p1 =
            Avx2ExtendedPoint(Fe2625x4::from_4_limbs(&xs[1], &ys[1], &zs[1], &ts[1])).to_cached();
        let p2 =
            Avx2ExtendedPoint(Fe2625x4::from_4_limbs(&xs[2], &ys[2], &zs[2], &ts[2])).to_cached();
        let p3 =
            Avx2ExtendedPoint(Fe2625x4::from_4_limbs(&xs[3], &ys[3], &zs[3], &ts[3])).to_cached();
        Some([p0, p1, p2, p3])
    }
}

/// Decompress a single non-small-order point into [`Avx2CachedPoint`] (used for tail / validator cache).
#[target_feature(enable = "avx2")]
pub unsafe fn decompress_single_non_weak_avx2(bytes: &[u8; 32]) -> Option<Avx2CachedPoint> {
    let batch = [bytes, bytes, bytes, bytes];
    let res = unsafe { decompress_4_non_weak_avx2(batch)? };
    Some(res[0])
}

/// Cached Ed25519 basepoint `B` as [`Avx2CachedPoint`].
pub fn basepoint_cached_avx2() -> Option<Avx2CachedPoint> {
    static BASEPOINT: OnceLock<Option<Avx2CachedPoint>> = OnceLock::new();
    *BASEPOINT.get_or_init(|| {
        if !std::arch::is_x86_feature_detected!("avx2") {
            return None;
        }
        unsafe { decompress_single_non_weak_avx2(ED25519_BASEPOINT_COMPRESSED.as_bytes()) }
    })
}

/// Persistent scratch memory for zero-realloc AVX2 Pippenger multiscalar multiplication.
#[derive(Default)]
pub struct Avx2MsmScratch {
    digits: Vec<[i8; 64]>,
    buckets: Vec<Avx2ExtendedPoint>,
}

/// Radix-`2^w` signed digit encoding (`w in 4..=8`) matching `curve25519_dalek::Scalar::as_radix_2w`,
/// stopping cleanly at `max_bits` (`<= 256`) so 64-bit / 128-bit `z_i` skip zero upper words.
#[inline]
fn scalar_as_radix_2w(scalar: &Scalar, w: usize, max_bits: u16) -> ([i8; 64], usize) {
    let bytes = scalar.as_bytes();
    let mut s64 = [0u64; 4];
    for i in 0..4 {
        let base = i * 8;
        s64[i] = u64::from_le_bytes(bytes[base..base + 8].try_into().unwrap());
    }

    if w == 4 {
        let mut digits = [0i8; 64];
        let byte_limit = (usize::from(max_bits).div_ceil(8)).min(32);
        for i in 0..byte_limit {
            digits[2 * i] = (bytes[i] & 15) as i8;
            digits[2 * i + 1] = ((bytes[i] >> 4) & 15) as i8;
        }
        let n_d = (byte_limit * 2).min(64);
        let mut carry = 0i8;
        for i in 0..(n_d - 1) {
            digits[i] += carry;
            carry = (digits[i] + 8) >> 4;
            digits[i] -= carry << 4;
        }
        digits[n_d - 1] += carry;
        return (digits, n_d);
    }

    let radix: u64 = 1 << w;
    let window_mask: u64 = radix - 1;
    let eff_bits = usize::from(max_bits).clamp(w, 256);
    let raw_count = eff_bits.div_ceil(w);

    let mut carry = 0u64;
    let mut digits = [0i8; 64];
    for (i, d) in digits[..raw_count].iter_mut().enumerate() {
        let bit_offset = i * w;
        let u64_idx = bit_offset / 64;
        let bit_idx = bit_offset % 64;
        let bit_buf = if bit_idx <= 64 - w || u64_idx == 3 {
            s64[u64_idx] >> bit_idx
        } else {
            (s64[u64_idx] >> bit_idx) | (s64[u64_idx + 1] << (64 - bit_idx))
        };
        let coef = carry + (bit_buf & window_mask);
        carry = (coef + (radix / 2)) >> w;
        *d = ((coef as i64) - ((carry << w) as i64)) as i8;
    }

    let digits_count = if eff_bits < 256 && carry > 0 {
        digits[raw_count] = carry as i8;
        raw_count + 1
    } else if w == 8 {
        digits[raw_count] += carry as i8;
        if digits[raw_count] != 0 {
            raw_count + 1
        } else {
            raw_count
        }
    } else {
        digits[raw_count - 1] += (carry << w) as i8;
        raw_count
    };

    (digits, digits_count)
}

/// Evaluate `sum_i scalars[i] * points[i]` using reusable scratch memory and short-scalar bit bounds.
#[target_feature(enable = "avx2")]
pub unsafe fn avx2_pippenger_msm(
    scalars: &[Scalar],
    points: &[Avx2CachedPoint],
    scalar_max_bits: &[u16],
    scratch: &mut Avx2MsmScratch,
) -> Avx2ExtendedPoint {
    debug_assert_eq!(scalars.len(), points.len());
    debug_assert_eq!(scalars.len(), scalar_max_bits.len());

    let n = scalars.len();
    if n == 0 {
        return unsafe { Avx2ExtendedPoint::identity() };
    }

    let w = if n < 500 {
        6
    } else if n < 2_500 {
        7
    } else {
        8
    };
    let max_digit: usize = 1 << w;
    let total_digits_count = if w == 8 { 33 } else { 256_usize.div_ceil(w) };
    let buckets_count = max_digit / 2;

    scratch.digits.clear();
    scratch.digits.reserve(n);

    // Track for each column the list or active max index? Even better: group points in the input
    // as [R_terms (max_bits<=128) | full_terms (max_bits==256)] or compute max_digits per term
    // and maintain the cutoff cleanly if all short terms precede full terms — or scan only up to
    // per-column active terms! Actually, partitioning indices by `max_bits` avoids checking upper
    // zero columns for thousands of short `R_i` points cleanly!
    let mut short_limit_digits = 0usize;
    for i in 0..n {
        let (d, dc) = scalar_as_radix_2w(&scalars[i], w, scalar_max_bits[i]);
        if scalar_max_bits[i] <= 128 && dc > short_limit_digits {
            short_limit_digits = dc;
        }
        scratch.digits.push(d);
    }

    let ident = unsafe { Avx2ExtendedPoint::identity() };
    scratch.buckets.clear();
    scratch.buckets.resize(buckets_count, ident);

    // Note: in `ed25519_batch`, items are laid out as `[B, A_0..A_v, R_0..R_m]`!
    // Find the first trailing short-scalar index so columns `>= short_limit_digits` iterate ONLY
    // `[B, A_0..A_v]`!
    let first_short_idx = scalar_max_bits.iter().position(|&b| b <= 128).unwrap_or(n);
    let all_trailing_short = scalar_max_bits[first_short_idx..].iter().all(|&b| b <= 128);

    let mut total = ident;
    let mut has_total = false;

    for digit_index in (0..total_digits_count).rev() {
        if has_total {
            total = unsafe { total.mul_by_pow_2(w as u32) };
        }
        let scan_end = if all_trailing_short && digit_index >= short_limit_digits {
            first_short_idx
        } else {
            n
        };

        if scan_end == 0 {
            continue;
        }

        for b in &mut scratch.buckets[..buckets_count] {
            *b = ident;
        }

        for i in 0..scan_end {
            let digit = scratch.digits[i][digit_index] as i16;
            match digit.cmp(&0) {
                Ordering::Greater => {
                    let bi = (digit - 1) as usize;
                    unsafe {
                        scratch.buckets[bi] = scratch.buckets[bi].add_cached(&points[i]);
                    }
                }
                Ordering::Less => {
                    let bi = (-digit - 1) as usize;
                    unsafe {
                        scratch.buckets[bi] = scratch.buckets[bi].sub_cached(&points[i]);
                    }
                }
                Ordering::Equal => {}
            }
        }

        let mut intermediate = scratch.buckets[buckets_count - 1];
        let mut col_sum = scratch.buckets[buckets_count - 1];
        for i in (0..(buckets_count - 1)).rev() {
            unsafe {
                intermediate = intermediate.add_cached(&scratch.buckets[i].to_cached());
                col_sum = col_sum.add_cached(&intermediate.to_cached());
            }
        }

        if has_total {
            unsafe {
                total = total.add_cached(&col_sum.to_cached());
            }
        } else {
            total = col_sum;
            has_total = true;
        }
    }

    total
}

#[inline]
const fn fe51_from_bytes(bytes: &[u8; 32]) -> [u64; 5] {
    #[inline]
    const fn load8(input: &[u8], i: usize) -> u64 {
        (input[i] as u64)
            | ((input[i + 1] as u64) << 8)
            | ((input[i + 2] as u64) << 16)
            | ((input[i + 3] as u64) << 24)
            | ((input[i + 4] as u64) << 32)
            | ((input[i + 5] as u64) << 40)
            | ((input[i + 6] as u64) << 48)
            | ((input[i + 7] as u64) << 56)
    }
    [
        load8(bytes, 0) & LOW_51,
        (load8(bytes, 6) >> 3) & LOW_51,
        (load8(bytes, 12) >> 6) & LOW_51,
        (load8(bytes, 19) >> 1) & LOW_51,
        (load8(bytes, 24) >> 12) & LOW_51,
    ]
}

#[inline]
fn fe51_to_bytes(mut limbs: [u64; 5]) -> [u8; 32] {
    for _ in 0..2 {
        let c0 = limbs[0] >> 51;
        let c1 = limbs[1] >> 51;
        let c2 = limbs[2] >> 51;
        let c3 = limbs[3] >> 51;
        let c4 = limbs[4] >> 51;
        limbs[0] &= LOW_51;
        limbs[1] = (limbs[1] & LOW_51) + c0;
        limbs[2] = (limbs[2] & LOW_51) + c1;
        limbs[3] = (limbs[3] & LOW_51) + c2;
        limbs[4] = (limbs[4] & LOW_51) + c3;
        limbs[0] += c4 * 19;
    }

    let mut q = (limbs[0] + 19) >> 51;
    q = (limbs[1] + q) >> 51;
    q = (limbs[2] + q) >> 51;
    q = (limbs[3] + q) >> 51;
    q = (limbs[4] + q) >> 51;

    limbs[0] += 19 * q;
    limbs[1] += limbs[0] >> 51;
    limbs[0] &= LOW_51;
    limbs[2] += limbs[1] >> 51;
    limbs[1] &= LOW_51;
    limbs[3] += limbs[2] >> 51;
    limbs[2] &= LOW_51;
    limbs[4] += limbs[3] >> 51;
    limbs[3] &= LOW_51;
    limbs[4] &= LOW_51;

    let mut s = [0u8; 32];
    s[0] = limbs[0] as u8;
    s[1] = (limbs[0] >> 8) as u8;
    s[2] = (limbs[0] >> 16) as u8;
    s[3] = (limbs[0] >> 24) as u8;
    s[4] = (limbs[0] >> 32) as u8;
    s[5] = (limbs[0] >> 40) as u8;
    s[6] = ((limbs[0] >> 48) | (limbs[1] << 3)) as u8;
    s[7] = (limbs[1] >> 5) as u8;
    s[8] = (limbs[1] >> 13) as u8;
    s[9] = (limbs[1] >> 21) as u8;
    s[10] = (limbs[1] >> 29) as u8;
    s[11] = (limbs[1] >> 37) as u8;
    s[12] = ((limbs[1] >> 45) | (limbs[2] << 6)) as u8;
    s[13] = (limbs[2] >> 2) as u8;
    s[14] = (limbs[2] >> 10) as u8;
    s[15] = (limbs[2] >> 18) as u8;
    s[16] = (limbs[2] >> 26) as u8;
    s[17] = (limbs[2] >> 34) as u8;
    s[18] = (limbs[2] >> 42) as u8;
    s[19] = ((limbs[2] >> 50) | (limbs[3] << 1)) as u8;
    s[20] = (limbs[3] >> 7) as u8;
    s[21] = (limbs[3] >> 15) as u8;
    s[22] = (limbs[3] >> 23) as u8;
    s[23] = (limbs[3] >> 31) as u8;
    s[24] = (limbs[3] >> 39) as u8;
    s[25] = ((limbs[3] >> 47) | (limbs[4] << 4)) as u8;
    s[26] = (limbs[4] >> 4) as u8;
    s[27] = (limbs[4] >> 12) as u8;
    s[28] = (limbs[4] >> 20) as u8;
    s[29] = (limbs[4] >> 28) as u8;
    s[30] = (limbs[4] >> 36) as u8;
    s[31] = (limbs[4] >> 44) as u8;
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::{
        constants::ED25519_BASEPOINT_POINT,
        edwards::{CompressedEdwardsY, EdwardsPoint},
        traits::{IsIdentity, VartimeMultiscalarMul},
    };
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn avx2_decompress_and_pippenger_match_curve25519_dalek() {
        if !std::arch::is_x86_feature_detected!("avx2") {
            return;
        }
        let mut pubkeys = Vec::new();
        let mut r_bytes = Vec::new();
        let mut scalars = Vec::new();
        let mut dalek_pts = Vec::new();

        for i in 0..128u8 {
            let mut seed = [0u8; 32];
            seed[0] = i.wrapping_add(3);
            seed[17] = i.wrapping_mul(19);
            let sk = SigningKey::from_bytes(&seed);
            let pk = sk.verifying_key().to_bytes();
            let sig = sk.sign(&[i; 16]).to_bytes();
            let r: [u8; 32] = sig[0..32].try_into().unwrap();
            pubkeys.push(pk);
            r_bytes.push(r);
            dalek_pts.push(Some(CompressedEdwardsY(r).decompress().unwrap()));
            let sc_lo = ((u128::from(i) + 1) * 0x9e37_79b9_7f4a_7c15) | 1;
            scalars.push(Scalar::from(sc_lo));
        }

        // Verify 4-way R_i decompression rejects invalid & small-order points.
        let mut cached = Vec::with_capacity(128);
        for chunk in r_bytes.chunks_exact(4) {
            let arr: [&[u8; 32]; 4] = [
                chunk[0].as_slice().try_into().unwrap(),
                chunk[1].as_slice().try_into().unwrap(),
                chunk[2].as_slice().try_into().unwrap(),
                chunk[3].as_slice().try_into().unwrap(),
            ];
            let res = unsafe { decompress_4_non_weak_avx2(arr) }.expect("valid non-weak batch");
            cached.extend_from_slice(&res);
        }

        // Small-order identity point `[1, 0, ..., 0]` must be rejected.
        let id_bytes = [
            1u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
        ];
        assert!(
            unsafe {
                decompress_4_non_weak_avx2([&r_bytes[0], &id_bytes, &r_bytes[2], &r_bytes[3]])
            }
            .is_none()
        );

        // Compare `sum(s_i * R_i) - sum_ref == 0` where `sum_ref` is computed by dalek!
        let dalek_sum =
            EdwardsPoint::optional_multiscalar_mul(scalars.iter(), dalek_pts.iter().copied())
                .unwrap();
        let neg_dalek_sum = (-dalek_sum).compress().to_bytes();
        let neg_sum_cached = unsafe { decompress_single_non_weak_avx2(&neg_dalek_sum) }.unwrap();

        let mut test_scalars = Vec::with_capacity(129);
        test_scalars.push(Scalar::ONE);
        test_scalars.extend_from_slice(&scalars);

        let mut test_pts = Vec::with_capacity(129);
        test_pts.push(neg_sum_cached);
        test_pts.extend_from_slice(&cached);

        let mut bits = Vec::with_capacity(129);
        bits.push(256u16);
        bits.resize(129, 128u16);

        let mut scratch = Avx2MsmScratch::default();
        let sum = unsafe { avx2_pippenger_msm(&test_scalars, &test_pts, &bits, &mut scratch) };
        assert!(unsafe { sum.is_identity() });

        // Also test w=7 (550 points) and w=8 (2600 points) with both 64-bit and 128-bit short scalars
        // plus leading 256-bit scalars against curve25519-dalek.
        for &(total_n, max_bits) in &[
            (550usize, 64u16),
            (550usize, 128u16),
            (2600usize, 64u16),
            (2600usize, 128u16),
        ] {
            let lead_n = 12usize;
            let short_n = total_n - lead_n - 1;
            let mut msm_scalars = Vec::with_capacity(total_n);
            let mut msm_pts = Vec::with_capacity(total_n);
            let mut msm_dalek_pts = Vec::with_capacity(total_n - 1);
            let mut msm_bits = Vec::with_capacity(total_n);

            for j in 0..lead_n {
                let mut wide = [0u8; 64];
                wide[0] = (j as u8).wrapping_mul(17).wrapping_add(1);
                wide[31] = (j as u8).wrapping_add(5);
                let sc = Scalar::from_bytes_mod_order_wide(&wide);
                let idx = j % cached.len();
                msm_scalars.push(sc);
                msm_pts.push(cached[idx]);
                msm_dalek_pts.push(dalek_pts[idx]);
                msm_bits.push(256u16);
            }
            for j in 0..short_n {
                let sc = if max_bits == 64 {
                    let lo = ((j as u64)
                        .wrapping_add(1)
                        .wrapping_mul(0x9e37_79b9_7f4a_7c15))
                        | 1;
                    Scalar::from(lo)
                } else {
                    let lo = ((j as u128)
                        .wrapping_add(1)
                        .wrapping_mul(0x9e37_79b9_7f4a_7c15_d1b5_4a32_9f1e_7b3d))
                        | 1;
                    Scalar::from(lo)
                };
                let idx = (j * 5 + 3) % cached.len();
                msm_scalars.push(sc);
                msm_pts.push(cached[idx]);
                msm_dalek_pts.push(dalek_pts[idx]);
                msm_bits.push(max_bits);
            }

            let dalek_sum = EdwardsPoint::optional_multiscalar_mul(
                msm_scalars.iter(),
                msm_dalek_pts.iter().copied(),
            )
            .unwrap();
            let neg_dalek = (-dalek_sum).compress().to_bytes();
            let neg_cached = unsafe { decompress_single_non_weak_avx2(&neg_dalek) }.unwrap();
            msm_scalars.insert(0, Scalar::ONE);
            msm_pts.insert(0, neg_cached);
            msm_bits.insert(0, 256u16);

            let res =
                unsafe { avx2_pippenger_msm(&msm_scalars, &msm_pts, &msm_bits, &mut scratch) };
            assert!(
                unsafe { res.is_identity() },
                "mismatch for total_n={total_n} max_bits={max_bits}"
            );
        }
        let _ = ED25519_BASEPOINT_POINT.is_identity();
    }
}
