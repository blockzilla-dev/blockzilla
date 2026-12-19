//! Iterator-driven AVX2-backed batch Ed25519 verification with dense validator point caching.

use std::collections::HashMap;

use curve25519_dalek::{
    constants::ED25519_BASEPOINT_POINT,
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
    traits::{IsIdentity, VartimeMultiscalarMul},
};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};
use sha2::{Digest, Sha512};

#[cfg(target_arch = "x86_64")]
use crate::ed25519_avx2::{
    Avx2CachedPoint, Avx2MsmScratch, avx2_pippenger_msm, basepoint_cached_avx2,
    decompress_4_non_weak_avx2, decompress_single_non_weak_avx2,
};

/// Maximum dense 1-based registry IDs cached as pre-decompressed Edwards points (~12 MiB per worker).
pub const MAX_DENSE_CACHE_ENTRIES: usize = 32_768;

/// Bit-width mode for random batch-verification linear-combination scalars `z_i`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Ed25519BatchZMode {
    /// 128-bit transcript-derived `z_i` scalars (full 128-bit soundness per batch).
    #[default]
    Strict128Bit,
    /// 64-bit transcript-derived `z_i` scalars (halves `R_i` scalar limbs in Pippenger MSM; any batch mismatch still falls back to strict per-signature verification).
    Fast64Bit,
}

#[derive(Clone, Copy)]
struct CachedValidatorPoint {
    edwards: EdwardsPoint,
    #[cfg(target_arch = "x86_64")]
    avx2: Option<Avx2CachedPoint>,
}

/// One signature tuple to verify inside [`verify_ed25519_batch`] or [`verify_ed25519_batch_with_mode`].
#[derive(Debug, Clone, Copy)]
pub struct Ed25519BatchItem<'a> {
    pub message: &'a [u8],
    pub signature: &'a [u8; 64],
    pub pubkey: &'a [u8; 32],
    pub registry_id: Option<u32>,
}

/// Dense O(1) cache of pre-decompressed Ed25519 `EdwardsPoint`s indexed by low `registry.bin` IDs.
///
/// Usage-sorted Compact V2 registries place active mainnet validators at the start of
/// `registry.bin`, eliminating nearly 100% of `A` curve-point decompressions across blocks.
pub struct ValidatorPointCache {
    dense: Vec<Option<CachedValidatorPoint>>,
    #[cfg(target_arch = "x86_64")]
    avx2_enabled: bool,
}

impl ValidatorPointCache {
    pub fn new(registry_entries: u32) -> Self {
        let cap = (registry_entries as usize)
            .saturating_add(1)
            .min(MAX_DENSE_CACHE_ENTRIES);
        Self {
            dense: vec![None; cap],
            #[cfg(target_arch = "x86_64")]
            avx2_enabled: std::arch::is_x86_feature_detected!("avx2"),
        }
    }

    #[inline(always)]
    pub fn get_or_decompress(
        &mut self,
        pubkey: &[u8; 32],
        registry_id: Option<u32>,
    ) -> Option<EdwardsPoint> {
        self.get_or_decompress_cached(pubkey, registry_id)
            .map(|entry| entry.edwards)
    }

    #[inline(always)]
    fn get_or_decompress_cached(
        &mut self,
        pubkey: &[u8; 32],
        registry_id: Option<u32>,
    ) -> Option<CachedValidatorPoint> {
        if let Some(id) = registry_id {
            let idx = id as usize;
            if let Some(slot) = self.dense.get(idx)
                && let Some(pt) = *slot
            {
                return Some(pt);
            }
            let pt = self.decompress_entry(pubkey)?;
            if let Some(slot) = self.dense.get_mut(idx) {
                *slot = Some(pt);
            }
            return Some(pt);
        }
        self.decompress_entry(pubkey)
    }

    #[inline(always)]
    fn decompress_entry(&self, pubkey: &[u8; 32]) -> Option<CachedValidatorPoint> {
        let edwards = decompress_non_weak(pubkey)?;
        #[cfg(target_arch = "x86_64")]
        let avx2 = if self.avx2_enabled {
            unsafe { decompress_single_non_weak_avx2(pubkey) }
        } else {
            None
        };
        Some(CachedValidatorPoint {
            edwards,
            #[cfg(target_arch = "x86_64")]
            avx2,
        })
    }
}

#[inline(always)]
fn decompress_non_weak(pubkey: &[u8; 32]) -> Option<EdwardsPoint> {
    let pt = CompressedEdwardsY(*pubkey).decompress()?;
    if pt.is_small_order() {
        return None;
    }
    Some(pt)
}

#[derive(Clone, Copy)]
enum ValidatorSlot {
    Dense(usize),
    Overflow(usize),
}

/// Reusable heap buffers for [`verify_ed25519_batch`], eliminating steady-state allocations.
#[derive(Default)]
pub struct Ed25519BatchScratch {
    hrams: Vec<Scalar>,
    s_scalars: Vec<Scalar>,
    z_scalars: Vec<Scalar>,
    r_bytes: Vec<[u8; 32]>,
    a_slots: Vec<ValidatorSlot>,
    agg_stamp: Vec<u32>,
    agg_dense: Vec<Scalar>,
    touched_dense: Vec<usize>,
    overflow_map: HashMap<[u8; 32], usize>,
    overflow_agg: Vec<Scalar>,
    overflow_edwards: Vec<EdwardsPoint>,
    all_scalars: Vec<Scalar>,
    all_points: Vec<Option<EdwardsPoint>>,
    #[cfg(target_arch = "x86_64")]
    overflow_avx2: Vec<Avx2CachedPoint>,
    #[cfg(target_arch = "x86_64")]
    avx2_r_points: Vec<Avx2CachedPoint>,
    #[cfg(target_arch = "x86_64")]
    avx2_points: Vec<Avx2CachedPoint>,
    #[cfg(target_arch = "x86_64")]
    scalar_max_bits: Vec<u16>,
    #[cfg(target_arch = "x86_64")]
    avx2_msm: Avx2MsmScratch,
    stamp: u32,
}

/// Verify a batch of Ed25519 `(message, signature, pubkey)` items in a single iterator pass
/// (`(-sum z_i s_i) B + sum z_i R_i + sum (z_i h_i) A_i == 0`).
///
/// Uses canonical `s < L`, rejects weak/small-order `R` and `A` points, and derives deterministic
/// non-malleable 128-bit `z_i` coefficients from a SHA-512 transcript over every `(h_i, s_i)`.
pub fn verify_ed25519_batch<'a, I>(
    items: I,
    cache: &mut ValidatorPointCache,
    scratch: &mut Ed25519BatchScratch,
) -> bool
where
    I: IntoIterator<Item = Ed25519BatchItem<'a>>,
    I::IntoIter: ExactSizeIterator,
{
    verify_ed25519_batch_with_mode(items, cache, scratch, Ed25519BatchZMode::Strict128Bit)
}

/// Verify a batch of Ed25519 `(message, signature, pubkey)` items with selectable `z_i` bit width,
/// deduplicating repeated validator keys `A` and dispatching to 4-way AVX2 decompression + Pippenger MSM on `x86_64`.
pub fn verify_ed25519_batch_with_mode<'a, I>(
    items: I,
    cache: &mut ValidatorPointCache,
    scratch: &mut Ed25519BatchScratch,
    z_mode: Ed25519BatchZMode,
) -> bool
where
    I: IntoIterator<Item = Ed25519BatchItem<'a>>,
    I::IntoIter: ExactSizeIterator,
{
    let iter = items.into_iter();
    let n = iter.len();
    if n == 0 {
        return true;
    }
    if n == 1 {
        let mut iter = iter;
        let item = iter.next().expect("checked n == 1");
        return verify_ed25519_single_strict(item.pubkey, item.signature, item.message);
    }

    #[cfg(target_arch = "x86_64")]
    let use_avx2 = cache.avx2_enabled && basepoint_cached_avx2().is_some();
    #[cfg(not(target_arch = "x86_64"))]
    let use_avx2 = false;

    if scratch.agg_dense.len() < cache.dense.len() {
        scratch.agg_dense.resize(cache.dense.len(), Scalar::ZERO);
        scratch.agg_stamp.resize(cache.dense.len(), 0);
    }
    scratch.stamp = scratch.stamp.wrapping_add(1);
    if scratch.stamp == 0 {
        scratch.agg_stamp.fill(0);
        scratch.stamp = 1;
    }
    let stamp = scratch.stamp;

    scratch.hrams.clear();
    scratch.s_scalars.clear();
    scratch.z_scalars.clear();
    scratch.r_bytes.clear();
    scratch.a_slots.clear();
    scratch.touched_dense.clear();
    scratch.overflow_map.clear();
    scratch.overflow_agg.clear();
    scratch.overflow_edwards.clear();
    #[cfg(target_arch = "x86_64")]
    scratch.overflow_avx2.clear();

    scratch.hrams.reserve(n);
    scratch.s_scalars.reserve(n);
    scratch.z_scalars.reserve(n);
    scratch.r_bytes.reserve(n);
    scratch.a_slots.reserve(n);

    let mut transcript = Sha512::new();
    match z_mode {
        Ed25519BatchZMode::Strict128Bit => transcript.update(b"blockzilla/ed25519-batch/v1\0"),
        Ed25519BatchZMode::Fast64Bit => transcript.update(b"blockzilla/ed25519-batch64/v1\0"),
    }

    for item in iter {
        let r_bytes: [u8; 32] = item.signature[0..32].try_into().unwrap();
        let s_bytes: [u8; 32] = item.signature[32..64].try_into().unwrap();
        let Some(s_scalar) = Scalar::from_canonical_bytes(s_bytes).into_option() else {
            return false;
        };

        let mut sha = Sha512::new();
        sha.update(r_bytes);
        sha.update(item.pubkey);
        sha.update(item.message);
        let hram_bytes: [u8; 64] = sha.finalize().into();

        transcript.update(hram_bytes);
        transcript.update(s_bytes);

        let slot = if let Some(id) = item.registry_id
            && (id as usize) < cache.dense.len()
        {
            let idx = id as usize;
            if cache.dense[idx].is_none() {
                let Some(entry) = cache.decompress_entry(item.pubkey) else {
                    return false;
                };
                cache.dense[idx] = Some(entry);
            }
            ValidatorSlot::Dense(idx)
        } else if let Some(&ov_idx) = scratch.overflow_map.get(item.pubkey) {
            ValidatorSlot::Overflow(ov_idx)
        } else {
            let ov_idx = scratch.overflow_agg.len();
            scratch.overflow_map.insert(*item.pubkey, ov_idx);
            scratch.overflow_agg.push(Scalar::ZERO);
            if use_avx2 {
                #[cfg(target_arch = "x86_64")]
                {
                    let Some(pt) = (unsafe { decompress_single_non_weak_avx2(item.pubkey) }) else {
                        return false;
                    };
                    scratch.overflow_avx2.push(pt);
                }
            } else {
                let Some(pt) = decompress_non_weak(item.pubkey) else {
                    return false;
                };
                scratch.overflow_edwards.push(pt);
            }
            ValidatorSlot::Overflow(ov_idx)
        };

        scratch.r_bytes.push(r_bytes);
        scratch
            .hrams
            .push(Scalar::from_bytes_mod_order_wide(&hram_bytes));
        scratch.s_scalars.push(s_scalar);
        scratch.a_slots.push(slot);
    }

    let seed: [u8; 64] = transcript.finalize().into();
    let mut counter: u64 = 0;
    let mut z_block = [0u8; 64];
    let mut z_off = 64usize;
    let mut b_coeff = Scalar::ZERO;
    let z_step = match z_mode {
        Ed25519BatchZMode::Strict128Bit => 16usize,
        Ed25519BatchZMode::Fast64Bit => 8usize,
    };

    for i in 0..n {
        if z_off + z_step > 64 {
            let mut h = Sha512::new();
            h.update(seed);
            h.update(counter.to_le_bytes());
            z_block = h.finalize().into();
            counter += 1;
            z_off = 0;
        }
        let z = match z_mode {
            Ed25519BatchZMode::Strict128Bit => {
                let z_lo = u128::from_le_bytes(z_block[z_off..z_off + 16].try_into().unwrap()) | 1;
                Scalar::from(z_lo)
            }
            Ed25519BatchZMode::Fast64Bit => {
                let z_lo = u64::from_le_bytes(z_block[z_off..z_off + 8].try_into().unwrap()) | 1;
                Scalar::from(z_lo)
            }
        };
        z_off += z_step;
        b_coeff += z * scratch.s_scalars[i];
        scratch.z_scalars.push(z);

        let zh = z * scratch.hrams[i];
        match scratch.a_slots[i] {
            ValidatorSlot::Dense(idx) => {
                if scratch.agg_stamp[idx] != stamp {
                    scratch.agg_stamp[idx] = stamp;
                    scratch.agg_dense[idx] = zh;
                    scratch.touched_dense.push(idx);
                } else {
                    scratch.agg_dense[idx] += zh;
                }
            }
            ValidatorSlot::Overflow(ov_idx) => {
                scratch.overflow_agg[ov_idx] += zh;
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    if use_avx2 {
        return unsafe { verify_batch_avx2(cache, scratch, b_coeff, z_mode) };
    }

    let unique_a = scratch.touched_dense.len() + scratch.overflow_edwards.len();
    let total_terms = 1 + unique_a + n;
    scratch.all_scalars.clear();
    scratch.all_points.clear();
    scratch.all_scalars.reserve(total_terms);
    scratch.all_points.reserve(total_terms);

    // Put `[B, A_0..A_v, R_0..R_{n-1}]` in unified order.
    scratch.all_scalars.push(-b_coeff);
    scratch.all_points.push(Some(ED25519_BASEPOINT_POINT));

    for &idx in &scratch.touched_dense {
        let Some(entry) = cache.dense[idx] else {
            return false;
        };
        scratch.all_scalars.push(scratch.agg_dense[idx]);
        scratch.all_points.push(Some(entry.edwards));
    }
    for (ov_idx, &pt) in scratch.overflow_edwards.iter().enumerate() {
        scratch.all_scalars.push(scratch.overflow_agg[ov_idx]);
        scratch.all_points.push(Some(pt));
    }
    for (i, r_bytes) in scratch.r_bytes.iter().enumerate() {
        let Some(r_point) = decompress_non_weak(r_bytes) else {
            return false;
        };
        scratch.all_scalars.push(scratch.z_scalars[i]);
        scratch.all_points.push(Some(r_point));
    }

    EdwardsPoint::optional_multiscalar_mul(
        scratch.all_scalars.iter(),
        scratch.all_points.iter().copied(),
    )
    .is_some_and(|sum| sum.is_identity())
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn verify_batch_avx2(
    cache: &ValidatorPointCache,
    scratch: &mut Ed25519BatchScratch,
    b_coeff: Scalar,
    z_mode: Ed25519BatchZMode,
) -> bool {
    let Some(basepoint) = basepoint_cached_avx2() else {
        return false;
    };
    let n = scratch.r_bytes.len();
    scratch.avx2_r_points.clear();
    scratch.avx2_r_points.reserve(n);

    let mut i = 0usize;
    while i + 4 <= n {
        let r4 = [
            &scratch.r_bytes[i],
            &scratch.r_bytes[i + 1],
            &scratch.r_bytes[i + 2],
            &scratch.r_bytes[i + 3],
        ];
        let Some(pts) = (unsafe { decompress_4_non_weak_avx2(r4) }) else {
            return false;
        };
        scratch.avx2_r_points.extend_from_slice(&pts);
        i += 4;
    }
    while i < n {
        let Some(pt) = (unsafe { decompress_single_non_weak_avx2(&scratch.r_bytes[i]) }) else {
            return false;
        };
        scratch.avx2_r_points.push(pt);
        i += 1;
    }

    let unique_a = scratch.touched_dense.len() + scratch.overflow_avx2.len();
    let total_terms = 1 + unique_a + n;
    scratch.all_scalars.clear();
    scratch.avx2_points.clear();
    scratch.scalar_max_bits.clear();
    scratch.all_scalars.reserve(total_terms);
    scratch.avx2_points.reserve(total_terms);
    scratch.scalar_max_bits.reserve(total_terms);

    // Lay out `[B, A_0..A_v (256-bit), R_0..R_{n-1} (64/128-bit)]` so upper MSM columns skip all `R_i`.
    scratch.all_scalars.push(-b_coeff);
    scratch.avx2_points.push(basepoint);
    scratch.scalar_max_bits.push(256);

    for &idx in &scratch.touched_dense {
        let Some(entry) = cache.dense[idx] else {
            return false;
        };
        let Some(avx2_pt) = entry.avx2 else {
            return false;
        };
        scratch.all_scalars.push(scratch.agg_dense[idx]);
        scratch.avx2_points.push(avx2_pt);
        scratch.scalar_max_bits.push(256);
    }
    for (ov_idx, &avx2_pt) in scratch.overflow_avx2.iter().enumerate() {
        scratch.all_scalars.push(scratch.overflow_agg[ov_idx]);
        scratch.avx2_points.push(avx2_pt);
        scratch.scalar_max_bits.push(256);
    }

    let z_max_bits = match z_mode {
        Ed25519BatchZMode::Strict128Bit => 128u16,
        Ed25519BatchZMode::Fast64Bit => 64u16,
    };
    scratch.all_scalars.extend_from_slice(&scratch.z_scalars);
    scratch
        .avx2_points
        .extend_from_slice(&scratch.avx2_r_points);
    scratch.scalar_max_bits.resize(total_terms, z_max_bits);

    let sum = unsafe {
        avx2_pippenger_msm(
            &scratch.all_scalars,
            &scratch.avx2_points,
            &scratch.scalar_max_bits,
            &mut scratch.avx2_msm,
        )
    };
    unsafe { sum.is_identity() }
}

/// Strict single-signature check rejecting weak/small-order keys, small-order `R`, and `s >= L`.
#[inline]
pub fn verify_ed25519_single_strict(pubkey: &[u8; 32], sig: &[u8; 64], message: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    let sig = Ed25519Signature::from_bytes(sig);
    vk.verify_strict(message, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn batch_verify_valid_cache_hit_and_rejects_corruption() {
        let mut pubkeys = Vec::with_capacity(64);
        let mut messages = Vec::with_capacity(64);
        let mut sigs = Vec::with_capacity(64);
        let mut reg_ids = Vec::with_capacity(64);

        for i in 0..64u8 {
            let mut seed = [0u8; 32];
            seed[0] = i.wrapping_add(1);
            seed[31] = i.wrapping_mul(7);
            let sk = SigningKey::from_bytes(&seed);
            let pk = sk.verifying_key().to_bytes();
            let msg = format!("blockzilla-sdk-ed25519-batch-{i}").into_bytes();
            let sig = sk.sign(&msg).to_bytes();
            pubkeys.push(pk);
            messages.push(msg);
            sigs.push(sig);
            reg_ids.push(Some(u32::from(i) + 1));
        }

        let mut cache = ValidatorPointCache::new(64);
        let mut scratch = Ed25519BatchScratch::default();

        let run_batch = |msgs: &[Vec<u8>],
                         sgs: &[[u8; 64]],
                         c: &mut ValidatorPointCache,
                         sc: &mut Ed25519BatchScratch,
                         mode: Ed25519BatchZMode| {
            verify_ed25519_batch_with_mode(
                (0..msgs.len()).map(|i| Ed25519BatchItem {
                    message: &msgs[i],
                    signature: &sgs[i],
                    pubkey: &pubkeys[i],
                    registry_id: reg_ids[i],
                }),
                c,
                sc,
                mode,
            )
        };

        assert!(run_batch(
            &messages,
            &sigs,
            &mut cache,
            &mut scratch,
            Ed25519BatchZMode::Strict128Bit,
        ));
        assert!(run_batch(
            &messages,
            &sigs,
            &mut cache,
            &mut scratch,
            Ed25519BatchZMode::Fast64Bit,
        ));
        // Second pass exercises ValidatorPointCache hit path with zero scratch reallocations.
        let cap_before = (
            scratch.hrams.capacity(),
            scratch.all_scalars.capacity(),
            scratch.r_bytes.capacity(),
        );
        assert!(run_batch(
            &messages,
            &sigs,
            &mut cache,
            &mut scratch,
            Ed25519BatchZMode::Fast64Bit,
        ));
        assert_eq!(
            cap_before,
            (
                scratch.hrams.capacity(),
                scratch.all_scalars.capacity(),
                scratch.r_bytes.capacity(),
            )
        );

        messages[17][3] ^= 0x01;
        assert!(!run_batch(
            &messages,
            &sigs,
            &mut cache,
            &mut scratch,
            Ed25519BatchZMode::Fast64Bit,
        ));
        messages[17][3] ^= 0x01;

        sigs[40][10] ^= 0x80;
        assert!(!run_batch(
            &messages,
            &sigs,
            &mut cache,
            &mut scratch,
            Ed25519BatchZMode::Strict128Bit,
        ));
        sigs[40][10] ^= 0x80;

        sigs[0][32..64].fill(0xff);
        assert!(!run_batch(
            &messages,
            &sigs,
            &mut cache,
            &mut scratch,
            Ed25519BatchZMode::Fast64Bit,
        ));
    }

    #[test]
    fn batch_verify_dedup_repeated_and_overflow_validators() {
        let mut pubkeys = Vec::new();
        let mut messages = Vec::new();
        let mut sigs = Vec::new();
        let mut reg_ids = Vec::new();

        for i in 0..8u8 {
            let mut seed = [0u8; 32];
            seed[0] = i.wrapping_add(10);
            seed[15] = i.wrapping_mul(13);
            let sk = SigningKey::from_bytes(&seed);
            let pk = sk.verifying_key().to_bytes();
            let reg_id = if i < 5 { Some(u32::from(i) + 1) } else { None };
            for rep in 0..32u8 {
                let msg = format!("dedup-msg-{i}-{rep}").into_bytes();
                let sig = sk.sign(&msg).to_bytes();
                pubkeys.push(pk);
                messages.push(msg);
                sigs.push(sig);
                reg_ids.push(reg_id);
            }
        }

        let mut cache = ValidatorPointCache::new(6);
        let mut scratch = Ed25519BatchScratch::default();

        for mode in [
            Ed25519BatchZMode::Strict128Bit,
            Ed25519BatchZMode::Fast64Bit,
        ] {
            let run =
                |msgs: &[Vec<u8>], c: &mut ValidatorPointCache, sc: &mut Ed25519BatchScratch| {
                    verify_ed25519_batch_with_mode(
                        (0..msgs.len()).map(|i| Ed25519BatchItem {
                            message: &msgs[i],
                            signature: &sigs[i],
                            pubkey: &pubkeys[i],
                            registry_id: reg_ids[i],
                        }),
                        c,
                        sc,
                        mode,
                    )
                };
            assert!(run(&messages, &mut cache, &mut scratch));
            assert!(run(&messages, &mut cache, &mut scratch));

            messages[211][2] ^= 0x04;
            assert!(!run(&messages, &mut cache, &mut scratch));
            messages[211][2] ^= 0x04;
        }
    }
}
