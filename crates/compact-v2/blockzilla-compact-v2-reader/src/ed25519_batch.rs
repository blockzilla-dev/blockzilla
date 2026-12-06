//! Iterator-driven AVX2-backed batch Ed25519 verification with dense validator point caching.

use curve25519_dalek::{
    constants::ED25519_BASEPOINT_POINT,
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
    traits::{IsIdentity, VartimeMultiscalarMul},
};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};
use sha2::{Digest, Sha512};

/// Maximum dense 1-based registry IDs cached as pre-decompressed Edwards points (~12 MiB per worker).
pub const MAX_DENSE_CACHE_ENTRIES: usize = 32_768;

/// One signature tuple to verify inside [`verify_ed25519_batch`].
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
    dense: Vec<Option<EdwardsPoint>>,
}

impl ValidatorPointCache {
    pub fn new(registry_entries: u32) -> Self {
        let cap = (registry_entries as usize)
            .saturating_add(1)
            .min(MAX_DENSE_CACHE_ENTRIES);
        Self {
            dense: vec![None; cap],
        }
    }

    #[inline(always)]
    pub fn get_or_decompress(
        &mut self,
        pubkey: &[u8; 32],
        registry_id: Option<u32>,
    ) -> Option<EdwardsPoint> {
        if let Some(id) = registry_id {
            let idx = id as usize;
            if let Some(slot) = self.dense.get(idx)
                && let Some(pt) = *slot
            {
                return Some(pt);
            }
            let pt = decompress_non_weak(pubkey)?;
            if let Some(slot) = self.dense.get_mut(idx) {
                *slot = Some(pt);
            }
            return Some(pt);
        }
        decompress_non_weak(pubkey)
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

/// Reusable heap buffers for [`verify_ed25519_batch`], eliminating steady-state allocations.
#[derive(Default)]
pub struct Ed25519BatchScratch {
    hrams: Vec<Scalar>,
    s_scalars: Vec<Scalar>,
    z_scalars: Vec<Scalar>,
    all_scalars: Vec<Scalar>,
    all_points: Vec<Option<EdwardsPoint>>,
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

    scratch.hrams.clear();
    scratch.s_scalars.clear();
    scratch.z_scalars.clear();
    scratch.all_scalars.clear();
    scratch.all_points.clear();

    scratch.hrams.reserve(n);
    scratch.s_scalars.reserve(n);
    scratch.z_scalars.reserve(n);
    scratch.all_scalars.reserve(1 + 2 * n);
    scratch.all_points.resize(1 + 2 * n, None);
    scratch.all_points[0] = Some(ED25519_BASEPOINT_POINT);

    let mut transcript = Sha512::new();
    transcript.update(b"blockzilla/ed25519-batch/v1\0");

    for (i, item) in iter.enumerate() {
        let r_bytes: [u8; 32] = item.signature[0..32].try_into().unwrap();
        let Some(r_point) = decompress_non_weak(&r_bytes) else {
            return false;
        };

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

        let Some(a_point) = cache.get_or_decompress(item.pubkey, item.registry_id) else {
            return false;
        };

        scratch.hrams.push(Scalar::from_bytes_mod_order_wide(&hram_bytes));
        scratch.s_scalars.push(s_scalar);
        scratch.all_points[1 + i] = Some(r_point);
        scratch.all_points[1 + n + i] = Some(a_point);
    }

    let seed: [u8; 64] = transcript.finalize().into();
    let mut counter: u64 = 0;
    let mut z_block = [0u8; 64];
    let mut z_off = 64usize;
    let mut b_coeff = Scalar::ZERO;

    for i in 0..n {
        if z_off + 16 > 64 {
            let mut h = Sha512::new();
            h.update(seed);
            h.update(counter.to_le_bytes());
            z_block = h.finalize().into();
            counter += 1;
            z_off = 0;
        }
        let z_lo = u128::from_le_bytes(z_block[z_off..z_off + 16].try_into().unwrap()) | 1;
        z_off += 16;
        let z = Scalar::from(z_lo);
        b_coeff += z * scratch.s_scalars[i];
        scratch.z_scalars.push(z);
    }

    scratch.all_scalars.push(-b_coeff);
    scratch.all_scalars.extend_from_slice(&scratch.z_scalars);
    for i in 0..n {
        scratch
            .all_scalars
            .push(scratch.z_scalars[i] * scratch.hrams[i]);
    }

    EdwardsPoint::optional_multiscalar_mul(
        scratch.all_scalars.iter(),
        scratch.all_points.iter().copied(),
    )
    .is_some_and(|sum| sum.is_identity())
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
                         sc: &mut Ed25519BatchScratch| {
            verify_ed25519_batch(
                (0..msgs.len()).map(|i| Ed25519BatchItem {
                    message: &msgs[i],
                    signature: &sgs[i],
                    pubkey: &pubkeys[i],
                    registry_id: reg_ids[i],
                }),
                c,
                sc,
            )
        };

        assert!(run_batch(&messages, &sigs, &mut cache, &mut scratch));
        // Second pass exercises ValidatorPointCache hit path with zero scratch reallocations.
        let cap_before = (
            scratch.hrams.capacity(),
            scratch.all_scalars.capacity(),
            scratch.all_points.capacity(),
        );
        assert!(run_batch(&messages, &sigs, &mut cache, &mut scratch));
        assert_eq!(
            cap_before,
            (
                scratch.hrams.capacity(),
                scratch.all_scalars.capacity(),
                scratch.all_points.capacity(),
            )
        );

        messages[17][3] ^= 0x01;
        assert!(!run_batch(&messages, &sigs, &mut cache, &mut scratch));
        messages[17][3] ^= 0x01;

        sigs[40][10] ^= 0x80;
        assert!(!run_batch(&messages, &sigs, &mut cache, &mut scratch));
        sigs[40][10] ^= 0x80;

        sigs[0][32..64].fill(0xff);
        assert!(!run_batch(&messages, &sigs, &mut cache, &mut scratch));
    }
}
