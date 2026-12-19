//! Single-cache-line (64-byte / 512-bit) Blocked Bloom Filter for L1 sorted runs.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(align(64))]
struct CacheBlock([u64; 8]);

#[derive(Debug, Clone)]
pub struct BlockedBloomFilter {
    blocks: Box<[CacheBlock]>,
    k: u32,
}

impl BlockedBloomFilter {
    pub fn empty() -> Self {
        Self {
            blocks: Box::new([]),
            k: 0,
        }
    }

    pub fn new(expected_items: usize, bits_per_key: usize) -> Self {
        if expected_items == 0 {
            return Self::empty();
        }
        let bpk = bits_per_key.max(2);
        let num_blocks = expected_items.saturating_mul(bpk).div_ceil(512).max(1);
        let k = ((bpk as f64) * std::f64::consts::LN_2)
            .round()
            .clamp(2.0, 10.0) as u32;
        Self {
            blocks: vec![CacheBlock([0u64; 8]); num_blocks].into_boxed_slice(),
            k,
        }
    }

    #[inline]
    pub fn heap_bytes(&self) -> usize {
        self.blocks.len() * 64
    }

    #[inline]
    pub fn insert(&mut self, key64: u64) {
        if self.blocks.is_empty() {
            return;
        }
        let (h1, mut h2) = hash_pair(key64);
        let b = ((u128::from(h1) * (self.blocks.len() as u128)) >> 64) as usize;
        let block = &mut self.blocks[b].0;
        for _ in 0..self.k {
            let pos = (h2 >> 55) as usize & 511;
            block[pos >> 6] |= 1u64 << (pos & 63);
            h2 = h2.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(19);
        }
    }

    #[inline]
    pub fn may_contain(&self, key64: u64) -> bool {
        if self.blocks.is_empty() {
            return false;
        }
        let (h1, mut h2) = hash_pair(key64);
        let b = ((u128::from(h1) * (self.blocks.len() as u128)) >> 64) as usize;
        let block = &self.blocks[b].0;
        for _ in 0..self.k {
            let pos = (h2 >> 55) as usize & 511;
            if (block[pos >> 6] & (1u64 << (pos & 63))) == 0 {
                return false;
            }
            h2 = h2.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(19);
        }
        true
    }
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
fn hash_pair(key64: u64) -> (u64, u64) {
    let h1 = splitmix64(key64);
    let h2 = splitmix64(h1 ^ 0x243f_6a88_85a3_08d3);
    (h1, h2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::solana_message_hash;

    #[test]
    fn blocked_bloom_has_zero_fn_and_low_fp() {
        let n = 25_000usize;
        let mut bloom = BlockedBloomFilter::new(n, 12);
        for i in 0..n {
            let h = solana_message_hash(&(i as u64).to_le_bytes());
            bloom.insert(u64::from_be_bytes(h[0..8].try_into().unwrap()));
        }
        for i in 0..n {
            let h = solana_message_hash(&(i as u64).to_le_bytes());
            assert!(bloom.may_contain(u64::from_be_bytes(h[0..8].try_into().unwrap())));
        }
        let fp = (n..n + 50_000)
            .filter(|i| {
                let h = solana_message_hash(&(*i as u64).to_le_bytes());
                bloom.may_contain(u64::from_be_bytes(h[0..8].try_into().unwrap()))
            })
            .count();
        assert!(fp < 500, "unexpected FP {fp}/50000");
    }
}
