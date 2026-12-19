//! 8-way AVX2 multi-message BLAKE3 kernel and length-grouped domain batcher.
//!
//! Hashes 8 independent short messages (`<= 1024` bytes each, such as canonical Solana
//! transactions) in parallel using 256-bit AVX2 lanes (`__m256i`), avoiding `blake3::hash`'s
//! single-message `sse41` dispatch while matching `blake3::hash` bit-for-bit across all lengths.

use crate::signed_message_stream::SignedMessageSink;

const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;
const OUT_LEN: usize = 32;

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;

const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const MSG_SCHEDULE: [[usize; 16]; 7] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
];

/// Compute canonical 32-byte BLAKE3 hashes for 8 messages simultaneously.
///
/// Uses the 8-lane AVX2 kernel when running on `x86_64` with AVX2 and every input is `<= 1024`
/// bytes; otherwise falls back cleanly to exact portable BLAKE3.
#[inline]
pub fn hash_8_short_blake3(inputs: [&[u8]; 8], out: &mut [[u8; 32]; 8]) {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2")
            && inputs.iter().all(|s| s.len() <= CHUNK_LEN)
        {
            // SAFETY: `is_x86_feature_detected!("avx2")` verified and all inputs <= 1024 bytes.
            unsafe {
                hash_8_short_blake3_avx2(inputs, out);
            }
            return;
        }
    }
    for (dst, src) in out.iter_mut().zip(inputs) {
        *dst = blake3_hash_portable(src);
    }
}

/// Compute canonical 32-byte BLAKE3 hash for an arbitrary-length slice (portable reference).
pub fn blake3_hash_portable(input: &[u8]) -> [u8; 32] {
    if input.len() <= CHUNK_LEN {
        return compress_chunk_portable(input, 0, ROOT);
    }
    let mut stack = [[0u32; 8]; 54];
    let mut stack_len = 0usize;
    let mut chunk_idx = 0u64;
    let total_chunks = input.len().div_ceil(CHUNK_LEN);

    for (pos, chunk) in input.chunks(CHUNK_LEN).enumerate() {
        let is_last = pos + 1 == total_chunks;
        if is_last {
            // Delay finishing root until parents merge below.
            let mut cv = compress_chunk_words(chunk, chunk_idx, 0);
            while stack_len > 0 {
                stack_len -= 1;
                let left = stack[stack_len];
                let flags = PARENT | if stack_len == 0 { ROOT } else { 0 };
                cv = compress_parent_words(&left, &cv, flags);
            }
            return words_to_bytes(&cv);
        }
        let mut new_cv = compress_chunk_words(chunk, chunk_idx, 0);
        chunk_idx += 1;
        let mut total = chunk_idx;
        while total & 1 == 0 {
            stack_len -= 1;
            new_cv = compress_parent_words(&stack[stack_len], &new_cv, PARENT);
            total >>= 1;
        }
        stack[stack_len] = new_cv;
        stack_len += 1;
    }
    unreachable!("non-empty loop above handles all > 1024 byte inputs")
}

#[inline(always)]
fn portable_g(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(x);
    s[d] = (s[d] ^ s[a]).rotate_right(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(12);
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(y);
    s[d] = (s[d] ^ s[a]).rotate_right(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(7);
}

#[inline(always)]
fn compress_block_words(
    cv: &[u32; 8],
    m: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 8] {
    let mut s = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    for sched in MSG_SCHEDULE {
        portable_g(&mut s, 0, 4, 8, 12, m[sched[0]], m[sched[1]]);
        portable_g(&mut s, 1, 5, 9, 13, m[sched[2]], m[sched[3]]);
        portable_g(&mut s, 2, 6, 10, 14, m[sched[4]], m[sched[5]]);
        portable_g(&mut s, 3, 7, 11, 15, m[sched[6]], m[sched[7]]);
        portable_g(&mut s, 0, 5, 10, 15, m[sched[8]], m[sched[9]]);
        portable_g(&mut s, 1, 6, 11, 12, m[sched[10]], m[sched[11]]);
        portable_g(&mut s, 2, 7, 8, 13, m[sched[12]], m[sched[13]]);
        portable_g(&mut s, 3, 4, 9, 14, m[sched[14]], m[sched[15]]);
    }
    [
        s[0] ^ s[8],
        s[1] ^ s[9],
        s[2] ^ s[10],
        s[3] ^ s[11],
        s[4] ^ s[12],
        s[5] ^ s[13],
        s[6] ^ s[14],
        s[7] ^ s[15],
    ]
}

#[inline(always)]
fn block_bytes_to_words(bytes: &[u8]) -> [u32; 16] {
    let mut buf = [0u8; BLOCK_LEN];
    buf[..bytes.len()].copy_from_slice(bytes);
    let mut words = [0u32; 16];
    for (w, c) in words.iter_mut().zip(buf.chunks_exact(4)) {
        *w = u32::from_le_bytes(c.try_into().unwrap());
    }
    words
}

fn compress_chunk_words(chunk: &[u8], counter: u64, root_flag: u32) -> [u32; 8] {
    let mut cv = IV;
    if chunk.is_empty() {
        let m = [0u32; 16];
        return compress_block_words(&cv, &m, counter, 0, CHUNK_START | CHUNK_END | root_flag);
    }
    let blocks = chunk.len().div_ceil(BLOCK_LEN);
    for (idx, block) in chunk.chunks(BLOCK_LEN).enumerate() {
        let m = block_bytes_to_words(block);
        let mut flags = 0u32;
        if idx == 0 {
            flags |= CHUNK_START;
        }
        if idx + 1 == blocks {
            flags |= CHUNK_END | root_flag;
        }
        cv = compress_block_words(&cv, &m, counter, block.len() as u32, flags);
    }
    cv
}

fn compress_chunk_portable(chunk: &[u8], counter: u64, root_flag: u32) -> [u8; 32] {
    words_to_bytes(&compress_chunk_words(chunk, counter, root_flag))
}

#[inline]
fn compress_parent_words(left: &[u32; 8], right: &[u32; 8], flags: u32) -> [u32; 8] {
    let mut m = [0u32; 16];
    m[..8].copy_from_slice(left);
    m[8..].copy_from_slice(right);
    compress_block_words(&IV, &m, 0, BLOCK_LEN as u32, flags)
}

#[inline]
fn words_to_bytes(words: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; OUT_LEN];
    for (dst, &w) in out.chunks_exact_mut(4).zip(words) {
        dst.copy_from_slice(&w.to_le_bytes());
    }
    out
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn avx2_transpose8(rows: &mut [core::arch::x86_64::__m256i; 8]) {
    use core::arch::x86_64::*;
    let t0 = _mm256_unpacklo_epi32(rows[0], rows[1]);
    let t1 = _mm256_unpackhi_epi32(rows[0], rows[1]);
    let t2 = _mm256_unpacklo_epi32(rows[2], rows[3]);
    let t3 = _mm256_unpackhi_epi32(rows[2], rows[3]);
    let t4 = _mm256_unpacklo_epi32(rows[4], rows[5]);
    let t5 = _mm256_unpackhi_epi32(rows[4], rows[5]);
    let t6 = _mm256_unpacklo_epi32(rows[6], rows[7]);
    let t7 = _mm256_unpackhi_epi32(rows[6], rows[7]);

    let s0 = _mm256_unpacklo_epi64(t0, t2);
    let s1 = _mm256_unpackhi_epi64(t0, t2);
    let s2 = _mm256_unpacklo_epi64(t1, t3);
    let s3 = _mm256_unpackhi_epi64(t1, t3);
    let s4 = _mm256_unpacklo_epi64(t4, t6);
    let s5 = _mm256_unpackhi_epi64(t4, t6);
    let s6 = _mm256_unpacklo_epi64(t5, t7);
    let s7 = _mm256_unpackhi_epi64(t5, t7);

    rows[0] = _mm256_permute2x128_si256(s0, s4, 0x20);
    rows[1] = _mm256_permute2x128_si256(s1, s5, 0x20);
    rows[2] = _mm256_permute2x128_si256(s2, s6, 0x20);
    rows[3] = _mm256_permute2x128_si256(s3, s7, 0x20);
    rows[4] = _mm256_permute2x128_si256(s0, s4, 0x31);
    rows[5] = _mm256_permute2x128_si256(s1, s5, 0x31);
    rows[6] = _mm256_permute2x128_si256(s2, s6, 0x31);
    rows[7] = _mm256_permute2x128_si256(s3, s7, 0x31);
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
#[allow(unused_unsafe)]
unsafe fn avx2_rotr16(
    x: core::arch::x86_64::__m256i,
    shuf16: core::arch::x86_64::__m256i,
) -> core::arch::x86_64::__m256i {
    unsafe { core::arch::x86_64::_mm256_shuffle_epi8(x, shuf16) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
#[allow(unused_unsafe)]
unsafe fn avx2_rotr8(
    x: core::arch::x86_64::__m256i,
    shuf8: core::arch::x86_64::__m256i,
) -> core::arch::x86_64::__m256i {
    unsafe { core::arch::x86_64::_mm256_shuffle_epi8(x, shuf8) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn avx2_rotr12(x: core::arch::x86_64::__m256i) -> core::arch::x86_64::__m256i {
    use core::arch::x86_64::*;
    _mm256_or_si256(_mm256_srli_epi32(x, 12), _mm256_slli_epi32(x, 20))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn avx2_rotr7(x: core::arch::x86_64::__m256i) -> core::arch::x86_64::__m256i {
    use core::arch::x86_64::*;
    _mm256_or_si256(_mm256_srli_epi32(x, 7), _mm256_slli_epi32(x, 25))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn hash_8_short_blake3_avx2(inputs: [&[u8]; 8], out: &mut [[u8; 32]; 8]) {
    use core::arch::x86_64::*;

    let mut num_blocks = [1usize; 8];
    let mut max_blocks = 1usize;
    for (i, s) in inputs.iter().enumerate() {
        let nb = if s.is_empty() {
            1
        } else {
            s.len().div_ceil(BLOCK_LEN)
        };
        num_blocks[i] = nb;
        max_blocks = max_blocks.max(nb);
    }

    let shuf16 = _mm256_set_epi8(
        13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2, 13, 12, 15, 14, 9, 8, 11, 10, 5, 4,
        7, 6, 1, 0, 3, 2,
    );
    let shuf8 = _mm256_set_epi8(
        12, 15, 14, 13, 8, 11, 10, 9, 4, 7, 6, 5, 0, 3, 2, 1, 12, 15, 14, 13, 8, 11, 10, 9, 4, 7,
        6, 5, 0, 3, 2, 1,
    );

    let mut cv = [
        _mm256_set1_epi32(IV[0] as i32),
        _mm256_set1_epi32(IV[1] as i32),
        _mm256_set1_epi32(IV[2] as i32),
        _mm256_set1_epi32(IV[3] as i32),
        _mm256_set1_epi32(IV[4] as i32),
        _mm256_set1_epi32(IV[5] as i32),
        _mm256_set1_epi32(IV[6] as i32),
        _mm256_set1_epi32(IV[7] as i32),
    ];
    let iv0 = cv[0];
    let iv1 = cv[1];
    let iv2 = cv[2];
    let iv3 = cv[3];
    let zero = _mm256_setzero_si256();

    for b in 0..max_blocks {
        let mut active = [0i32; 8];
        let mut block_lens = [0i32; 8];
        let mut flags = [0i32; 8];
        let mut lo_rows = [zero; 8];
        let mut hi_rows = [zero; 8];

        let off = b * BLOCK_LEN;
        for lane in 0..8 {
            if b < num_blocks[lane] {
                active[lane] = -1;
                let s = inputs[lane];
                let rem = s.len().saturating_sub(off);
                let take = rem.min(BLOCK_LEN);
                block_lens[lane] = take as i32;
                let mut f = 0u32;
                if b == 0 {
                    f |= CHUNK_START;
                }
                if b + 1 == num_blocks[lane] {
                    f |= CHUNK_END | ROOT;
                }
                flags[lane] = f as i32;

                if take == BLOCK_LEN {
                    // SAFETY: `off + 64 <= s.len()`.
                    unsafe {
                        let ptr = s.as_ptr().add(off);
                        lo_rows[lane] = _mm256_loadu_si256(ptr as *const __m256i);
                        hi_rows[lane] = _mm256_loadu_si256(ptr.add(32) as *const __m256i);
                    }
                } else {
                    let mut tmp = [0u8; BLOCK_LEN];
                    if take > 0 {
                        tmp[..take].copy_from_slice(&s[off..off + take]);
                    }
                    // SAFETY: `tmp` is 64 bytes on stack.
                    unsafe {
                        lo_rows[lane] = _mm256_loadu_si256(tmp.as_ptr() as *const __m256i);
                        hi_rows[lane] = _mm256_loadu_si256(tmp.as_ptr().add(32) as *const __m256i);
                    }
                }
            }
        }

        unsafe {
            avx2_transpose8(&mut lo_rows);
            avx2_transpose8(&mut hi_rows);
        }

        let m = [
            lo_rows[0], lo_rows[1], lo_rows[2], lo_rows[3], lo_rows[4], lo_rows[5], lo_rows[6],
            lo_rows[7], hi_rows[0], hi_rows[1], hi_rows[2], hi_rows[3], hi_rows[4], hi_rows[5],
            hi_rows[6], hi_rows[7],
        ];

        // SAFETY: all slices are 8 i32s on stack.
        let (active_v, len_v, flags_v) = unsafe {
            (
                _mm256_loadu_si256(active.as_ptr() as *const __m256i),
                _mm256_loadu_si256(block_lens.as_ptr() as *const __m256i),
                _mm256_loadu_si256(flags.as_ptr() as *const __m256i),
            )
        };

        let mut v = [
            cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], iv0, iv1, iv2, iv3, zero, zero,
            len_v, flags_v,
        ];

        macro_rules! g {
            ($a:expr, $b:expr, $c:expr, $d:expr, $mx:expr, $my:expr) => {
                v[$a] = _mm256_add_epi32(_mm256_add_epi32(v[$a], v[$b]), $mx);
                v[$d] = avx2_rotr16(_mm256_xor_si256(v[$d], v[$a]), shuf16);
                v[$c] = _mm256_add_epi32(v[$c], v[$d]);
                v[$b] = avx2_rotr12(_mm256_xor_si256(v[$b], v[$c]));
                v[$a] = _mm256_add_epi32(_mm256_add_epi32(v[$a], v[$b]), $my);
                v[$d] = avx2_rotr8(_mm256_xor_si256(v[$d], v[$a]), shuf8);
                v[$c] = _mm256_add_epi32(v[$c], v[$d]);
                v[$b] = avx2_rotr7(_mm256_xor_si256(v[$b], v[$c]));
            };
        }

        for r in 0..7 {
            let s = MSG_SCHEDULE[r];
            unsafe {
                g!(0, 4, 8, 12, m[s[0]], m[s[1]]);
                g!(1, 5, 9, 13, m[s[2]], m[s[3]]);
                g!(2, 6, 10, 14, m[s[4]], m[s[5]]);
                g!(3, 7, 11, 15, m[s[6]], m[s[7]]);
                g!(0, 5, 10, 15, m[s[8]], m[s[9]]);
                g!(1, 6, 11, 12, m[s[10]], m[s[11]]);
                g!(2, 7, 8, 13, m[s[12]], m[s[13]]);
                g!(3, 4, 9, 14, m[s[14]], m[s[15]]);
            }
        }

        for j in 0..8 {
            let next_cv = _mm256_xor_si256(v[j], v[j + 8]);
            cv[j] = if b == 0 {
                next_cv
            } else {
                _mm256_blendv_epi8(cv[j], next_cv, active_v)
            };
        }
    }

    unsafe {
        avx2_transpose8(&mut cv);
        for (lane, row) in cv.into_iter().enumerate() {
            _mm256_storeu_si256(out[lane].as_mut_ptr() as *mut __m256i, row);
        }
    }
}

const BATCH_MAX_LEN: usize = 256;
const SLOT_BUF_LEN: usize = 2048;

/// Zero-copy L1-resident 8-way BLAKE3 batcher with pre-seeded domain prefix bytes.
///
/// Streams each serialized message directly into the next `2048 B` L1 slot. Messages `<= 256 B`
/// are retained zero-copy until 8 accumulate and then compressed in parallel via 8-lane AVX2;
/// larger `257..=2048 B` messages hash in-place via `fallback_hasher` (SSE4.1/AVX2 single-message
/// tree) without copying or overflowing to heap, and `> 2048 B` spills cleanly to a cold `Vec`.
pub struct DomainBlake3Batcher {
    domain: &'static [u8],
    fallback_hasher: fn(&[u8]) -> [u8; 32],
    slots: Box<[[u8; SLOT_BUF_LEN]; 8]>,
    lens: [u16; 8],
    tags: [u32; 8],
    count: usize,
    overflow_buf: Vec<u8>,
}

impl DomainBlake3Batcher {
    pub fn new(domain: &'static [u8]) -> Self {
        Self::with_fallback_hasher(domain, blake3_hash_portable)
    }

    /// Construct a domain batcher using a caller-supplied fast single-message BLAKE3 fallback
    /// for `> 256 B` payloads and `< 4`-lane tail flushes.
    pub fn with_fallback_hasher(
        domain: &'static [u8],
        fallback_hasher: fn(&[u8]) -> [u8; 32],
    ) -> Self {
        assert!(
            domain.len() <= 128,
            "domain prefix must fit comfortably in short staging buffer"
        );
        let mut slots = Box::new([[0u8; SLOT_BUF_LEN]; 8]);
        for slot in slots.iter_mut() {
            slot[..domain.len()].copy_from_slice(domain);
        }

        Self {
            domain,
            fallback_hasher,
            slots,
            lens: [0; 8],
            tags: [0; 8],
            count: 0,
            overflow_buf: Vec::new(),
        }
    }

    #[inline(always)]
    pub fn begin_message(&mut self) -> StageSlotSink<'_> {
        let dom_len = self.domain.len();
        StageSlotSink {
            slot_buf: &mut self.slots[self.count],
            len: dom_len,
            overflow: None,
        }
    }

    /// Add a pre-serialized raw message slice directly into the active L1 slot (or spill to
    /// `overflow_buf` if `> 2048 B`), flushing 8-way AVX2 when 8 short (`<= 256 B`) lanes fill.
    #[inline]
    pub fn push_message_bytes<F>(&mut self, tag: u32, message: &[u8], mut emit: F)
    where
        F: FnMut(u32, [u8; 32]),
    {
        let dom_len = self.domain.len();
        let total_len = dom_len + message.len();
        if total_len > SLOT_BUF_LEN {
            self.overflow_buf.clear();
            self.overflow_buf.reserve(total_len);
            self.overflow_buf.extend_from_slice(self.domain);
            self.overflow_buf.extend_from_slice(message);
            let hash = (self.fallback_hasher)(&self.overflow_buf);
            self.overflow_buf.clear();
            emit(tag, hash);
            return;
        }
        let idx = self.count;
        self.slots[idx][dom_len..total_len].copy_from_slice(message);
        self.commit_slot(tag, total_len, &mut emit);
    }

    #[inline(always)]
    pub fn finish_staged_message<F>(
        &mut self,
        tag: u32,
        stage_len: usize,
        overflow: Option<Vec<u8>>,
        mut emit: F,
    ) where
        F: FnMut(u32, [u8; 32]),
    {
        if let Some(ovf) = overflow {
            let hash = (self.fallback_hasher)(&ovf);
            emit(tag, hash);
            return;
        }
        self.commit_slot(tag, stage_len, &mut emit);
    }

    #[inline(always)]
    fn commit_slot<F>(&mut self, tag: u32, stage_len: usize, emit: &mut F)
    where
        F: FnMut(u32, [u8; 32]),
    {
        let idx = self.count;
        if stage_len <= BATCH_MAX_LEN {
            self.lens[idx] = stage_len as u16;
            self.tags[idx] = tag;
            let next = idx + 1;
            if next == 8 {
                let mut hashes = [[0u8; 32]; 8];
                let inputs = std::array::from_fn(|i| &self.slots[i][..usize::from(self.lens[i])]);
                hash_8_short_blake3(inputs, &mut hashes);
                for i in 0..8 {
                    emit(self.tags[i], hashes[i]);
                }
                self.count = 0;
            } else {
                self.count = next;
            }
        } else {
            let hash = (self.fallback_hasher)(&self.slots[idx][..stage_len]);
            emit(tag, hash);
        }
    }

    pub fn flush<F>(&mut self, mut emit: F)
    where
        F: FnMut(u32, [u8; 32]),
    {
        let n = self.count;
        if n == 0 {
            return;
        }
        self.count = 0;
        if n >= 4 {
            let mut hashes = [[0u8; 32]; 8];
            let inputs = std::array::from_fn(|i| {
                if i < n {
                    &self.slots[i][..usize::from(self.lens[i])]
                } else {
                    &[][..]
                }
            });
            hash_8_short_blake3(inputs, &mut hashes);
            for i in 0..n {
                emit(self.tags[i], hashes[i]);
            }
        } else {
            for i in 0..n {
                emit(
                    self.tags[i],
                    (self.fallback_hasher)(&self.slots[i][..usize::from(self.lens[i])]),
                );
            }
        }
    }

    pub fn clear_pending(&mut self) {
        self.count = 0;
        self.overflow_buf.clear();
    }
}

/// Zero-allocation sink streaming directly into [`DomainBlake3Batcher`]'s active `2048 B` slot.
pub struct StageSlotSink<'a> {
    slot_buf: &'a mut [u8; SLOT_BUF_LEN],
    len: usize,
    overflow: Option<Vec<u8>>,
}

impl StageSlotSink<'_> {
    #[inline(always)]
    pub fn finish(self) -> (usize, Option<Vec<u8>>) {
        (self.len, self.overflow)
    }

    #[cold]
    #[inline(never)]
    fn write_bytes_cold(&mut self, bytes: &[u8]) {
        if let Some(ref mut ovf) = self.overflow {
            ovf.extend_from_slice(bytes);
            return;
        }
        let mut ovf = Vec::with_capacity((self.len + bytes.len()).max(4096));
        ovf.extend_from_slice(&self.slot_buf[..self.len]);
        ovf.extend_from_slice(bytes);
        self.overflow = Some(ovf);
    }

    #[cold]
    #[inline(never)]
    fn write_byte_cold(&mut self, byte: u8) {
        if let Some(ref mut ovf) = self.overflow {
            ovf.push(byte);
            return;
        }
        let mut ovf = Vec::with_capacity((self.len + 1).max(4096));
        ovf.extend_from_slice(&self.slot_buf[..self.len]);
        ovf.push(byte);
        self.overflow = Some(ovf);
    }
}

impl SignedMessageSink for StageSlotSink<'_> {
    #[inline(always)]
    fn write_bytes(&mut self, bytes: &[u8]) {
        let end = self.len + bytes.len();
        if self.overflow.is_none() && end <= SLOT_BUF_LEN {
            self.slot_buf[self.len..end].copy_from_slice(bytes);
            self.len = end;
        } else {
            self.write_bytes_cold(bytes);
        }
    }

    #[inline(always)]
    fn write_byte(&mut self, byte: u8) {
        if self.overflow.is_none() && self.len < SLOT_BUF_LEN {
            self.slot_buf[self.len] = byte;
            self.len += 1;
        } else {
            self.write_byte_cold(byte);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_8_short_matches_portable_across_all_lengths_and_mixed_batches() {
        assert_eq!(
            blake3_hash_portable(b""),
            [
                0xaf, 0x13, 0x49, 0xb9, 0xf5, 0xf9, 0xa1, 0xa6, 0xa0, 0x40, 0x4d, 0xea, 0x36, 0xdc,
                0xc9, 0x49, 0x9b, 0xcb, 0x25, 0xc9, 0xad, 0xc1, 0x12, 0xb7, 0xcc, 0x9a, 0x93, 0xca,
                0xe4, 0x1f, 0x32, 0x62,
            ]
        );

        let mut msg = vec![0u8; 3000];
        for (i, b) in msg.iter_mut().enumerate() {
            *b = (i.wrapping_mul(37) ^ (i >> 3) ^ 0x5a) as u8;
        }

        // Test every length 0..=1024 in chunks of 8.
        let mut start = 0usize;
        while start <= CHUNK_LEN {
            let lens: [usize; 8] = std::array::from_fn(|k| (start + k).min(CHUNK_LEN));
            let inputs = std::array::from_fn(|k| &msg[..lens[k]]);
            let mut got = [[0u8; 32]; 8];
            hash_8_short_blake3(inputs, &mut got);
            for k in 0..8 {
                assert_eq!(got[k], blake3_hash_portable(inputs[k]), "len={}", lens[k]);
            }
            start += 8;
        }

        // Verify empty & mixed edge lengths including boundary sizes 0, 63, 64, 65, 512, 1024.
        let edge_lens = [0, 1, 63, 64, 65, 255, 513, 1024];
        let edge_inputs = std::array::from_fn(|k| &msg[..edge_lens[k]]);
        let mut edge_out = [[0u8; 32]; 8];
        hash_8_short_blake3(edge_inputs, &mut edge_out);
        for k in 0..8 {
            assert_eq!(edge_out[k], blake3_hash_portable(edge_inputs[k]));
        }

        // Verify staged messages across <=256B AVX2, 257..=2048B in-place, and >2048B overflow.
        let mut batcher = DomainBlake3Batcher::new(b"solana-tx-message-v1");
        let test_sizes = [
            0, 40, 180, 236, 237, 320, 490, 990, 1004, 1400, 2028, 2029, 2500,
        ];
        let mut expected = vec![[0u8; 32]; test_sizes.len()];
        let mut got = vec![[0u8; 32]; test_sizes.len()];
        for (idx, &sz) in test_sizes.iter().enumerate() {
            let mut full = b"solana-tx-message-v1".to_vec();
            full.extend_from_slice(&msg[..sz]);
            expected[idx] = blake3_hash_portable(&full);

            let mut sink = batcher.begin_message();
            sink.write_bytes(&msg[..sz]);
            let (slen, ovf) = sink.finish();
            batcher.finish_staged_message(idx as u32, slen, ovf, |t, h| {
                got[t as usize] = h;
            });
        }
        batcher.flush(|t, h| {
            got[t as usize] = h;
        });
        assert_eq!(got, expected);

        // Verify direct `push_message_bytes` path matches `blake3_hash_portable(domain || msg)` across 0..=2600.
        let push_sizes: Vec<usize> = (0..=2600)
            .step_by(53)
            .chain([
                235, 236, 237, 491, 492, 493, 1003, 1004, 1005, 2027, 2028, 2029,
            ])
            .collect();
        let mut push_expected = vec![[0u8; 32]; push_sizes.len()];
        let mut push_got = vec![[0u8; 32]; push_sizes.len()];
        for (idx, &sz) in push_sizes.iter().enumerate() {
            let mut full = b"solana-tx-message-v1".to_vec();
            full.extend_from_slice(&msg[..sz]);
            push_expected[idx] = blake3_hash_portable(&full);
            batcher.push_message_bytes(idx as u32, &msg[..sz], |t, h| {
                push_got[t as usize] = h;
            });
        }
        batcher.flush(|t, h| {
            push_got[t as usize] = h;
        });
        assert_eq!(push_got, push_expected);
    }
}
