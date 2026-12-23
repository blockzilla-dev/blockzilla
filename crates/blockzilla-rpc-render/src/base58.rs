//! Fast Base58 encoders for Solana pubkeys, signatures, and arbitrary instruction payloads.
//!
//! - Fixed 32 B and 64 B values use SIMD `five8`.
//! - 1..=31 B and 33..=63 B values left-pad with zeros and use `five8` (stripping the leading `'1'`s).
//! - Arbitrary lengths >= 65 B use 32-bit big-endian chunks into base-`58^5` stack limbs (zero heap
//!   allocations up to 64 non-zero bytes).

const RADIX: u64 = 656_356_768; // 58^5
const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const STACK_LIMB_CAPACITY: usize = 20;

/// Encode a 32-byte value as JSON-quoted Base58 (`"..."`) into `buf` and return the populated slice.
#[inline]
pub fn encode_quoted_32<'a>(
    bytes: &[u8; 32],
    buf: &'a mut [u8; five8::BASE58_ENCODED_32_MAX_LEN + 2],
) -> &'a [u8] {
    buf[0] = b'"';
    let out: &mut [u8; five8::BASE58_ENCODED_32_MAX_LEN] = (&mut buf
        [1..1 + five8::BASE58_ENCODED_32_MAX_LEN])
        .try_into()
        .expect("fixed b58 slice");
    let len = five8::encode_32(bytes, out) as usize;
    buf[1 + len] = b'"';
    &buf[..len + 2]
}

/// Append unquoted Base58 of arbitrary `bytes` directly onto `out`.
#[inline]
pub fn encode_bytes_into_vec(bytes: &[u8], out: &mut Vec<u8>) {
    match bytes.len() {
        0 => {}
        1..=31 => {
            let pad = 32 - bytes.len();
            let mut padded = [0u8; 32];
            padded[pad..].copy_from_slice(bytes);
            let mut buf = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
            let len = five8::encode_32(&padded, &mut buf) as usize;
            out.extend_from_slice(&buf[pad..len]);
        }
        32 => {
            let mut buf = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
            let arr: &[u8; 32] = bytes.try_into().expect("checked 32 bytes");
            let len = five8::encode_32(arr, &mut buf) as usize;
            out.extend_from_slice(&buf[..len]);
        }
        33..=63 => {
            let pad = 64 - bytes.len();
            let mut padded = [0u8; 64];
            padded[pad..].copy_from_slice(bytes);
            let mut buf = [0u8; five8::BASE58_ENCODED_64_MAX_LEN];
            let len = five8::encode_64(&padded, &mut buf) as usize;
            out.extend_from_slice(&buf[pad..len]);
        }
        64 => {
            let mut buf = [0u8; five8::BASE58_ENCODED_64_MAX_LEN];
            let arr: &[u8; 64] = bytes.try_into().expect("checked 64 bytes");
            let len = five8::encode_64(arr, &mut buf) as usize;
            out.extend_from_slice(&buf[..len]);
        }
        _ => encode_into(bytes, |chunk| out.extend_from_slice(chunk)),
    }
}

/// Encode arbitrary `bytes` into an owned Base58 `String`.
#[inline]
pub fn encode_to_string(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let mut out = Vec::with_capacity(bytes.len() * 11 / 8 + 4);
    encode_bytes_into_vec(bytes, &mut out);
    // SAFETY: Base58 alphabet is strictly ASCII.
    unsafe { String::from_utf8_unchecked(out) }
}

/// Stream variable-length Base58 bytes into `write`. Inputs up to 64 non-zero bytes
/// stay completely on the stack with zero heap allocations.
pub fn encode_into(bytes: &[u8], mut write: impl FnMut(&[u8])) {
    let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
    let mut rem_zeros = zeros;
    const ONES: [u8; 64] = [b'1'; 64];
    while rem_zeros > 0 {
        let step = rem_zeros.min(ONES.len());
        write(&ONES[..step]);
        rem_zeros -= step;
    }
    let significant = &bytes[zeros..];
    if significant.is_empty() {
        return;
    }
    let needed_limbs = significant.len().saturating_mul(138) / 500 + 2;
    if needed_limbs <= STACK_LIMB_CAPACITY {
        let mut stack_limbs = [0u32; STACK_LIMB_CAPACITY];
        let limb_len = fill_limbs(significant, &mut stack_limbs);
        emit_limbs(&stack_limbs[..limb_len], &mut write);
    } else {
        let mut heap_limbs = vec![0u32; needed_limbs];
        let limb_len = fill_limbs(significant, &mut heap_limbs);
        emit_limbs(&heap_limbs[..limb_len], &mut write);
    }
}

fn fill_limbs(significant: &[u8], limbs: &mut [u32]) -> usize {
    let first_len = match significant.len() % 4 {
        0 => 4,
        length => length,
    };
    let mut first = 0u32;
    for byte in &significant[..first_len] {
        first = (first << 8) | u32::from(*byte);
    }
    let mut len = 0usize;
    let mut carry = u64::from(first);
    while carry != 0 {
        limbs[len] = (carry % RADIX) as u32;
        len += 1;
        carry /= RADIX;
    }
    for word in significant[first_len..].chunks_exact(4) {
        let mut carry = u64::from(u32::from_be_bytes(word.try_into().expect("four-byte word")));
        for limb in &mut limbs[..len] {
            let value = (u64::from(*limb) << 32) + carry;
            *limb = (value % RADIX) as u32;
            carry = value / RADIX;
        }
        while carry != 0 {
            limbs[len] = (carry % RADIX) as u32;
            len += 1;
            carry /= RADIX;
        }
    }
    len
}

fn emit_limbs(limbs: &[u32], write: &mut impl FnMut(&[u8])) {
    let mut stack = [0u8; 256];
    let mut pos = 0usize;
    let mut first = true;
    for &limb_val in limbs.iter().rev() {
        let mut limb = limb_val;
        let mut digits = [b'1'; 5];
        for digit in digits.iter_mut().rev() {
            *digit = ALPHABET[(limb % 58) as usize];
            limb /= 58;
        }
        let slice = if first {
            let start = digits
                .iter()
                .position(|digit| *digit != b'1')
                .expect("nonzero top limb");
            first = false;
            &digits[start..]
        } else {
            &digits[..]
        };
        if pos + slice.len() > stack.len() {
            write(&stack[..pos]);
            pos = 0;
        }
        stack[pos..pos + slice.len()].copy_from_slice(slice);
        pos += slice.len();
    }
    if pos > 0 {
        write(&stack[..pos]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_base58_reference(encoded: &str) -> Vec<u8> {
        let zeros = encoded.bytes().take_while(|&b| b == b'1').count();
        let rest = &encoded.as_bytes()[zeros..];
        if rest.is_empty() {
            return vec![0; zeros];
        }
        let mut bytes = Vec::<u8>::new();
        for &ch in rest {
            let digit = ALPHABET
                .iter()
                .position(|&c| c == ch)
                .expect("valid Base58 character") as u32;
            let mut carry = digit;
            for b in &mut bytes {
                let val = u32::from(*b) * 58 + carry;
                *b = (val & 0xff) as u8;
                carry = val >> 8;
            }
            while carry > 0 {
                bytes.push((carry & 0xff) as u8);
                carry >>= 8;
            }
        }
        let mut out = vec![0u8; zeros + bytes.len()];
        for (i, &b) in bytes.iter().rev().enumerate() {
            out[zeros + i] = b;
        }
        out
    }

    #[test]
    fn matches_bitcoin_vectors_five8_and_round_trip_boundaries() {
        for (input, expected) in [
            (&b""[..], ""),
            (&b"\0"[..], "1"),
            (&b"\0\0\0"[..], "111"),
            (&[9, 8][..], "gs"),
            (&b"Hello World!"[..], "2NEpo7TZRRrLZSi2U"),
            (
                &b"The quick brown fox jumps over the lazy dog."[..],
                "USm3fpXnKG5EUBx2ndxBDMPVciP5hGey2Jh4NDv6gmeo1LkMeiKrLJUUBk6Z",
            ),
        ] {
            assert_eq!(encode_to_string(input), expected);
            assert_eq!(decode_base58_reference(expected), input);
        }

        for marker in [0u8, 1, 42, 255] {
            let key = [marker; 32];
            let mut buf32 = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
            let len32 = five8::encode_32(&key, &mut buf32) as usize;
            assert_eq!(encode_to_string(&key).as_bytes(), &buf32[..len32]);

            let sig = [marker; 64];
            let mut buf64 = [0u8; five8::BASE58_ENCODED_64_MAX_LEN];
            let len64 = five8::encode_64(&sig, &mut buf64) as usize;
            assert_eq!(encode_to_string(&sig).as_bytes(), &buf64[..len64]);
        }

        let mut random = 0x83ab_f019_29d4_c807u64;
        for length in [
            0, 1, 2, 3, 4, 5, 7, 8, 9, 16, 31, 32, 33, 63, 64, 65, 66, 127, 128, 129, 255, 256,
            512, 1232,
        ] {
            for zeros in [0, 1, 3, 16] {
                let mut bytes = vec![0; zeros];
                bytes.extend((0..length).map(|_| {
                    random ^= random << 13;
                    random ^= random >> 7;
                    random ^= random << 17;
                    random as u8
                }));
                let encoded = encode_to_string(&bytes);
                assert_eq!(
                    decode_base58_reference(&encoded),
                    bytes,
                    "length={length} zeros={zeros}"
                );
            }
        }
    }
}
