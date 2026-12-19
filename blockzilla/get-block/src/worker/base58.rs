//! Variable-length Bitcoin Base58 for Solana `UiCompiledInstruction.data`.
//! Fixed 32/64-byte values use `five8` in the parent module.

const RADIX: u64 = 656_356_768; // 58^5
const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const STACK_LIMB_CAPACITY: usize = 20;

/// Stream variable-length Base58 bytes into `write`. Inputs up to 64 non-zero bytes
/// stay completely on the stack with zero heap allocations.
pub(super) fn encode_into(bytes: &[u8], mut write: impl FnMut(&[u8])) {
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
