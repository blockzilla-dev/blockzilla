//! Wire transaction helpers for Legacy, V0, V1 (SIMD-0385), and V2 (SIMD-0759 typed signers).

use anyhow::{Context, Result, bail, ensure};
use tx_index::{MessageHash32, MessageHashAlgo, Signature64, solana_message_hash};

const VERSIONED_MESSAGE_PREFIX: u8 = 0x80;
const V1_MESSAGE_VERSION: u8 = 1;
const V2_MESSAGE_VERSION: u8 = 2;
const V1_BYTE: u8 = VERSIONED_MESSAGE_PREFIX | V1_MESSAGE_VERSION; // 0x81
const V2_BYTE: u8 = VERSIONED_MESSAGE_PREFIX | V2_MESSAGE_VERSION; // 0x82

/// SIMD-0759 typed signature scheme identifiers and inline payload sizes (excluding 1-byte scheme).
const TYPED_SIG_SCHEME_ED25519: u8 = 0x00;
const TYPED_SIG_ED25519_PAYLOAD_LEN: usize = 64; // 0B bump + 0B pk + 64B sig
const TYPED_SIG_SCHEME_ML_DSA_44: u8 = 0x01;
const TYPED_SIG_ML_DSA_44_PAYLOAD_LEN: usize = 1 + 1_312 + 2_420; // 3,733 B (+ 1B scheme = 3,734 B)

/// Encode a full Solana wire transaction (`Base64` / network wire format).
///
/// Legacy and V0 place `[short_u16 sig_count][signatures][message]`.
/// V1 (SIMD-0385) places `[message][signatures]`.
pub fn encode_wire_transaction(
    signatures: &[Signature64],
    wire_message: &[u8],
    is_v1: bool,
) -> Result<Vec<u8>> {
    ensure!(
        !signatures.is_empty(),
        "transaction must have at least one signature"
    );
    let mut out = Vec::with_capacity(2 + signatures.len() * 64 + wire_message.len());
    if is_v1 {
        out.extend_from_slice(wire_message);
        for sig in signatures {
            out.extend_from_slice(sig);
        }
    } else {
        let mut count = u16::try_from(signatures.len()).context("signature count exceeds u16")?;
        loop {
            let byte = (count & 0x7f) as u8;
            count >>= 7;
            out.push(byte | if count > 0 { 0x80 } else { 0 });
            if count == 0 {
                break;
            }
        }
        for sig in signatures {
            out.extend_from_slice(sig);
        }
        out.extend_from_slice(wire_message);
    }
    Ok(out)
}

/// Extract exact wire message slice (stopping before signatures / typed signatures) for
/// Legacy, V0, V1 (`0x81`, SIMD-0385), and V2 (`0x82`, SIMD-0759) transactions.
///
/// Also returns the first 64-byte Ed25519 signature when present (`None` when a v2 fee payer
/// uses a non-Ed25519 typed signature scheme such as ML-DSA-44).
pub fn split_wire_transaction_any(
    wire_tx: &[u8],
    is_v1_hint: Option<bool>,
) -> Result<(Option<Signature64>, &[u8])> {
    ensure!(!wire_tx.is_empty(), "empty wire transaction");

    let first_byte = wire_tx[0];
    let is_message_first = if first_byte == V2_BYTE {
        true
    } else {
        is_v1_hint.unwrap_or(first_byte == V1_BYTE)
    };

    if is_message_first {
        let (version_byte, num_sigs, msg_len) = parse_v1_v2_message_len(wire_tx)?;
        ensure!(num_sigs > 0, "v1/v2 message requires >= 1 signature");

        if version_byte == V1_BYTE {
            let sigs_end = msg_len
                .checked_add(usize::from(num_sigs) * 64)
                .context("v1 signature range overflow")?;
            ensure!(
                sigs_end == wire_tx.len(),
                "v1 wire transaction length mismatch: expected {sigs_end}, got {}",
                wire_tx.len()
            );
            let sig: Signature64 = wire_tx[msg_len..msg_len + 64]
                .try_into()
                .expect("64B signature");
            return Ok((Some(sig), &wire_tx[..msg_len]));
        }

        // V2 (SIMD-0759): `num_sigs` typed signatures follow immediately after the message.
        let mut cursor = msg_len;
        let mut first_ed25519: Option<Signature64> = None;
        for idx in 0..usize::from(num_sigs) {
            ensure!(
                cursor < wire_tx.len(),
                "v2 wire transaction truncated at typed signature {idx}"
            );
            let scheme = wire_tx[cursor];
            cursor += 1;
            let payload_len = match scheme {
                TYPED_SIG_SCHEME_ED25519 => TYPED_SIG_ED25519_PAYLOAD_LEN,
                TYPED_SIG_SCHEME_ML_DSA_44 => TYPED_SIG_ML_DSA_44_PAYLOAD_LEN,
                other => bail!("unsupported v2 typed signature scheme 0x{other:02x}"),
            };
            let next = cursor
                .checked_add(payload_len)
                .context("v2 typed signature range overflow")?;
            ensure!(
                next <= wire_tx.len(),
                "v2 typed signature {idx} (scheme 0x{scheme:02x}) truncated"
            );
            if idx == 0 && scheme == TYPED_SIG_SCHEME_ED25519 {
                let sig: Signature64 = wire_tx[cursor..cursor + 64]
                    .try_into()
                    .expect("64B Ed25519 typed signature");
                first_ed25519 = Some(sig);
            }
            cursor = next;
        }
        ensure!(
            cursor == wire_tx.len(),
            "v2 wire transaction length mismatch: expected {cursor}, got {}",
            wire_tx.len()
        );
        return Ok((first_ed25519, &wire_tx[..msg_len]));
    }

    // Legacy & V0: `[short_u16 sig_count][64B * sig_count][message]`
    let (sig_count, offset) = read_short_u16(wire_tx)?;
    ensure!(sig_count > 0, "wire transaction has 0 signatures");
    let sigs_end = offset
        .checked_add(usize::from(sig_count) * 64)
        .context("signature range overflow")?;
    ensure!(
        sigs_end < wire_tx.len(),
        "wire transaction truncated before message"
    );
    let sig: Signature64 = wire_tx[offset..offset + 64]
        .try_into()
        .expect("64B signature");
    Ok((Some(sig), &wire_tx[sigs_end..]))
}

/// Extract `(first_signature, wire_message_slice)` from raw Solana transaction wire bytes.
pub fn split_wire_transaction(
    wire_tx: &[u8],
    is_v1_hint: Option<bool>,
) -> Result<(Signature64, &[u8])> {
    let (sig_opt, msg) = split_wire_transaction_any(wire_tx, is_v1_hint)?;
    let sig = sig_opt.context("v2 transaction fee payer is not Ed25519; no 64-byte signature")?;
    Ok((sig, msg))
}

/// Extract exact wire message bytes for any Legacy, V0, V1, or V2 transaction.
pub fn extract_wire_message(wire_tx: &[u8], is_v1_hint: Option<bool>) -> Result<&[u8]> {
    Ok(split_wire_transaction_any(wire_tx, is_v1_hint)?.1)
}

pub fn extract_first_signature_from_wire(
    wire_tx: &[u8],
    is_v1_hint: Option<bool>,
) -> Result<Signature64> {
    Ok(split_wire_transaction(wire_tx, is_v1_hint)?.0)
}

/// Compute the canonical sRFC 19 32-byte `txid` (`BLAKE3("solana-tx-message-v1" || message_bytes)`)
/// for any Legacy, V0, V1, or V2 wire transaction.
pub fn extract_txid_from_wire(wire_tx: &[u8], is_v1_hint: Option<bool>) -> Result<MessageHash32> {
    let msg = extract_wire_message(wire_tx, is_v1_hint)?;
    Ok(solana_message_hash(msg))
}

pub fn extract_message_hash_from_wire(
    wire_tx: &[u8],
    is_v1_hint: Option<bool>,
) -> Result<MessageHash32> {
    extract_txid_from_wire(wire_tx, is_v1_hint)
}

pub fn extract_message_hash_from_wire_with_algo(
    wire_tx: &[u8],
    is_v1_hint: Option<bool>,
    hash_algo: MessageHashAlgo,
) -> Result<MessageHash32> {
    let msg = extract_wire_message(wire_tx, is_v1_hint)?;
    Ok(hash_algo.hash_message(msg))
}

fn read_short_u16(bytes: &[u8]) -> Result<(u16, usize)> {
    let mut val = 0u16;
    let mut shift = 0u32;
    for (idx, &b) in bytes.iter().take(3).enumerate() {
        val |= u16::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok((val, idx + 1));
        }
        shift += 7;
    }
    bail!("invalid short_u16 length")
}

/// Parse a SIMD-0385 (`0x81` v1) or SIMD-0759 (`0x82` v2) message prefix to locate its exact end
/// before `Signatures` / `TypedSignatures`:
///
/// ```text
/// [0]       version: u8 (0x81 or 0x82)
/// [1..4]    header: (num_required_signatures, num_readonly_signed, num_readonly_unsigned)
/// [4..8]    config_mask: u32 LE
/// [8..40]   lifetime_specifier (recent_blockhash): [u8; 32]
/// [40]      num_instructions: u8
/// [41]      num_addresses: u8
/// [42..]    addresses: [[u8; 32]; num_addresses]
///           config_values: [[u8; 4]; config_mask.count_ones()]
///           instruction_headers: [(u8, u8, u16 LE); num_instructions]
///           instruction_payloads: sum(num_accounts + data_len) bytes
/// ```
fn parse_v1_v2_message_len(bytes: &[u8]) -> Result<(u8, u8, usize)> {
    ensure!(bytes.len() >= 42, "truncated v1/v2 message header");
    let version_byte = bytes[0];
    ensure!(
        version_byte == V1_BYTE || version_byte == V2_BYTE,
        "expected v1 (0x81) or v2 (0x82) version byte, got 0x{version_byte:02x}"
    );
    let num_required_signatures = bytes[1];
    let config_mask = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    let num_instructions = usize::from(bytes[40]);
    let num_addresses = usize::from(bytes[41]);

    let mut cursor = 42usize;
    // Static addresses
    cursor = cursor
        .checked_add(num_addresses * 32)
        .context("v1/v2 addresses overflow")?;
    // Config values: 4 bytes per set bit in config_mask
    let config_bytes = (config_mask.count_ones() as usize) * 4;
    cursor = cursor
        .checked_add(config_bytes)
        .context("v1/v2 config values overflow")?;
    ensure!(cursor <= bytes.len(), "truncated v1/v2 addresses/config");

    // All instruction headers appear contiguously before all instruction payloads.
    let headers_start = cursor;
    let headers_end = cursor
        .checked_add(num_instructions * 4)
        .context("v1/v2 instruction headers overflow")?;
    ensure!(
        headers_end <= bytes.len(),
        "truncated v1/v2 instruction headers"
    );

    let mut payloads_len = 0usize;
    for i in 0..num_instructions {
        let off = headers_start + i * 4;
        let num_acc = usize::from(bytes[off + 1]);
        let data_len = usize::from(u16::from_le_bytes([bytes[off + 2], bytes[off + 3]]));
        payloads_len = payloads_len
            .checked_add(num_acc + data_len)
            .context("v1/v2 instruction payload length overflow")?;
    }

    let msg_end = headers_end
        .checked_add(payloads_len)
        .context("v1/v2 message end overflow")?;
    ensure!(
        msg_end <= bytes.len(),
        "truncated v1/v2 instruction payloads"
    );
    Ok((version_byte, num_required_signatures, msg_end))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use tx_index::format_txid_hex;

    #[test]
    fn wire_extract_matches_all_srfc19_versions_including_edgenet_v2_mldsa44() {
        // Legacy wrapped with 1 signature (sRFC 19 vector #5)
        let legacy_msg = hex::decode(
            "0100010303a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8\
             0202020202020202020202020202020202020202020202020202020202020202\
             0303030303030303030303030303030303030303030303030303030303030303\
             0404040404040404040404040404040404040404040404040404040404040404\
             010202000103010203"
                .replace(' ', ""),
        )
        .unwrap();
        let sig = tx_index::parse_signature(
            "4uraXoDkaQhRLa1gy113n9hL7ci66LXE2sLnw7nBJiFRixHAw6gqwptcJLajs1ggN5yrSCN3afuuWtxQgrnKFFuN",
        )
        .unwrap();
        let legacy_wire = encode_wire_transaction(&[sig], &legacy_msg, false).unwrap();
        assert_eq!(
            format_txid_hex(&extract_txid_from_wire(&legacy_wire, None).unwrap()),
            "5b3abb191cdb9c25602761b4f3f4b9c021f8bfd6bb52167c87cb236ebe9e7233"
        );

        // V0 wrapped with 1 signature (sRFC 19 vector #2)
        let v0_msg = hex::decode(
            "80010001020101010101010101010101010101010101010101010101010101010101010101\
             0303030303030303030303030303030303030303030303030303030303030303\
             0404040404040404040404040404040404040404040404040404040404040404\
             010102000203010203010505050505050505050505050505050505050505050505050505050505050505010000"
                .replace(' ', ""),
        )
        .unwrap();
        let v0_wire = encode_wire_transaction(&[[0x11u8; 64]], &v0_msg, false).unwrap();
        assert_eq!(
            format_txid_hex(&extract_txid_from_wire(&v0_wire, None).unwrap()),
            "38ea2be94560b54d24513cbf14f117420119067ee5406e4eb0557d1682e4ac74"
        );

        // V1 wrapped with 1 trailing 64B signature (sRFC 19 vector #3)
        let v1_msg = hex::decode(
            "81010001040000000404040404040404040404040404040404040404040404040404040404040404\
             01030101010101010101010101010101010101010101010101010101010101010101\
             0202020202020202020202020202020202020202020202020202020202020202\
             0303030303030303030303030303030303030303030303030303030303030303\
             10270000020203000001010203"
                .replace(' ', ""),
        )
        .unwrap();
        let v1_wire = encode_wire_transaction(&[[0x22u8; 64]], &v1_msg, true).unwrap();
        let (got_v1_sig, got_v1_msg) = split_wire_transaction(&v1_wire, None).unwrap();
        assert_eq!(got_v1_sig, [0x22u8; 64]);
        assert_eq!(got_v1_msg, v1_msg.as_slice());
        assert_eq!(
            format_txid_hex(&extract_txid_from_wire(&v1_wire, None).unwrap()),
            "63705e472420737f6eb598de74931caeb5d812981e798d593831413262153d96"
        );

        // V2 wrapped with 1 trailing ML-DSA-44 typed signature (fee payer non-Ed25519 -> sRFC 19 vector #4)
        let v2_msg = hex::decode(
            "82010001040000000404040404040404040404040404040404040404040404040404040404040404\
             01030101010101010101010101010101010101010101010101010101010101010101\
             0202020202020202020202020202020202020202020202020202020202020202\
             0303030303030303030303030303030303030303030303030303030303030303\
             10270000020203000001010203"
                .replace(' ', ""),
        )
        .unwrap();
        let mut v2_wire = v2_msg.clone();
        v2_wire.push(TYPED_SIG_SCHEME_ML_DSA_44);
        v2_wire.extend(std::iter::repeat_n(0xaa, TYPED_SIG_ML_DSA_44_PAYLOAD_LEN));
        let (v2_ed_sig, got_v2_msg) = split_wire_transaction_any(&v2_wire, None).unwrap();
        assert!(v2_ed_sig.is_none());
        assert_eq!(got_v2_msg, v2_msg.as_slice());
        assert_eq!(
            format_txid_hex(&extract_txid_from_wire(&v2_wire, None).unwrap()),
            "d5fbdabcd1c7d623af43ddc21cf404e3e3ea62459c2520de5448ae318e5dac9f"
        );

        // Real edgenet v2 transaction (slot 6731, Agave 5.0.0-alpha.2: 196B msg + Ed25519 + ML-DSA-44 = 3,995 B)
        let edgenet_v2_msg = hex::decode(
            "820200010c000000a79d49c201f26d9ac55787b7bdd0a2f5028d3d0b439804dfdd5b691a465c60e3\
             01043ba19c1109ea0efab60349437cdca4c2fe0a80615b056330e7eaadde60d6008d\
             f0867cc1d67e05e30735c506bb501ed322745bbacd7a7266abc7dbb090d3a88f\
             6355691c178a8ff91007a7478afb955ef7352c63e7b25703984cf78b26e21a56\
             0000000000000000000000000000000000000000000000000000000000000000\
             102700000000040003020c00010202000000e803000000000000"
                .replace(' ', ""),
        )
        .unwrap();
        let mut edgenet_wire = edgenet_v2_msg.clone();
        edgenet_wire.push(TYPED_SIG_SCHEME_ED25519);
        edgenet_wire.extend([0x38u8; 64]);
        edgenet_wire.push(TYPED_SIG_SCHEME_ML_DSA_44);
        edgenet_wire.extend(std::iter::repeat_n(0x42, TYPED_SIG_ML_DSA_44_PAYLOAD_LEN));
        assert_eq!(edgenet_wire.len(), 3_995);
        let (ed_sig, got_msg) = split_wire_transaction_any(&edgenet_wire, None).unwrap();
        assert_eq!(ed_sig, Some([0x38u8; 64]));
        assert_eq!(got_msg, edgenet_v2_msg.as_slice());
        assert_eq!(
            format_txid_hex(&extract_txid_from_wire(&edgenet_wire, None).unwrap()),
            "5314abcffb0059a5beabc20479e727f499fae5fcacbf3e428e4bd3942d39e0ab"
        );

        // Also test base64 roundtrip of a 12 kB v2 transaction (SIMD-0742 / Feb 2027 target)
        let mut big_v2 = edgenet_v2_msg;
        let b64 = BASE64.encode(&big_v2);
        big_v2 = BASE64.decode(b64).unwrap();
        assert_eq!(
            format_txid_hex(&solana_message_hash(&big_v2)),
            "5314abcffb0059a5beabc20479e727f499fae5fcacbf3e428e4bd3942d39e0ab"
        );
    }
}
