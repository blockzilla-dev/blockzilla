//! Solana transaction key normalization (`Signature64` / `MessageHash32`), parsing, and locations.

use serde::{Deserialize, Serialize};

pub type Signature64 = [u8; 64];
pub type MessageHash32 = [u8; 32];

pub const SIG_INDEX_DOMAIN: &[u8] = b"blockzilla/tx-sig-index/v1\0";
pub const SOLANA_MESSAGE_HASH_DOMAIN: &[u8] = b"solana-tx-message-v1";
pub const SLOTS_PER_EPOCH: u64 = 432_000;
/// Agave 64-byte compatibility suffix for v2 `txid` index keys (`txid || [0xff; 32]`, sRFC 19).
/// A valid Ed25519 signature scalar `S < L < 2^253` can never have `sig[63] == 0xff`, so this
/// sentinel is collision-free with all valid Ed25519 signatures.
pub const TXID_COMPAT_PADDING: [u8; 32] = [0xff; 32];

/// Unwrap Agave's 64-byte compatibility key `txid || [0xff; 32]` into its canonical 32-byte `txid`.
#[inline]
pub fn unwrap_padded_txid(raw64: &Signature64) -> Option<MessageHash32> {
    if raw64[32..64] == TXID_COMPAT_PADDING {
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw64[0..32]);
        Some(out)
    } else {
        None
    }
}

/// Encode a 32-byte `txid` as Agave's 64-byte compatibility key `txid || [0xff; 32]`.
#[inline]
pub fn pad_txid_compat(txid: &MessageHash32) -> Signature64 {
    let mut out = [0xffu8; 64];
    out[0..32].copy_from_slice(txid);
    out
}

/// Sentinel `tx_index` value (`u16::MAX` = 65535) stored in 10-byte `BZTX02` / 6-byte `BZTX01`
/// index records when a mega-block has `> 65,535` transactions and `tx_index >= 65_535`.
/// Exact `sig_ordinal: u32` is preserved, keeping `getSignature` O(1) and letting `getTransaction`
/// locate the exact transaction in `65535..tx_count` without widening the on-disk record format.
pub const TX_INDEX_OVERFLOW_SENTINEL: u16 = u16::MAX;

/// Saturating `tx_index` encoder for 16-bit index records (`>= 65535` maps to [`TX_INDEX_OVERFLOW_SENTINEL`]).
#[inline]
pub const fn encode_tx_index_u16(tx_index: u32) -> u16 {
    if tx_index >= u16::MAX as u32 {
        TX_INDEX_OVERFLOW_SENTINEL
    } else {
        tx_index as u16
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageHashAlgo {
    /// Canonical Solana `VersionedMessage::hash_raw_message`:
    /// `BLAKE3(b"solana-tx-message-v1" || wire_message)`.
    #[default]
    Blake3,
    /// SIMD #763 simplicity option: plain `SHA-256(wire_message)` (no domain prefix).
    Sha256,
}

impl MessageHashAlgo {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Blake3 => 0,
            Self::Sha256 => 1,
        }
    }

    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Blake3),
            1 => Some(Self::Sha256),
            _ => None,
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blake3 => "blake3",
            Self::Sha256 => "sha256",
        }
    }

    pub fn parse(input: &str) -> Result<Self, String> {
        match input.trim().to_ascii_lowercase().as_str() {
            "blake3" | "blake3-domain" | "solana-tx-message-v1" => Ok(Self::Blake3),
            "sha256" | "sha-256" => Ok(Self::Sha256),
            other => Err(format!(
                "unsupported message hash algorithm '{other}'; expected 'blake3' or 'sha256'"
            )),
        }
    }

    #[inline]
    pub fn hash_message(self, wire_message: &[u8]) -> MessageHash32 {
        message_hash_with_algo(wire_message, self)
    }
}

impl std::fmt::Display for MessageHashAlgo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexKeyKind {
    Signature = 0,
    MessageHash = 1,
}

impl IndexKeyKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Signature),
            1 => Some(Self::MessageHash),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxId {
    Signature(Signature64),
    MessageHash(MessageHash32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TxLocation {
    pub slot: u32,
    pub tx_index: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FullTxLocation {
    pub slot: u32,
    pub tx_index: u16,
    pub sig_ordinal: u32,
}

impl FullTxLocation {
    #[inline]
    pub const fn epoch(self) -> u64 {
        (self.slot as u64) / SLOTS_PER_EPOCH
    }

    #[inline]
    pub const fn sig_byte_offset(self) -> u64 {
        (self.sig_ordinal as u64) * 64
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FullMsgEntry {
    pub message_hash: MessageHash32,
    pub slot: u32,
    pub tx_index: u16,
    pub sig_ordinal: u32,
}

impl FullMsgEntry {
    #[inline]
    pub const fn location(self) -> FullTxLocation {
        FullTxLocation {
            slot: self.slot,
            tx_index: self.tx_index,
            sig_ordinal: self.sig_ordinal,
        }
    }

    #[inline]
    pub const fn epoch(self) -> u64 {
        (self.slot as u64) / SLOTS_PER_EPOCH
    }

    #[inline]
    pub const fn sig_byte_offset(self) -> u64 {
        (self.sig_ordinal as u64) * 64
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexEntry {
    pub key64: u64,
    pub slot: u32,
    pub tx_index: u16,
}

impl IndexEntry {
    pub const fn location(self) -> TxLocation {
        TxLocation {
            slot: self.slot,
            tx_index: self.tx_index,
        }
    }

    pub fn from_signature(signature: &Signature64, slot: u32, tx_index: u16) -> Self {
        Self {
            key64: sig_key64(signature),
            slot,
            tx_index,
        }
    }

    pub fn from_message_hash(message_hash: &MessageHash32, slot: u32, tx_index: u16) -> Self {
        Self {
            key64: msg_key64(message_hash),
            slot,
            tx_index,
        }
    }
}

/// Domain-separated 64-bit uniform sort key derived from a 64-byte Solana signature.
#[inline]
pub fn sig_key64(signature: &Signature64) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SIG_INDEX_DOMAIN);
    hasher.update(signature);
    let out = hasher.finalize();
    u64::from_be_bytes(out.as_bytes()[0..8].try_into().unwrap())
}

/// Extract the top 64 big-endian bits of a 32-byte BLAKE3 `message_hash`.
#[inline]
pub fn msg_key64(message_hash: &MessageHash32) -> u64 {
    u64::from_be_bytes(message_hash[0..8].try_into().unwrap())
}

/// Canonical Solana `VersionedMessage::hash_raw_message` (`BLAKE3(b"solana-tx-message-v1" || wire_message)`).
#[inline]
pub fn solana_message_hash(wire_message: &[u8]) -> MessageHash32 {
    const MAX_STACK_MSG: usize = 1516;
    if wire_message.len() <= MAX_STACK_MSG {
        let mut buf = [0u8; 20 + MAX_STACK_MSG];
        buf[..20].copy_from_slice(SOLANA_MESSAGE_HASH_DOMAIN);
        let end = 20 + wire_message.len();
        buf[20..end].copy_from_slice(wire_message);
        return *blake3::hash(&buf[..end]).as_bytes();
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(SOLANA_MESSAGE_HASH_DOMAIN);
    hasher.update(wire_message);
    *hasher.finalize().as_bytes()
}

/// Plain `SHA-256(wire_message)` with no domain prefix (SIMD #763 simplicity option).
#[inline]
pub fn sha256_message_hash(wire_message: &[u8]) -> MessageHash32 {
    use sha2::{Digest, Sha256};
    Sha256::digest(wire_message).into()
}

/// Compute a 32-byte transaction `message_hash` using the selected [`MessageHashAlgo`].
#[inline]
pub fn message_hash_with_algo(wire_message: &[u8], algo: MessageHashAlgo) -> MessageHash32 {
    match algo {
        MessageHashAlgo::Blake3 => solana_message_hash(wire_message),
        MessageHashAlgo::Sha256 => sha256_message_hash(wire_message),
    }
}

/// Parse a 64-byte Solana signature from base58 or 128-char hex (zero heap allocation).
pub fn parse_signature(input: &str) -> Result<Signature64, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("empty signature".into());
    }
    let hex_body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"));
    if let Some(body) = hex_body {
        if body.len() != 128 {
            return Err(format!(
                "signature must be 64 bytes, got {} hex chars",
                body.len()
            ));
        }
        let mut out = [0u8; 64];
        hex::decode_to_slice(body, &mut out).map_err(|e| format!("invalid hex signature: {e}"))?;
        return Ok(out);
    }
    if trimmed.len() == 128 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 64];
        hex::decode_to_slice(trimmed, &mut out)
            .map_err(|e| format!("invalid hex signature: {e}"))?;
        return Ok(out);
    }
    let mut out = [0u8; 64];
    five8::decode_64(trimmed, &mut out).map_err(|e| format!("invalid base58 signature: {e:?}"))?;
    Ok(out)
}

/// Parse a 32-byte sRFC 19 `txid` (`message_hash`) from:
/// - canonical 64-char lowercase or uppercase hex (no `0x` prefix, per sRFC 19),
/// - optional `0x`-prefixed 64-char hex,
/// - Agave 64-byte padded compatibility key (`base58(txid || 0xff×32)` or 128-char hex),
/// - legacy 32-byte Base58.
pub fn parse_message_hash(input: &str) -> Result<MessageHash32, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("empty txid / message_hash".into());
    }
    let hex_body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"));
    if let Some(body) = hex_body {
        if body.len() == 64 {
            let mut out = [0u8; 32];
            hex::decode_to_slice(body, &mut out).map_err(|e| format!("invalid hex txid: {e}"))?;
            return Ok(out);
        }
        if body.len() == 128 {
            let mut raw64 = [0u8; 64];
            hex::decode_to_slice(body, &mut raw64)
                .map_err(|e| format!("invalid hex padded txid: {e}"))?;
            if let Some(txid) = unwrap_padded_txid(&raw64) {
                return Ok(txid);
            }
        }
        return Err(format!(
            "txid must be 32 bytes, got {} hex chars",
            body.len()
        ));
    }
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        hex::decode_to_slice(trimmed, &mut out).map_err(|e| format!("invalid hex txid: {e}"))?;
        return Ok(out);
    }
    if trimmed.len() == 128 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut raw64 = [0u8; 64];
        hex::decode_to_slice(trimmed, &mut raw64)
            .map_err(|e| format!("invalid hex padded txid: {e}"))?;
        if let Some(txid) = unwrap_padded_txid(&raw64) {
            return Ok(txid);
        }
        return Err("expected 32-byte txid (got non-padded 64-byte hex)".into());
    }
    if trimmed.len() <= five8::BASE58_ENCODED_32_MAX_LEN {
        let mut out = [0u8; 32];
        if five8::decode_32(trimmed, &mut out).is_ok() {
            return Ok(out);
        }
    }
    let mut raw64 = [0u8; 64];
    if five8::decode_64(trimmed, &mut raw64).is_ok()
        && let Some(txid) = unwrap_padded_txid(&raw64)
    {
        return Ok(txid);
    }
    Err(
        "invalid txid: expected 64-char hex, base58 32-byte hash, or base58(txid || 0xff*32)"
            .into(),
    )
}

/// Alias for [`parse_message_hash`] matching sRFC 19 terminology.
#[inline]
pub fn parse_txid(input: &str) -> Result<MessageHash32, String> {
    parse_message_hash(input)
}

/// Auto-detect either a 64-byte legacy Solana signature or a 32-byte sRFC 19 `txid`
/// (including 64-char lower/upper hex, `0x` hex, Base58 32B, and Agave `txid || 0xff×32` compat keys).
pub fn parse_tx_id(input: &str) -> Result<TxId, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("empty transaction id".into());
    }
    if let Some(body) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return match body.len() {
            128 => {
                let mut out = [0u8; 64];
                hex::decode_to_slice(body, &mut out).map_err(|e| format!("invalid hex id: {e}"))?;
                if let Some(txid) = unwrap_padded_txid(&out) {
                    Ok(TxId::MessageHash(txid))
                } else {
                    Ok(TxId::Signature(out))
                }
            }
            64 => {
                let mut out = [0u8; 32];
                hex::decode_to_slice(body, &mut out).map_err(|e| format!("invalid hex id: {e}"))?;
                Ok(TxId::MessageHash(out))
            }
            n => Err(format!("expected 32 or 64 bytes, got {n} hex chars")),
        };
    }
    if trimmed.len() == 128 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 64];
        hex::decode_to_slice(trimmed, &mut out).map_err(|e| format!("invalid hex id: {e}"))?;
        if let Some(txid) = unwrap_padded_txid(&out) {
            return Ok(TxId::MessageHash(txid));
        }
        return Ok(TxId::Signature(out));
    }
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        hex::decode_to_slice(trimmed, &mut out).map_err(|e| format!("invalid hex id: {e}"))?;
        return Ok(TxId::MessageHash(out));
    }
    if trimmed.len() <= five8::BASE58_ENCODED_32_MAX_LEN {
        let mut out32 = [0u8; 32];
        if five8::decode_32(trimmed, &mut out32).is_ok() {
            return Ok(TxId::MessageHash(out32));
        }
    }
    let mut out64 = [0u8; 64];
    if five8::decode_64(trimmed, &mut out64).is_ok() {
        if let Some(txid) = unwrap_padded_txid(&out64) {
            return Ok(TxId::MessageHash(txid));
        }
        return Ok(TxId::Signature(out64));
    }
    Err("invalid transaction id: expected 64-char hex txid, 32-byte base58 hash, or 64-byte base58 signature".into())
}

#[inline]
pub fn write_signature_bs58(sig: &Signature64, out: &mut Vec<u8>) {
    let mut buf = [0u8; five8::BASE58_ENCODED_64_MAX_LEN];
    let len = five8::encode_64(sig, &mut buf) as usize;
    out.extend_from_slice(&buf[..len]);
}

pub fn format_signature_bs58(sig: &Signature64) -> String {
    let mut buf = [0u8; five8::BASE58_ENCODED_64_MAX_LEN];
    let len = five8::encode_64(sig, &mut buf) as usize;
    std::str::from_utf8(&buf[..len])
        .expect("five8 alphabet is ASCII")
        .to_owned()
}

pub fn format_message_hash_bs58(hash: &MessageHash32) -> String {
    let mut buf = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
    let len = five8::encode_32(hash, &mut buf) as usize;
    std::str::from_utf8(&buf[..len])
        .expect("five8 alphabet is ASCII")
        .to_owned()
}

pub fn format_message_hash_hex(hash: &MessageHash32) -> String {
    hex::encode(hash)
}

/// Canonical sRFC 19 transaction ID text encoding: 64 lowercase hexadecimal chars, no `0x` prefix.
#[inline]
pub fn format_txid_hex(txid: &MessageHash32) -> String {
    hex::encode(txid)
}

/// Zero-allocation lowercase hex writer for 32-byte sRFC 19 `txid`.
#[inline]
pub fn write_txid_hex(txid: &MessageHash32, out: &mut Vec<u8>) {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 64];
    for (i, &b) in txid.iter().enumerate() {
        buf[i * 2] = LUT[(b >> 4) as usize];
        buf[i * 2 + 1] = LUT[(b & 0x0f) as usize];
    }
    out.extend_from_slice(&buf);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_tx_index_u16_saturates_at_overflow_sentinel() {
        assert_eq!(encode_tx_index_u16(0), 0);
        assert_eq!(encode_tx_index_u16(65_534), 65_534);
        assert_eq!(encode_tx_index_u16(65_535), TX_INDEX_OVERFLOW_SENTINEL);
        assert_eq!(encode_tx_index_u16(65_536), TX_INDEX_OVERFLOW_SENTINEL);
        assert_eq!(encode_tx_index_u16(68_229), TX_INDEX_OVERFLOW_SENTINEL);
    }

    #[test]
    fn srfc19_official_test_vectors_and_text_formats() {
        // All 5 official sRFC 19 vectors + sponomarev's real edgenet v2 (ML-DSA-44) vector.
        let cases: &[(&str, &str, &str)] = &[
            (
                "legacy",
                "010001030101010101010101010101010101010101010101010101010101010101010101020202020202020202020202020202020202020202020202020202020202020203030303030303030303030303030303030303030303030303030303030303030404040404040404040404040404040404040404040404040404040404040404010202000103010203",
                "d2054d557329effb32b86bc7af058c28cc68d6df34207cbedda68b0d8e1f3242",
            ),
            (
                "v0",
                "8001000102010101010101010101010101010101010101010101010101010101010101010103030303030303030303030303030303030303030303030303030303030303030404040404040404040404040404040404040404040404040404040404040404010102000203010203010505050505050505050505050505050505050505050505050505050505050505010000",
                "38ea2be94560b54d24513cbf14f117420119067ee5406e4eb0557d1682e4ac74",
            ),
            (
                "v1",
                "81010001040000000404040404040404040404040404040404040404040404040404040404040404010301010101010101010101010101010101010101010101010101010101010101010202020202020202020202020202020202020202020202020202020202020202030303030303030303030303030303030303030303030303030303030303030310270000020203000001010203",
                "63705e472420737f6eb598de74931caeb5d812981e798d593831413262153d96",
            ),
            (
                "v2",
                "82010001040000000404040404040404040404040404040404040404040404040404040404040404010301010101010101010101010101010101010101010101010101010101010101010202020202020202020202020202020202020202020202020202020202020202030303030303030303030303030303030303030303030303030303030303030310270000020203000001010203",
                "d5fbdabcd1c7d623af43ddc21cf404e3e3ea62459c2520de5448ae318e5dac9f",
            ),
            (
                "legacy_signed",
                "0100010303a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8020202020202020202020202020202020202020202020202020202020202020203030303030303030303030303030303030303030303030303030303030303030404040404040404040404040404040404040404040404040404040404040404010202000103010203",
                "5b3abb191cdb9c25602761b4f3f4b9c021f8bfd6bb52167c87cb236ebe9e7233",
            ),
            (
                "edgenet_v2_mldsa44",
                "820200010c000000a79d49c201f26d9ac55787b7bdd0a2f5028d3d0b439804dfdd5b691a465c60e301043ba19c1109ea0efab60349437cdca4c2fe0a80615b056330e7eaadde60d6008df0867cc1d67e05e30735c506bb501ed322745bbacd7a7266abc7dbb090d3a88f6355691c178a8ff91007a7478afb955ef7352c63e7b25703984cf78b26e21a560000000000000000000000000000000000000000000000000000000000000000102700000000040003020c00010202000000e803000000000000",
                "5314abcffb0059a5beabc20479e727f499fae5fcacbf3e428e4bd3942d39e0ab",
            ),
        ];

        for &(label, msg_hex, expected_txid) in cases {
            let msg = hex::decode(msg_hex).unwrap();
            let digest = solana_message_hash(&msg);
            assert_eq!(format_txid_hex(&digest), expected_txid, "vector {label}");
            let mut buf = Vec::new();
            write_txid_hex(&digest, &mut buf);
            assert_eq!(std::str::from_utf8(&buf).unwrap(), expected_txid);

            // Lowercase hex, uppercase hex, 0x-hex, Base58 32B, and Agave 0xff*32 compat key.
            assert_eq!(parse_txid(expected_txid).unwrap(), digest);
            assert_eq!(
                parse_txid(&expected_txid.to_ascii_uppercase()).unwrap(),
                digest
            );
            assert_eq!(parse_txid(&format!("0x{expected_txid}")).unwrap(), digest);
            assert_eq!(
                parse_txid(&format_message_hash_bs58(&digest)).unwrap(),
                digest
            );
            assert_eq!(
                parse_tx_id(expected_txid).unwrap(),
                TxId::MessageHash(digest)
            );
            assert_eq!(
                parse_tx_id(&expected_txid.to_ascii_uppercase()).unwrap(),
                TxId::MessageHash(digest)
            );

            let padded = pad_txid_compat(&digest);
            let padded_b58 = format_signature_bs58(&padded);
            assert_eq!(parse_txid(&padded_b58).unwrap(), digest);
            assert_eq!(parse_tx_id(&padded_b58).unwrap(), TxId::MessageHash(digest));
            let padded_hex = hex::encode(padded);
            assert_eq!(parse_txid(&padded_hex).unwrap(), digest);
            assert_eq!(parse_tx_id(&padded_hex).unwrap(), TxId::MessageHash(digest));
        }

        // Real legacy Ed25519 signature from sRFC 19 vector #5 must still parse as Signature.
        let sig_str = "4uraXoDkaQhRLa1gy113n9hL7ci66LXE2sLnw7nBJiFRixHAw6gqwptcJLajs1ggN5yrSCN3afuuWtxQgrnKFFuN";
        assert!(matches!(parse_tx_id(sig_str).unwrap(), TxId::Signature(_)));
    }

    #[test]
    fn sha256_message_hash_matches_nist_vectors_and_algo_dispatch() {
        assert_eq!(
            format_message_hash_hex(&sha256_message_hash(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            format_message_hash_hex(&sha256_message_hash(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            MessageHashAlgo::Sha256.hash_message(b"abc"),
            sha256_message_hash(b"abc")
        );
        assert_eq!(
            MessageHashAlgo::Blake3.hash_message(b"abc"),
            solana_message_hash(b"abc")
        );
        assert_ne!(
            MessageHashAlgo::Sha256.hash_message(b"abc"),
            MessageHashAlgo::Blake3.hash_message(b"abc")
        );
        assert_eq!(MessageHashAlgo::from_u8(0), Some(MessageHashAlgo::Blake3));
        assert_eq!(MessageHashAlgo::from_u8(1), Some(MessageHashAlgo::Sha256));
        assert_eq!(MessageHashAlgo::from_u8(2), None);
        assert_eq!(
            MessageHashAlgo::parse("sha256"),
            Ok(MessageHashAlgo::Sha256)
        );
        assert_eq!(
            MessageHashAlgo::parse("blake3"),
            Ok(MessageHashAlgo::Blake3)
        );
    }
}
