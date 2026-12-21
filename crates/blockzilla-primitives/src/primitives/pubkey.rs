use core::mem::MaybeUninit;

use serde::{Deserialize, Serialize};
use wincode::{
    ReadResult, SchemaRead, SchemaWrite, WriteResult,
    config::ConfigCore,
    io::{Reader, Writer},
};

/// Well-known Solana program IDs in raw 32-byte form.
pub const SYSTEM_PROGRAM_ID: [u8; 32] = [0; 32];
pub const COMPUTE_BUDGET_PROGRAM_ID: [u8; 32] = [
    3, 6, 70, 111, 229, 33, 23, 50, 255, 236, 173, 186, 114, 195, 155, 231, 188, 140, 229, 187,
    197, 247, 18, 107, 44, 67, 155, 58, 64, 0, 0, 0,
];
pub const VOTE_PROGRAM_ID: [u8; 32] = [
    7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209,
    16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
];
pub const SPL_TOKEN_PROGRAM_ID: [u8; 32] = [
    6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172, 28, 180, 133, 237,
    95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169,
];
pub const ASSOCIATED_TOKEN_PROGRAM_ID: [u8; 32] = [
    140, 151, 37, 143, 78, 36, 137, 241, 187, 61, 16, 41, 20, 142, 13, 131, 11, 90, 19, 153, 218,
    255, 16, 132, 4, 142, 123, 216, 219, 233, 248, 89,
];
pub const TOKEN_2022_PROGRAM_ID: [u8; 32] = [
    6, 221, 246, 225, 238, 117, 143, 222, 24, 66, 93, 188, 228, 108, 205, 218, 182, 26, 252, 77,
    131, 185, 13, 39, 254, 189, 249, 40, 216, 161, 139, 252,
];

/// Append a canonical base58 32-byte public key directly into `out`.
#[inline]
pub fn write_pubkey_base58(bytes: &[u8; 32], out: &mut String) {
    let mut buf = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
    let len = five8::encode_32(bytes, &mut buf) as usize;
    out.push_str(core::str::from_utf8(&buf[..len]).expect("five8 alphabet is ASCII"));
}

/// Encode a 32-byte public key as canonical base58.
#[inline]
pub fn encode_pubkey_base58(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(five8::BASE58_ENCODED_32_MAX_LEN);
    write_pubkey_base58(bytes, &mut out);
    out
}

/// Decode a canonical base58 32-byte public key.
#[inline]
pub fn decode_pubkey_base58(s: &str) -> Option<[u8; 32]> {
    let mut bytes = [0u8; 32];
    five8::decode_32(s, &mut bytes).ok()?;
    Some(bytes)
}

/// Resolves one-based public-key registry identifiers.
///
/// Implementations can keep keys in memory or read one 32-byte record from an
/// immutable registry file. Identifier zero is reserved for inline keys and
/// must return `None`.
pub trait PubkeyResolver {
    fn resolve_pubkey(&self, id: u32) -> Option<[u8; 32]>;
}

/// Compact pubkey reference.
///
/// Wire format is tagless for the hot path:
/// - `1..` is a 1-based registry id encoded with the archive integer encoding.
/// - `0` means the next 32 bytes are the raw pubkey.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CompactPubkey {
    Id(u32),
    Raw([u8; 32]),
}

impl CompactPubkey {
    pub const RAW_SENTINEL: u32 = 0;

    #[inline]
    pub fn id(id: u32) -> Self {
        debug_assert!(id != Self::RAW_SENTINEL);
        Self::Id(id)
    }

    #[inline]
    pub fn raw(pubkey: [u8; 32]) -> Self {
        Self::Raw(pubkey)
    }

    #[inline]
    pub fn resolve<R: PubkeyResolver + ?Sized>(self, resolver: &R) -> Option<[u8; 32]> {
        match self {
            Self::Id(id) => resolver.resolve_pubkey(id),
            Self::Raw(pubkey) => Some(pubkey),
        }
    }

    #[inline]
    pub fn write_base58<R: PubkeyResolver + ?Sized>(self, resolver: &R, out: &mut String) -> bool {
        if let Some(bytes) = self.resolve(resolver) {
            write_pubkey_base58(&bytes, out);
            true
        } else {
            false
        }
    }

    #[inline]
    pub fn to_base58<R: PubkeyResolver + ?Sized>(self, resolver: &R) -> Option<String> {
        self.resolve(resolver)
            .map(|bytes| encode_pubkey_base58(&bytes))
    }
}

unsafe impl<C: ConfigCore> SchemaWrite<C> for CompactPubkey {
    type Src = Self;

    #[inline]
    fn size_of(src: &Self::Src) -> WriteResult<usize> {
        match src {
            CompactPubkey::Id(id) => <u32 as SchemaWrite<C>>::size_of(id),
            CompactPubkey::Raw(_) => {
                Ok(<u32 as SchemaWrite<C>>::size_of(&Self::RAW_SENTINEL)? + 32)
            }
        }
    }

    #[inline]
    fn write(mut writer: impl Writer, src: &Self::Src) -> WriteResult<()> {
        match src {
            CompactPubkey::Id(id) => <u32 as SchemaWrite<C>>::write(writer, id),
            CompactPubkey::Raw(pubkey) => {
                <u32 as SchemaWrite<C>>::write(writer.by_ref(), &Self::RAW_SENTINEL)?;
                writer.write(pubkey)?;
                Ok(())
            }
        }
    }
}

unsafe impl<'de, C: ConfigCore> SchemaRead<'de, C> for CompactPubkey {
    type Dst = Self;

    #[inline]
    fn read(mut reader: impl Reader<'de>, dst: &mut MaybeUninit<Self::Dst>) -> ReadResult<()> {
        let id = <u32 as SchemaRead<'de, C>>::get(reader.by_ref())?;
        if id != Self::RAW_SENTINEL {
            dst.write(CompactPubkey::Id(id));
            return Ok(());
        }

        let bytes = reader.take_array::<32>()?;
        dst.write(CompactPubkey::Raw(bytes));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leb128_config() -> impl wincode::config::Config {
        wincode::config::Configuration::default().with_int_encoding::<crate::Leb128>()
    }

    #[test]
    fn indexed_pubkey_is_a_bare_one_based_varint() {
        let bytes = wincode::config::serialize(&CompactPubkey::id(1), leb128_config()).unwrap();
        assert_eq!(bytes, [1]);
        let decoded: CompactPubkey =
            wincode::config::deserialize_exact(&bytes, leb128_config()).unwrap();
        assert_eq!(decoded, CompactPubkey::id(1));

        let bytes = wincode::config::serialize(&CompactPubkey::id(127), leb128_config()).unwrap();
        assert_eq!(bytes, [127]);

        let bytes = wincode::config::serialize(&CompactPubkey::id(128), leb128_config()).unwrap();
        assert_eq!(bytes, [0x80, 0x01]);
    }

    #[test]
    fn raw_pubkey_is_zero_sentinel_plus_32_bytes() {
        let pubkey = [7u8; 32];
        let bytes =
            wincode::config::serialize(&CompactPubkey::raw(pubkey), leb128_config()).unwrap();

        assert_eq!(bytes.len(), 33);
        assert_eq!(bytes[0], 0);
        assert_eq!(&bytes[1..], pubkey.as_slice());

        let decoded: CompactPubkey =
            wincode::config::deserialize_exact(&bytes, leb128_config()).unwrap();
        assert_eq!(decoded, CompactPubkey::raw(pubkey));
    }

    #[test]
    fn raw_zero_pubkey_is_valid() {
        let pubkey = [0u8; 32];
        let bytes =
            wincode::config::serialize(&CompactPubkey::raw(pubkey), leb128_config()).unwrap();

        assert_eq!(bytes.len(), 33);
        assert_eq!(bytes[0], 0);
        assert_eq!(&bytes[1..], pubkey.as_slice());

        let decoded: CompactPubkey =
            wincode::config::deserialize_exact(&bytes, leb128_config()).unwrap();
        assert_eq!(decoded, CompactPubkey::raw(pubkey));
    }

    #[test]
    fn known_program_id_constants_round_trip_base58() {
        for (bytes, expected) in [
            (SYSTEM_PROGRAM_ID, "11111111111111111111111111111111"),
            (
                COMPUTE_BUDGET_PROGRAM_ID,
                "ComputeBudget111111111111111111111111111111",
            ),
            (
                VOTE_PROGRAM_ID,
                "Vote111111111111111111111111111111111111111",
            ),
            (
                SPL_TOKEN_PROGRAM_ID,
                "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
            ),
            (
                ASSOCIATED_TOKEN_PROGRAM_ID,
                "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",
            ),
            (
                TOKEN_2022_PROGRAM_ID,
                "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
            ),
        ] {
            assert_eq!(encode_pubkey_base58(&bytes), expected);
            assert_eq!(decode_pubkey_base58(expected), Some(bytes));
        }
    }
}

pub trait PubkeyCompactor {
    fn compact_str(&self, k: &str) -> Option<CompactPubkey>;
}

pub type StrId = u32;
pub type DataId = u32;
pub type ProgramId = CompactPubkey;
