//! Frozen Compact V2 PoH payload grammars used by archive validation.
//!
//! These records also appeared in the Archive V3 prototype. They belong to
//! the retained V2 source format and do not require that prototype's container.
//! The caller validates the outer frame and selects one grammar before decoding.

use thiserror::Error;
use wincode::{SchemaRead, SchemaWrite, config::Configuration};

const PREALLOCATION_SIZE_LIMIT: usize = 64 << 20;
type RetainedPohConfig = Configuration<
    true,
    PREALLOCATION_SIZE_LIMIT,
    wincode::len::BincodeLen,
    wincode::int_encoding::LittleEndian,
    blockzilla_primitives::Leb128,
    u8,
>;

fn wire_config() -> RetainedPohConfig {
    Configuration::default()
        .with_preallocation_size_limit::<PREALLOCATION_SIZE_LIMIT>()
        .with_int_encoding::<blockzilla_primitives::Leb128>()
        .with_tag_encoding::<u8>()
}

/// The explicit historical names identify the frozen source grammars.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PohWireProfile {
    ArchiveV2CurrentWincode055 = 1,
    ArchiveV2LegacyNoSignatureCountWincode055 = 2,
}

#[derive(Debug, Clone, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct CurrentPohRecord {
    pub block_id: u32,
    pub slot: u64,
    pub entries: Vec<CurrentPohEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct CurrentPohEntry {
    pub num_hashes: u64,
    pub hash: [u8; 32],
    pub transaction_count: u32,
    pub signature_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct LegacyPohRecord {
    pub block_id: u32,
    pub slot: u64,
    pub entries: Vec<LegacyPohEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct LegacyPohEntry {
    pub num_hashes: u64,
    pub hash: [u8; 32],
    pub transaction_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedPohFrame {
    Current(CurrentPohRecord),
    LegacyNoSignatureCount(LegacyPohRecord),
}

impl DecodedPohFrame {
    pub const fn identity(&self) -> (u32, u64) {
        match self {
            Self::Current(record) => (record.block_id, record.slot),
            Self::LegacyNoSignatureCount(record) => (record.block_id, record.slot),
        }
    }

    pub fn entry_count(&self) -> usize {
        match self {
            Self::Current(record) => record.entries.len(),
            Self::LegacyNoSignatureCount(record) => record.entries.len(),
        }
    }

    pub fn final_hash(&self) -> Option<&[u8; 32]> {
        match self {
            Self::Current(record) => record.entries.last().map(|entry| &entry.hash),
            Self::LegacyNoSignatureCount(record) => record.entries.last().map(|entry| &entry.hash),
        }
    }
}

/// Decode exactly one payload with canonical integers and a bounded allocation.
/// A failure never retries another grammar.
pub fn decode_payload(
    profile: PohWireProfile,
    payload: &[u8],
) -> Result<DecodedPohFrame, PohError> {
    Ok(match profile {
        PohWireProfile::ArchiveV2CurrentWincode055 => {
            DecodedPohFrame::Current(wincode::config::deserialize_exact(payload, wire_config())?)
        }
        PohWireProfile::ArchiveV2LegacyNoSignatureCountWincode055 => {
            DecodedPohFrame::LegacyNoSignatureCount(wincode::config::deserialize_exact(
                payload,
                wire_config(),
            )?)
        }
    })
}

#[derive(Debug, Error)]
pub enum PohError {
    #[error("PoH Wincode: {0}")]
    Wincode(#[from] wincode::ReadError),
}
