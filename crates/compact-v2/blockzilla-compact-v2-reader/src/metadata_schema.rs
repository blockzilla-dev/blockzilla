//! Exact Compact V2 transaction-metadata grammar selection and decoding.
//!
//! Compact V2 changed `CompactMetaV1.err` from a stored raw byte string to a
//! typed `CompactTransactionError` without changing the outer block format
//! version. A caller must select one grammar for the complete generation. The
//! decoder must not infer the grammar from an individual metadata record:
//! records with `err == None` have the same bytes in both grammars.

use blockzilla_archive_v2::{
    CURRENT_TYPED_ERRORS_MARKER_BYTES, CURRENT_TYPED_ERRORS_MARKER_FILE,
    CURRENT_TYPED_ERRORS_MARKER_SHA256, CURRENT_TYPED_ERRORS_MARKER_SIZE,
};
use blockzilla_compact::{
    CompactInnerInstructions, CompactLogStream, CompactMetaV1, CompactReturnData, CompactReward,
    CompactTokenBalance, CompactTransactionError,
};
use blockzilla_primitives::{CompactPubkey, historical_source_wincode_leb128_config};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use wincode::{SchemaRead, SchemaWrite};

use crate::{RangeSource, SourceError, manifest::GenerationManifest};

/// The manifest object that selects the legacy raw transaction-error grammar.
pub const COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE: &str =
    "archive-v2-metadata-schema-legacy-raw-error-v1.marker";
pub const COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_SIZE: u64 = 58;
pub const COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_SHA256: &str =
    "5ac1903c359744924575edb73cfda3b73e819bb0b23914356906ecd3e0884567";
pub const COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_BYTES: &[u8; 58] =
    include_bytes!("../assets/archive-v2-metadata-schema-legacy-raw-error-v1.marker");

/// The one transaction-metadata grammar selected for a Compact V2 generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactV2MetadataSchema {
    /// `CompactMetaV1.err` is `Option<CompactTransactionError>`.
    /// This selects the schema; source integers may still be padded.
    CurrentTypedError,
    /// `CompactMetaV1.err` is `Option<Vec<u8>>` containing a stored Wincode
    /// transaction error.
    LegacyRawError,
}

/// Select the metadata grammar from the fixed marker object without a
/// publication file. The marker is compared directly; no digest is computed.
pub fn detect_compact_v2_metadata_schema<S: RangeSource>(
    source: &S,
) -> Result<CompactV2MetadataSchema, CompactV2MetadataSchemaError> {
    let Some(actual_size) = source.size(COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE)? else {
        return Ok(CompactV2MetadataSchema::CurrentTypedError);
    };
    if actual_size != COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_SIZE {
        return Err(CompactV2MetadataSchemaError::MarkerObjectSize {
            expected: COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_SIZE,
            actual: actual_size,
        });
    }
    let bytes = source.read_all_bounded(
        COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE,
        COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_SIZE as usize,
    )?;
    if bytes.as_slice() != COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_BYTES {
        return Err(CompactV2MetadataSchemaError::MarkerObjectBytes);
    }
    Ok(CompactV2MetadataSchema::LegacyRawError)
}

#[derive(Debug, Error)]
pub enum CompactV2MetadataSchemaError {
    #[error("invalid Compact V2 generation manifest: {0}")]
    InvalidManifest(String),

    #[error("cannot read Compact V2 metadata-schema marker: {0}")]
    Source(#[from] SourceError),

    #[error(
        "Compact V2 metadata-schema marker is present but {COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE} is not bound by the generation manifest"
    )]
    MarkerNotManifestBound,

    #[error(
        "generation manifest binds {COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE}, but the source object is missing"
    )]
    BoundMarkerMissing,

    #[error("an unpublished source cannot select a historical Compact V2 metadata grammar")]
    UnpublishedHistoricalMarker,

    #[error("metadata-schema marker manifest size is {actual}, expected {expected}")]
    MarkerManifestSize { expected: u64, actual: u64 },

    #[error("metadata-schema marker manifest SHA-256 is {actual}, expected {expected}")]
    MarkerManifestDigest {
        expected: &'static str,
        actual: String,
    },

    #[error("metadata-schema marker object size is {actual}, expected {expected}")]
    MarkerObjectSize { expected: u64, actual: u64 },

    #[error("metadata-schema marker object SHA-256 is {actual}, expected {expected}")]
    MarkerObjectDigest {
        expected: &'static str,
        actual: String,
    },

    #[error("metadata-schema marker bytes do not equal the required marker bytes")]
    MarkerObjectBytes,

    #[error("cannot decode exact {schema:?} Compact V2 metadata: {message}")]
    Decode {
        schema: CompactV2MetadataSchema,
        message: String,
    },

    #[error("cannot decode the stored transaction error in legacy Compact V2 metadata: {0}")]
    LegacyTransactionError(String),
}

/// Select one metadata grammar from a published generation manifest.
///
/// A missing marker preserves the current typed-error default. A declared
/// marker must match the exact manifest binding and object bytes.
pub fn select_compact_v2_metadata_schema<S: RangeSource>(
    source: &S,
    manifest: &GenerationManifest,
) -> Result<CompactV2MetadataSchema, CompactV2MetadataSchemaError> {
    manifest
        .validate()
        .map_err(|error| CompactV2MetadataSchemaError::InvalidManifest(error.to_string()))?;
    select_metadata_schema(source, Some(manifest))
}

/// Select the current grammar for an explicit unpublished fixture.
///
/// Historical grammar selection for a trusted unpublished source must be an
/// explicit caller choice through `ArchiveReader::open_trusted_with_schemas`.
pub fn select_unpublished_compact_v2_metadata_schema<S: RangeSource>(
    source: &S,
) -> Result<CompactV2MetadataSchema, CompactV2MetadataSchemaError> {
    select_metadata_schema(source, None)
}

fn select_metadata_schema<S: RangeSource>(
    source: &S,
    manifest: Option<&GenerationManifest>,
) -> Result<CompactV2MetadataSchema, CompactV2MetadataSchemaError> {
    let source_size = source.size(COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE)?;
    let binding =
        manifest.and_then(|manifest| manifest.file(COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE));
    let current = manifest.and_then(|manifest| manifest.file(CURRENT_TYPED_ERRORS_MARKER_FILE));
    if binding.is_some() && current.is_some() {
        return Err(CompactV2MetadataSchemaError::InvalidManifest(
            "conflicting Compact V2 metadata-schema markers".into(),
        ));
    }

    match (source_size, binding) {
        (Some(_), None) if manifest.is_some() => {
            return Err(CompactV2MetadataSchemaError::MarkerNotManifestBound);
        }
        (Some(_), None) => {
            return Err(CompactV2MetadataSchemaError::UnpublishedHistoricalMarker);
        }
        (None, Some(_)) => return Err(CompactV2MetadataSchemaError::BoundMarkerMissing),
        (None, None) => {
            if let Some(marker) = current {
                if marker.size != CURRENT_TYPED_ERRORS_MARKER_SIZE
                    || marker.sha256 != CURRENT_TYPED_ERRORS_MARKER_SHA256
                {
                    return Err(CompactV2MetadataSchemaError::InvalidManifest(format!(
                        "invalid manifest binding for {CURRENT_TYPED_ERRORS_MARKER_FILE}"
                    )));
                }
                let bytes = source.read_all_bounded(
                    CURRENT_TYPED_ERRORS_MARKER_FILE,
                    CURRENT_TYPED_ERRORS_MARKER_SIZE as usize,
                )?;
                if bytes.as_slice() != CURRENT_TYPED_ERRORS_MARKER_BYTES {
                    return Err(CompactV2MetadataSchemaError::MarkerObjectBytes);
                }
            }
            return Ok(CompactV2MetadataSchema::CurrentTypedError);
        }
        (Some(source_size), Some(binding)) => {
            if binding.size != COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_SIZE {
                return Err(CompactV2MetadataSchemaError::MarkerManifestSize {
                    expected: COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_SIZE,
                    actual: binding.size,
                });
            }
            if binding.sha256 != COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_SHA256 {
                return Err(CompactV2MetadataSchemaError::MarkerManifestDigest {
                    expected: COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_SHA256,
                    actual: binding.sha256.clone(),
                });
            }
            if source_size != COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_SIZE {
                return Err(CompactV2MetadataSchemaError::MarkerObjectSize {
                    expected: COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_SIZE,
                    actual: source_size,
                });
            }
        }
    }

    let bytes = source.read_all_bounded(
        COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE,
        COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_SIZE as usize,
    )?;
    let actual_digest = hex_lower_sha256(&bytes);
    if actual_digest != COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_SHA256 {
        return Err(CompactV2MetadataSchemaError::MarkerObjectDigest {
            expected: COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_SHA256,
            actual: actual_digest,
        });
    }
    if bytes.as_slice() != COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_BYTES {
        return Err(CompactV2MetadataSchemaError::MarkerObjectBytes);
    }
    Ok(CompactV2MetadataSchema::LegacyRawError)
}

fn hex_lower_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(char::from_digit((byte >> 4) as u32, 16).expect("hex nibble"));
        out.push(char::from_digit((byte & 0x0f) as u32, 16).expect("hex nibble"));
    }
    out
}

/// Exact historical shape before `CompactMetaV1.err` became typed.
///
/// Do not add, remove or reorder fields. This structure is a frozen wire
/// grammar, not a second in-memory metadata model.
#[derive(Debug, SchemaRead, SchemaWrite)]
struct LegacyRawErrorCompactMetaV1 {
    err: Option<Vec<u8>>,
    fee: u64,
    pre_balances: Vec<u64>,
    post_balances: Vec<u64>,
    inner_instructions: Option<Vec<CompactInnerInstructions>>,
    logs: Option<CompactLogStream>,
    pre_token_balances: Vec<CompactTokenBalance>,
    post_token_balances: Vec<CompactTokenBalance>,
    rewards: Vec<CompactReward>,
    loaded_writable_addresses: Vec<CompactPubkey>,
    loaded_readonly_addresses: Vec<CompactPubkey>,
    return_data: Option<CompactReturnData>,
    compute_units_consumed: Option<u64>,
    cost_units: Option<u64>,
}

impl TryFrom<LegacyRawErrorCompactMetaV1> for CompactMetaV1 {
    type Error = CompactV2MetadataSchemaError;

    fn try_from(value: LegacyRawErrorCompactMetaV1) -> Result<Self, Self::Error> {
        let err = value
            .err
            .as_deref()
            .map(CompactTransactionError::from_stored_wincode_bytes)
            .transpose()
            .map_err(|error| {
                CompactV2MetadataSchemaError::LegacyTransactionError(error.to_string())
            })?;
        Ok(Self {
            err,
            fee: value.fee,
            pre_balances: value.pre_balances,
            post_balances: value.post_balances,
            inner_instructions: value.inner_instructions,
            logs: value.logs,
            pre_token_balances: value.pre_token_balances,
            post_token_balances: value.post_token_balances,
            rewards: value.rewards,
            loaded_writable_addresses: value.loaded_writable_addresses,
            loaded_readonly_addresses: value.loaded_readonly_addresses,
            return_data: value.return_data,
            compute_units_consumed: value.compute_units_consumed,
            cost_units: value.cost_units,
        })
    }
}

/// Decode one complete metadata record with the generation-selected grammar.
/// Both source schemas admit padded historical integers while still requiring
/// the complete selected record and rejecting trailing bytes.
pub fn decode_compact_v2_metadata(
    schema: CompactV2MetadataSchema,
    bytes: &[u8],
) -> Result<CompactMetaV1, CompactV2MetadataSchemaError> {
    match schema {
        CompactV2MetadataSchema::CurrentTypedError => {
            wincode::config::deserialize_exact(bytes, historical_source_wincode_leb128_config())
                .map_err(|error| CompactV2MetadataSchemaError::Decode {
                    schema,
                    message: error.to_string(),
                })
        }
        CompactV2MetadataSchema::LegacyRawError => {
            let metadata: LegacyRawErrorCompactMetaV1 = wincode::config::deserialize_exact(
                bytes,
                historical_source_wincode_leb128_config(),
            )
            .map_err(|error| CompactV2MetadataSchemaError::Decode {
                schema,
                message: error.to_string(),
            })?;
            metadata.try_into()
        }
    }
}
