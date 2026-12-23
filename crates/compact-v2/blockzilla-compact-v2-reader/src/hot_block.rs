//! Canonical decoders for in-memory Archive V2 hot-block indexes, payloads, messages, and logs.
//!
//! Used by both live bank-stream consumers (e.g. `zillanode`) and archive/live decoders
//! so `BZV2HIX1` container checks, zstd frame verification, `CompactPubkey` resolution,
//! `wincode` LEB128 deserialization, and non-panicking `CompactLogStream` rendering live in
//! one place.

use std::{borrow::Cow, io::Read};

use blockzilla_archive_v2::{
    ARCHIVE_V2_HOT_INDEX_FLAG_RAW_BLOCKS, ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD,
    ArchiveV2BlockAccessBlob, ArchiveV2BlockAccessBlockhash, ArchiveV2BlockAccessPubkey,
    ArchiveV2HotBlockIndex, ArchiveV2HotBlockIndexRow, ArchiveV2HotInstructionData,
    ArchiveV2HotMessagePayload, BlockzillaGetBlockBlobEncoding, BlockzillaGetBlockBundleV1,
    BorrowedArchiveV2HotBlockBlob, WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
    WINCODE_BLOCKZILLA_GET_BLOCK_BUNDLE_VERSION,
    deserialize_archive_v2_hot_block_blob_borrowed_current_with_preallocation_limit,
    parse_archive_v2_hot_block_index_bytes,
};
use blockzilla_compact::{
    CompactLogRenderError, CompactMetaV1, OwnedCompactRecentBlockhash, try_render_logs,
};
use blockzilla_primitives::{
    CompactPubkey, PubkeyResolver, bounded_historical_source_wincode_leb128_config,
};
use thiserror::Error;

use crate::{
    BlockhashResolver, BlockhashResolverError, SignedMessageError, VoteHashResolver,
    reconstruct_instruction_data_canonical,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotBlockLimits {
    pub min_blocks: usize,
    pub max_blocks: usize,
    pub max_uncompressed_block_bytes: usize,
    pub max_tx_per_block: u32,
}

impl HotBlockLimits {
    pub const BANK_STREAM: Self = Self {
        min_blocks: 1,
        max_blocks: 32,
        max_uncompressed_block_bytes: 32 << 20,
        max_tx_per_block: 100_000,
    };

    pub const ARCHIVE_CHUNK: Self = Self {
        min_blocks: 0,
        max_blocks: 16_384,
        max_uncompressed_block_bytes: 32 << 20,
        max_tx_per_block: 100_000,
    };
}

#[derive(Debug, Error)]
pub enum HotBlockDecodeError {
    #[error("invalid registry length {0}; expected multiple of 32 bytes")]
    InvalidRegistryLength(usize),
    #[error("invalid hot-block index: {0}")]
    InvalidIndex(String),
    #[error("unsupported hot-block index flags {0:#x}")]
    UnsupportedFlags(u32),
    #[error("hot-block blob length {actual} does not match index header {expected}")]
    BlobLengthMismatch { expected: u64, actual: usize },
    #[error("block count {count} outside allowed range {min}..={max}")]
    BlockCountOutOfRange {
        count: usize,
        min: usize,
        max: usize,
    },
    #[error("non-contiguous or invalid hot-block index row at block {0}")]
    NonContiguousRow(usize),
    #[error("hot-block row at slot {slot} exceeds configured limits")]
    RowLimitExceeded { slot: u64 },
    #[error("hot-block range {offset}..{end} outside blob of {blob_len} bytes")]
    RangeOutOfBounds {
        offset: usize,
        end: usize,
        blob_len: usize,
    },
    #[error("zstd frame verification failed for slot {slot}: {message}")]
    ZstdFrame { slot: u64, message: String },
    #[error("decompressed length {actual} does not match index {expected} for slot {slot}")]
    UncompressedLengthMismatch {
        slot: u64,
        expected: usize,
        actual: usize,
    },
    #[error("hot-block payload deserialize failed: {0}")]
    DeserializeBlock(String),
    #[error("decoded hot-block identity mismatch at slot {slot}")]
    BlockIdentityMismatch { slot: u64 },
    #[error("hot message deserialize failed: {0}")]
    DeserializeMessage(String),
    #[error("hot metadata deserialize failed: {0}")]
    DeserializeMeta(String),
    #[error("unresolved compact pubkey: {0:?}")]
    UnresolvedPubkey(CompactPubkey),
    #[error("compact log render failed: {0}")]
    RenderLogs(#[from] CompactLogRenderError),
    #[error("unresolved blockhash: {0}")]
    Blockhash(String),
    #[error("instruction reconstruction failed: {0}")]
    Instruction(#[from] SignedMessageError),
}

impl From<BlockhashResolverError> for HotBlockDecodeError {
    fn from(value: BlockhashResolverError) -> Self {
        Self::Blockhash(value.to_string())
    }
}

/// Borrowed slice of 32-byte `registry.bin` public key entries supporting 1-based lookup.
#[derive(Debug, Clone, Copy)]
pub struct SlicePubkeyRegistry<'a> {
    bytes: &'a [u8],
}

impl<'a> SlicePubkeyRegistry<'a> {
    pub fn new(bytes: &'a [u8]) -> Result<Self, HotBlockDecodeError> {
        if bytes.len() % 32 != 0 {
            return Err(HotBlockDecodeError::InvalidRegistryLength(bytes.len()));
        }
        Ok(Self { bytes })
    }

    pub fn len(&self) -> usize {
        self.bytes.len() / 32
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    #[inline(always)]
    pub fn get_ref(&self, id: u32) -> Option<&'a [u8; 32]> {
        let index = usize::try_from(id).ok()?.checked_sub(1)?;
        let start = index.checked_mul(32)?;
        let end = start.checked_add(32)?;
        self.bytes.get(start..end)?.try_into().ok()
    }

    #[inline]
    pub fn get(&self, id: u32) -> Option<[u8; 32]> {
        self.get_ref(id).copied()
    }

    #[inline]
    pub fn resolve_compact(&self, key: &CompactPubkey) -> Result<[u8; 32], HotBlockDecodeError> {
        key.resolve(self)
            .ok_or(HotBlockDecodeError::UnresolvedPubkey(*key))
    }
}

impl PubkeyResolver for SlicePubkeyRegistry<'_> {
    #[inline]
    fn resolve_pubkey(&self, id: u32) -> Option<[u8; 32]> {
        self.get(id)
    }
}

/// Parse and validate a `BZV2HIX1` hot-block index byte slice against an expected blob size.
pub fn parse_hot_block_index(
    index_bytes: &[u8],
    expected_blob_len: usize,
    limits: HotBlockLimits,
) -> Result<ArchiveV2HotBlockIndex, HotBlockDecodeError> {
    let index = parse_archive_v2_hot_block_index_bytes(index_bytes)
        .map_err(|error| HotBlockDecodeError::InvalidIndex(error.to_string()))?;
    if index.flags != 0
        && index.flags != ARCHIVE_V2_HOT_INDEX_FLAG_RAW_BLOCKS
        && index.flags != ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD
    {
        return Err(HotBlockDecodeError::UnsupportedFlags(index.flags));
    }
    if index.blob_file_bytes != expected_blob_len as u64 {
        return Err(HotBlockDecodeError::BlobLengthMismatch {
            expected: index.blob_file_bytes,
            actual: expected_blob_len,
        });
    }
    if index.rows.len() < limits.min_blocks || index.rows.len() > limits.max_blocks {
        return Err(HotBlockDecodeError::BlockCountOutOfRange {
            count: index.rows.len(),
            min: limits.min_blocks,
            max: limits.max_blocks,
        });
    }

    let mut running_offset = 0usize;
    let mut running_tx = 0u64;
    let mut running_sig = 0u64;
    for (idx, row) in index.rows.iter().enumerate() {
        let offset = usize::try_from(row.compressed_offset)
            .map_err(|_| HotBlockDecodeError::NonContiguousRow(idx))?;
        let compressed = row.compressed_len as usize;
        let uncompressed = row.uncompressed_len as usize;
        if row.block_id as usize != idx
            || offset != running_offset
            || row.first_tx_ordinal != running_tx
            || row.first_signature_ordinal != running_sig
        {
            return Err(HotBlockDecodeError::NonContiguousRow(idx));
        }
        if compressed == 0
            || uncompressed == 0
            || uncompressed > limits.max_uncompressed_block_bytes
            || row.tx_count > limits.max_tx_per_block
        {
            return Err(HotBlockDecodeError::RowLimitExceeded { slot: row.slot });
        }
        let next_offset = running_offset
            .checked_add(compressed)
            .ok_or(HotBlockDecodeError::NonContiguousRow(idx))?;
        if next_offset > expected_blob_len {
            return Err(HotBlockDecodeError::RangeOutOfBounds {
                offset: running_offset,
                end: next_offset,
                blob_len: expected_blob_len,
            });
        }
        running_offset = next_offset;
        running_tx = running_tx
            .checked_add(u64::from(row.tx_count))
            .ok_or(HotBlockDecodeError::NonContiguousRow(idx))?;
        running_sig = running_sig
            .checked_add(u64::from(row.signature_count))
            .ok_or(HotBlockDecodeError::NonContiguousRow(idx))?;
    }
    if running_offset != expected_blob_len {
        return Err(HotBlockDecodeError::BlobLengthMismatch {
            expected: running_offset as u64,
            actual: expected_blob_len,
        });
    }
    Ok(index)
}

/// Extract (and decompress if compressed) the encoded payload for one validated hot-block row.
pub fn hot_block_payload_bytes<'a>(
    blob: &'a [u8],
    flags: u32,
    row: &ArchiveV2HotBlockIndexRow,
) -> Result<Cow<'a, [u8]>, HotBlockDecodeError> {
    if flags != 0
        && flags != ARCHIVE_V2_HOT_INDEX_FLAG_RAW_BLOCKS
        && flags != ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD
    {
        return Err(HotBlockDecodeError::UnsupportedFlags(flags));
    }
    let offset = usize::try_from(row.compressed_offset).map_err(|_| {
        HotBlockDecodeError::RangeOutOfBounds {
            offset: usize::MAX,
            end: usize::MAX,
            blob_len: blob.len(),
        }
    })?;
    let end = offset.checked_add(row.compressed_len as usize).ok_or(
        HotBlockDecodeError::RangeOutOfBounds {
            offset,
            end: usize::MAX,
            blob_len: blob.len(),
        },
    )?;
    let slice = blob
        .get(offset..end)
        .ok_or(HotBlockDecodeError::RangeOutOfBounds {
            offset,
            end,
            blob_len: blob.len(),
        })?;

    let expected = row.uncompressed_len as usize;
    if flags == ARCHIVE_V2_HOT_INDEX_FLAG_RAW_BLOCKS {
        if slice.len() != expected {
            return Err(HotBlockDecodeError::UncompressedLengthMismatch {
                slot: row.slot,
                expected,
                actual: slice.len(),
            });
        }
        return Ok(Cow::Borrowed(slice));
    }

    if flags == ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD {
        let mut offset = 0usize;
        let mut frame_count = 0usize;
        while offset < slice.len() {
            if frame_count >= 4 {
                return Err(HotBlockDecodeError::ZstdFrame {
                    slot: row.slot,
                    message: format!(
                        "legacy V3 payload contains more than 4 zstd frames in {} bytes",
                        slice.len()
                    ),
                });
            }
            let rem = &slice[offset..];
            let flen = zstd::zstd_safe::find_frame_compressed_size(rem).map_err(|code| {
                HotBlockDecodeError::ZstdFrame {
                    slot: row.slot,
                    message: zstd::zstd_safe::get_error_name(code).to_string(),
                }
            })?;
            offset = offset
                .checked_add(flen)
                .ok_or_else(|| HotBlockDecodeError::ZstdFrame {
                    slot: row.slot,
                    message: "V3 frame offset overflow".into(),
                })?;
            frame_count += 1;
        }
        if frame_count != 4 {
            return Err(HotBlockDecodeError::ZstdFrame {
                slot: row.slot,
                message: format!(
                    "legacy V3 payload has {frame_count} zstd frames (expected 4; v5 split Frame 1 requires Definitive V3 slot_offsets.bin)"
                ),
            });
        }
    } else {
        let first_frame_len =
            zstd::zstd_safe::find_frame_compressed_size(slice).map_err(|code| {
                HotBlockDecodeError::ZstdFrame {
                    slot: row.slot,
                    message: zstd::zstd_safe::get_error_name(code).to_string(),
                }
            })?;
        if first_frame_len != slice.len() {
            return Err(HotBlockDecodeError::ZstdFrame {
                slot: row.slot,
                message: format!(
                    "first zstd frame is {first_frame_len} bytes; index row contains {} bytes",
                    slice.len()
                ),
            });
        }
    }
    let decoded = zstd::bulk::decompress(slice, expected).map_err(|error| {
        HotBlockDecodeError::ZstdFrame {
            slot: row.slot,
            message: error.to_string(),
        }
    })?;
    if decoded.len() != expected {
        return Err(HotBlockDecodeError::UncompressedLengthMismatch {
            slot: row.slot,
            expected,
            actual: decoded.len(),
        });
    }
    Ok(Cow::Owned(decoded))
}

/// Deserialize a hot block payload and check its slot, optional parent slot, and tx counts.
pub fn deserialize_hot_block_validated<'a>(
    bytes: &'a [u8],
    row: &ArchiveV2HotBlockIndexRow,
    expected_parent_slot: Option<u64>,
) -> Result<BorrowedArchiveV2HotBlockBlob<'a>, HotBlockDecodeError> {
    let block = deserialize_archive_v2_hot_block_blob_borrowed_current_with_preallocation_limit::<
        1_048_576,
    >(bytes)
    .map_err(|error| HotBlockDecodeError::DeserializeBlock(error.to_string()))?;
    if block.header.slot != row.slot
        || expected_parent_slot.is_some_and(|parent| block.header.parent_slot != parent)
        || block.tx_count != row.tx_count
        || block.tx_rows_len() != row.tx_count as usize
    {
        return Err(HotBlockDecodeError::BlockIdentityMismatch { slot: row.slot });
    }
    Ok(block)
}

/// Deserialize one hot-block transaction message with canonical `wincode` LEB128 exact framing
/// and a 1 MiB sequence preallocation limit.
pub fn decode_hot_message(bytes: &[u8]) -> Result<ArchiveV2HotMessagePayload, HotBlockDecodeError> {
    wincode::config::deserialize_exact(
        bytes,
        bounded_historical_source_wincode_leb128_config::<1_048_576>(),
    )
    .map_err(|error| HotBlockDecodeError::DeserializeMessage(error.to_string()))
}

/// Deserialize one hot-block transaction metadata record with canonical `wincode` LEB128 exact
/// framing and a 1 MiB sequence preallocation limit.
pub fn decode_hot_meta(bytes: &[u8]) -> Result<CompactMetaV1, HotBlockDecodeError> {
    wincode::config::deserialize_exact(
        bytes,
        bounded_historical_source_wincode_leb128_config::<1_048_576>(),
    )
    .map_err(|error| HotBlockDecodeError::DeserializeMeta(error.to_string()))
}

/// Render compact transaction logs without panicking on invalid IDs or table corruption.
pub fn try_render_hot_meta_logs(
    meta: &CompactMetaV1,
    resolver: &dyn PubkeyResolver,
    max_events: usize,
    max_table_bytes: usize,
    max_output_bytes: usize,
) -> Result<Option<Vec<String>>, HotBlockDecodeError> {
    meta.logs
        .as_ref()
        .map(|cls| try_render_logs(cls, resolver, max_events, max_table_bytes, max_output_bytes))
        .transpose()
        .map_err(HotBlockDecodeError::RenderLogs)
}

/// Resolve an [`OwnedCompactRecentBlockhash`] using either a [`BlockhashResolver`], raw blockhash
/// rows, or a single predecessor tail hash (`Id(-1)`).
pub fn resolve_hot_blockhash(
    hash: &OwnedCompactRecentBlockhash,
    current_hashes: Option<&[[u8; 32]]>,
    blockhash_resolver: Option<&BlockhashResolver>,
    predecessor_tail_hash: Option<[u8; 32]>,
) -> Result<[u8; 32], HotBlockDecodeError> {
    match hash {
        OwnedCompactRecentBlockhash::Nonce(raw) => Ok(*raw),
        OwnedCompactRecentBlockhash::Id(id) => {
            if let Some(resolver) = blockhash_resolver {
                return Ok(resolver.resolve(*id)?);
            }
            if *id == -1 {
                return predecessor_tail_hash.ok_or_else(|| {
                    HotBlockDecodeError::Blockhash(
                        "missing predecessor blockhash tail for id -1".to_string(),
                    )
                });
            }
            let idx = usize::try_from(*id).map_err(|_| {
                HotBlockDecodeError::Blockhash(format!(
                    "negative blockhash id {id} requires a BlockhashResolver"
                ))
            })?;
            current_hashes
                .and_then(|rows| rows.get(idx).copied())
                .ok_or_else(|| {
                    HotBlockDecodeError::Blockhash(format!("blockhash id {id} out of range"))
                })
        }
    }
}

/// Reconstruct canonical raw instruction bytes (`Raw`, `UnknownSystem`, `UnknownVote`,
/// `ComputeBudget`, `System`, and typed `Vote*` instructions). Returns `Ok(None)` only when
/// vote-hash reconstruction requires a missing `vote_hash_registry.bin` sidecar.
pub fn try_reconstruct_hot_instruction_bytes(
    data: &ArchiveV2HotInstructionData,
    vote_hashes: Option<&dyn VoteHashResolver>,
) -> Result<Option<Vec<u8>>, HotBlockDecodeError> {
    match reconstruct_instruction_data_canonical(data, vote_hashes) {
        Ok(bytes) => Ok(Some(bytes.into_owned())),
        Err(SignedMessageError::MissingVoteHashResolver { .. }) if vote_hashes.is_none() => {
            Ok(None)
        }
        Err(error) => Err(HotBlockDecodeError::Instruction(error)),
    }
}

/// Default bounded allocation limit for archive `getBlock` bundles (32 MiB).
pub const MAX_GET_BLOCK_BUNDLE_BYTES: usize = 32 * 1024 * 1024;

#[derive(wincode::SchemaRead)]
struct LegacyBlockAccessV1 {
    version: u16,
    flags: u32,
    blockhash: [u8; 32],
    previous_blockhash: [u8; 32],
    signature_counts: Vec<u8>,
    signatures: Vec<u8>,
    pubkeys: Vec<ArchiveV2BlockAccessPubkey>,
    blockhashes: Vec<ArchiveV2BlockAccessBlockhash>,
}

/// Decode a `BlockzillaGetBlockBundleV1` container with exact framing and bounded limits.
pub fn decode_get_block_bundle(
    wire: &[u8],
    max_bundle_bytes: usize,
) -> Result<BlockzillaGetBlockBundleV1, HotBlockDecodeError> {
    if wire.is_empty() || wire.len() > max_bundle_bytes {
        return Err(HotBlockDecodeError::DeserializeBlock(format!(
            "archive bundle length {} outside 1..={max_bundle_bytes}",
            wire.len()
        )));
    }
    let bundle: BlockzillaGetBlockBundleV1 = wincode::config::deserialize_exact(
        wire,
        bounded_historical_source_wincode_leb128_config::<MAX_GET_BLOCK_BUNDLE_BYTES>(),
    )
    .map_err(|error| HotBlockDecodeError::DeserializeBlock(error.to_string()))?;
    if bundle.version != WINCODE_BLOCKZILLA_GET_BLOCK_BUNDLE_VERSION {
        return Err(HotBlockDecodeError::DeserializeBlock(format!(
            "unsupported archive bundle version {}",
            bundle.version
        )));
    }
    Ok(bundle)
}

/// Decompress (if zstd-encoded) a single `getBlock` hot-block or block-access blob up to
/// `decoded_limit` bytes, rejecting multi-frame or trailing inputs.
pub fn decode_get_block_blob(
    encoding: BlockzillaGetBlockBlobEncoding,
    input: &[u8],
    compressed_limit: usize,
    decoded_limit: usize,
) -> Result<Vec<u8>, HotBlockDecodeError> {
    if input.len() > compressed_limit {
        return Err(HotBlockDecodeError::DeserializeBlock(format!(
            "archive compressed blob {} bytes exceeds {compressed_limit} byte limit",
            input.len()
        )));
    }
    match encoding {
        BlockzillaGetBlockBlobEncoding::Wincode => {
            if input.len() > decoded_limit {
                return Err(HotBlockDecodeError::DeserializeBlock(format!(
                    "archive blob {} bytes exceeds {decoded_limit} byte limit",
                    input.len()
                )));
            }
            Ok(input.to_vec())
        }
        BlockzillaGetBlockBlobEncoding::V3StoredFrames => {
            Err(HotBlockDecodeError::DeserializeBlock(
                "V3StoredFrames payload requires V3 stored-frames decoding with block access keys"
                    .to_string(),
            ))
        }
        BlockzillaGetBlockBlobEncoding::V3ResolveInfo => {
            Err(HotBlockDecodeError::DeserializeBlock(
                "V3ResolveInfo is a block-access encoding, not a hot-block encoding".to_string(),
            ))
        }
        BlockzillaGetBlockBlobEncoding::ZstdWincode => {
            let first_frame_len =
                zstd::zstd_safe::find_frame_compressed_size(input).map_err(|code| {
                    HotBlockDecodeError::ZstdFrame {
                        slot: 0,
                        message: zstd::zstd_safe::get_error_name(code).to_string(),
                    }
                })?;
            if first_frame_len != input.len() {
                return Err(HotBlockDecodeError::ZstdFrame {
                    slot: 0,
                    message: format!(
                        "first zstd frame is {first_frame_len} bytes; blob contains {} bytes",
                        input.len()
                    ),
                });
            }
            let mut decoder = zstd::stream::read::Decoder::new(input).map_err(|error| {
                HotBlockDecodeError::ZstdFrame {
                    slot: 0,
                    message: error.to_string(),
                }
            })?;
            let window_log = decoded_limit.max(1024).ilog2().min(27);
            decoder
                .window_log_max(window_log)
                .map_err(|error| HotBlockDecodeError::ZstdFrame {
                    slot: 0,
                    message: error.to_string(),
                })?;
            let mut out = Vec::with_capacity(input.len().min(decoded_limit));
            (&mut decoder)
                .take(decoded_limit as u64 + 1)
                .read_to_end(&mut out)
                .map_err(|error| HotBlockDecodeError::ZstdFrame {
                    slot: 0,
                    message: error.to_string(),
                })?;
            if out.len() > decoded_limit {
                return Err(HotBlockDecodeError::DeserializeBlock(format!(
                    "archive blob exceeds decoded byte limit ({decoded_limit})"
                )));
            }
            let reader = decoder.finish();
            if !reader.buffer().is_empty() || !reader.into_inner().is_empty() {
                return Err(HotBlockDecodeError::ZstdFrame {
                    slot: 0,
                    message: "trailing bytes after archive zstd frame".to_string(),
                });
            }
            Ok(out)
        }
    }
}

/// Decode a V1 (legacy, without `vote_hashes`) or V2 `ArchiveV2BlockAccessBlob`.
pub fn decode_block_access_blob(
    bytes: &[u8],
) -> Result<ArchiveV2BlockAccessBlob, HotBlockDecodeError> {
    let config = bounded_historical_source_wincode_leb128_config::<MAX_GET_BLOCK_BUNDLE_BYTES>();
    let version: u16 = wincode::config::deserialize(bytes, config)
        .map_err(|error| HotBlockDecodeError::DeserializeBlock(error.to_string()))?;
    match version {
        WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION => {
            wincode::config::deserialize_exact(bytes, config)
                .map_err(|error| HotBlockDecodeError::DeserializeBlock(error.to_string()))
        }
        1 => {
            let legacy: LegacyBlockAccessV1 = wincode::config::deserialize_exact(bytes, config)
                .map_err(|error| HotBlockDecodeError::DeserializeBlock(error.to_string()))?;
            Ok(ArchiveV2BlockAccessBlob {
                version: legacy.version,
                flags: legacy.flags,
                blockhash: legacy.blockhash,
                previous_blockhash: legacy.previous_blockhash,
                signature_counts: legacy.signature_counts,
                signatures: legacy.signatures,
                pubkeys: legacy.pubkeys,
                blockhashes: legacy.blockhashes,
                vote_hashes: Vec::new(),
            })
        }
        _ => Err(HotBlockDecodeError::DeserializeBlock(format!(
            "unsupported archive block access version {version}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blockzilla_archive_v2::{
        ArchiveV2HotBlockBlob, ArchiveV2HotBlockHeader, ArchiveV2HotLegacyMessage,
        ArchiveV2HotTxRow, ArchiveV2SystemInstructionData, write_archive_v2_hot_block_index,
    };
    use blockzilla_compact::CompactMessageHeader;
    use blockzilla_primitives::{encode_pubkey_base58, wincode_leb128_config};

    #[test]
    fn slice_registry_resolves_one_based_ids_and_rejects_unaligned() {
        assert!(SlicePubkeyRegistry::new(&[0u8; 31]).is_err());
        let mut raw = Vec::new();
        raw.extend_from_slice(&[1u8; 32]);
        raw.extend_from_slice(&[2u8; 32]);
        let reg = SlicePubkeyRegistry::new(&raw).unwrap();
        assert_eq!(reg.len(), 2);
        assert_eq!(reg.get(0), None);
        assert_eq!(reg.get(1), Some([1u8; 32]));
        assert_eq!(
            reg.resolve_compact(&CompactPubkey::Id(2)).unwrap(),
            [2u8; 32]
        );
        assert!(reg.resolve_compact(&CompactPubkey::Id(3)).is_err());
        assert_eq!(
            reg.resolve_compact(&CompactPubkey::raw([9u8; 32])).unwrap(),
            [9u8; 32]
        );
    }

    #[test]
    fn hot_block_index_zstd_payload_and_message_roundtrip() {
        let key_a = [4u8; 32];
        let mut reg_bytes = Vec::new();
        reg_bytes.extend_from_slice(&key_a);
        let reg = SlicePubkeyRegistry::new(&reg_bytes).unwrap();

        let msg = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(1)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(-1),
            instructions: vec![],
        });
        let msg_bytes = wincode::config::serialize(&msg, wincode_leb128_config()).unwrap();

        let meta = CompactMetaV1 {
            err: None,
            fee: 5_000,
            pre_balances: Vec::new(),
            post_balances: Vec::new(),
            inner_instructions: None,
            logs: None,
            pre_token_balances: Vec::new(),
            post_token_balances: Vec::new(),
            rewards: Vec::new(),
            loaded_writable_addresses: Vec::new(),
            loaded_readonly_addresses: Vec::new(),
            return_data: None,
            compute_units_consumed: None,
            cost_units: None,
        };
        let meta_bytes = wincode::config::serialize(&meta, wincode_leb128_config()).unwrap();

        let tx_row = ArchiveV2HotTxRow {
            tx_index: 0,
            flags: 0,
            signature_count: 1,
            reserved: [0; 3],
            message_offset: 0,
            message_len: msg_bytes.len() as u32,
            metadata_offset: 0,
            metadata_len: meta_bytes.len() as u32,
        };
        let blob = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot: 100,
                parent_slot: 99,
                blockhash_id: 1,
                previous_blockhash_id: 0,
                block_time: Some(1_700_000_000),
                block_height: Some(80),
                rewards: None,
            },
            tx_count: 1,
            tx_rows: vec![tx_row],
            message_bytes: msg_bytes,
            metadata_bytes: meta_bytes,
            consensus_block_id: None,
            block_markers: Vec::new(),
        };
        let raw_block = wincode::config::serialize(&blob, wincode_leb128_config()).unwrap();
        let compressed = zstd::bulk::compress(&raw_block, 1).unwrap();

        let index_path =
            std::env::temp_dir().join(format!("hot-block-sdk-test-{}.index", std::process::id()));
        let row = ArchiveV2HotBlockIndexRow {
            block_id: 0,
            slot: 100,
            compressed_offset: 0,
            compressed_len: compressed.len() as u32,
            uncompressed_len: raw_block.len() as u32,
            tx_count: 1,
            first_tx_ordinal: 0,
            first_signature_ordinal: 0,
            signature_count: 1,
        };
        write_archive_v2_hot_block_index(&index_path, compressed.len() as u64, 1, 0, &[row])
            .unwrap();
        let index_bytes = std::fs::read(&index_path).unwrap();
        std::fs::remove_file(&index_path).unwrap();

        let parsed =
            parse_hot_block_index(&index_bytes, compressed.len(), HotBlockLimits::BANK_STREAM)
                .unwrap();
        let decoded_payload =
            hot_block_payload_bytes(&compressed, parsed.flags, &parsed.rows[0]).unwrap();
        let hot =
            deserialize_hot_block_validated(&decoded_payload, &parsed.rows[0], Some(99)).unwrap();
        let decoded_row = hot.tx_rows().next().unwrap();
        let decoded_msg = decode_hot_message(
            &hot.message_bytes[decoded_row.message_offset as usize
                ..decoded_row.message_offset as usize + decoded_row.message_len as usize],
        )
        .unwrap();
        let ArchiveV2HotMessagePayload::Legacy(legacy) = decoded_msg else {
            panic!("expected legacy");
        };
        assert_eq!(reg.resolve_compact(&legacy.account_keys[0]).unwrap(), key_a);
        assert_eq!(
            resolve_hot_blockhash(&legacy.recent_blockhash, None, None, Some([8u8; 32])).unwrap(),
            [8u8; 32]
        );
        let decoded_meta = decode_hot_meta(
            &hot.metadata_bytes[decoded_row.metadata_offset as usize
                ..decoded_row.metadata_offset as usize + decoded_row.metadata_len as usize],
        )
        .unwrap();
        assert_eq!(decoded_meta.fee, 5_000);
        assert_eq!(
            encode_pubkey_base58(&key_a),
            encode_pubkey_base58(&[4u8; 32])
        );
    }

    #[test]
    fn instruction_reconstruction_handles_system_without_vote_hashes() {
        let data = ArchiveV2HotInstructionData::System(ArchiveV2SystemInstructionData::Transfer {
            lamports: 42,
        });
        let raw = try_reconstruct_hot_instruction_bytes(&data, None)
            .unwrap()
            .unwrap();
        assert_eq!(raw.len(), 12);
    }
}
