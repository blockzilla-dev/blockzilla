//! Adapt one checked native Bank frame to the existing Base64 JSON renderer.
//!
//! The caller pins `metadata.source` to BZ_FOUNDATION_RECENT_SOURCE. This
//! adapter binds that metadata, the original payload and its exact root proof.
//! No native payload or binary response is re-encoded here.

use super::*;
use blockzilla_archive_v2::{
    ARCHIVE_V2_TX_FLAG_HAS_ERROR, ArchiveV2BlockAccessVoteHash,
    deserialize_archive_v2_hot_block_blob_borrowed_current_with_preallocation_limit,
};
use blockzilla_bank_stream_v2 as v2;
use bytes::Bytes;

const MAX_ROOT_BYTES: usize = 4096;
const MAX_HOT_BYTES: usize = 32 * 1024 * 1024;
const MAX_TRANSACTIONS: u32 = 65_536;
const MAX_SIGNATURE_BYTES: usize = 8 * 1024 * 1024;
const MAX_REGISTRY_BYTES: usize = 4 * 1024 * 1024;
const INDEX_BYTES: usize = 36 + 52;

pub(super) fn decode(
    source: &WorkerSource,
    slot: u64,
    frame: Vec<u8>,
    metadata: &foundation_first::RecentMetadata,
    root: &[u8],
) -> std::result::Result<FetchedHotBlock, String> {
    let started = now_ms();
    if frame.len() > v2::MAX_FRAME || root.is_empty() || root.len() > MAX_ROOT_BYTES {
        return Err("native payload or root exceeds its byte limit".into());
    }
    // Moving a Vec into Bytes retains its allocation. Only the small root
    // header value needs a copy for the shared owned transport admission API.
    let payload = v2::decode(Bytes::from(frame))
        .map_err(|error| format!("invalid native payload frame: {error}"))?;
    let rooted = v2::decode(Bytes::copy_from_slice(root))
        .map_err(|error| format!("invalid native root frame: {error}"))?;
    validate_binding(&payload, &rooted, slot, metadata)?;

    let blob = object(&payload, "archive-v2-blocks.zstd")?;
    let (flags, row) = index(
        object(&payload, "archive-v2-blocks.index")?,
        blob.len(),
        slot,
    )?;
    let decoded = hot_bytes(&payload.wire, blob, flags, &row)?;
    let decoded_len = decoded.len();
    let block = decode_native_hot_block(decoded, &row, &payload)?;
    let access = access(&payload, &row, &block)?;
    source.record_elapsed(
        "native_block_decode",
        started,
        decoded_len as u64,
        if flags == 2 {
            "raw_current"
        } else {
            "zstd_current"
        },
        None,
    );
    Ok(FetchedHotBlock {
        epoch: epoch_for_slot(slot),
        index_row: ArchiveV2GetBlockIndexRow {
            block_offset: 0,
            block_len: row.compressed_len,
            access_offset: 0,
            access_len: 0,
        },
        row,
        decoded_len,
        block,
        access: Some(FetchedAccess::Full(access)),
        message_schema: MessageSchema::Current,
        metadata_schema: MetadataSchema::Current,
    })
}

fn validate_binding(
    payload: &v2::Frame,
    root: &v2::Frame,
    slot: u64,
    metadata: &foundation_first::RecentMetadata,
) -> std::result::Result<(), String> {
    let event = &payload.envelope.event;
    let bank = &event.bank;
    let identity = &payload.source;
    let declared = &metadata.source;
    if event.kind != "block"
        || metadata.version != 1
        || metadata.commitment != "finalized"
        || bank.slot != slot
        || metadata.slot != slot
        || metadata.bank_id != bank.bank_id
        || metadata.parent_slot != bank.parent_slot
        || metadata.blockhash != base58_32(&bank.blockhash)
        || metadata.parent_blockhash != base58_32(&bank.parent_blockhash)
        || metadata.frame_sha256 != payload.sha256
        || metadata.cursor != payload.cursor
        || declared.genesis_hash != identity.genesis_hash
        || declared.node_identity != identity.node_identity
        || declared.agave_revision != identity.agave_revision
        || declared.session_id != identity.session_id
    {
        return Err("native payload differs from its finalized metadata".into());
    }
    if root.source != payload.source
        || root.envelope.event.kind != "root"
        || root.envelope.event.commitment.as_deref() != Some("finalized")
        || root.envelope.event.sequence <= event.sequence
        || root.envelope.event.source_sequence < event.source_sequence
    {
        return Err("native root source, finality or ordering differs from its payload".into());
    }
    root.envelope
        .event
        .matches_payload(payload)
        .map_err(|error| format!("native root does not bind the exact payload: {error}"))?;
    if payload.envelope.marker["epoch"].as_u64() != Some(epoch_for_slot(slot))
        || payload.envelope.marker["produced_blocks"][0]["block_id"].as_u64() != Some(0)
    {
        return Err("native payload epoch or local block ordinal is invalid".into());
    }
    Ok(())
}

fn optional_object<'a>(
    frame: &'a v2::Frame,
    name: &str,
) -> std::result::Result<Option<&'a [u8]>, String> {
    let Some(entry) = frame
        .envelope
        .objects
        .iter()
        .find(|entry| entry.path == name)
    else {
        return Ok(None);
    };
    let meta = u32_at(&frame.wire, 8)? as usize;
    let start = (16 + meta)
        .checked_add(entry.offset)
        .ok_or_else(|| "native object offset overflows".to_string())?;
    let end = start
        .checked_add(entry.bytes)
        .ok_or_else(|| "native object length overflows".to_string())?;
    frame
        .wire
        .get(start..end)
        .map(Some)
        .ok_or_else(|| format!("native object {name} is outside its frame"))
}

fn object<'a>(frame: &'a v2::Frame, name: &str) -> std::result::Result<&'a [u8], String> {
    optional_object(frame, name)?.ok_or_else(|| format!("native object {name} is missing"))
}

fn u32_at(bytes: &[u8], offset: usize) -> std::result::Result<u32, String> {
    bytes
        .get(offset..offset + 4)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| "native u32 field is truncated".into())
}

fn u64_at(bytes: &[u8], offset: usize) -> std::result::Result<u64, String> {
    bytes
        .get(offset..offset + 8)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u64::from_le_bytes)
        .ok_or_else(|| "native u64 field is truncated".into())
}

fn index(
    bytes: &[u8],
    blob_len: usize,
    slot: u64,
) -> std::result::Result<(u32, ArchiveV2HotBlockIndexRow), String> {
    if bytes.len() != INDEX_BYTES
        || bytes.get(..8) != Some(b"BZV2HIX1")
        || u32_at(bytes, 8)? != 1
        || u64_at(bytes, 12)? != 1
        || u64_at(bytes, 20)? != blob_len as u64
    {
        return Err("native hot index header is not one complete local block".into());
    }
    // Bytes 28..32 record encoder effort, not a decoding or dictionary ID.
    // The flags select raw/zstd; the frame itself defines zstd parameters.
    let flags = u32_at(bytes, 32)?;
    if flags != 0 && flags != 2 {
        return Err("native hot index uses an unsupported encoding or dictionary".into());
    }
    let row = ArchiveV2HotBlockIndexRow {
        block_id: u32_at(bytes, 36)?,
        slot: u64_at(bytes, 40)?,
        compressed_offset: u64_at(bytes, 48)?,
        compressed_len: u32_at(bytes, 56)?,
        uncompressed_len: u32_at(bytes, 60)?,
        tx_count: u32_at(bytes, 64)?,
        first_tx_ordinal: u64_at(bytes, 68)?,
        first_signature_ordinal: u64_at(bytes, 76)?,
        signature_count: u32_at(bytes, 84)?,
    };
    if row.block_id != 0
        || row.slot != slot
        || row.compressed_offset != 0
        || row.compressed_len as usize != blob_len
        || row.compressed_len == 0
        || row.uncompressed_len == 0
        || row.uncompressed_len as usize > MAX_HOT_BYTES
        || row.tx_count > MAX_TRANSACTIONS
        || row.first_tx_ordinal != 0
        || row.first_signature_ordinal != 0
    {
        return Err("native hot index identity, range or limits are invalid".into());
    }
    Ok((flags, row))
}

fn hot_bytes(
    wire: &Bytes,
    bytes: &[u8],
    flags: u32,
    row: &ArchiveV2HotBlockIndexRow,
) -> std::result::Result<Bytes, String> {
    if flags == 2 {
        if bytes.len() != row.uncompressed_len as usize {
            return Err("native raw hot length differs from its index".into());
        }
        return Ok(wire.slice_ref(bytes));
    }
    let mut decoder = StreamingDecoder::new_with_max_window_size(bytes, MAX_HOT_BYTES as u64)
        .map_err(|error| format!("native zstd header is invalid: {error}"))?;
    let mut decoded = Vec::with_capacity((row.uncompressed_len as usize).min(1024 * 1024));
    std::io::Read::by_ref(&mut decoder)
        .take(u64::from(row.uncompressed_len) + 1)
        .read_to_end(&mut decoded)
        .map_err(|error| format!("native zstd decode failed: {error}"))?;
    if decoded.len() != row.uncompressed_len as usize || !decoder.into_inner().is_empty() {
        return Err("native zstd length or trailing bytes differ from its index".into());
    }
    Ok(Bytes::from(decoded))
}

fn decode_native_hot_block(
    bytes: Bytes,
    row: &ArchiveV2HotBlockIndexRow,
    payload: &v2::Frame,
) -> std::result::Result<HotBlockData, String> {
    let (
        header,
        tx_count,
        tx_rows_wire,
        message_bytes,
        metadata_bytes,
        consensus_block_id,
        block_markers,
    ) = {
        let block =
            deserialize_archive_v2_hot_block_blob_borrowed_current_with_preallocation_limit::<
                1_048_576,
            >(&bytes)
            .map_err(|error| format!("native current hot block is invalid: {error}"))?;
        let bank = &payload.envelope.event.bank;
        if block.header.slot != bank.slot
            || block.header.parent_slot != bank.parent_slot
            || block.header.block_height != payload.envelope.event.block_height
            || block.header.blockhash_id != 0
            || block.header.previous_blockhash_id != 0
            || block.tx_count != row.tx_count
            || block.tx_rows_len() != row.tx_count as usize
        {
            return Err(
                "native hot block identity or transaction count differs from its frame".into(),
            );
        }
        let (mut message_end, mut metadata_end, mut signatures) = (0usize, 0usize, 0u32);
        for (ordinal, tx) in block.tx_rows().enumerate() {
            if tx.tx_index as usize != ordinal
                || tx.reserved != [0; 3]
                || tx.flags & !2047 != 0
                || tx.flags
                    & (ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK
                        | ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK)
                    != 0
                || tx.message_offset as usize != message_end
                || tx.metadata_offset as usize != metadata_end
                || tx.signature_count == 0
                || (tx.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA == 0
                    && (tx.metadata_len != 0 || tx.flags & ARCHIVE_V2_TX_FLAG_HAS_ERROR != 0))
            {
                return Err(
                    "native transaction row, flags or contiguous regions are invalid".into(),
                );
            }
            message_end = message_end
                .checked_add(tx.message_len as usize)
                .ok_or_else(|| "native message region overflows".to_string())?;
            metadata_end = metadata_end
                .checked_add(tx.metadata_len as usize)
                .ok_or_else(|| "native metadata region overflows".to_string())?;
            if message_end > block.message_bytes.len() || metadata_end > block.metadata_bytes.len()
            {
                return Err("native transaction region is outside its hot block".into());
            }
            signatures = signatures
                .checked_add(u32::from(tx.signature_count))
                .ok_or_else(|| "native signature count overflows".to_string())?;
        }
        if message_end != block.message_bytes.len()
            || metadata_end != block.metadata_bytes.len()
            || signatures != row.signature_count
        {
            return Err(
                "native transaction regions or signatures have trailing or missing bytes".into(),
            );
        }
        let tx_rows_slice = bytes.slice_ref(block.tx_rows_wire().as_flattened());
        let msg_slice = bytes.slice_ref(block.message_bytes);
        let meta_slice = bytes.slice_ref(block.metadata_bytes);
        (
            block.header,
            block.tx_count,
            tx_rows_slice,
            msg_slice,
            meta_slice,
            block.consensus_block_id,
            block.block_markers.to_vec(),
        )
    };
    Ok(HotBlockData {
        header,
        tx_count,
        tx_rows: HotTxRows::Wire(tx_rows_wire),
        message_bytes,
        metadata_bytes,
        predecoded: RefCell::new(None),
        consensus_block_id,
        block_markers,
    })
}

fn access(
    payload: &v2::Frame,
    row: &ArchiveV2HotBlockIndexRow,
    block: &HotBlockData,
) -> std::result::Result<FullAccessData, String> {
    let bank = &payload.envelope.event.bank;
    let registry = object(payload, "registry.bin")?;
    let blockhashes = object(payload, "blockhash_registry.bin")?;
    let tail = object(payload, "prev_blockhash_tail.bin")?;
    let signatures = object(payload, "signatures.bin")?;
    if registry.len() > MAX_REGISTRY_BYTES || !registry.len().is_multiple_of(32) {
        return Err("native account registry length exceeds its limit or record width".into());
    }
    if blockhashes != bank.blockhash
        || tail.len() != 40
        || tail[..32] != bank.parent_blockhash
        || u64_at(tail, 32)? != bank.parent_slot
    {
        return Err("native current hash or predecessor tail differs from its Bank".into());
    }
    let signature_len = (row.signature_count as usize)
        .checked_mul(64)
        .filter(|length| *length <= MAX_SIGNATURE_BYTES)
        .ok_or_else(|| "native signature file exceeds its byte limit".to_string())?;
    if signatures.len() != signature_len {
        return Err("native signature file length differs from its hot index".into());
    }
    let pubkeys = registry
        .chunks_exact(32)
        .enumerate()
        .map(|(index, bytes)| ArchiveV2BlockAccessPubkey {
            id: (index + 1) as u32,
            pubkey: bytes
                .try_into()
                .expect("native registry record width checked"),
        })
        .collect();
    let mut vote_hashes = Vec::new();
    if let Some(votes) = optional_object(payload, "vote_hash_registry.bin")? {
        if votes.len() > MAX_REGISTRY_BYTES || !votes.len().is_multiple_of(65) {
            return Err("native vote hash registry length is invalid".into());
        }
        vote_hashes.reserve(votes.len() / 65);
        for (block_id, bytes) in votes.chunks_exact(65).enumerate() {
            if bytes[0] & !3 != 0 {
                return Err("native vote hash registry flags are invalid".into());
            }
            vote_hashes.push(ArchiveV2BlockAccessVoteHash {
                block_id: block_id as u32,
                bank_hash: (bytes[0] & 1 != 0).then(|| bytes[1..33].try_into().unwrap()),
                block_id_hash: (bytes[0] & 2 != 0).then(|| bytes[33..65].try_into().unwrap()),
            });
        }
    }
    let access = FullAccessData {
        version: WINCODE_ARCHIVE_V2_BLOCK_ACCESS_VERSION,
        flags: 0,
        blockhash: bank.blockhash,
        previous_blockhash: bank.parent_blockhash,
        signature_counts: block.tx_rows.iter().map(|tx| tx.signature_count).collect(),
        signatures: payload.wire.slice_ref(signatures),
        pubkeys,
        // Native produced-only registries use ID0 for this block and ID-1
        // for the one predecessor carried by the independent tail.
        blockhashes: vec![
            ArchiveV2BlockAccessBlockhash {
                id: -1,
                blockhash: bank.parent_blockhash,
            },
            ArchiveV2BlockAccessBlockhash {
                id: 0,
                blockhash: bank.blockhash,
            },
        ],
        vote_hashes,
    };
    validate_access_blob(&access, row)?;
    Ok(access)
}
